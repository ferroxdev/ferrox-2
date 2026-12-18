//! smux v1.5.24 version 2 with per-stream end-to-end flow control.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread;
use std::time::{Duration, Instant};

use super::ByteIo;

const CMD_SYN: u8 = 0;
const CMD_FIN: u8 = 1;
const CMD_PSH: u8 = 2;
const CMD_NOP: u8 = 3;
const CMD_UPD: u8 = 4;
const HEADER: usize = 8;
const VERSION: u8 = 2;
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_FRAME_SIZE: usize = 32768;
const MAX_RECEIVE_BUFFER: i32 = 4_194_304;
const MAX_STREAM_BUFFER: usize = 1 << 20;
const INITIAL_PEER_WINDOW: u32 = 262_144;
const BACKLOG: usize = 1024;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}

fn closed_pipe() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "smux closed")
}

struct Buf {
    data: Vec<u8>,
    offset: usize,
}

impl Buf {
    fn remaining(&self) -> &[u8] {
        &self.data[self.offset..]
    }

    fn len_remaining(&self) -> usize {
        self.data.len() - self.offset
    }
}

struct StreamState {
    buffers: VecDeque<Buf>,
    num_read: u32,
    num_written: u32,
    incr: u32,
    peer_consumed: u32,
    peer_window: u32,
    fin_event: bool,
    die: bool,
    session_closed: bool,
    read_error: Option<String>,
    write_error: Option<String>,
}

pub(crate) struct Stream {
    id: u32,
    shared: Weak<Shared>,
    state: Mutex<StreamState>,
    cv: Condvar,
}

struct SessionState {
    streams: HashMap<u32, Arc<Stream>>,
    accepts: VecDeque<Arc<Stream>>,
    bucket: i32,
    next_stream_id: u32,
    go_away: bool,
    closed: bool,
    read_error: Option<String>,
    proto_error: Option<String>,
    write_error: Option<String>,
}

struct Shared {
    io: Arc<dyn ByteIo>,
    state: Mutex<SessionState>,
    cv: Condvar,
    write_lock: Mutex<Vec<u8>>,
    closed: AtomicBool,
    data_ready: AtomicBool,
}

impl Shared {
    fn write_frame(&self, cmd: u8, sid: u32, data: &[u8]) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(closed_pipe());
        }
        if let Some(err) = self.state.lock().unwrap().write_error.clone() {
            return Err(io::Error::other(err));
        }
        let mut frame = self.write_lock.lock().unwrap();
        if self.closed.load(Ordering::Acquire) {
            return Err(closed_pipe());
        }
        frame.clear();
        frame.reserve(HEADER + data.len());
        frame.push(VERSION);
        frame.push(cmd);
        frame.extend_from_slice(&(data.len() as u16).to_le_bytes());
        frame.extend_from_slice(&sid.to_le_bytes());
        frame.extend_from_slice(data);
        if let Err(error) = self.io.write_all(frame.as_slice()) {
            self.fail_write(&error.to_string());
            return Err(error);
        }
        Ok(())
    }

    fn fail_write(&self, message: &str) {
        let mut state = self.state.lock().unwrap();
        if state.write_error.is_none() {
            state.write_error = Some(message.to_owned());
            let streams: Vec<_> = state.streams.values().cloned().collect();
            drop(state);
            for stream in streams {
                let mut st = stream.state.lock().unwrap();
                st.write_error = Some(message.to_owned());
                stream.cv.notify_all();
            }
        } else {
            return;
        }
        self.shutdown();
    }

    fn fail_read(&self, message: &str) {
        let mut state = self.state.lock().unwrap();
        if state.read_error.is_some() {
            return;
        }
        state.read_error = Some(message.to_owned());
        let streams: Vec<_> = state.streams.values().cloned().collect();
        drop(state);
        for stream in streams {
            let mut st = stream.state.lock().unwrap();
            st.read_error = Some(message.to_owned());
            stream.cv.notify_all();
        }
        self.cv.notify_all();
        self.shutdown();
    }

    fn fail_proto(&self, message: &str) {
        let mut state = self.state.lock().unwrap();
        if state.proto_error.is_some() {
            return;
        }
        state.proto_error = Some(message.to_owned());
        let streams: Vec<_> = state.streams.values().cloned().collect();
        drop(state);
        for stream in streams {
            let mut st = stream.state.lock().unwrap();
            st.read_error = Some(message.to_owned());
            stream.cv.notify_all();
        }
        self.cv.notify_all();
        self.shutdown();
    }

    fn return_tokens(&self, n: usize) {
        let mut state = self.state.lock().unwrap();
        state.bucket = state.bucket.wrapping_add(n as i32);
        if state.bucket > 0 {
            self.cv.notify_all();
        }
    }

    fn wake_bucket(&self) {
        self.cv.notify_all();
    }

    fn new_stream(self: &Arc<Self>, sid: u32) -> Arc<Stream> {
        Arc::new(Stream {
            id: sid,
            shared: Arc::downgrade(self),
            state: Mutex::new(StreamState {
                buffers: VecDeque::new(),
                num_read: 0,
                num_written: 0,
                incr: 0,
                peer_consumed: 0,
                peer_window: INITIAL_PEER_WINDOW,
                fin_event: false,
                die: false,
                session_closed: false,
                read_error: None,
                write_error: None,
            }),
            cv: Condvar::new(),
        })
    }

    fn recv_loop(self: &Arc<Self>) {
        let mut header = [0u8; HEADER];
        loop {
            {
                let mut state = self.state.lock().unwrap();
                while state.bucket <= 0
                    && !state.closed
                    && state.read_error.is_none()
                    && state.proto_error.is_none()
                {
                    state = self.cv.wait(state).unwrap();
                }
                if state.closed || state.read_error.is_some() || state.proto_error.is_some() {
                    return;
                }
            }
            if let Err(error) = self.io.read_exact(&mut header) {
                self.fail_read(&error.to_string());
                return;
            }
            self.data_ready.store(true, Ordering::Release);
            let version = header[0];
            let cmd = header[1];
            let length = usize::from(u16::from_le_bytes([header[2], header[3]]));
            let sid = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
            if version != VERSION {
                self.fail_proto("invalid protocol");
                return;
            }
            match cmd {
                CMD_NOP => {}
                CMD_SYN => {
                    let mut state = self.state.lock().unwrap();
                    if state.streams.contains_key(&sid) {
                        continue;
                    }
                    if state.accepts.len() >= BACKLOG {
                        continue;
                    }
                    let stream = self.new_stream(sid);
                    state.streams.insert(sid, Arc::clone(&stream));
                    state.accepts.push_back(stream);
                    self.cv.notify_all();
                }
                CMD_FIN => {
                    let stream = self.state.lock().unwrap().streams.get(&sid).cloned();
                    if let Some(stream) = stream {
                        let mut st = stream.state.lock().unwrap();
                        st.fin_event = true;
                        stream.cv.notify_all();
                    }
                }
                CMD_PSH => {
                    if length > 0 {
                        let mut payload = vec![0u8; length];
                        if let Err(error) = self.io.read_exact(&mut payload) {
                            self.fail_read(&error.to_string());
                            return;
                        }
                        let mut state = self.state.lock().unwrap();
                        if let Some(stream) = state.streams.get(&sid).cloned() {
                            {
                                let mut st = stream.state.lock().unwrap();
                                st.buffers.push_back(Buf {
                                    data: payload,
                                    offset: 0,
                                });
                                stream.cv.notify_all();
                            }
                            state.bucket = state.bucket.wrapping_sub(length as i32);
                        }
                    }
                }
                CMD_UPD => {
                    let mut update = [0u8; 8];
                    if let Err(error) = self.io.read_exact(&mut update) {
                        self.fail_read(&error.to_string());
                        return;
                    }
                    let consumed = u32::from_le_bytes([update[0], update[1], update[2], update[3]]);
                    let window = u32::from_le_bytes([update[4], update[5], update[6], update[7]]);
                    let stream = self.state.lock().unwrap().streams.get(&sid).cloned();
                    if let Some(stream) = stream {
                        let mut st = stream.state.lock().unwrap();
                        st.peer_consumed = consumed;
                        st.peer_window = window;
                        stream.cv.notify_all();
                    }
                }
                _ => {
                    self.fail_proto("invalid protocol");
                    return;
                }
            }
        }
    }

    fn stream_closed(&self, sid: u32) {
        let mut state = self.state.lock().unwrap();
        if let Some(stream) = state.streams.remove(&sid) {
            let n = stream.recycle_tokens();
            if n > 0 {
                state.bucket = state.bucket.wrapping_add(n as i32);
                if state.bucket > 0 {
                    self.cv.notify_all();
                }
            }
        }
    }

    fn keepalive(self: &Arc<Self>) {
        let mut interval_tick = Instant::now();
        let mut timeout_tick = Instant::now();
        loop {
            thread::sleep(KEEPALIVE_INTERVAL);
            if self.closed.load(Ordering::Acquire) {
                return;
            }
            let _ = self.write_frame(CMD_NOP, 0, &[]);
            self.wake_bucket();
            if timeout_tick.elapsed() >= KEEPALIVE_TIMEOUT {
                if !self.data_ready.swap(false, Ordering::AcqRel) {
                    let bucket = self.state.lock().unwrap().bucket;
                    if bucket > 0 {
                        self.shutdown();
                        return;
                    }
                }
                timeout_tick = Instant::now();
                interval_tick = Instant::now();
            } else if interval_tick.elapsed() >= KEEPALIVE_INTERVAL {
                interval_tick = Instant::now();
            }
        }
    }

    fn shutdown(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        {
            let mut state = self.state.lock().unwrap();
            state.closed = true;
            let streams: Vec<_> = state.streams.values().cloned().collect();
            state.streams.clear();
            state.accepts.clear();
            drop(state);
            for stream in streams {
                let mut st = stream.state.lock().unwrap();
                st.die = true;
                st.session_closed = true;
                stream.cv.notify_all();
            }
        }
        self.cv.notify_all();
        self.io.close();
    }
}

impl Stream {
    fn recycle_tokens(&self) -> usize {
        let mut st = self.state.lock().unwrap();
        let remaining: usize = st.buffers.iter().map(Buf::len_remaining).sum();
        st.buffers.clear();
        remaining
    }

    pub(crate) fn id(&self) -> u32 {
        self.id
    }

    pub(crate) fn read_some(&self, out: &mut [u8]) -> io::Result<usize> {
        Ok(self.read_wait(out, None)?.unwrap_or(0))
    }

    pub(crate) fn read_some_timeout(&self, out: &mut [u8], timeout: Duration) -> io::Result<usize> {
        self.read_wait(out, Some(timeout))?
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "smux read timed out"))
    }

    fn read_wait(&self, out: &mut [u8], timeout: Option<Duration>) -> io::Result<Option<usize>> {
        if out.is_empty() {
            return Ok(Some(0));
        }
        let shared = self.shared.upgrade().ok_or_else(closed_pipe)?;
        let mut st = self.state.lock().unwrap();
        loop {
            if let Some(front) = st.buffers.front_mut() {
                let n = out.len().min(front.len_remaining());
                let start = front.offset;
                out[..n].copy_from_slice(&front.data[start..start + n]);
                front.offset += n;
                if front.offset == front.data.len() {
                    st.buffers.pop_front();
                }
                st.num_read = st.num_read.wrapping_add(n as u32);
                st.incr = st.incr.wrapping_add(n as u32);
                let mut notify_consumed = 0u32;
                if st.incr >= (MAX_STREAM_BUFFER / 2) as u32 || st.num_read == n as u32 {
                    notify_consumed = st.num_read;
                    st.incr = 0;
                }
                drop(st);
                shared.return_tokens(n);
                if notify_consumed > 0 {
                    let mut update = [0u8; 8];
                    update[..4].copy_from_slice(&notify_consumed.to_le_bytes());
                    update[4..].copy_from_slice(&(MAX_STREAM_BUFFER as u32).to_le_bytes());
                    shared.write_frame(CMD_UPD, self.id, &update)?;
                }
                return Ok(Some(n));
            }
            if let Some(error) = st.read_error.clone() {
                return Err(io::Error::other(error));
            }
            if st.fin_event || st.die || st.session_closed {
                return Ok(Some(0));
            }
            if let Some(timeout) = timeout {
                let (guard, result) = self.cv.wait_timeout(st, timeout).unwrap();
                st = guard;
                if result.timed_out() {
                    return Ok(None);
                }
            } else {
                st = self.cv.wait(st).unwrap();
            }
        }
    }

    pub(crate) fn write_some(&self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let shared = self.shared.upgrade().ok_or_else(closed_pipe)?;
        let mut sent = 0;
        while sent < data.len() {
            let mut st = self.state.lock().unwrap();
            loop {
                if let Some(error) = st.write_error.clone() {
                    return Err(io::Error::other(error));
                }
                if st.die || st.session_closed {
                    return Err(closed_pipe());
                }
                let inflight = st.num_written.wrapping_sub(st.peer_consumed) as i32;
                if inflight < 0 {
                    return Err(invalid("peer consumed more than sent"));
                }
                let window = st.peer_window as i32 - inflight;
                if window > 0 {
                    let take = (window as usize).min(data.len() - sent);
                    let size = take.min(MAX_FRAME_SIZE);
                    st.num_written = st.num_written.wrapping_add(size as u32);
                    drop(st);
                    shared.write_frame(CMD_PSH, self.id, &data[sent..sent + size])?;
                    sent += size;
                    break;
                }
                if st.fin_event {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "smux stream fin",
                    ));
                }
                st = self.cv.wait(st).unwrap();
            }
        }
        Ok(sent)
    }

    pub(crate) fn write_all_stream(&self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            let n = self.write_some(data)?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "smux wrote zero"));
            }
            data = &data[n..];
        }
        Ok(())
    }

    pub(crate) fn close(&self) -> io::Result<()> {
        let shared = self.shared.upgrade().ok_or_else(closed_pipe)?;
        {
            let mut st = self.state.lock().unwrap();
            if st.die {
                return Err(closed_pipe());
            }
            st.die = true;
            self.cv.notify_all();
        }
        let result = shared.write_frame(CMD_FIN, self.id, &[]);
        shared.stream_closed(self.id);
        result
    }
}

pub(crate) struct SmuxSession {
    shared: Arc<Shared>,
}

impl SmuxSession {
    pub(crate) fn client(io: Arc<dyn ByteIo>) -> Arc<Self> {
        Self::new(io, true)
    }

    pub(crate) fn server(io: Arc<dyn ByteIo>) -> Arc<Self> {
        Self::new(io, false)
    }

    fn new(io: Arc<dyn ByteIo>, client: bool) -> Arc<Self> {
        let shared = Arc::new(Shared {
            io,
            state: Mutex::new(SessionState {
                streams: HashMap::new(),
                accepts: VecDeque::new(),
                bucket: MAX_RECEIVE_BUFFER,
                next_stream_id: if client { 1 } else { 0 },
                go_away: false,
                closed: false,
                read_error: None,
                proto_error: None,
                write_error: None,
            }),
            cv: Condvar::new(),
            write_lock: Mutex::new(Vec::new()),
            closed: AtomicBool::new(false),
            data_ready: AtomicBool::new(false),
        });
        let recv = Arc::clone(&shared);
        thread::spawn(move || recv.recv_loop());
        let keep = Arc::clone(&shared);
        thread::spawn(move || keep.keepalive());
        Arc::new(Self { shared })
    }

    pub(crate) fn open_stream(&self) -> io::Result<Arc<Stream>> {
        let mut state = self.shared.state.lock().unwrap();
        if state.closed {
            return Err(closed_pipe());
        }
        if state.go_away {
            return Err(invalid("stream id overflows"));
        }
        state.next_stream_id = state.next_stream_id.wrapping_add(2);
        let sid = state.next_stream_id;
        if sid % 2 == sid {
            state.go_away = true;
            return Err(invalid("stream id overflows"));
        }
        let stream = self.shared.new_stream(sid);
        state.streams.insert(sid, Arc::clone(&stream));
        drop(state);
        if let Err(error) = self.shared.write_frame(CMD_SYN, sid, &[]) {
            self.shared.stream_closed(sid);
            let mut st = stream.state.lock().unwrap();
            st.die = true;
            stream.cv.notify_all();
            return Err(error);
        }
        Ok(stream)
    }

    pub(crate) fn accept_stream(&self) -> io::Result<Arc<Stream>> {
        let mut state = self.shared.state.lock().unwrap();
        loop {
            if let Some(stream) = state.accepts.pop_front() {
                return Ok(stream);
            }
            if let Some(error) = state.proto_error.clone() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, error));
            }
            if let Some(error) = state.read_error.clone() {
                return Err(io::Error::other(error));
            }
            if state.closed {
                return Err(closed_pipe());
            }
            state = self.shared.cv.wait(state).unwrap();
        }
    }

    pub(crate) fn close(&self) -> io::Result<()> {
        if self.shared.closed.load(Ordering::Acquire) {
            return Err(closed_pipe());
        }
        self.shared.shutdown();
        Ok(())
    }
}

impl Drop for SmuxSession {
    fn drop(&mut self) {
        self.shared.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Sink {
        bytes: Mutex<Vec<u8>>,
    }

    impl ByteIo for Sink {
        fn read_exact(&self, _buf: &mut [u8]) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::UnexpectedEof, "sink"))
        }

        fn write_all(&self, buf: &[u8]) -> io::Result<()> {
            self.bytes.lock().unwrap().extend_from_slice(buf);
            Ok(())
        }

        fn close(&self) {}
    }

    #[test]
    fn a_frame_reuses_the_write_buffer() {
        let sink = Arc::new(Sink {
            bytes: Mutex::new(Vec::new()),
        });
        let shared = Arc::new(Shared {
            io: Arc::clone(&sink) as Arc<dyn ByteIo>,
            state: Mutex::new(SessionState {
                streams: HashMap::new(),
                accepts: VecDeque::new(),
                bucket: 0,
                next_stream_id: 0,
                go_away: false,
                closed: false,
                read_error: None,
                proto_error: None,
                write_error: None,
            }),
            cv: Condvar::new(),
            write_lock: Mutex::new(Vec::new()),
            closed: AtomicBool::new(false),
            data_ready: AtomicBool::new(false),
        });
        shared.write_frame(CMD_PSH, 7, b"abc").unwrap();
        let pointer = shared.write_lock.lock().unwrap().as_ptr();
        let capacity = shared.write_lock.lock().unwrap().capacity();
        for _ in 0..3 {
            shared.write_frame(CMD_PSH, 7, b"xyz").unwrap();
        }
        assert!(std::ptr::eq(
            shared.write_lock.lock().unwrap().as_ptr(),
            pointer
        ));
        assert_eq!(shared.write_lock.lock().unwrap().capacity(), capacity);
        let expected = [
            &[VERSION, CMD_PSH, 3, 0, 7, 0, 0, 0][..],
            b"abc",
            &[VERSION, CMD_PSH, 3, 0, 7, 0, 0, 0][..],
            b"xyz",
            &[VERSION, CMD_PSH, 3, 0, 7, 0, 0, 0][..],
            b"xyz",
            &[VERSION, CMD_PSH, 3, 0, 7, 0, 0, 0][..],
            b"xyz",
        ]
        .concat();
        assert_eq!(*sink.bytes.lock().unwrap(), expected);
    }
}
