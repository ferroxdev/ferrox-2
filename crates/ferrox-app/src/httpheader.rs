use crate::conn::Connection;
use std::io::{Read, Write};
use std::time::Instant;

const HEAD_LIMIT: usize = 8192;

#[derive(Debug)]
pub(crate) struct HeadReader<R: Read = Connection> {
    read: R,
    prefix: Vec<u8>,
    at: usize,
}

impl HeadReader<Connection> {
    /// Arm or clear the poll quantum on the handle this reader reads through; a duplicated socket inherits no read timeout on Windows.
    pub(crate) fn set_poll(&mut self, every: Option<std::time::Duration>) {
        let _ = self.read.set_read_timeout(every);
    }
}

impl<R: Read + crate::proxy::RelayPoll> crate::proxy::RelayPoll for HeadReader<R> {
    fn arm_relay_poll(&mut self) {
        self.read.arm_relay_poll();
    }

    fn arm_head_poll_for(&mut self, left: std::time::Duration) {
        crate::proxy::RelayPoll::arm_head_poll_for(&mut self.read, left);
    }
}

impl<R: Read> HeadReader<R> {
    // A head that ended at the delimiter leaves no tail to deliver, so its buffer is dead at birth.
    fn new(read: R, prefix: Vec<u8>, at: usize) -> Self {
        if at == prefix.len() {
            return Self {
                read,
                prefix: Vec::new(),
                at: 0,
            };
        }
        Self { read, prefix, at }
    }

    /// Put bytes read past a line back in front of whatever prefix is still unread, so a
    /// buffered scan never consumes the tunnel's first bytes.
    fn prepend(&mut self, mut bytes: Vec<u8>) {
        if bytes.is_empty() {
            return;
        }
        if self.at < self.prefix.len() {
            bytes.extend_from_slice(&self.prefix[self.at..]);
        }
        self.prefix = bytes;
        self.at = 0;
    }
}

impl<R: Read> Read for HeadReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.at < self.prefix.len() {
            let n = (self.prefix.len() - self.at).min(buf.len());
            buf[..n].copy_from_slice(&self.prefix[self.at..self.at + n]);
            self.at += n;
            if self.at >= self.prefix.len() {
                // The head and the payload that rode with it leave together, once nothing reads them.
                self.prefix = Vec::new();
                self.at = 0;
            }
            return Ok(n);
        }
        self.read.read(buf)
    }
}

/// The head, the octets that arrived with it, and where the head ends: this read consumes what it proves, so bytes pipelined behind the head are already in hand.
fn read_head(stream: &mut Connection, until: Instant) -> Option<(Vec<u8>, usize)> {
    crate::proxy::read_http_head_kept(stream, HEAD_LIMIT, left(until)?)
}

fn left(until: Instant) -> Option<std::time::Duration> {
    until
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
}

fn read_head_within<R: Read>(read: &mut R, until: Instant) -> Option<(Vec<u8>, usize)> {
    crate::proxy::read_exact_head(read, HEAD_LIMIT, left(until)?)
}

const DEFAULT_RESPONSE: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";

pub(crate) fn accept(
    stream: Connection,
    paths: &[String],
    response: Option<&[u8]>,
) -> Option<(HeadReader, Connection)> {
    let mut read = stream;
    let until = Instant::now() + crate::budgets::head_arrival();
    let (head, at) = read_head(&mut read, until)?;
    check_request(&head[..at], paths)?;
    let Ok(write) = read.try_clone() else {
        return None;
    };
    let mut write = write;
    write.write_all(response.unwrap_or(DEFAULT_RESPONSE)).ok()?;
    Some((HeadReader::new(read, head, at), write))
}

fn check_request(head: &[u8], paths: &[String]) -> Option<()> {
    let path = decode_path(crate::proxy::request_path(head)?)?;
    paths
        .iter()
        .any(|configured| {
            let configured = configured
                .split_once('?')
                .map_or(configured.as_str(), |(base, _)| base);
            decode_path(configured).is_some_and(|configured| configured.as_ref() == path.as_ref())
        })
        .then_some(())
}

/// Decodes the `%XX` escapes the reference's URL parser decodes, leaving `+` as the plus it is in a path.
fn decode_path(path: &str) -> Option<std::borrow::Cow<'_, [u8]>> {
    let bytes = path.as_bytes();
    if !bytes.contains(&b'%') {
        return Some(std::borrow::Cow::Borrowed(bytes));
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let Some(hit) = ferrox_core::foxy::octet_in(bytes, at, b'%') else {
            out.extend_from_slice(&bytes[at..]);
            break;
        };
        out.extend_from_slice(&bytes[at..hit]);
        let high = hex_digit(*bytes.get(hit + 1)?)?;
        let low = hex_digit(*bytes.get(hit + 2)?)?;
        out.push(high * 16 + low);
        at = hit + 3;
    }
    Some(std::borrow::Cow::Owned(out))
}

// The same accept over halves that cannot peek: the kept read consumes the head, so what rode in behind it is the reader's own prefix.
pub(crate) fn accept_split<R: Read, W: Write>(
    mut read: R,
    mut write: W,
    paths: &[String],
    response: Option<&[u8]>,
) -> Option<(HeadReader<R>, W)> {
    let until = Instant::now() + crate::budgets::head_arrival();
    let (head, at) = read_head_within(&mut read, until)?;
    check_request(&head[..at], paths)?;
    write.write_all(response.unwrap_or(DEFAULT_RESPONSE)).ok()?;
    Some((HeadReader::new(read, head, at), write))
}

const BEFORE_PATH: &[u8] = b"GET ";
const BEFORE_HOST: &[u8] = b" HTTP/1.1\r\nHost: ";
const AFTER_HOST: &[u8] = b"\r\n";
const AFTER_HEADERS: &[u8] = b"Connection: keep-alive\r\n\r\n";

// The request is written as the runs it is made of: the socket packs them into one `writev` and the session coalesces them into one record, so no byte is staged in a buffer of its own first.
fn send_request<W: crate::proxy::FrameWrite>(
    write: &mut W,
    host: &str,
    path: &str,
    headers: &[(String, String)],
) -> Option<()> {
    let headers = crate::headers::masked(headers, &[]);
    write
        .write_slices(&[
            BEFORE_PATH,
            path.as_bytes(),
            BEFORE_HOST,
            host.as_bytes(),
            AFTER_HOST,
            headers.as_bytes(),
            AFTER_HEADERS,
        ])
        .then_some(())
}

pub(crate) fn connect(
    stream: Connection,
    host: &str,
    path: &str,
    headers: &[(String, String)],
) -> Option<(HeadReader, Connection)> {
    let mut read = stream;
    send_request(&mut read, host, path, headers)?;
    let until = Instant::now() + crate::budgets::head_arrival();
    let (head, at) = read_head(&mut read, until)?;
    let previous = read.read_timeout().ok().flatten();
    let _ = read.set_read_timeout(Some(left(until)?));
    let mut reader = read_response(read, head, at, until)?;
    reader.set_poll(previous);
    let Ok(write) = reader.read.try_clone() else {
        return None;
    };
    Some((reader, write))
}

fn response_status(head: &[u8]) -> Option<u16> {
    let end = ferrox_core::foxy::line_end(head)?;
    let mut parts = head[..end].split(|byte| *byte == b' ');
    let version = parts.next()?;
    let status = parts.next()?;
    if (version != b"HTTP/1.0" && version != b"HTTP/1.1") || status.len() != 3 {
        return None;
    }
    let hundreds = status[0].wrapping_sub(b'0');
    let tens = status[1].wrapping_sub(b'0');
    let ones = status[2].wrapping_sub(b'0');
    if hundreds > 9 || tens > 9 || ones > 9 {
        return None;
    }
    let status = u16::from(hundreds) * 100 + u16::from(tens) * 10 + u16::from(ones);
    (100..=599).contains(&status).then_some(status)
}

#[derive(Clone, Copy)]
enum Body {
    None,
    Fixed(usize),
    Chunked,
    Close,
}

fn response_body(head: &[u8], status: u16) -> Option<Body> {
    if status == 101 || status == 204 || status == 205 || status == 304 {
        return Some(Body::None);
    }
    let mut length = None;
    let mut transfer_encoding = false;
    let mut chunked = false;
    for line in head.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        let Some(colon) = ferrox_core::foxy::octet_in(line, 0, b':') else {
            continue;
        };
        let (name, value) = line.split_at(colon);
        let value = trim_ows(&value[1..]);
        if name.eq_ignore_ascii_case(b"content-length") {
            let parsed = parse_decimal(value)?;
            if length.is_some_and(|held| held != parsed) {
                return None;
            }
            length = Some(parsed);
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            if transfer_encoding {
                return None;
            }
            transfer_encoding = true;
            chunked = value
                .rsplit(|byte| *byte == b',')
                .next()
                .is_some_and(|token| trim_ows(token).eq_ignore_ascii_case(b"chunked"));
        }
    }
    if transfer_encoding && length.is_some() {
        return None;
    }
    if chunked {
        Some(Body::Chunked)
    } else if let Some(length) = length {
        Some(Body::Fixed(length))
    } else if transfer_encoding || !(200..300).contains(&status) {
        Some(Body::Close)
    } else {
        Some(Body::None)
    }
}

/// The decimal integer `str::parse::<usize>` would read, without the UTF-8 validation and
/// the generic parser: an optional `+`, at least one digit, and a checked widening.
fn parse_decimal(value: &[u8]) -> Option<usize> {
    let value = value.strip_prefix(b"+").unwrap_or(value);
    let digits = value.first().filter(|byte| byte.is_ascii_digit())?;
    let mut number = usize::from(*digits - b'0');
    for byte in &value[1..] {
        if !byte.is_ascii_digit() {
            return None;
        }
        number = number
            .checked_mul(10)?
            .checked_add(usize::from(*byte - b'0'))?;
    }
    Some(number)
}

/// The hexadecimal integer `usize::from_str_radix(_, 16)` would read, over the same accepted
/// alphabet, for a chunk size line that has already had its extension cut.
fn parse_hex(value: &[u8]) -> Option<usize> {
    let value = value.strip_prefix(b"+").unwrap_or(value);
    let digits = value.first().filter(|byte| byte.is_ascii_hexdigit())?;
    let mut number = usize::from(hex_digit(*digits)?);
    for byte in &value[1..] {
        number = number
            .checked_mul(16)?
            .checked_add(usize::from(hex_digit(*byte)?))?;
    }
    Some(number)
}

fn hex_digit(byte: u8) -> Option<u8> {
    ferrox_core::hex::digit(byte)
}

fn trim_ows(mut value: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = value {
        if !matches!(*first, b' ' | b'\t') {
            break;
        }
        value = rest;
    }
    while let [rest @ .., last] = value {
        if !matches!(*last, b' ' | b'\t') {
            break;
        }
        value = rest;
    }
    value
}

struct HeadDeadline<R> {
    read: R,
    until: Instant,
}

impl<R: Read + crate::proxy::RelayPoll> Read for HeadDeadline<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::from(std::io::ErrorKind::TimedOut));
        }
        crate::proxy::RelayPoll::arm_head_poll_for(&mut self.read, left);
        self.read.read(buf)
    }
}

fn read_response<R: Read + crate::proxy::RelayPoll>(
    read: R,
    head: Vec<u8>,
    at: usize,
    until: Instant,
) -> Option<HeadReader<R>> {
    let mut read = Some(read);
    let mut source: Option<HeadReader<R>> = None;
    let mut head = head;
    let mut at = at;
    loop {
        let status = response_status(&head[..at])?;
        if (100..200).contains(&status) && status != 101 {
            let mut stream = match source.take() {
                Some(source) => flatten(source, std::mem::take(&mut head), at),
                None => HeadReader::new(read.take()?, std::mem::take(&mut head), at),
            };
            let left = left(until)?;
            let mut bounded = HeadDeadline {
                read: stream,
                until,
            };
            let next = crate::proxy::read_exact_head(&mut bounded, HEAD_LIMIT, left);
            stream = bounded.read;
            let (next, next_at) = next?;
            head = next;
            at = next_at;
            source = Some(stream);
            continue;
        }
        let body = response_body(&head[..at], status)?;
        let mut reader = match source {
            Some(source) => flatten(source, head, at),
            None => HeadReader::new(read.take()?, head, at),
        };
        skip_body(&mut reader, body, until)?;
        return Some(reader);
    }
}

fn flatten<R: Read>(source: HeadReader<R>, mut head: Vec<u8>, at: usize) -> HeadReader<R> {
    if source.at < source.prefix.len() {
        head.extend_from_slice(&source.prefix[source.at..]);
    }
    HeadReader::new(source.read, head, at)
}

fn skip_body<R: Read + crate::proxy::RelayPoll>(
    reader: &mut HeadReader<R>,
    body: Body,
    until: Instant,
) -> Option<()> {
    match body {
        Body::None => Some(()),
        Body::Fixed(length) => skip_exact(reader, length, until),
        Body::Chunked => skip_chunked(reader, until),
        Body::Close => None,
    }
}

fn read_within<R: Read + crate::proxy::RelayPoll>(
    reader: &mut R,
    buf: &mut [u8],
    until: Instant,
) -> Option<()> {
    let mut at = 0;
    while at < buf.len() {
        let left = left(until)?;
        crate::proxy::RelayPoll::arm_head_poll_for(reader, left);
        match reader.read(&mut buf[at..]) {
            Ok(0) => return None,
            Ok(read) => {
                if Instant::now() >= until {
                    return None;
                }
                at += read;
            }
            Err(error) if crate::proxy::is_timeout(&error) => {}
            Err(_) => return None,
        }
    }
    Some(())
}

const SKIP_ROOM: usize = 4096;

fn skip_exact<R: Read + crate::proxy::RelayPoll>(
    reader: &mut R,
    mut left: usize,
    until: Instant,
) -> Option<()> {
    let mut buf = [0u8; SKIP_ROOM];
    while left > 0 {
        let take = left.min(buf.len());
        read_within(reader, &mut buf[..take], until)?;
        left -= take;
    }
    Some(())
}

/// A chunked body's lines and bytes over one reused read room: a line is scanned where the read
/// put it instead of asking the reader for one octet at a time, and whatever follows the end of
/// the body stays in `pending` for the tunnel.
struct Chunked<'a, R> {
    reader: &'a mut R,
    pending: Vec<u8>,
    at: usize,
    scan: usize,
    init: usize,
}

impl<'a, R: Read + crate::proxy::RelayPoll> Chunked<'a, R> {
    fn new(reader: &'a mut R) -> Self {
        Self {
            reader,
            pending: Vec::with_capacity(SKIP_ROOM),
            at: 0,
            scan: 0,
            init: 0,
        }
    }

    fn compact(&mut self) {
        if self.at == 0 {
            return;
        }
        let len = self.pending.len();
        self.pending.copy_within(self.at..len, 0);
        self.pending.truncate(len - self.at);
        self.init = self.init.saturating_sub(self.at);
        self.scan = self.scan.saturating_sub(self.at);
        self.at = 0;
    }

    fn fill(&mut self, until: Instant) -> Option<()> {
        self.compact();
        loop {
            let left = left(until)?;
            crate::proxy::RelayPoll::arm_head_poll_for(&mut *self.reader, left);
            // SAFETY: `init` is the first byte no earlier read initialised, and every byte below it is zeroed or was written by a read that kept its length.
            match unsafe {
                crate::proxy::read_into_tail_room(
                    &mut *self.reader,
                    &mut self.pending,
                    &mut self.init,
                    SKIP_ROOM,
                )
            } {
                Ok(0) => return None,
                Ok(_) => {
                    if Instant::now() >= until {
                        return None;
                    }
                    return Some(());
                }
                Err(error) if crate::proxy::is_timeout(&error) => {}
                Err(_) => return None,
            }
        }
    }

    fn read_exact(&mut self, out: &mut [u8], until: Instant) -> Option<()> {
        let mut at = 0;
        while at < out.len() {
            let room = self.pending.len() - self.at;
            if room == 0 {
                read_within(&mut *self.reader, &mut out[at..], until)?;
                return Some(());
            }
            let take = room.min(out.len() - at);
            out[at..at + take].copy_from_slice(&self.pending[self.at..self.at + take]);
            self.at += take;
            at += take;
        }
        Some(())
    }

    fn skip(&mut self, mut left: usize, until: Instant) -> Option<()> {
        let mut buf = [0u8; SKIP_ROOM];
        while left > 0 {
            let take = left.min(buf.len());
            self.read_exact(&mut buf[..take], until)?;
            left -= take;
        }
        Some(())
    }

    /// The next line without its `\r\n`, borrowed from the read room: the scan moves the cursor and hands back the bytes it found, so a body of n chunks is not n allocations. A line split across reads keeps its start at the cursor, so the fill's compaction moves the unfinished bytes instead of dropping them; `scan` is how far into them the search already went.
    fn line(&mut self, until: Instant) -> Option<&[u8]> {
        self.scan = self.at;
        loop {
            let start = self.at;
            let room = self.pending.get(self.scan..)?;
            if let Some(rel) = ferrox_core::foxy::octet_in(room, 0, b'\n') {
                let end = self.scan + rel;
                if end - start > HEAD_LIMIT {
                    return None;
                }
                self.at = end + 1;
                let line = self.pending.get(start..end)?;
                if line.last() != Some(&b'\r') {
                    return None;
                }
                return line.get(..line.len() - 1);
            }
            if self.pending.len() - start > HEAD_LIMIT {
                return None;
            }
            self.scan = self.pending.len();
            self.fill(until)?;
        }
    }

    fn take_remainder(mut self) -> Vec<u8> {
        // The tail rides the read room: the cursor drains what was consumed in place, so the caller's prepend reuses the capacity instead of a fresh copy.
        self.pending.drain(..self.at);
        self.pending
    }
}

fn skip_chunked<R: Read + crate::proxy::RelayPoll>(
    reader: &mut HeadReader<R>,
    until: Instant,
) -> Option<()> {
    let mut chunks = Chunked::new(reader);
    let answer = skip_chunked_body(&mut chunks, until);
    let tail = chunks.take_remainder();
    reader.prepend(tail);
    answer
}

fn skip_chunked_body<R: Read + crate::proxy::RelayPoll>(
    chunks: &mut Chunked<'_, R>,
    until: Instant,
) -> Option<()> {
    let mut trailers = HEAD_LIMIT;
    loop {
        let size = {
            let line = chunks.line(until)?;
            parse_hex(trim_ows(line.split(|byte| *byte == b';').next()?))?
        };
        if size == 0 {
            loop {
                let line = chunks.line(until)?;
                trailers = trailers.checked_sub(line.len() + 2)?;
                if line.is_empty() {
                    return Some(());
                }
            }
        }
        chunks.skip(size, until)?;
        let mut crlf = [0u8; 2];
        chunks.read_exact(&mut crlf, until)?;
        if crlf != *b"\r\n" {
            return None;
        }
    }
}

// The same connect over halves that cannot peek: pipelined bytes arrive as a prefix.
pub(crate) fn connect_split<R: Read + crate::proxy::RelayPoll, W: crate::proxy::FrameWrite>(
    mut read: R,
    mut write: W,
    host: &str,
    path: &str,
    headers: &[(String, String)],
) -> Option<(HeadReader<R>, W)> {
    send_request(&mut write, host, path, headers)?;
    let until = Instant::now() + crate::budgets::head_arrival();
    let left = left(until)?;
    let mut bounded = HeadDeadline { read, until };
    let (head, at) = crate::proxy::read_exact_head(&mut bounded, HEAD_LIMIT, left)?;
    read = bounded.read;
    crate::proxy::RelayPoll::arm_head_poll(&mut read);
    let mut reader = read_response(read, head, at, until)?;
    crate::proxy::RelayPoll::arm_relay_poll(&mut reader);
    Some((reader, write))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::thread;

    #[test]
    fn any_configured_path_is_accepted() {
        let head = b"GET /two HTTP/1.1\r\nHost: h\r\n\r\n";
        let paths = ["/one".to_owned(), "/two".to_owned()];
        assert!(check_request(head, &paths).is_some());
        assert!(check_request(head, &["/one".to_owned()]).is_none());
        assert!(check_request(head, &["/two?x=1".to_owned()]).is_some());
    }

    #[test]
    fn header_carries_an_echo_over_loopback() {
        let listener = crate::conn::test_bind("127.0.0.1:0").expect("binds");
        let port = listener.local_addr().expect("addr").port();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accepts");
            let (mut reader, mut write) =
                accept(stream, &["/camouflage".to_owned()], None).expect("headers");
            let mut buf = [0u8; 4];
            reader.read_exact(&mut buf).expect("reads");
            assert_eq!(&buf, b"ping");
            write.write_all(b"pong").expect("writes");
        });
        let stream = Connection::connect(("127.0.0.1", port)).expect("connects");
        let (mut reader, mut write) =
            connect(stream, "oracle.example", "/camouflage", &[]).expect("headers");
        write.write_all(b"ping").expect("writes");
        let mut buf = [0u8; 4];
        reader.read_exact(&mut buf).expect("reads");
        assert_eq!(&buf, b"pong");
        server.join().expect("joins");
    }

    #[test]
    fn a_configured_header_reaches_the_camouflage_request() {
        let listener = crate::conn::test_bind("127.0.0.1:0").expect("binds");
        let port = listener.local_addr().expect("addr").port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accepts");
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).expect("reads");
                head.push(byte[0]);
            }
            let text = String::from_utf8(head).expect("utf8");
            assert!(text.contains("X-Custom: 1\r\n"), "{text}");
            stream
                .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
                .expect("writes");
        });
        let stream = Connection::connect(("127.0.0.1", port)).expect("connects");
        let headers = vec![("X-Custom".to_owned(), "1".to_owned())];
        connect(stream, "oracle.example", "/camouflage", &headers).expect("headers");
        server.join().expect("joins");
    }

    #[test]
    fn a_reset_content_response_has_no_body() {
        let head = b"HTTP/1.1 205 Reset Content\r\nContent-Length: 5\r\n\r\n";
        assert!(matches!(response_body(head, 205), Some(Body::None)));
    }

    #[test]
    fn a_response_that_frames_its_body_twice_is_refused() {
        let both = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert!(response_body(both, 200).is_none());
        let twice =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n\r\n";
        assert!(response_body(twice, 200).is_none());
    }

    /// A non-chunked `Transfer-Encoding` is close-delimited even on a `200`: the relay must
    /// consume the body, not hand it to the tunnel.
    #[test]
    fn a_non_chunked_transfer_coding_is_close_delimited() {
        let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n";
        assert!(matches!(response_body(head, 200), Some(Body::Close)));
    }

    #[test]
    fn a_custom_204_response_is_accepted() {
        let listener = crate::conn::test_bind("127.0.0.1:0").expect("binds");
        let port = listener.local_addr().expect("addr").port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accepts");
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).expect("reads");
                head.push(byte[0]);
            }
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .expect("writes");
        });
        let stream = Connection::connect(("127.0.0.1", port)).expect("connects");
        connect(stream, "oracle.example", "/camouflage", &[]).expect("accepts the response");
        server.join().expect("joins");
    }

    #[test]
    fn an_interim_head_is_not_the_camouflage_answer() {
        struct Sink(Vec<u8>);
        impl Write for Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl crate::proxy::FrameWrite for Sink {
            fn write_slices(&mut self, parts: &[&[u8]]) -> bool {
                for part in parts {
                    self.0.extend_from_slice(part);
                }
                true
            }
        }
        let response = b"HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 200 OK\r\n\r\nping";
        let (mut reader, _write) = connect_split(
            std::io::Cursor::new(response.to_vec()),
            Sink(Vec::new()),
            "oracle.example",
            "/camouflage",
            &[],
        )
        .expect("accepts the final response");
        let mut buf = [0u8; 4];
        reader.read_exact(&mut buf).expect("reads the payload");
        assert_eq!(&buf, b"ping");
    }

    #[test]
    fn a_configured_response_is_the_one_the_carrier_sends() {
        let head = b"GET /camouflage HTTP/1.1\r\nHost: h\r\n\r\n";
        let response = b"HTTP/1.1 204 No Content\r\nX-Camo: 1\r\n\r\n";
        let (_reader, writer) = accept_split(
            std::io::Cursor::new(head),
            Vec::new(),
            &["/camouflage".to_owned()],
            Some(response),
        )
        .expect("answers");
        assert_eq!(writer, response);
    }

    /// The record arm takes the buffer its own head read filled, head octets and all: what rode behind the delimiter is handed over inside it, not copied into a second owner.
    #[test]
    fn the_record_head_hands_over_the_buffer_it_filled() {
        struct Watched {
            inner: std::io::Cursor<Vec<u8>>,
            seen: Vec<(usize, usize)>,
        }
        impl Read for Watched {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = self.inner.read(buf)?;
                self.seen.push((buf.as_ptr() as usize, n));
                Ok(n)
            }
        }
        const HEAD: &[u8] = b"GET /camouflage HTTP/1.1\r\nHost: h\r\n\r\n";
        const TAIL: &[u8] = b"ping";
        let mut wire = Vec::from(HEAD);
        wire.extend_from_slice(TAIL);
        let (reader, _write) = accept_split(
            Watched {
                inner: std::io::Cursor::new(wire),
                seen: Vec::new(),
            },
            Vec::new(),
            &["/camouflage".to_owned()],
            None,
        )
        .expect("answers");
        assert_eq!(reader.at, HEAD.len(), "the cursor sits past the head");
        assert_eq!(
            reader.prefix.len(),
            HEAD.len() + TAIL.len(),
            "one buffer carries the request and what rode behind it"
        );
        let base = reader.prefix.as_ptr() as usize;
        let end = base + reader.prefix.capacity();
        assert!(!reader.read.seen.is_empty(), "the head read saw no buffer");
        for (at, len) in &reader.read.seen {
            assert!(
                *at >= base && *at + *len <= end,
                "the head read wrote outside the retained buffer"
            );
        }
        assert_eq!(
            reader.prefix[reader.at..].as_ptr() as usize - base,
            reader.at,
            "and those bytes lie inside the allocation the head read made"
        );
    }

    /// The kept head hands its own buffer to the reader with the head already walked past: the bytes behind it are delivered from that buffer and the reader never reaches the socket; once the walk finishes, the buffer that carried the head is released rather than held for the connection's life.
    #[test]
    fn the_bytes_behind_the_head_reach_the_relay_without_a_syscall() {
        const HEAD: &[u8] = b"GET /camouflage HTTP/1.1\r\nHost: h\r\n\r\n";
        struct Refused;
        impl Read for Refused {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                panic!("the head's tail is already in hand")
            }
        }
        let mut prefix = Vec::from(HEAD);
        prefix.extend_from_slice(b"ping");
        let mut reader = HeadReader::new(Refused, prefix, HEAD.len());
        let mut got = [0u8; 4];
        assert_eq!(reader.read(&mut got).expect("delivers"), 4);
        assert_eq!(&got, b"ping", "the bytes behind the head, not a re-read");
        assert_eq!(
            reader.prefix.capacity(),
            0,
            "the read that finished the walk released the buffer that carried the head"
        );

        // The ordinary shape: the head ends at the delimiter, so nothing is left to deliver and the buffer is dead at birth.
        let mut reader = HeadReader::new(
            std::io::Cursor::new(b"nextnext"),
            Vec::from(HEAD),
            HEAD.len(),
        );
        let mut got = [0u8; 4];
        for _ in 0..2 {
            assert_eq!(reader.read(&mut got).expect("reaches the socket"), 4);
            assert_eq!(&got, b"next");
            assert_eq!(
                reader.prefix.capacity(),
                0,
                "a head with no tail holds no buffer across the reads that follow"
            );
        }
    }

    /// The camouflage request reaches the write as the runs it is made of: the path and host octets go over where they lie, so the handshake stages no copy of itself.
    #[test]
    fn the_request_reaches_the_write_as_the_runs_it_is_made_of() {
        #[derive(Default)]
        struct Runs {
            calls: usize,
            segments: Vec<(usize, usize)>,
            bytes: Vec<u8>,
        }

        impl Write for Runs {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.segments.push((buf.as_ptr() as usize, buf.len()));
                self.bytes.extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl crate::proxy::FrameWrite for Runs {
            fn write_slices(&mut self, parts: &[&[u8]]) -> bool {
                self.calls += 1;
                for part in parts {
                    self.segments.push((part.as_ptr() as usize, part.len()));
                    self.bytes.extend_from_slice(part);
                }
                true
            }
        }

        const ANSWER: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n";
        // One binding each, so the pointer the callee was handed is the pointer the gate asserts.
        let host = "oracle.example";
        let path = "/camouflage";
        let (_reader, write) = connect_split(
            std::io::Cursor::new(Vec::from(ANSWER)),
            Runs::default(),
            host,
            path,
            &[],
        )
        .expect("answers");
        assert_eq!(
            write.bytes,
            format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive\r\n\r\n")
                .as_bytes(),
            "the bytes the removed formatter wrote"
        );
        let lengths: Vec<usize> = write.segments.iter().map(|(_, len)| *len).collect();
        assert_eq!(
            lengths,
            [
                BEFORE_PATH.len(),
                path.len(),
                BEFORE_HOST.len(),
                host.len(),
                AFTER_HOST.len(),
                0,
                AFTER_HEADERS.len()
            ],
            "one run per piece, gathered rather than staged"
        );
        assert_eq!(
            write.segments[1].0,
            path.as_ptr() as usize,
            "the path's own octets, not a copy of them"
        );
        assert_eq!(
            write.segments[3].0,
            host.as_ptr() as usize,
            "and the host's own"
        );
        assert_eq!(write.calls, 1, "one gathered call carries every run");
    }

    #[test]
    fn the_request_target_is_a_borrow_and_ignores_the_query() {
        assert_eq!(
            crate::proxy::request_path(b"GET /camouflage HTTP/1.1\r\nHost: h\r\n\r\n"),
            Some("/camouflage")
        );
        assert_eq!(
            crate::proxy::request_path(b"GET /camouflage?t=17 HTTP/1.1\r\n\r\n"),
            Some("/camouflage")
        );
        assert_eq!(
            crate::proxy::request_path(b"POST /camouflage HTTP/1.1\r\n\r\n"),
            None
        );
        assert_eq!(crate::proxy::request_path(b"GET\r\n\r\n"), None);
        assert_eq!(crate::proxy::request_path(&[0xff, 0xfe, 0xfd]), None);
        assert_eq!(
            crate::proxy::request_path(b"GET /camouflage HTTP/1.1\r\n\r\n"),
            Some("/camouflage"),
            "and the bytes it points at are the head's, not a copy"
        );
    }

    #[test]
    fn a_configured_non_success_status_is_a_valid_camouflage_response() {
        assert_eq!(
            response_status(b"HTTP/1.1 404 Not Found\r\n\r\n"),
            Some(404)
        );
        assert_eq!(
            response_status(b"HTTP/1.0 204 No Content\r\n\r\n"),
            Some(204)
        );
        assert_eq!(response_status(b"HTTP/2 200 OK\r\n\r\n"), None);
        assert_eq!(response_status(b"HTTP/1.1 20 OK\r\n\r\n"), None);
        assert_eq!(
            response_status(b"HTTP/1.not-a-version 200 OK\r\n\r\n"),
            None
        );
        assert_eq!(response_status(b"HTTP/1.2 200 OK\r\n\r\n"), None);
        assert_eq!(response_status(b"HTTP/1.1 099 OK\r\n\r\n"), None);
        assert_eq!(response_status(b"HTTP/1.1 600 OK\r\n\r\n"), None);
        assert_eq!(response_status(b"HTTP/1.1 599 OK\r\n\r\n"), Some(599));
    }

    #[test]
    fn a_percent_escaped_path_matches_the_configured_path_and_plus_stays_plus() {
        let paths = [
            "/two/part".to_owned(),
            "/two+part".to_owned(),
            "/two%2Fpart".to_owned(),
        ];
        assert!(check_request(b"GET /two%2Fpart HTTP/1.1\r\nHost: h\r\n\r\n", &paths).is_some());
        assert!(check_request(b"GET /two/part HTTP/1.1\r\nHost: h\r\n\r\n", &paths).is_some());
        assert!(check_request(b"GET /two+part HTTP/1.1\r\nHost: h\r\n\r\n", &paths).is_some());
        assert!(
            check_request(
                b"GET /two%20part HTTP/1.1\r\nHost: h\r\n\r\n",
                &["/two part".to_owned()]
            )
            .is_some()
        );
        assert!(check_request(b"GET /two%zzpart HTTP/1.1\r\nHost: h\r\n\r\n", &paths).is_none());
    }

    #[test]
    fn decode_path_keeps_every_escape_shape_the_byte_form_kept() {
        fn before(text: &str) -> Option<Vec<u8>> {
            let bytes = text.as_bytes();
            let mut out = Vec::with_capacity(bytes.len());
            let mut at = 0;
            while let Some(byte) = bytes.get(at) {
                if *byte != b'%' {
                    out.push(*byte);
                    at += 1;
                    continue;
                }
                let high = hex_digit(*bytes.get(at + 1)?)?;
                let low = hex_digit(*bytes.get(at + 2)?)?;
                out.push(high * 16 + low);
                at += 3;
            }
            Some(out)
        }
        let alphabet = *b"%41zA";
        let mut buf = [b' '; 6];
        for len in 0..=6usize {
            for code in 0..alphabet.len().pow(u32::try_from(len).expect("fits")) {
                let mut rest = code;
                for slot in &mut buf[..len] {
                    *slot = alphabet[rest % alphabet.len()];
                    rest /= alphabet.len();
                }
                let text = std::str::from_utf8(&buf[..len]).expect("ascii");
                assert_eq!(
                    decode_path(text).map(std::borrow::Cow::into_owned),
                    before(text),
                    "{text:?}"
                );
            }
        }
    }

    #[test]
    fn a_framed_response_body_is_consumed_before_the_tunnel_bytes() {
        let response = b"HTTP/1.1 404 Not Found\r\nContent-Length: 5\r\n\r\nerrornext";
        let (mut reader, _write) = connect_split(
            std::io::Cursor::new(Vec::from(&response[..])),
            Vec::new(),
            "oracle.example",
            "/camouflage",
            &[],
        )
        .expect("answers");
        let mut got = [0u8; 4];
        reader.read_exact(&mut got).expect("reads");
        assert_eq!(&got, b"next");
    }

    #[test]
    fn a_framed_body_shares_the_head_deadline() {
        let response = b"HTTP/1.1 404 Not Found\r\nContent-Length: 5\r\n\r\nerror";
        let at = response.len() - 5;
        assert!(
            read_response(
                std::io::Cursor::new(Vec::new()),
                Vec::from(&response[..]),
                at,
                Instant::now(),
            )
            .is_none()
        );
    }

    #[test]
    fn a_body_that_misses_its_deadline_is_not_read() {
        struct Refused;
        impl Read for Refused {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                panic!("the deadline had already passed")
            }
        }
        impl crate::proxy::RelayPoll for Refused {
            fn arm_relay_poll(&mut self) {}
        }
        let mut byte = [0u8; 1];
        assert!(read_within(&mut Refused, &mut byte, Instant::now()).is_none());
    }

    #[test]
    fn a_framed_body_arms_only_the_time_the_head_left() {
        struct BodyRead {
            armed: Arc<Mutex<Option<std::time::Duration>>>,
        }
        impl Read for BodyRead {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                assert!(
                    self.armed.lock().expect("armed lock").is_some(),
                    "the body was read without a timeout"
                );
                Ok(0)
            }
        }
        impl crate::proxy::RelayPoll for BodyRead {
            fn arm_relay_poll(&mut self) {}

            fn arm_head_poll_for(&mut self, left: std::time::Duration) {
                *self.armed.lock().expect("armed lock") = Some(left);
            }
        }
        let armed = Arc::new(Mutex::new(None));
        let full = std::time::Duration::from_secs(10);
        let until = Instant::now() + full;
        let head = b"HTTP/1.1 404 Not Found\r\nContent-Length: 1\r\n\r\n";
        thread::sleep(std::time::Duration::from_millis(100));
        assert!(
            read_response(
                BodyRead {
                    armed: Arc::clone(&armed),
                },
                Vec::from(&head[..]),
                head.len(),
                until,
            )
            .is_none()
        );
        let armed = armed
            .lock()
            .expect("armed lock")
            .expect("an armed body read");
        assert!(
            armed <= full.saturating_sub(std::time::Duration::from_millis(50)),
            "the body armed {armed:?} of a {full:?} budget after the head delay"
        );
    }

    #[test]
    fn a_body_byte_that_lands_after_the_deadline_is_refused() {
        struct Slow;
        impl Read for Slow {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                thread::sleep(std::time::Duration::from_millis(20));
                buf[0] = b'x';
                Ok(1)
            }
        }
        impl crate::proxy::RelayPoll for Slow {
            fn arm_relay_poll(&mut self) {}
        }
        let mut byte = [0u8; 1];
        let until = Instant::now() + std::time::Duration::from_millis(5);
        assert!(read_within(&mut Slow, &mut byte, until).is_none());
    }

    #[test]
    fn a_fixed_body_that_stalls_past_the_head_budget_is_refused() {
        struct Stalls {
            head: &'static [u8],
            at: usize,
        }
        impl Read for Stalls {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.at < self.head.len() {
                    let n = (self.head.len() - self.at).min(buf.len());
                    buf[..n].copy_from_slice(&self.head[self.at..self.at + n]);
                    self.at += n;
                    return Ok(n);
                }
                thread::sleep(std::time::Duration::from_millis(20));
                buf[0] = b'x';
                Ok(1)
            }
        }
        impl crate::proxy::RelayPoll for Stalls {
            fn arm_relay_poll(&mut self) {}
        }
        let head = b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\nx";
        crate::budgets::apply(&crate::config::Budgets {
            head_arrival: Some(std::time::Duration::from_millis(5)),
            ..crate::config::Budgets::default()
        });
        let refused = connect_split(
            Stalls { head, at: 0 },
            Vec::new(),
            "oracle.example",
            "/camouflage",
            &[],
        )
        .is_none();
        crate::budgets::clear();
        assert!(refused);
    }

    #[test]
    fn a_chunk_that_stalls_past_the_head_budget_is_refused() {
        struct Stalls {
            head: &'static [u8],
            at: usize,
            asked: Arc<Mutex<Vec<u8>>>,
        }
        impl Read for Stalls {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.at < self.head.len() {
                    let n = (self.head.len() - self.at).min(buf.len());
                    buf[..n].copy_from_slice(&self.head[self.at..self.at + n]);
                    self.at += n;
                    return Ok(n);
                }
                thread::sleep(std::time::Duration::from_millis(20));
                buf[0] = b'\n';
                self.asked
                    .lock()
                    .expect("asked lock")
                    .extend_from_slice(&buf[..1]);
                Ok(1)
            }
        }
        impl crate::proxy::RelayPoll for Stalls {
            fn arm_relay_poll(&mut self) {}
        }
        let head = b"HTTP/1.1 404 Not Found\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r";
        let asked = Arc::new(Mutex::new(Vec::new()));
        crate::budgets::apply(&crate::config::Budgets {
            head_arrival: Some(std::time::Duration::from_millis(5)),
            ..crate::config::Budgets::default()
        });
        let refused = connect_split(
            Stalls {
                head,
                at: 0,
                asked: Arc::clone(&asked),
            },
            Vec::new(),
            "oracle.example",
            "/camouflage",
            &[],
        )
        .is_none();
        crate::budgets::clear();
        assert!(refused);
        assert_eq!(
            *asked.lock().expect("asked lock"),
            b"\n",
            "the read that completes the chunk suffix was never reached"
        );
    }

    #[test]
    fn an_unframed_error_body_is_not_tunnel_traffic() {
        let response = b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\nerror";
        assert!(
            connect_split(
                std::io::Cursor::new(Vec::from(&response[..])),
                Vec::new(),
                "oracle.example",
                "/camouflage",
                &[],
            )
            .is_none()
        );
    }

    #[test]
    fn a_chunked_body_is_skipped_without_a_line_allocation() {
        let mut body = Vec::new();
        for _ in 0..64 {
            body.extend_from_slice(b"10\r\n0123456789abcdef\r\n");
        }
        body.extend_from_slice(b"0\r\n\r\n");
        let mut read = std::io::Cursor::new(body);
        let until = Instant::now() + std::time::Duration::from_secs(5);
        let mut chunks = Chunked::new(&mut read);
        let (answer, counts) =
            ferrox_core::alloc_count::measure(|| skip_chunked_body(&mut chunks, until));
        assert_eq!(answer, Some(()));
        assert_eq!(counts.allocs, 0, "a line is scanned, not collected");
    }

    #[test]
    fn a_chunk_line_split_across_reads_is_still_one_line() {
        struct Splits {
            body: Vec<u8>,
            at: usize,
            most: usize,
        }
        impl Read for Splits {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = (self.body.len() - self.at).min(buf.len()).min(self.most);
                buf[..n].copy_from_slice(&self.body[self.at..self.at + n]);
                self.at += n;
                Ok(n)
            }
        }
        impl crate::proxy::RelayPoll for Splits {
            fn arm_relay_poll(&mut self) {}
        }
        let body = b"10\r\n0123456789abcdef\r\n0\r\nx-trailer: v\r\n\r\nnext".to_vec();
        for most in 1..=8 {
            let mut read = Splits {
                body: body.clone(),
                at: 0,
                most,
            };
            let until = Instant::now() + std::time::Duration::from_secs(5);
            let mut chunks = Chunked::new(&mut read);
            assert_eq!(
                skip_chunked_body(&mut chunks, until),
                Some(()),
                "a line split into {most}-byte reads"
            );
            let mut leftover = chunks.take_remainder();
            leftover.extend_from_slice(&read.body[read.at..]);
            assert_eq!(leftover, b"next", "a line split into {most}-byte reads");
        }
    }

    #[test]
    fn a_chunked_response_body_is_consumed_before_the_tunnel_bytes() {
        let response =
            b"HTTP/1.1 404 Not Found\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nerror\r\n0\r\n\r\nnext";
        let (mut reader, _write) = connect_split(
            std::io::Cursor::new(Vec::from(&response[..])),
            Vec::new(),
            "oracle.example",
            "/camouflage",
            &[],
        )
        .expect("answers");
        let mut got = [0u8; 4];
        reader.read_exact(&mut got).expect("reads");
        assert_eq!(&got, b"next");
    }

    #[test]
    fn an_interim_response_is_read_through_to_the_final_head() {
        let response =
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nnext";
        let (mut reader, _write) = connect_split(
            std::io::Cursor::new(Vec::from(&response[..])),
            Vec::new(),
            "oracle.example",
            "/camouflage",
            &[],
        )
        .expect("answers");
        let mut got = [0u8; 4];
        reader.read_exact(&mut got).expect("reads");
        assert_eq!(&got, b"next");
    }

    #[test]
    fn two_interim_responses_keep_the_final_head_and_tunnel_bytes() {
        let response = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nnext";
        let (mut reader, _write) = connect_split(
            std::io::Cursor::new(Vec::from(&response[..])),
            Vec::new(),
            "oracle.example",
            "/camouflage",
            &[],
        )
        .expect("answers");
        let mut got = [0u8; 4];
        reader.read_exact(&mut got).expect("reads");
        assert_eq!(&got, b"next");
    }

    #[test]
    fn header_rejects_a_wrong_path() {
        let listener = crate::conn::test_bind("127.0.0.1:0").expect("binds");
        let port = listener.local_addr().expect("addr").port();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accepts");
            assert!(accept(stream, &["/camouflage".to_owned()], None).is_none());
        });
        let mut stream = Connection::connect(("127.0.0.1", port)).expect("connects");
        stream
            .write_all(b"GET /other HTTP/1.1\r\nHost: h\r\n\r\n")
            .expect("writes");
        server.join().expect("joins");
        drop(stream);
    }

    #[test]
    fn the_narrow_decimal_reader_is_the_standard_one() {
        for text in [
            "",
            "+",
            "-1",
            "0",
            "+0",
            "007",
            "42",
            " 42",
            "42 ",
            "4x",
            "٣",
            "18446744073709551615",
            "18446744073709551616",
        ] {
            let standard = text.parse::<usize>().ok();
            assert_eq!(parse_decimal(text.as_bytes()), standard, "{text:?}");
        }
    }

    #[test]
    fn the_narrow_hex_reader_is_the_standard_one() {
        for text in [
            "",
            "+",
            "-1",
            "0",
            "+0",
            "00ff",
            "FF",
            "a",
            "g",
            " 10",
            "10 ",
            "0x10",
            "ffffffffffffffff",
            "10000000000000000",
        ] {
            let standard = usize::from_str_radix(text, 16).ok();
            assert_eq!(parse_hex(text.as_bytes()), standard, "{text:?}");
        }
    }
}
