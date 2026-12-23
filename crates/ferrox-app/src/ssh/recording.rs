//! Tailscale SSH session recording upload (asciinema cast over HTTP/1.1 and HTTP/2).

use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::conn::Target;
use crate::h2::block_encode;
use crate::json::{self, Json, write_string};
use crate::xhttp_h2::{H2Client, H2OpenError, H2StreamOut, H2StreamReader};

const DIAL_TIMEOUT: Duration = Duration::from_secs(5);
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const ALL_TIMEOUT: Duration = Duration::from_secs(30);
const UPLOAD_ACK_WINDOW: Duration = Duration::from_secs(30);
const CLOSE_GRACE: Duration = Duration::from_secs(2);
const HEX: &[u8; 16] = b"0123456789abcdef";

#[derive(Clone, Debug)]
pub(crate) struct RecordingFailure {
    pub(crate) reject_message: String,
    pub(crate) terminate_message: String,
    pub(crate) notify_url: String,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct RecordingMetadata {
    pub(crate) ssh_user: String,
    pub(crate) src_node: String,
    pub(crate) src_node_id: String,
    pub(crate) src_node_numeric_id: i64,
    pub(crate) src_node_tags: Vec<String>,
    pub(crate) src_node_user_id: Option<i64>,
    pub(crate) src_node_user: String,
}

#[derive(Clone, Debug)]
pub(crate) struct RecordingAttempt {
    pub(crate) recorder: SocketAddr,
    pub(crate) failure_message: String,
}

#[derive(Clone, Debug)]
pub(crate) struct RecordingEvent {
    pub(crate) event_type: u8,
    pub(crate) connection_id: String,
    pub(crate) src_node: i64,
    pub(crate) ssh_user: String,
    pub(crate) local_user: String,
    pub(crate) attempts: Vec<RecordingAttempt>,
    pub(crate) notify_url: String,
}

pub(crate) trait RecordingNotifier: Send + Sync {
    fn notify(&self, event: RecordingEvent);
}

pub(crate) struct RecordingConfig {
    pub(crate) recorders: Vec<SocketAddr>,
    pub(crate) failure: Option<RecordingFailure>,
    pub(crate) metadata: RecordingMetadata,
    pub(crate) notifier: Option<Arc<dyn RecordingNotifier>>,
    pub(crate) metadata_only: bool,
}

impl std::fmt::Debug for RecordingConfig {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("RecordingConfig")
            .field("recorders", &self.recorders)
            .field("failure", &self.failure)
            .field("metadata", &self.metadata)
            .field("notifier", &self.notifier.is_some())
            .field("metadata_only", &self.metadata_only)
            .finish()
    }
}

impl Clone for RecordingConfig {
    fn clone(&self) -> Self {
        Self {
            recorders: self.recorders.clone(),
            failure: self.failure.clone(),
            metadata: self.metadata.clone(),
            notifier: self.notifier.clone(),
            metadata_only: self.metadata_only,
        }
    }
}

pub(crate) fn connection_id() -> String {
    let mut random = [0u8; 5];
    let _ = getrandom::fill(&mut random);
    let mut suffix = String::with_capacity(10);
    for byte in random {
        suffix.push(char::from(HEX[usize::from(byte >> 4)]));
        suffix.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    let now = time::OffsetDateTime::now_utc();
    format!(
        "ssh-conn-{:04}{:02}{:02}T{:02}{:02}{:02}-{suffix}",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    )
}

fn quoted(text: &str) -> String {
    let mut out = String::new();
    write_string(text, &mut out);
    out
}

#[allow(clippy::too_many_arguments)]
fn header_line(
    config: &RecordingConfig,
    local_user: &str,
    command: Option<&str>,
    term: &str,
    width: u32,
    height: u32,
    timestamp: u64,
    connection_id: &str,
) -> String {
    let mut line = String::with_capacity(256);
    line.push('{');
    line.push_str("\"version\":2");
    let _ = write!(line, ",\"width\":{width},\"height\":{height}");
    let _ = write!(line, ",\"timestamp\":{timestamp}");
    if let Some(command) = command.filter(|command| !command.is_empty()) {
        line.push_str(",\"command\":");
        line.push_str(&quoted(command));
    }
    line.push_str(",\"srcNode\":");
    line.push_str(&quoted(&config.metadata.src_node));
    line.push_str(",\"srcNodeID\":");
    line.push_str(&quoted(&config.metadata.src_node_id));
    if config.metadata.src_node_tags.is_empty() {
        if let Some(user_id) = config.metadata.src_node_user_id {
            let _ = write!(line, ",\"srcNodeUserID\":{user_id}");
        }
        if !config.metadata.src_node_user.is_empty() {
            line.push_str(",\"srcNodeUser\":");
            line.push_str(&quoted(&config.metadata.src_node_user));
        }
    } else {
        line.push_str(",\"srcNodeTags\":[");
        for (index, tag) in config.metadata.src_node_tags.iter().enumerate() {
            if index > 0 {
                line.push(',');
            }
            line.push_str(&quoted(tag));
        }
        line.push(']');
    }
    line.push_str(",\"env\":{\"TERM\":");
    line.push_str(&quoted(term));
    line.push('}');
    line.push_str(",\"sshUser\":");
    line.push_str(&quoted(&config.metadata.ssh_user));
    line.push_str(",\"localUser\":");
    line.push_str(&quoted(local_user));
    line.push_str(",\"connectionID\":");
    line.push_str(&quoted(connection_id));
    line.push('}');
    line.push('\n');
    line
}

fn write_chunk(stream: &mut TcpStream, data: &[u8]) -> Result<(), String> {
    if data.is_empty() {
        return Ok(());
    }
    let head = format!("{:x}\r\n", data.len());
    stream
        .write_all(head.as_bytes())
        .map_err(|error| format!("recording write: {error}"))?;
    stream
        .write_all(data)
        .map_err(|error| format!("recording write: {error}"))?;
    stream
        .write_all(b"\r\n")
        .map_err(|error| format!("recording write: {error}"))?;
    stream
        .flush()
        .map_err(|error| format!("recording flush: {error}"))
}

fn read_head(stream: &mut TcpStream, deadline: Instant) -> Result<u16, String> {
    let mut bytes = Vec::with_capacity(128);
    let mut chunk = [0u8; 256];
    loop {
        if bytes.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
        if bytes.len() > 16 * 1024 {
            return Err("recorder response head is too long".to_owned());
        }
        match stream.read(&mut chunk) {
            Ok(0) => return Err("recorder closed before its response".to_owned()),
            Ok(count) => bytes.extend_from_slice(&chunk[..count]),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err("recorder response timed out".to_owned());
                }
                thread::sleep(left.min(Duration::from_millis(10)));
            }
            Err(error) => return Err(format!("recorder read: {error}")),
        }
    }
    let head = std::str::from_utf8(&bytes)
        .map_err(|_| "recorder response head is not utf-8".to_owned())?;
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|text| text.parse::<u16>().ok())
        .ok_or_else(|| "recorder response has no status".to_owned())?;
    Ok(status)
}

fn connect_v1(recorder: SocketAddr, deadline: Instant, header: &str) -> Result<TcpStream, String> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err("recording dials timed out".to_owned());
    }
    let mut stream = TcpStream::connect_timeout(&recorder, left.min(DIAL_TIMEOUT))
        .map_err(|error| format!("connect {recorder}: {error}"))?;
    let timeout = Some(
        deadline
            .saturating_duration_since(Instant::now())
            .min(ALL_TIMEOUT),
    );
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);
    let request = format!(
        "POST /record HTTP/1.1\r\nHost: {recorder}\r\nContent-Type: application/x-asciicast\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|error| format!("recording request: {error}"))?;
    stream
        .flush()
        .map_err(|error| format!("recording request flush: {error}"))?;
    let status = read_head(&mut stream, deadline)?;
    if status != 100 {
        return Err(format!("recorder returned {status}"));
    }
    write_chunk(&mut stream, header.as_bytes())?;
    Ok(stream)
}

fn h2_error(error: &H2OpenError) -> String {
    match error {
        H2OpenError::Full => "recorder HTTP/2 stream table is full".to_owned(),
        H2OpenError::Closed | H2OpenError::Failed => {
            "recorder HTTP/2 stream open failed".to_owned()
        }
    }
}

fn open_h2(recorder: SocketAddr, deadline: Instant) -> Result<Arc<H2Client>, String> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err("recording dials timed out".to_owned());
    }
    let connection = crate::conn::connect(&Target::Ip(recorder), left.min(DIAL_TIMEOUT))
        .map_err(|error| format!("connect {recorder}: {error}"))?;
    let _ = connection.set_read_timeout(Some(crate::budgets::RELAY_POLL));
    let _ = connection.set_write_timeout(Some(Duration::from_secs(30)));
    let reader = connection
        .try_clone()
        .map_err(|error| format!("clone recorder socket: {error}"))?;
    let writer = connection
        .try_clone()
        .map_err(|error| format!("clone recorder socket: {error}"))?;
    let raw = Arc::new(connection);
    H2Client::new_windowed(reader, writer, Some(raw), None)
        .ok_or_else(|| "recorder HTTP/2 setup failed".to_owned())
}

fn supports_v2(client: &H2Client, recorder: SocketAddr, deadline: Instant) -> bool {
    let probe_deadline = deadline.min(Instant::now() + PROBE_TIMEOUT);
    let authority = recorder.to_string();
    let block = block_encode(&[
        (":method", "HEAD"),
        (":scheme", "http"),
        (":authority", authority.as_str()),
        (":path", "/v2/record"),
    ]);
    let Ok((reader, out)) = client.open_unowned_result(&block, false, probe_deadline) else {
        return false;
    };
    out.end();
    let Some((status, _)) = reader.wait_head(probe_deadline) else {
        return false;
    };
    status == 200
}

struct V2Start {
    client: Arc<H2Client>,
    reader: H2StreamReader,
    out: H2StreamOut,
}

fn connect_v2(
    client: Arc<H2Client>,
    recorder: SocketAddr,
    deadline: Instant,
    header: &str,
) -> Result<V2Start, String> {
    let authority = recorder.to_string();
    let block = block_encode(&[
        (":method", "POST"),
        (":scheme", "http"),
        (":authority", authority.as_str()),
        (":path", "/v2/record"),
        ("content-type", "application/x-asciicast"),
        ("user-agent", "ferrox"),
    ]);
    let (reader, out) = client
        .open_unowned_result(&block, false, deadline)
        .map_err(|error| h2_error(&error))?;
    let Some((status, _)) = reader.wait_head(deadline) else {
        out.reset();
        return Err("recorder response head timed out".to_owned());
    };
    if status != 200 {
        out.reset();
        return Err(format!("recorder returned {status}"));
    }
    if !out.data(header.as_bytes()) {
        out.reset();
        return Err("recording header write failed".to_owned());
    }
    Ok(V2Start {
        client,
        reader,
        out,
    })
}

struct V2State {
    last_ack: Instant,
    closing: bool,
    done: bool,
}

struct V2Monitor {
    client: Arc<H2Client>,
    core: Weak<RecordingCore>,
    state: Mutex<V2State>,
    cv: Condvar,
}

enum Transport {
    V1 {
        stream: Option<TcpStream>,
    },
    V2 {
        out: Option<H2StreamOut>,
        monitor: Arc<V2Monitor>,
    },
}

struct RecordingState {
    failed: Option<String>,
    closed: bool,
}

struct RecordingCore {
    metadata: RecordingMetadata,
    local_user: String,
    connection_id: String,
    attempts: Vec<RecordingAttempt>,
    notify_url: String,
    notifier: Option<Arc<dyn RecordingNotifier>>,
    terminate_message: Option<String>,
    metadata_only: bool,
    start: Instant,
    state: Mutex<RecordingState>,
    cv: Condvar,
    transport: Mutex<Option<Transport>>,
    failed: AtomicBool,
}

fn take_json_object(buffer: &mut Vec<u8>) -> Result<Option<String>, String> {
    let mut at = 0;
    while at < buffer.len() && buffer[at].is_ascii_whitespace() {
        at += 1;
    }
    if at == buffer.len() {
        buffer.clear();
        return Ok(None);
    }
    if buffer[at] != b'{' {
        return Err("recording: unexpected error receiving acks: invalid character".to_owned());
    }
    let mut depth = 0i32;
    let mut in_string = false;
    let mut escape = false;
    let mut end = None;
    for (index, &byte) in buffer.iter().enumerate().skip(at) {
        if in_string {
            if escape {
                escape = false;
            } else if byte == b'\\' {
                escape = true;
            } else if byte == b'"' {
                in_string = false;
            }
        } else {
            match byte {
                b'"' => in_string = true,
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(index);
                        break;
                    }
                }
                _ => {}
            }
        }
    }
    let Some(end) = end else {
        if at > 0 {
            buffer.drain(..at);
        }
        return Ok(None);
    };
    let text = std::str::from_utf8(&buffer[at..=end])
        .map_err(|_| "recording: unexpected error receiving acks: invalid utf-8".to_owned())?
        .to_owned();
    buffer.drain(..=end);
    Ok(Some(text))
}

fn handle_ack(monitor: &V2Monitor, text: &str) -> Result<(), String> {
    let value = json::parse_expanded(text, false)
        .map_err(|error| format!("recording: unexpected error receiving acks: {error}"))?;
    if let Some(error) = value
        .get("error")
        .and_then(Json::as_str)
        .filter(|error| !error.is_empty())
    {
        return Err(format!(
            "recording: received error from the recorder: {error:?}"
        ));
    }
    if let Some(ack) = value.get("ack")
        && ack.as_i64().is_none()
    {
        return Err("recording: unexpected error receiving acks: invalid ack".to_owned());
    }
    let mut state = monitor
        .state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    state.last_ack = Instant::now();
    monitor.cv.notify_all();
    Ok(())
}

fn finish_ack(monitor: &V2Monitor, error: Option<String>) {
    let (closing, done) = {
        let mut state = monitor
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let closing = state.closing;
        let done = state.done;
        state.done = true;
        monitor.cv.notify_all();
        (closing, done)
    };
    if done {
        return;
    }
    if closing {
        monitor.client.close();
        return;
    }
    let message =
        error.unwrap_or_else(|| "recording upload ended before the SSH session".to_owned());
    if let Some(core) = monitor.core.upgrade() {
        core.fail(&message);
    }
    monitor.client.close();
}

fn ack_loop(monitor: &V2Monitor, mut reader: H2StreamReader) {
    let mut pending: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => {
                let leftover = std::mem::take(&mut pending);
                let error = if leftover.iter().any(|byte| !byte.is_ascii_whitespace()) {
                    Some("recording: unexpected error receiving acks: unexpected EOF".to_owned())
                } else {
                    None
                };
                finish_ack(monitor, error);
                return;
            }
            Ok(count) => {
                pending.extend_from_slice(&chunk[..count]);
                loop {
                    match take_json_object(&mut pending) {
                        Ok(Some(text)) => {
                            if let Err(error) = handle_ack(monitor, &text) {
                                finish_ack(monitor, Some(error));
                                return;
                            }
                        }
                        Ok(None) => break,
                        Err(error) => {
                            finish_ack(monitor, Some(error));
                            return;
                        }
                    }
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                let state = monitor
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if state.done {
                    return;
                }
                drop(state);
                thread::sleep(crate::budgets::RELAY_POLL);
            }
            Err(error) => {
                finish_ack(
                    monitor,
                    Some(format!(
                        "recording: unexpected error receiving acks: {error}"
                    )),
                );
                return;
            }
        }
    }
}

fn timer_loop(monitor: &V2Monitor) {
    loop {
        let mut state = monitor
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.done || state.closing {
            return;
        }
        let deadline = state.last_ack + UPLOAD_ACK_WINDOW;
        let now = Instant::now();
        if now >= deadline {
            drop(state);
            if let Some(core) = monitor.core.upgrade() {
                core.fail("recording: did not receive ack frames from the recorder in 30s");
            }
            monitor.client.close();
            return;
        }
        let (next, _) = monitor
            .cv
            .wait_timeout(state, deadline - now)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state = next;
    }
}

impl RecordingCore {
    fn can_notify(&self, attempts: &[RecordingAttempt]) -> bool {
        !self.notify_url.is_empty() && !attempts.is_empty() && self.notifier.is_some()
    }

    fn send_event(&self, event_type: u8, attempts: Vec<RecordingAttempt>) {
        if !self.can_notify(&attempts) {
            return;
        }
        let Some(notifier) = self.notifier.as_ref() else {
            return;
        };
        notifier.notify(RecordingEvent {
            event_type,
            connection_id: self.connection_id.clone(),
            src_node: self.metadata.src_node_numeric_id,
            ssh_user: self.metadata.ssh_user.clone(),
            local_user: self.local_user.clone(),
            attempts,
            notify_url: self.notify_url.clone(),
        });
    }

    fn attempts_with_error(&self, error: &str) -> Vec<RecordingAttempt> {
        let mut attempts = self.attempts.clone();
        if let Some(last) = attempts.last_mut() {
            error.clone_into(&mut last.failure_message);
        }
        attempts
    }

    fn fail(self: &Arc<Self>, error: &str) {
        if self.failed.swap(true, Ordering::SeqCst) {
            return;
        }
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.closed {
                return;
            }
            state.failed = Some(error.to_owned());
            self.cv.notify_all();
        }
        let attempts = self.attempts_with_error(error);
        if !self.can_notify(&attempts) {
            return;
        }
        let event_type = if self.terminate_message.is_some() {
            2
        } else {
            3
        };
        let core = Arc::clone(self);
        let _ = thread::Builder::new()
            .name("ferrox-ssh-rec-notify".to_owned())
            .spawn(move || core.send_event(event_type, attempts));
    }
}

enum Connected {
    V1(TcpStream),
    V2(V2Start),
}

pub(crate) struct Recording {
    core: Arc<RecordingCore>,
}

fn notify_connect_failure(
    config: &RecordingConfig,
    local_user: &str,
    connection_id: &str,
    attempts: Vec<RecordingAttempt>,
) {
    let Some(failure) = config.failure.as_ref() else {
        return;
    };
    let Some(notifier) = config.notifier.as_ref() else {
        return;
    };
    if failure.notify_url.is_empty() || attempts.is_empty() {
        return;
    }
    let event_type = if failure.reject_message.is_empty() {
        3
    } else {
        1
    };
    notifier.notify(RecordingEvent {
        event_type,
        connection_id: connection_id.to_owned(),
        src_node: config.metadata.src_node_numeric_id,
        ssh_user: config.metadata.ssh_user.clone(),
        local_user: local_user.to_owned(),
        attempts,
        notify_url: failure.notify_url.clone(),
    });
}

impl Recording {
    #[allow(clippy::too_many_lines)]
    pub(crate) fn start(
        config: &RecordingConfig,
        local_user: &str,
        command: Option<&str>,
        term: &str,
        width: u32,
        height: u32,
        connection_id: &str,
    ) -> Result<Self, String> {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_secs());
        let header = header_line(
            config,
            local_user,
            command,
            term,
            width,
            height,
            timestamp,
            connection_id,
        );
        let start = Instant::now();
        let deadline = start + ALL_TIMEOUT;
        let mut attempts: Vec<RecordingAttempt> = Vec::new();
        let mut last = "no recorders configured".to_owned();
        let mut winner = None;
        for recorder in &config.recorders {
            let index = attempts.len();
            attempts.push(RecordingAttempt {
                recorder: *recorder,
                failure_message: String::new(),
            });
            let result = match open_h2(*recorder, deadline) {
                Ok(client) => {
                    if supports_v2(&client, *recorder, deadline) {
                        match connect_v2(Arc::clone(&client), *recorder, deadline, &header) {
                            Ok(v2) => Ok(Connected::V2(v2)),
                            Err(error) => {
                                client.close();
                                Err(error)
                            }
                        }
                    } else {
                        client.close();
                        connect_v1(*recorder, deadline, &header).map(Connected::V1)
                    }
                }
                Err(_) => connect_v1(*recorder, deadline, &header).map(Connected::V1),
            };
            match result {
                Ok(connected) => {
                    winner = Some(connected);
                    break;
                }
                Err(error) => {
                    let message =
                        format!("recording: error starting recording on `{recorder}`: {error}");
                    attempts[index].failure_message.clone_from(&message);
                    last = message;
                }
            }
        }
        let Some(winner) = winner else {
            notify_connect_failure(config, local_user, connection_id, attempts);
            return Err(last);
        };
        let failure = config.failure.as_ref();
        let core = Arc::new(RecordingCore {
            metadata: config.metadata.clone(),
            local_user: local_user.to_owned(),
            connection_id: connection_id.to_owned(),
            attempts,
            notify_url: failure.map_or_else(String::new, |failure| failure.notify_url.clone()),
            notifier: config.notifier.clone(),
            terminate_message: failure
                .map(|failure| failure.terminate_message.clone())
                .filter(|message| !message.is_empty()),
            metadata_only: config.metadata_only,
            start,
            state: Mutex::new(RecordingState {
                failed: None,
                closed: false,
            }),
            cv: Condvar::new(),
            transport: Mutex::new(None),
            failed: AtomicBool::new(false),
        });
        match winner {
            Connected::V1(stream) => {
                *core
                    .transport
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Transport::V1 {
                    stream: Some(stream),
                });
            }
            Connected::V2(v2) => {
                let monitor = Arc::new(V2Monitor {
                    client: Arc::clone(&v2.client),
                    core: Arc::downgrade(&core),
                    state: Mutex::new(V2State {
                        last_ack: Instant::now(),
                        closing: false,
                        done: false,
                    }),
                    cv: Condvar::new(),
                });
                *core
                    .transport
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Transport::V2 {
                    out: Some(v2.out),
                    monitor: Arc::clone(&monitor),
                });
                let _ = thread::Builder::new()
                    .name("ferrox-ssh-rec-ack".to_owned())
                    .spawn({
                        let monitor = Arc::clone(&monitor);
                        move || ack_loop(&monitor, v2.reader)
                    });
                let _ = thread::Builder::new()
                    .name("ferrox-ssh-rec-timer".to_owned())
                    .spawn(move || timer_loop(&monitor));
            }
        }
        Ok(Self { core })
    }

    pub(crate) fn write_output(&self, bytes: &[u8]) {
        if bytes.is_empty() || self.core.metadata_only {
            return;
        }
        {
            let state = self
                .core
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.closed || state.failed.is_some() {
                return;
            }
        }
        let elapsed = self.core.start.elapsed().as_secs_f64();
        let text = match std::str::from_utf8(bytes) {
            Ok(text) => text.to_owned(),
            Err(_) => String::from_utf8_lossy(bytes).into_owned(),
        };
        let mut line = format!("[{elapsed},\"o\",");
        write_string(&text, &mut line);
        line.push_str("]\n");
        let mut transport = self
            .core
            .transport
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let error = match transport.as_mut() {
            Some(Transport::V1 { stream }) => {
                let failed = match stream.as_mut() {
                    Some(writer) => write_chunk(writer, line.as_bytes()).err(),
                    None => None,
                };
                if let Some(error) = failed {
                    *stream = None;
                    Some(format!("recording: {error}"))
                } else {
                    None
                }
            }
            Some(Transport::V2 { out, .. }) => {
                if let Some(writer) = out.as_ref() {
                    if writer.data(line.as_bytes()) {
                        None
                    } else {
                        writer.reset();
                        Some("recording: upload failed".to_owned())
                    }
                } else {
                    None
                }
            }
            None => None,
        };
        if error.is_some()
            && let Some(Transport::V2 { out, .. }) = transport.as_mut()
        {
            out.take();
        }
        drop(transport);
        if let Some(error) = error {
            self.core.fail(&error);
        }
    }

    pub(crate) fn terminates_on_failure(&self) -> bool {
        self.core.terminate_message.is_some()
    }

    pub(crate) fn wait_termination(&self) -> Option<String> {
        let mut state = self
            .core
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if state.failed.is_some() {
                return self.core.terminate_message.clone();
            }
            if state.closed {
                return None;
            }
            state = self
                .core
                .cv
                .wait(state)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    pub(crate) fn close(&self) {
        {
            let mut state = self
                .core
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.closed {
                return;
            }
            state.closed = true;
            self.core.cv.notify_all();
        }
        let transport = self
            .core
            .transport
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        match transport {
            Some(Transport::V1 { mut stream }) => {
                if let Some(stream) = stream.as_mut() {
                    let _ = stream.write_all(b"0\r\n\r\n");
                    let _ = stream.flush();
                }
            }
            Some(Transport::V2 { out, monitor }) => {
                {
                    let mut state = monitor
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    state.closing = true;
                    monitor.cv.notify_all();
                }
                if let Some(out) = out {
                    out.end();
                }
                let _ = thread::Builder::new()
                    .name("ferrox-ssh-rec-close".to_owned())
                    .spawn(move || {
                        let mut state = monitor
                            .state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if state.done {
                            return;
                        }
                        let (next, _) = monitor
                            .cv
                            .wait_timeout(state, CLOSE_GRACE)
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        state = next;
                        if !state.done {
                            drop(state);
                            monitor.client.close();
                        }
                    });
            }
            None => {}
        }
    }
}
