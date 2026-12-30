use crate::json::Json;
use std::cell::RefCell;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Mutex, MutexGuard};

#[derive(Clone, Default)]
struct Flow {
    source: Option<SocketAddr>,
    email: String,
    level: u32,
}

thread_local! {
    static FLOW: RefCell<Flow> = RefCell::new(Flow::default());
}

/// The source and account a front's flows are logged with until the session ends.
pub(crate) struct FlowGuard(Flow);

/// The flow a thread is serving, carried to a thread that continues the same session.
#[derive(Clone, Default)]
pub(crate) struct Snapshot(Flow);

pub(crate) fn snapshot() -> Snapshot {
    FLOW.with(|flow| Snapshot(flow.borrow().clone()))
}

pub(crate) fn install_snapshot(snapshot: Snapshot) -> FlowGuard {
    let mut previous = snapshot.0;
    FLOW.with(|flow| std::mem::swap(&mut *flow.borrow_mut(), &mut previous));
    FlowGuard(previous)
}

pub(crate) fn flow(source: Option<SocketAddr>, email: &str, level: u32) -> FlowGuard {
    install_snapshot(Snapshot(Flow {
        source,
        email: email.to_owned(),
        level,
    }))
}

impl Drop for FlowGuard {
    fn drop(&mut self) {
        FLOW.with(|flow| std::mem::swap(&mut *flow.borrow_mut(), &mut self.0));
    }
}

/// The source a front's user meter hands its online lease, so the flow is named once by its real peer.
pub(crate) fn source_ip() -> Option<std::net::IpAddr> {
    FLOW.with(|flow| flow.borrow().source.map(|source| source.ip()))
}

/// The account the front named before its protocol authenticated, for the paths that meter only after the header opens.
pub(crate) fn identity() -> (String, u32) {
    FLOW.with(|flow| {
        let flow = flow.borrow();
        (flow.email.clone(), flow.level)
    })
}

/// The account a front authenticates after its flow opened: the source stays, the identity is the one the client proved.
pub(crate) fn reidentify(email: &str, level: u32) {
    FLOW.with(|flow| {
        let mut flow = flow.borrow_mut();
        email.clone_into(&mut flow.email);
        flow.level = level;
    });
}

/// One accepted line for the flow the current front is serving, at the destination its request named.
pub(crate) fn record_current(destination: &dyn std::fmt::Display) {
    FLOW.with(|flow| {
        let flow = flow.borrow();
        record(flow.source, true, destination, None, "", &flow.email);
    });
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Config {
    pub(crate) access: Option<String>,
    /// The IPv4 prefix bits kept, as xray's `maskAddress` spells them; 32 keeps the address.
    pub(crate) mask4: u8,
    /// The IPv6 prefix bits kept; 128 keeps the address, as xray's `maskAddress` spells it.
    pub(crate) mask6: i64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            access: None,
            mask4: 32,
            mask6: 128,
        }
    }
}

static CONFIG: Mutex<Option<Config>> = Mutex::new(None);

/// True once an install names an access path; the record path reads it before the two locks so a disabled log costs one atomic load.
static ACCESS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[allow(
    dead_code,
    reason = "Barrier is constructed only by the test flush barrier"
)]
enum SinkMsg {
    Line(String),
    Barrier(mpsc::Sender<bool>),
    Swap(Option<SinkWriter>, mpsc::Sender<()>),
    Shutdown,
}

/// Where a restart's swap attempt landed, decided under the install lock and acted on after releasing it.
enum RestartOutcome {
    Swap(mpsc::Receiver<()>),
    Fallback(Option<SinkWriter>),
}

struct SinkWorker {
    tx: SyncSender<SinkMsg>,
    handle: Option<std::thread::JoinHandle<()>>,
    done: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

/// Marks the writer dead on thread exit (return or panic), so producers stop feeding a disconnected channel.
struct DoneGuard(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl Drop for DoneGuard {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Joiner threads detached by bounded shutdowns, reaped opportunistically on the next shutdown so a permanently parked writer cannot accumulate unbounded threads.
static RETIRED: std::sync::OnceLock<Mutex<Vec<std::thread::JoinHandle<()>>>> =
    std::sync::OnceLock::new();

fn retired() -> std::sync::MutexGuard<'static, Vec<std::thread::JoinHandle<()>>> {
    RETIRED
        .get_or_init(|| Mutex::new(Vec::new()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl SinkWorker {
    fn shutdown(mut self) {
        // Bounded: a writer parked in a blocked write must not hold process exit or a sink swap hostage. A full channel retries briefly so the shutdown is not lost exactly when the writer is behind; a disconnected channel never retries (nobody is listening).
        let mut result = self.tx.try_send(SinkMsg::Shutdown);
        let mut tries = 0;
        while matches!(result, Err(mpsc::TrySendError::Full(_))) && tries < 40 {
            std::thread::sleep(std::time::Duration::from_millis(50));
            result = self.tx.try_send(SinkMsg::Shutdown);
            tries += 1;
        }
        if let Some(handle) = self.handle.take() {
            let mut parked = retired();
            let mut finished = Vec::new();
            let mut still = Vec::new();
            for joiner in parked.drain(..) {
                if joiner.is_finished() {
                    finished.push(joiner);
                } else {
                    still.push(joiner);
                }
            }
            *parked = still;
            drop(parked);
            for joiner in finished {
                let _ = joiner.join();
            }
            let (tx, rx) = mpsc::channel();
            let joiner = std::thread::spawn(move || {
                let _ = handle.join();
                let _ = tx.send(());
            });
            let _ = rx.recv_timeout(std::time::Duration::from_secs(2));
            if !joiner.is_finished() {
                let mut parked = retired();
                parked.push(joiner);
                // Detach the oldest beyond the cap (dropping its handle) so a permanently parked writer cannot accumulate joiner threads and open fds unboundedly across reload cycles.
                while parked.len() > 8 {
                    parked.remove(0);
                }
            }
        }
    }
}

static SINK: Mutex<Option<SinkWorker>> = Mutex::new(None);

/// The most bytes one queued access line may carry, however large a caller-sized field was.
const MAX_LINE: usize = 4096;

/// Append one line and flush it at once: the writer batch then holds at most the in-flight line (plus a retained suffix behind a failing sink, bounded in `flush_batch`), so a SIGKILL's loss is the channel queue plus this line, not a full batch.
fn push_line(writer: &mut Option<SinkWriter>, batch: &mut Vec<u8>, line: &str) {
    batch.extend_from_slice(line.as_bytes());
    let _ = flush_batch(writer, batch);
}

/// Terminate a torn line on `writer` so its file never ends mid-record.
fn terminate_line(writer: &mut Option<SinkWriter>) {
    if let Some(w) = writer.as_mut() {
        let _ = w.write_all(b"\n");
        let _ = w.flush();
    }
}

/// Write what the sink accepts, retaining the unwritten suffix for the next flush to the same writer. Returns whether the batch fully drained; a partial write leaves the file mid-line until a later flush completes it. Writes are segmented at line boundaries (≤ `MAX_LINE` each): a SIGKILL mid-flush then tears at most the one line in flight, and a pipe/stdout sink receives each segment as one atomic ≤`PIPE_BUF` write.
fn flush_batch(writer: &mut Option<SinkWriter>, batch: &mut Vec<u8>) -> bool {
    let mut written_any = false;
    if let Some(w) = writer.as_mut() {
        let mut written = 0usize;
        while written < batch.len() {
            let window_end = (written + MAX_LINE).min(batch.len());
            let mut seg_end = window_end;
            if seg_end < batch.len()
                && let Some(pos) = newline_last(&batch[written..seg_end])
            {
                seg_end = written + pos + 1;
            }
            match w.write(&batch[written..seg_end]) {
                Ok(0) | Err(_) => break,
                Ok(count) => {
                    written_any = true;
                    written += count;
                }
            }
        }
        if written > 0 {
            // Byte-exact drain: exactly the bytes the sink accepted leave the batch, so a write stopping mid-char retains the char's remaining bytes for the next flush instead of re-sending the whole char after its torn head already landed.
            batch.drain(..written);
        }
        let _ = w.flush();
    }
    // A sink that never accepts again must not grow the retained suffix without bound: drop the oldest complete lines (64 KiB retained tail) instead of the whole batch at a megabyte. This bound applies with no writer too, or a writer-less batch could grow forever behind a swap.
    if batch.len() > 64 * 1024 {
        if written_any && let Some(w) = writer.as_mut() {
            let _ = w.write_all(b"\n");
        }
        while batch.len() > 64 * 1024 {
            if let Some(pos) = newline_at(batch) {
                batch.drain(..=pos);
            } else {
                batch.clear();
                break;
            }
        }
        batch.shrink_to_fit();
        if let Some(w) = writer.as_mut() {
            let _ = w.flush();
        }
        return false;
    }
    batch.is_empty()
}

/// Abandon a retained suffix at a writer switch or stop. The torn partial line is terminated on the old writer; complete lines behind it are carried (returned) for the next writer instead of being discarded with it. With `carry_back` false (shutdown) the complete remainder is written best-effort to the old writer before returning.
fn abandon_suffix(
    writer: &mut Option<SinkWriter>,
    batch: &mut Vec<u8>,
    carry_back: bool,
) -> Vec<u8> {
    if flush_batch(writer, batch) || batch.is_empty() {
        batch.clear();
        return Vec::new();
    }
    let Some(pos) = newline_at(batch) else {
        terminate_line(writer);
        batch.clear();
        return Vec::new();
    };
    let mut head = batch[..=pos].to_vec();
    if !flush_batch(writer, &mut head) {
        terminate_line(writer);
    }
    let carry = batch[pos + 1..].to_vec();
    batch.clear();
    if carry_back {
        carry
    } else {
        if let Some(w) = writer.as_mut() {
            let _ = w.write_all(&carry);
        }
        Vec::new()
    }
}

/// Test seam: fail the next writer-thread spawn (see `a_failed_writer_spawn_fails_install`).
#[cfg(test)]
static FAIL_NEXT_SPAWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// One log sink: a real file (syncable), stdout, or any other writer (flush-only). The barrier ack promises durability only where the sink can sync.
#[allow(
    dead_code,
    reason = "test sinks ride the Other variant; production sinks are File/Stdout"
)]
enum SinkWriter {
    File(std::fs::File),
    Stdout(std::io::Stdout),
    Other(Box<dyn Write + Send>),
}

impl Write for SinkWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            SinkWriter::File(file) => file.write(buf),
            SinkWriter::Stdout(stdout) => stdout.write(buf),
            SinkWriter::Other(other) => other.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            SinkWriter::File(file) => file.flush(),
            SinkWriter::Stdout(stdout) => stdout.flush(),
            SinkWriter::Other(other) => other.flush(),
        }
    }
}

impl SinkWriter {
    fn sync(&mut self) -> io::Result<()> {
        match self {
            SinkWriter::File(file) => file.sync_data(),
            SinkWriter::Stdout(stdout) => stdout.flush(),
            SinkWriter::Other(other) => other.flush(),
        }
    }
}

fn sync_writer(writer: &mut Option<SinkWriter>) -> bool {
    match writer.as_mut() {
        Some(writer) => writer.sync().is_ok(),
        None => true,
    }
}

/// Drain everything already queued behind a Shutdown: lines land on the current writer, swaps still switch (and ack) so their carriers are not silently dropped, barriers flush+sync+ack honestly.
fn drain_queued(
    current: &mut Option<SinkWriter>,
    batch: &mut Vec<u8>,
    rx: &mpsc::Receiver<SinkMsg>,
) {
    loop {
        match rx.try_recv() {
            Ok(SinkMsg::Line(queued)) => push_line(current, batch, &queued),
            Ok(SinkMsg::Barrier(ack)) => {
                let drained = flush_batch(current, batch);
                let synced = sync_writer(current);
                let _ = ack.send(drained && synced);
            }
            Ok(SinkMsg::Swap(next, ack)) => {
                *batch = abandon_suffix(current, batch, true);
                *current = next;
                let _ = ack.send(());
            }
            Ok(SinkMsg::Shutdown) => {}
            Err(_) => break,
        }
    }
}

fn spawn_writer_sink(writer: SinkWriter) -> Option<SinkWorker> {
    // A short queue bounds what producers can park in front of a stuck sink and what a SIGKILL can take from the channel.
    let (tx, rx) = mpsc::sync_channel(8);
    #[cfg(test)]
    if FAIL_NEXT_SPAWN.swap(false, std::sync::atomic::Ordering::Relaxed) {
        return None;
    }
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let thread_done = std::sync::Arc::clone(&done);
    let handle = std::thread::Builder::new()
        .name("ferrox-accesslog".to_owned())
        .stack_size(256 * 1024)
        .spawn(move || {
            let _done = DoneGuard(thread_done);
            let mut batch: Vec<u8> = Vec::new();
            let mut current: Option<SinkWriter> = Some(writer);
            loop {
                match rx.recv() {
                    Ok(SinkMsg::Line(line)) => {
                        push_line(&mut current, &mut batch, &line);
                        loop {
                            match rx.try_recv() {
                                Ok(SinkMsg::Line(next)) => {
                                    push_line(&mut current, &mut batch, &next);
                                }
                                Ok(SinkMsg::Barrier(ack)) => {
                                    let drained = flush_batch(&mut current, &mut batch);
                                    let synced = sync_writer(&mut current);
                                    let _ = ack.send(drained && synced);
                                }
                                Ok(SinkMsg::Swap(next, ack)) => {
                                    batch = abandon_suffix(&mut current, &mut batch, true);
                                    current = next;
                                    let _ = ack.send(());
                                }
                                Ok(SinkMsg::Shutdown) => {
                                    // Lines already queued behind the shutdown (producers that cloned the sender before a swap) drain first: queued is not lost merely because shutdown arrived first.
                                    drain_queued(&mut current, &mut batch, &rx);
                                    let _carry = abandon_suffix(&mut current, &mut batch, false);
                                    sync_writer(&mut current);
                                    return;
                                }
                                Err(_) => break,
                            }
                        }
                        let _ = flush_batch(&mut current, &mut batch);
                    }
                    Ok(SinkMsg::Barrier(ack)) => {
                        let drained = flush_batch(&mut current, &mut batch);
                        let synced = sync_writer(&mut current);
                        let _ = ack.send(drained && synced);
                    }
                    Ok(SinkMsg::Swap(next, ack)) => {
                        batch = abandon_suffix(&mut current, &mut batch, true);
                        current = next;
                        let _ = ack.send(());
                    }
                    Ok(SinkMsg::Shutdown) | Err(_) => {
                        drain_queued(&mut current, &mut batch, &rx);
                        let _carry = abandon_suffix(&mut current, &mut batch, false);
                        sync_writer(&mut current);
                        return;
                    }
                }
            }
        })
        .ok()?;
    Some(SinkWorker {
        tx,
        handle: Some(handle),
        done,
    })
}

fn lock() -> MutexGuard<'static, Option<Config>> {
    CONFIG
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn sink_slot() -> MutexGuard<'static, Option<SinkWorker>> {
    SINK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Flush every queued line and stop the writer thread; the process is exiting.
pub(crate) fn shutdown() {
    let worker = {
        let _installing = INSTALL_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        sink_slot().take()
    };
    ACCESS.store(false, std::sync::atomic::Ordering::Release);
    if let Some(worker) = worker {
        worker.shutdown();
    }
}

/// Wait until every queued line has reached the sink; tests read the file back.
#[cfg(test)]
pub(crate) fn flush() {
    let (ack_tx, ack_rx) = mpsc::channel();
    let slot = sink_slot();
    if let Some(worker) = slot.as_ref()
        && worker.tx.send(SinkMsg::Barrier(ack_tx)).is_ok()
    {
        let _ = ack_rx.recv();
    }
}

fn masks() -> Option<(u8, i64)> {
    lock().as_ref().map(|config| (config.mask4, config.mask6))
}

/// Read the top-level `log` object, keeping the reference's names and the access path's meaning.
pub(crate) fn parse(root: &Json) -> Result<Config, String> {
    let Some(section) = root.get("log") else {
        return Ok(Config::default());
    };
    let Json::Obj(pairs) = section else {
        return Err("`log` is not an object".to_owned());
    };
    let mut config = Config::default();
    let mut level_none = false;
    for (key, value) in pairs {
        match key.as_str() {
            "access" => {
                let path = value
                    .as_str()
                    .ok_or_else(|| "`log.access` is not a string".to_owned())?;
                config.access = (path != "none" && !path.is_empty()).then(|| path.to_owned());
            }
            "logLevel" => {
                level_none = value
                    .as_str()
                    .is_some_and(|level| level.eq_ignore_ascii_case("none"));
            }
            "maskAddress" => {
                let mask = value
                    .as_str()
                    .ok_or_else(|| "`log.maskAddress` is not a string".to_owned())?;
                (config.mask4, config.mask6) = parse_mask(mask)?;
            }
            _ => {}
        }
    }
    if level_none {
        config.access = None;
    }
    Ok(config)
}

/// The prefixes xray's `maskAddress` names: `half`, `quarter`, `full`, `""`, or `<v4>+<v6>`.
/// Only the IPv4 half is validated; an IPv6 prefix past 128 masks to the `<nil>` xray writes.
fn parse_mask(text: &str) -> Result<(u8, i64), String> {
    let (mask4, mask6) = match text {
        "" => return Ok((32, 128)),
        "half" => (16i64, 32i64),
        "quarter" => (8, 16),
        "full" => (0, 0),
        other => {
            let mut parts = other.split('+');
            let mut mask4 = 0i64;
            let mut mask6 = 0i64;
            if let Some(part) = parts.next().filter(|part| !part.is_empty()) {
                mask4 = part
                    .strip_prefix('/')
                    .unwrap_or(part)
                    .parse()
                    .map_err(|_| "Log Mask: ipv4 mask is not a number".to_owned())?;
            }
            if let Some(part) = parts.next().filter(|part| !part.is_empty()) {
                mask6 = part
                    .strip_prefix('/')
                    .unwrap_or(part)
                    .parse()
                    .map_err(|_| "Log Mask: ipv6 mask is not a number".to_owned())?;
            }
            (mask4, mask6)
        }
    };
    if mask4 % 8 != 0 || !(0..=32).contains(&mask4) {
        return Err("Log Mask: ipv4 mask must be divisible by 8 and between 0-32".to_owned());
    }
    Ok((mask4 as u8, mask6))
}

/// Install the access sink before any inbound opens; a path that cannot be opened stops startup.
/// Serializes sink swaps so the live writer and `CONFIG` always belong to the same install; records never see an empty slot because the new worker replaces the old atomically.
static INSTALL_LOCK: Mutex<()> = Mutex::new(());

pub(crate) fn install(root: &Json) -> Result<Config, String> {
    let config = parse(root)?;
    let writer = open_access(config.access.as_deref(), true)?;
    // Spawn before touching the live slot: a thread-spawn failure must fail startup instead of silently disabling logging for the process's life.
    let worker = match writer {
        Some(w) => Some(
            spawn_writer_sink(w)
                .ok_or_else(|| "access log: writer thread failed to spawn".to_string())?,
        ),
        None => None,
    };
    // Serialize only the slot+CONFIG swap under the install lock; the bounded shutdown wait runs after release so a contending install never convoys behind a parked writer.
    let old = {
        let _installing = INSTALL_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let old = {
            let mut slot = sink_slot();
            std::mem::replace(&mut *slot, worker)
        };
        *lock() = Some(config.clone());
        ACCESS.store(
            config.access.is_some(),
            std::sync::atomic::Ordering::Release,
        );
        old
    };
    if let Some(old) = old {
        old.shutdown();
    }
    Ok(config)
}

/// Reopen the access path on `RestartLogger`, so a rotated file is picked up without a restart.
/// The new writer is opened before the old one is dropped; a path that cannot be opened leaves
/// the running sink in place and answers the call with the failure.
pub(crate) fn restart() -> Result<(), String> {
    let Some(config) = lock().clone() else {
        return Ok(());
    };
    let writer = open_access(config.access.as_deref(), false)?;
    // The sender clone and swap send run under the install lock (a concurrent install cannot replace the sink between them); only the bounded ack wait and any shutdown run outside it.
    let outcome = {
        let _installing = INSTALL_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if lock().as_ref() != Some(&config) {
            // A newer install owns the sink now; this snapshot is stale, drop the just-opened writer unused.
            return Ok(());
        }
        let tx = {
            let slot = sink_slot();
            slot.as_ref().map(|worker| worker.tx.clone())
        };
        match tx {
            Some(tx) => {
                let (ack_tx, ack_rx) = mpsc::channel();
                match tx.try_send(SinkMsg::Swap(writer, ack_tx)) {
                    Ok(()) => RestartOutcome::Swap(ack_rx),
                    Err(error) => {
                        let message = match error {
                            mpsc::TrySendError::Full(message)
                            | mpsc::TrySendError::Disconnected(message) => message,
                        };
                        let SinkMsg::Swap(next, _) = message else {
                            unreachable!("the swap send owns this message shape");
                        };
                        RestartOutcome::Fallback(next)
                    }
                }
            }
            None => RestartOutcome::Fallback(writer),
        }
    };
    match outcome {
        RestartOutcome::Swap(ack_rx) => {
            // A swap the writer never confirms within the bound is a failed restart, not a silent success: report it instead of claiming the rotation landed.
            ack_rx
                .recv_timeout(std::time::Duration::from_secs(2))
                .map_err(|_| "access log: writer swap timed out".to_string())?;
        }
        RestartOutcome::Fallback(next) => {
            let spawned = match next {
                Some(w) => Some(
                    spawn_writer_sink(w)
                        .ok_or_else(|| "access log: writer thread failed to spawn".to_string())?,
                ),
                None => None,
            };
            let old = {
                let _installing = INSTALL_LOCK
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                // One atomic replace under one guard: the take-then-refill dance left an empty-slot window where producers dropped lines.
                let mut slot = sink_slot();
                std::mem::replace(&mut *slot, spawned)
            };
            if let Some(old) = old {
                old.shutdown();
            }
        }
    }
    Ok(())
}

/// Sync the parent directory after creating a log file, so the new directory entry itself survives the power loss the file syncs are meant to bound. Best-effort on non-unix (no portable equivalent); failures are install errors like the tightening above.
fn sync_parent_dir(path: &str) -> Result<(), String> {
    #[cfg(unix)]
    {
        let parent = std::path::Path::new(path)
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .map_or_else(
                || std::path::PathBuf::from("."),
                std::path::Path::to_path_buf,
            );
        let dir = std::fs::File::open(&parent)
            .map_err(|error| format!("cannot open access log directory `{path}`: {error}"))?;
        dir.sync_all()
            .map_err(|error| format!("cannot sync access log directory `{path}`: {error}"))?;
        #[cfg(test)]
        PARENT_SYNCS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(all(test, unix))]
static PARENT_SYNCS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn open_access(access: Option<&str>, terminate_torn: bool) -> Result<Option<SinkWriter>, String> {
    match access {
        Some("-") => Ok(Some(SinkWriter::Stdout(std::io::stdout()))),
        Some(path) => {
            let mut options = OpenOptions::new();
            options.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.mode(0o600);
            }
            let existed = std::fs::metadata(path).is_ok();
            let mut file = options
                .open(path)
                .map_err(|error| format!("cannot open access log `{path}`: {error}"))?;
            // A pre-existing log keeps whatever mode it was created with; tighten to owner-only on every open (source addresses and emails are not world-readable material). A tightening that fails (e.g. a log owned by another user) fails the install instead of silently writing addresses into a group/world-readable file.
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd as _;
                use std::os::unix::fs::MetadataExt as _;
                let tightened = unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } == 0
                    && file
                        .metadata()
                        .is_ok_and(|meta| meta.mode().trailing_zeros() >= 6);
                if !tightened {
                    return Err(format!("cannot tighten access log `{path}` to owner-only"));
                }
            }
            if !existed {
                sync_parent_dir(path)?;
            }
            // A previous process killed mid-write leaves a torn final line: terminate it now so the first new record is not spliced onto the fragment. The tail check reads through a separate handle so a write-only log file still opens. Skipped on restart: the live writer may be mid-flush on the same path, and its own abandon path terminates the torn head without splitting a record.
            if terminate_torn
                && file.metadata().map_or(0, |meta| meta.len()) > 0
                && let Ok(mut reader) = OpenOptions::new().read(true).open(path)
            {
                use std::io::{Read as _, Seek as _, SeekFrom};
                let torn = reader.seek(SeekFrom::End(-1)).is_ok() && {
                    let mut last = [0u8; 1];
                    reader.read_exact(&mut last).is_ok() && last[0] != b'\n'
                };
                if torn {
                    let _ = file.write_all(b"\n");
                }
            }
            Ok(Some(SinkWriter::File(file)))
        }
        None => Ok(None),
    }
}

/// Format a destination into at most 256 bytes (whole chars only) in the caller's stack buffer, so a peer-sized authority cannot force an unbounded allocation or crowd the trailer fields out of the line.
fn capped_destination(destination: &dyn std::fmt::Display, out: &mut [u8]) -> usize {
    struct CappedWriter<'a> {
        out: &'a mut [u8],
        len: usize,
    }
    impl std::fmt::Write for CappedWriter<'_> {
        fn write_str(&mut self, text: &str) -> std::fmt::Result {
            let room = self.out.len() - self.len;
            let mut take = text.len().min(room);
            while !text.is_char_boundary(take) {
                take -= 1;
            }
            self.out[self.len..self.len + take].copy_from_slice(&text.as_bytes()[..take]);
            self.len += take;
            Ok(())
        }
    }
    let mut writer = CappedWriter { out, len: 0 };
    let _ = std::fmt::write(&mut writer, format_args!("{destination}"));
    writer.len
}

/// Cap a caller field at 256 bytes on a char boundary (no allocation), so no single field can crowd the trailer out of the bounded line.
fn cap_field(text: &str) -> &str {
    if text.len() <= 256 {
        return text;
    }
    let mut end = 256;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// One reference access line: `from <source> <accepted|rejected> <destination> [detour] reason email: <email>`.
pub(crate) fn record(
    source: Option<SocketAddr>,
    accepted: bool,
    destination: &dyn std::fmt::Display,
    detour: Option<&str>,
    reason: &str,
    email: &str,
) {
    if !ACCESS.load(std::sync::atomic::Ordering::Acquire) {
        return;
    }
    let Some((mask4, mask6)) = masks() else {
        return;
    };
    if sink_slot().is_none() {
        return;
    }
    let mut capped_buf = [0u8; 256];
    let capped_len = capped_destination(destination, &mut capped_buf);
    let capped = std::str::from_utf8(&capped_buf[..capped_len]).unwrap_or("");
    let masked_destination = if mask4 < 32 || mask6 != 128 {
        capped
            .parse::<SocketAddr>()
            .ok()
            .map(|addr| address(addr, mask4, mask6))
    } else {
        None
    };
    let mut line = String::with_capacity(64 + 45);
    line.push_str("from ");
    push_source(&mut line, source, mask4, mask6);
    line.push(' ');
    line.push_str(if accepted { "accepted " } else { "rejected " });
    if let Some(destination) = masked_destination {
        line.push_str(&destination);
    } else {
        push_escaped(&mut line, capped);
    }
    if let Some(detour) = detour.filter(|detour| !detour.is_empty()) {
        line.push_str(" [");
        push_escaped(&mut line, cap_field(detour));
        line.push(']');
    }
    if !reason.is_empty() {
        line.push(' ');
        push_escaped(&mut line, cap_field(reason));
    }
    if !email.is_empty() {
        line.push_str(" email: ");
        push_escaped(&mut line, cap_field(email));
    }
    // One queued line is bounded however large a caller-sized field was: the channel's 8 lines plus the writer batch stay within a fixed multiple of this cap.
    if line.len() > MAX_LINE - 1 {
        let mut end = MAX_LINE - 1;
        while !line.is_char_boundary(end) {
            end -= 1;
        }
        line.truncate(end);
    }
    line.push('\n');
    // Clone the sender under a short lock and send outside it: a slow sink stalls this flow's send, never every producer queued on the slot mutex. A dead writer clears the slot so later records short-circuit instead of formatting into a disconnected channel.
    let (tx, done) = {
        let slot = sink_slot();
        let Some(worker) = slot.as_ref() else {
            return;
        };
        (worker.tx.clone(), std::sync::Arc::clone(&worker.done))
    };
    if done.load(std::sync::atomic::Ordering::Relaxed) {
        clear_dead_sink(&done);
        return;
    }
    // Bounded wait, then drop: a wedged sink (full pipe, hung filesystem) must degrade to log loss, never park every flow thread behind the 8-deep channel forever. `send_timeout` is unstable in std, so poll `try_send` on a short deadline.
    match send_line_bounded(&tx, SinkMsg::Line(line)) {
        Ok(()) => {}
        Err(message) => {
            // The cloned worker died between the slot clone and the send — possibly because `install` swapped in a fresh sink meanwhile. Re-resolve the slot once and retry there instead of dropping the line into the old worker's grave.
            let SinkMsg::Line(line) = message else {
                clear_dead_sink(&done);
                return;
            };
            let retry = {
                let slot = sink_slot();
                slot.as_ref().and_then(|worker| {
                    (!std::sync::Arc::ptr_eq(&worker.done, &done)
                        && !worker.done.load(std::sync::atomic::Ordering::Relaxed))
                    .then(|| (worker.tx.clone(), std::sync::Arc::clone(&worker.done)))
                })
            };
            match retry {
                Some((tx2, done2)) => {
                    if send_line_bounded(&tx2, SinkMsg::Line(line)).is_err() {
                        clear_dead_sink(&done2);
                    }
                }
                None => clear_dead_sink(&done),
            }
        }
    }
}

/// Send one line waiting at most ~100 ms for channel room: `Ok` covers both sent and timed-out-dropped (the caller cannot distinguish and must not care), `Err` carries the message back only when the channel disconnected.
fn send_line_bounded(tx: &mpsc::SyncSender<SinkMsg>, mut message: SinkMsg) -> Result<(), SinkMsg> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(100);
    loop {
        match tx.try_send(message) {
            Ok(()) => return Ok(()),
            Err(mpsc::TrySendError::Full(returned)) => {
                message = returned;
                if std::time::Instant::now() >= deadline {
                    return Ok(());
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(mpsc::TrySendError::Disconnected(returned)) => return Err(returned),
        }
    }
}
/// Drop the slot's worker when it is the dead one `done` names; a newer sink installed meanwhile is left alone.
fn clear_dead_sink(done: &std::sync::Arc<std::sync::atomic::AtomicBool>) {
    if !done.load(std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let mut slot = sink_slot();
    if slot
        .as_ref()
        .is_some_and(|worker| std::sync::Arc::ptr_eq(&worker.done, done))
    {
        *slot = None;
    }
}

const ONES: u64 = 0x0101_0101_0101_0101;
const HIGHS: u64 = 0x8080_8080_8080_8080;

/// Whether any lane of `word` is at or below `limit`; borrows only start in such a lane, so the answer is exact.
fn at_or_below(word: u64, limit: u8) -> u64 {
    let edge = ONES * (u64::from(limit) + 1);
    word.wrapping_sub(edge) & !word & HIGHS
}

/// A high bit in every lane equal to `byte`.
fn same_byte(word: u64, byte: u8) -> u64 {
    let flipped = word ^ (ONES * u64::from(byte));
    flipped.wrapping_sub(ONES) & !flipped & HIGHS
}

/// Whether an eight-byte window carries a byte `push_escaped` rewrites or a byte it must decode.
fn needs_escape(word: u64) -> bool {
    at_or_below(word, b' ')
        | same_byte(word, 0x7f)
        | same_byte(word, b'\\')
        | same_byte(word, b'[')
        | same_byte(word, b']')
        | (word & HIGHS)
        != 0
}

/// The offset of the first newline, eight bytes a word so a batched flush segments on a word
/// rather than a byte. The word mask names a hit; the byte is confirmed inside that word.
fn newline_at(bytes: &[u8]) -> Option<usize> {
    let mut at = 0;
    while at + 8 <= bytes.len() {
        let word = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        if same_byte(word, b'\n') != 0 {
            return bytes[at..at + 8]
                .iter()
                .position(|byte| *byte == b'\n')
                .map(|offset| at + offset);
        }
        at += 8;
    }
    bytes[at..]
        .iter()
        .position(|byte| *byte == b'\n')
        .map(|offset| at + offset)
}

/// The offset of the last newline. A trailing partial word is walked byte-wise so a newline near
/// the end costs no more than the byte scan it replaces; the aligned body is eight bytes a word.
fn newline_last(bytes: &[u8]) -> Option<usize> {
    let mut at = bytes.len();
    while !at.is_multiple_of(8) {
        at -= 1;
        if bytes[at] == b'\n' {
            return Some(at);
        }
    }
    while at >= 8 {
        at -= 8;
        let word = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        if same_byte(word, b'\n') != 0 {
            return bytes[at..at + 8]
                .iter()
                .rposition(|byte| *byte == b'\n')
                .map(|offset| at + offset);
        }
    }
    None
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn escape_mask(bytes: *const u8) -> u32 {
    use core::arch::x86_64::{
        _mm256_and_si256, _mm256_andnot_si256, _mm256_cmpeq_epi8, _mm256_cmpgt_epi8,
        _mm256_loadu_si256, _mm256_movemask_epi8, _mm256_or_si256, _mm256_set1_epi8,
    };
    let data = unsafe { _mm256_loadu_si256(bytes.cast()) };
    let printable = _mm256_and_si256(
        _mm256_cmpgt_epi8(data, _mm256_set1_epi8(0x20)),
        _mm256_cmpgt_epi8(_mm256_set1_epi8(0x7f), data),
    );
    let brackets = _mm256_or_si256(
        _mm256_or_si256(
            _mm256_cmpeq_epi8(data, _mm256_set1_epi8(b'\\'.cast_signed())),
            _mm256_cmpeq_epi8(data, _mm256_set1_epi8(b'['.cast_signed())),
        ),
        _mm256_cmpeq_epi8(data, _mm256_set1_epi8(b']'.cast_signed())),
    );
    let bad = _mm256_or_si256(
        _mm256_andnot_si256(printable, _mm256_set1_epi8(-1)),
        brackets,
    );
    _mm256_movemask_epi8(bad) as u32
}

#[cfg(target_arch = "aarch64")]
fn escape_mask_neon(bytes: *const u8) -> u32 {
    use core::arch::aarch64::{
        vaddv_u8, vandq_u8, vceqq_u8, vcgeq_u8, vcleq_u8, vdupq_n_u8, vget_high_u8, vget_low_u8,
        vld1q_u8, vorrq_u8,
    };
    const BITS: [u8; 16] = [1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128];
    // SAFETY: the caller holds sixteen readable octets at `bytes`, and NEON is mandatory on aarch64.
    unsafe {
        let data = vld1q_u8(bytes);
        let bad_range = vorrq_u8(
            vcleq_u8(data, vdupq_n_u8(b' ')),
            vcgeq_u8(data, vdupq_n_u8(0x7f)),
        );
        let brackets = vorrq_u8(
            vorrq_u8(
                vceqq_u8(data, vdupq_n_u8(b'\\')),
                vceqq_u8(data, vdupq_n_u8(b'[')),
            ),
            vceqq_u8(data, vdupq_n_u8(b']')),
        );
        let weighted = vandq_u8(vorrq_u8(bad_range, brackets), vld1q_u8(BITS.as_ptr()));
        u32::from(vaddv_u8(vget_low_u8(weighted)))
            | (u32::from(vaddv_u8(vget_high_u8(weighted))) << 8)
    }
}

/// A field holds one token: a path, tag or account that carries a control byte, whitespace or a
/// bracket is escaped, not written through, so nothing a peer names can start a second field or record.
fn push_escaped(out: &mut String, value: &str) {
    let bytes = value.as_bytes();
    let mut start = 0;
    let mut at = 0;
    #[cfg(target_arch = "aarch64")]
    if bytes.len() >= 16 {
        while at + 16 <= bytes.len() {
            // SAFETY: the load stays inside the sixteen bytes still ahead.
            let mask = unsafe { escape_mask_neon(bytes.as_ptr().add(at)) };
            if mask == 0 {
                at += 16;
                continue;
            }
            at += mask.trailing_zeros() as usize;
            break;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if bytes.len() >= 32 && std::is_x86_feature_detected!("avx2") {
        while at + 32 <= bytes.len() {
            // SAFETY: the feature is present and the load stays inside the thirty-two bytes still ahead.
            let mask = unsafe { escape_mask(bytes.as_ptr().add(at)) };
            if mask == 0 {
                at += 32;
                continue;
            }
            at += mask.trailing_zeros() as usize;
            break;
        }
    }
    while at + 8 <= bytes.len() {
        if at + 16 <= bytes.len() {
            let lo = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
            let hi = u64::from_le_bytes(bytes[at + 8..at + 16].try_into().unwrap());
            if !needs_escape(lo) && !needs_escape(hi) {
                at += 16;
                continue;
            }
        }
        let word = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        if needs_escape(word) {
            let offset = (0..8)
                .find(|&offset| {
                    let byte = bytes[at + offset];
                    byte & 0x80 != 0 || ascii_escaped(byte)
                })
                .unwrap_or(8);
            if offset < 8 {
                let pos = at + offset;
                let byte = bytes[pos];
                out.push_str(&value[start..pos]);
                if byte & 0x80 != 0 {
                    push_escaped_codepoints(out, &value[pos..]);
                    return;
                }
                push_escape(out, byte);
                start = pos + 1;
                at = pos + 1;
                continue;
            }
        }
        at += 8;
    }
    while at < bytes.len() {
        let byte = bytes[at];
        if byte & 0x80 != 0 {
            out.push_str(&value[start..at]);
            push_escaped_codepoints(out, &value[at..]);
            return;
        }
        if ascii_escaped(byte) {
            out.push_str(&value[start..at]);
            push_escape(out, byte);
            start = at + 1;
        }
        at += 1;
    }
    out.push_str(&value[start..]);
}

/// The ASCII bytes `push_escaped` writes differently: controls, space, and the three punctuation
/// marks that delimit a field.
fn ascii_escaped(byte: u8) -> bool {
    byte <= b' ' || byte == 0x7f || matches!(byte, b'\\' | b'[' | b']')
}

fn push_escape(out: &mut String, byte: u8) {
    match byte {
        b'\\' => out.push_str("\\\\"),
        b'[' => out.push_str("\\["),
        b']' => out.push_str("\\]"),
        b' ' => out.push_str("\\u{20}"),
        control => out.extend((control as char).escape_default()),
    }
}

fn push_braced_escape(out: &mut String, ch: char) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut digits = [0u8; 6];
    let mut length = 0usize;
    let mut value = ch as u32;
    loop {
        digits[length] = HEX[(value & 0x0f) as usize];
        length += 1;
        value >>= 4;
        if value == 0 {
            break;
        }
    }
    out.push_str("\\u{");
    while length > 0 {
        length -= 1;
        out.push(char::from(digits[length]));
    }
    out.push('}');
}

/// The code-point half a byte outside ASCII hands the rest of the field to.
fn push_escaped_codepoints(out: &mut String, value: &str) {
    let mut start = 0;
    for (at, ch) in value.char_indices() {
        let escaped = match ch {
            '\\' => Some("\\\\"),
            '[' => Some("\\["),
            ']' => Some("\\]"),
            _ => None,
        };
        if let Some(escaped) = escaped {
            out.push_str(&value[start..at]);
            out.push_str(escaped);
            start = at + 1;
        } else if ch.is_control() {
            out.push_str(&value[start..at]);
            out.extend(ch.escape_default());
            start = at + ch.len_utf8();
        } else if ch.is_whitespace() {
            out.push_str(&value[start..at]);
            push_braced_escape(out, ch);
            start = at + ch.len_utf8();
        }
    }
    out.push_str(&value[start..]);
}

fn address(address: SocketAddr, mask4: u8, mask6: i64) -> String {
    let mut out = String::with_capacity(45);
    push_address(&mut out, address, mask4, mask6);
    out
}

fn push_source(out: &mut String, source: Option<SocketAddr>, mask4: u8, mask6: i64) {
    match source {
        Some(source) => push_address(out, source, mask4, mask6),
        None => out.push_str("unknown"),
    }
}

fn push_address(out: &mut String, address: SocketAddr, mask4: u8, mask6: i64) {
    match address {
        SocketAddr::V4(address) => {
            let mut buf = [0u8; 21];
            let len = write_v4(&mut buf, *address.ip(), mask4, address.port());
            // SAFETY: `write_v4` writes only decimal digits, dots, colons, asterisks and ASCII text.
            out.push_str(unsafe { std::str::from_utf8_unchecked(&buf[..len]) });
        }
        SocketAddr::V6(address) => {
            let mut buf = [0u8; 56];
            let len = write_v6(&mut buf, *address.ip(), mask6, address.port());
            // SAFETY: `write_v6` writes only hexadecimal digits, dots, colons, brackets, slashes, digits and ASCII text.
            out.push_str(unsafe { std::str::from_utf8_unchecked(&buf[..len]) });
        }
    }
}

fn write_v4(dst: &mut [u8], ip: Ipv4Addr, mask4: u8, port: u16) -> usize {
    let mut at = if mask4 >= 32 {
        write_v4_full(dst, ip)
    } else {
        write_v4_masked(dst, ip, mask4)
    };
    dst[at] = b':';
    at += 1;
    at + write_u16(&mut dst[at..], port)
}

fn write_v4_full(dst: &mut [u8], ip: Ipv4Addr) -> usize {
    let mut at = 0usize;
    for (index, &octet) in ip.octets().iter().enumerate() {
        if index > 0 {
            dst[at] = b'.';
            at += 1;
        }
        at += write_octet(&mut dst[at..], octet);
    }
    at
}

fn write_v4_masked(dst: &mut [u8], ip: Ipv4Addr, mask: u8) -> usize {
    if mask == 0 {
        let text = b"[Masked IPv4]";
        dst[..text.len()].copy_from_slice(text);
        return text.len();
    }
    let keep = usize::from(mask / 8);
    let mut at = 0usize;
    for (index, &octet) in ip.octets().iter().enumerate() {
        if index > 0 {
            dst[at] = b'.';
            at += 1;
        }
        if index < keep {
            at += write_octet(&mut dst[at..], octet);
        } else {
            dst[at] = b'*';
            at += 1;
        }
    }
    at
}

fn write_u16(dst: &mut [u8], value: u16) -> usize {
    let mut digits = [0u8; 5];
    let mut at = digits.len();
    let mut value = value;
    loop {
        at -= 1;
        digits[at] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    let len = digits.len() - at;
    dst[..len].copy_from_slice(&digits[at..]);
    len
}

fn write_v6(dst: &mut [u8], ip: Ipv6Addr, mask: i64, port: u16) -> usize {
    let mut at = 0usize;
    dst[at] = b'[';
    at += 1;
    at += write_masked_v6(&mut dst[at..], ip, mask);
    dst[at] = b']';
    at += 1;
    dst[at] = b':';
    at += 1;
    at + write_u16(&mut dst[at..], port)
}

fn write_masked_v6(dst: &mut [u8], ip: Ipv6Addr, mask: i64) -> usize {
    if mask == 128 {
        return write_v6_full(dst, ip);
    }
    if mask == 0 {
        let text = b"Masked IPv6";
        dst[..text.len()].copy_from_slice(text);
        return text.len();
    }
    if !(1..128).contains(&mask) {
        let text = b"<nil>/";
        dst[..text.len()].copy_from_slice(text);
        return text.len() + write_i64(&mut dst[text.len()..], mask);
    }
    let bits = u128::from(ip) & (u128::MAX << (128 - mask as u32));
    let mut at = write_v6_full(dst, Ipv6Addr::from(bits));
    dst[at] = b'/';
    at += 1;
    at + write_u64(&mut dst[at..], mask as u64)
}

fn write_v6_full(dst: &mut [u8], ip: Ipv6Addr) -> usize {
    if let Some(ipv4) = ip.to_ipv4_mapped() {
        let text = b"::ffff:";
        dst[..text.len()].copy_from_slice(text);
        let mut at = text.len();
        for (index, &octet) in ipv4.octets().iter().enumerate() {
            if index > 0 {
                dst[at] = b'.';
                at += 1;
            }
            at += write_octet(&mut dst[at..], octet);
        }
        return at;
    }
    let segments = ip.segments();
    let mut longest_start = 0usize;
    let mut longest_len = 0usize;
    let mut current_start = 0usize;
    let mut current_len = 0usize;
    for (index, &segment) in segments.iter().enumerate() {
        if segment == 0 {
            if current_len == 0 {
                current_start = index;
            }
            current_len += 1;
            if current_len > longest_len {
                longest_start = current_start;
                longest_len = current_len;
            }
        } else {
            current_len = 0;
        }
    }
    if longest_len > 1 {
        let mut at = write_v6_groups(dst, &segments[..longest_start]);
        dst[at] = b':';
        dst[at + 1] = b':';
        at += 2;
        at += write_v6_groups(&mut dst[at..], &segments[longest_start + longest_len..]);
        at
    } else {
        write_v6_groups(dst, &segments)
    }
}

fn write_v6_groups(dst: &mut [u8], groups: &[u16]) -> usize {
    let mut at = 0usize;
    for (index, &group) in groups.iter().enumerate() {
        if index > 0 {
            dst[at] = b':';
            at += 1;
        }
        at += write_hex_group(&mut dst[at..], group);
    }
    at
}

fn write_hex_group(dst: &mut [u8], group: u16) -> usize {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    if group < 0x10 {
        dst[0] = HEX[usize::from(group)];
        1
    } else if group < 0x100 {
        dst[0] = HEX[usize::from(group >> 4)];
        dst[1] = HEX[usize::from(group & 0xf)];
        2
    } else if group < 0x1000 {
        dst[0] = HEX[usize::from(group >> 8)];
        dst[1] = HEX[usize::from((group >> 4) & 0xf)];
        dst[2] = HEX[usize::from(group & 0xf)];
        3
    } else {
        dst[0] = HEX[usize::from(group >> 12)];
        dst[1] = HEX[usize::from((group >> 8) & 0xf)];
        dst[2] = HEX[usize::from((group >> 4) & 0xf)];
        dst[3] = HEX[usize::from(group & 0xf)];
        4
    }
}

fn write_u64(dst: &mut [u8], mut value: u64) -> usize {
    let mut digits = [0u8; 20];
    let mut at = digits.len();
    loop {
        at -= 1;
        digits[at] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    let len = digits.len() - at;
    dst[..len].copy_from_slice(&digits[at..]);
    len
}

fn write_i64(dst: &mut [u8], value: i64) -> usize {
    if value < 0 {
        dst[0] = b'-';
        1 + write_u64(&mut dst[1..], value.unsigned_abs())
    } else {
        write_u64(dst, value as u64)
    }
}

#[cfg(test)]
fn mask_v4(ip: Ipv4Addr, mask: u8) -> String {
    if mask >= 32 {
        return ip.to_string();
    }
    let mut out = String::with_capacity(15);
    push_masked_v4(&mut out, ip, mask);
    out
}

#[cfg(test)]
fn push_masked_v4(out: &mut String, ip: Ipv4Addr, mask: u8) {
    if mask == 0 {
        out.push_str("[Masked IPv4]");
        return;
    }
    let keep = usize::from(mask / 8);
    for (at, &octet) in ip.octets().iter().enumerate() {
        if at > 0 {
            out.push('.');
        }
        if at < keep {
            push_octet(out, octet);
        } else {
            out.push('*');
        }
    }
}

#[cfg(test)]
fn push_octet(out: &mut String, octet: u8) {
    if octet >= 100 {
        let rest = octet % 100;
        out.push(char::from(b'0' + octet / 100));
        out.push(char::from(b'0' + rest / 10));
        out.push(char::from(b'0' + rest % 10));
    } else if octet >= 10 {
        out.push(char::from(b'0' + octet / 10));
        out.push(char::from(b'0' + octet % 10));
    } else {
        out.push(char::from(b'0' + octet));
    }
}

/// Writes one octet's decimal digits without the formatting machinery a per-octet `to_string` pays.
fn write_octet(dst: &mut [u8], octet: u8) -> usize {
    if octet >= 100 {
        let rest = octet % 100;
        dst[0] = b'0' + octet / 100;
        dst[1] = b'0' + rest / 10;
        dst[2] = b'0' + rest % 10;
        3
    } else if octet >= 10 {
        dst[0] = b'0' + octet / 10;
        dst[1] = b'0' + octet % 10;
        2
    } else {
        dst[0] = b'0' + octet;
        1
    }
}

#[cfg(test)]
fn mask_v6(ip: Ipv6Addr, mask: i64) -> String {
    let mut out = String::with_capacity(45);
    push_masked_v6_old(&mut out, ip, mask);
    out
}

#[cfg(test)]
fn push_masked_v6_old(out: &mut String, ip: Ipv6Addr, mask: i64) {
    if mask == 128 {
        let _ = std::fmt::write(out, format_args!("{ip}"));
        return;
    }
    if mask == 0 {
        out.push_str("Masked IPv6");
        return;
    }
    if !(1..128).contains(&mask) {
        let _ = std::fmt::write(out, format_args!("<nil>/{mask}"));
        return;
    }
    let bits = u128::from(ip) & (u128::MAX << (128 - mask as u32));
    let _ = std::fmt::write(out, format_args!("{}/{}", Ipv6Addr::from(bits), mask));
}

#[cfg(test)]
mod address_cost {
    use super::{address, push_address};
    use std::net::{Ipv6Addr, SocketAddr};

    fn old_address(source: SocketAddr, mask4: u8, mask6: i64) -> String {
        match source {
            SocketAddr::V4(source) => {
                format!("{}:{}", super::mask_v4(*source.ip(), mask4), source.port())
            }
            SocketAddr::V6(source) => {
                format!(
                    "[{}]:{}",
                    super::mask_v6(*source.ip(), mask6),
                    source.port()
                )
            }
        }
    }

    #[inline(never)]
    fn address_old(source: SocketAddr, mask4: u8, mask6: i64, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total += old_address(std::hint::black_box(source), mask4, mask6).len();
        }
        total
    }

    #[inline(never)]
    fn address_new(source: SocketAddr, mask4: u8, mask6: i64, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut out = String::with_capacity(45);
            push_address(&mut out, std::hint::black_box(source), mask4, mask6);
            total += out.len();
        }
        total
    }

    #[inline(never)]
    fn address_masked_old(rounds: usize) -> usize {
        let source: SocketAddr = "192.0.2.10:1234".parse().expect("address");
        let mut total = 0usize;
        for _ in 0..rounds {
            total += old_address(std::hint::black_box(source), 24, 128).len();
        }
        total
    }

    #[inline(never)]
    fn address_masked_new(rounds: usize) -> usize {
        let source: SocketAddr = "192.0.2.10:1234".parse().expect("address");
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut out = String::with_capacity(45);
            push_address(&mut out, std::hint::black_box(source), 24, 128);
            total += out.len();
        }
        total
    }

    #[inline(never)]
    fn address_v6_masked_old(rounds: usize) -> usize {
        let source: SocketAddr = "[2001:db8::1]:443".parse().expect("address");
        let mut total = 0usize;
        for _ in 0..rounds {
            total += old_address(std::hint::black_box(source), 32, 64).len();
        }
        total
    }

    #[inline(never)]
    fn address_v6_masked_new(rounds: usize) -> usize {
        let source: SocketAddr = "[2001:db8::1]:443".parse().expect("address");
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut out = String::with_capacity(45);
            push_address(&mut out, std::hint::black_box(source), 32, 64);
            total += out.len();
        }
        total
    }

    #[inline(never)]
    fn address_v6_full_old(rounds: usize) -> usize {
        let source: SocketAddr = "[2001:db8::1]:443".parse().expect("address");
        let mut total = 0usize;
        for _ in 0..rounds {
            total += old_address(std::hint::black_box(source), 32, 128).len();
        }
        total
    }

    #[inline(never)]
    fn address_v6_full_new(rounds: usize) -> usize {
        let source: SocketAddr = "[2001:db8::1]:443".parse().expect("address");
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut out = String::with_capacity(45);
            push_address(&mut out, std::hint::black_box(source), 32, 128);
            total += out.len();
        }
        total
    }

    #[inline(never)]
    fn snapshot_old(rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let config = std::hint::black_box(super::lock().clone().expect("a config"));
            total += usize::from(config.mask4);
        }
        total
    }

    #[inline(never)]
    fn snapshot_new(rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let (mask4, _) = std::hint::black_box(super::masks().expect("a config"));
            total += usize::from(mask4);
        }
        total
    }

    fn record_old(
        source: Option<std::net::SocketAddr>,
        accepted: bool,
        destination: &dyn std::fmt::Display,
        detour: Option<&str>,
        reason: &str,
        email: &str,
    ) {
        let Some((mask4, mask6)) = super::masks() else {
            return;
        };
        if super::sink_slot().is_none() {
            let _ = std::hint::black_box((
                mask4,
                mask6,
                source,
                accepted,
                destination,
                detour,
                reason,
                email,
            ));
        }
    }

    type Record =
        fn(Option<std::net::SocketAddr>, bool, &dyn std::fmt::Display, Option<&str>, &str, &str);

    /// The two mutexes a disabled record took when a config existed without an access path, 4096 times.
    #[test]
    fn the_disabled_record_old_path_costs_the_two_locks() {
        let _guard = crate::stats::test_lock();
        *super::lock() = Some(super::Config::default());
        let rec: Record = record_old;
        for _ in 0..4096 {
            rec(None, true, &"example.com:443", None, "", "");
        }
    }

    /// The shipped disabled record: one atomic load and nothing else, 4096 times.
    #[test]
    fn the_disabled_record_costs_one_atomic_load() {
        let _guard = crate::stats::test_lock();
        *super::lock() = Some(super::Config::default());
        super::ACCESS.store(false, std::sync::atomic::Ordering::Release);
        let rec: Record = super::record;
        for _ in 0..4096 {
            rec(None, true, &"example.com:443", None, "", "");
        }
        assert!(!super::ACCESS.load(std::sync::atomic::Ordering::Acquire));
        assert!(
            super::masks().is_some(),
            "the old path would have reached its second lock"
        );
    }

    #[test]
    fn the_access_line_costs_no_config_clone() {
        let _guard = crate::stats::test_lock();
        let path = "x".repeat(64);
        *super::lock() = Some(super::Config {
            access: Some(path),
            mask4: 24,
            mask6: 128,
        });
        assert_eq!(snapshot_old(4096), snapshot_new(4096));
        *super::lock() = None;
    }

    #[test]
    fn an_address_is_written_without_the_format() {
        let v4: SocketAddr = "192.0.2.10:1234".parse().expect("address");
        let v6: SocketAddr = "[2001:db8::1]:443".parse().expect("address");
        for (source, mask4, mask6) in [
            (v4, 32, 128),
            (v4, 24, 128),
            (v4, 0, 128),
            (v6, 32, 128),
            (v6, 32, 32),
            (v6, 32, 0),
        ] {
            assert_eq!(
                address(source, mask4, mask6),
                old_address(source, mask4, mask6)
            );
        }
        assert_eq!(
            address_old(v4, 32, 128, 4096),
            address_new(v4, 32, 128, 4096)
        );
        for (source, mask4, mask6) in [(v4, 24, 128), (v4, 16, 128), (v4, 8, 128), (v4, 0, 128)] {
            assert_eq!(
                address(source, mask4, mask6),
                old_address(source, mask4, mask6)
            );
            assert_eq!(
                address_old(source, mask4, mask6, 4096),
                address_new(source, mask4, mask6, 4096)
            );
        }
        assert_eq!(address_masked_old(4096), address_masked_new(4096));
        assert_eq!(address_v6_masked_old(4096), address_v6_masked_new(4096));
        assert_eq!(address_v6_full_old(4096), address_v6_full_new(4096));
    }

    #[test]
    fn every_ipv4_octet_and_port_boundary_matches_the_format() {
        let ports = [0u16, 1, 9, 10, 99, 100, 999, 1000, 9999, 10000, 65535];
        for octet in 0u8..=255 {
            let ip = [
                octet,
                octet.wrapping_mul(37).wrapping_add(11),
                octet.wrapping_mul(91).wrapping_add(200),
                255 - octet,
            ];
            for mask4 in [0u8, 4, 7, 8, 15, 16, 23, 24, 31, 32] {
                for port in ports {
                    let source = SocketAddr::from((ip, port));
                    assert_eq!(
                        address(source, mask4, 128),
                        old_address(source, mask4, 128),
                        "{source} /{mask4}"
                    );
                }
            }
        }
    }

    #[test]
    fn every_ipv6_shape_matches_the_format() {
        let seeds = [
            "::",
            "::1",
            "::ffff:192.0.2.1",
            "::ffff:0:0",
            "::ffff:255.255.255.255",
            "2001:db8::1",
            "2001:db8:0:0:1:0:0:0",
            "2001:0:0:1:0:0:1:1",
            "0:0:1:0:0:1:0:0",
            "1::",
            "0:1:2:3:4:5:6:7",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "1:0:0:0:0:0:0:0",
            "0:0:0:0:0:0:0:1",
            "fe80::200:5eff:fe00:5301",
            "2001:db8:85a3::8a2e:370:7334",
            "::ffff:c000:0201",
        ];
        let masks = [
            i64::MIN,
            -1,
            0,
            1,
            7,
            8,
            15,
            16,
            31,
            32,
            47,
            48,
            63,
            64,
            65,
            96,
            112,
            127,
            128,
            129,
            200,
            i64::MAX,
        ];
        let ports = [0u16, 1, 9, 10, 99, 100, 999, 1000, 9999, 10000, 65535];
        for text in seeds {
            let ip: Ipv6Addr = text.parse().expect("ipv6");
            for mask6 in masks {
                for port in ports {
                    let source = SocketAddr::new(std::net::IpAddr::V6(ip), port);
                    assert_eq!(
                        address(source, 32, mask6),
                        old_address(source, 32, mask6),
                        "{source} /{mask6}"
                    );
                }
            }
        }
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for round in 0..1024usize {
            let mut segments = [0u16; 8];
            if round % 17 == 0 {
                segments = [0, 0, 0, 0, 0, 0xffff, (next() >> 16) as u16, next() as u16];
            } else {
                for (index, segment) in segments.iter_mut().enumerate() {
                    *segment = if (next() >> (index % 64)) < 4 {
                        0
                    } else {
                        next() as u16
                    };
                }
            }
            let ip = Ipv6Addr::new(
                segments[0],
                segments[1],
                segments[2],
                segments[3],
                segments[4],
                segments[5],
                segments[6],
                segments[7],
            );
            let port = ports[round % ports.len()];
            let source = SocketAddr::new(std::net::IpAddr::V6(ip), port);
            for mask6 in [
                0i64, 1, 7, 8, 16, 32, 47, 48, 64, 96, 112, 127, 128, 129, 200,
            ] {
                assert_eq!(
                    address(source, 32, mask6),
                    old_address(source, 32, mask6),
                    "{source} /{mask6}"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn escaped(value: &str) -> String {
        let mut out = String::new();
        push_escaped(&mut out, value);
        out
    }

    fn reference(value: &str) -> String {
        let mut out = String::new();
        reference_into(&mut out, value);
        out
    }

    fn reference_into(out: &mut String, value: &str) {
        let mut start = 0;
        for (at, ch) in value.char_indices() {
            let escaped = match ch {
                '\\' => Some("\\\\"),
                '[' => Some("\\["),
                ']' => Some("\\]"),
                _ => None,
            };
            if let Some(escaped) = escaped {
                out.push_str(&value[start..at]);
                out.push_str(escaped);
                start = at + 1;
            } else if ch.is_control() {
                out.push_str(&value[start..at]);
                out.extend(ch.escape_default());
                start = at + ch.len_utf8();
            } else if ch.is_whitespace() {
                out.push_str(&value[start..at]);
                let _ = std::fmt::Write::write_fmt(out, format_args!("\\u{{{:x}}}", ch as u32));
                start = at + ch.len_utf8();
            }
        }
        out.push_str(&value[start..]);
    }

    #[test]
    fn the_ascii_scan_escapes_exactly_as_the_codepoint_path() {
        let mut corpus = String::new();
        for byte in 0u8..=0x7f {
            corpus.push(byte as char);
        }
        corpus.push_str("caf\u{e9} \u{a0}\u{2000}\u{2028}\u{3000}\u{1f600}");
        for value in [
            "",
            "example.com:443",
            "a b\tc\nd\\e[f]g",
            corpus.as_str(),
            "\u{7f}\u{1b}[31m",
            "\u{85}\u{9f}",
        ] {
            assert_eq!(escaped(value), reference(value), "{value:?}");
        }
        for first in 0u8..=0x7f {
            for second in [0u8, b'a', b' ', b'\\', b'[', b']', 0x7f, 0x1b, b'\n'] {
                let mut value = String::new();
                value.push(first as char);
                value.push(second as char);
                assert_eq!(escaped(&value), reference(&value), "{value:?}");
            }
        }
        for lead in 0..16 {
            for ch in ['\u{e9}', '\u{a0}', '\u{1f600}', '\u{7f}', '\\', ' ', '['] {
                for tail in ["", "z", "[x]", " b", "\\", "\u{e9}", "\u{1f600}x"] {
                    let value = format!("{}{ch}{tail}", "a".repeat(lead));
                    assert_eq!(escaped(&value), reference(&value), "{value:?}");
                }
            }
        }
    }

    #[test]
    fn a_sixteen_byte_window_escapes_like_the_byte_walk() {
        fn oracle(value: &str) -> String {
            let bytes = value.as_bytes();
            let mut out = String::new();
            let mut at = 0;
            while at < bytes.len() {
                let byte = bytes[at];
                if byte & 0x80 != 0 {
                    for ch in value[at..].chars() {
                        match ch {
                            '\\' => out.push_str("\\\\"),
                            '[' => out.push_str("\\["),
                            ']' => out.push_str("\\]"),
                            _ if ch.is_control() => out.extend(ch.escape_default()),
                            _ if ch.is_whitespace() => {
                                let _ = std::fmt::Write::write_fmt(
                                    &mut out,
                                    format_args!("\\u{{{:x}}}", ch as u32),
                                );
                            }
                            _ => out.push(ch),
                        }
                    }
                    return out;
                }
                match byte {
                    b'\\' => out.push_str("\\\\"),
                    b'[' => out.push_str("\\["),
                    b']' => out.push_str("\\]"),
                    b' ' => out.push_str("\\u{20}"),
                    0x7f => out.push_str("\\u{7f}"),
                    0x00..=0x1f => out.extend((byte as char).escape_default()),
                    _ => out.push(byte as char),
                }
                at += 1;
            }
            out
        }
        fn check(input: &str, expected: &str) {
            assert_eq!(oracle(input), expected, "oracle {input:?}");
            assert_eq!(escaped(input), expected, "escaped {input:?}");
        }

        let clean = "abcdefghijklmnopqrstuvwxyz0123456789ABCD";
        assert_eq!(clean.len(), 40);
        check(clean, clean);

        let mut second = clean.as_bytes().to_vec();
        second[9] = b'\\';
        let input = String::from_utf8(second).expect("ascii");
        check(&input, &format!("{}\\\\{}", &clean[..9], &clean[10..]));

        let mut first = clean.as_bytes().to_vec();
        first[0] = b' ';
        check(
            &String::from_utf8(first).expect("ascii"),
            &format!("\\u{{20}}{}", &clean[1..]),
        );

        let mut brackets = clean.as_bytes().to_vec();
        brackets[15] = b'[';
        brackets[16] = b']';
        brackets[17] = 0x7f;
        check(
            &String::from_utf8(brackets).expect("ascii"),
            &format!("{}\\[\\]\\u{{7f}}{}", &clean[..15], &clean[18..]),
        );

        let input = format!("{}\u{80}", "a".repeat(15));
        check(&input, &format!("{}\\u{{80}}", "a".repeat(15)));

        for len in [15, 16, 17, 31, 32, 33, 63, 64, 65] {
            let input = "a".repeat(len);
            check(&input, &input);
        }

        for at in [0, 1, 15, 16, 17, 31, 32, 33, 63] {
            let mut bytes = vec![b'a'; 64];
            bytes[at] = b'\\';
            let input = String::from_utf8(bytes).expect("ascii");
            check(
                &input,
                &format!("{}\\\\{}", "a".repeat(at), "a".repeat(63 - at)),
            );
        }

        let input = format!("{}\u{80}", "a".repeat(32));
        check(&input, &format!("{}\\u{{80}}", "a".repeat(32)));
    }

    /// The merged byte-position walk, kept as the number the word scan has to beat.
    fn position_scan(out: &mut String, value: &str) {
        if !value.is_ascii() {
            reference_into(out, value);
            return;
        }
        let bytes = value.as_bytes();
        let mut start = 0;
        while let Some(at) = bytes[start..].iter().position(|&byte| ascii_escaped(byte)) {
            let at = start + at;
            out.push_str(&value[start..at]);
            push_escape(out, bytes[at]);
            start = at + 1;
        }
        out.push_str(&value[start..]);
    }

    fn bulk_field() -> String {
        "example.com:443/some/really/long/path?q=value&x=1#fragment".repeat(64)
    }

    #[test]
    fn the_ascii_scan_over_a_bulk_field() {
        let field = bulk_field();
        let mut out = String::with_capacity(field.len());
        let mut acc = 0usize;
        for _ in 0..64 {
            out.clear();
            position_scan(&mut out, &field);
            acc += out.len();
        }
        std::hint::black_box(acc);
    }

    #[test]
    fn the_swar_scan_over_a_bulk_field() {
        let field = bulk_field();
        let mut out = String::with_capacity(field.len());
        let mut acc = 0usize;
        for _ in 0..64 {
            out.clear();
            push_escaped(&mut out, &field);
            acc += out.len();
        }
        std::hint::black_box(acc);
    }

    #[test]
    fn the_codepoint_walk_over_a_bulk_field() {
        let field = bulk_field();
        let mut out = String::with_capacity(field.len());
        let mut acc = 0usize;
        for _ in 0..64 {
            out.clear();
            reference_into(&mut out, &field);
            acc += out.len();
        }
        std::hint::black_box(acc);
    }

    #[test]
    fn a_clean_field_is_escaped_without_a_second_buffer() {
        let mut out = String::with_capacity(64);
        let ((), counts) =
            ferrox_core::alloc_count::measure(|| push_escaped(&mut out, "example.com:443"));
        assert_eq!(counts.allocs, 0, "a clean field allocated: {counts:?}");
        assert_eq!(out, "example.com:443");
    }

    #[test]
    fn the_reference_access_and_mask_are_read() {
        let root = crate::json::parse(r#"{"log":{"access":"/tmp/access.log","maskAddress":"/8"}}"#)
            .expect("parses");
        assert_eq!(
            parse(&root).expect("log parses"),
            Config {
                access: Some("/tmp/access.log".to_owned()),
                mask4: 8,
                mask6: 0,
            }
        );
    }

    #[test]
    fn an_access_path_of_none_disables_the_log() {
        let root = crate::json::parse(r#"{"log":{"access":"none"}}"#).expect("parses");
        assert_eq!(parse(&root).expect("log parses").access, None);
    }

    #[test]
    fn the_mask_names_map_to_the_same_prefixes_as_xray() {
        for (text, mask4, mask6) in [
            ("half", 16u8, 32i64),
            ("quarter", 8, 16),
            ("full", 0, 0),
            ("", 32, 128),
            ("/8", 8, 0),
            ("/8+64", 8, 64),
        ] {
            let root = crate::json::parse(&format!(r#"{{"log":{{"maskAddress":"{text}"}}}}"#))
                .expect("parses");
            let config = parse(&root).expect("log parses");
            assert_eq!((config.mask4, config.mask6), (mask4, mask6), "{text}");
        }
        let root = crate::json::parse(r#"{"log":{"maskAddress":"/9"}}"#).expect("parses");
        assert!(
            parse(&root).is_err(),
            "a mask not divisible by 8 is refused"
        );
    }

    #[test]
    fn log_level_none_disables_access_whatever_the_field_order() {
        for document in [
            r#"{"log":{"access":"/tmp/a.log","logLevel":"none"}}"#,
            r#"{"log":{"logLevel":"none","access":"/tmp/a.log"}}"#,
        ] {
            let root = crate::json::parse(document).expect("parses");
            assert_eq!(parse(&root).expect("log parses").access, None, "{document}");
        }
    }

    #[test]
    fn an_ipv6_mask_past_128_is_the_nil_prefix_xray_writes() {
        let root = crate::json::parse(r#"{"log":{"maskAddress":"8+200"}}"#).expect("parses");
        let config = parse(&root).expect("xray validates only the ipv4 prefix");
        assert_eq!((config.mask4, config.mask6), (8, 200));
        assert_eq!(
            mask_v6("2001:db8::1".parse().expect("address"), 200),
            "<nil>/200"
        );
    }

    #[test]
    fn full_masking_removes_every_source_and_destination_bit() {
        let _guard = crate::stats::test_lock();
        let path = std::env::temp_dir().join(format!(
            "ferrox-access-mask-{}-{}.log",
            std::process::id(),
            line!()
        ));
        let mut quoted = String::new();
        crate::json::write(&Json::Str(path.to_string_lossy().into_owned()), &mut quoted);
        let root = crate::json::parse(&format!(
            r#"{{"log":{{"access":{quoted},"maskAddress":"full"}}}}"#
        ))
        .expect("parses");
        install(&root).expect("access log installs");
        record(
            Some("192.0.2.10:1234".parse().expect("source")),
            true,
            &"198.51.100.7:443",
            None,
            "",
            "",
        );
        flush();
        let text = std::fs::read_to_string(&path).expect("reads the line");
        assert_eq!(
            text, "from [Masked IPv4]:1234 accepted [Masked IPv4]:443\n",
            "full masking removes every source and destination bit"
        );
        let _ = std::fs::remove_file(&path);
        install(&crate::json::parse("{}").expect("parses")).expect("clears the sink");
    }

    #[test]
    fn a_flood_of_records_lands_in_order_after_a_flush() {
        let _guard = crate::stats::test_lock();
        let path = std::env::temp_dir().join(format!(
            "ferrox-access-flood-{}-{}.log",
            std::process::id(),
            line!()
        ));
        let mut quoted = String::new();
        crate::json::write(&Json::Str(path.to_string_lossy().into_owned()), &mut quoted);
        let root =
            crate::json::parse(&format!(r#"{{"log":{{"access":{quoted}}}}}"#)).expect("parses");
        install(&root).expect("access log installs");
        let source: SocketAddr = "192.0.2.10:1234".parse().expect("source");
        // Chunked with flushes: `record` drops a line only after a 100ms bounded wait on a full queue (by design, a wedged sink degrades to loss), so an unpaced 5000-record burst races the writer thread's scheduling. The chunk must not exceed the writer queue depth (8, see `spawn_writer_sink`): past that the producer is already in bounded-wait territory inside the chunk and a saturated runner can expire one wait and drop a line mid-chunk, which is scheduling, not ordering. Flushing between queue-depth-sized chunks keeps the assertion about ordering/completeness.
        for index in 0..5000 {
            record(
                Some(source),
                true,
                &format!("198.51.100.7:{}", 40_000 + index),
                None,
                "",
                "",
            );
            if index % 8 == 7 {
                flush();
            }
        }
        flush();
        let text = std::fs::read_to_string(&path).expect("reads the flood");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 5000);
        assert!(lines[0].contains("198.51.100.7:40000"), "{}", lines[0]);
        assert!(
            lines[4999].contains("198.51.100.7:44999"),
            "{}",
            lines[4999]
        );
        let _ = std::fs::remove_file(&path);
        install(&crate::json::parse("{}").expect("parses")).expect("clears the sink");
    }

    #[test]
    fn half_masking_keeps_the_first_two_octets_of_the_destination_too() {
        let _guard = crate::stats::test_lock();
        let path = std::env::temp_dir().join(format!(
            "ferrox-access-half-{}-{}.log",
            std::process::id(),
            line!()
        ));
        let mut quoted = String::new();
        crate::json::write(&Json::Str(path.to_string_lossy().into_owned()), &mut quoted);
        let root = crate::json::parse(&format!(
            r#"{{"log":{{"access":{quoted},"maskAddress":"half"}}}}"#
        ))
        .expect("parses");
        install(&root).expect("access log installs");
        record(
            Some("192.0.2.10:1234".parse().expect("source")),
            true,
            &"198.51.100.7:443",
            None,
            "",
            "",
        );
        flush();
        let text = std::fs::read_to_string(&path).expect("reads the line");
        assert_eq!(text, "from 192.0.*.*:1234 accepted 198.51.*.*:443\n");
        let _ = std::fs::remove_file(&path);
        install(&crate::json::parse("{}").expect("parses")).expect("clears the sink");
    }

    #[test]
    fn a_log_section_that_is_not_an_object_is_refused() {
        let root = crate::json::parse(r#"{"log":1}"#).expect("parses");
        assert!(parse(&root).expect_err("log is an object").contains("log"));
    }

    #[test]
    fn a_recorded_line_names_the_source_verdict_destination_detour_reason_and_email() {
        let _guard = crate::stats::test_lock();
        let path = std::env::temp_dir().join(format!(
            "ferrox-access-{}-{}.log",
            std::process::id(),
            line!()
        ));
        let mut quoted = String::new();
        crate::json::write(&Json::Str(path.to_string_lossy().into_owned()), &mut quoted);
        let root =
            crate::json::parse(&format!(r#"{{"log":{{"access":{quoted}}}}}"#)).expect("parses");
        install(&root).expect("access log installs");
        let source: SocketAddr = "192.0.2.10:1234".parse().expect("address");
        record(
            Some(source),
            true,
            &"example.com:443",
            Some("proxy"),
            "accept",
            "a@b.c",
        );
        flush();
        let text = std::fs::read_to_string(&path).expect("reads the line");
        assert_eq!(
            text,
            "from 192.0.2.10:1234 accepted example.com:443 [proxy] accept email: a@b.c\n"
        );
        let _ = std::fs::remove_file(&path);
        install(&crate::json::parse("{}").expect("parses")).expect("clears the sink");
    }

    #[test]
    fn a_flow_snapshot_carries_the_identity_to_another_thread() {
        let _guard = crate::stats::test_lock();
        let path = std::env::temp_dir().join(format!(
            "ferrox-access-snapshot-{}-{}.log",
            std::process::id(),
            line!()
        ));
        let mut quoted = String::new();
        crate::json::write(&Json::Str(path.to_string_lossy().into_owned()), &mut quoted);
        let root =
            crate::json::parse(&format!(r#"{{"log":{{"access":{quoted}}}}}"#)).expect("parses");
        install(&root).expect("access log installs");
        let source: SocketAddr = "192.0.2.10:1234".parse().expect("address");
        let _flow = flow(Some(source), "a@b.c", 1);
        let snapshot = snapshot();
        std::thread::spawn(move || {
            let _flow = install_snapshot(snapshot);
            record_current(&"example.com:443");
        })
        .join()
        .expect("the detached flow records");
        flush();
        let text = std::fs::read_to_string(&path).expect("reads the line");
        assert_eq!(
            text,
            "from 192.0.2.10:1234 accepted example.com:443 email: a@b.c\n"
        );
        let _ = std::fs::remove_file(&path);
        install(&crate::json::parse("{}").expect("parses")).expect("clears the sink");
    }

    #[test]
    fn a_destination_from_the_wire_cannot_forge_a_second_line() {
        let _guard = crate::stats::test_lock();
        let path = std::env::temp_dir().join(format!(
            "ferrox-access-wire-{}-{}.log",
            std::process::id(),
            line!()
        ));
        let mut quoted = String::new();
        crate::json::write(&Json::Str(path.to_string_lossy().into_owned()), &mut quoted);
        let root =
            crate::json::parse(&format!(r#"{{"log":{{"access":{quoted}}}}}"#)).expect("parses");
        install(&root).expect("access log installs");
        let source: SocketAddr = "192.0.2.10:1234".parse().expect("address");
        record(
            Some(source),
            false,
            &"bad\nline:443",
            Some("tag\nx"),
            "why\ny",
            "a@b.c\nz",
        );
        flush();
        let text = std::fs::read_to_string(&path).expect("reads the line");
        assert_eq!(text.lines().count(), 1, "one request writes one line");
        for field in ["bad\\nline:443", "[tag\\nx]", "why\\ny", "email: a@b.c\\nz"] {
            assert!(text.contains(field), "{field:?} is escaped: {text:?}");
        }
        let _ = std::fs::remove_file(&path);
        install(&crate::json::parse("{}").expect("parses")).expect("clears the sink");
    }

    #[test]
    fn a_name_from_the_wire_cannot_forge_a_log_field() {
        let _guard = crate::stats::test_lock();
        let path = std::env::temp_dir().join(format!(
            "ferrox-access-forge-{}-{}.log",
            std::process::id(),
            line!()
        ));
        let mut quoted = String::new();
        crate::json::write(&Json::Str(path.to_string_lossy().into_owned()), &mut quoted);
        let root =
            crate::json::parse(&format!(r#"{{"log":{{"access":{quoted}}}}}"#)).expect("parses");
        install(&root).expect("access log installs");
        let source: SocketAddr = "192.0.2.10:1234".parse().expect("address");
        record(
            Some(source),
            true,
            &"evil.example] [detour] reason email: victim@example.com:443",
            None,
            "",
            "a@b.c",
        );
        record(
            Some(source),
            true,
            &"example.com:443",
            None,
            "",
            "evil] [proxy] accept email: victim@example.com",
        );
        flush();
        let text = std::fs::read_to_string(&path).expect("reads the lines");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "one record writes one line: {text:?}");
        for line in lines {
            assert_eq!(
                line.matches(" email: ").count(),
                1,
                "one record has one email field: {line:?}"
            );
        }
        assert!(!text.contains("] [detour]"), "{text:?}");
        assert!(!text.contains("] [proxy]"), "{text:?}");
        let _ = std::fs::remove_file(&path);
        install(&crate::json::parse("{}").expect("parses")).expect("clears the sink");
    }

    #[test]
    fn a_flow_records_the_fronts_source_and_email() {
        let _guard = crate::stats::test_lock();
        let path = std::env::temp_dir().join(format!(
            "ferrox-access-flow-{}-{}.log",
            std::process::id(),
            line!()
        ));
        let mut quoted = String::new();
        crate::json::write(&Json::Str(path.to_string_lossy().into_owned()), &mut quoted);
        let root =
            crate::json::parse(&format!(r#"{{"log":{{"access":{quoted}}}}}"#)).expect("parses");
        install(&root).expect("access log installs");
        let source: SocketAddr = "192.0.2.10:1234".parse().expect("address");
        let flow = flow(Some(source), "a@b.c", 0);
        record_current(&"example.com:443");
        drop(flow);
        flush();
        let text = std::fs::read_to_string(&path).expect("reads the line");
        assert_eq!(
            text,
            "from 192.0.2.10:1234 accepted example.com:443 email: a@b.c
"
        );
        let _ = std::fs::remove_file(&path);
        install(&crate::json::parse("{}").expect("parses")).expect("clears the sink");
    }

    #[test]
    fn a_flow_meter_holds_the_online_lease() {
        let _guard = crate::stats::test_lock();
        crate::stats::clear();
        crate::policy::clear();
        install(&crate::json::parse("{}").expect("parses")).expect("clears the sink");
        let root = crate::json::parse(
            r#"{"stats":{},"policy":{"levels":{"1":{"statsUserOnline":true}}}}"#,
        )
        .expect("parses");
        crate::policy::install(&root).expect("policy installs");
        crate::stats::install(&root).expect("stats installs");
        let source: SocketAddr = "192.0.2.10:1234".parse().expect("address");
        let flow = flow(Some(source), "a@b.c", 1);
        let meter = crate::stats::user("a@b.c", 1);
        record_current(&"example.com:443");
        assert_eq!(crate::stats::snapshot().online.get("a@b.c"), Some(&1));
        assert_eq!(
            crate::stats::online_count("user>>>a@b.c>>>online"),
            Some(1),
            "one flow holds one online lease"
        );
        drop(flow);
        assert_eq!(
            crate::stats::snapshot().online.get("a@b.c"),
            Some(&1),
            "the meter owns the lease, not the log guard"
        );
        drop(meter);
        assert_eq!(crate::stats::snapshot().online.get("a@b.c"), None);
        crate::stats::clear();
        crate::policy::clear();
    }

    #[test]
    fn a_spawned_flow_keeps_the_online_lease_after_its_parent_returns() {
        let _guard = crate::stats::test_lock();
        crate::stats::clear();
        crate::policy::clear();
        install(&crate::json::parse("{}").expect("parses")).expect("clears the sink");
        let root = crate::json::parse(
            r#"{"stats":{},"policy":{"levels":{"1":{"statsUserOnline":true}}}}"#,
        )
        .expect("parses");
        crate::policy::install(&root).expect("policy installs");
        crate::stats::install(&root).expect("stats installs");
        let source: SocketAddr = "192.0.2.10:1234".parse().expect("address");
        let (carried, meter) = {
            let flow = flow(Some(source), "a@b.c", 1);
            let meter = crate::stats::user("a@b.c", 1);
            record_current(&"example.com:443");
            let carried = snapshot();
            drop(flow);
            (carried, meter)
        };
        assert_eq!(crate::stats::snapshot().online.get("a@b.c"), Some(&1));
        std::thread::spawn(move || {
            let _flow = install_snapshot(carried);
            let _meter = meter;
            assert_eq!(crate::stats::snapshot().online.get("a@b.c"), Some(&1));
            record_current(&"example.net:443");
        })
        .join()
        .expect("the spawned flow records");
        assert_eq!(crate::stats::snapshot().online.get("a@b.c"), None);
        crate::stats::clear();
        crate::policy::clear();
    }

    #[test]
    fn a_masked_address_keeps_the_named_prefix_and_the_port() {
        let peer: SocketAddr = "192.0.2.10:443".parse().expect("address");
        assert_eq!(address(peer, 8, 128), "192.*.*.*:443");
        assert_eq!(address(peer, 16, 128), "192.0.*.*:443");
        assert_eq!(address(peer, 0, 128), "[Masked IPv4]:443");
        assert_eq!(address(peer, 32, 128), "192.0.2.10:443");
    }

    /// The mask the per-octet `to_string` and `join` form built, kept as the comparator that prices
    /// the one-string form.
    fn mask_v4_by_join(ip: Ipv4Addr, mask: u8) -> String {
        let keep = usize::from(mask / 8);
        ip.octets()
            .iter()
            .enumerate()
            .map(|(at, octet)| {
                if at < keep {
                    octet.to_string()
                } else {
                    "*".to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join(".")
    }

    /// The masked form is written into one string; the per-octet `to_string` and the `join` it
    /// replaced allocated once per octet plus the list and the join. The counting allocator's
    /// `allocs` is the witness.
    #[test]
    fn a_masked_address_costs_one_allocation_not_one_per_octet() {
        let ip = Ipv4Addr::new(203, 0, 113, 7);
        let (text, after) = ferrox_core::alloc_count::measure(|| mask_v4(ip, 16));
        let (joined, before) = ferrox_core::alloc_count::measure(|| mask_v4_by_join(ip, 16));
        assert_eq!(text, "203.0.*.*");
        assert_eq!(text, joined, "the one-string form is the joined form");
        assert!(
            before.allocs >= 6,
            "four octet strings, the list and the join: {before:?}"
        );
        assert_eq!(after.allocs, 1, "one string: {after:?}");
    }

    #[cfg(unix)]
    #[test]
    fn a_restart_reopens_the_rotated_access_path() {
        let _guard = crate::stats::test_lock();
        let dir = std::env::temp_dir().join(format!(
            "ferrox-access-restart-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).expect("creates the log directory");
        let path = dir.join("access.log");
        let rotated = dir.join("access.log.1");
        let mut quoted = String::new();
        crate::json::write(&Json::Str(path.to_string_lossy().into_owned()), &mut quoted);
        let root =
            crate::json::parse(&format!(r#"{{"log":{{"access":{quoted}}}}}"#)).expect("parses");
        install(&root).expect("access log installs");
        let source: SocketAddr = "192.0.2.10:1234".parse().expect("address");
        record(Some(source), true, &"first.example:443", None, "", "");
        std::fs::rename(&path, &rotated).expect("rotates the access log");
        restart().expect("reopens the path");
        record(Some(source), true, &"second.example:443", None, "", "");
        flush();
        let opened = std::fs::read_to_string(&path).expect("reads the new file");
        let previous = std::fs::read_to_string(&rotated).expect("reads the rotated file");
        assert_eq!(opened, "from 192.0.2.10:1234 accepted second.example:443\n");
        assert_eq!(
            previous,
            "from 192.0.2.10:1234 accepted first.example:443\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
        install(&crate::json::parse("{}").expect("parses")).expect("clears the sink");
    }

    #[cfg(unix)]
    #[test]
    fn a_created_access_log_is_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!(
            "ferrox-access-mode-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).expect("creates the log directory");
        let path = dir.join("access.log");
        let _writer = open_access(Some(path.to_str().expect("utf-8 path")), true)
            .expect("opens")
            .expect("a file writer");
        let mode = std::fs::metadata(&path)
            .expect("the created log")
            .permissions()
            .mode()
            & 0o777;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(mode, 0o600, "the access log carries flow metadata");
    }
    /// A writer that accepts three bytes once and then fails.
    struct PartWriter {
        taken: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
        failed: bool,
    }

    impl std::io::Write for PartWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.failed {
                return Err(std::io::Error::other("full"));
            }
            self.failed = true;
            let n = buf.len().min(3);
            self.taken
                .lock()
                .expect("taken")
                .extend_from_slice(&buf[..n]);
            Ok(n)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A sink that fails midway loses nothing it has not written: the suffix stays for the next flush.
    #[test]
    fn a_partially_written_batch_keeps_its_unwritten_suffix() {
        let taken = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut writer: Option<SinkWriter> = Some(SinkWriter::Other(Box::new(PartWriter {
            taken: std::sync::Arc::clone(&taken),
            failed: false,
        })));
        let mut batch = b"abcdef\n".to_vec();
        flush_batch(&mut writer, &mut batch);
        assert_eq!(
            batch,
            b"def\n".to_vec(),
            "the unwritten suffix survives the failure"
        );
        let received = taken.lock().expect("taken").clone();
        assert_eq!(received, b"abc");
        let mut healthy: Option<SinkWriter> = Some(SinkWriter::Other(Box::new(std::io::sink())));
        flush_batch(&mut healthy, &mut batch);
        assert!(batch.is_empty(), "a healthy sink takes the suffix");
    }

    /// Records every write size the sink takes.
    struct RecordingWriter {
        sizes: std::sync::Arc<std::sync::Mutex<Vec<usize>>>,
    }

    impl std::io::Write for RecordingWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.sizes.lock().expect("sizes").push(buf.len());
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A flood flushes mid-batch at the cap: after enough lines the sink has taken a capped write before any end-of-drain flush, bounding what a SIGKILL can take with the batch.
    #[test]
    fn a_flood_flushes_mid_batch_at_the_cap() {
        let sizes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut writer: Option<SinkWriter> = Some(SinkWriter::Other(Box::new(RecordingWriter {
            sizes: std::sync::Arc::clone(&sizes),
        })));
        let line = format!("{}\n", "x".repeat(511));
        let mut batch: Vec<u8> = Vec::new();
        for _ in 0..20 {
            push_line(&mut writer, &mut batch, &line);
        }
        let written: usize = sizes.lock().expect("sizes").iter().sum();
        assert!(
            written >= 8192,
            "the sink took a capped batch before the drain ended: {written}"
        );
        assert!(
            sizes
                .lock()
                .expect("sizes")
                .iter()
                .all(|size| *size <= 8192 + 512),
            "no write exceeds the cap by more than one line"
        );
        flush_batch(&mut writer, &mut batch);
        assert!(batch.is_empty(), "the final flush empties the batch");
        let total: usize = sizes.lock().expect("sizes").iter().sum();
        assert_eq!(total, 20 * 512);
    }

    /// Accepts three bytes, fails twice, then accepts whole writes: the torn-line double.
    struct TornWriter {
        received: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl std::io::Write for TornWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let call = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            match call {
                0 => {
                    let n = buf.len().min(3);
                    self.received
                        .lock()
                        .expect("received")
                        .extend_from_slice(&buf[..n]);
                    Ok(n)
                }
                1 | 2 => Err(std::io::Error::other("stuck")),
                _ => {
                    self.received
                        .lock()
                        .expect("received")
                        .extend_from_slice(buf);
                    Ok(buf.len())
                }
            }
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A swap over a torn line terminates the old file's line and drops the suffix instead of splicing it into the new file.
    #[test]
    fn a_swap_over_a_torn_line_terminates_it_and_drops_the_suffix() {
        let received = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let worker = spawn_writer_sink(SinkWriter::Other(Box::new(TornWriter {
            received: std::sync::Arc::clone(&received),
            calls: std::sync::atomic::AtomicUsize::new(0),
        })))
        .expect("writer spawns");
        worker
            .tx
            .send(SinkMsg::Line("abcdef\n".to_owned()))
            .expect("queues");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while received.lock().expect("received").len() < 3 {
            assert!(
                std::time::Instant::now() < deadline,
                "the first partial write lands"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let (ack_tx, ack_rx) = mpsc::channel();
        let next = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let next_writer: Option<SinkWriter> = Some(SinkWriter::Other(Box::new(SharedVec(
            std::sync::Arc::clone(&next),
        ))));
        worker
            .tx
            .send(SinkMsg::Swap(next_writer, ack_tx))
            .expect("swaps");
        ack_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the swap completes");
        assert_eq!(
            received.lock().expect("received").clone(),
            b"abcdef\n",
            "the torn line completes on the old writer instead of being dropped"
        );
        worker.shutdown();
    }

    /// A retained suffix behind a torn line carries its complete lines to the next writer; only the torn head is terminated on the old one.
    #[test]
    fn abandon_suffix_carries_complete_lines_behind_the_torn_head() {
        struct StubbornWriter {
            received: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
            calls: std::sync::atomic::AtomicUsize,
            failures: usize,
        }
        impl std::io::Write for StubbornWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < self.failures {
                    return Err(std::io::Error::other("stuck"));
                }
                self.received
                    .lock()
                    .expect("received")
                    .extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let received = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut writer: Option<SinkWriter> = Some(SinkWriter::Other(Box::new(StubbornWriter {
            received: std::sync::Arc::clone(&received),
            calls: std::sync::atomic::AtomicUsize::new(0),
            failures: 2,
        })));
        received.lock().expect("received").extend_from_slice(b"abc");
        let mut batch = b"def\nline2\nline3\n".to_vec();
        let carry = abandon_suffix(&mut writer, &mut batch, true);
        assert_eq!(carry, b"line2\nline3\n".to_vec());
        assert_eq!(
            received.lock().expect("received").clone(),
            b"abc\n",
            "the torn head is terminated on the old writer"
        );
    }

    /// Segmented flushing never slices the batch by char boundaries: a multi-byte char straddling the segment window (and 1-byte partial writes splitting chars) flush intact instead of panicking the writer thread.
    #[test]
    fn flush_batch_handles_multibyte_boundaries_and_tiny_writes() {
        struct Dribble(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Dribble {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                let n = buf.len().min(1);
                self.0.lock().expect("bytes").extend_from_slice(&buf[..n]);
                Ok(n)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let received = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut writer: Option<SinkWriter> = Some(SinkWriter::Other(Box::new(Dribble(
            std::sync::Arc::clone(&received),
        ))));
        let mut batch = vec![b'a'; 4095];
        batch.extend_from_slice("é".as_bytes());
        batch.push(b'\n');
        batch.extend_from_slice(&vec![b'b'; 5000]);
        batch.push(b'\n');
        let whole = batch.clone();
        assert!(flush_batch(&mut writer, &mut batch), "drains fully");
        assert_eq!(received.lock().expect("bytes").clone(), whole);
    }

    /// A partial write that stops inside a multi-byte char and then errors must not panic the writer thread: the suffix from the last char boundary is retained for the next flush.
    #[test]
    fn flush_batch_partial_write_then_error_mid_char_retains_the_suffix() {
        struct CollectWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for CollectWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().expect("bytes").extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        struct Halting(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Halting {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                let mut held = self.0.lock().expect("bytes");
                if held.len() >= 4096 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "sink stops mid-batch",
                    ));
                }
                let n = buf.len().min(4096 - held.len());
                held.extend_from_slice(&buf[..n]);
                Ok(n)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let received = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut writer: Option<SinkWriter> = Some(SinkWriter::Other(Box::new(Halting(
            std::sync::Arc::clone(&received),
        ))));
        let mut batch = vec![b'a'; 4095];
        batch.extend_from_slice("é".as_bytes());
        batch.push(b'\n');
        batch.extend_from_slice(&vec![b'b'; 5000]);
        batch.push(b'\n');
        let whole = batch.clone();
        assert!(
            !flush_batch(&mut writer, &mut batch),
            "the error leaves a suffix retained"
        );
        assert_eq!(
            batch.len(),
            whole.len() - 4096,
            "exactly the accepted 4096 bytes left the batch"
        );
        assert_eq!(
            batch[0], 0xA9,
            "the retained suffix starts at the é continuation byte whose lead the sink already took"
        );
        assert_eq!(
            received.lock().expect("bytes").clone(),
            whole[..4096].to_vec()
        );
        let mut healthy: Option<SinkWriter> = Some(SinkWriter::Other(Box::new(CollectWriter(
            std::sync::Arc::clone(&received),
        ))));
        assert!(flush_batch(&mut healthy, &mut batch), "the suffix drains");
        assert_eq!(
            received.lock().expect("bytes").clone(),
            whole,
            "the landed bytes are the batch byte for byte: nothing duplicated, nothing lost"
        );
    }

    /// Creating a log file syncs its parent directory once (the new entry must survive the power loss the file syncs bound); reopening an existing log does not.
    #[cfg(unix)]
    #[test]
    fn a_new_log_file_syncs_its_parent_directory_once() {
        let _guard = crate::stats::test_lock();
        let path = std::env::temp_dir().join(format!(
            "ferrox-access-dirsync-{}-{}.log",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_file(&path);
        let before = PARENT_SYNCS.load(std::sync::atomic::Ordering::Relaxed);
        install(&access_root(&path)).expect("installs");
        assert_eq!(
            PARENT_SYNCS.load(std::sync::atomic::Ordering::Relaxed) - before,
            1,
            "creation syncs the parent directory"
        );
        install(&access_root(&path)).expect("reinstalls");
        assert_eq!(
            PARENT_SYNCS.load(std::sync::atomic::Ordering::Relaxed) - before,
            1,
            "an existing file needs no directory sync"
        );
        install(&crate::json::parse("{}").expect("parses")).expect("clears the sink");
        let _ = std::fs::remove_file(&path);
    }

    /// A write-only (`0o200`) access log still opens: the writer no longer demands read access for the torn-tail check, which reads through its own best-effort handle (without read permission that check is skipped, but opening the log must not fail).
    #[cfg(unix)]
    #[test]
    fn a_write_only_access_log_still_opens() {
        use std::os::unix::fs::PermissionsExt as _;
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let path = std::env::temp_dir().join(format!(
            "ferrox-access-writeonly-{}-{}.log",
            std::process::id(),
            line!()
        ));
        std::fs::write(&path, b"abc").expect("seed a torn tail");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o200))
            .expect("write-only");
        let opened = open_access(Some(path.to_str().expect("utf8 path")), true);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("readable again");
        let _ = std::fs::remove_file(&path);
        assert!(opened.is_ok(), "a write-only log opens");
    }

    /// A writer-thread spawn failure fails installation instead of silently disabling logging for the process's life.
    #[test]
    fn a_failed_writer_spawn_fails_install() {
        let _guard = crate::stats::test_lock();
        let path = std::env::temp_dir().join(format!(
            "ferrox-access-spawnfail-{}-{}.log",
            std::process::id(),
            line!()
        ));
        FAIL_NEXT_SPAWN.store(true, std::sync::atomic::Ordering::Relaxed);
        let failed = install(&access_root(&path));
        assert!(failed.is_err(), "install surfaces the spawn failure");
        // Restore a working sink for later tests in this process.
        install(&access_root(&path)).expect("access log installs");
        install(&crate::json::parse("{}").expect("parses")).expect("clears the sink");
        let _ = std::fs::remove_file(&path);
    }

    /// A pre-existing world-readable log is tightened to owner-only on open, not left loose.
    #[cfg(unix)]
    #[test]
    fn a_preexisting_loose_access_log_is_tightened_on_open() {
        use std::os::unix::fs::PermissionsExt as _;
        let path = std::env::temp_dir().join(format!(
            "ferrox-access-loose-{}-{}.log",
            std::process::id(),
            line!()
        ));
        std::fs::write(&path, b"").expect("seed an existing log");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .expect("world-readable");
        let _writer = open_access(Some(path.to_str().expect("utf8 path")), true)
            .expect("opens")
            .expect("a file writer");
        let mode = std::fs::metadata(&path)
            .expect("the log")
            .permissions()
            .mode()
            & 0o777;
        let _ = std::fs::remove_file(&path);
        assert_eq!(mode, 0o600, "the pre-existing mode is tightened on open");
    }

    /// A huge peer-controlled destination is capped before escaping: the trailer fields survive and the line stays bounded.
    #[test]
    fn a_huge_destination_does_not_eat_the_trailer_fields() {
        let _guard = crate::stats::test_lock();
        let path = std::env::temp_dir().join(format!(
            "ferrox-access-huge-{}-{}.log",
            std::process::id(),
            line!()
        ));
        install(&access_root(&path)).expect("access log installs");
        let huge = "a".repeat(5000);
        record(
            Some("192.0.2.10:1234".parse().expect("source")),
            true,
            &huge,
            Some("detour"),
            "reason",
            "user@example.com",
        );
        flush();
        let text = std::fs::read_to_string(&path).expect("reads back");
        install(&crate::json::parse("{}").expect("parses")).expect("clears the sink");
        let _ = std::fs::remove_file(&path);
        assert!(
            text.contains("email: user@example.com"),
            "the trailer survives the huge destination: {text:?}"
        );
        assert!(
            text.lines()
                .next()
                .is_some_and(|line| line.len() <= MAX_LINE),
            "the line stays bounded: {} bytes",
            text.lines().next().map_or(0, str::len)
        );
    }

    /// SIGKILL mid-flood loses only the bounded tail (channel queue + in-flight line + the record being formatted), never a spliced or reordered prefix. The child half of this test re-executes the same test binary under env vars, records numbered lines as fast as the sink accepts them, and counts returns in a second file; the parent kills it and compares.
    #[cfg(unix)]
    #[test]
    fn a_sigkill_loses_only_the_queued_tail() {
        use std::io::Write as _;
        let log_env = std::env::var_os("FERROX_A50_SIGKILL_LOG");
        let count_env = std::env::var_os("FERROX_A50_SIGKILL_COUNT");
        if let (Some(log), Some(count)) = (log_env, count_env) {
            let log_buf = std::path::PathBuf::from(log);
            install(&access_root(&log_buf)).expect("child installs");
            let source: SocketAddr = "192.0.2.10:1234".parse().expect("source");
            let mut counts = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(count)
                .expect("count file");
            let mut n: u64 = 0;
            loop {
                record(
                    Some(source),
                    true,
                    &format!("198.51.100.7:{}", 40_000 + n),
                    None,
                    "",
                    "",
                );
                n += 1;
                let _ = writeln!(counts, "{n}");
            }
        }
        let dir = std::env::temp_dir().join(format!(
            "ferrox-access-sigkill-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).expect("creates the log directory");
        let log = dir.join("access.log");
        let count_path = dir.join("count.txt");
        let mut child = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "--exact",
                "accesslog::tests::a_sigkill_loses_only_the_queued_tail",
                "--nocapture",
            ])
            .env("FERROX_A50_SIGKILL_LOG", &log)
            .env("FERROX_A50_SIGKILL_COUNT", &count_path)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("child spawns");
        // Wait until the child is actually recording, then let the flood run briefly.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let ready = std::fs::read_to_string(&count_path)
                .is_ok_and(|text| text.lines().next().is_some_and(|line| !line.is_empty()));
            if ready {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the child never recorded"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        std::thread::sleep(std::time::Duration::from_millis(120));
        child.kill().expect("sigkill");
        let _ = child.wait();
        let text = std::fs::read_to_string(&log).expect("reads back");
        let reported: u64 = std::fs::read_to_string(&count_path)
            .expect("count reads back")
            .lines()
            .filter_map(|line| line.trim().parse().ok())
            .next_back()
            .expect("a count landed");
        let mut complete: Vec<&str> = text.split('\n').collect();
        // The final segment is either the torn tail (no trailing newline) or the empty remainder after it; neither is a complete line.
        complete.pop();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!complete.is_empty(), "some lines landed whole");
        for (index, line) in complete.iter().enumerate() {
            let port = line
                .split_whitespace()
                .nth(3)
                .and_then(|dest| dest.rsplit(':').next())
                .and_then(|port| port.parse::<u64>().ok());
            assert_eq!(
                port,
                Some(40_000 + index as u64),
                "the landed prefix is sequential with no splice at line {index}: {line:?}"
            );
        }
        let lost = reported.saturating_sub(complete.len() as u64);
        assert!(
            lost <= 12,
            "SIGKILL lost {lost} records past the landed prefix (queue + in-flight bound)"
        );
    }

    /// A torn final line from a killed earlier process is terminated at open, before the first new record.
    #[test]
    fn a_torn_tail_from_a_dead_process_is_terminated_at_open() {
        let _guard = crate::stats::test_lock();
        let path = std::env::temp_dir().join(format!(
            "ferrox-access-torn-{}-{}.log",
            std::process::id(),
            line!()
        ));
        std::fs::write(&path, b"abc").expect("seed a torn tail");
        install(&access_root(&path)).expect("access log installs");
        record(
            Some("192.0.2.10:1234".parse().expect("source")),
            true,
            &"198.51.100.7:443",
            None,
            "",
            "",
        );
        flush();
        let text = std::fs::read_to_string(&path).expect("reads back");
        install(&crate::json::parse("{}").expect("parses")).expect("clears the sink");
        let _ = std::fs::remove_file(&path);
        assert!(text.starts_with("abc\n"), "tail terminated first: {text:?}");
        assert_eq!(text.lines().count(), 2, "fragment line plus the new record");
    }

    /// Segmented flushes never write more than `MAX_LINE` at once and always end at a line boundary.
    #[test]
    fn flush_batch_segments_at_line_boundaries() {
        struct BytesWriter(std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>);
        impl std::io::Write for BytesWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().expect("writes").push(buf.to_vec());
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let segments = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut writer: Option<SinkWriter> = Some(SinkWriter::Other(Box::new(BytesWriter(
            std::sync::Arc::clone(&segments),
        ))));
        let mut batch: Vec<u8> = Vec::new();
        let line = format!("{}\n", "y".repeat(511));
        for _ in 0..20 {
            batch.extend_from_slice(line.as_bytes());
        }
        assert!(flush_batch(&mut writer, &mut batch));
        let recorded = segments.lock().expect("segments");
        assert!(recorded.len() > 1, "many lines flush in several segments");
        for write in recorded.iter() {
            assert!(write.len() <= MAX_LINE, "segment bounded: {}", write.len());
            assert_eq!(
                write.last(),
                Some(&b'\n'),
                "segment ends at a line boundary"
            );
        }
    }

    /// A Vec shared behind a mutex, as a Write sink double.
    struct SharedVec(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for SharedVec {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("shared").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A writer whose write parks until released.
    struct BlockingWriter {
        gate: std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    }

    impl std::io::Write for BlockingWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let (lock, ready) = &*self.gate;
            let mut released = lock.lock().expect("gate");
            while !*released {
                released = ready.wait(released).expect("gate");
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn access_root(path: &std::path::Path) -> Json {
        let mut quoted = String::new();
        crate::json::write(&Json::Str(path.to_string_lossy().into_owned()), &mut quoted);
        crate::json::parse(&format!(r#"{{"log":{{"access":{quoted}}}}}"#)).expect("parses")
    }

    /// A parked writer stalls only the senders already queued in the channel, never every producer on the slot mutex: a fresh record completes while the channel is full.
    #[test]
    fn a_parked_writer_does_not_convoy_record_on_the_slot_mutex() {
        let _guard = crate::stats::test_lock();
        let path = std::env::temp_dir().join(format!(
            "ferrox-access-parked-{}-{}.log",
            std::process::id(),
            line!()
        ));
        install(&access_root(&path)).expect("access log installs");
        let gate = std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        {
            let mut slot = sink_slot();
            if let Some(old) = slot.take() {
                old.shutdown();
            }
            *slot = spawn_writer_sink(SinkWriter::Other(Box::new(BlockingWriter {
                gate: std::sync::Arc::clone(&gate),
            })));
        }
        let source: SocketAddr = "192.0.2.10:1234".parse().expect("source");
        let producer = std::thread::spawn(move || {
            for index in 0..200 {
                record(
                    Some(source),
                    true,
                    &format!("198.51.100.7:{}", 40_000 + index),
                    None,
                    "",
                    "",
                );
            }
        });
        std::thread::sleep(std::time::Duration::from_millis(300));
        // The slot mutex is the convoy point: shutdown acquires it first thing, so its completion while producers are parked in send proves no producer holds it across a channel send.
        let (done_tx, done_rx) = mpsc::channel();
        std::thread::spawn(move || {
            shutdown();
            let _ = done_tx.send(());
        });
        let completed = done_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .is_ok();
        {
            let (lock, ready) = &*gate;
            *lock.lock().expect("gate") = true;
            ready.notify_all();
        }
        producer.join().expect("producer");
        shutdown();
        install(&crate::json::parse("{}").expect("parses")).expect("clears the sink");
        let _ = std::fs::remove_file(&path);
        assert!(
            completed,
            "shutdown acquires the slot while producers are parked on a full channel"
        );
    }

    /// A panicking writer marks the sink done and the slot clears: later records short-circuit instead of feeding a disconnected channel forever.
    #[test]
    fn a_dead_writer_clears_the_sink_slot() {
        struct PanicWriter;
        impl std::io::Write for PanicWriter {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                panic!("writer boom");
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let _guard = crate::stats::test_lock();
        let path = std::env::temp_dir().join(format!(
            "ferrox-access-dead-{}-{}.log",
            std::process::id(),
            line!()
        ));
        install(&access_root(&path)).expect("access log installs");
        {
            let mut slot = sink_slot();
            if let Some(old) = slot.take() {
                old.shutdown();
            }
            *slot = spawn_writer_sink(SinkWriter::Other(Box::new(PanicWriter)));
        }
        let source: SocketAddr = "192.0.2.10:1234".parse().expect("source");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            record(Some(source), true, &"198.51.100.7:443", None, "", "");
            if sink_slot().is_none() {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the dead sink slot clears"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        install(&crate::json::parse("{}").expect("parses")).expect("clears the sink");
        let _ = std::fs::remove_file(&path);
    }

    /// With no writer at all the retained batch is still trimmed to the bound instead of growing for the thread's life.
    #[test]
    fn a_writerless_batch_is_trimmed_to_the_bound() {
        let mut batch = Vec::new();
        for _ in 0..40 {
            batch.extend_from_slice(&[b'x'; 4095]);
            batch.push(b'\n');
        }
        assert!(batch.len() > 64 * 1024);
        assert!(!flush_batch(&mut None, &mut batch));
        assert!(
            batch.len() <= 64 * 1024 && batch.capacity() <= batch.len() + 4096,
            "trimmed and shrunk: len {} cap {}",
            batch.len(),
            batch.capacity()
        );
    }

    /// A barrier behind a shutdown still acks (honestly, with the flush verdict) instead of being dropped on the floor.
    #[test]
    fn a_barrier_behind_shutdown_still_acks() {
        // The gate parks the writer in its first flush until all three messages are queued, so the barrier-behind-shutdown ordering is deterministic instead of depending on the writer losing the race to the test's sends.
        let gate = std::sync::Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let worker = spawn_writer_sink(SinkWriter::Other(Box::new(BlockingWriter {
            gate: std::sync::Arc::clone(&gate),
        })))
        .expect("writer spawns");
        worker
            .tx
            .send(SinkMsg::Line("before\n".to_owned()))
            .expect("queues");
        worker.tx.send(SinkMsg::Shutdown).expect("shutdown queues");
        let (ack_tx, ack_rx) = mpsc::channel();
        worker
            .tx
            .send(SinkMsg::Barrier(ack_tx))
            .expect("barrier queues");
        {
            let (lock, ready) = &*gate;
            *lock.lock().expect("gate") = true;
            ready.notify_all();
        }
        let acked = ack_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the barrier behind shutdown still acks");
        assert!(acked, "the drain flushed and synced");
        worker.shutdown();
    }

    /// A barrier against a permanently failing sink acks `false` instead of claiming the lines reached it.
    #[test]
    fn a_barrier_against_a_failing_sink_acks_false() {
        struct AlwaysFail;
        impl std::io::Write for AlwaysFail {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("stuck"))
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::Error::other("stuck"))
            }
        }
        let worker =
            spawn_writer_sink(SinkWriter::Other(Box::new(AlwaysFail))).expect("writer spawns");
        worker
            .tx
            .send(SinkMsg::Line("stuck\n".to_owned()))
            .expect("queues");
        let (ack_tx, ack_rx) = mpsc::channel();
        worker
            .tx
            .send(SinkMsg::Barrier(ack_tx))
            .expect("barrier queues");
        let acked = ack_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the barrier acks");
        assert!(!acked, "a failing sink must not ack as reached");
        worker.shutdown();
    }

    /// A permanently failing sink past the bound drops the batch and releases its capacity instead of retaining it for the thread's life.
    #[test]
    fn an_over_bound_batch_is_dropped_and_shrunk() {
        struct FailWriter;
        impl std::io::Write for FailWriter {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("full"))
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut writer: Option<SinkWriter> = Some(SinkWriter::Other(Box::new(FailWriter)));
        let mut batch = Vec::with_capacity(2 * 1024 * 1024);
        batch.extend_from_slice(&vec![b'x'; 2 * 1024 * 1024]);
        let clean = flush_batch(&mut writer, &mut batch);
        assert!(!clean);
        assert_eq!(batch.len(), 0);
        assert!(
            batch.capacity() < 1024,
            "the dropped batch releases its capacity: {}",
            batch.capacity()
        );
    }

    /// A caller-sized field lands as exactly one bounded line, whatever its size.
    #[test]
    fn a_huge_field_lands_as_one_bounded_line() {
        let _guard = crate::stats::test_lock();
        let path = std::env::temp_dir().join(format!(
            "ferrox-access-huge-{}-{}.log",
            std::process::id(),
            line!()
        ));
        install(&access_root(&path)).expect("access log installs");
        let huge = format!("{}.example", "x".repeat(100_000));
        record(
            Some("192.0.2.10:1234".parse().expect("source")),
            true,
            &huge,
            None,
            "",
            "",
        );
        flush();
        let text = std::fs::read_to_string(&path).expect("reads the line");
        install(&crate::json::parse("{}").expect("parses")).expect("clears the sink");
        let _ = std::fs::remove_file(&path);
        assert_eq!(text.lines().count(), 1, "one physical line: {text:.80}...");
        assert!(text.len() <= 4096, "bounded at the cap: {}", text.len());
        assert!(text.ends_with('\n'));
    }

    /// Installing over a parked writer completes (bounded shutdown) without the gate ever being released, and records during the window return promptly instead of convoying on the slot.
    #[test]
    fn install_over_a_parked_writer_does_not_block_records() {
        let _guard = crate::stats::test_lock();
        let path = std::env::temp_dir().join(format!(
            "ferrox-access-reinstall-{}-{}.log",
            std::process::id(),
            line!()
        ));
        let other = std::env::temp_dir().join(format!(
            "ferrox-access-reinstall2-{}-{}.log",
            std::process::id(),
            line!()
        ));
        install(&access_root(&path)).expect("access log installs");
        let gate = std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        {
            let mut slot = sink_slot();
            if let Some(old) = slot.take() {
                old.shutdown();
            }
            *slot = spawn_writer_sink(SinkWriter::Other(Box::new(BlockingWriter {
                gate: std::sync::Arc::clone(&gate),
            })));
        }
        let source: SocketAddr = "192.0.2.10:1234".parse().expect("source");
        // Park the writer: one record fills its flush.
        record(Some(source), true, &"198.51.100.7:443", None, "", "");
        std::thread::sleep(std::time::Duration::from_millis(200));
        let (done_tx, done_rx) = mpsc::channel();
        let root = access_root(&other);
        std::thread::spawn(move || {
            let _ = done_tx.send(install(&root).is_ok());
        });
        std::thread::sleep(std::time::Duration::from_millis(300));
        let (rec_tx, rec_rx) = mpsc::channel();
        std::thread::spawn(move || {
            record(Some(source), true, &"198.51.100.7:443", None, "", "");
            let _ = rec_tx.send(());
        });
        let recorded = rec_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .is_ok();
        let installed = done_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .unwrap_or(false);
        {
            let (lock, ready) = &*gate;
            *lock.lock().expect("gate") = true;
            ready.notify_all();
        }
        shutdown();
        install(&crate::json::parse("{}").expect("parses")).expect("clears the sink");
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&other);
        assert!(recorded, "a record during reinstall returns promptly");
        assert!(installed, "install over a parked writer completes bounded");
    }

    /// A wedged sink degrades to dropped lines, not parked producers: once the queue is full, further records return promptly (bounded wait) instead of blocking their flow threads behind the stuck writer forever.
    #[test]
    fn records_return_promptly_when_the_sink_queue_is_full() {
        let _guard = crate::stats::test_lock();
        let gate = std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        {
            let mut slot = sink_slot();
            if let Some(old) = slot.take() {
                old.shutdown();
            }
            *slot = spawn_writer_sink(SinkWriter::Other(Box::new(BlockingWriter {
                gate: std::sync::Arc::clone(&gate),
            })));
        }
        let source: SocketAddr = "192.0.2.10:1234".parse().expect("source");
        // Park the writer with the first record, then fill the bounded channel behind it.
        record(Some(source), true, &"198.51.100.7:443", None, "", "");
        std::thread::sleep(std::time::Duration::from_millis(200));
        let (done_tx, done_rx) = mpsc::channel();
        std::thread::spawn(move || {
            for _ in 0..20 {
                record(Some(source), true, &"198.51.100.7:443", None, "", "");
            }
            let _ = done_tx.send(());
        });
        let completed = done_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .is_ok();
        {
            let (lock, ready) = &*gate;
            *lock.lock().expect("gate") = true;
            ready.notify_all();
        }
        shutdown();
        install(&crate::json::parse("{}").expect("parses")).expect("clears the sink");
        assert!(
            completed,
            "records behind a wedged sink return instead of parking forever"
        );
    }
}

#[cfg(test)]
mod braced_cost {
    fn old_codepoints(out: &mut String, value: &str) {
        let mut start = 0;
        for (at, ch) in value.char_indices() {
            let escaped = match ch {
                '\\' => Some("\\\\"),
                '[' => Some("\\["),
                ']' => Some("\\]"),
                _ => None,
            };
            if let Some(escaped) = escaped {
                out.push_str(&value[start..at]);
                out.push_str(escaped);
                start = at + 1;
            } else if ch.is_control() {
                out.push_str(&value[start..at]);
                out.extend(ch.escape_default());
                start = at + ch.len_utf8();
            } else if ch.is_whitespace() {
                out.push_str(&value[start..at]);
                let _ = std::fmt::Write::write_fmt(out, format_args!("\\u{{{:x}}}", ch as u32));
                start = at + ch.len_utf8();
            }
        }
        out.push_str(&value[start..]);
    }

    #[inline(never)]
    fn braced_fast(value: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut out = String::new();
            super::push_escaped_codepoints(&mut out, std::hint::black_box(value));
            total = total.wrapping_add(out.len());
        }
        total
    }

    #[inline(never)]
    fn braced_old(value: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut out = String::new();
            old_codepoints(&mut out, std::hint::black_box(value));
            total = total.wrapping_add(out.len());
        }
        total
    }

    #[test]
    fn the_whitespace_codepoint_costs_the_table() {
        let value = "\u{a0}\u{2000}\u{2028}\u{3000}a plain tail";
        assert_eq!(braced_fast(value, 4), braced_old(value, 4));
        let mut fast = String::new();
        let mut old = String::new();
        super::push_escaped_codepoints(&mut fast, value);
        old_codepoints(&mut old, value);
        assert_eq!(fast, old);
    }
}

#[cfg(test)]
mod math_order6_cost {
    use super::{address, push_source};
    use std::net::SocketAddr;

    #[inline(never)]
    fn source_old(source: Option<SocketAddr>, mask4: u8, mask6: i64, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let source = std::hint::black_box(source);
            let text = source.map_or_else(
                || "unknown".to_owned(),
                |source| address(source, mask4, mask6),
            );
            let mut out = String::with_capacity(64 + text.len());
            out.push_str("from ");
            out.push_str(&text);
            total = total.wrapping_add(out.len());
        }
        total
    }

    #[inline(never)]
    fn source_fast(source: Option<SocketAddr>, mask4: u8, mask6: i64, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut out = String::with_capacity(64 + 45);
            out.push_str("from ");
            push_source(&mut out, std::hint::black_box(source), mask4, mask6);
            total = total.wrapping_add(out.len());
        }
        total
    }

    #[test]
    fn the_access_source_costs_no_staging_string() {
        for source in [
            Some("192.0.2.10:1234".parse().expect("address")),
            Some("[2001:db8::1]:443".parse().expect("address")),
            None,
        ] {
            let mut old = String::from("from ");
            if let Some(source) = source {
                old.push_str(&address(source, 24, 48));
            } else {
                old.push_str("unknown");
            }
            let mut fast = String::from("from ");
            push_source(&mut fast, source, 24, 48);
            assert_eq!(fast, old);
        }
        let source: SocketAddr = "192.0.2.10:1234".parse().expect("address");
        assert_eq!(
            source_fast(Some(source), 24, 48, 64),
            source_old(Some(source), 24, 48, 64)
        );
    }
}

#[cfg(test)]
mod math_order8_cost {
    use super::SinkWriter;
    use std::io::Write;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct ChunkWriter {
        chunk: usize,
        written: Arc<AtomicUsize>,
    }

    impl std::io::Write for ChunkWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let count = self.chunk.min(buf.len());
            self.written.fetch_add(count, Ordering::Relaxed);
            Ok(count)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn old_flush_batch(writer: &mut Option<SinkWriter>, batch: &mut String) {
        if let Some(w) = writer.as_mut() {
            while !batch.is_empty() {
                match w.write(batch.as_bytes()) {
                    Ok(0) | Err(_) => break,
                    Ok(written) => {
                        batch.drain(..written);
                    }
                }
            }
            if batch.len() > 1024 * 1024 {
                batch.clear();
            }
            let _ = w.flush();
        }
    }

    #[inline(never)]
    fn flush_fast(batch: &str, chunk: usize, rounds: usize) -> usize {
        let written = Arc::new(AtomicUsize::new(0));
        let mut writer: Option<SinkWriter> = Some(SinkWriter::Other(Box::new(ChunkWriter {
            chunk,
            written: Arc::clone(&written),
        })));
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut current = batch.as_bytes().to_vec();
            super::flush_batch(&mut writer, &mut current);
            total = total.wrapping_add(current.len());
        }
        total.wrapping_add(written.load(Ordering::Relaxed))
    }

    #[inline(never)]
    fn flush_old(batch: &str, chunk: usize, rounds: usize) -> usize {
        let written = Arc::new(AtomicUsize::new(0));
        let mut writer: Option<SinkWriter> = Some(SinkWriter::Other(Box::new(ChunkWriter {
            chunk,
            written: Arc::clone(&written),
        })));
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut current = batch.to_owned();
            old_flush_batch(&mut writer, &mut current);
            total = total.wrapping_add(current.len());
        }
        total.wrapping_add(written.load(Ordering::Relaxed))
    }

    #[test]
    fn the_access_batch_costs_one_drain() {
        let batch = "line\n".repeat(4096);
        for chunk in [1usize, 7, 64, 8192] {
            assert_eq!(
                flush_fast(&batch, chunk, 2),
                flush_old(&batch, chunk, 2),
                "chunk {chunk}"
            );
        }
    }
}

#[cfg(test)]
mod math_order10_flow_cost {
    use super::*;

    struct OldGuard(Flow);

    impl Drop for OldGuard {
        fn drop(&mut self) {
            let previous = self.0.clone();
            FLOW.with(|flow| *flow.borrow_mut() = previous);
        }
    }

    fn old_install(snapshot: Snapshot) -> OldGuard {
        let previous = FLOW.with(|flow| {
            let mut flow = flow.borrow_mut();
            let previous = flow.clone();
            *flow = snapshot.0;
            previous
        });
        OldGuard(previous)
    }

    fn sample() -> Snapshot {
        Snapshot(Flow {
            source: Some(SocketAddr::from(([192, 0, 2, 7], 1234))),
            email: "probe@example.invalid".to_owned(),
            level: 7,
        })
    }

    #[inline(never)]
    fn old_probe(rounds: usize) -> usize {
        let snapshot = sample();
        let mut total = 0usize;
        for _ in 0..rounds {
            let guard = old_install(snapshot.clone());
            total = total.wrapping_add(FLOW.with(|flow| flow.borrow().level as usize));
            drop(guard);
        }
        total
    }

    #[inline(never)]
    fn fast_probe(rounds: usize) -> usize {
        let snapshot = sample();
        let mut total = 0usize;
        for _ in 0..rounds {
            let guard = install_snapshot(snapshot.clone());
            total = total.wrapping_add(FLOW.with(|flow| flow.borrow().level as usize));
            drop(guard);
        }
        total
    }

    #[test]
    fn the_flow_swap_moves_the_snapshot() {
        let first = sample();
        let first_email = first.0.email.as_ptr();
        let first_guard = install_snapshot(first);
        assert_eq!(FLOW.with(|flow| flow.borrow().email.as_ptr()), first_email);
        assert_eq!(identity(), ("probe@example.invalid".to_owned(), 7));

        let second = Snapshot(Flow {
            source: None,
            email: "second@example.invalid".to_owned(),
            level: 9,
        });
        let second_guard = install_snapshot(second);
        assert_ne!(FLOW.with(|flow| flow.borrow().email.as_ptr()), first_email);
        drop(second_guard);
        assert_eq!(FLOW.with(|flow| flow.borrow().email.as_ptr()), first_email);

        drop(first_guard);
        assert_eq!(identity(), (String::new(), 0));
        assert_eq!(fast_probe(32), old_probe(32));
    }
}

#[cfg(test)]
mod math_order11_destination_cost {
    fn old_capped_destination(destination: &dyn std::fmt::Display) -> String {
        struct CappedWriter {
            out: String,
            left: usize,
        }
        impl std::fmt::Write for CappedWriter {
            fn write_str(&mut self, text: &str) -> std::fmt::Result {
                for ch in text.chars() {
                    let len = ch.len_utf8();
                    if len > self.left {
                        break;
                    }
                    self.out.push(ch);
                    self.left -= len;
                }
                Ok(())
            }
        }
        let mut writer = CappedWriter {
            out: String::with_capacity(64),
            left: 256,
        };
        let _ = std::fmt::write(&mut writer, format_args!("{destination}"));
        writer.out
    }

    #[inline(never)]
    fn capped_fast(destination: &dyn std::fmt::Display, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut buf = [0u8; 256];
            total = total.wrapping_add(super::capped_destination(destination, &mut buf));
        }
        total
    }

    #[inline(never)]
    fn capped_old(destination: &dyn std::fmt::Display, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(old_capped_destination(destination).len());
        }
        total
    }

    #[test]
    fn the_capped_destination_stays_on_the_stack() {
        let long = "authority.example:443".to_owned();
        let exact = "é".repeat(128);
        let overflow = "é".repeat(200);
        let ascii = "a".repeat(300);
        for destination in [&long as &dyn std::fmt::Display, &exact, &overflow, &ascii] {
            let mut buf = [0u8; 256];
            let len = super::capped_destination(destination, &mut buf);
            assert_eq!(&buf[..len], old_capped_destination(destination).as_bytes());
        }
        let (text, counts) = ferrox_core::alloc_count::measure(|| {
            let mut buf = [0u8; 256];
            let len = super::capped_destination(&long, &mut buf);
            String::from_utf8(buf[..len].to_vec()).expect("utf8")
        });
        assert_eq!(text, long);
        assert_eq!(counts.allocs, 1, "only the test's copy allocates");
        assert_eq!(capped_fast(&long, 64), capped_old(&long, 64));
    }
}

#[cfg(test)]
mod math_order16_scan_cost {
    fn newline_byte(bytes: &[u8]) -> Option<usize> {
        bytes.iter().position(|byte| *byte == b'\n')
    }

    fn newline_byte_last(bytes: &[u8]) -> Option<usize> {
        bytes.iter().rposition(|byte| *byte == b'\n')
    }

    #[inline(never)]
    fn scan_first_word(rounds: usize) -> usize {
        let mut batch = [b'a'; 4096];
        batch[4093] = b'\n';
        let mut total = 0usize;
        for _ in 0..rounds {
            total =
                total.wrapping_add(super::newline_at(std::hint::black_box(&batch)).unwrap_or(0));
        }
        total
    }

    #[inline(never)]
    fn scan_first_byte(rounds: usize) -> usize {
        let mut batch = [b'a'; 4096];
        batch[4093] = b'\n';
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(newline_byte(std::hint::black_box(&batch)).unwrap_or(0));
        }
        total
    }

    #[inline(never)]
    fn scan_last_word(rounds: usize) -> usize {
        let mut batch = [b'a'; 4091];
        batch[3891] = b'\n';
        let mut total = 0usize;
        for _ in 0..rounds {
            total =
                total.wrapping_add(super::newline_last(std::hint::black_box(&batch)).unwrap_or(0));
        }
        total
    }

    #[inline(never)]
    fn scan_last_byte(rounds: usize) -> usize {
        let mut batch = [b'a'; 4091];
        batch[3891] = b'\n';
        let mut total = 0usize;
        for _ in 0..rounds {
            total =
                total.wrapping_add(newline_byte_last(std::hint::black_box(&batch)).unwrap_or(0));
        }
        total
    }

    #[test]
    fn the_newline_scan_is_the_same_offset_for_every_position() {
        for at in [0usize, 1, 7, 8, 9, 4093, 4095] {
            let mut batch = [b'a'; 4096];
            batch[at] = b'\n';
            assert_eq!(super::newline_at(&batch), Some(at));
            assert_eq!(super::newline_last(&batch), Some(at));
        }
        let plain = [b'a'; 4096];
        assert_eq!(super::newline_at(&plain), None);
        assert_eq!(super::newline_last(&plain), None);
        let mut two = [b'a'; 4096];
        two[8] = b'\n';
        two[4000] = b'\n';
        assert_eq!(super::newline_at(&two), Some(8));
        assert_eq!(super::newline_last(&two), Some(4000));
        let mut neighbour = [b'a'; 4096];
        neighbour[2000] = b'\n';
        neighbour[2001] = 0x0b;
        assert_eq!(super::newline_at(&neighbour), Some(2000));
        assert_eq!(super::newline_last(&neighbour), Some(2000));
        let mut odd = [b'a'; 4093];
        odd[4091] = b'\n';
        assert_eq!(super::newline_at(&odd), Some(4091));
        assert_eq!(super::newline_last(&odd), Some(4091));
        assert_eq!(scan_first_word(32), scan_first_byte(32));
        assert_eq!(scan_last_word(24), scan_last_byte(24));
    }
}
