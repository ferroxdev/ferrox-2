#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime};

use ring::digest::{Context as Digest, SHA256};

use crate::conn::Connection;
use crate::json::Json;
use crate::wg_stack::ServerTap;

use super::netmap::{NetMap, NetNode};

pub(crate) const PEERAPI_PORT: u16 = 41112;
const PARTIAL_SUFFIX: &str = ".partial";
const DELETED_SUFFIX: &str = ".deleted";
const BLOCK_SIZE: usize = 64 << 10;
const DELETE_DELAY: Duration = Duration::from_secs(3600);
const REJECT_DRAIN: Duration = Duration::from_secs(3);
const MAX_HEAD: usize = 16 << 10;

const CAP_FILE_SHARING: &str = "https://tailscale.com/cap/file-sharing";
const CAP_FILE_SHARING_SEND: &str = "https://tailscale.com/cap/file-sharing-send";
const CAP_FILE_SHARING_TARGET: &str = "https://tailscale.com/cap/file-sharing-target";

const STATUS_OK: u16 = 200;
const STATUS_BAD_REQUEST: u16 = 400;
const STATUS_FORBIDDEN: u16 = 403;
const STATUS_METHOD_NOT_ALLOWED: u16 = 405;
const STATUS_CONFLICT: u16 = 409;
const STATUS_INTERNAL: u16 = 500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TaildropError {
    InvalidFilename,
    FileExists,
    Canceled,
    OffsetOutOfRange(i64),
    CopiedMismatch(u64, i64),
    Unavailable,
    Other(String),
}

impl std::fmt::Display for TaildropError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidFilename => f.write_str("taildrop: invalid filename"),
            Self::FileExists => f.write_str("taildrop: file already exists"),
            Self::Canceled => f.write_str("taildrop: canceled by receiver"),
            Self::OffsetOutOfRange(offset) => write!(f, "taildrop: offset {offset} out of range"),
            Self::CopiedMismatch(copied, expected) => {
                write!(f, "taildrop: copied {copied} bytes, expected {expected}")
            }
            Self::Unavailable => f.write_str("taildrop not available"),
            Self::Other(message) => f.write_str(message),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InboxFile {
    pub(crate) name: String,
    pub(crate) size: u64,
    pub(crate) sender_name: String,
    pub(crate) modified_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReceivingFile {
    pub(crate) name: String,
    pub(crate) size: Option<u64>,
    pub(crate) received_bytes: u64,
    pub(crate) sender_id: String,
    pub(crate) sender_name: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Inbox {
    pub(crate) files: Vec<InboxFile>,
    pub(crate) receiving: Vec<ReceivingFile>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct IncomingKey {
    sender_id: String,
    name: String,
}

struct Incoming {
    sender_name: String,
    started: Instant,
    size: Option<u64>,
    copied: Arc<AtomicU64>,
    canceled: Arc<AtomicBool>,
}

struct TimerState {
    closed: bool,
    timers: HashMap<String, Instant>,
}

pub(crate) struct TaildropManager {
    directory: PathBuf,
    enabled: bool,
    state: Mutex<State>,
    timers: Arc<(Mutex<TimerState>, Condvar)>,
    total_received: AtomicU64,
}

struct State {
    incoming: HashMap<IncomingKey, Incoming>,
    sender_names: HashMap<String, String>,
    unread: HashMap<String, bool>,
}

pub(crate) fn validate_file_name(name: &str) -> bool {
    if name.is_empty()
        || name == "."
        || name.len() > 255
        || name.contains('\0')
        || name.contains('/')
        || name.contains('\\')
        || name.ends_with(PARTIAL_SUFFIX)
        || name.ends_with(DELETED_SUFFIX)
    {
        return false;
    }
    let path = Path::new(name);
    path.file_name().and_then(|part| part.to_str()) == Some(name) && path.components().count() == 1
}

pub(crate) fn next_file_name(name: &str) -> String {
    let trimmed = name.strip_prefix('.').unwrap_or(name);
    let mut extension_at = None;
    for (at, byte) in trimmed.bytes().enumerate() {
        if byte != b'.' {
            continue;
        }
        if valid_extension(&trimmed[at..]) {
            extension_at = Some(at);
            break;
        }
    }
    let (body, extension) = match extension_at {
        Some(at) => (&name[..name.len() - (trimmed.len() - at)], &trimmed[at..]),
        None => (name, ""),
    };
    let (base, sequence) = number_suffix(body);
    format!("{base} ({}){extension}", sequence.saturating_add(1))
}

fn valid_extension(text: &str) -> bool {
    let mut parts = text.split('.');
    if parts.next() != Some("") {
        return false;
    }
    let mut any = false;
    for part in parts {
        any = true;
        if part.is_empty()
            || part.len() > 7
            || !part.bytes().all(|byte| byte.is_ascii_alphanumeric())
            || !part.bytes().any(|byte| byte.is_ascii_alphabetic())
        {
            return false;
        }
    }
    any
}

fn number_suffix(name: &str) -> (&str, u64) {
    let Some(body) = name.strip_suffix(')') else {
        return (name, 0);
    };
    let Some(at) = body.rfind(" (") else {
        return (name, 0);
    };
    let digits = &body[at + 2..];
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return (name, 0);
    }
    let sequence = digits.parse::<u64>().unwrap_or(0);
    if sequence == 0 {
        (name, 0)
    } else {
        (&name[..at], sequence)
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[usize::from(byte >> 4)] as char);
        out.push(DIGITS[usize::from(byte & 0x0f)] as char);
    }
    out
}

fn file_checksum(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut context = Digest::new(&SHA256);
    let mut block = vec![0u8; BLOCK_SIZE];
    loop {
        let read = file.read(&mut block)?;
        if read == 0 {
            break;
        }
        context.update(&block[..read]);
    }
    Ok(hex(context.finish().as_ref()))
}

fn files_identical(left: &Path, right: &Path) -> io::Result<bool> {
    let left_size = fs::metadata(left)?.len();
    if fs::metadata(right)?.len() != left_size {
        return Ok(false);
    }
    Ok(file_checksum(left)? == file_checksum(right)?)
}

fn modified_secs(modified: SystemTime) -> i64 {
    match modified.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(duration) => i64::try_from(duration.as_secs()).unwrap_or(i64::MAX),
        Err(error) => -i64::try_from(error.duration().as_secs()).unwrap_or(i64::MAX),
    }
}

impl TaildropManager {
    pub(crate) fn new(directory: impl Into<PathBuf>, enabled: bool) -> Arc<Self> {
        let manager = Arc::new(Self {
            directory: directory.into(),
            enabled,
            state: Mutex::new(State {
                incoming: HashMap::new(),
                sender_names: HashMap::new(),
                unread: HashMap::new(),
            }),
            timers: Arc::new((
                Mutex::new(TimerState {
                    closed: false,
                    timers: HashMap::new(),
                }),
                Condvar::new(),
            )),
            total_received: AtomicU64::new(0),
        });
        manager.start();
        manager.run_timers();
        manager
    }

    fn run_timers(self: &Arc<Self>) {
        let timer_state = Arc::clone(&self.timers);
        let manager = Arc::downgrade(self);
        let _ = std::thread::Builder::new()
            .name("ferrox-taildrop-timers".to_owned())
            .spawn(move || {
                let (timers_lock, signal) = &*timer_state;
                loop {
                    let due = {
                        let mut timers = timers_lock
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        loop {
                            if timers.closed {
                                return;
                            }
                            let now = Instant::now();
                            let at = timers.timers.values().copied().min();
                            let Some(at) = at else {
                                timers = signal
                                    .wait(timers)
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                continue;
                            };
                            if at > now {
                                timers = signal
                                    .wait_timeout(timers, at.saturating_duration_since(now))
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .0;
                                continue;
                            }
                            let now = Instant::now();
                            let mut due = Vec::new();
                            timers.timers.retain(|name, at| {
                                if *at <= now {
                                    due.push(name.clone());
                                    false
                                } else {
                                    true
                                }
                            });
                            break due;
                        }
                    };
                    let Some(manager) = manager.upgrade() else {
                        return;
                    };
                    for name in due {
                        manager.delete_expired(&name);
                    }
                }
            });
    }

    fn start(&self) {
        let _ = fs::create_dir_all(&self.directory);
        let Ok(entries) = fs::read_dir(&self.directory) else {
            return;
        };
        let now = SystemTime::now();
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if !file_type.is_file() {
                continue;
            }
            let Some(name) = entry.file_name().into_string().ok() else {
                continue;
            };
            if name.ends_with(PARTIAL_SUFFIX) {
                let age = entry
                    .metadata()
                    .ok()
                    .and_then(|meta| meta.modified().ok())
                    .and_then(|modified| now.duration_since(modified).ok())
                    .unwrap_or(Duration::ZERO);
                self.schedule_delete(&name, DELETE_DELAY.saturating_sub(age));
            } else if let Some(base) = name.strip_suffix(DELETED_SUFFIX) {
                let removed = fs::remove_file(self.directory.join(base));
                if removed.is_ok()
                    || removed
                        .as_ref()
                        .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
                {
                    let marker = fs::remove_file(self.directory.join(&name));
                    if marker.is_ok()
                        || marker
                            .as_ref()
                            .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
                    {
                        continue;
                    }
                }
                self.schedule_delete(&name, DELETE_DELAY);
            }
        }
    }

    fn schedule_delete(&self, name: &str, delay: Duration) {
        let mut timers = self
            .timers
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if timers.closed || timers.timers.contains_key(name) {
            return;
        }
        timers
            .timers
            .insert(name.to_owned(), Instant::now() + delay);
        self.timers.1.notify_one();
    }

    fn cancel_delete(&self, name: &str) {
        let mut timers = self
            .timers
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if timers.timers.remove(name).is_some() {
            self.timers.1.notify_one();
        }
    }

    fn delete_expired(&self, name: &str) {
        let active = if let Some(name_and_sender) = name.strip_suffix(PARTIAL_SUFFIX)
            && let Some(at) = name_and_sender.rfind('.')
        {
            let key = IncomingKey {
                sender_id: name_and_sender[at + 1..].to_owned(),
                name: name_and_sender[..at].to_owned(),
            };
            self.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .incoming
                .contains_key(&key)
        } else {
            false
        };
        if active {
            self.schedule_delete(name, DELETE_DELAY);
            return;
        }
        if let Some(base) = name.strip_suffix(DELETED_SUFFIX) {
            match fs::remove_file(self.directory.join(base)) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(_) => {
                    self.schedule_delete(name, DELETE_DELAY);
                    return;
                }
            }
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.sender_names.remove(base);
            state.unread.remove(base);
        }
        if let Err(error) = fs::remove_file(self.directory.join(name))
            && error.kind() != io::ErrorKind::NotFound
        {
            self.schedule_delete(name, DELETE_DELAY);
        }
    }

    pub(crate) fn enabled(&self) -> bool {
        self.enabled
    }

    pub(crate) fn put_file(
        &self,
        sender_id: &str,
        sender_name: &str,
        base_name: &str,
        content: &mut dyn Read,
        offset: i64,
        declared_length: Option<i64>,
    ) -> Result<(), TaildropError> {
        if !validate_file_name(base_name) {
            return Err(TaildropError::InvalidFilename);
        }
        if !self.enabled {
            return Err(TaildropError::Unavailable);
        }
        if !validate_file_name(sender_id) {
            return Err(TaildropError::InvalidFilename);
        }
        let partial_name = format!("{base_name}.{sender_id}{PARTIAL_SUFFIX}");
        self.cancel_delete(&partial_name);
        let total_size = declared_length
            .filter(|length| *length >= 0)
            .and_then(|length| u64::try_from(length).ok())
            .and_then(|length| {
                u64::try_from(offset)
                    .ok()
                    .and_then(|offset| offset.checked_add(length))
            });
        let copied = Arc::new(AtomicU64::new(u64::try_from(offset).unwrap_or(0)));
        let canceled = Arc::new(AtomicBool::new(false));
        let key = IncomingKey {
            sender_id: sender_id.to_owned(),
            name: base_name.to_owned(),
        };
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.incoming.contains_key(&key) {
                return Err(TaildropError::FileExists);
            }
            state.incoming.insert(
                key.clone(),
                Incoming {
                    sender_name: sender_name.to_owned(),
                    started: Instant::now(),
                    size: total_size,
                    copied: Arc::clone(&copied),
                    canceled: Arc::clone(&canceled),
                },
            );
        }
        let partial_path = self.directory.join(&partial_name);
        let result = self.receive_into(
            &partial_path,
            sender_id,
            sender_name,
            base_name,
            content,
            offset,
            declared_length,
            &copied,
            &canceled,
        );
        if let Err(error) = &result {
            if *error == TaildropError::Canceled {
                if let Err(error) = fs::remove_file(&partial_path)
                    && error.kind() != io::ErrorKind::NotFound
                {
                    self.schedule_delete(&partial_name, DELETE_DELAY);
                }
            } else {
                self.schedule_delete(&partial_name, DELETE_DELAY);
            }
        }
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.incoming.remove(&key);
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn receive_into(
        &self,
        partial_path: &Path,
        sender_id: &str,
        sender_name: &str,
        base_name: &str,
        content: &mut dyn Read,
        offset: i64,
        declared_length: Option<i64>,
        copied: &AtomicU64,
        canceled: &AtomicBool,
    ) -> Result<(), TaildropError> {
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(partial_path)
            .map_err(|error| {
                TaildropError::Other(format!("taildrop: create partial file: {error}"))
            })?;
        if offset == 0 {
            file.set_len(0).map_err(|error| {
                TaildropError::Other(format!("taildrop: truncate partial file: {error}"))
            })?;
        } else {
            let current = file
                .metadata()
                .map_err(|error| {
                    TaildropError::Other(format!("taildrop: seek partial file: {error}"))
                })?
                .len();
            let Ok(offset_u64) = u64::try_from(offset) else {
                return Err(TaildropError::OffsetOutOfRange(offset));
            };
            if offset_u64 > current {
                return Err(TaildropError::OffsetOutOfRange(offset));
            }
            file.seek(SeekFrom::Start(offset_u64)).map_err(|error| {
                TaildropError::Other(format!("taildrop: seek partial file: {error}"))
            })?;
            file.set_len(offset_u64).map_err(|error| {
                TaildropError::Other(format!("taildrop: truncate partial file: {error}"))
            })?;
        }
        let mut block = vec![0u8; BLOCK_SIZE];
        let mut written = 0u64;
        loop {
            if canceled.load(Ordering::Relaxed) {
                return Err(TaildropError::Canceled);
            }
            let read = content
                .read(&mut block)
                .map_err(|error| TaildropError::Other(format!("taildrop: read body: {error}")))?;
            if read == 0 {
                break;
            }
            file.write_all(&block[..read]).map_err(|error| {
                TaildropError::Other(format!("taildrop: write partial file: {error}"))
            })?;
            written += read as u64;
            copied.fetch_add(read as u64, Ordering::Relaxed);
        }
        if let Some(expected) = declared_length.filter(|expected| *expected >= 0)
            && i64::try_from(written).ok() != Some(expected)
        {
            return Err(TaildropError::CopiedMismatch(written, expected));
        }
        file.flush().map_err(|error| {
            TaildropError::Other(format!("taildrop: close partial file: {error}"))
        })?;
        drop(file);
        let final_name = self
            .rename_partial(partial_path, base_name)
            .map_err(|error| TaildropError::Other(format!("taildrop: {error}")))?;
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state
            .sender_names
            .insert(final_name.clone(), sender_name.to_owned());
        state.unread.insert(final_name, true);
        drop(state);
        self.total_received.fetch_add(1, Ordering::Relaxed);
        let _ = sender_id;
        Ok(())
    }

    fn rename_partial(&self, partial_path: &Path, base_name: &str) -> Result<String, String> {
        fs::metadata(partial_path).map_err(|error| format!("stat partial file: {error}"))?;
        let mut final_name = base_name.to_owned();
        for _ in 0..10 {
            let final_path = self.directory.join(&final_name);
            match fs::hard_link(partial_path, &final_path) {
                Ok(()) => {
                    if let Err(error) = fs::remove_file(partial_path) {
                        let _ = fs::remove_file(&final_path);
                        return Err(format!("remove partial file: {error}"));
                    }
                    return Ok(final_name);
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    let identical = files_identical(partial_path, &final_path)
                        .map_err(|error| format!("compare received file: {error}"))?;
                    if identical {
                        fs::remove_file(partial_path)
                            .map_err(|error| format!("remove partial file: {error}"))?;
                        return Ok(final_name);
                    }
                    final_name = next_file_name(&final_name);
                }
                Err(error) => return Err(format!("rename partial file: {error}")),
            }
        }
        Err(format!("too many rename attempts for {base_name}"))
    }

    pub(crate) fn cancel_receiving(&self, sender_id: &str, base_name: &str) {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(incoming) = state.incoming.get(&IncomingKey {
            sender_id: sender_id.to_owned(),
            name: base_name.to_owned(),
        }) {
            incoming.canceled.store(true, Ordering::Relaxed);
        }
    }

    pub(crate) fn inbox(&self) -> Inbox {
        let mut inbox = Inbox::default();
        let entries = fs::read_dir(&self.directory).map_or_else(
            |_| Vec::new(),
            |entries| entries.flatten().collect::<Vec<_>>(),
        );
        let mut file_names = HashSet::new();
        let mut deleted = HashSet::new();
        for entry in &entries {
            if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
                continue;
            }
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            file_names.insert(name.clone());
            if let Some(base) = name.strip_suffix(DELETED_SUFFIX) {
                deleted.insert(base.to_owned());
            }
        }
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for entry in &entries {
            if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
                continue;
            }
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if name.ends_with(PARTIAL_SUFFIX)
                || name.ends_with(DELETED_SUFFIX)
                || deleted.contains(&name)
            {
                continue;
            }
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            inbox.files.push(InboxFile {
                name: name.clone(),
                size: metadata.len(),
                sender_name: state.sender_names.get(&name).cloned().unwrap_or_default(),
                modified_at: metadata.modified().map_or(0, modified_secs),
            });
        }
        {
            let State {
                sender_names,
                unread,
                ..
            } = &mut *state;
            sender_names.retain(|name, _| file_names.contains(name));
            unread.retain(|name, _| sender_names.contains_key(name));
        }
        let mut receiving = state
            .incoming
            .iter()
            .map(|(key, incoming)| {
                (
                    incoming.started,
                    ReceivingFile {
                        name: key.name.clone(),
                        size: incoming.size,
                        received_bytes: incoming.copied.load(Ordering::Relaxed),
                        sender_id: key.sender_id.clone(),
                        sender_name: incoming.sender_name.clone(),
                    },
                )
            })
            .collect::<Vec<_>>();
        drop(state);
        inbox.files.sort_by(|left, right| {
            right
                .modified_at
                .cmp(&left.modified_at)
                .then_with(|| left.name.cmp(&right.name))
        });
        receiving.sort_by_key(|(started, _)| *started);
        inbox.receiving = receiving.into_iter().map(|(_, file)| file).collect();
        inbox
    }

    pub(crate) fn waiting_file_count(&self) -> usize {
        self.inbox().files.len()
    }

    pub(crate) fn unread_file_count(&self) -> usize {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let files = self.inbox_file_names();
        state
            .unread
            .keys()
            .filter(|name| files.contains(*name) && state.sender_names.contains_key(*name))
            .count()
    }

    fn inbox_file_names(&self) -> HashSet<String> {
        let mut names = HashSet::new();
        if let Ok(entries) = fs::read_dir(&self.directory) {
            for entry in entries.flatten() {
                if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
                    continue;
                }
                if let Ok(name) = entry.file_name().into_string()
                    && !name.ends_with(PARTIAL_SUFFIX)
                    && !name.ends_with(DELETED_SUFFIX)
                {
                    names.insert(name);
                }
            }
        }
        names
    }

    pub(crate) fn mark_inbox_read(&self) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .unread
            .clear();
    }

    pub(crate) fn receiving_file_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .incoming
            .len()
    }

    pub(crate) fn sender_name(&self, name: &str) -> String {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .sender_names
            .get(name)
            .cloned()
            .unwrap_or_default()
    }

    pub(crate) fn total_received(&self) -> u64 {
        self.total_received.load(Ordering::Relaxed)
    }

    pub(crate) fn open_file(&self, base_name: &str) -> Result<(File, u64), TaildropError> {
        if !validate_file_name(base_name) {
            return Err(TaildropError::InvalidFilename);
        }
        if self
            .directory
            .join(format!("{base_name}{DELETED_SUFFIX}"))
            .exists()
        {
            return Err(TaildropError::Other(format!(
                "taildrop: {base_name}: no such file"
            )));
        }
        let file = File::open(self.directory.join(base_name))
            .map_err(|error| TaildropError::Other(format!("taildrop: {error}")))?;
        let size = file
            .metadata()
            .map_err(|error| TaildropError::Other(format!("taildrop: {error}")))?
            .len();
        Ok((file, size))
    }

    pub(crate) fn delete_file(&self, base_name: &str) -> Result<(), TaildropError> {
        if !validate_file_name(base_name) {
            return Err(TaildropError::InvalidFilename);
        }
        let path = self.directory.join(base_name);
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) if cfg!(windows) => {
                OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(self.directory.join(format!("{base_name}{DELETED_SUFFIX}")))
                    .map_err(|error| {
                        TaildropError::Other(format!("taildrop: delete received file: {error}"))
                    })?;
                self.schedule_delete(&format!("{base_name}{DELETED_SUFFIX}"), DELETE_DELAY);
            }
            Err(error) => {
                return Err(TaildropError::Other(format!(
                    "taildrop: delete received file: {error}"
                )));
            }
        }
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.sender_names.remove(base_name);
        state.unread.remove(base_name);
        Ok(())
    }

    pub(crate) fn partial_file_names(&self, sender_id: &str) -> Vec<String> {
        let suffix = format!(".{sender_id}{PARTIAL_SUFFIX}");
        let mut names = fs::read_dir(&self.directory).map_or_else(
            |_| Vec::new(),
            |entries| {
                entries
                    .flatten()
                    .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
                    .filter_map(|entry| entry.file_name().into_string().ok())
                    .filter(|name| name.ends_with(&suffix))
                    .collect::<Vec<_>>()
            },
        );
        names.sort();
        names
    }

    pub(crate) fn partial_checksums(
        &self,
        sender_id: &str,
        base_name: &str,
    ) -> Result<String, TaildropError> {
        if !validate_file_name(base_name) || !validate_file_name(sender_id) {
            return Err(TaildropError::InvalidFilename);
        }
        let path = self
            .directory
            .join(format!("{base_name}.{sender_id}{PARTIAL_SUFFIX}"));
        let mut file = match File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(String::new()),
            Err(error) => {
                return Err(TaildropError::Other(format!(
                    "taildrop: open partial file: {error}"
                )));
            }
        };
        let mut out = String::new();
        let mut block = vec![0u8; BLOCK_SIZE];
        loop {
            let mut read = 0;
            while read < block.len() {
                match file.read(&mut block[read..]) {
                    Ok(0) => break,
                    Ok(count) => read += count,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => {
                        return Err(TaildropError::Other(format!(
                            "taildrop: read partial file: {error}"
                        )));
                    }
                }
            }
            if read == 0 {
                break;
            }
            let digest = ring::digest::digest(&SHA256, &block[..read]);
            out.push_str("{\"checksum\":\"");
            out.push_str(&hex(digest.as_ref()));
            out.push_str("\",\"algo\":\"sha256\",\"size\":");
            out.push_str(&read.to_string());
            out.push_str("}\n");
            if read < block.len() {
                break;
            }
        }
        Ok(out)
    }
}

impl Drop for TaildropManager {
    fn drop(&mut self) {
        let mut timers = self
            .timers
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        timers.closed = true;
        timers.timers.clear();
        self.timers.1.notify_all();
    }
}

#[derive(Debug)]
struct RequestHead {
    method: String,
    target: String,
    proto_major: u8,
    headers: Vec<(String, String)>,
}

impl RequestHead {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

#[derive(Debug)]
struct Response {
    status: u16,
    body: String,
    connection_close: bool,
    http_error: bool,
    content_type: Option<&'static str>,
}

impl Response {
    fn text(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            body: body.into(),
            connection_close: false,
            http_error: true,
            content_type: None,
        }
    }

    fn custom(status: u16, body: String) -> Self {
        Self {
            status,
            body,
            connection_close: true,
            http_error: false,
            content_type: Some("text/plain; charset=utf-8"),
        }
    }

    fn json(body: String) -> Self {
        Self {
            status: STATUS_OK,
            body,
            connection_close: false,
            http_error: false,
            content_type: Some("text/plain; charset=utf-8"),
        }
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        STATUS_OK => "OK",
        STATUS_BAD_REQUEST => "Bad Request",
        STATUS_FORBIDDEN => "Forbidden",
        STATUS_METHOD_NOT_ALLOWED => "Method Not Allowed",
        STATUS_CONFLICT => "Conflict",
        STATUS_INTERNAL => "Internal Server Error",
        _ => "Status",
    }
}

struct BodyReader<'a> {
    reader: &'a mut Connection,
    prefix: Vec<u8>,
    prefix_at: usize,
    mode: BodyMode,
    done: bool,
}

#[derive(Clone, Copy)]
enum BodyMode {
    Length(u64),
    Chunked { chunk_left: u64, need_crlf: bool },
}

impl<'a> BodyReader<'a> {
    fn new(reader: &'a mut Connection, prefix: Vec<u8>, mode: BodyMode) -> Self {
        Self {
            reader,
            prefix,
            prefix_at: 0,
            mode,
            done: false,
        }
    }

    fn write_response(&mut self, response: &Response) {
        let _ = write_response(&mut *self.reader, response);
    }

    fn drain(&mut self) {
        let _ = self.reader.set_read_timeout(Some(REJECT_DRAIN));
        let _ = io::copy(self, &mut io::sink());
        let _ = self.reader.set_read_timeout(None);
    }

    fn read_inner(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.prefix_at < self.prefix.len() {
            let available = self.prefix.len() - self.prefix_at;
            let count = available.min(out.len());
            out[..count].copy_from_slice(&self.prefix[self.prefix_at..self.prefix_at + count]);
            self.prefix_at += count;
            return Ok(count);
        }
        self.reader.read(out)
    }

    fn read_line(&mut self) -> io::Result<String> {
        let mut line = Vec::new();
        loop {
            let mut byte = [0u8; 1];
            let count = self.read_inner(&mut byte)?;
            if count == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "chunk line"));
            }
            line.push(byte[0]);
            if line.len() > 1024 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "chunk line"));
            }
            if line.ends_with(b"\r\n") {
                line.truncate(line.len() - 2);
                return String::from_utf8(line)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "chunk line"));
            }
        }
    }

    fn read_chunked(&mut self, out: &mut [u8]) -> io::Result<usize> {
        loop {
            let (mut chunk_left, mut need_crlf) = match self.mode {
                BodyMode::Chunked {
                    chunk_left,
                    need_crlf,
                } => (chunk_left, need_crlf),
                BodyMode::Length(_) => return Ok(0),
            };
            if need_crlf {
                let mut crlf = [0u8; 2];
                let mut got = 0;
                while got < 2 {
                    let count = self.read_inner(&mut crlf[got..])?;
                    if count == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "chunk terminator",
                        ));
                    }
                    got += count;
                }
                if crlf != *b"\r\n" {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "chunk terminator",
                    ));
                }
                need_crlf = false;
                self.mode = BodyMode::Chunked {
                    chunk_left,
                    need_crlf,
                };
            }
            if chunk_left > 0 {
                let count = usize::try_from(chunk_left)
                    .unwrap_or(usize::MAX)
                    .min(out.len());
                match self.read_inner(&mut out[..count]) {
                    Ok(0) => {
                        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "chunk data"));
                    }
                    Ok(read) => {
                        chunk_left -= read as u64;
                        if chunk_left == 0 {
                            need_crlf = true;
                        }
                        self.mode = BodyMode::Chunked {
                            chunk_left,
                            need_crlf,
                        };
                        return Ok(read);
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                        self.mode = BodyMode::Chunked {
                            chunk_left,
                            need_crlf,
                        };
                        continue;
                    }
                    Err(error) => return Err(error),
                }
            }
            let line = self.read_line()?;
            let size_text = line.split(';').next().unwrap_or("").trim();
            if size_text.is_empty() || !size_text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "chunk size"));
            }
            let size = u64::from_str_radix(size_text, 16)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "chunk size"))?;
            if size == 0 {
                loop {
                    let trailer = self.read_line()?;
                    if trailer.is_empty() {
                        self.done = true;
                        return Ok(0);
                    }
                }
            }
            self.mode = BodyMode::Chunked {
                chunk_left: size,
                need_crlf: false,
            };
        }
    }
}

impl Read for BodyReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() || self.done {
            return Ok(0);
        }
        let remaining = match self.mode {
            BodyMode::Length(remaining) => remaining,
            BodyMode::Chunked { .. } => return self.read_chunked(out),
        };
        if remaining == 0 {
            self.done = true;
            return Ok(0);
        }
        let count = usize::try_from(remaining)
            .unwrap_or(usize::MAX)
            .min(out.len());
        match self.read_inner(&mut out[..count]) {
            Ok(0) => Err(io::Error::new(io::ErrorKind::UnexpectedEof, "request body")),
            Ok(read) => {
                let remaining = remaining - read as u64;
                self.mode = BodyMode::Length(remaining);
                if remaining == 0 {
                    self.done = true;
                }
                Ok(read)
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => self.read(out),
            Err(error) => Err(error),
        }
    }
}

fn read_head(stream: &mut Connection) -> io::Result<Option<(RequestHead, Vec<u8>)>> {
    let mut buffer = Vec::new();
    let mut block = [0u8; 1024];
    loop {
        if let Some(at) = ferrox_core::foxy::head_end(&buffer) {
            let head = String::from_utf8_lossy(&buffer[..at]).into_owned();
            let leftover = buffer[at + 4..].to_vec();
            return parse_head(&head).map(|head| Some((head, leftover)));
        }
        if buffer.len() >= MAX_HEAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request head too large",
            ));
        }
        let read = stream.read(&mut block)?;
        if read == 0 {
            if buffer.is_empty() {
                return Ok(None);
            }
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "request head"));
        }
        buffer.extend_from_slice(&block[..read]);
    }
}

fn parse_head(head: &str) -> io::Result<RequestHead> {
    let mut lines = head.split("\r\n");
    let request = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "request line"))?;
    let mut parts = request.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "method"))?;
    let target = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "target"))?;
    let version = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "version"))?;
    if parts.next().is_some() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "request line"));
    }
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "version"));
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "header"))?;
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
    }
    Ok(RequestHead {
        method: method.to_owned(),
        target: target.to_owned(),
        proto_major: 1,
        headers,
    })
}

fn header_value<'a>(head: &'a RequestHead, name: &str) -> Option<&'a str> {
    head.header(name)
}

fn parse_range(head: &RequestHead) -> Result<i64, ()> {
    let Some(value) = header_value(head, "range") else {
        return Ok(0);
    };
    let Some(spec) = value.strip_prefix("bytes=") else {
        return Err(());
    };
    if spec.contains(',') || spec.contains('-') && !spec.ends_with('-') {
        return Err(());
    }
    let Some(start) = spec.strip_suffix('-') else {
        return Err(());
    };
    if start.is_empty() || !start.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(());
    }
    let start = start.parse::<i64>().map_err(|_| ())?;
    Ok(start)
}

fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    if ferrox_core::foxy::octet_in(bytes, 0, b'%').is_none() {
        return Some(text.to_owned());
    }
    let mut out = Vec::with_capacity(bytes.len());
    let ptr: *mut u8 = out.as_mut_ptr();
    let mut written = 0usize;
    let mut at = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        if byte == b'%' {
            if at + 2 >= bytes.len() {
                return None;
            }
            let high = ferrox_core::hex::digit(bytes[at + 1])?;
            let low = ferrox_core::hex::digit(bytes[at + 2])?;
            // SAFETY: `written <= at < bytes.len()`, so the slot is inside the reserved window.
            unsafe { ptr.add(written).write((high << 4) | low) };
            written += 1;
            at += 3;
        } else {
            // SAFETY: `written <= at < bytes.len()`, so the slot is inside the reserved window.
            unsafe { ptr.add(written).write(byte) };
            written += 1;
            at += 1;
        }
    }
    // SAFETY: every written byte came from the input or a decoded escape, and the capacity is the input length.
    unsafe { out.set_len(written) };
    String::from_utf8(out).ok()
}

fn query_stripped(target: &str) -> &str {
    target.split_once('?').map_or(target, |(path, _)| path)
}

fn write_response(stream: &mut Connection, response: &Response) -> io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\n",
        response.status,
        reason(response.status)
    );
    let content_type = response.content_type.unwrap_or("text/plain; charset=utf-8");
    head.push_str("Content-Type: ");
    head.push_str(content_type);
    head.push_str("\r\n");
    if response.http_error {
        head.push_str("X-Content-Type-Options: nosniff\r\n");
    }
    head.push_str("Content-Length: ");
    head.push_str(&response.body.len().to_string());
    head.push_str("\r\n");
    if response.connection_close {
        head.push_str("Connection: close\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(response.body.as_bytes())?;
    stream.flush()
}

struct PeerIdentity {
    stable_id: String,
    computed_name: String,
}

enum Auth {
    Granted(PeerIdentity),
    Denied,
    NotEnabled,
}

fn authorize(map: &NetMap, local: SocketAddr, remote: SocketAddr) -> Auth {
    let Some(this) = map.this.as_ref() else {
        return Auth::Denied;
    };
    let remote_ip = remote.ip().to_canonical();
    let local_ip = local.ip().to_canonical();
    let Some(peer) = map
        .peers
        .values()
        .find(|peer| peer.addresses.contains(&remote_ip))
    else {
        return Auth::Denied;
    };
    let peer_send = map
        .peer_capabilities(remote_ip, local_ip)
        .iter()
        .any(|cap| cap.as_str() == CAP_FILE_SHARING_SEND);
    if peer.unsigned_peer_api_only || !(this.tags.is_empty() || peer_send) {
        return Auth::Denied;
    }
    if !this.has_capability(CAP_FILE_SHARING) {
        return Auth::NotEnabled;
    }
    let stable_id = peer.stable_id.clone();
    if stable_id.is_empty() || !validate_file_name(&stable_id) {
        return Auth::Denied;
    }
    let computed_name = peer.computed_name();
    Auth::Granted(PeerIdentity {
        stable_id,
        computed_name,
    })
}

fn map_error(error: &TaildropError, proto_major: u8) -> Response {
    let (status, message) = match error {
        TaildropError::InvalidFilename => (STATUS_BAD_REQUEST, "taildrop: invalid filename\n"),
        TaildropError::FileExists => (STATUS_CONFLICT, "taildrop: file already exists\n"),
        TaildropError::Canceled => (STATUS_FORBIDDEN, "taildrop: canceled by receiver\n"),
        TaildropError::Unavailable => (STATUS_FORBIDDEN, "taildrop not available\n"),
        _ => (STATUS_INTERNAL, "taildrop: receive failed\n"),
    };
    let mut response = Response::custom(status, message.to_owned());
    response.connection_close = proto_major == 1;
    response
}

pub(crate) struct PeerApiTap {
    state: Arc<Mutex<NetMap>>,
    manager: Arc<TaildropManager>,
}

impl PeerApiTap {
    pub(crate) fn new(state: Arc<Mutex<NetMap>>, manager: Arc<TaildropManager>) -> Self {
        Self { state, manager }
    }

    fn handle_request(
        &self,
        local: SocketAddr,
        remote: SocketAddr,
        head: &RequestHead,
        declared: Option<i64>,
        body: &mut dyn Read,
    ) -> Response {
        if !self.manager.enabled() {
            return Response::text(STATUS_FORBIDDEN, "taildrop not available\n");
        }
        let map = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let auth = authorize(&map, local, remote);
        drop(map);
        let peer = match auth {
            Auth::Granted(peer) => peer,
            Auth::Denied => return Response::text(STATUS_FORBIDDEN, "Taildrop access denied\n"),
            Auth::NotEnabled => {
                return Response::text(
                    STATUS_FORBIDDEN,
                    "file sharing not enabled by Tailscale admin\n",
                );
            }
        };
        let path = query_stripped(&head.target);
        let Some(escaped_name) = path.strip_prefix("/v0/put/") else {
            return Response::text(STATUS_BAD_REQUEST, "invalid path\n");
        };
        let Some(base_name) = percent_decode(escaped_name) else {
            return Response::text(STATUS_BAD_REQUEST, "taildrop: invalid filename\n");
        };
        match head.method.as_str() {
            "GET" => {
                if escaped_name.is_empty() {
                    let mut names = self.manager.partial_file_names(&peer.stable_id);
                    let mut out = String::from("[");
                    for (at, name) in names.drain(..).enumerate() {
                        if at > 0 {
                            out.push(',');
                        }
                        crate::json::write_string(&name, &mut out);
                    }
                    out.push_str("]\n");
                    Response::json(out)
                } else {
                    if !validate_file_name(&base_name) {
                        return Response::text(STATUS_BAD_REQUEST, "taildrop: invalid filename\n");
                    }
                    match self.manager.partial_checksums(&peer.stable_id, &base_name) {
                        Ok(body) => Response::json(body),
                        Err(error) => Response::text(STATUS_INTERNAL, format!("{error}\n")),
                    }
                }
            }
            "PUT" => {
                let Ok(offset) = parse_range(head) else {
                    return Response::text(STATUS_BAD_REQUEST, "invalid Range header\n");
                };
                let result = self.manager.put_file(
                    &peer.stable_id,
                    &peer.computed_name,
                    &base_name,
                    body,
                    offset,
                    declared,
                );
                match result {
                    Ok(()) => Response::json("{}\n".to_owned()),
                    Err(error) => {
                        let mut response = map_error(&error, head.proto_major);
                        if head.proto_major == 1 && !response.http_error {
                            response.connection_close = true;
                        }
                        response
                    }
                }
            }
            _ => Response::text(STATUS_METHOD_NOT_ALLOWED, "expected method GET or PUT\n"),
        }
    }
}

impl ServerTap for PeerApiTap {
    fn wants(&self, local: SocketAddr) -> bool {
        local.port() == PEERAPI_PORT
    }

    fn serve(&self, local: SocketAddr, remote: SocketAddr, mut stream: Connection) {
        let parsed = read_head(&mut stream);
        let (head, prefix) = match parsed {
            Ok(Some(head)) => head,
            Ok(None) => return,
            Err(_) => {
                let response = Response::text(STATUS_BAD_REQUEST, "invalid HTTP request\n");
                let _ = write_response(&mut stream, &response);
                return;
            }
        };
        let (mode, content_length_present) =
            if head.header("transfer-encoding").is_some_and(|value| {
                value
                    .to_ascii_lowercase()
                    .split(',')
                    .any(|part| part.trim() == "chunked")
            }) {
                if head.header("content-length").is_some() {
                    let response = Response::text(STATUS_BAD_REQUEST, "invalid request body\n");
                    let _ = write_response(&mut stream, &response);
                    return;
                }
                (
                    BodyMode::Chunked {
                        chunk_left: 0,
                        need_crlf: false,
                    },
                    false,
                )
            } else if let Some(value) = head.header("content-length") {
                if let Ok(length) = value.parse::<u64>() {
                    (BodyMode::Length(length), true)
                } else {
                    let response = Response::text(STATUS_BAD_REQUEST, "invalid Content-Length\n");
                    let _ = write_response(&mut stream, &response);
                    return;
                }
            } else {
                (BodyMode::Length(0), false)
            };
        let declared = if content_length_present {
            head.header("content-length")
                .and_then(|value| value.parse::<i64>().ok())
        } else if matches!(&mode, BodyMode::Chunked { .. }) {
            None
        } else {
            Some(0)
        };
        let mut body = BodyReader::new(&mut stream, prefix, mode);
        let mut response = self.handle_request(local, remote, &head, declared, &mut body);
        if response.body == "{}\n" && head.method == "PUT" && response.status == STATUS_OK {
            response.content_type = Some("text/plain; charset=utf-8");
        }
        body.write_response(&response);
        if head.method == "PUT" && response.status >= 400 {
            body.drain();
        }
    }
}

fn peer_api_target(peer: &NetNode) -> Option<SocketAddr> {
    peer.addresses.iter().find_map(|address| {
        peer.peerapi_port(address.is_ipv6())
            .map(|port| SocketAddr::new(*address, port))
    })
}

fn peer_has_capability(map: &NetMap, peer: &NetNode, capability: &str) -> bool {
    let Some(this) = map.this.as_ref() else {
        return false;
    };
    peer.addresses.iter().any(|peer_ip| {
        this.addresses
            .iter()
            .filter(|local_ip| local_ip.is_ipv6() == peer_ip.is_ipv6())
            .any(|local_ip| {
                map.peer_capabilities(*peer_ip, *local_ip)
                    .iter()
                    .any(|have| have == capability)
            })
    })
}

pub(crate) fn sender_target(
    map: &NetMap,
    peer_stable_id: &str,
    file_name: &str,
) -> Result<SocketAddr, TaildropError> {
    if !validate_file_name(file_name) {
        return Err(TaildropError::InvalidFilename);
    }
    let this = map
        .this
        .as_ref()
        .ok_or_else(|| TaildropError::Other("taildrop: not connected to the tailnet".to_owned()))?;
    if !this.has_capability(CAP_FILE_SHARING) {
        return Err(TaildropError::Other(
            "taildrop: file sharing not enabled by Tailscale admin".to_owned(),
        ));
    }
    let peer = map
        .peers
        .values()
        .find(|peer| peer.stable_id == peer_stable_id)
        .ok_or_else(|| {
            TaildropError::Other(format!("taildrop: peer not found: {peer_stable_id}"))
        })?;
    if !peer.hostinfo || peer.os == "tvOS" {
        return Err(TaildropError::Other(
            "taildrop: peer cannot receive files".to_owned(),
        ));
    }
    if this.user != peer.user && !peer_has_capability(map, peer, CAP_FILE_SHARING_TARGET) {
        return Err(TaildropError::Other(
            "taildrop: peer is not a permitted file target".to_owned(),
        ));
    }
    peer_api_target(peer)
        .ok_or_else(|| TaildropError::Other("taildrop: peer does not support peer API".to_owned()))
}

pub(crate) fn escape_path_segment(name: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(name.len());
    for &byte in name.as_bytes() {
        if byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'_' | b'.' | b'~' | b'$' | b'&' | b'+' | b':' | b'=' | b'@'
            )
        {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    out
}

pub(crate) fn authority(address: IpAddr, port: u16) -> String {
    match address {
        IpAddr::V4(address) => format!("{address}:{port}"),
        IpAddr::V6(address) => format!("[{address}]:{port}"),
    }
}

fn read_http_line<R: Read + ?Sized>(reader: &mut R, max: usize) -> io::Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(0) if line.is_empty() => return Ok(None),
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "HTTP line")),
            Ok(_) => {
                line.push(byte[0]);
                if line.ends_with(b"\r\n") {
                    line.truncate(line.len() - 2);
                    return Ok(Some(line));
                }
                if line.ends_with(b"\n") {
                    line.truncate(line.len() - 1);
                    return Ok(Some(line));
                }
                if line.len() > max {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "HTTP line is too large",
                    ));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

#[derive(Clone, Copy)]
enum ResponseMode {
    Length(u64),
    Chunked { chunk_left: u64, need_crlf: bool },
    Eof,
}

struct ResponseHead {
    status: u16,
    reason: String,
    mode: ResponseMode,
}

fn read_response_head<R: Read + ?Sized>(reader: &mut R) -> Result<ResponseHead, String> {
    let status_line = read_http_line(reader, 16 << 10)
        .map_err(|error| format!("taildrop: peer API response: {error}"))?
        .ok_or_else(|| "taildrop: peer API closed before responding".to_owned())?;
    let status_line = std::str::from_utf8(&status_line)
        .map_err(|_| "taildrop: peer API status line is not utf-8".to_owned())?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err("taildrop: peer API returned an invalid status line".to_owned());
    }
    let status = parts
        .next()
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| "taildrop: peer API returned an invalid status".to_owned())?;
    let reason = parts.next().unwrap_or("").trim().to_owned();
    let mut content_length = None;
    let mut chunked = false;
    for _ in 0..128 {
        let line = read_http_line(reader, 16 << 10)
            .map_err(|error| format!("taildrop: peer API response: {error}"))?
            .ok_or_else(|| "taildrop: peer API response headers ended early".to_owned())?;
        if line.is_empty() {
            break;
        }
        let line = String::from_utf8_lossy(&line);
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        match name.trim().to_ascii_lowercase().as_str() {
            "content-length" => {
                content_length = Some(
                    value
                        .trim()
                        .parse::<u64>()
                        .map_err(|_| "taildrop: peer API Content-Length".to_owned())?,
                );
            }
            "transfer-encoding" => {
                chunked = value
                    .split(',')
                    .any(|coding| coding.trim().eq_ignore_ascii_case("chunked"));
            }
            _ => {}
        }
    }
    let mode = if chunked {
        ResponseMode::Chunked {
            chunk_left: 0,
            need_crlf: false,
        }
    } else if let Some(length) = content_length {
        ResponseMode::Length(length)
    } else {
        ResponseMode::Eof
    };
    Ok(ResponseHead {
        status,
        reason,
        mode,
    })
}

struct ResponseBody<'a, R: Read + ?Sized> {
    reader: &'a mut R,
    mode: ResponseMode,
    done: bool,
}

impl<'a, R: Read + ?Sized> ResponseBody<'a, R> {
    fn new(reader: &'a mut R, mode: ResponseMode) -> Self {
        Self {
            reader,
            mode,
            done: false,
        }
    }

    fn read_chunked(&mut self, out: &mut [u8]) -> io::Result<usize> {
        loop {
            let ResponseMode::Chunked {
                mut chunk_left,
                mut need_crlf,
            } = self.mode
            else {
                return Ok(0);
            };
            if need_crlf {
                let mut crlf = [0u8; 2];
                self.reader.read_exact(&mut crlf)?;
                if crlf != *b"\r\n" {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "HTTP chunk terminator",
                    ));
                }
                need_crlf = false;
                self.mode = ResponseMode::Chunked {
                    chunk_left,
                    need_crlf,
                };
            }
            if chunk_left > 0 {
                let count = usize::try_from(chunk_left)
                    .unwrap_or(usize::MAX)
                    .min(out.len());
                let read = match self.reader.read(&mut out[..count]) {
                    Ok(0) => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "HTTP chunk data",
                        ));
                    }
                    Ok(read) => read,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error),
                };
                chunk_left -= read as u64;
                need_crlf = chunk_left == 0;
                self.mode = ResponseMode::Chunked {
                    chunk_left,
                    need_crlf,
                };
                return Ok(read);
            }
            let line = read_http_line(self.reader, 1024)?
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "HTTP chunk size"))?;
            let line = std::str::from_utf8(&line)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "HTTP chunk size"))?;
            let size_text = line.split(';').next().unwrap_or("").trim();
            if size_text.is_empty() || !size_text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP chunk size",
                ));
            }
            let size = u64::from_str_radix(size_text, 16)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "HTTP chunk size"))?;
            if size == 0 {
                loop {
                    let trailer = read_http_line(self.reader, 4096)?.ok_or_else(|| {
                        io::Error::new(io::ErrorKind::UnexpectedEof, "HTTP chunk trailer")
                    })?;
                    if trailer.is_empty() {
                        self.done = true;
                        return Ok(0);
                    }
                }
            }
            self.mode = ResponseMode::Chunked {
                chunk_left: size,
                need_crlf: false,
            };
        }
    }
}

impl<R: Read + ?Sized> Read for ResponseBody<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() || self.done {
            return Ok(0);
        }
        match self.mode {
            ResponseMode::Length(mut remaining) => {
                if remaining == 0 {
                    self.done = true;
                    return Ok(0);
                }
                let count = usize::try_from(remaining)
                    .unwrap_or(usize::MAX)
                    .min(out.len());
                loop {
                    match self.reader.read(&mut out[..count]) {
                        Ok(0) => {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "HTTP response body",
                            ));
                        }
                        Ok(read) => {
                            remaining -= read as u64;
                            self.mode = ResponseMode::Length(remaining);
                            if remaining == 0 {
                                self.done = true;
                            }
                            return Ok(read);
                        }
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                        Err(error) => return Err(error),
                    }
                }
            }
            ResponseMode::Eof => loop {
                match self.reader.read(out) {
                    Ok(0) => {
                        self.done = true;
                        return Ok(0);
                    }
                    Ok(read) => return Ok(read),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => return Err(error),
                }
            },
            ResponseMode::Chunked { .. } => self.read_chunked(out),
        }
    }
}

fn read_content(reader: &mut dyn Read, out: &mut [u8]) -> io::Result<usize> {
    loop {
        match reader.read(out) {
            Ok(read) => return Ok(read),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

fn read_block(reader: &mut dyn Read, out: &mut [u8]) -> usize {
    let mut got = 0;
    while got < out.len() {
        match reader.read(&mut out[got..]) {
            Ok(0) => break,
            Ok(read) => got += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    got
}

pub(crate) fn probe_resume<S: Read + Write + ?Sized>(
    stream: &mut S,
    host: &str,
    path: &str,
    content: &mut dyn Read,
) -> (i64, Vec<u8>) {
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ferrox\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    if stream.write_all(request.as_bytes()).is_err() || stream.flush().is_err() {
        return (0, Vec::new());
    }
    let Ok(head) = read_response_head(stream) else {
        return (0, Vec::new());
    };
    if head.status != STATUS_OK {
        return (0, Vec::new());
    }
    let body = ResponseBody::new(stream, head.mode);
    let mut probe = BufReader::new(body);
    let mut offset = 0i64;
    let mut prefix = Vec::new();
    loop {
        let mut line = Vec::new();
        match probe.by_ref().take(4097).read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        if line.len() > 4096 {
            break;
        }
        let Ok(text) = std::str::from_utf8(&line) else {
            break;
        };
        if text.trim().is_empty() {
            continue;
        }
        let Ok(document) = crate::json::parse(text) else {
            break;
        };
        let algorithm = document.get("algo").and_then(Json::as_str);
        if algorithm != Some("sha256") {
            break;
        }
        let Some(size) = document.get("size").and_then(Json::as_i64) else {
            break;
        };
        if size <= 0 || size as usize > BLOCK_SIZE {
            break;
        }
        let Some(checksum) = document.get("checksum").and_then(Json::as_str) else {
            break;
        };
        let size = size as usize;
        let mut block = vec![0u8; size];
        let got = read_block(content, &mut block);
        if got == 0 {
            break;
        }
        block.truncate(got);
        if got != size {
            prefix = block;
            break;
        }
        let digest = ring::digest::digest(&SHA256, &block);
        if hex(digest.as_ref()) != checksum {
            prefix = block;
            break;
        }
        offset = offset.saturating_add(i64::try_from(got).unwrap_or(i64::MAX));
    }
    (offset, prefix)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) fn upload_stream<S: Read + Write + ?Sized>(
    stream: &mut S,
    host: &str,
    path: &str,
    file_name: &str,
    offset: i64,
    prefix: &[u8],
    size: i64,
    content: &mut dyn Read,
    progress: &mut dyn FnMut(i64),
) -> Result<(), TaildropError> {
    let offset_u64 = u64::try_from(offset)
        .map_err(|_| TaildropError::Other("taildrop: invalid resume offset".to_owned()))?;
    let known_size = u64::try_from(size).ok();
    if let Some(total) = known_size
        && offset_u64 > total
    {
        return Err(TaildropError::Other(format!(
            "taildrop: send {file_name}: resume offset exceeds file size"
        )));
    }
    let mut request = format!(
        "PUT {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ferrox\r\nAccept: */*\r\nConnection: close\r\n"
    );
    if offset > 0 {
        request.push_str("Range: bytes=");
        request.push_str(&offset.to_string());
        request.push_str("-\r\n");
    }
    if let Some(total) = known_size {
        request.push_str("Content-Length: ");
        request.push_str(&(total - offset_u64).to_string());
        request.push_str("\r\n");
    } else {
        request.push_str("Transfer-Encoding: chunked\r\n");
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .map_err(|error| TaildropError::Other(format!("taildrop: send {file_name}: {error}")))?;
    progress(offset);
    let mut prefix_at = 0usize;
    let mut buffer = vec![0u8; 32 << 10];
    if let Some(total) = known_size {
        let remaining = total - offset_u64;
        let mut sent = 0u64;
        while sent < remaining {
            let want = usize::try_from((remaining - sent).min(buffer.len() as u64))
                .unwrap_or(buffer.len());
            let count = if prefix_at < prefix.len() {
                let count = (prefix.len() - prefix_at).min(want);
                stream
                    .write_all(&prefix[prefix_at..prefix_at + count])
                    .map_err(|error| {
                        TaildropError::Other(format!("taildrop: send {file_name}: {error}"))
                    })?;
                prefix_at += count;
                count
            } else {
                let count = read_content(content, &mut buffer[..want]).map_err(|error| {
                    TaildropError::Other(format!("taildrop: send {file_name}: {error}"))
                })?;
                if count == 0 {
                    return Err(TaildropError::Other(format!(
                        "taildrop: send {file_name}: unexpected end of file"
                    )));
                }
                stream.write_all(&buffer[..count]).map_err(|error| {
                    TaildropError::Other(format!("taildrop: send {file_name}: {error}"))
                })?;
                count
            };
            sent += count as u64;
            progress(offset.saturating_add(i64::try_from(sent).unwrap_or(i64::MAX)));
        }
    } else {
        let mut sent = 0u64;
        loop {
            let count = if prefix_at < prefix.len() {
                let count = (prefix.len() - prefix_at).min(buffer.len());
                stream
                    .write_all(format!("{count:x}\r\n").as_bytes())
                    .and_then(|()| stream.write_all(&prefix[prefix_at..prefix_at + count]))
                    .and_then(|()| stream.write_all(b"\r\n"))
                    .map_err(|error| {
                        TaildropError::Other(format!("taildrop: send {file_name}: {error}"))
                    })?;
                prefix_at += count;
                count
            } else {
                let count = read_content(content, &mut buffer).map_err(|error| {
                    TaildropError::Other(format!("taildrop: send {file_name}: {error}"))
                })?;
                if count == 0 {
                    break;
                }
                stream
                    .write_all(format!("{count:x}\r\n").as_bytes())
                    .and_then(|()| stream.write_all(&buffer[..count]))
                    .and_then(|()| stream.write_all(b"\r\n"))
                    .map_err(|error| {
                        TaildropError::Other(format!("taildrop: send {file_name}: {error}"))
                    })?;
                count
            };
            sent += count as u64;
            progress(offset.saturating_add(i64::try_from(sent).unwrap_or(i64::MAX)));
        }
        stream.write_all(b"0\r\n\r\n").map_err(|error| {
            TaildropError::Other(format!("taildrop: send {file_name}: {error}"))
        })?;
    }
    stream
        .flush()
        .map_err(|error| TaildropError::Other(format!("taildrop: send {file_name}: {error}")))?;
    let head = read_response_head(stream)
        .map_err(|error| TaildropError::Other(format!("taildrop: send {file_name}: {error}")))?;
    let mut body = ResponseBody::new(stream, head.mode);
    if head.status != STATUS_OK {
        let mut message = Vec::new();
        let _ = (&mut body).take(1024).read_to_end(&mut message);
        let message = String::from_utf8_lossy(&message);
        let message = message.trim();
        if message == "taildrop: canceled by receiver" {
            return Err(TaildropError::Canceled);
        }
        let status = if head.reason.is_empty() {
            head.status.to_string()
        } else {
            format!("{} {}", head.status, head.reason)
        };
        return Err(TaildropError::Other(format!(
            "taildrop: send {file_name}: peer responded {status}: {message}"
        )));
    }
    io::copy(&mut body, &mut io::sink())
        .map_err(|error| TaildropError::Other(format!("taildrop: send {file_name}: {error}")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    fn temp_dir(name: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ferrox-taildrop-{name}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn validates_names_and_increments_without_overwriting() {
        assert!(!validate_file_name(""));
        assert!(!validate_file_name("."));
        assert!(!validate_file_name(".."));
        assert!(!validate_file_name("a/b"));
        assert!(!validate_file_name("a\\b"));
        assert!(!validate_file_name("x.partial"));
        assert!(!validate_file_name("x.deleted"));
        assert!(validate_file_name("photo.jpg"));
        assert_eq!(next_file_name("photo.jpg"), "photo (1).jpg");
        assert_eq!(next_file_name("photo (1).jpg"), "photo (2).jpg");
        assert_eq!(next_file_name("photo (9).jpg"), "photo (10).jpg");
        assert_eq!(next_file_name("archive.tar.gz"), "archive (1).tar.gz");
        assert_eq!(next_file_name("README"), "README (1)");
        assert_eq!(next_file_name(".bashrc"), ".bashrc (1)");
        assert_eq!(next_file_name("file (0).txt"), "file (0) (1).txt");
    }

    #[test]
    fn receives_lists_opens_and_deletes_files() {
        let dir = temp_dir("inbox");
        let manager = TaildropManager::new(&dir, true);
        let mut body = &b"hello world"[..];
        manager
            .put_file("n123", "peer", "greeting.txt", &mut body, 0, Some(11))
            .unwrap();
        let inbox = manager.inbox();
        assert_eq!(inbox.files.len(), 1);
        assert_eq!(inbox.files[0].name, "greeting.txt");
        assert_eq!(inbox.files[0].size, 11);
        assert_eq!(inbox.files[0].sender_name, "peer");
        assert_eq!(manager.waiting_file_count(), 1);
        assert_eq!(manager.unread_file_count(), 1);
        let (mut file, size) = manager.open_file("greeting.txt").unwrap();
        assert_eq!(size, 11);
        let mut content = String::new();
        file.read_to_string(&mut content).unwrap();
        assert_eq!(content, "hello world");
        manager.mark_inbox_read();
        assert_eq!(manager.unread_file_count(), 0);
        manager.delete_file("greeting.txt").unwrap();
        assert_eq!(manager.inbox().files.len(), 0);
        assert_eq!(manager.waiting_file_count(), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn collision_keeps_distinct_contents_and_dedupes_identical_ones() {
        let dir = temp_dir("collision");
        let manager = TaildropManager::new(&dir, true);
        let mut first = &b"one"[..];
        let mut second = &b"two"[..];
        let mut again = &b"one"[..];
        manager
            .put_file("n1", "peer", "file.txt", &mut first, 0, Some(3))
            .unwrap();
        manager
            .put_file("n1", "peer", "file.txt", &mut second, 0, Some(3))
            .unwrap();
        manager
            .put_file("n2", "peer2", "file.txt", &mut again, 0, Some(3))
            .unwrap();
        let files = manager.inbox().files;
        assert_eq!(files.len(), 2);
        assert!(files.iter().any(|file| file.name == "file.txt"));
        assert!(files.iter().any(|file| file.name == "file (1).txt"));
        assert_eq!(manager.total_received(), 3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resumes_partial_offsets_and_reports_checksums() {
        let dir = temp_dir("resume");
        let manager = TaildropManager::new(&dir, true);
        let partial = dir.join("big.bin.n1.partial");
        fs::create_dir_all(&dir).unwrap();
        fs::write(&partial, b"abc").unwrap();
        assert_eq!(manager.partial_file_names("n1"), ["big.bin.n1.partial"]);
        let checksums = manager.partial_checksums("n1", "big.bin").unwrap();
        assert_eq!(
            checksums,
            "{\"checksum\":\"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\",\"algo\":\"sha256\",\"size\":3}\n"
        );
        let mut rest = &b"def"[..];
        manager
            .put_file("n1", "peer", "big.bin", &mut rest, 3, Some(3))
            .unwrap();
        let (mut file, size) = manager.open_file("big.bin").unwrap();
        assert_eq!(size, 6);
        let mut content = String::new();
        file.read_to_string(&mut content).unwrap();
        assert_eq!(content, "abcdef");
        let mut bad = &b"x"[..];
        let error = manager
            .put_file("n1", "peer", "bad.bin", &mut bad, 1, Some(1))
            .unwrap_err();
        assert!(matches!(error, TaildropError::OffsetOutOfRange(1)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn disabled_manager_refuses_receive_but_keeps_existing_inbox() {
        let dir = temp_dir("disabled");
        let manager = TaildropManager::new(&dir, false);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("old.txt"), b"old").unwrap();
        let mut body = &b"new"[..];
        assert_eq!(
            manager
                .put_file("n1", "peer", "new.txt", &mut body, 0, Some(3))
                .unwrap_err(),
            TaildropError::Unavailable
        );
        assert_eq!(manager.inbox().files[0].name, "old.txt");
        let (_, size) = manager.open_file("old.txt").unwrap();
        assert_eq!(size, 3);
        manager.delete_file("old.txt").unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cancels_receiving() {
        let dir = temp_dir("cancel");
        let manager = TaildropManager::new(&dir, true);
        let mut slow = SlowReader {
            data: b"abcdef".to_vec(),
            at: 0,
            manager: Arc::clone(&manager),
        };
        let error = manager
            .put_file("n1", "peer", "slow.bin", &mut slow, 0, Some(6))
            .unwrap_err();
        assert_eq!(error, TaildropError::Canceled);
        assert!(!dir.join("slow.bin.n1.partial").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    struct SlowReader {
        data: Vec<u8>,
        at: usize,
        manager: Arc<TaildropManager>,
    }

    impl Read for SlowReader {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            self.manager.cancel_receiving("n1", "slow.bin");
            let remaining = self.data.len() - self.at;
            let count = remaining.min(out.len()).min(2);
            out[..count].copy_from_slice(&self.data[self.at..self.at + count]);
            self.at += count;
            Ok(count)
        }
    }

    #[test]
    fn path_decoding_and_range_rules_match_the_protocol() {
        assert_eq!(percent_decode("a%20b.txt").as_deref(), Some("a b.txt"));
        assert_eq!(percent_decode("bad%2").as_deref(), None);
        let head = |target: &str, range: Option<&str>| {
            let mut headers = Vec::new();
            if let Some(range) = range {
                headers.push(("range".to_owned(), range.to_owned()));
            }
            RequestHead {
                method: "PUT".to_owned(),
                target: target.to_owned(),
                proto_major: 1,
                headers,
            }
        };
        assert_eq!(parse_range(&head("/v0/put/a", None)), Ok(0));
        assert_eq!(parse_range(&head("/v0/put/a", Some("bytes=5-"))), Ok(5));
        assert!(parse_range(&head("/v0/put/a", Some("bytes=0-5"))).is_err());
        assert!(parse_range(&head("/v0/put/a", Some("bytes=-5"))).is_err());
        assert!(parse_range(&head("/v0/put/a", Some("bytes=1-2,3-4"))).is_err());
    }

    #[test]
    fn request_head_accepts_only_http_1_0_and_1_1() {
        assert!(parse_head("PUT /v0/put/a HTTP/1.0\r\nHost: x").is_ok());
        assert!(parse_head("PUT /v0/put/a HTTP/1.1\r\nHost: x").is_ok());
        for version in ["HTTP/1.2", "HTTP/1.01", "HTTP/2.0", "HTTP/1"] {
            assert!(
                parse_head(&format!("PUT /v0/put/a {version}\r\nHost: x")).is_err(),
                "{version}"
            );
        }
    }

    #[test]
    fn partial_checksums_rejects_invalid_sender_ids() {
        let dir = temp_dir("sender-id");
        let manager = TaildropManager::new(&dir, true);
        assert_eq!(
            manager.partial_checksums("../escape", "file.bin"),
            Err(TaildropError::InvalidFilename)
        );
        assert_eq!(
            manager.partial_checksums("n1", "../escape"),
            Err(TaildropError::InvalidFilename)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn probe_rejects_an_unterminated_oversized_line() {
        let mut response = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        response.extend(std::iter::repeat_n(b'x', 5000));
        let mut stream = Scripted::new(&response);
        let mut content = io::Cursor::new(vec![b'a'; 10]);
        assert_eq!(
            probe_resume(&mut stream, "host", "/v0/put/x", &mut content),
            (0, Vec::new())
        );
        assert_eq!(content.position(), 0);
    }

    struct Scripted {
        response: io::Cursor<Vec<u8>>,
        request: Vec<u8>,
    }

    impl Scripted {
        fn new(response: &[u8]) -> Self {
            Self {
                response: io::Cursor::new(response.to_vec()),
                request: Vec::new(),
            }
        }
    }

    impl Read for Scripted {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            self.response.read(out)
        }
    }

    impl Write for Scripted {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.request.extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn checksum(data: &[u8]) -> String {
        hex(ring::digest::digest(&SHA256, data).as_ref())
    }

    #[test]
    fn escapes_path_segments_like_the_reference() {
        assert_eq!(escape_path_segment("photo.jpg"), "photo.jpg");
        assert_eq!(escape_path_segment("a b.txt"), "a%20b.txt");
        assert_eq!(escape_path_segment("a/b?c#d"), "a%2Fb%3Fc%23d");
        assert_eq!(escape_path_segment("é"), "%C3%A9");
        assert_eq!(escape_path_segment("~$&+:=@-_.*"), "~$&+:=@-_.%2A");
        assert_eq!(
            authority("192.0.2.1".parse().unwrap(), 41112),
            "192.0.2.1:41112"
        );
        assert_eq!(authority("::1".parse().unwrap(), 41112), "[::1]:41112");
    }

    #[test]
    fn parses_length_chunked_and_eof_responses() {
        for (response, expected) in [
            (
                &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"[..],
                &b"hello"[..],
            ),
            (
                &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"[..],
                &b"abcde"[..],
            ),
            (&b"HTTP/1.1 200 OK\r\n\r\nhello"[..], &b"hello"[..]),
        ] {
            let mut stream = Scripted::new(response);
            let head = read_response_head(&mut stream).unwrap();
            assert_eq!(head.status, 200);
            let mut body = ResponseBody::new(&mut stream, head.mode);
            let mut got = Vec::new();
            body.read_to_end(&mut got).unwrap();
            assert_eq!(got, expected);
        }
    }

    #[test]
    fn probe_resumes_at_the_first_mismatched_block() {
        let first = vec![b'a'; BLOCK_SIZE];
        let second = vec![b'b'; BLOCK_SIZE];
        let response = format!(
            "HTTP/1.1 200 OK\r\n\r\n{{\"algo\":\"sha256\",\"size\":{},\"checksum\":\"{}\"}}\n{{\"algo\":\"sha256\",\"size\":{},\"checksum\":\"{}\"}}\n",
            BLOCK_SIZE,
            checksum(&first),
            BLOCK_SIZE,
            checksum(b"wrong"),
        );
        let mut stream = Scripted::new(response.as_bytes());
        let mut content = io::Cursor::new([first.clone(), second.clone()].concat());
        let (offset, prefix) =
            probe_resume(&mut stream, "192.0.2.1:41112", "/v0/put/x", &mut content);
        assert_eq!(offset, i64::try_from(BLOCK_SIZE).unwrap());
        assert_eq!(prefix, second);
        assert_eq!(content.position(), (BLOCK_SIZE * 2) as u64);
    }

    #[test]
    fn probe_keeps_a_partial_block_and_falls_back_on_errors() {
        let response = format!(
            "HTTP/1.1 200 OK\r\n\r\n{{\"algo\":\"sha256\",\"size\":{},\"checksum\":\"{}\"}}\n",
            BLOCK_SIZE,
            checksum(b"x"),
        );
        let mut stream = Scripted::new(response.as_bytes());
        let mut content = io::Cursor::new(vec![b'a'; 15]);
        let (offset, prefix) = probe_resume(&mut stream, "host", "/v0/put/x", &mut content);
        assert_eq!(offset, 0);
        assert_eq!(prefix, vec![b'a'; 15]);
        assert_eq!(content.position(), 15);

        let mut stream = Scripted::new(b"HTTP/1.1 500 no\r\n\r\n");
        let mut content = io::Cursor::new(vec![b'a'; 10]);
        assert_eq!(
            probe_resume(&mut stream, "host", "/v0/put/x", &mut content),
            (0, Vec::new())
        );
        assert_eq!(content.position(), 0);
    }

    #[test]
    fn upload_sends_range_and_the_remaining_bytes() {
        let mut stream = Scripted::new(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let mut content = io::Cursor::new(b"abcdefgh".to_vec());
        let mut progress = Vec::new();
        upload_stream(
            &mut stream,
            "192.0.2.1:41112",
            "/v0/put/file.txt",
            "file.txt",
            10,
            b"XY",
            20,
            &mut content,
            &mut |sent| progress.push(sent),
        )
        .unwrap();
        let request = String::from_utf8(stream.request).unwrap();
        assert!(request.starts_with("PUT /v0/put/file.txt HTTP/1.1\r\nHost: 192.0.2.1:41112\r\n"));
        assert!(request.contains("Range: bytes=10-\r\n"));
        assert!(request.contains("Content-Length: 10\r\n"));
        assert!(request.ends_with("\r\n\r\nXYabcdefgh"));
        assert_eq!(progress, [10, 12, 20]);
    }

    #[test]
    fn upload_streams_unknown_sizes_with_chunks() {
        let mut stream = Scripted::new(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let mut content = io::Cursor::new(b"abc".to_vec());
        upload_stream(
            &mut stream,
            "host",
            "/v0/put/x",
            "x",
            0,
            &[],
            -1,
            &mut content,
            &mut |_| {},
        )
        .unwrap();
        let request = String::from_utf8(stream.request).unwrap();
        assert!(request.contains("Transfer-Encoding: chunked\r\n"));
        assert!(request.ends_with("\r\n\r\n3\r\nabc\r\n0\r\n\r\n"));
    }

    fn sender_map(peer_user: i64, hostinfo: bool, os: &str) -> NetMap {
        let mut map = NetMap::default();
        map.this = Some(NetNode {
            user: Some(1),
            capabilities: vec![CAP_FILE_SHARING.to_owned()],
            addresses: vec!["192.0.2.1".parse().unwrap()],
            ..NetNode::default()
        });
        let peer = NetNode {
            stable_id: "n2".to_owned(),
            user: Some(peer_user),
            hostinfo,
            os: os.to_owned(),
            addresses: vec!["192.0.2.2".parse().unwrap()],
            services: vec![("peerapi4".to_owned(), PEERAPI_PORT)],
            ..NetNode::default()
        };
        map.peers.insert(2, peer);
        map
    }

    #[test]
    fn sender_requires_sharing_and_a_reachable_peer_api() {
        let map = sender_map(1, true, "linux");
        assert_eq!(
            sender_target(&map, "n2", "photo.jpg"),
            Ok(SocketAddr::from(([192, 0, 2, 2], PEERAPI_PORT)))
        );
        assert_eq!(
            sender_target(&map, "n2", "bad/name"),
            Err(TaildropError::InvalidFilename)
        );
        assert!(matches!(
            sender_target(&map, "missing", "photo.jpg"),
            Err(TaildropError::Other(message)) if message.contains("peer not found")
        ));
        assert!(matches!(
            sender_target(&sender_map(1, true, "tvOS"), "n2", "photo.jpg"),
            Err(TaildropError::Other(message)) if message.contains("cannot receive")
        ));
        assert!(matches!(
            sender_target(&sender_map(1, false, "linux"), "n2", "photo.jpg"),
            Err(TaildropError::Other(message)) if message.contains("cannot receive")
        ));
        assert!(matches!(
            sender_target(&sender_map(2, true, "linux"), "n2", "photo.jpg"),
            Err(TaildropError::Other(message)) if message.contains("permitted file target")
        ));
        let mut shared = sender_map(2, true, "linux");
        shared
            .apply(
                &crate::json::parse(&format!(
                    r#"{{"PacketFilter":[{{"SrcIPs":["192.0.2.2"],"CapGrant":[{{"Dsts":["192.0.2.1"],"Caps":["{CAP_FILE_SHARING_TARGET}"]}}]}}]}}"#
                ))
                .unwrap(),
            )
            .unwrap();
        assert_eq!(
            sender_target(&shared, "n2", "photo.jpg"),
            Ok(SocketAddr::from(([192, 0, 2, 2], PEERAPI_PORT)))
        );
        let mut no_services = sender_map(1, true, "linux");
        no_services.peers.get_mut(&2).unwrap().services.clear();
        assert!(matches!(
            sender_target(&no_services, "n2", "photo.jpg"),
            Err(TaildropError::Other(message)) if message.contains("peer API")
        ));
        let mut no_sharing = sender_map(1, true, "linux");
        no_sharing.this.as_mut().unwrap().capabilities.clear();
        assert!(matches!(
            sender_target(&no_sharing, "n2", "photo.jpg"),
            Err(TaildropError::Other(message)) if message.contains("file sharing not enabled")
        ));
    }

    #[test]
    fn upload_maps_cancel_and_short_body_errors() {
        let mut stream =
            Scripted::new(b"HTTP/1.1 409 Conflict\r\n\r\ntaildrop: canceled by receiver");
        let mut content = io::Cursor::new(Vec::new());
        assert_eq!(
            upload_stream(
                &mut stream,
                "host",
                "/v0/put/x",
                "x",
                0,
                &[],
                0,
                &mut content,
                &mut |_| {},
            ),
            Err(TaildropError::Canceled)
        );

        let mut stream = Scripted::new(b"HTTP/1.1 200 OK\r\n\r\n");
        let mut content = io::Cursor::new(b"ab".to_vec());
        let error = upload_stream(
            &mut stream,
            "host",
            "/v0/put/x",
            "x",
            0,
            &[],
            4,
            &mut content,
            &mut |_| {},
        )
        .unwrap_err();
        assert!(
            matches!(error, TaildropError::Other(message) if message.contains("unexpected end of file"))
        );
    }
}

#[cfg(test)]
mod percent_cost {
    fn old_digit(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }

    fn old_decode(text: &str) -> Option<String> {
        let bytes = text.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut at = 0;
        while at < bytes.len() {
            if bytes[at] == b'%' {
                if at + 2 >= bytes.len() {
                    return None;
                }
                let high = old_digit(bytes[at + 1])?;
                let low = old_digit(bytes[at + 2])?;
                out.push((high << 4) | low);
                at += 3;
            } else {
                out.push(bytes[at]);
                at += 1;
            }
        }
        String::from_utf8(out).ok()
    }

    #[inline(never)]
    fn percent_fast(text: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                super::percent_decode(std::hint::black_box(text))
                    .map_or(0, |decoded| decoded.len()),
            );
        }
        total
    }

    #[inline(never)]
    fn percent_old(text: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                old_decode(std::hint::black_box(text)).map_or(0, |decoded| decoded.len()),
            );
        }
        total
    }

    #[test]
    fn the_taildrop_percent_decode_costs_the_run() {
        let plain = "a-plain-taildrop-file-name-with-no-escape".repeat(4);
        assert_eq!(percent_fast(&plain, 4), percent_old(&plain, 4));
        let escaped = "a%20b%2Fc%3Dd%2Ee".repeat(16);
        assert_eq!(percent_fast(&escaped, 4), percent_old(&escaped, 4));
        for text in [
            "",
            "%",
            "%2",
            "%2G",
            "%zz",
            "a%2fb",
            "a%2Fb",
            "%E2%82%AC",
            "%FF",
            "é",
            "a?b",
        ] {
            assert_eq!(super::percent_decode(text), old_decode(text), "{text:?}");
        }
        let alphabet = ['%', '2', 'F', 'g', '+', 'a'];
        let mut buf = String::new();
        for len in 0..=4usize {
            let count = alphabet.len().pow(u32::try_from(len).expect("fits"));
            for code in 0..count {
                let mut rest = code;
                buf.clear();
                for _ in 0..len {
                    buf.push(alphabet[rest % alphabet.len()]);
                    rest /= alphabet.len();
                }
                assert_eq!(super::percent_decode(&buf), old_decode(&buf), "{buf:?}");
            }
        }
    }
}

#[cfg(test)]
mod head_cost {
    #[inline(never)]
    fn head_old(buffer: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                std::hint::black_box(buffer)
                    .windows(4)
                    .position(|window| window == b"\r\n\r\n")
                    .unwrap_or(0),
            );
        }
        total
    }

    #[inline(never)]
    fn head_new(buffer: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                ferrox_core::foxy::head_end(std::hint::black_box(buffer)).unwrap_or(0),
            );
        }
        total
    }

    #[test]
    fn the_taildrop_head_scan_costs_the_word_scan() {
        let head = b"PUT /taildrop/file HTTP/1.1\r\nHost: node.example.ts.net\r\nContent-Length: 128\r\nConnection: keep-alive\r\nCache-Control: no-store\r\nX-Tailscale-Request-Id: 0123456789abcdef\r\n\r\nbody";
        assert_eq!(head_old(head, 4), head_new(head, 4));
        for length in 0..head.len() {
            assert_eq!(
                head_old(&head[..length], 1),
                head_new(&head[..length], 1),
                "{length}"
            );
        }
        assert_eq!(head_old(head, 64), head_new(head, 64));
    }
}
