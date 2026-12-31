//! One TLS connection per call: the plane is too sparse to pool, and the codec is provable over a pipe.

use crate::conn::Connection;
use crate::foxy_challenge::{self, Jar};
use ferrox_core::foxy::account::{self, Signed};
use ferrox_core::foxy::{Failure, Pass, edge_peer};
use ferrox_core::tls::{TlsConfig, TlsProvider as _};
use std::borrow::Cow;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const IO_TIMEOUT: Duration = Duration::from_secs(20);
const ASK_TIMEOUT: Duration = Duration::from_secs(60);
pub(crate) const USER_AGENT: &str = "MozillaVPN/2.35.0 (sys:linux; iap:true)";
pub(crate) const JSON_ACCEPT: &str = "application/json";
const MAX_HEAD: usize = 16 * 1024;
pub(crate) const MAX_HEADER_BLOCK: usize = 262_144;
const TOKEN_FILE_CAP: usize = 64 * 1024;
/// The one-shot reply body cap; the relay streams its body instead.
pub(crate) const MAX_BODY: usize = 1024 * 1024;
/// The default response body read chunk when the caller does not limit it.
pub(crate) const DEFAULT_READ_CHUNK: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Denied {
    /// The access token or the account is not accepted: sign in again.
    Token,
    /// The account is not allowed to ask right now, with the seconds it named before it will answer (0 when it said nothing).
    Quota(u64),
    /// The edge is asking for a client it considers a bot. Named, not guessed.
    Challenged(u16),
    /// The plane could not be reached at all, with the phase that gave up.
    Unreachable(String),
    /// The grant was accepted but the pass minted from it was refused: an entitlement or device refusal, not a dead session.
    Pass,
    /// Anything else, with the status it came back as.
    Other(u16),
}

impl std::fmt::Display for Denied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Token => f.write_str("the account token was refused"),
            Self::Quota(0) => f.write_str("the account has no quota left"),
            Self::Quota(wait) => write!(f, "the account plane asked to wait {wait}s"),
            Self::Challenged(status) => {
                write!(f, "the edge answered {status} and asked for a challenge")
            }
            Self::Unreachable(why) => write!(f, "the account plane is unreachable: {why}"),
            Self::Pass => {
                f.write_str("the pass was refused for an accepted grant: check the VPN entitlement or device list")
            }
            Self::Other(status) => write!(f, "the account plane answered {status}"),
        }
    }
}

impl Denied {
    /// The statuses that mean the same thing whatever the body said.
    #[must_use]
    pub(crate) fn of(status: u16) -> Option<Self> {
        match status {
            401 | 403 => Some(Self::Token),
            406 => Some(Self::Challenged(status)),
            429 => Some(Self::Quota(0)),
            _ => None,
        }
    }

    /// The one refusal that makes the stored grant dead: the credential itself, not the plane's mood.
    #[must_use]
    pub(crate) fn is_final(&self) -> bool {
        matches!(self, Self::Token)
    }

    /// Whether asking again can change the answer: a dead credential and a pass refused for an accepted grant cannot.
    #[must_use]
    pub(crate) fn is_retryable(&self) -> bool {
        !matches!(self, Self::Token | Self::Pass)
    }

    /// The seconds the plane asked to wait before answering again, when it named any.
    #[must_use]
    pub(crate) fn retry_after(&self) -> u64 {
        match self {
            Self::Quota(wait) => *wait,
            _ => 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Auth {
    pub(crate) access_token: String,
    pub(crate) refresh_token: String,
    pub(crate) expires_at: u64,
}

impl Auth {
    #[must_use]
    pub(crate) fn valid_at(&self, now: u64) -> bool {
        self.expires_at.saturating_sub(now) > 60
    }
}

/// The grant one process leaves the next, and a sign-in stopped at two-factor, so a password is asked for once rather than per launch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Session {
    pub(crate) email: String,
    pub(crate) auth: Option<Auth>,
    pub(crate) pending: Option<String>,
    pub(crate) pending_method: Option<String>,
}

/// The one file that spares a launch `FxA`'s sign-in: the email it belongs to is stored with the grant, so a different account never resumes the last one's session.
#[derive(Debug, Clone)]
pub(crate) struct TokenFile {
    path: std::path::PathBuf,
    email: String,
}

fn ensure_parent_dir(path: &std::path::Path) -> bool {
    let Some(dir) = path.parent() else {
        return true;
    };
    let mut ancestor: Option<&std::path::Path> = Some(dir);
    while let Some(current) = ancestor {
        if current
            .symlink_metadata()
            .is_ok_and(|meta| meta.file_type().is_symlink())
        {
            // macOS system links (/var -> /private/var, /tmp -> /private/tmp) resolve to their canonical twin; anything else is a plant.
            let system_link = std::fs::canonicalize(current).is_ok_and(|real| {
                real.to_string_lossy() == format!("/private{}", current.display())
            });
            if !system_link {
                eprintln!(
                    "foxy: refusing to write the session through a symlinked directory: {}",
                    current.display()
                );
                return false;
            }
        }
        ancestor = current.parent();
    }
    #[cfg(unix)]
    let existed = dir.exists();
    let _ = std::fs::create_dir_all(dir);
    #[cfg(unix)]
    if !existed {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    crate::ownership::hand_back(dir);
    true
}

impl TokenFile {
    #[must_use]
    pub(crate) fn new(path: &str, email: &str) -> Option<Self> {
        let email = normalize_identity(email);
        // A grant is bound to the account it was written for: a file with no account to bind it to is a sign-in, not a resume.
        if path.is_empty() || email.is_empty() {
            return None;
        }
        Some(Self {
            path: std::path::PathBuf::from(path),
            email,
        })
    }

    /// A file for another account, an unreadable file and a file with neither a grant nor a pending sign-in all read as no session.
    pub(crate) fn load(&self) -> Option<Session> {
        let mut raw = Vec::new();
        std::fs::File::open(&self.path)
            .ok()?
            .take((TOKEN_FILE_CAP + 1) as u64)
            .read_to_end(&mut raw)
            .ok()?;
        if raw.len() > TOKEN_FILE_CAP {
            return None;
        }
        let text = String::from_utf8(raw).ok()?;
        let doc = crate::json::parse(&text).ok()?;
        let field = |key: &str| {
            doc.get(key)
                .and_then(crate::json::Json::as_str)
                .map(str::to_owned)
        };
        let email = field("email").unwrap_or_default();
        if !email.eq_ignore_ascii_case(&self.email) {
            return None;
        }
        let access = field("access_token").filter(|token| !token.is_empty());
        let refresh = field("refresh_token").filter(|token| !token.is_empty());
        let auth = (access.is_some() || refresh.is_some()).then(|| Auth {
            access_token: access.unwrap_or_default(),
            refresh_token: refresh.unwrap_or_default(),
            expires_at: doc
                .get("expires_at")
                .and_then(crate::json::Json::as_u32)
                .map_or(0, u64::from),
        });
        let pending = field("pending_session").filter(|session| !session.is_empty());
        let pending_method = field("pending_method").filter(|method| !method.is_empty());
        (auth.is_some() || pending.is_some()).then_some(Session {
            email,
            auth,
            pending,
            pending_method,
        })
    }

    /// Best-effort and owner-only: a session that cannot be written costs the next launch a sign-in, which is a line, not a failed lane.
    pub(crate) fn save(&self, auth: Option<&Auth>, pending: Option<&str>) -> bool {
        self.save_pending(auth, pending, None)
    }

    fn save_pending(
        &self,
        auth: Option<&Auth>,
        pending: Option<&str>,
        pending_method: Option<&str>,
    ) -> bool {
        self.save_pending_checked(auth, pending, pending_method, None)
    }

    fn save_pending_checked(
        &self,
        auth: Option<&Auth>,
        pending: Option<&str>,
        pending_method: Option<&str>,
        expected_refresh: Option<&str>,
    ) -> bool {
        use crate::json::{self, Json};
        if !ensure_parent_dir(&self.path) {
            return false;
        }
        let Some(_lock) = self.lock_file() else {
            eprintln!("foxy: cannot lock the session at {}", self.path.display());
            return false;
        };
        if expected_refresh.is_some_and(|expected| {
            self.load()
                .and_then(|session| session.auth)
                .is_some_and(|auth| {
                    !auth.refresh_token.is_empty() && auth.refresh_token != expected
                })
        }) {
            return true;
        }
        let mut pairs = vec![("email".to_owned(), Json::Str(self.email.clone()))];
        if let Some(auth) = auth {
            pairs.push((
                "access_token".to_owned(),
                Json::Str(auth.access_token.clone()),
            ));
            pairs.push((
                "refresh_token".to_owned(),
                Json::Str(auth.refresh_token.clone()),
            ));
            let expires_at = u32::try_from(auth.expires_at).unwrap_or(u32::MAX);
            pairs.push(("expires_at".to_owned(), Json::Num(f64::from(expires_at))));
        }
        if let Some(pending) = pending {
            pairs.push(("pending_session".to_owned(), Json::Str(pending.to_owned())));
            if let Some(method) = pending_method {
                pairs.push(("pending_method".to_owned(), Json::Str(method.to_owned())));
            }
        }
        let mut text = String::new();
        json::write(&Json::Obj(pairs), &mut text);
        if text.len() > TOKEN_FILE_CAP {
            eprintln!("foxy: the session is too large to store");
            return false;
        }
        // A lane beside this one may read the file at any moment: a rename shows it the old grant or the new one, never half of either.
        let mut opened = None;
        for _ in 0..8 {
            let mut raw = [0u8; 8];
            if getrandom::fill(&mut raw).is_err() {
                eprintln!("foxy: no randomness for the session file name");
                return false;
            }
            let mut temp = self.path.clone().into_os_string();
            temp.push(format!(
                ".{}.{}.tmp",
                std::process::id(),
                account::hex_encode(&raw)
            ));
            let temp = std::path::PathBuf::from(temp);
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.mode(0o600);
            }
            match options.open(&temp) {
                Ok(file) => {
                    opened = Some((file, temp));
                    break;
                }
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                Err(_) => break,
            }
        }
        let Some((mut file, temp)) = opened else {
            eprintln!("foxy: cannot write the session to {}", self.path.display());
            return false;
        };
        if file.write_all(text.as_bytes()).is_err() {
            eprintln!("foxy: cannot write the session to {}", self.path.display());
            drop(file);
            let _ = std::fs::remove_file(&temp);
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
        drop(file);
        if std::fs::rename(&temp, &self.path).is_err() {
            eprintln!("foxy: cannot write the session to {}", self.path.display());
            let _ = std::fs::remove_file(&temp);
            return false;
        }
        crate::ownership::hand_back(&self.path);
        true
    }

    /// Another process refreshes a rotating grant in this file, so a token this launch loaded may already be spent; the pair the file names instead is the one to spend.
    pub(crate) fn rotated_from(&self, access: &str) -> Option<Auth> {
        self.load()
            .and_then(|session| session.auth)
            .filter(|fresh| fresh.access_token != access)
    }

    /// The refused grant only stops a future launch when the file still holds it; a grant another process rotated in since is left alone.
    pub(crate) fn clear_if(&self, refused: &str) -> bool {
        let Some(_lock) = self.lock_file() else {
            return false;
        };
        let same = self.load().is_some_and(|session| {
            session
                .auth
                .is_some_and(|auth| auth.access_token == refused)
        });
        if same {
            self.clear();
        }
        true
    }

    pub(crate) fn clear(&self) {
        let _ = std::fs::remove_file(&self.path);
    }

    /// Serializes publication and the refused-token check with every other process, so a fresh grant cannot be unlinked between the read and the remove.
    fn lock_file(&self) -> Option<std::fs::File> {
        let mut path = self.path.as_os_str().to_owned();
        path.push(".lock");
        let path = std::path::PathBuf::from(path);
        let mut options = std::fs::OpenOptions::new();
        options.create(true).truncate(false).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.custom_flags(libc::O_NOFOLLOW);
        }
        let file = options.open(&path).ok()?;
        crate::ownership::hand_back(&path);
        for _ in 0..100 {
            match file.try_lock() {
                Ok(()) => return Some(file),
                Err(std::fs::TryLockError::WouldBlock) => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(std::fs::TryLockError::Error(_)) => return None,
            }
        }
        None
    }
}

/// A response with head and body already split: a chunked body cannot be read until the head is off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Reply {
    pub(crate) status: u16,
    pub(crate) reason: String,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

impl Reply {
    #[must_use]
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    #[must_use]
    pub(crate) fn field(&self, name: &str) -> Option<String> {
        let text = String::from_utf8_lossy(&self.body);
        let needle = format!("\"{name}\"");
        let mut from = 0;
        let at = loop {
            let found = text[from..].find(&needle)?;
            from += found + needle.len();
            if text[from..].trim_start().starts_with(':') {
                break from;
            }
        };
        let rest = text[at..].trim_start();
        let rest = rest.strip_prefix(':')?;
        let rest = rest.trim_start();
        let value = match rest.strip_prefix('"') {
            Some(quoted) => quoted.split('"').next().unwrap_or_default(),
            None => rest
                .trim_start_matches([' ', '\n', '\r', '\t'])
                .split(|c: char| c == ',' || c == '}' || c.is_whitespace())
                .next()
                .unwrap_or_default(),
        };
        (!value.is_empty() && value != "null").then(|| value.to_owned())
    }

    #[must_use]
    pub(crate) fn header_number(&self, name: &str) -> Option<u64> {
        self.header(name)
            .and_then(|value| value.trim().parse().ok())
    }

    /// The status's meaning with the wait the head names: `Denied::of` reads the number, this reads the clock beside it.
    #[must_use]
    pub(crate) fn denied(&self) -> Option<Denied> {
        Denied::of(self.status).map(|denied| match denied {
            Denied::Quota(_) => {
                Denied::Quota(self.header_number("Retry-After").unwrap_or_default())
            }
            other => other,
        })
    }
}

/// Go's `net/http` writes `Host` and the framing headers itself and refuses a control byte, so a configured field must not duplicate or split the head.
fn usable_header(name: &str, value: &str) -> bool {
    let reserved = ["host", "content-length", "transfer-encoding", "connection"]
        .into_iter()
        .any(|reserved| name.eq_ignore_ascii_case(reserved));
    !reserved
        && !name
            .bytes()
            .chain(value.bytes())
            .any(|byte| byte == b'\r' || byte == b'\n')
}

/// Cut a configured word at its first control byte so a stray CR or LF cannot end the head early.
fn head_word(text: &str) -> &str {
    text.split(['\r', '\n']).next().unwrap_or("")
}

/// Place the request line, `Host`, the caller's fields and the declared length of the body that follows.
fn request_head_into(
    out: &mut Vec<u8>,
    method: &str,
    host: &str,
    path: &str,
    headers: &[(&str, &str)],
    body_len: usize,
) {
    // A configured URL or Host carrying a control byte would end the head early; the reference never forwards one.
    out.extend_from_slice(head_word(method).as_bytes());
    out.push(b' ');
    out.extend_from_slice(head_word(path).as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    out.extend_from_slice(head_word(host).as_bytes());
    out.extend_from_slice(b"\r\n");
    for (name, value) in headers {
        if !usable_header(name, value) {
            continue;
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"Content-Length: ");
    let mut digits = [0u8; 20];
    let mut at = digits.len();
    let mut left = body_len;
    loop {
        at -= 1;
        digits[at] = b'0' + u8::try_from(left % 10).unwrap_or(0);
        left /= 10;
        if left == 0 {
            break;
        }
    }
    out.extend_from_slice(&digits[at..]);
    out.extend_from_slice(b"\r\n\r\n");
}

/// The request head alone, for a writer that takes the body beside it instead of after it.
#[must_use]
pub(crate) fn request_head(
    method: &str,
    host: &str,
    path: &str,
    headers: &[(&str, &str)],
    body_len: usize,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    request_head_into(&mut out, method, host, path, headers, body_len);
    out
}

/// Exact request bytes, no defaults: challenge and API send different agents and accepts, so callers write them.
#[must_use]
pub(crate) fn request(
    method: &str,
    host: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + body.len());
    request_head_into(&mut out, method, host, path, headers, body.len());
    out.extend_from_slice(body);
    out
}

/// Head to the blank line, then the declared body shape; a TLS record costs a syscall, so the head is buffered.
#[cfg(test)]
pub(crate) fn read_reply<S: Read>(io: &mut S, chunk: usize) -> Result<Reply, Failure> {
    read_reply_limited(io, chunk, MAX_BODY)
}

/// The bounded-body form used by one-shot upgrade downloads, whose payload is larger than a page.
pub(crate) fn read_reply_limited<S: Read>(
    io: &mut S,
    chunk: usize,
    max_body: usize,
) -> Result<Reply, Failure> {
    let mut io = BufReader::with_capacity(1024, io);
    let mut reply = read_head(&mut io)?;
    let mut interim = 0usize;
    while (100..200).contains(&reply.status) && reply.status != 101 {
        interim += 1;
        if interim > 16 {
            return Err(Failure::Frame);
        }
        reply = read_head(&mut io)?;
    }
    if matches!(reply.status, 101 | 204 | 205 | 304) {
        return Ok(reply);
    }
    reply.body = read_body(&mut io, &reply.headers, chunk, max_body)?;
    Ok(reply)
}

/// Read the status line and headers and leave the body unread, for a HEAD or a streamed GET.
pub(crate) fn read_head<S: BufRead>(io: &mut S) -> Result<Reply, Failure> {
    read_head_limited(io, MAX_HEAD)
}

/// The same head read under an explicit byte budget: meek fronts on large-head CDNs answer well past the general 16 KiB head cap, and refusing there would kill an otherwise healthy lane.
pub(crate) fn read_head_limited<S: BufRead>(io: &mut S, max_head: usize) -> Result<Reply, Failure> {
    let mut line = String::new();
    let mut total = 0usize;
    let mut status = None;
    let mut reason = String::new();
    let mut first = true;
    let mut headers = Vec::with_capacity(12);
    loop {
        line.clear();
        let budget = max_head.saturating_sub(total).saturating_add(1);
        let read = (&mut *io)
            .take(budget as u64)
            .read_line(&mut line)
            .map_err(|_| Failure::Stream)?;
        if read == 0 {
            return Err(Failure::Frame);
        }
        total += read;
        if total > max_head {
            return Err(Failure::Frame);
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        if first {
            first = false;
            if let Some((code, phrase)) = status_parts(&line) {
                status = Some(code);
                reason = phrase;
            }
            continue;
        }
        if let Some(colon) = line.find(':') {
            headers.push((
                line[..colon].trim().to_owned(),
                line[colon + 1..].trim().to_owned(),
            ));
        }
    }
    Ok(Reply {
        status: status.ok_or(Failure::Frame)?,
        reason,
        headers,
        body: Vec::new(),
    })
}

fn status_parts(line: &str) -> Option<(u16, String)> {
    let code = status_code(line)?;
    let rest = line.strip_prefix("HTTP/1.")?;
    let space = rest.find(' ')?;
    let phrase = rest.get(space + 5..).unwrap_or_default().trim();
    Some((code, phrase.to_owned()))
}

/// The status line's code, as the reply head spells it.
fn status_code(line: &str) -> Option<u16> {
    let rest = line.strip_prefix("HTTP/1.")?;
    let space = rest.find(' ')?;
    let code = rest.as_bytes().get(space + 1..space + 4)?;
    let end = rest.as_bytes().get(space + 4);
    if end.is_some_and(|byte| !(*byte == b' ' || *byte == b'\r' || *byte == b'\n')) {
        return None;
    }
    let hundreds = code[0].checked_sub(b'0')?;
    let tens = code[1].checked_sub(b'0')?;
    let ones = code[2].checked_sub(b'0')?;
    (hundreds <= 9 && tens <= 9 && ones <= 9)
        .then(|| u16::from(hundreds) * 100 + u16::from(tens) * 10 + u16::from(ones))
}

/// The size from a chunk line, ignoring any extension the sender appended.
const fn hex_table() -> [u8; 256] {
    let mut table = [0xff; 256];
    let mut i = 0usize;
    loop {
        let byte = i as u8;
        table[i] = if byte.is_ascii_digit() {
            byte - b'0'
        } else if matches!(byte, b'a'..=b'f') {
            byte - b'a' + 10
        } else if matches!(byte, b'A'..=b'F') {
            byte - b'A' + 10
        } else {
            0xff
        };
        if i == 255 {
            break;
        }
        i += 1;
    }
    table
}

static HEX_TABLE: [u8; 256] = hex_table();

fn chunk_size(line: &str) -> Result<usize, Failure> {
    let text = line.trim_end_matches(['\r', '\n']);
    let size = text.split_once(';').map_or(text, |(size, _)| size).trim();
    if size.is_empty() {
        return Err(Failure::Frame);
    }
    let fast = size.len() <= usize::BITS as usize / 4;
    let mut value = 0usize;
    for byte in size.bytes() {
        let digit = HEX_TABLE[usize::from(byte)];
        if digit == 0xff {
            return usize::from_str_radix(size, 16).map_err(|_| Failure::Frame);
        }
        let digit = usize::from(digit);
        if fast {
            value = (value << 4) | digit;
        } else {
            value = value
                .checked_mul(16)
                .and_then(|value| value.checked_add(digit))
                .ok_or(Failure::Frame)?;
        }
    }
    Ok(value)
}

/// Whether a response's `Connection` header names `close` as one option.
pub(crate) fn connection_closes(headers: &[(String, String)]) -> bool {
    headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("connection"))
        .any(|(_, value)| {
            value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("close"))
        })
}

/// Read the declared body shape in bounded pieces.
pub(crate) fn read_body<S: BufRead>(
    io: &mut S,
    headers: &[(String, String)],
    chunk: usize,
    max_body: usize,
) -> Result<Vec<u8>, Failure> {
    let chunk = chunk.max(1);
    let header = |name: &str| {
        headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    };
    if header("transfer-encoding").is_some_and(|value| {
        value
            .split(',')
            .any(|token| token.trim().eq_ignore_ascii_case("chunked"))
    }) {
        let mut body = Vec::new();
        let mut line = String::new();
        loop {
            line.clear();
            if (&mut *io)
                .take(65)
                .read_line(&mut line)
                .map_err(|_| Failure::Stream)?
                > 64
            {
                return Err(Failure::Frame);
            }
            let size = chunk_size(&line)?;
            if size == 0 {
                let mut trailer = 0usize;
                loop {
                    line.clear();
                    let budget = MAX_HEAD.saturating_sub(trailer).saturating_add(1);
                    let read = (&mut *io)
                        .take(budget as u64)
                        .read_line(&mut line)
                        .map_err(|_| Failure::Stream)?;
                    if read == 0 {
                        return Err(Failure::Frame);
                    }
                    trailer += read;
                    if trailer > MAX_HEAD {
                        return Err(Failure::Frame);
                    }
                    if line == "\r\n" || line == "\n" {
                        return Ok(body);
                    }
                }
            }
            let Some(total) = body.len().checked_add(size) else {
                return Err(Failure::Frame);
            };
            if total > max_body {
                return Err(Failure::Frame);
            }
            let at = body.len();
            body.resize(total, 0);
            read_exact_chunked(io, &mut body[at..], chunk)?;
            let mut tail = [0u8; 2];
            io.read_exact(&mut tail).map_err(|_| Failure::Stream)?;
        }
    }
    let Some(len) = header("content-length").and_then(|value| value.trim().parse::<usize>().ok())
    else {
        // No length and no chunked framing: the body ends when the peer closes, whether or not the head names `Connection: close`.
        let mut body = Vec::new();
        read_to_eof(io, &mut body, chunk, max_body)?;
        return Ok(body);
    };
    if len > max_body {
        return Err(Failure::Frame);
    }
    let mut body = vec![0u8; len];
    read_exact_chunked(io, &mut body, chunk)?;
    Ok(body)
}

/// Read the declared body shape into a sink, bounded by the active limit.
pub(crate) fn read_body_to<S: BufRead, W: Write + ?Sized>(
    io: &mut S,
    headers: &[(String, String)],
    chunk: usize,
    max_body: usize,
    sink: &mut W,
) -> Result<(), Failure> {
    let chunk = chunk.max(1);
    let header = |name: &str| {
        headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    };
    if header("transfer-encoding").is_some_and(|value| {
        value
            .split(',')
            .any(|token| token.trim().eq_ignore_ascii_case("chunked"))
    }) {
        let mut total = 0usize;
        let mut line = String::new();
        loop {
            line.clear();
            if (&mut *io)
                .take(65)
                .read_line(&mut line)
                .map_err(|_| Failure::Stream)?
                > 64
            {
                return Err(Failure::Frame);
            }
            let size = chunk_size(&line)?;
            if size == 0 {
                let mut trailer = 0usize;
                loop {
                    line.clear();
                    let budget = MAX_HEAD.saturating_sub(trailer).saturating_add(1);
                    let read = (&mut *io)
                        .take(budget as u64)
                        .read_line(&mut line)
                        .map_err(|_| Failure::Stream)?;
                    if read == 0 {
                        return Err(Failure::Frame);
                    }
                    trailer += read;
                    if trailer > MAX_HEAD {
                        return Err(Failure::Frame);
                    }
                    if line == "\r\n" || line == "\n" {
                        return Ok(());
                    }
                }
            }
            total = total.checked_add(size).ok_or(Failure::Frame)?;
            if total > max_body {
                return Err(Failure::Frame);
            }
            write_exact_chunked(io, sink, size, chunk)?;
            let mut tail = [0u8; 2];
            io.read_exact(&mut tail).map_err(|_| Failure::Stream)?;
        }
    }
    let Some(len) = header("content-length").and_then(|value| value.trim().parse::<usize>().ok())
    else {
        // A body without a declared length and without chunked framing ends at close, whether or not the head names `Connection: close`.
        return read_to_eof(io, sink, chunk, max_body);
    };
    if len > max_body {
        return Err(Failure::Frame);
    }
    write_exact_chunked(io, sink, len, chunk)
}

/// Read a close-delimited body, bounded by the active limit.
fn read_to_eof<S: Read, W: Write + ?Sized>(
    io: &mut S,
    sink: &mut W,
    chunk: usize,
    max_body: usize,
) -> Result<(), Failure> {
    let mut buffer = vec![0u8; chunk.max(1)];
    let mut total = 0usize;
    loop {
        let read = io.read(&mut buffer).map_err(|_| Failure::Stream)?;
        if read == 0 {
            return Ok(());
        }
        total = total.checked_add(read).ok_or(Failure::Frame)?;
        if total > max_body {
            return Err(Failure::Frame);
        }
        sink.write_all(&buffer[..read])
            .map_err(|_| Failure::Stream)?;
    }
}

/// Fill a body slice in bounded pieces so the read buffer matches the active limit.
fn read_exact_chunked<S: Read>(
    io: &mut S,
    mut body: &mut [u8],
    chunk: usize,
) -> Result<(), Failure> {
    while !body.is_empty() {
        let take = body.len().min(chunk);
        io.read_exact(&mut body[..take])
            .map_err(|_| Failure::Stream)?;
        body = &mut body[take..];
    }
    Ok(())
}

/// Move a body into a sink in bounded pieces so the read buffer matches the active limit.
fn write_exact_chunked<S: Read, W: Write + ?Sized>(
    io: &mut S,
    sink: &mut W,
    mut len: usize,
    chunk: usize,
) -> Result<(), Failure> {
    if len == 0 {
        return Ok(());
    }
    let mut buffer = vec![0u8; chunk.min(len)];
    while len > 0 {
        let take = len.min(chunk);
        io.read_exact(&mut buffer[..take])
            .map_err(|_| Failure::Stream)?;
        sink.write_all(&buffer[..take])
            .map_err(|_| Failure::Stream)?;
        len -= take;
    }
    Ok(())
}

/// Split into the TLS name and the dialled address: a pinned address never becomes the TLS name.
#[derive(Debug, Clone)]
pub(crate) struct Endpoint {
    pub(crate) host: String,
    pub(crate) port: u16,
    /// The path prefix the origin publishes (`Guardian` serves none); a path, never part of the TLS name.
    pub(crate) base: String,
    pub(crate) address: Option<SocketAddr>,
    pub(crate) roots: ferrox_core::tls::Anchors,
    /// The name and port a fronted dial actually dials, kept when a challenge changes the authority the request names.
    pub(crate) dial: Option<(String, u16)>,
    /// The hop every dial to this origin chains through; the TLS name stays the origin's.
    pub(crate) upstream: Option<crate::foxy::UpstreamProxy>,
    /// The shaped hello the HTTP/2 dials ride; `None` keeps the plane's own.
    pub(crate) h2_fingerprint: Option<ferrox_core::tls::shaped::Fingerprint>,
    /// The groups a WARP API hello offers, in the order the flag named them.
    pub(crate) curves: std::sync::Arc<[u16]>,
    /// The ECH config list a WARP API hello encrypts its inner name with.
    pub(crate) ech_config_list: Option<std::sync::Arc<[u8]>>,
    /// The first-write cut a WARP API hello reaches the wire in.
    pub(crate) fragment: Option<ferrox_core::finalmask::Fragment>,
    /// A dial that reopens the session instead of resuming it, the way a first connection does.
    pub(crate) no_resumption: bool,
    /// A dial that accepts any certificate, for the reference's `DisableSystemRootCAs`.
    pub(crate) insecure: bool,
    /// A domain-fronted `Host` header that differs from the TLS name.
    pub(crate) host_header: Option<String>,
    /// The SNI a fronted dial sends; `omit_sni` drops it from the hello while the name still verifies the chain.
    pub(crate) server_name: Option<String>,
    /// The hello leaves the SNI out while `server_name` still names the certificate.
    pub(crate) omit_sni: bool,
    /// The names a fronted certificate is verified against, instead of the SNI.
    pub(crate) verify_names: Vec<String>,
    /// The leaf keys a fronted certificate must match.
    pub(crate) pins: ferrox_core::foxy::pin::Pins,
    /// The hops a blocked control plane may reach through, shared by every clone of this origin.
    pub(crate) relay: Option<std::sync::Arc<crate::foxy_relay::Relay>>,
}

impl Endpoint {
    #[must_use]
    pub(crate) fn parse(url: &str, roots: ferrox_core::tls::Anchors) -> Option<Self> {
        let rest = url.strip_prefix("https://")?;
        let (authority, base) = match rest.find('/') {
            Some(at) => {
                let path = rest[at..].trim_end_matches('/');
                (
                    &rest[..at],
                    if path.is_empty() {
                        "/".to_owned()
                    } else {
                        path.to_owned()
                    },
                )
            }
            None => (rest, "/".to_owned()),
        };
        Self::from_authority(authority, base, roots)
    }

    pub(crate) fn from_authority(
        authority: &str,
        base: String,
        roots: ferrox_core::tls::Anchors,
    ) -> Option<Self> {
        let (host, port) = match authority.strip_prefix('[') {
            Some(rest) => {
                let (host, after) = rest.split_once(']')?;
                let port = match after {
                    "" => 443,
                    tail => tail.strip_prefix(':')?.parse().ok()?,
                };
                (host, port)
            }
            None => match authority.rsplit_once(':') {
                Some((host, port)) => (host, port.parse().ok()?),
                None => (authority, 443),
            },
        };
        if host.is_empty() {
            return None;
        }
        Some(Self {
            host: host.to_owned(),
            port,
            base,
            // An origin that already is an address is read here, once, so an ask does not build the name and ask the resolver what it means.
            address: edge_peer(host, port),
            roots,
            dial: None,
            upstream: None,
            h2_fingerprint: None,
            curves: std::sync::Arc::default(),
            ech_config_list: None,
            fragment: None,
            no_resumption: false,
            insecure: false,
            host_header: None,
            server_name: None,
            omit_sni: false,
            verify_names: Vec::new(),
            pins: ferrox_core::foxy::pin::Pins::default(),
            relay: None,
        })
    }

    /// Separate the fronted `Host` header from the dialed name and its TLS verification.
    #[must_use]
    pub(crate) fn with_fronting(
        mut self,
        host_header: &str,
        dial: &str,
        port: u16,
        disable_sni: bool,
        verify_name: Option<&str>,
        pins: Vec<String>,
    ) -> Option<Self> {
        // A mistyped pin must fail the dial rather than silently unpin it; the reference reports "no pin found".
        let pins = ferrox_core::foxy::pin::Pins::parse_checked(pins)?;
        dial.clone_into(&mut self.host);
        self.port = port;
        self.address = edge_peer(dial, port);
        self.dial = Some((dial.to_owned(), port));
        self.host_header = Some(host_header.to_owned());
        // Omitted SNI still has to name the certificate: `VerifyServerName` when the config gives one, the fronted Host otherwise, and the dialed name last.
        self.server_name = Some(if disable_sni {
            verify_name.map_or_else(|| host_header.to_owned(), str::to_owned)
        } else {
            dial.to_owned()
        });
        self.omit_sni = disable_sni;
        self.verify_names = verify_name.map(str::to_owned).into_iter().collect();
        self.pins = pins;
        Some(self)
    }

    /// The reference skips verification when system roots are disabled; an untunneled
    /// download under that setting accepts any certificate.
    #[must_use]
    pub(crate) fn with_insecure(mut self, insecure: bool) -> Self {
        self.insecure = insecure;
        self
    }

    #[must_use]
    pub(crate) fn origin(&self) -> String {
        self.host.clone()
    }

    /// The `Host`/`:authority` value: a fronted request names the origin, not the edge it dials.
    #[must_use]
    pub(crate) fn host_header(&self) -> Cow<'_, str> {
        if let Some(header) = &self.host_header {
            return Cow::Borrowed(header);
        }
        if self.host.contains(':') {
            let mut out = String::with_capacity(self.host.len() + 8);
            out.push('[');
            out.push_str(&self.host);
            out.push(']');
            if self.port != 443 {
                push_port(&mut out, self.port);
            }
            return Cow::Owned(out);
        }
        if self.port == 443 {
            Cow::Borrowed(&self.host)
        } else {
            let mut out = String::with_capacity(self.host.len() + 6);
            out.push_str(&self.host);
            push_port(&mut out, self.port);
            Cow::Owned(out)
        }
    }

    /// Where a request goes: the origin's own prefix, then the path.
    #[must_use]
    pub(crate) fn url(&self, path: &str) -> String {
        let base = self.base.trim_end_matches('/');
        if base.is_empty() && path.is_empty() {
            "/".to_owned()
        } else {
            let mut url = String::with_capacity(base.len() + path.len());
            url.push_str(base);
            url.push_str(path);
            url
        }
    }

    /// The same origin under another Firefox Accounts host: a pinned loopback keeps its address, a real host resolves the new name.
    #[must_use]
    pub(crate) fn with_host(&self, host: &str) -> Self {
        let mut endpoint = self.clone();
        host.clone_into(&mut endpoint.host);
        if self.address.is_none() {
            endpoint.address = edge_peer(host, self.port);
        }
        endpoint
    }

    /// A challenge page's origin: the caller's dial, TLS settings and pins under the page's own authority, with the fronted `Host` cleared so the request names the origin that issued the challenge.
    #[must_use]
    pub(crate) fn challenged(&self, host: &str) -> Self {
        let fronted = self.host_header.is_some();
        let same = host.eq_ignore_ascii_case(&self.host);
        let mut endpoint = self.clone();
        endpoint.base = String::new();
        endpoint.host_header = None;
        if !same {
            endpoint.port = 443;
        }
        host.clone_into(&mut endpoint.host);
        endpoint.address = if same {
            self.address.or_else(|| edge_peer(host, endpoint.port))
        } else if fronted {
            self.address
        } else {
            edge_peer(host, endpoint.port)
        };
        endpoint
    }

    fn tls(&self) -> TlsConfig {
        TlsConfig {
            server_name: self
                .server_name
                .clone()
                .unwrap_or_else(|| self.host.clone()),
            omit_sni: self.omit_sni,
            alpn: vec![b"http/1.1".to_vec()].into(),
            roots: std::sync::Arc::clone(&self.roots),
            pins: self.pins.clone(),
            cert_pins: std::sync::Arc::from(Vec::new()),
            verify_names: std::sync::Arc::from(self.verify_names.clone()),
            cipher_suites: std::sync::Arc::default(),
            curves: std::sync::Arc::clone(&self.curves),
            insecure: self.insecure,
            resumption: !self.no_resumption,
            fingerprint: None,
            ech_config_list: self.ech_config_list.clone(),
            fragment: self.fragment.clone(),
            websocket: false,
            master_key_log: None,
            client_cert: None,
            client_random: None,
            padding: None,
            ..Default::default()
        }
    }

    /// Mozilla's challenge endpoint only serves its script over HTTP/2, so the edge speaks it.
    fn tls_h2(&self) -> TlsConfig {
        let mut cfg = self.tls();
        cfg.alpn = vec![b"h2".to_vec()].into();
        cfg.fingerprint = self
            .h2_fingerprint
            .or_else(|| ferrox_core::tls::shaped::Fingerprint::resolve("firefox_148"));
        cfg
    }

    /// The origin whose HTTP/2 dials ride a named shaped hello, in place of the plane's own.
    #[must_use]
    pub(crate) fn with_h2_fingerprint(mut self, name: &str) -> Self {
        self.h2_fingerprint = ferrox_core::tls::shaped::Fingerprint::resolve(name);
        self
    }

    /// A dial that does not resume the plane's session: the reference dials a full
    /// handshake per call, so its every exchange is the one a first connection makes.
    #[must_use]
    pub(crate) fn without_resumption(mut self) -> Self {
        self.no_resumption = true;
        self
    }

    /// Where an account-plane failure keeps its name instead of flattening to an uninformative "io failed".
    fn connect(&self) -> Result<ferrox_core::tls::ClientSession<Connection>, String> {
        self.connect_with(&self.tls())
    }

    fn connect_h2(&self) -> Result<ferrox_core::tls::ClientSession<Connection>, String> {
        self.connect_with(&self.tls_h2())
    }

    /// The host and port the socket dials: the edge a fronted dial named, even after a challenge changed the authority the request names.
    fn dial_edge(&self) -> (String, u16) {
        match (self.address, &self.dial) {
            (Some(address), _) => (address.ip().to_string(), address.port()),
            (None, Some((host, port))) => (host.clone(), *port),
            (None, None) => (self.host.clone(), self.port),
        }
    }

    /// Take the dialled peer before a TUN capture, so a renewal after it dials the same address
    /// instead of asking a hijack resolver the physical route may not carry.
    pub(crate) fn pin_before_capture(&mut self) {
        if self.address.is_none() {
            let (host, port) = self.dial_edge();
            self.address = crate::proxy::resolve_edge_addrs(&host, port).and_then(|addrs| {
                addrs
                    .iter()
                    .find(|addr| addr.is_ipv4())
                    .or_else(|| addrs.first())
                    .copied()
            });
        }
    }

    fn connect_with(
        &self,
        cfg: &TlsConfig,
    ) -> Result<ferrox_core::tls::ClientSession<Connection>, String> {
        let stream = self.connect_stream(cfg, None)?;
        self.handshake(cfg, stream)
    }

    fn connect_within(
        &self,
        cfg: &TlsConfig,
        deadline: Instant,
    ) -> Result<ferrox_core::tls::ClientSession<DeadlineConnection>, String> {
        let stream = self.connect_stream(cfg, Some(deadline))?;
        self.handshake(cfg, DeadlineConnection::new(stream, deadline))
    }

    fn connect_stream(
        &self,
        cfg: &TlsConfig,
        deadline: Option<Instant>,
    ) -> Result<Connection, String> {
        let budget = || -> Result<Duration, String> {
            match deadline {
                Some(deadline) => deadline
                    .checked_duration_since(Instant::now())
                    .filter(|left| !left.is_zero())
                    .ok_or_else(|| {
                        "the request deadline passed before the connection opened".to_owned()
                    }),
                None => Ok(IO_TIMEOUT),
            }
        };
        let edge = self.dial_edge();
        let stream = if let Some(proxy) = &self.upstream {
            let left = budget()?;
            crate::foxy::tcp_via_within(proxy, &edge.0, edge.1, left)
                .map_err(|why| format!("connect {} via the hop: {why:?}", edge.0))?
        } else {
            let mut candidates: Vec<std::net::SocketAddr> = Vec::new();
            if let Some(pinned) = self.address {
                candidates.push(pinned);
            }
            if let Some(resolved) = crate::proxy::resolve_edge_addrs(&edge.0, edge.1) {
                for addr in resolved {
                    if !candidates.contains(&addr) {
                        candidates.push(addr);
                    }
                }
            }
            let mut connected = None;
            let mut last: Option<(std::net::SocketAddr, std::io::Error)> = None;
            for peer in candidates {
                let left = budget()?;
                match crate::conn::dial_tcp(&peer, left) {
                    Ok(stream) => {
                        connected = Some(stream);
                        break;
                    }
                    Err(error) => last = Some((peer, error)),
                }
            }
            match connected {
                Some(stream) => stream,
                None => match last {
                    Some((peer, why)) => return Err(format!("connect {peer}: {why}")),
                    None => return Err(format!("{} resolves to nothing", edge.0)),
                },
            }
        };
        let left = budget()?;
        let _ = stream.set_read_timeout(Some(left));
        let _ = stream.set_write_timeout(Some(left));
        let cut = cfg
            .fragment
            .as_ref()
            .map(|fragment| ferrox_core::finalmask::Chain::default().with_front(fragment));
        Ok(stream.with_mask(cut.as_ref()))
    }

    fn handshake<S>(
        &self,
        cfg: &TlsConfig,
        stream: S,
    ) -> Result<ferrox_core::tls::ClientSession<S>, String>
    where
        S: ferrox_core::tls::Stream + ferrox_core::tls::RecordAlignment,
    {
        let mut tls = ferrox_core::tls::connect(cfg, stream)
            .map_err(|why| format!("tls {}: {why}", self.host))?;
        tls.handshake()
            .map_err(|why| format!("handshake {}: {why}", self.host))?;
        Ok(tls)
    }
}

pub(crate) struct DeadlineConnection {
    inner: Connection,
    deadline: Instant,
}

impl DeadlineConnection {
    pub(crate) fn new(inner: Connection, deadline: Instant) -> Self {
        Self { inner, deadline }
    }

    fn remaining(&self) -> std::io::Result<Duration> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the request deadline passed",
            ));
        }
        Ok(left.max(Duration::from_millis(1)))
    }
}

impl Read for DeadlineConnection {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.set_read_until(Some(self.deadline));
        self.inner.set_read_timeout(Some(self.remaining()?))?;
        self.inner.read(buf)
    }
}

impl Write for DeadlineConnection {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.set_write_timeout(Some(self.remaining()?))?;
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.set_write_timeout(Some(self.remaining()?))?;
        self.inner.flush()
    }
}

impl ferrox_core::tls::RecordAlignment for DeadlineConnection {
    fn engage_record_alignment(&mut self) {
        ferrox_core::tls::RecordAlignment::engage_record_alignment(&mut self.inner);
    }

    fn disarm_record_alignment(&mut self) {
        ferrox_core::tls::RecordAlignment::disarm_record_alignment(&mut self.inner);
    }

    fn write_all_slices(&mut self, parts: &[&[u8]]) -> std::io::Result<()> {
        ferrox_core::tls::RecordAlignment::write_all_slices(&mut self.inner, parts)
    }
}

/// The challenge host serves its script only over HTTP/2 and binds the page's state to the connection, so one connection carries every stream of a solve.
struct H2Connection {
    tls: ferrox_core::tls::ClientSession<Connection>,
    next: u32,
    decoder: crate::h2::Decoder,
    /// The request was handed to the socket: a POST failure past this point may have created the device it names.
    started: bool,
}

impl H2Connection {
    fn connect(endpoint: &Endpoint) -> Result<Self, String> {
        use crate::h2::{MAGIC, S_HEADER_LIST, S_PUSH, T_SETTINGS, frame_head};
        let mut tls = endpoint.connect_h2()?;
        let mut out = Vec::with_capacity(24 + 9 + 12);
        out.extend_from_slice(MAGIC);
        // The settings the reference's client sends, its fingerprint carries them: no push and a bounded header list, the per-stream window left at the default.
        let mut settings = Vec::with_capacity(12);
        settings.extend_from_slice(&S_PUSH.to_be_bytes());
        settings.extend_from_slice(&0u32.to_be_bytes());
        settings.extend_from_slice(&S_HEADER_LIST.to_be_bytes());
        settings.extend_from_slice(
            &u32::try_from(MAX_HEADER_BLOCK)
                .expect("the header block cap fits a settings field")
                .to_be_bytes(),
        );
        out.extend_from_slice(&frame_head(settings.len(), T_SETTINGS, 0, 0));
        out.extend_from_slice(&settings);
        tls.write_all(&out)
            .and_then(|()| tls.flush())
            .map_err(|why| format!("writing {} preface: {why}", endpoint.host))?;
        Ok(Self {
            tls,
            next: 1,
            decoder: crate::h2::Decoder::default(),
            started: false,
        })
    }

    #[allow(clippy::too_many_lines)]
    fn request(
        &mut self,
        endpoint: &Endpoint,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        max_body: usize,
    ) -> Result<Reply, String> {
        use crate::h2::{F_END, F_END_HEADERS, T_DATA, T_HEADERS, block_encode, frame_head};
        let authority = endpoint.host_header();
        let mut fields: Vec<(Cow<'_, str>, Cow<'_, str>)> = Vec::with_capacity(headers.len() + 5);
        fields.push((Cow::Borrowed(":method"), Cow::Borrowed(method)));
        fields.push((Cow::Borrowed(":scheme"), Cow::Borrowed("https")));
        fields.push((Cow::Borrowed(":authority"), authority));
        fields.push((Cow::Borrowed(":path"), Cow::Borrowed(path)));
        for (name, value) in headers {
            if name.eq_ignore_ascii_case("connection") || name.eq_ignore_ascii_case("host") {
                continue;
            }
            let name = if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
                Cow::Owned(name.to_ascii_lowercase())
            } else {
                Cow::Borrowed(*name)
            };
            fields.push((name, Cow::Borrowed(*value)));
        }
        if !body.is_empty() {
            fields.push((
                Cow::Borrowed("content-length"),
                Cow::Owned(body.len().to_string()),
            ));
        }
        let borrowed: Vec<(&str, &str)> = fields
            .iter()
            .map(|(name, value)| (name.as_ref(), value.as_ref()))
            .collect();
        let block = block_encode(&borrowed);
        let stream = self.next;
        self.next += 2;
        let mut out = Vec::with_capacity(9 + block.len() + 9 + body.len());
        let flags = if body.is_empty() {
            F_END_HEADERS | F_END
        } else {
            F_END_HEADERS
        };
        out.extend_from_slice(&frame_head(block.len(), T_HEADERS, flags, stream));
        out.extend_from_slice(&block);
        if !body.is_empty() {
            out.extend_from_slice(&frame_head(body.len(), T_DATA, F_END, stream));
            out.extend_from_slice(body);
        }
        // From here a failure cannot be replayed: the request may already have reached the peer.
        self.started = true;
        self.tls
            .write_all(&out)
            .and_then(|()| self.tls.flush())
            .map_err(|why| format!("writing {} {path}: {why}", endpoint.host))?;
        read_h2_reply(
            &mut self.tls,
            &mut self.decoder,
            stream,
            &endpoint.host,
            path,
            max_body,
        )
    }
}

/// Read one stream's reply over a carrier that may split headers across frames or end the stream on a header frame.
#[allow(clippy::too_many_lines)]
fn read_h2_reply<R: std::io::Read + std::io::Write>(
    tls: &mut R,
    decoder: &mut crate::h2::Decoder,
    stream: u32,
    host: &str,
    path: &str,
    max_body: usize,
) -> Result<Reply, String> {
    use crate::h2::{
        F_ACK, F_END, F_END_HEADERS, F_PADDED, F_PRIORITY, T_CONT, T_DATA, T_GOAWAY, T_HEADERS,
        T_PING, T_RST, T_SETTINGS, T_WINDOW, frame_head, read_head_bounded,
    };
    let mut block = Vec::new();
    let mut reply = Reply {
        status: 0,
        reason: String::new(),
        headers: Vec::new(),
        body: Vec::new(),
    };
    let mut ended = false;
    let mut end_stream = false;
    let mut headers_done = false;
    while !ended {
        let (len, kind, flags, id) = read_head_bounded(&mut *tls)
            .ok_or_else(|| format!("reading {host} {path}: frame head"))?;
        if len > max_body {
            return Err(format!(
                "reading {host} {path}: frame above {max_body} bytes"
            ));
        }
        let mut frame = vec![0u8; len];
        std::io::Read::read_exact(&mut *tls, &mut frame)
            .map_err(|why| format!("reading {host} {path}: frame body: {why}"))?;
        match kind {
            T_SETTINGS if flags & F_ACK == 0 => {
                let head = frame_head(0, T_SETTINGS, F_ACK, 0);
                tls.write_all(&head)
                    .and_then(|()| tls.flush())
                    .map_err(|why| format!("acknowledging settings: {why}"))?;
            }
            T_PING if flags & F_ACK == 0 => {
                let head = frame_head(frame.len(), T_PING, F_ACK, 0);
                tls.write_all(&head)
                    .and_then(|()| tls.write_all(&frame))
                    .and_then(|()| tls.flush())
                    .map_err(|why| format!("answering ping: {why}"))?;
            }
            T_HEADERS | T_CONT if id == stream => {
                let mut at = 0;
                if kind == T_HEADERS {
                    if flags & F_PADDED != 0 {
                        at += 1;
                    }
                    if flags & F_PRIORITY != 0 {
                        at += 5;
                    }
                }
                let padding = if flags & F_PADDED != 0 {
                    usize::from(frame.first().copied().unwrap_or(0))
                } else {
                    0
                };
                let end = frame.len().saturating_sub(padding);
                if end < at {
                    return Err(format!("reading {host} {path}: invalid frame padding"));
                }
                let part = frame.get(at..end).unwrap_or_default();
                if block.len().saturating_add(part.len()) > MAX_HEADER_BLOCK {
                    return Err(format!(
                        "reading {host} {path}: header block above {MAX_HEADER_BLOCK}"
                    ));
                }
                block.extend_from_slice(part);
                if flags & F_END != 0 {
                    end_stream = true;
                }
                if flags & F_END_HEADERS != 0 {
                    let mut decode_failed = false;
                    decoder
                        .decode(&block, &mut |name, value| match name {
                            b":status" => {
                                reply.status = std::str::from_utf8(value)
                                    .ok()
                                    .and_then(|text| text.parse().ok())
                                    .unwrap_or(0);
                            }
                            _ if !name.starts_with(b":") => reply.headers.push((
                                String::from_utf8_lossy(name).into_owned(),
                                String::from_utf8_lossy(value).into_owned(),
                            )),
                            _ => {}
                        })
                        .or_else(|| {
                            decode_failed = true;
                            None
                        });
                    if decode_failed {
                        return Err(format!("reading {host} {path}: header block"));
                    }
                    block.clear();
                    headers_done = true;
                    if end_stream {
                        ended = true;
                    }
                }
            }
            T_DATA if id == stream => {
                if !headers_done {
                    return Err(format!("reading {host} {path}: data before headers"));
                }
                let mut at = 0;
                let padding = if flags & F_PADDED != 0 {
                    at = 1;
                    usize::from(frame.first().copied().unwrap_or(0))
                } else {
                    0
                };
                let end = frame.len().saturating_sub(padding);
                if end < at {
                    return Err(format!("reading {host} {path}: invalid frame padding"));
                }
                let add = end.saturating_sub(at);
                if reply.body.len().saturating_add(add) > max_body {
                    return Err(format!(
                        "reading {host} {path}: body above {max_body} bytes"
                    ));
                }
                reply
                    .body
                    .extend_from_slice(frame.get(at..end).unwrap_or_default());
                if flags & F_END != 0 {
                    ended = true;
                }
                if !ended && !frame.is_empty() {
                    let increment = u32::try_from(frame.len()).unwrap_or(u32::MAX);
                    let mut updates = Vec::with_capacity(36);
                    for window in [stream, 0] {
                        updates.extend_from_slice(&frame_head(4, T_WINDOW, 0, window));
                        updates.extend_from_slice(&increment.to_be_bytes());
                    }
                    tls.write_all(&updates)
                        .and_then(|()| tls.flush())
                        .map_err(|why| format!("crediting stream {stream}: {why}"))?;
                }
            }
            T_RST => return Err(format!("reading {host} {path}: stream reset")),
            T_GOAWAY => {
                return Err(format!("reading {host} {path}: connection closed"));
            }
            _ => {}
        }
    }
    if reply.status == 0 {
        return Err(format!("reading {host} {path}: no status"));
    }
    Ok(reply)
}

pub(crate) fn h2_ask(
    endpoint: &Endpoint,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<Reply, String> {
    h2_ask_started(endpoint, method, path, headers, body).map_err(|(why, _)| why)
}

fn h2_ask_limited(
    endpoint: &Endpoint,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    max_body: usize,
) -> Result<Reply, String> {
    h2_ask_started_limited(endpoint, method, path, headers, body, max_body).map_err(|(why, _)| why)
}

/// The same exchange with whether the request reached the peer: a caller that must not replay a
/// POST can tell a failed dial from a lost answer.
pub(crate) fn h2_ask_started(
    endpoint: &Endpoint,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<Reply, (String, bool)> {
    h2_ask_started_limited(endpoint, method, path, headers, body, MAX_BODY)
}

fn h2_ask_started_limited(
    endpoint: &Endpoint,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    max_body: usize,
) -> Result<Reply, (String, bool)> {
    // One call, one connection: the exchange the reference makes, and nothing kept for the next call to trust. A request that reached the peer is never replayed, because a POST cannot be sent twice safely.
    let mut conn = H2Connection::connect(endpoint).map_err(|why| (why, false))?;
    conn.request(endpoint, method, path, headers, body, max_body)
        .map_err(|why| (why, conn.started))
}

/// One request and its answer over HTTP/1.1, headers exactly as the caller wrote them: the exchange every plane of this app makes, cookie jar or none.
pub(crate) fn ask(
    endpoint: &Endpoint,
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<Reply, String> {
    ask_limited(endpoint, method, url, headers, body, MAX_BODY, ASK_TIMEOUT)
}

/// One request whose declared body may exceed the page-sized default, bounded by an absolute budget.
pub(crate) fn ask_limited(
    endpoint: &Endpoint,
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    max_body: usize,
    budget: Duration,
) -> Result<Reply, String> {
    ask_limited_within(endpoint, method, url, headers, body, max_body, budget)
}

/// One request bounded by an absolute deadline, so a peer that drips its answer cannot hold the caller past its budget.
pub(crate) fn ask_within(
    endpoint: &Endpoint,
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    budget: Duration,
) -> Result<Reply, String> {
    ask_limited_within(endpoint, method, url, headers, body, MAX_BODY, budget)
}

fn ask_limited_within(
    endpoint: &Endpoint,
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    max_body: usize,
    budget: Duration,
) -> Result<Reply, String> {
    let deadline = Instant::now() + budget;
    let diagnostic = url.split(['?', '#']).next().unwrap_or(url);
    let mut tls = endpoint.connect_within(&endpoint.tls(), deadline)?;
    if deadline.saturating_duration_since(Instant::now()).is_zero() {
        return Err(format!(
            "reading {} {diagnostic}: the request deadline passed before the connection opened",
            endpoint.host
        ));
    }
    tls.write_all(&request(
        method,
        &endpoint.host_header(),
        url,
        headers,
        body,
    ))
    .and_then(|()| tls.flush())
    .map_err(|why| format!("writing {} {diagnostic}: {why}", endpoint.host))?;
    read_reply_limited(&mut tls, DEFAULT_READ_CHUNK, max_body)
        .map_err(|why| format!("reading {} {diagnostic}: {why}", endpoint.host))
}

/// One GET whose body is written to a file, so an interrupted transfer leaves what arrived for the next Range request.
#[allow(clippy::too_many_arguments)]
pub(crate) fn ask_to_file(
    endpoint: &Endpoint,
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    destination: &std::path::Path,
    resume: bool,
    max_body: usize,
) -> Result<Reply, String> {
    let mut tls = endpoint.connect()?;
    tls.write_all(&request(
        method,
        &endpoint.host_header(),
        url,
        headers,
        body,
    ))
    .and_then(|()| tls.flush())
    .map_err(|why| format!("writing {} {url}: {why}", endpoint.host))?;
    let mut io = BufReader::with_capacity(1024, &mut tls);
    let reply =
        read_head(&mut io).map_err(|why| format!("reading {} {url}: {why}", endpoint.host))?;
    if reply.status != 200 && reply.status != 206 {
        return Ok(reply);
    }
    if reply.status == 206 && !resume {
        return Err(format!(
            "reading {} {url}: the server answered a partial body without a Range request",
            endpoint.host
        ));
    }
    let existing = if resume && reply.status == 206 {
        std::fs::metadata(destination).map_or(0, |metadata| metadata.len())
    } else {
        0
    };
    if reply.status == 206 {
        if existing == 0 {
            return Err(format!(
                "reading {} {url}: the partial body disappeared before the Range answer",
                endpoint.host
            ));
        }
        let Some(content_range) = reply.header("Content-Range") else {
            return Err(format!(
                "reading {} {url}: the partial body carries no Content-Range",
                endpoint.host
            ));
        };
        let expected = format!("bytes {existing}-");
        if !content_range.starts_with(&expected) {
            return Err(format!(
                "reading {} {url}: the server resumed at {content_range:?}, not {expected:?}",
                endpoint.host
            ));
        }
    }
    let remaining = max_body
        .checked_sub(usize::try_from(existing).unwrap_or(usize::MAX))
        .ok_or_else(|| {
            format!(
                "reading {} {url}: the partial body is already too large",
                endpoint.host
            )
        })?;
    let mut options = std::fs::OpenOptions::new();
    options.create(true);
    if existing > 0 {
        options.append(true);
    } else {
        options.write(true).truncate(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options
        .open(destination)
        .map_err(|why| format!("writing {}: {why}", destination.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    read_body_to(
        &mut io,
        &reply.headers,
        DEFAULT_READ_CHUNK,
        remaining,
        &mut file,
    )
    .and_then(|()| file.flush().map_err(|_| Failure::Stream))
    .map_err(|why| format!("reading {} {url}: {why:?}", endpoint.host))?;
    Ok(reply)
}

/// One HEAD request: read the status and headers and leave the declared body alone.
pub(crate) fn ask_head(
    endpoint: &Endpoint,
    url: &str,
    headers: &[(&str, &str)],
) -> Result<Reply, String> {
    let mut tls = endpoint.connect()?;
    tls.write_all(&request("HEAD", &endpoint.host_header(), url, headers, &[]))
        .and_then(|()| tls.flush())
        .map_err(|why| format!("writing {} {url}: {why}", endpoint.host))?;
    let mut io = BufReader::with_capacity(1024, &mut tls);
    read_head(&mut io).map_err(|why| format!("reading {} {url}: {why}", endpoint.host))
}

/// The browser plane's challenge only exists over HTTP/2 on the real Firefox host; every other host, and every pinned loopback edge, stays HTTP/1.1.
fn wants_h2(endpoint: &Endpoint, agent: crate::foxy_challenge::Agent) -> bool {
    !matches!(
        agent,
        crate::foxy_challenge::Agent::Api | crate::foxy_challenge::Agent::Fxa
    ) && endpoint.address.is_none()
        && endpoint.host.ends_with("firefox.com")
}

/// One request and answer through the jar; the agent and accept are the caller's because API and challenge differ.
pub(crate) fn send(
    endpoint: &Endpoint,
    jar: &Mutex<Jar>,
    agent: crate::foxy_challenge::Agent,
    method: &str,
    path: &str,
    extra: &[(&str, &str)],
    body: &[u8],
) -> Result<Reply, Denied> {
    send_limited(endpoint, jar, agent, method, path, extra, body, MAX_BODY)
}

/// The same exchange with an absolute body bound, so a caller fetching a document larger than a page sets its own cap.
#[allow(clippy::too_many_arguments)]
pub(crate) fn send_limited(
    endpoint: &Endpoint,
    jar: &Mutex<Jar>,
    agent: crate::foxy_challenge::Agent,
    method: &str,
    path: &str,
    extra: &[(&str, &str)],
    body: &[u8],
    max_body: usize,
) -> Result<Reply, Denied> {
    // The API is served under the origin's prefix; the challenge at its root, so only the API takes it.
    let url = match agent {
        crate::foxy_challenge::Agent::Api | crate::foxy_challenge::Agent::Fxa => endpoint.url(path),
        _ => path.to_owned(),
    };
    let cookie = jar.lock().ok().and_then(|jar| jar.header(&endpoint.host));
    let user_agent = agent.user_agent();
    let mut headers: Vec<(&str, &str)> = Vec::with_capacity(extra.len() + 4);
    headers.push(("User-Agent", user_agent.as_ref()));
    headers.push(("Accept", agent.accept()));
    headers.push(("Connection", "close"));
    headers.extend_from_slice(extra);
    if let Some(cookie) = cookie.as_deref() {
        headers.push(("Cookie", cookie));
    }
    let reply = match endpoint.relay.as_deref() {
        Some(relay) => {
            let host = endpoint.host_header();
            if relay.route_matches(&host, &url) {
                relayed(
                    endpoint, relay, agent, method, &url, &headers, body, max_body,
                )
            } else {
                exchange(endpoint, agent, method, &url, &headers, body, max_body)
            }
        }
        None => exchange(endpoint, agent, method, &url, &headers, body, max_body),
    }
    .map_err(Denied::Unreachable)?;
    if let Ok(mut jar) = jar.lock() {
        jar.absorb(&endpoint.host, &reply);
    }
    Ok(reply)
}

/// The direct attempt, shared by the plain path and the relay's first leg.
fn exchange(
    endpoint: &Endpoint,
    agent: crate::foxy_challenge::Agent,
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    max_body: usize,
) -> Result<Reply, String> {
    // The account API answers the same bytes over HTTP/1.1; only the browser challenge needs h2.
    if wants_h2(endpoint, agent) {
        h2_ask_limited(endpoint, method, url, headers, body, max_body)
    } else {
        ask_limited(endpoint, method, url, headers, body, max_body, ASK_TIMEOUT)
    }
}

/// The plane first; a failover answer, a refused dial or a dead hop hands the call to the relays, and the direct answer is what remains when every route fails.
#[allow(clippy::too_many_arguments)]
fn relayed(
    endpoint: &Endpoint,
    relay: &crate::foxy_relay::Relay,
    agent: crate::foxy_challenge::Agent,
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    max_body: usize,
) -> Result<Reply, String> {
    let absolute = format!("https://{}{url}", endpoint.host_header());
    let direct = exchange(endpoint, agent, method, url, headers, body, max_body);
    if let Ok(reply) = &direct
        && (reply.status / 100 == 2 || !relay.failover(reply.status))
    {
        return direct;
    }
    for candidate in &relay.candidates {
        let path = crate::foxy_relay::request_path(candidate, &absolute);
        // A relay is plain HTTP/1.1 even when the direct challenge would have ridden h2.
        match ask_limited(
            candidate,
            method,
            &path,
            headers,
            body,
            max_body,
            ASK_TIMEOUT,
        ) {
            Ok(reply) => {
                if let Some(error) = reply.header("X-Relay-Error") {
                    eprintln!("foxy: relay {} refused the call: {error}", candidate.host);
                    continue;
                }
                if relay.failover(reply.status) || (502..=504).contains(&reply.status) {
                    continue;
                }
                return Ok(reply);
            }
            Err(why) => eprintln!("foxy: relay {} failed: {why}", candidate.host),
        }
    }
    direct
}

/// A padding character an autofilled or pasted credential can carry: every Unicode whitespace/separator (space, NBSP, ideographic, line/paragraph breaks) plus the zero-width marks (ZWSP/ZWNJ/ZWJ) and the BOM, none of which a real address or a real code contains.
#[must_use]
fn is_padding(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{200B}'..='\u{200D}' | '\u{FEFF}')
}

const fn identity_table() -> [u8; 256] {
    let mut table = [0xff; 256];
    let mut byte = 0u8;
    loop {
        if !matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
            table[byte as usize] = if byte.is_ascii_uppercase() {
                byte + 32
            } else {
                byte
            };
        }
        if byte == u8::MAX {
            break;
        }
        byte += 1;
    }
    table
}

static IDENTITY_TABLE: [u8; 256] = identity_table();

/// The identity as `FxA` accepts it: padding removed wherever it sits, then lower-cased to the form the stretch salt and the login body must agree on.
#[must_use]
fn normalize_identity(email: &str) -> String {
    if email.is_ascii() {
        let mut out = String::with_capacity(email.len());
        for byte in email.bytes() {
            let mapped = IDENTITY_TABLE[usize::from(byte)];
            if mapped != 0xff {
                out.push(char::from(mapped));
            }
        }
        return out;
    }
    email
        .chars()
        .filter(|c| !is_padding(*c))
        .flat_map(char::to_lowercase)
        .collect()
}

/// The two-factor code with its padding removed but its case untouched: only the digits reach the edge.
#[must_use]
fn sanitize_code(code: &str) -> String {
    if code.is_ascii() {
        if !code.bytes().any(|byte| byte.is_ascii_whitespace()) {
            return code.to_owned();
        }
        let mut out = String::with_capacity(code.len());
        for byte in code.bytes() {
            if !byte.is_ascii_whitespace() {
                out.push(char::from(byte));
            }
        }
        return out;
    }
    code.chars().filter(|c| !is_padding(*c)).collect()
}

fn push_port(out: &mut String, port: u16) {
    out.push(':');
    let mut digits = [0u8; 5];
    let mut at = digits.len();
    let mut left = port;
    loop {
        at -= 1;
        digits[at] = b'0' + u8::try_from(left % 10).unwrap_or(0);
        left /= 10;
        if left == 0 {
            break;
        }
    }
    out.push_str(std::str::from_utf8(&digits[at..]).unwrap_or(""));
}

/// The Firefox Accounts hosts a password may be sent to: the OAuth origin today, the API origin the older client used, and each as the other's fallback.
const FXA_HOSTS: [&str; 2] = ["oauth.accounts.firefox.com", "api.accounts.firefox.com"];

/// Every origin worth asking, the caller's own first: a host that answers a challenge or a 404 is not a dead account.
fn fxa_attempts(endpoint: &Endpoint) -> Vec<Endpoint> {
    let mut hosts = vec![endpoint.host.clone()];
    for host in FXA_HOSTS {
        if host != endpoint.host && !hosts.iter().any(|seen| seen == host) {
            hosts.push(host.to_owned());
        }
    }
    hosts.iter().map(|host| endpoint.with_host(host)).collect()
}

/// The session a password sign-in produced and what `FxA` says it still wants before the session is fully verified.
pub(crate) struct Login {
    session: String,
    verified: bool,
    method: Option<String>,
}

/// The `FxA` login, tried without the two-factor method first: the first attempt's error is the reason to drop it.
pub(crate) fn login(
    endpoint: &Endpoint,
    jar: &Mutex<Jar>,
    email: &str,
    password: &str,
) -> Result<Login, Denied> {
    // An autofilled or pasted identity carries padding FxA rejects and a casing the stretch must not depend on; drop every separator, zero-width mark and BOM wherever it sits and lower-case to the one form the salt and the body must agree on.
    let email = normalize_identity(email);
    let stretched = account::auth_pw(&email, password);
    let mut last = Denied::Unreachable("no Firefox Accounts host".to_owned());
    for endpoint in fxa_attempts(endpoint) {
        match login_on(&endpoint, jar, &email, &stretched) {
            Ok(signed) => return Ok(signed),
            Err(denied) if host_may_fallback(&denied) => last = denied,
            Err(denied) => return Err(denied),
        }
    }
    Err(last)
}

/// A refusal about the credential itself is the account's answer, not a reason to ask another origin; a challenge, a missing route and an unreachable plane are.
fn host_may_fallback(denied: &Denied) -> bool {
    matches!(
        denied,
        Denied::Unreachable(_) | Denied::Challenged(_) | Denied::Other(0 | 404 | 405 | 406)
    ) || matches!(denied, Denied::Other(status) if *status >= 500)
}

fn login_on(
    endpoint: &Endpoint,
    jar: &Mutex<Jar>,
    email: &str,
    stretched: &str,
) -> Result<Login, Denied> {
    for method in [None, Some("email-2fa")] {
        let body = account::login_body(email, stretched, method);
        let reply = foxy_challenge::send_fxa(
            endpoint,
            jar,
            "POST",
            "/account/login",
            &[("Content-Type", JSON_ACCEPT)],
            body.as_slice(),
        )?;
        if errno(&reply) == Some(107) && method.is_none() {
            continue;
        }
        if let Some(denied) = reply.denied() {
            return Err(denied);
        }
        if errno(&reply).is_some() {
            return Err(Denied::Other(reply.status));
        }
        if !(200..300).contains(&reply.status) {
            return Err(Denied::Other(reply.status));
        }
        let session = reply.field("sessionToken").ok_or(Denied::Token)?;
        return Ok(Login {
            session,
            verified: reply.field("verified").is_some_and(|v| v == "true"),
            method: reply.field("verificationMethod"),
        });
    }
    Err(Denied::Token)
}

fn errno(reply: &Reply) -> Option<u64> {
    reply
        .field("errno")
        .and_then(|value| value.trim().parse().ok())
}

/// The token exchange: only the credentials grant is Hawk-signed; the refresh grant is not.
pub(crate) fn token(
    endpoint: &Endpoint,
    jar: &Mutex<Jar>,
    session_token: Option<&str>,
    refresh_token: Option<&str>,
    timestamp: u64,
) -> Result<Auth, Denied> {
    let body = match (session_token, refresh_token) {
        (Some(_), _) => account::token_body("fxa-credentials", None),
        (None, Some(refresh)) => account::token_body("refresh_token", Some(refresh)),
        (None, None) => return Err(Denied::Token),
    };
    let mut last = Denied::Token;
    for endpoint in fxa_attempts(endpoint) {
        for (at, path) in token_paths(&endpoint, session_token.is_some())
            .into_iter()
            .enumerate()
        {
            let authorization = match session_token {
                Some(session) => {
                    let (id, mac) = account::hawk_credentials(session).ok_or(Denied::Token)?;
                    let nonce = nonce().ok_or(Denied::Token)?;
                    Some(
                        Signed {
                            method: "POST",
                            path: &endpoint.url(path),
                            host: &endpoint.origin(),
                            port: endpoint.port,
                            body: body.as_slice(),
                            timestamp,
                            nonce: &nonce,
                        }
                        .header(&id, &mac),
                    )
                }
                None => None,
            };
            let mut headers: Vec<(&str, &str)> = vec![("Content-Type", JSON_ACCEPT)];
            if let Some(authorization) = authorization.as_deref() {
                headers.push(("Authorization", authorization));
            }
            let reply = match foxy_challenge::send_fxa(
                &endpoint,
                jar,
                "POST",
                path,
                &headers,
                body.as_slice(),
            ) {
                Ok(reply) => reply,
                Err(denied) if host_may_fallback(&denied) => {
                    last = denied;
                    continue;
                }
                Err(denied) => return Err(denied),
            };
            match token_reply(&reply, refresh_token, timestamp, session_token.is_some()) {
                Ok(auth) => return Ok(auth),
                // A credential refusal on the origin's own route is the account's answer; the other spelling was only a probe, so ask the other host.
                Err(denied @ (Denied::Token | Denied::Quota(_))) if at == 0 => return Err(denied),
                Err(denied) => last = denied,
            }
        }
    }
    Err(last)
}

/// The token route each origin publishes: the OAuth origin renews at `/token`, the auth origin at `/oauth/token`, and the other spelling is tried before the other host.
fn token_paths(endpoint: &Endpoint, session_token: bool) -> [&'static str; 2] {
    if !session_token && endpoint.host.starts_with("oauth.") {
        ["/token", "/oauth/token"]
    } else {
        ["/oauth/token", "/token"]
    }
}

fn token_reply(
    reply: &Reply,
    refresh_token: Option<&str>,
    timestamp: u64,
    session_token: bool,
) -> Result<Auth, Denied> {
    if let Some(denied) = reply.denied() {
        return Err(denied);
    }
    // A refresh grant FxA refuses outright is dead, not a plane to ask again: 400 joins the 401/403s that mean sign-in.
    if !session_token && reply.status == 400 {
        return Err(Denied::Token);
    }
    if reply.status != 200 {
        return Err(Denied::Other(reply.status));
    }
    let access_token = reply.field("access_token").ok_or(Denied::Token)?;
    let refresh_token = reply
        .field("refresh_token")
        .or_else(|| refresh_token.map(str::to_owned))
        .ok_or(Denied::Token)?;
    let ttl = reply
        .field("expires_in")
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(86_400);
    Ok(Auth {
        access_token,
        refresh_token,
        expires_at: timestamp + ttl,
    })
}

/// The pass the tunnel carries, read from the token response and the quota headers with it.
pub(crate) fn pass(
    endpoint: &Endpoint,
    jar: &Mutex<Jar>,
    access_token: &str,
) -> Result<Pass, Denied> {
    let bearer = format!("Bearer {access_token}");
    let reply = foxy_challenge::send_with_challenge(
        endpoint,
        jar,
        "GET",
        "/api/v1/fpn/token",
        &[("Authorization", &bearer), ("Content-Type", JSON_ACCEPT)],
        b"",
    )?;
    if let Some(denied) = reply.denied() {
        return Err(denied);
    }
    if reply.status != 200 {
        return Err(Denied::Other(reply.status));
    }
    let token = reply
        .field("token")
        .filter(|t| !t.is_empty())
        .ok_or(Denied::Token)?;
    let expires_at = reply
        .field("expires_at")
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|at| *at > 0)
        .or_else(|| account::jwt_expiry(&token));
    Ok(Pass {
        token: std::sync::Arc::from(token),
        expires_at,
        quota_remaining: reply.header_number("X-Quota-Remaining"),
        quota_reset: reply.header_number("X-Quota-Reset"),
        quota_limit: reply.header_number("X-Quota-Limit"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Frames {
        input: Vec<u8>,
        at: usize,
        written: Vec<u8>,
    }

    impl Frames {
        fn new(input: Vec<u8>) -> Self {
            Self {
                input,
                at: 0,
                written: Vec::new(),
            }
        }
    }

    impl std::io::Read for Frames {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let take = buf.len().min(self.input.len() - self.at);
            buf[..take].copy_from_slice(&self.input[self.at..self.at + take]);
            self.at += take;
            Ok(take)
        }
    }

    impl std::io::Write for Frames {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn an_end_stream_header_waits_for_its_continuation() {
        use crate::h2::{
            Decoder, F_END, F_END_HEADERS, T_CONT, T_HEADERS, block_encode, frame_head,
        };
        let block = block_encode(&[(":status", "200")]);
        let mut wire = Vec::new();
        wire.extend_from_slice(&frame_head(0, T_HEADERS, F_END, 1));
        wire.extend_from_slice(&frame_head(block.len(), T_CONT, F_END_HEADERS, 1));
        wire.extend_from_slice(&block);
        let mut frames = Frames::new(wire);
        let reply = read_h2_reply(
            &mut frames,
            &mut Decoder::default(),
            1,
            "example.test",
            "/",
            MAX_BODY,
        )
        .expect("the continuation completes the head");
        assert_eq!(reply.status, 200);
    }

    #[test]
    fn a_header_block_above_the_advertised_limit_is_refused() {
        use crate::h2::{Decoder, F_END_HEADERS, T_CONT, frame_head};
        let chunk = vec![b'a'; 131_073];
        let mut wire = Vec::new();
        for at in 0..2 {
            let flags = if at == 1 { F_END_HEADERS } else { 0 };
            wire.extend_from_slice(&frame_head(chunk.len(), T_CONT, flags, 1));
            wire.extend_from_slice(&chunk);
        }
        let mut frames = Frames::new(wire);
        let error = read_h2_reply(
            &mut frames,
            &mut Decoder::default(),
            1,
            "example.test",
            "/",
            MAX_BODY,
        )
        .expect_err("the cumulative block is too large");
        assert!(error.contains("header block above 262144"), "{error}");
    }

    #[test]
    fn a_frame_head_claiming_a_huge_body_is_refused_before_its_allocation() {
        use crate::h2::Decoder;
        let mut frames = std::io::Cursor::new(vec![0xff, 0xff, 0xff, 0x01, 0x00, 0, 0, 0, 1]);
        let error = read_h2_reply(
            &mut frames,
            &mut Decoder::default(),
            1,
            "example.test",
            "/",
            MAX_BODY,
        )
        .expect_err("a frame past the body cap is refused");
        assert!(error.contains("frame above"), "{error}");
        assert_eq!(
            frames.position(),
            9,
            "the claimed body was never read into a buffer"
        );
    }

    #[test]
    fn data_before_headers_is_refused() {
        use crate::h2::{Decoder, T_DATA, frame_head};
        let mut wire = Vec::new();
        wire.extend_from_slice(&frame_head(1, T_DATA, 0, 1));
        wire.push(b'x');
        let mut frames = Frames::new(wire);
        let error = read_h2_reply(
            &mut frames,
            &mut Decoder::default(),
            1,
            "example.test",
            "/",
            MAX_BODY,
        )
        .expect_err("data before headers has no status");
        assert!(error.contains("data before headers"), "{error}");
    }

    fn piped(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(bytes);
        out
    }

    #[test]
    fn an_ascii_identity_takes_the_same_path_as_the_unicode_fold() {
        fn reference(email: &str) -> String {
            email
                .chars()
                .filter(|c| !is_padding(*c))
                .flat_map(char::to_lowercase)
                .collect()
        }
        for email in [
            "",
            "  User@Example.COM \n",
            "a\u{200B}b@example.com",
            "İ@example.com",
            "\u{FEFF}name\t@example.com\u{3000}",
        ] {
            assert_eq!(normalize_identity(email), reference(email), "{email:?}");
        }
        let kelvin = char::from_u32(0x212A).expect("the kelvin sign");
        let email = format!("{kelvin}@example.com");
        assert_eq!(normalize_identity(&email), reference(&email));
    }

    #[test]
    fn a_request_carries_the_line_the_host_the_agent_and_the_length() {
        let raw = request(
            "POST",
            "api.accounts.firefox.com",
            "/v1/account/login",
            &[
                ("User-Agent", USER_AGENT),
                ("Accept", JSON_ACCEPT),
                ("X-A", "1"),
            ],
            b"{}",
        );
        let text = String::from_utf8(raw).expect("ascii");
        assert!(
            text.starts_with(
                "POST /v1/account/login HTTP/1.1\r\nHost: api.accounts.firefox.com\r\n"
            )
        );
        assert!(text.contains("\r\nUser-Agent: MozillaVPN/2.35.0 (sys:linux; iap:true)\r\n"));
        assert!(text.contains("\r\nAccept: application/json\r\n"));
        assert!(text.contains("\r\nX-A: 1\r\n"));
        assert!(text.ends_with("\r\nContent-Length: 2\r\n\r\n{}"));
    }

    /// The head beside its body is the one request, at every length the decimal count reaches.
    #[test]
    fn a_head_and_its_body_are_the_whole_request() {
        for len in [0usize, 1, 9, 10, 99, 100, 127, 128, 16_383, 16_384, 65_535] {
            let body = vec![0xa5u8; len];
            let whole = request("POST", "cdn.example", "/", &[("X-A", "1")], &body);
            let head = request_head("POST", "cdn.example", "/", &[("X-A", "1")], body.len());
            let mut beside = head.clone();
            beside.extend_from_slice(&body);
            assert_eq!(beside, whole, "{len} octets");
            assert!(
                head.capacity() < 512,
                "a {len}-octet body is not staged in the head: {} bytes of room",
                head.capacity()
            );
        }
    }

    /// The staged request buys a buffer the body's size; the head beside it buys only the head.
    #[test]
    fn the_head_beside_the_body_does_not_allocate_the_body() {
        let body = vec![0x5au8; 64 * 1024];
        let (staged, staged_counts) = ferrox_core::alloc_count::measure(|| {
            request("POST", "cdn.example", "/", &[("X-A", "1")], &body)
        });
        let (head, head_counts) = ferrox_core::alloc_count::measure(|| {
            request_head("POST", "cdn.example", "/", &[("X-A", "1")], body.len())
        });
        assert!(staged.len() > body.len());
        assert!(
            staged_counts.bytes >= body.len(),
            "the staged request copies the body: {} bytes",
            staged_counts.bytes
        );
        assert!(
            head_counts.bytes < 1024,
            "the head is not the body's size: {} bytes",
            head_counts.bytes
        );
        assert!(head.len() < staged.len());
    }

    #[test]
    fn the_account_hosts_fall_back_both_ways() {
        let roots: ferrox_core::tls::Anchors = Vec::new().into();
        let oauth = Endpoint::parse("https://oauth.accounts.firefox.com/v1", roots.clone())
            .expect("parses");
        let hosts: Vec<String> = fxa_attempts(&oauth)
            .into_iter()
            .map(|endpoint| endpoint.host)
            .collect();
        assert_eq!(
            hosts,
            ["oauth.accounts.firefox.com", "api.accounts.firefox.com"]
        );
        let api = Endpoint::parse("https://api.accounts.firefox.com/v1", roots).expect("parses");
        let hosts: Vec<String> = fxa_attempts(&api)
            .into_iter()
            .map(|endpoint| endpoint.host)
            .collect();
        assert_eq!(
            hosts,
            ["api.accounts.firefox.com", "oauth.accounts.firefox.com"]
        );
    }

    #[test]
    fn a_token_route_is_the_one_each_origin_publishes() {
        let roots: ferrox_core::tls::Anchors = Vec::new().into();
        let oauth = Endpoint::parse("https://oauth.accounts.firefox.com/v1", roots.clone())
            .expect("parses");
        assert_eq!(token_paths(&oauth, false), ["/token", "/oauth/token"]);
        assert_eq!(token_paths(&oauth, true), ["/oauth/token", "/token"]);
        let api = Endpoint::parse("https://api.accounts.firefox.com/v1", roots).expect("parses");
        assert_eq!(token_paths(&api, false), ["/oauth/token", "/token"]);
    }

    #[test]
    fn only_the_browser_plane_on_the_real_firefox_host_speaks_h2() {
        let roots = Vec::new().into();
        let fxa = Endpoint::parse("https://oauth.accounts.firefox.com/v1", roots).expect("parses");
        assert!(!wants_h2(&fxa, crate::foxy_challenge::Agent::Api));
        assert!(!wants_h2(&fxa, crate::foxy_challenge::Agent::Fxa));
        assert!(wants_h2(&fxa, crate::foxy_challenge::Agent::Page));
        assert!(wants_h2(&fxa, crate::foxy_challenge::Agent::Text));
        assert!(wants_h2(&fxa, crate::foxy_challenge::Agent::TextApi));
        let pinned = Endpoint {
            address: Some("127.0.0.1:1".parse().expect("addr")),
            ..fxa
        };
        assert!(!wants_h2(&pinned, crate::foxy_challenge::Agent::Page));
    }

    #[test]
    fn a_reply_splits_its_head_from_a_content_length_body() {
        let raw = piped(b"HTTP/1.1 200 OK\r\nX-Quota-Limit: 10\r\nContent-Length: 5\r\n\r\nhello");
        let reply = read_reply(&mut raw.as_slice(), DEFAULT_READ_CHUNK).expect("reads");
        assert_eq!(reply.status, 200);
        assert_eq!(reply.header("x-quota-limit"), Some("10"));
        assert_eq!(reply.header_number("X-Quota-Limit"), Some(10));
        assert_eq!(reply.body, b"hello");
    }

    #[test]
    fn a_limited_reply_reads_the_body_in_chunks() {
        struct Recording<'a> {
            inner: &'a [u8],
            max: usize,
        }
        impl Read for Recording<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.max = self.max.max(buf.len());
                self.inner.read(buf)
            }
        }
        let mut raw = b"HTTP/1.1 200 OK\r\nContent-Length: 8192\r\n\r\n".to_vec();
        raw.extend(std::iter::repeat_n(b'x', 8192));
        let mut reader = Recording {
            inner: &raw,
            max: 0,
        };
        let reply = read_reply(&mut reader, 4096).expect("reads");
        assert_eq!(reply.body.len(), 8192);
        assert!(reader.max <= 4096, "{}", reader.max);
    }

    #[test]
    fn a_chunked_body_is_reassembled_before_it_is_read() {
        let raw = piped(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;foo=bar\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
        );
        let reply = read_reply(&mut raw.as_slice(), DEFAULT_READ_CHUNK).expect("reads");
        assert_eq!(reply.status, 200);
        assert_eq!(reply.body, b"hello world");
    }

    #[test]
    fn an_informational_response_is_consumed_before_the_final_one() {
        let raw = piped(
            b"HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        );
        let reply = read_reply(&mut raw.as_slice(), DEFAULT_READ_CHUNK).expect("reads");
        assert_eq!(reply.status, 200);
        assert_eq!(reply.body, b"ok");
    }

    #[test]
    fn a_body_written_to_a_file_keeps_the_bytes_in_order() {
        let dir = std::env::temp_dir().join(format!("ferrox-body-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("body.part");
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&path)
            .expect("part file");
        let headers = vec![("Transfer-Encoding".to_owned(), "chunked".to_owned())];
        let mut raw = &b"5;foo=bar\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"[..];
        read_body_to(&mut raw, &headers, 3, 64, &mut file).expect("reads");
        file.flush().expect("flush");
        assert_eq!(std::fs::read(&path).expect("body"), b"hello world");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_body_without_a_length_is_read_to_eof() {
        let mut raw = &b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello world"[..];
        let reply = read_reply(&mut raw, 3).expect("reads");
        assert_eq!(reply.body, b"hello world");
    }

    #[test]
    fn a_reset_content_reply_never_reads_a_body() {
        let mut raw = &b"HTTP/1.1 205 Reset Content\r\n\r\nSHOULD-NOT-BE-READ"[..];
        let reply = read_reply(&mut raw, 3).expect("reads");
        assert!(
            reply.body.is_empty(),
            "205 is terminated by its header section, so the bytes after it are not a body"
        );
    }

    #[test]
    fn a_body_without_a_length_reads_to_eof_without_a_connection_hint() {
        let mut raw = &b"HTTP/1.1 200 OK\r\n\r\nhello world"[..];
        let reply = read_reply(&mut raw, 3).expect("reads");
        assert_eq!(reply.body, b"hello world");
    }

    #[test]
    fn a_close_token_inside_a_connection_list_reads_to_eof() {
        let mut raw = &b"HTTP/1.1 200 OK\r\nConnection: keep-alive, close\r\n\r\nhello world"[..];
        let reply = read_reply(&mut raw, 3).expect("reads");
        assert_eq!(reply.body, b"hello world");
    }

    #[test]
    fn a_reply_without_a_length_is_a_head_and_nothing_else() {
        let raw = piped(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n");
        let reply = read_reply(&mut raw.as_slice(), DEFAULT_READ_CHUNK).expect("reads");
        assert_eq!(reply.status, 407);
        assert!(reply.body.is_empty(), "a head carries no body");
        assert_eq!(reply.header_number("X-Quota-Reset"), None);
    }

    #[test]
    fn a_head_that_is_not_a_reply_is_refused_rather_than_guessed() {
        for raw in [
            &b"garbage\r\n\r\n"[..],
            &b"HTTP/2 200\r\n\r\n"[..],
            &b"HTTP/1.1 20 OK\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK"[..],
        ] {
            assert!(
                read_reply(&mut &raw[..], DEFAULT_READ_CHUNK).is_err(),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn an_unterminated_head_stops_allocating_at_its_cap() {
        let raw = vec![b'a'; MAX_HEAD * 64];
        let (answer, counts) = ferrox_core::alloc_count::measure(|| {
            read_reply(&mut raw.as_slice(), DEFAULT_READ_CHUNK)
        });
        assert!(answer.is_err(), "a head with no terminator is refused");
        assert!(
            counts.bytes < MAX_HEAD * 8,
            "the head is bounded before it is buffered: {} bytes",
            counts.bytes
        );
    }

    #[test]
    fn a_json_field_is_read_as_a_string_or_a_number_and_nothing_else() {
        let reply = Reply {
            status: 200,
            reason: String::new(),
            headers: Vec::new(),
            body: br#"{"token":"a.b.c","expires_at":1735689600,"maxBytes":null,"flag":true}"#
                .to_vec(),
        };
        assert_eq!(reply.field("token").as_deref(), Some("a.b.c"));
        assert_eq!(reply.field("expires_at").as_deref(), Some("1735689600"));
        assert_eq!(reply.field("maxBytes"), None, "a null is not a value");
        assert_eq!(reply.field("flag").as_deref(), Some("true"));
        assert_eq!(reply.field("absent"), None);
    }

    #[test]
    fn the_status_taxonomy_is_the_one_the_references_name() {
        assert_eq!(Denied::of(401), Some(Denied::Token));
        assert_eq!(Denied::of(403), Some(Denied::Token));
        assert_eq!(Denied::of(406), Some(Denied::Challenged(406)));
        assert_eq!(Denied::of(429), Some(Denied::Quota(0)));
        assert_eq!(Denied::of(500), None);
        assert!(
            Denied::of(406)
                .expect("challenged")
                .to_string()
                .contains("challenge")
        );
    }

    /// The wait only a head can name, read where the status is decided.
    #[test]
    fn a_rate_limit_carries_the_wait_its_head_names() {
        let with = Reply {
            status: 429,
            reason: String::new(),
            headers: vec![("Retry-After".to_owned(), " 37 ".to_owned())],
            body: Vec::new(),
        };
        assert_eq!(with.denied(), Some(Denied::Quota(37)));
        assert_eq!(with.denied().expect("quota").retry_after(), 37);
        let without = Reply {
            status: 429,
            reason: String::new(),
            headers: vec![("Content-Length".to_owned(), "0".to_owned())],
            body: Vec::new(),
        };
        assert_eq!(
            without.denied(),
            Denied::of(429),
            "a silent 429 names no wait"
        );
        let date = Reply {
            status: 429,
            reason: String::new(),
            headers: vec![(
                "Retry-After".to_owned(),
                "Wed, 21 Oct 2026 07:28:00 GMT".to_owned(),
            )],
            body: Vec::new(),
        };
        assert_eq!(
            date.denied(),
            Some(Denied::Quota(0)),
            "the date form is not a number, so no wait"
        );
        let refused = Reply {
            status: 401,
            reason: String::new(),
            headers: vec![("Retry-After".to_owned(), "37".to_owned())],
            body: Vec::new(),
        };
        assert_eq!(
            refused.denied(),
            Some(Denied::Token),
            "only a rate limit names a wait"
        );
    }

    /// The refusal that ends a renewal, and the ones that only slow it down.
    #[test]
    fn a_refused_credential_is_the_only_answer_a_second_ask_cannot_change() {
        assert!(Denied::Token.is_final());
        assert!(
            !Denied::Token.is_retryable(),
            "the credential itself is the end"
        );
        let refused_pass = Denied::Pass;
        assert!(!refused_pass.is_final(), "a refused pass keeps the grant");
        assert!(
            !refused_pass.is_retryable(),
            "and a second ask with the same account cannot change it"
        );
        for slow in [
            Denied::Quota(0),
            Denied::Quota(37),
            Denied::Challenged(406),
            Denied::Unreachable("dial".to_owned()),
            Denied::Other(500),
        ] {
            assert!(!slow.is_final(), "{slow}");
            assert!(slow.is_retryable(), "{slow}");
        }
        assert_eq!(Denied::Quota(37).retry_after(), 37);
        assert_eq!(
            Denied::Other(429).retry_after(),
            0,
            "only a quota names a wait"
        );
    }

    #[test]
    fn an_access_token_is_stale_before_it_expires_rather_than_at_it() {
        let auth = Auth {
            access_token: "t".to_owned(),
            refresh_token: "r".to_owned(),
            expires_at: 1_000,
        };
        assert!(auth.valid_at(900));
        assert!(!auth.valid_at(940), "the clock skew margin");
        assert!(!auth.valid_at(1_000));
    }

    #[test]
    fn an_endpoint_names_itself_and_keeps_the_address_out_of_the_tls_name() {
        let endpoint =
            Endpoint::parse("https://vpn.mozilla.org", Vec::new().into()).expect("parses");
        assert_eq!(endpoint.host, "vpn.mozilla.org");
        assert_eq!(endpoint.port, 443);
        assert_eq!(endpoint.address, None);
        assert_eq!(endpoint.origin(), "vpn.mozilla.org");
        let pinned = Endpoint {
            address: Some("127.0.0.1:443".parse().expect("addr")),
            ..endpoint.clone()
        };
        assert_eq!(
            pinned.host, "vpn.mozilla.org",
            "the pin dial keeps the name"
        );
        assert!(Endpoint::parse("http://vpn.mozilla.org", Vec::new().into()).is_none());
        assert!(Endpoint::parse("vpn.mozilla.org", Vec::new().into()).is_none());
        assert_eq!(
            Endpoint::parse("https://127.0.0.1:8443", Vec::new().into())
                .expect("parses")
                .address,
            Some("127.0.0.1:8443".parse().expect("addr")),
            "a numeric origin is read at the parse, so an ask dials it without asking the resolver"
        );
        assert_eq!(
            Endpoint::parse("https://host:8443", Vec::new().into())
                .expect("parses")
                .port,
            8443
        );
        for url in ["https://host", "https://host/"] {
            let endpoint = Endpoint::parse(url, Vec::new().into()).expect("parses");
            assert_eq!(
                endpoint.url(""),
                "/",
                "a root URL keeps the origin-form target the server expects"
            );
            assert_eq!(
                endpoint.url("/account/login"),
                "/account/login",
                "a root URL does not double its slash before an API path"
            );
        }
    }

    #[test]
    fn a_bracketed_ipv6_authority_keeps_its_port_apart_from_the_address() {
        let endpoint = Endpoint::parse("https://[2001:db8::1]", Vec::new().into()).expect("parses");
        assert_eq!(endpoint.host, "2001:db8::1");
        assert_eq!(endpoint.port, 443);
        assert_eq!(
            endpoint.address,
            Some("[2001:db8::1]:443".parse().expect("addr"))
        );
        assert_eq!(endpoint.host_header().as_ref(), "[2001:db8::1]");
        let endpoint =
            Endpoint::parse("https://[2001:db8::1]:8443", Vec::new().into()).expect("parses");
        assert_eq!(endpoint.host, "2001:db8::1");
        assert_eq!(endpoint.port, 8443);
        assert_eq!(
            endpoint.address,
            Some("[2001:db8::1]:8443".parse().expect("addr"))
        );
        assert_eq!(endpoint.host_header().as_ref(), "[2001:db8::1]:8443");
        let head = String::from_utf8(request_head("GET", &endpoint.host_header(), "/", &[], 0))
            .expect("ascii");
        assert!(head.contains("\r\nHost: [2001:db8::1]:8443\r\n"));
    }

    #[test]
    fn a_challenge_on_another_name_drops_the_stale_numeric_dial() {
        let endpoint = Endpoint::parse("https://203.0.113.1", Vec::new().into()).expect("parses");
        let challenged = endpoint.challenged("oauth.accounts.firefox.com");
        assert_eq!(challenged.host, "oauth.accounts.firefox.com");
        assert_eq!(challenged.port, 443);
        assert_eq!(challenged.address, None);
        assert_eq!(
            challenged.dial_edge(),
            ("oauth.accounts.firefox.com".to_owned(), 443)
        );
        assert!(challenged.host_header.is_none());
    }

    #[test]
    fn a_challenge_under_a_hostname_fronting_keeps_the_edge_it_dials() {
        let endpoint = Endpoint::parse("https://vpn.mozilla.org", Vec::new().into())
            .expect("parses")
            .with_fronting(
                "vpn.mozilla.org",
                "edge.example",
                8443,
                false,
                None,
                Vec::new(),
            )
            .expect("fronted");
        let challenged = endpoint.challenged("oauth.accounts.firefox.com");
        assert_eq!(challenged.host, "oauth.accounts.firefox.com");
        assert_eq!(challenged.port, 443);
        assert_eq!(challenged.address, None);
        assert_eq!(challenged.dial_edge(), ("edge.example".to_owned(), 8443));
    }

    #[test]
    fn a_challenge_under_fronting_keeps_the_edge_it_dials() {
        let endpoint = Endpoint::parse("https://vpn.mozilla.org", Vec::new().into())
            .expect("parses")
            .with_fronting(
                "vpn.mozilla.org",
                "203.0.113.9",
                443,
                false,
                None,
                Vec::new(),
            )
            .expect("fronted");
        let challenged = endpoint.challenged("oauth.accounts.firefox.com");
        assert_eq!(challenged.host, "oauth.accounts.firefox.com");
        assert_eq!(
            challenged.address,
            Some("203.0.113.9:443".parse().expect("addr"))
        );
        assert!(challenged.host_header.is_none());
    }

    /// The pause before the next ask: the plane's own when it names one, else a curve that grows and stops growing.
    #[test]
    fn the_next_ask_waits_the_gap_the_plane_names_or_a_curve_that_caps() {
        let named = Denied::Quota(37);
        assert_eq!(renewal_gap(&named, 0, Some(600)), Duration::from_secs(37));
        assert_eq!(
            renewal_gap(&named, 4, Some(10)),
            Duration::from_secs(37),
            "a named wait outlives the pass rather than hammering the plane"
        );
        assert_eq!(
            renewal_gap(&Denied::Quota(u64::MAX), 0, None),
            Duration::from_secs(crate::budgets::ACCOUNT_NAMED_WAIT_MAX),
            "a wait past the named ceiling is not slept on"
        );
        let guessed = Denied::Unreachable("dial".to_owned());
        for (attempt, want) in [
            (0, 5),
            (1, 10),
            (2, 20),
            (3, 40),
            (4, 80),
            (5, 160),
            (6, 320),
            (7, 640),
            (8, 900),
            (64, 900),
        ] {
            assert_eq!(
                renewal_gap(&guessed, attempt, None),
                Duration::from_secs(want)
            );
        }
        assert_eq!(
            renewal_gap(&guessed, 2, Some(7)),
            Duration::from_secs(7),
            "a pass about to lapse is asked about sooner"
        );
        assert_eq!(
            renewal_gap(&guessed, 2, Some(0)),
            Duration::from_secs(1),
            "a lapsed pass still leaves a second between asks"
        );
        assert_eq!(
            renewal_gap(&Denied::Token, 0, Some(7)),
            Duration::from_secs(5),
            "a token refusal is asked by nothing: is_final ends the clock before the gap"
        );
    }

    #[test]
    fn a_tls_endpoint_without_resumption_disables_it() {
        let endpoint = Endpoint::parse("https://example.test", Vec::new().into()).expect("parses");
        assert!(endpoint.tls().resumption);
        assert!(endpoint.tls_h2().resumption);
        let endpoint = endpoint.without_resumption();
        assert!(!endpoint.tls().resumption);
        assert!(!endpoint.tls_h2().resumption);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_parent_directory_is_not_followed() {
        use std::os::unix::fs::symlink;
        let base = std::env::temp_dir().join(format!("ferrox-foxy-parent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let outside = base.join("outside");
        std::fs::create_dir_all(&outside).expect("outside dir");
        symlink(&outside, base.join("linkparent")).expect("symlink");
        let path = base.join("linkparent").join("session.json");
        let file =
            TokenFile::new(path.to_str().expect("utf-8"), "user@example.test").expect("token file");
        assert!(
            !file.save(None, Some("pending")),
            "a symlinked parent refuses the save"
        );
        assert!(
            !outside.join("session.json").exists(),
            "nothing is created through the symlink"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_lock_file_is_not_followed() {
        use std::os::unix::fs::symlink;
        let directory =
            std::env::temp_dir().join(format!("ferrox-foxy-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("directory");
        let path = directory.join("session.json");
        let victim = directory.join("victim");
        std::fs::write(&victim, b"do not touch").expect("victim");
        symlink(&victim, directory.join("session.json.lock")).expect("symlink");
        let file =
            TokenFile::new(path.to_str().expect("utf-8"), "user@example.test").expect("token file");
        assert!(
            file.lock_file().is_none(),
            "a symlink at the lock path is not followed"
        );
        assert_eq!(
            std::fs::read(&victim).expect("victim after"),
            b"do not touch",
            "the lock target was not touched"
        );
        let _ = std::fs::remove_dir_all(&directory);
    }
}

#[cfg(test)]
mod activation {
    use super::loopback::{ACTIVATION_QUOTA, ACTIVE, EDGE, TWO_FACTOR};

    /// An account that never activated its entitlement is refused a pass: activate, mint again, one retry.
    #[test]
    fn a_refused_pass_is_activated_once_and_minted_again() {
        let _turn = EDGE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ACTIVE.store(false, std::sync::atomic::Ordering::Relaxed);
        // The edge mints only for a verified session; a turn that left the two-factor flag set would park this sign-in at the code instead.
        TWO_FACTOR.store(false, std::sync::atomic::Ordering::Relaxed);
        let (address, roots) = super::loopback::edge();
        let account = super::loopback::account(address, roots);
        account
            .sign_in("person@example.com", "hunter2")
            .expect("signs in");
        assert!(
            account.current().token.starts_with("eyJ"),
            "the pass arrives after one activation"
        );
        ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn an_activation_quota_denial_reaches_the_caller() {
        let _turn = EDGE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ACTIVE.store(false, std::sync::atomic::Ordering::Relaxed);
        ACTIVATION_QUOTA.store(true, std::sync::atomic::Ordering::Relaxed);
        TWO_FACTOR.store(false, std::sync::atomic::Ordering::Relaxed);
        let (address, roots) = super::loopback::edge();
        let account = super::loopback::account(address, roots);
        let result = account.sign_in("person@example.com", "hunter2");
        ACTIVATION_QUOTA.store(false, std::sync::atomic::Ordering::Relaxed);
        ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
        let denied = result.expect_err("the activation was refused for quota");
        assert_eq!(denied, super::Denied::Quota(37));
    }
}

/// The whole account, from sign-in to a pass, with the renewal on a clock the dial already reads.
#[derive(Debug, Clone)]
pub(crate) struct Account {
    pub(crate) fxa: Endpoint,
    pub(crate) guardian: Endpoint,
    /// A sign-in stopped at two-factor, holding the session token the code must be submitted against.
    pub(crate) pending: std::sync::Arc<std::sync::Mutex<Option<String>>>,
    /// The method that stopped the sign-in, so an authenticator code goes to its own route.
    pub(crate) pending_method: std::sync::Arc<std::sync::Mutex<Option<String>>>,
    /// One jar for both hosts, so a challenge solved on one is not solved twice.
    pub(crate) jar: std::sync::Arc<Mutex<Jar>>,
    pub(crate) auth: std::sync::Arc<std::sync::Mutex<Auth>>,
    pub(crate) pass: std::sync::Arc<std::sync::Mutex<Pass>>,
    /// Where the grant is kept between launches; none is a lane that signs in every time.
    pub(crate) tokens: Option<TokenFile>,
    /// The last allowance line announced, so renewals repeat only when the pass's allowance changes.
    pub(crate) announced_allowance: std::sync::Arc<std::sync::Mutex<Option<String>>>,
    /// One renewal clock per account, however many callers arm it.
    pub(crate) renewal_started: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

pub(crate) fn epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

fn nonce() -> Option<String> {
    let mut raw = [0u8; 6];
    getrandom::fill(&mut raw).ok()?;
    Some(ferrox_core::b64::encode(&raw))
}

impl Account {
    /// Signs in, exchanges the session token, and mints the first pass.
    pub(crate) fn sign_in(&self, email: &str, password: &str) -> Result<(), Denied> {
        let Login {
            session,
            verified,
            method,
        } = login(&self.fxa, &self.jar, email, password)?;
        // A two-factor session needs its code; an email-verification session still exchanges, so the password path does not fall back to a browser.
        if !verified
            && method
                .as_deref()
                .is_some_and(|method| method.ends_with("-2fa"))
        {
            *self.pending.lock().map_err(|_| Denied::Token)? = Some(session);
            *self.pending_method.lock().map_err(|_| Denied::Token)? = method;
            self.persist();
            return Ok(());
        }
        self.exchange(&session, epoch())
    }

    /// Exchanges a session token already minted by the sign-in page, skipping the password and its challenge.
    pub(crate) fn sign_in_session(&self, session: &str) -> Result<(), Denied> {
        let session = session.trim().trim_matches('"').to_ascii_lowercase();
        if session.len() != 64 || !session.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(Denied::Token);
        }
        self.exchange(&session, epoch())
    }

    /// Continues from the grant a previous launch stored: a live access token is used, a lapsed one is refreshed, and only a rejected grant reaches the password again.
    pub(crate) fn resume(&self, session: Session) -> Result<(), Denied> {
        if let Some(pending) = session.pending {
            *self.pending.lock().map_err(|_| Denied::Token)? = Some(pending);
            *self.pending_method.lock().map_err(|_| Denied::Token)? = session.pending_method;
            return Ok(());
        }
        let auth = session.auth.ok_or(Denied::Token)?;
        let current = self.auth.lock().map_err(|_| Denied::Token)?.clone();
        // A retry keeps the grant a refresh already rotated in, rather than spending the old token a second time.
        let auth = if !current.access_token.is_empty() && current.valid_at(epoch()) {
            current
        } else {
            *self.auth.lock().map_err(|_| Denied::Token)? = auth.clone();
            auth
        };
        if auth.valid_at(epoch()) {
            match self.mint(&auth.access_token) {
                // A clock-valid token the plane refuses is not a dead session until a refresh says so: spend the grant, not the password.
                Err(Denied::Token) if !auth.refresh_token.is_empty() => {
                    let fresh = self.refresh(&auth, true)?;
                    self.mint(&fresh.access_token).map_err(refused_pass)
                }
                other => other,
            }
        } else if !auth.refresh_token.is_empty() {
            let fresh = self.refresh(&auth, false)?;
            self.mint(&fresh.access_token).map_err(refused_pass)
        } else {
            Err(Denied::Token)
        }
    }

    /// Forgets a grant the plane refused, so the next launch asks for the password instead of replaying a dead token.
    pub(crate) fn forget(&self) -> bool {
        let refused = if let Ok(mut auth) = self.auth.lock() {
            let refused = auth.access_token.clone();
            *auth = Auth {
                access_token: String::new(),
                refresh_token: String::new(),
                expires_at: 0,
            };
            refused
        } else {
            return false;
        };
        self.tokens
            .as_ref()
            .is_none_or(|tokens| tokens.clear_if(&refused))
    }

    /// Sets the new grant before minting so a refresh that is written but not yet used still renews the next launch; `forced` stops trusting a clock the plane has already refused.
    fn refresh(&self, stale: &Auth, forced: bool) -> Result<Auth, Denied> {
        // Another lane may have rotated the file's grant since this launch loaded it: that refresh token is the live one, even when its access token has lapsed.
        let base = self
            .tokens
            .as_ref()
            .and_then(|tokens| tokens.rotated_from(&stale.access_token))
            .unwrap_or_else(|| stale.clone());
        // The forced grant was refused, but a rotation another lane wrote since is untried: adopting it spends nothing.
        if base.valid_at(epoch()) && (!forced || base.access_token != stale.access_token) {
            return Ok(self.adopt(base));
        }
        // The refused grant is the one this lane attempted, so cleanup names it rather than a stale in-memory pair.
        *self.auth.lock().map_err(|_| Denied::Token)? = base.clone();
        let now = epoch();
        let fresh = match token(&self.fxa, &self.jar, None, Some(&base.refresh_token), now) {
            Ok(fresh) => fresh,
            Err(Denied::Token) => {
                // A refusal can mean another lane spent this rotating grant first: give its write a second before asking for a password.
                let mut adopted = None;
                for _ in 0..5 {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    adopted = self
                        .tokens
                        .as_ref()
                        .and_then(|tokens| tokens.rotated_from(&base.access_token))
                        .filter(|fresh| fresh.valid_at(epoch()))
                        .map(|fresh| self.adopt(fresh));
                    if adopted.is_some() {
                        break;
                    }
                }
                adopted.ok_or(Denied::Token)?
            }
            Err(other) => return Err(other),
        };
        *self.auth.lock().map_err(|_| Denied::Token)? = fresh.clone();
        if !self.persist_after(Some(&base.refresh_token))
            && !self.persist_after(Some(&base.refresh_token))
        {
            return Err(Denied::Unreachable(
                "the session store stayed locked".to_owned(),
            ));
        }
        Ok(fresh)
    }

    /// The grant another lane rotated in, kept in memory so the pass and the next refresh use it.
    fn adopt(&self, fresh: Auth) -> Auth {
        if let Ok(mut auth) = self.auth.lock() {
            *auth = fresh.clone();
        }
        fresh
    }

    fn persist(&self) -> bool {
        self.persist_after(None)
    }

    fn persist_after(&self, expected_refresh: Option<&str>) -> bool {
        let Some(tokens) = &self.tokens else {
            return true;
        };
        let auth = self.auth.lock().ok().map(|auth| auth.clone());
        let pending = self.pending.lock().ok().and_then(|pending| pending.clone());
        let method = self
            .pending_method
            .lock()
            .ok()
            .and_then(|method| method.clone());
        tokens.save_pending_checked(
            auth.as_ref(),
            pending.as_deref(),
            method.as_deref(),
            expected_refresh,
        )
    }

    /// Turns a session token into an access token and mints the first pass.
    fn exchange(&self, session: &str, now: u64) -> Result<(), Denied> {
        let auth = token(&self.fxa, &self.jar, Some(session), None, now)?;
        *self.auth.lock().map_err(|_| Denied::Token)? = auth.clone();
        *self.pending.lock().map_err(|_| Denied::Token)? = None;
        *self.pending_method.lock().map_err(|_| Denied::Token)? = None;
        self.persist();
        self.mint(&auth.access_token)
    }

    /// Whether the sign-in stopped at two-factor: the one branch a username and password cannot cover.
    pub(crate) fn needs_code(&self) -> bool {
        self.pending.lock().is_ok_and(|pending| pending.is_some())
    }

    /// Confirms the two-factor code the sign-in asked for.
    pub(crate) fn verify_code(&self, code: &str) -> Result<(), Denied> {
        let session = self
            .pending
            .lock()
            .map_err(|_| Denied::Token)?
            .clone()
            .ok_or(Denied::Token)?;
        // The code arrives from the same autofill that pads the identity; strip its padding, keep its case, before it is sent.
        let code = sanitize_code(code);
        if code.is_empty() || !code.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(Denied::Token);
        }
        let body = account::code_body(&code);
        let method = self
            .pending_method
            .lock()
            .map_err(|_| Denied::Token)?
            .clone();
        let totp = method.as_deref() == Some("totp-2fa");
        let path = if totp {
            "/session/verify/totp"
        } else {
            "/session/verify_code"
        };
        let (id, mac) = account::hawk_credentials(&session).ok_or(Denied::Token)?;
        let mut last = Denied::Unreachable("no Firefox Accounts host".to_owned());
        for endpoint in fxa_attempts(&self.fxa) {
            let now = epoch();
            let nonce = nonce().ok_or(Denied::Token)?;
            let authorization = Signed {
                method: "POST",
                path: &endpoint.url(path),
                host: &endpoint.origin(),
                port: endpoint.port,
                body: body.as_slice(),
                timestamp: now,
                nonce: &nonce,
            }
            .header(&id, &mac);
            let reply = match foxy_challenge::send_fxa(
                &endpoint,
                &self.jar,
                "POST",
                path,
                &[
                    ("Content-Type", JSON_ACCEPT),
                    ("Authorization", authorization.as_str()),
                ],
                body.as_slice(),
            ) {
                Ok(reply) => reply,
                Err(denied) if host_may_fallback(&denied) => {
                    last = denied;
                    continue;
                }
                Err(denied) => return Err(denied),
            };
            // A refused code is the account's answer; a host that does not publish the route is not.
            if let Some(denied) = reply.denied() {
                return Err(denied);
            }
            if !(200..300).contains(&reply.status) {
                let denied = Denied::Other(reply.status);
                if host_may_fallback(&denied) {
                    last = denied;
                    continue;
                }
                return Err(denied);
            }
            if totp && reply.field("success").as_deref() != Some("true") {
                return Err(Denied::Token);
            }
            let now = epoch();
            self.exchange(&session, now)?;
            *self.pending.lock().map_err(|_| Denied::Token)? = None;
            return Ok(());
        }
        Err(last)
    }

    pub(crate) fn mint(&self, access_token: &str) -> Result<(), Denied> {
        let minted = match pass(&self.guardian, &self.jar, access_token) {
            // A never-activated entitlement is refused a pass, so the plane activates it and mints once more.
            Err(Denied::Token) => {
                self.activate(access_token)?;
                pass(&self.guardian, &self.jar, access_token)?
            }
            minted => minted?,
        };
        *self.pass.lock().map_err(|_| Denied::Token)? = minted;
        Ok(())
    }

    fn activate(&self, access_token: &str) -> Result<(), Denied> {
        let bearer = format!("Bearer {access_token}");
        let reply = foxy_challenge::send_with_challenge(
            &self.guardian,
            &self.jar,
            "POST",
            "/api/v1/fpn/activate",
            &[("Authorization", &bearer), ("Content-Type", JSON_ACCEPT)],
            b"",
        )?;
        if let Some(denied) = reply.denied() {
            return Err(denied);
        }
        if !(200..300).contains(&reply.status) {
            return Err(Denied::Other(reply.status));
        }
        Ok(())
    }

    /// Refreshes a stale token and mints a new pass, rotated in place so no tunnel is rebuilt to carry it.
    pub(crate) fn renew(&self) -> Result<(), Denied> {
        let auth = self.auth.lock().map_err(|_| Denied::Token)?.clone();
        let auth = if auth.valid_at(epoch()) {
            auth
        } else {
            self.refresh(&auth, false)?
        };
        match self.mint(&auth.access_token) {
            // The plane refused a token FxA still calls live: one forced refresh tells a revoked token from a refused account.
            Err(Denied::Token) if !auth.refresh_token.is_empty() => {
                let fresh = self.refresh(&auth, true)?;
                self.mint(&fresh.access_token).map_err(refused_pass)
            }
            other => other,
        }
    }

    /// Whether a renewal has anything to renew with: a pasted pass alone does not.
    pub(crate) fn can_renew(&self) -> bool {
        self.auth
            .lock()
            .is_ok_and(|auth| !auth.refresh_token.is_empty())
    }

    /// How long until the current pass wants replacing.
    pub(crate) fn renews_in(&self) -> std::time::Duration {
        self.pass
            .lock()
            .map_or(std::time::Duration::from_secs(240), |pass| {
                pass.renews_in(epoch())
            })
    }

    /// What the carried pass has left before it lapses, for a pause that must not outlive it.
    #[must_use]
    pub(crate) fn pass_left(&self) -> Option<u64> {
        self.pass
            .lock()
            .ok()
            .and_then(|pass| pass.expires_at)
            .map(|at| at.saturating_sub(epoch()))
    }

    pub(crate) fn current(&self) -> Pass {
        self.pass.lock().map_or_else(
            |_| Pass {
                token: std::sync::Arc::from(""),
                expires_at: None,
                quota_remaining: None,
                quota_reset: None,
                quota_limit: None,
            },
            |pass| pass.clone(),
        )
    }

    /// Announces the pass's allowance once and on a later renewal only when the line changes; the lock keeps one line whole.
    pub(crate) fn announce_allowance(&self, pass: &Pass) -> bool {
        let Some(line) = pass.allowance_line() else {
            return false;
        };
        let mut announced = match self.announced_allowance.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if announced.as_deref() == Some(line.as_str()) {
            return false;
        }
        let mut stderr = std::io::stderr().lock();
        let _ = std::io::Write::write_fmt(&mut stderr, format_args!("foxy: allowance {line}\n"));
        *announced = Some(line);
        true
    }

    /// Claims the one renewal clock for this account.
    pub(crate) fn claim_renewal(&self) -> bool {
        !self
            .renewal_started
            .swap(true, std::sync::atomic::Ordering::AcqRel)
    }
}

/// A pass refused after `FxA` accepted the grant is an entitlement refusal, not a dead session: keeping the grant avoids a password and its mail.
fn refused_pass(denied: Denied) -> Denied {
    match denied {
        Denied::Token => Denied::Pass,
        other => other,
    }
}

/// When to ask the plane again: its own wait when it names one, else a pause that grows, and never one that would land after the pass still being carried has lapsed.
#[must_use]
pub(crate) fn renewal_gap(
    denied: &Denied,
    attempt: u32,
    pass_left: Option<u64>,
) -> std::time::Duration {
    if let Some(wait) = (denied.retry_after() > 0).then_some(denied.retry_after()) {
        return std::time::Duration::from_secs(
            wait.clamp(1, crate::budgets::ACCOUNT_NAMED_WAIT_MAX),
        );
    }
    let guessed = (crate::budgets::ACCOUNT_BACKOFF_SECS << attempt.min(8))
        .min(crate::budgets::ACCOUNT_RETRY_CAP);
    std::time::Duration::from_secs(pass_left.map_or(guessed, |left| guessed.min(left).max(1)))
}

#[cfg(test)]
mod renewal {
    use super::*;

    fn account_with(pass: Pass) -> Account {
        Account {
            fxa: Endpoint::parse(ferrox_core::foxy::account::FXA_SERVER, Vec::new().into())
                .expect("parses"),
            guardian: Endpoint::parse("https://vpn.mozilla.org", Vec::new().into())
                .expect("parses"),
            jar: std::sync::Arc::new(Mutex::new(Jar::default())),
            pending: std::sync::Arc::new(std::sync::Mutex::new(None)),
            pending_method: std::sync::Arc::new(std::sync::Mutex::new(None)),
            auth: std::sync::Arc::new(std::sync::Mutex::new(Auth {
                access_token: "a".to_owned(),
                refresh_token: "r".to_owned(),
                expires_at: 0,
            })),
            pass: std::sync::Arc::new(std::sync::Mutex::new(pass)),
            tokens: None,
            announced_allowance: std::sync::Arc::new(std::sync::Mutex::new(None)),
            renewal_started: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    #[test]
    fn the_clock_a_pass_asks_for_is_the_one_the_core_wrote() {
        let account = account_with(Pass {
            token: std::sync::Arc::from("t"),
            expires_at: Some(epoch() + 600),
            quota_remaining: None,
            quota_reset: None,
            quota_limit: None,
        });
        let want = account.current().renews_in(epoch());
        assert_eq!(account.renews_in(), want);
    }

    /// A pasted pass has no grant to renew with, so the renewal thread would only spend plane calls.
    #[test]
    fn only_a_signed_in_account_can_renew() {
        let account = account_with(Pass {
            token: std::sync::Arc::from("t"),
            expires_at: None,
            quota_remaining: None,
            quota_reset: None,
            quota_limit: None,
        });
        assert!(
            account.can_renew(),
            "the signed-in account holds a refresh grant"
        );
        *account.auth.lock().expect("locks") = Auth {
            access_token: String::new(),
            refresh_token: String::new(),
            expires_at: 0,
        };
        assert!(!account.can_renew(), "a pasted pass renews with nothing");
    }

    #[test]
    fn an_unknown_expiry_asks_for_the_four_minute_fallback() {
        let account = account_with(Pass {
            token: std::sync::Arc::from("t"),
            expires_at: None,
            quota_remaining: None,
            quota_reset: None,
            quota_limit: None,
        });
        assert_eq!(account.renews_in(), std::time::Duration::from_secs(240));
        assert_eq!(account.current().token.as_ref(), "t");
    }

    fn pass_with_allowance(left: u64) -> Pass {
        Pass {
            token: std::sync::Arc::from("t"),
            expires_at: Some(epoch() + 600),
            quota_remaining: Some(left),
            quota_reset: None,
            quota_limit: Some(50 * (1 << 30)),
        }
    }

    #[test]
    fn the_allowance_is_announced_once_per_distinct_line() {
        let account = account_with(pass_with_allowance(50 * (1 << 30)));
        assert!(
            account.announce_allowance(&account.current()),
            "the first pass announces its allowance"
        );
        assert!(
            !account.announce_allowance(&account.current()),
            "an unchanged renewal must not repeat the line"
        );
        *account.pass.lock().expect("locks") = pass_with_allowance(49 * (1 << 30));
        assert!(
            account.announce_allowance(&account.current()),
            "a changed allowance is announced again"
        );
        assert!(!account.announce_allowance(&account.current()));
    }

    #[test]
    fn concurrent_renewal_callers_arm_only_one_clock() {
        let account = account_with(pass_with_allowance(50 * (1 << 30)));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let clone = account.clone();
            handles.push(std::thread::spawn(move || clone.claim_renewal()));
        }
        let claimed = handles
            .into_iter()
            .map(|handle| handle.join().unwrap_or(false))
            .filter(|claimed| *claimed)
            .count();
        assert_eq!(claimed, 1, "one account starts at most one renewal thread");
    }

    #[test]
    fn concurrent_announcements_print_once() {
        let account = account_with(pass_with_allowance(50 * (1 << 30)));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let clone = account.clone();
            handles.push(std::thread::spawn(move || {
                clone.announce_allowance(&clone.current())
            }));
        }
        let printed = handles
            .into_iter()
            .map(|handle| handle.join().unwrap_or(false))
            .filter(|printed| *printed)
            .count();
        assert_eq!(printed, 1, "one unchanged allowance is printed once");
    }
}

#[cfg(test)]
pub(crate) mod loopback {
    use super::*;
    use crate::conn::Listener;
    use std::sync::mpsc;

    pub(crate) const HOSTS: [&str; 3] = [
        "api.accounts.firefox.com",
        "oauth.accounts.firefox.com",
        "vpn.mozilla.org",
    ];
    use sha2::Digest as _;
    const PREFIX: &str = "/_fs-ch-loopback";
    pub(crate) const SESSION: &str =
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    /// Whether the sign-in stops at two-factor. Process-wide because the answering server runs on its own thread.
    pub(crate) static TWO_FACTOR: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    /// One edge at a time: the flag is process-wide, so the two tests that read it take turns rather than race.
    pub(crate) static EDGE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    /// Whether the plane treats the entitlement as activated, which the activate-and-mint-again path turns on.
    pub(crate) static ACTIVE: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(true);
    /// Whether activation is refused for quota, the one refusal the account path must surface.
    pub(crate) static ACTIVATION_QUOTA: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    /// Whether the edge refuses the `MozillaVPN` agent on `FxA` calls, the UA-class denial the pinned Firefox identity clears.
    pub(crate) static REFUSE_VPN_AGENT: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    /// Whether the origin the account tries first answers the login route as missing.
    pub(crate) static MISSING_LOGIN_ROUTE: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    /// Whether the next login request is refused once, so a test can fail one flow and retry the next.
    pub(crate) static FAIL_NEXT_LOGIN: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    /// Whether the two-factor verification routes answer 503, so a retryable refusal can be tested on loopback.
    pub(crate) static FAIL_VERIFY: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);

    /// Arms a retryable verification refusal and clears it even when a test panics.
    pub(crate) struct FailVerify;

    impl FailVerify {
        pub(crate) fn arm() -> Self {
            FAIL_VERIFY.store(true, std::sync::atomic::Ordering::Relaxed);
            Self
        }
    }

    impl Drop for FailVerify {
        fn drop(&mut self) {
            FAIL_VERIFY.store(false, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Arms a one-shot login refusal and clears it even when a test panics.
    pub(crate) struct FailNextLogin;

    impl FailNextLogin {
        pub(crate) fn arm() -> Self {
            FAIL_NEXT_LOGIN.store(true, std::sync::atomic::Ordering::Relaxed);
            Self
        }
    }

    impl Drop for FailNextLogin {
        fn drop(&mut self) {
            FAIL_NEXT_LOGIN.store(false, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Arms the missing-login refusal and clears it even when a test panics.
    pub(crate) struct MissingLoginRoute;

    impl MissingLoginRoute {
        pub(crate) fn arm() -> Self {
            MISSING_LOGIN_ROUTE.store(true, std::sync::atomic::Ordering::Relaxed);
            Self
        }
    }

    impl Drop for MissingLoginRoute {
        fn drop(&mut self) {
            MISSING_LOGIN_ROUTE.store(false, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Whether the edge refuses the Firefox identity everywhere, the revert the old `MozillaVPN` path still has to clear.
    pub(crate) static REFUSE_FIREFOX_AGENT: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);

    /// Arms the UA-class refusal and clears it even when a test panics.
    struct DenyVpnAgent;

    impl DenyVpnAgent {
        fn arm() -> Self {
            REFUSE_VPN_AGENT.store(true, std::sync::atomic::Ordering::Relaxed);
            Self
        }
    }

    impl Drop for DenyVpnAgent {
        fn drop(&mut self) {
            REFUSE_VPN_AGENT.store(false, std::sync::atomic::Ordering::Relaxed);
        }
    }

    struct DenyFirefoxAgent;

    impl DenyFirefoxAgent {
        fn arm() -> Self {
            REFUSE_FIREFOX_AGENT.store(true, std::sync::atomic::Ordering::Relaxed);
            Self
        }
    }

    impl Drop for DenyFirefoxAgent {
        fn drop(&mut self) {
            REFUSE_FIREFOX_AGENT.store(false, std::sync::atomic::Ordering::Relaxed);
        }
    }

    fn firefox_agent() -> String {
        crate::foxy_challenge::Agent::Fxa.user_agent().into_owned()
    }

    #[derive(Debug, Clone)]
    pub(crate) struct Seen {
        method: String,
        path: String,
        host: String,
        agent: String,
        accept: String,
        cookie: Option<String>,
        authorization: Option<String>,
        body: Vec<u8>,
    }

    /// One request's worth, read the way a server reads it: line, headers, then the body the length declares.
    fn take<S: std::io::BufRead>(io: &mut S) -> Option<Seen> {
        let mut line = String::new();
        if io.read_line(&mut line).ok()? == 0 {
            return None;
        }
        let mut parts = line.trim_end().split(' ');
        let method = parts.next()?.to_owned();
        let path = parts.next()?.to_owned();
        let mut seen = Seen {
            method,
            path,
            host: String::new(),
            agent: String::new(),
            accept: String::new(),
            cookie: None,
            authorization: None,
            body: Vec::new(),
        };
        let mut length = 0usize;
        loop {
            let mut head = String::new();
            if io.read_line(&mut head).ok()? == 0 {
                return None;
            }
            let head = head.trim_end();
            if head.is_empty() {
                break;
            }
            let Some((name, value)) = head.split_once(':') else {
                continue;
            };
            match name.to_ascii_lowercase().as_str() {
                "host" => seen.host = value.trim().to_owned(),
                "user-agent" => seen.agent = value.trim().to_owned(),
                "accept" => seen.accept = value.trim().to_owned(),
                "cookie" => seen.cookie = Some(value.trim().to_owned()),
                "authorization" => seen.authorization = Some(value.trim().to_owned()),
                "content-length" => length = value.trim().parse().unwrap_or(0),
                _ => {}
            }
        }
        if length > 0 {
            seen.body.resize(length, 0);
            io.read_exact(&mut seen.body).ok()?;
        }
        Some(seen)
    }

    fn reply(status: u16, headers: &[(&str, &str)], body: &str) -> Vec<u8> {
        let mut out = format!("HTTP/1.1 {status} X\r\n").into_bytes();
        for (name, value) in headers {
            out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
        out.extend_from_slice(format!("Content-Length: {}\r\n\r\n{body}", body.len()).as_bytes());
        out
    }

    const PASS_HEADERS: [(&str, &str); 2] = [
        ("X-Quota-Limit", "5368709120"),
        ("X-Quota-Remaining", "4294967296"),
    ];
    const PASS_BODY: &str = r#"{"token":"eyJhbGciOiJSUzI1NiJ9.eyJleHAiOjE3MzU2ODk2MDB9.sig"}"#;

    /// The served challenge script, with a proof of work whose target hash is the digest of the answer to find.
    fn challenge_script() -> String {
        let target = ferrox_core::foxy::account::hex_encode(&sha2::Sha256::digest(b"loopbacka1"));
        format!(
            "init([],\"old\",\"x\");init([{{\"ty\":\"pow\",\"data\":{{\"base\":\"loopback\",\"hash\":\"{target}\",\"hmac\":\"hm\",\"expires\":\"soon\"}}}},{{\"ty\":\"pat\"}},{{\"ty\":\"clientmetrics\"}}],\"tok\",\"y\");"
        )
    }

    fn session_answer(method: Option<&str>) -> String {
        let verified = method.is_none();
        let method = method.map_or_default(|method| format!(r#","verificationMethod":"{method}""#));
        format!(r#"{{"sessionToken":"{SESSION}","verified":{verified}{method}}}"#)
    }

    /// The whole account plane on one loopback port: challenge, sign-in, Hawk-signed exchange, pass.
    pub(crate) fn serve(
        listener: &Listener,
        root: &ferrox_core::tls::TlsServerConfig,
        tx: &mpsc::Sender<Seen>,
    ) {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            stream.set_read_timeout(Some(IO_TIMEOUT)).expect("timeout");
            let mut tls = ferrox_core::tls::accept(root, stream).expect("accepts");
            let mut io = BufReader::new(&mut tls);
            let Some(seen) = take(&mut io) else {
                drop(io);
                continue;
            };
            drop(io);
            let out = answer(&seen, tx);
            let _ = tls.write_all(&out);
            let _ = tls.flush();
        }
    }

    /// A Hawk-signed session exchange mints the first pair; an unsigned refresh rotates the stored one.
    fn token_answer(seen: &Seen) -> Vec<u8> {
        let body = String::from_utf8_lossy(&seen.body);
        if body.contains(r#""grant_type":"refresh_token""#) {
            assert!(
                seen.authorization.is_none(),
                "a refresh grant is not Hawk-signed"
            );
            let minted = if body.contains(r#""refresh_token":"refresh-1""#) {
                r#"{"access_token":"access-2","refresh_token":"refresh-2","expires_in":3600}"#
            } else if body.contains(r#""refresh_token":"refresh-7""#) {
                r#"{"access_token":"access-9","refresh_token":"refresh-9","expires_in":3600}"#
            } else if body.contains(r#""refresh_token":"refresh-8""#) {
                r#"{"access_token":"access-10","refresh_token":"refresh-10","expires_in":3600}"#
            } else {
                return reply(400, &[], r#"{"errno":110}"#);
            };
            return reply(200, &[], minted);
        }
        let auth = seen.authorization.as_deref().unwrap_or_default();
        assert!(auth.starts_with("Hawk id=\""), "{auth}");
        assert!(auth.contains("mac=\""), "{auth}");
        assert!(auth.contains(", hash=\""), "a body is hashed in: {auth}");
        reply(
            200,
            &[],
            r#"{"access_token":"access-1","refresh_token":"refresh-1","expires_in":3600}"#,
        )
    }

    fn code_answer(seen: &Seen, totp: bool) -> Vec<u8> {
        assert!(
            seen.authorization
                .as_deref()
                .is_some_and(|header| header.starts_with("Hawk ")),
            "the code is signed with the pending session: {:?}",
            seen.authorization
        );
        if totp && seen.body == br#"{"code":"000000"}"# {
            return reply(200, &[], r#"{"success":false}"#);
        }
        assert_eq!(
            seen.body,
            br#"{"code":"424242"}"#.to_vec(),
            "{:?}",
            seen.body
        );
        if totp {
            reply(200, &[], r#"{"success":true}"#)
        } else {
            reply(200, &[], "{}")
        }
    }

    fn activation_answer() -> Vec<u8> {
        if ACTIVATION_QUOTA.load(std::sync::atomic::Ordering::Relaxed) {
            return reply(429, &[("Retry-After", "37")], "");
        }
        ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
        reply(200, &[], r#"{"subscribed":true,"maxBytes":5368709120}"#)
    }

    fn missing_login_route(seen: &Seen) -> bool {
        MISSING_LOGIN_ROUTE.load(std::sync::atomic::Ordering::Relaxed)
            && seen.host == HOSTS[1]
            && seen.path == "/v1/account/login"
    }

    fn next_login_refused(seen: &Seen) -> bool {
        seen.method == "POST"
            && seen.path == "/v1/account/login"
            && FAIL_NEXT_LOGIN.swap(false, std::sync::atomic::Ordering::Relaxed)
    }

    fn login_refusal(seen: &Seen) -> Option<u16> {
        if FAIL_VERIFY.load(std::sync::atomic::Ordering::Relaxed)
            && seen.method == "POST"
            && matches!(
                seen.path.as_str(),
                "/v1/session/verify_code" | "/v1/session/verify/totp"
            )
        {
            return Some(503);
        }
        if missing_login_route(seen) {
            Some(404)
        } else if next_login_refused(seen) {
            Some(401)
        } else {
            None
        }
    }

    fn answer(seen: &Seen, tx: &mpsc::Sender<Seen>) -> Vec<u8> {
        let _ = tx.send(seen.clone());
        if let Some(status) = login_refusal(seen) {
            return reply(status, &[], "{}");
        }
        let refused_agent = (REFUSE_FIREFOX_AGENT.load(std::sync::atomic::Ordering::Relaxed)
            && seen.agent == firefox_agent())
            || (REFUSE_VPN_AGENT.load(std::sync::atomic::Ordering::Relaxed)
                && seen.agent == USER_AGENT
                && seen.path.starts_with("/v1/"));
        if refused_agent {
            return reply(406, &[], "");
        }
        let cleared = seen
            .cookie
            .as_deref()
            .is_some_and(|c| c.contains("_fs_chl="));
        match (seen.method.as_str(), seen.path.as_str()) {
            ("GET", "/") if cleared => reply(200, &[], "<html>no challenge now</html>"),
            ("GET", "/") => reply(
                200,
                &[("Set-Cookie", "seen=1; Path=/")],
                "<html>Client Challenge at /_fs-ch-loopback/x.js</html>",
            ),
            ("GET", path)
                if path.starts_with(PREFIX) && path.ends_with("script.js?reload=true") =>
            {
                reply(200, &[], &challenge_script())
            }
            ("POST", path) if path.starts_with(&format!("{PREFIX}/pat")) => {
                assert!(path.contains("token=tok"), "{path}");
                reply(200, &[], r#"{"auth":"pat-answer"}"#)
            }
            ("POST", path) if path == format!("{PREFIX}/fst-post-back") => {
                let body = String::from_utf8_lossy(&seen.body);
                assert!(body.contains("\"token\":\"tok\""), "{body}");
                assert!(body.contains("\"answer\":\"a1\""), "{body}");
                assert!(body.contains("\"auth\":\"pat-answer\""), "{body}");
                assert!(body.contains("\"bot_detected\":false"), "{body}");
                assert!(!body.contains("detector_results"), "{body}");
                assert!(!body.contains("\"v\":"), "{body}");
                reply(
                    200,
                    &[("Set-Cookie", "_fs_chl=cleared; Path=/; Domain=firefox.com")],
                    r#"{"status":"success"}"#,
                )
            }
            ("POST", "/v1/account/login") => {
                let cleared = seen
                    .cookie
                    .as_deref()
                    .is_some_and(|c| c.contains("_fs_chl=cleared"));
                // The pinned Firefox identity is accepted as a UA class, so it logs in without solving the page.
                if !cleared && seen.agent != firefox_agent() {
                    return reply(406, &[], "");
                }
                let body = String::from_utf8_lossy(&seen.body);
                assert!(
                    body.contains(r#""email":"person@example.com""#)
                        || body.contains(r#""email":"verify@example.com""#)
                        || body.contains(r#""email":"totp@example.com""#),
                    "the login must carry the trimmed identity: {body}"
                );
                let two_factor = body.contains(r#""verificationMethod":"email-2fa""#);
                if TWO_FACTOR.load(std::sync::atomic::Ordering::Relaxed) && !two_factor {
                    return reply(400, &[], r#"{"errno":107}"#);
                }
                let method = if two_factor {
                    Some("email-2fa")
                } else if body.contains(r#""email":"totp@example.com""#) {
                    Some("totp-2fa")
                } else if body.contains(r#""email":"verify@example.com""#) {
                    Some("email")
                } else {
                    None
                };
                reply(200, &[], &session_answer(method))
            }
            ("POST", "/v1/oauth/token" | "/v1/token") => token_answer(seen),
            ("POST", "/v1/session/verify_code") => code_answer(seen, false),
            ("POST", "/v1/session/verify/totp") => code_answer(seen, true),
            ("POST", "/api/v1/fpn/activate") => activation_answer(),
            ("GET", "/api/v1/fpn/token") if !ACTIVE.load(std::sync::atomic::Ordering::Relaxed) => {
                reply(401, &[], "")
            }
            ("GET", "/api/v1/fpn/token") => {
                let bearer = seen.authorization.as_deref().unwrap_or_default();
                match bearer {
                    "Bearer access-1" | "Bearer access-2" | "Bearer access-9" => {
                        reply(200, &PASS_HEADERS, PASS_BODY)
                    }
                    // A clock-valid grant the plane has revoked: refreshable, but not mintable until it is.
                    "Bearer access-6" | "Bearer access-7" | "Bearer access-8"
                    | "Bearer access-10" => reply(401, &[], ""),
                    other => panic!("a resumed grant mints with the token it carries: {other:?}"),
                }
            }
            ("GET", "/partial") => reply(206, &[], "partial"),
            _ => reply(404, &[], "{}"),
        }
    }

    pub(crate) fn account(
        address: std::net::SocketAddr,
        roots: ferrox_core::tls::Anchors,
    ) -> Account {
        Account {
            fxa: Endpoint {
                address: Some(address),
                ..Endpoint::parse(ferrox_core::foxy::account::FXA_SERVER, roots.clone())
                    .expect("parses")
            },
            guardian: Endpoint {
                address: Some(address),
                ..Endpoint::parse(ferrox_core::foxy::account::GUARDIAN_SERVER, roots)
                    .expect("parses")
            },
            jar: std::sync::Arc::new(Mutex::new(Jar::default())),
            pending: std::sync::Arc::new(std::sync::Mutex::new(None)),
            pending_method: std::sync::Arc::new(std::sync::Mutex::new(None)),
            auth: std::sync::Arc::new(std::sync::Mutex::new(Auth {
                access_token: String::new(),
                refresh_token: String::new(),
                expires_at: 0,
            })),
            pass: std::sync::Arc::new(std::sync::Mutex::new(Pass {
                token: std::sync::Arc::from(""),
                expires_at: None,
                quota_remaining: None,
                quota_reset: None,
                quota_limit: None,
            })),
            tokens: None,
            announced_allowance: std::sync::Arc::new(std::sync::Mutex::new(None)),
            renewal_started: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// The edge loopback two tests share: a certificate, a port and a listener with the whole plane behind it.
    pub(crate) fn edge() -> (std::net::SocketAddr, ferrox_core::tls::Anchors) {
        let (address, roots, _rx) = edge_with_log();
        (address, roots)
    }

    /// The same edge with its request log, for the turns that prove what was not asked.
    pub(crate) fn edge_with_log() -> (
        std::net::SocketAddr,
        ferrox_core::tls::Anchors,
        mpsc::Receiver<Seen>,
    ) {
        let minted = rcgen::generate_simple_self_signed(
            HOSTS
                .iter()
                .map(|host| (*host).to_owned())
                .collect::<Vec<String>>(),
        )
        .expect("mints");
        let roots = crate::quic::parse_ca_pem(minted.cert.pem().as_bytes());
        let key_pem = crate::quic::der_to_pem(&minted.signing_key.serialize_der(), "PRIVATE KEY");
        let root = ferrox_core::tls::parse_pem_identity(minted.cert.pem().as_bytes(), &key_pem)
            .expect("identity");
        let listener = crate::conn::test_bind("127.0.0.1:0").expect("binds");
        let port = listener.local_addr().expect("addr").port();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || serve(&listener, &root, &tx));
        (
            format!("127.0.0.1:{port}").parse().expect("addr"),
            roots.into(),
            rx,
        )
    }

    #[test]
    fn an_account_signs_in_and_mints_a_pass() {
        let _turn = EDGE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        TWO_FACTOR.store(false, std::sync::atomic::Ordering::Relaxed);
        ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
        let minted = rcgen::generate_simple_self_signed(
            HOSTS
                .iter()
                .map(|h| (*h).to_owned())
                .collect::<Vec<String>>(),
        )
        .expect("mints");
        let roots = crate::quic::parse_ca_pem(minted.cert.pem().as_bytes());
        let key_pem = crate::quic::der_to_pem(&minted.signing_key.serialize_der(), "PRIVATE KEY");
        let root = ferrox_core::tls::parse_pem_identity(minted.cert.pem().as_bytes(), &key_pem)
            .expect("identity");
        let listener = crate::conn::test_bind("127.0.0.1:0").expect("binds");
        let port = listener.local_addr().expect("addr").port();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || serve(&listener, &root, &tx));

        let address = format!("127.0.0.1:{port}").parse().expect("addr");
        let account = account(address, roots.into());
        account
            .sign_in("person@example.com", "hunter2")
            .expect("signs in");
        let pass = account.current();
        assert!(pass.token.starts_with("eyJ"), "{}", pass.token);
        assert_eq!(pass.expires_at, Some(1_735_689_600));
        assert_eq!(pass.quota_remaining, Some(4_294_967_296));
        assert_eq!(
            pass.quota_limit,
            Some(5_368_709_120),
            "the ceiling the plane named rides with the remainder"
        );
        assert!(!account.needs_code());

        let seen: Vec<String> = rx
            .try_iter()
            .map(|s| format!("{} {}", s.method, s.path))
            .collect();
        assert_eq!(
            seen.first().map(String::as_str),
            Some("POST /v1/account/login")
        );
        assert!(
            !seen.iter().any(|line| line == "GET /"),
            "the Firefox identity needs no challenge page: {seen:?}"
        );
        assert_eq!(
            seen.last().map(String::as_str),
            Some("GET /api/v1/fpn/token")
        );
    }

    /// A UA-class `406` on `FxA` is cleared by the pinned Firefox identity, with no challenge page in the log.
    #[test]
    fn the_firefox_identity_clears_an_agent_class_refusal() {
        let _turn = EDGE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        TWO_FACTOR.store(false, std::sync::atomic::Ordering::Relaxed);
        ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
        let _denied = DenyVpnAgent::arm();
        let (address, roots, rx) = edge_with_log();
        let account = account(address, roots);
        account
            .sign_in("person@example.com", "hunter2")
            .expect("the Firefox identity clears the refusal");
        let firefox = crate::foxy_challenge::Agent::Fxa.user_agent();
        let log: Vec<Seen> = rx.try_iter().collect();
        assert!(
            log.iter().all(|seen| seen.path != "/"),
            "no challenge page was fetched: {log:?}"
        );
        assert!(
            log.iter()
                .filter(|seen| seen.host.ends_with("accounts.firefox.com"))
                .all(|seen| seen.agent == firefox.as_ref()),
            "every FxA call presents the Firefox identity: {log:?}"
        );
        assert!(
            log.iter()
                .filter(|seen| seen.host == "vpn.mozilla.org")
                .all(|seen| seen.agent == USER_AGENT),
            "the Guardian pass keeps the MozillaVPN identity: {log:?}"
        );
        assert!(
            log.iter().any(|seen| seen.path == "/api/v1/fpn/token"),
            "the pass was minted: {log:?}"
        );
    }

    /// A revert that refuses the Firefox identity still signs in: the `MozillaVPN` path earns and presents its own cookie.
    #[test]
    fn the_old_identity_clears_a_firefox_refusal() {
        let _turn = EDGE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        TWO_FACTOR.store(false, std::sync::atomic::Ordering::Relaxed);
        ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
        let _denied = DenyFirefoxAgent::arm();
        let (address, roots, rx) = edge_with_log();
        let account = account(address, roots);
        account
            .sign_in("person@example.com", "hunter2")
            .expect("the old identity still signs in");
        let log: Vec<Seen> = rx.try_iter().collect();
        assert!(
            log.iter()
                .any(|seen| seen.agent == USER_AGENT && seen.path == "/v1/account/login"),
            "the account call falls back to the MozillaVPN identity: {log:?}"
        );
        assert!(
            log.iter().any(|seen| seen.agent == USER_AGENT
                && seen.path == "/"
                && seen.host.ends_with("accounts.firefox.com")),
            "the solver earns the page under the identity it presents: {log:?}"
        );
        assert!(
            log.iter().any(
                |seen| seen.agent == USER_AGENT && seen.path.ends_with("script.js?reload=true")
            ),
            "the solver keeps that identity for its script: {log:?}"
        );
        assert!(
            log.iter().any(|seen| seen.agent == USER_AGENT
                && seen.path.contains("/pat?")
                && seen.accept == "text/plain"),
            "the PAT call keeps the solver identity and its text answer: {log:?}"
        );
        assert!(account.current().token.starts_with("eyJ"), "and mints");
    }

    /// A login that only asks for email verification still exchanges: the password path does not need a browser.
    #[test]
    fn an_email_verification_session_mints_without_a_code() {
        let _turn = EDGE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        TWO_FACTOR.store(false, std::sync::atomic::Ordering::Relaxed);
        ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
        let (address, roots, rx) = edge_with_log();
        let account = account(address, roots);
        account
            .sign_in("verify@example.com", "hunter2")
            .expect("an email-verification session signs in");
        assert!(
            !account.needs_code(),
            "email verification is not a two-factor wait"
        );
        assert!(account.current().token.starts_with("eyJ"), "and mints");
        let log = seen(&rx);
        assert!(
            log.iter().any(|line| line == "POST /v1/oauth/token"),
            "the unverified session is exchanged: {log:?}"
        );
    }

    /// An authenticator code is submitted to its own route, signed with the same pending session.
    #[test]
    fn a_totp_session_verifies_at_the_authenticator_route() {
        let _turn = EDGE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        TWO_FACTOR.store(false, std::sync::atomic::Ordering::Relaxed);
        ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
        let (address, roots, rx) = edge_with_log();
        let path = token_path("totp");
        let tokens =
            TokenFile::new(path.to_str().expect("utf-8"), "totp@example.com").expect("bound");
        let mut account = account(address, roots);
        account.tokens = Some(tokens);
        account
            .sign_in("totp@example.com", "hunter2")
            .expect("a TOTP session signs in");
        assert!(account.needs_code(), "the authenticator code is required");
        assert!(
            account.current().token.is_empty(),
            "no pass before the code"
        );
        let stored = account
            .tokens
            .as_ref()
            .expect("the file rides the account")
            .load()
            .expect("the pending sign-in is written");
        assert_eq!(
            stored.pending_method.as_deref(),
            Some("totp-2fa"),
            "the method survives a restart"
        );
        assert_eq!(
            account.verify_code("000000"),
            Err(Denied::Token),
            "a refused authenticator code does not exchange"
        );
        assert!(account.needs_code(), "the refused code keeps the wait");
        account.verify_code("424242").expect("verifies");
        assert!(!account.needs_code(), "the code clears the wait");
        assert!(account.current().token.starts_with("eyJ"), "and mints");
        let log = seen(&rx);
        assert!(
            log.iter()
                .any(|line| line == "POST /v1/session/verify/totp"),
            "the authenticator route is used: {log:?}"
        );
        assert!(
            !log.iter()
                .any(|line| line == "POST /v1/session/verify_code"),
            "the email route is not used for an authenticator: {log:?}"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// An invalid two-factor code is refused before the plane: nothing is posted, the pending session stays, and a later valid code still verifies.
    #[test]
    fn an_invalid_two_factor_code_never_reaches_the_plane() {
        let _turn = EDGE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        TWO_FACTOR.store(false, std::sync::atomic::Ordering::Relaxed);
        ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
        let (address, roots, rx) = edge_with_log();
        let account = account(address, roots);
        account
            .sign_in("totp@example.com", "hunter2")
            .expect("a TOTP session signs in");
        assert!(account.needs_code(), "the authenticator code is required");
        let before = seen(&rx);
        assert_eq!(before.len(), 1, "the login reached the plane: {before:?}");
        for code in ["", "   ", "12 34a6", "\u{200B}\u{FEFF}", "１２３４５６"] {
            assert_eq!(account.verify_code(code), Err(Denied::Token), "{code:?}");
            assert!(account.needs_code(), "an invalid code keeps the wait");
        }
        assert!(
            seen(&rx).is_empty(),
            "no invalid code is sent after {before:?}"
        );
        assert_eq!(
            account.verify_code("000000"),
            Err(Denied::Token),
            "the authenticator refuses zeroes"
        );
        assert!(account.needs_code(), "the refused code keeps the wait");
        account.verify_code("424242").expect("verifies");
        assert!(!account.needs_code(), "the code clears the wait");
        assert!(account.current().token.starts_with("eyJ"), "and mints");
        let log = seen(&rx);
        assert_eq!(
            log.iter()
                .filter(|line| line.as_str() == "POST /v1/session/verify/totp")
                .count(),
            2,
            "only the two real attempts reached the authenticator route: {log:?}"
        );
    }

    /// A browser's session token is already a credential: exchange it without asking `FxA` for a password.
    #[test]
    fn a_session_token_mints_a_pass_without_a_sign_in() {
        let _turn = EDGE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        TWO_FACTOR.store(false, std::sync::atomic::Ordering::Relaxed);
        ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
        let (address, roots, rx) = edge_with_log();
        let account = account(address, roots);
        account
            .sign_in_session(SESSION)
            .expect("a browser session token signs in");
        assert!(account.current().token.starts_with("eyJ"), "and mints");
        let log = seen(&rx);
        assert!(
            !log.iter().any(|line| line == "POST /v1/account/login"),
            "a session token skips the password sign-in: {log:?}"
        );
        assert!(
            log.iter().any(|line| line == "POST /v1/oauth/token"),
            "the session token is exchanged: {log:?}"
        );
    }

    #[test]
    fn a_session_token_that_is_not_thirty_two_bytes_of_hex_is_refused() {
        let (address, roots) = edge();
        let account = account(address, roots);
        assert_eq!(
            account.sign_in_session("not-a-session-token"),
            Err(Denied::Token)
        );
    }

    fn token_path(label: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "ferrox-foxy-token-{}-{label}.json",
            std::process::id()
        ))
    }

    pub(crate) fn seen(rx: &mpsc::Receiver<Seen>) -> Vec<String> {
        rx.try_iter()
            .map(|s| format!("{} {}", s.method, s.path))
            .collect()
    }

    /// The point of the file: a second launch mints from the stored grant and never asks `FxA` to sign in.
    #[test]
    fn a_stored_grant_mints_a_pass_without_a_sign_in() {
        let _turn = EDGE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        TWO_FACTOR.store(false, std::sync::atomic::Ordering::Relaxed);
        ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
        let (address, roots, rx) = edge_with_log();
        let path = token_path("resume");
        let tokens =
            TokenFile::new(path.to_str().expect("utf-8"), "Person@Example.com").expect("bound");
        tokens.save(
            Some(&Auth {
                access_token: "access-1".to_owned(),
                refresh_token: "refresh-1".to_owned(),
                expires_at: epoch() + 3_600,
            }),
            None,
        );
        let session = tokens.load().expect("the file reads back");
        assert_eq!(
            session.email, "person@example.com",
            "the identity is stored normalized, so the binding does not depend on casing"
        );
        let mut account = account(address, roots);
        account.tokens = Some(tokens);
        account.resume(session).expect("resumes");
        assert!(account.current().token.starts_with("eyJ"), "and mints");
        let log = seen(&rx);
        assert!(
            !log.iter().any(|line| line == "POST /v1/account/login"),
            "a resumed launch sends no sign-in, which is the mail it must not send: {log:?}"
        );
        assert_eq!(
            log.last().map(String::as_str),
            Some("GET /api/v1/fpn/token")
        );
        let _ = std::fs::remove_file(&path);
    }

    /// An access token past its window refreshes with the stored grant, and the rotated pair is written for the next launch.
    #[test]
    fn a_lapsed_grant_refreshes_and_the_rotated_pair_is_written_down() {
        let _turn = EDGE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        TWO_FACTOR.store(false, std::sync::atomic::Ordering::Relaxed);
        ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
        let (address, roots, rx) = edge_with_log();
        let path = token_path("refresh");
        let tokens =
            TokenFile::new(path.to_str().expect("utf-8"), "person@example.com").expect("bound");
        tokens.save(
            Some(&Auth {
                access_token: "access-1".to_owned(),
                refresh_token: "refresh-1".to_owned(),
                expires_at: 1,
            }),
            None,
        );
        let session = tokens.load().expect("reads");
        let mut account = account(address, roots);
        account.tokens = Some(tokens);
        account.resume(session).expect("refreshes and mints");
        assert!(account.current().token.starts_with("eyJ"));
        let log = seen(&rx);
        assert!(
            !log.iter().any(|line| line == "POST /v1/account/login"),
            "a refresh is not a sign-in: {log:?}"
        );
        assert!(
            log.iter().any(|line| line == "POST /v1/token"),
            "the lapsed access token is renewed: {log:?}"
        );
        let stored = account
            .tokens
            .as_ref()
            .expect("the file rides the account")
            .load()
            .expect("the rotation is written")
            .auth
            .expect("and it is a grant");
        assert_eq!(
            (stored.access_token.as_str(), stored.refresh_token.as_str()),
            ("access-2", "refresh-2"),
            "the refresh token FxA rotated in is the one the next launch spends"
        );
        assert!(stored.expires_at > epoch() + 3_000);
        let _ = std::fs::remove_file(&path);
    }

    /// A lane launched beside another reads the grant the other rotated in instead of spending a refresh token that was already used.
    #[test]
    fn a_grant_another_process_rotated_in_is_adopted_not_refreshed() {
        let _turn = EDGE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
        let (address, roots, rx) = edge_with_log();
        let path = token_path("handoff");
        let tokens =
            TokenFile::new(path.to_str().expect("utf-8"), "person@example.com").expect("bound");
        let stale = Auth {
            access_token: "access-1".to_owned(),
            refresh_token: "refresh-1".to_owned(),
            expires_at: 1,
        };
        tokens.save(Some(&stale), None);
        let mut account = account(address, roots);
        account.tokens = Some(tokens.clone());
        tokens.save(
            Some(&Auth {
                access_token: "access-9".to_owned(),
                refresh_token: "refresh-9".to_owned(),
                expires_at: epoch() + 3_600,
            }),
            None,
        );
        let fresh = account.refresh(&stale, false).expect("adopts");
        assert_eq!(
            (fresh.access_token.as_str(), fresh.refresh_token.as_str()),
            ("access-9", "refresh-9"),
            "the other process's rotated pair is the one this lane keeps"
        );
        let log = seen(&rx);
        assert!(
            !log.iter().any(|line| line == "POST /v1/token"),
            "an adopted grant is not spent again: {log:?}"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// A rotated-in grant whose access token has also lapsed still carries the live refresh token: that is the one spent, not the dead one this launch loaded.
    #[test]
    fn an_expired_grant_another_process_wrote_is_refreshed_with_its_own_token() {
        let _turn = EDGE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
        let (address, roots, _rx) = edge_with_log();
        let path = token_path("handoff-expired");
        let tokens =
            TokenFile::new(path.to_str().expect("utf-8"), "person@example.com").expect("bound");
        let stale = Auth {
            access_token: "access-1".to_owned(),
            refresh_token: "refresh-dead".to_owned(),
            expires_at: 1,
        };
        tokens.save(Some(&stale), None);
        let mut account = account(address, roots);
        account.tokens = Some(tokens.clone());
        tokens.save(
            Some(&Auth {
                access_token: "access-9".to_owned(),
                refresh_token: "refresh-1".to_owned(),
                expires_at: 1,
            }),
            None,
        );
        let fresh = account
            .refresh(&stale, false)
            .expect("refreshes the adopted grant");
        assert_eq!(
            (fresh.access_token.as_str(), fresh.refresh_token.as_str()),
            ("access-2", "refresh-2"),
            "the adopted grant's live refresh token is the one spent"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// A refresh refused because a lane beside this one spent the token first adopts what that lane wrote, rather than asking for a password.
    #[test]
    fn a_refused_refresh_adopts_the_grant_written_while_it_was_in_flight() {
        let _turn = EDGE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
        let (address, roots, rx) = edge_with_log();
        let path = token_path("handoff-refused");
        let tokens =
            TokenFile::new(path.to_str().expect("utf-8"), "person@example.com").expect("bound");
        let stale = Auth {
            access_token: "access-1".to_owned(),
            refresh_token: "refresh-dead".to_owned(),
            expires_at: 1,
        };
        tokens.save(Some(&stale), None);
        let mut account = account(address, roots);
        account.tokens = Some(tokens.clone());
        let writer = tokens;
        let wrote = std::thread::spawn(move || {
            let request = rx
                .recv_timeout(std::time::Duration::from_secs(10))
                .expect("the refresh arrives");
            assert_eq!(request.path, "/v1/token");
            writer.save(
                Some(&Auth {
                    access_token: "access-9".to_owned(),
                    refresh_token: "refresh-9".to_owned(),
                    expires_at: epoch() + 3_600,
                }),
                None,
            );
        });
        let fresh = account
            .refresh(&stale, false)
            .expect("adopts after the refusal");
        wrote.join().expect("the writer finishes");
        assert_eq!(
            (fresh.access_token.as_str(), fresh.refresh_token.as_str()),
            ("access-9", "refresh-9"),
            "the refusal is another lane's rotation, not a dead account"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// A clock-valid grant the plane refuses is refreshed before the password: the sign-in mail is what a resume must never spend.
    #[test]
    fn a_refused_live_grant_is_refreshed_before_the_password() {
        let _turn = EDGE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
        let (address, roots, rx) = edge_with_log();
        let path = token_path("refused-live");
        let tokens =
            TokenFile::new(path.to_str().expect("utf-8"), "person@example.com").expect("bound");
        tokens.save(
            Some(&Auth {
                access_token: "access-7".to_owned(),
                refresh_token: "refresh-7".to_owned(),
                expires_at: epoch() + 3_600,
            }),
            None,
        );
        let session = tokens.load().expect("reads");
        let mut account = account(address, roots);
        account.tokens = Some(tokens);
        account
            .resume(session)
            .expect("refreshes the refused grant");
        assert!(
            account.current().token.starts_with("eyJ"),
            "the pass comes from the refreshed grant"
        );
        let log = seen(&rx);
        assert!(
            log.iter().any(|line| line == "POST /v1/token"),
            "a refused clock-valid token is refreshed, not replayed: {log:?}"
        );
        assert!(
            !log.iter().any(|line| line == "POST /v1/account/login"),
            "the refresh is what spares the sign-in mail: {log:?}"
        );
        let stored = account
            .tokens
            .as_ref()
            .expect("the file rides the account")
            .load()
            .expect("the rotation is written")
            .auth
            .expect("and it is a grant");
        assert_eq!(
            (stored.access_token.as_str(), stored.refresh_token.as_str()),
            ("access-9", "refresh-9"),
            "the rotated pair is the one the next launch spends"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// A pass still refused after the rotation is an entitlement refusal: the grant is kept, and no retry turns it into a password.
    #[test]
    fn a_refused_pass_after_a_refresh_keeps_the_stored_grant() {
        let _turn = EDGE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
        let (address, roots, rx) = edge_with_log();
        let path = token_path("refused-pass");
        let tokens =
            TokenFile::new(path.to_str().expect("utf-8"), "person@example.com").expect("bound");
        tokens.save(
            Some(&Auth {
                access_token: "access-8".to_owned(),
                refresh_token: "refresh-8".to_owned(),
                expires_at: epoch() + 3_600,
            }),
            None,
        );
        let session = tokens.load().expect("reads");
        let mut account = account(address, roots);
        account.tokens = Some(tokens);
        let denied = account.resume(session).expect_err("the pass is refused");
        assert_eq!(denied, Denied::Pass);
        assert!(!denied.is_final(), "the grant is not dead");
        assert!(
            !denied.is_retryable(),
            "asking again with the same account cannot change it"
        );
        assert!(account.can_renew(), "the stored grant stays");
        let log = seen(&rx);
        assert!(
            log.iter().any(|line| line == "POST /v1/token"),
            "the refusal was reached after a refresh: {log:?}"
        );
        assert!(
            !log.iter().any(|line| line == "POST /v1/account/login"),
            "a refused pass never reaches the password: {log:?}"
        );
        let stored = account
            .tokens
            .as_ref()
            .expect("the file rides the account")
            .load()
            .expect("the rotation was written")
            .auth
            .expect("and it is a grant");
        assert_eq!(
            (stored.access_token.as_str(), stored.refresh_token.as_str()),
            ("access-10", "refresh-10"),
            "the rotated grant is kept for the next launch"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// Only a refresh the plane refuses makes the grant dead: then, and only then, is the password the next step.
    #[test]
    fn a_refused_grant_with_a_dead_refresh_is_still_a_sign_in() {
        let _turn = EDGE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
        let (address, roots, rx) = edge_with_log();
        let path = token_path("dead-refresh");
        let tokens =
            TokenFile::new(path.to_str().expect("utf-8"), "person@example.com").expect("bound");
        tokens.save(
            Some(&Auth {
                access_token: "access-6".to_owned(),
                refresh_token: "refresh-dead".to_owned(),
                expires_at: epoch() + 3_600,
            }),
            None,
        );
        let session = tokens.load().expect("reads");
        let mut account = account(address, roots);
        account.tokens = Some(tokens);
        let denied = account.resume(session).expect_err("the grant is dead");
        assert!(
            denied.is_final(),
            "only a refused refresh spends the password: {denied}"
        );
        let log = seen(&rx);
        assert!(
            log.iter().any(|line| line == "POST /v1/token"),
            "the dead grant is spent before it is called dead: {log:?}"
        );
        assert!(
            !log.iter().any(|line| line == "POST /v1/account/login"),
            "resume itself never signs in: {log:?}"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// A launch that stopped at two-factor resumes the pending session: the code is the only thing it asks for.
    #[test]
    fn a_pending_two_factor_session_resumes_without_the_password() {
        let _turn = EDGE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
        let (address, roots, rx) = edge_with_log();
        let path = token_path("pending");
        let tokens =
            TokenFile::new(path.to_str().expect("utf-8"), "person@example.com").expect("bound");
        tokens.save(None, Some(SESSION));
        let session = tokens.load().expect("reads");
        let mut account = account(address, roots);
        account.tokens = Some(tokens);
        account.resume(session).expect("resumes");
        assert!(
            account.needs_code(),
            "the pending session waits for its code"
        );
        account.verify_code("424242").expect("verifies");
        assert!(!account.needs_code(), "the code clears the wait");
        assert!(account.current().token.starts_with("eyJ"), "and mints");
        let log = seen(&rx);
        assert!(
            !log.iter().any(|line| line == "POST /v1/account/login"),
            "the password is not asked for again: {log:?}"
        );
        let stored = account
            .tokens
            .as_ref()
            .expect("the file rides the account")
            .load()
            .expect("the exchange is written");
        assert!(stored.pending.is_none(), "the verified session is done");
        assert!(stored.auth.is_some(), "and its grant is kept");
        let _ = std::fs::remove_file(&path);
    }

    /// A file belongs to the account it names: another identity and an unbound file both read as no session, not someone else's.
    #[test]
    fn a_token_file_belongs_to_the_account_it_names() {
        let path = token_path("binding");
        let tokens =
            TokenFile::new(path.to_str().expect("utf-8"), "person@example.com").expect("bound");
        tokens.save(
            Some(&Auth {
                access_token: "access-1".to_owned(),
                refresh_token: "refresh-1".to_owned(),
                expires_at: epoch() + 3_600,
            }),
            None,
        );
        let other =
            TokenFile::new(path.to_str().expect("utf-8"), "someone@example.com").expect("bound");
        assert!(
            other.load().is_none(),
            "another account's grant is never resumed for this one"
        );
        assert!(
            TokenFile::new("", "person@example.com").is_none(),
            "no path is no file"
        );
        assert!(
            TokenFile::new(path.to_str().expect("utf-8"), " ").is_none(),
            "no account is no binding"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// A file too large to be a session is not parsed at all, rather than read without bound.
    #[test]
    fn a_token_file_larger_than_its_cap_reads_as_no_session() {
        let path = token_path("oversized");
        let tokens =
            TokenFile::new(path.to_str().expect("utf-8"), "person@example.com").expect("bound");
        std::fs::write(&path, "x".repeat(TOKEN_FILE_CAP + 1)).expect("an oversized file");
        assert!(
            tokens.load().is_none(),
            "an oversized file is not a session"
        );
        let _ = std::fs::remove_file(&path);
        assert!(
            !tokens.save(None, Some(&"x".repeat(TOKEN_FILE_CAP))),
            "a session too large to load is not written"
        );
        assert!(!path.exists(), "the refused session leaves no file");
    }

    /// A temp name is created fresh, so a link planted at the predictable old name is never followed or truncated.
    #[test]
    fn a_session_write_never_follows_a_temp_link() {
        #[cfg(unix)]
        {
            let path = token_path("temp-link");
            let _ = std::fs::remove_file(&path);
            let outside = token_path("temp-link-outside");
            std::fs::write(&outside, "keep me").expect("an outside file");
            let link =
                std::path::PathBuf::from(format!("{}.{}.tmp", path.display(), std::process::id()));
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(&outside, &link).expect("a link");
            let tokens =
                TokenFile::new(path.to_str().expect("utf-8"), "person@example.com").expect("bound");
            tokens.save(None, Some("session"));
            assert_eq!(
                std::fs::read_to_string(&outside).expect("reads"),
                "keep me",
                "the link's target is never truncated"
            );
            assert!(
                std::fs::symlink_metadata(&link).is_ok_and(|meta| meta.file_type().is_symlink()),
                "the planted link itself is not opened for writing"
            );
            assert!(tokens.load().is_some(), "the session is written beside it");
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_file(&link);
            let _ = std::fs::remove_file(&outside);
        }
    }

    /// A refused grant is cleared, but one another process rotated in over it is not: forgetting is not allowed to erase a live session.
    #[test]
    fn forgetting_a_refused_grant_keeps_the_one_another_process_wrote() {
        let path = token_path("clear-if");
        let tokens =
            TokenFile::new(path.to_str().expect("utf-8"), "person@example.com").expect("bound");
        tokens.save(
            Some(&Auth {
                access_token: "access-9".to_owned(),
                refresh_token: "refresh-9".to_owned(),
                expires_at: epoch() + 3_600,
            }),
            None,
        );
        tokens.clear_if("access-1");
        assert!(
            tokens.load().is_some(),
            "a grant rotated in since the refusal is left standing"
        );
        tokens.clear_if("access-9");
        assert!(tokens.load().is_none(), "the refused grant is cleared");
        let _ = std::fs::remove_file(&path);
    }

    /// A write is a rename: a handle already opened on the file keeps the grant it opened, and the path holds the new one whole.
    #[test]
    fn a_session_write_never_rewrites_the_file_a_reader_holds() {
        use std::io::Read as _;
        let path = token_path("atomic");
        let _ = std::fs::remove_file(&path);
        let tokens =
            TokenFile::new(path.to_str().expect("utf-8"), "person@example.com").expect("bound");
        tokens.save(
            Some(&Auth {
                access_token: "access-1".to_owned(),
                refresh_token: "refresh-1".to_owned(),
                expires_at: epoch() + 3_600,
            }),
            None,
        );
        let mut opened = std::fs::File::open(&path).expect("opens the first grant");
        tokens.save(
            Some(&Auth {
                access_token: "access-2".to_owned(),
                refresh_token: "refresh-2".to_owned(),
                expires_at: epoch() + 3_600,
            }),
            None,
        );
        let mut before = String::new();
        opened.read_to_string(&mut before).expect("reads");
        assert!(
            before.contains("access-1"),
            "the handle a reader holds was rewritten in place: {before}"
        );
        let after = tokens
            .load()
            .expect("the path is readable")
            .auth
            .expect("a grant");
        assert_eq!(
            after.access_token, "access-2",
            "the path names the grant the writer saved"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_partial_answer_without_content_range_is_refused_before_the_file() {
        let (address, roots) = edge();
        let account = account(address, roots);
        let path = std::env::temp_dir().join(format!(
            "ferrox-partial-{}-{}",
            std::process::id(),
            std::thread::current()
                .name()
                .unwrap_or("test")
                .replace(':', "_")
        ));
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, b"seed").expect("the seed");
        let error = ask_to_file(
            &account.guardian,
            "GET",
            "/partial",
            &[],
            &[],
            &path,
            true,
            1_024,
        )
        .expect_err("a 206 without Content-Range cannot say where it resumes");
        assert!(error.contains("Content-Range"), "{error}");
        assert_eq!(std::fs::read(&path).expect("the seed"), b"seed");
        let _ = std::fs::remove_file(&path);
    }
}

#[cfg(test)]
mod two_factor {
    use super::loopback::{HOSTS, SESSION, TWO_FACTOR};
    use std::sync::mpsc;

    #[test]
    fn an_account_that_stops_at_two_factor_waits_for_a_code_and_then_mints() {
        let _turn = super::loopback::EDGE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Both flags the edge reads are armed, so no earlier turn can leave this sign-in parked at a pass the mint refuses.
        super::loopback::ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
        TWO_FACTOR.store(true, std::sync::atomic::Ordering::Relaxed);
        let minted = rcgen::generate_simple_self_signed(
            HOSTS
                .iter()
                .map(|h| (*h).to_owned())
                .collect::<Vec<String>>(),
        )
        .expect("mints");
        let roots = crate::quic::parse_ca_pem(minted.cert.pem().as_bytes());
        let key_pem = crate::quic::der_to_pem(&minted.signing_key.serialize_der(), "PRIVATE KEY");
        let root = ferrox_core::tls::parse_pem_identity(minted.cert.pem().as_bytes(), &key_pem)
            .expect("identity");
        let listener = crate::conn::test_bind("127.0.0.1:0").expect("binds");
        let port = listener.local_addr().expect("addr").port();
        let (tx, _rx) = mpsc::channel();
        std::thread::spawn(move || super::loopback::serve(&listener, &root, &tx));

        let address = format!("127.0.0.1:{port}").parse().expect("addr");
        let account = super::loopback::account(address, roots.into());
        account
            .sign_in("person@example.com", "hunter2")
            .expect("signs in");
        assert!(account.needs_code(), "an unverified sign-in waits");
        assert!(
            account.current().token.is_empty(),
            "no pass before the code"
        );
        account.verify_code("424242").expect("verifies");
        assert!(!account.needs_code(), "the code clears the wait");
        assert!(account.current().token.starts_with("eyJ"), "and mints");
        assert_eq!(SESSION.len(), 64, "a session token is 32 bytes of hex");
    }
}

#[cfg(test)]
mod login_fallback {
    use super::loopback::{ACTIVE, EDGE, MissingLoginRoute, TWO_FACTOR, account, edge};

    #[test]
    fn a_missing_login_route_falls_back_to_the_next_origin() {
        let _turn = EDGE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
        TWO_FACTOR.store(false, std::sync::atomic::Ordering::Relaxed);
        let _missing = MissingLoginRoute::arm();
        let (address, roots) = edge();
        let account = account(address, roots);
        account
            .sign_in("person@example.com", "hunter2")
            .expect("the origin after the missing route signs in");
        assert!(account.current().token.starts_with("eyJ"), "and mints");
    }
}

#[cfg(test)]
mod relay_loopback {
    use super::*;
    use crate::conn::Listener;
    use std::collections::VecDeque;
    use std::io::{BufRead, Write};
    use std::sync::{Arc, mpsc};

    #[derive(Debug, Clone)]
    struct Seen {
        method: String,
        target: String,
        host: String,
        authorization: Option<String>,
        body: Vec<u8>,
    }

    fn take<S: BufRead>(io: &mut S) -> Option<Seen> {
        let mut line = String::new();
        if io.read_line(&mut line).ok()? == 0 {
            return None;
        }
        let mut parts = line.trim_end().split(' ');
        let method = parts.next()?.to_owned();
        let target = parts.next()?.to_owned();
        let mut seen = Seen {
            method,
            target,
            host: String::new(),
            authorization: None,
            body: Vec::new(),
        };
        let mut length = 0usize;
        loop {
            let mut head = String::new();
            if io.read_line(&mut head).ok()? == 0 {
                return None;
            }
            let head = head.trim_end();
            if head.is_empty() {
                break;
            }
            let Some((name, value)) = head.split_once(':') else {
                continue;
            };
            match name.to_ascii_lowercase().as_str() {
                "host" => seen.host = value.trim().to_owned(),
                "authorization" => seen.authorization = Some(value.trim().to_owned()),
                "content-length" => length = value.trim().parse().unwrap_or(0),
                _ => {}
            }
        }
        let mut body = vec![0u8; length];
        if length > 0 {
            io.read_exact(&mut body).ok()?;
        }
        seen.body = body;
        Some(seen)
    }

    fn answer(status: u16, headers: &[(&str, &str)], body: &str) -> Vec<u8> {
        let mut out = format!("HTTP/1.1 {status} X\r\n").into_bytes();
        for (name, value) in headers {
            out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
        out.extend_from_slice(format!("Content-Length: {}\r\n\r\n{body}", body.len()).as_bytes());
        out
    }

    type Script = Arc<std::sync::Mutex<VecDeque<Vec<u8>>>>;

    fn scripted(answers: &[Vec<u8>]) -> Script {
        Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from(
            answers.to_vec(),
        )))
    }

    fn serve(
        listener: &Listener,
        root: &ferrox_core::tls::TlsServerConfig,
        tx: &mpsc::Sender<Seen>,
        direct: &Script,
        relay: &Script,
    ) {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            stream.set_read_timeout(Some(IO_TIMEOUT)).expect("timeout");
            let mut tls = ferrox_core::tls::accept(root, stream).expect("accepts");
            let mut io = BufReader::new(&mut tls);
            let Some(seen) = take(&mut io) else {
                continue;
            };
            drop(io);
            let queue = if seen.host.starts_with("relay.") {
                relay
            } else {
                direct
            };
            let out = queue
                .lock()
                .ok()
                .and_then(|mut queue| queue.pop_front())
                .unwrap_or_else(|| answer(500, &[], ""));
            let _ = tx.send(seen);
            let _ = tls.write_all(&out);
            let _ = tls.flush();
        }
    }

    fn pair() -> (ferrox_core::tls::TlsServerConfig, ferrox_core::tls::Anchors) {
        let minted = rcgen::generate_simple_self_signed(vec![
            "vpn.mozilla.org".to_owned(),
            "relay.example".to_owned(),
        ])
        .expect("mints");
        let roots = crate::quic::parse_ca_pem(minted.cert.pem().as_bytes());
        let key_pem = crate::quic::der_to_pem(&minted.signing_key.serialize_der(), "PRIVATE KEY");
        let root = ferrox_core::tls::parse_pem_identity(minted.cert.pem().as_bytes(), &key_pem)
            .expect("identity");
        (root, roots.into())
    }

    fn endpoint(
        url: &str,
        address: std::net::SocketAddr,
        roots: ferrox_core::tls::Anchors,
    ) -> Endpoint {
        Endpoint {
            address: Some(address),
            ..Endpoint::parse(url, roots).expect("parses")
        }
    }

    struct Edge {
        address: std::net::SocketAddr,
        roots: ferrox_core::tls::Anchors,
        rx: mpsc::Receiver<Seen>,
    }

    fn edge(direct: Script, relay: Script) -> Edge {
        let (root, roots) = pair();
        let listener = crate::conn::test_bind("127.0.0.1:0").expect("binds");
        let port = listener.local_addr().expect("addr").port();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || serve(&listener, &root, &tx, &direct, &relay));
        Edge {
            address: format!("127.0.0.1:{port}").parse().expect("addr"),
            roots,
            rx,
        }
    }

    fn with_relay(edge: &Edge, starts: &[&str]) -> Endpoint {
        with_relay_to(
            endpoint("https://vpn.mozilla.org", edge.address, edge.roots.clone()),
            edge,
            starts,
        )
    }

    fn with_relay_to(mut guardian: Endpoint, edge: &Edge, starts: &[&str]) -> Endpoint {
        let candidates = starts
            .iter()
            .map(|path| {
                endpoint(
                    &format!("https://relay.example{path}"),
                    edge.address,
                    edge.roots.clone(),
                )
            })
            .collect();
        guardian.relay = Some(Arc::new(crate::foxy_relay::Relay {
            candidates,
            routes: crate::foxy_relay::ALL_ROUTES,
            failover: vec![406, 451],
        }));
        guardian
    }

    fn closed_address() -> std::net::SocketAddr {
        let listener = crate::conn::test_bind("127.0.0.1:0").expect("binds");
        let address = listener.local_addr().expect("addr");
        drop(listener);
        address
    }

    fn log(rx: &mpsc::Receiver<Seen>) -> Vec<Seen> {
        rx.try_iter().collect()
    }

    #[test]
    fn a_blocked_plane_answers_through_the_relay() {
        let direct = scripted(&[answer(406, &[], "blocked")]);
        let relay = scripted(&[answer(
            200,
            &[("Set-Cookie", "a=b; Domain=.vpn.mozilla.org")],
            "relayed",
        )]);
        let edge = edge(direct, relay);
        let guardian = with_relay(&edge, &[""]);
        let jar = Mutex::new(Jar::default());
        let reply = send(
            &guardian,
            &jar,
            crate::foxy_challenge::Agent::Api,
            "GET",
            "/api/v1/fpn/token",
            &[("Authorization", "Bearer t")],
            b"",
        )
        .expect("the relay answers");
        assert_eq!(reply.status, 200);
        assert_eq!(reply.body, b"relayed");
        let seen = log(&edge.rx);
        assert_eq!(seen.len(), 2, "one direct call, one relay call: {seen:?}");
        assert_eq!(seen[0].host, "vpn.mozilla.org");
        assert_eq!(seen[1].host, "relay.example");
        assert_eq!(seen[1].method, "GET");
        assert_eq!(
            seen[1].target,
            "/?url=https%3A%2F%2Fvpn.mozilla.org%2Fapi%2Fv1%2Ffpn%2Ftoken"
        );
        assert_eq!(seen[1].authorization.as_deref(), Some("Bearer t"));
        assert!(
            jar.lock()
                .expect("jars")
                .header("vpn.mozilla.org")
                .is_some(),
            "the target's cookie is absorbed under the target, not the relay"
        );
    }

    #[test]
    fn a_plane_answer_that_is_not_a_failover_code_is_not_relayed() {
        let direct = scripted(&[answer(403, &[], "refused")]);
        let edge = edge(direct, scripted(&[]));
        let guardian = with_relay(&edge, &[""]);
        let reply = send(
            &guardian,
            &Mutex::new(Jar::default()),
            crate::foxy_challenge::Agent::Api,
            "GET",
            "/api/v1/fpn/token",
            &[],
            b"",
        )
        .expect("the plane answers");
        assert_eq!(reply.status, 403);
        let seen = log(&edge.rx);
        assert_eq!(seen.len(), 1, "no relay is asked: {seen:?}");
        assert_eq!(seen[0].host, "vpn.mozilla.org");
    }

    #[test]
    fn a_failed_relay_hands_over_to_the_next() {
        let direct = scripted(&[answer(451, &[], "country")]);
        let relay = scripted(&[
            answer(200, &[("X-Relay-Error", "blocked")], ""),
            answer(200, &[], "second"),
        ]);
        let edge = edge(direct, relay);
        let guardian = with_relay(&edge, &["/one", "/two"]);
        let reply = send(
            &guardian,
            &Mutex::new(Jar::default()),
            crate::foxy_challenge::Agent::Api,
            "GET",
            "/api/v1/fpn/token",
            &[],
            b"",
        )
        .expect("the second relay answers");
        assert_eq!(reply.body, b"second");
        let seen = log(&edge.rx);
        assert_eq!(seen.len(), 3, "direct, first relay, second relay: {seen:?}");
        assert!(seen[1].target.starts_with("/one?url="), "{:?}", seen[1]);
        assert!(seen[2].target.starts_with("/two?url="), "{:?}", seen[2]);
    }

    #[test]
    fn a_direct_failover_remains_when_every_relay_fails() {
        let direct = scripted(&[answer(406, &[], "challenge")]);
        let relay = scripted(&[answer(406, &[], "still")]);
        let edge = edge(direct, relay);
        let guardian = with_relay(&edge, &[""]);
        let reply = send(
            &guardian,
            &Mutex::new(Jar::default()),
            crate::foxy_challenge::Agent::Api,
            "GET",
            "/api/v1/fpn/token",
            &[],
            b"",
        )
        .expect("the direct challenge is kept for the solver");
        assert_eq!(reply.status, 406);
        assert_eq!(reply.body, b"challenge");
    }

    #[test]
    fn a_refused_direct_dial_still_reaches_the_relay() {
        let relay = scripted(&[answer(200, &[], "relayed")]);
        let edge = edge(scripted(&[]), relay);
        let guardian = with_relay_to(
            endpoint(
                "https://vpn.mozilla.org",
                closed_address(),
                edge.roots.clone(),
            ),
            &edge,
            &[""],
        );
        let reply = send(
            &guardian,
            &Mutex::new(Jar::default()),
            crate::foxy_challenge::Agent::Api,
            "GET",
            "/api/v1/fpn/token",
            &[],
            b"",
        )
        .expect("the relay answers");
        assert_eq!(reply.body, b"relayed");
        let seen = log(&edge.rx);
        assert_eq!(seen.len(), 1, "only the relay was reachable: {seen:?}");
        assert_eq!(seen[0].host, "relay.example");
    }

    #[test]
    fn a_gateway_answer_from_a_hop_is_skipped() {
        let direct = scripted(&[answer(451, &[], "country")]);
        let relay = scripted(&[
            answer(503, &[], "down"),
            answer(504, &[], "slow"),
            answer(200, &[], "third"),
        ]);
        let edge = edge(direct, relay);
        let guardian = with_relay(&edge, &["/one", "/two", "/three"]);
        let reply = send(
            &guardian,
            &Mutex::new(Jar::default()),
            crate::foxy_challenge::Agent::Api,
            "GET",
            "/api/v1/fpn/token",
            &[],
            b"",
        )
        .expect("the third relay answers");
        assert_eq!(reply.body, b"third");
        let seen = log(&edge.rx);
        assert_eq!(seen.len(), 4, "direct plus three hops: {seen:?}");
        assert!(seen[1].target.starts_with("/one?url="), "{:?}", seen[1]);
        assert!(seen[2].target.starts_with("/two?url="), "{:?}", seen[2]);
        assert!(seen[3].target.starts_with("/three?url="), "{:?}", seen[3]);
    }

    #[test]
    fn a_route_outside_the_mask_goes_direct_only() {
        let direct = scripted(&[answer(406, &[], "blocked")]);
        let edge = edge(direct, scripted(&[]));
        let mut guardian = endpoint("https://vpn.mozilla.org", edge.address, edge.roots.clone());
        let mut relay = crate::foxy_relay::Relay::parse(
            Some(&crate::json::Json::Obj(vec![
                (
                    "relay".to_owned(),
                    crate::json::Json::Str("relay.example".to_owned()),
                ),
                (
                    "relayedEndpoints".to_owned(),
                    crate::json::Json::Arr(vec![crate::json::Json::Str("fxa".to_owned())]),
                ),
            ])),
            &ferrox_core::foxy::link::FoxyLink::parse("foxy://x").expect("parses"),
            &edge.roots,
        )
        .expect("the fxa-only relay parses");
        relay.candidates[0].address = Some(edge.address);
        guardian.relay = Some(Arc::new(relay));
        let reply = send(
            &guardian,
            &Mutex::new(Jar::default()),
            crate::foxy_challenge::Agent::Api,
            "GET",
            "/api/v1/fpn/token",
            &[],
            b"",
        )
        .expect("the plane answers");
        assert_eq!(reply.status, 406);
        let seen = log(&edge.rx);
        assert_eq!(seen.len(), 1, "the guardian route is masked off: {seen:?}");
    }

    #[test]
    fn a_challenge_solver_path_is_not_relayed_even_with_every_route() {
        let direct = scripted(&[answer(406, &[], "challenge")]);
        let edge = edge(direct, scripted(&[]));
        let guardian = with_relay(&edge, &[""]);
        let reply = send(
            &guardian,
            &Mutex::new(Jar::default()),
            crate::foxy_challenge::Agent::Api,
            "GET",
            "/_fs-ch-abc",
            &[],
            b"",
        )
        .expect("the plane answers");
        assert_eq!(reply.status, 406);
        let seen = log(&edge.rx);
        assert_eq!(
            seen.len(),
            1,
            "the solver path is not a guardian API route: {seen:?}"
        );
    }

    #[test]
    fn a_successful_direct_answer_wins_even_when_200_is_a_failover_code() {
        let direct = scripted(&[answer(200, &[], "signed in")]);
        let edge = edge(direct, scripted(&[]));
        let mut guardian = with_relay(&edge, &[""]);
        let relay = guardian.relay.as_mut().expect("the relay is attached");
        Arc::get_mut(relay)
            .expect("the relay has one owner")
            .failover = vec![200, 406, 451];
        let reply = send(
            &guardian,
            &Mutex::new(Jar::default()),
            crate::foxy_challenge::Agent::Api,
            "POST",
            "/api/v1/fpn/activate",
            &[],
            b"token",
        )
        .expect("the plane signs in");
        assert_eq!(reply.status, 200);
        assert_eq!(reply.body, b"signed in");
        let seen = log(&edge.rx);
        assert_eq!(
            seen.len(),
            1,
            "a 2xx direct answer is never relayed: {seen:?}"
        );
    }

    #[test]
    fn a_post_body_reaches_the_relay_unchanged() {
        let direct = scripted(&[answer(406, &[], "blocked")]);
        let relay = scripted(&[answer(200, &[], "relayed")]);
        let edge = edge(direct, relay);
        let guardian = with_relay(&edge, &[""]);
        let body = b"{\"email\":\"person@example.com\"}";
        let reply = send(
            &guardian,
            &Mutex::new(Jar::default()),
            crate::foxy_challenge::Agent::Api,
            "POST",
            "/api/v1/fpn/activate",
            &[("Content-Type", crate::foxy_account::JSON_ACCEPT)],
            body,
        )
        .expect("the relay signs in");
        assert_eq!(reply.body, b"relayed");
        let seen = log(&edge.rx);
        assert_eq!(seen.len(), 2, "one direct POST, one relayed POST: {seen:?}");
        assert_eq!(seen[0].body, body);
        assert_eq!(seen[1].method, "POST");
        assert_eq!(seen[1].body, body);
    }
}

#[cfg(test)]
mod padded_identity {
    /// `FoxyVPN` v1.0.5 rejects a sign-in whose identity or code carries autofill padding; the lane must strip every separator, zero-width mark and BOM wherever it sits, lower-case the identity, and never send a padded credential raw.
    #[test]
    fn an_autofilled_identity_signs_in_normalized() {
        let _turn = super::loopback::EDGE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        super::loopback::ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
        super::loopback::TWO_FACTOR.store(false, std::sync::atomic::Ordering::Relaxed);
        let (address, roots) = super::loopback::edge();
        let account = super::loopback::account(address, roots);
        // An interior space, a non-breaking space, a zero-width space, upper case and a trailing BOM: the login handler asserts the body carries exactly "person@example.com", so an edge-trim-only fix fails it.
        account
            .sign_in(" Pe\u{00A0}rson@Ex\u{200B}ample.com \u{FEFF}", "hunter2")
            .expect("a padded, cased identity signs in normalized");
        assert!(account.current().token.starts_with("eyJ"), "and mints");
    }

    /// The two-factor code is stripped the same way, but its case is left alone because it carries digits, not an address.
    #[test]
    fn an_autofilled_code_is_verified_sanitized() {
        let _turn = super::loopback::EDGE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        super::loopback::ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
        super::loopback::TWO_FACTOR.store(true, std::sync::atomic::Ordering::Relaxed);
        let (address, roots) = super::loopback::edge();
        let account = super::loopback::account(address, roots);
        account
            .sign_in("person@example.com", "hunter2")
            .expect("signs in and stops at two-factor");
        assert!(account.needs_code(), "the sign-in waits for a code");
        // The verify handler asserts the body is exactly {"code":"424242"}; a raw padded code leaves the spaces and the zero-width mark in and fails it.
        account
            .verify_code(" 4\u{200B} 2 4 2 4\u{00A0}2 ")
            .expect("a padded code is sanitized to 424242 and verifies");
        assert!(!account.needs_code(), "the code clears the wait");
        assert!(account.current().token.starts_with("eyJ"), "and mints");
    }
}

#[cfg(test)]
mod reply_fields {
    #[test]
    fn a_field_survives_whitespace_around_its_colon() {
        let reply = super::Reply {
            status: 200,
            reason: String::new(),
            headers: Vec::new(),
            body: br#"{"access_token" : "granted"}"#.to_vec(),
        };
        assert_eq!(reply.field("access_token").as_deref(), Some("granted"));
    }
}

#[cfg(test)]
mod math_order_cost {
    use super::*;
    use std::hint::black_box;

    fn old_sanitize_code(code: &str) -> String {
        code.chars().filter(|c| !super::is_padding(*c)).collect()
    }

    fn old_normalize_identity(email: &str) -> String {
        if email.is_ascii() {
            let mut out = String::with_capacity(email.len());
            for byte in email.bytes() {
                if !char::from(byte).is_whitespace() {
                    out.push(char::from(byte.to_ascii_lowercase()));
                }
            }
            return out;
        }
        email
            .chars()
            .filter(|c| !super::is_padding(*c))
            .flat_map(char::to_lowercase)
            .collect()
    }

    fn old_chunk_size(line: &str) -> Result<usize, Failure> {
        let text = line.trim_end_matches(['\r', '\n']);
        let size = text.split_once(';').map_or(text, |(size, _)| size);
        usize::from_str_radix(size.trim(), 16).map_err(|_| Failure::Frame)
    }

    fn old_status_code(line: &str) -> Option<u16> {
        let mut parts = line.split(' ');
        let version = parts.next()?;
        let code = parts.next()?;
        (version.starts_with("HTTP/1.") && code.len() == 3)
            .then(|| code.parse::<u16>().ok())
            .flatten()
    }

    fn old_url(endpoint: &Endpoint, path: &str) -> String {
        let base = endpoint.base.trim_end_matches('/');
        if base.is_empty() && path.is_empty() {
            "/".to_owned()
        } else {
            format!("{base}{path}")
        }
    }

    fn old_host_header(endpoint: &Endpoint) -> Cow<'_, str> {
        if let Some(header) = &endpoint.host_header {
            return Cow::Borrowed(header);
        }
        if endpoint.host.contains(':') {
            return Cow::Owned(if endpoint.port == 443 {
                format!("[{}]", endpoint.host)
            } else {
                format!("[{}]:{}", endpoint.host, endpoint.port)
            });
        }
        if endpoint.port == 443 {
            Cow::Borrowed(&endpoint.host)
        } else {
            Cow::Owned(format!("{}:{}", endpoint.host, endpoint.port))
        }
    }

    fn long_code() -> String {
        let mut code = String::new();
        for _ in 0..2048 {
            code.push_str(" 42\t42\n");
        }
        code
    }

    fn long_code_plain() -> String {
        let mut code = String::new();
        for _ in 0..4096 {
            code.push('4');
        }
        code
    }

    fn long_email() -> String {
        let mut email = String::new();
        for _ in 0..512 {
            email.push_str(" User Name@Example.COM\t");
        }
        email
    }

    fn chunk_line() -> &'static str {
        "1a2b3c4d5e6f;ext=value\r\n"
    }

    fn stat_line() -> &'static str {
        "HTTP/1.1 204 No Content With A Long Enough Reason Phrase To Walk"
    }

    fn endpoint() -> Endpoint {
        let mut base = String::from("/oauth");
        for _ in 0..512 {
            base.push_str("/segment");
        }
        Endpoint::parse(
            &format!("https://accounts.firefox.com{base}"),
            Vec::new().into(),
        )
        .expect("endpoint")
    }

    fn port_endpoint() -> Endpoint {
        let mut host = String::from("relay");
        for _ in 0..64 {
            host.push_str(".example");
        }
        Endpoint::parse(&format!("https://{host}:8443/"), Vec::new().into()).expect("endpoint")
    }

    fn url_path() -> String {
        let mut path = String::from("/token?");
        for _ in 0..512 {
            path.push_str("scope=profile&");
        }
        path
    }

    #[inline(never)]
    fn code_fast(rounds: usize) -> usize {
        let code = long_code();
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(super::sanitize_code(black_box(code.as_str())).len());
        }
        total
    }

    #[inline(never)]
    fn code_old(rounds: usize) -> usize {
        let code = long_code();
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(old_sanitize_code(black_box(code.as_str())).len());
        }
        total
    }

    #[inline(never)]
    fn plain_fast(rounds: usize) -> usize {
        let code = long_code_plain();
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(super::sanitize_code(black_box(code.as_str())).len());
        }
        total
    }

    #[inline(never)]
    fn plain_old(rounds: usize) -> usize {
        let code = long_code_plain();
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(old_sanitize_code(black_box(code.as_str())).len());
        }
        total
    }

    #[inline(never)]
    fn identity_fast(rounds: usize) -> usize {
        let email = long_email();
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(super::normalize_identity(black_box(email.as_str())).len());
        }
        total
    }

    #[inline(never)]
    fn identity_old(rounds: usize) -> usize {
        let email = long_email();
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(old_normalize_identity(black_box(email.as_str())).len());
        }
        total
    }

    #[inline(never)]
    fn chunk_fast(rounds: usize) -> usize {
        let line = chunk_line();
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(super::chunk_size(black_box(line)).unwrap_or(0));
        }
        total
    }

    #[inline(never)]
    fn chunk_old(rounds: usize) -> usize {
        let line = chunk_line();
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(old_chunk_size(black_box(line)).unwrap_or(0));
        }
        total
    }

    #[inline(never)]
    fn host_fast(rounds: usize) -> usize {
        let endpoint = port_endpoint();
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(endpoint.host_header().len());
        }
        total
    }

    #[inline(never)]
    fn host_old(rounds: usize) -> usize {
        let endpoint = port_endpoint();
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(old_host_header(&endpoint).len());
        }
        total
    }

    #[inline(never)]
    fn status_fast(rounds: usize) -> usize {
        let line = stat_line();
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(super::status_code(black_box(line)).unwrap_or(0) as usize);
        }
        total
    }

    #[inline(never)]
    fn status_old(rounds: usize) -> usize {
        let line = stat_line();
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(old_status_code(black_box(line)).unwrap_or(0) as usize);
        }
        total
    }

    #[inline(never)]
    fn url_fast(rounds: usize) -> usize {
        let endpoint = endpoint();
        let mut path = url_path();
        path.replace_range(..1, "!");
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(black_box(endpoint.url(black_box(path.as_str())).len()));
        }
        total
    }

    #[inline(never)]
    fn url_old(rounds: usize) -> usize {
        let endpoint = endpoint();
        let path = url_path();
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(black_box(
                old_url(&endpoint, black_box(path.as_str())).len(),
            ));
        }
        total
    }

    #[test]
    fn the_code_sanitize_costs_the_ascii_fast_path() {
        let code = long_code();
        assert_eq!(super::sanitize_code(&code), old_sanitize_code(&code));
        assert_eq!(code_fast(8), code_old(8));
        let plain = long_code_plain();
        assert_eq!(super::sanitize_code(&plain), old_sanitize_code(&plain));
        assert_eq!(plain_fast(8), plain_old(8));
    }

    #[test]
    fn the_identity_costs_the_whitespace_lookup() {
        let email = long_email();
        assert_eq!(
            super::normalize_identity(&email),
            old_normalize_identity(&email)
        );
        assert_eq!(identity_fast(8), identity_old(8));
    }

    #[test]
    fn the_chunk_size_costs_the_radix_parse() {
        let line = chunk_line();
        assert_eq!(super::chunk_size(line), old_chunk_size(line));
        assert_eq!(chunk_fast(4096), chunk_old(4096));
    }

    #[test]
    fn the_host_header_costs_the_format() {
        let endpoint = port_endpoint();
        assert_eq!(endpoint.host_header(), old_host_header(&endpoint));
        assert_eq!(host_fast(64), host_old(64));
    }

    #[test]
    fn the_reply_status_costs_the_split() {
        let line = stat_line();
        assert_eq!(super::status_code(line), old_status_code(line));
        assert_eq!(status_fast(1024), status_old(1024));
    }

    #[test]
    fn the_endpoint_url_costs_the_capacity() {
        let endpoint = endpoint();
        let path = url_path();
        assert_eq!(endpoint.url(&path), old_url(&endpoint, &path));
        assert_eq!(url_fast(64), url_old(64));
    }

    #[test]
    fn status_parts_keeps_the_reason_and_defaults_when_absent() {
        assert_eq!(
            super::status_parts("HTTP/1.1 200 OK\r\n"),
            Some((200, "OK".to_owned()))
        );
        assert_eq!(
            super::status_parts("HTTP/1.0 204\r\n"),
            Some((204, String::new()))
        );
        assert_eq!(
            super::status_parts("HTTP/1.1 404 Not Found\r\n"),
            Some((404, "Not Found".to_owned()))
        );
        assert_eq!(super::status_parts("HTTP/1.1  200 OK\r\n"), None);
        assert_eq!(super::status_parts("HTTP/1.1 200OK\r\n"), None);
    }
}
