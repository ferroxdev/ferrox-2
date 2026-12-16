//! A tiny synchronous DNS fallback with the reference's client knobs: alternate
//! and preferred servers, per-server attempts, EDNS0, 0x20 QNAME casing, a
//! TTL cache, and preresolved CIDR answers.
//!
//! The system resolver is still asked first when nothing says otherwise, so the
//! ordinary path pays no query. Every knob is opt-in; the defaults reproduce
//! the previous behaviour byte for byte.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_REPLY: usize = 4096;
const CACHE_LIMIT: usize = 4096;
const REPEAT_MAX: usize = 4096;
const REPLACEMENT_MAX: usize = 65_536;
const MAX_GROUP_DEPTH: usize = 64;
const EXPANSION_MAX: usize = 65_536;
const MAX_SYSTEM_RESOLVERS: usize = 4;
const MAX_TRANSFORM_SPECS: usize = 1024;

#[derive(Clone, Debug)]
struct CacheEntry {
    addresses: Vec<IpAddr>,
    expires: Instant,
}

#[derive(Debug)]
struct SteeringEntry {
    address: IpAddr,
    expires: Option<Instant>,
    active: bool,
}

#[derive(Clone, Debug)]
enum Node {
    Literal(Vec<u8>),
    Class(Vec<(u8, u8)>),
    Any,
    Concat(Vec<Node>),
    Alternate(Vec<Node>),
    Repeat(Box<Node>, usize, usize),
}

#[derive(Clone, Debug)]
pub(crate) struct Transform {
    find: regex::bytes::Regex,
    replacement: Node,
}

/// The reference's protocol transforms: named replacement generators selected
/// by the DNS server IP, or by the empty scope.
#[derive(Clone, Debug, Default)]
pub(crate) struct Transforms {
    specs: HashMap<String, Arc<Vec<Transform>>>,
    scoped: HashMap<String, Vec<String>>,
}

impl Transforms {
    /// Compile the configured specs and their scopes, dropping an invalid pair
    /// with one line rather than refusing the lane.
    pub(crate) fn new(
        specs: Vec<(String, Vec<(String, String)>)>,
        scope_names: Vec<(String, Vec<String>)>,
    ) -> Self {
        let mut compiled = HashMap::new();
        for (name, transforms) in specs {
            if compiled.len() >= MAX_TRANSFORM_SPECS {
                break;
            }
            let mut items = Vec::new();
            let mut valid = true;
            for (find, replacement) in transforms {
                let Ok(find) = regex::bytes::Regex::new(&find) else {
                    eprintln!("psiphon: ignoring transform {name}: bad regex");
                    valid = false;
                    break;
                };
                let Ok(replacement) = Node::parse(replacement.as_bytes()) else {
                    eprintln!("psiphon: ignoring transform {name}: bad replacement");
                    valid = false;
                    break;
                };
                items.push(Transform { find, replacement });
            }
            if valid && !items.is_empty() {
                compiled.insert(name, Arc::new(items));
            }
        }
        let mut scope_map = HashMap::new();
        for (scope, names) in scope_names {
            let mut kept = Vec::new();
            for name in names {
                if compiled.contains_key(&name) {
                    kept.push(name);
                } else {
                    eprintln!("psiphon: ignoring transform scope {scope}: undefined {name}");
                }
            }
            scope_map.insert(scope, kept);
        }
        Self {
            specs: compiled,
            scoped: scope_map,
        }
    }

    /// Pick a spec by scope, falling back to the empty scope.
    pub(crate) fn select(&self, scope: &str) -> Option<Arc<Vec<Transform>>> {
        let names = if scope.is_empty() {
            self.scoped.get("")?
        } else {
            match self.scoped.get(scope) {
                Some(names) if names.is_empty() => return None,
                Some(names) => names,
                None => self.scoped.get("")?,
            }
        };
        if names.is_empty() {
            return None;
        }
        let index = usize::try_from(random_below(u64::try_from(names.len()).unwrap_or(u64::MAX)))
            .unwrap_or(0);
        self.specs.get(&names[index]).cloned()
    }
}

/// A named transform family and the chance one dial selects it.
#[derive(Clone, Debug, Default)]
pub(crate) struct ProtocolTransforms {
    pub(crate) probability: f64,
    pub(crate) transforms: Arc<Transforms>,
}

impl ProtocolTransforms {
    /// The spec this dial selected for a scope, or `None` when its coin missed.
    pub(crate) fn selected(&self, scope: &str) -> Option<Arc<Vec<Transform>>> {
        if !coin(self.probability) {
            return None;
        }
        self.transforms.select(scope)
    }
}

impl Node {
    /// Parse a replacement generator from its byte pattern.
    fn parse(pattern: &[u8]) -> Result<Self, String> {
        let mut parser = Parser {
            pattern,
            at: 0,
            depth: 0,
        };
        let node = parser.alternate()?;
        if parser.at != pattern.len() {
            return Err("unexpected ')'".to_owned());
        }
        Ok(node)
    }
}

struct Parser<'a> {
    pattern: &'a [u8],
    at: usize,
    depth: usize,
}

impl Parser<'_> {
    /// The next byte without consuming it.
    fn peek(&self) -> Option<u8> {
        self.pattern.get(self.at).copied()
    }

    /// Consume and return the next byte.
    fn next(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.at += 1;
        Some(byte)
    }

    /// Parse `a|b` branches.
    fn alternate(&mut self) -> Result<Node, String> {
        let mut branches = vec![self.concat()?];
        while self.peek() == Some(b'|') {
            self.at += 1;
            branches.push(self.concat()?);
        }
        if branches.len() == 1 {
            Ok(branches.remove(0))
        } else {
            Ok(Node::Alternate(branches))
        }
    }

    /// Parse a sequence of atoms.
    fn concat(&mut self) -> Result<Node, String> {
        let mut nodes = Vec::new();
        while let Some(byte) = self.peek() {
            if byte == b'|' || byte == b')' {
                break;
            }
            nodes.push(self.repeat()?);
        }
        if nodes.len() == 1 {
            Ok(nodes.remove(0))
        } else {
            Ok(Node::Concat(nodes))
        }
    }

    /// Parse an atom with an optional repeat suffix.
    fn repeat(&mut self) -> Result<Node, String> {
        let atom = self.atom()?;
        let (min, max) = match self.peek() {
            Some(b'?') => {
                self.at += 1;
                (0, 1)
            }
            Some(b'*') => {
                self.at += 1;
                (0, REPEAT_MAX)
            }
            Some(b'+') => {
                self.at += 1;
                (1, REPEAT_MAX)
            }
            Some(b'{') => self.braces()?,
            _ => return Ok(atom),
        };
        if min > max || max > REPEAT_MAX {
            return Err("bad repeat".to_owned());
        }
        Ok(Node::Repeat(Box::new(atom), min, max))
    }

    /// Parse a `{n}`, `{n,}` or `{n,m}` repeat range.
    fn braces(&mut self) -> Result<(usize, usize), String> {
        self.at += 1;
        let min = self.number()?;
        let max = if self.peek() == Some(b',') {
            self.at += 1;
            if self.peek() == Some(b'}') {
                REPEAT_MAX
            } else {
                self.number()?
            }
        } else {
            min
        };
        if self.peek() != Some(b'}') {
            return Err("unterminated repeat".to_owned());
        }
        self.at += 1;
        Ok((min, max))
    }

    /// Parse a decimal repeat count.
    fn number(&mut self) -> Result<usize, String> {
        let start = self.at;
        while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
            self.at += 1;
        }
        if self.at == start {
            return Err("expected a number".to_owned());
        }
        std::str::from_utf8(&self.pattern[start..self.at])
            .map_err(|_| "bad number".to_owned())?
            .parse()
            .map_err(|_| "bad number".to_owned())
    }

    /// Parse one literal, group, class, wildcard or escape.
    fn atom(&mut self) -> Result<Node, String> {
        let byte = self.next().ok_or_else(|| "unexpected end".to_owned())?;
        match byte {
            b'(' => {
                if self.depth >= MAX_GROUP_DEPTH {
                    return Err("replacement group nested too deep".to_owned());
                }
                self.depth += 1;
                let node = self.alternate()?;
                self.depth -= 1;
                if self.next() != Some(b')') {
                    return Err("unterminated group".to_owned());
                }
                Ok(node)
            }
            b'[' => self.class(),
            b'\\' => self.escape(),
            b'.' => Ok(Node::Any),
            b'^' | b'$' => Ok(Node::Literal(Vec::new())),
            b'*' | b'+' | b'?' | b'{' | b'}' => Err("misplaced repeat".to_owned()),
            _ => Ok(Node::Literal(vec![byte])),
        }
    }

    /// Parse a bracket class into inclusive ranges.
    fn class(&mut self) -> Result<Node, String> {
        if self.peek() == Some(b'^') {
            return Err("negated class".to_owned());
        }
        let mut ranges = Vec::new();
        while let Some(byte) = self.next() {
            if byte == b']' {
                if ranges.is_empty() {
                    return Err("empty class".to_owned());
                }
                return Ok(Node::Class(ranges));
            }
            let start = if byte == b'\\' {
                self.class_escape()?
            } else {
                byte
            };
            if self.peek() == Some(b'-')
                && self
                    .pattern
                    .get(self.at + 1)
                    .is_some_and(|next| *next != b']')
            {
                self.at += 1;
                let byte = self.next().ok_or_else(|| "unterminated class".to_owned())?;
                let end = if byte == b'\\' {
                    self.class_escape()?
                } else {
                    byte
                };
                if start > end {
                    return Err("bad class range".to_owned());
                }
                ranges.push((start, end));
            } else {
                ranges.push((start, start));
            }
        }
        Err("unterminated class".to_owned())
    }

    /// Parse an escape inside a bracket class.
    fn class_escape(&mut self) -> Result<u8, String> {
        match self
            .next()
            .ok_or_else(|| "unterminated escape".to_owned())?
        {
            b'x' => {
                let high = self.hex()?;
                let low = self.hex()?;
                Ok(high << 4 | low)
            }
            b'n' => Ok(b'\n'),
            b'r' => Ok(b'\r'),
            b't' => Ok(b'\t'),
            other => Ok(other),
        }
    }

    /// Parse an escape outside a bracket class.
    fn escape(&mut self) -> Result<Node, String> {
        match self
            .next()
            .ok_or_else(|| "unterminated escape".to_owned())?
        {
            b'd' => Ok(Node::Class(vec![(b'0', b'9')])),
            b'w' => Ok(Node::Class(vec![
                (b'0', b'9'),
                (b'A', b'Z'),
                (b'a', b'z'),
                (b'_', b'_'),
            ])),
            b's' => Ok(Node::Class(vec![
                (b' ', b' '),
                (b'\t', b'\t'),
                (b'\n', b'\n'),
                (b'\r', b'\r'),
            ])),
            b'x' => {
                let high = self.hex()?;
                let low = self.hex()?;
                Ok(Node::Literal(vec![high << 4 | low]))
            }
            b'n' => Ok(Node::Literal(vec![b'\n'])),
            b'r' => Ok(Node::Literal(vec![b'\r'])),
            b't' => Ok(Node::Literal(vec![b'\t'])),
            other => Ok(Node::Literal(vec![other])),
        }
    }

    /// Parse one hex digit.
    fn hex(&mut self) -> Result<u8, String> {
        let byte = self.next().ok_or_else(|| "short escape".to_owned())?;
        hex_digit(byte).ok_or_else(|| "bad hex escape".to_owned())
    }
}

/// Emit one random expansion of a replacement generator.
fn generate(node: &Node, out: &mut Vec<u8>, work: &mut usize) -> Result<(), String> {
    *work = work.saturating_add(1);
    if *work > EXPANSION_MAX {
        return Err("replacement too complex".to_owned());
    }
    match node {
        Node::Literal(bytes) => append_literal(out, bytes)?,
        Node::Class(ranges) => {
            let total: usize = ranges
                .iter()
                .map(|(start, end)| usize::from(*end - *start) + 1)
                .sum();
            let mut pick = usize::try_from(random_below(u64::try_from(total).unwrap_or(u64::MAX)))
                .unwrap_or(0);
            for (start, end) in ranges {
                let span = usize::from(*end - *start) + 1;
                if pick < span {
                    push(out, *start + u8::try_from(pick).unwrap_or(0))?;
                    break;
                }
                pick -= span;
            }
        }
        Node::Any => push(out, crate::psiphon_ssh::random::<1>()[0])?,
        Node::Concat(nodes) => {
            for child in nodes {
                generate(child, out, work)?;
            }
        }
        Node::Alternate(branches) => {
            let index = usize::try_from(random_below(
                u64::try_from(branches.len()).unwrap_or(u64::MAX),
            ))
            .unwrap_or(0);
            generate(
                &branches[index.min(branches.len().saturating_sub(1))],
                out,
                work,
            )?;
        }
        Node::Repeat(child, min, max) => {
            let span = u64::try_from(max.saturating_sub(*min)).unwrap_or(0) + 1;
            let count = min.saturating_add(usize::try_from(random_below(span)).unwrap_or(0));
            for _ in 0..count {
                generate(child, out, work)?;
            }
        }
    }
    Ok(())
}

/// Push one generated byte, bounded by the replacement limit.
fn push(out: &mut Vec<u8>, byte: u8) -> Result<(), String> {
    if out.len() >= REPLACEMENT_MAX {
        return Err("replacement too long".to_owned());
    }
    out.push(byte);
    Ok(())
}

/// Copy one literal run, bounded by the replacement limit.
fn append_literal(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), String> {
    if out.len().saturating_add(bytes.len()) > REPLACEMENT_MAX {
        return Err("replacement too long".to_owned());
    }
    out.extend_from_slice(bytes);
    Ok(())
}

/// Expand `$1`/`${name}` references into `out`, refusing to grow past the replacement bound.
fn expand_into(
    out: &mut Vec<u8>,
    replacement: &[u8],
    captures: &regex::bytes::Captures<'_>,
) -> io::Result<()> {
    let mut at = 0;
    while at < replacement.len() {
        if replacement[at] != b'$' {
            let start = at;
            while at < replacement.len() && replacement[at] != b'$' {
                at += 1;
            }
            append_bounded(out, &replacement[start..at])?;
            continue;
        }
        at += 1;
        if replacement.get(at) == Some(&b'$') {
            append_bounded(out, b"$")?;
            at += 1;
            continue;
        }
        let (name, next) = if replacement.get(at) == Some(&b'{') {
            let start = at + 1;
            let Some(end) = replacement[start..]
                .iter()
                .position(|byte| *byte == b'}')
                .map(|index| start + index)
            else {
                append_bounded(out, b"$")?;
                continue;
            };
            (&replacement[start..end], end + 1)
        } else {
            let start = at;
            while replacement
                .get(at)
                .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
            {
                at += 1;
            }
            if start == at {
                append_bounded(out, b"$")?;
                continue;
            }
            (&replacement[start..at], at)
        };
        let name = std::str::from_utf8(name).unwrap_or("");
        let found = name
            .parse::<usize>()
            .ok()
            .and_then(|index| captures.get(index))
            .or_else(|| captures.name(name));
        if let Some(found) = found {
            append_bounded(out, found.as_bytes())?;
        }
        at = next;
    }
    Ok(())
}

fn append_bounded(out: &mut Vec<u8>, bytes: &[u8]) -> io::Result<()> {
    if out.len().saturating_add(bytes.len()) > REPLACEMENT_MAX {
        return Err(too_long());
    }
    out.extend_from_slice(bytes);
    Ok(())
}

/// Apply the configured transforms to a packet through its hex form.
pub(crate) fn apply_hex_transform(transforms: &[Transform], packet: &[u8]) -> io::Result<Vec<u8>> {
    let value = run_transforms(
        transforms,
        std::borrow::Cow::Owned(hex_encode(packet).into_bytes()),
    )?;
    hex_decode(value.as_ref()).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "psiphon transform produced invalid hex",
        )
    })
}

/// Apply the configured transforms directly to bytes, as the HTTP transformer does.
pub(crate) fn apply_bytes_transform<'a>(
    transforms: &[Transform],
    packet: impl Into<std::borrow::Cow<'a, [u8]>>,
) -> io::Result<std::borrow::Cow<'a, [u8]>> {
    run_transforms(transforms, packet.into())
}

/// Run each transform in order over one value, keeping the caller's bytes when nothing matches.
fn run_transforms<'a>(
    transforms: &[Transform],
    mut value: std::borrow::Cow<'a, [u8]>,
) -> io::Result<std::borrow::Cow<'a, [u8]>> {
    for transform in transforms {
        if !transform.find.is_match(value.as_ref()) {
            continue;
        }
        let mut replacement = Vec::new();
        let mut work = 0;
        generate(&transform.replacement, &mut replacement, &mut work).map_err(|why| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("psiphon transform: {why}"),
            )
        })?;
        value = std::borrow::Cow::Owned(replace_bounded(
            &transform.find,
            &replacement,
            value.as_ref(),
        )?);
    }
    Ok(value)
}

/// Replace every match while holding the output inside the same bound the replacement itself
/// obeys, so a remote transform cannot amplify a packet past it.
fn replace_bounded(
    find: &regex::bytes::Regex,
    replacement: &[u8],
    value: &[u8],
) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(value.len());
    let mut at = 0;
    for captures in find.captures_iter(value) {
        let found = captures
            .get(0)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "psiphon transform match"))?;
        if found.start() < at {
            continue;
        }
        append_bounded(&mut out, &value[at..found.start()])?;
        expand_into(&mut out, replacement, &captures)?;
        at = found.end();
    }
    append_bounded(&mut out, &value[at..])?;
    Ok(out)
}

fn too_long() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("psiphon transform output exceeds {REPLACEMENT_MAX} bytes"),
    )
}

/// Encode bytes as lowercase hex.
fn hex_encode(bytes: &[u8]) -> String {
    ferrox_core::hex::encode(bytes)
}

/// Decode hex into bytes, rejecting odd lengths and bad digits.
fn hex_decode(text: &[u8]) -> Option<Vec<u8>> {
    ferrox_core::hex::decode(text)
}

/// Decode one hex digit.
fn hex_digit(byte: u8) -> Option<u8> {
    ferrox_core::hex::digit(byte)
}

/// The client DNS knobs; every default keeps the previous fallback behaviour.
#[derive(Clone, Debug)]
pub(crate) struct Config {
    pub(crate) servers: Vec<SocketAddr>,
    pub(crate) preferred: Vec<SocketAddr>,
    pub(crate) attempts_per_server: usize,
    pub(crate) attempts_per_preferred: usize,
    pub(crate) request_timeout: Duration,
    pub(crate) await_timeout: Duration,
    pub(crate) prefer_alternate_probability: f64,
    pub(crate) edns0_probability: f64,
    pub(crate) qname_casing_probability: f64,
    pub(crate) cache_extension: Duration,
    pub(crate) cache_extension_verified: Duration,
    pub(crate) transform_probability: f64,
    pub(crate) qname_must_match_probability: f64,
    pub(crate) transforms: Arc<Transforms>,
    pub(crate) preresolved_labels: Arc<HashMap<String, Vec<(IpAddr, u8)>>>,
    pub(crate) preresolved_probability: f64,
    pub(crate) steering_ttl: Duration,
    pub(crate) steering_probability: f64,
    pub(crate) steering_max: usize,
    cache: Arc<Mutex<HashMap<String, CacheEntry>>>,
    steering: Arc<Mutex<HashMap<String, SteeringEntry>>>,
}

impl Config {
    /// A config with the given alternate servers and reference defaults.
    pub(crate) fn from_servers(servers: &[SocketAddr]) -> Self {
        Self {
            servers: servers.to_vec(),
            preferred: Vec::new(),
            attempts_per_server: 2,
            attempts_per_preferred: 1,
            request_timeout: DEFAULT_TIMEOUT,
            await_timeout: Duration::from_millis(10),
            prefer_alternate_probability: 0.0,
            edns0_probability: 0.0,
            qname_casing_probability: 0.0,
            cache_extension: Duration::ZERO,
            cache_extension_verified: Duration::ZERO,
            transform_probability: 0.0,
            qname_must_match_probability: 0.0,
            transforms: Arc::new(Transforms::default()),
            preresolved_labels: Arc::default(),
            preresolved_probability: 0.0,
            steering_ttl: Duration::from_secs(3600),
            steering_probability: 1.0,
            steering_max: 65_536,
            cache: Arc::new(Mutex::new(HashMap::new())),
            steering: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Cache a handshake steering IP for a fronting provider, keeping an entry
    /// already in use active across a replacement.
    #[allow(clippy::duration_suboptimal_units)]
    pub(crate) fn remember_steering(&self, provider: &str, address: IpAddr) {
        if provider.is_empty() {
            return;
        }
        let Ok(mut cache) = self.steering.lock() else {
            return;
        };
        if cache.len() >= self.steering_max && !cache.contains_key(provider) {
            let now = Instant::now();
            cache.retain(|_, entry| entry.expires.is_none_or(|expires| expires > now));
            if cache.len() >= self.steering_max
                && let Some(oldest) = cache
                    .iter()
                    .min_by_key(|(_, entry)| (entry.expires.is_none(), entry.expires))
                    .map(|(key, _)| key.clone())
            {
                cache.remove(&oldest);
            }
        }
        let now = Instant::now();
        let active = cache
            .get(provider)
            .is_some_and(|entry| entry.active && entry.expires.is_none_or(|expires| expires > now));
        let ttl = self
            .steering_ttl
            .max(Duration::from_secs(1))
            .min(Duration::from_secs(30 * 24 * 60 * 60));
        cache.insert(
            provider.to_owned(),
            SteeringEntry {
                address,
                expires: Instant::now().checked_add(ttl),
                active,
            },
        );
    }

    /// A live steering IP for a fronting provider, dropping an expired entry and
    /// drawing the probability only until the provider is in use.
    fn steering_get(&self, provider: &str) -> Option<IpAddr> {
        let mut cache = self.steering.lock().ok()?;
        let entry = cache.get_mut(provider)?;
        if entry
            .expires
            .is_some_and(|expires| expires <= Instant::now())
        {
            cache.remove(provider);
            return None;
        }
        if !entry.active {
            if !coin(self.steering_probability) {
                return None;
            }
            entry.active = true;
        }
        Some(entry.address)
    }

    /// Drop a provider's steering entry after its dials failed, so the next attempt re-resolves.
    pub(crate) fn forget_steering(&self, provider: &str) {
        if let Ok(mut cache) = self.steering.lock() {
            cache.remove(provider);
        }
    }

    /// Parse a CIDR list into networks; a bare address is a full-length prefix.
    pub(crate) fn cidrs(texts: &[String]) -> Vec<(IpAddr, u8)> {
        let mut networks = Vec::new();
        for text in texts {
            let text = text.trim();
            let (address, prefix) = match text.split_once('/') {
                Some((address, prefix)) => (address, Some(prefix)),
                None => (text, None),
            };
            let Ok(address) = address.parse::<IpAddr>() else {
                continue;
            };
            let full = if address.is_ipv4() { 32 } else { 128 };
            let Ok(prefix) = prefix.map_or(Ok(full), str::parse::<u8>) else {
                continue;
            };
            if prefix > full {
                continue;
            }
            networks.push((address, prefix));
        }
        networks
    }

    /// A live cached answer as sockets, dropping an expired entry and copying no address vector.
    fn cache_addrs(&self, host: &str, port: u16) -> Option<Vec<SocketAddr>> {
        let mut cache = self.cache.lock().ok()?;
        let entry = cache.get(host)?;
        if entry.expires <= Instant::now() {
            cache.remove(host);
            return None;
        }
        Some(with_port(&entry.addresses, port))
    }

    /// A zero-TTL answer is not cached; a live TTL is raised to the configured floor.
    fn cache_ttl(&self, ttl: Duration) -> Option<Duration> {
        if ttl.is_zero() {
            return None;
        }
        Some(ttl.max(self.cache_extension))
    }

    /// Cache an answer for its TTL, evicting expired entries at the limit.
    fn cache_put(&self, host: &str, addresses: Vec<IpAddr>, ttl: Duration) {
        if addresses.is_empty() {
            return;
        }
        let ttl = self.cache_ttl(ttl);
        let Ok(mut cache) = self.cache.lock() else {
            return;
        };
        let Some(ttl) = ttl else {
            cache.remove(host);
            return;
        };
        if cache.len() >= CACHE_LIMIT {
            cache.retain(|_, entry| entry.expires > Instant::now());
            if cache.len() >= CACHE_LIMIT {
                cache.clear();
            }
        }
        cache.insert(
            host.to_owned(),
            CacheEntry {
                addresses,
                expires: Instant::now().checked_add(ttl).unwrap_or_else(Instant::now),
            },
        );
    }

    /// Extend a live cached answer after a successful dial proves the address: only when the verified address is one the entry actually carries.
    pub(crate) fn verify_cache_extension(&self, host: &str, verified: IpAddr) {
        if self.cache_extension_verified.is_zero() || host.parse::<IpAddr>().is_ok() {
            return;
        }
        let name = lower_ascii(host.trim_end_matches('.'));
        let Ok(mut cache) = self.cache.lock() else {
            return;
        };
        let Some(entry) = cache.get_mut(name.as_ref()) else {
            return;
        };
        if !entry.addresses.contains(&verified) {
            return;
        }
        let now = Instant::now();
        if entry.expires <= now {
            cache.remove(name.as_ref());
            return;
        }
        let Some(extended) = now.checked_add(self.cache_extension_verified) else {
            return;
        };
        if entry.expires < extended {
            entry.expires = extended;
        }
    }

    /// A random address from a matching preresolved CIDR for one record family.
    fn preresolve(&self, provider: Option<&str>, host: &str, want_v4: bool) -> Option<IpAddr> {
        let name = lower_ascii(host.trim_end_matches('.'));
        let provider = provider.map(lower_ascii);
        let networks = provider
            .as_deref()
            .and_then(|provider| self.preresolved_labels.get(provider))
            .or_else(|| self.preresolved_labels.get(name.as_ref()))
            .or_else(|| self.preresolved_labels.get(""))?;
        let matches = || {
            networks
                .iter()
                .filter(|(address, _)| address.is_ipv4() == want_v4)
        };
        let count = matches().count();
        if count == 0 {
            return None;
        }
        let index =
            usize::try_from(random_below(u64::try_from(count).unwrap_or(u64::MAX))).unwrap_or(0);
        let (address, prefix) = *matches().nth(index)?;
        Some(random_in(address, prefix))
    }
}

/// Resolve with an explicit config, used by the lane's settings and by tests.
pub(crate) fn resolve_with(config: &Config, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    resolve_with_deadline(config, host, port, None)
}

/// The bounded pool of outstanding system-resolver workers.
fn resolver_slots() -> &'static (Mutex<usize>, Condvar) {
    static SLOTS: OnceLock<(Mutex<usize>, Condvar)> = OnceLock::new();
    SLOTS.get_or_init(|| (Mutex::new(0), Condvar::new()))
}

/// One pool slot; dropping it (even on a worker panic) frees the slot for the next lookup.
struct ResolverSlot;

impl Drop for ResolverSlot {
    fn drop(&mut self) {
        let (lock, condvar) = resolver_slots();
        let mut active = lock.lock().unwrap_or_else(PoisonError::into_inner);
        *active = active.saturating_sub(1);
        drop(active);
        condvar.notify_one();
    }
}

/// Wait for a resolver slot, bounded by the caller's deadline.
fn acquire_resolver_slot(deadline: Instant) -> io::Result<ResolverSlot> {
    let (lock, condvar) = resolver_slots();
    let mut active = lock.lock().unwrap_or_else(PoisonError::into_inner);
    loop {
        if *active < MAX_SYSTEM_RESOLVERS {
            *active += 1;
            return Ok(ResolverSlot);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "psiphon DNS resolver deadline expired",
            ));
        }
        let (next, _) = condvar
            .wait_timeout(active, left)
            .unwrap_or_else(PoisonError::into_inner);
        active = next;
    }
}

/// Ask the system resolver without letting a stalled lookup outlast the deadline.
fn system_addresses(
    host: &str,
    port: u16,
    deadline: Option<Instant>,
) -> io::Result<Vec<SocketAddr>> {
    let Some(deadline) = deadline else {
        return crate::proxy::resolve_bounded(host, port, crate::budgets::dial(), |host, port| {
            (host, port)
                .to_socket_addrs()
                .map(std::iter::Iterator::collect)
        })
        .ok_or_else(|| io::Error::from(std::io::ErrorKind::NotFound));
    };
    deadline_timeout(Some(deadline), Duration::MAX)?;
    let slot = acquire_resolver_slot(deadline)?;
    let host = host.to_owned();
    let (sender, receiver) = mpsc::channel();
    let spawned = thread::Builder::new()
        .name("psiphon-dns-system".to_owned())
        .spawn(move || {
            let result = (host.as_str(), port)
                .to_socket_addrs()
                .map(Iterator::collect::<Vec<_>>);
            drop(slot);
            let _ = sender.send(result);
        });
    if let Err(error) = spawned {
        return Err(io::Error::other(format!(
            "psiphon DNS resolver thread: {error}"
        )));
    }
    let timeout = deadline_timeout(Some(deadline), Duration::MAX)?;
    match receiver.recv_timeout(timeout) {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "psiphon DNS resolver deadline expired",
        )),
    }
}

/// Resolve with an optional absolute deadline shared by every query attempt.
pub(crate) fn resolve_with_deadline(
    config: &Config,
    host: &str,
    port: u16,
    deadline: Option<Instant>,
) -> io::Result<Vec<SocketAddr>> {
    resolve_with_mode(config, host, port, deadline, None)
}

/// The shared resolver; `prefer_alternate` overrides the configured coin so a front the
/// system resolver answered with a hijacked address is resolved through the alternates.
#[allow(clippy::too_many_lines)]
fn resolve_with_mode(
    config: &Config,
    host: &str,
    port: u16,
    deadline: Option<Instant>,
    prefer_alternate: Option<bool>,
) -> io::Result<Vec<SocketAddr>> {
    if let Ok(address) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(address, port)]);
    }
    let name = lower_ascii(host.trim_end_matches('.'));
    if let Some(addresses) = config.cache_addrs(name.as_ref(), port) {
        return Ok(addresses);
    }
    // Configured alternates are the operator's chosen resolver: when any exist they go first deterministically (the coin only decides when none are configured, where it is moot). System-first would otherwise leak every front hostname to the ISP stub on each resolution.
    let servers = alternate_servers(config);
    let prefer_alternate = prefer_alternate
        .unwrap_or_else(|| !servers.is_empty() || coin(config.prefer_alternate_probability));
    let mut system_timeout: Option<io::Error> = None;
    if !prefer_alternate {
        match system_addresses(host, port, deadline) {
            Ok(addresses) if !addresses.is_empty() => return Ok(addresses),
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                system_timeout = Some(error);
            }
            _ => {}
        }
    }
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no alternate DNS server");
    let transform = if coin(config.transform_probability) {
        let scope = servers
            .first()
            .map_or_default(|(server, _)| server.ip().to_string());
        config.transforms.select(&scope)
    } else {
        None
    };
    let must_match = coin(config.qname_must_match_probability);
    let mut first = true;
    for (server, preferred) in &servers {
        let attempts = if *preferred {
            config.attempts_per_preferred.max(1)
        } else {
            config.attempts_per_server.max(1)
        };
        for _ in 0..attempts {
            let first_attempt = first;
            first = false;
            let use_transform = if first_attempt {
                transform.as_ref()
            } else {
                None
            };
            let question_match = if first_attempt && must_match {
                QuestionMatch::Exact
            } else if use_transform.is_none() {
                QuestionMatch::CaseInsensitive
            } else {
                QuestionMatch::None
            };
            match query(
                name.as_ref(),
                *server,
                config,
                use_transform,
                question_match,
                deadline,
            ) {
                Ok((addresses, ttl)) if !addresses.is_empty() => {
                    let sockets = with_port(&addresses, port);
                    config.cache_put(name.as_ref(), addresses, ttl);
                    return Ok(sockets);
                }
                Ok(_) => {
                    last = io::Error::new(
                        io::ErrorKind::NotFound,
                        "alternate DNS answered no address",
                    );
                }
                Err(error) => last = error,
            }
        }
    }
    if prefer_alternate {
        match system_addresses(host, port, deadline) {
            Ok(addresses) if !addresses.is_empty() => return Ok(addresses),
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                system_timeout = Some(error);
            }
            _ => {}
        }
    }
    if let Some(error) = system_timeout
        && deadline.is_some_and(|deadline| Instant::now() >= deadline)
    {
        return Err(error);
    }
    Err(last)
}

/// Resolve a fronting dial domain, using its provider's preresolved CIDRs when one is selected.
pub(crate) fn resolve_fronting(
    config: &Config,
    provider: Option<&str>,
    host: &str,
    port: u16,
    deadline: Option<Instant>,
) -> io::Result<Vec<SocketAddr>> {
    let mut addresses = Vec::new();
    if let Some(address) = provider.and_then(|provider| config.steering_get(provider)) {
        addresses.push(address);
    }
    let steered = !addresses.is_empty();
    if coin(config.preresolved_probability) {
        if let Some(address) = config.preresolve(provider, host, true) {
            addresses.push(address);
        }
        if let Some(address) = config.preresolve(provider, host, false) {
            addresses.push(address);
        }
    }
    if addresses.is_empty() {
        let resolved = resolve_with_deadline(config, host, port, deadline)
            .map(|addrs| crate::proxy::with_system_fallback(host, port, addrs))?;
        fronting_drop_hijacked(config, host, port, resolved, deadline).map(permute_fronting)
    } else {
        if steered && let Ok(dns) = resolve_with_deadline(config, host, port, deadline) {
            for addr in dns {
                let ip = addr.ip();
                if !addresses.contains(&ip) && addresses.len() < 16 {
                    addresses.push(ip);
                }
            }
        }
        let resolved = crate::proxy::with_system_fallback(host, port, with_port(&addresses, port));
        fronting_drop_hijacked(config, host, port, resolved, deadline).map(permute_fronting)
    }
}

/// A pseudorandom dial order, as the reference's `tcpDial` uses, so an unreachable family never pins every front.
fn permute_fronting(mut addresses: Vec<SocketAddr>) -> Vec<SocketAddr> {
    for index in (1..addresses.len()).rev() {
        let pick = usize::try_from(random_below(index as u64 + 1)).unwrap_or(0);
        addresses.swap(index, pick);
    }
    addresses
}

/// A public front never dials a private answer: on a hijacked network the system resolver
/// returns one, and only the alternate servers can supply the real CDN IP. Retry through
/// them, keep just the global answers, and fail the front when no real answer exists.
fn fronting_drop_hijacked(
    config: &Config,
    host: &str,
    port: u16,
    resolved: Vec<SocketAddr>,
    deadline: Option<Instant>,
) -> io::Result<Vec<SocketAddr>> {
    if !crate::proxy::is_public_hostname(host) {
        return Ok(resolved);
    }
    // Keep only the real CDN answer; the hijack can ride beside it in the same list.
    let global = fronting_global_only(resolved);
    // An AAAA-only answer on a v4-only censored network is a hijack: re-ask for the A.
    if let Some(addresses) = &global
        && (addresses.iter().any(SocketAddr::is_ipv4)
            || (config.preferred.is_empty() && config.servers.is_empty()))
    {
        return Ok(addresses.clone());
    }
    let alternate = resolve_with_mode(config, host, port, deadline, Some(true))
        .map_or_default(|addrs| crate::proxy::with_system_fallback(host, port, addrs));
    fronting_global_only(alternate).or(global).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "fronting host resolved only to a hijacked address",
        )
    })
}

/// The global addresses an alternate lookup returned, or none when it too only saw the hijack.
fn fronting_global_only(addrs: Vec<SocketAddr>) -> Option<Vec<SocketAddr>> {
    let global: Vec<SocketAddr> = addrs
        .into_iter()
        .filter(|addr| crate::proxy::is_global_ip(addr.ip()))
        .collect();
    (!global.is_empty()).then(|| crate::proxy::global_first(global))
}

/// Preferred servers first when the coin lands, then the configured alternates.
fn alternate_servers(config: &Config) -> Vec<(SocketAddr, bool)> {
    let mut servers = Vec::with_capacity(config.preferred.len() + config.servers.len());
    servers.extend(config.preferred.iter().map(|server| (*server, true)));
    let mut seen: HashSet<SocketAddr> = config.preferred.iter().copied().collect();
    for server in &config.servers {
        if seen.insert(*server) {
            servers.push((*server, false));
        }
    }
    servers
}

/// Pair every address with the requested port without taking ownership of the address vector.
fn with_port(addresses: &[IpAddr], port: u16) -> Vec<SocketAddr> {
    addresses
        .iter()
        .map(|address| SocketAddr::new(*address, port))
        .collect()
}

/// One random coin with the given probability, never consuming entropy for a certain result.
fn coin(probability: f64) -> bool {
    if probability <= 0.0 {
        return false;
    }
    if probability >= 1.0 {
        return true;
    }
    f64::from(u16::from_be_bytes(crate::psiphon_ssh::random::<2>())) / 65_536.0 < probability
}

/// `value` lowercased, borrowed when it already is, so a preresolved pick takes no string copy.
fn lower_ascii(value: &str) -> Cow<'_, str> {
    if value.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Cow::Owned(value.to_ascii_lowercase())
    } else {
        Cow::Borrowed(value)
    }
}

/// A random value in `0..bound`.
fn random_below(bound: u64) -> u64 {
    if bound <= 1 {
        return 0;
    }
    u64::from_be_bytes(crate::psiphon_ssh::random::<8>()) % bound
}

/// A random host in `address/prefix`, so a preresolved CIDR answers without a query.
fn random_in(address: IpAddr, prefix: u8) -> IpAddr {
    match address {
        IpAddr::V4(address) => {
            let host = u32::from(address);
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(prefix.min(32)))
            };
            let span = if prefix >= 32 { 0 } else { u32::MAX >> prefix };
            let offset = u32::try_from(random_below(u64::from(span) + 1)).unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from((host & mask) | offset))
        }
        IpAddr::V6(address) => {
            let mut octets = address.octets();
            let bytes = if prefix < 128 {
                crate::psiphon_ssh::random::<16>()
            } else {
                [0u8; 16]
            };
            let mut keep = usize::from(prefix.min(128));
            for (index, octet) in octets.iter_mut().enumerate() {
                if keep >= 8 {
                    keep -= 8;
                } else if keep > 0 {
                    let host_mask = 0xffu8 >> keep;
                    *octet &= !host_mask;
                    *octet |= bytes[index] & host_mask;
                    keep = 0;
                } else {
                    *octet = bytes[index];
                }
            }
            IpAddr::V6(Ipv6Addr::from(octets))
        }
    }
}

/// Fold one record answer into the aggregate, keeping the earliest expiry.
fn merge_reply(
    addresses: &mut Vec<IpAddr>,
    expiry: &mut Option<Instant>,
    error: &mut io::Error,
    record: u16,
    result: io::Result<(Vec<IpAddr>, Duration)>,
) {
    match result {
        Ok((found, found_ttl)) if !found.is_empty() => {
            let found_expiry = Instant::now()
                .checked_add(found_ttl)
                .unwrap_or_else(Instant::now);
            *expiry = Some((*expiry).map_or(found_expiry, |expiry| expiry.min(found_expiry)));
            addresses.extend(found);
        }
        Ok(_) => {
            *error = io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "alternate DNS answered no {} record",
                    if record == 1 { "A" } else { "AAAA" }
                ),
            );
        }
        Err(failure) => *error = failure,
    }
}

/// A capped timeout for one DNS step, or an error once the absolute deadline passed.
fn deadline_timeout(deadline: Option<Instant>, cap: Duration) -> io::Result<Duration> {
    let Some(deadline) = deadline else {
        return Ok(cap);
    };
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "psiphon DNS deadline expired",
        ));
    }
    Ok(cap.min(left))
}

/// Ask one server for A and AAAA in parallel, returning the addresses and the smallest TTL.
fn query(
    host: &str,
    server: SocketAddr,
    config: &Config,
    transform: Option<&Arc<Vec<Transform>>>,
    question_match: QuestionMatch,
    deadline: Option<Instant>,
) -> io::Result<(Vec<IpAddr>, Duration)> {
    let timeout = deadline_timeout(deadline, config.request_timeout)?;
    let (sender, receiver) = mpsc::channel();
    for record in [1u16, 28] {
        let sender = sender.clone();
        let name = host.to_owned();
        let config = config.clone();
        let transform = transform.cloned();
        thread::Builder::new()
            .name(format!("psiphon-dns-{record}"))
            .spawn(move || {
                let _ = sender.send((
                    record,
                    query_one(
                        &name,
                        server,
                        record,
                        &config,
                        transform.as_deref().map(Vec::as_slice),
                        question_match,
                        timeout,
                    ),
                ));
            })
            .map_err(|error| io::Error::other(format!("psiphon DNS thread: {error}")))?;
    }
    drop(sender);
    let attempt_deadline = Instant::now() + timeout;
    let mut addresses = Vec::new();
    let mut expiry: Option<Instant> = None;
    let mut error = io::Error::new(io::ErrorKind::NotFound, "no DNS answer");
    let mut answered = false;
    for _ in 0..2 {
        let wait = if answered {
            match deadline_timeout(deadline, config.await_timeout) {
                Ok(wait) => wait,
                Err(_) => break,
            }
        } else {
            let left = attempt_deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            left
        };
        let Ok((record, result)) = receiver.recv_timeout(wait) else {
            break;
        };
        if matches!(&result, Ok((found, _)) if !found.is_empty()) {
            answered = true;
        }
        merge_reply(&mut addresses, &mut expiry, &mut error, record, result);
    }
    if addresses.is_empty() {
        Err(error)
    } else {
        let ttl = expiry.map_or(Duration::ZERO, |expiry| {
            expiry.saturating_duration_since(Instant::now())
        });
        Ok((addresses, ttl))
    }
}

/// Send one record query and parse the reply from this server.
fn query_one(
    host: &str,
    server: SocketAddr,
    record: u16,
    config: &Config,
    transform: Option<&[Transform]>,
    question_match: QuestionMatch,
    timeout: Duration,
) -> io::Result<(Vec<IpAddr>, Duration)> {
    let bind = if server.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    let socket = UdpSocket::bind(bind)?;
    socket.connect(server)?;
    socket.set_read_timeout(Some(timeout))?;
    let id = crate::psiphon_ssh::random::<2>();
    let edns0 = coin(config.edns0_probability);
    let casing = coin(config.qname_casing_probability);
    let (mut request, sent_range) = query_packet(id, host, record, edns0, casing)?;
    let mut sent_name = None;
    let sent_range = if let Some(transforms) = transform {
        let original = sent_range.map(|range| request[range].to_vec());
        request = apply_hex_transform(transforms, &request)?;
        sent_name = question_name(&request).map(<[u8]>::to_vec).or(original);
        None
    } else {
        sent_range
    };
    let sent_id = request.get(..2).map_or(id, |bytes| [bytes[0], bytes[1]]);
    socket.send(&request)?;
    let mut reply = [0u8; MAX_REPLY];
    let count = socket.recv(&mut reply)?;
    let sent = sent_name
        .as_deref()
        .or_else(|| sent_range.map(|range| &request[range]));
    parse_reply(sent_id, &reply[..count], record, sent, question_match)
}

/// One bit per QNAME octet, so a cased name spends one system draw for the whole name.
struct CasingBits {
    bytes: [u8; 32],
    at: usize,
    bit: u8,
}

impl CasingBits {
    fn new(bytes: [u8; 32]) -> Self {
        Self {
            bytes,
            at: 0,
            bit: 0,
        }
    }

    fn next(&mut self) -> bool {
        if self.bit == 8 {
            self.bit = 0;
            self.at += 1;
        }
        let byte = self.bytes.get(self.at).copied().unwrap_or(0);
        let upper = (byte >> self.bit) & 1 == 0;
        self.bit += 1;
        upper
    }
}

/// Build the query, optionally with EDNS0 and randomized QNAME casing.
fn query_packet(
    id: [u8; 2],
    host: &str,
    record: u16,
    edns0: bool,
    casing: bool,
) -> io::Result<(Vec<u8>, Option<std::ops::Range<usize>>)> {
    let name = host.trim_end_matches('.');
    if name.is_empty() || name.len() > 253 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad DNS name"));
    }
    let mut packet = Vec::with_capacity(12 + name.len() + 6 + 11);
    packet.extend_from_slice(&id);
    packet.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, u8::from(edns0)]);
    let mut bits = CasingBits::new(if casing {
        crate::psiphon_ssh::random::<32>()
    } else {
        [0u8; 32]
    });
    for label in name.split('.') {
        let length = u8::try_from(label.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "DNS label too long"))?;
        if label.is_empty() || length > 63 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad DNS label"));
        }
        packet.push(length);
        if casing {
            for byte in label.bytes() {
                let upper = bits.next();
                packet.push(if upper {
                    byte.to_ascii_uppercase()
                } else {
                    byte.to_ascii_lowercase()
                });
            }
        } else {
            packet.extend_from_slice(label.as_bytes());
        }
    }
    packet.push(0);
    let name_end = packet.len();
    packet.extend_from_slice(&record.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    if edns0 {
        packet.extend_from_slice(&[0, 0, 41, 0x10, 0x00, 0, 0, 0, 0, 0, 0]);
    }
    Ok((packet, Some(12..name_end)))
}

/// The first question name in a DNS packet, if the packet is well formed.
fn question_name(packet: &[u8]) -> Option<&[u8]> {
    if packet.len() < 12 {
        return None;
    }
    let mut at = 12;
    skip_name(packet, &mut at).ok()?;
    packet.get(12..at)
}

/// How the reply's question must echo the one that was sent.
#[derive(Clone, Copy, PartialEq, Eq)]
enum QuestionMatch {
    None,
    CaseInsensitive,
    Exact,
}

/// One decoded answer record, with its RDATA left in the reply buffer.
struct Answer {
    owner: Vec<u8>,
    kind: u16,
    class: u16,
    seconds: u32,
    data_start: usize,
    length: usize,
}

/// Read one answer head and its RDATA bounds, leaving the bytes in `reply`.
fn read_answer(reply: &[u8], at: usize) -> io::Result<(Answer, usize)> {
    let (owner, mut at) = decode_name(reply, at)?;
    let head = reply
        .get(at..at + 10)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "short DNS answer"))?;
    let kind = u16::from_be_bytes([head[0], head[1]]);
    let class = u16::from_be_bytes([head[2], head[3]]);
    let seconds = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
    let length = usize::from(u16::from_be_bytes([head[8], head[9]]));
    at += 10;
    let data_start = at;
    reply
        .get(at..at + length)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "short DNS record"))?;
    at += length;
    Ok((
        Answer {
            owner,
            kind,
            class,
            seconds,
            data_start,
            length,
        },
        at,
    ))
}

/// The owners reachable from the queried name through the answer section's CNAMEs. A short answer
/// keeps the linear walk; a long chain indexes the owners once so the walk stays linear.
type ReachableOwners = (Vec<Vec<u8>>, Option<HashSet<Vec<u8>>>);

fn reachable_owners(
    reply: &[u8],
    queried: Option<&[u8]>,
    parsed: &[Answer],
    cnames: &[usize],
) -> io::Result<ReachableOwners> {
    const LINEAR: usize = 256;
    let mut reachable = Vec::new();
    let mut owners = None;
    let Some(name) = queried else {
        return Ok((reachable, owners));
    };
    reachable.push(name.to_vec());
    if cnames.len() > LINEAR {
        let mut seen = HashSet::new();
        seen.insert(name.to_vec());
        let mut by_owner: HashMap<Vec<u8>, Vec<usize>> = HashMap::new();
        for index in cnames {
            by_owner
                .entry(parsed[*index].owner.clone())
                .or_default()
                .push(*index);
        }
        let mut cursor = 0;
        while cursor < reachable.len() {
            let current = reachable[cursor].clone();
            if let Some(indices) = by_owner.remove(&current) {
                for index in indices {
                    let target = decode_name(reply, parsed[index].data_start)?.0;
                    if seen.insert(target.clone()) {
                        reachable.push(target);
                    }
                }
            }
            cursor += 1;
        }
        owners = Some(seen);
    } else {
        let mut cursor = 0;
        while cursor < reachable.len() {
            let current = reachable[cursor].clone();
            for index in cnames {
                let answer = &parsed[*index];
                if answer.owner == current {
                    let target = decode_name(reply, answer.data_start)?.0;
                    if !reachable.contains(&target) {
                        reachable.push(target);
                    }
                }
            }
            cursor += 1;
        }
    }
    Ok((reachable, owners))
}

/// Parse a reply, checking the ID, question echo, and answer record type.
#[allow(clippy::too_many_lines)]
fn parse_reply(
    id: [u8; 2],
    reply: &[u8],
    record: u16,
    sent_name: Option<&[u8]>,
    question_match: QuestionMatch,
) -> io::Result<(Vec<IpAddr>, Duration)> {
    if reply.len() < 12 || reply[..2] != id[..] || reply[2] & 0x80 == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad DNS reply"));
    }
    if reply[2] & 0x02 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated DNS reply",
        ));
    }
    if reply[3] & 0x0f != 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "DNS error"));
    }
    let questions = usize::from(u16::from_be_bytes([reply[4], reply[5]]));
    if question_match != QuestionMatch::None && questions == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing DNS question",
        ));
    }
    let answers = usize::from(u16::from_be_bytes([reply[6], reply[7]]));
    let mut at = 12;
    for index in 0..questions {
        let start = at;
        skip_name(reply, &mut at)?;
        if index == 0
            && question_match != QuestionMatch::None
            && let Some(sent) = sent_name
        {
            let echo = &reply[start..at];
            let matched = match question_match {
                QuestionMatch::Exact => echo == sent,
                QuestionMatch::CaseInsensitive => echo.eq_ignore_ascii_case(sent),
                QuestionMatch::None => true,
            };
            if !matched {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "DNS question changed",
                ));
            }
        }
        let tail = reply
            .get(at..at + 4)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "short DNS question"))?;
        if index == 0 && question_match != QuestionMatch::None {
            let kind = u16::from_be_bytes([tail[0], tail[1]]);
            let class = u16::from_be_bytes([tail[2], tail[3]]);
            if kind != record || class != 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "DNS question changed",
                ));
            }
        }
        at += 4;
    }
    let queried = match sent_name {
        Some(wire) => Some(decode_name(wire, 0)?.0),
        None => None,
    };
    let mut parsed = Vec::new();
    let mut cnames: Vec<usize> = Vec::new();
    for _ in 0..answers {
        let (answer, next) = read_answer(reply, at)?;
        at = next;
        if answer.class == 1 && (answer.kind == record || answer.kind == 5) {
            if answer.kind == 5 {
                cnames.push(parsed.len());
            }
            parsed.push(answer);
        }
    }
    let (reachable, owners) = reachable_owners(reply, queried.as_deref(), &parsed, &cnames)?;
    let (mut addresses, mut ttl) = (Vec::new(), Duration::MAX);
    for answer in &parsed {
        if queried.is_some()
            && !owners.as_ref().map_or_else(
                || reachable.contains(&answer.owner),
                |owners| owners.contains(&answer.owner),
            )
        {
            continue;
        }
        ttl = ttl.min(Duration::from_secs(u64::from(answer.seconds)));
        if answer.kind == 5 {
            continue;
        }
        let data = &reply[answer.data_start..answer.data_start + answer.length];
        match (answer.kind, data) {
            (1, [a, b, c, d]) => addresses.push(IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d))),
            (28, bytes) if bytes.len() == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(bytes);
                addresses.push(IpAddr::V6(Ipv6Addr::from(octets)));
            }
            _ => {}
        }
    }
    let ttl = if ttl == Duration::MAX {
        Duration::ZERO
    } else {
        ttl
    };
    Ok((addresses, ttl))
}

/// Decode a name, following compression pointers, into lowercase labels joined by dots with a trailing dot. The second value is the offset just past the name as it was written, so a caller can read the record head that follows.
fn decode_name(msg: &[u8], at: usize) -> io::Result<(Vec<u8>, usize)> {
    let mut out = Vec::with_capacity(msg.len().min(255) + 1);
    let mut at = at;
    let mut next = None;
    let mut hops = 0;
    loop {
        let length = usize::from(
            *msg.get(at)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "short DNS name"))?,
        );
        if length & 0xc0 == 0xc0 {
            let low = *msg
                .get(at + 1)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "short DNS name"))?;
            let pointer = ((length & 0x3f) << 8) | usize::from(low);
            if next.is_none() {
                next = Some(at + 2);
            }
            hops += 1;
            if hops > 10 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "DNS name loops"));
            }
            at = pointer;
            continue;
        }
        if length & 0xc0 != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad DNS name"));
        }
        if length == 0 {
            if next.is_none() {
                next = Some(at + 1);
            }
            break;
        }
        let end = at
            .checked_add(1 + length)
            .filter(|end| *end <= msg.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "short DNS label"))?;
        if !out.is_empty() {
            out.push(b'.');
        }
        let written = out.len();
        out.extend_from_slice(&msg[at + 1..end]);
        out[written..].make_ascii_lowercase();
        at = end;
    }
    out.push(b'.');
    Ok((out, next.unwrap_or(at)))
}

/// Skip a DNS name, including compression pointers.
fn skip_name(reply: &[u8], at: &mut usize) -> io::Result<()> {
    loop {
        let length = usize::from(
            *reply
                .get(*at)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "short DNS name"))?,
        );
        *at += 1;
        match length & 0xc0 {
            0xc0 => {
                // The second pointer byte must exist: advancing past the end here would make the caller's question-echo slice panic on a truncated reply.
                reply.get(*at).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "short DNS pointer")
                })?;
                *at += 1;
                return Ok(());
            }
            0 => {
                if length == 0 {
                    return Ok(());
                }
                *at = (*at)
                    .checked_add(length)
                    .filter(|at| *at <= reply.len())
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "short DNS label"))?;
            }
            _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "bad DNS name")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Config, resolve_fronting, resolve_with};
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
    use std::thread;
    use std::time::{Duration, Instant};

    #[test]
    fn a_truncated_dns_reply_is_refused() {
        let reply = [0x12, 0x34, 0x82, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];
        let error = super::parse_reply([0x12, 0x34], &reply, 1, None, super::QuestionMatch::None)
            .expect_err("a truncated reply is refused");
        assert!(error.to_string().contains("truncated"), "{error}");
    }

    #[test]
    fn a_truncated_compression_pointer_is_refused_not_panicked() {
        // Question name is a lone 0xC0 with its second pointer byte missing: the echo slice past the reply end used to panic (abort under panic=abort).
        let reply = [0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0];
        let error = super::parse_reply(
            [0x12, 0x34],
            &reply,
            1,
            Some(b"\x03www\x07example\x03com\x00"),
            super::QuestionMatch::Exact,
        )
        .expect_err("a truncated pointer is refused");
        assert!(error.to_string().contains("pointer"), "{error}");
        // Label-then-lone-pointer variant.
        let reply = [
            0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0x03, b'w', b'w', b'w', 0xc0,
        ];
        let error = super::parse_reply(
            [0x12, 0x34],
            &reply,
            1,
            Some(b"\x03www\x07example\x03com\x00"),
            super::QuestionMatch::Exact,
        )
        .expect_err("a label plus truncated pointer is refused");
        assert!(error.to_string().contains("pointer"), "{error}");
    }

    #[test]
    fn a_truncated_compression_pointer_is_refused_not_panicked() {
        // Question name is a lone 0xC0 with its second pointer byte missing: the echo slice past the reply end used to panic (abort under panic=abort).
        let reply = [0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0];
        let error = super::parse_reply(
            [0x12, 0x34],
            &reply,
            1,
            Some(b"\x03www\x07example\x03com\x00"),
            super::QuestionMatch::Exact,
        )
        .expect_err("a truncated pointer is refused");
        assert!(error.to_string().contains("pointer"), "{error}");
        // Label-then-lone-pointer variant.
        let reply = [
            0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0x03, b'w', b'w', b'w', 0xc0,
        ];
        let error = super::parse_reply(
            [0x12, 0x34],
            &reply,
            1,
            Some(b"\x03www\x07example\x03com\x00"),
            super::QuestionMatch::Exact,
        )
        .expect_err("a label plus truncated pointer is refused");
        assert!(error.to_string().contains("pointer"), "{error}");
    }

    #[test]
    fn a_transform_cannot_expand_past_the_replacement_bound() {
        let transform = super::Transform {
            find: regex::bytes::Regex::new("a").expect("regex"),
            replacement: super::Node::Literal(b"$0$0".to_vec()),
        };
        let error = super::run_transforms(
            &[transform],
            std::borrow::Cow::Owned(vec![b'a'; super::REPLACEMENT_MAX]),
        )
        .expect_err("an expanding transform is refused");
        assert!(error.to_string().contains("exceeds"), "{error}");
    }

    #[test]
    fn a_literal_address_needs_no_query() {
        let addresses =
            resolve_with(&Config::from_servers(&[]), "192.0.2.7", 443).expect("literal");
        assert_eq!(addresses, [SocketAddr::from(([192, 0, 2, 7], 443))]);
    }

    /// A spent deadline rejects the system resolver before it starts a thread.
    #[test]
    fn an_expired_resolver_deadline_returns_immediately() {
        let error = super::system_addresses("psiphon.test", 443, Some(std::time::Instant::now()))
            .expect_err("expired deadline");
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    }

    /// Preferred servers keep their order and duplicates; configured repeats are dropped.
    #[test]
    fn alternate_servers_keep_preferred_order_and_drop_configured_repeats() {
        let preferred = [
            SocketAddr::from(([192, 0, 2, 1], 53)),
            SocketAddr::from(([192, 0, 2, 2], 53)),
            SocketAddr::from(([192, 0, 2, 1], 53)),
        ];
        let configured = [
            SocketAddr::from(([192, 0, 2, 3], 53)),
            SocketAddr::from(([192, 0, 2, 2], 53)),
            SocketAddr::from(([192, 0, 2, 3], 53)),
            SocketAddr::from(([192, 0, 2, 4], 53)),
        ];
        let mut config = Config::from_servers(&configured);
        config.preferred = preferred.to_vec();
        assert_eq!(
            super::alternate_servers(&config),
            vec![
                (preferred[0], true),
                (preferred[1], true),
                (preferred[2], true),
                (configured[0], false),
                (configured[3], false)
            ]
        );
    }

    /// Answer one query with a record of the type the client asked for.
    fn responder(socket: &UdpSocket) {
        let mut request = [0u8; 512];
        let (count, peer) = socket.recv_from(&mut request).expect("query");
        let request = &request[..count];
        let question_end = 12
            + request[12..]
                .iter()
                .position(|byte| *byte == 0)
                .expect("question")
            + 5;
        let record = u16::from_be_bytes([request[question_end - 4], request[question_end - 3]]);
        let mut reply = Vec::new();
        reply.extend_from_slice(&request[..2]);
        reply.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        reply.extend_from_slice(&request[12..question_end]);
        reply.extend_from_slice(&[0xc0, 0x0c]);
        reply.extend_from_slice(&record.to_be_bytes());
        reply.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
        if record == 28 {
            reply.extend_from_slice(&[0, 16]);
            reply.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7]);
        } else {
            reply.extend_from_slice(&[0, 4, 203, 0, 113, 7]);
        }
        socket.send_to(&reply, peer).expect("reply");
    }

    #[test]
    /// A zero TTL is a value, not a missing answer, and wins the aggregate.
    fn a_zero_ttl_is_not_treated_as_unset() {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("socket");
        let server = socket.local_addr().expect("address");
        let responder = thread::spawn(move || {
            for _ in 0..2 {
                let mut request = [0u8; 512];
                let (count, peer) = socket.recv_from(&mut request).expect("query");
                let request = &request[..count];
                let question_end = 12
                    + request[12..]
                        .iter()
                        .position(|byte| *byte == 0)
                        .expect("question")
                    + 5;
                let record =
                    u16::from_be_bytes([request[question_end - 4], request[question_end - 3]]);
                let ttl = if record == 1 { 0u32 } else { 60 };
                let mut reply = Vec::new();
                reply.extend_from_slice(&request[..2]);
                reply.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
                reply.extend_from_slice(&request[12..question_end]);
                reply.extend_from_slice(&[0xc0, 0x0c]);
                reply.extend_from_slice(&record.to_be_bytes());
                reply.extend_from_slice(&[0, 1]);
                reply.extend_from_slice(&ttl.to_be_bytes());
                if record == 28 {
                    reply.extend_from_slice(&[0, 16]);
                    reply.extend_from_slice(&[
                        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7,
                    ]);
                } else {
                    reply.extend_from_slice(&[0, 4, 203, 0, 113, 7]);
                }
                socket.send_to(&reply, peer).expect("reply");
            }
        });
        let mut config = Config::from_servers(&[server]);
        config.request_timeout = std::time::Duration::from_secs(2);
        config.await_timeout = std::time::Duration::from_secs(1);
        let (addresses, ttl) = super::query(
            "psiphon.test",
            server,
            &config,
            None,
            super::QuestionMatch::None,
            None,
        )
        .expect("query");
        responder.join().expect("responder");
        assert!(addresses.contains(&IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))));
        let v6: IpAddr = "2001:db8::7".parse().expect("v6");
        assert!(addresses.contains(&v6));
        assert_eq!(ttl, std::time::Duration::ZERO);
    }

    #[test]
    fn a_zero_ttl_wins_in_either_answer_order() {
        let v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        let v6: IpAddr = "2001:db8::7".parse().expect("v6");
        for reverse in [false, true] {
            let zero = (1u16, Ok((vec![v4], std::time::Duration::ZERO)));
            let sixty = (28u16, Ok((vec![v6], std::time::Duration::from_secs(60))));
            let replies = if reverse {
                vec![sixty, zero]
            } else {
                vec![zero, sixty]
            };
            let mut addresses = Vec::new();
            let mut ttl = None;
            let mut error = std::io::Error::new(std::io::ErrorKind::NotFound, "no DNS answer");
            let started = Instant::now();
            for (record, result) in replies {
                super::merge_reply(&mut addresses, &mut ttl, &mut error, record, result);
            }
            assert!(addresses.contains(&v4));
            assert!(addresses.contains(&v6));
            let expiry = ttl.expect("expiry kept");
            assert!(
                expiry >= started && expiry <= Instant::now(),
                "the zero-TTL expiry is the merge instant, not a fresh duration"
            );
        }
    }

    #[test]
    fn an_alternate_server_answers_a_record() {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("socket");
        let server = socket.local_addr().expect("address");
        let responder = thread::spawn(move || responder(&socket));
        let config = Config::from_servers(&[server]);
        let (addresses, _) = super::query_one(
            "psiphon.test",
            server,
            1,
            &config,
            None,
            super::QuestionMatch::None,
            config.request_timeout,
        )
        .expect("alternate");
        responder.join().expect("responder");
        assert_eq!(addresses, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))]);
    }

    #[test]
    /// The cache answers a repeated name without opening a socket.
    fn the_cache_answers_the_second_query_without_a_socket() {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("socket");
        let server = socket.local_addr().expect("address");
        let responder = thread::spawn(move || responder(&socket));
        let mut config = Config::from_servers(&[server]);
        config.prefer_alternate_probability = 1.0;
        config.request_timeout = std::time::Duration::from_secs(2);
        let first = resolve_with(&config, "psiphon.test", 443).expect("first");
        responder.join().expect("responder");
        let second = resolve_with(&config, "psiphon.test", 443).expect("cached");
        assert_eq!(first, second);
    }

    #[test]
    fn a_zero_ttl_answer_is_not_cached() {
        let config = Config::from_servers(&[]);
        config.cache_put(
            "psiphon.test",
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))],
            Duration::ZERO,
        );
        assert!(config.cache_addrs("psiphon.test", 443).is_none());
    }

    #[test]
    fn a_zero_ttl_answer_drops_an_existing_entry() {
        let config = Config::from_servers(&[]);
        config.cache_put(
            "psiphon.test",
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))],
            Duration::from_secs(60),
        );
        assert!(config.cache_addrs("psiphon.test", 443).is_some());
        config.cache_put(
            "psiphon.test",
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8))],
            Duration::ZERO,
        );
        assert!(config.cache_addrs("psiphon.test", 443).is_none());
    }

    #[test]
    fn the_cache_extension_is_a_floor_not_an_addition() {
        let mut config = Config::from_servers(&[]);
        config.cache_extension = Duration::from_secs(3600);
        assert_eq!(
            config.cache_ttl(Duration::from_secs(60)),
            Some(Duration::from_secs(3600))
        );
        assert_eq!(
            config.cache_ttl(Duration::from_secs(7200)),
            Some(Duration::from_secs(7200))
        );
        assert_eq!(config.cache_ttl(Duration::ZERO), None);
    }

    #[test]
    /// A cached answer builds one socket vector: the lowercase name stays borrowed and the
    /// cached addresses are read in place rather than cloned.
    fn a_cached_answer_takes_one_vector() {
        let config = Config::from_servers(&[]);
        config.cache_put(
            "psiphon.test",
            vec![
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
                "2001:db8::7".parse().expect("v6"),
            ],
            std::time::Duration::from_secs(60),
        );
        let (addresses, counts) = ferrox_core::alloc_count::measure(|| {
            resolve_with(&config, "psiphon.test", 443).expect("cached")
        });
        assert_eq!(addresses.len(), 2);
        assert_eq!(
            counts.allocs, 1,
            "a cached answer allocated more than its socket vector"
        );
    }

    #[test]
    /// A preresolved CIDR answers without a query.
    fn a_preresolved_cidr_answers_without_a_query() {
        let mut config = Config::from_servers(&[]);
        config.preresolved_labels = std::sync::Arc::new(HashMap::from([(
            String::new(),
            Config::cidrs(&["203.0.113.0/24".to_owned()]),
        )]));
        config.preresolved_probability = 1.0;
        let addresses =
            resolve_fronting(&config, None, "psiphon.test", 443, None).expect("preresolved");
        assert_eq!(addresses.len(), 1);
        match addresses[0].ip() {
            IpAddr::V4(address) => assert_eq!(address.octets()[..3], [203, 0, 113]),
            IpAddr::V6(_) => panic!("wrong family"),
        }
    }

    #[test]
    /// Invalid CIDR entries are dropped while valid ones stay.
    fn a_cidr_parses_bad_entries_away() {
        assert_eq!(
            Config::cidrs(&[
                "10.0.0.0/8".to_owned(),
                "nope".to_owned(),
                "10.0.0.0/nope".to_owned(),
                "10.0.0.0/33".to_owned(),
                "2001:db8::/129".to_owned(),
            ]),
            vec![(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8)]
        );
    }

    #[test]
    /// A labelled preresolved CIDR only answers that provider.
    fn a_preresolved_label_only_answers_its_provider() {
        let mut config = Config::from_servers(&[]);
        config.preresolved_labels = std::sync::Arc::new(HashMap::from([(
            "provider-a".to_owned(),
            Config::cidrs(&["203.0.113.0/24".to_owned()]),
        )]));
        config.preresolved_probability = 1.0;
        assert!(
            config
                .preresolve(Some("provider-b"), "psiphon.test", true)
                .is_none()
        );
        assert!(
            config
                .preresolve(Some("provider-a"), "psiphon.test", true)
                .is_some()
        );
    }

    #[test]
    /// A preresolved pick allocates nothing: the host and provider stay borrowed when they are
    /// already lowercase, and the family filter is counted and walked rather than collected.
    fn a_preresolved_pick_takes_no_heap() {
        let mut config = Config::from_servers(&[]);
        config.preresolved_labels = std::sync::Arc::new(HashMap::from([(
            String::new(),
            Config::cidrs(&["203.0.113.0/24".to_owned()]),
        )]));
        assert!(config.preresolve(None, "PSIPHON.TEST.", true).is_some());
        let ((), counts) = ferrox_core::alloc_count::measure(|| {
            for _ in 0..4096 {
                std::hint::black_box(config.preresolve(None, "psiphon.test", true));
            }
        });
        assert_eq!(
            (counts.allocs, counts.bytes, counts.zeroed),
            (0, 0, 0),
            "4096 preresolved picks take no heap"
        );
    }

    #[test]
    /// A full-length prefix keeps the whole address.
    fn a_full_host_prefix_keeps_every_bit() {
        let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
        assert_eq!(super::random_in(v4, 32), v4);
        let v6: IpAddr = "2001:db8::1".parse().expect("address");
        assert_eq!(super::random_in(v6, 128), v6);
        match super::random_in(v6, 32) {
            IpAddr::V6(address) => {
                assert_eq!(&address.octets()[..4], &[0x20, 0x01, 0x0d, 0xb8]);
            }
            IpAddr::V4(_) => panic!("wrong family"),
        }
    }

    #[test]
    /// An empty answer does not reset the smallest TTL.
    fn an_empty_record_does_not_zero_the_ttl() {
        let v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        let mut addresses = Vec::new();
        let mut ttl = None;
        let mut error = std::io::Error::new(std::io::ErrorKind::NotFound, "no DNS answer");
        let started = Instant::now();
        super::merge_reply(
            &mut addresses,
            &mut ttl,
            &mut error,
            1,
            Ok((vec![v4], std::time::Duration::from_secs(60))),
        );
        super::merge_reply(
            &mut addresses,
            &mut ttl,
            &mut error,
            28,
            Ok((Vec::new(), std::time::Duration::ZERO)),
        );
        assert_eq!(addresses, vec![v4]);
        let expiry = ttl.expect("expiry kept");
        assert!(
            expiry > started + std::time::Duration::from_secs(59),
            "the empty reply reset the expiry to {expiry:?}"
        );
    }

    #[test]
    fn the_ttl_counts_from_arrival_not_from_aggregation() {
        let v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        let v6: IpAddr = "2001:db8::7".parse().expect("v6");
        let mut addresses = Vec::new();
        let mut ttl = None;
        let mut error = std::io::Error::new(std::io::ErrorKind::NotFound, "no DNS answer");
        let started = Instant::now();
        super::merge_reply(
            &mut addresses,
            &mut ttl,
            &mut error,
            1,
            Ok((vec![v4], std::time::Duration::from_secs(60))),
        );
        std::thread::sleep(std::time::Duration::from_millis(200));
        super::merge_reply(
            &mut addresses,
            &mut ttl,
            &mut error,
            28,
            Ok((vec![v6], std::time::Duration::from_secs(60))),
        );
        let expiry = ttl.expect("expiry kept");
        assert!(
            expiry <= started + std::time::Duration::from_secs(60) + Duration::from_millis(50),
            "the later family restarted the first family's TTL: {expiry:?}"
        );
    }

    #[test]
    fn system_resolver_workers_are_bounded() {
        let far = Instant::now() + Duration::from_secs(30);
        let mut slots = Vec::new();
        for _ in 0..super::MAX_SYSTEM_RESOLVERS {
            slots.push(super::acquire_resolver_slot(far).expect("slot"));
        }
        let started = Instant::now();
        let error = super::acquire_resolver_slot(Instant::now() + Duration::from_millis(100))
            .err()
            .expect("the pool is full");
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(started.elapsed() >= Duration::from_millis(90));
        drop(slots.pop());
        let _slot = super::acquire_resolver_slot(far).expect("a freed slot is reusable");
    }

    #[test]
    fn an_expired_steering_entry_does_not_keep_its_activation() {
        let mut config = Config::from_servers(&[]);
        config.steering_probability = 0.0;
        config.remember_steering("provider", "192.0.2.10".parse().expect("address"));
        {
            let mut cache = config.steering.lock().expect("steering");
            let entry = cache.get_mut("provider").expect("entry");
            entry.active = true;
            entry.expires = Some(
                Instant::now()
                    .checked_sub(Duration::from_secs(1))
                    .expect("past"),
            );
        }
        config.remember_steering("provider", "192.0.2.11".parse().expect("address"));
        assert!(
            config.steering_get("provider").is_none(),
            "the replacement drew the probability instead of inheriting activation"
        );
        config.steering_probability = 1.0;
        assert_eq!(
            config.steering_get("provider"),
            Some("192.0.2.11".parse().expect("address"))
        );
    }

    #[test]
    fn a_reply_is_matched_against_the_transmitted_id() {
        let mut reply = Vec::new();
        reply.extend_from_slice(&[0xaa, 0xbb]);
        reply.extend_from_slice(&[0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert!(
            super::parse_reply([0xaa, 0xbb], &reply, 1, None, super::QuestionMatch::None,).is_ok()
        );
        assert!(
            super::parse_reply([0x12, 0x34], &reply, 1, None, super::QuestionMatch::None).is_err()
        );
    }

    #[test]
    /// A reply whose question echo changed case is refused only for an exact-case policy.
    fn a_changed_question_echo_is_refused_when_exact_case_was_sent() {
        let id = [0x12, 0x34];
        let sent = b"\x07PSIPHON\x04TEST\x00";
        let echo = b"\x07psiphon\x04test\x00";
        let mut reply = Vec::new();
        reply.extend_from_slice(&id);
        reply.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0]);
        reply.extend_from_slice(echo);
        reply.extend_from_slice(&[0, 1, 0, 1]);
        assert!(
            super::parse_reply(
                id,
                &reply,
                1,
                Some(&sent[..]),
                super::QuestionMatch::CaseInsensitive
            )
            .is_ok()
        );
        assert!(
            super::parse_reply(id, &reply, 1, Some(&sent[..]), super::QuestionMatch::Exact)
                .is_err()
        );
    }

    #[test]
    /// A reply that echoes a different question type is refused rather than cached for this one.
    fn a_changed_question_type_is_refused() {
        let id = [0x12, 0x34];
        let name = b"\x07psiphon\x04test\x00";
        let mut reply = Vec::new();
        reply.extend_from_slice(&id);
        reply.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0]);
        reply.extend_from_slice(name);
        reply.extend_from_slice(&[0, 28, 0, 1]);
        assert!(
            super::parse_reply(id, &reply, 1, Some(name), super::QuestionMatch::Exact).is_err()
        );
    }

    #[test]
    /// A matching reply needs a question when matching is required.
    fn a_matching_reply_needs_a_question() {
        let id = [0x12, 0x34];
        let mut reply = Vec::new();
        reply.extend_from_slice(&id);
        reply.extend_from_slice(&[0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert!(super::parse_reply(id, &reply, 1, None, super::QuestionMatch::Exact).is_err());
        assert!(
            super::parse_reply(id, &reply, 1, None, super::QuestionMatch::CaseInsensitive).is_err()
        );
        assert!(super::parse_reply(id, &reply, 1, None, super::QuestionMatch::None).is_ok());
    }

    #[test]
    /// An answer only counts when its owner is the queried name or a CNAME target reached from it.
    fn an_unowned_answer_is_ignored() {
        let name = b"\x07psiphon\x04test\x00";
        let evil = b"\x04evil\x04test\x00";
        let mut reply = Vec::new();
        reply.extend_from_slice(&[0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        reply.extend_from_slice(name);
        reply.extend_from_slice(&[0, 1, 0, 1]);
        reply.extend_from_slice(evil);
        reply.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 99]);
        let (addresses, _) = super::parse_reply(
            [0x12, 0x34],
            &reply,
            1,
            Some(name),
            super::QuestionMatch::Exact,
        )
        .expect("parses");
        assert!(addresses.is_empty(), "a foreign owner answered the query");
    }

    #[test]
    /// The unmatching first attempt still anchors the owner check on the name that was sent.
    fn an_unowned_answer_is_ignored_without_question_matching() {
        let name = b"\x07psiphon\x04test\x00";
        let evil = b"\x04evil\x04test\x00";
        let mut reply = Vec::new();
        reply.extend_from_slice(&[0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        reply.extend_from_slice(name);
        reply.extend_from_slice(&[0, 1, 0, 1]);
        reply.extend_from_slice(evil);
        reply.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 99]);
        let (addresses, _) = super::parse_reply(
            [0x12, 0x34],
            &reply,
            1,
            Some(name),
            super::QuestionMatch::None,
        )
        .expect("parses");
        assert!(
            addresses.is_empty(),
            "a foreign owner answered the transformed query"
        );
    }

    #[test]
    /// A CNAME the question owns extends the set of owners whose addresses count.
    fn a_cname_chain_carries_its_answer() {
        let name = b"\x07psiphon\x04test\x00";
        let cdn = b"\x03cdn\x04test\x00";
        let mut reply = Vec::new();
        reply.extend_from_slice(&[0x12, 0x34, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0]);
        reply.extend_from_slice(name);
        reply.extend_from_slice(&[0, 1, 0, 1]);
        reply.extend_from_slice(name);
        reply.extend_from_slice(&[0, 5, 0, 1, 0, 0, 0, 60]);
        reply.extend_from_slice(&(cdn.len() as u16).to_be_bytes());
        reply.extend_from_slice(cdn);
        reply.extend_from_slice(cdn);
        reply.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
        let (addresses, _) = super::parse_reply(
            [0x12, 0x34],
            &reply,
            1,
            Some(name),
            super::QuestionMatch::Exact,
        )
        .expect("parses");
        assert_eq!(
            addresses,
            vec!["192.0.2.7".parse::<IpAddr>().expect("address")]
        );
    }

    #[test]
    /// A CNAME that arrives after the address it names still extends the owner set.
    fn a_cname_chain_carries_an_answer_that_arrives_first() {
        let name = b"\x07psiphon\x04test\x00";
        let cdn = b"\x03cdn\x04test\x00";
        let mut reply = Vec::new();
        reply.extend_from_slice(&[0x12, 0x34, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0]);
        reply.extend_from_slice(name);
        reply.extend_from_slice(&[0, 1, 0, 1]);
        reply.extend_from_slice(cdn);
        reply.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 8]);
        reply.extend_from_slice(name);
        reply.extend_from_slice(&[0, 5, 0, 1, 0, 0, 0, 60]);
        reply.extend_from_slice(&(cdn.len() as u16).to_be_bytes());
        reply.extend_from_slice(cdn);
        let (addresses, _) = super::parse_reply(
            [0x12, 0x34],
            &reply,
            1,
            Some(name),
            super::QuestionMatch::Exact,
        )
        .expect("parses");
        assert_eq!(
            addresses,
            vec!["192.0.2.8".parse::<IpAddr>().expect("address")]
        );
    }

    #[test]
    /// A cached steering IP answers the fronting dial without a resolver query.
    fn a_steering_ip_answers_a_fronting_dial() {
        let config = Config::from_servers(&[]);
        config.remember_steering("provider", "192.0.2.10".parse().expect("address"));
        let addresses =
            super::resolve_fronting(&config, Some("provider"), "front.example", 443, None)
                .expect("resolve");
        assert_eq!(addresses, vec!["192.0.2.10:443".parse().expect("address")]);
    }

    #[test]
    /// A hijacked private answer for a public front is dropped, keeping only the real edge.
    fn a_hijacked_fronting_answer_is_dropped() {
        assert!(
            super::fronting_global_only(vec!["10.10.34.36:443".parse().expect("address")])
                .is_none()
        );
        assert_eq!(
            super::fronting_global_only(vec![
                "10.10.34.36:443".parse().expect("address"),
                "192.0.2.9:443".parse().expect("address"),
            ]),
            Some(vec!["192.0.2.9:443".parse().expect("address")])
        );
    }

    #[test]
    /// The filter only touches a public front's private answer; an IP dial and a global answer pass.
    fn a_private_answer_only_matters_for_a_public_front() {
        let config = Config::from_servers(&[]);
        let private = vec!["10.10.34.36:443".parse().expect("address")];
        assert_eq!(
            super::fronting_drop_hijacked(&config, "10.10.34.36", 443, private.clone(), None)
                .expect("ip dial"),
            private
        );
        let global = vec!["192.0.2.9:443".parse().expect("address")];
        assert_eq!(
            super::fronting_drop_hijacked(&config, "front.example", 443, global.clone(), None)
                .expect("global answer"),
            global
        );
    }

    #[test]
    /// A mixed answer keeps the real CDN and never the hijacked address beside it.
    fn a_mixed_fronting_answer_keeps_only_the_global() {
        let config = Config::from_servers(&[]);
        let resolved = vec![
            "10.10.34.36:443".parse().expect("hijack"),
            "192.0.2.9:443".parse().expect("edge"),
        ];
        assert_eq!(
            super::fronting_drop_hijacked(&config, "front.example", 443, resolved, None)
                .expect("mixed"),
            vec!["192.0.2.9:443".parse().expect("edge")]
        );
    }

    #[test]
    /// An AAAA-only answer with no evasive server to ask still answers the AAAA, so a
    /// genuinely IPv6 front is never dropped when there is nothing better to resolve.
    fn an_aaaa_only_front_without_alternates_falls_back_to_the_aaaa() {
        let config = Config::from_servers(&[]);
        let edge: std::net::SocketAddr = "[2001:4188:2:600::808:808]:443".parse().expect("edge");
        assert_eq!(
            super::fronting_drop_hijacked(&config, "front.example", 443, vec![edge], None)
                .expect("fallback"),
            vec![edge]
        );
    }

    #[test]
    /// A zero probability keeps a cached steering IP unused until a draw starts it.
    fn a_zero_probability_does_not_use_a_cached_steering_ip() {
        let mut config = Config::from_servers(&[]);
        config.steering_probability = 0.0;
        config.remember_steering("provider", "192.0.2.10".parse().expect("address"));
        assert!(config.steering_get("provider").is_none());
        config.steering_probability = 1.0;
        assert_eq!(
            config.steering_get("provider"),
            Some("192.0.2.10".parse().expect("address"))
        );
        config.steering_probability = 0.0;
        assert_eq!(
            config.steering_get("provider"),
            Some("192.0.2.10".parse().expect("address"))
        );
    }

    #[test]
    #[allow(clippy::duration_suboptimal_units)]
    /// A TTL `Instant` cannot represent is clamped, so the entry still expires instead of living forever.
    fn an_unrepresentable_steering_ttl_still_expires() {
        let mut config = Config::from_servers(&[]);
        config.steering_ttl = std::time::Duration::from_secs(u64::MAX);
        config.remember_steering("provider", "192.0.2.10".parse().expect("address"));
        {
            let cache = config.steering.lock().expect("steering");
            let entry = cache.get("provider").expect("entry");
            let expires = entry.expires.expect("a clamped expiry, not permanent");
            assert!(
                expires <= Instant::now() + std::time::Duration::from_secs(31 * 24 * 60 * 60),
                "the expiry is capped"
            );
        }
        assert_eq!(
            config.steering_get("provider"),
            Some("192.0.2.10".parse().expect("address"))
        );
    }

    #[test]
    /// Escaped replacement text generates the subgroup reference the reference expects.
    fn a_replacement_pattern_keeps_its_subgroup_reference() {
        let node = super::Node::parse(r"\$\{1\}0140".as_bytes()).expect("pattern");
        let mut out = Vec::new();
        let mut work = 0;
        super::generate(&node, &mut out, &mut work).expect("generate");
        assert_eq!(out, b"${1}0140");
    }

    #[test]
    /// A transform rewrites the hex packet and expands its subgroup references.
    fn a_transform_rewrites_the_hex_packet() {
        let find = regex::bytes::Regex::new("(12)(34)").expect("regex");
        let replacement = super::Node::parse(r"\$\{2\}\$\{1\}".as_bytes()).expect("pattern");
        let transform = super::Transform { find, replacement };
        let packet =
            super::apply_hex_transform(&[transform], &[0x12, 0x34, 0xab, 0xcd]).expect("transform");
        assert_eq!(packet, [0x34, 0x12, 0xab, 0xcd]);
    }

    #[test]
    fn a_transform_that_does_not_match_keeps_the_buffer() {
        let find = regex::bytes::Regex::new("zz").expect("regex");
        let replacement = super::Node::parse(b"y").expect("pattern");
        let transform = super::Transform { find, replacement };
        let mut packet = Vec::with_capacity(64);
        packet.extend_from_slice(&[1, 2, 3]);
        let pointer = packet.as_ptr();
        let capacity = packet.capacity();
        let out = super::run_transforms(&[transform], std::borrow::Cow::Owned(packet))
            .expect("transform");
        let std::borrow::Cow::Owned(out) = out else {
            panic!("a held buffer stays owned");
        };
        assert_eq!(out, [1, 2, 3]);
        assert_eq!(out.as_ptr(), pointer);
        assert_eq!(out.capacity(), capacity);
    }

    #[test]
    fn a_borrowed_transform_that_does_not_match_stays_borrowed() {
        let find = regex::bytes::Regex::new("zz").expect("regex");
        let replacement = super::Node::parse(b"y").expect("pattern");
        let transform = super::Transform { find, replacement };
        let packet = [1u8, 2, 3];
        let out = super::apply_bytes_transform(&[transform], &packet[..]).expect("transform");
        assert!(matches!(&out, std::borrow::Cow::Borrowed(_)));
        assert_eq!(out.as_ptr(), packet.as_ptr());
    }

    #[test]
    fn a_question_range_is_the_name_the_packet_carries() {
        let (packet, range) =
            super::query_packet([0x12, 0x34], "example.com", 1, false, false).expect("query");
        let range = range.expect("name");
        assert_eq!(&packet[range], b"\x07example\x03com\x00");
    }

    #[test]
    fn a_group_nested_past_the_parser_cap_is_refused() {
        let pattern = format!("{}a{}", "(".repeat(65), ")".repeat(65));
        let error = super::Node::parse(pattern.as_bytes()).expect_err("depth cap");
        assert!(error.contains("deep"), "{error}");
    }

    #[test]
    /// A nested repeat that emits nothing is refused by the work budget.
    fn a_nested_empty_repeat_is_refused() {
        let pattern = super::Node::parse(b"(((^){4096}){4096}){4096}").expect("pattern");
        let mut out = Vec::new();
        let mut work = 0;
        assert!(super::generate(&pattern, &mut out, &mut work).is_err());
    }

    #[test]
    /// An undefined scope falls back to the empty scope, while an empty one selects nothing.
    fn a_transform_scope_selects_or_refuses() {
        let transforms = super::Transforms::new(
            vec![("any".to_owned(), vec![("^12".to_owned(), "ef".to_owned())])],
            vec![
                (String::new(), vec!["any".to_owned()]),
                ("192.0.2.1".to_owned(), Vec::new()),
            ],
        );
        assert!(transforms.select("").is_some());
        assert!(transforms.select("192.0.2.2").is_some());
        assert!(transforms.select("192.0.2.1").is_none());
    }

    #[test]
    /// A verified dial extends a live cached answer but never a literal address.
    fn a_verified_dial_extends_the_cache() {
        let mut config = Config::from_servers(&[]);
        config.cache_extension_verified = std::time::Duration::from_secs(60);
        config.cache_put(
            "psiphon.test",
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))],
            std::time::Duration::from_secs(1),
        );
        let before = config
            .cache
            .lock()
            .expect("cache")
            .get("psiphon.test")
            .expect("entry")
            .expires;
        config.verify_cache_extension("psiphon.test", IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)));
        let unverified = config
            .cache
            .lock()
            .expect("cache")
            .get("psiphon.test")
            .expect("entry")
            .expires;
        assert_eq!(unverified, before, "an unverified address does not extend");
        config.verify_cache_extension("psiphon.test", IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)));
        let after = config
            .cache
            .lock()
            .expect("cache")
            .get("psiphon.test")
            .expect("entry")
            .expires;
        assert!(after > before);
        config.verify_cache_extension("203.0.113.7", IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)));
    }
}

#[cfg(test)]
mod cname_cost {
    use super::*;

    fn wire_name(label: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for part in label.split('.') {
            out.push(part.len() as u8);
            out.extend_from_slice(part.as_bytes());
        }
        out.push(0);
        out
    }

    fn chain(count: usize) -> (Vec<u8>, Vec<Answer>, Vec<usize>, Vec<u8>) {
        let mut reply = Vec::new();
        let mut parsed = Vec::new();
        let mut cnames = Vec::new();
        let owners: Vec<Vec<u8>> = (0..=count)
            .map(|index| format!("c{index}.test.").into_bytes())
            .collect();
        let wire: Vec<Vec<u8>> = (0..=count)
            .map(|index| wire_name(&format!("c{index}.test")))
            .collect();
        for index in 0..count {
            let target = &wire[index + 1];
            let data_start = reply.len();
            reply.extend_from_slice(target);
            parsed.push(Answer {
                owner: owners[index].clone(),
                kind: 5,
                class: 1,
                seconds: 60,
                data_start,
                length: target.len(),
            });
            cnames.push(index);
        }
        (reply, parsed, cnames, owners[0].clone())
    }

    fn reachable_linear(
        reply: &[u8],
        queried: &[u8],
        parsed: &[Answer],
        cnames: &[usize],
    ) -> Vec<Vec<u8>> {
        let mut reachable = vec![queried.to_vec()];
        let mut cursor = 0;
        while cursor < reachable.len() {
            let current = reachable[cursor].clone();
            for index in cnames {
                let answer = &parsed[*index];
                if answer.owner == current {
                    let target = decode_name(reply, answer.data_start).expect("a target").0;
                    if !reachable.contains(&target) {
                        reachable.push(target);
                    }
                }
            }
            cursor += 1;
        }
        reachable
    }

    #[inline(never)]
    fn cname_word(
        reply: &[u8],
        queried: &[u8],
        parsed: &[Answer],
        cnames: &[usize],
        rounds: usize,
    ) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let queried = std::hint::black_box(queried).to_vec();
            let (reachable, _) = super::reachable_owners(
                std::hint::black_box(reply),
                Some(queried.as_slice()),
                std::hint::black_box(parsed),
                std::hint::black_box(cnames),
            )
            .expect("a chain");
            total = total.wrapping_add(reachable.len());
        }
        total
    }

    #[inline(never)]
    fn cname_byte(
        reply: &[u8],
        queried: &[u8],
        parsed: &[Answer],
        cnames: &[usize],
        rounds: usize,
    ) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let reachable = reachable_linear(
                std::hint::black_box(reply),
                std::hint::black_box(queried),
                std::hint::black_box(parsed),
                std::hint::black_box(cnames),
            );
            total = total.wrapping_add(reachable.len());
        }
        total
    }

    #[test]
    fn the_cname_chain_costs_the_edges() {
        let (reply, parsed, cnames, queried) = chain(1024);
        assert_eq!(
            cname_word(&reply, &queried, &parsed, &cnames, 2),
            cname_byte(&reply, &queried, &parsed, &cnames, 2)
        );
        let (reachable, _) =
            super::reachable_owners(&reply, Some(queried.as_slice()), &parsed, &cnames)
                .expect("a chain");
        assert_eq!(
            reachable,
            reachable_linear(&reply, &queried, &parsed, &cnames)
        );
    }

    #[test]
    fn the_short_chain_keeps_the_linear_walk() {
        let dotted: Vec<Vec<u8>> = (0..12)
            .map(|index| format!("n{index}.test.").into_bytes())
            .collect();
        let wire: Vec<Vec<u8>> = (0..12)
            .map(|index| wire_name(&format!("n{index}.test")))
            .collect();
        let edges = [
            (0, 1),
            (0, 2),
            (1, 3),
            (2, 3),
            (3, 4),
            (4, 5),
            (5, 6),
            (6, 7),
            (7, 8),
            (8, 9),
            (9, 10),
            (10, 11),
            (11, 0),
            (1, 2),
            (2, 1),
            (3, 2),
            (4, 3),
            (5, 4),
            (6, 5),
            (7, 6),
        ];
        let mut reply = Vec::new();
        let mut parsed = Vec::new();
        let mut cnames = Vec::new();
        for &(owner, target) in &edges {
            let data_start = reply.len();
            reply.extend_from_slice(&wire[target]);
            parsed.push(Answer {
                owner: dotted[owner].clone(),
                kind: 5,
                class: 1,
                seconds: 60,
                data_start,
                length: wire[target].len(),
            });
            cnames.push(parsed.len() - 1);
        }
        let queried = dotted[0].clone();
        let (reachable, owners) =
            super::reachable_owners(&reply, Some(queried.as_slice()), &parsed, &cnames)
                .expect("a chain");
        assert!(owners.is_none());
        assert_eq!(
            reachable,
            reachable_linear(&reply, &queried, &parsed, &cnames)
        );
    }

    #[test]
    fn the_hash_walk_matches_the_linear_walk() {
        let (reply, parsed, cnames, queried) = chain(300);
        let (reachable, owners) =
            super::reachable_owners(&reply, Some(queried.as_slice()), &parsed, &cnames)
                .expect("a chain");
        assert!(owners.is_some());
        assert_eq!(
            reachable,
            reachable_linear(&reply, &queried, &parsed, &cnames)
        );
    }
}

#[cfg(test)]
mod casing_cost {
    struct ByteBits {
        bytes: [u8; 32],
        at: usize,
    }

    impl ByteBits {
        fn new(bytes: [u8; 32]) -> Self {
            Self { bytes, at: 0 }
        }

        fn next(&mut self) -> bool {
            let byte = self.bytes.get(self.at).copied().unwrap_or(0);
            self.at += 1;
            byte & 1 == 0
        }
    }

    #[inline(never)]
    fn case_fast(label: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut bits = super::CasingBits::new([0xa5; 32]);
            let mut out = Vec::with_capacity(label.len());
            for byte in std::hint::black_box(label).bytes() {
                let upper = bits.next();
                out.push(if upper {
                    byte.to_ascii_uppercase()
                } else {
                    byte.to_ascii_lowercase()
                });
            }
            total = total.wrapping_add(out.len());
        }
        total
    }

    #[inline(never)]
    fn case_old(label: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut bits = ByteBits::new([0xa5; 32]);
            let mut out = Vec::with_capacity(label.len());
            for byte in std::hint::black_box(label).bytes() {
                let upper = bits.next();
                out.push(if upper {
                    byte.to_ascii_uppercase()
                } else {
                    byte.to_ascii_lowercase()
                });
            }
            total = total.wrapping_add(out.len());
        }
        total
    }

    #[test]
    fn the_qname_casing_costs_one_bit_a_byte() {
        let label = "a-long-qname-label-for-casing.example.com";
        assert_eq!(case_fast(label, 4), case_old(label, 4));
        let mut bits = super::CasingBits::new([0xa5; 32]);
        for _ in 0..label.len() {
            bits.next();
        }
        assert_eq!(bits.at + usize::from(bits.bit > 0), label.len().div_ceil(8));
    }
}

#[cfg(test)]
mod random_in_cost {
    use super::IpAddr;
    use std::net::Ipv6Addr;

    #[inline(never)]
    fn fast(address: IpAddr, prefix: u8, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            std::hint::black_box(super::random_in(
                std::hint::black_box(address),
                std::hint::black_box(prefix),
            ));
            total = total.wrapping_add(1);
        }
        total
    }

    #[inline(never)]
    fn old(address: IpAddr, prefix: u8, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            std::hint::black_box(old_random_in(
                std::hint::black_box(address),
                std::hint::black_box(prefix),
            ));
            total = total.wrapping_add(1);
        }
        total
    }

    fn old_random_in(address: IpAddr, prefix: u8) -> IpAddr {
        let IpAddr::V6(address) = address else {
            return address;
        };
        let mut octets = address.octets();
        let mut keep = usize::from(prefix.min(128));
        for octet in &mut octets {
            if keep >= 8 {
                keep -= 8;
            } else if keep > 0 {
                let host_mask = 0xffu8 >> keep;
                *octet &= !host_mask;
                *octet |= crate::psiphon_ssh::random::<1>()[0] & host_mask;
                keep = 0;
            } else {
                *octet = crate::psiphon_ssh::random::<1>()[0];
            }
        }
        IpAddr::V6(Ipv6Addr::from(octets))
    }

    #[test]
    fn the_v6_host_draws_entropy_once() {
        let base: Ipv6Addr = "2001:db8::1".parse().expect("address");
        assert_eq!(fast(IpAddr::V6(base), 32, 4), old(IpAddr::V6(base), 32, 4));
        let IpAddr::V6(drawn) = super::random_in(IpAddr::V6(base), 32) else {
            panic!("the family is kept");
        };
        assert_eq!(&drawn.octets()[..4], &base.octets()[..4]);
    }
}

#[cfg(test)]
mod literal_cost {
    use super::*;

    fn old_generate(node: &Node, out: &mut Vec<u8>, work: &mut usize) -> Result<(), String> {
        *work = work.saturating_add(1);
        if *work > EXPANSION_MAX {
            return Err("replacement too complex".to_owned());
        }
        match node {
            Node::Literal(bytes) => {
                for byte in bytes {
                    push(out, *byte)?;
                }
            }
            Node::Class(ranges) => {
                let total: usize = ranges
                    .iter()
                    .map(|(start, end)| usize::from(*end - *start) + 1)
                    .sum();
                let mut pick =
                    usize::try_from(random_below(u64::try_from(total).unwrap_or(u64::MAX)))
                        .unwrap_or(0);
                for (start, end) in ranges {
                    let span = usize::from(*end - *start) + 1;
                    if pick < span {
                        push(out, *start + u8::try_from(pick).unwrap_or(0))?;
                        break;
                    }
                    pick -= span;
                }
            }
            Node::Any => push(out, crate::psiphon_ssh::random::<1>()[0])?,
            Node::Concat(nodes) => {
                for child in nodes {
                    old_generate(child, out, work)?;
                }
            }
            Node::Alternate(branches) => {
                let index = usize::try_from(random_below(
                    u64::try_from(branches.len()).unwrap_or(u64::MAX),
                ))
                .unwrap_or(0);
                old_generate(
                    &branches[index.min(branches.len().saturating_sub(1))],
                    out,
                    work,
                )?;
            }
            Node::Repeat(child, min, max) => {
                let span = u64::try_from(max.saturating_sub(*min)).unwrap_or(0) + 1;
                let count = min.saturating_add(usize::try_from(random_below(span)).unwrap_or(0));
                for _ in 0..count {
                    old_generate(child, out, work)?;
                }
            }
        }
        Ok(())
    }

    fn old_expand_into(
        out: &mut Vec<u8>,
        replacement: &[u8],
        captures: &regex::bytes::Captures<'_>,
    ) -> io::Result<()> {
        let mut at = 0;
        while at < replacement.len() {
            let byte = replacement[at];
            if byte != b'$' {
                append_bounded(out, &replacement[at..=at])?;
                at += 1;
                continue;
            }
            at += 1;
            if replacement.get(at) == Some(&b'$') {
                append_bounded(out, b"$")?;
                at += 1;
                continue;
            }
            let (name, next) = if replacement.get(at) == Some(&b'{') {
                let start = at + 1;
                let Some(end) = replacement[start..]
                    .iter()
                    .position(|byte| *byte == b'}')
                    .map(|index| start + index)
                else {
                    append_bounded(out, b"$")?;
                    continue;
                };
                (&replacement[start..end], end + 1)
            } else {
                let start = at;
                while replacement
                    .get(at)
                    .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
                {
                    at += 1;
                }
                if start == at {
                    append_bounded(out, b"$")?;
                    continue;
                }
                (&replacement[start..at], at)
            };
            let name = std::str::from_utf8(name).unwrap_or("");
            let found = name
                .parse::<usize>()
                .ok()
                .and_then(|index| captures.get(index))
                .or_else(|| captures.name(name));
            if let Some(found) = found {
                append_bounded(out, found.as_bytes())?;
            }
            at = next;
        }
        Ok(())
    }

    #[inline(never)]
    fn generate_fast(node: &Node, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut out = Vec::new();
            let mut work = 0usize;
            super::generate(std::hint::black_box(node), &mut out, &mut work).unwrap();
            total = total.wrapping_add(out.len());
        }
        total
    }

    #[inline(never)]
    fn generate_old(node: &Node, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut out = Vec::new();
            let mut work = 0usize;
            old_generate(std::hint::black_box(node), &mut out, &mut work).unwrap();
            total = total.wrapping_add(out.len());
        }
        total
    }

    #[inline(never)]
    fn expand_fast(
        replacement: &[u8],
        captures: &regex::bytes::Captures<'_>,
        rounds: usize,
    ) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut out = Vec::new();
            super::expand_into(
                &mut out,
                std::hint::black_box(replacement),
                std::hint::black_box(captures),
            )
            .unwrap();
            total = total.wrapping_add(out.len());
        }
        total
    }

    #[inline(never)]
    fn expand_old(
        replacement: &[u8],
        captures: &regex::bytes::Captures<'_>,
        rounds: usize,
    ) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut out = Vec::new();
            old_expand_into(
                &mut out,
                std::hint::black_box(replacement),
                std::hint::black_box(captures),
            )
            .unwrap();
            total = total.wrapping_add(out.len());
        }
        total
    }

    #[test]
    fn the_literal_run_matches_the_byte_loop() {
        let node = Node::Literal(b"a-literal-replacement-run-of-bytes".to_vec());
        let mut fast = Vec::new();
        let mut old = Vec::new();
        super::generate(&node, &mut fast, &mut 0).unwrap();
        old_generate(&node, &mut old, &mut 0).unwrap();
        assert_eq!(fast, old);
        assert_eq!(generate_fast(&node, 4), generate_old(&node, 4));
    }

    #[test]
    fn the_literal_run_matches_the_byte_loop_on_a_prefix() {
        let node = Node::Concat(vec![
            Node::Literal(b"prefix-".to_vec()),
            Node::Literal(b"suffix".to_vec()),
        ]);
        let mut fast = Vec::new();
        let mut old = Vec::new();
        super::generate(&node, &mut fast, &mut 0).unwrap();
        old_generate(&node, &mut old, &mut 0).unwrap();
        assert_eq!(fast, old);
    }

    #[test]
    fn the_text_run_matches_the_byte_append() {
        let regex = regex::bytes::Regex::new("(abc)").unwrap();
        let value = b"abc";
        let captures = regex.captures(value).unwrap();
        let replacement = b"node-$1.example/with/a/long/literal/run";
        let mut fast = Vec::new();
        let mut old = Vec::new();
        super::expand_into(&mut fast, replacement, &captures).unwrap();
        old_expand_into(&mut old, replacement, &captures).unwrap();
        assert_eq!(fast, old);
        assert_eq!(
            expand_fast(replacement, &captures, 4),
            expand_old(replacement, &captures, 4)
        );
    }
}

#[cfg(test)]
mod math_order12_decode_cost {
    use super::*;

    fn old_decode_name(msg: &[u8], at: usize) -> io::Result<(Vec<u8>, usize)> {
        let mut out = Vec::new();
        let mut at = at;
        let mut next = None;
        let mut hops = 0;
        loop {
            let length = usize::from(
                *msg.get(at)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "short DNS name"))?,
            );
            if length & 0xc0 == 0xc0 {
                let low = *msg
                    .get(at + 1)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "short DNS name"))?;
                let pointer = ((length & 0x3f) << 8) | usize::from(low);
                if next.is_none() {
                    next = Some(at + 2);
                }
                hops += 1;
                if hops > 10 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "DNS name loops"));
                }
                at = pointer;
                continue;
            }
            if length & 0xc0 != 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bad DNS name"));
            }
            if length == 0 {
                if next.is_none() {
                    next = Some(at + 1);
                }
                break;
            }
            let end = at
                .checked_add(1 + length)
                .filter(|end| *end <= msg.len())
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "short DNS label"))?;
            if !out.is_empty() {
                out.push(b'.');
            }
            out.extend(msg[at + 1..end].iter().map(u8::to_ascii_lowercase));
            at = end;
        }
        out.push(b'.');
        Ok((out, next.unwrap_or(at)))
    }

    fn wire_name(labels: usize) -> Vec<u8> {
        let mut msg = Vec::new();
        for at in 0..labels {
            msg.push(9);
            msg.extend_from_slice(format!("Label{at:04}").as_bytes());
        }
        msg.push(0);
        msg
    }

    #[inline(never)]
    fn decode_fast(msg: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                decode_name(std::hint::black_box(msg), 0)
                    .expect("decodes")
                    .0
                    .len(),
            );
        }
        total
    }

    #[inline(never)]
    fn decode_old(msg: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                old_decode_name(std::hint::black_box(msg), 0)
                    .expect("decodes")
                    .0
                    .len(),
            );
        }
        total
    }

    #[test]
    fn the_name_decodes_the_same_bytes_in_fewer_allocation_steps() {
        let msg = wire_name(16);
        assert_eq!(decode_fast(&msg, 4), decode_old(&msg, 4));
        let (fast, fast_counts) =
            ferrox_core::alloc_count::measure(|| decode_name(&msg, 0).unwrap());
        let (old, old_counts) =
            ferrox_core::alloc_count::measure(|| old_decode_name(&msg, 0).unwrap());
        assert_eq!(fast, old);
        assert_eq!(fast_counts.allocs, 1, "one exact buffer: {fast_counts:?}");
        assert!(old_counts.allocs > 1, "the old path regrew: {old_counts:?}");
        for labels in 0..=24 {
            let msg = wire_name(labels);
            let mut at = 0;
            assert_eq!(
                decode_name(&msg, 0).unwrap(),
                old_decode_name(&msg, 0).unwrap()
            );
            assert_eq!(
                decode_name(&msg, 0).unwrap().1,
                old_decode_name(&msg, 0).unwrap().1
            );
            let _ = &mut at;
        }
    }
}
