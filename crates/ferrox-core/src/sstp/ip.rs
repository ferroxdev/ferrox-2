use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const DHCP4_SERVER_PORT: u16 = 67;
const DHCP4_CLIENT_PORT: u16 = 68;
const DHCP6_CLIENT_PORT: u16 = 546;
const DHCP6_SERVER_PORT: u16 = 547;
const DHCP4_BROADCAST: Ipv4Addr = Ipv4Addr::BROADCAST;
const ALL_ROUTERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);
const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
const ALL_DHCP_SERVERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);

const SOLICITATION_INTERVAL: Duration = Duration::from_secs(4);
const ADVERTISEMENT_INTERVAL: Duration = Duration::from_secs(600);
const ROUTER_LIFETIME: u16 = 1800;
const VALID_LIFETIME: u32 = 2_592_000;
const PREFERRED_LIFETIME: u32 = 604_800;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveryConfig {
    pub mtu: u32,
    pub addresses: Vec<(IpAddr, u8)>,
    pub dns: Vec<IpAddr>,
    pub routes: Vec<(IpAddr, u8)>,
    pub search_domains: Vec<String>,
    pub ipv4_pending: bool,
    pub ipv6_pending: bool,
    pub dns_pending: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Lease {
    pub local4: Option<Ipv4Addr>,
    pub peer4: Option<Ipv4Addr>,
    pub local6: Option<Ipv6Addr>,
    pub peer6: Option<Ipv6Addr>,
    username: String,
    aliases: Arc<Mutex<Vec<Ipv6Addr>>>,
}

#[derive(Clone, Copy, Debug)]
struct Range {
    from: u128,
    to: u128,
    next: u128,
}

impl Range {
    fn new(from: u128, to: u128) -> Self {
        Self {
            from,
            to,
            next: from,
        }
    }

    fn contains(&self, value: u128) -> bool {
        (self.from..=self.to).contains(&value)
    }

    fn advance(&mut self) {
        self.next = if self.next == self.to {
            self.from
        } else {
            self.next + 1
        };
    }
}

fn bounds4(address: Ipv4Addr, bits: u8, usable: bool) -> (u128, u128) {
    let bits = bits.min(32);
    let mask = if bits == 0 {
        0
    } else if bits == 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - bits)
    };
    let network = u32::from(address) & mask;
    let broadcast = network | !mask;
    let mut from = u128::from(network);
    let mut to = u128::from(broadcast);
    if usable && bits <= 30 {
        from += 1;
        to -= 1;
    }
    (from, to)
}

fn bounds6(address: Ipv6Addr, bits: u8, usable: bool) -> (u128, u128) {
    let bits = bits.min(128);
    let mask = if bits == 0 {
        0
    } else if bits == 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - bits)
    };
    let network = u128::from(address) & mask;
    let mut from = network;
    if usable && bits <= 126 {
        from += 1;
    }
    (from, network | !mask)
}

fn prefix_contains4(address: Ipv4Addr, bits: u8, peer: Ipv4Addr) -> bool {
    let (from, to) = bounds4(address, bits, false);
    (from..=to).contains(&u128::from(u32::from(peer)))
}

fn prefix_contains6(address: Ipv6Addr, bits: u8, peer: Ipv6Addr) -> bool {
    let (from, to) = bounds6(address, bits, false);
    (from..=to).contains(&u128::from(peer))
}

fn intersect_ranges(ranges: &[Range], from: u128, to: u128) -> Vec<Range> {
    ranges
        .iter()
        .filter_map(|range| {
            let low = range.from.max(from);
            let high = range.to.min(to);
            (low <= high).then_some(Range::new(low, high))
        })
        .collect()
}

fn prefix_range4(address: Ipv4Addr, bits: u8) -> Result<(u128, u128), String> {
    if bits > 32 {
        return Err(format!("invalid server address or pool: {address}/{bits}"));
    }
    let (from, to) = bounds4(address, bits, true);
    let value = u128::from(u32::from(address));
    if from == to || value < from || value > to {
        return Err(format!("invalid server address or pool: {address}/{bits}"));
    }
    Ok((from, to))
}

fn prefix_range6(address: Ipv6Addr, bits: u8) -> Result<(u128, u128), String> {
    if bits > 128 {
        return Err(format!("invalid server address or pool: {address}/{bits}"));
    }
    let (from, to) = bounds6(address, bits, true);
    let value = u128::from(address);
    if from == to || value < from || value > to {
        return Err(format!("invalid server address or pool: {address}/{bits}"));
    }
    Ok((from, to))
}

fn normalize_ranges(mut ranges: Vec<Range>) -> Vec<Range> {
    ranges.sort_unstable_by_key(|range| (range.from, range.to));
    let mut merged: Vec<Range> = Vec::with_capacity(ranges.len());
    for range in ranges {
        if let Some(last) = merged.last_mut()
            && (range.from <= last.to
                || range
                    .from
                    .checked_sub(1)
                    .is_some_and(|previous| previous <= last.to))
        {
            last.to = last.to.max(range.to);
            continue;
        }
        merged.push(range);
    }
    merged
}

fn subtract_range(ranges: &mut Vec<Range>, from: u128, to: u128) {
    let mut kept = Vec::with_capacity(ranges.len());
    for range in ranges.drain(..) {
        if range.to < from || range.from > to {
            kept.push(range);
            continue;
        }
        if range.from < from {
            kept.push(Range::new(range.from, from - 1));
        }
        if range.to > to {
            kept.push(Range::new(to + 1, range.to));
        }
    }
    *ranges = kept;
}

#[derive(Debug)]
pub struct Pool {
    addresses: Vec<(IpAddr, u8)>,
    ranges4: Vec<Range>,
    ranges6: Vec<Range>,
    user4: HashMap<String, Vec<Range>>,
    user6: HashMap<String, Vec<Range>>,
    used: HashSet<IpAddr>,
    owners6: HashMap<Ipv6Addr, Arc<Mutex<Vec<Ipv6Addr>>>>,
}

impl Pool {
    #[allow(clippy::too_many_lines)]
    pub fn new(
        addresses: &[(IpAddr, u8)],
        user_pools: &HashMap<String, Vec<(IpAddr, u8)>>,
    ) -> Result<Self, String> {
        if addresses.is_empty() {
            return Err("missing server addresses".to_owned());
        }
        let mut available4 = Vec::new();
        let mut available6 = Vec::new();
        for (address, bits) in addresses {
            match address {
                IpAddr::V4(address) => {
                    let (from, to) = prefix_range4(*address, *bits)?;
                    available4.push(Range::new(from, to));
                }
                IpAddr::V6(address) => {
                    let (from, to) = prefix_range6(*address, *bits)?;
                    available6.push(Range::new(from, to));
                }
            }
        }
        available4 = normalize_ranges(available4);
        available6 = normalize_ranges(available6);
        for (address, _) in addresses {
            match address {
                IpAddr::V4(address) => {
                    let value = u128::from(u32::from(*address));
                    subtract_range(&mut available4, value, value);
                }
                IpAddr::V6(address) => {
                    subtract_range(&mut available6, u128::from(*address), u128::from(*address));
                }
            }
        }
        let usable4 = available4.clone();
        let usable6 = available6.clone();
        let mut user4 = HashMap::new();
        let mut user6 = HashMap::new();
        for (username, prefixes) in user_pools {
            let mut assigned4 = Vec::new();
            let mut assigned6 = Vec::new();
            for (address, bits) in prefixes {
                match address {
                    IpAddr::V4(address) => {
                        if *bits > 32 {
                            return Err(format!(
                                "invalid user address pool: {username}: {address}/{bits}"
                            ));
                        }
                        let (from, to) = bounds4(*address, *bits, false);
                        let found = intersect_ranges(&usable4, from, to);
                        if found.is_empty() {
                            return Err(format!(
                                "address pool {address}/{bits} for user {username} has no usable addresses"
                            ));
                        }
                        assigned4.extend(found);
                        subtract_range(&mut available4, from, to);
                    }
                    IpAddr::V6(address) => {
                        if *bits > 128 {
                            return Err(format!(
                                "invalid user address pool: {username}: {address}/{bits}"
                            ));
                        }
                        let (from, to) = bounds6(*address, *bits, false);
                        let found = intersect_ranges(&usable6, from, to);
                        if found.is_empty() {
                            return Err(format!(
                                "address pool {address}/{bits} for user {username} has no usable addresses"
                            ));
                        }
                        assigned6.extend(found);
                        subtract_range(&mut available6, from, to);
                    }
                }
            }
            if !assigned4.is_empty() {
                user4.insert(username.clone(), normalize_ranges(assigned4));
            }
            if !assigned6.is_empty() {
                user6.insert(username.clone(), normalize_ranges(assigned6));
            }
        }
        Ok(Self {
            addresses: addresses.to_vec(),
            ranges4: normalize_ranges(available4),
            ranges6: normalize_ranges(available6),
            user4,
            user6,
            used: HashSet::new(),
            owners6: HashMap::new(),
        })
    }

    pub fn acquire(&mut self, username: &str) -> Option<Lease> {
        let peer4 = self.acquire_v4(username);
        let peer6 = self.acquire_v6(username);
        let local4 = peer4.and_then(|peer| {
            self.addresses
                .iter()
                .find_map(|(address, bits)| match address {
                    IpAddr::V4(address) if prefix_contains4(*address, *bits, peer) => {
                        Some(*address)
                    }
                    _ => None,
                })
        });
        let local6 = peer6.and_then(|peer| {
            self.addresses
                .iter()
                .find_map(|(address, bits)| match address {
                    IpAddr::V6(address) if prefix_contains6(*address, *bits, peer) => {
                        Some(*address)
                    }
                    _ => None,
                })
        });
        let aliases = Arc::new(Mutex::new(Vec::new()));
        if let Some(address) = peer4 {
            self.used.insert(IpAddr::V4(address));
        }
        if let Some(address) = peer6 {
            self.used.insert(IpAddr::V6(address));
            self.owners6.insert(address, Arc::clone(&aliases));
        }
        if peer4.is_none() && peer6.is_none() {
            return None;
        }
        Some(Lease {
            local4,
            peer4,
            local6,
            peer6,
            username: username.to_owned(),
            aliases,
        })
    }

    fn acquire_v4(&mut self, username: &str) -> Option<Ipv4Addr> {
        let Self {
            user4,
            ranges4,
            used,
            ..
        } = self;
        let ranges = user4.get_mut(username).unwrap_or(ranges4);
        acquire_range4(ranges, used)
    }

    fn acquire_v6(&mut self, username: &str) -> Option<Ipv6Addr> {
        let Self {
            user6,
            ranges6,
            used,
            ..
        } = self;
        let ranges = user6.get_mut(username).unwrap_or(ranges6);
        acquire_range6(ranges, used)
    }

    pub fn claim6(&mut self, lease: &Lease, address: Ipv6Addr) -> bool {
        let Some(peer6) = lease.peer6 else {
            return false;
        };
        if peer6.octets()[..8] != address.octets()[..8] {
            return false;
        }
        let Ok(mut aliases) = lease.aliases.lock() else {
            return false;
        };
        if let Some(owner) = self.owners6.get(&address) {
            return Arc::ptr_eq(owner, &lease.aliases);
        }
        if aliases.contains(&address) {
            return true;
        }
        let allowed = self.user6.get(&lease.username).unwrap_or(&self.ranges6);
        if !allowed
            .iter()
            .any(|range| range.contains(u128::from(address)))
        {
            return false;
        }
        if self.used.contains(&IpAddr::V6(address)) {
            return false;
        }
        self.used.insert(IpAddr::V6(address));
        self.owners6.insert(address, Arc::clone(&lease.aliases));
        aliases.push(address);
        true
    }

    pub fn release(&mut self, lease: &Lease) {
        if let Some(address) = lease.peer4 {
            self.used.remove(&IpAddr::V4(address));
        }
        if let Some(address) = lease.peer6 {
            self.used.remove(&IpAddr::V6(address));
            self.owners6.remove(&address);
        }
        if let Ok(aliases) = lease.aliases.lock() {
            for address in aliases.iter() {
                self.used.remove(&IpAddr::V6(*address));
                self.owners6.remove(address);
            }
        }
    }
}

fn acquire_range4(ranges: &mut [Range], used: &HashSet<IpAddr>) -> Option<Ipv4Addr> {
    for range in ranges {
        let start = range.next;
        loop {
            let value = range.next;
            range.advance();
            let value = u32::try_from(value).ok()?;
            let address = Ipv4Addr::from(value);
            if !used.contains(&IpAddr::V4(address)) {
                return Some(address);
            }
            if range.next == start {
                break;
            }
        }
    }
    None
}

fn acquire_range6(ranges: &mut [Range], used: &HashSet<IpAddr>) -> Option<Ipv6Addr> {
    for range in ranges {
        let start = range.next;
        loop {
            let value = range.next;
            range.advance();
            let address = Ipv6Addr::from(value);
            if !used.contains(&IpAddr::V6(address)) {
                return Some(address);
            }
            if range.next == start {
                break;
            }
        }
    }
    None
}

#[derive(Clone)]
struct Record<T> {
    value: T,
    valid: Option<Instant>,
    preferred: Option<Instant>,
}

fn earlier_time(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, b) => b,
    }
}

fn later(now: Instant, duration: Duration) -> Instant {
    now.checked_add(duration).unwrap_or(now)
}

fn record_set<T: PartialEq>(
    records: &mut Vec<Record<T>>,
    value: T,
    now: Instant,
    valid: Duration,
    preferred: Duration,
) {
    let index = records.iter().position(|entry| entry.value == value);
    if valid.is_zero() {
        if let Some(index) = index {
            records.remove(index);
        }
        return;
    }
    let entry = Record {
        value,
        valid: Some(later(now, valid)),
        preferred: (!preferred.is_zero()).then(|| later(now, preferred)),
    };
    if let Some(index) = index {
        records[index] = entry;
    } else {
        records.push(entry);
    }
}

fn record_deadline<T>(records: &[Record<T>], next: Option<Instant>) -> Option<Instant> {
    records.iter().fold(next, |next, entry| {
        earlier_time(earlier_time(next, entry.valid), entry.preferred)
    })
}

fn records_expire<T>(records: &mut Vec<Record<T>>, now: Instant) {
    records.retain(|entry| entry.valid.is_some_and(|valid| valid > now));
    for entry in records.iter_mut() {
        if entry.preferred.is_some_and(|preferred| preferred <= now) {
            entry.preferred = None;
        }
    }
}

fn append_domains<I, S>(domains: &mut Vec<String>, names: I)
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    for name in names {
        let raw = name.as_ref();
        let name = raw.strip_suffix('.').unwrap_or(raw).to_ascii_lowercase();
        if !name.is_empty() && !domains.contains(&name) {
            domains.push(name);
        }
    }
}

fn is_link_local6(address: Ipv6Addr) -> bool {
    let octets = address.octets();
    octets[0] == 0xfe && octets[1] & 0xc0 == 0x80
}

fn is_global_unicast6(address: Ipv6Addr) -> bool {
    !address.is_unspecified()
        && !address.is_loopback()
        && !address.is_multicast()
        && !is_link_local6(address)
}

fn is_v6_unicast6(address: Ipv6Addr) -> bool {
    !address.is_unspecified() && !address.is_multicast()
}

fn ndp_search_domains(value: &[u8]) -> Option<Vec<String>> {
    let mut names = Vec::new();
    let mut position = 0usize;
    while position < value.len() {
        let mut name = String::new();
        loop {
            let label_len = usize::from(*value.get(position)?);
            position += 1;
            if label_len == 0 {
                break;
            }
            if label_len > 63 || position + label_len > value.len() {
                return None;
            }
            let label = &value[position..position + label_len];
            if label.iter().enumerate().any(|(index, byte)| {
                !byte.is_ascii_alphanumeric()
                    && (*byte != b'-' || index == 0 || index + 1 == label_len)
            }) {
                return None;
            }
            let separator = usize::from(!name.is_empty());
            if name.len() + separator + label_len > 253 {
                return None;
            }
            if !name.is_empty() {
                name.push('.');
            }
            name.push_str(&String::from_utf8_lossy(label).to_ascii_lowercase());
            position += label_len;
        }
        if !name.is_empty() {
            names.push(name);
        }
    }
    Some(names)
}

fn masked_prefix6(address: Ipv6Addr, bits: u8) -> (Ipv6Addr, u8) {
    let bits = bits.min(128);
    let mask = if bits == 0 {
        0
    } else if bits == 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - bits)
    };
    (Ipv6Addr::from(u128::from(address) & mask), bits)
}

fn slaac_address(prefix: Ipv6Addr, local: Ipv6Addr) -> Ipv6Addr {
    let mut octets = prefix.octets();
    octets[8..].copy_from_slice(&local.octets()[8..]);
    Ipv6Addr::from(octets)
}

struct Dhcp4Request {
    xid: [u8; 4],
    local: Ipv4Addr,
}

struct Dhcp4Client {
    local: Option<Ipv4Addr>,
    request: Option<Dhcp4Request>,
    next: Option<Instant>,
    started: Option<Instant>,
    attempts: u32,
    max_message_size: u16,
    dns: Vec<IpAddr>,
    routes: Vec<(IpAddr, u8)>,
    search_domains: Vec<String>,
}

impl Dhcp4Client {
    fn new(local: Option<Ipv4Addr>) -> Self {
        Self {
            local,
            request: None,
            next: None,
            started: None,
            attempts: 0,
            max_message_size: 1500,
            dns: Vec::new(),
            routes: Vec::new(),
            search_domains: Vec::new(),
        }
    }

    fn start(&mut self, mtu: u32, now: Instant) {
        let Some(local) = self.local else {
            return;
        };
        let mut xid = [0u8; 4];
        let _ = getrandom::fill(&mut xid);
        self.request = Some(Dhcp4Request { xid, local });
        self.started = Some(now);
        self.next = Some(now);
        self.attempts = 0;
        self.max_message_size = u16::try_from(mtu.max(576)).unwrap_or(u16::MAX);
    }

    fn tick(&mut self, now: Instant) -> Option<Vec<u8>> {
        let Some(request) = self.request.as_ref() else {
            self.next = None;
            return None;
        };
        if self.attempts > 5 {
            self.next = None;
            self.request = None;
            return None;
        }
        let retry = Duration::from_secs(1u64 << self.attempts);
        let seconds = self.started.map_or(0, |started| {
            now.saturating_duration_since(started).as_secs() as u16
        });
        let local = request.local;
        let xid = request.xid;
        let max_message_size = self.max_message_size;
        self.next = Some(later(now, retry));
        self.attempts += 1;
        let packet = dhcp4_inform(local, xid, seconds, max_message_size);
        Some(udp_packet(
            local,
            DHCP4_BROADCAST,
            DHCP4_CLIENT_PORT,
            DHCP4_SERVER_PORT,
            &packet,
            1,
        ))
    }
}

#[derive(Clone)]
struct Dhcp6Request {
    kind: u8,
    xid: [u8; 3],
    server_id: Option<Vec<u8>>,
    addresses: Vec<Ipv6Addr>,
    requested_options: Vec<u16>,
}

struct Dhcp6Client {
    id: Option<[u8; 16]>,
    server: Option<Vec<u8>>,
    iaid: [u8; 4],
    managed: bool,
    unavailable: bool,
    request: Option<Dhcp6Request>,
    started: Option<Instant>,
    retry: Duration,
    attempts: u32,
    next: Option<Instant>,
    rebind: Option<Instant>,
    addresses: Vec<Record<Ipv6Addr>>,
    dns: Vec<Ipv6Addr>,
    search_domains: Vec<String>,
}

impl Dhcp6Client {
    fn new() -> Self {
        Self {
            id: None,
            server: None,
            iaid: [0; 4],
            managed: false,
            unavailable: false,
            request: None,
            started: None,
            retry: Duration::ZERO,
            attempts: 0,
            next: None,
            rebind: None,
            addresses: Vec::new(),
            dns: Vec::new(),
            search_domains: Vec::new(),
        }
    }

    fn client_id(&self) -> Option<[u8; 18]> {
        let uuid = self.id?;
        let mut id = [0u8; 18];
        id[1] = 4;
        id[2..].copy_from_slice(&uuid);
        Some(id)
    }

    fn address_values(&self) -> Vec<Ipv6Addr> {
        self.addresses.iter().map(|entry| entry.value).collect()
    }

    fn start(&mut self, local: Ipv6Addr, managed: bool, now: Instant) -> Option<Vec<u8>> {
        if self.id.is_none() {
            let mut uuid = [0u8; 16];
            let _ = getrandom::fill(&mut uuid);
            uuid[6] = (uuid[6] & 0x0f) | 0x40;
            uuid[8] = (uuid[8] & 0x3f) | 0x80;
            self.id = Some(uuid);
        } else if self.managed || !managed {
            return None;
        }
        self.managed = managed;
        if !managed {
            return Some(self.begin(local, 11, Vec::new(), now));
        }
        let octets = local.octets();
        self.iaid.copy_from_slice(&octets[12..16]);
        Some(self.begin(local, 1, Vec::new(), now))
    }

    fn begin(
        &mut self,
        local: Ipv6Addr,
        kind: u8,
        addresses: Vec<Ipv6Addr>,
        now: Instant,
    ) -> Vec<u8> {
        let mut xid = [0u8; 3];
        let _ = getrandom::fill(&mut xid);
        let server_id = matches!(kind, 3 | 5).then(|| self.server.clone()).flatten();
        let requested_options = if kind == 11 {
            vec![23, 24, 32]
        } else {
            vec![23, 24]
        };
        self.request = Some(Dhcp6Request {
            kind,
            xid,
            server_id,
            addresses,
            requested_options,
        });
        self.started = Some(now);
        self.attempts = 0;
        self.retry = if matches!(kind, 5 | 6) {
            Duration::from_secs(10)
        } else {
            Duration::from_secs(1)
        };
        self.transmit(local, now)
    }

    fn transmit(&mut self, local: Ipv6Addr, now: Instant) -> Vec<u8> {
        let Some(request) = self.request.as_ref() else {
            return Vec::new();
        };
        let kind = request.kind;
        let elapsed = self.started.map_or(Duration::ZERO, |started| {
            now.saturating_duration_since(started)
        });
        let Some(client_id) = self.client_id() else {
            return Vec::new();
        };
        let packet = dhcp6_request_bytes(request, elapsed, &client_id, self.iaid);
        self.attempts += 1;
        let mut next = later(now, self.retry);
        let max_retry = match kind {
            3 => Duration::from_secs(30),
            5 | 6 => Duration::from_secs(600),
            _ => Duration::from_secs(3600),
        };
        if matches!(kind, 5 | 6)
            && let Some(rebind) = self.rebind
        {
            next = next.min(rebind);
        }
        self.next = Some(next);
        self.retry = (self.retry * 2).min(max_retry);
        udp_packet_ip(
            IpAddr::V6(local),
            IpAddr::V6(ALL_DHCP_SERVERS),
            DHCP6_CLIENT_PORT,
            DHCP6_SERVER_PORT,
            &packet,
            1,
        )
    }

    fn expire(&mut self, now: Instant) {
        if self.addresses.is_empty() {
            return;
        }
        records_expire(&mut self.addresses, now);
        if self.addresses.is_empty() {
            let id = self.id;
            let iaid = self.iaid;
            *self = Self::new();
            self.id = id;
            self.iaid = iaid;
            self.managed = true;
            self.next = Some(now);
        }
    }

    fn tick(&mut self, local: Ipv6Addr, now: Instant) -> Vec<u8> {
        let kind = self.request.as_ref().map(|request| request.kind);
        if self.request.is_none() && self.managed && self.addresses.is_empty() {
            return self.begin(local, 1, Vec::new(), now);
        }
        if self.rebind.is_some_and(|rebind| rebind <= now) {
            self.rebind = None;
            let addresses = self.address_values();
            return self.begin(local, 6, addresses, now);
        }
        if self.request.is_none() && self.managed {
            let addresses = self.address_values();
            return self.begin(local, 5, addresses, now);
        }
        if self.request.is_none() {
            return self.begin(local, 11, Vec::new(), now);
        }
        if kind == Some(3) && self.attempts >= 10 {
            return self.begin(local, 1, Vec::new(), now);
        }
        self.transmit(local, now)
    }

    fn update_dns(&mut self, options: &[(u16, &[u8])]) {
        self.dns.clear();
        if let Some(value) = find_dhcp6_option(options, 23) {
            for chunk in value.as_chunks::<16>().0 {
                self.dns.push(Ipv6Addr::from(*chunk));
            }
        }
        self.search_domains.clear();
        if let Some(value) = find_dhcp6_option(options, 24)
            && let Some(names) = decode_dns_names(value)
        {
            append_domains(&mut self.search_domains, names.iter().map(String::as_str));
        }
    }

    #[allow(clippy::too_many_lines)]
    fn handle(&mut self, local: Ipv6Addr, payload: &[u8], now: Instant) -> Option<Vec<u8>> {
        let request = self.request.clone()?;
        let (message_type, xid, options) = dhcp6_parse_message(payload)?;
        if xid != request.xid {
            return None;
        }
        let server_id = find_dhcp6_option(&options, 2)?;
        let client_id = self.client_id()?;
        if find_dhcp6_option(&options, 1) != Some(client_id.as_slice()) {
            return None;
        }
        if request
            .server_id
            .as_deref()
            .is_some_and(|expected| expected != server_id)
        {
            return None;
        }
        let advertise = message_type == 2;
        if advertise {
            if request.kind != 1 {
                return None;
            }
        } else if message_type != 7 {
            return None;
        }
        let association = if self.managed {
            let mut found = None;
            for &(code, value) in &options {
                if code != 3 || value.len() < 4 || value[..4] != self.iaid {
                    continue;
                }
                let (iaid, t1, t2, nested) = dhcp6_ia_na_parts(value)?;
                if iaid == self.iaid {
                    found = Some((t1, t2, nested));
                    break;
                }
            }
            found
        } else {
            None
        };
        let mut status = dhcp6_status(&options);
        if let Some((_, _, nested)) = &association
            && let Some(association_status) = dhcp6_status(nested)
        {
            status = Some(association_status);
        }
        if let Some(code) = status
            && code != 0
        {
            if code == 2 {
                self.unavailable = true;
                if !advertise {
                    self.update_dns(&options);
                }
            }
            if code == 3 && matches!(request.kind, 5 | 6) {
                self.server = Some(server_id.to_vec());
                self.rebind = None;
                let addresses = self.address_values();
                return Some(self.begin(local, 3, addresses, now));
            }
            return None;
        }
        if self.managed {
            let (t1, t2, nested) = association?;
            if t2 != Duration::ZERO && t1 > t2 {
                return None;
            }
            let mut offers = if advertise {
                Vec::new()
            } else {
                self.addresses.clone()
            };
            let mut preferred = Duration::ZERO;
            for &(code, value) in &nested {
                if code != 5 || value.len() < 24 {
                    continue;
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&value[..16]);
                let address = Ipv6Addr::from(octets);
                let preferred_lifetime = Duration::from_secs(u64::from(u32::from_be_bytes([
                    value[16], value[17], value[18], value[19],
                ])));
                let valid_lifetime = Duration::from_secs(u64::from(u32::from_be_bytes([
                    value[20], value[21], value[22], value[23],
                ])));
                if preferred_lifetime > valid_lifetime {
                    continue;
                }
                record_set(
                    &mut offers,
                    address,
                    now,
                    valid_lifetime,
                    preferred_lifetime,
                );
                if valid_lifetime.is_zero() {
                    continue;
                }
                let duration = if preferred_lifetime.is_zero() {
                    valid_lifetime
                } else {
                    preferred_lifetime
                };
                if preferred.is_zero() || duration < preferred {
                    preferred = duration;
                }
            }
            if advertise {
                if !offers.is_empty() {
                    self.server = Some(server_id.to_vec());
                    let addresses = offers.iter().map(|entry| entry.value).collect();
                    return Some(self.begin(local, 3, addresses, now));
                }
                return None;
            }
            self.addresses = offers;
            if self.addresses.is_empty() {
                self.unavailable = true;
                self.request = None;
                self.rebind = None;
                self.update_dns(&options);
                return None;
            }
            if preferred.is_zero() {
                return None;
            }
            self.server = Some(server_id.to_vec());
            let t1 = if t1.is_zero() { preferred / 2 } else { t1 };
            let t2 = if t2.is_zero() { preferred * 4 / 5 } else { t2 };
            self.next = Some(later(now, t1.min(t2)));
            self.rebind = Some(later(now, t2));
            self.request = None;
            self.update_dns(&options);
        } else {
            let refresh = dhcp6_information_refresh(&options).max(Duration::from_mins(10));
            self.next = Some(later(now, refresh));
            self.request = None;
            self.update_dns(&options);
        }
        None
    }
}

struct Ipv6Host {
    pending_until: Option<Instant>,
    dns_pending: bool,
    local: Option<Ipv6Addr>,
    peer: Option<Ipv6Addr>,
    mtu: u32,
    next: Option<Instant>,
    retry: Duration,
    addresses: Vec<Record<Ipv6Addr>>,
    dns: Vec<Record<Ipv6Addr>>,
    routes: Vec<Record<(Ipv6Addr, u8)>>,
    search_domains: Vec<Record<String>>,
    expires: Option<Instant>,
    dhcp: Dhcp6Client,
}

impl Ipv6Host {
    fn new(local: Option<Ipv6Addr>, peer: Option<Ipv6Addr>, mtu: u32) -> Self {
        Self {
            pending_until: None,
            dns_pending: false,
            local,
            peer,
            mtu,
            next: None,
            retry: Duration::ZERO,
            addresses: Vec::new(),
            dns: Vec::new(),
            routes: Vec::new(),
            search_domains: Vec::new(),
            expires: None,
            dhcp: Dhcp6Client::new(),
        }
    }

    fn deadline(&self) -> Option<Instant> {
        earlier_time(
            earlier_time(self.next, self.dhcp.next),
            earlier_time(self.expires, self.pending_until),
        )
    }

    fn update_expiry(&mut self) {
        let next = record_deadline(&self.addresses, None);
        let next = record_deadline(&self.dhcp.addresses, next);
        let next = record_deadline(&self.dns, next);
        let next = record_deadline(&self.routes, next);
        self.expires = record_deadline(&self.search_domains, next);
    }

    fn tick(&mut self, now: Instant) -> (Option<Vec<u8>>, bool) {
        let Some(local) = self.local else {
            return (None, false);
        };
        let mut changed = false;
        if self.pending_until.is_some_and(|until| until <= now) {
            self.pending_until = None;
            changed = true;
        }
        if self.expires.is_some_and(|expires| expires <= now) {
            let had_address = !self.addresses.is_empty();
            records_expire(&mut self.addresses, now);
            if had_address && self.addresses.is_empty() {
                self.next = Some(now);
                self.retry = Duration::ZERO;
            }
            self.dhcp.expire(now);
            records_expire(&mut self.dns, now);
            records_expire(&mut self.routes, now);
            records_expire(&mut self.search_domains, now);
            self.update_expiry();
            changed = true;
        }
        if self.dhcp.next.is_some_and(|next| next <= now) {
            if self.dns_pending {
                self.dns_pending = false;
                changed = true;
            }
            return (Some(self.dhcp.tick(local, now)), changed);
        }
        if self.next.is_none_or(|next| next > now) {
            return (None, changed);
        }
        if self.retry.is_zero() {
            self.retry = SOLICITATION_INTERVAL;
        } else {
            if self.dns_pending {
                self.dns_pending = false;
                changed = true;
            }
            self.retry = (self.retry * 2).min(Duration::from_secs(3600));
        }
        self.next = Some(later(now, self.retry));
        (Some(ndp_router_solicit(local)), changed)
    }

    fn configure(&self, config: &mut DiscoveryConfig) {
        config.mtu = self.mtu;
        config.ipv6_pending = self.pending_until.is_some();
        config.dns_pending = config.dns_pending || self.dns_pending;
        for deprecated in [false, true] {
            for group in [&self.addresses, &self.dhcp.addresses] {
                for entry in group {
                    if entry.preferred.is_none() != deprecated {
                        continue;
                    }
                    let address = (IpAddr::V6(entry.value), 128);
                    if !config.addresses.contains(&address) {
                        config.addresses.push(address);
                    }
                }
            }
        }
        for resolver in &self.dns {
            config.dns.push(IpAddr::V6(resolver.value));
        }
        for resolver in &self.dhcp.dns {
            let resolver = IpAddr::V6(*resolver);
            if !config.dns.contains(&resolver) {
                config.dns.push(resolver);
            }
        }
        for domain in &self.search_domains {
            append_domains(
                &mut config.search_domains,
                std::iter::once(domain.value.as_str()),
            );
        }
        append_domains(
            &mut config.search_domains,
            self.dhcp.search_domains.iter().map(String::as_str),
        );
        for route in &self.routes {
            config
                .routes
                .push((IpAddr::V6(route.value.0), route.value.1));
        }
    }
}

pub struct Host {
    mtu: u32,
    v4: Dhcp4Client,
    v6: Ipv6Host,
}

impl std::fmt::Debug for Host {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Host")
            .field("mtu", &self.mtu)
            .field("local4", &self.v4.local)
            .field("local6", &self.v6.local)
            .field("ipv4_pending", &self.v4.next.is_some())
            .field("ipv6_pending", &self.v6.pending_until.is_some())
            .field("dns_pending", &self.v6.dns_pending)
            .finish_non_exhaustive()
    }
}

impl Host {
    pub fn new(mtu: u32) -> Self {
        Self {
            mtu,
            v4: Dhcp4Client::new(None),
            v6: Ipv6Host::new(None, None, mtu),
        }
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub(crate) fn expiring_search_domain(now: Instant) -> Self {
        let mut host = Self::new(1500);
        host.v6.local = Some(Ipv6Addr::LOCALHOST);
        host.v6.search_domains.push(Record {
            value: "corp.example".to_owned(),
            valid: Some(now + Duration::from_secs(10)),
            preferred: Some(now + Duration::from_secs(10)),
        });
        host.v6.update_expiry();
        host
    }

    pub fn update(
        &mut self,
        local4: Option<Ipv4Addr>,
        _peer4: Option<Ipv4Addr>,
        local6: Option<Ipv6Addr>,
        peer6: Option<Ipv6Addr>,
        now: Instant,
    ) {
        if local4 != self.v4.local {
            self.v4 = Dhcp4Client::new(local4);
            if local4.is_some() {
                self.v4.start(self.mtu, now);
            }
        }
        if local6 != self.v6.local || peer6 != self.v6.peer {
            self.v6 = Ipv6Host::new(local6, peer6, self.mtu);
            if local6.is_some() {
                self.v6.next = Some(now);
                self.v6.pending_until = Some(later(now, SOLICITATION_INTERVAL));
                self.v6.dns_pending = true;
            }
        }
    }

    pub fn deadline(&self) -> Option<Instant> {
        earlier_time(self.v4.next, self.v6.deadline())
    }

    pub fn tick(&mut self, now: Instant) -> (Option<Vec<u8>>, bool) {
        if self.v4.next.is_some_and(|next| next <= now) {
            let pending = self.v4.next.is_some();
            let dns = self.v4.request.is_some() && self.v4.attempts <= 1;
            let reply = self.v4.tick(now);
            let changed = pending != self.v4.next.is_some()
                || dns != (self.v4.request.is_some() && self.v4.attempts <= 1);
            return (reply, changed);
        }
        if self.v6.local.is_some() {
            return self.v6.tick(now);
        }
        (None, false)
    }

    pub fn handle(&mut self, packet: &[u8], now: Instant) -> (Option<Vec<u8>>, bool) {
        match packet.first().map(|byte| byte >> 4) {
            Some(4) => {
                if self.v4.request.is_some() && self.handle_v4(packet) {
                    return (None, true);
                }
                (None, false)
            }
            Some(6) => {
                if self.v6.local.is_some() {
                    let link_mtu = self.mtu;
                    return self.handle_v6(packet, now, link_mtu);
                }
                (None, false)
            }
            _ => (None, false),
        }
    }

    fn handle_v4(&mut self, packet: &[u8]) -> bool {
        let Some(ip) = parse_ipv4(packet) else {
            return false;
        };
        if ip.protocol != 17 || ip.fragment {
            return false;
        }
        let Some(udp) = parse_udp(ip.payload) else {
            return false;
        };
        if udp.src_port != DHCP4_SERVER_PORT || udp.dst_port != DHCP4_CLIENT_PORT {
            return false;
        }
        let Some(reply) = parse_dhcp4(udp.payload) else {
            return false;
        };
        let Some(request) = &self.v4.request else {
            return false;
        };
        if reply.message_type != 5 || reply.xid != request.xid {
            return false;
        }
        self.v4.request = None;
        self.v4.next = None;
        self.v4.dns = reply.dns.iter().copied().map(IpAddr::V4).collect();
        let routes: &[(Ipv4Addr, u8)] = reply
            .routes121
            .as_deref()
            .filter(|routes| !routes.is_empty())
            .or_else(|| {
                reply
                    .routes249
                    .as_deref()
                    .filter(|routes| !routes.is_empty())
            })
            .unwrap_or(&[]);
        self.v4.routes = routes
            .iter()
            .map(|(address, bits)| {
                let bits = (*bits).min(32);
                let mask = if bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - bits)
                };
                (IpAddr::V4(Ipv4Addr::from(u32::from(*address) & mask)), bits)
            })
            .collect();
        let mut search_domains = Vec::new();
        if let Some(names) = &reply.search_domains {
            append_domains(&mut search_domains, names.iter().map(String::as_str));
        } else if let Some(domain) = &reply.domain_name {
            append_domains(&mut search_domains, std::iter::once(domain.as_str()));
        }
        self.v4.search_domains = search_domains;
        true
    }

    #[allow(clippy::too_many_lines)]
    fn advertisement(&mut self, message: &[u8], now: Instant, link_mtu: u32) -> Option<Vec<u8>> {
        let local = self.v6.local?;
        let flags = message[5];
        let managed = flags & 0x80 != 0;
        let other = flags & 0x40 != 0;
        let mut offset = 16;
        while offset < message.len() {
            if offset + 2 > message.len() {
                self.v6.update_expiry();
                return None;
            }
            let kind = message[offset];
            let units = usize::from(message[offset + 1]);
            if units == 0 {
                self.v6.update_expiry();
                return None;
            }
            let length = units * 8;
            if offset + length > message.len() {
                self.v6.update_expiry();
                return None;
            }
            let option = &message[offset..offset + length];
            match kind {
                3 if option.len() == 32 => {
                    let bits = option[2];
                    if bits > 128 {
                        offset += length;
                        continue;
                    }
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&option[16..32]);
                    let (prefix, bits) = masked_prefix6(Ipv6Addr::from(octets), bits);
                    if !is_global_unicast6(prefix) {
                        offset += length;
                        continue;
                    }
                    let valid = Duration::from_secs(u64::from(u32::from_be_bytes([
                        option[4], option[5], option[6], option[7],
                    ])));
                    let preferred = Duration::from_secs(u64::from(u32::from_be_bytes([
                        option[8], option[9], option[10], option[11],
                    ])));
                    if option[3] & 0x80 != 0 {
                        record_set(
                            &mut self.v6.routes,
                            (prefix, bits),
                            now,
                            valid,
                            Duration::ZERO,
                        );
                    }
                    if bits == 64 && option[3] & 0x40 != 0 && preferred <= valid {
                        let address = slaac_address(prefix, local);
                        record_set(&mut self.v6.addresses, address, now, valid, preferred);
                    }
                }
                5 if option.len() == 8 => {
                    let mtu = u32::from_be_bytes([option[4], option[5], option[6], option[7]]);
                    if mtu >= 1280 && mtu <= link_mtu {
                        self.v6.mtu = mtu;
                    }
                }
                24 if {
                    let body = option.len() - 2;
                    let bits = option[2];
                    let units = length / 8;
                    (6..=22).contains(&body)
                        && bits <= 128
                        && if bits > 64 {
                            units == 3
                        } else if bits > 0 {
                            matches!(units, 2 | 3)
                        } else {
                            matches!(units, 1..=3)
                        }
                } =>
                {
                    let bits = option[2];
                    let mut octets = [0u8; 16];
                    let size = (option.len() - 8).min(16);
                    octets[..size].copy_from_slice(&option[8..8 + size]);
                    let (prefix, bits) = masked_prefix6(Ipv6Addr::from(octets), bits);
                    let lifetime = Duration::from_secs(u64::from(u32::from_be_bytes([
                        option[4], option[5], option[6], option[7],
                    ])));
                    record_set(
                        &mut self.v6.routes,
                        (prefix, bits),
                        now,
                        lifetime,
                        Duration::ZERO,
                    );
                }
                25 if option.len() >= 24 && (option.len() - 8).is_multiple_of(16) => {
                    let addresses = option[8..].as_chunks::<16>().0;
                    let valid = addresses
                        .iter()
                        .all(|address| is_v6_unicast6(Ipv6Addr::from(*address)));
                    if !valid {
                        offset += length;
                        continue;
                    }
                    let lifetime = Duration::from_secs(u64::from(u32::from_be_bytes([
                        option[4], option[5], option[6], option[7],
                    ])));
                    for address in addresses {
                        record_set(
                            &mut self.v6.dns,
                            Ipv6Addr::from(*address),
                            now,
                            lifetime,
                            Duration::ZERO,
                        );
                    }
                }
                31 if option.len() >= 16 => {
                    let lifetime = Duration::from_secs(u64::from(u32::from_be_bytes([
                        option[4], option[5], option[6], option[7],
                    ])));
                    if let Some(domains) = ndp_search_domains(&option[8..]) {
                        for domain in domains {
                            record_set(
                                &mut self.v6.search_domains,
                                domain,
                                now,
                                lifetime,
                                Duration::ZERO,
                            );
                        }
                    }
                }
                _ => {}
            }
            offset += length;
        }
        self.v6.next = None;
        if !self.v6.addresses.is_empty() || !managed {
            self.v6.pending_until = None;
        }
        let packet = if managed || other {
            self.v6.dhcp.start(local, managed, now)
        } else {
            self.v6.dns_pending = false;
            None
        };
        self.v6.update_expiry();
        packet
    }

    fn handle_v6(&mut self, packet: &[u8], now: Instant, link_mtu: u32) -> (Option<Vec<u8>>, bool) {
        let Some(ip) = parse_ipv6(packet) else {
            return (None, false);
        };
        match ip.next_header {
            58 => {
                let message = ip.payload;
                if ip.hop_limit != 255 || message.len() < 8 || message[1] != 0 {
                    return (None, false);
                }
                match message[0] {
                    134 => {
                        if message.len() < 16 || !is_link_local6(ip.src) {
                            return (None, true);
                        }
                        let reply = self.advertisement(message, now, link_mtu);
                        (reply, true)
                    }
                    135 => {
                        if message.len() >= 24 {
                            let mut octets = [0u8; 16];
                            octets.copy_from_slice(&message[8..24]);
                            let target = Ipv6Addr::from(octets);
                            if self.v6.local == Some(target)
                                || self.v6.addresses.iter().any(|entry| entry.value == target)
                                || self
                                    .v6
                                    .dhcp
                                    .addresses
                                    .iter()
                                    .any(|entry| entry.value == target)
                            {
                                return (Some(ndp_neighbor_advertise(target, ip.src, false)), true);
                            }
                        }
                        (None, true)
                    }
                    133 | 136 => (None, true),
                    _ => (None, false),
                }
            }
            17 => {
                let Some(udp) = parse_udp(ip.payload) else {
                    return (None, false);
                };
                if udp.src_port != DHCP6_SERVER_PORT || udp.dst_port != DHCP6_CLIENT_PORT {
                    return (None, false);
                }
                let local = self.v6.local.unwrap_or(Ipv6Addr::UNSPECIFIED);
                let reply = self.v6.dhcp.handle(local, udp.payload, now);
                self.v6.update_expiry();
                if !self.v6.dhcp.addresses.is_empty() || self.v6.dhcp.unavailable {
                    self.v6.pending_until = None;
                }
                if self.v6.dhcp.request.is_none() || self.v6.dhcp.unavailable {
                    self.v6.dns_pending = false;
                }
                (reply, true)
            }
            _ => (None, false),
        }
    }

    pub(crate) fn pending(&self) -> bool {
        let ipv4_dns = self.v4.request.is_some() && self.v4.attempts <= 1;
        ipv4_dns || self.v6.pending_until.is_some() || self.v6.dns_pending
    }

    pub fn configuration(&self) -> DiscoveryConfig {
        let mut config = DiscoveryConfig {
            mtu: self.mtu,
            ipv4_pending: self.v4.next.is_some(),
            ..DiscoveryConfig::default()
        };
        if let Some(local4) = self.v4.local {
            config.addresses.push((IpAddr::V4(local4), 32));
            config.dns_pending = self.v4.request.is_some() && self.v4.attempts <= 1;
            config.dns.clone_from(&self.v4.dns);
            config.routes.clone_from(&self.v4.routes);
            config.search_domains.clone_from(&self.v4.search_domains);
        }
        if self.v6.local.is_some() {
            self.v6.configure(&mut config);
        }
        config
    }
}

fn dhcp6_parse_options(payload: &[u8], start: usize) -> Option<Vec<(u16, &[u8])>> {
    let mut options = Vec::new();
    let mut offset = start;
    while offset < payload.len() {
        if offset + 4 > payload.len() {
            return None;
        }
        let code = u16::from_be_bytes([payload[offset], payload[offset + 1]]);
        let length = usize::from(u16::from_be_bytes([
            payload[offset + 2],
            payload[offset + 3],
        ]));
        offset += 4;
        if offset + length > payload.len() {
            return None;
        }
        let value = &payload[offset..offset + length];
        if !dhcp6_valid_option(code, value) {
            return None;
        }
        options.push((code, value));
        offset += length;
    }
    Some(options)
}

fn dhcp6_valid_duid(value: &[u8]) -> bool {
    if value.len() < 2 {
        return false;
    }
    match u16::from_be_bytes([value[0], value[1]]) {
        1 => value.len() >= 8,
        2 => value.len() >= 6,
        3 => value.len() >= 4,
        4 => value.len() == 18,
        _ => true,
    }
}

fn dhcp6_valid_length_prefixed(value: &[u8], start: usize, require_item: bool) -> bool {
    let mut offset = start;
    let mut count = 0usize;
    while offset < value.len() {
        if offset + 2 > value.len() {
            return false;
        }
        let length = usize::from(u16::from_be_bytes([value[offset], value[offset + 1]]));
        offset += 2;
        if offset + length > value.len() {
            return false;
        }
        offset += length;
        count += 1;
    }
    !require_item || count > 0
}

fn dhcp6_valid_suboptions(
    value: &[u8],
    mut offset: usize,
    validate: fn(u16, &[u8]) -> bool,
) -> bool {
    while offset < value.len() {
        if offset + 4 > value.len() {
            return false;
        }
        let code = u16::from_be_bytes([value[offset], value[offset + 1]]);
        let length = usize::from(u16::from_be_bytes([value[offset + 2], value[offset + 3]]));
        offset += 4;
        if offset + length > value.len() {
            return false;
        }
        if !validate(code, &value[offset..offset + length]) {
            return false;
        }
        offset += length;
    }
    true
}

fn dhcp6_valid_ntp_suboption(code: u16, value: &[u8]) -> bool {
    match code {
        1 | 2 => value.len() == 16,
        3 => decode_dns_names(value).is_some(),
        _ => true,
    }
}

fn dhcp6_valid_option(code: u16, value: &[u8]) -> bool {
    match code {
        1 | 2 => dhcp6_valid_duid(value),
        3 | 25 => value.len() >= 12 && dhcp6_parse_options(value, 12).is_some(),
        4 => value.len() >= 4 && dhcp6_parse_options(value, 4).is_some(),
        5 => value.len() >= 24 && dhcp6_parse_options(value, 24).is_some(),
        6 => value.len().is_multiple_of(2),
        7 => value.len() == 1,
        8 | 135 => value.len() == 2,
        9 => {
            !value.is_empty()
                && if matches!(value[0], 12 | 13) {
                    value.len() >= 34 && dhcp6_parse_options(value, 34).is_some()
                } else {
                    value.len() >= 4 && dhcp6_parse_options(value, 4).is_some()
                }
        }
        13 | 79 => value.len() >= 2,
        15 => !value.is_empty() && dhcp6_valid_length_prefixed(value, 0, false),
        16 => value.len() >= 4 && dhcp6_valid_length_prefixed(value, 4, true),
        17 => value.len() >= 4 && dhcp6_valid_suboptions(value, 4, |_, _| true),
        23 | 31 | 88 => value.len().is_multiple_of(16),
        24 => decode_dns_names(value).is_some(),
        26 => value.len() >= 25 && dhcp6_parse_options(value, 25).is_some(),
        32 | 99 => value.len() == 4,
        37 => value.len() >= 4,
        39 => !value.is_empty() && decode_dns_names(&value[1..]).is_some(),
        56 => dhcp6_valid_suboptions(value, 0, dhcp6_valid_ntp_suboption),
        60 => dhcp6_valid_length_prefixed(value, 0, false),
        61 => value.len() >= 2 && value.len().is_multiple_of(2),
        62 => value.len() == 3,
        87 => parse_dhcp4(value).is_some(),
        97 => dhcp6_parse_options(value, 0).is_some(),
        98 => value.len() == 24,
        _ => true,
    }
}

#[allow(clippy::type_complexity)]
fn dhcp6_parse_message(payload: &[u8]) -> Option<(u8, [u8; 3], Vec<(u16, &[u8])>)> {
    if payload.len() < 4 {
        return None;
    }
    let xid = [payload[1], payload[2], payload[3]];
    let options = dhcp6_parse_options(payload, 4)?;
    Some((payload[0], xid, options))
}

fn find_dhcp6_option<'a>(options: &[(u16, &'a [u8])], code: u16) -> Option<&'a [u8]> {
    options
        .iter()
        .find_map(|(kind, value)| (*kind == code).then_some(*value))
}

fn dhcp6_status(options: &[(u16, &[u8])]) -> Option<u16> {
    let value = find_dhcp6_option(options, 13)?;
    (value.len() >= 2).then(|| u16::from_be_bytes([value[0], value[1]]))
}

#[allow(clippy::type_complexity)]
fn dhcp6_ia_na_parts(value: &[u8]) -> Option<([u8; 4], Duration, Duration, Vec<(u16, &[u8])>)> {
    if value.len() < 12 {
        return None;
    }
    let mut iaid = [0u8; 4];
    iaid.copy_from_slice(&value[..4]);
    let t1 = Duration::from_secs(u64::from(u32::from_be_bytes([
        value[4], value[5], value[6], value[7],
    ])));
    let t2 = Duration::from_secs(u64::from(u32::from_be_bytes([
        value[8], value[9], value[10], value[11],
    ])));
    let nested = dhcp6_parse_options(value, 12)?;
    Some((iaid, t1, t2, nested))
}

fn dhcp6_information_refresh(options: &[(u16, &[u8])]) -> Duration {
    let default = Duration::from_hours(24);
    let Some(value) = find_dhcp6_option(options, 32) else {
        return default;
    };
    if value.len() != 4 {
        return default;
    }
    Duration::from_secs(u64::from(u32::from_be_bytes([
        value[0], value[1], value[2], value[3],
    ])))
}

fn dhcp6_request_bytes(
    request: &Dhcp6Request,
    elapsed: Duration,
    client_id: &[u8; 18],
    iaid: [u8; 4],
) -> Vec<u8> {
    let mut message = vec![request.kind];
    message.extend_from_slice(&request.xid);
    dhcp6_push_option(&mut message, 1, client_id);
    if request.kind == 1 {
        dhcp6_push_option(&mut message, 14, &[]);
    }
    if matches!(request.kind, 3 | 5)
        && let Some(server_id) = &request.server_id
    {
        dhcp6_push_option(&mut message, 2, server_id);
    }
    let mut requested = Vec::with_capacity(request.requested_options.len() * 2);
    for code in &request.requested_options {
        requested.extend_from_slice(&code.to_be_bytes());
    }
    dhcp6_push_option(&mut message, 6, &requested);
    if request.kind != 11 {
        let mut association = Vec::new();
        association.extend_from_slice(&iaid);
        association.extend_from_slice(&0u32.to_be_bytes());
        association.extend_from_slice(&0u32.to_be_bytes());
        for address in &request.addresses {
            let mut value = Vec::with_capacity(24);
            value.extend_from_slice(&address.octets());
            value.extend_from_slice(&0u32.to_be_bytes());
            value.extend_from_slice(&0u32.to_be_bytes());
            dhcp6_push_option(&mut association, 5, &value);
        }
        dhcp6_push_option(&mut message, 3, &association);
    }
    let elapsed = elapsed.as_millis() / 10;
    let elapsed = u16::try_from(elapsed).unwrap_or(u16::MAX);
    dhcp6_push_option(&mut message, 8, &elapsed.to_be_bytes());
    message
}

fn ra_packet(source: Ipv6Addr, destination: Ipv6Addr, flags: u8, options: &[u8]) -> Vec<u8> {
    let mut message = vec![134, 0, 0, 0, 64, flags];
    message.extend_from_slice(&ROUTER_LIFETIME.to_be_bytes());
    message.extend_from_slice(&0u32.to_be_bytes());
    message.extend_from_slice(&0u32.to_be_bytes());
    message.extend_from_slice(options);
    ndp_packet(source, destination, &message)
}

fn ra_option_prefix(address: Ipv6Addr) -> Vec<u8> {
    let mut option = vec![3, 4, 64, 0x40];
    option.extend_from_slice(&VALID_LIFETIME.to_be_bytes());
    option.extend_from_slice(&PREFERRED_LIFETIME.to_be_bytes());
    option.extend_from_slice(&[0; 4]);
    option.extend_from_slice(&address.octets()[..8]);
    option.extend_from_slice(&[0; 8]);
    option
}

fn ra_option_dns(servers: &[Ipv6Addr]) -> Vec<u8> {
    let mut option = vec![25, (1 + 2 * servers.len()) as u8, 0, 0];
    option.extend_from_slice(&u32::from(ROUTER_LIFETIME).to_be_bytes());
    for server in servers {
        option.extend_from_slice(&server.octets());
    }
    option
}

fn ra_option_search(domains: &[String]) -> Vec<u8> {
    let mut value = Vec::new();
    for domain in domains {
        encode_domain(domain, &mut value);
    }
    let units = (8 + value.len()).div_ceil(8);
    let mut option = vec![31, units as u8, 0, 0];
    option.extend_from_slice(&u32::from(ROUTER_LIFETIME).to_be_bytes());
    option.extend_from_slice(&value);
    option.resize(units * 8, 0);
    option
}

fn ra_option_route(address: Ipv6Addr, bits: u8) -> Vec<u8> {
    let bits = bits.min(128);
    let bytes = usize::from(bits).div_ceil(8);
    let units = 1 + bytes.div_ceil(8);
    let mut option = vec![24, units as u8, bits, 0];
    option.extend_from_slice(&u32::from(ROUTER_LIFETIME).to_be_bytes());
    option.extend_from_slice(&address.octets()[..bytes]);
    option.resize(units * 8, 0);
    option
}

fn dhcp4_option_size(length: usize) -> usize {
    length + 2 * length.div_ceil(255)
}

fn dhcp4_add_option(
    options: &mut BTreeMap<u8, Vec<u8>>,
    code: u8,
    value: Vec<u8>,
    available: isize,
) -> isize {
    if value.is_empty() {
        return available;
    }
    let Some(size) = isize::try_from(dhcp4_option_size(value.len())).ok() else {
        return available;
    };
    if size > available {
        return available;
    }
    options.insert(code, value);
    available - size
}

fn dhcp6_server_id(local6: Ipv6Addr) -> Vec<u8> {
    use sha1::Digest as _;
    const NAMESPACE_URL: [u8; 16] = [
        0x6b, 0xa7, 0xb8, 0x11, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30,
        0xc8,
    ];
    let mut hasher = sha1::Sha1::new();
    hasher.update(NAMESPACE_URL);
    hasher.update(format!("sstp://[{local6}]"));
    let digest = hasher.finalize();
    let mut uuid: [u8; 16] = digest[..16].try_into().unwrap_or([0; 16]);
    uuid[6] = (uuid[6] & 0x0f) | 0x50;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;
    let mut identifier = Vec::with_capacity(18);
    identifier.extend_from_slice(&4u16.to_be_bytes());
    identifier.extend_from_slice(&uuid);
    identifier
}

#[derive(Debug)]
pub struct Router {
    pool: Arc<Mutex<Pool>>,
    mtu: u32,
    lease: Lease,
    dns: Vec<IpAddr>,
    wins: Vec<IpAddr>,
    routes: Vec<(IpAddr, u8)>,
    search_domains: Vec<String>,
    local4: Option<Ipv4Addr>,
    local6: Option<Ipv6Addr>,
    peer6: Option<Ipv6Addr>,
    slaac: Option<Ipv6Addr>,
    next: Option<Instant>,
    pending: VecDeque<Vec<u8>>,
}

impl Router {
    pub fn new(
        pool: Arc<Mutex<Pool>>,
        lease: Lease,
        mtu: u32,
        dns: &[IpAddr],
        wins: &[IpAddr],
        routes: &[(IpAddr, u8)],
        search_domains: &[String],
    ) -> Self {
        let mut normalized = Vec::new();
        for (address, bits) in routes {
            match address {
                IpAddr::V4(v4) => {
                    let bits = (*bits).min(32);
                    let mask = if bits == 0 {
                        0
                    } else {
                        u32::MAX << (32 - bits)
                    };
                    normalized.push((IpAddr::V4(Ipv4Addr::from(u32::from(*v4) & mask)), bits));
                }
                IpAddr::V6(v6) => {
                    let bits = (*bits).min(128);
                    let mask = if bits == 0 {
                        0
                    } else {
                        u128::MAX << (128 - bits)
                    };
                    normalized.push((IpAddr::V6(Ipv6Addr::from(u128::from(*v6) & mask)), bits));
                }
            }
        }
        let mut domains = Vec::new();
        append_domains(&mut domains, search_domains.iter().map(String::as_str));
        Self {
            pool,
            mtu,
            lease,
            dns: dns.to_vec(),
            wins: wins.to_vec(),
            routes: normalized,
            search_domains: domains,
            local4: None,
            local6: None,
            peer6: None,
            slaac: None,
            next: None,
            pending: VecDeque::new(),
        }
    }

    pub fn update(
        &mut self,
        local4: Option<Ipv4Addr>,
        _peer4: Option<Ipv4Addr>,
        local6: Option<Ipv6Addr>,
        peer6: Option<Ipv6Addr>,
        now: Instant,
    ) {
        self.local4 = local4;
        if self.local6 == local6 && self.peer6 == peer6 {
            return;
        }
        self.local6 = local6;
        self.peer6 = peer6;
        self.slaac = None;
        self.pending.clear();
        self.next = None;
        if local6.is_none() {
            return;
        }
        if let (Some(prefix), Some(peer_iid)) = (self.lease.peer6, peer6) {
            let candidate = slaac_address(prefix, peer_iid);
            if let Ok(mut pool) = self.pool.lock()
                && pool.claim6(&self.lease, candidate)
            {
                self.slaac = Some(candidate);
            }
        }
        self.next = Some(now);
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.next
    }

    pub fn tick(&mut self, now: Instant) -> Option<Vec<u8>> {
        if self.next.is_none_or(|next| next > now) {
            return None;
        }
        let local6 = self.local6?;
        if self.pending.is_empty() {
            self.advertise(local6, ALL_NODES);
        }
        if self.pending.is_empty() {
            self.next = None;
            return None;
        }
        self.next_advertisement(now)
    }

    fn next_advertisement(&mut self, now: Instant) -> Option<Vec<u8>> {
        let packet = self.pending.pop_front()?;
        if self.pending.is_empty() {
            self.next = Some(later(now, ADVERTISEMENT_INTERVAL));
        } else {
            self.next = Some(now);
        }
        Some(packet)
    }

    fn advertise(&mut self, local6: Ipv6Addr, destination: Ipv6Addr) {
        let dns: Vec<Ipv6Addr> = self
            .dns
            .iter()
            .filter_map(|address| match address {
                IpAddr::V6(address) => Some(*address),
                IpAddr::V4(_) => None,
            })
            .collect();
        let other = !dns.is_empty() || !self.search_domains.is_empty();
        let managed = self.slaac.is_none();
        let flags = (if managed { 0x80 } else { 0 }) | (if other { 0x40 } else { 0 });
        let limit = usize::try_from(self.mtu)
            .unwrap_or(0)
            .saturating_sub(40 + 16);
        let max_option = limit.min(255 * 8) & !7;
        let mut options = Vec::new();
        options.extend_from_slice(&[5, 1, 0, 0]);
        options.extend_from_slice(&self.mtu.to_be_bytes());
        let mut pending = std::mem::take(&mut self.pending);
        let add = |option: &[u8], options: &mut Vec<u8>, pending: &mut VecDeque<Vec<u8>>| {
            if options.len() + option.len() > limit {
                pending.push_back(ra_packet(local6, destination, flags, options));
                options.clear();
            }
            options.extend_from_slice(option);
        };
        if let Some(slaac) = self.slaac {
            add(&ra_option_prefix(slaac), &mut options, &mut pending);
        }
        let mut remaining = dns.as_slice();
        while !remaining.is_empty() {
            let count = remaining.len().min(max_option.saturating_sub(8) / 16);
            if count == 0 {
                break;
            }
            add(
                &ra_option_dns(&remaining[..count]),
                &mut options,
                &mut pending,
            );
            remaining = &remaining[count..];
        }
        let mut remaining = self.search_domains.as_slice();
        while !remaining.is_empty() {
            let mut size = 8usize;
            let mut count = 0usize;
            for domain in remaining {
                size += domain.len() + 2;
                if size > max_option {
                    break;
                }
                count += 1;
            }
            if count == 0 {
                remaining = &remaining[1..];
                continue;
            }
            add(
                &ra_option_search(&remaining[..count]),
                &mut options,
                &mut pending,
            );
            remaining = &remaining[count..];
        }
        for (address, bits) in &self.routes {
            if let IpAddr::V6(address) = address {
                add(
                    &ra_option_route(*address, *bits),
                    &mut options,
                    &mut pending,
                );
            }
        }
        pending.push_back(ra_packet(local6, destination, flags, &options));
        self.pending = pending;
    }

    #[allow(clippy::too_many_lines)]
    fn handle_v4(&mut self, packet: &[u8]) -> (Option<Vec<u8>>, bool) {
        let Some(local4) = self.local4 else {
            return (None, false);
        };
        let Some(ip) = parse_ipv4(packet) else {
            return (None, false);
        };
        if ip.protocol != 17 || ip.fragment {
            return (None, false);
        }
        let Some(udp) = parse_udp(ip.payload) else {
            return (None, false);
        };
        if udp.src_port != DHCP4_CLIENT_PORT || udp.dst_port != DHCP4_SERVER_PORT {
            return (None, false);
        }
        let Some(request) = parse_dhcp4(udp.payload) else {
            return (None, false);
        };
        if request.message_type != 8 {
            return (None, false);
        }
        let mut max_size = usize::try_from(self.mtu).unwrap_or(usize::MAX);
        if let Some(requested) = request.max_message_size
            && requested >= 576
        {
            max_size = max_size.min(usize::from(requested));
        }
        let mut options = BTreeMap::new();
        options.insert(53, vec![5]);
        options.insert(54, local4.octets().to_vec());
        if let Some(relay_agent) = request.relay_agent.clone() {
            options.insert(82, relay_agent);
        }
        if let Some(client_id) = request.client_id.clone() {
            options.insert(61, client_id);
        }
        let initial_size: usize = options
            .values()
            .map(|value| dhcp4_option_size(value.len()))
            .sum();
        let mut available = isize::try_from(max_size).unwrap_or(isize::MAX)
            - 20
            - 8
            - 241
            - isize::try_from(initial_size).unwrap_or(0);
        if request.requested_dns {
            let mut value = Vec::new();
            for address in &self.dns {
                if let IpAddr::V4(address) = address {
                    value.extend_from_slice(&address.octets());
                }
            }
            available = dhcp4_add_option(&mut options, 6, value, available);
        }
        if request.requested_wins {
            let mut value = Vec::new();
            for address in &self.wins {
                if let IpAddr::V4(address) = address {
                    value.extend_from_slice(&address.octets());
                }
            }
            available = dhcp4_add_option(&mut options, 44, value, available);
        }
        if let Some(domain) = self.search_domains.first() {
            if request.requested_domain {
                available =
                    dhcp4_add_option(&mut options, 15, domain.as_bytes().to_vec(), available);
            }
            if request.requested_search {
                let mut value = Vec::new();
                for domain in &self.search_domains {
                    encode_domain(domain, &mut value);
                }
                available = dhcp4_add_option(&mut options, 119, value, available);
            }
        }
        let route_code = if request.requested_routes121 {
            Some(121)
        } else if request.requested_routes249 {
            Some(249)
        } else {
            None
        };
        if let Some(route_code) = route_code {
            let mut value = Vec::new();
            let mut size = 0usize;
            for (address, bits) in &self.routes {
                let IpAddr::V4(address) = address else {
                    continue;
                };
                let bits = *bits;
                let bytes = usize::from(bits).div_ceil(8);
                size += 1 + bytes + 4;
                let Some(option_size) = isize::try_from(dhcp4_option_size(size)).ok() else {
                    break;
                };
                if option_size > available {
                    break;
                }
                value.push(bits);
                value.extend_from_slice(&address.octets()[..bytes]);
                value.extend_from_slice(&local4.octets());
            }
            if !value.is_empty() {
                options.insert(route_code, value);
            }
        }
        let mut reply = vec![0u8; 240];
        reply[0] = if request.opcode == 1 { 2 } else { 1 };
        reply[1] = request.htype;
        let hlen = usize::from(request.hlen.min(16));
        reply[2] = hlen as u8;
        reply[4..8].copy_from_slice(&request.xid);
        reply[10..12].copy_from_slice(&request.flags.to_be_bytes());
        reply[12..16].copy_from_slice(&request.ciaddr);
        reply[24..28].copy_from_slice(&request.giaddr);
        reply[28..28 + hlen].copy_from_slice(&request.chaddr[..hlen]);
        reply[236..240].copy_from_slice(&[99, 130, 83, 99]);
        for code in options
            .keys()
            .copied()
            .filter(|code| *code != 82)
            .chain(options.contains_key(&82).then_some(82))
        {
            let value = &options[&code];
            for chunk in value.chunks(255) {
                reply.push(code);
                reply.push(chunk.len() as u8);
                reply.extend_from_slice(chunk);
            }
        }
        reply.push(255);
        if reply.len() < 300 {
            reply.resize(300, 0);
        }
        let destination = self.lease.peer4.unwrap_or(Ipv4Addr::UNSPECIFIED);
        (
            Some(udp_packet(
                local4,
                destination,
                DHCP4_SERVER_PORT,
                DHCP4_CLIENT_PORT,
                &reply,
                1,
            )),
            true,
        )
    }

    fn handle_v6(&mut self, packet: &[u8], now: Instant) -> (Option<Vec<u8>>, bool) {
        let Some(local6) = self.local6 else {
            return (None, false);
        };
        let Some(ip) = parse_ipv6(packet) else {
            return (None, false);
        };
        match ip.next_header {
            58 => {
                let message = ip.payload;
                if ip.hop_limit != 255 || message.len() < 8 || message[1] != 0 {
                    return (None, false);
                }
                match message[0] {
                    133 => {
                        let destination = if ip.src.is_unspecified() {
                            ALL_NODES
                        } else {
                            ip.src
                        };
                        self.advertise(local6, destination);
                        (self.next_advertisement(now), true)
                    }
                    135 => {
                        if message.len() >= 24 {
                            let target = Ipv6Addr::from(
                                <[u8; 16]>::try_from(&message[8..24]).unwrap_or([0; 16]),
                            );
                            if target == local6 || Some(target) == self.lease.local6 {
                                return (Some(ndp_neighbor_advertise(target, ip.src, true)), true);
                            }
                        }
                        (None, true)
                    }
                    134 | 136 => (None, true),
                    _ => (None, false),
                }
            }
            17 => {
                let Some(udp) = parse_udp(ip.payload) else {
                    return (None, false);
                };
                if udp.src_port == DHCP6_CLIENT_PORT && udp.dst_port == DHCP6_SERVER_PORT {
                    let reply = self.dhcp6_reply(ip.src, udp.payload);
                    let packet = reply.map(|reply| {
                        udp_packet_ip(
                            IpAddr::V6(local6),
                            IpAddr::V6(ip.src),
                            DHCP6_SERVER_PORT,
                            DHCP6_CLIENT_PORT,
                            &reply,
                            1,
                        )
                    });
                    (packet, true)
                } else {
                    (None, false)
                }
            }
            _ => (None, false),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn dhcp6_reply(&self, _source: Ipv6Addr, payload: &[u8]) -> Option<Vec<u8>> {
        let (message_type, xid, options) = dhcp6_parse_message(payload)?;
        let local6 = self.lease.local6.unwrap_or(Ipv6Addr::UNSPECIFIED);
        let server_id = dhcp6_server_id(local6);
        if let Some(selected) = find_dhcp6_option(&options, 2)
            && selected.len() >= 2
            && selected != server_id.as_slice()
        {
            return None;
        }
        let client_id = find_dhcp6_option(&options, 1);
        let rapid = find_dhcp6_option(&options, 14).is_some();
        let mut iana = Vec::new();
        let mut iapd = Vec::new();
        for &(code, value) in &options {
            if value.len() < 12 || dhcp6_parse_options(value, 12).is_none() {
                continue;
            }
            match code {
                3 => iana.push(value),
                25 => iapd.push(value),
                _ => {}
            }
        }
        let reply_type = match message_type {
            1 if rapid => 7,
            1 => 2,
            3 | 4 | 5 | 6 | 8 | 9 | 11 => 7,
            _ => return None,
        };
        let mut reply = vec![reply_type];
        reply.extend_from_slice(&xid);
        dhcp6_push_option(&mut reply, 2, &server_id);
        if let Some(client) = client_id {
            dhcp6_push_option(&mut reply, 1, client);
        }
        if message_type == 1 && rapid {
            dhcp6_push_option(&mut reply, 14, &[]);
        }
        if message_type == 11 {
            dhcp6_push_option(&mut reply, 32, &(24u32 * 3600).to_be_bytes());
        }
        if matches!(message_type, 4 | 8 | 9) {
            let mut status = 0u16;
            if message_type == 4 {
                'associations: for association in &iana {
                    let Some((_, _, _, nested)) = dhcp6_ia_na_parts(association) else {
                        continue;
                    };
                    for &(code, value) in &nested {
                        if code == 5 && value.len() >= 24 {
                            let address = Ipv6Addr::from(
                                <[u8; 16]>::try_from(&value[..16]).unwrap_or([0; 16]),
                            );
                            if self.lease.peer6 != Some(address) {
                                status = 4;
                                break 'associations;
                            }
                        }
                    }
                }
            }
            dhcp6_push_option(&mut reply, 13, &status.to_be_bytes());
            return Some(reply);
        }
        for (index, requested) in iana.iter().enumerate() {
            let mut association = Vec::new();
            association.extend_from_slice(&requested[..4]);
            if index == 0 {
                association.extend_from_slice(&(PREFERRED_LIFETIME / 2).to_be_bytes());
                association.extend_from_slice(&(PREFERRED_LIFETIME * 4 / 5).to_be_bytes());
                let peer6 = self.lease.peer6.unwrap_or(Ipv6Addr::UNSPECIFIED);
                let mut address = Vec::with_capacity(24);
                address.extend_from_slice(&peer6.octets());
                address.extend_from_slice(&PREFERRED_LIFETIME.to_be_bytes());
                address.extend_from_slice(&VALID_LIFETIME.to_be_bytes());
                dhcp6_push_option(&mut association, 5, &address);
            } else {
                association.extend_from_slice(&0u32.to_be_bytes());
                association.extend_from_slice(&0u32.to_be_bytes());
                dhcp6_push_option(&mut association, 13, &2u16.to_be_bytes());
            }
            dhcp6_push_option(&mut reply, 3, &association);
        }
        for requested in &iapd {
            let mut delegation = Vec::new();
            delegation.extend_from_slice(&requested[..4]);
            delegation.extend_from_slice(&0u32.to_be_bytes());
            delegation.extend_from_slice(&0u32.to_be_bytes());
            dhcp6_push_option(&mut delegation, 13, &6u16.to_be_bytes());
            dhcp6_push_option(&mut reply, 25, &delegation);
        }
        let dns: Vec<Ipv6Addr> = self
            .dns
            .iter()
            .filter_map(|address| match address {
                IpAddr::V6(address) => Some(*address),
                IpAddr::V4(_) => None,
            })
            .collect();
        let mut available = isize::try_from(self.mtu).unwrap_or(isize::MAX)
            - 40
            - 8
            - isize::try_from(reply.len()).unwrap_or(isize::MAX);
        if !dns.is_empty() && available >= 4 + 16 {
            let count = dns
                .len()
                .min(usize::try_from((available - 4) / 16).unwrap_or(0));
            let mut value = Vec::with_capacity(count * 16);
            for address in dns.iter().take(count) {
                value.extend_from_slice(&address.octets());
            }
            dhcp6_push_option(&mut reply, 23, &value);
            available -= 4 + isize::try_from(value.len()).unwrap_or(isize::MAX);
        }
        if !self.search_domains.is_empty() {
            let mut encoded = Vec::new();
            for domain in &self.search_domains {
                encode_domain(domain, &mut encoded);
            }
            if isize::try_from(encoded.len()).unwrap_or(isize::MAX) + 4 <= available {
                dhcp6_push_option(&mut reply, 24, &encoded);
            }
        }
        Some(reply)
    }

    pub fn handle(&mut self, packet: &[u8], now: Instant) -> (Option<Vec<u8>>, bool) {
        match packet.first().map(|byte| byte >> 4) {
            Some(4) => self.handle_v4(packet),
            Some(6) => self.handle_v6(packet, now),
            _ => (None, false),
        }
    }

    pub fn configuration(&self) -> DiscoveryConfig {
        let mut config = DiscoveryConfig {
            mtu: self.mtu,
            ..DiscoveryConfig::default()
        };
        if self.local4.is_some()
            && let Some(peer4) = self.lease.peer4
        {
            config.addresses.push((IpAddr::V4(peer4), 32));
        }
        if self.local6.is_some() {
            if let Some(peer6) = self.lease.peer6 {
                config.addresses.push((IpAddr::V6(peer6), 128));
            }
            if let Some(slaac) = self.slaac
                && Some(slaac) != self.lease.peer6
            {
                config.addresses.push((IpAddr::V6(slaac), 128));
            }
        }
        config
    }
}

fn decode_dns_names(value: &[u8]) -> Option<Vec<String>> {
    let mut names = Vec::new();
    let mut position = 0usize;
    let mut old_position = 0usize;
    let mut name = String::new();
    let mut pointer = false;
    while position < value.len() {
        let length = usize::from(value[position]);
        position += 1;
        if length == 0 {
            names.push(std::mem::take(&mut name));
            if pointer {
                position = old_position;
                pointer = false;
            }
        } else if length & 0xc0 == 0xc0 {
            if pointer || position >= value.len() {
                return None;
            }
            pointer = true;
            let offset =
                ((usize::from(value[position - 1]) & 0x3f) << 8) + usize::from(value[position]);
            old_position = position + 1;
            position = offset;
        } else {
            if position + length > value.len() {
                return None;
            }
            if !name.is_empty() {
                name.push('.');
            }
            name.push_str(&String::from_utf8_lossy(
                &value[position..position + length],
            ));
            position += length;
        }
    }
    if !name.is_empty() {
        names.push(name);
    }
    Some(names)
}

fn encode_domain(domain: &str, out: &mut Vec<u8>) {
    if domain.is_empty() {
        out.push(0);
        return;
    }
    for label in domain.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

struct Header4<'a> {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    protocol: u8,
    fragment: bool,
    payload: &'a [u8],
}

fn parse_ipv4(packet: &[u8]) -> Option<Header4<'_>> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    let length = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if ihl < 20 || length < ihl || length > packet.len() {
        return None;
    }
    let fragment = u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0;
    Some(Header4 {
        src: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
        dst: Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
        protocol: packet[9],
        fragment,
        payload: &packet[ihl..length],
    })
}

struct Header6<'a> {
    src: Ipv6Addr,
    dst: Ipv6Addr,
    hop_limit: u8,
    next_header: u8,
    payload: &'a [u8],
}

pub fn packet_source(packet: &[u8]) -> Option<IpAddr> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => parse_ipv4(packet).map(|header| IpAddr::V4(header.src)),
        Some(6) => parse_ipv6(packet).map(|header| IpAddr::V6(header.src)),
        _ => None,
    }
}

pub fn packet_destination(packet: &[u8]) -> Option<IpAddr> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => parse_ipv4(packet).map(|header| IpAddr::V4(header.dst)),
        Some(6) => parse_ipv6(packet).map(|header| IpAddr::V6(header.dst)),
        _ => None,
    }
}

fn parse_ipv6(packet: &[u8]) -> Option<Header6<'_>> {
    if packet.len() < 40 || packet[0] >> 4 != 6 {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    if 40 + length > packet.len() {
        return None;
    }
    Some(Header6 {
        src: Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?),
        dst: Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?),
        hop_limit: packet[7],
        next_header: packet[6],
        payload: &packet[40..40 + length],
    })
}

struct UdpDatagram<'a> {
    src_port: u16,
    dst_port: u16,
    payload: &'a [u8],
}

fn parse_udp(payload: &[u8]) -> Option<UdpDatagram<'_>> {
    if payload.len() < 8 {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([payload[4], payload[5]]));
    if length < 8 || length > payload.len() {
        return None;
    }
    Some(UdpDatagram {
        src_port: u16::from_be_bytes([payload[0], payload[1]]),
        dst_port: u16::from_be_bytes([payload[2], payload[3]]),
        payload: &payload[8..length],
    })
}

fn checksum_add(mut sum: u32, data: &[u8]) -> u32 {
    let (chunks, remainder) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let Some(byte) = remainder.first() {
        sum += u32::from(*byte) << 8;
    }
    sum
}

fn checksum_finish(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn parse_classless_routes(value: &[u8]) -> Option<Vec<(Ipv4Addr, u8)>> {
    let mut routes = Vec::new();
    let mut index = 0;
    while index < value.len() {
        let bits = value[index];
        index += 1;
        if bits > 32 {
            return None;
        }
        let size = usize::from(bits).div_ceil(8);
        if index + size + 4 > value.len() {
            return None;
        }
        let mut address = [0u8; 4];
        address[..size].copy_from_slice(&value[index..index + size]);
        index += size + 4;
        routes.push((Ipv4Addr::from(address), bits));
    }
    Some(routes)
}

#[allow(clippy::too_many_lines)]
fn parse_dhcp4(payload: &[u8]) -> Option<Dhcp4Reply> {
    if payload.len() < 240 || payload[236..240] != [99, 130, 83, 99] {
        return None;
    }
    let mut reply = Dhcp4Reply {
        opcode: payload[0],
        xid: payload[4..8].try_into().ok()?,
        htype: payload[1],
        hlen: payload[2],
        flags: u16::from_be_bytes([payload[10], payload[11]]),
        ciaddr: payload[12..16].try_into().ok()?,
        giaddr: payload[24..28].try_into().ok()?,
        chaddr: payload[28..44].try_into().ok()?,
        message_type: 0,
        dns: Vec::new(),
        routes121: None,
        routes249: None,
        domain_name: None,
        search_domains: None,
        max_message_size: None,
        client_id: None,
        relay_agent: None,
        requested_dns: false,
        requested_wins: false,
        requested_domain: false,
        requested_search: false,
        requested_routes121: false,
        requested_routes249: false,
    };
    let mut domain_raw = None;
    let mut dns_raw: Option<Vec<u8>> = None;
    let mut message_raw: Option<Vec<u8>> = None;
    let mut max_raw: Option<Vec<u8>> = None;
    let mut requested_raw: Option<Vec<u8>> = None;
    let mut client_raw: Option<Vec<u8>> = None;
    let mut relay_raw: Option<Vec<u8>> = None;
    let mut search_raw: Option<Vec<u8>> = None;
    let mut routes121_raw: Option<Vec<u8>> = None;
    let mut routes249_raw: Option<Vec<u8>> = None;
    let mut offset = 240;
    let mut end = false;
    while offset < payload.len() {
        let kind = payload[offset];
        offset += 1;
        if kind == 0 {
            continue;
        }
        if kind == 255 {
            end = true;
            break;
        }
        if offset >= payload.len() {
            return None;
        }
        let length = usize::from(payload[offset]);
        offset += 1;
        if offset + length > payload.len() {
            return None;
        }
        let value = &payload[offset..offset + length];
        match kind {
            6 => {
                dns_raw
                    .get_or_insert_with(Vec::new)
                    .extend_from_slice(value);
            }
            15 => {
                domain_raw
                    .get_or_insert_with(Vec::new)
                    .extend_from_slice(value);
            }
            55 => {
                requested_raw
                    .get_or_insert_with(Vec::new)
                    .extend_from_slice(value);
            }
            53 => {
                message_raw
                    .get_or_insert_with(Vec::new)
                    .extend_from_slice(value);
            }
            57 => {
                max_raw
                    .get_or_insert_with(Vec::new)
                    .extend_from_slice(value);
            }
            119 => {
                search_raw
                    .get_or_insert_with(Vec::new)
                    .extend_from_slice(value);
            }
            121 => {
                routes121_raw
                    .get_or_insert_with(Vec::new)
                    .extend_from_slice(value);
            }
            249 => {
                routes249_raw
                    .get_or_insert_with(Vec::new)
                    .extend_from_slice(value);
            }
            61 => {
                client_raw
                    .get_or_insert_with(Vec::new)
                    .extend_from_slice(value);
            }
            82 => {
                relay_raw
                    .get_or_insert_with(Vec::new)
                    .extend_from_slice(value);
            }
            _ => {}
        }
        offset += length;
    }
    if !end && payload.len() > 240 {
        return None;
    }
    if let Some(raw) = message_raw
        && raw.len() == 1
    {
        reply.message_type = raw[0];
    }
    if let Some(raw) = max_raw
        && raw.len() == 2
    {
        reply.max_message_size = Some(u16::from_be_bytes([raw[0], raw[1]]));
    }
    if let Some(raw) = dns_raw
        && !raw.is_empty()
        && raw.len().is_multiple_of(4)
    {
        for chunk in raw.as_chunks::<4>().0 {
            reply.dns.push(Ipv4Addr::from(*chunk));
        }
    }
    reply.domain_name = domain_raw.and_then(|raw| String::from_utf8(raw).ok());
    reply.search_domains = search_raw
        .filter(|raw| !raw.is_empty())
        .and_then(|raw| decode_dns_names(&raw));
    reply.client_id = client_raw.filter(|raw| !raw.is_empty());
    reply.relay_agent = relay_raw.filter(|raw| !raw.is_empty());
    reply.routes121 = routes121_raw.as_deref().and_then(parse_classless_routes);
    reply.routes249 = routes249_raw.as_deref().and_then(parse_classless_routes);
    if let Some(raw) = requested_raw.filter(|raw| !raw.is_empty()) {
        reply.requested_dns = raw.contains(&6);
        reply.requested_wins = raw.contains(&44);
        reply.requested_domain = raw.contains(&15);
        reply.requested_search = raw.contains(&119);
        reply.requested_routes121 = raw.contains(&121);
        reply.requested_routes249 = raw.contains(&249);
    } else {
        reply.requested_dns = true;
        reply.requested_wins = true;
        reply.requested_domain = true;
        reply.requested_search = true;
        reply.requested_routes121 = true;
        reply.requested_routes249 = true;
    }
    Some(reply)
}

#[allow(clippy::struct_excessive_bools)]
struct Dhcp4Reply {
    opcode: u8,
    xid: [u8; 4],
    htype: u8,
    hlen: u8,
    flags: u16,
    ciaddr: [u8; 4],
    giaddr: [u8; 4],
    chaddr: [u8; 16],
    message_type: u8,
    dns: Vec<Ipv4Addr>,
    routes121: Option<Vec<(Ipv4Addr, u8)>>,
    routes249: Option<Vec<(Ipv4Addr, u8)>>,
    domain_name: Option<String>,
    search_domains: Option<Vec<String>>,
    max_message_size: Option<u16>,
    client_id: Option<Vec<u8>>,
    relay_agent: Option<Vec<u8>>,
    requested_dns: bool,
    requested_wins: bool,
    requested_domain: bool,
    requested_search: bool,
    requested_routes121: bool,
    requested_routes249: bool,
}

fn dhcp4_inform(local: Ipv4Addr, xid: [u8; 4], seconds: u16, max_message_size: u16) -> Vec<u8> {
    let mut message = vec![0u8; 240];
    message[0] = 1;
    message[1] = 35;
    message[4..8].copy_from_slice(&xid);
    message[8..10].copy_from_slice(&seconds.to_be_bytes());
    message[12..16].copy_from_slice(&local.octets());
    message[236..240].copy_from_slice(&[99, 130, 83, 99]);
    message.extend_from_slice(&[53, 1, 8]);
    let requested = [121u8, 249, 6, 15, 119];
    message.push(55);
    message.push(requested.len() as u8);
    message.extend_from_slice(&requested);
    message.push(57);
    message.push(2);
    message.extend_from_slice(&max_message_size.to_be_bytes());
    message.extend_from_slice(&[61, 5, 0]);
    message.extend_from_slice(&local.octets());
    message.push(255);
    if message.len() < 300 {
        message.resize(300, 0);
    }
    message
}

fn dhcp6_push_option(payload: &mut Vec<u8>, code: u16, value: &[u8]) {
    payload.extend_from_slice(&code.to_be_bytes());
    payload.extend_from_slice(&(value.len() as u16).to_be_bytes());
    payload.extend_from_slice(value);
}

fn ndp_packet(source: Ipv6Addr, destination: Ipv6Addr, message: &[u8]) -> Vec<u8> {
    let mut packet = vec![0u8; 40 + message.len()];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(message.len() as u16).to_be_bytes());
    packet[6] = 58;
    packet[7] = 255;
    packet[8..24].copy_from_slice(&source.octets());
    packet[24..40].copy_from_slice(&destination.octets());
    packet[40..].copy_from_slice(message);
    let mut sum = checksum_add(0, &source.octets());
    sum = checksum_add(sum, &destination.octets());
    sum += ((message.len() as u32) >> 16) + ((message.len() as u32) & 0xffff);
    sum += 58;
    sum = checksum_add(sum, message);
    let checksum = checksum_finish(sum);
    packet[42..44].copy_from_slice(&checksum.to_be_bytes());
    packet
}

fn ndp_router_solicit(local: Ipv6Addr) -> Vec<u8> {
    let message = vec![133, 0, 0, 0, 0, 0, 0, 0];
    ndp_packet(local, ALL_ROUTERS, &message)
}

fn ndp_neighbor_advertise(target: Ipv6Addr, destination: Ipv6Addr, router: bool) -> Vec<u8> {
    let solicited = !destination.is_unspecified();
    let destination = if solicited { destination } else { ALL_NODES };
    let flags = (if router { 0x80 } else { 0 }) | (if solicited { 0x40 } else { 0 }) | 0x20;
    let mut message = vec![136, 0, 0, 0];
    message.extend_from_slice(&[flags, 0, 0, 0]);
    message.extend_from_slice(&target.octets());
    ndp_packet(target, destination, &message)
}

fn ipv4_packet(source: Ipv4Addr, destination: Ipv4Addr, protocol: u8, payload: &[u8]) -> Vec<u8> {
    let length = 20 + payload.len();
    let mut packet = vec![0u8; length];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(length as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = protocol;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
    let checksum = checksum_finish(checksum_add(0, &packet[..20]));
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet[20..].copy_from_slice(payload);
    packet
}

fn ipv6_packet(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    next_header: u8,
    payload: &[u8],
    hop_limit: u8,
) -> Vec<u8> {
    let mut packet = vec![0u8; 40 + payload.len()];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    packet[6] = next_header;
    packet[7] = hop_limit;
    packet[8..24].copy_from_slice(&source.octets());
    packet[24..40].copy_from_slice(&destination.octets());
    packet[40..].copy_from_slice(payload);
    packet
}

fn udp_packet(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
    hop_limit: u8,
) -> Vec<u8> {
    let source_ip = IpAddr::V4(source);
    let destination_ip = IpAddr::V4(destination);
    udp_packet_ip(
        source_ip,
        destination_ip,
        source_port,
        destination_port,
        payload,
        hop_limit,
    )
}

fn udp_packet_ip(
    source: IpAddr,
    destination: IpAddr,
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
    hop_limit: u8,
) -> Vec<u8> {
    let length = 8 + payload.len();
    let mut udp = vec![0u8; length];
    udp[0..2].copy_from_slice(&source_port.to_be_bytes());
    udp[2..4].copy_from_slice(&destination_port.to_be_bytes());
    udp[4..6].copy_from_slice(&(length as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let mut sum = 0u32;
    match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            sum = checksum_add(sum, &source.octets());
            sum = checksum_add(sum, &destination.octets());
            sum += 17;
            sum += length as u32;
            sum = checksum_add(sum, &udp);
            let checksum = checksum_finish(sum);
            udp[6..8]
                .copy_from_slice(&(if checksum == 0 { 0xffff } else { checksum }).to_be_bytes());
            ipv4_packet(source, destination, 17, &udp)
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            sum = checksum_add(sum, &source.octets());
            sum = checksum_add(sum, &destination.octets());
            sum += ((length as u32) >> 16) + ((length as u32) & 0xffff);
            sum += 17;
            sum = checksum_add(sum, &udp);
            let checksum = checksum_finish(sum);
            udp[6..8]
                .copy_from_slice(&(if checksum == 0 { 0xffff } else { checksum }).to_be_bytes());
            ipv6_packet(source, destination, 17, &udp, hop_limit)
        }
        _ => Vec::new(),
    }
}
