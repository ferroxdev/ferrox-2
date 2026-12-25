//! The typed options a `PUSH_REPLY` or `PUSH_UPDATE` carries.

use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

/// A 32- or 128-bit address with its prefix length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpPrefix {
    pub address: IpAddr,
    pub prefix_len: u8,
}

impl IpPrefix {
    #[must_use]
    pub fn masked(self) -> Self {
        match self.address {
            IpAddr::V4(address) => {
                let bits = u32::from(address);
                let mask = prefix_mask32(self.prefix_len);
                Self {
                    address: IpAddr::V4(Ipv4Addr::from(bits & mask)),
                    prefix_len: self.prefix_len,
                }
            }
            IpAddr::V6(address) => {
                let bits = u128::from(address);
                let mask = prefix_mask128(self.prefix_len);
                Self {
                    address: IpAddr::V6(Ipv6Addr::from(bits & mask)),
                    prefix_len: self.prefix_len,
                }
            }
        }
    }
}

const fn prefix_mask32(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

const fn prefix_mask128(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - prefix_len)
    }
}

/// Which push command produced the options.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PushedKind {
    #[default]
    Reply,
    Update,
}

/// One address the tunnel configures on its interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushedLocalAddress {
    pub prefix: IpPrefix,
    pub peer: Option<IpAddr>,
    pub raw: String,
}

/// One route the tunnel installs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunnelRoute {
    pub prefix: IpPrefix,
    pub gateway: Option<IpAddr>,
    pub metric: i64,
}

/// One route the push keeps outside the tunnel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExcludedRoute {
    pub name: &'static str,
    pub value: String,
    pub prefix: IpPrefix,
    pub metric: i64,
}

/// A pushed option that could not be read, kept for the endpoint to report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushedOptionError {
    pub name: &'static str,
    pub value: String,
    pub reason: &'static str,
}

/// What a `PUSH_REPLY` or `PUSH_UPDATE` asked for.
#[derive(Clone, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct PushedOptions {
    pub kind: PushedKind,
    pub continuation: u8,
    pub topology: String,
    pub tun_mtu: u32,
    pub local_addresses: Vec<PushedLocalAddress>,
    pub route_gateway: Option<IpAddr>,
    pub route_gateway_vpn: bool,
    pub routes: Vec<TunnelRoute>,
    pub excluded_routes: Vec<ExcludedRoute>,
    pub dns_lines: Vec<String>,
    pub dhcp_options: Vec<String>,
    pub block_ipv6: bool,
    pub block_outside_dns: bool,
    pub redirect_gateway: bool,
    pub redirect_private: bool,
    pub redirect_gateway_flags: Vec<String>,
    pub route_metric: Option<i64>,
    pub ping_interval: Option<Duration>,
    pub ping_restart: Option<Duration>,
    pub ping_exit: Option<Duration>,
    pub ping_timer_remote: bool,
    pub auth_token: Option<String>,
    pub auth_token_user: Option<String>,
    pub peer_id: Option<u32>,
    pub selected_cipher: Option<String>,
    pub selected_auth: Option<String>,
    pub protocol_flags: Vec<String>,
    pub key_derivation: Option<String>,
    pub explicit_exit_notify: Option<u32>,
    pub compression: Vec<(String, String)>,
    pub inactive_timeout: Option<Duration>,
    pub inactive_minimum_bytes: Option<u64>,
    pub session_timeout: Option<Duration>,
    pub setenv: Vec<(String, String)>,
    pub errors: Vec<PushedOptionError>,
}

impl std::fmt::Debug for PushedOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = f.debug_struct("PushedOptions");
        debug
            .field("kind", &self.kind)
            .field("continuation", &self.continuation)
            .field("topology", &self.topology)
            .field("tun_mtu", &self.tun_mtu)
            .field("local_addresses", &self.local_addresses)
            .field("route_gateway", &self.route_gateway)
            .field("route_gateway_vpn", &self.route_gateway_vpn)
            .field("routes", &self.routes)
            .field("excluded_routes", &self.excluded_routes)
            .field("dns_lines", &self.dns_lines)
            .field("dhcp_options", &self.dhcp_options)
            .field("block_ipv6", &self.block_ipv6)
            .field("block_outside_dns", &self.block_outside_dns)
            .field("redirect_gateway", &self.redirect_gateway)
            .field("redirect_private", &self.redirect_private)
            .field("redirect_gateway_flags", &self.redirect_gateway_flags)
            .field("route_metric", &self.route_metric)
            .field("ping_interval", &self.ping_interval)
            .field("ping_restart", &self.ping_restart)
            .field("ping_exit", &self.ping_exit)
            .field("ping_timer_remote", &self.ping_timer_remote)
            .field("auth_token", &self.auth_token)
            .field("auth_token_user", &self.auth_token_user)
            .field("peer_id", &self.peer_id)
            .field("selected_cipher", &self.selected_cipher)
            .field("selected_auth", &self.selected_auth)
            .field("protocol_flags", &self.protocol_flags)
            .field("key_derivation", &self.key_derivation)
            .field("explicit_exit_notify", &self.explicit_exit_notify)
            .field("compression", &self.compression)
            .field("inactive_timeout", &self.inactive_timeout)
            .field("inactive_minimum_bytes", &self.inactive_minimum_bytes)
            .field("session_timeout", &self.session_timeout);
        if !self.setenv.is_empty() {
            debug.field("setenv", &self.setenv);
        }
        debug.field("errors", &self.errors).finish()
    }
}

#[derive(Default)]
#[allow(clippy::struct_excessive_bools)]
struct WireOptions {
    topology: String,
    tun_mtu: u32,
    ifconfig: Option<String>,
    ifconfig_ipv6: Option<String>,
    route_gateway: Option<String>,
    route: Vec<String>,
    route_ipv6: Vec<String>,
    dns: Vec<String>,
    dhcp_options: Vec<String>,
    block_ipv6: bool,
    block_outside_dns: bool,
    redirect_gateway: bool,
    redirect_gateway_flags: Vec<String>,
    redirect_private: bool,
    route_metric: Option<i64>,
    ping_interval: Option<Duration>,
    ping_restart: Option<Duration>,
    ping_exit: Option<Duration>,
    timeout_action: u8,
    ping_timer_remote: bool,
    auth_token: Option<String>,
    auth_token_user: Option<String>,
    peer_id: Option<u32>,
    selected_cipher: Option<String>,
    selected_auth: Option<String>,
    protocol_flags: Vec<String>,
    key_derivation: Option<String>,
    explicit_exit_notify: Option<u32>,
    compression: Vec<(String, String)>,
    inactive_timeout: Option<Duration>,
    inactive_minimum_bytes: Option<u64>,
    session_timeout: Option<Duration>,
    setenv: Vec<(String, String)>,
}

const TIMEOUT_ACTION_RESTART: u8 = 1;
const TIMEOUT_ACTION_EXIT: u8 = 2;
const PEER_ID_MAX: u32 = (1 << 24) - 1;
const OPTION_LINE_MAX_PARAMETERS: usize = 16;
const OPTION_LINE_BORROWED_PARAMETERS: usize = 8;
const OPTION_NAME_MAX: usize = 20;

#[allow(clippy::large_enum_variant)]
enum OptionLine<'a> {
    Borrowed {
        values: [&'a str; OPTION_LINE_BORROWED_PARAMETERS],
        len: usize,
    },
    Owned(Vec<Cow<'a, str>>),
}

impl OptionLine<'_> {
    fn len(&self) -> usize {
        match self {
            Self::Borrowed { len, .. } => *len,
            Self::Owned(values) => values.len(),
        }
    }

    fn get(&self, index: usize) -> Option<&str> {
        match self {
            Self::Borrowed { values, len } => (index < *len).then(|| values[index]),
            Self::Owned(values) => values.get(index).map(Cow::as_ref),
        }
    }
}

fn option_value<'a>(parameters: &'a OptionLine<'_>) -> Cow<'a, str> {
    match parameters.len() {
        0 | 1 => Cow::Borrowed(""),
        2 => Cow::Borrowed(parameters.get(1).unwrap_or("")),
        3 => {
            let first = parameters.get(1).unwrap_or("");
            let second = parameters.get(2).unwrap_or("");
            let mut joined = String::with_capacity(first.len() + 1 + second.len());
            joined.push_str(first);
            joined.push(' ');
            joined.push_str(second);
            Cow::Owned(joined)
        }
        len => {
            let capacity = (1..len)
                .map(|index| parameters.get(index).map_or(0, str::len))
                .sum::<usize>()
                + len.saturating_sub(2);
            let mut joined = String::with_capacity(capacity);
            for index in 1..len {
                if index > 1 {
                    joined.push(' ');
                }
                joined.push_str(parameters.get(index).unwrap_or(""));
            }
            Cow::Owned(joined)
        }
    }
}

impl PushedOptions {
    /// Read a `PUSH_REPLY` or `PUSH_UPDATE`; `remote_host` resolves `remote_host`
    /// route gateways.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn parse(payload: &str, remote_host: Option<IpAddr>) -> Option<Self> {
        let payload = payload.trim_matches('\0').trim();
        let mut parts = payload.split(',');
        let command = parts.next()?.trim();
        let kind = if command.eq_ignore_ascii_case("PUSH_REPLY") {
            PushedKind::Reply
        } else if command.eq_ignore_ascii_case("PUSH_UPDATE") {
            PushedKind::Update
        } else {
            return None;
        };
        let mut wire = WireOptions::default();
        let mut continuation = 0u8;
        for line in parts.map(str::trim).filter(|option| !option.is_empty()) {
            let Some(parameters) = parse_option_line(line) else {
                continue;
            };
            let raw_name = parameters.get(0).unwrap_or("");
            let mut lowered;
            let owned_lower;
            let name: &str = if raw_name.bytes().any(|byte| byte.is_ascii_uppercase()) {
                if raw_name.is_ascii() && raw_name.len() <= OPTION_NAME_MAX {
                    lowered = [0u8; OPTION_NAME_MAX];
                    for (slot, byte) in lowered.iter_mut().zip(raw_name.bytes()) {
                        *slot = byte.to_ascii_lowercase();
                    }
                    unsafe { std::str::from_utf8_unchecked(&lowered[..raw_name.len()]) }
                } else {
                    owned_lower = raw_name.to_ascii_lowercase();
                    &owned_lower
                }
            } else {
                raw_name
            };
            let value = option_value(&parameters);
            match name {
                "topology" => {
                    if !value.is_empty() {
                        wire.topology = value.into_owned();
                    }
                }
                "tun-mtu" => {
                    let mtu = positive_integer(&value);
                    if mtu > 0 {
                        wire.tun_mtu = mtu;
                    }
                }
                "ifconfig" => {
                    if !value.is_empty() {
                        wire.ifconfig = Some(value.into_owned());
                    }
                }
                "ifconfig-ipv6" => {
                    if !value.is_empty() {
                        wire.ifconfig_ipv6 = Some(value.into_owned());
                    }
                }
                "route" => {
                    if !value.is_empty() {
                        wire.route.push(value.into_owned());
                    }
                }
                "route-gateway" => {
                    if !value.is_empty() {
                        wire.route_gateway = Some(value.into_owned());
                    }
                }
                "route-ipv6" => {
                    if !value.is_empty() {
                        wire.route_ipv6.push(value.into_owned());
                    }
                }
                "dns" => {
                    if !value.is_empty() {
                        wire.dns.push(value.into_owned());
                    }
                }
                "dhcp-option" => {
                    if !value.is_empty() {
                        wire.dhcp_options.push(value.into_owned());
                    }
                }
                "block-ipv6" => wire.block_ipv6 = true,
                "block-outside-dns" => wire.block_outside_dns = true,
                "redirect-gateway" => {
                    wire.redirect_gateway = true;
                    if !value.is_empty() {
                        wire.redirect_gateway_flags =
                            value.split_whitespace().map(str::to_owned).collect();
                    }
                }
                "redirect-private" => {
                    wire.redirect_private = true;
                    if !value.is_empty() {
                        wire.redirect_gateway_flags =
                            value.split_whitespace().map(str::to_owned).collect();
                    }
                }
                "route-metric" => {
                    if !value.is_empty() {
                        wire.route_metric = Some(i64::from(positive_integer(&value)));
                    }
                }
                "ping" => {
                    if !value.is_empty() {
                        wire.ping_interval = Some(seconds(&value));
                    }
                }
                "ping-restart" => {
                    if !value.is_empty() {
                        wire.ping_restart = Some(seconds(&value));
                        wire.timeout_action = TIMEOUT_ACTION_RESTART;
                    }
                }
                "ping-exit" => {
                    if !value.is_empty() {
                        wire.ping_exit = Some(seconds(&value));
                        wire.timeout_action = TIMEOUT_ACTION_EXIT;
                    }
                }
                "ping-timer-rem" => wire.ping_timer_remote = true,
                "auth-token" => {
                    wire.auth_token = if value.is_empty() {
                        None
                    } else {
                        Some(value.into_owned())
                    };
                }
                "auth-token-user" => {
                    wire.auth_token_user = if value.is_empty() {
                        None
                    } else {
                        Some(value.into_owned())
                    };
                }
                "peer-id" => {
                    if let Ok(peer_id) = value.trim().parse::<u32>()
                        && peer_id <= PEER_ID_MAX
                    {
                        wire.peer_id = Some(peer_id);
                    }
                }
                "cipher" => {
                    if !value.is_empty() {
                        wire.selected_cipher = Some(value.into_owned());
                    }
                }
                "auth" => {
                    if !value.is_empty() {
                        wire.selected_auth = Some(value.into_owned());
                    }
                }
                "protocol-flags" => {
                    if !value.is_empty() {
                        wire.protocol_flags = value.split_whitespace().map(str::to_owned).collect();
                    }
                }
                "key-derivation" => {
                    if !value.is_empty() {
                        wire.key_derivation = Some(value.trim().to_ascii_lowercase());
                    }
                }
                "explicit-exit-notify" => {
                    wire.explicit_exit_notify = Some(if value.is_empty() {
                        1
                    } else {
                        positive_integer(&value)
                    });
                }
                "compress" | "lzo" => {
                    wire.compression
                        .push((name.to_owned(), value.trim().to_owned()));
                }
                "inactive" => {
                    let mut fields = value.split_whitespace();
                    if let Some(first) = fields.next() {
                        wire.inactive_timeout = Some(seconds(first));
                        if let Some(minimum) = fields.next()
                            && let Some(minimum) = parse_decimal_whole(minimum)
                            && minimum > 0
                        {
                            wire.inactive_minimum_bytes = Some(minimum as u64);
                        }
                    }
                }
                "setenv" => {
                    let mut fields = value.split_whitespace();
                    if let (Some(key), Some(value)) = (fields.next(), fields.next()) {
                        wire.setenv.push((key.to_owned(), value.to_owned()));
                    }
                }
                "session-timeout" => {
                    if !value.is_empty() {
                        wire.session_timeout = Some(seconds(&value));
                    }
                }
                "push-continuation" => {
                    if let Some(value) = parse_decimal_whole(&value)
                        && (0..=2).contains(&value)
                    {
                        continuation = value as u8;
                    }
                }
                _ => {}
            }
        }
        Some(finalize(kind, continuation, wire, remote_host))
    }

    /// Reject the continuation count in favour of the next segment.
    #[must_use]
    pub fn has_more_segments(&self) -> bool {
        self.continuation != 0
    }
}

#[allow(clippy::too_many_lines)]
fn finalize(
    kind: PushedKind,
    continuation: u8,
    wire: WireOptions,
    remote_host: Option<IpAddr>,
) -> PushedOptions {
    let mut options = PushedOptions {
        kind,
        continuation,
        topology: wire.topology,
        tun_mtu: wire.tun_mtu,
        route_gateway_vpn: false,
        dns_lines: wire.dns,
        dhcp_options: wire.dhcp_options,
        block_ipv6: wire.block_ipv6,
        block_outside_dns: wire.block_outside_dns,
        redirect_gateway: wire.redirect_gateway,
        redirect_private: wire.redirect_private,
        redirect_gateway_flags: wire.redirect_gateway_flags,
        route_metric: wire.route_metric,
        ping_interval: wire.ping_interval,
        ping_restart: wire.ping_restart,
        ping_exit: wire.ping_exit,
        ping_timer_remote: wire.ping_timer_remote,
        auth_token: wire.auth_token,
        auth_token_user: wire.auth_token_user,
        peer_id: wire.peer_id,
        selected_cipher: wire.selected_cipher,
        selected_auth: wire.selected_auth,
        protocol_flags: wire.protocol_flags,
        key_derivation: wire.key_derivation,
        explicit_exit_notify: wire.explicit_exit_notify,
        compression: wire.compression,
        inactive_timeout: wire.inactive_timeout,
        inactive_minimum_bytes: wire.inactive_minimum_bytes,
        session_timeout: wire.session_timeout,
        setenv: wire.setenv,
        ..PushedOptions::default()
    };
    if wire.timeout_action == TIMEOUT_ACTION_RESTART {
        options.ping_exit = None;
    } else if wire.timeout_action == TIMEOUT_ACTION_EXIT {
        options.ping_restart = None;
    }
    if let Some(raw) = wire.ifconfig {
        let raw = raw.trim();
        if !raw.is_empty() {
            match parse_ifconfig(raw, &options.topology) {
                Ok((prefix, peer)) => options.local_addresses.push(PushedLocalAddress {
                    prefix,
                    peer,
                    raw: raw.to_owned(),
                }),
                Err(reason) => options.errors.push(PushedOptionError {
                    name: "ifconfig",
                    value: raw.to_owned(),
                    reason,
                }),
            }
        }
    }
    if let Some(raw) = wire.ifconfig_ipv6 {
        let raw = raw.trim();
        if !raw.is_empty() {
            match parse_ifconfig_ipv6(raw) {
                Ok((prefix, peer)) => options.local_addresses.push(PushedLocalAddress {
                    prefix,
                    peer: Some(peer),
                    raw: raw.to_owned(),
                }),
                Err(reason) => options.errors.push(PushedOptionError {
                    name: "ifconfig-ipv6",
                    value: raw.to_owned(),
                    reason,
                }),
            }
        }
    }
    if let Some(raw) = wire.route_gateway {
        let raw = raw.trim();
        if let Some(first) = raw.split_whitespace().next() {
            if first.eq_ignore_ascii_case("vpn_gateway") {
                options.route_gateway_vpn = true;
            } else {
                match first.parse::<IpAddr>() {
                    Ok(gateway) => options.route_gateway = Some(gateway),
                    Err(_) => options.errors.push(PushedOptionError {
                        name: "route-gateway",
                        value: raw.to_owned(),
                        reason: "invalid pushed route-gateway",
                    }),
                }
            }
        }
    }
    for raw in wire.route {
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        match parse_ipv4_route(raw, remote_host) {
            Ok(route) if route.excluded => options.excluded_routes.push(ExcludedRoute {
                name: "route",
                value: raw.to_owned(),
                prefix: route.prefix,
                metric: route.metric,
            }),
            Ok(route) => options.routes.push(TunnelRoute {
                prefix: route.prefix,
                gateway: route.gateway,
                metric: route.metric,
            }),
            Err(reason) => options.errors.push(PushedOptionError {
                name: "route",
                value: raw.to_owned(),
                reason,
            }),
        }
    }
    for raw in wire.route_ipv6 {
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        match parse_ipv6_route(raw, remote_host) {
            Ok(route) if route.excluded => options.excluded_routes.push(ExcludedRoute {
                name: "route-ipv6",
                value: raw.to_owned(),
                prefix: route.prefix,
                metric: route.metric,
            }),
            Ok(route) => options.routes.push(TunnelRoute {
                prefix: route.prefix,
                gateway: route.gateway,
                metric: route.metric,
            }),
            Err(reason) => options.errors.push(PushedOptionError {
                name: "route-ipv6",
                value: raw.to_owned(),
                reason,
            }),
        }
    }
    options
}

#[derive(Clone, Copy)]
struct ParsedRoute {
    prefix: IpPrefix,
    gateway: Option<IpAddr>,
    metric: i64,
    excluded: bool,
}

struct Fields<'a, const N: usize> {
    values: [&'a str; N],
    len: usize,
}

impl<'a, const N: usize> Fields<'a, N> {
    fn new(value: &'a str) -> Self {
        let mut values = [""; N];
        let mut len = 0usize;
        for token in value.split_whitespace() {
            if len < N {
                values[len] = token;
                len += 1;
            } else {
                len = N;
                break;
            }
        }
        Self { values, len }
    }

    fn len(&self) -> usize {
        self.len
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn at(&self, index: usize) -> &'a str {
        self.values[index]
    }
}

fn parse_ipv4_route(row: &str, remote_host: Option<IpAddr>) -> Result<ParsedRoute, &'static str> {
    let tokens = Fields::<3>::new(row);
    if tokens.is_empty() {
        return Err("empty route");
    }
    let mut next = 1;
    let prefix = if tokens.at(0).contains('/') {
        parse_ipv4_prefix(tokens.at(0))?
    } else {
        let address: Ipv4Addr = tokens
            .at(0)
            .parse()
            .map_err(|_| "parse route destination")?;
        let mut bits = 32u8;
        if tokens.len() >= 2
            && let Some(mask_bits) = parse_dotted_ipv4_mask(tokens.at(1))
        {
            bits = mask_bits;
            next = 2;
        }
        IpPrefix {
            address: IpAddr::V4(address),
            prefix_len: bits,
        }
    };
    let mut gateway = None;
    let mut metric = 0;
    let mut excluded = false;
    if tokens.len() > next {
        if let Some(value) = parse_decimal_whole(tokens.at(next)) {
            metric = value;
            next += 1;
        } else {
            let parsed = parse_route_gateway(tokens.at(next), remote_host, true)?;
            gateway = parsed.0;
            excluded = parsed.1;
            next += 1;
        }
    }
    if tokens.len() > next {
        metric = parse_decimal_whole(tokens.at(next)).ok_or("parse route metric")?;
    }
    Ok(ParsedRoute {
        prefix,
        gateway,
        metric,
        excluded,
    })
}

fn parse_ipv6_route(row: &str, remote_host: Option<IpAddr>) -> Result<ParsedRoute, &'static str> {
    let tokens = Fields::<3>::new(row);
    if tokens.is_empty() {
        return Err("empty route-ipv6");
    }
    let prefix = parse_ipv6_prefix(tokens.at(0))?.masked();
    let mut next = 1;
    let mut gateway = None;
    let mut metric = 0;
    let mut excluded = false;
    if tokens.len() > next {
        if let Some(value) = parse_decimal_whole(tokens.at(next)) {
            metric = value;
            next += 1;
        } else {
            let parsed = parse_route_gateway(tokens.at(next), remote_host, false)?;
            gateway = parsed.0;
            excluded = parsed.1;
            next += 1;
        }
    }
    if tokens.len() > next {
        metric = parse_decimal_whole(tokens.at(next)).ok_or("parse route-ipv6 metric")?;
    }
    Ok(ParsedRoute {
        prefix,
        gateway,
        metric,
        excluded,
    })
}

fn parse_route_gateway(
    token: &str,
    remote_host: Option<IpAddr>,
    ipv4: bool,
) -> Result<(Option<IpAddr>, bool), &'static str> {
    let token = token.trim();
    if token.is_empty() || token.eq_ignore_ascii_case("vpn_gateway") {
        return Ok((None, false));
    }
    if token.eq_ignore_ascii_case("remote_host") {
        return match remote_host {
            Some(host) if host.is_ipv4() == ipv4 => Ok((Some(host), false)),
            _ => Ok((None, false)),
        };
    }
    if token.eq_ignore_ascii_case("net_gateway") || token.eq_ignore_ascii_case("dhcp") {
        return Ok((None, true));
    }
    let gateway: IpAddr = token.parse().map_err(|_| "parse route gateway")?;
    if gateway.is_ipv4() != ipv4 {
        return Err(if ipv4 {
            "ipv4 route gateway expected"
        } else {
            "ipv6 route gateway expected"
        });
    }
    Ok((Some(gateway), false))
}

fn parse_ifconfig(row: &str, topology: &str) -> Result<(IpPrefix, Option<IpAddr>), &'static str> {
    let row = row.trim();
    if row.is_empty() {
        return Err("empty ifconfig");
    }
    if row.contains('/') {
        return parse_ipv4_prefix(row).map(|prefix| (prefix, None));
    }
    let tokens = Fields::<3>::new(row);
    if tokens.len() != 2 {
        return Err("invalid ifconfig");
    }
    let local: Ipv4Addr = tokens.at(0).parse().map_err(|_| "parse ifconfig local")?;
    let mask = parse_dotted_ipv4_mask(tokens.at(1));
    let raw_topology = topology.trim();
    let subnet = if raw_topology.is_empty() {
        mask.is_some()
    } else if raw_topology.eq_ignore_ascii_case("subnet") {
        true
    } else if raw_topology.eq_ignore_ascii_case("p2p") || raw_topology.eq_ignore_ascii_case("net30")
    {
        false
    } else {
        return Err("unsupported topology");
    };
    if subnet {
        let bits = mask.ok_or("ifconfig subnet topology requires dotted-quad netmask")?;
        Ok((
            IpPrefix {
                address: IpAddr::V4(local),
                prefix_len: bits,
            },
            None,
        ))
    } else {
        let peer: Ipv4Addr = tokens.at(1).parse().map_err(|_| "parse ifconfig peer")?;
        let prefix_len = if raw_topology.eq_ignore_ascii_case("p2p") {
            32
        } else {
            30
        };
        let peer = if mask.is_some_and(|bits| bits < 32) {
            None
        } else {
            Some(IpAddr::V4(peer))
        };
        Ok((
            IpPrefix {
                address: IpAddr::V4(local),
                prefix_len,
            },
            peer,
        ))
    }
}

fn parse_ifconfig_ipv6(row: &str) -> Result<(IpPrefix, IpAddr), &'static str> {
    let tokens = Fields::<3>::new(row);
    if tokens.len() != 2 {
        return Err("ifconfig-ipv6 expects a local and a remote endpoint");
    }
    let prefix = parse_ipv6_prefix(tokens.at(0))?;
    if !(64..=124).contains(&prefix.prefix_len) {
        return Err("ifconfig-ipv6 netbits must be between 64 and 124");
    }
    let remote: Ipv6Addr = tokens.at(1).parse().map_err(|_| "parse ipv6 address")?;
    Ok((prefix, IpAddr::V6(remote)))
}

fn parse_ipv4_prefix(token: &str) -> Result<IpPrefix, &'static str> {
    if let Some((address, bits)) = token.split_once('/') {
        let address: Ipv4Addr = address.parse().map_err(|_| "parse route destination")?;
        let bits = parse_decimal_whole(bits).ok_or("invalid ipv4 prefix bits")?;
        if !(0..=32).contains(&bits) {
            return Err("invalid ipv4 prefix bits");
        }
        Ok(IpPrefix {
            address: IpAddr::V4(address),
            prefix_len: bits as u8,
        })
    } else {
        let address: Ipv4Addr = token.parse().map_err(|_| "parse route destination")?;
        Ok(IpPrefix {
            address: IpAddr::V4(address),
            prefix_len: 32,
        })
    }
}

fn parse_ipv6_prefix(token: &str) -> Result<IpPrefix, &'static str> {
    let (address, prefix_len) = if let Some((address, bits)) = token.split_once('/') {
        let bits = if bits.is_empty() {
            0
        } else {
            parse_decimal_whole(bits).ok_or("invalid ipv6 prefix")?
        };
        if !(0..=128).contains(&bits) {
            return Err("invalid ipv6 prefix");
        }
        (address, bits as u8)
    } else {
        (token, 64)
    };
    let address: Ipv6Addr = address.parse().map_err(|_| "parse ipv6 address")?;
    Ok(IpPrefix {
        address: IpAddr::V6(address),
        prefix_len,
    })
}

fn parse_decimal_whole(token: &str) -> Option<i64> {
    let bytes = token.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let start = usize::from(bytes[0] == b'+' || bytes[0] == b'-');
    if start == bytes.len() || !bytes[start..].iter().all(u8::is_ascii_digit) {
        return None;
    }
    token.parse::<i64>().ok()
}

fn positive_integer(value: &str) -> u32 {
    let text = value.trim_start_matches([' ', '\t', '\n', '\u{0b}', '\u{0c}', '\r']);
    let bytes = text.as_bytes();
    let mut end = 0;
    if end < bytes.len() && (bytes[end] == b'+' || bytes[end] == b'-') {
        end += 1;
    }
    let digit_start = end;
    while end < bytes.len() && bytes[end].is_ascii_digit() {
        end += 1;
    }
    if end == digit_start {
        return 0;
    }
    let parsed = text[..end]
        .parse::<i64>()
        .unwrap_or_else(|_| if bytes[0] == b'-' { i64::MIN } else { i64::MAX });
    let truncated = parsed as i32;
    if truncated < 0 { 0 } else { truncated as u32 }
}

fn seconds(value: &str) -> Duration {
    Duration::from_secs(u64::from(positive_integer(value)))
}

fn parse_dotted_ipv4_mask(token: &str) -> Option<u8> {
    let address: Ipv4Addr = token.parse().ok()?;
    let bits = u32::from(address);
    let ones = bits.count_ones();
    (bits == prefix_mask32(ones as u8)).then_some(ones as u8)
}

fn parse_option_line(line: &str) -> Option<OptionLine<'_>> {
    let bytes = line.as_bytes();
    if line.is_ascii()
        && !bytes
            .iter()
            .any(|byte| matches!(*byte, b'"' | b'\'' | b'\\'))
    {
        let mut values = [""; OPTION_LINE_BORROWED_PARAMETERS];
        let mut len = 0usize;
        let mut index = 0usize;
        while index < bytes.len() && len < OPTION_LINE_BORROWED_PARAMETERS {
            while index < bytes.len() && is_option_space(bytes[index]) {
                index += 1;
            }
            if index >= bytes.len() || bytes[index] == b';' || bytes[index] == b'#' {
                break;
            }
            let start = index;
            while index < bytes.len() && !is_option_space(bytes[index]) {
                index += 1;
            }
            values[len] = &line[start..index];
            len += 1;
        }
        if len == OPTION_LINE_BORROWED_PARAMETERS {
            let mut rest = index;
            while rest < bytes.len() && is_option_space(bytes[rest]) {
                rest += 1;
            }
            if rest < bytes.len() && bytes[rest] != b';' && bytes[rest] != b'#' {
                return parse_option_line_escaped(line).map(OptionLine::Owned);
            }
        }
        return (len != 0).then_some(OptionLine::Borrowed { values, len });
    }
    parse_option_line_escaped(line).map(OptionLine::Owned)
}

fn parse_option_line_escaped(line: &str) -> Option<Vec<Cow<'_, str>>> {
    let bytes = line.as_bytes();
    let mut parameters = Vec::with_capacity(4);
    let mut parameter = String::new();
    let mut state = 0u8;
    let mut backslash = false;
    for index in 0..=bytes.len() {
        let character = if index < bytes.len() { bytes[index] } else { 0 };
        if !backslash && character == b'\\' && state != 4 {
            backslash = true;
            continue;
        }
        if backslash && character != b'\\' && character != b'"' && !is_option_space(character) {
            return None;
        }
        let mut stored = 0u8;
        match state {
            0 => {
                if is_option_space(character) {
                    // still between parameters
                } else if character == b';' || character == b'#' {
                    break;
                } else if !backslash && character == b'"' {
                    state = 1;
                } else if !backslash && character == b'\'' {
                    state = 4;
                } else {
                    stored = character;
                    state = 2;
                }
            }
            2 => {
                if !backslash && is_option_space(character) {
                    state = 3;
                } else {
                    stored = character;
                }
            }
            1 => {
                if !backslash && character == b'"' {
                    state = 3;
                } else {
                    stored = character;
                }
            }
            4 => {
                if character == b'\'' {
                    state = 3;
                } else {
                    stored = character;
                }
            }
            _ => {}
        }
        if state == 3 {
            parameters.push(Cow::Owned(std::mem::take(&mut parameter)));
            state = 0;
            if parameters.len() >= OPTION_LINE_MAX_PARAMETERS {
                break;
            }
        }
        backslash = false;
        if stored != 0 {
            parameter.push(char::from(stored));
        }
    }
    if state != 0 || parameters.is_empty() {
        return None;
    }
    Some(parameters)
}

const fn is_option_space(character: u8) -> bool {
    matches!(character, 0 | b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_push_reply_yields_its_addresses_routes_and_scalars() {
        let options = PushedOptions::parse(
            "PUSH_REPLY,route 10.8.0.0/24,topology net30,ping 10,ping-restart 60,\
             ifconfig 10.8.0.6 10.8.0.5,peer-id 0,cipher AES-256-GCM",
            None,
        )
        .unwrap();
        assert_eq!(options.kind, PushedKind::Reply);
        assert!(!options.has_more_segments());
        assert_eq!(options.topology, "net30");
        assert_eq!(options.ping_interval, Some(Duration::from_secs(10)));
        assert_eq!(options.ping_restart, Some(Duration::from_secs(60)));
        assert_eq!(options.ping_exit, None);
        assert_eq!(options.peer_id, Some(0));
        assert_eq!(options.selected_cipher.as_deref(), Some("AES-256-GCM"));
        assert_eq!(
            options.local_addresses,
            [PushedLocalAddress {
                prefix: IpPrefix {
                    address: IpAddr::V4(Ipv4Addr::new(10, 8, 0, 6)),
                    prefix_len: 30,
                },
                peer: Some(IpAddr::V4(Ipv4Addr::new(10, 8, 0, 5))),
                raw: "10.8.0.6 10.8.0.5".to_owned(),
            }]
        );
        assert_eq!(
            options.routes,
            [TunnelRoute {
                prefix: IpPrefix {
                    address: IpAddr::V4(Ipv4Addr::new(10, 8, 0, 0)),
                    prefix_len: 24,
                },
                gateway: None,
                metric: 0,
            }]
        );
        assert_eq!(options.errors.len(), 0);
    }

    #[test]
    fn subnet_topology_takes_its_mask_and_has_no_peer() {
        let options = PushedOptions::parse(
            "PUSH_REPLY,topology subnet,ifconfig 10.8.0.6 255.255.255.255",
            None,
        )
        .unwrap();
        assert_eq!(
            options.local_addresses,
            [PushedLocalAddress {
                prefix: IpPrefix {
                    address: IpAddr::V4(Ipv4Addr::new(10, 8, 0, 6)),
                    prefix_len: 32,
                },
                peer: None,
                raw: "10.8.0.6 255.255.255.255".to_owned(),
            }]
        );
    }

    #[test]
    fn an_empty_topology_infers_subnet_from_a_mask_and_net30_from_a_peer() {
        let subnet =
            PushedOptions::parse("PUSH_REPLY,ifconfig 10.8.0.6 255.255.255.255", None).unwrap();
        assert_eq!(subnet.local_addresses[0].prefix.prefix_len, 32);
        assert_eq!(subnet.local_addresses[0].peer, None);
        let net30 = PushedOptions::parse("PUSH_REPLY,ifconfig 10.8.0.6 10.8.0.5", None).unwrap();
        assert_eq!(net30.local_addresses[0].prefix.prefix_len, 30);
        assert_eq!(
            net30.local_addresses[0].peer,
            Some(IpAddr::V4(Ipv4Addr::new(10, 8, 0, 5)))
        );
    }

    #[test]
    fn p2p_topology_is_a_host_prefix() {
        let options =
            PushedOptions::parse("PUSH_REPLY,topology p2p,ifconfig 10.8.0.6 10.8.0.5", None)
                .unwrap();
        assert_eq!(options.local_addresses[0].prefix.prefix_len, 32);
        assert_eq!(
            options.local_addresses[0].peer,
            Some(IpAddr::V4(Ipv4Addr::new(10, 8, 0, 5)))
        );
    }

    #[test]
    fn an_unknown_topology_records_an_ifconfig_error() {
        let options =
            PushedOptions::parse("PUSH_REPLY,topology star,ifconfig 10.8.0.6 10.8.0.5", None)
                .unwrap();
        assert_eq!(options.local_addresses.len(), 0);
        assert_eq!(options.errors.len(), 1);
        assert_eq!(options.errors[0].name, "ifconfig");
        assert_eq!(options.errors[0].reason, "unsupported topology");
    }

    #[test]
    fn ifconfig_ipv6_needs_a_prefix_between_64_and_124() {
        let valid =
            PushedOptions::parse("PUSH_REPLY,ifconfig-ipv6 fd00::1/64 fd00::2", None).unwrap();
        assert_eq!(valid.local_addresses.len(), 1);
        assert_eq!(
            valid.local_addresses[0].prefix,
            IpPrefix {
                address: IpAddr::V6(Ipv6Addr::from(
                    0xfd00_0000_0000_0000_0000_0000_0000_0001u128
                )),
                prefix_len: 64,
            }
        );
        assert_eq!(
            valid.local_addresses[0].peer,
            Some(IpAddr::V6(Ipv6Addr::from(
                0xfd00_0000_0000_0000_0000_0000_0000_0002u128
            )))
        );
        assert_eq!(valid.errors.len(), 0);
        let invalid =
            PushedOptions::parse("PUSH_REPLY,ifconfig-ipv6 fd00::1/60 fd00::2", None).unwrap();
        assert_eq!(invalid.local_addresses.len(), 0);
        assert_eq!(invalid.errors.len(), 1);
        assert_eq!(invalid.errors[0].name, "ifconfig-ipv6");
    }

    #[test]
    fn routes_take_a_gateway_metric_and_mask() {
        let options = PushedOptions::parse(
            "PUSH_REPLY,route 10.0.0.0/16 10.8.0.1 5,route 10.1.0.0/16 7,\
             route 10.2.0.0/8 net_gateway,route-gateway 10.8.0.1",
            None,
        )
        .unwrap();
        assert_eq!(
            options.route_gateway,
            Some(IpAddr::V4(Ipv4Addr::new(10, 8, 0, 1)))
        );
        assert_eq!(
            options.routes,
            [
                TunnelRoute {
                    prefix: IpPrefix {
                        address: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
                        prefix_len: 16,
                    },
                    gateway: Some(IpAddr::V4(Ipv4Addr::new(10, 8, 0, 1))),
                    metric: 5,
                },
                TunnelRoute {
                    prefix: IpPrefix {
                        address: IpAddr::V4(Ipv4Addr::new(10, 1, 0, 0)),
                        prefix_len: 16,
                    },
                    gateway: None,
                    metric: 7,
                },
            ]
        );
        assert_eq!(
            options.excluded_routes,
            [ExcludedRoute {
                name: "route",
                value: "10.2.0.0/8 net_gateway".to_owned(),
                prefix: IpPrefix {
                    address: IpAddr::V4(Ipv4Addr::new(10, 2, 0, 0)),
                    prefix_len: 8,
                },
                metric: 0,
            }]
        );
    }

    #[test]
    fn ipv6_routes_mask_their_host_bits_and_carry_gateways() {
        let remote = IpAddr::V6(Ipv6Addr::from(
            0x2001_0db8_0000_0000_0000_0000_0000_0001u128,
        ));
        let options = PushedOptions::parse(
            "PUSH_REPLY,route-ipv6 2001:db8::1234/32 remote_host 3,route-ipv6 2001:db8:1::/48 net_gateway",
            Some(remote),
        )
        .unwrap();
        assert_eq!(
            options.routes,
            [TunnelRoute {
                prefix: IpPrefix {
                    address: IpAddr::V6(Ipv6Addr::from(
                        0x2001_0db8_0000_0000_0000_0000_0000_0000u128
                    )),
                    prefix_len: 32,
                },
                gateway: Some(remote),
                metric: 3,
            }]
        );
        assert_eq!(options.excluded_routes.len(), 1);
        assert_eq!(options.excluded_routes[0].name, "route-ipv6");
        assert_eq!(options.excluded_routes[0].metric, 0);
    }

    #[test]
    fn a_bad_route_records_an_error_and_other_options_survive() {
        let options = PushedOptions::parse(
            "PUSH_REPLY,route nonsense,ping 5,route 10.0.0.0/8 bogus",
            None,
        )
        .unwrap();
        assert_eq!(options.ping_interval, Some(Duration::from_secs(5)));
        assert_eq!(options.routes.len(), 0);
        assert_eq!(options.errors.len(), 2);
        assert_eq!(options.errors[0].name, "route");
    }

    #[test]
    fn a_dotted_quad_mask_must_be_contiguous() {
        assert_eq!(parse_dotted_ipv4_mask("255.255.255.255"), Some(32));
        assert_eq!(parse_dotted_ipv4_mask("0.0.0.0"), Some(0));
        assert_eq!(parse_dotted_ipv4_mask("10.0.0.1"), None);
    }

    #[test]
    fn ping_restart_and_ping_exit_clear_each_other() {
        let restart =
            PushedOptions::parse("PUSH_REPLY,ping-exit 30,ping-restart 60", None).unwrap();
        assert_eq!(restart.ping_restart, Some(Duration::from_secs(60)));
        assert_eq!(restart.ping_exit, None);
        let exit = PushedOptions::parse("PUSH_REPLY,ping-restart 60,ping-exit 30", None).unwrap();
        assert_eq!(exit.ping_restart, None);
        assert_eq!(exit.ping_exit, Some(Duration::from_secs(30)));
    }

    #[test]
    fn positive_numbers_keep_the_references_atoi_quirks() {
        assert_eq!(positive_integer("10abc"), 10);
        assert_eq!(positive_integer("-5"), 0);
        assert_eq!(positive_integer(" 12"), 12);
        assert_eq!(positive_integer(""), 0);
        assert_eq!(positive_integer("+7"), 7);
        assert_eq!(positive_integer("99999999999999999999"), 0);
    }

    #[test]
    fn a_push_update_decodes_and_reports_continuations() {
        let options = PushedOptions::parse(
            "push_update,redirect-gateway def1 bypass-dhcp,ping 1,push-continuation 1",
            None,
        )
        .unwrap();
        assert_eq!(options.kind, PushedKind::Update);
        assert_eq!(options.continuation, 1);
        assert!(options.has_more_segments());
        assert!(options.redirect_gateway);
        assert_eq!(options.redirect_gateway_flags, ["def1", "bypass-dhcp"]);
        assert_eq!(options.ping_interval, Some(Duration::from_secs(1)));
    }

    #[test]
    fn scalars_carry_their_own_bounds_and_defaults() {
        let options = PushedOptions::parse(
            "PUSH_REPLY,tun-mtu 1400,peer-id 16777215,peer-id 16777216,explicit-exit-notify,\
             inactive 300 1000,session-timeout 3600,compress stub-v2,route-metric 12,\
             key-derivation TLS1.3,auth-token secret,auth-token-user dXNlcg==,block-ipv6,\
             block-outside-dns,protocol-flags cc-exit tls-ekm,redirect-private local",
            None,
        )
        .unwrap();
        assert_eq!(options.tun_mtu, 1400);
        assert_eq!(options.peer_id, Some(16_777_215));
        assert_eq!(options.explicit_exit_notify, Some(1));
        assert_eq!(options.inactive_timeout, Some(Duration::from_secs(300)));
        assert_eq!(options.inactive_minimum_bytes, Some(1000));
        assert_eq!(options.session_timeout, Some(Duration::from_secs(3600)));
        assert_eq!(
            options.compression,
            [("compress".to_owned(), "stub-v2".to_owned())]
        );
        assert_eq!(options.route_metric, Some(12));
        assert_eq!(options.key_derivation.as_deref(), Some("tls1.3"));
        assert_eq!(options.auth_token.as_deref(), Some("secret"));
        assert_eq!(options.auth_token_user.as_deref(), Some("dXNlcg=="));
        assert!(options.block_ipv6);
        assert!(options.block_outside_dns);
        assert!(options.redirect_private);
        assert_eq!(options.protocol_flags, ["cc-exit", "tls-ekm"]);
        assert_eq!(options.redirect_gateway_flags, ["local"]);
    }

    #[test]
    fn option_lines_follow_the_references_quoting_and_comment_rules() {
        let options = PushedOptions::parse(
            "PUSH_REPLY,auth-token \"two words\",auth-token-user 'single \\ backslash',\
             dns server 0 address 10.8.0.1 ; a trailing comment,\
             ping \"10\"",
            None,
        )
        .unwrap();
        assert_eq!(options.auth_token.as_deref(), Some("two words"));
        assert_eq!(
            options.auth_token_user.as_deref(),
            Some("single \\ backslash")
        );
        assert_eq!(options.dns_lines, ["server 0 address 10.8.0.1"]);
        assert_eq!(options.ping_interval, Some(Duration::from_secs(10)));
        assert!(
            PushedOptions::parse("PUSH_REPLY,auth-token \"unterminated", None)
                .unwrap()
                .auth_token
                .is_none()
        );
        assert!(
            PushedOptions::parse("PUSH_REPLY,auth-token bad\\escape", None)
                .unwrap()
                .auth_token
                .is_none()
        );
    }

    #[test]
    fn a_payload_that_is_not_a_push_command_is_none() {
        assert!(PushedOptions::parse("PUSH_REQUEST", None).is_none());
        assert!(PushedOptions::parse("", None).is_none());
        assert!(PushedOptions::parse("PUSH_REPLYx,a", None).is_none());
        assert!(PushedOptions::parse("PUSH_REPLY", None).is_some());
        assert!(PushedOptions::parse("\0PUSH_REPLY\0", None).is_some());
    }
}
