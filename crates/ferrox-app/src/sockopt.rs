use crate::json::Json;
use socket2::{Domain, Protocol, SockAddr, Socket, TcpKeepalive, Type};
use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs as _, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant};

/// The outbound half of xray's `SocketConfig`: the options an ECH DNS query puts on the
/// socket it dials. Inbound-only fields are read and left alone, as the reference leaves them.
/// The transparent spelling a socket config names, as xray's `TProxyMode` reads it.
#[allow(clippy::enum_variant_names)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub(crate) enum Tproxy {
    #[default]
    Off,
    Redirect,
    Tproxy,
}

/// xray's `AddressPortStrategy`: which half of a named edge an SRV or TXT
/// answer replaces before the socket is dialled.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub(crate) enum AddressPortStrategy {
    #[default]
    None,
    SrvPortOnly,
    SrvAddressOnly,
    SrvPortAndAddress,
    TxtPortOnly,
    TxtAddressOnly,
    TxtPortAndAddress,
}

impl AddressPortStrategy {
    fn parse(text: &str) -> Result<Self, String> {
        if text.is_empty() || text.eq_ignore_ascii_case("none") {
            Ok(Self::None)
        } else if text.eq_ignore_ascii_case("srvportonly") {
            Ok(Self::SrvPortOnly)
        } else if text.eq_ignore_ascii_case("srvaddressonly") {
            Ok(Self::SrvAddressOnly)
        } else if text.eq_ignore_ascii_case("srvportandaddress") {
            Ok(Self::SrvPortAndAddress)
        } else if text.eq_ignore_ascii_case("txtportonly") {
            Ok(Self::TxtPortOnly)
        } else if text.eq_ignore_ascii_case("txtaddressonly") {
            Ok(Self::TxtAddressOnly)
        } else if text.eq_ignore_ascii_case("txtportandaddress") {
            Ok(Self::TxtPortAndAddress)
        } else {
            Err(format!(
                "unsupported address and port strategy: {}",
                text.to_ascii_lowercase()
            ))
        }
    }

    /// The record family, and whether its port, its address, or both replace
    /// the configured edge.
    pub(crate) fn overrides(self) -> Option<(bool, bool, bool)> {
        match self {
            Self::None => None,
            Self::SrvPortOnly => Some((true, true, false)),
            Self::SrvAddressOnly => Some((true, false, true)),
            Self::SrvPortAndAddress => Some((true, true, true)),
            Self::TxtPortOnly => Some((false, true, false)),
            Self::TxtAddressOnly => Some((false, false, true)),
            Self::TxtPortAndAddress => Some((false, true, true)),
        }
    }
}

/// xray's `HappyEyeballsConfig`: the family order, the delay between starts and how many
/// attempts a TCP dial keeps in flight at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct HappyEyeballs {
    prioritize_ipv6: bool,
    interleave: u32,
    try_delay_ms: u64,
    max_concurrent: u32,
}

impl Default for HappyEyeballs {
    fn default() -> Self {
        Self {
            prioritize_ipv6: false,
            interleave: 1,
            try_delay_ms: 0,
            max_concurrent: 4,
        }
    }
}

impl HappyEyeballs {
    /// The reference races only with a nonzero delay and concurrency; either zero leaves the
    /// single-address dial in place.
    pub(crate) fn enabled(self) -> bool {
        self.try_delay_ms != 0 && self.max_concurrent != 0
    }

    /// The reference's `sortIPs`: keep one family's order and interleave the other, starting
    /// with IPv4 unless `prioritizeIPv6` asks otherwise.
    fn sort(self, addrs: &mut [SocketAddr]) {
        let v4: Vec<SocketAddr> = addrs.iter().copied().filter(SocketAddr::is_ipv4).collect();
        let v6: Vec<SocketAddr> = addrs.iter().copied().filter(SocketAddr::is_ipv6).collect();
        if v4.is_empty() || v6.is_empty() {
            return;
        }
        let mut out = Vec::with_capacity(addrs.len());
        let (mut i4, mut i6) = (0, 0);
        let mut turn = 0u32;
        let mut take4 = !self.prioritize_ipv6;
        loop {
            if take4 {
                out.push(v4[i4]);
                i4 += 1;
                if i4 == v4.len() {
                    out.extend_from_slice(&v6[i6..]);
                    break;
                }
                turn += 1;
                if turn == self.interleave {
                    take4 = false;
                    turn = 0;
                }
            } else {
                out.push(v6[i6]);
                i6 += 1;
                if i6 == v6.len() {
                    out.extend_from_slice(&v4[i4..]);
                    break;
                }
                turn += 1;
                if turn == self.interleave {
                    take4 = true;
                    turn = 0;
                }
            }
        }
        addrs.copy_from_slice(&out);
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub(crate) struct SocketOptions {
    mark: Option<i32>,
    tfo: Option<i32>,
    tproxy: Tproxy,
    domain: DomainStrategy,
    address_port: AddressPortStrategy,
    happy_eyeballs: Option<HappyEyeballs>,
    keep_alive: Option<KeepAlive>,
    keep_alive_set: bool,
    congestion: Option<String>,
    window_clamp: Option<i32>,
    user_timeout: Option<i32>,
    max_seg: Option<i32>,
    interface: Option<String>,
    v6_only: bool,
    mptcp: bool,
    custom: Vec<CustomSockopt>,
    dialer_proxy: Option<Arc<str>>,
    protect_path: Option<Arc<str>>,
    route: RouteLink,
}

/// The owning route, held weakly so the table's socket options do not keep the table alive. The
/// link is invisible to `Debug` and equality, and cloned links share the one route.
#[derive(Default)]
struct RouteLink(OnceLock<Weak<crate::proxy::RouteShared>>);

impl Clone for RouteLink {
    fn clone(&self) -> Self {
        let link = OnceLock::new();
        if let Some(route) = self.0.get() {
            let _ = link.set(route.clone());
        }
        Self(link)
    }
}

impl std::fmt::Debug for RouteLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RouteLink")
    }
}

impl PartialEq for RouteLink {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for RouteLink {}

impl std::hash::Hash for RouteLink {
    fn hash<H: std::hash::Hasher>(&self, _: &mut H) {}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum KeepAlive {
    /// Outbound sockets start from Chrome's 45-second defaults; a listener only sets what it was given.
    Enabled {
        idle: Option<u64>,
        interval: Option<u64>,
    },
    Disabled,
}

impl KeepAlive {
    fn params(self, listen: bool) -> Option<(Option<u64>, Option<u64>)> {
        match self {
            Self::Enabled { idle, interval } if listen => Some((idle, interval)),
            Self::Enabled { idle, interval } => {
                Some((Some(idle.unwrap_or(45)), Some(interval.unwrap_or(45))))
            }
            Self::Disabled => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
enum DomainStrategy {
    #[default]
    AsIs,
    UseIp,
    UseIp4,
    UseIp6,
    UseIp46,
    UseIp64,
    ForceIp4,
    ForceIp6,
    ForceIp46,
    ForceIp64,
}

impl DomainStrategy {
    fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        if text.is_empty() || text.eq_ignore_ascii_case("asis") {
            Ok(Self::AsIs)
        } else if text.eq_ignore_ascii_case("useip") || text.eq_ignore_ascii_case("forceip") {
            Ok(Self::UseIp)
        } else if text.eq_ignore_ascii_case("useipv4") {
            Ok(Self::UseIp4)
        } else if text.eq_ignore_ascii_case("useipv6") {
            Ok(Self::UseIp6)
        } else if text.eq_ignore_ascii_case("useipv4v6") {
            Ok(Self::UseIp46)
        } else if text.eq_ignore_ascii_case("useipv6v4") {
            Ok(Self::UseIp64)
        } else if text.eq_ignore_ascii_case("forceipv4") {
            Ok(Self::ForceIp4)
        } else if text.eq_ignore_ascii_case("forceipv6") {
            Ok(Self::ForceIp6)
        } else if text.eq_ignore_ascii_case("forceipv4v6") {
            Ok(Self::ForceIp46)
        } else if text.eq_ignore_ascii_case("forceipv6v4") {
            Ok(Self::ForceIp64)
        } else {
            Err(format!(
                "unsupported sockopt domainStrategy {}",
                text.to_ascii_lowercase()
            ))
        }
    }

    /// Whether xray resolves a name under this strategy; `AsIs` leaves it to the system dialer.
    fn has_strategy(self) -> bool {
        !matches!(self, Self::AsIs)
    }

    /// Whether a failed lookup is fatal for this strategy.
    #[cfg(test)]
    fn forces(self) -> bool {
        matches!(
            self,
            Self::ForceIp4 | Self::ForceIp6 | Self::ForceIp46 | Self::ForceIp64
        )
    }

    /// The reference's `(prefer4, prefer6, fallback4, fallback6)` row for this strategy.
    fn families(self) -> (bool, bool, bool, bool) {
        match self {
            Self::AsIs | Self::UseIp => (true, true, false, false),
            Self::UseIp4 | Self::ForceIp4 => (true, false, false, false),
            Self::UseIp6 | Self::ForceIp6 => (false, true, false, false),
            Self::UseIp46 | Self::ForceIp46 => (true, false, false, true),
            Self::UseIp64 | Self::ForceIp64 => (false, true, true, false),
        }
    }
}

/// The families a bound source leaves enabled, following `LookupForIP`'s `localAddr` branch.
fn source_families(
    source: Option<IpAddr>,
    (prefer4, prefer6, fallback4, fallback6): (bool, bool, bool, bool),
) -> (bool, bool) {
    match source {
        None => (prefer4, prefer6),
        Some(source) if source.is_ipv4() => (prefer4 || fallback4, false),
        Some(_) => (false, prefer6 || fallback6),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CustomSockopt {
    system: String,
    network: String,
    level: i32,
    opt: i32,
    value: CustomValue,
}

impl CustomSockopt {
    fn applies(&self, network: &str) -> bool {
        (self.system.is_empty() || self.system == platform::GOOS)
            && network.starts_with(&self.network)
    }

    fn is_binding_option(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.level == libc::SOL_SOCKET
                && matches!(self.opt, libc::SO_BINDTODEVICE | libc::SO_BINDTOIFINDEX)
        }
        #[cfg(target_os = "macos")]
        {
            (self.level == libc::IPPROTO_IP && self.opt == libc::IP_BOUND_IF)
                || (self.level == libc::IPPROTO_IPV6 && self.opt == libc::IPV6_BOUND_IF)
        }
        #[cfg(windows)]
        {
            (self.level == windows_sys::Win32::Networking::WinSock::IPPROTO_IP
                && self.opt == windows_sys::Win32::Networking::WinSock::IP_UNICAST_IF)
                || (self.level == windows_sys::Win32::Networking::WinSock::IPPROTO_IPV6
                    && self.opt == windows_sys::Win32::Networking::WinSock::IPV6_UNICAST_IF)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            false
        }
    }

    fn clears_interface(&self) -> bool {
        match &self.value {
            CustomValue::Int(value) => *value == 0,
            CustomValue::Str(value) => value.is_empty(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum CustomValue {
    Int(i32),
    Str(String),
}

/// The `echSockopt` node the ECH query's own dial reads.
pub(crate) fn parse(node: Option<&Json>) -> Result<Option<SocketOptions>, String> {
    parse_with(node, "the ECH query")
}

/// The node an outbound's `streamSettings.sockopt` carries: the same options on the transport dial.
pub(crate) fn parse_outbound(node: Option<&Json>) -> Result<Option<SocketOptions>, String> {
    parse_with(node, "the outbound")
}

/// The same options on an inbound's listener or accepted stream.
pub(crate) fn parse_inbound(node: Option<&Json>) -> Result<Option<SocketOptions>, String> {
    parse_with(node, "the inbound")
}

/// The transparent mode an inbound's `streamSettings.sockopt` names.
pub(crate) fn inbound_tproxy(settings: Option<&Json>) -> Result<Tproxy, String> {
    let node = settings.and_then(|settings| settings.get("sockopt"));
    Ok(parse_with(node, "the inbound")?.map_or_default(|options| options.tproxy))
}

/// Whether an inbound's `streamSettings.sockopt.v6only` asks for a v6-only listener.
pub(crate) fn inbound_v6_only(settings: Option<&Json>) -> bool {
    settings
        .and_then(|settings| settings.get("sockopt"))
        .and_then(|sockopt| sockopt.get("v6only"))
        .and_then(Json::as_bool)
        .unwrap_or(false)
}

/// Whether an inbound's `streamSettings.sockopt.tcpMptcp` asks for an MPTCP listener.
pub(crate) fn inbound_mptcp(settings: Option<&Json>) -> bool {
    settings
        .and_then(|settings| settings.get("sockopt"))
        .and_then(|sockopt| sockopt.get("tcpMptcp"))
        .and_then(Json::as_bool)
        .unwrap_or(false)
}

fn parse_with(node: Option<&Json>, dialer: &str) -> Result<Option<SocketOptions>, String> {
    let Some(node) = node else {
        return Ok(None);
    };
    if matches!(node, Json::Null) {
        return Ok(None);
    }
    if !matches!(node, Json::Obj(_)) {
        return Err("sockopt is not an object".to_owned());
    }
    let mark = int(node, "mark")?.filter(|value| *value != 0);
    let tfo = match node.get("tcpFastOpen") {
        None => None,
        Some(Json::Bool(true)) => Some(256),
        Some(Json::Bool(false)) => Some(0),
        Some(Json::Num(_)) => match int(node, "tcpFastOpen")?.unwrap_or(0) {
            0 => None,
            value if value < 0 => Some(0),
            value => Some(value),
        },
        Some(_) => return Err("sockopt.tcpFastOpen is neither a boolean nor an integer".to_owned()),
    };
    let tproxy = match node.get("tproxy").and_then(Json::as_str) {
        Some(text) if text.eq_ignore_ascii_case("tproxy") => Tproxy::Tproxy,
        Some(text) if text.eq_ignore_ascii_case("redirect") => Tproxy::Redirect,
        _ => Tproxy::Off,
    };
    let domain = match node.get("domainStrategy").and_then(Json::as_str) {
        None => DomainStrategy::AsIs,
        Some(text) => DomainStrategy::parse(text)?,
    };
    let keep_alive = Some(keep_alive(node)?);
    let keep_alive_set = ["tcpKeepAliveIdle", "tcpKeepAliveInterval"]
        .into_iter()
        .any(|key| {
            int(node, key)
                .ok()
                .flatten()
                .is_some_and(|value| value != 0)
        });
    let address_port = address_port(node)?;
    let happy_eyeballs = happy_eyeballs(node)?;
    let congestion = text(node, "tcpCongestion")?;
    let window_clamp = int(node, "tcpWindowClamp")?.filter(|value| *value > 0);
    let user_timeout = int(node, "tcpUserTimeout")?.filter(|value| *value > 0);
    let max_seg = int(node, "tcpMaxSeg")?.filter(|value| *value > 0);
    let interface = text(node, "interface")?;
    let v6_only = match node.get("v6only") {
        None | Some(Json::Null) => false,
        Some(Json::Bool(flag)) => *flag,
        Some(_) => return Err("sockopt.v6only is not a boolean".to_owned()),
    };
    let mptcp = match node.get("tcpMptcp") {
        None | Some(Json::Null) => false,
        Some(Json::Bool(flag)) => *flag,
        Some(_) => return Err("sockopt.tcpMptcp is not a boolean".to_owned()),
    };
    let custom = custom(node.get("customSockopt"))?;
    let dialer_proxy = text(node, "dialerProxy")?.map(Arc::from);
    warn_unsupported(node, dialer);
    Ok(Some(SocketOptions {
        mark,
        tfo,
        tproxy,
        domain,
        address_port,
        happy_eyeballs,
        keep_alive,
        keep_alive_set,
        congestion,
        window_clamp,
        user_timeout,
        max_seg,
        interface,
        v6_only,
        mptcp,
        custom,
        dialer_proxy,
        protect_path: None,
        route: RouteLink::default(),
    }))
}

fn address_port(node: &Json) -> Result<AddressPortStrategy, String> {
    let Some(text) = node.get("addressPortStrategy") else {
        return Ok(AddressPortStrategy::None);
    };
    let text = text
        .as_str()
        .ok_or_else(|| "sockopt.addressPortStrategy is not a string".to_owned())?;
    AddressPortStrategy::parse(text)
}

fn happy_eyeballs(node: &Json) -> Result<Option<HappyEyeballs>, String> {
    let Some(value) = node.get("happyEyeballs") else {
        return Ok(None);
    };
    if matches!(value, Json::Null) {
        return Ok(None);
    }
    if !matches!(value, Json::Obj(_)) {
        return Err("sockopt.happyEyeballs is not an object".to_owned());
    }
    let prioritize_ipv6 = match value.get("prioritizeIPv6") {
        None | Some(Json::Null) => false,
        Some(Json::Bool(flag)) => *flag,
        Some(_) => {
            return Err("sockopt.happyEyeballs.prioritizeIPv6 is not a boolean".to_owned());
        }
    };
    let interleave = match value.get("interleave") {
        None | Some(Json::Null) => 1,
        Some(value) => value
            .as_u32()
            .ok_or_else(|| "sockopt.happyEyeballs.interleave is not a uint32".to_owned())?,
    };
    let try_delay_ms = match value.get("tryDelayMs") {
        None | Some(Json::Null) => 0,
        Some(Json::Num(number))
            if number.fract() == 0.0 && (0.0..18_446_744_073_709_551_616.0).contains(number) =>
        {
            #[allow(clippy::cast_possible_truncation)] // the guard above makes the cast exact
            let value = *number as u64;
            // A config-supplied delay is a scheduling hint, not a wait budget: clamp it so a huge value cannot park dial races (or overflow Instant arithmetic on Windows).
            value.min(60_000)
        }
        Some(_) => {
            return Err("sockopt.happyEyeballs.tryDelayMs is not a uint64".to_owned());
        }
    };
    let max_concurrent = match value.get("maxConcurrentTry") {
        None | Some(Json::Null) => 4,
        Some(value) => value
            .as_u32()
            .ok_or_else(|| "sockopt.happyEyeballs.maxConcurrentTry is not a uint32".to_owned())?,
    };
    Ok(Some(HappyEyeballs {
        prioritize_ipv6,
        interleave,
        try_delay_ms,
        max_concurrent,
    }))
}

fn warn_unsupported(node: &Json, dialer: &str) {
    if matches!(node.get("penetrate"), Some(Json::Bool(true))) {
        eprintln!("sockopt.penetrate is not wired; {dialer} dials directly");
    }
    if matches!(
        node.get("receiveOriginalDestAddress"),
        Some(Json::Bool(true))
    ) {
        eprintln!(
            "sockopt.receiveOriginalDestAddress is not wired; {dialer} reads no bound destination"
        );
    }
    if matches!(node.get("acceptProxyProtocol"), Some(Json::Bool(true))) {
        eprintln!("sockopt.acceptProxyProtocol is not wired; {dialer} reads no PROXY header");
    }
    if node
        .get("trustedXForwardedFor")
        .and_then(Json::as_arr)
        .is_some_and(|list| !list.is_empty())
    {
        eprintln!(
            "sockopt.trustedXForwardedFor is not wired; {dialer} reads no forwarded-for header"
        );
    }
}

fn int(node: &Json, key: &str) -> Result<Option<i32>, String> {
    let Some(value) = node.get(key) else {
        return Ok(None);
    };
    let Json::Num(number) = value else {
        return Err(format!("sockopt.{key} is not a number"));
    };
    if number.fract() != 0.0 || *number < f64::from(i32::MIN) || *number > f64::from(i32::MAX) {
        return Err(format!("sockopt.{key} is not an int32"));
    }
    Ok(Some(*number as i32))
}

fn text(node: &Json, key: &str) -> Result<Option<String>, String> {
    let Some(value) = node.get(key) else {
        return Ok(None);
    };
    match value {
        Json::Null => Ok(None),
        Json::Str(text) if text.is_empty() => Ok(None),
        Json::Str(text) => Ok(Some(text.clone())),
        _ => Err(format!("sockopt.{key} is not a string")),
    }
}

fn keep_alive(node: &Json) -> Result<KeepAlive, String> {
    let idle = int(node, "tcpKeepAliveIdle")?.unwrap_or(0);
    let interval = int(node, "tcpKeepAliveInterval")?.unwrap_or(0);
    if idle.signum() * interval.signum() < 0 {
        return Err("sockopt tcpKeepAliveIdle and tcpKeepAliveInterval disagree".to_owned());
    }
    if idle < 0 || interval < 0 {
        return Ok(KeepAlive::Disabled);
    }
    Ok(KeepAlive::Enabled {
        idle: (idle > 0).then(|| u64::try_from(idle).unwrap_or(45)),
        interval: (interval > 0).then(|| u64::try_from(interval).unwrap_or(45)),
    })
}

fn custom(node: Option<&Json>) -> Result<Vec<CustomSockopt>, String> {
    let Some(node) = node else {
        return Ok(Vec::new());
    };
    let Some(items) = node.as_arr() else {
        return Err("sockopt.customSockopt is not an array".to_owned());
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let system = item
            .get("system")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_owned();
        let network = item
            .get("network")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_owned();
        let level = item
            .get("level")
            .and_then(Json::as_str)
            .unwrap_or("")
            .parse::<i32>()
            .unwrap_or(6);
        let opt = item
            .get("opt")
            .and_then(Json::as_str)
            .ok_or_else(|| "sockopt.customSockopt has no opt".to_owned())?
            .parse::<i32>()
            .unwrap_or(0);
        let value = item
            .get("value")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_owned();
        let kind = item.get("type").and_then(Json::as_str);
        let value = match kind {
            Some("int") => CustomValue::Int(
                value
                    .parse::<i32>()
                    .map_err(|_| format!("sockopt.customSockopt value {value:?} is not an int"))?,
            ),
            Some("str") => CustomValue::Str(value),
            Some(other) => {
                return Err(format!("sockopt.customSockopt type {other} is unknown"));
            }
            None => return Err("sockopt.customSockopt has no type".to_owned()),
        };
        out.push(CustomSockopt {
            system,
            network,
            level,
            opt,
            value,
        });
    }
    Ok(out)
}

/// xray's `dice.Roll`: one allowed address, not the resolver's first, so a family with
/// several answers is not pinned to one machine.
fn roll(addresses: &[SocketAddr]) -> Option<SocketAddr> {
    if addresses.is_empty() {
        return None;
    }
    let mut raw = [0u8; 4];
    crate::entropy::fill(&mut raw)?;
    let at = usize::try_from(u32::from_le_bytes(raw)).ok()? % addresses.len();
    addresses.get(at).copied()
}

#[cfg(test)]
mod math_order18_entropy {
    use super::*;

    #[test]
    fn the_address_rolls_ride_one_entropy_fill() {
        crate::entropy::drain_to_boundary();
        let start = crate::entropy::fills();
        let addresses = [SocketAddr::from(([127, 0, 0, 1], 1))];
        for _ in 0..512 {
            assert_eq!(roll(&addresses), Some(addresses[0]), "the one answer wins");
        }
        assert_eq!(
            crate::entropy::fills() - start,
            1,
            "512 four-byte draws ride one fill"
        );
    }
}

/// Race the addresses the way xray's `TcpRaceDial` does: start up to `maxConcurrentTry`
/// dials, space the starts by `tryDelayMs`, and return the first connection; a failure
/// frees its slot for the next address at once.
pub(crate) fn race<T, F>(
    mut candidates: Vec<SocketAddr>,
    happy: HappyEyeballs,
    external: Option<&AtomicBool>,
    dial: F,
) -> io::Result<T>
where
    T: Send + 'static,
    F: Fn(SocketAddr, Arc<AtomicBool>) -> io::Result<T> + Send + Sync + 'static,
{
    if candidates.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no address to race",
        ));
    }
    happy.sort(&mut candidates);
    if candidates.len() == 1 {
        return dial(candidates[0], Arc::new(AtomicBool::new(false)));
    }
    let max = usize::try_from(happy.max_concurrent)
        .unwrap_or(usize::MAX)
        .clamp(1, candidates.len());
    let delay = Duration::from_millis(happy.try_delay_ms);
    let stop = Arc::new(AtomicBool::new(false));
    let dial = Arc::new(dial);
    let (sender, receiver) = mpsc::channel();
    let mut next = 0usize;
    let mut active = 0usize;
    let mut last_error = None;
    let mut start_at = Instant::now();
    loop {
        if external.is_some_and(|external| external.load(Ordering::Relaxed)) {
            stop.store(true, Ordering::Relaxed);
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "the dial's caller stopped",
            ));
        }
        let now = Instant::now();
        while next < candidates.len() && active < max && now >= start_at {
            let address = candidates[next];
            next += 1;
            active += 1;
            let sender = sender.clone();
            let dial = Arc::clone(&dial);
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let result = dial(address, Arc::clone(&stop));
                let _ = sender.send(result);
            });
            if !delay.is_zero() {
                start_at = Instant::now() + delay;
                break;
            }
        }
        if active == 0 && next == candidates.len() {
            return Err(last_error.unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "no connection established")
            }));
        }
        let wait = if next < candidates.len() && active < max {
            start_at.saturating_duration_since(Instant::now())
        } else {
            Duration::from_millis(50)
        };
        let wait = wait.min(Duration::from_millis(50));
        match receiver.recv_timeout(wait) {
            Ok(Ok(value)) => {
                stop.store(true, Ordering::Relaxed);
                return Ok(value);
            }
            Ok(Err(error)) => {
                active -= 1;
                last_error = Some(error);
                if next < candidates.len() && active < max {
                    start_at = Instant::now();
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                return Err(last_error.unwrap_or_else(|| {
                    io::Error::new(io::ErrorKind::Interrupted, "the race ended")
                }));
            }
        }
    }
}

impl SocketOptions {
    /// The strategy this socket config names.
    pub(crate) fn address_port_strategy(&self) -> AddressPortStrategy {
        self.address_port
    }

    /// The edge a named destination dials after its SRV or TXT answer, or
    /// `None` when the name is dialled as configured.
    pub(crate) fn address_port(&self, host: &str, port: u16) -> Option<(String, u16)> {
        crate::address_port::replace(self.address_port, host, port)
    }

    /// The outbound a `streamSettings.sockopt.dialerProxy` names, or `None` for a direct dial.
    pub(crate) fn dialer_proxy(&self) -> Option<&str> {
        self.dialer_proxy.as_deref()
    }

    /// The same options without the device bind, for a loopback peer the reference leaves unbound.
    pub(crate) fn without_interface(&self) -> Self {
        let mut options = self.clone();
        options.interface = None;
        options
    }

    /// Whether this socket config carries only a `dialerProxy`, as a route whose hop owns the rest of the dial settings does.
    pub(crate) fn only_dialer_proxy(&self) -> bool {
        let plain = Self {
            dialer_proxy: self.dialer_proxy.clone(),
            keep_alive: self.keep_alive,
            ..Self::default()
        };
        let default_keep_alive = matches!(
            self.keep_alive,
            None | Some(KeepAlive::Enabled {
                idle: None,
                interval: None,
            })
        );
        default_keep_alive && !self.keep_alive_set && *self == plain
    }

    /// The happy-eyeballs race this socket config asks for, or `None` for one address.
    pub(crate) fn happy_eyeballs(&self) -> Option<HappyEyeballs> {
        self.happy_eyeballs
    }

    /// Whether the reference would race this socket's target: a resolving `domainStrategy`, a
    /// nonzero delay and concurrency, and no `dialerProxy` hop owning the dial.
    pub(crate) fn happy_eyeballs_races(&self) -> bool {
        self.happy_eyeballs.is_some_and(HappyEyeballs::enabled)
            && self.domain.has_strategy()
            && self.dialer_proxy.is_none()
    }

    /// Whether a failed lookup is fatal for this strategy rather than a fallback to the name.
    #[cfg(test)]
    pub(crate) fn forces_domain(&self) -> bool {
        self.domain.forces()
    }

    /// Whether the strategy names a family selection at all: an empty filtered set under one refuses the name (the `resolve` path's verdict), whatever the force flag says.
    pub(crate) fn has_domain_strategy(&self) -> bool {
        self.domain.has_strategy()
    }

    /// The resolver's answer in the family order this config's `domainStrategy` names. A bound
    /// source keeps only its own family, as the reference's `LookupForIP` does with `localAddr`.
    pub(crate) fn race_set(&self, addrs: &[SocketAddr], source: Option<IpAddr>) -> Vec<SocketAddr> {
        let families = self.domain.families();
        let (use4, use6) = source_families(source, families);
        let (_, _, fallback4, fallback6) = families;
        if use4 && use6 {
            return addrs.to_vec();
        }
        let v4: Vec<SocketAddr> = addrs.iter().copied().filter(SocketAddr::is_ipv4).collect();
        let v6: Vec<SocketAddr> = addrs.iter().copied().filter(SocketAddr::is_ipv6).collect();
        if use4 {
            if !v4.is_empty() || source.is_some() || !fallback6 {
                return v4;
            }
            return v6;
        }
        if use6 {
            if !v6.is_empty() || source.is_some() || !fallback4 {
                return v6;
            }
            return v4;
        }
        Vec::new()
    }

    /// Set the mark this socket carries unless an explicit option already names one.
    pub(crate) fn with_fallback_mark(mut self, mark: Option<i32>) -> Self {
        if self.mark.is_none() {
            self.mark = mark;
        }
        self
    }

    /// Set the mark this socket carries, replacing any earlier value.
    pub(crate) fn with_mark(mut self, mark: i32) -> Self {
        self.mark = Some(mark);
        self
    }

    /// Hand dial sockets to a Unix-socket protector before they bind and connect.
    pub(crate) fn with_protect_path(mut self, path: Option<Arc<str>>) -> Self {
        self.protect_path = path;
        self
    }

    /// The Unix-socket protector this config names, if any.
    pub(crate) fn protect_path(&self) -> Option<Arc<str>> {
        self.protect_path.clone()
    }

    /// Carry an outer protector into a hop unless the hop names its own.
    pub(crate) fn with_fallback_protect_path(mut self, path: Option<Arc<str>>) -> Self {
        if self.protect_path.is_none() {
            self.protect_path = path;
        }
        self
    }

    /// Replace the hop this outbound dials through, or clear it for a direct dial.
    pub(crate) fn set_dialer_proxy(&mut self, tag: Option<&str>) {
        self.dialer_proxy = tag.map(Arc::from);
    }

    /// Give this outbound's options the table that resolves its `dialerProxy` hop.
    pub(crate) fn install_route(&self, route: &Arc<crate::proxy::RouteShared>) {
        let _ = self.route.0.set(Arc::downgrade(route));
    }

    /// The table the hop is resolved in, while the server that built it is alive.
    pub(crate) fn route(&self) -> Option<Arc<crate::proxy::RouteShared>> {
        self.route.0.get().and_then(std::sync::Weak::upgrade)
    }

    #[allow(clippy::too_many_lines)]
    fn resolve(&self, host: &str, port: u16) -> Result<SocketAddr, String> {
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            return Ok(SocketAddr::new(ip, port));
        }
        let (host, port) = match self.address_port(host, port) {
            Some((host, port)) => (std::borrow::Cow::Owned(host), port),
            None => (std::borrow::Cow::Borrowed(host), port),
        };
        let host = host.as_ref();
        let mut all = Vec::new();
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        let addrs = match crate::dnsapp::system_deadline() {
            Some(deadline) => {
                let budget = deadline.saturating_duration_since(std::time::Instant::now());
                if budget.is_zero() {
                    return Err(format!("ech: resolve {host}: deadline exceeded"));
                }
                // Installed resolver first even under a deadline: the bare system answer here would leak the transport hostname in plaintext to the system stub on every query. The deadline bounds its transports through `system_budget`; only a miss (or nesting inside the resolver's own dial) falls to the bounded system answer.
                let installed = crate::dnsapp::installed();
                let has_installed = installed.is_some();
                match installed
                    .and_then(|resolver| resolver.lookup_local(host))
                    .map(|(ips, _)| {
                        ips.into_iter()
                            .map(|ip| SocketAddr::new(ip, port))
                            .collect::<Vec<_>>()
                    }) {
                    Some(addrs) if !addrs.is_empty() => addrs,
                    Some(addrs) if !crate::dnsapp::in_lookup() => addrs,
                    // An installed resolver that answered nothing (error/miss) is authoritative at top level: falling to the system stub would leak the name to the ISP resolver and dial its possibly poisoned answer.
                    _ if has_installed && !crate::dnsapp::in_lookup() => {
                        return Err(format!("ech: resolve {host}: nothing"));
                    }
                    _ => crate::proxy::resolve_bounded(host, port, budget, |host, port| {
                        (host, port)
                            .to_socket_addrs()
                            .map(std::iter::Iterator::collect)
                    })
                    .ok_or_else(|| format!("ech: resolve {host}: deadline exceeded"))?,
                }
            }
            // No ECH deadline armed: the installed resolver is authoritative when one is configured (never the bare system resolver just because sockopts exist); with none installed, the system answer is bounded like every other lookup here. A literal short-circuits before the resolver, so the resolver's own transport dialing a literal server never trips its reentrancy guard.
            None if host.parse::<std::net::IpAddr>().is_ok() => {
                vec![SocketAddr::new(
                    host.parse::<std::net::IpAddr>().expect("just parsed"),
                    port,
                )]
            }
            None => {
                let installed = crate::dnsapp::installed();
                let has_installed = installed.is_some();
                match installed
                    .and_then(|resolver| resolver.lookup_local(host))
                    .map(|(ips, _)| {
                        ips.into_iter()
                            .map(|ip| SocketAddr::new(ip, port))
                            .collect::<Vec<_>>()
                    }) {
                    Some(addrs) if !addrs.is_empty() => addrs,
                    // Authoritative empty/miss at top level stands; nested inside the resolver's own dial, the bounded system answer breaks the cycle instead.
                    Some(addrs) if !crate::dnsapp::in_lookup() => addrs,
                    _ if has_installed && !crate::dnsapp::in_lookup() => {
                        return Err(format!("ech: resolve {host}: nothing"));
                    }
                    _ => crate::proxy::resolve_bounded(
                        host,
                        port,
                        crate::budgets::dial(),
                        |host, port| {
                            (host, port)
                                .to_socket_addrs()
                                .map(std::iter::Iterator::collect)
                        },
                    )
                    .ok_or_else(|| format!("ech: resolve {host}: deadline exceeded"))?,
                }
            }
        };
        for addr in addrs {
            all.push(addr);
            if addr.is_ipv4() {
                v4.push(addr);
            } else {
                v6.push(addr);
            }
        }
        let set = match self.domain {
            // AsIs leaves the order to the resolver, as xray's system dialer does.
            DomainStrategy::AsIs => {
                return all.first().copied().ok_or_else(|| {
                    format!("ech: {host} resolved to nothing this strategy allows")
                });
            }
            DomainStrategy::UseIp => all,
            DomainStrategy::UseIp4 | DomainStrategy::ForceIp4 => v4,
            DomainStrategy::UseIp6 | DomainStrategy::UseIp64 | DomainStrategy::ForceIp64 => {
                if v6.is_empty() { v4 } else { v6 }
            }
            DomainStrategy::ForceIp6 => v6,
            DomainStrategy::UseIp46 | DomainStrategy::ForceIp46 => {
                if v4.is_empty() {
                    v6
                } else {
                    v4
                }
            }
        };
        roll(&set).ok_or_else(|| format!("ech: {host} resolved to nothing this strategy allows"))
    }

    /// Resolve a name under this socket config's `domainStrategy` and
    /// `addressPortStrategy`, the way its `connect_to` and `apply_to_udp` will
    /// dial it.
    pub(crate) fn resolve_addr(&self, host: &str, port: u16) -> Option<SocketAddr> {
        self.resolve(host, port).ok()
    }

    /// The options a TCP dial's socket takes before it connects, whichever dial owns it.
    pub(crate) fn apply_to(&self, socket: &Socket, target: SocketAddr) -> io::Result<()> {
        self.apply(socket, target, true, false)
    }

    /// The same options with the dial pinned to a named interface, the way a lane reaches its
    /// edge past a TUN that owns the default route.
    pub(crate) fn on_interface(&self, interface: &str) -> Self {
        let mut options = self.clone();
        options.interface = Some(interface.to_owned());
        options
    }

    /// The same options without `TCP_FASTOPEN_CONNECT`, for a retry after a Fast Open setup
    /// failure that the socket options would otherwise repeat.
    pub(crate) fn without_fast_open(&self) -> Self {
        let mut options = self.clone();
        options.tfo = None;
        options
    }

    /// The options a datagram dial's socket takes before it binds and connects.
    pub(crate) fn apply_to_datagram(&self, socket: &Socket, target: SocketAddr) -> io::Result<()> {
        self.apply(socket, target, false, false)
    }

    /// The same options on a bound datagram socket the caller already owns.
    pub(crate) fn apply_to_udp(&self, socket: &UdpSocket, target: SocketAddr) -> io::Result<()> {
        self.apply_to_datagram(&socket2::SockRef::from(socket), target)
    }

    /// The same options on a bound listener; accepted sockets inherit them.
    pub(crate) fn apply_to_listener(&self, listener: &TcpListener) -> io::Result<()> {
        let target = listener.local_addr()?;
        self.apply(&socket2::SockRef::from(listener), target, true, true)
    }

    /// The inbound-only option xray sets before a listener binds; a dial never carries it.
    pub(crate) fn apply_v6_only(&self, socket: &Socket) -> io::Result<()> {
        if self.v6_only {
            socket.set_only_v6(true)?;
        }
        Ok(())
    }

    /// Whether this inbound listener must bind v6-only.
    pub(crate) fn v6_only(&self) -> bool {
        self.v6_only
    }

    /// Whether this socket asks the kernel for MPTCP, which xray's dialer and listener both do.
    pub(crate) fn tcp_mptcp(&self) -> bool {
        self.mptcp
    }

    /// Dial a TCP edge with these options on the socket before it connects.
    pub(crate) fn connect_to(&self, addr: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
        let started = Instant::now();
        let connect_once = |mptcp: bool, budget: Duration| -> io::Result<TcpStream> {
            let socket = tcp_socket(domain_of(addr), mptcp)?;
            self.apply_to(&socket, addr)?;
            socket.connect_timeout(&SockAddr::from(addr), budget)?;
            crate::conn::settle_connected(&socket)?;
            Ok(TcpStream::from(socket))
        };
        match connect_once(self.mptcp, timeout) {
            Err(error) if self.mptcp && cfg!(target_os = "linux") => {
                let left = timeout.saturating_sub(started.elapsed());
                if left.is_zero() {
                    Err(error)
                } else {
                    connect_once(false, left)
                }
            }
            result => result,
        }
    }

    /// Dial a TCP edge through `dialerProxy` when this config names one, or
    /// straight with these options when it does not.
    pub(crate) fn connect_edge(
        &self,
        addr: SocketAddr,
        timeout: Duration,
    ) -> io::Result<TcpStream> {
        let Some(tag) = self.dialer_proxy() else {
            return self.connect_to(addr, timeout);
        };
        match crate::proxy::dial_through_proxy(addr, tag, self, Some(Instant::now() + timeout))? {
            crate::conn::Connection::Tcp(stream) => Ok(stream),
            _ => Err(io::Error::other("dialerProxy returned a non-TCP stream")),
        }
    }

    fn apply(&self, socket: &Socket, addr: SocketAddr, tcp: bool, listen: bool) -> io::Result<()> {
        if tcp
            && (!listen || self.keep_alive_set)
            && let Some(keep_alive) = self.keep_alive
        {
            match keep_alive.params(listen) {
                Some((idle, interval)) => {
                    let mut params = TcpKeepalive::new();
                    if let Some(idle) = idle {
                        params = params.with_time(Duration::from_secs(idle));
                    }
                    if let Some(interval) = interval {
                        params = params.with_interval(Duration::from_secs(interval));
                    }
                    socket.set_keepalive(true)?;
                    socket.set_tcp_keepalive(&params)?;
                }
                None => socket.set_keepalive(false)?,
            }
        }
        if !listen && let Some(path) = self.protect_path.as_deref() {
            protect_socket(socket, path)?;
        }
        platform::apply(self, socket, addr, tcp, listen)?;
        self.apply_custom(socket, network(tcp, addr))
    }

    /// Whether a socket for this address ends up bound to a named interface, after the top-level
    /// interface and every custom option that changes or clears it have been applied in order.
    fn binds_interface(&self, tcp: bool, addr: SocketAddr) -> bool {
        let network = network(tcp, addr);
        let mut bound = platform::APPLIES_INTERFACE && self.interface.is_some();
        for custom in &self.custom {
            if custom.applies(network) && custom.is_binding_option() {
                bound = !custom.clears_interface();
            }
        }
        bound
    }

    fn effective_mark(&self, network: &str) -> Option<i32> {
        let _ = network;
        #[cfg(target_os = "linux")]
        {
            let mut mark = self.mark;
            for custom in &self.custom {
                if custom.applies(network)
                    && custom.level == libc::SOL_SOCKET
                    && custom.opt == libc::SO_MARK
                    && let CustomValue::Int(value) = &custom.value
                {
                    mark = Some(*value);
                }
            }
            mark
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.mark
        }
    }

    fn apply_custom(&self, socket: &Socket, network: &str) -> io::Result<()> {
        for custom in &self.custom {
            if !custom.applies(network) {
                continue;
            }
            match &custom.value {
                CustomValue::Int(value) => {
                    platform::set_int(socket, custom.level, custom.opt, *value)?;
                }
                CustomValue::Str(value) => {
                    platform::set_str(socket, custom.level, custom.opt, value)?;
                }
            }
        }
        Ok(())
    }
}

fn network(tcp: bool, addr: SocketAddr) -> &'static str {
    let v4 = match addr.ip() {
        std::net::IpAddr::V4(_) => true,
        std::net::IpAddr::V6(ip) => ip.to_ipv4_mapped().is_some(),
    };
    match (tcp, v4) {
        (true, true) => "tcp4",
        (true, false) => "tcp6",
        (false, true) => "udp4",
        (false, false) => "udp6",
    }
}

/// A literal is its own address; never let the resolver bootstrap its own `DoH` IP as a name.
fn literal_addr(host: &str, port: u16) -> Option<SocketAddr> {
    host.parse::<std::net::IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, port))
}

/// Connect a DNS transport with the ECH socket settings applied before the first packet.
pub(crate) fn connect(
    options: Option<&SocketOptions>,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<TcpStream, String> {
    let started = std::time::Instant::now();
    let addr = match options {
        Some(options) => options.resolve(host, port)?,
        None => match literal_addr(host, port) {
            Some(addr) => addr,
            None => {
                if let Some(deadline) = crate::dnsapp::system_deadline() {
                    let budget = deadline.saturating_duration_since(std::time::Instant::now());
                    if budget.is_zero() {
                        return Err(format!("ech: resolve {host}: deadline exceeded"));
                    }
                    // Installed resolver first under a deadline too (see `resolve`): only nesting inside the resolver's own dial falls to the bounded system answer; an installed miss at top level fails closed.
                    let installed = crate::dnsapp::installed();
                    let resolved = installed
                        .as_ref()
                        .and_then(|resolver| resolver.lookup_local(host))
                        .and_then(|(ips, _)| {
                            ips.into_iter()
                                .map(|ip| SocketAddr::new(ip, port))
                                .collect::<Vec<_>>()
                                .first()
                                .copied()
                        });
                    if let Some(addr) = resolved {
                        addr
                    } else if installed.is_some() && !crate::dnsapp::in_lookup() {
                        return Err(format!("ech: {host} resolved to nothing"));
                    } else {
                        crate::proxy::resolve_bounded(host, port, budget, |host, port| {
                            (host, port)
                                .to_socket_addrs()
                                .map(std::iter::Iterator::collect)
                        })
                        .and_then(|addrs| addrs.first().copied())
                        .ok_or_else(|| format!("ech: {host} resolved to nothing"))?
                    }
                } else {
                    let installed = crate::dnsapp::installed();
                    let resolved = installed
                        .as_ref()
                        .and_then(|resolver| resolver.lookup_local(host))
                        .and_then(|(ips, _)| {
                            ips.into_iter()
                                .map(|ip| SocketAddr::new(ip, port))
                                .collect::<Vec<_>>()
                                .first()
                                .copied()
                        });
                    if let Some(addr) = resolved {
                        addr
                    } else if installed.is_some() && !crate::dnsapp::in_lookup() {
                        return Err(format!("ech: {host} resolved to nothing"));
                    } else {
                        (host, port)
                            .to_socket_addrs()
                            .map_err(|e| format!("ech: resolve {host}: {e}"))?
                            .next()
                            .ok_or_else(|| format!("ech: {host} resolved to nothing"))?
                    }
                }
            }
        },
    };
    if let Some(options) = options
        && options.dialer_proxy().is_some()
    {
        let remaining = timeout
            .checked_sub(started.elapsed())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| format!("ech: connect {addr}: deadline exceeded during resolution"))?;
        return options
            .connect_edge(addr, remaining)
            .map_err(|e| format!("ech: connect {addr}: {e}"));
    }
    let socket = Socket::new(domain_of(addr), Type::STREAM, Some(Protocol::TCP))
        .map_err(|e| format!("ech: tcp socket: {e}"))?;
    if let Some(options) = options {
        options
            .apply(&socket, addr, true, false)
            .map_err(|e| format!("ech: tcp options: {e}"))?;
    }
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    let _routes = crate::tun_route::route_read();
    apply_underlay(options, &socket, addr, true).map_err(|e| format!("ech: tcp underlay: {e}"))?;
    let remaining = timeout
        .checked_sub(started.elapsed())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| format!("ech: connect {addr}: deadline exceeded during resolution"))?;
    socket
        .connect_timeout(&SockAddr::from(addr), remaining)
        .map_err(|e| format!("ech: connect {addr}: {e}"))?;
    crate::conn::settle_connected(&socket).map_err(|e| format!("ech: connect {addr}: {e}"))?;
    Ok(TcpStream::from(socket))
}

pub(crate) fn resolve_datagram(
    options: Option<&SocketOptions>,
    host: &str,
    port: u16,
) -> Result<SocketAddr, String> {
    if let Some(options) = options {
        return options.resolve(host, port);
    }
    // No options: the installed resolver is authoritative when configured, and the system answer is budget-bounded either way (never a bare unbounded getaddrinfo on a session thread). A literal never enters the resolver at all, so a nested call from the resolver's own transport cannot fail on the reentrancy guard.
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    if let Some(resolver) = crate::dnsapp::installed() {
        if let Some(addr) = resolver
            .lookup_local(host)
            .and_then(|(ips, _)| ips.first().map(|ip| SocketAddr::new(*ip, port)))
        {
            return Ok(addr);
        }
        if !crate::dnsapp::in_lookup() {
            // The installed resolver is authoritative: a miss cools no system fallback at top level (the operator's DNS refused this name deliberately).
            return Err(format!("ech: {host} resolved to nothing"));
        }
        // Nested inside that resolver's own transport dial: fall through to the bounded system resolve so the cycle breaks.
    }
    crate::proxy::resolve_bounded(host, port, crate::budgets::dial(), |host, port| {
        (host, port)
            .to_socket_addrs()
            .map(std::iter::Iterator::collect)
    })
    .and_then(|mut addrs| {
        if addrs.is_empty() {
            None
        } else {
            Some(addrs.remove(0))
        }
    })
    .ok_or_else(|| format!("ech: {host} resolved to nothing"))
}

/// The same socket when the caller already resolved the endpoint.
pub(crate) fn datagram_target(addr: SocketAddr, timeout: Duration) -> Result<UdpSocket, String> {
    datagram_at(None, addr, timeout)
}

pub(crate) fn datagram_at(
    options: Option<&SocketOptions>,
    addr: SocketAddr,
    timeout: Duration,
) -> Result<UdpSocket, String> {
    let socket = Socket::new(domain_of(addr), Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| format!("ech: udp socket: {e}"))?;
    if let Some(options) = options {
        options
            .apply(&socket, addr, false, false)
            .map_err(|e| format!("ech: udp options: {e}"))?;
    }
    apply_underlay(options, &socket, addr, false).map_err(|e| format!("ech: udp underlay: {e}"))?;
    let bind = if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let bind: SocketAddr = bind
        .parse()
        .map_err(|_| "ech: udp bind address".to_owned())?;
    socket
        .bind(&SockAddr::from(bind))
        .map_err(|e| format!("ech: udp bind: {e}"))?;
    socket
        .connect(&SockAddr::from(addr))
        .map_err(|e| format!("ech: udp connect: {e}"))?;
    socket
        .set_read_timeout(Some(timeout))
        .map_err(|e| format!("ech: udp timeout: {e}"))?;
    Ok(UdpSocket::from(socket))
}

/// The IPv6 scope index a literal's `%zone` names: a numeric index passes through, a name uses the platform interface lookup.
pub(crate) fn scope_index(zone: &str) -> io::Result<u32> {
    let zone = zone.trim();
    if zone.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "an empty IPv6 zone",
        ));
    }
    if let Ok(index) = zone.parse::<u32>() {
        return Ok(index);
    }
    #[cfg(unix)]
    {
        let name = std::ffi::CString::new(zone)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface name"))?;
        // SAFETY: the name is a live NUL-terminated string.
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("interface `{zone}`"),
            ));
        }
        Ok(index)
    }
    #[cfg(windows)]
    {
        platform::interface_index(zone)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = zone;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "IPv6 zones are not supported on this platform",
        ))
    }
}

/// Resolve a config bind address inside the dial budget: a literal is itself, a name goes through the bounded resolver (installed first), never an unbounded startup `getaddrinfo`.
pub(crate) fn resolve_bind_addrs(address: &str) -> io::Result<Vec<SocketAddr>> {
    if let Ok(addr) = address.parse::<SocketAddr>() {
        return Ok(vec![addr]);
    }
    let nothing = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{address} resolves to nothing"),
        )
    };
    let Some((host, port)) = address.rsplit_once(':') else {
        return Err(nothing());
    };
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    let port: u16 = port.parse().map_err(|_| nothing())?;
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let installed = crate::dnsapp::installed();
    if let Some(resolver) = installed.as_ref()
        && let Some((ips, _)) = resolver.lookup_local(host)
        && !ips.is_empty()
    {
        return Ok(ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect());
    }
    // An installed resolver that missed is authoritative at top level: a listen hostname must not leak to the system stub on a miss. Nested inside the resolver's own dial, the bounded system answer breaks the cycle.
    if installed.is_some() && !crate::dnsapp::in_lookup() {
        return Err(nothing());
    }
    crate::proxy::resolve_bounded(host, port, crate::budgets::dial(), |host, port| {
        (host, port)
            .to_socket_addrs()
            .map(std::iter::Iterator::collect)
    })
    .filter(|addrs| !addrs.is_empty())
    .ok_or_else(nothing)
}

/// Bind a carrier's datagram socket, options first: a device bind or a mark has to land before the
/// bind that fixes the route, or the kernel picks the path the option was meant to replace.
pub(crate) fn bind_datagram(
    options: Option<&SocketOptions>,
    address: &str,
) -> io::Result<UdpSocket> {
    let mut refused = None;
    for addr in resolve_bind_addrs(address)? {
        match bind_datagram_at(options, addr) {
            Ok(sock) => return Ok(sock),
            Err(error) => refused = Some(error),
        }
    }
    Err(refused.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{address} resolves to nothing"),
        )
    }))
}

/// The same bind once the family is known, for a lane the caller moves to an address it already holds.
pub(crate) fn bind_datagram_at(
    options: Option<&SocketOptions>,
    addr: SocketAddr,
) -> io::Result<UdpSocket> {
    let socket = Socket::new(domain_of(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if let Some(options) = options {
        options.apply_to_datagram(&socket, addr)?;
    }
    socket.bind(&SockAddr::from(addr))?;
    Ok(UdpSocket::from(socket))
}

/// Bind a datagram socket that shares `address` with its sibling workers, so the kernel spreads
/// each peer's flow across them. Only Unix has `SO_REUSEPORT`; elsewhere the caller binds once.
#[cfg(unix)]
pub(crate) fn bind_datagram_sharing(
    options: Option<&SocketOptions>,
    address: &str,
) -> io::Result<UdpSocket> {
    let mut refused = None;
    for addr in resolve_bind_addrs(address)? {
        match bind_datagram_at_sharing(options, addr) {
            Ok(sock) => return Ok(sock),
            Err(error) => refused = Some(error),
        }
    }
    Err(refused.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{address} resolves to nothing"),
        )
    }))
}

/// The sharing bind once the family is known: `SO_REUSEPORT` before the bind, so a sibling can
/// take the same port and the kernel load-balances the flows by their four-tuple.
#[cfg(unix)]
fn bind_datagram_at_sharing(
    options: Option<&SocketOptions>,
    addr: SocketAddr,
) -> io::Result<UdpSocket> {
    let socket = Socket::new(domain_of(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if let Some(options) = options {
        options.apply_to_datagram(&socket, addr)?;
    }
    platform::set_int(&socket, libc::SOL_SOCKET, libc::SO_REUSEPORT, 1)?;
    socket.bind(&SockAddr::from(addr))?;
    Ok(UdpSocket::from(socket))
}

/// A bound datagram listener named by text, with `v6only` set before the bind.
pub(crate) fn bind_datagram_inbound_address(
    options: Option<&SocketOptions>,
    address: &str,
) -> io::Result<UdpSocket> {
    let mut refused = None;
    for addr in resolve_bind_addrs(address)? {
        match bind_datagram_inbound(options, addr) {
            Ok(sock) => return Ok(sock),
            Err(error) => refused = Some(error),
        }
    }
    Err(refused.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{address} resolves to nothing"),
        )
    }))
}

/// A bound datagram listener that refuses the other family, for a lane whose only inbound option is `v6only`.
pub(crate) fn bind_datagram_inbound_v6_only(address: &str) -> io::Result<UdpSocket> {
    bind_datagram_inbound_address(
        Some(&SocketOptions {
            v6_only: true,
            ..SocketOptions::default()
        }),
        address,
    )
}

/// A bound datagram listener, with `v6only` set before the bind that fixes its family.
pub(crate) fn bind_datagram_inbound(
    options: Option<&SocketOptions>,
    addr: SocketAddr,
) -> io::Result<UdpSocket> {
    let socket = Socket::new(domain_of(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if let Some(options) = options {
        options.apply_to_datagram(&socket, addr)?;
        options.apply_v6_only(&socket)?;
    }
    socket.bind(&SockAddr::from(addr))?;
    Ok(UdpSocket::from(socket))
}

/// A bound TCP listener, with `v6only` and MPTCP chosen before the bind that fixes its family.
pub(crate) fn bind_tcp(addr: SocketAddr, v6_only: bool, mptcp: bool) -> io::Result<TcpListener> {
    if !v6_only && !mptcp {
        return TcpListener::bind(addr);
    }
    let bind_once = |mptcp: bool| -> io::Result<TcpListener> {
        let socket = tcp_socket(domain_of(addr), mptcp)?;
        if v6_only {
            socket.set_only_v6(true)?;
        }
        socket.set_reuse_address(true)?;
        socket.bind(&SockAddr::from(addr))?;
        socket.listen(1024)?;
        Ok(TcpListener::from(socket))
    };
    mptcp_fallback(mptcp && cfg!(target_os = "linux"), bind_once)
}

/// The same bind for a text address a config names, resolving it the way the reference does.
pub(crate) fn bind_tcp_address(
    address: &str,
    v6_only: bool,
    mptcp: bool,
) -> io::Result<TcpListener> {
    let mut refused = None;
    for addr in resolve_bind_addrs(address)? {
        match bind_tcp(addr, v6_only, mptcp) {
            Ok(listener) => return Ok(listener),
            Err(error) => refused = Some(error),
        }
    }
    Err(refused.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{address} resolves to nothing"),
        )
    }))
}

/// Bind a dial socket to a named interface before it connects, so the dial leaves through that
/// device instead of the default route a TUN owns: `IP_BOUND_IF` on macOS, `SO_BINDTODEVICE` on
/// Linux. A platform without the bind refuses instead of dialing direct.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn bind_interface(
    socket: &socket2::Socket,
    interface: &str,
    addr: SocketAddr,
) -> io::Result<()> {
    platform::bind_interface(socket, interface, None, addr)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn bind_interface(
    _socket: &socket2::Socket,
    _interface: &str,
    _addr: SocketAddr,
) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "bindInterface is only implemented on Linux and macOS",
    ))
}

/// Whether a config that names `interface` can be served here: a name this host has on the
/// platforms that bind one, a refusal elsewhere rather than a silent unbound dial.
pub(crate) fn interface_check(interface: &str) -> Result<(), String> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let Ok(name) = std::ffi::CString::new(interface) else {
            return Err(format!(
                "bindInterface {interface:?} is not an interface name"
            ));
        };
        // SAFETY: the name is a live NUL-terminated string.
        if unsafe { libc::if_nametoindex(name.as_ptr()) } == 0 {
            return Err(format!(
                "bindInterface {interface:?} is not an interface on this host"
            ));
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = interface;
        Err("bindInterface is only implemented on Linux and macOS".to_owned())
    }
}

/// Bind a dial socket to the underlay the TUN capture selected, without a host route. A socket
/// whose own options name an interface keeps that one, so the device is bound exactly once.
#[cfg(any(unix, windows))]
pub(crate) fn apply_underlay(
    options: Option<&SocketOptions>,
    socket: &socket2::Socket,
    addr: SocketAddr,
    tcp: bool,
) -> io::Result<()> {
    let _ = crate::tun_route::take_underlay_force();
    let explicit = options.is_some_and(|options| {
        options.binds_interface(tcp, addr)
            || (cfg!(target_os = "linux")
                && options
                    .effective_mark(network(tcp, addr))
                    .is_some_and(|mark| mark != 0))
    });
    if explicit {
        let _ = crate::tun_route::dial_underlay();
        return Ok(());
    }
    // Re-resolve the underlay here so a moved route or an earlier address stage cannot bind the wrong interface.
    let captured = crate::tun_route::stage_dial(addr.ip())?;
    let Some((bound, interface, index)) = crate::tun_route::dial_underlay() else {
        if captured {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "a captured destination has no underlay route to bind",
            ));
        }
        return Ok(());
    };
    if bound != crate::tun_route::route_address(addr.ip()) {
        return Ok(());
    }
    platform::bind_interface(socket, &interface, index, addr)
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn apply_underlay(
    _options: Option<&SocketOptions>,
    _socket: &socket2::Socket,
    _addr: SocketAddr,
    _tcp: bool,
) -> io::Result<()> {
    Ok(())
}

/// The wildcard probe a QUIC dial uses to learn the source the kernel picks, with the
/// capture's underlay bound first so a captured peer answers from the physical address.
pub(crate) fn probe_datagram(
    options: Option<&SocketOptions>,
    peer: SocketAddr,
) -> io::Result<UdpSocket> {
    let socket = Socket::new(domain_of(peer), Type::DGRAM, Some(Protocol::UDP))?;
    if let Some(options) = options {
        options.apply_to_datagram(&socket, peer)?;
    }
    apply_underlay(options, &socket, peer, false)?;
    let bind = if peer.is_ipv6() {
        SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0))
    };
    socket.bind(&SockAddr::from(bind))?;
    Ok(UdpSocket::from(socket))
}

/// The same bind as `bind_datagram_at`, with the capture's underlay bound first, so the
/// datagram leaves the physical interface while the route still names the device.
pub(crate) fn bind_datagram_at_underlay(
    options: Option<&SocketOptions>,
    addr: SocketAddr,
    peer: SocketAddr,
) -> io::Result<UdpSocket> {
    let socket = Socket::new(domain_of(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if let Some(options) = options {
        options.apply_to_datagram(&socket, addr)?;
    }
    apply_underlay(options, &socket, peer, false)?;
    socket.bind(&SockAddr::from(addr))?;
    Ok(UdpSocket::from(socket))
}

/// The stream socket xray opens: an MPTCP socket when the config asks and the kernel answers,
/// otherwise a plain TCP socket, as Go's `SetMultipathTCP` retries TCP when MPTCP fails.
pub(crate) fn tcp_socket(domain: Domain, mptcp: bool) -> io::Result<Socket> {
    #[cfg(target_os = "linux")]
    if mptcp && let Ok(socket) = Socket::new(domain, Type::STREAM, Some(Protocol::from(262))) {
        return Ok(socket);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = mptcp;
    Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
}

/// Run `attempt` with MPTCP when asked, retrying plain TCP when the MPTCP attempt fails, the
/// fallback Go's `SetMultipathTCP` performs on any error the MPTCP socket reports.
pub(crate) fn mptcp_fallback<T>(
    mptcp: bool,
    attempt: impl Fn(bool) -> io::Result<T>,
) -> io::Result<T> {
    match attempt(mptcp) {
        Err(_) if mptcp => attempt(false),
        result => result,
    }
}

fn domain_of(addr: SocketAddr) -> Domain {
    if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn protect_socket(socket: &Socket, path: &str) -> io::Result<()> {
    use std::os::fd::AsRawFd as _;

    let c_path = std::ffi::CString::new(path)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "protect_path has a NUL byte"))?;
    let bytes = c_path.as_bytes_with_nul();
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.len() > addr.sun_path.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "protect_path is longer than a Unix socket address",
        ));
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (slot, byte) in addr.sun_path.iter_mut().zip(bytes) {
        *slot = libc::c_char::from_ne_bytes([*byte]);
    }
    let fd = socket.as_raw_fd();
    // SAFETY: the descriptor is owned by this call and closed below.
    let unix = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if unix < 0 {
        return Err(io::Error::last_os_error());
    }
    let result = protect_over_unix(unix, &addr, fd);
    // SAFETY: `unix` was opened above and is no longer used.
    unsafe { libc::close(unix) };
    result.map_err(|error| io::Error::new(error.kind(), format!("protect_path `{path}`: {error}")))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn protect_over_unix(
    unix: libc::c_int,
    addr: &libc::sockaddr_un,
    fd: libc::c_int,
) -> io::Result<()> {
    #[repr(align(8))]
    struct Control([u8; 64]);

    let timeout = libc::timeval {
        tv_sec: 3,
        tv_usec: 0,
    };
    for option in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
        // SAFETY: `timeout` outlives the call and `unix` is a live socket.
        let rc = unsafe {
            libc::setsockopt(
                unix,
                libc::SOL_SOCKET,
                option,
                std::ptr::addr_of!(timeout).cast(),
                std::mem::size_of_val(&timeout) as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    // SAFETY: `addr` is initialized with a family and NUL-terminated path.
    let rc = unsafe {
        libc::connect(
            unix,
            std::ptr::addr_of!(*addr).cast(),
            std::mem::size_of_val(addr) as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let data_len = std::mem::size_of::<libc::c_int>() as libc::c_uint;
    let control_len = unsafe { libc::CMSG_SPACE(data_len) } as usize;
    let mut control = Control([0u8; 64]);
    if control_len > control.0.len() {
        return Err(io::Error::other("SCM_RIGHTS control buffer too small"));
    }
    let mut iov = libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.0.as_mut_ptr().cast();
    msg.msg_controllen = control_len;
    // SAFETY: `msg` owns `control` for the duration of the call.
    let cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
    if cmsg.is_null() {
        return Err(io::Error::other("SCM_RIGHTS control message unavailable"));
    }
    // SAFETY: `cmsg` points inside `control`, which is large enough for one descriptor.
    unsafe {
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(data_len) as libc::size_t;
        std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::c_int>(), fd);
    }
    // SAFETY: `msg` references live `iov` and `control` buffers.
    let sent = unsafe { libc::sendmsg(unix, &raw const msg, 0) };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut reply = 0u8;
    // SAFETY: `reply` is one writable byte and `unix` is connected.
    let read = unsafe { libc::read(unix, std::ptr::addr_of_mut!(reply).cast(), 1) };
    if read == 1 {
        Ok(())
    } else if read < 0 {
        Err(io::Error::last_os_error())
    } else {
        Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "protect_path closed without acknowledgement",
        ))
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
#[allow(clippy::unnecessary_wraps)]
fn protect_socket(_socket: &Socket, _path: &str) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
mod platform {
    use super::SocketOptions;
    use socket2::Socket;
    use std::ffi::CString;
    use std::io;
    use std::net::SocketAddr;
    use std::os::fd::AsRawFd as _;

    pub(super) const GOOS: &str = if cfg!(target_os = "macos") {
        "darwin"
    } else {
        std::env::consts::OS
    };

    pub(super) const APPLIES_INTERFACE: bool = cfg!(any(target_os = "linux", target_os = "macos"));

    #[cfg(target_os = "linux")]
    pub(super) fn interface_name(interface: &str) -> io::Result<&str> {
        if interface.len() >= libc::IFNAMSIZ {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "interface name is too long",
            ));
        }
        Ok(interface)
    }

    pub(super) fn bind_interface(
        socket: &Socket,
        interface: &str,
        _index: Option<u32>,
        addr: SocketAddr,
    ) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            let interface = interface_name(interface)?;
            set_str(socket, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, interface)
                .map_err(|e| named("SO_BINDTODEVICE", &e))?;
            let _ = addr;
        }
        #[cfg(target_os = "macos")]
        {
            let name = CString::new(interface)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface name"))?;
            // SAFETY: the name is a live NUL-terminated string.
            let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
            if index == 0 {
                return Err(io::Error::last_os_error());
            }
            let index = i32::try_from(index)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface index"))?;
            if addr.is_ipv6() {
                set_int(socket, libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF, index)?;
            } else {
                set_int(socket, libc::IPPROTO_IP, libc::IP_BOUND_IF, index)?;
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (socket, interface, addr);
        }
        Ok(())
    }

    pub(super) fn apply(
        options: &SocketOptions,
        socket: &Socket,
        addr: SocketAddr,
        tcp: bool,
        listen: bool,
    ) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            if let Some(interface) = &options.interface {
                let interface = interface_name(interface)?;
                set_str(socket, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, interface)
                    .map_err(|e| named("SO_BINDTODEVICE", &e))?;
            }
            if let Some(mark) = options.mark {
                set_int(socket, libc::SOL_SOCKET, libc::SO_MARK, mark)
                    .map_err(|e| named("SO_MARK", &e))?;
            }
            if tcp {
                if let Some(tfo) = options.tfo {
                    let (name, value) = if listen {
                        (libc::TCP_FASTOPEN, tfo)
                    } else {
                        (libc::TCP_FASTOPEN_CONNECT, i32::from(tfo > 0))
                    };
                    set_int(socket, libc::IPPROTO_TCP, name, value)?;
                }
                if let Some(congestion) = &options.congestion {
                    set_str(socket, libc::IPPROTO_TCP, libc::TCP_CONGESTION, congestion)?;
                }
                if let Some(clamp) = options.window_clamp {
                    set_int(socket, libc::IPPROTO_TCP, libc::TCP_WINDOW_CLAMP, clamp)?;
                }
                if let Some(timeout) = options.user_timeout {
                    set_int(socket, libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT, timeout)?;
                }
                if let Some(max_seg) = options.max_seg {
                    set_int(socket, libc::IPPROTO_TCP, libc::TCP_MAXSEG, max_seg)?;
                }
            }
            if options.tproxy != super::Tproxy::Off {
                let level = if addr.is_ipv4() {
                    libc::SOL_IP
                } else {
                    libc::SOL_IPV6
                };
                let name = if addr.is_ipv4() {
                    libc::IP_TRANSPARENT
                } else {
                    libc::IPV6_TRANSPARENT
                };
                set_int(socket, level, name, 1)?;
            }
        }
        #[cfg(target_os = "macos")]
        {
            let _ = options.mark;
            if let Some(interface) = &options.interface {
                let name = CString::new(interface.as_str())
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface name"))?;
                // SAFETY: the name is a live NUL-terminated string.
                let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
                if index == 0 {
                    return Err(io::Error::last_os_error());
                }
                let index = i32::try_from(index)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface index"))?;
                if addr.is_ipv6() {
                    set_int(socket, libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF, index)?;
                } else {
                    set_int(socket, libc::IPPROTO_IP, libc::IP_BOUND_IF, index)?;
                }
            }
            if tcp {
                if let Some(tfo) = options.tfo {
                    let value = if listen {
                        i32::from(tfo > 0)
                    } else if tfo > 0 {
                        2
                    } else {
                        0
                    };
                    set_int(socket, libc::IPPROTO_TCP, libc::TCP_FASTOPEN, value)?;
                }
                if !listen && let Some(max_seg) = options.max_seg {
                    set_int(socket, libc::IPPROTO_TCP, libc::TCP_MAXSEG, max_seg)?;
                }
                let _ = (
                    &options.congestion,
                    options.window_clamp,
                    options.user_timeout,
                );
            }
            let _ = options.tproxy;
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (options, socket, addr, tcp, listen);
        }
        Ok(())
    }

    /// The option that failed, so a device bind refused before a mark reads as the bind it was.
    #[cfg(target_os = "linux")]
    fn named(option: &'static str, error: &io::Error) -> io::Error {
        io::Error::new(error.kind(), format!("{option}: {error}"))
    }

    pub(super) fn set_int(
        socket: &Socket,
        level: libc::c_int,
        name: libc::c_int,
        value: i32,
    ) -> io::Result<()> {
        // SAFETY: `value` outlives the call and the descriptor is the socket's own.
        let rc = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                name,
                std::ptr::addr_of!(value).cast(),
                std::mem::size_of_val(&value) as libc::socklen_t,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub(super) fn set_str(
        socket: &Socket,
        level: libc::c_int,
        name: libc::c_int,
        value: &str,
    ) -> io::Result<()> {
        let value = CString::new(value)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "socket option string"))?;
        // SAFETY: the string is NUL-terminated and outlives the call.
        let rc = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                name,
                value.as_ptr().cast(),
                value.as_bytes_with_nul().len() as libc::socklen_t,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

#[cfg(windows)]
mod platform {
    use super::SocketOptions;
    use socket2::Socket;
    use std::io;
    use std::net::SocketAddr;
    use std::os::windows::io::AsRawSocket as _;
    use windows_sys::Win32::NetworkManagement::IpHelper::if_nametoindex;
    use windows_sys::Win32::Networking::WinSock::{
        IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET, setsockopt,
    };

    pub(super) const GOOS: &str = "windows";
    pub(super) const APPLIES_INTERFACE: bool = true;

    pub(super) fn bind_interface(
        socket: &Socket,
        _interface: &str,
        index: Option<u32>,
        addr: SocketAddr,
    ) -> io::Result<()> {
        let index = index.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "the route has no interface index",
            )
        })?;
        let ipv4 = addr.is_ipv4()
            || matches!(addr.ip(), std::net::IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some());
        if ipv4 {
            let value = i32::from_ne_bytes(index.to_be_bytes());
            set_int(socket, IPPROTO_IP, IP_UNICAST_IF, value)
        } else {
            let value = i32::try_from(index)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface index"))?;
            set_int(socket, IPPROTO_IPV6, IPV6_UNICAST_IF, value)
        }
    }

    pub(super) fn apply(
        options: &SocketOptions,
        socket: &Socket,
        addr: SocketAddr,
        _tcp: bool,
        _listen: bool,
    ) -> io::Result<()> {
        if let Some(interface) = &options.interface {
            let index = interface_index(interface)?;
            bind_interface(socket, interface, Some(index), addr)?;
        }
        Ok(())
    }

    pub(super) fn interface_index(interface: &str) -> io::Result<u32> {
        let name = std::ffi::CString::new(interface)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface name"))?;
        // SAFETY: `name` is a live NUL-terminated ANSI string.
        let index = unsafe { if_nametoindex(name.as_ptr().cast()) };
        if index == 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("interface `{interface}`"),
            ));
        }
        Ok(index)
    }

    pub(super) fn set_int(socket: &Socket, level: i32, name: i32, value: i32) -> io::Result<()> {
        // SAFETY: the value outlives the call and the handle is the socket's own.
        let rc = unsafe {
            setsockopt(
                socket.as_raw_socket() as SOCKET,
                level,
                name,
                std::ptr::addr_of!(value).cast(),
                i32::try_from(std::mem::size_of_val(&value)).unwrap_or(i32::MAX),
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub(super) fn set_str(
        _socket: &Socket,
        _level: i32,
        _name: i32,
        _value: &str,
    ) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "string socket options are not supported on windows",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(text: &str) -> SocketOptions {
        let json = crate::json::parse(text).expect("parses");
        parse(Some(&json)).expect("parses").expect("present")
    }

    fn refused(text: &str) -> String {
        let json = crate::json::parse(text).expect("parses");
        parse(Some(&json)).expect_err("refuses")
    }

    #[test]
    fn a_literal_dial_never_enters_the_resolver() {
        assert_eq!(
            literal_addr("192.0.2.1", 443),
            Some(SocketAddr::from(([192, 0, 2, 1], 443)))
        );
        assert_eq!(
            literal_addr("2001:db8::1", 853),
            Some("[2001:db8::1]:853".parse().unwrap())
        );
        assert_eq!(literal_addr("cloudflare-dns.com", 443), None);
    }

    #[cfg(windows)]
    #[test]
    fn a_windows_interface_is_bound_by_name() {
        use std::ffi::CStr;
        use std::os::windows::io::AsRawSocket as _;
        use windows_sys::Win32::NetworkManagement::IpHelper::if_indextoname;
        use windows_sys::Win32::Networking::WinSock::{
            IP_UNICAST_IF, IPPROTO_IP, SOCKET, getsockopt,
        };

        let mut name = [0u8; 256];
        let index = (1..=64)
            .find(|index| {
                // SAFETY: `name` is a live 256-byte buffer for the returned ANSI string.
                !unsafe { if_indextoname(*index, name.as_mut_ptr()) }.is_null()
            })
            .expect("an interface exists");
        let interface = CStr::from_bytes_until_nul(&name)
            .expect("a terminated name")
            .to_string_lossy()
            .into_owned();
        let mut options = SocketOptions::default();
        options.interface = Some(interface);
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .expect("a socket");
        platform::apply(
            &options,
            &socket,
            "192.0.2.1:443".parse().expect("address"),
            true,
            false,
        )
        .expect("an interface name is bound");
        let mut value = 0i32;
        let mut length = i32::try_from(std::mem::size_of_val(&value)).expect("size");
        // SAFETY: the value and length outlive the call and the handle is the socket's own.
        let rc = unsafe {
            getsockopt(
                socket.as_raw_socket() as SOCKET,
                IPPROTO_IP,
                IP_UNICAST_IF,
                std::ptr::addr_of_mut!(value).cast(),
                &mut length,
            )
        };
        assert_eq!(rc, 0, "the option is readable");
        assert_eq!(value, i32::try_from(index).expect("an index fits"));
    }

    /// A DNS transport with a `dialerProxy` dials through that outbound, so a missing handler is
    /// reported as a proxy failure rather than silently leaking a direct connection.
    #[test]
    fn a_dialer_proxy_owns_the_ech_tcp_dial() {
        let options = parsed(r#"{"dialerProxy":"missing"}"#);
        let error = connect(Some(&options), "127.0.0.1", 1, Duration::from_secs(1))
            .expect_err("no outbound handler is installed");
        assert!(error.contains("dialerProxy"), "{error}");
    }

    #[test]
    fn v6only_is_typed_and_reads_the_inbound_setting() {
        assert!(!parsed("{}").v6_only);
        assert!(parsed(r#"{"v6only":true}"#).v6_only);
        assert!(!parsed(r#"{"v6only":false}"#).v6_only);
        assert!(refused(r#"{"v6only":"true"}"#).contains("v6only"));
        let inbound = |text: &str| crate::json::parse(text).expect("parses");
        assert!(inbound_v6_only(Some(&inbound(
            r#"{"sockopt":{"v6only":true}}"#
        ))));
        assert!(!inbound_v6_only(Some(&inbound(
            r#"{"sockopt":{"v6only":false}}"#
        ))));
        assert!(!inbound_v6_only(None));
    }

    #[test]
    fn v6only_is_set_on_an_ipv6_socket_and_refused_on_an_ipv4_one() {
        let options = parsed(r#"{"v6only":true}"#);
        let v6 = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP)).expect("socket");
        options
            .apply_v6_only(&v6)
            .expect("the option lands on an IPv6 socket");
        assert!(v6.only_v6().expect("reads"));

        #[cfg(unix)]
        {
            let v4 = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).expect("socket");
            assert!(
                options.apply_v6_only(&v4).is_err(),
                "the reference refuses the option on an IPv4 socket"
            );
        }
    }

    #[test]
    fn a_v6only_listener_refuses_a_v4_peer() {
        use std::net::{SocketAddrV6, TcpListener as StdTcpListener};

        // A held v4 loopback port makes a dual-stack bind of the same port collide, so a successful v6-only bind proves the option landed before the bind.
        let reservation =
            StdTcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).expect("reserves a v4 port");
        let port = reservation.local_addr().expect("addr").port();
        let listener = bind_tcp(
            SocketAddr::V6(SocketAddrV6::new(
                std::net::Ipv6Addr::UNSPECIFIED,
                port,
                0,
                0,
            )),
            true,
            false,
        )
        .expect("binds a v6-only listener on the reserved port");
        assert!(
            socket2::SockRef::from(&listener)
                .only_v6()
                .expect("reads the option"),
            "a v6-only listener refuses a v4 peer"
        );
    }

    #[test]
    fn v6only_applies_before_a_datagram_bind() {
        let options = parsed(r#"{"v6only":true}"#);
        let socket = bind_datagram_inbound(
            Some(&options),
            SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0)),
        )
        .expect("binds a v6-only datagram socket");
        let only_v6 = socket2::SockRef::from(&socket)
            .only_v6()
            .expect("reads the option");
        assert!(only_v6);
    }

    #[test]
    fn mptcp_is_typed_and_reads_the_inbound_setting() {
        assert!(!parsed("{}").mptcp);
        assert!(parsed(r#"{"tcpMptcp":true}"#).mptcp);
        assert!(!parsed(r#"{"tcpMptcp":false}"#).mptcp);
        assert!(refused(r#"{"tcpMptcp":"true"}"#).contains("tcpMptcp"));
        let inbound = |text: &str| crate::json::parse(text).expect("parses");
        assert!(inbound_mptcp(Some(&inbound(
            r#"{"sockopt":{"tcpMptcp":true}}"#
        ))));
        assert!(!inbound_mptcp(Some(&inbound(
            r#"{"sockopt":{"tcpMptcp":false}}"#
        ))));
        assert!(!inbound_mptcp(None));
    }

    /// The kernel's `SO_PROTOCOL`, which is `IPPROTO_MPTCP` (262) on a socket Go opened with
    /// `SetMultipathTCP` and `IPPROTO_TCP` on its fallback.
    #[cfg(target_os = "linux")]
    fn protocol_of(fd: std::os::fd::RawFd) -> i32 {
        let mut protocol: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `fd` is live and `protocol`/`len` are valid writable locals for the call.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PROTOCOL,
                std::ptr::addr_of_mut!(protocol).cast(),
                std::ptr::addr_of_mut!(len),
            )
        };
        assert_eq!(rc, 0, "getsockopt(SO_PROTOCOL)");
        protocol
    }

    #[cfg(target_os = "linux")]
    fn mptcp_socket() -> Option<Socket> {
        Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::from(262))).ok()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tcp_mptcp_is_the_protocol_the_kernel_answers() {
        use std::os::fd::AsRawFd;
        let plain = tcp_socket(Domain::IPV4, false).expect("plain TCP socket");
        assert_eq!(protocol_of(plain.as_raw_fd()), libc::IPPROTO_TCP);
        let socket = tcp_socket(Domain::IPV4, true).expect("MPTCP or its TCP fallback");
        let seen = protocol_of(socket.as_raw_fd());
        if mptcp_socket().is_some() {
            assert_eq!(seen, 262, "a kernel with MPTCP must dial MPTCP");
        } else {
            assert_eq!(
                seen,
                libc::IPPROTO_TCP,
                "a kernel without MPTCP falls back to TCP"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_mptcp_listener_binds_mptcp_or_falls_back_to_tcp() {
        use std::os::fd::AsRawFd;
        let listener = bind_tcp(
            SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
            false,
            true,
        )
        .expect("binds an MPTCP listener or its TCP fallback");
        let seen = protocol_of(listener.as_raw_fd());
        let binds_mptcp = mptcp_socket()
            .and_then(|socket| {
                socket
                    .bind(&SockAddr::from(SocketAddr::from((
                        std::net::Ipv4Addr::LOCALHOST,
                        0,
                    ))))
                    .and_then(|()| socket.listen(1))
                    .ok()
            })
            .is_some();
        if binds_mptcp {
            assert_eq!(seen, 262, "a kernel with MPTCP must listen on MPTCP");
        } else {
            assert_eq!(seen, libc::IPPROTO_TCP, "a kernel without MPTCP binds TCP");
        }
    }

    #[test]
    fn an_mptcp_attempt_that_fails_retries_plain_tcp_once() {
        let tries = std::cell::Cell::new(Vec::new());
        let got: io::Result<u8> = mptcp_fallback(true, |mptcp| {
            let mut seen = tries.take();
            seen.push(mptcp);
            tries.set(seen);
            if mptcp {
                Err(io::Error::other("the MPTCP attempt failed"))
            } else {
                Ok(7)
            }
        });
        assert_eq!(got.expect("the plain attempt succeeds"), 7);
        assert_eq!(tries.take(), vec![true, false]);
    }

    #[test]
    fn a_plain_attempt_without_mptcp_is_not_retried() {
        let tries = std::cell::Cell::new(0u8);
        let got: io::Result<()> = mptcp_fallback(false, |mptcp| {
            assert!(!mptcp);
            tries.set(tries.get() + 1);
            Err(io::Error::other("refused"))
        });
        assert!(got.is_err());
        assert_eq!(tries.get(), 1);
    }

    #[test]
    fn a_mapped_destination_uses_the_ipv4_network_family() {
        let mapped: SocketAddr = "[::ffff:192.0.2.1]:443".parse().expect("address");
        assert_eq!(network(true, mapped), "tcp4");
        assert_eq!(network(false, mapped), "udp4");
    }

    #[test]
    fn tfo_follows_xray_zero_and_sign() {
        assert_eq!(parsed(r#"{"tcpFastOpen":true}"#).tfo, Some(256));
        assert_eq!(parsed(r#"{"tcpFastOpen":false}"#).tfo, Some(0));
        assert_eq!(parsed(r#"{"tcpFastOpen":0}"#).tfo, None);
        assert_eq!(parsed(r#"{"tcpFastOpen":-1}"#).tfo, Some(0));
        assert_eq!(parsed(r#"{"tcpFastOpen":5}"#).tfo, Some(5));
        assert_eq!(parsed(r#"{"tcpFastOpen":64}"#).tfo, Some(64));
    }

    #[test]
    fn happy_eyeballs_fields_and_defaults_match_the_reference() {
        let defaults = parsed(r#"{"happyEyeballs":{}}"#)
            .happy_eyeballs
            .expect("present");
        assert_eq!(defaults, HappyEyeballs::default());
        assert!(!defaults.enabled());
        let set = parsed(
            r#"{"happyEyeballs":{"prioritizeIPv6":true,"interleave":0,"tryDelayMs":250,"maxConcurrentTry":2}}"#,
        )
        .happy_eyeballs
        .expect("present");
        assert!(set.prioritize_ipv6);
        assert_eq!(set.interleave, 0);
        assert_eq!(set.try_delay_ms, 250);
        assert_eq!(set.max_concurrent, 2);
        assert!(set.enabled());
        assert!(
            !parsed(r#"{"happyEyeballs":{"tryDelayMs":250}}"#).happy_eyeballs_races(),
            "AsIs leaves the name to the system dialer, as the reference does"
        );
        assert!(
            parsed(r#"{"domainStrategy":"UseIP","happyEyeballs":{"tryDelayMs":250}}"#)
                .happy_eyeballs_races(),
            "a resolving strategy lets the race run"
        );
    }

    #[test]
    fn a_bound_source_keeps_only_its_family() {
        let options = parsed(r#"{"domainStrategy":"UseIP"}"#);
        let v4 = SocketAddr::from((std::net::Ipv4Addr::new(192, 0, 2, 1), 443));
        let v6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 443));
        assert_eq!(options.race_set(&[v4, v6], None), vec![v4, v6]);
        assert_eq!(options.race_set(&[v4, v6], Some(v4.ip())), vec![v4]);
        assert_eq!(options.race_set(&[v4, v6], Some(v6.ip())), vec![v6]);
        let forced = parsed(r#"{"domainStrategy":"forceipv6"}"#);
        assert!(forced.forces_domain());
        assert_eq!(forced.race_set(&[v4], None), Vec::<SocketAddr>::new());
        assert_eq!(forced.race_set(&[v4, v6], None), vec![v6]);
    }

    #[test]
    fn happy_eyeballs_interleaves_the_families() {
        let v4 = |last| {
            SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, last)),
                443,
            )
        };
        let v6 = |last| {
            SocketAddr::new(
                std::net::IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last)),
                443,
            )
        };
        let mut addrs = [v4(1), v4(2), v6(1), v6(2)];
        HappyEyeballs::default().sort(&mut addrs);
        assert_eq!(addrs, [v4(1), v6(1), v4(2), v6(2)]);

        let mut addrs = [v4(1), v4(2), v6(1), v6(2)];
        HappyEyeballs {
            prioritize_ipv6: true,
            ..HappyEyeballs::default()
        }
        .sort(&mut addrs);
        assert_eq!(addrs, [v6(1), v4(1), v6(2), v4(2)]);

        let mut addrs = [v4(1), v4(2), v6(1), v6(2)];
        HappyEyeballs {
            interleave: 0,
            ..HappyEyeballs::default()
        }
        .sort(&mut addrs);
        assert_eq!(addrs, [v4(1), v4(2), v6(1), v6(2)]);
    }

    #[test]
    fn a_socket_config_defaults_keepalive_to_chrome() {
        let default = parsed("{}").keep_alive.expect("keepalive");
        assert_eq!(
            default,
            KeepAlive::Enabled {
                idle: None,
                interval: None
            }
        );
        assert_eq!(default.params(false), Some((Some(45), Some(45))));
        assert_eq!(default.params(true), Some((None, None)));
        let idle = parsed(r#"{"tcpKeepAliveIdle":11}"#)
            .keep_alive
            .expect("keepalive");
        assert_eq!(
            idle,
            KeepAlive::Enabled {
                idle: Some(11),
                interval: None
            }
        );
        assert_eq!(idle.params(false), Some((Some(11), Some(45))));
        assert_eq!(idle.params(true), Some((Some(11), None)));
        assert_eq!(
            parsed(r#"{"tcpKeepAliveIdle":11,"tcpKeepAliveInterval":7}"#).keep_alive,
            Some(KeepAlive::Enabled {
                idle: Some(11),
                interval: Some(7)
            })
        );
        assert_eq!(
            parsed(r#"{"tcpKeepAliveIdle":-1}"#).keep_alive,
            Some(KeepAlive::Disabled)
        );
        assert!(
            refused(r#"{"tcpKeepAliveIdle":10,"tcpKeepAliveInterval":-1}"#).contains("disagree")
        );
    }

    /// The reference's listener applies keepalive only for a nonzero idle or interval: a positive
    /// pair enables it and a negative one disables it, while an explicit zero stays the proto default.
    #[test]
    fn a_nonzero_keepalive_reaches_the_listener() {
        assert!(parsed(r#"{"tcpKeepAliveIdle":11}"#).keep_alive_set);
        assert!(parsed(r#"{"tcpKeepAliveIdle":-1}"#).keep_alive_set);
        assert!(!parsed(r#"{"tcpKeepAliveIdle":0}"#).keep_alive_set);
        assert!(!parsed("{}").keep_alive_set);
    }

    /// A sockopt-carrying dial resolves edge names through the installed resolver, never the bare system resolver just because options exist.
    #[test]
    fn a_sockopt_resolve_uses_the_installed_resolver_not_the_system() {
        if !crate::conn::in_a_quiet_process(
            "sockopt::tests::a_sockopt_resolve_uses_the_installed_resolver_not_the_system",
        ) {
            return;
        }
        let root = crate::json::parse(
            r#"{"dns":{"servers":["udp://127.0.0.1:1"],"hosts":{"edge.test":["192.0.2.9"]}}}"#,
        )
        .expect("parses");
        crate::dnsapp::install(&root).expect("installs");
        assert_eq!(
            parsed("{}").resolve_addr("edge.test", 443),
            Some("192.0.2.9:443".parse().expect("addr"))
        );
    }

    #[test]
    fn domain_strategy_names_and_refusals_match_the_reference() {
        assert_eq!(parsed("{}").domain, DomainStrategy::AsIs);
        assert_eq!(
            parsed(r#"{"domainStrategy":"UseIPv4v6"}"#).domain,
            DomainStrategy::UseIp46
        );
        assert_eq!(
            parsed(r#"{"domainStrategy":"forceIPv6v4"}"#).domain,
            DomainStrategy::ForceIp64
        );
        assert!(refused(r#"{"domainStrategy":"preferIp"}"#).contains("domainStrategy"));
    }

    #[test]
    fn address_port_strategy_names_and_refusals_match_the_reference() {
        assert_eq!(parsed("{}").address_port, AddressPortStrategy::None);
        assert_eq!(
            parsed(r#"{"addressPortStrategy":"none"}"#).address_port,
            AddressPortStrategy::None
        );
        assert_eq!(
            parsed(r#"{"addressPortStrategy":"SRVPortOnly"}"#).address_port,
            AddressPortStrategy::SrvPortOnly
        );
        assert_eq!(
            parsed(r#"{"addressPortStrategy":"srvAddressOnly"}"#).address_port,
            AddressPortStrategy::SrvAddressOnly
        );
        assert_eq!(
            parsed(r#"{"addressPortStrategy":"SrvPortAndAddress"}"#).address_port,
            AddressPortStrategy::SrvPortAndAddress
        );
        assert_eq!(
            parsed(r#"{"addressPortStrategy":"txtportonly"}"#).address_port,
            AddressPortStrategy::TxtPortOnly
        );
        assert_eq!(
            parsed(r#"{"addressPortStrategy":"txtAddressOnly"}"#).address_port,
            AddressPortStrategy::TxtAddressOnly
        );
        assert_eq!(
            parsed(r#"{"addressPortStrategy":"TxtPortAndAddress"}"#).address_port,
            AddressPortStrategy::TxtPortAndAddress
        );
        assert!(
            refused(r#"{"addressPortStrategy":"preferIp"}"#)
                .contains("unsupported address and port strategy")
        );
    }

    #[test]
    fn custom_options_are_typed() {
        let options = parsed(
            r#"{"customSockopt":[{"system":"darwin","network":"tcp","level":"1","opt":"2","type":"int","value":"65536"},{"system":"linux","network":"udp","level":"17","opt":"1","type":"str","value":"x"}]}"#,
        );
        assert_eq!(options.custom.len(), 2);
        assert_eq!(options.custom[0].value, CustomValue::Int(65536));
        assert_eq!(options.custom[1].value, CustomValue::Str("x".to_owned()));
        assert!(
            refused(r#"{"customSockopt":[{"opt":"2","type":"bool","value":"1"}]}"#)
                .contains("unknown")
        );
        assert!(refused(r#"{"customSockopt":[{"type":"int","value":"x"}]}"#).contains("opt"));
        assert!(
            refused(r#"{"customSockopt":[{"opt":"2","type":"int","value":"x"}]}"#).contains("int")
        );
        assert_eq!(
            parsed(r#"{"customSockopt":[{"opt":"2","type":"int","value":"0"}]}"#).custom[0].value,
            CustomValue::Int(0)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_linux_interface_name_at_the_limit_is_refused() {
        let name = "a".repeat(libc::IFNAMSIZ);
        assert!(platform::interface_name(&name).is_err());
        let name = "a".repeat(libc::IFNAMSIZ - 1);
        assert!(platform::interface_name(&name).is_ok());
    }

    #[test]
    fn an_invalid_socket_value_is_refused() {
        assert!(refused(r#"{"mark":"1"}"#).contains("mark"));
        assert!(refused(r#"{"tcpWindowClamp":1.5}"#).contains("int32"));
        assert!(refused(r#"{"interface":4}"#).contains("interface"));
    }

    #[test]
    fn use_ipv4_picks_a_v4_address() {
        let options = parsed(r#"{"domainStrategy":"useipv4"}"#);
        let addr = options.resolve("localhost", 443).expect("resolves");
        assert!(addr.is_ipv4());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_bad_interface_fails_before_connect() {
        let options = parsed(r#"{"interface":"ferrox-no-such-interface"}"#);
        let err = connect(Some(&options), "127.0.0.1", 9, Duration::from_millis(10))
            .expect_err("interface is absent");
        assert!(err.contains("options"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn keepalive_and_custom_options_reach_the_connected_socket() {
        use std::net::TcpListener;
        use std::os::fd::AsRawFd as _;

        let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
        let port = listener.local_addr().expect("addr").port();
        let (keep, held) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accepts");
            let _ = held.recv();
            drop(stream);
        });
        let text = format!(
            r#"{{"tcpKeepAliveIdle":11,"tcpKeepAliveInterval":7,"customSockopt":[{{"system":"{}","network":"tcp","level":"{}","opt":"{}","type":"int","value":"1"}}]}}"#,
            platform::GOOS,
            libc::IPPROTO_TCP,
            libc::TCP_NODELAY
        );
        let options = parsed(&text);
        let stream =
            connect(Some(&options), "127.0.0.1", port, Duration::from_secs(5)).expect("connects");
        let fd = stream.as_raw_fd();
        assert_ne!(get_int(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE), 0);
        #[cfg(target_os = "macos")]
        assert_eq!(get_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPALIVE), 11);
        #[cfg(target_os = "linux")]
        assert_eq!(get_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE), 11);
        assert_eq!(get_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL), 7);
        assert_ne!(get_int(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY), 0);
        keep.send(()).expect("releases the peer");
        worker.join().expect("accepts");
    }

    #[cfg(unix)]
    #[test]
    fn a_carrier_datagram_and_a_flow_dial_take_the_same_options() {
        use std::net::TcpListener;
        use std::os::fd::AsRawFd as _;

        let text = format!(
            r#"{{"customSockopt":[{{"system":"{}","network":"","level":"{}","opt":"{}","type":"int","value":"512"}}]}}"#,
            platform::GOOS,
            libc::SOL_SOCKET,
            libc::SO_RCVLOWAT
        );
        let options = parsed(&text);
        let datagram = bind_datagram(Some(&options), "127.0.0.1:0").expect("the carrier binds");
        assert_eq!(
            get_int(datagram.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVLOWAT),
            512
        );
        let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
        let port = listener.local_addr().expect("addr").port();
        let stream = connect(Some(&options), "127.0.0.1", port, Duration::from_secs(5))
            .expect("the flow dials");
        assert_eq!(
            get_int(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVLOWAT),
            512
        );
    }

    #[test]
    fn a_fallback_mark_yields_to_an_explicit_mark() {
        let explicit = parsed(r#"{"mark":3}"#).with_fallback_mark(Some(7));
        assert_eq!(explicit.effective_mark("tcp"), Some(3));
        let unset = SocketOptions::default().with_fallback_mark(Some(7));
        assert_eq!(unset.effective_mark("tcp"), Some(7));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_device_bind_fails_before_the_mark_is_set() {
        let options = parsed(r#"{"interface":"ferrox-no-dev","mark":1}"#);
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).expect("socket");
        let err = options
            .apply(&socket, "127.0.0.1:9".parse().expect("addr"), true, false)
            .expect_err("the interface is absent");
        assert!(err.to_string().contains("SO_BINDTODEVICE"), "{err}");
    }

    #[cfg(unix)]
    fn get_int(fd: std::os::fd::RawFd, level: libc::c_int, name: libc::c_int) -> i32 {
        let mut value = 0i32;
        let mut len = std::mem::size_of_val(&value) as libc::socklen_t;
        // SAFETY: the descriptor is live and the value buffer is writable.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                level,
                name,
                std::ptr::addr_of_mut!(value).cast(),
                &raw mut len,
            )
        };
        assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
        value
    }
}

#[cfg(test)]
mod strategy_parse_cost {
    use super::{AddressPortStrategy, DomainStrategy};

    fn domain_old(text: &str) -> Result<DomainStrategy, String> {
        match text.trim().to_ascii_lowercase().as_str() {
            "" | "asis" => Ok(DomainStrategy::AsIs),
            "useip" | "forceip" => Ok(DomainStrategy::UseIp),
            "useipv4" => Ok(DomainStrategy::UseIp4),
            "useipv6" => Ok(DomainStrategy::UseIp6),
            "useipv4v6" => Ok(DomainStrategy::UseIp46),
            "useipv6v4" => Ok(DomainStrategy::UseIp64),
            "forceipv4" => Ok(DomainStrategy::ForceIp4),
            "forceipv6" => Ok(DomainStrategy::ForceIp6),
            "forceipv4v6" => Ok(DomainStrategy::ForceIp46),
            "forceipv6v4" => Ok(DomainStrategy::ForceIp64),
            other => Err(format!("unsupported sockopt domainStrategy {other}")),
        }
    }

    fn address_old(text: &str) -> Result<AddressPortStrategy, String> {
        match text.to_ascii_lowercase().as_str() {
            "none" | "" => Ok(AddressPortStrategy::None),
            "srvportonly" => Ok(AddressPortStrategy::SrvPortOnly),
            "srvaddressonly" => Ok(AddressPortStrategy::SrvAddressOnly),
            "srvportandaddress" => Ok(AddressPortStrategy::SrvPortAndAddress),
            "txtportonly" => Ok(AddressPortStrategy::TxtPortOnly),
            "txtaddressonly" => Ok(AddressPortStrategy::TxtAddressOnly),
            "txtportandaddress" => Ok(AddressPortStrategy::TxtPortAndAddress),
            other => Err(format!("unsupported address and port strategy: {other}")),
        }
    }

    #[inline(never)]
    fn domain_fast(text: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                DomainStrategy::parse(std::hint::black_box(text))
                    .map_or(99, |strategy| strategy as usize),
            );
        }
        total
    }

    #[inline(never)]
    fn domain_lower(text: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                domain_old(std::hint::black_box(text)).map_or(99, |strategy| strategy as usize),
            );
        }
        total
    }

    #[inline(never)]
    fn address_fast(text: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                AddressPortStrategy::parse(std::hint::black_box(text))
                    .map_or(99, |strategy| strategy as usize),
            );
        }
        total
    }

    #[inline(never)]
    fn address_lower(text: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                address_old(std::hint::black_box(text)).map_or(99, |strategy| strategy as usize),
            );
        }
        total
    }

    #[test]
    fn the_sockopt_strategy_costs_the_comparison_not_the_fold() {
        for text in ["", " ASIS ", "UseIP", "forceipv4v6", "forceipv6v4"] {
            assert_eq!(
                DomainStrategy::parse(text).map(|strategy| strategy as usize),
                domain_old(text).map(|strategy| strategy as usize),
                "{text}"
            );
        }
        for text in ["", "NONE", "SrvPortOnly", "txtportandaddress"] {
            assert_eq!(
                AddressPortStrategy::parse(text).map(|strategy| strategy as usize),
                address_old(text).map(|strategy| strategy as usize),
                "{text}"
            );
        }
        assert_eq!(
            domain_fast(" FORCEIPV6V4 ", 512),
            domain_lower(" FORCEIPV6V4 ", 512)
        );
        assert_eq!(
            address_fast("TxtPortAndAddress", 512),
            address_lower("TxtPortAndAddress", 512)
        );
    }
}
