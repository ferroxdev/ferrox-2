//! The `auto_route` switch: the default route the TUN device captures, the
//! prefixes the config names, and the prefixes it keeps off the tunnel, all
//! installed through the platform's routing table and removed when the inbound
//! stops.

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use std::sync::{Mutex, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak};

#[cfg(any(target_os = "linux", target_os = "macos"))]
use route_manager::RouteKind;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use route_manager::{Route, RouteManager};

/// The captures in force, one per open TUN inbound, shared with the dial path so an address resolved after the routes landed is pinned before it is dialled. Two inbounds each hold their own table entry, so one closing does not unpin the other's edges.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn capture() -> &'static Mutex<Vec<Weak<Guard>>> {
    static CAPTURE: OnceLock<Mutex<Vec<Weak<Guard>>>> = OnceLock::new();
    CAPTURE.get_or_init(|| Mutex::new(Vec::new()))
}

/// The route each live underlay pin currently installs, shared so the last owner deletes the
/// replacement rather than the record it read. An entry leaves when its final guard closes.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
static CAPTURE_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Changes whenever a capture installs or drops, so a learned endpoint pin is not trusted across captures.
pub(crate) fn capture_generation() -> u64 {
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        CAPTURE_GENERATION.load(std::sync::atomic::Ordering::Relaxed)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        0
    }
}

/// Restore every live capture's routes for a process that is exiting. A signal
/// or `TerminateProcess` skips `Drop`, so the CLI's stop file and the signal
/// handler both call this before `exit`.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) fn release_all() {
    let _operation = route_operation();
    let guards: Vec<Arc<Guard>> = capture().lock().map_or_default(|mut slot| {
        slot.retain(|weak| weak.strong_count() > 0);
        slot.iter().filter_map(Weak::upgrade).collect()
    });
    for guard in guards {
        guard.release_now();
    }
    if let Ok(mut manager) = RouteManager::new() {
        retry_pending(&mut manager);
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub(crate) fn release_all() {}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn installed_pins() -> &'static Mutex<HashMap<(IpAddr, u8), Route>> {
    static PINS: OnceLock<Mutex<HashMap<(IpAddr, u8), Route>>> = OnceLock::new();
    PINS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Routes whose delete failed transiently (a full descriptor table cannot open the netlink socket), kept for the next guard to retry.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn pending_deletes() -> &'static Mutex<Vec<Route>> {
    static PENDING: OnceLock<Mutex<Vec<Route>>> = OnceLock::new();
    PENDING.get_or_init(|| Mutex::new(Vec::new()))
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[allow(clippy::type_complexity)]
fn pending_replaced() -> &'static Mutex<Vec<((IpAddr, u8), Route)>> {
    static PENDING_REPLACED: std::sync::OnceLock<Mutex<Vec<((IpAddr, u8), Route)>>> =
        std::sync::OnceLock::new();
    PENDING_REPLACED.get_or_init(|| Mutex::new(Vec::new()))
}

/// Put back pre-existing routes replaced by released pins, where nothing live covers the key now and no other guard holds it. `AlreadyExists` is success (someone restored first); a vanished gateway simply fails the re-add and is ignored.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn restore_replaced(
    manager: &mut RouteManager,
    replaced: Vec<((IpAddr, u8), Route)>,
    others: &[Arc<Guard>],
) {
    if replaced.is_empty() {
        return;
    }
    let live_keys: std::collections::HashSet<(IpAddr, u8)> =
        manager.list().map_or_default(|routes| {
            routes
                .iter()
                .filter(|route| is_main_table(route))
                .map(|route| (route.destination(), route.prefix()))
                .collect()
        });
    for (key, route) in replaced {
        if should_restore_replaced(live_keys.contains(&key), another_pin_holds(key, others)) {
            let _ = manager.add(&route);
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[allow(clippy::type_complexity)]
fn pending_scoped() -> &'static Mutex<Vec<ScopedPin>> {
    static PENDING_SCOPED: std::sync::OnceLock<Mutex<Vec<ScopedPin>>> = std::sync::OnceLock::new();
    PENDING_SCOPED.get_or_init(|| Mutex::new(Vec::new()))
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[allow(clippy::type_complexity)]
fn pending_pinned() -> &'static Mutex<Vec<((IpAddr, u8), Route)>> {
    static PENDING: OnceLock<Mutex<Vec<((IpAddr, u8), Route)>>> = OnceLock::new();
    PENDING.get_or_init(|| Mutex::new(Vec::new()))
}

/// Serializes route installs against direct dials: a dial holds the read side from its underlay check through its connect, and an install takes the write side, so a capture cannot land underneath a decision already made.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn route_lock() -> &'static RwLock<()> {
    static ROUTES: OnceLock<RwLock<()>> = OnceLock::new();
    ROUTES.get_or_init(|| RwLock::new(()))
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) fn route_read() -> RwLockReadGuard<'static, ()> {
    route_lock()
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn route_write() -> RwLockWriteGuard<'static, ()> {
    route_lock()
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Serializes an install against a guard's release, so a route one guard is retiring cannot be adopted by a successor before the old owner's delete decision.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn route_operation_lock() -> &'static Mutex<()> {
    static OPERATION: OnceLock<Mutex<()>> = OnceLock::new();
    OPERATION.get_or_init(|| Mutex::new(()))
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn route_operation() -> std::sync::MutexGuard<'static, ()> {
    route_operation_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A route lookup reads an IPv4-mapped destination as the IPv4 address the kernel routes.
pub(crate) fn route_address(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(address) => address
            .to_ipv4_mapped()
            .map_or(IpAddr::V6(address), IpAddr::V4),
        IpAddr::V4(address) => IpAddr::V4(address),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
thread_local! {
    static DIAL_UNDERLAY: std::cell::RefCell<Option<(IpAddr, String, Option<u32>)>> =
        const { std::cell::RefCell::new(None) };
}

// A local DNS dial resolves its server name inside the socket path, so the underlay is staged once the destination address is known.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
thread_local! {
    static FORCE_UNDERLAY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) fn force_underlay() {
    FORCE_UNDERLAY.with(|flag| flag.set(true));
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub(crate) fn force_underlay() {}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) fn take_underlay_force() -> bool {
    FORCE_UNDERLAY.with(std::cell::Cell::take)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub(crate) fn take_underlay_force() -> bool {
    false
}

/// The effective route into a capture and the physical route an underlay bind should use.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
struct DialRoute {
    captured: bool,
    underlay: Option<(String, Option<u32>)>,
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
impl DialRoute {
    fn uncaptured() -> Self {
        Self {
            captured: false,
            underlay: None,
        }
    }
}

/// Classify one destination against every live capture in a single route-table read per guard:
/// the effective route decides whether it enters a device, and the filtered route picks the
/// physical underlay a socket binds to.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn dial_route(address: IpAddr) -> io::Result<DialRoute> {
    let address = route_address(address);
    let guards: Vec<Arc<Guard>> = {
        let mut slot = capture()
            .lock()
            .map_err(|_| io::Error::other("the capture registry is poisoned"))?;
        slot.retain(|weak| weak.strong_count() > 0);
        slot.iter().filter_map(Weak::upgrade).collect()
    };
    let mut captured = false;
    let mut underlay = None;
    let mut failure = None;
    for guard in guards {
        match guard.route_to(address) {
            Ok(route) if route.captured => {
                captured = true;
                if route.underlay.is_some() {
                    underlay = route.underlay;
                    break;
                }
            }
            Ok(_) => {}
            Err(error) => {
                failure.get_or_insert(error);
            }
        }
    }
    if captured && (underlay.is_some() || failure.is_none()) {
        return Ok(DialRoute { captured, underlay });
    }
    if let Some(error) = failure {
        return Err(error);
    }
    Ok(DialRoute::uncaptured())
}

/// Bind the next dial to the underlay that currently carries `address`, so a direct destination
/// does not need a host route that would exempt unrelated traffic from the capture.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) fn bind_dial(address: IpAddr) {
    let _ = stage_dial(address);
}

/// The classification behind `bind_dial`, so a caller that needs the answer does not scan the
/// table again.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) fn stage_dial(address: IpAddr) -> io::Result<bool> {
    let address = route_address(address);
    DIAL_UNDERLAY.with(|slot| *slot.borrow_mut() = None);
    let route = dial_route(address)?;
    if route.captured
        && let Some((interface, index)) = route.underlay
    {
        DIAL_UNDERLAY.with(|slot| *slot.borrow_mut() = Some((address, interface, index)));
    }
    Ok(route.captured)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub(crate) fn bind_dial(_address: IpAddr) {}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub(crate) fn stage_dial(_address: IpAddr) -> io::Result<bool> {
    Ok(false)
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) fn dial_underlay() -> Option<(IpAddr, String, Option<u32>)> {
    DIAL_UNDERLAY.with(std::cell::RefCell::take)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub(crate) fn dial_underlay() -> Option<(IpAddr, String, Option<u32>)> {
    None
}

#[cfg_attr(any(target_os = "android", target_os = "ios"), allow(dead_code))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PinOutcome {
    Uncaptured,
    Pinned,
    Refused,
}

pub(crate) fn pin_dialled(address: IpAddr) -> bool {
    matches!(pin_dialled_outcome(address), PinOutcome::Pinned)
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) fn pin_dialled_outcome(address: IpAddr) -> PinOutcome {
    let address = route_address(address);
    if address.is_unspecified() || address.is_loopback() {
        return PinOutcome::Uncaptured;
    }
    let Ok(guards) = capture().lock().map(|mut slot| {
        slot.retain(|weak| weak.strong_count() > 0);
        slot.iter().filter_map(Weak::upgrade).collect::<Vec<_>>()
    }) else {
        return PinOutcome::Refused;
    };
    let mut covered = false;
    let mut pinned = true;
    for guard in guards {
        if let Some(success) = guard.pin(address) {
            covered = true;
            pinned &= success;
        }
    }
    if !covered {
        PinOutcome::Uncaptured
    } else if pinned {
        PinOutcome::Pinned
    } else {
        PinOutcome::Refused
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub(crate) fn pin_dialled_outcome(_address: IpAddr) -> PinOutcome {
    PinOutcome::Uncaptured
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) fn unpin_dialled(address: IpAddr) -> bool {
    let address = route_address(address);
    let Ok(guards) = capture()
        .lock()
        .map(|slot| slot.iter().filter_map(Weak::upgrade).collect::<Vec<_>>())
    else {
        return false;
    };
    let mut removed = false;
    for guard in guards {
        removed |= guard.unpin(address);
    }
    removed
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub(crate) fn unpin_dialled(_address: IpAddr) -> bool {
    false
}

/// Whether a TUN capture is live, so a resolver's hijack address is reachable through it rather
/// than through the physical route the app's own edges still use before the routes land.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) fn live_capture() -> bool {
    capture()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .any(|guard| guard.strong_count() > 0)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub(crate) fn live_capture() -> bool {
    false
}

/// Whether a live capture already sends this address into a TUN device.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) fn captured(address: IpAddr) -> io::Result<bool> {
    Ok(dial_route(address)?.captured)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub(crate) fn captured(_address: IpAddr) -> io::Result<bool> {
    Ok(false)
}

/// What one open device captures: the half-default of each family it carries,
/// the prefixes the config names, and the prefixes it must not capture.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Plan {
    routes: Vec<(IpAddr, u8)>,
    keep: Vec<(IpAddr, u8)>,
    pins: Vec<(IpAddr, u8)>,
    strict: bool,
    /// An explicit route or keep prefix named a family the device does not carry and was dropped.
    dropped: bool,
}

impl Plan {
    /// Build the plan. A family is captured only when the device carries an
    /// address of it, so a v4-only tunnel does not blackhole v6. An excluded
    /// prefix keeps whatever route already carried it, pinned before the
    /// half-defaults land so longest-prefix still sends it where it went.
    pub(crate) fn new(v4: bool, v6: bool, routes: &[(IpAddr, u8)], keep: &[(IpAddr, u8)]) -> Self {
        let mut all = Vec::with_capacity(routes.len() + 4);
        if v4 {
            all.push((IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 1));
            all.push((IpAddr::V4(std::net::Ipv4Addr::new(128, 0, 0, 0)), 1));
        }
        if v6 {
            all.push((IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 1));
            all.push((
                IpAddr::V6(std::net::Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0)),
                1,
            ));
        }
        all.extend_from_slice(routes);
        Self::build(v4, v6, &all, keep, true)
    }

    /// A plan that captures only the named routes, for a tunnel whose default route is the host's
    /// choice rather than every destination.
    pub(crate) fn routed(
        v4: bool,
        v6: bool,
        routes: &[(IpAddr, u8)],
        keep: &[(IpAddr, u8)],
    ) -> Self {
        Self::build(v4, v6, routes, keep, false)
    }

    fn build(
        v4: bool,
        v6: bool,
        routes: &[(IpAddr, u8)],
        keep: &[(IpAddr, u8)],
        skip_default: bool,
    ) -> Self {
        let mut plan = Self {
            routes: Vec::new(),
            keep: Vec::new(),
            pins: Vec::new(),
            strict: false,
            dropped: false,
        };
        let kept = |address: IpAddr, prefix: u8| {
            keep.iter().any(|(outer, outer_prefix)| {
                same_family(*outer, address) && covers(*outer, *outer_prefix, address, prefix)
            })
        };
        for (address, prefix) in routes {
            let address = network(*address, *prefix);
            if (address.is_ipv4() && !v4) || (address.is_ipv6() && !v6) {
                eprintln!("tun inbound: the device carries no route family for {address}/{prefix}");
                plan.dropped = true;
                continue;
            }
            if (skip_default && *prefix == 0)
                || plan.routes.contains(&(address, *prefix))
                || kept(address, *prefix)
            {
                continue;
            }
            plan.routes.push((address, *prefix));
        }
        for (address, prefix) in keep {
            let address = network(*address, *prefix);
            if (address.is_ipv4() && !v4) || (address.is_ipv6() && !v6) {
                // An excluded prefix for a family the device cannot capture needs no exclusion; only a dropped capture leaks.
                eprintln!("tun inbound: the device carries no route family for {address}/{prefix}");
                continue;
            }
            plan.keep.push((address, *prefix));
        }
        plan.keep.retain(|(excluded, prefix)| {
            plan.routes.iter().any(|(captured, captured_prefix)| {
                overlaps(*excluded, *prefix, *captured, *captured_prefix)
            })
        });
        plan
    }

    /// Name the server edges that may move when the host changes networks. They are pinned like a
    /// kept prefix before the capture lands, but a later dial may move them to the current underlay.
    pub(crate) fn with_strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[allow(dead_code)]
    pub(crate) fn strict(&self) -> bool {
        self.strict
    }

    pub(crate) fn with_pins(mut self, pins: &[(IpAddr, u8)]) -> Self {
        let mut kept = Vec::with_capacity(pins.len());
        for (address, prefix) in pins {
            let address = network(*address, *prefix);
            if self.routes.iter().any(|(captured, captured_prefix)| {
                covers(*captured, *captured_prefix, address, *prefix)
            }) {
                kept.push((address, *prefix));
            }
        }
        self.pins = kept;
        self
    }

    /// Whether an explicit route named a family the device does not carry.
    #[cfg(test)]
    pub(crate) fn dropped(&self) -> bool {
        self.dropped
    }

    /// Whether the device has anything to install. A route dropped for a family the
    /// device does not carry is not a reason to refuse: a v4-only device has no v6
    /// path for that prefix to leak through, and the family it does carry still lands.
    pub(crate) fn is_servable(&self) -> bool {
        !self.routes.is_empty() || !self.pins.is_empty() || !self.keep.is_empty()
    }

    /// The prefixes the plan captures, in install order.
    #[cfg_attr(any(target_os = "android", target_os = "ios"), allow(dead_code))]
    pub(crate) fn routes(&self) -> &[(IpAddr, u8)] {
        &self.routes
    }

    /// The prefixes the plan leaves where they were.
    #[cfg_attr(any(target_os = "android", target_os = "ios"), allow(dead_code))]
    pub(crate) fn keep(&self) -> &[(IpAddr, u8)] {
        &self.keep
    }

    /// The server edges the plan pins to whatever underlay carries them now.
    #[cfg_attr(any(target_os = "android", target_os = "ios"), allow(dead_code))]
    pub(crate) fn pins(&self) -> &[(IpAddr, u8)] {
        &self.pins
    }
}

/// Linux `strict_route` kill-switch state: the `inet ferrox` table this guard installed. Deleting it is ordered after route deletes so there is never a window where capture stands but the firewall is already gone.
#[cfg(target_os = "linux")]
#[derive(Debug)]
struct NftState;

#[cfg(target_os = "linux")]
fn nft_binary() -> Option<std::path::PathBuf> {
    ["/usr/sbin/nft", "/sbin/nft", "nft"]
        .iter()
        .map(std::path::PathBuf::from)
        .find(|path| path.is_absolute() && path.exists())
        .or_else(|| Some(std::path::PathBuf::from("nft")))
}

#[cfg(target_os = "linux")]
fn nft_run(args: &[&str]) -> bool {
    let Some(nft) = nft_binary() else {
        return false;
    };
    std::process::Command::new(nft)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// Install the strict table: output chain defaults to drop, loopback, the TUN interface, and every pinned/kept destination allowed. A previous crashed process's table is swept first (the sweep is also the crash-leak bound: a leftover table blocks egress until the next ferrox run or the manual remedy this prints).
#[cfg(target_os = "linux")]
fn nft_install(interface: &str, allowed_v4: &[IpAddr], allowed_v6: &[IpAddr]) -> bool {
    if !nft_run(&["--version"]) {
        eprintln!(
            "tun inbound: strict_route needs nftables (`nft` not usable); falling back to capture-retention semantics"
        );
        return false;
    }
    let _ = nft_run(&["delete", "table", "inet", "ferrox"]);
    let mut ok = nft_run(&["add", "table", "inet", "ferrox"])
        && nft_run(&[
            "add", "chain", "inet", "ferrox", "output", "{", "type", "filter", "hook", "output",
            "priority", "0;", "policy", "drop;", "}",
        ])
        && nft_run(&[
            "add", "rule", "inet", "ferrox", "output", "iif", "\"lo\"", "accept",
        ])
        && nft_run(&[
            "add",
            "rule",
            "inet",
            "ferrox",
            "output",
            "oifname",
            &format!("\"{interface}\""),
            "accept",
        ]);
    if ok && !allowed_v4.is_empty() {
        let joined = allowed_v4
            .iter()
            .map(std::string::ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        ok = nft_run(&[
            "add",
            "rule",
            "inet",
            "ferrox",
            "output",
            "ip",
            "daddr",
            &format!("{{ {joined} }}"),
            "accept",
        ]);
    }
    if ok && !allowed_v6.is_empty() {
        let joined = allowed_v6
            .iter()
            .map(std::string::ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        ok = nft_run(&[
            "add",
            "rule",
            "inet",
            "ferrox",
            "output",
            "ip6",
            "daddr",
            &format!("{{ {joined} }}"),
            "accept",
        ]);
    }
    if !ok {
        eprintln!(
            "tun inbound: strict_route nft install failed; falling back to capture-retention semantics (manual remedy: nft delete table inet ferrox)"
        );
        let _ = nft_run(&["delete", "table", "inet", "ferrox"]);
        return false;
    }
    true
}

#[cfg(target_os = "linux")]
fn nft_allow(address: IpAddr) {
    let (family, value) = if address.is_ipv4() {
        ("ip", address.to_string())
    } else {
        ("ip6", address.to_string())
    };
    let _ = nft_run(&[
        "add", "rule", "inet", "ferrox", "output", family, "daddr", &value, "accept",
    ]);
}

#[cfg(target_os = "linux")]
fn nft_delete() {
    let _ = nft_run(&["delete", "table", "inet", "ferrox"]);
}

/// macOS `strict_route` pf state: the pre-existing main ruleset (restored on cleanup) plus this guard's allow sets. The anchor is `ferrox`; the main ruleset gains an `anchor "ferrox"` line and a closing `block quick all` only while a strict guard lives.
#[cfg(target_os = "macos")]
#[derive(Clone)]
struct PfState {
    interface: String,
    allowed_v4: Vec<IpAddr>,
    allowed_v6: Vec<IpAddr>,
    backup_rules: String,
}

#[cfg(target_os = "macos")]
fn pfctl(args: &[&str]) -> Option<std::process::Output> {
    std::process::Command::new("/sbin/pfctl")
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .ok()
        .filter(|output| output.status.success())
}

#[cfg(target_os = "macos")]
fn pf_rules_text(state: &PfState) -> String {
    let mut text = String::from("pass quick on lo0 all\n");
    text.push_str(&format!("pass quick on {} all\n", state.interface));
    if !state.allowed_v4.is_empty() {
        let joined = state
            .allowed_v4
            .iter()
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        text.push_str(&format!(
            "pass quick inet proto {{ tcp udp }} to {{ {joined} }}\n"
        ));
    }
    if !state.allowed_v6.is_empty() {
        let joined = state
            .allowed_v6
            .iter()
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        text.push_str(&format!(
            "pass quick inet6 proto {{ tcp udp }} to {{ {joined} }}\n"
        ));
    }
    text.push_str("block quick all\n");
    text
}

#[cfg(target_os = "macos")]
fn pf_write_temp(tag: &str, text: &str) -> Option<std::path::PathBuf> {
    use std::io::Write as _;
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |age| age.as_millis());
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "ferrox-pf-{tag}-{}-{stamp}-{seq}.rules",
        std::process::id()
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&path).ok()?;
    file.write_all(text.as_bytes()).ok()?;
    Some(path)
}

#[cfg(target_os = "macos")]
fn pf_load_anchor(state: &PfState) -> bool {
    let Some(path) = pf_write_temp("anchor", &pf_rules_text(state)) else {
        return false;
    };
    let ok = pfctl(&["-a", "ferrox", "-f", &path.to_string_lossy()]).is_some();
    let _ = std::fs::remove_file(&path);
    ok
}

#[cfg(target_os = "macos")]
fn pf_strip_own_anchor_lines(rules: &str) -> String {
    // Strip any anchor line a crashed predecessor left in the live ruleset, so restores never accumulate ours.
    rules
        .lines()
        .filter(|line| line.trim() != "anchor \"ferrox\"")
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(target_os = "macos")]
fn pf_install(
    interface: &str,
    allowed_v4: Vec<IpAddr>,
    allowed_v6: Vec<IpAddr>,
) -> Option<PfState> {
    let info = pfctl(&["-s", "info"])?;
    let info_text = String::from_utf8_lossy(&info.stdout);
    if !info_text.contains("Status: Enabled") {
        eprintln!(
            "tun inbound: strict_route needs pf enabled (`pfctl -s info` does not report Enabled); falling back to capture-retention semantics"
        );
        return None;
    }
    let backup = pfctl(&["-s", "rules"])?;
    let backup_rules = pf_strip_own_anchor_lines(&String::from_utf8_lossy(&backup.stdout));
    let state = PfState {
        interface: interface.to_owned(),
        allowed_v4,
        allowed_v6,
        backup_rules,
    };
    pfctl(&["-a", "ferrox", "-F", "all"]);
    if !pf_load_anchor(&state) {
        eprintln!(
            "tun inbound: strict_route pf anchor load failed; falling back to capture-retention semantics"
        );
        return None;
    }
    let mut main_rules = state.backup_rules.clone();
    main_rules.push_str("\nanchor \"ferrox\"\nblock quick all\n");
    let Some(path) = pf_write_temp("main", &main_rules) else {
        pf_delete_state(&state);
        return None;
    };
    let loaded = pfctl(&["-f", &path.to_string_lossy()]).is_some();
    let _ = std::fs::remove_file(&path);
    if !loaded {
        eprintln!(
            "tun inbound: strict_route pf main load failed; falling back to capture-retention semantics"
        );
        pf_delete_state(&state);
        return None;
    }
    Some(state)
}

#[cfg(target_os = "macos")]
fn pending_pf() -> &'static Mutex<Vec<PfState>> {
    static PENDING_PF: std::sync::OnceLock<Mutex<Vec<PfState>>> = std::sync::OnceLock::new();
    PENDING_PF.get_or_init(|| Mutex::new(Vec::new()))
}

#[cfg(target_os = "windows")]
fn pending_wfp() -> &'static Mutex<Vec<WfpState>> {
    static PENDING_WFP: std::sync::OnceLock<Mutex<Vec<WfpState>>> = std::sync::OnceLock::new();
    PENDING_WFP.get_or_init(|| Mutex::new(Vec::new()))
}

#[cfg(target_os = "windows")]
fn wfp_drain_pending() {
    let drained: Vec<WfpState> = std::mem::take(
        &mut *pending_wfp()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    if !drained.is_empty() {
        wfp_delete();
    }
}

#[cfg(target_os = "windows")]
fn another_wfp_armed(except: &Guard) -> bool {
    capture().lock().map_or(false, |slot| {
        slot.iter().filter_map(Weak::upgrade).any(|guard| {
            !std::ptr::eq(Arc::as_ptr(&guard), except)
                && guard.firewall_wfp.lock().is_ok_and(|state| state.is_some())
        })
    })
}

#[cfg(target_os = "macos")]
fn pf_drain_pending() {
    let drained: Vec<PfState> = std::mem::take(
        &mut *pending_pf()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    for state in &drained {
        pf_delete_state(state);
    }
}

#[cfg(target_os = "macos")]
fn another_pf_armed(except: &Guard) -> bool {
    capture().lock().map_or(false, |slot| {
        slot.iter().filter_map(Weak::upgrade).any(|guard| {
            !std::ptr::eq(Arc::as_ptr(&guard), except)
                && guard.firewall_pf.lock().is_ok_and(|state| state.is_some())
        })
    })
}

#[cfg(target_os = "macos")]
fn pf_delete_state(state: &PfState) {
    pfctl(&["-a", "ferrox", "-F", "all"]);
    if let Some(path) = pf_write_temp("restore", &state.backup_rules) {
        let _ = pfctl(&["-f", &path.to_string_lossy()]);
        let _ = std::fs::remove_file(&path);
    }
}

/// Windows `strict_route` WFP state: persistent-session filters permit this exe, loopback, the tunnel interface, and pinned destinations; everything else blocks. A crashed predecessor's filters are swept at install (the sweep is the crash bound, like the Linux nft table).
#[cfg(target_os = "windows")]
#[derive(Clone)]
struct WfpState;

#[cfg(target_os = "windows")]
const WFP_SUBLAYER: windows_sys::core::GUID =
    windows_sys::core::GUID::from_u128(0x9f3a1c4e_7b2d_4a51_8f0e_1c2d3a4b5e6f);
#[cfg(target_os = "windows")]
const WFP_SESSION: windows_sys::core::GUID =
    windows_sys::core::GUID::from_u128(0x5a170e2c_9d44_4b6a_a1c0_7d3e5f607182);
#[cfg(target_os = "windows")]
static WFP_FILTER_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

#[cfg(target_os = "windows")]
fn wfp_wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(target_os = "windows")]
fn wfp_open() -> Option<windows_sys::Win32::Foundation::HANDLE> {
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FWPM_DISPLAY_DATA0, FWPM_SESSION0, FwpmEngineOpen0,
    };
    let name = wfp_wide("Ferrox strict_route");
    let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
    session.sessionKey = WFP_SESSION;
    session.displayData = FWPM_DISPLAY_DATA0 {
        name: name.as_ptr() as *mut _,
        description: std::ptr::null_mut(),
    };
    let mut engine: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
    // SAFETY: RPC_C_AUTHN_WINNT (10), local engine, caller-token identity; session/name outlive the call (engine copies them).
    let rc = unsafe {
        FwpmEngineOpen0(
            std::ptr::null(),
            10,
            std::ptr::null(),
            &session,
            &mut engine,
        )
    };
    (rc == 0 && !engine.is_null()).then_some(engine)
}

#[cfg(target_os = "windows")]
fn wfp_close(engine: windows_sys::Win32::Foundation::HANDLE) {
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FwpmEngineClose0;
    // SAFETY: engine came from `wfp_open` and is closed exactly once by callers.
    let _ = unsafe { FwpmEngineClose0(engine) };
}

#[cfg(target_os = "windows")]
fn wfp_transact(
    engine: windows_sys::Win32::Foundation::HANDLE,
    body: impl FnOnce() -> bool,
) -> bool {
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0,
    };
    // SAFETY: begin/commit/abort on a live engine handle; body errors abort.
    if unsafe { FwpmTransactionBegin0(engine, 0) } != 0 {
        return false;
    }
    if body() && unsafe { FwpmTransactionCommit0(engine) } == 0 {
        return true;
    }
    let _ = unsafe { FwpmTransactionAbort0(engine) };
    false
}

#[cfg(target_os = "windows")]
fn wfp_sweep(engine: windows_sys::Win32::Foundation::HANDLE) {
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FwpmSubLayerDeleteByKey0;
    wfp_transact(engine, || {
        // SAFETY: engine is live; deleting an absent sublayer errors harmlessly inside the transaction.
        let _ = unsafe { FwpmSubLayerDeleteByKey0(engine, &WFP_SUBLAYER) };
        true
    });
}

#[cfg(target_os = "windows")]
fn wfp_add_filter(
    engine: windows_sys::Win32::Foundation::HANDLE,
    layer: windows_sys::core::GUID,
    action: u32,
    weight: u16,
    mut conditions: Vec<
        windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_FILTER_CONDITION0,
    >,
) -> bool {
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FWP_UINT16, FWP_VALUE0, FWP_VALUE0_0, FWPM_ACTION0, FWPM_DISPLAY_DATA0, FWPM_FILTER0,
        FwpmFilterAdd0,
    };
    let seq = WFP_FILTER_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
    filter.filterKey = windows_sys::core::GUID::from_u128(
        0xfe57_0000_0000_0000_0000_0000_0000_0000u128 + seq as u128,
    );
    let name = wfp_wide("Ferrox strict_route filter");
    filter.displayData = FWPM_DISPLAY_DATA0 {
        name: name.as_ptr() as *mut _,
        description: std::ptr::null_mut(),
    };
    filter.layerKey = layer;
    filter.subLayerKey = WFP_SUBLAYER;
    filter.weight = FWP_VALUE0 {
        r#type: FWP_UINT16,
        Anonymous: FWP_VALUE0_0 { uint16: weight },
    };
    filter.numFilterConditions = conditions.len() as u32;
    filter.filterCondition = if conditions.is_empty() {
        std::ptr::null_mut()
    } else {
        conditions.as_mut_ptr()
    };
    filter.action = FWPM_ACTION0 {
        r#type: action,
        Anonymous: unsafe { std::mem::zeroed() },
    };
    // SAFETY: filter/conditions/name outlive the call (the engine copies them); sd null, id discarded.
    let rc = unsafe { FwpmFilterAdd0(engine, &filter, std::ptr::null_mut(), std::ptr::null_mut()) };
    rc == 0
}

#[cfg(target_os = "windows")]
fn wfp_condition(
    field: windows_sys::core::GUID,
    value: windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0,
) -> windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_FILTER_CONDITION0 {
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FWP_MATCH_EQUAL, FWPM_FILTER_CONDITION0,
    };
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: value,
    }
}

#[cfg(target_os = "windows")]
fn wfp_permit_addr_mask(
    engine: windows_sys::Win32::Foundation::HANDLE,
    v6: bool,
    addr: &[u8],
    prefix: u8,
) -> bool {
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FWP_ACTION_PERMIT, FWP_CONDITION_VALUE0, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK,
        FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK, FWPM_CONDITION_IP_REMOTE_ADDRESS_V4,
        FWPM_CONDITION_IP_REMOTE_ADDRESS_V6, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    };
    if v6 {
        let boxed = Box::new(FWP_V6_ADDR_AND_MASK {
            addr: addr.try_into().unwrap_or([0; 16]),
            prefixLength: prefix,
        });
        let mut value: FWP_CONDITION_VALUE0 = unsafe { std::mem::zeroed() };
        value.r#type = FWP_V6_ADDR_MASK;
        value.Anonymous.v6AddrMask = Box::into_raw(boxed);
        let condition = wfp_condition(FWPM_CONDITION_IP_REMOTE_ADDRESS_V6, value);
        let ok = wfp_add_filter(
            engine,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWP_ACTION_PERMIT,
            15,
            vec![condition],
        );
        // SAFETY: ownership returned by wfp_add_filter's engine copy; reclaim the box the engine no longer needs us to keep after the call.
        unsafe {
            let _ = Box::from_raw(value.Anonymous.v6AddrMask);
        }
        ok
    } else {
        let be = u32::from_be_bytes(addr.try_into().unwrap_or([0; 4]));
        let mask = if prefix >= 32 {
            u32::MAX
        } else {
            u32::MAX << (32 - prefix)
        };
        // FWP masks are host-order u32 with the address in network order's integer form.
        let boxed = Box::new(FWP_V4_ADDR_AND_MASK {
            addr: be,
            mask: u32::from_be_bytes(mask.to_be_bytes()),
        });
        let mut value: FWP_CONDITION_VALUE0 = unsafe { std::mem::zeroed() };
        value.r#type = FWP_V4_ADDR_MASK;
        value.Anonymous.v4AddrMask = Box::into_raw(boxed);
        let condition = wfp_condition(FWPM_CONDITION_IP_REMOTE_ADDRESS_V4, value);
        let ok = wfp_add_filter(
            engine,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWP_ACTION_PERMIT,
            15,
            vec![condition],
        );
        // SAFETY: see the v6 arm.
        unsafe {
            let _ = Box::from_raw(value.Anonymous.v4AddrMask);
        }
        ok
    }
}

#[cfg(target_os = "windows")]
fn wfp_nt_exe_path() -> Option<Vec<u8>> {
    use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
    use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;
    let mut buf = vec![0u16; 1024];
    // SAFETY: buf is writable; the call is bounded by its length.
    let len =
        unsafe { GetModuleFileNameW(std::ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32) };
    if len == 0 || len as usize >= buf.len() {
        return None;
    }
    buf.truncate(len as usize);
    let dos = String::from_utf16_lossy(&buf);
    let drive = dos.get(..2)?;
    let drive_w: Vec<u16> = drive.encode_utf16().chain(std::iter::once(0)).collect();
    let mut target = vec![0u16; 1024];
    // SAFETY: both buffers are writable and length-bounded.
    let tlen =
        unsafe { QueryDosDeviceW(drive_w.as_ptr(), target.as_mut_ptr(), target.len() as u32) };
    if tlen == 0 {
        return None;
    }
    target.truncate(tlen as usize);
    let mut nt = String::from_utf16_lossy(&target);
    nt.push_str(dos.get(2..)?);
    Some(nt.encode_utf16().flat_map(u16::to_le_bytes).collect())
}

#[cfg(target_os = "windows")]
fn wfp_interface_index(interface: &str) -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceLuidToIndex, ConvertInterfaceNameToLuidW,
    };
    let wide = wfp_wide(interface);
    let mut luid: windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH =
        unsafe { std::mem::zeroed() };
    // SAFETY: name is NUL-terminated wide text owned by this call; luid is a valid out-param.
    if unsafe { ConvertInterfaceNameToLuidW(wide.as_ptr(), &mut luid) } != 0 {
        return None;
    }
    let mut index: u32 = 0;
    // SAFETY: luid came from the conversion above; index is a valid out-param.
    (unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) } == 0).then_some(index)
}

#[cfg(target_os = "windows")]
fn wfp_install(interface: &str, allowed_v4: &[IpAddr], allowed_v6: &[IpAddr]) -> Option<WfpState> {
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_CONDITION_VALUE0, FWP_UINT32,
        FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_INTERFACE_INDEX, FWPM_DISPLAY_DATA0,
        FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_SUBLAYER0,
        FwpmSubLayerAdd0,
    };
    let engine = wfp_open()?;
    wfp_sweep(engine);
    let app_blob = wfp_nt_exe_path();
    let iface_index = wfp_interface_index(interface);
    let installed = wfp_transact(engine, || {
        let name = wfp_wide("Ferrox strict_route");
        let mut sublayer: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
        sublayer.subLayerKey = WFP_SUBLAYER;
        sublayer.displayData = FWPM_DISPLAY_DATA0 {
            name: name.as_ptr() as *mut _,
            description: std::ptr::null_mut(),
        };
        sublayer.weight = 0xFFFF;
        // SAFETY: sublayer/name outlive the call.
        if unsafe { FwpmSubLayerAdd0(engine, &sublayer, std::ptr::null_mut()) } != 0 {
            return false;
        }
        for layer in [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        ] {
            if let Some(blob) = &app_blob {
                let boxed = Box::new(FWP_BYTE_BLOB {
                    size: blob.len() as u32,
                    data: blob.as_ptr() as *mut u8,
                });
                let mut value: FWP_CONDITION_VALUE0 = unsafe { std::mem::zeroed() };
                value.r#type = windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_BYTE_BLOB_TYPE;
                value.Anonymous.byteBlob = Box::into_raw(boxed);
                let condition = wfp_condition(FWPM_CONDITION_ALE_APP_ID, value);
                let ok = wfp_add_filter(engine, layer, FWP_ACTION_PERMIT, 15, vec![condition]);
                // SAFETY: reclaim after the engine copied the blob.
                unsafe {
                    let _ = Box::from_raw(value.Anonymous.byteBlob);
                }
                if !ok {
                    return false;
                }
            }
            if let Some(index) = iface_index {
                let mut value: FWP_CONDITION_VALUE0 = unsafe { std::mem::zeroed() };
                value.r#type = FWP_UINT32;
                value.Anonymous.uint32 = index;
                let condition = wfp_condition(FWPM_CONDITION_INTERFACE_INDEX, value);
                if !wfp_add_filter(engine, layer, FWP_ACTION_PERMIT, 15, vec![condition]) {
                    return false;
                }
            }
        }
        if !wfp_permit_addr_mask(engine, false, &[127, 0, 0, 0], 8) {
            return false;
        }
        if !wfp_permit_addr_mask(
            engine,
            true,
            &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            128,
        ) {
            return false;
        }
        for ip in allowed_v4 {
            if let IpAddr::V4(v4) = ip
                && !wfp_permit_addr_mask(engine, false, &v4.octets(), 32)
            {
                return false;
            }
        }
        for ip in allowed_v6 {
            if let IpAddr::V6(v6) = ip
                && !wfp_permit_addr_mask(engine, true, &v6.octets(), 128)
            {
                return false;
            }
        }
        for layer in [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        ] {
            if !wfp_add_filter(engine, layer, FWP_ACTION_BLOCK, 0, Vec::new()) {
                return false;
            }
        }
        true
    });
    wfp_close(engine);
    if !installed {
        eprintln!(
            "tun inbound: strict_route WFP install failed; falling back to capture-retention semantics"
        );
        return None;
    }
    Some(WfpState)
}

#[cfg(target_os = "windows")]
fn wfp_allow(_state: &WfpState, address: IpAddr) {
    let Some(engine) = wfp_open() else { return };
    wfp_transact(engine, || match address {
        IpAddr::V4(v4) => wfp_permit_addr_mask(engine, false, &v4.octets(), 32),
        IpAddr::V6(v6) => wfp_permit_addr_mask(engine, true, &v6.octets(), 128),
    });
    wfp_close(engine);
}

#[cfg(target_os = "windows")]
fn wfp_delete() {
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FwpmSubLayerDeleteByKey0;
    let Some(engine) = wfp_open() else { return };
    wfp_transact(engine, || {
        // SAFETY: engine is live; absent sublayer errors harmlessly.
        let _ = unsafe { FwpmSubLayerDeleteByKey0(engine, &WFP_SUBLAYER) };
        true
    });
    wfp_close(engine);
}

/// The routes one device holds; dropping the guard puts the table back.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) struct Guard {
    manager: Mutex<RouteManager>,
    added: Mutex<Vec<Route>>,
    pinned: Mutex<HashMap<(IpAddr, u8), Route>>,
    /// Pre-existing routes this guard replaced when installing its pins: restored on release (when no other guard holds the key and the table has no live route for it), so a tunnel that replaced a user's route does not leave the destination routeless when it closes.
    replaced: Mutex<HashMap<(IpAddr, u8), Route>>,
    /// Linux `strict_route` nft table state (probe succeeded and table installed); `None` on every other platform/plan and when the probe failed (park semantics then apply instead).
    #[cfg(target_os = "linux")]
    firewall: Mutex<Option<NftState>>,
    /// Windows link-local v6 pins installed by scoped FFI (route_manager cannot carry their scope).
    #[cfg(target_os = "windows")]
    scoped: Mutex<Vec<ScopedPin>>,
    /// macOS `strict_route` pf state; `None` when pf was unusable (park semantics then apply instead).
    #[cfg(target_os = "macos")]
    firewall_pf: Mutex<Option<PfState>>,
    /// Windows `strict_route` WFP state; `None` when the engine/filters could not install (park semantics then apply instead).
    #[cfg(target_os = "windows")]
    firewall_wfp: Mutex<Option<WfpState>>,
    kept: Mutex<Vec<(IpAddr, u8)>>,
    pinning: Mutex<()>,
    plan: Plan,
    interface: String,
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
impl Guard {
    /// Pin every kept prefix where it already resolves, then capture the plan's
    /// prefixes on `interface`. A pin whose family has no underlay route is skipped with one warning (dial-time binding still refuses that edge per-flow); other install failures roll back and return an error, so startup fails.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn install(interface: &str, plan: &Plan) -> io::Result<Arc<Self>> {
        let _routes = route_write();
        let _operation = route_operation();
        let mut manager = RouteManager::new()?;
        retry_pending(&mut manager);
        let mut added: Vec<Route> =
            Vec::with_capacity(plan.routes.len() + plan.keep.len() + plan.pins.len());
        let mut pinned = HashMap::with_capacity(plan.pins.len());
        let mut replaced: HashMap<(IpAddr, u8), Route> = HashMap::new();
        let mut scoped_local: Vec<ScopedPin> = Vec::new();
        let mut kept = Vec::with_capacity(plan.keep.len());
        // Pre-existing routes adopted by the pins loop: a failed install's rollback must not delete routes it did not create.
        let mut adopted: Vec<Route> = Vec::new();
        let mut captures = capture_interfaces();
        if !captures.iter().any(|capture| capture == interface) {
            captures.push(interface.to_owned());
        }
        for (destination, prefix) in plan.keep() {
            if local_covers(&mut manager, *destination, *prefix) {
                continue;
            }
            let pins = match keep_edges(&mut manager, *destination, *prefix, &captures) {
                Ok(pins) if pins.is_empty() => {
                    retire(
                        &mut manager,
                        &mut added,
                        &mut pinned,
                        &adopted,
                        &replaced,
                        false,
                        &mut scoped_local,
                    );
                    return Err(io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        format!("no route carries the excluded prefix {destination}/{prefix}"),
                    ));
                }
                Ok(pins) => pins,
                Err(error) => {
                    eprintln!(
                        "tun inbound: could not read the route for {destination}/{prefix}: {error}"
                    );
                    retire(
                        &mut manager,
                        &mut added,
                        &mut pinned,
                        &adopted,
                        &replaced,
                        false,
                        &mut scoped_local,
                    );
                    return Err(error);
                }
            };
            for pin in pins {
                let (destination, prefix) = (pin.destination(), pin.prefix());
                match manager.add(&pin) {
                    Ok(()) => {
                        added.push(pin);
                        kept.push((destination, prefix));
                    }
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        if held_by_another(destination, prefix) {
                            added.push(pin);
                            kept.push((destination, prefix));
                        } else {
                            // The kept prefix already has a route this plan did not install and no live guard owns: proceeding would silently not honour the exclusion, so fail the install like the pins loop does.
                            retire(
                                &mut manager,
                                &mut added,
                                &mut pinned,
                                &adopted,
                                &replaced,
                                false,
                                &mut scoped_local,
                            );
                            return Err(io::Error::new(
                                io::ErrorKind::AlreadyExists,
                                format!(
                                    "the kept prefix {destination}/{prefix} is already routed elsewhere"
                                ),
                            ));
                        }
                    }
                    Err(error) => {
                        eprintln!(
                            "tun inbound: could not keep {destination}/{prefix} on its own route: {error}"
                        );
                        retire(
                            &mut manager,
                            &mut added,
                            &mut pinned,
                            &adopted,
                            &replaced,
                            false,
                            &mut scoped_local,
                        );
                        return Err(error);
                    }
                }
            }
        }
        for (destination, prefix) in plan.pins() {
            if windows_link_local_v6(*destination) {
                #[cfg(target_os = "windows")]
                if let Some(pin) = scoped_install(*destination, *prefix) {
                    scoped_local.push(pin);
                    continue;
                }
                eprintln!(
                    "tun inbound: link-local IPv6 server edge {destination}/{prefix} cannot install its scoped pin on Windows; skipping its pin (the dial will fail closed)"
                );
                continue;
            }
            if local_destination(&mut manager, *destination) {
                continue;
            }
            let Some(base) = best_underlay(&mut manager, *destination, &captures, &[]) else {
                eprintln!(
                    "tun inbound: no route carries the server edge {destination}/{prefix}; skipping its pin"
                );
                continue;
            };
            let pin = edge_route(&base, *destination, *prefix);
            match manager.add(&pin) {
                Ok(()) => {
                    added.push(pin.clone());
                    pinned.insert((*destination, *prefix), pin);
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    let live = manager.list().ok().and_then(|routes| {
                        routes.into_iter().find(|held| {
                            is_main_table(held)
                                && held.destination() == *destination
                                && held.prefix() == *prefix
                        })
                    });
                    match &live {
                        Some(route)
                            if equivalent_pin(route, &pin) || another_guard_holds(route) =>
                        {
                            added.push(route.clone());
                            adopted.push(route.clone());
                            pinned.insert((*destination, *prefix), route.clone());
                        }
                        Some(route) => {
                            // A stale pin from a dead predecessor (its gateway is gone after a network change): replace it once, as the runtime pin path does, instead of refusing every restart until the user deletes routes by hand. If the replacement cannot be installed the original route is put back before rolling back, so a failed install never destroys a pre-existing route.
                            if manager.delete(route).is_ok() {
                                if manager.add(&pin).is_ok() {
                                    replaced.insert((*destination, *prefix), route.clone());
                                    added.push(pin.clone());
                                    pinned.insert((*destination, *prefix), pin);
                                } else {
                                    let _ = manager.add(route);
                                    retire(
                                        &mut manager,
                                        &mut added,
                                        &mut pinned,
                                        &adopted,
                                        &replaced,
                                        false,
                                        &mut scoped_local,
                                    );
                                    return Err(io::Error::new(
                                        io::ErrorKind::AlreadyExists,
                                        format!(
                                            "the server edge {destination}/{prefix} is already routed elsewhere"
                                        ),
                                    ));
                                }
                            } else {
                                retire(
                                    &mut manager,
                                    &mut added,
                                    &mut pinned,
                                    &adopted,
                                    &replaced,
                                    false,
                                    &mut scoped_local,
                                );
                                return Err(io::Error::new(
                                    io::ErrorKind::AlreadyExists,
                                    format!(
                                        "the server edge {destination}/{prefix} is already routed elsewhere"
                                    ),
                                ));
                            }
                        }
                        None => {
                            retire(
                                &mut manager,
                                &mut added,
                                &mut pinned,
                                &adopted,
                                &replaced,
                                false,
                                &mut scoped_local,
                            );
                            return Err(io::Error::new(
                                io::ErrorKind::AlreadyExists,
                                format!(
                                    "the server edge {destination}/{prefix} is already routed elsewhere"
                                ),
                            ));
                        }
                    }
                }
                Err(error) => {
                    eprintln!(
                        "tun inbound: could not pin the server edge {destination}/{prefix}: {error}"
                    );
                    retire(
                        &mut manager,
                        &mut added,
                        &mut pinned,
                        &adopted,
                        &replaced,
                        false,
                        &mut scoped_local,
                    );
                    return Err(error);
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        let firewall_installed = false;
        #[cfg(target_os = "linux")]
        let mut firewall_installed = false;
        #[cfg(target_os = "linux")]
        if plan.strict() {
            let mut allowed_v4: Vec<IpAddr> = Vec::new();
            let mut allowed_v6: Vec<IpAddr> = Vec::new();
            for (address, _) in pinned.keys().chain(kept.iter()) {
                if address.is_ipv4() {
                    allowed_v4.push(*address);
                } else {
                    allowed_v6.push(*address);
                }
            }
            firewall_installed = nft_install(interface, &allowed_v4, &allowed_v6);
        }
        for (destination, prefix) in plan.routes() {
            if local_covers(&mut manager, *destination, *prefix) {
                eprintln!(
                    "tun inbound: {destination}/{prefix} is in the local table; not capturing it"
                );
                continue;
            }
            let route = Route::new(*destination, *prefix).with_if_name(interface.to_owned());
            if let Some(holder) = capture_holder(*destination, *prefix)
                && holder != interface
            {
                retire(
                    &mut manager,
                    &mut added,
                    &mut pinned,
                    &adopted,
                    &replaced,
                    firewall_installed,
                    &mut scoped_local,
                );
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{destination}/{prefix} is already captured by {holder}"),
                ));
            }
            if let Some(holder) = foreign_route(&mut manager, *destination, *prefix, interface) {
                retire(
                    &mut manager,
                    &mut added,
                    &mut pinned,
                    &adopted,
                    &replaced,
                    firewall_installed,
                    &mut scoped_local,
                );
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{destination}/{prefix} is already routed via {holder}"),
                ));
            }
            match manager.add(&route) {
                Ok(()) => added.push(route),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    if held_by_another(*destination, *prefix) {
                        added.push(route);
                    } else if pending_targets(*destination, *prefix, interface) {
                        if let Some(holder) =
                            foreign_route(&mut manager, *destination, *prefix, interface)
                        {
                            retire(
                                &mut manager,
                                &mut added,
                                &mut pinned,
                                &adopted,
                                &replaced,
                                firewall_installed,
                                &mut scoped_local,
                            );
                            return Err(io::Error::new(
                                io::ErrorKind::AlreadyExists,
                                format!("{destination}/{prefix} is already routed via {holder}"),
                            ));
                        }
                        added.push(route);
                    } else if manager.list().is_ok_and(|routes| {
                        routes.iter().any(|existing| {
                            is_main_table(existing)
                                && existing.destination() == *destination
                                && existing.prefix() == *prefix
                                && existing
                                    .if_name()
                                    .is_some_and(|name| name.as_str() == interface)
                        })
                    }) {
                        // A previous incarnation of this same device (SIGKILLed before its guard could retire) left the route behind: adopt it so this guard deletes it on release.
                        added.push(route);
                    } else {
                        // AlreadyExists with no live holder, no pending delete, and no same-device route: a foreign route owns this prefix (possibly read back index-only, invisible to the name checks above). Fail the install instead of reporting up while traffic leaks around the tunnel.
                        retire(
                            &mut manager,
                            &mut added,
                            &mut pinned,
                            &adopted,
                            &replaced,
                            firewall_installed,
                            &mut scoped_local,
                        );
                        return Err(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            format!("{destination}/{prefix} is already routed elsewhere"),
                        ));
                    }
                }
                Err(error) => {
                    retire(
                        &mut manager,
                        &mut added,
                        &mut pinned,
                        &adopted,
                        &replaced,
                        firewall_installed,
                        &mut scoped_local,
                    );
                    return Err(io::Error::new(
                        error.kind(),
                        format!("could not route {destination}/{prefix} into {interface}: {error}"),
                    ));
                }
            }
        }
        #[cfg(target_os = "macos")]
        let pf_state: Option<PfState> = if plan.strict() {
            let mut allowed_v4: Vec<IpAddr> = Vec::new();
            let mut allowed_v6: Vec<IpAddr> = Vec::new();
            for (address, _) in pinned.keys().chain(kept.iter()) {
                if address.is_ipv4() {
                    allowed_v4.push(*address);
                } else {
                    allowed_v6.push(*address);
                }
            }
            pf_install(interface, allowed_v4, allowed_v6)
        } else {
            None
        };
        #[cfg(target_os = "windows")]
        let wfp_state: Option<WfpState> = if plan.strict() {
            let mut allowed_v4: Vec<IpAddr> = Vec::new();
            let mut allowed_v6: Vec<IpAddr> = Vec::new();
            for (address, _) in pinned.keys().chain(kept.iter()) {
                if address.is_ipv4() {
                    allowed_v4.push(*address);
                } else {
                    allowed_v6.push(*address);
                }
            }
            wfp_install(interface, &allowed_v4, &allowed_v6)
        } else {
            None
        };
        let guard = Arc::new(Self {
            manager: Mutex::new(manager),
            added: Mutex::new(added),
            pinned: Mutex::new(pinned),
            replaced: Mutex::new(replaced),
            #[cfg(target_os = "linux")]
            firewall: Mutex::new(firewall_installed.then_some(NftState)),
            #[cfg(target_os = "windows")]
            scoped: Mutex::new(scoped_local),
            #[cfg(target_os = "macos")]
            firewall_pf: Mutex::new(pf_state),
            #[cfg(target_os = "windows")]
            firewall_wfp: Mutex::new(wfp_state),
            kept: Mutex::new(kept),
            pinning: Mutex::new(()),
            plan: plan.clone(),
            interface: interface.to_owned(),
        });
        // Publish the pins and the live guard under one lock, so a concurrent last-owner drain sees this guard before it can drop its pins. Poison recovers: an install that silently skips registration returns an unregistered guard whose capture the dial paths then believe is absent.
        {
            let mut global = installed_pins()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let pinned = guard
                .pinned
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (key, route) in pinned.iter() {
                global.insert(*key, route.clone());
            }
            drop(pinned);
            let mut slot = capture()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            slot.retain(|weak| weak.strong_count() > 0);
            slot.push(Arc::downgrade(&guard));
            CAPTURE_GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        // A duplicated pin skipped the kernel add; its holder may have closed in that window, so restore any pin the table no longer carries. The registered key above keeps a later drop from deleting it.
        if let Ok(pinned) = guard.pinned.lock() {
            for route in pinned.values() {
                let present = guard.added.lock().is_ok_and(|held| {
                    held.iter().any(|held| {
                        held.destination() == route.destination() && held.prefix() == route.prefix()
                    })
                });
                if present {
                    continue;
                }
                if let Ok(mut manager) = guard.manager.lock() {
                    let exists = manager.list().is_ok_and(|routes| {
                        routes.iter().any(|held| {
                            held.destination() == route.destination()
                                && held.prefix() == route.prefix()
                        })
                    });
                    if !exists && manager.add(route).is_ok() {
                        drop(manager);
                        if let Ok(mut held) = guard.added.lock() {
                            held.push(route.clone());
                        }
                    }
                }
            }
        }
        Ok(guard)
    }

    /// The effective route decides capture; the filtered route only picks the underlay. A
    /// physical default is still uncaptured when a half-default above it owns the address.
    fn route_to(&self, address: IpAddr) -> io::Result<DialRoute> {
        let interfaces = capture_interfaces();
        let mut manager = self
            .manager
            .lock()
            .map_err(|_| io::Error::other("the route table lock is poisoned"))?;
        let routes = manager.list()?;
        if local_route(&routes, address) {
            return Ok(DialRoute::uncaptured());
        }
        let effective = effective_route(&routes, address);
        let captured = effective.is_some_and(|route| self.owns(route, &routes));
        let underlay = if captured {
            let held: Vec<(IpAddr, u8)> = self
                .pinned
                .lock()
                .map_or_default(|pinned| pinned.keys().copied().collect());
            best_underlay_from(&routes, address, &interfaces, &held).and_then(|route| {
                let name = route.if_name().cloned().unwrap_or_default();
                if name.is_empty() && route.if_index().is_none() {
                    None
                } else {
                    Some((name, route.if_index()))
                }
            })
        } else {
            None
        };
        Ok(DialRoute { captured, underlay })
    }

    fn owns(&self, route: &Route, routes: &[Route]) -> bool {
        if let Some(name) = route.if_name() {
            return name.as_str() == self.interface;
        }
        if let Some(index) = route.if_index() {
            let own_index = routes.iter().find_map(|candidate| {
                candidate
                    .if_name()
                    .filter(|name| name.as_str() == self.interface)
                    .and(candidate.if_index())
            });
            return own_index == Some(index);
        }
        self.plan.routes().iter().any(|&(destination, prefix)| {
            route.destination() == destination && route.prefix() == prefix
        })
    }

    fn local_now(&self, address: IpAddr) -> bool {
        self.manager
            .lock()
            .is_ok_and(|mut manager| local_destination(&mut manager, address))
    }

    fn best_now(&self, address: IpAddr) -> Option<Route> {
        let mut held: Vec<(IpAddr, u8)> = self
            .pinned
            .lock()
            .ok()
            .map_or_default(|pinned| pinned.keys().copied().collect());
        if let Ok(global) = installed_pins().lock() {
            held.extend(global.keys().copied());
        }
        let captures = capture_interfaces();
        let mut manager = self.manager.lock().ok()?;
        if local_destination(&mut manager, address) {
            return None;
        }
        best_underlay(&mut manager, address, &captures, &held)
    }

    /// Keep one dialled address on the best route that currently carries it, so a name resolved
    /// after the capture cannot send the proxy's own connection back into the device.
    #[allow(
        clippy::too_many_lines,
        reason = "pin ownership, stale replacement and restore in one serialized step"
    )]
    fn pin(&self, address: IpAddr) -> Option<bool> {
        let bits = if address.is_ipv4() { 32 } else { 128 };
        let covered = |(outer, prefix): &(IpAddr, u8)| {
            same_family(*outer, address) && covers(*outer, *prefix, address, bits)
        };
        if !self.plan.routes().iter().any(&covered) {
            return None;
        }
        if windows_link_local_v6(address) {
            #[cfg(target_os = "windows")]
            if let Some(pin) = scoped_install(address, bits) {
                if let Ok(mut held) = self.scoped.lock() {
                    held.push(pin);
                }
                return Some(true);
            }
            return Some(false);
        }
        if self.local_now(address) {
            return Some(true);
        }
        // A kept prefix already has its route; a capture prefix does not, so the dial still needs its host route above the halves.
        let kept_covers = self.kept.lock().is_ok_and(|kept| kept.iter().any(&covered));
        if kept_covers
            && self.best_now(address).is_some_and(|route| {
                route
                    .if_name()
                    .is_none_or(|name| name.as_str() != self.interface)
            })
        {
            return Some(true);
        }
        let Ok(_pinning) = self.pinning.lock() else {
            return Some(false);
        };
        let key = (address, bits);
        let existing = self
            .pinned
            .lock()
            .ok()
            .and_then(|pinned| pinned.get(&key).cloned());
        let installed = installed_pins()
            .lock()
            .ok()
            .and_then(|global| global.get(&key).cloned());
        let Some(base) = self.best_now(address) else {
            eprintln!("tun inbound: no route to pin {address} to");
            return Some(false);
        };
        let route = edge_route(&base, address, bits);
        let Ok(mut manager) = self.manager.lock() else {
            return Some(false);
        };
        let live = manager.find_route(&address).ok().flatten();
        if installed.as_ref() == Some(&route)
            && live
                .as_ref()
                .is_some_and(|live| equivalent_pin(live, &route))
        {
            if existing.as_ref() != Some(&route) {
                self.keep_pin(key, address, bits, route);
            }
            return Some(true);
        }
        if let Some(old) = existing.as_ref() {
            let _ = manager.delete(old);
        }
        let added = match manager.add(&route) {
            Ok(()) => true,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                if held_by_another_except(address, bits, self) {
                    true
                } else {
                    // No live guard holds this pin: the conflicting kernel route is a stale pin from a dead guard (its delete was deferred). Replace it — deleting the live route and retrying once — instead of re-keeping the stale route and refusing every dial to this edge until some later cleanup.
                    let mut replaced_route: Option<Route> = None;
                    if let Ok(Some(live_route)) = manager.find_route(&address)
                        && manager.delete(&live_route).is_ok()
                    {
                        replaced_route = Some(live_route);
                    }
                    if let Ok(mut global) = installed_pins().lock() {
                        global.remove(&key);
                    }
                    match manager.add(&route) {
                        Ok(()) => {
                            if let Some(original) = replaced_route
                                && let Ok(mut held) = self.replaced.lock()
                            {
                                held.insert(key, original);
                            }
                            true
                        }
                        Err(retry) if retry.kind() == io::ErrorKind::AlreadyExists => {
                            let held = held_by_another_except(address, bits, self);
                            if !held && let Some(original) = &replaced_route {
                                let _ = manager.add(original);
                            }
                            held
                        }
                        Err(_) => {
                            if let Some(original) = &replaced_route {
                                let _ = manager.add(original);
                            }
                            false
                        }
                    }
                }
            }
            Err(error) => {
                let restored = match existing.as_ref() {
                    None => true,
                    Some(old) => match manager.add(old) {
                        Ok(()) => true,
                        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => true,
                        Err(_) => false,
                    },
                };
                if !restored {
                    if let Ok(mut pinned) = self.pinned.lock() {
                        pinned.remove(&key);
                    }
                    if let Ok(mut global) = installed_pins().lock()
                        && global.get(&key) == existing.as_ref()
                    {
                        global.remove(&key);
                    }
                    if let Ok(mut routes) = self.added.lock() {
                        routes
                            .retain(|held| held.destination() != address || held.prefix() != bits);
                    }
                }
                eprintln!("tun inbound: could not pin the outbound edge {address}: {error}");
                false
            }
        };
        if added {
            self.keep_pin(key, address, bits, route);
        } else if let Some(installed) = installed
            && existing.as_ref() != Some(&installed)
        {
            self.keep_pin(key, address, bits, installed);
        }
        Some(added)
    }

    fn unpin(&self, address: IpAddr) -> bool {
        let bits = if address.is_ipv4() { 32 } else { 128 };
        let key = (address, bits);
        #[cfg(target_os = "windows")]
        {
            let mut removed: Vec<ScopedPin> = Vec::new();
            if let Ok(mut held) = self.scoped.lock() {
                let mut at = 0;
                while at < held.len() {
                    if held[at].key == key {
                        removed.push(held.remove(at));
                    } else {
                        at += 1;
                    }
                }
            }
            if !removed.is_empty() {
                let others: Vec<Arc<Self>> = capture().lock().map_or_default(|slot| {
                    slot.iter()
                        .filter_map(Weak::upgrade)
                        .filter(|guard| !std::ptr::eq(Arc::as_ptr(guard), self))
                        .collect()
                });
                let still_held = others.iter().any(|guard| {
                    guard
                        .scoped
                        .lock()
                        .is_ok_and(|held| held.iter().any(|held| held.key == key))
                });
                if !still_held {
                    for pin in &removed {
                        scoped_delete_pin(pin);
                    }
                }
                return true;
            }
        }
        // Serialize the whole ownership change through the global pin table, so the last owner reads the route that is actually installed.
        let Ok(mut global) = installed_pins().lock() else {
            return false;
        };
        let Some(_route) = self
            .pinned
            .lock()
            .ok()
            .and_then(|mut pinned| pinned.remove(&key))
        else {
            return false;
        };
        if let Ok(mut routes) = self.added.lock() {
            routes.retain(|held| held.destination() != address || held.prefix() != bits);
        }
        let others: Vec<Arc<Self>> = capture().lock().map_or_default(|slot| {
            slot.iter()
                .filter_map(Weak::upgrade)
                .filter(|guard| !std::ptr::eq(Arc::as_ptr(guard), self))
                .collect()
        });
        if another_pin_holds(key, &others) {
            return true;
        }
        let current = global.remove(&key);
        drop(global);
        if let Some(route) = current {
            if let Ok(mut manager) = self.manager.lock() {
                defer_delete(&mut manager, &route);
            }
            CAPTURE_GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        true
    }

    /// Whether this guard installed the Linux strict nft table (kernel-persistent after exit, unlike capture routes): proxy park-vs-exit decisions key off it.
    pub(crate) fn strict_firewall(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.firewall.lock().is_ok_and(|state| state.is_some())
        }
        #[cfg(target_os = "macos")]
        {
            self.firewall_pf.lock().is_ok_and(|state| state.is_some())
        }
        #[cfg(target_os = "windows")]
        {
            self.firewall_wfp.lock().is_ok_and(|state| state.is_some())
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            false
        }
    }

    fn keep_pin(&self, key: (IpAddr, u8), address: IpAddr, bits: u8, route: Route) {
        #[cfg(target_os = "linux")]
        {
            let newly = self
                .pinned
                .lock()
                .is_ok_and(|held| !held.contains_key(&key));
            let armed = self.firewall.lock().is_ok_and(|state| state.is_some());
            if newly && armed {
                nft_allow(address);
            }
        }
        #[cfg(target_os = "windows")]
        {
            let newly = self
                .pinned
                .lock()
                .is_ok_and(|held| !held.contains_key(&key));
            if newly
                && let Ok(state) = self.firewall_wfp.lock()
                && let Some(state) = state.as_ref()
            {
                wfp_allow(state, address);
            }
        }
        #[cfg(target_os = "macos")]
        {
            let newly = self
                .pinned
                .lock()
                .is_ok_and(|held| !held.contains_key(&key));
            if newly
                && let Ok(mut state) = self.firewall_pf.lock()
                && let Some(state) = state.as_mut()
            {
                if address.is_ipv4() {
                    if !state.allowed_v4.contains(&address) {
                        state.allowed_v4.push(address);
                    }
                } else if !state.allowed_v6.contains(&address) {
                    state.allowed_v6.push(address);
                }
                pf_load_anchor(state);
            }
        }
        if let Ok(mut global) = installed_pins().lock() {
            global.insert(key, route.clone());
        }
        if let Ok(mut routes) = self.added.lock() {
            routes.retain(|held| held.destination() != address || held.prefix() != bits);
            routes.push(route.clone());
        }
        if let Ok(mut pinned) = self.pinned.lock() {
            pinned.insert(key, route);
        }
    }

    #[allow(clippy::too_many_lines)]
    fn release_now(&self) {
        let _pinning = self
            .pinning
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let routes: Vec<Route> = self
            .added
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain(..)
            .collect();
        let pinned: Vec<((IpAddr, u8), Route)> = self
            .pinned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain()
            .collect();
        let replaced: Vec<((IpAddr, u8), Route)> = self
            .replaced
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain()
            .collect();
        #[cfg(target_os = "windows")]
        let scoped: Vec<ScopedPin> = self
            .scoped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain(..)
            .collect();
        #[cfg(not(target_os = "windows"))]
        let scoped: Vec<ScopedPin> = Vec::new();
        #[cfg(target_os = "macos")]
        let pf_taken: Option<PfState> = self
            .firewall_pf
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        #[cfg(target_os = "windows")]
        let wfp_taken: Option<WfpState> = self
            .firewall_wfp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let queue_pending = |routes: Vec<Route>,
                             pinned: Vec<((IpAddr, u8), Route)>,
                             replaced: Vec<((IpAddr, u8), Route)>,
                             scoped: Vec<ScopedPin>| {
            #[cfg(target_os = "macos")]
            if let Some(state) = &pf_taken {
                pending_pf()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(state.clone());
            }
            #[cfg(target_os = "windows")]
            if let Some(state) = &wfp_taken {
                pending_wfp()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(state.clone());
            }
            pending_deletes()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend(routes);
            pending_pinned()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend(pinned);
            pending_replaced()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend(replaced);
            pending_scoped()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend(scoped);
            schedule_retry();
        };
        // A dial holding `route_read` must not lose its routes mid-connect: defer to the retry cleanup when the write side is contended.
        let write = route_lock().try_write();
        if write.is_err() {
            queue_pending(routes, pinned, replaced, scoped);
            return;
        }
        let _write = write.ok();
        let Ok(mut manager) = self.manager.lock() else {
            queue_pending(routes, pinned, replaced, scoped);
            return;
        };
        if let Ok(mut global) = installed_pins().lock() {
            for (key, _) in &pinned {
                global.remove(key);
            }
        }
        for route in routes.into_iter().rev() {
            defer_delete(&mut manager, &route);
        }
        for (_, route) in pinned {
            defer_delete(&mut manager, &route);
        }
        restore_replaced(&mut manager, replaced, &[]);
        #[cfg(target_os = "windows")]
        for pin in &scoped {
            scoped_delete_pin(pin);
        }
        #[cfg(target_os = "macos")]
        if let Some(state) = &pf_taken {
            if another_pf_armed(self) {
                pending_pf()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(state.clone());
            } else {
                pf_delete_state(state);
                pf_drain_pending();
            }
        }
        #[cfg(target_os = "windows")]
        if let Some(state) = &wfp_taken {
            if another_wfp_armed(self) {
                pending_wfp()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(state.clone());
            } else {
                wfp_delete();
                wfp_drain_pending();
            }
        }
        // Firewall last: deleting it first would open a direct-leak window while capture routes still stand.
        #[cfg(target_os = "linux")]
        {
            let armed = self
                .firewall
                .lock()
                .is_ok_and(|mut state| state.take().is_some());
            if armed {
                nft_delete();
            }
        }
        CAPTURE_GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// One Windows link-local v6 pin installed by direct FFI with its scope intact (non-Windows carries only the key).
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[allow(dead_code)]
#[derive(Clone)]
struct ScopedPin {
    key: (IpAddr, u8),
    #[cfg(target_os = "windows")]
    row: windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_ROW2,
}

#[cfg(target_os = "windows")]
fn scoped_install_row(
    destination: IpAddr,
    prefix: u8,
) -> Option<windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_ROW2> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        CreateIpForwardEntry2, FreeMibTable, GetBestRoute2, GetIpForwardTable2,
        InitializeIpForwardEntry, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET6, IN6_ADDR, SOCKADDR_INET};
    let IpAddr::V6(dest) = destination else {
        return None;
    };
    // SAFETY: dest is the v6 host the pin names; the row is built zeroed and initialized before fields are set, mirroring route_manager's own conversion.
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    unsafe { InitializeIpForwardEntry(&mut row) };
    let mut scope: u32 = 0;
    let mut found = false;
    // SAFETY: GetIpForwardTable2 allocates the table (exact-match nexthop/scope copied out; freed with FreeMibTable below).
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    let rc = unsafe { GetIpForwardTable2(AF_INET6, &mut table) };
    if rc == 0 && !table.is_null() {
        // SAFETY: the table header and `dwNumEntries` rows are valid until freed.
        let count = unsafe { (*table).NumEntries as usize };
        let rows = unsafe { std::ptr::addr_of!((*table).Table[0]) };
        for index in 0..count {
            // SAFETY: index < dwNumEntries, inside the allocation.
            let candidate = unsafe { &*rows.add(index) };
            let addr = IpAddr::from(unsafe {
                std::mem::transmute::<IN6_ADDR, [u8; 16]>(
                    candidate.DestinationPrefix.Prefix.Ipv6.sin6_addr,
                )
            });
            if addr == IpAddr::V6(dest) && candidate.DestinationPrefix.PrefixLength == prefix {
                row.InterfaceIndex = candidate.InterfaceIndex;
                row.InterfaceLuid = candidate.InterfaceLuid;
                row.NextHop = candidate.NextHop;
                row.Metric = candidate.Metric;
                scope = unsafe {
                    candidate
                        .DestinationPrefix
                        .Prefix
                        .Ipv6
                        .Anonymous
                        .sin6_scope_id
                };
                found = true;
                break;
            }
        }
        // SAFETY: table came from GetIpForwardTable2 and is freed exactly once here.
        unsafe { FreeMibTable(table as *const std::ffi::c_void) };
    }
    if !found {
        // Best-route fallback: GetBestRoute2 fills a full row (nexthop scope included); scope for a link-local destination is its nexthop's interface scope.
        let mut best: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
        let mut probe: SOCKADDR_INET = unsafe { std::mem::zeroed() };
        probe.si_family = AF_INET6;
        unsafe {
            probe.Ipv6.sin6_addr = std::mem::transmute::<[u8; 16], IN6_ADDR>(dest.octets());
        }
        // SAFETY: probe is a valid AF_INET6 sockaddr; best is a writable row out-param; null LUID/index/source means any interface, destination-only lookup.
        let rc = unsafe {
            GetBestRoute2(
                std::ptr::null(),
                0,
                std::ptr::null(),
                &probe,
                0,
                &mut best,
                std::ptr::null_mut(),
            )
        };
        if rc != 0 {
            return None;
        }
        row.InterfaceIndex = best.InterfaceIndex;
        row.InterfaceLuid = best.InterfaceLuid;
        row.NextHop = best.NextHop;
        row.Metric = best.Metric;
        scope = unsafe { best.NextHop.Ipv6.Anonymous.sin6_scope_id };
        if scope == 0 {
            scope = best.InterfaceIndex;
        }
    }
    row.DestinationPrefix.PrefixLength = prefix;
    row.DestinationPrefix.Prefix.si_family = AF_INET6;
    unsafe {
        row.DestinationPrefix.Prefix.Ipv6.sin6_addr =
            std::mem::transmute::<[u8; 16], IN6_ADDR>(dest.octets());
    }
    row.DestinationPrefix.Prefix.Ipv6.Anonymous.sin6_scope_id = scope;
    // SAFETY: row is fully initialized above with a v6 destination, nexthop, and interface identity.
    let rc = unsafe { CreateIpForwardEntry2(&row) };
    // 0 = NO_ERROR, 183 = ERROR_ALREADY_EXISTS (a prior guard's identical scoped pin: record it too, deletes are idempotent).
    (rc == 0 || rc == 183).then_some(row)
}

#[cfg(target_os = "windows")]
fn scoped_delete_row(row: &windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_ROW2) {
    use windows_sys::Win32::NetworkManagement::IpHelper::DeleteIpForwardEntry2;
    // SAFETY: row was created by `scoped_install_row` (or copied from one) and is only read here.
    let _ = unsafe { DeleteIpForwardEntry2(row) };
}

#[cfg(target_os = "windows")]
fn scoped_install(destination: IpAddr, prefix: u8) -> Option<ScopedPin> {
    scoped_install_row(destination, prefix).map(|row| ScopedPin {
        key: (destination, prefix),
        row,
    })
}

#[cfg(target_os = "windows")]
fn scoped_delete_pin(pin: &ScopedPin) {
    scoped_delete_row(&pin.row);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn scoped_delete_pin(_pin: &ScopedPin) {}

/// Windows link-local v6 destinations cannot carry their scope through route_manager (its FFI zeroes `sin6_scope_id` both ways): installing such a pin would silently misroute, so pin creation warns and skips/refuses instead (dial-time binding then fails that edge closed rather than leaking into the capture).
#[cfg(target_os = "windows")]
fn windows_link_local_v6(address: IpAddr) -> bool {
    matches!(address, IpAddr::V6(v6) if v6.is_unicast_link_local())
}

#[cfg(not(target_os = "windows"))]
#[allow(dead_code)]
fn windows_link_local_v6(_address: IpAddr) -> bool {
    false
}

/// Whether a replaced pre-existing route should be put back on release: only when no live route for the key remains in the table and no other guard holds the pin. Pure so the decision is unit-testable without a route table.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn should_restore_replaced(live_present: bool, held_by_other: bool) -> bool {
    !live_present && !held_by_other
}

/// Delete the routes a failed install added, leaving routes another live capture already owns — and routes this install merely adopted (pre-existing, not created here), which a rollback must not delete.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn retire(
    manager: &mut RouteManager,
    added: &mut Vec<Route>,
    pinned: &mut HashMap<(IpAddr, u8), Route>,
    adopted: &[Route],
    replaced: &HashMap<(IpAddr, u8), Route>,
    nft_installed: bool,
    scoped: &mut Vec<ScopedPin>,
) {
    // Scoped pins this install created are deleted with the rollback (their rows carry scope route_manager cannot delete).
    for pin in scoped.drain(..) {
        scoped_delete_pin(&pin);
    }
    // A failed install that already installed the strict nft table must not strand it: rollback deletes it here, but only when THIS install created it (deleting unconditionally could drop a concurrent guard's table).
    #[cfg(target_os = "linux")]
    if nft_installed {
        nft_delete();
    }
    #[cfg(not(target_os = "linux"))]
    let _ = nft_installed;
    let others: Vec<Arc<Guard>> = capture()
        .lock()
        .map_or_default(|slot| slot.iter().filter_map(Weak::upgrade).collect());
    for route in added.drain(..).rev() {
        if adopted.iter().any(|pre| equivalent_pin(&route, pre)) {
            continue;
        }
        if !another_holds(route.destination(), route.prefix(), &others) {
            defer_delete(manager, &route);
        }
    }
    if let Ok(mut global) = installed_pins().lock() {
        for key in pinned.keys() {
            if another_pin_holds(*key, &others) {
                continue;
            }
            let Some(route) = global.get(key).cloned() else {
                continue;
            };
            if adopted.iter().any(|pre| equivalent_pin(&route, pre)) {
                continue;
            }
            global.remove(key);
            defer_delete(manager, &route);
        }
    }
    pinned.clear();
    // Put back pre-existing routes this install replaced (only when nothing live now covers the key): a failed install must leave the table as it found it.
    let live_keys: std::collections::HashSet<(IpAddr, u8)> =
        manager.list().map_or_default(|routes| {
            routes
                .iter()
                .filter(|route| is_main_table(route))
                .map(|route| (route.destination(), route.prefix()))
                .collect()
        });
    for (key, route) in replaced {
        if should_restore_replaced(live_keys.contains(key), false) {
            let _ = manager.add(route);
        }
    }
}

/// A listed main-table route for this prefix that leaves by another interface, so adding a second
/// capture cannot silently lose the traffic to the lower metric.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn foreign_route(
    manager: &mut RouteManager,
    destination: IpAddr,
    prefix: u8,
    interface: &str,
) -> Option<String> {
    manager.list().ok()?.into_iter().find_map(|existing| {
        (is_main_table(&existing)
            && existing.destination() == destination
            && existing.prefix() == prefix
            && existing
                .if_name()
                .is_some_and(|name| name.as_str() != interface))
        .then(|| existing.if_name().cloned().unwrap_or_default())
    })
}

/// Whether the exact route already sits on this guard's interface, so an install that lost the race with a retiring guard owns its removal.
/// Find the live capture that already holds a destination/prefix, if any.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn capture_holder(destination: IpAddr, prefix: u8) -> Option<String> {
    let guards: Vec<Arc<Guard>> = capture()
        .lock()
        .map_or_default(|slot| slot.iter().filter_map(Weak::upgrade).collect());
    guards.into_iter().find_map(|guard| {
        guard.added.lock().ok().and_then(|held| {
            held.iter()
                .any(|route| route.destination() == destination && route.prefix() == prefix)
                .then(|| guard.interface.clone())
        })
    })
}

/// The best current route for an address above the capture and this guard's own pins.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn best_underlay(
    manager: &mut RouteManager,
    address: IpAddr,
    captures: &[String],
    held: &[(IpAddr, u8)],
) -> Option<Route> {
    best_underlay_from(&manager.list().ok()?, address, captures, held)
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn best_underlay_from(
    routes: &[Route],
    address: IpAddr,
    captures: &[String],
    held: &[(IpAddr, u8)],
) -> Option<Route> {
    routes
        .iter()
        .filter(|route| underlay_route(route, address, captures, held))
        .min_by_key(|route| (std::cmp::Reverse(route.prefix()), default_metric(route)))
        .cloned()
}

/// The route the kernel would use before an interface filter: the effective route that decides
/// whether a destination enters the device.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn effective_route(routes: &[Route], address: IpAddr) -> Option<&Route> {
    let bits = if address.is_ipv4() { 32 } else { 128 };
    routes
        .iter()
        .filter(|route| {
            is_main_table(route)
                && same_family(route.destination(), address)
                && covers(route.destination(), route.prefix(), address, bits)
                && unscoped(route)
        })
        .min_by_key(|route| (std::cmp::Reverse(route.prefix()), default_metric(route)))
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn carries(route: &Route, address: IpAddr, held: &[(IpAddr, u8)]) -> bool {
    let bits = if address.is_ipv4() { 32 } else { 128 };
    is_main_table(route)
        && same_family(route.destination(), address)
        && covers(route.destination(), route.prefix(), address, bits)
        && !held.contains(&(route.destination(), route.prefix()))
        && unscoped(route)
}

/// Whether the Linux local table already owns this destination, so capturing it would shadow a host-local address.
#[cfg(target_os = "linux")]
fn local_destination(manager: &mut RouteManager, address: IpAddr) -> bool {
    manager
        .list()
        .is_ok_and(|routes| local_route(&routes, address))
}

#[cfg(target_os = "linux")]
fn local_route(routes: &[Route], address: IpAddr) -> bool {
    let bits = if address.is_ipv4() { 32 } else { 128 };
    routes.iter().any(|route| {
        route.table() == 255
            && same_family(route.destination(), address)
            && covers(route.destination(), route.prefix(), address, bits)
    })
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
fn local_destination(_manager: &mut RouteManager, _address: IpAddr) -> bool {
    false
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
fn local_route(_routes: &[Route], _address: IpAddr) -> bool {
    false
}

/// Whether the Linux local table covers the whole requested prefix, so capturing it cannot shadow a wider physical route.
#[cfg(target_os = "linux")]
fn local_covers(manager: &mut RouteManager, address: IpAddr, prefix: u8) -> bool {
    manager.list().is_ok_and(|routes| {
        routes.iter().any(|route| {
            route.table() == 255 && covers(route.destination(), route.prefix(), address, prefix)
        })
    })
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
fn local_covers(_manager: &mut RouteManager, _address: IpAddr, _prefix: u8) -> bool {
    false
}

/// Whether `route` is an underlay candidate: it carries the address, leaves by a physical interface,
/// and is not one of this guard's own pins.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn underlay_route(
    route: &Route,
    address: IpAddr,
    captures: &[String],
    held: &[(IpAddr, u8)],
) -> bool {
    carries(route, address, held)
        && route
            .if_name()
            .is_none_or(|name| !captures.iter().any(|capture| capture == name))
}

/// Whether another live capture added this exact route.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn another_holds(destination: IpAddr, prefix: u8, guards: &[Arc<Guard>]) -> bool {
    guards.iter().any(|guard| {
        guard.added.lock().is_ok_and(|held| {
            held.iter()
                .any(|route| route.destination() == destination && route.prefix() == prefix)
        })
    })
}

/// Whether a live guard owns this exact route, so an `AlreadyExists` route that predates every guard is never adopted for deletion.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn another_guard_holds(route: &Route) -> bool {
    capture().lock().is_ok_and(|slot| {
        slot.iter().filter_map(Weak::upgrade).any(|guard| {
            guard
                .added
                .lock()
                .is_ok_and(|held| held.iter().any(|owned| equivalent_pin(owned, route)))
        })
    })
}

/// Whether another live capture still pins this address, so its replacement route must stay.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn another_pin_holds(key: (IpAddr, u8), guards: &[Arc<Guard>]) -> bool {
    guards.iter().any(|guard| {
        guard
            .pinned
            .lock()
            .is_ok_and(|pinned| pinned.contains_key(&key))
    })
}

/// Whether a deferred delete already names this destination and prefix, so adopting the route must also own it against a later retry.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn pending_targets(destination: IpAddr, prefix: u8, interface: &str) -> bool {
    let named = |route: &Route| {
        route.destination() == destination
            && route.prefix() == prefix
            && route
                .if_name()
                .is_some_and(|name| name.as_str() == interface)
    };
    pending_deletes()
        .lock()
        .is_ok_and(|pending| pending.iter().any(named))
        || pending_pinned()
            .lock()
            .is_ok_and(|pending| pending.iter().any(|(_, route)| named(route)))
}

/// Whether a live capture already owns this destination and prefix. A route that predates every
/// guard stays unowned, so closing one capture cannot delete it.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn held_by_another(destination: IpAddr, prefix: u8) -> bool {
    let guards: Vec<Arc<Guard>> = capture().lock().map_or_default(|mut slot| {
        slot.retain(|weak| weak.strong_count() > 0);
        slot.iter().filter_map(Weak::upgrade).collect()
    });
    guards.into_iter().any(|guard| {
        guard.added.lock().is_ok_and(|held| {
            held.iter()
                .any(|route| route.destination() == destination && route.prefix() == prefix)
        })
    })
}

/// The same ownership check ignoring `me`, whose stale record was just deleted before a re-add.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn held_by_another_except(destination: IpAddr, prefix: u8, me: &Guard) -> bool {
    let guards: Vec<Arc<Guard>> = capture().lock().map_or_default(|mut slot| {
        slot.retain(|weak| weak.strong_count() > 0);
        slot.iter().filter_map(Weak::upgrade).collect()
    });
    guards.into_iter().any(|guard| {
        !std::ptr::eq(guard.as_ref(), me)
            && guard.added.lock().is_ok_and(|held| {
                held.iter()
                    .any(|route| route.destination() == destination && route.prefix() == prefix)
            })
    })
}

/// The capture interfaces in force, so one device's underlay lookup cannot pick another device's route.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn capture_interfaces() -> Vec<String> {
    let guards: Vec<Arc<Guard>> = capture()
        .lock()
        .map_or_default(|slot| slot.iter().filter_map(Weak::upgrade).collect());
    guards
        .into_iter()
        .map(|guard| guard.interface.clone())
        .collect()
}

/// Split an excluded prefix at the route boundaries that currently carry it, so one lookup cannot
/// move the whole prefix onto the route of its first address.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn keep_edges(
    manager: &mut RouteManager,
    destination: IpAddr,
    prefix: u8,
    captures: &[String],
) -> io::Result<Vec<Route>> {
    let routes = manager
        .list()?
        .into_iter()
        .filter(is_main_table)
        .collect::<Vec<_>>();
    let mut edges = Vec::new();
    keep_edges_for(
        &routes,
        network(destination, prefix),
        prefix,
        captures,
        &mut edges,
    )?;
    Ok(edges)
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn keep_edges_for(
    routes: &[Route],
    destination: IpAddr,
    prefix: u8,
    captures: &[String],
    edges: &mut Vec<Route>,
) -> io::Result<()> {
    let bits = if destination.is_ipv4() { 32 } else { 128 };
    let more_specific = routes.iter().any(|route| {
        let capture = route
            .if_name()
            .is_some_and(|name| captures.iter().any(|capture| capture == name));
        same_family(route.destination(), destination)
            && covers(destination, prefix, route.destination(), route.prefix())
            && if capture {
                route.prefix() >= prefix
            } else {
                route.prefix() > prefix
            }
    });
    if prefix >= bits || !more_specific {
        if let Some(base) = best_covering(routes, destination, captures) {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            if base.kind() != RouteKind::Unicast {
                let route = Route::new(destination, prefix).with_kind(base.kind());
                #[cfg(target_os = "linux")]
                let route = route.with_table(base.table());
                edges.push(route);
                return Ok(());
            }
            edges.push(edge_route(base, destination, prefix));
            return Ok(());
        }
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("no route carries the excluded prefix {destination}/{prefix}"),
        ));
    }
    let child = prefix + 1;
    keep_edges_for(routes, destination, child, captures, edges)?;
    keep_edges_for(
        routes,
        upper_half(destination, bits, child),
        child,
        captures,
        edges,
    )
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn best_covering<'a>(
    routes: &'a [Route],
    address: IpAddr,
    captures: &[String],
) -> Option<&'a Route> {
    let bits = if address.is_ipv4() { 32 } else { 128 };
    routes
        .iter()
        .filter(|route| {
            is_main_table(route)
                && same_family(route.destination(), address)
                && covers(route.destination(), route.prefix(), address, bits)
                && route
                    .if_name()
                    .is_none_or(|name| !captures.iter().any(|capture| capture == name))
                && unscoped(route)
        })
        .min_by_key(|route| (std::cmp::Reverse(route.prefix()), default_metric(route)))
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn upper_half(address: IpAddr, bits: u8, prefix: u8) -> IpAddr {
    let bit = u32::from(bits - prefix);
    match address {
        IpAddr::V4(address) => IpAddr::V4(Ipv4Addr::from(u32::from(address) | (1_u32 << bit))),
        IpAddr::V6(address) => IpAddr::V6(Ipv6Addr::from(u128::from(address) | (1_u128 << bit))),
    }
}

/// Whether a live route is the pin this guard needs: a readback fills fields (interface index, table) that the installed pin leaves to the kernel, so compare the effective identity rather than the whole record.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn equivalent_pin(live: &Route, pin: &Route) -> bool {
    let interface = pin
        .if_name()
        .is_none_or(|name| live.if_name().is_some_and(|live| live == name))
        && pin
            .if_index()
            .is_none_or(|index| live.if_index() == Some(index))
        // An identity-less pin must not adopt just any live route to the same gateway: it is equivalent only to an equally identity-less live route.
        && (pin.if_name().is_some()
            || pin.if_index().is_some()
            || (live.if_name().is_none() && live.if_index().is_none()));
    #[cfg(target_os = "linux")]
    // Kernel readback reports the main table as 254 where a freshly built pin carries 0: both are the main table (`is_main_table` already accepts either), so equivalence must too or a live readback never matches the pin it duplicates.
    let table = live.table() == pin.table() || (is_main_table(live) && is_main_table(pin));
    #[cfg(not(target_os = "linux"))]
    let table = true;
    live.destination() == pin.destination()
        && live.prefix() == pin.prefix()
        && live.gateway() == pin.gateway()
        && table
        && interface
}

/// Carry a route's gateway and device onto the host route for `address`, so the pin leaves by the
/// same underlay as the prefix it was read from.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn edge_route(base: &Route, address: IpAddr, bits: u8) -> Route {
    let mut route = Route::new(address, bits);
    if let Some(gateway) = base.gateway() {
        route = route.with_gateway(gateway);
    }
    if let Some(name) = base.if_name() {
        route = route.with_if_name(name.to_owned());
    } else if let Some(index) = base.if_index() {
        route = route.with_if_index(index);
    }
    // Windows underlays are often identified by LUID alone (no name/index on the readback): carry it onto the pin or the pin loses its interface identity and dials unbound into the capture.
    #[cfg(windows)]
    if let Some(luid) = base.luid() {
        route = route.with_luid(luid);
    }
    #[cfg(target_os = "linux")]
    if let Some(source) = base.pref_source() {
        route = route.with_pref_source(source);
    }
    route
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn defer_delete(manager: &mut RouteManager, route: &Route) {
    // macOS RTM_DELETE only matches the read-back form (gateway populated by the kernel dump); deleting the add-side Route (gateway `None`) misses the installed row and spins the retry queue forever. Re-read the live route of the same prefix and delete that form instead.
    #[cfg(target_os = "macos")]
    let effective = if route.gateway().is_none() {
        manager
            .find_route(&route.destination())
            .ok()
            .flatten()
            .filter(|live| live.prefix() == route.prefix())
            .unwrap_or_else(|| route.clone())
    } else {
        route.clone()
    };
    #[cfg(not(target_os = "macos"))]
    let effective = route.clone();
    if let Err(error) = manager.delete(&effective)
        && error.kind() != io::ErrorKind::NotFound
    {
        if let Ok(mut pending) = pending_deletes().lock() {
            pending.push(effective);
        }
        schedule_retry();
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn retry_pending(manager: &mut RouteManager) {
    let routes = std::mem::take(
        &mut *pending_deletes()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    let pinned = std::mem::take(
        &mut *pending_pinned()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    let replaced = std::mem::take(
        &mut *pending_replaced()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    let scoped = std::mem::take(
        &mut *pending_scoped()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    cleanup_routes(manager, routes, pinned, replaced, scoped);
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn cleanup_routes(
    manager: &mut RouteManager,
    routes: Vec<Route>,
    pinned: Vec<((IpAddr, u8), Route)>,
    replaced: Vec<((IpAddr, u8), Route)>,
    scoped: Vec<ScopedPin>,
) {
    #[cfg(not(target_os = "windows"))]
    drop(scoped);
    let others: Vec<Arc<Guard>> = capture()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .filter_map(Weak::upgrade)
        .collect();
    // Poison recovers rather than returning: `retry_pending` already took both queues into this call, and an early return here would drop those routes and pins on the floor.
    let mut global = installed_pins()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for route in routes.into_iter().rev() {
        let key = (route.destination(), route.prefix());
        if global.contains_key(&key) || another_holds(key.0, key.1, &others) {
            continue;
        }
        defer_delete(manager, &route);
    }
    for (key, route) in pinned {
        if another_pin_holds(key, &others) {
            // Another live guard holds this pin: re-queue instead of discarding — dropping the entry here would strand the stale pin in the kernel until the last guard drains, bypassing capture meanwhile. (Any live guard existing is not enough: an unrelated guard must not keep a dead guard's pin queued forever.)
            pending_pinned()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((key, route));
            continue;
        }
        global.remove(&key);
        defer_delete(manager, &route);
    }
    if others.is_empty() {
        let live = {
            let mut slot = capture()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            slot.retain(|weak| weak.strong_count() > 0);
            !slot.is_empty()
        };
        if !live {
            for (_, route) in global.drain() {
                defer_delete(manager, &route);
            }
        }
    }
    drop(global);
    restore_replaced(manager, replaced, &others);
    #[cfg(target_os = "windows")]
    for pin in &scoped {
        if !others.iter().any(|guard| {
            guard
                .scoped
                .lock()
                .is_ok_and(|held| held.iter().any(|held| held.key == pin.key))
        }) {
            scoped_delete_pin(pin);
        }
    }
    // Last deferred cleanup for the final guard: the strict table goes with the routes (startup sweep bounds any residue if this is skipped by a crash).
    #[cfg(target_os = "linux")]
    if others.is_empty() {
        nft_delete();
    }
    #[cfg(target_os = "macos")]
    if others.is_empty() {
        pf_drain_pending();
    }
    #[cfg(target_os = "windows")]
    if others.is_empty() {
        wfp_drain_pending();
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn deferred_cleanup(
    routes: Vec<Route>,
    pinned: Vec<((IpAddr, u8), Route)>,
    replaced: Vec<((IpAddr, u8), Route)>,
    scoped: Vec<ScopedPin>,
) {
    let _routes = route_write();
    let _operation = route_operation();
    let Ok(mut manager) = RouteManager::new() else {
        pending_deletes()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend(routes);
        pending_pinned()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend(pinned);
        pending_replaced()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend(replaced);
        pending_scoped()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend(scoped);
        schedule_retry();
        return;
    };
    cleanup_routes(&mut manager, routes, pinned, replaced, scoped);
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn schedule_retry() {
    static RETRY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if RETRY.swap(true, std::sync::atomic::Ordering::AcqRel) {
        return;
    }
    for attempt in 0..3 {
        let result = std::thread::Builder::new()
            .name("ferrox-route-cleanup".to_owned())
            .spawn(|| {
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(1));
                    let empty = pending_deletes()
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .is_empty()
                        && pending_pinned()
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .is_empty();
                    if empty {
                        RETRY.store(false, std::sync::atomic::Ordering::Release);
                        let still_empty = pending_deletes()
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .is_empty()
                            && pending_pinned()
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .is_empty();
                        if still_empty {
                            return;
                        }
                        if RETRY.swap(true, std::sync::atomic::Ordering::AcqRel) {
                            return;
                        }
                    }
                    let _routes = route_write();
                    let _operation = route_operation();
                    let Ok(mut manager) = RouteManager::new() else {
                        continue;
                    };
                    retry_pending(&mut manager);
                }
            });
        if result.is_ok() {
            return;
        }
        RETRY.store(false, std::sync::atomic::Ordering::Release);
        if attempt < 2 {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
impl Drop for Guard {
    #[allow(clippy::too_many_lines)]
    fn drop(&mut self) {
        CAPTURE_GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // Poison recovery, not early return: drained routes must reach deletion or the pending queues, never vanish with this guard.
        let mut added = self
            .added
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let routes: Vec<Route> = added.drain(..).collect();
        drop(added);
        // A dial can drop the last guard while holding `route_read`, and a capture can be released inside an install: waiting for either lock here would deadlock, so a helper takes both locks in install order once they are free. The write side is tried too: deleting routes under an in-flight dial that holds `route_read` would strand its staged connect.
        let operation = route_operation_lock().try_lock();
        let write = route_lock().try_write();
        if operation.is_err() || write.is_err() {
            let pinned: Vec<((IpAddr, u8), Route)> = self
                .pinned
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .map(|(key, route)| (*key, route.clone()))
                .collect();
            let replaced: Vec<((IpAddr, u8), Route)> = self
                .replaced
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .map(|(key, route)| (*key, route.clone()))
                .collect();
            #[cfg(target_os = "windows")]
            let scoped: Vec<ScopedPin> = self
                .scoped
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            #[cfg(not(target_os = "windows"))]
            let scoped: Vec<ScopedPin> = Vec::new();
            #[cfg(target_os = "macos")]
            if let Some(state) = self
                .firewall_pf
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
            {
                pending_pf()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(state);
            }
            #[cfg(target_os = "windows")]
            if let Some(state) = self
                .firewall_wfp
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
            {
                pending_wfp()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(state);
            }
            #[cfg(target_os = "windows")]
            if let Some(state) = self
                .firewall_wfp
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
            {
                pending_wfp()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(state);
            }
            let routes_queued = routes.clone();
            let pinned_queued = pinned.clone();
            let replaced_queued = replaced.clone();
            let scoped_queued = scoped.clone();
            if std::thread::Builder::new()
                .spawn(move || deferred_cleanup(routes, pinned, replaced, scoped))
                .is_err()
            {
                pending_deletes()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .extend(routes_queued);
                pending_pinned()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .extend(pinned_queued);
                pending_replaced()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .extend(replaced_queued);
                pending_scoped()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .extend(scoped_queued);
                schedule_retry();
            }
            return;
        }
        let _operation = operation.ok();
        let _write = write.ok();
        let others: Vec<Arc<Self>> = capture().lock().map_or_default(|mut slot| {
            slot.retain(|weak| weak.strong_count() > 0 && !std::ptr::eq(weak.as_ptr(), self));
            slot.iter().filter_map(Weak::upgrade).collect()
        });
        let queue_rest = |routes: Vec<Route>| {
            pending_deletes()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend(routes);
            let pinned: Vec<((IpAddr, u8), Route)> = self
                .pinned
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .map(|(key, route)| (*key, route.clone()))
                .collect();
            pending_pinned()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend(pinned);
            let replaced: Vec<((IpAddr, u8), Route)> = self
                .replaced
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .map(|(key, route)| (*key, route.clone()))
                .collect();
            pending_replaced()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend(replaced);
            #[cfg(target_os = "macos")]
            if let Some(state) = self
                .firewall_pf
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
            {
                pending_pf()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(state);
            }
            #[cfg(target_os = "windows")]
            {
                let scoped: Vec<ScopedPin> = self
                    .scoped
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                pending_scoped()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .extend(scoped);
            }
            schedule_retry();
        };
        let Ok(mut manager) = self.manager.lock() else {
            queue_rest(routes);
            return;
        };
        let Ok(mut global) = installed_pins().lock() else {
            queue_rest(routes);
            return;
        };
        for route in routes.into_iter().rev() {
            // Two live captures can add the same destination; the kernel keeps one entry, so the last one to close removes it.
            let key = (route.destination(), route.prefix());
            if global.contains_key(&key) {
                continue;
            }
            if !another_holds(route.destination(), route.prefix(), &others) {
                defer_delete(&mut manager, &route);
            }
        }
        if others.is_empty() {
            let live = capture().lock().map_or(true, |mut slot| {
                slot.retain(|weak| weak.strong_count() > 0);
                !slot.is_empty()
            });
            if !live {
                for (_, route) in global.drain() {
                    defer_delete(&mut manager, &route);
                }
            }
        }
        drop(global);
        let replaced: Vec<((IpAddr, u8), Route)> = self
            .replaced
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain()
            .collect();
        restore_replaced(&mut manager, replaced, &others);
        #[cfg(target_os = "windows")]
        {
            let scoped: Vec<ScopedPin> = self
                .scoped
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .drain(..)
                .collect();
            for pin in &scoped {
                if !others.iter().any(|guard| {
                    guard
                        .scoped
                        .lock()
                        .is_ok_and(|held| held.iter().any(|held| held.key == pin.key))
                }) {
                    scoped_delete_pin(pin);
                }
            }
        }
        #[cfg(target_os = "macos")]
        if let Some(state) = self
            .firewall_pf
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            if another_pf_armed(self) {
                pending_pf()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(state);
            } else {
                pf_delete_state(&state);
                pf_drain_pending();
            }
        }
        #[cfg(target_os = "windows")]
        if let Some(state) = self
            .firewall_wfp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            if another_wfp_armed(self) {
                pending_wfp()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(state);
            } else {
                wfp_delete();
                wfp_drain_pending();
            }
        }
        #[cfg(target_os = "linux")]
        {
            let armed = self
                .firewall
                .lock()
                .is_ok_and(|mut state| state.take().is_some());
            if armed {
                nft_delete();
            }
        }
    }
}

/// A mobile host routes in its own VpnService, so `auto_route` names the platform it needs instead of capturing the table twice.
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub(crate) struct Guard;

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
impl Guard {
    pub(crate) fn strict_firewall(&self) -> bool {
        false
    }

    pub(crate) fn install(_interface: &str, _plan: &Plan) -> io::Result<Arc<Self>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "`auto_route` needs a platform routing table; the host routes its own VpnService",
        ))
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn default_metric(route: &Route) -> u32 {
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            GetIpInterfaceEntry, MIB_IPINTERFACE_ROW,
        };
        use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
        use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
        // SAFETY: every field of the C row accepts an all-zero value; only the family and LUID are read.
        let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
        row.Family = if route.destination().is_ipv4() {
            AF_INET
        } else {
            AF_INET6
        };
        row.InterfaceIndex = route.if_index().unwrap_or_default();
        if let Some(luid) = route.luid() {
            row.InterfaceLuid = NET_LUID_LH { Value: luid };
        }
        // SAFETY: `row` names the route's interface and `GetIpInterfaceEntry` fills its metrics.
        if unsafe { GetIpInterfaceEntry(&mut row) } == 0 {
            return route
                .metric()
                .unwrap_or_default()
                .saturating_add(row.Metric);
        }
    }
    route.metric().unwrap_or(0)
}

#[cfg(target_os = "macos")]
fn default_metric(_route: &Route) -> u32 {
    0
}

#[cfg(target_os = "linux")]
fn is_main_table(route: &Route) -> bool {
    matches!(route.table(), 0 | 254)
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
fn is_main_table(_route: &Route) -> bool {
    true
}

#[cfg(target_os = "macos")]
fn unscoped(route: &Route) -> bool {
    !route.if_scope()
}

#[cfg(target_os = "linux")]
fn unscoped(_route: &Route) -> bool {
    true
}

#[cfg(target_os = "windows")]
fn unscoped(_route: &Route) -> bool {
    true
}

fn same_family(outer: IpAddr, inner: IpAddr) -> bool {
    outer.is_ipv4() == inner.is_ipv4()
}

/// The prefix's network address, so a route config that names a host inside it installs and compares as the prefix.
fn network(address: IpAddr, prefix: u8) -> IpAddr {
    match address {
        IpAddr::V4(address) => {
            let mask = u32::MAX
                .checked_shl(32 - u32::from(prefix.min(32)))
                .unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from(u32::from(address) & mask))
        }
        IpAddr::V6(address) => {
            let mask = u128::MAX
                .checked_shl(128 - u32::from(prefix.min(128)))
                .unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(u128::from(address) & mask))
        }
    }
}

/// Whether `outer/prefix` contains `inner/inner_prefix`, by masked bits alone.
fn overlaps(one: IpAddr, one_prefix: u8, other: IpAddr, other_prefix: u8) -> bool {
    same_family(one, other)
        && (covers(one, one_prefix, other, other_prefix)
            || covers(other, other_prefix, one, one_prefix))
}

/// Whether `outer/prefix` contains `inner/inner_prefix`, by masked bits alone.
fn covers(outer: IpAddr, prefix: u8, inner: IpAddr, inner_prefix: u8) -> bool {
    if prefix > inner_prefix {
        return false;
    }
    match (outer, inner) {
        (IpAddr::V4(outer), IpAddr::V4(inner)) => {
            let mask = u32::MAX
                .checked_shl(32 - u32::from(prefix.min(32)))
                .unwrap_or(0);
            u32::from(outer) & mask == u32::from(inner) & mask
        }
        (IpAddr::V6(outer), IpAddr::V6(inner)) => {
            let mask = u128::MAX
                .checked_shl(128 - u32::from(prefix.min(128)))
                .unwrap_or(0);
            u128::from(outer) & mask == u128::from(inner) & mask
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn a_v4_device_captures_only_the_v4_halves() {
        let plan = Plan::new(true, false, &[], &[]);
        assert_eq!(
            plan.routes(),
            &[
                (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1),
                (IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), 1),
            ]
        );
    }

    #[test]
    fn a_route_default_captures_two_halves_per_family() {
        let v4 = Plan::new(true, false, &[], &[]);
        assert_eq!(v4.routes().len(), 2);
        let v6 = Plan::new(false, true, &[], &[]);
        assert_eq!(
            v6.routes(),
            &[
                (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 1),
                (IpAddr::V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0)), 1),
            ]
        );
    }

    #[test]
    fn a_dual_device_captures_both_halves() {
        let plan = Plan::new(true, true, &[], &[]);
        assert_eq!(plan.routes().len(), 4);
        assert_eq!(plan.routes()[2], (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 1));
    }

    #[test]
    fn a_pin_is_dropped_when_no_capture_carries_its_family() {
        let v4 = (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 32);
        let v6 = (
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            128,
        );
        let plan = Plan::new(true, false, &[], &[]).with_pins(&[v4, v6]);
        assert_eq!(plan.pins(), &[v4]);
    }

    #[test]
    fn a_named_route_inside_a_kept_prefix_is_dropped() {
        let keep = [(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8)];
        let plan = Plan::new(
            true,
            false,
            &[
                (IpAddr::V4(Ipv4Addr::new(10, 1, 0, 0)), 16),
                (IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)), 16),
            ],
            &keep,
        );
        assert!(
            plan.routes()
                .contains(&(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)), 16))
        );
        assert!(
            !plan
                .routes()
                .contains(&(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 0)), 16))
        );
        let kept_half = Plan::new(true, false, &[], &[(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1)]);
        assert!(
            !kept_half
                .routes()
                .contains(&(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1))
        );
        assert!(
            kept_half
                .routes()
                .contains(&(IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), 1))
        );
    }

    #[test]
    fn a_named_prefix_installs_without_its_host_bits() {
        let plan = Plan::new(
            true,
            false,
            &[(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)), 16)],
            &[(IpAddr::V4(Ipv4Addr::new(10, 2, 3, 4)), 16)],
        );
        assert!(
            plan.routes()
                .contains(&(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 0)), 16))
        );
        assert_eq!(plan.keep(), &[(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 0)), 16)]);
    }

    #[test]
    fn a_kept_default_route_skips_the_family_halves() {
        let keep = [
            (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        ];
        let plan = Plan::new(true, true, &[], &keep);
        assert!(plan.routes().is_empty(), "{:?}", plan.routes());
    }

    #[test]
    fn an_equal_prefix_is_contained() {
        let route = (IpAddr::V4(Ipv4Addr::new(10, 1, 0, 0)), 16);
        let plan = Plan::new(true, false, &[route], &[route]);
        assert!(!plan.routes().contains(&route));
        let host = (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 32);
        let plan = Plan::new(true, false, &[host], &[host]);
        assert!(!plan.routes().contains(&host));
        let v6 = (
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            128,
        );
        let plan = Plan::new(false, true, &[v6], &[v6]);
        assert!(!plan.routes().contains(&v6));
    }

    #[test]
    fn an_explicit_route_for_a_missing_family_is_named_dropped() {
        let v4_route = (IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)), 15);
        let plan = Plan::new(false, true, &[v4_route], &[]);
        assert!(
            plan.dropped(),
            "the v4 route has no device family to carry it"
        );
        assert!(!plan.routes().contains(&v4_route));
        let kept = Plan::new(true, false, &[], &[v4_route]);
        assert!(!kept.dropped(), "a carried family is not dropped");
        let excluded_elsewhere = Plan::new(false, true, &[], &[v4_route]);
        assert!(
            !excluded_elsewhere.dropped(),
            "an excluded prefix for a missing family needs no exclusion and is not a dropped capture"
        );
        let ordinary = Plan::new(true, false, &[], &[]);
        assert!(!ordinary.dropped());
    }

    #[test]
    fn a_dropped_family_does_not_refuse_the_carried_one() {
        let v4_route = (IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)), 15);
        let plan = Plan::new(false, true, &[v4_route], &[]);
        assert!(plan.dropped());
        assert!(
            plan.is_servable(),
            "a v4-only device has no v6 path for the route to leak through, so the carried v6 halves still install"
        );
        assert!(
            plan.routes().iter().any(|(address, _)| address.is_ipv6()),
            "the family the device carries is captured"
        );
        assert!(
            !Plan::new(false, false, &[], &[]).is_servable(),
            "a device with no family and no kept prefix captures nothing"
        );
    }

    #[test]
    fn a_duplicate_route_is_installed_once() {
        let route = (IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)), 15);
        let plan = Plan::new(true, false, &[route, route], &[]);
        assert_eq!(
            plan.routes()
                .iter()
                .filter(|named| **named == route)
                .count(),
            1
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs CAP_NET_ADMIN; ci.yml runs it as root"]
    fn a_real_guard_installs_pins_and_retires_a_route() {
        let target: IpAddr = "203.0.113.1".parse().unwrap();
        let captured = "203.0.113.0".parse().unwrap();
        let plan = Plan {
            routes: vec![(captured, 24)],
            ..Plan::default()
        };
        let first = Guard::install("lo", &plan).expect("install a route on loopback");
        let mut manager = RouteManager::new().expect("route table");
        let installed = manager.find_route(&target).expect("read").expect("route");
        assert_eq!(installed.prefix(), 24);
        let second =
            Guard::install("lo", &Plan::new(false, false, &[], &[])).expect("second capture");
        pin_dialled(target);
        let pinned = manager.find_route(&target).expect("read").expect("route");
        assert_eq!(
            pinned.prefix(),
            32,
            "the dialled address is pinned above the /24"
        );
        assert!(
            pinned.if_name().is_some_and(|name| name != "lo"),
            "the pin uses a named underlay outside the capture interfaces"
        );
        drop(first);
        let shared = manager.find_route(&target).expect("read").expect("route");
        assert_eq!(
            shared.prefix(),
            32,
            "the last live guard keeps the pinned route"
        );
        drop(second);
        let retired = manager.find_route(&target).expect("read");
        assert!(
            retired.is_none_or(|route| route.prefix() != 32),
            "the last guard removes the route it added"
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn the_loopback_interface_has_an_index() {
        // The pseudo-loopback accepts name resolution on every Windows host; if a runner lacks it the conversion must still answer `None`, never panic.
        let _ = wfp_interface_index("Loopback Pseudo-Interface 1");
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn a_scoped_link_local_route_round_trips_when_permitted() {
        // Probe-tolerant: runners without route-create privilege (or without any link-local subnet route to scope against) skip instead of failing; where creation succeeds, the delete must remove exactly what was added.
        let dest: IpAddr = "fe80::dead:beef".parse().expect("ip");
        let Some(pin) = scoped_install(dest, 128) else {
            eprintln!("scoped_install unavailable here; skipping round-trip");
            return;
        };
        assert_eq!(pin.key, (dest, 128));
        assert_ne!(
            unsafe {
                pin.row
                    .DestinationPrefix
                    .Prefix
                    .Ipv6
                    .Anonymous
                    .sin6_scope_id
            },
            0,
            "the installed row carries a scope"
        );
        scoped_delete_pin(&pin);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn pf_rules_text_passes_only_loopback_tunnel_and_pins() {
        let state = PfState {
            interface: "utun7".to_owned(),
            allowed_v4: vec!["203.0.113.9".parse().expect("ip")],
            allowed_v6: vec!["2001:db8::1".parse().expect("ip")],
            backup_rules: String::new(),
        };
        let text = pf_rules_text(&state);
        assert!(text.contains("pass quick on lo0 all"), "{text}");
        assert!(text.contains("pass quick on utun7 all"), "{text}");
        assert!(text.contains("203.0.113.9"), "{text}");
        assert!(text.contains("2001:db8::1"), "{text}");
        assert!(text.trim_end().ends_with("block quick all"), "{text}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn pf_strip_removes_only_own_anchor_lines() {
        let rules = "pass in all\nanchor \"ferrox\"\n  anchor \"ferrox\"  \nblock quick all\nanchor \"com.apple\"\n";
        let stripped = pf_strip_own_anchor_lines(rules);
        assert!(!stripped.contains("anchor \"ferrox\""), "{stripped}");
        assert!(stripped.contains("anchor \"com.apple\""), "{stripped}");
        assert!(stripped.contains("pass in all"), "{stripped}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "needs root; ci.yml runs it under sudo"]
    fn a_real_guard_installs_pins_and_retires_a_route_on_lo0() {
        let target: IpAddr = "203.0.113.1".parse().unwrap();
        let captured = "203.0.113.0".parse().unwrap();
        let plan = Plan {
            routes: vec![(captured, 24)],
            ..Plan::default()
        };
        let first = Guard::install("lo0", &plan).expect("install a route on loopback");
        let mut manager = RouteManager::new().expect("route table");
        let installed = manager.find_route(&target).expect("read").expect("route");
        assert_eq!(installed.prefix(), 24);
        drop(first);
        // Retirement is eventual on macOS (a missed delete lands in the pending-retry queue), and `find_route` still answers with the default route after our /24 is gone — so poll the table for the captured prefix itself, not for best-route emptiness.
        let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let captured_present = manager
                .list()
                .expect("read")
                .iter()
                .any(|route| route.destination() == captured && route.prefix() == 24);
            if !captured_present {
                break;
            }
            assert!(
                std::time::Instant::now() < until,
                "the captured route is retired with the guard"
            );
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }

    #[cfg(target_os = "linux")]
    fn bound_interface(socket: &std::net::UdpSocket) -> String {
        use std::os::fd::AsRawFd as _;
        let mut buf = [0u8; libc::IFNAMSIZ];
        let mut len = buf.len() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                buf.as_mut_ptr().cast(),
                &raw mut len,
            )
        };
        assert_eq!(rc, 0, "read SO_BINDTODEVICE");
        let end = buf.iter().position(|&byte| byte == 0).unwrap_or(buf.len());
        String::from_utf8_lossy(&buf[..end]).into_owned()
    }

    /// A captured peer's QUIC dial has to leave through the physical underlay, not the
    /// device the route names; otherwise every datagram loops back into the TUN.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "installs a capture route and binds the underlay"]
    fn a_real_captured_datagram_dial_binds_the_underlay() {
        let peer: std::net::SocketAddr = "203.0.113.1:443".parse().expect("peer");
        let plan = Plan {
            routes: vec![("203.0.113.0".parse().expect("prefix"), 24)],
            ..Plan::default()
        };
        let _guard = Guard::install("lo", &plan).expect("install the capture");
        let (sock, _local) = crate::quic::datagram_to(peer).expect("a dial under the capture");
        let bound = bound_interface(&sock);
        assert!(
            !bound.is_empty() && bound != "lo",
            "the datagram left the capture device: {bound:?}"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[test]
    fn a_kept_prefix_keeps_each_underlying_route() {
        let routes = vec![
            Route::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                .with_gateway(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
            Route::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 25)
                .with_gateway(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        ];
        let mut edges = Vec::new();
        keep_edges_for(
            &routes,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)),
            24,
            &[],
            &mut edges,
        )
        .unwrap();
        assert_eq!(edges.len(), 2);
        assert_eq!(
            edges[0].destination(),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0))
        );
        assert_eq!(edges[0].prefix(), 25);
        assert_eq!(
            edges[0].gateway(),
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
        );
        assert_eq!(
            edges[1].destination(),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 128))
        );
        assert_eq!(edges[1].prefix(), 25);
        assert_eq!(
            edges[1].gateway(),
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn an_excluded_prefix_under_a_discard_base_keeps_its_kind() {
        let routes = vec![
            Route::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).with_kind(RouteKind::Blackhole),
            Route::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8).with_if_name("tun0".to_owned()),
        ];
        let mut edges = Vec::new();
        keep_edges_for(
            &routes,
            IpAddr::V4(Ipv4Addr::new(10, 1, 0, 0)),
            16,
            &["tun0".to_owned()],
            &mut edges,
        )
        .unwrap();
        assert_eq!(edges.len(), 1, "one route carries the exclusion");
        assert_eq!(
            edges[0].destination(),
            IpAddr::V4(Ipv4Addr::new(10, 1, 0, 0))
        );
        assert_eq!(edges[0].prefix(), 16, "the excluded prefix is the route");
        assert_eq!(edges[0].kind(), RouteKind::Blackhole);
        assert!(
            edges[0].if_name().is_none(),
            "a discard route binds no device"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[test]
    fn a_route_that_carries_the_whole_exclusion_stays_one_pin() {
        let routes = vec![
            Route::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 24)
                .with_gateway(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        ];
        let mut edges = Vec::new();
        keep_edges_for(
            &routes,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)),
            24,
            &[],
            &mut edges,
        )
        .unwrap();
        assert_eq!(edges.len(), 1);
        assert_eq!(
            edges[0].destination(),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0))
        );
        assert_eq!(edges[0].prefix(), 24);
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[test]
    fn a_physical_default_does_not_hide_a_capturing_half_default() {
        let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let physical =
            Route::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).with_if_name("eth0".to_owned());
        let tunnel =
            Route::new(IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), 1).with_if_name("utun3".to_owned());
        let routes = vec![physical, tunnel];
        let effective = effective_route(&routes, address).expect("the effective route");
        assert_eq!(effective.prefix(), 1, "the tunnel half wins the capture");
        assert_eq!(
            effective.if_name().map(String::as_str),
            Some("utun3"),
            "the effective route names the device"
        );
        assert!(
            !underlay_route(effective, address, &["utun3".to_owned()], &[]),
            "the filtered lookup still refuses the tunnel as an underlay"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[test]
    fn another_capture_interface_is_not_an_underlay() {
        let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
        let captures = vec!["tun-a".to_owned()];
        let tunnel = Route::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 24)
            .with_if_name("tun-a".to_owned());
        let physical =
            Route::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 24).with_if_name("eth0".to_owned());
        assert!(!underlay_route(&tunnel, address, &captures, &[]));
        assert!(underlay_route(&physical, address, &captures, &[]));
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[test]
    fn a_live_pin_matches_by_effective_fields() {
        let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
        let gateway = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let pin = Route::new(address, 32)
            .with_gateway(gateway)
            .with_if_name("eth0".to_owned());
        let live = Route::new(address, 32)
            .with_gateway(gateway)
            .with_if_name("eth0".to_owned())
            .with_if_index(7);
        assert!(
            equivalent_pin(&live, &pin),
            "the readback fields do not differ"
        );
        let moved = Route::new(address, 32)
            .with_gateway(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)))
            .with_if_name("eth0".to_owned());
        assert!(
            !equivalent_pin(&moved, &pin),
            "a new gateway is a different pin"
        );
    }

    #[test]
    fn containment_is_masked_bits_not_bytes() {
        let outer = IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0));
        let inner = IpAddr::V4(Ipv4Addr::new(172, 31, 255, 1));
        assert!(covers(outer, 12, inner, 32));
        assert!(!covers(outer, 16, inner, 32));
        assert!(!covers(inner, 32, outer, 12));
        let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0));
        let v6_inner = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 0));
        assert!(covers(v6, 32, v6_inner, 64));
        assert!(covers(v6, 48, v6_inner, 64));
        let v6_out = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb9, 0, 0, 0, 0, 0, 0));
        assert!(!covers(v6, 48, v6_out, 64));
    }
}
