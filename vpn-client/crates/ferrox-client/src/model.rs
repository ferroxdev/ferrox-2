//! The data the service owns and both GUIs render.
//!
//! Everything here is plain data with `serde` derives: the service mutates it on
//! its worker thread, the GUI receives copies in [`crate::bus::Event`] values, and
//! persistence writes the same shapes to disk. No GUI type appears in this file,
//! which is what keeps the Slint and native frontends interchangeable.

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// A process-local identifier. The epoch prefix keeps ids distinct across a
/// restart so an exported profile does not collide with a freshly imported one.
pub fn new_id() -> u64 {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| {
        u64::try_from(d.as_millis()).unwrap_or(0) & 0xffff_ffff
    });
    let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed) & 0xffff;
    (stamp << 16) | seq
}

/// The wire protocol a profile dials. Every variant except `Unknown` is carried
/// natively by `ferrox-app`; `Unknown` names a raw outbound it is handed verbatim.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    Shadowsocks2022,
    Hysteria,
    Hysteria2,
    Tuic,
    Juicity,
    AnyTls,
    ShadowTls,
    Snell,
    Naive,
    Wireguard,
    Ssh,
    Socks,
    Http,
    OpenVpn,
    OpenConnect,
    Sstp,
    Slipstream,
    Ikev2,
    #[default]
    Unknown,
}

impl Protocol {
    pub fn label(self) -> &'static str {
        match self {
            Self::Vless => "VLESS",
            Self::Vmess => "VMess",
            Self::Trojan => "Trojan",
            Self::Shadowsocks => "Shadowsocks",
            Self::Shadowsocks2022 => "Shadowsocks 2022",
            Self::Hysteria => "Hysteria",
            Self::Hysteria2 => "Hysteria2",
            Self::Tuic => "TUIC",
            Self::Juicity => "Juicity",
            Self::AnyTls => "AnyTLS",
            Self::ShadowTls => "ShadowTLS",
            Self::Snell => "Snell",
            Self::Naive => "Naive",
            Self::Wireguard => "WireGuard",
            Self::Ssh => "SSH",
            Self::Socks => "SOCKS",
            Self::Http => "HTTP",
            Self::OpenVpn => "OpenVPN",
            Self::OpenConnect => "OpenConnect",
            Self::Sstp => "SSTP",
            Self::Slipstream => "SlipStream",
            Self::Ikev2 => "IKEv2",
            Self::Unknown => "Custom",
        }
    }

    /// Whether `ferrox-app` carries the protocol itself. A `false` answer is a
    /// candidate for the sing-box sidecar, never a silent direct dial.
    pub fn native(self) -> bool {
        matches!(
            self,
            Self::Vless
                | Self::Vmess
                | Self::Trojan
                | Self::Shadowsocks
                | Self::Shadowsocks2022
                | Self::Hysteria
                | Self::Hysteria2
                | Self::Tuic
                | Self::Juicity
                | Self::AnyTls
                | Self::ShadowTls
                | Self::Snell
                | Self::Naive
                | Self::Wireguard
                | Self::Ssh
                | Self::Socks
                | Self::Http
                | Self::OpenVpn
                | Self::OpenConnect
                | Self::Sstp
                | Self::Slipstream
                | Self::Ikev2
        )
    }
}

/// One proxy endpoint. `link` is the canonical share link (or `None` when the
/// user pasted a raw outbound), and `raw` holds an imported full config when the
/// subscription carried one. Exactly one of them is required to connect.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Profile {
    #[serde(default)]
    pub id: u64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub protocol: Protocol,
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub link: Option<String>,
    #[serde(default)]
    pub raw: Option<String>,
    /// For a whole-document profile: the index of the outbound the profile identity stands for, so the built document can route the app front to it explicitly instead of relying on first-outbound default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chosen_outbound: Option<usize>,
    #[serde(default)]
    pub subscription: Option<u64>,
    #[serde(default)]
    pub latency_ms: Option<u32>,
    #[serde(default)]
    pub last_used: Option<u64>,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default = "enabled_default")]
    pub enabled: bool,
}

fn enabled_default() -> bool {
    true
}

impl Profile {
    pub fn new(name: impl Into<String>, protocol: Protocol) -> Self {
        Self {
            id: new_id(),
            name: name.into(),
            protocol,
            enabled: true,
            ..Self::default()
        }
    }

    pub fn endpoint(&self) -> String {
        if self.port == 0 {
            self.address.clone()
        } else {
            format!("{}:{}", self.address, self.port)
        }
    }
}

/// How a subscription's body is decoded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SubscriptionFormat {
    /// A base64 (or plain) newline-separated list of share links: v2rayN/v2rayNG.
    #[default]
    V2ray,
    /// A Clash/Mihomo YAML document with a `proxies:` list.
    Clash,
    /// A sing-box JSON document with an `outbounds:` array.
    SingBox,
    /// An xray-core JSON document with `outbounds` (and optionally inbounds, routing or DNS).
    Xray,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Subscription {
    #[serde(default)]
    pub id: u64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub format: SubscriptionFormat,
    #[serde(default)]
    pub auto_update_minutes: u32,
    #[serde(default)]
    pub last_updated: Option<u64>,
    #[serde(default)]
    pub profile_count: usize,
    #[serde(default = "enabled_default")]
    pub enabled: bool,
}

/// The action a routing rule takes when it matches.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RouteAction {
    #[default]
    Proxy,
    Direct,
    Block,
}

/// What a routing rule matches on. The engine receives these as the routing
/// fields xray reads, so a rule the UI shows is a rule the core enforces.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteKind {
    #[default]
    Domain,
    DomainSuffix,
    DomainKeyword,
    DomainRegex,
    Ip,
    GeoIp,
    Geosite,
    Port,
    Process,
    Network,
    SourceIp,
    SourcePort,
    InboundTag,
    Protocol,
    User,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RoutingRule {
    #[serde(default)]
    pub id: u64,
    #[serde(default)]
    pub kind: RouteKind,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub action: RouteAction,
    #[serde(default = "enabled_default")]
    pub enabled: bool,
}

impl RoutingRule {
    pub fn new(kind: RouteKind, value: impl Into<String>, action: RouteAction) -> Self {
        Self {
            id: new_id(),
            kind,
            value: value.into(),
            action,
            enabled: true,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct DnsSettings {
    #[serde(default)]
    pub servers: Vec<String>,
    #[serde(default)]
    pub doh_servers: Vec<String>,
    #[serde(default)]
    pub dot_servers: Vec<String>,
    #[serde(default)]
    pub fake_dns: bool,
    #[serde(default = "cache_default")]
    pub cache: bool,
    #[serde(default)]
    pub split: bool,
    #[serde(default)]
    pub tun_dns_hijack: bool,
    #[serde(default = "hijack_address_default")]
    pub tun_dns_hijack_address: String,
    #[serde(default = "strategy_default")]
    pub strategy: String,
    #[serde(default)]
    pub parallel_query: bool,
    #[serde(default)]
    pub disable_fallback: bool,
    #[serde(default)]
    pub serve_stale: bool,
    #[serde(default)]
    pub use_system_hosts: bool,
    #[serde(default)]
    pub hosts: Vec<String>,
}

impl Default for DnsSettings {
    fn default() -> Self {
        Self {
            servers: Vec::new(),
            doh_servers: Vec::new(),
            dot_servers: Vec::new(),
            fake_dns: false,
            cache: true,
            split: false,
            tun_dns_hijack: false,
            tun_dns_hijack_address: hijack_address_default(),
            strategy: strategy_default(),
            parallel_query: false,
            disable_fallback: false,
            serve_stale: false,
            use_system_hosts: false,
            hosts: Vec::new(),
        }
    }
}

fn strategy_default() -> String {
    "UseIP".to_owned()
}

fn cache_default() -> bool {
    true
}

fn hijack_address_default() -> String {
    "1.1.1.1".to_owned()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    #[default]
    System,
    Light,
    Dark,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyMode {
    #[default]
    System,
    Tun,
    Manual,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    #[default]
    English,
    Persian,
    Chinese,
    Russian,
    Spanish,
    Arabic,
}

impl Language {
    pub const ALL: [Self; 6] = [
        Self::English,
        Self::Persian,
        Self::Chinese,
        Self::Russian,
        Self::Spanish,
        Self::Arabic,
    ];

    pub fn code(self) -> &'static str {
        match self {
            Self::English => "en",
            Self::Persian => "fa",
            Self::Chinese => "zh",
            Self::Russian => "ru",
            Self::Spanish => "es",
            Self::Arabic => "ar",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::English => "English",
            Self::Persian => "فارسی",
            Self::Chinese => "简体中文",
            Self::Russian => "Русский",
            Self::Spanish => "Español",
            Self::Arabic => "العربية",
        }
    }

    pub fn right_to_left(self) -> bool {
        matches!(self, Self::Persian | Self::Arabic)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Warn,
    #[default]
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    pub fn label(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LaneKind {
    #[default]
    Off,
    Foxy,
    Veepn,
    Psiphon,
    PsiphonCdn,
    Opera,
    Warp,
}

impl LaneKind {
    pub const ALL: [Self; 7] = [
        Self::Off,
        Self::Foxy,
        Self::Veepn,
        Self::Psiphon,
        Self::PsiphonCdn,
        Self::Opera,
        Self::Warp,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Off => "Profiles",
            Self::Foxy => "Foxy",
            Self::Veepn => "VeePN",
            Self::Psiphon => "Psiphon",
            Self::PsiphonCdn => "Psiphon CDN",
            Self::Opera => "Opera",
            Self::Warp => "WARP",
        }
    }

    pub fn needs_region(self) -> bool {
        matches!(
            self,
            Self::Foxy | Self::Veepn | Self::Psiphon | Self::PsiphonCdn | Self::Opera
        )
    }

    pub fn is_off(self) -> bool {
        self == Self::Off
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LaneSettings {
    pub kind: LaneKind,
    pub region: String,
    pub city: String,
    pub carrier: String,
    pub warp_mode: String,
    pub chain_warp: bool,
    pub udp_via: String,
    pub psiphon_protocol: String,
    pub bind_interface: String,
}

impl Default for LaneSettings {
    fn default() -> Self {
        Self {
            kind: LaneKind::Off,
            region: String::new(),
            city: String::new(),
            carrier: "auto".to_owned(),
            warp_mode: "auto".to_owned(),
            chain_warp: false,
            udp_via: String::new(),
            psiphon_protocol: String::new(),
            bind_interface: String::new(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneRegion {
    pub code: String,
    pub name: String,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct FoxyAccount {
    pub email: String,
    pub password: String,
}

impl std::fmt::Debug for FoxyAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FoxyAccount")
            .field("email", &self.email)
            .field("password", &"***")
            .finish()
    }
}

/// Everything the app remembers between runs.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
#[allow(clippy::struct_excessive_bools)]
pub struct Settings {
    pub language: Language,
    pub theme: Theme,
    pub mode: ProxyMode,
    pub system_proxy: bool,
    pub tun: bool,
    pub tun_exclude: Vec<String>,
    /// The tunnel MTU; zero keeps the engine's automatic value.
    pub tun_mtu: u16,
    /// The TUN stack on a desktop host: `gvisor`, `system` or `mixed`.
    #[serde(default = "default_tun_stack")]
    pub tun_stack: String,
    pub local_socks_port: u16,
    pub local_http_port: u16,
    #[serde(default = "default_mixed_port")]
    pub local_mixed_port: u16,
    #[serde(default = "default_listener_enabled")]
    pub local_socks_enabled: bool,
    #[serde(default = "default_listener_enabled")]
    pub local_http_enabled: bool,
    #[serde(default = "default_listener_enabled")]
    pub local_mixed_enabled: bool,
    pub engine_socks_port: u16,
    pub allow_lan: bool,
    pub proxy_username: String,
    pub proxy_password: String,
    pub autostart: bool,
    pub start_minimized: bool,
    pub auto_connect: bool,
    pub auto_reconnect: bool,
    pub auto_update_minutes: u32,
    pub engine_path: Option<String>,
    pub singbox_path: Option<String>,
    pub log_level: LogLevel,
    pub latency_url: String,
    pub update_url: String,
    pub routing: Vec<RoutingRule>,
    pub dns: DnsSettings,
    pub lane: LaneSettings,
    pub selected_profile: Option<u64>,
    pub window: WindowState,
}

fn default_mixed_port() -> u16 {
    10810
}

fn default_listener_enabled() -> bool {
    true
}

fn default_tun_stack() -> String {
    "gvisor".to_owned()
}

impl Settings {
    /// A mixed port that collides with an enabled sibling stays closed rather than failing the front.
    pub(crate) fn normalize_ports(&mut self) {
        if self.local_mixed_enabled
            && self.local_mixed_port != 0
            && (self.local_mixed_port == self.local_socks_port && self.local_socks_enabled
                || self.local_mixed_port == self.local_http_port && self.local_http_enabled)
        {
            self.local_mixed_enabled = false;
        }
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            language: Language::English,
            theme: Theme::System,
            mode: ProxyMode::System,
            system_proxy: false,
            tun: false,
            tun_exclude: Vec::new(),
            tun_mtu: 0,
            tun_stack: default_tun_stack(),
            local_socks_port: 10808,
            local_http_port: 10809,
            local_mixed_port: 10810,
            local_socks_enabled: true,
            local_http_enabled: true,
            local_mixed_enabled: true,
            engine_socks_port: 0,
            allow_lan: false,
            proxy_username: String::new(),
            proxy_password: String::new(),
            autostart: false,
            start_minimized: false,
            auto_connect: false,
            auto_reconnect: false,
            auto_update_minutes: 0,
            engine_path: None,
            singbox_path: None,
            log_level: LogLevel::Info,
            latency_url: "http://www.gstatic.com/generate_204".to_owned(),
            update_url: String::new(),
            routing: default_routing(),
            dns: DnsSettings {
                servers: vec!["1.1.1.1".to_owned(), "8.8.8.8".to_owned()],
                doh_servers: vec!["https://cloudflare-dns.com/dns-query".to_owned()],
                dot_servers: Vec::new(),
                fake_dns: false,
                cache: true,
                split: false,
                tun_dns_hijack: false,
                tun_dns_hijack_address: "1.1.1.1".to_owned(),
                strategy: strategy_default(),
                parallel_query: false,
                disable_fallback: false,
                serve_stale: false,
                use_system_hosts: false,
                hosts: Vec::new(),
            },
            lane: LaneSettings::default(),
            selected_profile: None,
            window: WindowState::default(),
        }
    }
}

fn default_routing() -> Vec<RoutingRule> {
    vec![
        RoutingRule::new(RouteKind::Geosite, "private", RouteAction::Direct),
        RoutingRule::new(RouteKind::GeoIp, "private", RouteAction::Direct),
    ]
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct WindowState {
    pub width: f32,
    pub height: f32,
    pub maximized: bool,
}

/// The persisted document: profiles and subscriptions travel with settings so a
/// backup is one file and a restore is one read.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Store {
    pub settings: Settings,
    pub profiles: Vec<Profile>,
    pub subscriptions: Vec<Subscription>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", tag = "state", content = "message")]
pub enum ConnectionState {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    Disconnecting,
    Failed(String),
}

impl ConnectionState {
    pub fn is_busy(&self) -> bool {
        matches!(self, Self::Connecting | Self::Disconnecting)
    }

    pub fn is_connected(&self) -> bool {
        matches!(self, Self::Connected)
    }

    pub fn label(&self) -> &str {
        match self {
            Self::Disconnected => "Disconnected",
            Self::Connecting => "Connecting",
            Self::Connected => "Connected",
            Self::Disconnecting => "Disconnecting",
            Self::Failed(_) => "Failed",
        }
    }
}

/// One live flow as the metering front sees it.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ConnectionStat {
    pub id: u64,
    pub target: String,
    pub started_ms: u64,
    pub up_bytes: u64,
    pub down_bytes: u64,
}

/// A snapshot sampled once a second by the service.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Stats {
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub up_speed: u64,
    pub down_speed: u64,
    pub active_connections: usize,
    pub total_connections: u64,
    pub connections: Vec<ConnectionStat>,
    pub started_ms: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ToastLevel {
    #[default]
    Info,
    Success,
    Warning,
    Error,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LogEntry {
    pub at_ms: u64,
    pub level: LogLevel,
    pub source: String,
    pub message: String,
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_three_front_ports_are_distinct_and_enabled_by_default() {
        let settings = Settings::default();
        assert_eq!(settings.local_socks_port, 10808);
        assert_eq!(settings.local_http_port, 10809);
        assert_eq!(settings.local_mixed_port, 10810);
        assert!(settings.local_socks_enabled);
        assert!(settings.local_http_enabled);
        assert!(settings.local_mixed_enabled);
    }

    #[test]
    fn the_lane_menu_order_matches_the_labels() {
        let labels: Vec<&str> = LaneKind::ALL.iter().map(|kind| kind.label()).collect();
        assert_eq!(
            labels,
            vec![
                "Profiles",
                "Foxy",
                "VeePN",
                "Psiphon",
                "Psiphon CDN",
                "Opera",
                "WARP",
            ]
        );
        assert!(!LaneKind::Off.needs_region());
        assert!(!LaneKind::Warp.needs_region());
        assert!(LaneKind::PsiphonCdn.needs_region());
        assert!(LaneKind::Opera.needs_region());
    }

    #[test]
    fn a_default_lane_is_off_and_round_trips() {
        let lane = LaneSettings::default();
        assert_eq!(lane.kind, LaneKind::Off);
        assert_eq!(lane.carrier, "auto");
        assert!(!lane.chain_warp);
        let text = serde_json::to_string(&lane).expect("serialize");
        let back: LaneSettings = serde_json::from_str(&text).expect("deserialize");
        assert_eq!(back.kind, LaneKind::Off);
        assert_eq!(back.warp_mode, "auto");
    }

    #[test]
    fn a_saved_document_keeps_each_listener_port_and_switch() {
        let settings = Settings {
            local_socks_enabled: false,
            local_http_port: 18080,
            local_mixed_enabled: false,
            ..Settings::default()
        };
        let text = serde_json::to_string(&settings).expect("serialize");
        let back: Settings = serde_json::from_str(&text).expect("deserialize");
        assert!(!back.local_socks_enabled);
        assert!(back.local_http_enabled);
        assert_eq!(back.local_http_port, 18080);
        assert!(!back.local_mixed_enabled);
        assert_eq!(back.local_mixed_port, 10810);
    }

    #[test]
    fn the_default_routing_sends_the_private_sets_direct() {
        let settings = Settings::default();
        for (kind, value) in [
            (RouteKind::Geosite, "private"),
            (RouteKind::GeoIp, "private"),
        ] {
            assert!(
                settings.routing.iter().any(|rule| rule.kind == kind
                    && rule.value == value
                    && rule.action == RouteAction::Direct),
                "{kind:?} {value} is not a default direct rule"
            );
        }
    }

    #[test]
    fn an_old_document_enables_every_listener() {
        let settings: Settings =
            serde_json::from_str(r#"{"local_socks_port":10808}"#).expect("settings");
        assert!(settings.local_socks_enabled);
        assert!(settings.local_http_enabled);
        assert!(settings.local_mixed_enabled);
    }

    #[test]
    fn an_old_document_gains_the_mixed_port_without_losing_http() {
        let mut settings: Settings =
            serde_json::from_str(r#"{"local_http_port":10809}"#).expect("settings");
        assert_eq!(settings.local_mixed_port, 10810);
        settings.normalize_ports();
        assert_eq!(settings.local_http_port, 10809);
        assert_eq!(settings.local_mixed_port, 10810);
    }

    #[test]
    fn a_mixed_port_that_collides_with_http_stays_closed() {
        let mut settings = Settings {
            local_mixed_port: 10809,
            ..Settings::default()
        };
        settings.normalize_ports();
        assert!(!settings.local_mixed_enabled);
        assert_eq!(settings.local_http_port, 10809);
        assert!(settings.local_http_enabled);
    }

    #[test]
    fn a_mixed_port_that_duplicates_socks_is_disabled() {
        let mut settings = Settings::default();
        settings.local_mixed_port = settings.local_socks_port;
        settings.normalize_ports();
        assert_eq!(settings.local_mixed_port, 10808);
        assert_eq!(settings.local_socks_port, 10808);
        assert!(!settings.local_mixed_enabled);
    }
}
