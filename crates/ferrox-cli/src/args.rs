//! The command line the release package documents. Parsing is deliberately
//! separate from doing: a bad invocation must refuse before a running lane is
//! touched, and it must say what is missing.

use std::io::Read;
use std::process::exit;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Up,
    Serve,
    Down,
    Status,
    Ports,
    Exit,
    Tun,
    Login,
    Logout,
    Locations,
    Location,
    Version,
    Supervise,
    OperaCatalogue,
    FetchFreeproxy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outbound {
    Foxy,
    Veepn,
    Opera,
    Psiphon,
    Warp,
    Vless,
    Vmess,
    Trojan,
    Ss,
    Link,
    Config,
    Ikev2,
}

#[derive(Clone, Debug, Default)]
pub struct Psiphon {
    pub bin: String,
    pub dir: String,
    pub listen: String,
    pub http: String,
    pub region: String,
    pub shape: String,
    pub ready: String,
    pub base: String,
    pub entries: String,
    pub split: bool,
    pub split_regions: String,
    pub user: String,
    pub pass: String,
    pub pool: String,
    pub workers: String,
    pub aggressive: Option<bool>,
    pub features: String,
    pub latency: String,
    pub cdn_profile: String,
    pub geoip: String,
    pub reject_censored: bool,
    pub reject_countries: String,
    pub compartment: String,
    pub disable_timeouts: bool,
    pub dns_alternate: String,
    pub device_location: String,
    pub device_region: String,
    pub network_id: String,
    pub additional_params: String,
    pub establish_timeout: String,
    pub emit_bytes: bool,
    pub conduit_mode: String,
    pub conduit_timeout: String,
    pub share: bool,
    pub server_lists: String,
    pub osl: String,
    pub entry_key: String,
    pub list_key: String,
    pub exchange_key: String,
    pub cdn_ips: String,
    pub cdn_sni: String,
    pub cdn_sets: String,
    pub unsafe_alerts: bool,
    pub location_precision: String,
    pub share_port: String,
    pub share_http: String,
}

#[derive(Clone, Debug)]
pub struct Opera {
    pub state: String,
    pub no_session: bool,
    pub upstream_tunnel: bool,
    pub no_sni: bool,
    pub sni_hosts: String,
    pub no_feed: bool,
    pub no_relay: bool,
    pub relay: String,
    pub relay_password: String,
    pub api_proxy: String,
    pub api_proxy_file: String,
    pub api_proxy_list_url: String,
    pub api_proxy_parallel: String,
    pub proxy_blacklist: String,
    pub proxy_bypass: String,
    pub discover_repeat: String,
    pub api_cache: String,
    pub bootstrap_dns: String,
    pub server_selection: String,
    pub dl_limit: String,
    pub test_url: String,
    pub bind_address: String,
    pub socks_mode: String,
    pub fake_sni: bool,
    pub fake_sni_host: String,
    pub server_selection_timeout: String,
    pub fetch_freeproxy_out: String,
    pub fetch_freeproxy_url: String,
    pub init_retries: String,
    pub init_retry_interval: String,
    pub list_countries: bool,
    pub list_proxies: bool,
    pub override_proxy_address: String,
    pub proxy: String,
    pub refresh: String,
    pub refresh_retry: String,
    pub timeout: String,
    pub verbosity: String,
    pub dp_export: String,
    pub api_address: String,
    pub api_client_type: String,
    pub api_client_version: String,
    pub api_login: String,
    pub api_password: String,
    pub api_user_agent: String,
    pub cafile: String,
    pub health_secs: String,
    pub max_cycles: String,
    pub workers: String,
    pub probe_workers: String,
    pub verify: bool,
    pub dns_allow: String,
    pub dns_block: String,
    pub dns_block_urls: String,
    pub dns_block_refresh: String,
    pub dns_direct: bool,
    pub bypass_ir: bool,
    pub split_include: String,
    pub split_exclude: String,
    pub proxy_user: String,
    pub proxy_pass: String,
}

impl Default for Opera {
    fn default() -> Self {
        Self {
            state: String::new(),
            no_session: false,
            upstream_tunnel: false,
            no_sni: false,
            sni_hosts: String::new(),
            no_feed: false,
            no_relay: false,
            relay: String::new(),
            relay_password: String::new(),
            api_proxy: String::new(),
            api_proxy_file: String::new(),
            api_proxy_list_url: String::new(),
            api_proxy_parallel: String::new(),
            proxy_blacklist: String::new(),
            proxy_bypass: String::new(),
            discover_repeat: String::new(),
            api_cache: String::new(),
            bootstrap_dns: String::new(),
            server_selection: "fastest".to_owned(),
            dl_limit: String::new(),
            test_url: String::new(),
            bind_address: "127.0.0.1".to_owned(),
            socks_mode: "both".to_owned(),
            fake_sni: true,
            fake_sni_host: String::new(),
            server_selection_timeout: String::new(),
            fetch_freeproxy_out: String::new(),
            fetch_freeproxy_url: String::new(),
            init_retries: String::new(),
            init_retry_interval: String::new(),
            list_countries: false,
            list_proxies: false,
            override_proxy_address: String::new(),
            proxy: String::new(),
            refresh: String::new(),
            refresh_retry: String::new(),
            timeout: String::new(),
            verbosity: "0".to_owned(),
            dp_export: String::new(),
            api_address: String::new(),
            api_client_type: String::new(),
            api_client_version: String::new(),
            api_login: String::new(),
            api_password: String::new(),
            api_user_agent: String::new(),
            cafile: String::new(),
            health_secs: String::new(),
            max_cycles: String::new(),
            workers: String::new(),
            probe_workers: String::new(),
            verify: true,
            dns_allow: String::new(),
            dns_block: String::new(),
            dns_block_urls: String::new(),
            dns_block_refresh: String::new(),
            dns_direct: false,
            bypass_ir: false,
            split_include: String::new(),
            split_exclude: String::new(),
            proxy_user: String::new(),
            proxy_pass: String::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Options {
    pub action: Action,
    pub outbound: Option<Outbound>,
    pub config_file: String,
    pub vless: String,
    pub ikev2: String,
    pub ikev2_transport: String,
    pub ikev2_psk: String,
    pub ikev2_local_id: String,
    pub ikev2_remote_id: String,
    pub ikev2_ca: String,
    pub ikev2_client_cert: String,
    pub ikev2_client_key: String,
    pub username: String,
    pub vmess: String,
    pub vmess_id: String,
    pub vmess_network: String,
    pub trojan: String,
    pub ss: String,
    pub ss_method: String,
    pub link: String,
    pub email: String,
    pub password: String,
    pub code: String,
    pub country: String,
    pub country_set: bool,
    pub city: String,
    pub city_set: bool,
    pub carrier: String,
    pub carrier_set: bool,
    pub fxa_user_agent: String,
    pub upstream: String,
    pub bind_interface: String,
    pub exclude_domains: String,
    pub exclude_ports: String,
    pub region: String,
    pub opera: Opera,
    pub veepn_domains: String,
    pub veepn_udid: String,
    pub psiphon: Psiphon,
    pub fronts: String,
    pub fronts_set: bool,
    pub socks: u16,
    pub http: u16,
    pub mixed: u16,
    pub socks_set: bool,
    pub http_set: bool,
    pub mixed_set: bool,
    pub instance: Option<String>,
    pub all: bool,
    pub vpn: bool,
    pub vpn_proxy: bool,
    pub vpn_engine: String,
    pub vpn_engine_set: bool,
    pub vpn_ipv6: bool,
    pub vpn_mtu: u16,
    pub vpn_name: String,
    pub vpn_dns: String,
    pub vpn_tuned: bool,
    pub warp: bool,
    pub warp_mode: String,
    pub warp_mode_set: bool,
    pub warp_identity: String,
    pub udp_via: String,
    pub browser: bool,
    pub debug: bool,
    pub ping: bool,
    pub loc_filter: String,
    pub loc_country: String,
    pub loc_city: String,
    pub supervise_pid: Option<u32>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            action: Action::Up,
            outbound: None,
            config_file: String::new(),
            vless: String::new(),
            ikev2: String::new(),
            ikev2_transport: "udp".to_owned(),
            ikev2_psk: String::new(),
            ikev2_local_id: String::new(),
            ikev2_remote_id: String::new(),
            ikev2_ca: String::new(),
            ikev2_client_cert: String::new(),
            ikev2_client_key: String::new(),
            username: String::new(),
            vmess: String::new(),
            vmess_id: String::new(),
            vmess_network: "tcp".to_owned(),
            trojan: String::new(),
            ss: String::new(),
            ss_method: "aes-256-gcm".to_owned(),
            link: String::new(),
            email: String::new(),
            password: String::new(),
            code: String::new(),
            country: "US".to_owned(),
            country_set: false,
            city: String::new(),
            city_set: false,
            carrier: "auto".to_owned(),
            carrier_set: false,
            fxa_user_agent: String::new(),
            upstream: String::new(),
            bind_interface: String::new(),
            exclude_domains: String::new(),
            exclude_ports: String::new(),
            region: String::new(),
            opera: Opera::default(),
            veepn_domains: String::new(),
            veepn_udid: String::new(),
            psiphon: Psiphon::default(),
            fronts: "socks,http,mixed".to_owned(),
            fronts_set: false,
            socks: 10808,
            http: 8080,
            mixed: 10809,
            socks_set: false,
            http_set: false,
            mixed_set: false,
            instance: None,
            all: false,
            vpn: false,
            vpn_proxy: false,
            vpn_engine: "native".to_owned(),
            vpn_engine_set: false,
            vpn_ipv6: false,
            vpn_mtu: 1500,
            vpn_name: String::new(),
            vpn_dns: "1.1.1.1".to_owned(),
            vpn_tuned: false,
            warp: false,
            warp_mode: "auto".to_owned(),
            warp_mode_set: false,
            warp_identity: String::new(),
            udp_via: String::new(),
            browser: false,
            debug: false,
            ping: false,
            loc_filter: String::new(),
            loc_country: String::new(),
            loc_city: String::new(),
            supervise_pid: None,
        }
    }
}

fn env_port(name: &str, strict: bool) -> Option<u16> {
    match std::env::var(name) {
        Err(std::env::VarError::NotPresent) => None,
        Err(error) if strict => die(&format!(
            "{name} is not readable as a port: {error}; nothing was started."
        )),
        Err(_) => None,
        Ok(value) => match value.parse::<u16>() {
            Ok(port) if port != 0 => Some(port),
            _ if strict => die(&format!(
                "{name} wants a port between 1 and 65535, got '{value}'; nothing was started."
            )),
            _ => None,
        },
    }
}

fn apply_env_port(name: &str, strict: bool, value: &mut u16, set: &mut bool) {
    if *set {
        return;
    }
    if let Some(port) = env_port(name, strict) {
        *value = port;
        *set = true;
    }
}

fn env_text(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

#[derive(Default)]
struct OperaCli {
    state: bool,
    no_session: bool,
    socks_mode: bool,
    bind_address: bool,
    verbosity: bool,
    server_selection: bool,
    fake_sni: bool,
    verify: bool,
    dns_allow: bool,
    dns_block: bool,
    split_include: bool,
    split_exclude: bool,
    proxy_user: bool,
    proxy_pass: bool,
    proxy: bool,
    api_password: bool,
    relay_password: bool,
}

#[derive(Default)]
struct OperaEnvSecrets {
    api_password: bool,
    relay_password: bool,
    proxy_pass: bool,
}

fn env_bool(name: &str) -> Option<bool> {
    let value = env_text(name)?;
    match value.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => die(&format!(
            "{name} wants 1/true/yes/on or 0/false/no/off, got '{value}'; nothing was started."
        )),
    }
}

fn env_digits_value(name: &str, hint: &str, minimum: u64, value: &str) -> String {
    match value.parse::<u64>() {
        Ok(number) if number >= minimum && number <= 4_294_967_295 => value.to_owned(),
        _ => die(&format!(
            "{name} wants {hint}, got '{value}'; nothing was started."
        )),
    }
}

fn env_number(slot: &mut String, name: &str, hint: &str, minimum: u64) {
    if slot.is_empty()
        && let Some(value) = env_text(name)
    {
        *slot = env_digits_value(name, hint, minimum, &value);
    }
}

fn env_string(slot: &mut String, name: &str) {
    if slot.is_empty()
        && let Some(value) = env_text(name)
    {
        *slot = value;
    }
}

#[allow(clippy::too_many_lines)]
fn apply_opera_env(options: &mut Options, explicit: &OperaCli) -> OperaEnvSecrets {
    let mut secrets = OperaEnvSecrets::default();
    if options.outbound != Some(Outbound::Opera) {
        if !options.opera.fetch_freeproxy_out.is_empty() {
            env_string(
                &mut options.opera.fetch_freeproxy_url,
                "OPERA_FETCH_FREEPROXY_URL",
            );
            env_number(
                &mut options.opera.timeout,
                "OPERA_TIMEOUT",
                "seconds, at least 1",
                1,
            );
        }
        return secrets;
    }
    let o = &mut options.opera;
    if !options.country_set
        && let Some(value) = env_text("OPERA_COUNTRY")
    {
        options.country = value;
        options.country_set = true;
    }
    if !explicit.state && !explicit.no_session {
        if let Some(value) = env_text("OPERA_STATE") {
            o.state = value;
        }
        if let Some(value) = env_bool("OPERA_NO_SESSION") {
            o.no_session = value;
        }
    }
    if !explicit.socks_mode
        && let Some(value) = env_text("OPERA_SOCKS_MODE")
    {
        if !matches!(value.as_str(), "both" | "socks" | "http") {
            die(&format!(
                "OPERA_SOCKS_MODE wants both, socks or http, got '{value}'; nothing was started."
            ));
        }
        o.socks_mode = value;
    }
    if !explicit.bind_address
        && let Some(value) = env_text("OPERA_BIND_ADDRESS")
    {
        o.bind_address = value;
    }
    if !explicit.verbosity
        && let Some(value) = env_text("OPERA_VERBOSITY")
    {
        o.verbosity = env_digits_value("OPERA_VERBOSITY", "a verbosity level", 0, &value);
    }
    if !explicit.server_selection
        && let Some(value) = env_text("OPERA_SERVER_SELECTION")
    {
        if !matches!(value.as_str(), "first" | "random" | "fastest") {
            die(&format!(
                "OPERA_SERVER_SELECTION wants first, random or fastest, got '{value}'; nothing was started."
            ));
        }
        o.server_selection = value;
    }
    let pairs = [
        ("OPERA_SNI_HOSTS", &mut o.sni_hosts),
        ("OPERA_RELAY", &mut o.relay),
        ("OPERA_API_PROXY", &mut o.api_proxy),
        ("OPERA_API_PROXY_FILE", &mut o.api_proxy_file),
        ("OPERA_API_PROXY_LIST_URL", &mut o.api_proxy_list_url),
        ("OPERA_PROXY_BLACKLIST", &mut o.proxy_blacklist),
        ("OPERA_PROXY_BYPASS", &mut o.proxy_bypass),
        ("OPERA_FAKE_SNI_HOST", &mut o.fake_sni_host),
        ("OPERA_FETCH_FREEPROXY_URL", &mut o.fetch_freeproxy_url),
        ("OPERA_API_CACHE", &mut o.api_cache),
        ("OPERA_BOOTSTRAP_DNS", &mut o.bootstrap_dns),
        ("OPERA_SERVER_SELECTION_DL_LIMIT", &mut o.dl_limit),
        ("OPERA_SERVER_SELECTION_TEST_URL", &mut o.test_url),
        (
            "OPERA_OVERRIDE_PROXY_ADDRESS",
            &mut o.override_proxy_address,
        ),
        ("OPERA_DP_EXPORT", &mut o.dp_export),
        ("OPERA_API_ADDRESS", &mut o.api_address),
        ("OPERA_API_CLIENT_TYPE", &mut o.api_client_type),
        ("OPERA_API_CLIENT_VERSION", &mut o.api_client_version),
        ("OPERA_API_LOGIN", &mut o.api_login),
        ("OPERA_API_USER_AGENT", &mut o.api_user_agent),
        ("OPERA_CAFILE", &mut o.cafile),
        ("OPERA_DNS_BLOCK_URLS", &mut o.dns_block_urls),
    ];
    for (name, slot) in pairs {
        env_string(slot, name);
    }
    env_number(
        &mut o.api_proxy_parallel,
        "OPERA_API_PROXY_PARALLEL",
        "a candidate count",
        1,
    );
    env_number(
        &mut o.discover_repeat,
        "OPERA_DISCOVER_REPEAT",
        "a pass count",
        1,
    );
    env_number(
        &mut o.server_selection_timeout,
        "OPERA_SERVER_SELECTION_TIMEOUT",
        "seconds, at least 1",
        1,
    );
    env_number(
        &mut o.init_retries,
        "OPERA_INIT_RETRIES",
        "a retry count",
        2,
    );
    env_number(
        &mut o.init_retry_interval,
        "OPERA_INIT_RETRY_INTERVAL",
        "seconds, at least 1",
        1,
    );
    env_number(&mut o.refresh, "OPERA_REFRESH", "refresh seconds", 1);
    env_number(
        &mut o.refresh_retry,
        "OPERA_REFRESH_RETRY",
        "a retry count",
        0,
    );
    env_number(&mut o.timeout, "OPERA_TIMEOUT", "seconds, at least 1", 1);
    env_number(
        &mut o.health_secs,
        "OPERA_HEALTH_SECS",
        "seconds, at least 1",
        1,
    );
    env_number(&mut o.max_cycles, "OPERA_MAX_CYCLES", "a cycle count", 0);
    env_number(&mut o.workers, "OPERA_WORKERS", "a worker count", 2);
    env_number(
        &mut o.probe_workers,
        "OPERA_PROBE_WORKERS",
        "a worker count",
        2,
    );
    env_number(
        &mut o.dns_block_refresh,
        "OPERA_DNS_BLOCK_REFRESH",
        "seconds, at least 1",
        1,
    );
    if !explicit.dns_allow {
        env_string(&mut o.dns_allow, "OPERA_DNS_ALLOW");
    }
    if !explicit.dns_block {
        env_string(&mut o.dns_block, "OPERA_DNS_BLOCK");
    }
    if !explicit.split_include {
        env_string(&mut o.split_include, "OPERA_SPLIT_APPS_INCLUDE");
    }
    if !explicit.split_exclude {
        env_string(&mut o.split_exclude, "OPERA_SPLIT_APPS_EXCLUDE");
    }
    if !explicit.proxy_user {
        env_string(&mut o.proxy_user, "OPERA_PROXY_USER");
    }
    if !explicit.proxy_pass
        && let Some(value) = env_text("OPERA_PROXY_PASS")
    {
        o.proxy_pass = value;
        secrets.proxy_pass = true;
    }
    if !explicit.api_password
        && let Some(value) = env_text("OPERA_API_PASSWORD")
    {
        o.api_password = value;
        secrets.api_password = true;
    }
    if !explicit.relay_password
        && let Some(value) = env_text("OPERA_RELAY_PASSWORD")
    {
        o.relay_password = value;
        secrets.relay_password = true;
    }
    if !explicit.proxy && o.proxy.is_empty() && options.upstream.is_empty() {
        env_string(&mut o.proxy, "OPERA_PROXY");
    }
    let env_flag = |name: &str| env_bool(name) == Some(true);
    o.upstream_tunnel |= env_flag("OPERA_UPSTREAM_TUNNEL");
    o.no_sni |= env_flag("OPERA_NO_SNI");
    o.no_feed |= env_flag("OPERA_NO_FEED");
    o.no_relay |= env_flag("OPERA_NO_RELAY");
    o.dns_direct |= env_flag("OPERA_DNS_DIRECT");
    o.bypass_ir |= env_flag("OPERA_BYPASS_IR");
    if !explicit.fake_sni
        && let Some(value) = env_bool("OPERA_FAKE_SNI")
    {
        o.fake_sni = value;
    }
    if !explicit.verify
        && let Some(value) = env_bool("OPERA_NO_VERIFY")
    {
        o.verify = !value;
    }
    if !options.upstream.is_empty() && options.opera.proxy.is_empty() {
        options.opera.proxy = options.upstream.clone();
    } else if !options.opera.proxy.is_empty() && options.upstream.is_empty() {
        options.upstream = options.opera.proxy.clone();
    }
    secrets
}

fn apply_env_ports(options: &mut Options) {
    if options.action == Action::Tun {
        return;
    }
    let strict = matches!(
        options.action,
        Action::Up | Action::Serve | Action::Supervise
    );
    apply_env_port(
        "FOXY_SOCKS_PORT",
        strict,
        &mut options.socks,
        &mut options.socks_set,
    );
    apply_env_port(
        "FOXY_HTTP_PORT",
        strict,
        &mut options.http,
        &mut options.http_set,
    );
    apply_env_port(
        "FOXY_MIXED_PORT",
        strict,
        &mut options.mixed,
        &mut options.mixed_set,
    );
}

pub fn die(message: &str) -> ! {
    eprintln!("ferrox-cli: {message}");
    exit(1)
}

fn value_after(args: &[String], index: usize) -> Option<&str> {
    args.get(index + 1)
        .filter(|value| !(value.starts_with("--") || matches!(value.as_str(), "-h" | "-V" | "-?")))
        .map(String::as_str)
}

fn is_command_word(value: &str) -> bool {
    matches!(
        value,
        "up" | "serve"
            | "down"
            | "status"
            | "ports"
            | "exit"
            | "tun"
            | "login"
            | "logout"
            | "locations"
            | "location"
            | "version"
            | "__supervise"
    )
}

fn need<'a>(args: &'a [String], index: usize, flag: &str, hint: &str) -> &'a str {
    value_after(args, index)
        .unwrap_or_else(|| die(&format!("--{flag} wants {hint}; nothing was started.")))
}

/// A file-backed secret is at most 64 KiB, may be `-` for standard input, and
/// loses only a trailing newline so an editor- or `echo`-written file works.
fn read_secret(flag: &str, path: &str) -> String {
    fn open_secret(path: &str) -> std::io::Result<std::fs::File> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            // A final-component symlink (secret-manager layout) resolves once here, then the target itself is opened without following: the no-follow posture against a swapped-in link at open time is kept, the layout is not refused.
            let canonical = std::fs::canonicalize(path)?;
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(canonical)
        }
        #[cfg(not(unix))]
        {
            std::fs::File::open(path)
        }
    }
    let file: Box<dyn Read> = if path == "-" {
        Box::new(std::io::stdin())
    } else {
        match open_secret(path) {
            Ok(file) => Box::new(file),
            Err(error) => die(&format!(
                "--{flag} could not read {path}: {error}; nothing was started."
            )),
        }
    };
    let mut text = String::new();
    let mut limited = file.take(65_537);
    if let Err(error) = limited.read_to_string(&mut text) {
        die(&format!(
            "--{flag} could not read {path}: {error}; nothing was started."
        ));
    }
    if text.len() > 65_536 {
        die(&format!(
            "--{flag} wants at most 64 KiB; nothing was started."
        ));
    }
    text.trim_end_matches(['\r', '\n']).to_owned()
}

/// A secret is named once, either inline or in a file; naming it twice is refused.
/// A link/uuid secret loses surrounding whitespace and a BOM (an editor-written file must still parse); empty after trimming refuses.
fn trimmed_link_secret(flag: &str, value: &str) -> String {
    let trimmed = value
        .trim_matches(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n' | '\u{feff}'))
        .to_owned();
    if trimmed.is_empty() {
        die(&format!(
            "--{flag} is empty after trimming; nothing was started."
        ));
    }
    trimmed
}

fn secret_value(flag: &str, from_argv: bool, file: Option<String>) -> Option<String> {
    match file {
        Some(path) => {
            if from_argv {
                die(&format!(
                    "--{flag} and --{flag}-file both name the secret; pick one; nothing was started."
                ));
            }
            Some(read_secret(&format!("{flag}-file"), &path))
        }
        None => None,
    }
}

fn digits(args: &[String], index: usize, flag: &str, hint: &str, minimum: u64) -> String {
    let value = need(args, index, flag, hint);
    match value.parse::<u64>() {
        Ok(number) if number >= minimum && number <= 4_294_967_295 => value.to_owned(),
        _ => die(&format!(
            "--{flag} wants {hint}, got '{value}'; nothing was started."
        )),
    }
}

fn port(flag: &str, value: &str) -> u16 {
    match value.parse::<u16>() {
        Ok(port) if port != 0 => port,
        Ok(_) => die(&format!(
            "--{flag} wants a port between 1 and 65535, got '{value}'; nothing was started."
        )),
        Err(_) => die(&format!(
            "--{flag} wants a port number between 1 and 65535, got '{value}'; nothing was started."
        )),
    }
}

/// The engine names the app understands, with the reference's aliases folded onto
/// the four stacks it serves.
fn vpn_engine(flag: &str, value: &str) -> String {
    match value {
        "native" | "hev" | "tun2socks" | "loopback" => "native",
        "userspace" | "smoltcp" | "gvisor" => "userspace",
        "system" => "system",
        "hybrid" | "mixed" => "hybrid",
        _ => die(&format!(
            "--{flag} wants native, userspace, system or hybrid (aliases: hev, tun2socks, smoltcp, gvisor, mixed), got '{value}'; nothing was started."
        )),
    }
    .to_owned()
}

fn vpn_mtu(value: &str) -> u16 {
    match value.parse::<u16>() {
        Ok(mtu) if (576..=9000).contains(&mtu) => mtu,
        _ => die(&format!(
            "--vpn-mtu wants an MTU between 576 and 9000, got '{value}'; nothing was started."
        )),
    }
}

fn vpn_name(value: &str) -> String {
    if value.is_empty()
        || value.len() > 32
        || !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        die(&format!(
            "--vpn-name wants 1-32 letters, digits, - _ or ., got '{value}'; nothing was started."
        ));
    }
    value.to_owned()
}

fn vpn_dns(value: &str) -> String {
    if value == "none" {
        return value.to_owned();
    }
    if value.parse::<std::net::IpAddr>().is_err() {
        die(&format!(
            "--vpn-dns wants an address or 'none', got '{value}'; nothing was started."
        ));
    }
    value.to_owned()
}

/// The WARP carrier modes the app serves, with the aliases its own reader accepts.
fn warp_mode(value: &str) -> String {
    match value {
        "auto" => "auto",
        "wireguard" | "wg" => "wireguard",
        "masque" => "masque",
        "gool" | "wg-over-masque" => "gool",
        "gool-classic" | "wiw" | "warp-in-warp" => "gool-classic",
        "mim" | "masque-in-masque" => "mim",
        _ => die(&format!(
            "--warp-mode wants auto, wireguard, masque, gool (wg-over-masque), gool-classic (warp-in-warp) or mim (masque-in-masque), got '{value}'; nothing was started."
        )),
    }
    .to_owned()
}

fn udp_via(value: &str) -> String {
    match value {
        "foxy" | "warp" | "direct" | "block" => value,
        "psiphon" | "psiphon-cdn" => value,
        _ => die(&format!(
            "--udp-via wants foxy, warp, psiphon, psiphon-cdn, direct or block, got '{value}'; nothing was started."
        )),
    }
    .to_owned()
}

fn command(options: &mut Options, action: Action, seen: &mut bool) {
    if *seen {
        die("only one command may be given; nothing was started.");
    }
    *seen = true;
    options.action = action;
}

pub fn parse() -> Options {
    parse_from(std::env::args_os().skip(1))
}

pub(crate) fn parse_from(args_os: impl Iterator<Item = std::ffi::OsString>) -> Options {
    let args: Vec<String> = match args_os
        .map(|arg| arg.into_string().ok())
        .collect::<Option<Vec<_>>>()
    {
        Some(args) => args,
        None => die("arguments must be valid UTF-8; nothing was started."),
    };
    let mut options = Options::default();
    let mut command_seen = false;
    let mut index = 0;
    let mut vless_arg = false;
    let mut uuid_arg = false;
    let mut password_arg = false;
    let mut psiphon_pass_arg = false;
    let mut vless_file: Option<String> = None;
    let mut uuid_file: Option<String> = None;
    let mut password_file: Option<String> = None;
    let mut psiphon_pass_file: Option<String> = None;
    let mut api_password_arg = false;
    let mut relay_password_arg = false;
    let mut proxy_pass_arg = false;
    let mut api_password_file: Option<String> = None;
    let mut relay_password_file: Option<String> = None;
    let mut proxy_pass_file: Option<String> = None;
    let mut opera_cli = OperaCli::default();
    let mut opera_flags: Vec<&'static str> = Vec::new();
    while index < args.len() {
        let arg = args[index].as_str();
        match arg {
            "up" => {
                command(&mut options, Action::Up, &mut command_seen);
                index += 1;
            }
            "serve" => {
                command(&mut options, Action::Serve, &mut command_seen);
                index += 1;
            }
            "down" => {
                command(&mut options, Action::Down, &mut command_seen);
                index += 1;
            }
            "status" => {
                command(&mut options, Action::Status, &mut command_seen);
                index += 1;
            }
            "ports" => {
                command(&mut options, Action::Ports, &mut command_seen);
                index += 1;
            }
            "exit" => {
                command(&mut options, Action::Exit, &mut command_seen);
                index += 1;
            }
            "tun" => {
                command(&mut options, Action::Tun, &mut command_seen);
                index += 1;
            }
            "login" => {
                command(&mut options, Action::Login, &mut command_seen);
                index += 1;
            }
            "logout" => {
                command(&mut options, Action::Logout, &mut command_seen);
                index += 1;
            }
            "locations" => {
                command(&mut options, Action::Locations, &mut command_seen);
                index += 1;
                if index < args.len() && args[index] == "--ping" {
                    options.ping = true;
                    index += 1;
                }
                if index < args.len() && !args[index].starts_with('-') {
                    options.loc_filter = args[index].clone();
                    index += 1;
                }
            }
            "location" => {
                command(&mut options, Action::Location, &mut command_seen);
                index += 1;
                if index < args.len() && !args[index].starts_with('-') {
                    options.loc_country = args[index].clone();
                    index += 1;
                }
                if index < args.len() && !args[index].starts_with('-') {
                    options.loc_city = args[index].clone();
                    index += 1;
                }
            }
            "version" => {
                command(&mut options, Action::Version, &mut command_seen);
                index += 1;
            }
            "__supervise" => {
                command(&mut options, Action::Supervise, &mut command_seen);
                index += 1;
                if index < args.len() {
                    options.supervise_pid = args[index].parse().ok();
                    index += 1;
                }
            }
            "--foxy" => {
                options.outbound = Some(Outbound::Foxy);
                index += 1;
            }
            "--veepn" => {
                options.outbound = Some(Outbound::Veepn);
                index += 1;
            }
            "--opera" => {
                options.outbound = Some(Outbound::Opera);
                index += 1;
            }
            "--state" => {
                opera_cli.state = true;
                opera_flags.push("--state");
                options.opera.state =
                    need(&args, index, "state", "a session state path").to_owned();
                index += 2;
            }
            "--no-session" => {
                opera_cli.no_session = true;
                opera_flags.push("--no-session");
                options.opera.no_session = true;
                index += 1;
            }
            "--upstream-tunnel" => {
                opera_flags.push("--upstream-tunnel");
                options.opera.upstream_tunnel = true;
                index += 1;
            }
            "--no-sni" => {
                opera_flags.push("--no-sni");
                options.opera.no_sni = true;
                index += 1;
            }
            "--sni-hosts" => {
                opera_flags.push("--sni-hosts");
                options.opera.sni_hosts =
                    need(&args, index, "sni-hosts", "comma-separated fake SNI hosts").to_owned();
                index += 2;
            }
            "--no-feed" => {
                opera_flags.push("--no-feed");
                options.opera.no_feed = true;
                index += 1;
            }
            "--no-relay" => {
                opera_flags.push("--no-relay");
                options.opera.no_relay = true;
                index += 1;
            }
            "--relay" => {
                opera_flags.push("--relay");
                options.opera.relay =
                    need(&args, index, "relay", "an http:// or socks5:// relay URL").to_owned();
                index += 2;
            }
            "--relay-password" => {
                relay_password_arg = true;
                opera_cli.relay_password = true;
                opera_flags.push("--relay-password");
                options.opera.relay_password =
                    need(&args, index, "relay-password", "a relay password").to_owned();
                index += 2;
            }
            "--relay-password-file" => {
                opera_cli.relay_password = true;
                opera_flags.push("--relay-password-file");
                relay_password_file = Some(
                    need(
                        &args,
                        index,
                        "relay-password-file",
                        "a relay password file, or -",
                    )
                    .to_owned(),
                );
                index += 2;
            }
            "--api-proxy" => {
                opera_flags.push("--api-proxy");
                options.opera.api_proxy =
                    need(&args, index, "api-proxy", "an http:// or socks5:// URL").to_owned();
                index += 2;
            }
            "--api-proxy-file" => {
                opera_flags.push("--api-proxy-file");
                options.opera.api_proxy_file = need(
                    &args,
                    index,
                    "api-proxy-file",
                    "a path to an API proxy list",
                )
                .to_owned();
                index += 2;
            }
            "--api-proxy-list-url" => {
                opera_flags.push("--api-proxy-list-url");
                options.opera.api_proxy_list_url = need(
                    &args,
                    index,
                    "api-proxy-list-url",
                    "an http:// or https:// URL",
                )
                .to_owned();
                index += 2;
            }
            "--api-proxy-parallel" => {
                opera_flags.push("--api-proxy-parallel");
                options.opera.api_proxy_parallel =
                    digits(&args, index, "api-proxy-parallel", "a candidate count", 1);
                index += 2;
            }
            "--discover-repeat" => {
                opera_flags.push("--discover-repeat");
                options.opera.discover_repeat =
                    digits(&args, index, "discover-repeat", "a pass count", 1);
                index += 2;
            }
            "--proxy-blacklist" => {
                opera_flags.push("--proxy-blacklist");
                options.opera.proxy_blacklist =
                    need(&args, index, "proxy-blacklist", "a blacklist file path").to_owned();
                index += 2;
            }
            "--proxy-bypass" => {
                opera_flags.push("--proxy-bypass");
                options.opera.proxy_bypass = need(
                    &args,
                    index,
                    "proxy-bypass",
                    "comma-separated host patterns",
                )
                .to_owned();
                index += 2;
            }
            "--server-selection-timeout" => {
                opera_flags.push("--server-selection-timeout");
                options.opera.server_selection_timeout = digits(
                    &args,
                    index,
                    "server-selection-timeout",
                    "seconds, at least 1",
                    1,
                );
                index += 2;
            }
            "--fetch-freeproxy-out" => {
                opera_flags.push("--fetch-freeproxy-out");
                options.opera.fetch_freeproxy_out =
                    need(&args, index, "fetch-freeproxy-out", "an output file path").to_owned();
                index += 2;
            }
            "--fetch-freeproxy-url" => {
                opera_flags.push("--fetch-freeproxy-url");
                options.opera.fetch_freeproxy_url = need(
                    &args,
                    index,
                    "fetch-freeproxy-url",
                    "an http:// or https:// URL",
                )
                .to_owned();
                index += 2;
            }
            "--api-cache" => {
                opera_flags.push("--api-cache");
                options.opera.api_cache =
                    need(&args, index, "api-cache", "an API address cache path").to_owned();
                index += 2;
            }
            "--bootstrap-dns" => {
                opera_flags.push("--bootstrap-dns");
                options.opera.bootstrap_dns = need(
                    &args,
                    index,
                    "bootstrap-dns",
                    "comma-separated DoH/DoT resolvers",
                )
                .to_owned();
                index += 2;
            }
            "--server-selection" => {
                opera_cli.server_selection = true;
                opera_flags.push("--server-selection");
                let value = need(&args, index, "server-selection", "first, random or fastest");
                if !matches!(value, "first" | "random" | "fastest") {
                    die(&format!(
                        "--server-selection wants first, random or fastest, got '{value}'; nothing was started."
                    ));
                }
                options.opera.server_selection = value.to_owned();
                index += 2;
            }
            "--server-selection-dl-limit" => {
                opera_flags.push("--server-selection-dl-limit");
                options.opera.dl_limit = need(
                    &args,
                    index,
                    "server-selection-dl-limit",
                    "a download limit in KiB/s",
                )
                .to_owned();
                index += 2;
            }
            "--server-selection-test-url" => {
                opera_flags.push("--server-selection-test-url");
                options.opera.test_url = need(
                    &args,
                    index,
                    "server-selection-test-url",
                    "an http:// test URL",
                )
                .to_owned();
                index += 2;
            }
            "--bind-address" => {
                opera_cli.bind_address = true;
                opera_flags.push("--bind-address");
                options.opera.bind_address =
                    need(&args, index, "bind-address", "ADDR[:PORT] or localhost").to_owned();
                index += 2;
            }
            "--socks-mode" => {
                opera_cli.socks_mode = true;
                opera_flags.push("--socks-mode");
                if let Some(value) = value_after(&args, index)
                    && !is_command_word(value)
                {
                    if !matches!(value, "both" | "socks" | "http") {
                        die(&format!(
                            "--socks-mode wants both, socks or http, got '{value}'; nothing was started."
                        ));
                    }
                    options.opera.socks_mode = value.to_owned();
                    index += 2;
                } else {
                    options.opera.socks_mode = "socks".to_owned();
                    index += 1;
                }
            }
            "--fake-SNI" => {
                opera_cli.fake_sni = true;
                opera_flags.push("--fake-SNI");
                options.opera.fake_sni = true;
                if let Some(value) = value_after(&args, index)
                    && !is_command_word(value)
                    && !value.starts_with('-')
                    && !value.contains(['/', ' '])
                {
                    options.opera.fake_sni_host = value.to_owned();
                    index += 2;
                } else {
                    index += 1;
                }
            }
            "--no-fake-SNI" => {
                opera_cli.fake_sni = true;
                opera_flags.push("--no-fake-SNI");
                options.opera.fake_sni = false;
                index += 1;
            }
            "--init-retries" => {
                opera_flags.push("--init-retries");
                options.opera.init_retries =
                    digits(&args, index, "init-retries", "a retry count", 2);
                index += 2;
            }
            "--init-retry-interval" => {
                opera_flags.push("--init-retry-interval");
                options.opera.init_retry_interval = digits(
                    &args,
                    index,
                    "init-retry-interval",
                    "seconds, at least 1",
                    1,
                );
                index += 2;
            }
            "--list-countries" => {
                opera_flags.push("--list-countries");
                options.opera.list_countries = true;
                index += 1;
            }
            "--list-proxies" => {
                opera_flags.push("--list-proxies");
                options.opera.list_proxies = true;
                index += 1;
            }
            "--override-proxy-address" => {
                opera_flags.push("--override-proxy-address");
                options.opera.override_proxy_address = need(
                    &args,
                    index,
                    "override-proxy-address",
                    "a host or host:port",
                )
                .to_owned();
                index += 2;
            }
            "--proxy" => {
                opera_cli.proxy = true;
                opera_flags.push("--proxy");
                options.opera.proxy =
                    need(&args, index, "proxy", "an http:// or socks5:// URL").to_owned();
                index += 2;
            }
            "--refresh" => {
                opera_flags.push("--refresh");
                options.opera.refresh = digits(&args, index, "refresh", "refresh seconds", 1);
                index += 2;
            }
            "--refresh-retry" => {
                opera_flags.push("--refresh-retry");
                options.opera.refresh_retry =
                    digits(&args, index, "refresh-retry", "a retry count", 0);
                index += 2;
            }
            "--timeout" => {
                opera_flags.push("--timeout");
                options.opera.timeout = digits(&args, index, "timeout", "seconds, at least 1", 1);
                index += 2;
            }
            "--verbosity" => {
                opera_cli.verbosity = true;
                opera_flags.push("--verbosity");
                options.opera.verbosity = digits(&args, index, "verbosity", "a verbosity level", 0);
                index += 2;
            }
            "--dp-export" => {
                opera_flags.push("--dp-export");
                options.opera.dp_export =
                    need(&args, index, "dp-export", "a path for exported diagnostics").to_owned();
                index += 2;
            }
            "--api-address" => {
                opera_flags.push("--api-address");
                options.opera.api_address =
                    need(&args, index, "api-address", "an API IP or host").to_owned();
                index += 2;
            }
            "--api-client-type" => {
                opera_flags.push("--api-client-type");
                options.opera.api_client_type =
                    need(&args, index, "api-client-type", "a client type").to_owned();
                index += 2;
            }
            "--api-client-version" => {
                opera_flags.push("--api-client-version");
                options.opera.api_client_version =
                    need(&args, index, "api-client-version", "a client version").to_owned();
                index += 2;
            }
            "--api-login" => {
                opera_flags.push("--api-login");
                options.opera.api_login =
                    need(&args, index, "api-login", "an API login").to_owned();
                index += 2;
            }
            "--api-password" => {
                api_password_arg = true;
                opera_cli.api_password = true;
                opera_flags.push("--api-password");
                options.opera.api_password =
                    need(&args, index, "api-password", "an API password").to_owned();
                index += 2;
            }
            "--api-password-file" => {
                opera_cli.api_password = true;
                opera_flags.push("--api-password-file");
                api_password_file = Some(
                    need(
                        &args,
                        index,
                        "api-password-file",
                        "an API password file, or -",
                    )
                    .to_owned(),
                );
                index += 2;
            }
            "--api-user-agent" => {
                opera_flags.push("--api-user-agent");
                options.opera.api_user_agent =
                    need(&args, index, "api-user-agent", "a User-Agent").to_owned();
                index += 2;
            }
            "--cafile" => {
                opera_flags.push("--cafile");
                options.opera.cafile =
                    need(&args, index, "cafile", "a PEM CA bundle path").to_owned();
                index += 2;
            }
            "--health-secs" => {
                opera_flags.push("--health-secs");
                options.opera.health_secs =
                    digits(&args, index, "health-secs", "seconds, at least 1", 1);
                index += 2;
            }
            "--max-cycles" => {
                opera_flags.push("--max-cycles");
                options.opera.max_cycles = digits(&args, index, "max-cycles", "a cycle count", 0);
                index += 2;
            }
            "--workers" => {
                opera_flags.push("--workers");
                options.opera.workers = digits(&args, index, "workers", "a worker count", 2);
                index += 2;
            }
            "--probe-workers" => {
                opera_flags.push("--probe-workers");
                options.opera.probe_workers =
                    digits(&args, index, "probe-workers", "a worker count", 2);
                index += 2;
            }
            "--no-verify" => {
                opera_cli.verify = true;
                opera_flags.push("--no-verify");
                options.opera.verify = false;
                index += 1;
            }
            "--verify" => {
                opera_cli.verify = true;
                opera_flags.push("--verify");
                options.opera.verify = true;
                index += 1;
            }
            "--dns-allow" => {
                opera_cli.dns_allow = true;
                opera_flags.push("--dns-allow");
                options.opera.dns_allow =
                    need(&args, index, "dns-allow", "comma-separated allow domains").to_owned();
                index += 2;
            }
            "--dns-block" => {
                opera_cli.dns_block = true;
                opera_flags.push("--dns-block");
                options.opera.dns_block =
                    need(&args, index, "dns-block", "comma-separated block domains").to_owned();
                index += 2;
            }
            "--dns-block-url" | "--dns-block-urls" => {
                opera_flags.push("--dns-block-url");
                options.opera.dns_block_urls = need(
                    &args,
                    index,
                    "dns-block-url",
                    "comma-separated http:// or https:// block-list URLs",
                )
                .to_owned();
                index += 2;
            }
            "--dns-block-refresh" => {
                opera_flags.push("--dns-block-refresh");
                options.opera.dns_block_refresh =
                    digits(&args, index, "dns-block-refresh", "seconds, at least 1", 1);
                index += 2;
            }
            "--dns-direct" => {
                opera_flags.push("--dns-direct");
                options.opera.dns_direct = true;
                index += 1;
            }
            "--bypass-ir" => {
                opera_flags.push("--bypass-ir");
                options.opera.bypass_ir = true;
                index += 1;
            }
            "--split-apps-include" => {
                opera_cli.split_include = true;
                opera_flags.push("--split-apps-include");
                options.opera.split_include = need(
                    &args,
                    index,
                    "split-apps-include",
                    "comma-separated packages",
                )
                .to_owned();
                index += 2;
            }
            "--split-apps-exclude" => {
                opera_cli.split_exclude = true;
                opera_flags.push("--split-apps-exclude");
                options.opera.split_exclude = need(
                    &args,
                    index,
                    "split-apps-exclude",
                    "comma-separated packages",
                )
                .to_owned();
                index += 2;
            }
            "--proxy-user" => {
                opera_cli.proxy_user = true;
                opera_flags.push("--proxy-user");
                options.opera.proxy_user =
                    need(&args, index, "proxy-user", "a local proxy username").to_owned();
                index += 2;
            }
            "--proxy-pass" => {
                proxy_pass_arg = true;
                opera_cli.proxy_pass = true;
                opera_flags.push("--proxy-pass");
                options.opera.proxy_pass =
                    need(&args, index, "proxy-pass", "a local proxy password").to_owned();
                index += 2;
            }
            "--proxy-pass-file" => {
                opera_cli.proxy_pass = true;
                opera_flags.push("--proxy-pass-file");
                proxy_pass_file = Some(
                    need(
                        &args,
                        index,
                        "proxy-pass-file",
                        "a local proxy password file, or -",
                    )
                    .to_owned(),
                );
                index += 2;
            }
            "--psiphon" => {
                options.outbound = Some(Outbound::Psiphon);
                index += 1;
            }
            "--psiphon-cdn" | "--psiphon-fronted" => {
                options.outbound = Some(Outbound::Psiphon);
                options.psiphon.cdn_profile = "fronted".to_owned();
                options.psiphon.aggressive = Some(true);
                options.psiphon.shape = "cdn".to_owned();
                index += 1;
            }
            "--psiphon-bin" => {
                options.psiphon.bin =
                    need(&args, index, "psiphon-bin", "the psiphon-tunnel-core path").to_owned();
                index += 2;
            }
            "--psiphon-region" => {
                options.psiphon.region =
                    need(&args, index, "psiphon-region", "a two-letter region").to_owned();
                index += 2;
            }
            "--psiphon-mode" => {
                let value = need(&args, index, "psiphon-mode", "auto, cdn, conduit or direct");
                if !matches!(value, "auto" | "cdn" | "conduit" | "direct") {
                    die(&format!(
                        "--psiphon-mode wants auto, cdn, conduit or direct, got '{value}'; nothing was started."
                    ));
                }
                options.psiphon.shape = value.to_owned();
                index += 2;
            }
            "--psiphon-listen" => {
                options.psiphon.listen =
                    need(&args, index, "psiphon-listen", "an address and port").to_owned();
                index += 2;
            }
            "--psiphon-http" => {
                options.psiphon.http =
                    need(&args, index, "psiphon-http", "an address and port, or off").to_owned();
                index += 2;
            }
            "--psiphon-dir" => {
                options.psiphon.dir =
                    need(&args, index, "psiphon-dir", "a data directory").to_owned();
                index += 2;
            }
            "--psiphon-ready" => {
                options.psiphon.ready =
                    digits(&args, index, "psiphon-ready", "a number of seconds", 0);
                index += 2;
            }
            "--psiphon-base" => {
                options.psiphon.base =
                    need(&args, index, "psiphon-base", "a JSON config path").to_owned();
                index += 2;
            }
            "--psiphon-entries" => {
                options.psiphon.entries =
                    need(&args, index, "psiphon-entries", "a server-entry file").to_owned();
                index += 2;
            }
            "--psiphon-split" => {
                options.psiphon.split = true;
                index += 1;
            }
            "--psiphon-split-region" => {
                options.psiphon.split_regions =
                    need(&args, index, "psiphon-split-region", "country codes").to_owned();
                index += 2;
            }
            "--psiphon-user" => {
                options.psiphon.user = need(&args, index, "psiphon-user", "a username").to_owned();
                index += 2;
            }
            "--psiphon-pass" => {
                options.psiphon.pass = need(&args, index, "psiphon-pass", "a password").to_owned();
                psiphon_pass_arg = true;
                index += 2;
            }
            "--psiphon-pass-file" => {
                psiphon_pass_file = Some(
                    need(&args, index, "psiphon-pass-file", "a password file, or -").to_owned(),
                );
                index += 2;
            }
            "--psiphon-pool" => {
                options.psiphon.pool = digits(&args, index, "psiphon-pool", "a tunnel count", 0);
                index += 2;
            }
            "--psiphon-workers" => {
                options.psiphon.workers =
                    digits(&args, index, "psiphon-workers", "a worker count", 0);
                index += 2;
            }
            "--psiphon-aggressive" => {
                options.psiphon.aggressive = Some(true);
                index += 1;
            }
            "--psiphon-no-aggressive" => {
                options.psiphon.aggressive = Some(false);
                index += 1;
            }
            "--psiphon-conduit-mode" => {
                let value = need(
                    &args,
                    index,
                    "psiphon-conduit-mode",
                    "auto, private or public",
                );
                if !matches!(value, "auto" | "public" | "private") {
                    die(&format!(
                        "--psiphon-conduit-mode wants auto, private or public, got '{value}'; nothing was started."
                    ));
                }
                options.psiphon.conduit_mode = value.to_owned();
                index += 2;
            }
            "--psiphon-conduit-timeout" => {
                options.psiphon.conduit_timeout = digits(
                    &args,
                    index,
                    "psiphon-conduit-timeout",
                    "seconds, at least 1",
                    1,
                );
                index += 2;
            }
            "--psiphon-share" => {
                options.psiphon.share = true;
                index += 1;
            }
            "--psiphon-server-list" => {
                options.psiphon.server_lists =
                    need(&args, index, "psiphon-server-list", "server-list URLs").to_owned();
                index += 2;
            }
            "--psiphon-osl" => {
                options.psiphon.osl = need(
                    &args,
                    index,
                    "psiphon-osl",
                    "obfuscated server-list root URLs",
                )
                .to_owned();
                index += 2;
            }
            "--psiphon-entry-key" => {
                options.psiphon.entry_key = need(
                    &args,
                    index,
                    "psiphon-entry-key",
                    "a server-entry public key",
                )
                .to_owned();
                index += 2;
            }
            "--psiphon-list-key" => {
                options.psiphon.list_key =
                    need(&args, index, "psiphon-list-key", "a list publisher key").to_owned();
                index += 2;
            }
            "--psiphon-exchange-key" => {
                options.psiphon.exchange_key = need(
                    &args,
                    index,
                    "psiphon-exchange-key",
                    "an exchange obfuscation key",
                )
                .to_owned();
                index += 2;
            }
            "--psiphon-feature" => {
                options.psiphon.features =
                    need(&args, index, "psiphon-feature", "client features").to_owned();
                index += 2;
            }
            "--psiphon-latency" => {
                options.psiphon.latency = need(
                    &args,
                    index,
                    "psiphon-latency",
                    "a multiplier of at least 1",
                )
                .to_owned();
                index += 2;
            }
            "--psiphon-disable-timeouts" => {
                options.psiphon.disable_timeouts = true;
                index += 1;
            }
            "--psiphon-cdn-profile" => {
                let value = need(
                    &args,
                    index,
                    "psiphon-cdn-profile",
                    "fronted, legacy, android or off",
                );
                if !matches!(value, "fronted" | "legacy" | "android" | "off") {
                    die(&format!(
                        "--psiphon-cdn-profile wants fronted, legacy, android or off, got '{value}'; nothing was started."
                    ));
                }
                options.psiphon.cdn_profile = value.to_owned();
                index += 2;
            }
            "--psiphon-cdn-ip" => {
                options.psiphon.cdn_ips =
                    need(&args, index, "psiphon-cdn-ip", "CDN edge addresses").to_owned();
                index += 2;
            }
            "--psiphon-cdn-sni" => {
                options.psiphon.cdn_sni =
                    need(&args, index, "psiphon-cdn-sni", "CDN edge names").to_owned();
                index += 2;
            }
            "--psiphon-cdn-set" => {
                options.psiphon.cdn_sets =
                    need(&args, index, "psiphon-cdn-set", "built-in CDN set names").to_owned();
                index += 2;
            }
            "--psiphon-unsafe-alerts" => {
                options.psiphon.unsafe_alerts = true;
                index += 1;
            }
            "--psiphon-location-precision" => {
                options.psiphon.location_precision = digits(
                    &args,
                    index,
                    "psiphon-location-precision",
                    "a precision above zero",
                    1,
                );
                index += 2;
            }
            "--psiphon-share-port" => {
                options.psiphon.share_port = port(
                    "psiphon-share-port",
                    need(&args, index, "psiphon-share-port", "a port"),
                )
                .to_string();
                options.psiphon.share = true;
                index += 2;
            }
            "--psiphon-share-http" => {
                options.psiphon.share_http = port(
                    "psiphon-share-http",
                    need(&args, index, "psiphon-share-http", "a port"),
                )
                .to_string();
                options.psiphon.share = true;
                index += 2;
            }
            "--psiphon-geoip" => {
                options.psiphon.geoip =
                    need(&args, index, "psiphon-geoip", "a MaxMind database").to_owned();
                index += 2;
            }
            "--psiphon-reject-censored" => {
                options.psiphon.reject_censored = true;
                index += 1;
            }
            "--psiphon-reject-country" => {
                options.psiphon.reject_countries =
                    need(&args, index, "psiphon-reject-country", "country codes").to_owned();
                index += 2;
            }
            "--psiphon-compartment" => {
                options.psiphon.compartment =
                    need(&args, index, "psiphon-compartment", "a compartment id").to_owned();
                index += 2;
            }
            "--psiphon-dns" => {
                options.psiphon.dns_alternate =
                    need(&args, index, "psiphon-dns", "resolver addresses").to_owned();
                index += 2;
            }
            "--psiphon-device-location" => {
                options.psiphon.device_location =
                    need(&args, index, "psiphon-device-location", "a geohash").to_owned();
                index += 2;
            }
            "--psiphon-device-region" => {
                options.psiphon.device_region =
                    need(&args, index, "psiphon-device-region", "a two-letter region").to_owned();
                index += 2;
            }
            "--psiphon-network-id" => {
                options.psiphon.network_id =
                    need(&args, index, "psiphon-network-id", "a network id").to_owned();
                index += 2;
            }
            "--psiphon-additional-params" => {
                options.psiphon.additional_params = need(
                    &args,
                    index,
                    "psiphon-additional-params",
                    "base64 parameters",
                )
                .to_owned();
                index += 2;
            }
            "--psiphon-establish-timeout" => {
                options.psiphon.establish_timeout = digits(
                    &args,
                    index,
                    "psiphon-establish-timeout",
                    "seconds, at least 1",
                    1,
                );
                index += 2;
            }
            "--psiphon-emit-bytes" => {
                options.psiphon.emit_bytes = true;
                index += 1;
            }
            "--ikev2" => {
                options.outbound = Some(Outbound::Ikev2);
                options.ikev2 = need(&args, index, "ikev2", "HOST[:PORT]").to_owned();
                index += 2;
            }
            "--ikev2-psk" | "--psk" => {
                options.ikev2_psk = need(&args, index, "ikev2-psk", "a pre-shared key").to_owned();
                index += 2;
            }
            "--ikev2-transport" | "--transport" => {
                let value = need(
                    &args,
                    index,
                    "ikev2-transport",
                    "udp, udp_encapsulation or tcp",
                )
                .to_owned();
                match value.to_ascii_lowercase().as_str() {
                    "udp" | "udp_encapsulation" | "udp-encapsulation" | "tcp" => {
                        options.ikev2_transport = value.to_ascii_lowercase();
                    }
                    _ => die(&format!(
                        "--ikev2-transport wants udp, udp_encapsulation or tcp, got '{value}'; nothing was started."
                    )),
                }
                index += 2;
            }
            "--ikev2-local-id" | "--local-id" => {
                options.ikev2_local_id =
                    need(&args, index, "ikev2-local-id", "a local identity").to_owned();
                index += 2;
            }
            "--ikev2-remote-id" | "--remote-id" => {
                options.ikev2_remote_id =
                    need(&args, index, "ikev2-remote-id", "a remote identity").to_owned();
                index += 2;
            }
            "--ikev2-ca" | "--ca-file" => {
                options.ikev2_ca =
                    need(&args, index, "ikev2-ca", "a CA certificate file").to_owned();
                index += 2;
            }
            "--ikev2-client-cert" | "--client-cert-file" => {
                options.ikev2_client_cert = need(
                    &args,
                    index,
                    "ikev2-client-cert",
                    "a client certificate file",
                )
                .to_owned();
                index += 2;
            }
            "--ikev2-client-key" | "--client-key-file" => {
                options.ikev2_client_key =
                    need(&args, index, "ikev2-client-key", "a client key file").to_owned();
                index += 2;
            }
            "--username" => {
                options.username = need(&args, index, "username", "an IKEv2 username").to_owned();
                index += 2;
            }
            "--vless" => {
                options.outbound = Some(Outbound::Vless);
                options.vless = need(&args, index, "vless", "a vless:// share link").to_owned();
                vless_arg = true;
                index += 2;
            }
            "--vless-file" => {
                options.outbound = Some(Outbound::Vless);
                vless_file = Some(
                    need(
                        &args,
                        index,
                        "vless-file",
                        "a vless:// share link file, or -",
                    )
                    .to_owned(),
                );
                index += 2;
            }
            "--vmess" => {
                options.outbound = Some(Outbound::Vmess);
                options.vmess = need(&args, index, "vmess", "HOST:PORT").to_owned();
                index += 2;
            }
            "--uuid" => {
                options.vmess_id = need(&args, index, "uuid", "the VMess user id").to_owned();
                uuid_arg = true;
                index += 2;
            }
            "--uuid-file" => {
                uuid_file = Some(
                    need(&args, index, "uuid-file", "the VMess user id file, or -").to_owned(),
                );
                index += 2;
            }
            "--network" => {
                options.vmess_network = need(&args, index, "network", "tcp or ws").to_owned();
                index += 2;
            }
            "--trojan" => {
                options.outbound = Some(Outbound::Trojan);
                options.trojan = need(&args, index, "trojan", "HOST:PORT").to_owned();
                index += 2;
            }
            "--ss" => {
                options.outbound = Some(Outbound::Ss);
                options.ss = need(&args, index, "ss", "HOST:PORT").to_owned();
                index += 2;
            }
            "--method" => {
                options.ss_method = need(&args, index, "method", "a shadowsocks method").to_owned();
                index += 2;
            }
            "--link" => {
                options.outbound = Some(Outbound::Link);
                options.link = need(
                    &args,
                    index,
                    "link",
                    "a vless://, vmess://, trojan://, ss://, tuic://, juicity://, anytls://, shadowtls://, snell://, ssh://, hysteria2://, naive:// or wireguard:// share link",
                )
                .to_owned();
                index += 2;
            }
            "--config" => {
                options.outbound = Some(Outbound::Config);
                options.config_file = need(&args, index, "config", "a config path").to_owned();
                index += 2;
            }
            "--email" => {
                options.email = need(&args, index, "email", "an email address").to_owned();
                index += 2;
            }
            "--browser" => {
                options.browser = true;
                index += 1;
            }
            "--password" => {
                options.password = need(&args, index, "password", "a password").to_owned();
                password_arg = true;
                index += 2;
            }
            "--password-file" => {
                password_file =
                    Some(need(&args, index, "password-file", "a password file, or -").to_owned());
                index += 2;
            }
            "--code" => {
                options.code = need(&args, index, "code", "a two-factor code").to_owned();
                index += 2;
            }
            "--country" => {
                options.country = need(&args, index, "country", "a country code").to_owned();
                options.country_set = true;
                index += 2;
            }
            "--region" => {
                options.region = need(&args, index, "region", "a region id").to_owned();
                index += 2;
            }
            "--domains" => {
                options.veepn_domains =
                    need(&args, index, "domains", "comma-separated origins").to_owned();
                index += 2;
            }
            "--udid" => {
                options.veepn_udid = need(&args, index, "udid", "a device id").to_owned();
                index += 2;
            }
            "--city" => {
                options.city = need(&args, index, "city", "a city code").to_owned();
                options.city_set = true;
                index += 2;
            }
            "--carrier" => {
                let value = need(&args, index, "carrier", "auto, h1, h2 or h3");
                match value {
                    "auto" | "h1" | "h2" | "h3" => options.carrier = value.to_owned(),
                    _ => die(&format!(
                        "--carrier wants auto, h1, h2 or h3, got '{value}'; nothing was started."
                    )),
                }
                options.carrier_set = true;
                index += 2;
            }
            "--fxa-user-agent" => {
                let value = need(
                    &args,
                    index,
                    "fxa-user-agent",
                    "a printable ASCII User-Agent",
                );
                if !value.bytes().all(|byte| (0x20..=0x7e).contains(&byte)) {
                    die("--fxa-user-agent wants printable ASCII only; nothing was started.");
                }
                let value = value.trim();
                value.clone_into(&mut options.fxa_user_agent);
                index += 2;
            }
            "--upstream" => {
                options.upstream =
                    need(&args, index, "upstream", "an http:// or socks5:// URL").to_owned();
                index += 2;
            }
            "--bind-interface" => {
                let value = need(&args, index, "bind-interface", "a network interface name");
                if value.is_empty()
                    || value.len() > 15
                    || value.chars().any(|ch| ch.is_whitespace() || ch == '/')
                {
                    die(&format!(
                        "--bind-interface wants an interface name like en0 or eth0, got '{value}'; nothing was started."
                    ));
                }
                options.bind_interface = value.to_owned();
                index += 2;
            }
            "--exclude-domains" => {
                options.exclude_domains = need(
                    &args,
                    index,
                    "exclude-domains",
                    "comma-separated domain suffixes",
                )
                .to_owned();
                index += 2;
            }
            "--exclude-ports" => {
                options.exclude_ports =
                    need(&args, index, "exclude-ports", "comma-separated ports").to_owned();
                index += 2;
            }
            "--fronts" => {
                options.fronts =
                    need(&args, index, "fronts", "a comma-separated front list").to_owned();
                options.fronts_set = true;
                index += 2;
            }
            "--socks" => {
                options.socks = port("socks", need(&args, index, "socks", "a port"));
                options.socks_set = true;
                index += 2;
            }
            "--http" => {
                options.http = port("http", need(&args, index, "http", "a port"));
                options.http_set = true;
                index += 2;
            }
            "--mixed" => {
                options.mixed = port("mixed", need(&args, index, "mixed", "a port"));
                options.mixed_set = true;
                index += 2;
            }
            "--instance" => {
                let value = need(
                    &args,
                    index,
                    "instance",
                    "a name of letters, digits, - or _",
                );
                if !value
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                {
                    die(&format!(
                        "--instance wants letters, digits, - or _, got '{value}'; nothing was started."
                    ));
                }
                if value.len() > 32 {
                    die("an --instance name is at most 32 characters; nothing was started.");
                }
                options.instance = Some(value.to_owned());
                index += 2;
            }
            "--all" => {
                options.all = true;
                index += 1;
            }
            "--vpn" => {
                options.vpn = true;
                index += 1;
            }
            "--vpn-proxy" => {
                options.vpn_proxy = true;
                index += 1;
            }
            "--vpn-engine" | "--tun-engine" => {
                options.vpn_engine = vpn_engine(
                    arg.trim_start_matches('-'),
                    need(
                        &args,
                        index,
                        "vpn-engine",
                        "native, userspace, system or hybrid",
                    ),
                );
                options.vpn_engine_set = true;
                index += 2;
            }
            "--vpn-ipv6" => {
                options.vpn_ipv6 = true;
                options.vpn_tuned = true;
                index += 1;
            }
            "--vpn-mtu" => {
                options.vpn_mtu =
                    vpn_mtu(need(&args, index, "vpn-mtu", "an MTU between 576 and 9000"));
                options.vpn_tuned = true;
                index += 2;
            }
            "--vpn-name" => {
                options.vpn_name = vpn_name(need(&args, index, "vpn-name", "a device name"));
                options.vpn_tuned = true;
                index += 2;
            }
            "--vpn-dns" => {
                options.vpn_dns = vpn_dns(need(&args, index, "vpn-dns", "an address or 'none'"));
                options.vpn_tuned = true;
                index += 2;
            }
            "--warp" => {
                options.warp = true;
                index += 1;
            }
            "--warp-mode" => {
                options.warp_mode = warp_mode(need(
                    &args,
                    index,
                    "warp-mode",
                    "auto, wireguard, masque, gool, gool-classic or mim",
                ));
                options.warp_mode_set = true;
                index += 2;
            }
            "--warp-identity" => {
                options.warp_identity = need(
                    &args,
                    index,
                    "warp-identity",
                    "a path for the WARP identity",
                )
                .to_owned();
                index += 2;
            }
            "--udp-via" => {
                options.udp_via = udp_via(need(
                    &args,
                    index,
                    "udp-via",
                    "foxy, warp, psiphon, psiphon-cdn, direct or block",
                ));
                index += 2;
            }
            "--debug" => {
                options.debug = true;
                index += 1;
            }
            "--ping" => {
                options.ping = true;
                index += 1;
            }
            "--tun" => {
                options.vpn = true;
                index += 1;
            }
            "-h" | "--help" => {
                usage();
            }
            "-V" | "--version" => {
                command(&mut options, Action::Version, &mut command_seen);
                index += 1;
            }
            other if !other.starts_with('-') && options.action == Action::Locations => {
                options.loc_filter = other.to_owned();
                index += 1;
            }
            other if !other.starts_with('-') && options.action == Action::Location => {
                if options.loc_country.is_empty() {
                    options.loc_country = other.to_owned();
                } else if options.loc_city.is_empty() {
                    options.loc_city = other.to_owned();
                } else {
                    die(&format!("unknown argument: {other} (see --help)"));
                }
                index += 1;
            }
            other => die(&format!("unknown argument: {other} (see --help)")),
        }
    }

    if options.opera.list_countries || options.opera.list_proxies {
        if !options.opera.fetch_freeproxy_out.is_empty() {
            die("mutually exclusive output arguments were provided; nothing was started.");
        }
        command(&mut options, Action::OperaCatalogue, &mut command_seen);
    }
    if !options.opera.fetch_freeproxy_out.is_empty() {
        command(&mut options, Action::FetchFreeproxy, &mut command_seen);
    }
    if options.warp
        && options.outbound.is_none()
        && matches!(options.action, Action::Up | Action::Serve)
    {
        options.outbound = Some(Outbound::Warp);
    }
    if options.ping && options.action != Action::Locations {
        die("--ping belongs to 'locations' (ferrox-cli locations --ping); nothing was started.");
    }
    if options.browser && options.action != Action::Login {
        die("--browser belongs to 'login' (ferrox-cli login --browser); nothing was started.");
    }
    if (!options.exclude_domains.is_empty() || !options.exclude_ports.is_empty())
        && options.outbound != Some(Outbound::Foxy)
    {
        die("--exclude-domains and --exclude-ports belong to the foxy lane; nothing was started.");
    }
    if !options.bind_interface.is_empty() && options.outbound != Some(Outbound::Foxy) {
        die("--bind-interface belongs to the foxy lane; nothing was started.");
    }
    if !options.fxa_user_agent.is_empty() && options.outbound != Some(Outbound::Foxy) {
        die("--fxa-user-agent belongs to the foxy lane; nothing was started.");
    }
    if options.all {
        if options.action != Action::Down {
            die("--all belongs to 'down' (ferrox-cli down --all); nothing was started.");
        }
        if options.instance.is_some() {
            die("--all stops every lane, so it takes no --instance; nothing was started.");
        }
    }
    if options.vpn && options.vpn_proxy {
        die(
            "--vpn opens a TUN device and captures the whole host; --vpn-proxy arms the Windows system proxy. Pick one; nothing was started.",
        );
    }
    if options.vpn_engine_set && !options.vpn {
        die("--vpn-engine belongs to --vpn; nothing was started.");
    }
    if options.vpn_tuned && !options.vpn {
        die(
            "--vpn-ipv6, --vpn-mtu, --vpn-name and --vpn-dns belong to --vpn; nothing was started.",
        );
    }
    if options.outbound == Some(Outbound::Psiphon) {
        if options.psiphon.region.is_empty() {
            if !options.region.is_empty() {
                options.psiphon.region = options.region.clone();
            } else if options.country_set {
                options.psiphon.region = options.country.clone();
            }
        }
        if options.psiphon.shape.is_empty() {
            options.psiphon.shape = "auto".to_owned();
        }
        if options.psiphon.aggressive.is_none() {
            options.psiphon.aggressive = Some(true);
        }
        if options.psiphon.dns_alternate.is_empty() {
            options.psiphon.dns_alternate = "1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4".to_owned();
        }
    }
    if options.udp_via == "psiphon" || options.udp_via == "psiphon-cdn" {
        if options.psiphon.shape.is_empty() {
            options.psiphon.shape = "auto".to_owned();
        }
        if options.udp_via == "psiphon-cdn" {
            if options.psiphon.shape == "auto" {
                options.psiphon.shape = "cdn".to_owned();
            }
            if options.psiphon.cdn_profile.is_empty() {
                options.psiphon.cdn_profile = "fronted".to_owned();
            }
            if options.psiphon.aggressive.is_none() {
                options.psiphon.aggressive = Some(true);
            }
        }
        if options.psiphon.aggressive.is_none() {
            options.psiphon.aggressive = Some(true);
        }
        if options.psiphon.dns_alternate.is_empty() {
            options.psiphon.dns_alternate = "1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4".to_owned();
        }
    }
    if options.outbound != Some(Outbound::Ikev2) {
        for (flag, used) in [
            ("--ikev2-psk", !options.ikev2_psk.is_empty()),
            ("--ikev2-transport", options.ikev2_transport != "udp"),
            ("--ikev2-local-id", !options.ikev2_local_id.is_empty()),
            ("--ikev2-remote-id", !options.ikev2_remote_id.is_empty()),
            ("--ikev2-ca", !options.ikev2_ca.is_empty()),
            ("--ikev2-client-cert", !options.ikev2_client_cert.is_empty()),
            ("--ikev2-client-key", !options.ikev2_client_key.is_empty()),
            ("--username", !options.username.is_empty()),
        ] {
            if used {
                die(&format!(
                    "{flag} belongs to the ikev2 outbound (ferrox-cli up --ikev2 HOST); nothing was started."
                ));
            }
        }
    }
    if options.warp
        && !matches!(
            options.outbound,
            Some(
                Outbound::Foxy
                    | Outbound::Psiphon
                    | Outbound::Veepn
                    | Outbound::Opera
                    | Outbound::Warp
            )
        )
    {
        die(
            "--warp starts the WARP lane by itself, or chains foxy, psiphon, veepn or opera through it (up --warp, up --foxy --warp, up --psiphon --warp, up --veepn --warp, up --opera --warp); nothing was started.",
        );
    }
    if options.outbound == Some(Outbound::Warp) && !options.upstream.is_empty() {
        die(
            "the WARP lane dials Cloudflare directly; --upstream belongs to the foxy, psiphon, veepn or opera lane; nothing was started.",
        );
    }
    let opera_flag_allowed = |flag: &str| {
        options.outbound == Some(Outbound::Opera)
            || (options.action == Action::OperaCatalogue
                && matches!(flag, "--list-countries" | "--list-proxies"))
            || (options.action == Action::FetchFreeproxy
                && matches!(
                    flag,
                    "--fetch-freeproxy-out" | "--fetch-freeproxy-url" | "--timeout"
                ))
    };
    if let Some(flag) = opera_flags.iter().find(|flag| !opera_flag_allowed(flag)) {
        die(&format!(
            "{flag} belongs to the opera lane (ferrox-cli up --opera); nothing was started."
        ));
    }
    let env_secrets = apply_opera_env(&mut options, &opera_cli);
    if let Some(value) = secret_value("vless", vless_arg, vless_file) {
        options.vless = trimmed_link_secret("vless", &value);
    }
    if let Some(value) = secret_value("uuid", uuid_arg, uuid_file) {
        options.vmess_id = trimmed_link_secret("uuid", &value);
    }
    if let Some(value) = secret_value("password", password_arg, password_file) {
        options.password = value;
    }
    if let Some(value) = secret_value("psiphon-pass", psiphon_pass_arg, psiphon_pass_file) {
        options.psiphon.pass = value;
    }
    if let Some(value) = secret_value("api-password", api_password_arg, api_password_file) {
        options.opera.api_password = value;
    }
    if let Some(value) = secret_value("relay-password", relay_password_arg, relay_password_file) {
        options.opera.relay_password = value;
    }
    if let Some(value) = secret_value("proxy-pass", proxy_pass_arg, proxy_pass_file) {
        options.opera.proxy_pass = value;
    }
    if options.opera.no_session && !options.opera.state.is_empty() {
        die(
            "--state and --no-session both choose the session store; pick one; nothing was started.",
        );
    }
    if options.opera.proxy_user.is_empty() != options.opera.proxy_pass.is_empty() {
        die("--proxy-user and --proxy-pass name a pair; nothing was started.");
    }
    if options.outbound == Some(Outbound::Opera) {
        if crate::config::split_bind_address(&options.opera.bind_address).is_err() {
            die(&format!(
                "--bind-address wants HOST[:PORT], [IPv6] or [IPv6]:PORT, got '{}'; nothing was started.",
                options.opera.bind_address
            ));
        }
        if !bind_address_is_loopback(&options.opera.bind_address)
            && options.opera.proxy_user.is_empty()
        {
            die(
                "--bind-address outside loopback needs --proxy-user and --proxy-pass; nothing was started.",
            );
        }
    }
    if !options.opera.cafile.is_empty() && !std::path::Path::new(&options.opera.cafile).is_file() {
        die("--cafile names a file that does not exist; nothing was started.");
    }
    if options.outbound == Some(Outbound::Opera)
        && options.opera.upstream_tunnel
        && options.opera.proxy.is_empty()
        && options.upstream.is_empty()
    {
        die("--upstream-tunnel needs --upstream (or --proxy); nothing was started.");
    }
    if !options.udp_via.is_empty()
        && options.udp_via != "foxy"
        && options.outbound != Some(Outbound::Foxy)
    {
        die("--udp-via splits the foxy lane (up --foxy --udp-via ...); nothing was started.");
    }
    if (options.warp_mode_set || !options.warp_identity.is_empty())
        && !options.warp
        && options.udp_via != "warp"
    {
        die(
            "--warp-mode and --warp-identity belong to --warp or --udp-via warp; nothing was started.",
        );
    }
    if options.warp_identity.contains(['\n', '\r']) {
        die("--warp-identity wants a single path; nothing was started.");
    }
    if options.instance.is_some() && (options.vpn || options.vpn_proxy) {
        die(
            "the TUN device is machine-wide and the system proxy covers the current user: run the instance without --vpn or --vpn-proxy and point the app at its fronts, or capture the host on the unnamed lane; nothing was started.",
        );
    }
    if vless_arg
        || uuid_arg
        || password_arg
        || psiphon_pass_arg
        || api_password_arg
        || relay_password_arg
        || proxy_pass_arg
    {
        eprintln!(
            "ferrox-cli: warning: a secret on the command line is visible in the process list; pass --vless-file, --uuid-file, --password-file, --psiphon-pass-file, --api-password-file, --relay-password-file or --proxy-pass-file instead (use - for standard input)."
        );
    }
    if env_secrets.api_password || env_secrets.relay_password || env_secrets.proxy_pass {
        eprintln!(
            "ferrox-cli: warning: a secret in an environment variable is visible to other processes of this account; pass --api-password-file, --relay-password-file or --proxy-pass-file instead."
        );
    }
    apply_env_ports(&mut options);
    if !options.opera.fetch_freeproxy_url.is_empty() && options.opera.fetch_freeproxy_out.is_empty()
    {
        die("--fetch-freeproxy-url needs --fetch-freeproxy-out; nothing was started.");
    }
    if !options.opera.fetch_freeproxy_out.is_empty()
        && (options.opera.list_countries
            || options.opera.list_proxies
            || !options.opera.dp_export.is_empty())
    {
        die("mutually exclusive output arguments were provided; nothing was started.");
    }
    options
}

fn bind_address_is_loopback(raw: &str) -> bool {
    let Ok((host, _)) = crate::config::split_bind_address(raw) else {
        return false;
    };
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Windows reserves the TUN device for an Administrator and cannot re-execute
/// itself with a usable terminal, so the remedy is named. Unix starts only the
/// app through `sudo` (in `lane::start`), keeping this process and every state
/// file owned by the invoking user.
pub fn require_vpn_admin() {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::Shell::IsUserAnAdmin;
        // SAFETY: the call reads the current token and allocates nothing the caller owns.
        if unsafe { IsUserAnAdmin() } != 0 {
            return;
        }
        die(
            "--vpn opens a TUN device and needs Administrator: start ferrox-cli from an elevated Windows Terminal (or right-click > Run as administrator); nothing was started.",
        );
    }
    #[cfg(not(windows))]
    {}
}

pub fn usage() -> ! {
    println!(
        "usage: ferrox-cli <command> [options]

commands
  login      save the foxy account once (prompts for the password; --browser
             signs in through a real browser instead)
  logout     stop the lane, then forget the account and its stored session
  locations  list the countries and cities the catalogue publishes
             (--ping measures the handshake to each edge, fastest first);
             --psiphon lists the signed Psiphon server-list regions;
             --opera lists the bundled Opera regions
  location   remember an exit: location [--foxy|--veepn|--psiphon|--opera] CC [CITY]
  up         start the lane in the background, print the port map (default)
  serve      start the lane in this terminal, until Ctrl-C
  down       stop the lane and clear the system proxy it set (--all: every lane)
  status     show the lane (--instance NAME for one of several), then its exit
  exit       print the exit ip, country, WARP and latency through the running front
  ports      print the port map and the settings to type
  tun        the TUN engines and what each one needs
  version    print the release binary's version

first run, then every run:
  ferrox-cli up --foxy --vpn
  ferrox-cli status
  ferrox-cli down

outbound (choose one)
  --foxy                 Foxy lane; account from the credentials file
  --veepn                VeePN lane; anonymous, no account and no server
  --opera                Opera free-VPN (SurfEasy) lane; anonymous, no account
  --psiphon              native OSSH/SSH lane; no account and no client binary
  --psiphon-cdn          the same lane with CDN fronting and beast mode
  --warp                 the WARP (Aether) lane by itself; with --foxy,
                         --psiphon, --veepn or --opera it chains that carrier through WARP
  --vless LINK           a vless:// share link (tcp, ws, grpc, httpupgrade, xhttp)
  --vless-file FILE      the same link from FILE, or - for standard input
  --vmess HOST:PORT --uuid ID
  --uuid-file FILE       the VMess user id from FILE, or - for standard input
  --trojan HOST:PORT --password PW
  --password-file FILE   the password from FILE, or - for standard input
  --ss HOST:PORT --method METHOD --password PW
  --link URL             any share link: vless, vmess, trojan, ss/ss2022,
                         hysteria/2, tuic, juicity, anytls, shadowtls, snell, ssh,
                         naive, wireguard, socks or http
  --ikev2 HOST[:PORT]    IKEv2 client (UDP 500, NAT-T 4500 or TCP encapsulation)
  --ikev2-psk KEY        pre-shared key; or --username/--password for EAP-MSCHAPv2
  --ikev2-transport NAME udp, udp_encapsulation or tcp (default udp)
  --ikev2-local-id ID    initiator identity; --ikev2-remote-id ID for responder
  --ikev2-ca FILE        server CA certificate; --ikev2-client-cert/--ikev2-client-key
                         provide X.509 client authentication
  --config FILE          any JSON, YAML or TOML config this binary serves, used verbatim

foxy options
  --email ADDR           Firefox account, else FOXY_EMAIL, else the credentials file
  --password PW          password, else FOXY_PASS
  --browser              with login: sign in through the system browser (no password sent here)
  --code CODE            two-factor code
  --country CC           exit country; default is the remembered one, else US
  --city CODE            city tier inside the country
  --carrier NAME         auto|h1|h2|h3, default auto
  --fxa-user-agent UA    override the pinned desktop Firefox identity for FxA
  --upstream URL         http:// or socks5(h):// hop to reach the edge through
  --bind-interface NAME  bind the edge dials to a device (en0, eth0) so a TUN
                         VPN on the default route does not take them
  --udp-via LANE         foxy (default), warp, psiphon, psiphon-cdn, direct or
                         block; datagrams take a second outbound while TCP stays
                         on foxy
  --exclude-domains LIST domain suffixes that leave the tunnel
  --exclude-ports LIST   destination ports that leave the tunnel

veepn options
  --region CC            exit region id, else the plane picks
  --domains URLS         comma-separated https origins to ask
  --udid ID              the device identity the plane sees

opera options
  --country CC           auto, eu, us, as or a two-letter country
  --state FILE           persistent session file (--no-session disables it)
  --upstream URL / --upstream-tunnel  proxy for the tunnel and API
  --api-proxy URL        proxy for API calls only
  --api-proxy-file FILE / --api-proxy-list-url URL / --api-proxy-parallel N
  --proxy-blacklist FILE / --proxy-bypass LIST / --discover-repeat N
  --no-sni / --sni-hosts LIST / --fake-SNI [HOST]  TLS SNI shaping
  --no-feed / --no-relay / --relay-password PW / --relay-password-file FILE
                         endpoint feed and API relay
  --bootstrap-dns LIST / --api-address ADDR / --api-cache FILE
  --api-client-type TYPE / --api-client-version VER / --api-login U
  --api-password PW / --api-password-file FILE / --api-user-agent UA / --cafile FILE
  --server-selection MODE / --server-selection-dl-limit N
  --server-selection-test-url URL / --server-selection-timeout SECS / --timeout SECS
  --bind-address ADDR[:PORT] / --socks-mode [MODE] / --proxy URL
  --fetch-freeproxy-out FILE / --fetch-freeproxy-url URL
  --override-proxy-address HOST[:PORT] / --init-retries N / --init-retry-interval SECS
  --refresh SECS / --refresh-retry N / --health-secs SECS / --max-cycles N
  --list-countries / --list-proxies  print the offline catalogue
  --verbosity N / --dp-export FILE
  --dns-allow LIST / --dns-block LIST / --dns-direct / --bypass-ir
  --dns-block-url URLS / --dns-block-refresh SECS  subscribed block lists
  --split-apps-include LIST / --split-apps-exclude LIST
  --proxy-user U / --proxy-pass PW / --proxy-pass-file FILE
                         local front credentials
  --workers N / --probe-workers N / --no-verify / --verify

psiphon options (nothing is required: the signed list names the servers)
  --psiphon-region CC    exit region, default the remembered one
  --country CC / --region CC   aliases for --psiphon-region on this lane
  --psiphon-dir DIR      lane state, default $CONF_DIR/psiphon
  --psiphon-listen ADDR  local SOCKS address, default 127.0.0.1:1821
  --psiphon-http ADDR    local HTTP address, or off
  --psiphon-mode MODE    auto, cdn, conduit or direct
  --psiphon-cdn-profile NAME  fronted, legacy, android or off
  --psiphon-aggressive / --psiphon-no-aggressive  the wider establishment race
  --psiphon-conduit-mode MODE  auto, private or public
  --psiphon-compartment ID  the private conduit compartment
  --psiphon-share / --psiphon-share-port N / --psiphon-share-http N
  --psiphon-server-list URLS / --psiphon-osl URLS  remote server-list sources
  --psiphon-list-key KEY / --psiphon-entry-key KEY  signature publishers
  --psiphon-base FILE / --psiphon-entries FILE  a base config and entry list
  --psiphon-ready SECS / --psiphon-establish-timeout SECS
  --psiphon-split / --psiphon-split-region CODES  split-tunnel own or listed regions
  --psiphon-user USER / --psiphon-pass PW  local proxy credentials
  --psiphon-pass-file FILE  the local proxy password from FILE, or - for stdin
  --psiphon-pool N / --psiphon-workers N  tunnel and worker pool sizes
  --psiphon-feature LIST / --psiphon-latency N / --psiphon-disable-timeouts
  --psiphon-cdn-ip LIST / --psiphon-cdn-sni LIST / --psiphon-cdn-set LIST
  --psiphon-unsafe-alerts / --psiphon-location-precision N
  --psiphon-geoip FILE / --psiphon-reject-censored / --psiphon-reject-country LIST
  --psiphon-dns LIST / --psiphon-device-location ID / --psiphon-device-region CC
  --psiphon-network-id ID / --psiphon-additional-params B64 / --psiphon-emit-bytes
  --psiphon-bin FILE     a psiphon-tunnel-core path, if one is used
  --psiphon-exchange-key KEY / --psiphon-conduit-timeout SECS

warp options (the lane alone, or chained with foxy, psiphon, veepn or opera)
  --warp                 the WARP (Aether) lane by itself, or with --foxy,
                         --psiphon, --veepn or --opera chains that carrier through WARP
  --warp-mode MODE       auto (default), wireguard, masque, gool (wg-over-masque),
                         gool-classic (WARP in WARP) or mim (MASQUE in MASQUE)
  --warp-identity FILE   the WARP device identity to reuse (default beside the lane)

fronts
  --fronts LIST          socks,http,mixed (default all three)
  --socks PORT           default 10808
  --http PORT            default 8080
  --mixed PORT           default 10809
  --instance NAME        another lane beside the unnamed one
  --all                  with down: stop every lane

vpn (whole-device capture; needs root or Administrator)
  --vpn                  open a TUN device and route the host through the lane
  --tun                  alias for --vpn
  --vpn-engine ENGINE    native (default), userspace, system or hybrid
                         aliases: hev, tun2socks, smoltcp, gvisor, mixed
  --vpn-ipv6             also carry IPv6
  --vpn-mtu N            device MTU, default 1500
  --vpn-name NAME        device name (default ferrox0, or the system utun on macOS)
  --vpn-dns ADDR         resolver that port 53 is sent to, default 1.1.1.1; 'none' leaves it
  --vpn-proxy            the old behaviour: point the Windows system proxy at the fronts
  --debug                keep the lane's dial trace in the log
  -h, --help             this text
  -V, --version          print the release binary's version"
    );
    exit(0)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::{Action, bind_address_is_loopback, parse_from, read_secret, value_after};

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn parsed(args: &[&str]) -> super::Options {
        let _guard = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        parse_from(
            args.iter()
                .map(|arg| std::ffi::OsString::from(*arg))
                .collect::<Vec<_>>()
                .into_iter(),
        )
    }

    fn set_env(name: &str, value: &str) {
        // SAFETY: every environment mutation and parse in these tests holds ENV_LOCK.
        unsafe { std::env::set_var(name, value) };
    }

    fn clear_env(name: &str) {
        // SAFETY: every environment mutation and parse in these tests holds ENV_LOCK.
        unsafe { std::env::remove_var(name) };
    }

    #[test]
    fn an_optional_sni_host_does_not_swallow_a_command_or_a_flag() {
        let no_value = parsed(&["--opera", "--fake-SNI", "--socks-mode", "up"]);
        assert_eq!(no_value.action, Action::Up);
        assert!(no_value.opera.fake_sni);
        assert_eq!(no_value.opera.fake_sni_host, "");
        assert_eq!(no_value.opera.socks_mode, "socks");
        let host = parsed(&["--opera", "--fake-SNI", "edge.example", "up"]);
        assert_eq!(host.action, Action::Up);
        assert_eq!(host.opera.fake_sni_host, "edge.example");
        let command = parsed(&["--opera", "--fake-SNI", "serve"]);
        assert_eq!(command.action, Action::Serve);
        assert_eq!(command.opera.fake_sni_host, "");
        let mode = parsed(&["--opera", "--socks-mode", "http", "serve"]);
        assert_eq!(mode.action, Action::Serve);
        assert_eq!(mode.opera.socks_mode, "http");
    }

    #[test]
    fn a_value_may_start_with_one_dash_but_not_with_a_flag() {
        let args = |value: &str| vec!["ferrox-cli".to_owned(), value.to_owned()];
        assert_eq!(value_after(&args("-1"), 0), Some("-1"));
        assert_eq!(value_after(&args("-secret"), 0), Some("-secret"));
        assert_eq!(value_after(&args("--vpn"), 0), None);
        assert_eq!(value_after(&args("-h"), 0), None);
    }

    #[test]
    fn bind_address_loopback_requires_exact_forms_and_valid_ports() {
        for good in [
            "127.0.0.1",
            "127.0.0.2:1080",
            "localhost",
            "localhost:1080",
            "::1",
            "[::1]",
            "[::1]:1080",
        ] {
            assert!(bind_address_is_loopback(good), "{good}");
        }
        for bad in [
            "",
            "example.com",
            "localhost.example",
            "0.0.0.0",
            "192.168.1.10:1080",
            "::2",
            "[::2]",
            "127.0.0.1:0",
            "127.0.0.1:99999",
            "127.0.0.1:bad",
            "localhost:0",
            "localhost:99999",
            "localhost:bad",
            "[127.0.0.1",
            "127.0.0.1]",
            "[127.0.0.1]",
            "[]",
            "[]:9000",
            "[::1",
            "::1]",
            "[::1]:0",
            "[::1]:99999",
            "[::1]:bad",
            "[::1]junk",
            "[::1]]",
            "[[::1]]",
            "[localhost]:1080",
        ] {
            assert!(!bind_address_is_loopback(bad), "{bad}");
        }
    }

    #[test]
    fn a_secret_file_loses_only_its_trailing_newlines() {
        let path = std::env::temp_dir().join(format!("ferrox-cli-secret-{}", std::process::id()));
        std::fs::write(&path, " hunter2 \r\n").expect("the fixture writes");
        let value = read_secret("password-file", path.to_str().expect("a utf-8 temp path"));
        std::fs::remove_file(&path).expect("the fixture clears");
        assert_eq!(value, " hunter2 ");
    }

    #[test]
    fn opera_env_applies_before_validation_and_cli_flags_win() {
        let _guard = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let envs = [
            ("OPERA_COUNTRY", "DE"),
            ("OPERA_STATE", "/tmp/env.state"),
            ("OPERA_NO_SESSION", "0"),
            ("OPERA_SOCKS_MODE", "http"),
            ("OPERA_BIND_ADDRESS", "127.0.0.2"),
            ("OPERA_VERBOSITY", "2"),
            ("OPERA_SERVER_SELECTION", "random"),
            ("OPERA_DNS_ALLOW", "env.allow"),
            ("OPERA_DNS_BLOCK", "env.block"),
            ("OPERA_SPLIT_APPS_INCLUDE", "env.inc"),
            ("OPERA_SPLIT_APPS_EXCLUDE", "env.exc"),
            ("OPERA_PROXY_USER", "env-user"),
            ("OPERA_PROXY_PASS", "env-pass"),
            ("OPERA_PROXY", "socks5://127.0.0.1:9999"),
            ("OPERA_API_PASSWORD", "env-api"),
            ("OPERA_RELAY_PASSWORD", "env-relay"),
            ("OPERA_FAKE_SNI", "0"),
            ("OPERA_NO_VERIFY", "1"),
            ("OPERA_API_CACHE", "/tmp/env.api"),
            ("OPERA_WORKERS", "4"),
        ];
        for (name, value) in envs {
            set_env(name, value);
        }
        let options = parse_from(
            ["ports", "--opera"]
                .into_iter()
                .map(std::ffi::OsString::from),
        );
        for (name, _) in envs {
            clear_env(name);
        }
        assert_eq!(options.country, "DE");
        assert!(options.country_set);
        assert_eq!(options.opera.state, "/tmp/env.state");
        assert!(!options.opera.no_session);
        assert_eq!(options.opera.socks_mode, "http");
        assert_eq!(options.opera.bind_address, "127.0.0.2");
        assert_eq!(options.opera.verbosity, "2");
        assert_eq!(options.opera.server_selection, "random");
        assert_eq!(options.opera.dns_allow, "env.allow");
        assert_eq!(options.opera.dns_block, "env.block");
        assert_eq!(options.opera.split_include, "env.inc");
        assert_eq!(options.opera.split_exclude, "env.exc");
        assert_eq!(options.opera.proxy_user, "env-user");
        assert_eq!(options.opera.proxy_pass, "env-pass");
        assert_eq!(options.opera.proxy, "socks5://127.0.0.1:9999");
        assert_eq!(options.upstream, "socks5://127.0.0.1:9999");
        assert_eq!(options.opera.api_password, "env-api");
        assert_eq!(options.opera.relay_password, "env-relay");
        assert!(!options.opera.fake_sni);
        assert!(!options.opera.verify);
        assert_eq!(options.opera.api_cache, "/tmp/env.api");
        assert_eq!(options.opera.workers, "4");

        let envs = [
            ("OPERA_COUNTRY", "DE"),
            ("OPERA_STATE", "/tmp/env.state"),
            ("OPERA_NO_SESSION", "1"),
            ("OPERA_SOCKS_MODE", "http"),
            ("OPERA_BIND_ADDRESS", "127.0.0.2"),
            ("OPERA_VERBOSITY", "2"),
            ("OPERA_SERVER_SELECTION", "random"),
            ("OPERA_DNS_ALLOW", "env.allow"),
            ("OPERA_DNS_BLOCK", "env.block"),
            ("OPERA_SPLIT_APPS_INCLUDE", "env.inc"),
            ("OPERA_SPLIT_APPS_EXCLUDE", "env.exc"),
            ("OPERA_PROXY_USER", "env-user"),
            ("OPERA_PROXY_PASS", "env-pass"),
            ("OPERA_PROXY", "socks5://127.0.0.1:9999"),
            ("OPERA_API_PASSWORD", "env-api"),
            ("OPERA_RELAY_PASSWORD", "env-relay"),
            ("OPERA_FAKE_SNI", "0"),
            ("OPERA_NO_VERIFY", "1"),
            ("OPERA_API_CACHE", "/tmp/env.api"),
            ("OPERA_WORKERS", "4"),
        ];
        for (name, value) in envs {
            set_env(name, value);
        }
        let args = [
            "ports",
            "--opera",
            "--country",
            "US",
            "--state",
            "/tmp/cli.state",
            "--socks-mode",
            "socks",
            "--bind-address",
            "127.0.0.1",
            "--verbosity",
            "1",
            "--server-selection",
            "fastest",
            "--dns-allow",
            "cli.allow",
            "--dns-block",
            "cli.block",
            "--split-apps-include",
            "cli.inc",
            "--split-apps-exclude",
            "cli.exc",
            "--proxy-user",
            "cli-user",
            "--proxy-pass",
            "cli-pass",
            "--proxy",
            "socks5://127.0.0.1:8888",
            "--api-password",
            "cli-api",
            "--relay-password",
            "cli-relay",
            "--fake-SNI",
            "--verify",
            "--api-cache",
            "/tmp/cli.api",
            "--workers",
            "5",
        ];
        let options = parse_from(args.into_iter().map(std::ffi::OsString::from));
        for (name, _) in envs {
            clear_env(name);
        }
        assert_eq!(options.country, "US");
        assert_eq!(options.opera.state, "/tmp/cli.state");
        assert!(!options.opera.no_session);
        assert_eq!(options.opera.socks_mode, "socks");
        assert_eq!(options.opera.bind_address, "127.0.0.1");
        assert_eq!(options.opera.verbosity, "1");
        assert_eq!(options.opera.server_selection, "fastest");
        assert_eq!(options.opera.dns_allow, "cli.allow");
        assert_eq!(options.opera.dns_block, "cli.block");
        assert_eq!(options.opera.split_include, "cli.inc");
        assert_eq!(options.opera.split_exclude, "cli.exc");
        assert_eq!(options.opera.proxy_user, "cli-user");
        assert_eq!(options.opera.proxy_pass, "cli-pass");
        assert_eq!(options.opera.proxy, "socks5://127.0.0.1:8888");
        assert_eq!(options.upstream, "socks5://127.0.0.1:8888");
        assert_eq!(options.opera.api_password, "cli-api");
        assert_eq!(options.opera.relay_password, "cli-relay");
        assert!(options.opera.fake_sni);
        assert!(options.opera.verify);
        assert_eq!(options.opera.api_cache, "/tmp/cli.api");
        assert_eq!(options.opera.workers, "5");
    }
}
