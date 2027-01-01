//! Builds the JSON an engine process reads from a profile and the app settings.
//!
//! The primary engine is `ferrox-app`, which speaks xray's config shape. A
//! profile whose outbound is already a sing-box object, or whose protocol this
//! builder does not translate, is sent to the optional sing-box sidecar rather
//! than being dialled as direct: a missing translation is never a silent bypass.

#[path = "../../../../crates/ferrox-cli/src/opera_catalogue.rs"]
mod opera_catalogue;

use crate::import::{
    ImportError, Share, normalize_xray_document, normalize_xray_outbound, split_share,
};
use crate::model::{
    DnsSettings, FoxyAccount, LaneKind, LaneRegion, LaneSettings, Profile, Protocol, RouteAction,
    RouteKind, RoutingRule, Settings, now_ms,
};
#[cfg(test)]
use base64::Engine as _;
#[cfg(test)]
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineKind {
    Ferrox,
    SingBox,
}

#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub kind: EngineKind,
    pub json: String,
    pub protocol: Protocol,
    pub insecure: bool,
}

/// Builds the engine document for `profile`. `socks_port` is the loopback port
/// the metering front will dial, so the engine's inbound and the front agree
/// without a second source of truth.
pub fn build(
    profile: &Profile,
    settings: &Settings,
    socks_port: u16,
) -> Result<EngineConfig, String> {
    if let Some(raw) = &profile.raw {
        return build_raw(
            raw,
            profile.protocol,
            settings,
            socks_port,
            profile.chosen_outbound,
        );
    }
    let link = profile.link.as_deref().ok_or_else(|| {
        format!(
            "profile `{}` has neither a link nor a raw outbound",
            profile.name
        )
    })?;
    if !profile.protocol.native() {
        return Err(format!(
            "protocol `{}` is not carried by ferrox-app; configure a sing-box path",
            profile.protocol.label()
        ));
    }
    let outbound = outbound_from_link(link, profile.protocol)?;
    let document = xray_document(outbound, settings, socks_port);
    Ok(EngineConfig {
        kind: EngineKind::Ferrox,
        json: serde_json::to_string_pretty(&document)
            .map_err(|error| format!("config: {error}"))?,
        protocol: profile.protocol,
        insecure: has_insecure(&document),
    })
}

/// Builds a connection from a full engine document the config editor handed over: the same preparation a raw profile gets, so the loopback inbound and the TUN capture are the app's, not the document's.
pub fn from_document(
    text: &str,
    settings: &Settings,
    socks_port: u16,
) -> Result<EngineConfig, String> {
    let value: Value =
        serde_json::from_str(text).map_err(|error| format!("config is not JSON: {error}"))?;
    if value
        .get("outbounds")
        .and_then(Value::as_array)
        .is_some_and(|outbounds| {
            outbounds
                .iter()
                .any(|outbound| outbound.get("type").is_some())
        })
    {
        return Err(
            "a sing-box document cannot be launched from the editor; import it as a profile instead"
                .to_owned(),
        );
    }
    build_raw(text, Protocol::Vless, settings, socks_port, None)
}

/// Builds the engine document for a lane. A lane is a connection type the
/// engine carries itself, so it does not need a profile or a share link.
pub fn build_lane(
    lane: &LaneSettings,
    settings: &Settings,
    socks_port: u16,
) -> Result<EngineConfig, String> {
    if lane.kind.is_off() {
        return Err("no lane selected".to_owned());
    }
    let chained = lane.chain_warp && lane.kind != LaneKind::Warp;
    let hidden_port = if chained {
        // The hidden hop must not collide with the engine socks port (both are loopback listeners in one engine config; an ephemeral draw can repeat).
        let mut port = ephemeral_port();
        let mut guard = 0;
        while port == socks_port && guard < 16 {
            port = ephemeral_port();
            guard += 1;
        }
        Some(port)
    } else {
        None
    };
    let upstream = hidden_port.map(|port| format!("socks5://127.0.0.1:{port}"));
    let outbound = lane_outbound(lane, upstream.as_deref())?;
    let mut outbounds = vec![tagged(outbound, "proxy")];
    let mut rules = Vec::new();
    let mut inbounds = vec![json!({
        "tag": "ferrox-client-in",
        "listen": "127.0.0.1",
        "port": socks_port,
        "protocol": "socks",
        "settings": {"auth": "noauth", "udp": true}
    })];
    if settings.tun {
        inbounds.push(tun_inbound(
            &settings.tun_exclude,
            tun_mtu(settings),
            tun_stack(settings),
            &settings.dns,
            lane_forces_dns_hijack(lane.kind),
        ));
    }
    apply_fake_sniffing(&mut inbounds, &settings.dns);
    if let Some(port) = hidden_port {
        inbounds.push(json!({
            "tag": WARP_HOP_TAG,
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "socks"
        }));
        outbounds.push(tagged(warp_outbound(lane)?, "warp"));
        rules.push(json!({
            "type": "field",
            "inboundTag": [WARP_HOP_TAG],
            "outboundTag": "warp"
        }));
    }
    if lane.kind != LaneKind::Warp {
        apply_udp_via(lane, &mut outbounds, &mut rules)?;
    }
    outbounds.push(json!({"tag": "direct", "protocol": "freedom", "settings": {}}));
    outbounds.push(json!({"tag": "block", "protocol": "blackhole", "settings": {}}));
    rules.extend(routing_rules(&settings.routing));
    let dns = dns_or_default_tun(settings, lane_carries_udp(lane.kind));
    if settings.tun && dns.is_some() {
        route_dns(&mut outbounds, &mut rules, &["tun-in"]);
    }
    let mut document = json!({
        "log": {"loglevel": settings.log_level.label()},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": rules}
    });
    if let Some(dns) = dns {
        document["dns"] = dns;
    }
    if let Some(fake) = fake_dns_block(&settings.dns) {
        document["fakeDns"] = fake;
    }
    Ok(EngineConfig {
        kind: EngineKind::Ferrox,
        json: serde_json::to_string_pretty(&document)
            .map_err(|error| format!("config: {error}"))?,
        protocol: Protocol::Unknown,
        insecure: has_insecure(&document),
    })
}

const WARP_HOP_TAG: &str = "ferrox-warp-hop";

fn lane_dir() -> Result<std::path::PathBuf, String> {
    let dir = crate::storage::data_dir().join("lane-accounts");
    crate::storage::secure_dir(&dir)
        .map_err(|error| format!("cannot create {}: {error}", dir.display()))?;
    Ok(dir)
}

fn lane_outbound(lane: &LaneSettings, upstream: Option<&str>) -> Result<Value, String> {
    match lane.kind {
        LaneKind::Off => Err("no lane selected".to_owned()),
        LaneKind::Foxy => foxy_lane(lane, upstream),
        LaneKind::Veepn => veepn_lane(lane, upstream),
        LaneKind::Psiphon | LaneKind::PsiphonCdn => psiphon_lane(lane, upstream, false),
        LaneKind::Opera => opera_lane(lane, upstream),
        LaneKind::Warp => warp_outbound(lane),
    }
}

fn foxy_lane(lane: &LaneSettings, upstream: Option<&str>) -> Result<Value, String> {
    let (email, password) = foxy_account()?;
    let mut settings = Map::new();
    settings.insert("email".to_owned(), json!(email));
    settings.insert("password".to_owned(), json!(password));
    settings.insert("country".to_owned(), json!(lane.region.to_uppercase()));
    settings.insert("carrier".to_owned(), json!(lane.carrier));
    if !lane.city.is_empty() {
        settings.insert("city".to_owned(), json!(lane.city.to_uppercase()));
    }
    if let Some(token) = foxy_token()? {
        settings.insert(
            "tokenFile".to_owned(),
            json!(token.to_string_lossy().into_owned()),
        );
    }
    if !lane.bind_interface.trim().is_empty() {
        settings.insert(
            "bindInterface".to_owned(),
            json!(lane.bind_interface.trim()),
        );
    }
    if let Some(upstream) = upstream {
        settings.insert("upstreamProxy".to_owned(), json!(upstream));
    }
    Ok(json!({"protocol": "foxy", "settings": settings}))
}

fn veepn_lane(lane: &LaneSettings, upstream: Option<&str>) -> Result<Value, String> {
    let mut settings = Map::new();
    if !lane.region.is_empty() {
        settings.insert("region".to_owned(), json!(lane.region.to_lowercase()));
    }
    let udid = stable_udid()?;
    if !udid.is_empty() {
        settings.insert("udid".to_owned(), json!(udid));
    }
    if let Some(upstream) = upstream {
        settings.insert("upstreamProxy".to_owned(), json!(upstream));
    }
    Ok(json!({"protocol": "veepn", "settings": settings}))
}

fn psiphon_lane(lane: &LaneSettings, upstream: Option<&str>, udp: bool) -> Result<Value, String> {
    let mut settings = Map::new();
    settings.insert(
        "dataRootDirectory".to_owned(),
        json!(lane_dir()?.join("psiphon").to_string_lossy().into_owned()),
    );
    if udp {
        settings.insert("listen".to_owned(), json!("127.0.0.1:0"));
    }
    if !lane.region.is_empty() {
        settings.insert("region".to_owned(), json!(lane.region.to_uppercase()));
    }
    if lane.kind == LaneKind::PsiphonCdn {
        settings.insert("protocolSelection".to_owned(), json!("cdn_fronting"));
    }
    if !lane.psiphon_protocol.is_empty() {
        settings.insert("protocolSelection".to_owned(), json!(lane.psiphon_protocol));
    }
    if let Some(upstream) = upstream {
        settings.insert("upstreamProxy".to_owned(), json!(upstream));
    }
    Ok(json!({"protocol": "psiphon", "settings": settings}))
}

fn opera_lane(lane: &LaneSettings, upstream: Option<&str>) -> Result<Value, String> {
    let dir = lane_dir()?.join("opera");
    crate::storage::secure_dir(&dir)
        .map_err(|error| format!("cannot create {}: {error}", dir.display()))?;
    let region = lane.region.trim();
    let country = if region.is_empty() || region.eq_ignore_ascii_case("auto") {
        "auto".to_owned()
    } else {
        region.to_uppercase()
    };
    let mut settings = Map::new();
    settings.insert("country".to_owned(), json!(country));
    settings.insert(
        "stateFile".to_owned(),
        json!(dir.join("state.json").to_string_lossy().into_owned()),
    );
    settings.insert(
        "apiCacheFile".to_owned(),
        json!(dir.join("api-cache.json").to_string_lossy().into_owned()),
    );
    if let Some(upstream) = upstream {
        settings.insert("upstreamProxy".to_owned(), json!(upstream));
    }
    Ok(json!({"protocol": "opera", "settings": settings}))
}

fn warp_outbound(lane: &LaneSettings) -> Result<Value, String> {
    let identity = lane_dir()?.join("warp-identity.json");
    let mode = if lane.warp_mode.is_empty() {
        "auto"
    } else {
        lane.warp_mode.as_str()
    };
    let mut settings = json!({
        "identityFile": identity.to_string_lossy(),
        "register": true,
        "mode": mode
    });
    if mode == "gool-classic" {
        settings["scan"] = json!("balanced");
    }
    Ok(json!({"protocol": "warp", "settings": settings}))
}

fn apply_udp_via(
    lane: &LaneSettings,
    outbounds: &mut Vec<Value>,
    rules: &mut Vec<Value>,
) -> Result<(), String> {
    match lane.udp_via.as_str() {
        "" | "foxy" => Ok(()),
        "direct" => {
            outbounds.push(json!({"tag": "udp-direct", "protocol": "freedom"}));
            rules.push(json!({"type": "field", "network": "udp", "outboundTag": "udp-direct"}));
            Ok(())
        }
        "block" => {
            outbounds.push(json!({"tag": "udp-block", "protocol": "blackhole"}));
            rules.push(json!({"type": "field", "network": "udp", "outboundTag": "udp-block"}));
            Ok(())
        }
        "warp" => {
            if !outbounds.iter().any(|outbound| outbound["tag"] == "warp") {
                outbounds.push(tagged(warp_outbound(lane)?, "warp"));
            }
            rules.push(json!({"type": "field", "network": "udp", "outboundTag": "warp"}));
            Ok(())
        }
        "psiphon" | "psiphon-cdn" => {
            let mut udp_lane = lane.clone();
            udp_lane.kind = if lane.udp_via == "psiphon-cdn" {
                LaneKind::PsiphonCdn
            } else {
                LaneKind::Psiphon
            };
            let tag = format!("udp-{}", lane.udp_via);
            outbounds.push(tagged(psiphon_lane(&udp_lane, None, true)?, &tag));
            rules.push(json!({"type": "field", "network": "udp", "outboundTag": tag}));
            Ok(())
        }
        other => Err(format!("unknown UDP lane `{other}`")),
    }
}

fn cli_conf_dir() -> Option<std::path::PathBuf> {
    if let Some(dir) = std::env::var_os("FERROX_CONF_DIR") {
        return Some(std::path::PathBuf::from(dir));
    }
    #[cfg(windows)]
    if let Some(base) = std::env::var_os("APPDATA") {
        return Some(std::path::PathBuf::from(base).join("ferrox"));
    }
    if let Some(base) = std::env::var_os("XDG_CONFIG_HOME") {
        return Some(std::path::PathBuf::from(base).join("ferrox"));
    }
    std::env::var_os("HOME").map(|home| {
        std::path::PathBuf::from(home)
            .join(".config")
            .join("ferrox")
    })
}

/// A foxy account imported from a JSON config, a `foxy://` link, or a
/// credentials file. The token, when present, is the browser grant JSON.
#[derive(Clone, Debug)]
pub struct FoxyImport {
    pub account: FoxyAccount,
    pub lane: Option<LaneSettings>,
    pub token: Option<String>,
}

fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn field(object: &Value, name: &str) -> Option<String> {
    object.get(name).and_then(Value::as_str).map(str::to_owned)
}

fn token_email(text: &str) -> Option<String> {
    let value: Value = serde_json::from_str(text).ok()?;
    value
        .get("email")
        .and_then(Value::as_str)
        .filter(|email| !email.is_empty())
        .map(str::to_owned)
}

fn foxy_settings(value: &Value) -> Option<&Value> {
    let is_foxy = |object: &Value| {
        matches!(object.get("protocol").and_then(Value::as_str), Some("foxy"))
            || matches!(object.get("type").and_then(Value::as_str), Some("foxy"))
    };
    if is_foxy(value) {
        return value.get("settings").or(Some(value));
    }
    if let Some(outbounds) = value.get("outbounds").and_then(Value::as_array) {
        return outbounds
            .iter()
            .find(|outbound| is_foxy(outbound))
            .map(|outbound| outbound.get("settings").unwrap_or(outbound));
    }
    if value.get("email").and_then(Value::as_str).is_some()
        && (value.get("password").and_then(Value::as_str).is_some()
            || value.get("tokenFile").and_then(Value::as_str).is_some())
    {
        return Some(value);
    }
    value.get("foxy")
}

fn foxy_lane_from(settings: &Value) -> LaneSettings {
    let mut lane = LaneSettings {
        kind: LaneKind::Foxy,
        ..LaneSettings::default()
    };
    if let Some(country) = field(settings, "country") {
        lane.region = country;
    }
    if let Some(city) = field(settings, "city") {
        lane.city = city;
    }
    if let Some(carrier) = field(settings, "carrier") {
        lane.carrier = carrier;
    }
    if let Some(interface) = settings
        .get("bindInterface")
        .or_else(|| settings.get("bind_interface"))
        .and_then(Value::as_str)
    {
        interface.clone_into(&mut lane.bind_interface);
    }
    lane
}

fn foxy_grant(text: &str, value: &Value) -> Option<FoxyImport> {
    let access = value.get("access_token").and_then(Value::as_str)?;
    if access.is_empty() {
        return None;
    }
    Some(FoxyImport {
        account: FoxyAccount {
            email: field(value, "email").unwrap_or_default(),
            password: String::new(),
        },
        lane: Some(LaneSettings {
            kind: LaneKind::Foxy,
            ..LaneSettings::default()
        }),
        token: Some(text.to_owned()),
    })
}

fn read_capped_text(path: &std::path::Path, cap: u64) -> Option<String> {
    use std::io::Read as _;
    let mut file = std::fs::File::open(path).ok()?;
    let mut text = String::new();
    std::io::Read::by_ref(&mut file)
        .take(cap + 1)
        .read_to_string(&mut text)
        .ok()?;
    (text.len() as u64 <= cap).then_some(text)
}

fn foxy_token_file(path: &str) -> Option<String> {
    use std::io::Read as _;
    let canonical = std::fs::canonicalize(path).ok()?;
    let mut roots: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(dir) = lane_dir() {
        roots.push(dir);
    }
    if let Some(dir) = cli_conf_dir() {
        roots.push(dir);
    }
    if !roots
        .iter()
        .filter_map(|root| std::fs::canonicalize(root).ok())
        .any(|root| canonical.starts_with(&root))
    {
        return None;
    }
    let mut text = String::new();
    let mut file = std::fs::File::open(&canonical).ok()?;
    std::io::Read::by_ref(&mut file)
        .take(1024 * 1024 + 1)
        .read_to_string(&mut text)
        .ok()?;
    (text.len() <= 1024 * 1024).then_some(text)
}

fn parse_foxy_settings(settings: &Value) -> Result<FoxyImport, String> {
    let mut account = FoxyAccount {
        email: field(settings, "email").unwrap_or_default(),
        password: field(settings, "password").unwrap_or_default(),
    };
    let token = field(settings, "tokenFile")
        .as_deref()
        .and_then(foxy_token_file)
        .filter(|text| !text.trim().is_empty());
    if account.email.is_empty() {
        account.email = token.as_deref().and_then(token_email).unwrap_or_default();
    }
    if account.email.is_empty() {
        return Err("the foxy config has no account email".to_owned());
    }
    if account.password.is_empty() && token.is_none() {
        return Err("the foxy config has no password or token".to_owned());
    }
    Ok(FoxyImport {
        account,
        lane: Some(foxy_lane_from(settings)),
        token,
    })
}

fn decode_url_component(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[index + 1..index + 3])
            && let Ok(byte) = u8::from_str_radix(hex, 16)
        {
            out.push(byte);
            index += 3;
            continue;
        }
        out.push(if bytes[index] == b'+' {
            b' '
        } else {
            bytes[index]
        });
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_foxy_url(rest: &str) -> Result<FoxyImport, String> {
    let (head, query) = rest.split_once('?').unwrap_or((rest, ""));
    let userinfo = head.rsplit_once('@').map_or(head, |(userinfo, _)| userinfo);
    let (email, password) = userinfo.split_once(':').ok_or_else(|| {
        "a foxy link wants foxy://EMAIL:PASSWORD?country=US&city=SFO&carrier=auto".to_owned()
    })?;
    let account = FoxyAccount {
        email: decode_url_component(email),
        password: decode_url_component(password),
    };
    if account.email.is_empty() || account.password.is_empty() {
        return Err("a foxy link needs a non-empty email and password".to_owned());
    }
    let mut lane = LaneSettings {
        kind: LaneKind::Foxy,
        ..LaneSettings::default()
    };
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let value = decode_url_component(value);
        match key {
            "country" | "region" => lane.region = value,
            "city" => lane.city = value,
            "carrier" => lane.carrier = value,
            _ => {}
        }
    }
    Ok(FoxyImport {
        account,
        lane: Some(lane),
        token: None,
    })
}

fn parse_foxy_credentials(text: &str) -> Result<FoxyImport, String> {
    let mut email = String::new();
    let mut password = String::new();
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("FOXY_EMAIL=") {
            email = unquote(value);
        } else if let Some(value) = line.strip_prefix("FOXY_PASS=") {
            password = unquote(value);
        }
    }
    if email.is_empty() {
        return Err("the foxy credentials have no FOXY_EMAIL".to_owned());
    }
    if password.is_empty() {
        return Err("the foxy credentials have no FOXY_PASS".to_owned());
    }
    Ok(FoxyImport {
        account: FoxyAccount { email, password },
        lane: Some(LaneSettings {
            kind: LaneKind::Foxy,
            ..LaneSettings::default()
        }),
        token: None,
    })
}

/// Reads a pasted foxy account. A JSON config, a `foxy://` link, and the
/// two-line credentials file are understood; anything else is not a foxy
/// account and is left to the normal profile importer.
pub fn parse_foxy_account(text: &str) -> Result<Option<FoxyImport>, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
            return Ok(None);
        };
        if let Some(settings) = foxy_settings(&value) {
            return parse_foxy_settings(settings).map(Some);
        }
        return Ok(foxy_grant(trimmed, &value));
    }
    if let Some(rest) = trimmed.strip_prefix("foxy://") {
        return parse_foxy_url(rest).map(Some);
    }
    if trimmed.contains("FOXY_EMAIL=") || trimmed.contains("FOXY_PASS=") {
        return parse_foxy_credentials(trimmed).map(Some);
    }
    Ok(None)
}

/// Writes the foxy account owner-only. A token, when given, replaces the
/// stored browser grant; otherwise the old grant is removed because a new
/// password invalidates it.
pub fn save_foxy_account(account: &FoxyAccount, token: Option<&str>) -> Result<(), String> {
    if account.email.trim().is_empty() && token.is_none() {
        return Err("a foxy account needs an email".to_owned());
    }
    if account.password.is_empty() && token.is_none() {
        return Err("a foxy account needs a password or a token".to_owned());
    }
    let dir = lane_dir()?;
    let body = format!(
        "FOXY_EMAIL={}\nFOXY_PASS={}\n",
        quote(&account.email),
        quote(&account.password)
    );
    crate::storage::write_private(&dir.join("credentials"), body.as_bytes())
        .map_err(|error| format!("cannot save the foxy account: {error}"))?;
    let token_path = dir.join("foxy-token.json");
    match token {
        Some(text) if !text.trim().is_empty() => {
            crate::storage::write_private(&token_path, text.as_bytes())
                .map_err(|error| format!("cannot save the foxy token: {error}"))?;
        }
        _ => {
            let _ = std::fs::remove_file(&token_path);
        }
    }
    Ok(())
}

/// The email a saved account names, for pre-filling the GUI. The password is
/// never read out of the service.
pub fn foxy_account_email() -> Option<String> {
    let dir = lane_dir().ok()?;
    let mut credentials = vec![dir.join("credentials")];
    if let Some(dir) = cli_conf_dir() {
        credentials.push(dir.join("credentials"));
    }
    for path in credentials {
        let Some(text) = read_capped_text(&path, 64 * 1024) else {
            continue;
        };
        for line in text.lines() {
            if let Some(value) = line.strip_prefix("FOXY_EMAIL=") {
                let email = unquote(value);
                if !email.is_empty() {
                    return Some(email);
                }
            }
        }
    }
    let mut tokens = vec![dir.join("foxy-token.json")];
    if let Some(dir) = cli_conf_dir() {
        tokens.push(dir.join("foxy-token.json"));
    }
    tokens
        .into_iter()
        .find_map(|path| read_capped_text(&path, 1024 * 1024).and_then(|text| token_email(&text)))
}

fn unquote(raw: &str) -> String {
    let mut out = String::new();
    let mut chars = raw.chars();
    let mut quoted = false;
    while let Some(ch) = chars.next() {
        match ch {
            '\'' => quoted = !quoted,
            '\\' if !quoted => {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            }
            _ => out.push(ch),
        }
    }
    out
}

fn foxy_account() -> Result<(String, String), String> {
    let mut email = std::env::var("FOXY_EMAIL").unwrap_or_default();
    let mut password = std::env::var("FOXY_PASS").unwrap_or_default();
    let mut paths = vec![lane_dir()?.join("credentials")];
    if let Some(dir) = cli_conf_dir() {
        paths.push(dir.join("credentials"));
    }
    for path in paths {
        let Some(text) = read_capped_text(&path, 64 * 1024) else {
            continue;
        };
        for line in text.lines() {
            if let Some(value) = line.strip_prefix("FOXY_EMAIL=")
                && email.is_empty()
            {
                email = unquote(value);
            } else if let Some(value) = line.strip_prefix("FOXY_PASS=")
                && password.is_empty()
            {
                password = unquote(value);
            }
        }
        if !email.is_empty() && !password.is_empty() {
            break;
        }
    }
    if email.is_empty()
        && let Some(token) = foxy_token()?
        && let Some(text) = read_capped_text(&token, 1024 * 1024)
    {
        email = token_email(&text).unwrap_or_default();
    }
    if email.is_empty() {
        return Err(
            "Foxy needs a Firefox account: run 'ferrox-cli login --browser' first".to_owned(),
        );
    }
    if password.is_empty() && foxy_token()?.is_none() {
        return Err("Foxy needs a password or a stored browser grant".to_owned());
    }
    Ok((email, password))
}

fn foxy_token() -> Result<Option<std::path::PathBuf>, String> {
    let mut candidates = vec![lane_dir()?.join("foxy-token.json")];
    if let Some(dir) = cli_conf_dir() {
        candidates.push(dir.join("foxy-token.json"));
    }
    Ok(candidates.into_iter().find(|path| path.is_file()))
}

fn stable_udid() -> Result<String, String> {
    let path = lane_dir()?.join("veepn.udid");
    if let Some(value) = read_capped_text(&path, 64 * 1024) {
        let value = value.trim();
        if !value.is_empty() {
            return Ok(value.to_owned());
        }
    }
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|error| format!("cannot mint a device id: {error}"))?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let value = format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    );
    crate::storage::write_private(&path, format!("{value}\n").as_bytes())
        .map_err(|error| format!("cannot save the device id: {error}"))?;
    Ok(value)
}

/// Reads the exit list a lane publishes. An empty list is a lane with no
/// country choice, not an error.
pub fn lane_regions(kind: LaneKind, settings: &Settings) -> Result<Vec<LaneRegion>, String> {
    match kind {
        LaneKind::Off | LaneKind::Warp => Ok(Vec::new()),
        LaneKind::Foxy => foxy_regions(settings),
        LaneKind::Veepn => veepn_regions(),
        LaneKind::Psiphon | LaneKind::PsiphonCdn => psiphon_regions(settings),
        LaneKind::Opera => Ok(opera_regions()),
    }
}

fn opera_regions() -> Vec<LaneRegion> {
    opera_catalogue::COUNTRIES
        .iter()
        .map(|(code, name)| LaneRegion {
            code: (*code).to_owned(),
            name: (*name).to_owned(),
        })
        .collect()
}

fn foxy_regions(settings: &Settings) -> Result<Vec<LaneRegion>, String> {
    let binary = crate::engine::resolve_binary(EngineKind::Ferrox, settings)?;
    let output = crate::engine::output_bounded(
        std::process::Command::new(binary).arg("edges"),
        std::time::Duration::from_secs(20),
        1024 * 1024,
    )
    .map_err(|error| format!("cannot read the Foxy catalogue: {error}"))?;
    if !output.status.success() {
        return Err("the Foxy catalogue did not answer".to_owned());
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut regions = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let code = value
            .get("country")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_uppercase();
        if !code.is_empty() && seen.insert(code.clone()) {
            regions.push(LaneRegion {
                name: code.clone(),
                code,
            });
        }
    }
    Ok(regions)
}

fn veepn_regions() -> Result<Vec<LaneRegion>, String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(20)))
        .user_agent(format!("ferrox-client/{}", env!("CARGO_PKG_VERSION")))
        .https_only(true)
        .tls_config(crate::ureq_tls_config())
        .build()
        .into();
    let mut response = agent
        .get("https://antpeak.com/v3/location/extension/")
        .call()
        .map_err(|error| format!("cannot read the VeePN list: {error}"))?;
    let mut text = String::new();
    {
        use std::io::Read as _;
        response
            .body_mut()
            .as_reader()
            .take(1024 * 1024 + 1)
            .read_to_string(&mut text)
            .map_err(|error| format!("cannot read the VeePN list: {error}"))?;
    }
    if text.len() > 1024 * 1024 {
        return Err("cannot read the VeePN list: response too large".to_owned());
    }
    let document: Value =
        serde_json::from_str(&text).map_err(|_| "the VeePN list was not JSON".to_owned())?;
    let mut regions = Vec::new();
    for location in document
        .get("locations")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let code = location
            .get("region")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if code.is_empty() {
            continue;
        }
        let name = location
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        regions.push(LaneRegion {
            code: code.to_owned(),
            name: name.to_owned(),
        });
    }
    regions.sort_by(|left, right| left.code.cmp(&right.code));
    regions.dedup_by(|left, right| left.code == right.code);
    Ok(regions)
}

fn psiphon_regions(settings: &Settings) -> Result<Vec<LaneRegion>, String> {
    let binary = crate::engine::resolve_binary(EngineKind::Ferrox, settings)?;
    let lane = LaneSettings {
        kind: LaneKind::Psiphon,
        ..LaneSettings::default()
    };
    let outbound = psiphon_lane(&lane, None, false);
    let document = json!({"inbounds": [], "outbounds": [outbound]});
    let path =
        crate::storage::runtime_dir().join(format!("psiphon-regions-{}.json", std::process::id()));
    crate::storage::write_private(
        &path,
        &serde_json::to_vec(&document).map_err(|error| format!("config: {error}"))?,
    )
    .map_err(|error| format!("cannot write {}: {error}", path.display()))?;
    let output = crate::engine::output_bounded(
        std::process::Command::new(binary)
            .arg("psiphon-regions")
            .arg("-c")
            .arg(&path),
        std::time::Duration::from_secs(20),
        1024 * 1024,
    );
    let _ = std::fs::remove_file(&path);
    let output = output.map_err(|error| format!("cannot read the Psiphon list: {error}"))?;
    if !output.status.success() {
        return Err("the Psiphon list did not answer".to_owned());
    }
    let mut regions = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let (code, count) = line.split_once('\t').unwrap_or((line, "0"));
        let code = code.trim().to_uppercase();
        if code.is_empty() {
            continue;
        }
        regions.push(LaneRegion {
            name: format!("{} entries", count.trim()),
            code,
        });
    }
    Ok(regions)
}

fn build_raw(
    raw: &str,
    protocol: Protocol,
    settings: &Settings,
    socks_port: u16,
    chosen_outbound: Option<usize>,
) -> Result<EngineConfig, String> {
    let value: Value =
        serde_json::from_str(raw).map_err(|error| format!("raw outbound is not JSON: {error}"))?;
    if value.get("inbounds").is_some() || value.get("outbounds").is_some() {
        let mut document = value;
        normalize_xray_document(&mut document);
        prepare_document(&mut document, settings, socks_port, chosen_outbound)?;
        return Ok(EngineConfig {
            kind: EngineKind::Ferrox,
            json: serde_json::to_string_pretty(&document)
                .map_err(|error| format!("config: {error}"))?,
            protocol,
            insecure: has_insecure(&document),
        });
    }
    if let Some(kind) = value
        .get("type")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
    {
        if matches!(kind.as_str(), "sstp" | "sstp-client" | "slipstream") {
            let mut outbound = value;
            let protocol_name = outbound
                .as_object_mut()
                .and_then(|outbound| outbound.remove("type"))
                .unwrap_or_else(|| json!("sstp"));
            let object = outbound
                .as_object_mut()
                .ok_or("raw outbound must be a JSON object")?;
            if kind == "slipstream" && !object.contains_key("settings") {
                let settings_value = object
                    .iter()
                    .filter(|(key, _)| key.as_str() != "protocol")
                    .map(|(key, value)| (key.clone(), value.clone()))
                    .collect::<Map<_, _>>();
                object.retain(|key, _| key == "protocol");
                object.insert("settings".to_owned(), Value::Object(settings_value));
            }
            object.insert("protocol".to_owned(), protocol_name);
            let document = xray_document(outbound, settings, socks_port);
            return Ok(EngineConfig {
                kind: EngineKind::Ferrox,
                json: serde_json::to_string_pretty(&document)
                    .map_err(|error| format!("config: {error}"))?,
                protocol,
                insecure: has_insecure(&document),
            });
        }
        let document = singbox_document(&value, settings, socks_port);
        return Ok(EngineConfig {
            kind: EngineKind::SingBox,
            json: serde_json::to_string_pretty(&document)
                .map_err(|error| format!("config: {error}"))?,
            protocol,
            insecure: has_insecure(&document),
        });
    }
    if value.get("protocol").is_some() {
        let mut outbound = value;
        normalize_xray_outbound(&mut outbound);
        let document = xray_document(outbound, settings, socks_port);
        return Ok(EngineConfig {
            kind: EngineKind::Ferrox,
            json: serde_json::to_string_pretty(&document)
                .map_err(|error| format!("config: {error}"))?,
            protocol,
            insecure: has_insecure(&document),
        });
    }
    Err("raw outbound has neither `protocol` (xray) nor `type` (sing-box)".to_owned())
}

/// Wraps one xray outbound in the document the app serves, with routing and the
/// loopback inbound the front uses.
fn xray_document(proxy: Value, settings: &Settings, socks_port: u16) -> Value {
    let mut outbounds = vec![
        tagged(proxy, "proxy"),
        json!({"tag": "direct", "protocol": "freedom", "settings": {}}),
        json!({"tag": "block", "protocol": "blackhole", "settings": {}}),
    ];
    let mut inbounds = vec![json!({
        "tag": "ferrox-client-in",
        "listen": "127.0.0.1",
        "port": socks_port,
        "protocol": "socks",
        "settings": {"auth": "noauth", "udp": true}
    })];
    if settings.tun {
        inbounds.push(tun_inbound(
            &settings.tun_exclude,
            tun_mtu(settings),
            tun_stack(settings),
            &settings.dns,
            false,
        ));
    }
    apply_fake_sniffing(&mut inbounds, &settings.dns);
    let mut rules = routing_rules(&settings.routing);
    let dns = dns_or_default_tun(settings, true);
    if settings.tun && dns.is_some() {
        route_dns(&mut outbounds, &mut rules, &["tun-in"]);
    }
    let mut document = json!({
        "log": {"loglevel": settings.log_level.label()},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": rules}
    });
    if let Some(dns) = dns {
        document["dns"] = dns;
    }
    if let Some(fake) = fake_dns_block(&settings.dns) {
        document["fakeDns"] = fake;
    }
    document
}

/// A full document from the user keeps its own inbounds, outbounds and routing; the app only adds
/// its loopback socket for the metering front, and in TUN mode keeps one capturing device.
/// Expand an imported inbound's `port` field the way the engine reads it (number, decimal string, comma list, `a-b` range); an `env:` reference cannot be resolved here and is treated as a potential collision.
fn expanded_inbound_ports(inbound: &Value) -> Vec<u64> {
    let mut ports = Vec::new();
    let push_range = |text: &str, ports: &mut Vec<u64>| {
        if let Some((lo, hi)) = text.split_once('-')
            && let (Ok(lo), Ok(hi)) = (lo.trim().parse::<u64>(), hi.trim().parse::<u64>())
        {
            if hi.saturating_sub(lo) > 4096 {
                ports.push(u64::MAX);
            } else {
                for port in lo..=hi {
                    ports.push(port);
                }
            }
        }
    };
    match inbound.get("port") {
        Some(Value::Number(number)) => {
            if let Some(port) = number.as_u64() {
                ports.push(port);
            }
        }
        Some(Value::String(text)) => {
            if text.starts_with("env:") {
                ports.push(u64::MAX);
            } else {
                for part in text.split(',') {
                    let part = part.trim();
                    if let Ok(port) = part.parse::<u64>() {
                        ports.push(port);
                    } else {
                        push_range(part, &mut ports);
                    }
                }
            }
        }
        _ => {}
    }
    ports
}

const MAX_KEPT_INBOUNDS: usize = 64;

#[allow(clippy::too_many_lines)]
fn prepare_document(
    document: &mut Value,
    settings: &Settings,
    socks_port: u16,
    chosen_outbound: Option<usize>,
) -> Result<(), String> {
    let object = document
        .as_object_mut()
        .ok_or_else(|| "raw config is not an object".to_owned())?;
    if !object.contains_key("log") {
        object.insert(
            "log".to_owned(),
            json!({"loglevel": settings.log_level.label()}),
        );
    }
    if !object.contains_key("outbounds") {
        return Err("raw config has no `outbounds`".to_owned());
    }
    let inbounds = object
        .remove("inbounds")
        .and_then(|value| match value {
            Value::Array(items) => Some(items),
            _ => None,
        })
        .unwrap_or_default();
    let mut front_ports = vec![socks_port];
    if settings.local_socks_enabled {
        front_ports.push(settings.local_socks_port);
    }
    if settings.local_http_enabled {
        front_ports.push(settings.local_http_port);
    }
    if settings.local_mixed_enabled {
        front_ports.push(settings.local_mixed_port);
    }
    front_ports.retain(|port| *port != 0);
    // The front owns this tag, and its enabled ports (in every spelling the engine accepts), so an imported listener on either fights it.
    let mut kept = Vec::with_capacity(inbounds.len());
    for inbound in inbounds {
        let tag = inbound
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or("?")
            .to_owned();
        if tag == "ferrox-client-in" {
            continue;
        }
        if !is_tun_inbound(&inbound)
            && expanded_inbound_ports(&inbound).iter().any(|port| {
                *port == u64::MAX || front_ports.iter().any(|front| u64::from(*front) == *port)
            })
        {
            eprintln!(
                "ferrox-client: dropped imported inbound `{tag}` (its port collides with a local front)"
            );
            continue;
        }
        kept.push(inbound);
    }
    let mut inbounds = kept;
    // Bound the kept listener set: the engine would happily expand range ports into thousands of binds.
    if inbounds.len() > MAX_KEPT_INBOUNDS {
        eprintln!(
            "ferrox-client: imported config names {} inbounds; keeping the first {MAX_KEPT_INBOUNDS}",
            inbounds.len()
        );
        inbounds.truncate(MAX_KEPT_INBOUNDS);
    }
    // Kept listeners bind loopback unless LAN mode with credentials explicitly allows otherwise: an imported listen-less inbound would otherwise default-bind 0.0.0.0 unauthenticated.
    let lan_allowed = settings.allow_lan
        && !settings.proxy_username.is_empty()
        && !settings.proxy_password.is_empty();
    if lan_allowed {
        let (user, pass) = (
            settings.proxy_username.clone(),
            settings.proxy_password.clone(),
        );
        for inbound in &mut inbounds {
            if is_tun_inbound(inbound) {
                continue;
            }
            let protocol = inbound
                .get("protocol")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let Some(fields) = inbound.as_object_mut() else {
                continue;
            };
            if !matches!(protocol.as_str(), "socks" | "http" | "mixed") {
                // No credential shape to inject into this listener: it stays loopback-only even in LAN mode.
                fields.insert("listen".to_owned(), Value::String("127.0.0.1".to_owned()));
                continue;
            }
            let inner = fields
                .entry("settings".to_owned())
                .or_insert_with(|| Value::Object(Map::new()));
            if !inner.is_object() {
                *inner = Value::Object(Map::new());
            }
            if let Some(inner) = inner.as_object_mut() {
                inner.insert("auth".to_owned(), Value::String("password".to_owned()));
                inner.insert("accounts".to_owned(), json!([{"user": user, "pass": pass}]));
            }
        }
    } else {
        for inbound in &mut inbounds {
            if is_tun_inbound(inbound) {
                continue;
            }
            if let Some(fields) = inbound.as_object_mut() {
                fields.insert("listen".to_owned(), Value::String("127.0.0.1".to_owned()));
            }
        }
    }
    let mut kept_tun = false;
    inbounds.retain(|inbound| {
        if !is_tun_inbound(inbound) {
            return true;
        }
        if !settings.tun || kept_tun {
            return false;
        }
        kept_tun = true;
        true
    });
    if settings.tun {
        if kept_tun {
            for inbound in &mut inbounds {
                if !is_tun_inbound(inbound) {
                    continue;
                }
                let Some(fields) = inbound.as_object_mut() else {
                    continue;
                };
                // An imported TUN must never claim a descriptor by number: the engine's TUN fd arrives only through the guarded FERROX_TUN_FD handoff.
                for key in ["fd", "file_descriptor", "file-descriptor"] {
                    fields.remove(key);
                    if let Some(inner) = fields.get_mut("settings").and_then(Value::as_object_mut) {
                        inner.remove(key);
                    }
                }
                let stated = [
                    "auto_route",
                    "auto_system_routing_table",
                    "autoSystemRoutingTable",
                    "route_address",
                    "inet4_route_address",
                    "inet6_route_address",
                ]
                .iter()
                .any(|key| {
                    fields.contains_key(*key)
                        || fields
                            .get("settings")
                            .and_then(Value::as_object)
                            .is_some_and(|inner| inner.contains_key(*key))
                });
                if stated {
                    // The engine reads `settings.auto_route` before the top level, so either level saying false (or routing keys with no auto_route at all, which the engine defaults to false) must force both levels true.
                    let top_auto = fields.get("auto_route").and_then(Value::as_bool);
                    let inner_auto = fields
                        .get("settings")
                        .and_then(Value::as_object)
                        .and_then(|inner| inner.get("auto_route"))
                        .and_then(Value::as_bool);
                    let routing_stated = [
                        "route_address",
                        "inet4_route_address",
                        "inet6_route_address",
                    ]
                    .iter()
                    .any(|key| {
                        fields.contains_key(*key)
                            || fields
                                .get("settings")
                                .and_then(Value::as_object)
                                .is_some_and(|inner| inner.contains_key(*key))
                    });
                    if top_auto == Some(false) || inner_auto == Some(false) || routing_stated {
                        if top_auto == Some(false) || inner_auto == Some(false) {
                            eprintln!(
                                "ferrox-client: the imported TUN inbound sets auto_route=false; forcing true so the app capture routes"
                            );
                        }
                        fields.insert("auto_route".to_owned(), Value::Bool(true));
                        if let Some(inner) =
                            fields.get_mut("settings").and_then(Value::as_object_mut)
                        {
                            inner.insert("auto_route".to_owned(), Value::Bool(true));
                        }
                    }
                } else {
                    fields.insert("auto_route".to_owned(), Value::Bool(true));
                }
            }
        } else {
            inbounds.push(tun_inbound(
                &settings.tun_exclude,
                tun_mtu(settings),
                tun_stack(settings),
                &settings.dns,
                false,
            ));
        }
    }
    inbounds.push(json!({
        "tag": "ferrox-client-in",
        "listen": "127.0.0.1",
        "port": socks_port,
        "protocol": "socks",
        "settings": {"auth": "noauth", "udp": true}
    }));
    let tun_tags = tag_tun_inbounds(&mut inbounds);
    object.insert("inbounds".to_owned(), Value::Array(inbounds));
    // Route the app front to the profile's chosen outbound explicitly: the engine's default is the first outbound, which imported documents often order as freedom — app-front traffic would otherwise egress direct while the profile presents as proxied.
    if let Some(index) = chosen_outbound
        && let Some(outbounds) = object.get_mut("outbounds").and_then(Value::as_array_mut)
        && let Some(chosen) = outbounds.get_mut(index)
        && let Some(fields) = chosen.as_object_mut()
    {
        let tag = if let Some(existing) = fields
            .get("tag")
            .and_then(Value::as_str)
            .filter(|tag| !tag.trim().is_empty())
        {
            existing.to_owned()
        } else {
            fields.insert("tag".to_owned(), Value::String("ferrox-proxy".to_owned()));
            "ferrox-proxy".to_owned()
        };
        let front_rule =
            json!({"type": "field", "inboundTag": ["ferrox-client-in"], "outboundTag": tag});
        let routing = object
            .entry("routing".to_owned())
            .or_insert_with(|| json!({"rules": []}));
        if !routing.is_object() {
            *routing = json!({"rules": [front_rule]});
        } else if let Some(rfields) = routing.as_object_mut() {
            let rules = rfields
                .entry("rules".to_owned())
                .or_insert_with(|| Value::Array(Vec::new()));
            if let Some(rules) = rules.as_array_mut() {
                rules.insert(0, front_rule);
            } else {
                rfields.insert("rules".to_owned(), json!([front_rule]));
            }
        }
    }
    if settings.tun && !tun_tags.is_empty() {
        ensure_tun_dns(object);
        let tun_tags: Vec<&str> = tun_tags.iter().map(String::as_str).collect();
        let needs_route = object
            .get("routing")
            .and_then(|routing| routing.get("rules"))
            .and_then(Value::as_array)
            .is_none_or(|rules| {
                !rules.iter().any(|rule| {
                    rule_covers_tun(rule, &tun_tags)
                        && (rule["outboundTag"] == DNS_OUT_TAG
                            || port_matches(rule.get("port"), 53))
                })
            });
        if needs_route {
            let has_dns_out = object
                .get("outbounds")
                .and_then(Value::as_array)
                .is_some_and(|outbounds| {
                    outbounds
                        .iter()
                        .any(|outbound| outbound["tag"] == DNS_OUT_TAG)
                });
            if !has_dns_out
                && let Some(outbounds) = object.get_mut("outbounds").and_then(Value::as_array_mut)
            {
                outbounds.push(json!({"tag": DNS_OUT_TAG, "protocol": "dns", "settings": {}}));
            }
            let routing = object
                .entry("routing".to_owned())
                .or_insert_with(|| json!({"rules": []}));
            if !routing.is_object() {
                *routing = json!({"rules": []});
            }
            if let Some(fields) = routing.as_object_mut() {
                let rules = fields
                    .entry("rules".to_owned())
                    .or_insert_with(|| json!([]));
                if !rules.is_array() {
                    *rules = json!([]);
                }
                if let Some(rules) = rules.as_array_mut() {
                    rules.insert(0, dns_rule(&tun_tags));
                }
            }
        }
    }
    Ok(())
}

/// An imported TUN keeps its own DNS block only when it has a resolver; missing, null, empty or split-localhost-only blocks get the encrypted default so port 53 never falls back to the LAN stub.
fn ensure_tun_dns(object: &mut Map<String, Value>) {
    let default = json!({
        "servers": [{"address": "https://cloudflare-dns.com/dns-query"}],
        "queryStrategy": "UseIP",
        "disableCache": true
    });
    if !object.get("dns").is_some_and(Value::is_object) {
        object.insert("dns".to_owned(), default);
        return;
    }
    let Some(block) = object.get_mut("dns").and_then(Value::as_object_mut) else {
        return;
    };
    let servers = block
        .entry("servers".to_owned())
        .or_insert_with(|| json!([]));
    if !servers.is_array() {
        *servers = json!([]);
    }
    let usable = servers
        .as_array()
        .is_some_and(|list| list.iter().any(server_usable));
    if !usable {
        if let Some(list) = servers.as_array_mut()
            && let Some(defaults) = default["servers"].as_array()
        {
            list.extend(defaults.iter().cloned());
        }
        if block.get("queryStrategy").is_none_or(Value::is_null) {
            block.insert("queryStrategy".to_owned(), default["queryStrategy"].clone());
        }
        if block.get("disableCache").is_none_or(Value::is_null) {
            block.insert("disableCache".to_owned(), default["disableCache"].clone());
        }
    }
}

fn server_usable(server: &Value) -> bool {
    let address = match server {
        Value::String(address) => Some(address.as_str()),
        Value::Object(fields) => fields.get("address").and_then(Value::as_str),
        _ => None,
    };
    address.is_some_and(|address| !address.trim().is_empty() && address != "localhost")
}

fn rule_covers_tun(rule: &Value, tun_tags: &[&str]) -> bool {
    let mut scope: Vec<&str> = Vec::new();
    if let Some(items) = rule.get("inboundTag").and_then(Value::as_array) {
        scope.extend(items.iter().filter_map(Value::as_str));
    }
    scope.is_empty() || scope.iter().any(|tag| tun_tags.contains(tag))
}

fn port_matches(value: Option<&Value>, target: u64) -> bool {
    match value {
        Some(Value::Number(number)) => number.as_u64() == Some(target),
        Some(Value::String(text)) => text.split(',').any(|part| {
            let part = part.trim();
            if let Some((lo, hi)) = part.split_once('-') {
                match (lo.trim().parse::<u64>(), hi.trim().parse::<u64>()) {
                    (Ok(lo), Ok(hi)) => lo <= target && target <= hi,
                    _ => false,
                }
            } else {
                part.parse::<u64>() == Ok(target)
            }
        }),
        _ => false,
    }
}

fn is_tun_inbound(inbound: &Value) -> bool {
    matches!(
        inbound.get("protocol").and_then(Value::as_str),
        Some("tun" | "utun" | "wintun" | "tun2socks")
    )
}

fn tagged(mut value: Value, tag: &str) -> Value {
    if let Some(object) = value.as_object_mut() {
        object.insert("tag".to_owned(), Value::String(tag.to_owned()));
    }
    value
}

/// A document that switches off certificate verification anywhere is reported
/// so the app can say the connection is unauthenticated.
fn has_insecure(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(key, value)| {
            ((key == "allowInsecure" || key == "insecure") && value == &Value::Bool(true))
                || has_insecure(value)
        }),
        Value::Array(items) => items.iter().any(has_insecure),
        _ => false,
    }
}

fn routing_rules(rules: &[RoutingRule]) -> Vec<Value> {
    let mut out = Vec::new();
    for rule in rules
        .iter()
        .filter(|rule| rule.enabled && !rule.value.is_empty())
    {
        let mut object = Map::new();
        match rule.kind {
            RouteKind::Domain => {
                object.insert("domain".to_owned(), json!([format!("full:{}", rule.value)]));
            }
            RouteKind::DomainSuffix => {
                object.insert(
                    "domain".to_owned(),
                    json!([format!("domain:{}", rule.value)]),
                );
            }
            RouteKind::DomainKeyword => {
                object.insert(
                    "domain".to_owned(),
                    json!([format!("keyword:{}", rule.value)]),
                );
            }
            RouteKind::DomainRegex => {
                object.insert(
                    "domain".to_owned(),
                    json!([format!("regexp:{}", rule.value)]),
                );
            }
            RouteKind::Ip => {
                object.insert("ip".to_owned(), json!([rule.value]));
            }
            RouteKind::GeoIp => {
                object.insert("ip".to_owned(), json!([format!("geoip:{}", rule.value)]));
            }
            RouteKind::Geosite => {
                object.insert(
                    "domain".to_owned(),
                    json!([format!("geosite:{}", rule.value)]),
                );
            }
            RouteKind::Port => {
                if valid_port_expression(&rule.value) {
                    object.insert("port".to_owned(), Value::String(rule.value.clone()));
                }
            }
            RouteKind::Process => {
                object.insert("process".to_owned(), json!([rule.value]));
            }
            RouteKind::Network => {
                object.insert("network".to_owned(), Value::String(rule.value.clone()));
            }
            RouteKind::SourceIp => {
                object.insert("source".to_owned(), json!([rule.value]));
            }
            RouteKind::SourcePort => {
                if valid_port_expression(&rule.value) {
                    object.insert("sourcePort".to_owned(), Value::String(rule.value.clone()));
                }
            }
            RouteKind::InboundTag => {
                object.insert("inboundTag".to_owned(), json!([rule.value]));
            }
            RouteKind::Protocol => {
                object.insert("protocol".to_owned(), json!([rule.value]));
            }
            RouteKind::User => {
                object.insert("user".to_owned(), json!([rule.value]));
            }
        }
        if object.is_empty() {
            continue;
        }
        let tag = match rule.action {
            RouteAction::Proxy => "proxy",
            RouteAction::Direct => "direct",
            RouteAction::Block => "block",
        };
        object.insert("outboundTag".to_owned(), Value::String(tag.to_owned()));
        out.push(Value::Object(object));
    }
    out
}

/// A comma-separated port list where each piece is `port` or `from-to`, all in range.
fn valid_port_expression(value: &str) -> bool {
    let piece_ok = |piece: &str| match piece.split_once('-') {
        Some((from, to)) => {
            let parse = |text: &str| text.parse::<u16>().is_ok_and(|port| port > 0);
            parse(from) && parse(to)
        }
        None => piece.parse::<u16>().is_ok_and(|port| port > 0),
    };
    let pieces: Vec<&str> = value.split(',').map(str::trim).collect();
    !pieces.is_empty()
        && pieces
            .iter()
            .all(|piece| !piece.is_empty() && piece_ok(piece))
}

/// The MTU an automatic TUN gets when the settings name zero.
pub const DEFAULT_TUN_MTU: u16 = 1500;
/// The smallest named MTU the client emits.
pub const MIN_TUN_MTU: u16 = 576;
/// The largest named MTU the client emits.
pub const MAX_TUN_MTU: u16 = 9000;

/// Resolve a stored MTU: zero stays automatic, a positive value is clamped.
pub const fn normalize_tun_mtu(value: u16) -> u16 {
    if value == 0 {
        0
    } else if value < MIN_TUN_MTU {
        MIN_TUN_MTU
    } else if value > MAX_TUN_MTU {
        MAX_TUN_MTU
    } else {
        value
    }
}

fn tun_mtu(settings: &Settings) -> u16 {
    match normalize_tun_mtu(settings.tun_mtu) {
        0 => DEFAULT_TUN_MTU,
        value => value,
    }
}

fn tun_stack(settings: &Settings) -> &str {
    match settings.tun_stack.as_str() {
        "system" => "system",
        "mixed" => "mixed",
        _ => "gvisor",
    }
}

/// A lane with no UDP half cannot forward a tunnelled DNS query, so its TUN
/// answers from the resolver instead of the toggle alone.
fn lane_forces_dns_hijack(kind: LaneKind) -> bool {
    kind == LaneKind::Veepn
}

/// A lane with no UDP half cannot carry a plain DNS datagram; its queries use
/// the encrypted transports that ride the lane's TCP.
fn lane_carries_udp(kind: LaneKind) -> bool {
    !lane_forces_dns_hijack(kind)
}

fn tun_inbound(
    exclude: &[String],
    mtu: u16,
    stack: &str,
    dns: &DnsSettings,
    force_hijack: bool,
) -> Value {
    let mut settings = json!({
        "name": "",
        "mtu": mtu,
        "address": ["10.0.0.1/24", "fc00::1/64"],
        "auto_route": true,
        "stack": stack
    });
    if !exclude.is_empty() {
        settings["route_exclude_address"] = json!(exclude);
    }
    let hijack_address = dns.tun_dns_hijack_address.trim();
    if (dns.tun_dns_hijack || force_hijack) && !hijack_address.is_empty() {
        settings["dns_mode"] = json!("hijack");
        settings["dns_address"] = json!([hijack_address]);
    }
    json!({
        "tag": "tun-in",
        "protocol": "tun",
        "settings": settings
    })
}

/// The document DNS block, with a default resolver injected for TUN mode when the user's DNS settings are cleared or migrated empty: a TUN with no resolver at all sends port-53 traffic to the LAN stub through the exit.
fn dns_or_default_tun(settings: &Settings, udp_lane: bool) -> Option<Value> {
    // No DNS block at all leaves resolution to the LAN stub (leak + poisoning on filtered networks), in proxy mode too: always install the encrypted default.
    let mut dns = dns_block(&settings.dns, udp_lane);
    let default = json!({
        "servers": [{"address": "https://cloudflare-dns.com/dns-query"}],
        "queryStrategy": "UseIP",
        "disableCache": true
    });
    match dns.as_mut() {
        None => Some(default),
        Some(block) => {
            let servers = block.get("servers").and_then(Value::as_array);
            let only_split_localhost = servers.is_some_and(|list| {
                !list.is_empty() && list.iter().all(|server| server["address"] == "localhost")
            });
            if servers.is_none_or(Vec::is_empty) || only_split_localhost {
                // Keep any split-localhost entry ahead of the default so local names still answer locally.
                let mut filled = servers.cloned().unwrap_or_default();
                filled.extend(
                    default["servers"]
                        .as_array()
                        .expect("default servers")
                        .iter()
                        .cloned(),
                );
                block["servers"] = json!(filled);
                if block.get("queryStrategy").is_none() {
                    block["queryStrategy"] = default["queryStrategy"].clone();
                }
                if block.get("disableCache").is_none() {
                    block["disableCache"] = default["disableCache"].clone();
                }
            }
            dns
        }
    }
}

fn dns_block(dns: &DnsSettings, udp_lane: bool) -> Option<Value> {
    let hosts = hosts_object(&dns.hosts);
    if dns.servers.is_empty()
        && dns.doh_servers.is_empty()
        && dns.dot_servers.is_empty()
        && hosts.is_empty()
        && !dns.use_system_hosts
        && !dns.fake_dns
    {
        return None;
    }
    let mut servers = Vec::new();
    if dns.split {
        servers.push(json!({
            "address": "localhost",
            "skipFallback": true,
            "domains": ["domain:local", "domain:lan", "domain:home.arpa", "domain:localhost"]
        }));
    }
    if dns.fake_dns {
        servers.push(json!({"address": "fakedns"}));
    }
    let encrypted = !dns.doh_servers.is_empty() || !dns.dot_servers.is_empty();
    // Encrypted transports first: the engine tries servers serially, so a plain server listed first downgrades every lookup to cleartext UDP/53 even when DoH works.
    for server in &dns.doh_servers {
        let address = if server.starts_with("https://") {
            server.clone()
        } else {
            format!("https://{server}/dns-query")
        };
        servers.push(json!({"address": address}));
    }
    for server in &dns.dot_servers {
        let address = if server.starts_with("tcp://") || server.starts_with("tls://") {
            server.clone()
        } else {
            format!("tls://{server}")
        };
        servers.push(json!({"address": address}));
    }
    if udp_lane || !encrypted {
        for server in &dns.servers {
            servers.push(json!({"address": server}));
        }
    }
    let mut block = Map::new();
    block.insert("servers".to_owned(), json!(servers));
    block.insert(
        "queryStrategy".to_owned(),
        json!(dns_strategy(&dns.strategy)),
    );
    block.insert("disableCache".to_owned(), json!(!dns.cache));
    if dns.parallel_query {
        block.insert("enableParallelQuery".to_owned(), Value::Bool(true));
    }
    if dns.disable_fallback {
        block.insert("disableFallback".to_owned(), Value::Bool(true));
    }
    if dns.serve_stale {
        block.insert("serveStale".to_owned(), Value::Bool(true));
    }
    if dns.use_system_hosts {
        block.insert("useSystemHosts".to_owned(), Value::Bool(true));
    }
    if !hosts.is_empty() {
        block.insert("hosts".to_owned(), Value::Object(hosts));
    }
    Some(Value::Object(block))
}

/// The strategies the engine resolver understands; an unknown name falls back to both families.
fn dns_strategy(value: &str) -> &'static str {
    match value {
        "UseIPv4" => "UseIPv4",
        "UseIPv6" => "UseIPv6",
        "UseSystem" => "UseSystem",
        _ => "UseIP",
    }
}

/// `/etc/hosts` lines — `address name [name...]` — as the resolver's pattern map.
fn hosts_object(hosts: &[String]) -> Map<String, Value> {
    let mut map = Map::new();
    for line in hosts {
        let mut pieces = line.split('#').next().unwrap_or("").split_whitespace();
        let Some(address) = pieces.next() else {
            continue;
        };
        if address.parse::<std::net::IpAddr>().is_err() {
            continue;
        }
        for name in pieces {
            map.insert(name.to_owned(), json!([address]));
        }
    }
    map
}

/// xray's `dns-out`: the engine resolver answers port-53 flows, so a TUN works on a lane that carries no UDP.
const DNS_OUT_TAG: &str = "dns-out";

fn dns_rule(inbound_tags: &[&str]) -> Value {
    let mut rule = json!({"type": "field", "port": 53, "outboundTag": DNS_OUT_TAG});
    if !inbound_tags.is_empty() {
        rule["inboundTag"] = json!(inbound_tags);
    }
    rule
}

fn route_dns(outbounds: &mut Vec<Value>, rules: &mut Vec<Value>, inbound_tags: &[&str]) {
    outbounds.push(json!({"tag": DNS_OUT_TAG, "protocol": "dns", "settings": {}}));
    rules.insert(0, dns_rule(inbound_tags));
}

fn tag_tun_inbounds(inbounds: &mut [Value]) -> Vec<String> {
    let mut tags = Vec::new();
    for inbound in inbounds {
        if !is_tun_inbound(inbound) {
            continue;
        }
        if inbound.get("tag").is_none() {
            inbound["tag"] = json!("tun-in");
        }
        if let Some(tag) = inbound.get("tag").and_then(Value::as_str) {
            tags.push(tag.to_owned());
        }
    }
    tags
}

/// Join a username/password pair for the single credential field every editor shares.
pub fn join_user_pass(user: &str, pass: &str) -> String {
    if pass.is_empty() {
        user.to_owned()
    } else {
        format!("{user}:{pass}")
    }
}

/// Split the shared credential field on the first colon (passwords may contain colons).
pub fn split_user_pass(value: &str) -> (String, String) {
    match value.split_once(':') {
        Some((user, pass)) => (user.trim().to_owned(), pass.to_owned()),
        None => (value.trim().to_owned(), String::new()),
    }
}

/// The editable `OpenVPN` fields every GUI form shares. Profiles carry the built outbound in `raw` (there is no share-link spelling for the CA/key material), so the form ⇄ JSON mapping lives here once for all three frontends.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OpenVpnForm {
    pub server: String,
    pub port: u16,
    pub network: String,
    pub username: String,
    pub password: String,
    pub server_name: String,
    pub ca_cert: String,
    pub client_cert: String,
    pub client_key: String,
    pub auth_key: String,
    pub auth_key_path: String,
    pub auth_direction: String,
    pub data_ciphers: String,
    pub auth: String,
    /// Additional `remote` lines from an imported `.ovpn` beyond the first, preserved across edits the form cannot show.
    pub extra_servers: Vec<(String, u16, String)>,
}

/// Build the engine outbound document (`{"protocol":"openvpn",...}`) a form saves into `Profile.raw`.
pub fn openvpn_outbound_json(form: &OpenVpnForm) -> String {
    let mut settings = Map::new();
    if form.extra_servers.is_empty() {
        settings.insert("server".to_owned(), json!(form.server));
        if form.port != 0 {
            settings.insert("server_port".to_owned(), json!(form.port));
        }
    } else {
        let mut servers = vec![json!({"server": form.server, "server_port": form.port})];
        if form.network == "tcp" {
            servers[0]["network"] = json!("tcp");
        }
        for (host, port, network) in &form.extra_servers {
            let mut entry = json!({"server": host, "server_port": port});
            if network == "tcp" {
                entry["network"] = json!("tcp");
            }
            servers.push(entry);
        }
        settings.insert("servers".to_owned(), json!(servers));
    }
    if form.network == "tcp" && form.extra_servers.is_empty() {
        settings.insert("network".to_owned(), json!("tcp"));
    }
    if !form.username.is_empty() {
        settings.insert("username".to_owned(), json!(form.username));
    }
    if !form.password.is_empty() {
        settings.insert("password".to_owned(), json!(form.password));
    }
    if !form.auth.is_empty() {
        settings.insert("auth".to_owned(), json!(form.auth));
    }
    let ciphers: Vec<String> = form
        .data_ciphers
        .split(',')
        .map(str::trim)
        .filter(|cipher| !cipher.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if !ciphers.is_empty() {
        settings.insert("data_ciphers".to_owned(), json!(ciphers));
    }
    let mut tls = Map::new();
    if !form.server_name.is_empty() {
        tls.insert("server_name".to_owned(), json!(form.server_name));
    }
    if !form.ca_cert.is_empty() {
        tls.insert("certificate".to_owned(), json!([form.ca_cert]));
    }
    if !form.client_cert.is_empty() {
        tls.insert("client_certificate".to_owned(), json!([form.client_cert]));
    }
    if !form.client_key.is_empty() {
        tls.insert("client_key".to_owned(), json!([form.client_key]));
    }
    if !form.auth_key_path.is_empty() || !form.auth_key.is_empty() {
        let mut wrap = Map::new();
        wrap.insert("type".to_owned(), json!("tls_auth"));
        if form.auth_key_path.is_empty() {
            let lines: Vec<String> = form.auth_key.lines().map(ToOwned::to_owned).collect();
            wrap.insert("key".to_owned(), json!(lines));
        } else {
            wrap.insert("key_path".to_owned(), json!(form.auth_key_path));
        }
        if !form.auth_direction.is_empty() {
            wrap.insert("direction".to_owned(), json!(form.auth_direction));
        }
        tls.insert("control_wrap".to_owned(), Value::Object(wrap));
    }
    if !tls.is_empty() {
        settings.insert("tls".to_owned(), Value::Object(tls));
    }
    json!({"protocol": "openvpn", "settings": settings}).to_string()
}

/// Read the form back out of a profile's raw outbound; `None` for any other shape.
pub fn openvpn_form_from_raw(raw: &str) -> Option<OpenVpnForm> {
    let value: Value = serde_json::from_str(raw).ok()?;
    if value.get("protocol").and_then(Value::as_str) != Some("openvpn") {
        return None;
    }
    let settings = value.get("settings")?;
    let text = |key: &str| {
        settings
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let first_text = |obj: &Value, key: &str| {
        obj.get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let mut form = OpenVpnForm {
        network: text("network"),
        username: text("username"),
        password: text("password"),
        auth: text("auth"),
        ..OpenVpnForm::default()
    };
    if let Some(list) = settings.get("data_ciphers").and_then(Value::as_array) {
        form.data_ciphers = list
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(",");
    }
    if let Some(server) = settings.get("server").and_then(Value::as_str) {
        form.server.clear();
        form.server.push_str(server);
        form.port = settings
            .get("server_port")
            .and_then(Value::as_u64)
            .and_then(|port| u16::try_from(port).ok())
            .unwrap_or(1194);
    } else if let Some(servers) = settings.get("servers").and_then(Value::as_array) {
        for (at, entry) in servers.iter().enumerate() {
            let host = first_text(entry, "server");
            let port = entry
                .get("server_port")
                .and_then(Value::as_u64)
                .and_then(|port| u16::try_from(port).ok())
                .unwrap_or(1194);
            let network = first_text(entry, "network");
            if at == 0 {
                form.server = host;
                form.port = port;
                if form.network.is_empty() {
                    form.network = network;
                }
            } else {
                form.extra_servers.push((host, port, network));
            }
        }
    }
    let tls = settings.get("tls")?;
    form.server_name = first_text(tls, "server_name");
    let first_pem = |key: &str| {
        tls.get(key)
            .and_then(Value::as_array)
            .and_then(|list| list.first())
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    form.ca_cert = first_pem("certificate");
    form.client_cert = first_pem("client_certificate");
    form.client_key = first_pem("client_key");
    if let Some(wrap) = tls.get("control_wrap") {
        form.auth_key_path = first_text(wrap, "key_path");
        form.auth_direction = first_text(wrap, "direction");
        if form.auth_key_path.is_empty()
            && let Some(list) = wrap.get("key").and_then(Value::as_array)
        {
            form.auth_key = list
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join("\n");
        }
    }
    Some(form)
}

/// The editable `OpenConnect` fields every GUI form shares.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OpenConnectForm {
    pub server: String,
    pub username: String,
    pub password: String,
    pub auth_group: String,
    pub cookie: String,
}

/// Build the engine outbound document a form saves into `Profile.raw`.
pub fn openconnect_outbound_json(form: &OpenConnectForm) -> String {
    let mut settings = Map::new();
    settings.insert("server".to_owned(), json!(form.server));
    if !form.username.is_empty() {
        settings.insert("username".to_owned(), json!(form.username));
    }
    if !form.password.is_empty() {
        settings.insert("password".to_owned(), json!(form.password));
    }
    if !form.auth_group.is_empty() {
        settings.insert("auth_group".to_owned(), json!(form.auth_group));
    }
    if !form.cookie.is_empty() {
        settings.insert("cookie".to_owned(), json!(form.cookie));
    }
    json!({"protocol": "openconnect", "settings": settings}).to_string()
}

/// Read the form back out of a profile's raw outbound; `None` for any other shape.
pub fn openconnect_form_from_raw(raw: &str) -> Option<OpenConnectForm> {
    let value: Value = serde_json::from_str(raw).ok()?;
    if value.get("protocol").and_then(Value::as_str) != Some("openconnect") {
        return None;
    }
    let settings = value.get("settings")?;
    let text = |key: &str| {
        settings
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    Some(OpenConnectForm {
        server: text("server"),
        username: text("username"),
        password: text("password"),
        auth_group: text("auth_group"),
        cookie: text("cookie"),
    })
}

/// The editable `SSTP` client fields every GUI form shares.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SstpForm {
    pub server: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub identity: String,
    pub auth_methods: String,
    pub mppe: bool,
    pub mtu: u16,
    pub server_name: String,
    pub insecure: bool,
    pub disable_sni: bool,
    pub ca_cert: String,
    pub client_cert: String,
    pub client_key: String,
    pub cert_pins: String,
    pub spki_pins: String,
    pub alpn: String,
}

fn split_list(value: &str) -> Vec<String> {
    value
        .split(|character: char| character == ',' || character.is_whitespace())
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn json_text_list(value: &str) -> Vec<String> {
    value
        .split([',', '\n'])
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn json_flag(value: Option<&Value>) -> Option<bool> {
    match value? {
        Value::Bool(flag) => Some(*flag),
        Value::String(text) => match text.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Some(true),
            "0" | "false" | "no" | "off" => Some(false),
            _ => None,
        },
        Value::Number(number) => number.as_u64().map(|number| number != 0),
        _ => None,
    }
}

fn json_strings(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(","),
        _ => String::new(),
    }
}

fn add_cert_file(block: &mut Map<String, Value>, inline_key: &str, path_key: &str, value: &str) {
    let value = value.trim();
    if value.is_empty() {
        return;
    }
    if value.contains("-----BEGIN") {
        block.insert(inline_key.to_owned(), json!(value));
    } else {
        block.insert(path_key.to_owned(), json!([value]));
    }
}

fn add_sstp_tls(block: &mut Map<String, Value>, form: &SstpForm, alpn: bool, client_auth: bool) {
    block.insert("enabled".to_owned(), json!(true));
    if !form.server_name.trim().is_empty() {
        block.insert("server_name".to_owned(), json!(form.server_name.trim()));
    }
    if form.insecure {
        block.insert("insecure".to_owned(), json!(true));
    }
    if form.disable_sni {
        block.insert("disable_sni".to_owned(), json!(true));
    }
    add_cert_file(block, "certificate", "certificate_path", &form.ca_cert);
    if client_auth {
        add_cert_file(
            block,
            "client_certificate",
            "client_certificate_path",
            &form.client_cert,
        );
        add_cert_file(block, "client_key", "client_key_path", &form.client_key);
    }
    let cert_pins = split_list(&form.cert_pins);
    if !cert_pins.is_empty() {
        block.insert("certificate_sha256".to_owned(), json!(cert_pins));
    }
    let spki_pins = split_list(&form.spki_pins);
    if !spki_pins.is_empty() {
        block.insert("certificate_public_key_sha256".to_owned(), json!(spki_pins));
    }
    if alpn {
        let alpn = json_text_list(&form.alpn);
        if !alpn.is_empty() {
            block.insert("alpn".to_owned(), json!(alpn));
        }
    }
}

/// Build the SSTP client outbound a form saves into `Profile.raw`.
pub fn sstp_outbound_json(form: &SstpForm) -> String {
    let mut settings = Map::new();
    settings.insert("server".to_owned(), json!(form.server.trim()));
    if form.port != 0 {
        settings.insert("server_port".to_owned(), json!(form.port));
    }
    if !form.username.is_empty() {
        settings.insert("username".to_owned(), json!(form.username));
    }
    if !form.password.is_empty() {
        settings.insert("password".to_owned(), json!(form.password));
    }
    if !form.identity.is_empty() {
        settings.insert("identity".to_owned(), json!(form.identity));
    }
    let methods = split_list(&form.auth_methods);
    if !methods.is_empty() {
        settings.insert("auth_methods".to_owned(), json!(methods));
    }
    if form.mppe {
        settings.insert("mppe".to_owned(), json!(true));
    }
    if form.mtu != 0 {
        settings.insert("mtu".to_owned(), json!(form.mtu));
    }
    let mut outer = Map::new();
    add_sstp_tls(&mut outer, form, true, false);
    if !form.client_cert.trim().is_empty() || !form.client_key.trim().is_empty() {
        let mut inner = Map::new();
        add_sstp_tls(&mut inner, form, false, true);
        settings.insert("eap_tls".to_owned(), Value::Object(inner));
    }
    json!({"protocol": "sstp", "settings": settings, "tls": outer}).to_string()
}

/// Read the form back out of an SSTP raw outbound; `None` for any other shape.
#[allow(clippy::too_many_lines)]
pub fn sstp_form_from_raw(raw: &str) -> Option<SstpForm> {
    let value: Value = serde_json::from_str(raw).ok()?;
    let protocol = value
        .get("protocol")
        .or_else(|| value.get("type"))
        .and_then(Value::as_str)?;
    if !matches!(protocol, "sstp" | "sstp-client") {
        return None;
    }
    let settings = value.get("settings").filter(|value| value.is_object());
    let entry = settings
        .and_then(|settings| settings.get("servers"))
        .and_then(Value::as_array)
        .and_then(|servers| servers.first())
        .or_else(|| {
            settings
                .and_then(|settings| settings.get("server"))
                .filter(|value| value.is_object())
        })
        .or_else(|| value.get("server").filter(|value| value.is_object()));
    let lookup = |keys: &[&str]| -> Option<&Value> {
        keys.iter().find_map(|key| {
            entry
                .and_then(|entry| entry.get(*key))
                .or_else(|| settings.and_then(|settings| settings.get(*key)))
                .or_else(|| value.get(*key))
        })
    };
    let text = |keys: &[&str]| -> String {
        lookup(keys)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let flag = |keys: &[&str]| -> bool { json_flag(lookup(keys)).unwrap_or(false) };
    let server = text(&["address", "server"]);
    if server.is_empty() {
        return None;
    }
    let port = lookup(&["port", "server_port", "serverPort"])
        .and_then(|value| {
            value
                .as_u64()
                .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
        })
        .and_then(|port| u16::try_from(port).ok())
        .unwrap_or(443);
    let mtu = lookup(&["mtu"])
        .and_then(Value::as_u64)
        .and_then(|mtu| u16::try_from(mtu).ok())
        .unwrap_or(0);
    let tls = value
        .get("tls")
        .or_else(|| settings.and_then(|settings| settings.get("tls")))
        .or_else(|| {
            value
                .get("streamSettings")
                .and_then(|stream| stream.get("tlsSettings"))
        });
    let tls_lookup = |keys: &[&str]| -> Option<&Value> {
        tls.and_then(|tls| keys.iter().find_map(|key| tls.get(*key)))
    };
    let tls_text = |keys: &[&str]| -> String { json_strings(tls_lookup(keys)) };
    let eap = settings
        .and_then(|settings| settings.get("eap_tls"))
        .or_else(|| settings.and_then(|settings| settings.get("eapTls")))
        .filter(|value| value.is_object());
    let eap_text = |keys: &[&str]| -> String {
        json_strings(eap.and_then(|eap| keys.iter().find_map(|key| eap.get(*key))))
    };
    let mut ca_cert = tls_text(&["certificate"]);
    if ca_cert.is_empty() {
        ca_cert = tls_text(&["certificate_path", "certificatePath"]);
    }
    if ca_cert.is_empty() {
        ca_cert = eap_text(&["certificate", "certificate_path", "certificatePath"]);
    }
    let mut client_cert = tls_text(&["client_certificate", "clientCertificate"]);
    if client_cert.is_empty() {
        client_cert = tls_text(&["client_certificate_path", "clientCertificatePath"]);
    }
    if client_cert.is_empty() {
        client_cert = eap_text(&[
            "client_certificate",
            "clientCertificate",
            "client_certificate_path",
            "clientCertificatePath",
        ]);
    }
    let mut client_key = tls_text(&["client_key", "clientKey"]);
    if client_key.is_empty() {
        client_key = tls_text(&["client_key_path", "clientKeyPath"]);
    }
    if client_key.is_empty() {
        client_key = eap_text(&[
            "client_key",
            "clientKey",
            "client_key_path",
            "clientKeyPath",
        ]);
    }
    Some(SstpForm {
        server,
        port,
        username: text(&["username"]),
        password: text(&["password"]),
        identity: text(&["identity"]),
        auth_methods: json_strings(lookup(&["auth_methods", "authMethods"])),
        mppe: flag(&["mppe"]),
        mtu,
        server_name: tls_text(&["server_name", "serverName"]),
        insecure: json_flag(tls_lookup(&["insecure", "allowInsecure"])).unwrap_or(false),
        disable_sni: json_flag(tls_lookup(&["disable_sni", "disableSni"])).unwrap_or(false),
        ca_cert,
        client_cert,
        client_key,
        cert_pins: json_strings(tls_lookup(&["certificate_sha256"])),
        spki_pins: json_strings(tls_lookup(&["certificate_public_key_sha256"])),
        alpn: json_strings(tls_lookup(&["alpn"])),
    })
}

/// The editable `SlipStream` client fields every GUI form shares.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct SlipstreamForm {
    pub domain: String,
    pub resolvers: String,
    pub port: u16,
    pub encoding: String,
    pub congestion: String,
    pub multipath: bool,
    pub zero_rtt: bool,
    pub per_stream_destinations: bool,
    pub source_port: u16,
    pub server_name: String,
    pub ca_cert: String,
    pub batch: bool,
    pub tcp_batch: bool,
}

/// Build the `SlipStream` outbound a form saves into `Profile.raw`.
pub fn slipstream_outbound_json(form: &SlipstreamForm) -> String {
    let mut settings = Map::new();
    settings.insert("domain".to_owned(), json!(form.domain.trim()));
    if form.port != 0 {
        settings.insert("port".to_owned(), json!(form.port));
    }
    let resolvers = json_text_list(&form.resolvers);
    if !resolvers.is_empty() {
        settings.insert("resolvers".to_owned(), json!(resolvers));
    }
    if !form.encoding.trim().is_empty() {
        settings.insert("encoding".to_owned(), json!(form.encoding.trim()));
    }
    if !form.congestion.trim().is_empty() {
        settings.insert(
            "congestionControl".to_owned(),
            json!(form.congestion.trim()),
        );
    }
    settings.insert("multipath".to_owned(), json!(form.multipath));
    settings.insert("zeroRtt".to_owned(), json!(form.zero_rtt));
    settings.insert(
        "perStreamDestinations".to_owned(),
        json!(form.per_stream_destinations),
    );
    if form.source_port != 0 {
        settings.insert("sourcePort".to_owned(), json!(form.source_port));
    }
    if !form.server_name.trim().is_empty() {
        settings.insert("serverName".to_owned(), json!(form.server_name.trim()));
    }
    if !form.ca_cert.trim().is_empty() {
        settings.insert("caCert".to_owned(), json!(form.ca_cert.trim()));
    }
    settings.insert("batch".to_owned(), json!(form.batch));
    settings.insert("tcpBatch".to_owned(), json!(form.tcp_batch));
    json!({"protocol": "slipstream", "settings": settings}).to_string()
}

/// Read the form back out of a `SlipStream` raw outbound; `None` for any other shape.
pub fn slipstream_form_from_raw(raw: &str) -> Option<SlipstreamForm> {
    let value: Value = serde_json::from_str(raw).ok()?;
    let protocol = value
        .get("protocol")
        .or_else(|| value.get("type"))
        .and_then(Value::as_str)?;
    if protocol != "slipstream" {
        return None;
    }
    let settings = value.get("settings").filter(|value| value.is_object());
    let lookup = |keys: &[&str]| -> Option<&Value> {
        keys.iter().find_map(|key| {
            settings
                .and_then(|settings| settings.get(*key))
                .or_else(|| value.get(*key))
        })
    };
    let text = |keys: &[&str]| -> String {
        lookup(keys)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let mut resolvers = json_strings(lookup(&["address"]));
    let listed = json_strings(lookup(&["resolvers", "resolver"]));
    if !listed.is_empty() {
        if !resolvers.is_empty() {
            resolvers.push(',');
        }
        resolvers.push_str(&listed);
    }
    let port = lookup(&["port"])
        .and_then(|value| value.as_u64().or_else(|| value.as_str()?.parse().ok()))
        .and_then(|port| u16::try_from(port).ok())
        .unwrap_or(53);
    let flag =
        |keys: &[&str], default: bool| -> bool { json_flag(lookup(keys)).unwrap_or(default) };
    Some(SlipstreamForm {
        domain: text(&["domain", "zone"]),
        resolvers,
        port,
        encoding: text(&["encoding", "dnsEncoding", "dns-encoding", "qnameEncoding"]),
        congestion: text(&["congestionControl", "congestion-control", "congestion"]),
        multipath: flag(
            &[
                "multipath",
                "parallelResolvers",
                "parallel-resolvers",
                "parallel",
            ],
            true,
        ),
        zero_rtt: flag(
            &["zeroRtt", "zero-rtt", "0rtt", "enable0Rtt", "resumption"],
            true,
        ),
        per_stream_destinations: flag(
            &[
                "perStreamDestinations",
                "per-stream-destinations",
                "perStreamTargets",
                "dynamicTargets",
            ],
            true,
        ),
        source_port: lookup(&[
            "sourcePort",
            "source-port",
            "bindPort",
            "bind-port",
            "localPort",
        ])
        .and_then(Value::as_u64)
        .and_then(|port| u16::try_from(port).ok())
        .unwrap_or(0),
        server_name: text(&["serverName", "server-name", "sni"]),
        ca_cert: json_strings(lookup(&[
            "caCert",
            "ca-cert",
            "caCertificate",
            "ca",
            "certificate",
        ])),
        batch: flag(
            &["batch", "batchResponses", "batch-responses", "batching"],
            false,
        ),
        tcp_batch: flag(
            &[
                "tcpBatch",
                "tcp-batch",
                "adaptiveTcp",
                "adaptive-tcp",
                "tcpFallback",
                "tcp-fallback",
            ],
            false,
        ),
    })
}

/// The editable `IKEv2` client fields every GUI form shares. Profiles carry the
/// built outbound in `raw` (there is no share-link spelling for PSK and
/// certificate material), so the form <-> JSON mapping lives here once.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ikev2Form {
    pub server: String,
    pub port: u16,
    pub transport: String,
    pub pre_shared_key: String,
    pub username: String,
    pub password: String,
    pub local_id: String,
    pub remote_id: String,
    pub mtu: u16,
    pub ca_cert: String,
    pub client_cert: String,
    pub client_key: String,
}

fn ikev2_transport_name(transport: &str) -> String {
    let lowered = transport.trim().to_ascii_lowercase();
    match lowered.as_str() {
        "" | "udp" => "udp".to_owned(),
        "udp_encapsulation" | "udp-encapsulation" | "natt" => "udp_encapsulation".to_owned(),
        "tcp" => "tcp".to_owned(),
        _ => lowered,
    }
}

/// The engine's default port for an `IKEv2` transport: UDP 500, NAT-T and TCP 4500.
pub fn ikev2_default_port(transport: &str) -> u16 {
    match ikev2_transport_name(transport).as_str() {
        "udp_encapsulation" | "tcp" => 4500,
        _ => 500,
    }
}

/// Build the engine outbound document (`{"protocol":"ikev2",...}`) a form saves into `Profile.raw`.
pub fn ikev2_outbound_json(form: &Ikev2Form) -> String {
    let mut settings = Map::new();
    settings.insert("server".to_owned(), json!(form.server.trim()));
    if form.port != 0 {
        settings.insert("server_port".to_owned(), json!(form.port));
    }
    let transport = ikev2_transport_name(&form.transport);
    settings.insert("transport".to_owned(), json!(transport));
    if !form.pre_shared_key.is_empty() {
        settings.insert("pre_shared_key".to_owned(), json!(form.pre_shared_key));
    }
    if !form.username.is_empty() {
        settings.insert("username".to_owned(), json!(form.username));
    }
    if !form.password.is_empty() {
        settings.insert("password".to_owned(), json!(form.password));
    }
    if !form.local_id.trim().is_empty() {
        settings.insert("local_id".to_owned(), json!(form.local_id.trim()));
    }
    if !form.remote_id.trim().is_empty() {
        settings.insert("remote_id".to_owned(), json!(form.remote_id.trim()));
    }
    if form.mtu != 0 {
        settings.insert("mtu".to_owned(), json!(form.mtu));
    }
    if !form.ca_cert.trim().is_empty() {
        settings.insert("certificate".to_owned(), json!(form.ca_cert.trim()));
    }
    if !form.client_cert.trim().is_empty() {
        settings.insert(
            "client_certificate".to_owned(),
            json!(form.client_cert.trim()),
        );
    }
    if !form.client_key.trim().is_empty() {
        settings.insert("client_key".to_owned(), json!(form.client_key.trim()));
    }
    json!({"protocol": "ikev2", "settings": settings}).to_string()
}

/// Read the form back out of an `IKEv2` raw outbound; `None` for any other shape.
pub fn ikev2_form_from_raw(raw: &str) -> Option<Ikev2Form> {
    let value: Value = serde_json::from_str(raw).ok()?;
    let protocol = value
        .get("protocol")
        .or_else(|| value.get("type"))
        .and_then(Value::as_str)?;
    if !matches!(protocol, "ikev2" | "ikev2-client") {
        return None;
    }
    let settings = value.get("settings").unwrap_or(&value);
    let text = |keys: &[&str]| -> String {
        keys.iter()
            .find_map(|key| settings.get(*key))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let server = match settings.get("server") {
        Some(Value::String(server)) => server.clone(),
        Some(Value::Object(object)) => object
            .get("address")
            .or_else(|| object.get("host"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        _ => text(&["address", "host"]),
    };
    let (server, embedded_port) = if let Some(rest) = server.strip_prefix('[') {
        match rest.split_once(']') {
            Some((host, tail)) => {
                let port = tail
                    .strip_prefix(':')
                    .filter(|port| port.chars().all(|ch| ch.is_ascii_digit()))
                    .and_then(|port| port.parse::<u16>().ok())
                    .filter(|port| *port != 0);
                (host.to_owned(), port)
            }
            None => (server, None),
        }
    } else {
        match server.rsplit_once(':') {
            Some((host, port))
                if !host.contains(':')
                    && !port.is_empty()
                    && port.chars().all(|ch| ch.is_ascii_digit()) =>
            {
                (
                    host.to_owned(),
                    port.parse::<u16>().ok().filter(|port| *port != 0),
                )
            }
            _ => (server, None),
        }
    };
    let transport = ikev2_transport_name(&text(&["transport"]));
    let port = settings
        .get("server_port")
        .or_else(|| settings.get("serverPort"))
        .or_else(|| settings.get("port"))
        .and_then(Value::as_u64)
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port != 0)
        .or(embedded_port)
        .unwrap_or_else(|| ikev2_default_port(&transport));
    let material = |keys: &[&str]| -> String {
        match keys.iter().find_map(|key| settings.get(*key)) {
            Some(Value::String(text)) => text.clone(),
            Some(Value::Array(values)) => values
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join("\n"),
            _ => String::new(),
        }
    };
    Some(Ikev2Form {
        server,
        port,
        transport,
        pre_shared_key: text(&["pre_shared_key", "preSharedKey", "psk"]),
        username: text(&["username"]),
        password: text(&["password"]),
        local_id: text(&["local_id", "localId"]),
        remote_id: text(&["remote_id", "remoteId"]),
        mtu: settings
            .get("mtu")
            .and_then(Value::as_u64)
            .and_then(|mtu| u16::try_from(mtu).ok())
            .unwrap_or(0),
        ca_cert: material(&["certificate"]),
        client_cert: material(&["client_certificate", "clientCertificate"]),
        client_key: material(&["client_key", "clientKey"]),
    })
}

fn fake_dns_block(dns: &DnsSettings) -> Option<Value> {
    dns.fake_dns
        .then(|| json!({"ipPool": "198.18.0.0/15", "poolSize": 32768}))
}

fn apply_fake_sniffing(inbounds: &mut [Value], dns: &DnsSettings) {
    if !dns.fake_dns {
        return;
    }
    for inbound in inbounds {
        inbound["sniffing"] = json!({"enabled": true, "destOverride": ["fakedns"]});
    }
}

#[allow(clippy::too_many_lines)]
fn singbox_document(outbound: &Value, settings: &Settings, socks_port: u16) -> Value {
    let mut outbounds = vec![tagged(outbound.clone(), "proxy")];
    outbounds.push(json!({"type": "direct", "tag": "direct"}));
    outbounds.push(json!({"type": "block", "tag": "block"}));
    let rules: Vec<Value> = settings
        .routing
        .iter()
        .filter(|rule| rule.enabled && !rule.value.is_empty())
        .filter_map(|rule| {
            let mut object = Map::new();
            match rule.kind {
                RouteKind::Domain => {
                    object.insert("domain".to_owned(), json!([rule.value]));
                }
                RouteKind::DomainSuffix => {
                    object.insert("domain_suffix".to_owned(), json!([rule.value]));
                }
                RouteKind::DomainKeyword => {
                    object.insert("domain_keyword".to_owned(), json!([rule.value]));
                }
                RouteKind::DomainRegex => {
                    object.insert("domain_regex".to_owned(), json!([rule.value]));
                }
                RouteKind::Ip => {
                    object.insert("ip_cidr".to_owned(), json!([rule.value]));
                }
                RouteKind::GeoIp => {
                    object.insert("geoip".to_owned(), json!([rule.value]));
                }
                RouteKind::Geosite => {
                    object.insert("geosite".to_owned(), json!([rule.value]));
                }
                RouteKind::Port | RouteKind::SourcePort => {
                    let field = if rule.kind == RouteKind::Port {
                        "port"
                    } else {
                        "source_port"
                    };
                    let pieces: Vec<&str> = rule.value.split(',').map(str::trim).collect();
                    if pieces
                        .iter()
                        .all(|piece| piece.parse::<u16>().is_ok_and(|port| port > 0))
                    {
                        let ports: Vec<u16> = pieces
                            .iter()
                            .filter_map(|piece| piece.parse::<u16>().ok())
                            .collect();
                        object.insert(field.to_owned(), json!(ports));
                    } else if valid_port_expression(&rule.value) {
                        let ranges: Vec<String> = pieces
                            .into_iter()
                            .map(|piece| {
                                if piece.contains('-') {
                                    piece.replace('-', ":")
                                } else {
                                    format!("{piece}:{piece}")
                                }
                            })
                            .collect();
                        object.insert(format!("{field}_range"), json!(ranges));
                    }
                }
                RouteKind::Process => {
                    object.insert("process_name".to_owned(), json!([rule.value]));
                }
                RouteKind::Network => {
                    object.insert("network".to_owned(), json!([rule.value]));
                }
                RouteKind::SourceIp => {
                    object.insert("source_ip_cidr".to_owned(), json!([rule.value]));
                }
                RouteKind::InboundTag => {
                    object.insert("inbound".to_owned(), json!([rule.value]));
                }
                RouteKind::Protocol => {
                    object.insert("protocol".to_owned(), json!([rule.value]));
                }
                RouteKind::User => {
                    object.insert("user".to_owned(), json!([rule.value]));
                }
            }
            if object.is_empty() {
                return None;
            }
            let outbound = match rule.action {
                RouteAction::Proxy => "proxy",
                RouteAction::Direct => "direct",
                RouteAction::Block => "block",
            };
            object.insert("outbound".to_owned(), Value::String(outbound.to_owned()));
            Some(Value::Object(object))
        })
        .collect();
    let mut inbounds = vec![json!({
        "type": "socks",
        "tag": "ferrox-client-in",
        "listen": "127.0.0.1",
        "listen_port": socks_port
    })];
    if settings.tun {
        inbounds.push(json!({
            "type": "tun",
            "tag": "tun-in",
            "address": ["10.0.0.1/24", "fc00::1/64"],
            "auto_route": true,
            "stack": tun_stack(settings),
            "mtu": tun_mtu(settings),
            "route_exclude_address": settings.tun_exclude
        }));
    }
    json!({
        "log": {"level": settings.log_level.label()},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {"rules": rules, "final": "proxy"}
    })
}

fn get<'a>(share: &'a Share, key: &str) -> Option<&'a str> {
    share
        .params
        .get(key)
        .or_else(|| {
            share
                .params
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(key))
                .map(|(_, v)| v)
        })
        .map(String::as_str)
        .filter(|value| !value.is_empty())
}

fn truthy(value: Option<&str>) -> bool {
    matches!(value, Some("1" | "true" | "yes" | "on"))
}

fn userinfo(share: &Share) -> (&str, Option<&str>) {
    match share.userinfo.split_once(':') {
        Some((user, pass)) => (user, Some(pass)),
        None => (share.userinfo.as_str(), None),
    }
}

/// Translates one share link into an xray outbound object.
pub fn outbound_from_link(link: &str, protocol: Protocol) -> Result<Value, String> {
    if link.len() > 64 * 1024 {
        return Err("a share link above 64 KiB is refused".to_owned());
    }
    let share = split_share(link).map_err(|error: ImportError| error.0)?;
    let outbound = match protocol {
        Protocol::Vless => vless_outbound(&share)?,
        Protocol::Vmess => vmess_outbound(link)?,
        Protocol::Trojan => trojan_outbound(&share)?,
        Protocol::Shadowsocks | Protocol::Shadowsocks2022 => shadowsocks_outbound(&share)?,
        Protocol::Socks => server_outbound("socks", &share)?,
        Protocol::Ssh => ssh_outbound(&share),
        Protocol::Http => server_outbound("http", &share)?,
        Protocol::Hysteria | Protocol::Hysteria2 => hysteria_outbound(&share, protocol),
        Protocol::Tuic => tuic_outbound(&share),
        Protocol::Juicity => juicity_outbound(&share),
        Protocol::AnyTls => anytls_outbound(&share),
        Protocol::ShadowTls => shadowtls_outbound(&share),
        Protocol::Snell => snell_outbound(&share),
        Protocol::Naive => naive_outbound(&share),
        Protocol::Wireguard => wireguard_outbound(&share)?,
        // Tunnel protocols are carried as raw outbounds; a bare link is refused here rather than misbuilt.
        Protocol::OpenVpn
        | Protocol::OpenConnect
        | Protocol::Sstp
        | Protocol::Slipstream
        | Protocol::Ikev2 => {
            return Err(
                "this protocol is carried as a raw outbound; import it as a profile".to_owned(),
            );
        }
        Protocol::Unknown => return Err("an unknown protocol needs a raw outbound".to_owned()),
    };
    Ok(outbound)
}

const INVALID_HTTP_HEADERS: &str =
    "http headers must be a JSON object or an array of `Name: value` lines";

fn http_header_value(value: &Value) -> Result<Value, String> {
    match value {
        Value::String(value) => Ok(Value::String(value.clone())),
        Value::Array(items) => {
            if !items.iter().all(Value::is_string) {
                return Err(INVALID_HTTP_HEADERS.to_owned());
            }
            Ok(Value::Array(items.clone()))
        }
        _ => Err(INVALID_HTTP_HEADERS.to_owned()),
    }
}

fn normalize_http_headers(value: &Value) -> Result<Option<Value>, String> {
    let parsed = match value {
        Value::Null => return Ok(None),
        Value::String(raw) if raw.trim().is_empty() => return Ok(None),
        Value::String(raw) => Some(
            serde_json::from_str::<Value>(raw)
                .map_err(|_| "http headers are not valid JSON".to_owned())?,
        ),
        _ => None,
    };
    let value = parsed.as_ref().unwrap_or(value);
    match value {
        Value::Object(pairs) => {
            let mut headers = Map::new();
            for (name, value) in pairs {
                if name.trim().is_empty() {
                    return Err(INVALID_HTTP_HEADERS.to_owned());
                }
                headers.insert(name.clone(), http_header_value(value)?);
            }
            Ok(Some(Value::Object(headers)))
        }
        Value::Array(items) => {
            let mut headers = Map::new();
            for line in items {
                let line = line
                    .as_str()
                    .ok_or_else(|| INVALID_HTTP_HEADERS.to_owned())?;
                let (name, value) = line
                    .split_once(':')
                    .ok_or_else(|| INVALID_HTTP_HEADERS.to_owned())?;
                let name = name.trim();
                if name.is_empty() {
                    return Err(INVALID_HTTP_HEADERS.to_owned());
                }
                headers.insert(name.to_owned(), Value::String(value.trim().to_owned()));
            }
            Ok(Some(Value::Object(headers)))
        }
        _ => Err(INVALID_HTTP_HEADERS.to_owned()),
    }
}

fn http_settings(
    path: &str,
    host: Option<&str>,
    method: Option<&str>,
    headers: Option<Value>,
) -> Value {
    let mut http = json!({"path": path});
    if let Some(host) = host.filter(|host| !host.is_empty()) {
        http["host"] = json!([host]);
    }
    if let Some(method) = method.filter(|method| !method.is_empty()) {
        http["method"] = Value::String(method.to_owned());
    }
    if let Some(headers) = headers {
        http["headers"] = headers;
    }
    http
}

fn share_http_settings(share: &Share) -> Result<Value, String> {
    let headers = match get(share, "headers") {
        Some(raw) => {
            let value: Value = serde_json::from_str(raw)
                .map_err(|_| "http headers are not valid JSON".to_owned())?;
            normalize_http_headers(&value)?
        }
        None => None,
    };
    Ok(http_settings(
        get(share, "path").unwrap_or("/"),
        get(share, "host"),
        get(share, "method"),
        headers,
    ))
}

#[allow(clippy::too_many_lines)]
fn stream_from_share(share: &Share) -> Result<Value, String> {
    let network = get(share, "type")
        .or_else(|| get(share, "network"))
        .unwrap_or("tcp")
        .to_ascii_lowercase();
    let security = get(share, "security").map_or_else(
        || {
            if get(share, "pbk").is_some() {
                "reality".to_owned()
            } else if truthy(get(share, "tls")) {
                "tls".to_owned()
            } else {
                "none".to_owned()
            }
        },
        str::to_ascii_lowercase,
    );
    let sni = get(share, "sni")
        .or_else(|| get(share, "host"))
        .unwrap_or(share.host.as_str());
    let mut stream = json!({"network": network, "security": security});
    match security.as_str() {
        "tls" => {
            let mut tls = json!({"serverName": sni});
            if truthy(get(share, "allowinsecure").or_else(|| get(share, "insecure"))) {
                tls["allowInsecure"] = Value::Bool(true);
            }
            if let Some(alpn) = get(share, "alpn") {
                tls["alpn"] = json!(alpn.split(',').collect::<Vec<_>>());
            }
            if let Some(fp) = get(share, "fp").or_else(|| get(share, "fingerprint")) {
                tls["fingerprint"] = Value::String(fp.to_owned());
            }
            if let Some(pin) = get(share, "pinnedPeerCertSha256")
                .or_else(|| get(share, "pinned_peer_cert_sha256"))
                .or_else(|| get(share, "pcs"))
            {
                tls["pinnedPeerCertSha256"] = Value::String(pin.to_owned());
            }
            if let Some(cs) = get(share, "cs") {
                tls["cipherSuites"] = json!(cs.split(',').collect::<Vec<_>>());
            }
            if let Some(cp) = get(share, "cp") {
                tls["curvePreferences"] = json!(cp.split(',').collect::<Vec<_>>());
            }
            if truthy(get(share, "esr")) {
                tls["enableSessionResumption"] = Value::Bool(true);
            }
            if let Some(vcn) = get(share, "vcn") {
                tls["verifyPeerCertByName"] = Value::String(vcn.to_owned());
            }
            if let Some(ech) = get(share, "ech") {
                tls["echConfigList"] = Value::String(ech.to_owned());
            }
            stream["tlsSettings"] = tls;
        }
        "reality" => {
            let mut reality = json!({"serverName": sni});
            if let Some(pbk) = get(share, "pbk").or_else(|| get(share, "publickey")) {
                reality["publicKey"] = Value::String(pbk.to_owned());
            }
            if let Some(sid) = get(share, "sid").or_else(|| get(share, "shortid")) {
                reality["shortId"] = Value::String(sid.to_owned());
            }
            if let Some(spx) = get(share, "spx").or_else(|| get(share, "spiderx")) {
                reality["spiderX"] = Value::String(spx.to_owned());
            }
            if let Some(fp) = get(share, "fp").or_else(|| get(share, "fingerprint")) {
                reality["fingerprint"] = Value::String(fp.to_owned());
            }
            if let Some(pqv) = get(share, "pqv") {
                reality["mldsa65Verify"] = Value::String(pqv.to_owned());
            }
            stream["realitySettings"] = reality;
        }
        _ => {}
    }
    match network.as_str() {
        "ws" | "websocket" => {
            let mut ws = json!({"path": get(share, "path").unwrap_or("/")});
            if let Some(host) = get(share, "host") {
                ws["headers"] = json!({"Host": host});
            }
            stream["wsSettings"] = ws;
        }
        "grpc" => {
            let mut grpc = json!({"serviceName": get(share, "servicename").or_else(|| get(share, "path")).unwrap_or("")});
            if let Some(authority) = get(share, "authority").or_else(|| get(share, "host")) {
                grpc["authority"] = Value::String(authority.to_owned());
            }
            if get(share, "mode").is_some_and(|mode| mode.eq_ignore_ascii_case("multi")) {
                grpc["multiMode"] = Value::Bool(true);
            }
            stream["grpcSettings"] = grpc;
        }
        "http" | "h2" | "h3" => {
            stream["httpSettings"] = share_http_settings(share)?;
        }
        "httpupgrade" => {
            stream["httpupgradeSettings"] = json!({
                "path": get(share, "path").unwrap_or("/"),
                "host": get(share, "host").unwrap_or("")
            });
        }
        "xhttp" | "splithttp" => {
            stream["xhttpSettings"] = json!({
                "path": get(share, "path").unwrap_or("/"),
                "host": get(share, "host").unwrap_or(""),
                "mode": get(share, "mode").unwrap_or("auto")
            });
        }
        "kcp" | "mkcp" => {
            let mut kcp = json!({
                "header": {"type": get(share, "headertype").unwrap_or("none").to_ascii_lowercase()},
                "seed": get(share, "seed").or_else(|| get(share, "path")).unwrap_or("")
            });
            for (key, target) in [
                ("mtu", "mtu"),
                ("tti", "tti"),
                ("uplinkCapacity", "uplinkCapacity"),
                ("uplinkcapacity", "uplinkCapacity"),
                ("downlinkCapacity", "downlinkCapacity"),
                ("downlinkcapacity", "downlinkCapacity"),
                ("congestion", "congestion"),
                ("readBufferSize", "readBufferSize"),
                ("readbuffersize", "readBufferSize"),
                ("writeBufferSize", "writeBufferSize"),
                ("writebuffersize", "writeBufferSize"),
            ] {
                if let Some(raw) = get(share, key)
                    && let Ok(parsed) = raw.parse::<u64>()
                {
                    kcp[target] = json!(parsed);
                }
            }
            stream["kcpSettings"] = kcp;
        }
        "quic" => {
            stream["quicSettings"] = json!({
                "security": get(share, "quicsecurity").or_else(|| get(share, "host")).unwrap_or("none").to_ascii_lowercase(),
                "key": get(share, "key").or_else(|| get(share, "path")).unwrap_or(""),
                "header": {"type": get(share, "headertype").unwrap_or("none").to_ascii_lowercase()}
            });
        }
        "tcp" if get(share, "headertype") == Some("http") => {
            stream["tcpSettings"] = json!({
                "header": {
                    "type": "http",
                    "request": {
                        "path": [get(share, "path").unwrap_or("/")],
                        "headers": {"Host": [get(share, "host").unwrap_or(share.host.as_str())]}
                    }
                }
            });
        }
        _ => {}
    }
    Ok(stream)
}

fn vless_outbound(share: &Share) -> Result<Value, String> {
    let (uuid, _) = userinfo(share);
    let mut user = json!({"id": uuid, "encryption": get(share, "encryption").unwrap_or("none")});
    if let Some(flow) = get(share, "flow") {
        user["flow"] = Value::String(flow.to_owned());
    }
    Ok(json!({
        "protocol": "vless",
        "settings": {"vnext": [{
            "address": &share.host,
            "port": share.port,
            "users": [user]
        }]},
        "streamSettings": stream_from_share(share)?
    }))
}

#[allow(clippy::too_many_lines)]
fn vmess_outbound(link: &str) -> Result<Value, String> {
    let body = link.split_once("://").map_or(link, |(_, rest)| rest);
    let body = body.split('#').next().unwrap_or(body);
    if body.split('?').next().unwrap_or(body).contains('@') {
        let share = split_share(link).map_err(|error: ImportError| error.0)?;
        let alter_id = get(&share, "aid")
            .and_then(|aid| aid.parse::<u64>().ok())
            .unwrap_or(0);
        let security = get(&share, "encryption")
            .or_else(|| get(&share, "scy"))
            .unwrap_or("auto");
        return Ok(json!({
            "protocol": "vmess",
            "settings": {"vnext": [{
                "address": &share.host,
                "port": share.port,
                "users": [{
                    "id": &share.userinfo,
                    "alterId": alter_id,
                    "security": security
                }]
            }]},
            "streamSettings": stream_from_share(&share)?
        }));
    }
    let bytes =
        crate::import::decode_base64(body).ok_or_else(|| "vmess: body is not base64".to_owned())?;
    let value: Value = serde_json::from_slice(&bytes).map_err(|error| format!("vmess: {error}"))?;
    let text = |key: &str| value.get(key).and_then(Value::as_str).unwrap_or_default();
    let port = value
        .get("port")
        .and_then(|port| {
            port.as_u64()
                .or_else(|| port.as_str().and_then(|s| s.parse().ok()))
        })
        .and_then(|n| u16::try_from(n).ok())
        .filter(|port| *port != 0)
        .ok_or_else(|| "vmess: a port is required".to_owned())?;
    let net = text("net").to_ascii_lowercase();
    let tls_on = text("tls").eq_ignore_ascii_case("tls");
    let mut stream = json!({
        "network": if net.is_empty() { "tcp" } else { net.as_str() },
        "security": if tls_on { "tls" } else { "none" }
    });
    if tls_on {
        let mut tls =
            json!({"serverName": if text("sni").is_empty() { text("host") } else { text("sni") }});
        if !text("alpn").is_empty() {
            tls["alpn"] = json!(text("alpn").split(',').collect::<Vec<_>>());
        }
        if !text("fp").is_empty() {
            tls["fingerprint"] = Value::String(text("fp").to_owned());
        }
        stream["tlsSettings"] = tls;
    }
    match net.as_str() {
        "ws" => {
            stream["wsSettings"] = json!({
                "path": if text("path").is_empty() { "/" } else { text("path") },
                "headers": {"Host": text("host")}
            });
        }
        "grpc" => {
            stream["grpcSettings"] = json!({"serviceName": text("path")});
        }
        "httpupgrade" => {
            stream["httpupgradeSettings"] = json!({"path": text("path"), "host": text("host")});
        }
        "xhttp" | "splithttp" => {
            stream["xhttpSettings"] = json!({"path": text("path"), "host": text("host"), "mode": if text("type").is_empty() { "auto" } else { text("type") }});
        }
        "http" | "h2" | "h3" => {
            let path = text("path");
            let host = text("host");
            let method = text("method");
            let headers = value
                .get("headers")
                .map(normalize_http_headers)
                .transpose()?
                .flatten();
            stream["httpSettings"] = http_settings(
                if path.is_empty() { "/" } else { path },
                (!host.is_empty()).then_some(host),
                (!method.is_empty()).then_some(method),
                headers,
            );
        }
        "kcp" => {
            stream["kcpSettings"] = json!({"header": {"type": text("type")}});
        }
        "quic" => {
            stream["quicSettings"] = json!({
                "security": text("host"),
                "key": text("path"),
                "header": {"type": text("type")}
            });
        }
        _ => {}
    }
    Ok(json!({
        "protocol": "vmess",
        "settings": {"vnext": [{
            "address": text("add"),
            "port": port,
            "users": [{
                "id": text("id"),
                "alterId": value
                    .get("aid")
                    .and_then(Value::as_u64)
                    .or_else(|| value.get("aid").and_then(Value::as_str).and_then(|s| s.parse().ok()))
                    .unwrap_or(0),
                "security": if text("scy").is_empty() { "auto" } else { text("scy") }
            }]
        }]},
        "streamSettings": stream
    }))
}

fn trojan_outbound(share: &Share) -> Result<Value, String> {
    // The whole decoded userinfo is the password; a trojan link without `security` is TLS (the reference default), never plaintext.
    let mut owned = share.clone();
    if get(&owned, "security").is_some_and(|security| security.eq_ignore_ascii_case("none")) {
        eprintln!(
            "warning: trojan link asks for plaintext (security=none); the password-equivalent credential will be sniffable"
        );
    }
    if get(&owned, "security").is_none()
        && get(&owned, "tls").is_none()
        && get(&owned, "pbk").is_none()
    {
        owned.params.insert("security".to_owned(), "tls".to_owned());
    }
    Ok(json!({
        "protocol": "trojan",
        "settings": {"servers": [{
            "address": &share.host,
            "port": share.port,
            "password": share.userinfo.as_str()
        }]},
        "streamSettings": stream_from_share(&owned)?
    }))
}

fn shadowsocks_outbound(share: &Share) -> Result<Value, String> {
    let (credentials, host, port) = if share.userinfo.is_empty() {
        let decoded = crate::import::decode_base64(share.host.trim())
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .unwrap_or_default();
        let (credentials, hostport) = decoded.rsplit_once('@').unwrap_or(("", ""));
        let (host, port) =
            crate::import::host_port(hostport, 8388).map_err(|error: ImportError| error.0)?;
        (credentials.to_owned(), host, port)
    } else {
        let decoded = crate::import::decode_base64(share.userinfo.trim())
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .unwrap_or_else(|| share.userinfo.clone());
        (decoded, share.host.clone(), share.port)
    };
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(&host);
    let (method, password) = credentials
        .split_once(':')
        .ok_or_else(|| "shadowsocks: credentials need method:password".to_owned())?;
    Ok(json!({
        "protocol": "shadowsocks",
        "settings": {"servers": [{
            "address": host,
            "port": port,
            "method": method,
            "password": password
        }]},
        "streamSettings": stream_from_share(share)?
    }))
}

fn server_outbound(protocol: &str, share: &Share) -> Result<Value, String> {
    let (user, pass) = userinfo(share);
    let mut server = json!({"address": &share.host, "port": share.port});
    if !user.is_empty() {
        server["users"] = json!([{"user": user, "pass": pass.unwrap_or("")}]);
    }
    Ok(
        json!({"protocol": protocol, "settings": {"servers": [server]}, "streamSettings": stream_from_share(share)?}),
    )
}

fn pin_tls(tls: &mut Value, share: &Share) {
    if let Some(pin) = get(share, "pinnedPeerCertSha256").or_else(|| get(share, "pcs")) {
        tls["pinnedPeerCertSha256"] = Value::String(pin.to_owned());
    }
    if let Some(ech) = get(share, "ech") {
        tls["echConfigList"] = Value::String(ech.to_owned());
    }
    if let Some(vcn) = get(share, "vcn") {
        tls["verifyPeerCertByName"] = Value::String(vcn.to_owned());
    }
}

fn ssh_outbound(share: &Share) -> Value {
    let (user, pass) = userinfo(share);
    let mut server = json!({
        "address": &share.host,
        "port": if share.port == 0 { 22 } else { share.port }
    });
    if !user.is_empty() {
        server["user"] = Value::String(user.to_owned());
    }
    if let Some(pass) = pass.filter(|value| !value.is_empty()) {
        server["password"] = Value::String(pass.to_owned());
    }
    for key in [
        "private_key",
        "private_key_path",
        "host_key",
        "host_key_algorithms",
        "client_version",
    ] {
        if let Some(value) = get(share, key) {
            server[key] = Value::String(value.to_owned());
        }
    }
    json!({"protocol": "ssh", "settings": {"servers": [server]}})
}

fn hysteria_outbound(share: &Share, protocol: Protocol) -> Value {
    let version = if protocol == Protocol::Hysteria { 1 } else { 2 };
    let mut settings = json!({
        "version": version,
        "address": &share.host,
        "port": share.port,
        "auth": share.userinfo.as_str()
    });
    if let Some(up) = get(share, "up") {
        settings["up"] = Value::String(up.to_owned());
    }
    if let Some(down) = get(share, "down") {
        settings["down"] = Value::String(down.to_owned());
    }
    let sni = get(share, "sni")
        .or_else(|| get(share, "peer"))
        .unwrap_or(share.host.as_str());
    let mut tls = json!({"serverName": sni, "alpn": ["h3"]});
    if truthy(get(share, "insecure").or_else(|| get(share, "allowinsecure"))) {
        tls["allowInsecure"] = Value::Bool(true);
    }
    if let Some(obfs) = get(share, "obfs") {
        tls["obfs"] = Value::String(obfs.to_owned());
    }
    if let Some(obfs_password) = get(share, "obfs-password") {
        tls["obfs-password"] = Value::String(obfs_password.to_owned());
    }
    pin_tls(&mut tls, share);
    json!({
        "protocol": "hysteria",
        "settings": settings,
        "streamSettings": {
            "network": "hysteria",
            "security": "tls",
            "tlsSettings": tls,
            "hysteriaSettings": {"version": version}
        }
    })
}

fn tuic_outbound(share: &Share) -> Value {
    let (uuid, password) = userinfo(share);
    let mut settings = json!({
        "address": &share.host,
        "port": share.port,
        "uuid": uuid,
        "password": password.unwrap_or("")
    });
    if let Some(mode) = get(share, "udp_relay_mode").or_else(|| get(share, "udp-relay-mode")) {
        settings["udp_relay_mode"] = Value::String(mode.to_owned());
    }
    if let Some(congestion) = get(share, "congestion_control").or_else(|| get(share, "congestion"))
    {
        settings["congestion_control"] = Value::String(congestion.to_owned());
    }
    if truthy(get(share, "zero_rtt_handshake").or_else(|| get(share, "zero-rtt"))) {
        settings["zero_rtt_handshake"] = Value::Bool(true);
    }
    let sni = get(share, "sni").unwrap_or(share.host.as_str());
    let mut tls = json!({"serverName": sni, "alpn": ["h3"]});
    if truthy(get(share, "allow_insecure").or_else(|| get(share, "insecure"))) {
        tls["allowInsecure"] = Value::Bool(true);
    }
    pin_tls(&mut tls, share);
    json!({
        "protocol": "tuic",
        "settings": settings,
        "streamSettings": {"security": "tls", "tlsSettings": tls}
    })
}

fn juicity_outbound(share: &Share) -> Value {
    let (uuid, password) = userinfo(share);
    let mut settings = json!({
        "address": &share.host,
        "port": share.port,
        "uuid": uuid,
        "password": password.unwrap_or("")
    });
    if let Some(congestion) = get(share, "congestion_control").or_else(|| get(share, "congestion"))
    {
        settings["congestion_control"] = Value::String(congestion.to_owned());
    }
    if let Some(rtt) = get(share, "enable_0rtt").or_else(|| get(share, "zero-rtt")) {
        let rtt = rtt.trim().to_ascii_lowercase();
        settings["enable_0rtt"] =
            Value::Bool(!matches!(rtt.as_str(), "0" | "f" | "false" | "no" | "off"));
    }
    if let Some(interval) = get(share, "keep_alive_interval")
        .or_else(|| get(share, "heartbeat"))
        .and_then(|value| value.parse::<u64>().ok())
    {
        settings["keep_alive_interval"] = Value::from(interval);
    }
    if let Some(pin) =
        get(share, "pinned_certchain_sha256").or_else(|| get(share, "pinnedcertchainsha256"))
    {
        settings["pinned_certchain_sha256"] = Value::String(pin.to_owned());
    }
    if truthy(get(share, "underlay")) {
        settings["underlay"] = Value::Bool(true);
    }
    let sni = get(share, "sni")
        .or_else(|| get(share, "peer"))
        .unwrap_or(share.host.as_str());
    let mut tls = json!({"serverName": sni, "alpn": ["h3"]});
    if truthy(
        get(share, "allow_insecure")
            .or_else(|| get(share, "allowinsecure"))
            .or_else(|| get(share, "insecure"))
            .or_else(|| get(share, "skipverify")),
    ) {
        tls["allowInsecure"] = Value::Bool(true);
    }
    pin_tls(&mut tls, share);
    json!({
        "protocol": "juicity",
        "settings": settings,
        "streamSettings": {"security": "tls", "tlsSettings": tls}
    })
}

fn anytls_outbound(share: &Share) -> Value {
    let (user, rest) = userinfo(share);
    let password = rest.unwrap_or(user);
    let sni = get(share, "sni").unwrap_or(share.host.as_str());
    let mut tls = json!({"serverName": sni});
    if truthy(get(share, "insecure").or_else(|| get(share, "allow_insecure"))) {
        tls["allowInsecure"] = Value::Bool(true);
    }
    pin_tls(&mut tls, share);
    let mut settings = json!({
        "servers": [{
            "address": &share.host,
            "port": share.port,
            "password": password,
        }]
    });
    if let Some(client) = get(share, "client").or_else(|| get(share, "client_metadata")) {
        settings["client"] = Value::String(client.to_owned());
    }
    if let Some(padding) = get(share, "padding_scheme").or_else(|| get(share, "padding-scheme")) {
        settings["padding_scheme"] = Value::String(padding.to_owned());
    }
    json!({
        "protocol": "anytls",
        "settings": settings,
        "streamSettings": {"security": "tls", "tlsSettings": tls}
    })
}

fn shadowtls_outbound(share: &Share) -> Value {
    let (user, rest) = userinfo(share);
    let password = rest.unwrap_or(user);
    let sni = get(share, "sni").unwrap_or(share.host.as_str());
    let mut server = json!({
        "server": &share.host,
        "server_port": share.port,
        "password": password,
    });
    if let Some(version) = get(share, "version").and_then(|value| value.parse::<u64>().ok()) {
        server["version"] = Value::from(version);
    }
    let mut tls = json!({"serverName": sni});
    if truthy(get(share, "insecure").or_else(|| get(share, "allow_insecure"))) {
        tls["allowInsecure"] = Value::Bool(true);
    }
    if let Some(pin) = get(share, "pinnedPeerCertSha256").or_else(|| get(share, "pcs")) {
        tls["pinnedPeerCertSha256"] = Value::String(pin.to_owned());
    }
    if let Some(ech) = get(share, "ech") {
        tls["echConfigList"] = Value::String(ech.to_owned());
    }
    if let Some(vcn) = get(share, "vcn") {
        tls["verifyPeerCertByName"] = Value::String(vcn.to_owned());
    }
    json!({
        "protocol": "shadowtls",
        "settings": {"servers": [server]},
        "streamSettings": {"security": "tls", "tlsSettings": tls}
    })
}

fn snell_outbound(share: &Share) -> Value {
    let psk = if share.userinfo.is_empty() {
        get(share, "psk").unwrap_or_default().to_owned()
    } else {
        share.userinfo.clone()
    };
    let version = get(share, "version")
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(4);
    let mut settings = json!({
        "version": version,
        "psk": psk,
        "server": &share.host,
        "server_port": share.port,
    });
    if let Some(userkey) = get(share, "userkey").or_else(|| get(share, "user_key")) {
        settings["userkey"] = Value::String(userkey.to_owned());
    }
    if truthy(get(share, "reuse")) {
        settings["reuse"] = Value::Bool(true);
    }
    if let Some(obfs) = get(share, "obfs").or_else(|| get(share, "obfs_mode")) {
        settings["obfs_mode"] = Value::String(obfs.to_owned());
    }
    if let Some(host) = get(share, "obfs-host").or_else(|| get(share, "obfs_host")) {
        settings["obfs_host"] = Value::String(host.to_owned());
    }
    if let Some(uri) = get(share, "obfs-uri").or_else(|| get(share, "obfs_uri")) {
        settings["obfs_uri"] = Value::String(uri.to_owned());
    }
    if let Some(mode) = get(share, "mode") {
        settings["mode"] = Value::String(mode.to_owned());
    }
    json!({"protocol": "snell", "settings": settings})
}

fn naive_outbound(share: &Share) -> Value {
    let (username, password) = userinfo(share);
    let sni = get(share, "sni").unwrap_or(share.host.as_str());
    let mut tls = json!({"serverName": sni});
    if truthy(get(share, "insecure").or_else(|| get(share, "allow_insecure"))) {
        tls["allowInsecure"] = Value::Bool(true);
    }
    pin_tls(&mut tls, share);
    json!({
        "protocol": "naive",
        "settings": {
            "servers": [{
                "address": &share.host,
                "port": share.port,
                "username": username,
                "password": password.unwrap_or(""),
            }]
        },
        "streamSettings": {"security": "tls", "tlsSettings": tls}
    })
}

#[allow(clippy::too_many_lines)]
fn wireguard_outbound(share: &Share) -> Result<Value, String> {
    let secret = share.userinfo.as_str();
    if secret.is_empty() {
        return Err("wireguard: a private key is required in the link".to_owned());
    }
    let public = get(share, "publickey")
        .or_else(|| get(share, "public-key"))
        .or_else(|| get(share, "peer"))
        .ok_or_else(|| "wireguard: `publickey` is required".to_owned())?;
    let endpoint = get(share, "endpoint").map_or_else(
        || {
            if share.host.contains(':') {
                format!("[{}]:{}", share.host, share.port)
            } else {
                format!("{}:{}", share.host, share.port)
            }
        },
        str::to_owned,
    );
    let mut settings = json!({
        "secretKey": secret,
        "address": get(share, "address").map_or_else(|| vec!["10.0.0.2/32".to_owned()], |value| value.split(',').map(str::to_owned).collect::<Vec<_>>()),
        "peers": [{"publicKey": public, "endpoint": endpoint}]
    });
    if let Some(psk) = get(share, "presharedkey")
        .or_else(|| get(share, "pre-shared-key"))
        .or_else(|| get(share, "psk"))
    {
        settings["peers"][0]["preSharedKey"] = Value::String(psk.to_owned());
    }
    if let Some(reserved) = get(share, "reserved") {
        let mut bytes = Vec::new();
        for part in reserved.split(',') {
            let byte: u64 = part
                .trim()
                .parse()
                .map_err(|_| "wireguard: a reserved entry is not a byte".to_owned())?;
            if byte > 255 {
                return Err("wireguard: a reserved entry is not a byte".to_owned());
            }
            bytes.push(byte);
        }
        settings["reserved"] = json!(bytes);
    }
    if let Some(allowed) = get(share, "allowedIPs") {
        settings["peers"][0]["allowedIPs"] =
            json!(allowed.split(',').map(str::trim).collect::<Vec<_>>());
    }
    if let Some(mtu_text) = get(share, "mtu") {
        let mtu: u16 = mtu_text
            .parse()
            .map_err(|_| "wireguard: mtu is not a port-sized number".to_owned())?;
        if mtu == 0 {
            return Err("wireguard: mtu is not a port-sized number".to_owned());
        }
        settings["mtu"] = json!(mtu);
    }
    if let Some(keepalive) = get(share, "persistentkeepalive")
        .or_else(|| get(share, "keepalive"))
        .and_then(|value| value.parse::<u64>().ok())
    {
        settings["peers"][0]["keepAlive"] = json!(keepalive);
    }
    Ok(json!({"protocol": "wireguard", "settings": settings}))
}

/// A loopback port nobody is using right now. The engine binds it moments later;
/// the window is small and the front retries a refused dial.
pub fn ephemeral_port() -> u16 {
    std::net::TcpListener::bind(("127.0.0.1", 0))
        .and_then(|listener| listener.local_addr())
        .map_or(0, |addr| addr.port())
}

pub fn config_filename() -> String {
    format!("ferrox-client-{}.json", now_ms())
}

/// The data assets enabled routing rules need but no asset directory holds,
/// so a connect can refuse before the engine starts instead of inside it.
pub fn missing_assets(settings: &Settings, engine_binary: Option<&Path>) -> Vec<String> {
    let mut wanted: Vec<&str> = Vec::new();
    for rule in &settings.routing {
        if !rule.enabled || rule.value.is_empty() {
            continue;
        }
        let code = rule.value.split('@').next().unwrap_or(&rule.value);
        if code.eq_ignore_ascii_case("private") {
            continue;
        }
        let file = match rule.kind {
            RouteKind::Geosite => "geosite.dat",
            RouteKind::GeoIp => "geoip.dat",
            _ => continue,
        };
        if !wanted.contains(&file) {
            wanted.push(file);
        }
    }
    wanted
        .into_iter()
        .filter(|file| !asset_found(file, engine_binary))
        .map(str::to_owned)
        .collect()
}

fn asset_found(file: &str, engine_binary: Option<&Path>) -> bool {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(dir) = std::env::var_os("FERROX_ASSET_DIR") {
        dirs.push(PathBuf::from(dir));
    }
    let mut push_beside = |path: &Path| {
        if let Some(parent) = path.parent() {
            dirs.push(parent.to_path_buf());
            dirs.push(parent.join("../Resources"));
        }
    };
    if let Some(binary) = engine_binary {
        push_beside(binary);
    }
    if let Ok(exe) = std::env::current_exe() {
        push_beside(&exe);
    }
    let data_dir = crate::storage::data_dir();
    dirs.push(data_dir.join("assets"));
    dirs.push(data_dir);
    if let Some(home) = std::env::var_os("HOME") {
        dirs.push(PathBuf::from(home).join(".config").join("ferrox"));
    }
    dirs.iter().any(|dir| dir.join(file).is_file())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Profile;

    fn settings() -> Settings {
        Settings::default()
    }

    #[test]
    fn a_token_file_outside_the_client_roots_is_not_read() {
        let secret =
            std::env::temp_dir().join(format!("ferrox-tokenfile-test-{}.txt", std::process::id()));
        std::fs::write(&secret, "s3cr3t-token").expect("writes secret");
        let token_path = secret.display().to_string().replace('\\', "\\\\");
        let import = parse_foxy_account(&format!(
            "{{\"email\":\"lane@example.com\",\"password\":\"pw\",\"tokenFile\":\"{token_path}\"}}"
        ))
        .expect("parses")
        .expect("a foxy import");
        let _ = std::fs::remove_file(&secret);
        assert!(
            import.token.is_none(),
            "an outside token file must not be read"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_lane_dir_and_its_device_id_are_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!(
            "ferrox-lane-mode-{}-{}",
            std::process::id(),
            line!()
        ));
        let lane = dir.join("lane-accounts");
        crate::storage::secure_dir(&lane).expect("creates the lane dir");
        let udid = lane.join("veepn.udid");
        crate::storage::write_private(&udid, b"device-id\n").expect("writes the device id");
        let dir_mode = std::fs::metadata(&lane)
            .expect("lane dir")
            .permissions()
            .mode()
            & 0o777;
        let file_mode = std::fs::metadata(&udid)
            .expect("device id file")
            .permissions()
            .mode()
            & 0o777;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(dir_mode, 0o700, "the lane dir holds credentials");
        assert_eq!(file_mode, 0o600, "the device id is owner-only");
    }

    #[test]
    fn a_vless_link_becomes_a_vnext_outbound() {
        let profile = Profile {
            link: Some(
                "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&type=ws&path=%2Fws&host=cdn.example#N"
                    .to_owned(),
            ),
            protocol: Protocol::Vless,
            ..Profile::default()
        };
        let config = build(&profile, &settings(), 12345).expect("config");
        assert_eq!(config.kind, EngineKind::Ferrox);
        let value: Value = serde_json::from_str(&config.json).expect("json");
        let outbound = &value["outbounds"][0];
        assert_eq!(outbound["protocol"], "vless");
        assert_eq!(outbound["settings"]["vnext"][0]["address"], "example.com");
        assert_eq!(outbound["streamSettings"]["network"], "ws");
        assert_eq!(outbound["streamSettings"]["security"], "tls");
        assert_eq!(value["inbounds"][0]["port"], 12345);
        assert!(!config.insecure, "a verifying profile is not flagged");
    }

    #[test]
    fn a_share_link_that_disables_verification_is_flagged() {
        let profile = Profile {
            link: Some(
                "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&insecure=1#N"
                    .to_owned(),
            ),
            protocol: Protocol::Vless,
            ..Profile::default()
        };
        assert!(
            build(&profile, &settings(), 12345)
                .expect("config")
                .insecure,
            "allowInsecure must reach the caller"
        );
    }

    #[test]
    fn a_raw_outbound_that_disables_verification_is_flagged() {
        let profile = Profile {
            raw: Some(
                r#"{"protocol":"vless","settings":{},"streamSettings":{"security":"tls","tlsSettings":{"allowInsecure":true}}}"#
                    .to_owned(),
            ),
            protocol: Protocol::Vless,
            ..Profile::default()
        };
        assert!(
            build(&profile, &settings(), 12345)
                .expect("config")
                .insecure,
            "a raw allowInsecure must reach the caller"
        );
    }

    #[test]
    fn a_raw_document_keeps_its_own_inbounds_and_routing() {
        let profile = Profile {
            raw: Some(
                r#"{"inbounds":[{"tag":"mixed-in","listen":"127.0.0.1","port":10820,"protocol":"mixed"}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"address":"edge.example","port":443}}],"routing":{"rules":[{"type":"field","inboundTag":["mixed-in"],"outboundTag":"proxy"}]}}"#
                    .to_owned(),
            ),
            protocol: Protocol::Vless,
            ..Profile::default()
        };
        let config = build(&profile, &settings(), 9999).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        let inbounds = value["inbounds"].as_array().expect("inbounds");
        assert!(inbounds.iter().any(|i| i["tag"] == "mixed-in"));
        assert!(inbounds.iter().any(|i| i["port"] == 9999));
        assert_eq!(value["routing"]["rules"][0]["inboundTag"][0], "mixed-in");
    }

    #[test]
    fn an_imported_listener_on_a_front_port_keeps_the_front() {
        let profile = Profile {
            raw: Some(
                r#"{"inbounds":[{"tag":"mixed-in","protocol":"mixed","port":10808}],"outbounds":[{"protocol":"freedom"}]}"#
                    .to_owned(),
            ),
            protocol: Protocol::Vless,
            ..Profile::default()
        };
        let config = build(&profile, &settings(), 9999).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        let inbounds = value["inbounds"].as_array().expect("inbounds");
        assert!(!inbounds.iter().any(|i| i["tag"] == "mixed-in"));
        assert!(inbounds.iter().any(|i| i["port"] == 9999));
    }

    /// A listen-less imported inbound binds loopback, never the engine's 0.0.0.0 default.
    #[test]
    fn an_imported_listener_without_listen_binds_loopback() {
        let profile = Profile {
            raw: Some(
                r#"{"inbounds":[{"tag":"mixed-in","protocol":"mixed","port":10820}],"outbounds":[{"protocol":"freedom"}]}"#
                    .to_owned(),
            ),
            protocol: Protocol::Vless,
            ..Profile::default()
        };
        let config = build(&profile, &settings(), 9999).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        let inbound = value["inbounds"]
            .as_array()
            .expect("inbounds")
            .iter()
            .find(|i| i["tag"] == "mixed-in")
            .expect("kept");
        assert_eq!(inbound["listen"], "127.0.0.1");
    }

    /// LAN mode keeps an imported listener's listen address, but must not leave it unauthenticated: the Front credentials are injected.
    #[test]
    fn a_lan_imported_listener_carries_the_front_credentials() {
        let mut settings = settings();
        settings.allow_lan = true;
        settings.proxy_username = "lan-user".to_owned();
        settings.proxy_password = "lan-pass".to_owned();
        let profile = Profile {
            raw: Some(
                r#"{"inbounds":[{"tag":"mixed-in","protocol":"mixed","port":10820}],"outbounds":[{"protocol":"freedom"}]}"#
                    .to_owned(),
            ),
            protocol: Protocol::Vless,
            ..Profile::default()
        };
        let config = build(&profile, &settings, 9999).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        let inbound = value["inbounds"]
            .as_array()
            .expect("inbounds")
            .iter()
            .find(|i| i["tag"] == "mixed-in")
            .expect("kept");
        assert!(
            inbound.get("listen").is_none(),
            "listen untouched in LAN mode"
        );
        assert_eq!(inbound["settings"]["auth"], "password");
        assert_eq!(inbound["settings"]["accounts"][0]["user"], "lan-user");
        assert_eq!(inbound["settings"]["accounts"][0]["pass"], "lan-pass");
    }

    /// String and range spellings of a front port collide the same as the numeric spelling.
    #[test]
    fn a_string_or_range_front_port_still_collides() {
        for port in ["\"9999\"", "\"9990-10000\""] {
            let profile = Profile {
                raw: Some(format!(
                    r#"{{"inbounds":[{{"tag":"mixed-in","protocol":"mixed","port":{port}}}],"outbounds":[{{"protocol":"freedom"}}]}}"#
                )),
                protocol: Protocol::Vless,
                ..Profile::default()
            };
            let config = build(&profile, &settings(), 9999).expect("config");
            let value: Value = serde_json::from_str(&config.json).expect("json");
            let inbounds = value["inbounds"].as_array().expect("inbounds");
            assert!(
                !inbounds.iter().any(|i| i["tag"] == "mixed-in"),
                "port spelling {port} dropped"
            );
            assert!(
                inbounds.iter().any(|i| i["port"] == 9999),
                "the front survives"
            );
        }
    }

    /// The app front routes to the profile's chosen outbound explicitly, even when freedom is ordered first.
    #[test]
    fn the_front_routes_to_the_chosen_outbound_not_the_first() {
        let profile = Profile {
            raw: Some(
                r#"{"outbounds":[{"tag":"direct","protocol":"freedom"},{"protocol":"vless","settings":{"address":"edge.example","port":443}}]}"#
                    .to_owned(),
            ),
            protocol: Protocol::Vless,
            chosen_outbound: Some(1),
            ..Profile::default()
        };
        let config = build(&profile, &settings(), 9999).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        let rules = value["routing"]["rules"].as_array().expect("rules");
        assert_eq!(rules[0]["inboundTag"], json!(["ferrox-client-in"]));
        assert_eq!(rules[0]["outboundTag"], "ferrox-proxy");
        assert_eq!(value["outbounds"][1]["tag"], "ferrox-proxy");
    }

    /// A routing object without a `rules` array (a common template shape) still gains the front rule, and an empty chosen tag is generated, never emitted empty.
    #[test]
    fn the_front_rule_survives_routing_without_rules_and_an_empty_tag() {
        let profile = Profile {
            raw: Some(
                r#"{"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"","protocol":"vless","settings":{"address":"edge.example","port":443}}],"routing":{"domainStrategy":"IPOnDemand"}}"#
                    .to_owned(),
            ),
            protocol: Protocol::Vless,
            chosen_outbound: Some(1),
            ..Profile::default()
        };
        let config = build(&profile, &settings(), 9999).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        let rules = value["routing"]["rules"].as_array().expect("rules");
        assert_eq!(rules[0]["inboundTag"], json!(["ferrox-client-in"]));
        assert_eq!(rules[0]["outboundTag"], "ferrox-proxy");
        assert_eq!(value["outbounds"][1]["tag"], "ferrox-proxy");
    }

    /// An imported TUN descriptor number is stripped: the engine's TUN fd only ever arrives via the guarded handoff.
    #[test]
    fn an_imported_tun_fd_is_stripped() {
        let mut settings = settings();
        settings.tun = true;
        let profile = Profile {
            raw: Some(
                r#"{"inbounds":[{"tag":"tun","protocol":"tun","fd":99,"settings":{"file_descriptor":98}}],"outbounds":[{"protocol":"freedom"}]}"#
                    .to_owned(),
            ),
            protocol: Protocol::Vless,
            ..Profile::default()
        };
        let config = build(&profile, &settings, 9999).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        let tun = value["inbounds"]
            .as_array()
            .expect("inbounds")
            .iter()
            .find(|i| i["protocol"] == "tun")
            .expect("tun kept");
        assert!(tun.get("fd").is_none(), "top-level fd stripped");
        assert!(
            tun["settings"].get("file_descriptor").is_none(),
            "settings fd stripped"
        );
    }

    /// A stated `auto_route=false` in TUN mode is forced true: reporting connected while capturing nothing is the failure this prevents.
    #[test]
    fn a_stated_false_auto_route_is_forced_true_in_tun_mode() {
        let mut settings = settings();
        settings.tun = true;
        let profile = Profile {
            raw: Some(
                r#"{"inbounds":[{"tag":"tun","protocol":"tun","settings":{"auto_route":false}}],"outbounds":[{"protocol":"freedom"}]}"#
                    .to_owned(),
            ),
            protocol: Protocol::Vless,
            ..Profile::default()
        };
        let config = build(&profile, &settings, 9999).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        let tun = value["inbounds"]
            .as_array()
            .expect("inbounds")
            .iter()
            .find(|i| i["protocol"] == "tun")
            .expect("tun kept");
        assert_eq!(tun["settings"]["auto_route"], true);
    }

    /// Cleared DNS settings in TUN mode still produce a resolver block and the dns-out route, never a tunnel with no DNS path.
    #[test]
    fn a_tun_document_with_cleared_dns_settings_still_resolves() {
        let mut settings = settings();
        settings.tun = true;
        settings.dns = crate::model::DnsSettings::default();
        let profile = Profile {
            link: Some(
                "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls#N"
                    .to_owned(),
            ),
            protocol: Protocol::Vless,
            ..Profile::default()
        };
        let config = build(&profile, &settings, 9999).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        assert_eq!(
            value["dns"]["servers"][0]["address"],
            "https://cloudflare-dns.com/dns-query"
        );
        let outbounds = value["outbounds"].as_array().expect("outbounds");
        assert!(
            outbounds.iter().any(|o| o["tag"] == "dns-out"),
            "the dns-out route exists"
        );
    }

    /// Cleared DNS settings in proxy mode still produce a resolver block: without one the engine falls back to the LAN stub resolver.
    #[test]
    fn a_proxy_document_with_cleared_dns_settings_still_resolves() {
        let mut settings = settings();
        settings.tun = false;
        settings.dns = crate::model::DnsSettings::default();
        let profile = Profile {
            link: Some(
                "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls#N"
                    .to_owned(),
            ),
            protocol: Protocol::Vless,
            ..Profile::default()
        };
        let config = build(&profile, &settings, 9999).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        assert_eq!(
            value["dns"]["servers"][0]["address"],
            "https://cloudflare-dns.com/dns-query"
        );
    }

    /// Split DNS with every remote server cleared keeps its localhost entry ahead of the default resolver instead of resolving only local names.
    #[test]
    fn split_dns_with_cleared_servers_keeps_localhost_and_adds_a_default() {
        let mut settings = settings();
        settings.tun = false;
        settings.dns = crate::model::DnsSettings {
            split: true,
            hosts: vec!["10.0.0.5 nas.local".to_owned()],
            ..crate::model::DnsSettings::default()
        };
        let profile = Profile {
            link: Some(
                "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls#N"
                    .to_owned(),
            ),
            protocol: Protocol::Vless,
            ..Profile::default()
        };
        let config = build(&profile, &settings, 9999).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        assert_eq!(value["dns"]["servers"][0]["address"], "localhost");
        assert_eq!(
            value["dns"]["servers"][1]["address"],
            "https://cloudflare-dns.com/dns-query"
        );
    }

    #[test]
    fn openvpn_and_openconnect_forms_round_trip_through_raw_outbounds() {
        let form = OpenVpnForm {
            server: "vpn.example.com".to_owned(),
            port: 1194,
            network: "tcp".to_owned(),
            username: "alice".to_owned(),
            password: "secret".to_owned(),
            server_name: "edge.example.com".to_owned(),
            ca_cert: "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----".to_owned(),
            auth_key_path: "/keys/tls-auth.key".to_owned(),
            auth_direction: "client".to_owned(),
            data_ciphers: "AES-256-GCM, AES-128-GCM".to_owned(),
            auth: "SHA256".to_owned(),
            extra_servers: vec![("backup.example.com".to_owned(), 443, "tcp".to_owned())],
            ..OpenVpnForm::default()
        };
        let raw = openvpn_outbound_json(&form);
        let back = openvpn_form_from_raw(&raw).expect("parses back");
        assert_eq!(back.server, form.server);
        assert_eq!(back.port, 1194);
        assert_eq!(back.network, "tcp");
        assert_eq!(back.username, "alice");
        assert_eq!(back.password, "secret");
        assert_eq!(back.server_name, "edge.example.com");
        assert_eq!(back.ca_cert, form.ca_cert);
        assert_eq!(back.auth_key_path, "/keys/tls-auth.key");
        assert_eq!(back.auth_direction, "client");
        assert_eq!(
            back.extra_servers,
            vec![("backup.example.com".to_owned(), 443, "tcp".to_owned())]
        );
        let value: Value = serde_json::from_str(&raw).expect("json");
        assert_eq!(value["protocol"], "openvpn");
        assert_eq!(
            value["settings"]["servers"][1]["server"],
            "backup.example.com"
        );
        assert_eq!(value["settings"]["auth"], "SHA256");
        let connect = OpenConnectForm {
            server: "https://vpn.example.com:8443/group".to_owned(),
            username: "alice".to_owned(),
            password: "secret".to_owned(),
            auth_group: "staff".to_owned(),
            cookie: String::new(),
        };
        let raw = openconnect_outbound_json(&connect);
        assert_eq!(openconnect_form_from_raw(&raw), Some(connect));
        assert!(openconnect_form_from_raw("{}").is_none());
        assert!(openvpn_form_from_raw("{}").is_none());
    }

    #[test]
    fn a_raw_document_in_tun_mode_keeps_its_tun_and_captures() {
        let mut settings = settings();
        settings.tun = true;
        let profile = Profile {
            raw: Some(
                r#"{"inbounds":[{"tag":"tun","protocol":"tun","settings":{"name":"xray0","MTU":1500}},{"tag":"mixed-in","protocol":"mixed","port":10820}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"address":"edge.example","port":443}}]}"#
                    .to_owned(),
            ),
            protocol: Protocol::Vless,
            ..Profile::default()
        };
        let config = build(&profile, &settings, 9999).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        let inbounds = value["inbounds"].as_array().expect("inbounds");
        let tun = inbounds
            .iter()
            .find(|i| i["protocol"] == "tun")
            .expect("tun kept");
        assert_eq!(tun["auto_route"], true);
        assert!(inbounds.iter().any(|i| i["tag"] == "mixed-in"));
        assert!(inbounds.iter().any(|i| i["port"] == 9999));
    }

    #[test]
    fn a_chained_lane_keeps_the_hidden_hop_ahead_of_the_udp_rule() {
        let lane = LaneSettings {
            kind: LaneKind::Veepn,
            chain_warp: true,
            udp_via: "direct".to_owned(),
            ..LaneSettings::default()
        };
        let config = build_lane(&lane, &settings(), 1000).expect("lane config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        let rules = value["routing"]["rules"].as_array().expect("rules");
        let hidden = rules
            .iter()
            .position(|rule| rule["inboundTag"] == json!([WARP_HOP_TAG]))
            .expect("hidden hop rule");
        let udp = rules
            .iter()
            .position(|rule| rule["network"] == "udp")
            .expect("udp rule");
        assert!(hidden < udp, "hidden hop must precede the udp rule");
        assert_eq!(rules[hidden]["outboundTag"], "warp");
        assert_eq!(rules[udp]["outboundTag"], "udp-direct");
    }

    #[test]
    fn a_raw_tun_document_with_null_dns_gets_the_default_resolver_and_route() {
        let mut settings = settings();
        settings.tun = true;
        let profile = Profile {
            raw: Some(
                r#"{"inbounds":[{"tag":"tun","protocol":"tun","settings":{}}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[]}}],"dns":null}"#
                    .to_owned(),
            ),
            protocol: Protocol::Vless,
            ..Profile::default()
        };
        let config = build(&profile, &settings, 9999).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        assert_eq!(
            value["dns"]["servers"][0]["address"],
            "https://cloudflare-dns.com/dns-query"
        );
        assert!(
            value["outbounds"]
                .as_array()
                .expect("outbounds")
                .iter()
                .any(|outbound| outbound["tag"] == DNS_OUT_TAG)
        );
        let rule = &value["routing"]["rules"][0];
        assert_eq!(rule["port"], 53);
        assert_eq!(rule["outboundTag"], DNS_OUT_TAG);
        assert_eq!(rule["inboundTag"], json!(["tun"]));
    }

    #[test]
    fn a_raw_tun_document_with_non_object_routing_gets_the_tun_dns_route() {
        for raw in [
            r#"{"inbounds":[{"tag":"tun","protocol":"tun","settings":{}}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[]}}],"routing":null}"#,
            r#"{"inbounds":[{"tag":"tun","protocol":"tun","settings":{}}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[]}}],"routing":[]}"#,
        ] {
            let mut settings = settings();
            settings.tun = true;
            let profile = Profile {
                raw: Some(raw.to_owned()),
                protocol: Protocol::Vless,
                ..Profile::default()
            };
            let config = build(&profile, &settings, 9999).expect("config");
            let value: Value = serde_json::from_str(&config.json).expect("json");
            let rule = &value["routing"]["rules"][0];
            assert_eq!(rule["port"], 53, "{raw}");
            assert_eq!(rule["outboundTag"], DNS_OUT_TAG, "{raw}");
            assert_eq!(rule["inboundTag"], json!(["tun"]), "{raw}");
            assert!(
                value["outbounds"]
                    .as_array()
                    .expect("outbounds")
                    .iter()
                    .any(|outbound| outbound["tag"] == DNS_OUT_TAG),
                "{raw}"
            );
        }
    }

    #[test]
    fn a_raw_tun_document_with_empty_dns_gets_the_default_resolver() {
        let mut settings = settings();
        settings.tun = true;
        let profile = Profile {
            raw: Some(
                r#"{"inbounds":[{"tag":"tun","protocol":"tun","settings":{}}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[]}}],"dns":{}}"#
                    .to_owned(),
            ),
            protocol: Protocol::Vless,
            ..Profile::default()
        };
        let config = build(&profile, &settings, 9999).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        assert_eq!(
            value["dns"]["servers"][0]["address"],
            "https://cloudflare-dns.com/dns-query"
        );
    }

    #[test]
    fn a_raw_tun_document_with_dns_out_rule_alone_still_gets_the_default_resolver() {
        let mut settings = settings();
        settings.tun = true;
        let profile = Profile {
            raw: Some(
                r#"{"inbounds":[{"tag":"tun","protocol":"tun","settings":{}}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[]}},{"tag":"dns-out","protocol":"dns","settings":{}}],"routing":{"rules":[{"type":"field","inboundTag":["tun"],"port":53,"outboundTag":"dns-out"}]}}"#
                    .to_owned(),
            ),
            protocol: Protocol::Vless,
            ..Profile::default()
        };
        let config = build(&profile, &settings, 9999).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        assert_eq!(
            value["dns"]["servers"][0]["address"],
            "https://cloudflare-dns.com/dns-query"
        );
        assert_eq!(
            value["outbounds"]
                .as_array()
                .expect("outbounds")
                .iter()
                .filter(|outbound| outbound["tag"] == DNS_OUT_TAG)
                .count(),
            1
        );
    }

    #[test]
    fn a_raw_tun_document_with_dns_out_rule_for_another_inbound_gets_the_tun_route() {
        let mut settings = settings();
        settings.tun = true;
        let profile = Profile {
            raw: Some(
                r#"{"inbounds":[{"tag":"tun","protocol":"tun","settings":{}}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[]}},{"tag":"dns-out","protocol":"dns","settings":{}}],"routing":{"rules":[{"type":"field","inboundTag":["other-in"],"port":53,"outboundTag":"dns-out"}]}}"#
                    .to_owned(),
            ),
            protocol: Protocol::Vless,
            ..Profile::default()
        };
        let config = build(&profile, &settings, 9999).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        assert_eq!(
            value["dns"]["servers"][0]["address"],
            "https://cloudflare-dns.com/dns-query"
        );
        let rules = value["routing"]["rules"].as_array().expect("rules");
        assert!(rules.iter().any(|rule| {
            rule["outboundTag"] == DNS_OUT_TAG && rule["inboundTag"] == json!(["tun"])
        }));
        assert_eq!(
            value["outbounds"]
                .as_array()
                .expect("outbounds")
                .iter()
                .filter(|outbound| outbound["tag"] == DNS_OUT_TAG)
                .count(),
            1
        );
    }

    #[test]
    fn a_raw_tun_document_with_a_port_53_rule_still_gets_the_default_resolver() {
        let mut settings = settings();
        settings.tun = true;
        let profile = Profile {
            raw: Some(
                r#"{"inbounds":[{"tag":"tun","protocol":"tun","settings":{}}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[]}},{"tag":"block","protocol":"blackhole"}],"routing":{"rules":[{"type":"field","port":53,"outboundTag":"block"}]}}"#
                    .to_owned(),
            ),
            protocol: Protocol::Vless,
            ..Profile::default()
        };
        let config = build(&profile, &settings, 9999).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        assert_eq!(
            value["dns"]["servers"][0]["address"],
            "https://cloudflare-dns.com/dns-query"
        );
        assert!(
            value["outbounds"]
                .as_array()
                .expect("outbounds")
                .iter()
                .all(|outbound| outbound["tag"] != DNS_OUT_TAG)
        );
        assert_eq!(value["routing"]["rules"][0]["outboundTag"], "block");
    }

    #[test]
    fn a_raw_document_drops_the_device_in_proxy_mode() {
        let profile = Profile {
            raw: Some(
                r#"{"inbounds":[{"tag":"tun","protocol":"tun","settings":{}},{"tag":"mixed-in","protocol":"mixed","port":10820}],"outbounds":[{"protocol":"freedom"}]}"#
                    .to_owned(),
            ),
            protocol: Protocol::Vless,
            ..Profile::default()
        };
        let config = build(&profile, &settings(), 9999).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        let inbounds = value["inbounds"].as_array().expect("inbounds");
        assert!(!inbounds.iter().any(|i| i["protocol"] == "tun"));
        assert!(inbounds.iter().any(|i| i["tag"] == "mixed-in"));
    }

    #[test]
    fn a_raw_document_keeps_one_front_inbound() {
        let profile = Profile {
            raw: Some(
                r#"{"inbounds":[{"tag":"ferrox-client-in","protocol":"socks","port":1111}],"outbounds":[{"protocol":"freedom"}]}"#
                    .to_owned(),
            ),
            protocol: Protocol::Vless,
            ..Profile::default()
        };
        let config = build(&profile, &settings(), 9999).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        let inbounds = value["inbounds"].as_array().expect("inbounds");
        let front: Vec<_> = inbounds
            .iter()
            .filter(|i| i["tag"] == "ferrox-client-in")
            .collect();
        assert_eq!(front.len(), 1);
        assert_eq!(front[0]["port"], 9999);
    }

    #[test]
    fn a_front_tagged_device_still_leaves_one_device() {
        let settings = Settings {
            tun: true,
            ..settings()
        };
        let profile = Profile {
            raw: Some(
                r#"{"inbounds":[{"tag":"ferrox-client-in","protocol":"tun","settings":{}}],"outbounds":[{"protocol":"freedom"}]}"#
                    .to_owned(),
            ),
            protocol: Protocol::Vless,
            ..Profile::default()
        };
        let config = build(&profile, &settings, 9999).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        let inbounds = value["inbounds"].as_array().expect("inbounds");
        assert_eq!(
            inbounds.iter().filter(|i| i["protocol"] == "tun").count(),
            1
        );
        assert_eq!(
            inbounds
                .iter()
                .filter(|i| i["tag"] == "ferrox-client-in")
                .count(),
            1
        );
    }

    #[test]
    fn a_trojan_link_becomes_a_server_outbound() {
        let profile = Profile {
            link: Some("trojan://secret@example.com:443#T".to_owned()),
            protocol: Protocol::Trojan,
            ..Profile::default()
        };
        let config = build(&profile, &settings(), 1000).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        assert_eq!(
            value["outbounds"][0]["settings"]["servers"][0]["password"],
            "secret"
        );
        assert_eq!(
            value["outbounds"][0]["streamSettings"]["security"], "tls",
            "a trojan link without `security` is TLS, never plaintext"
        );
    }

    /// Decoded trojan passwords keep encoded colons: the whole userinfo is the password.
    #[test]
    fn a_trojan_password_keeps_its_encoded_colon() {
        let profile = Profile {
            link: Some("trojan://p%40ss%3Aword@example.com:443#T".to_owned()),
            protocol: Protocol::Trojan,
            ..Profile::default()
        };
        let config = build(&profile, &settings(), 1000).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        assert_eq!(
            value["outbounds"][0]["settings"]["servers"][0]["password"],
            "p@ss:word"
        );
    }

    /// The certificate pin reaches tlsSettings instead of being silently dropped.
    #[test]
    fn a_tls_pin_survives_the_gui_share_conversion() {
        let profile = Profile {
            link: Some(
                "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&pinnedPeerCertSha256=AB12CD#N"
                    .to_owned(),
            ),
            protocol: Protocol::Vless,
            ..Profile::default()
        };
        let config = build(&profile, &settings(), 1000).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        assert_eq!(
            value["outbounds"][0]["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"],
            "AB12CD"
        );
    }

    #[test]
    fn a_hysteria_auth_keeps_an_encoded_colon() {
        let profile = Profile {
            link: Some("hysteria2://user%3Apass@example.com:443#H".to_owned()),
            protocol: Protocol::Hysteria2,
            ..Profile::default()
        };
        let config = build(&profile, &settings(), 1000).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        assert_eq!(value["outbounds"][0]["settings"]["auth"], "user:pass");
    }

    /// A hysteria2 salamander password reaches tlsSettings.
    #[test]
    fn a_hysteria2_obfs_password_survives_the_gui_share_conversion() {
        let profile = Profile {
            link: Some(
                "hysteria2://pw@example.com:443?obfs=salamander&obfs-password=secret&insecure=1#H"
                    .to_owned(),
            ),
            protocol: Protocol::Hysteria2,
            ..Profile::default()
        };
        let config = build(&profile, &settings(), 1000).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        assert_eq!(
            value["outbounds"][0]["streamSettings"]["tlsSettings"]["obfs-password"],
            "secret"
        );
    }

    #[test]
    fn a_juicity_link_builds_quic_and_tls_settings() {
        let profile = Profile {
            link: Some(
                "juicity://11111111-1111-1111-1111-111111111111:pw@example.com:443?peer=edge.example&congestion_control=cubic&enable_0rtt=OFF&heartbeat=15&underlay=1&skipVerify=1&pinned_certchain_sha256=y6a_I2P07FuA8XjUdFWfxZFoPSVK4V63XiVdRX2LseA%3D&pinnedPeerCertSha256=AB12&ech=abc&vcn=front.example#J"
                    .to_owned(),
            ),
            protocol: Protocol::Juicity,
            ..Profile::default()
        };
        let config = build(&profile, &settings(), 1000).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        let outbound = &value["outbounds"][0];
        assert_eq!(outbound["protocol"], "juicity");
        let settings = &outbound["settings"];
        assert_eq!(settings["address"], "example.com");
        assert_eq!(settings["port"], 443);
        assert_eq!(settings["uuid"], "11111111-1111-1111-1111-111111111111");
        assert_eq!(settings["password"], "pw");
        assert_eq!(settings["congestion_control"], "cubic");
        assert_eq!(settings["enable_0rtt"], false);
        assert_eq!(settings["keep_alive_interval"], 15);
        assert_eq!(
            settings["pinned_certchain_sha256"],
            "y6a_I2P07FuA8XjUdFWfxZFoPSVK4V63XiVdRX2LseA="
        );
        assert_eq!(settings["underlay"], true);
        let tls = &outbound["streamSettings"]["tlsSettings"];
        assert_eq!(outbound["streamSettings"]["security"], "tls");
        assert_eq!(tls["serverName"], "edge.example");
        assert_eq!(tls["alpn"], serde_json::json!(["h3"]));
        assert_eq!(tls["allowInsecure"], true);
        assert_eq!(tls["pinnedPeerCertSha256"], "AB12");
        assert_eq!(tls["echConfigList"], "abc");
        assert_eq!(tls["verifyPeerCertByName"], "front.example");
    }

    #[test]
    fn a_tls_pin_survives_the_bespoke_builders() {
        for (link, protocol) in [
            (
                "hysteria2://pw@example.com:443?pinnedPeerCertSha256=AB12#H",
                Protocol::Hysteria2,
            ),
            (
                "tuic://11111111-1111-1111-1111-111111111111:pw@example.com:443?pinnedPeerCertSha256=AB12#T",
                Protocol::Tuic,
            ),
            (
                "juicity://11111111-1111-1111-1111-111111111111:pw@example.com:443?pinnedPeerCertSha256=AB12#J",
                Protocol::Juicity,
            ),
            (
                "anytls://pw@example.com:443?pinnedPeerCertSha256=AB12#A",
                Protocol::AnyTls,
            ),
            (
                "shadowtls://pw@example.com:443?pinnedPeerCertSha256=AB12#S",
                Protocol::ShadowTls,
            ),
            (
                "naive+https://user:pass@example.com:443?pinnedPeerCertSha256=AB12#N",
                Protocol::Naive,
            ),
        ] {
            let profile = Profile {
                link: Some(link.to_owned()),
                protocol,
                ..Profile::default()
            };
            let config = build(&profile, &settings(), 1000).expect("config");
            let value: Value = serde_json::from_str(&config.json).expect("json");
            assert_eq!(
                value["outbounds"][0]["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"],
                "AB12",
                "{link}"
            );
        }
    }

    #[test]
    fn a_socks_link_keeps_its_tls_settings() {
        let profile = Profile {
            link: Some("socks://u:p@example.com:1080?security=tls&sni=edge.example#S".to_owned()),
            protocol: Protocol::Socks,
            ..Profile::default()
        };
        let config = build(&profile, &settings(), 1000).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        assert_eq!(value["outbounds"][0]["streamSettings"]["security"], "tls");
        assert_eq!(
            value["outbounds"][0]["streamSettings"]["tlsSettings"]["serverName"],
            "edge.example"
        );
    }

    #[test]
    fn a_vmess_base64_link_honors_uppercase_net_and_tls() {
        let body = STANDARD.encode(
            r#"{"add":"example.com","port":443,"id":"11111111-1111-1111-1111-111111111111","net":"WS","path":"/ws","host":"cdn.example","tls":"TLS"}"#,
        );
        let profile = Profile {
            link: Some(format!("vmess://{body}#V")),
            protocol: Protocol::Vmess,
            ..Profile::default()
        };
        let config = build(&profile, &settings(), 1000).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        assert_eq!(value["outbounds"][0]["streamSettings"]["network"], "ws");
        assert_eq!(value["outbounds"][0]["streamSettings"]["security"], "tls");
        assert_eq!(
            value["outbounds"][0]["streamSettings"]["wsSettings"]["headers"]["Host"],
            "cdn.example"
        );
    }

    #[test]
    fn a_url_style_vmess_link_becomes_a_vmess_outbound() {
        let profile = Profile {
            link: Some(
                "vmess://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&type=ws#V"
                    .to_owned(),
            ),
            protocol: Protocol::Vmess,
            ..Profile::default()
        };
        let config = build(&profile, &settings(), 1000).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        let server = &value["outbounds"][0]["settings"]["vnext"][0];
        assert_eq!(server["address"], "example.com");
        assert_eq!(server["port"], 443);
    }

    #[test]
    fn http_share_links_keep_their_method_and_headers() {
        let uuid = "11111111-1111-1111-1111-111111111111";
        let plain = format!(
            "vless://{uuid}@example.com:80?type=http&security=none&path=%2Ftunnel&host=carrier.test&method=POST&headers=%7B%22X-Test%22%3A%22yes%22%2C%22X-List%22%3A%5B%22one%22%2C%22two%22%5D%7D#V"
        );
        let outbound = outbound_from_link(&plain, Protocol::Vless).expect("usable");
        let http = &outbound["streamSettings"]["httpSettings"];
        assert_eq!(http["path"], "/tunnel");
        assert_eq!(http["host"][0], "carrier.test");
        assert_eq!(http["method"], "POST");
        assert_eq!(http["headers"]["X-Test"], "yes");
        assert_eq!(http["headers"]["X-List"], json!(["one", "two"]));

        let encoded = format!(
            "vmess://{uuid}@example.com:80?type=http&security=none&path=%2Ftunnel&host=carrier.test&method=PATCH&headers=%7B%22X-Test%22%3A%22yes%22%7D#V"
        );
        let outbound = outbound_from_link(&encoded, Protocol::Vmess).expect("usable");
        let http = &outbound["streamSettings"]["httpSettings"];
        assert_eq!(http["method"], "PATCH");
        assert_eq!(http["headers"]["X-Test"], "yes");

        for (headers, expected_list) in [
            (
                json!({"X-Test": "yes", "X-List": ["one", "two"]}),
                json!(["one", "two"]),
            ),
            (
                Value::String(r#"{"X-Test":"yes","X-List":["one","two"]}"#.to_owned()),
                json!(["one", "two"]),
            ),
            (json!(["X-Test: yes", "X-List: one"]), json!("one")),
        ] {
            let body = STANDARD.encode(
                json!({
                    "add": "example.com",
                    "port": 80,
                    "id": uuid,
                    "net": "http",
                    "path": "/tunnel",
                    "host": "carrier.test",
                    "method": "POST",
                    "headers": headers,
                })
                .to_string(),
            );
            let outbound =
                outbound_from_link(&format!("vmess://{body}#V"), Protocol::Vmess).expect("usable");
            let http = &outbound["streamSettings"]["httpSettings"];
            assert_eq!(http["method"], "POST");
            assert_eq!(http["headers"]["X-Test"], "yes");
            assert_eq!(http["headers"]["X-List"], expected_list);
        }
    }

    #[test]
    fn an_h3_http_share_link_imports_as_h3() {
        let vless = "vless://11111111-1111-1111-1111-111111111111@example.com:443?type=H3&security=tls&sni=edge.test&path=%2Fh3&host=carrier.test#V";
        let outbound = outbound_from_link(vless, Protocol::Vless).expect("h3 is accepted");
        assert_eq!(outbound["streamSettings"]["network"], "h3");
        let http = &outbound["streamSettings"]["httpSettings"];
        assert_eq!(http["path"], "/h3");
        assert_eq!(http["host"][0], "carrier.test");
        let body = STANDARD.encode(
            json!({
                "add": "example.com",
                "port": 443,
                "id": "11111111-1111-1111-1111-111111111111",
                "net": "h3",
                "tls": "tls",
            })
            .to_string(),
        );
        let outbound = outbound_from_link(&format!("vmess://{body}#V"), Protocol::Vmess)
            .expect("h3 is accepted");
        assert_eq!(outbound["streamSettings"]["network"], "h3");
        assert!(outbound["streamSettings"]["httpSettings"].is_object());
    }

    #[test]
    fn a_http_share_with_malformed_headers_is_refused() {
        let vless = "vless://11111111-1111-1111-1111-111111111111@example.com:80?type=http&security=none&headers=not-json#V";
        let error =
            outbound_from_link(vless, Protocol::Vless).expect_err("bad headers are refused");
        assert!(error.contains("headers"), "{error}");
        let body = STANDARD.encode(
            json!({
                "add": "example.com",
                "port": 80,
                "id": "11111111-1111-1111-1111-111111111111",
                "net": "http",
                "headers": ["missing-colon"],
            })
            .to_string(),
        );
        let error = outbound_from_link(&format!("vmess://{body}#V"), Protocol::Vmess)
            .expect_err("a malformed header line is refused");
        assert!(error.contains("headers"), "{error}");
    }

    #[test]
    fn a_vmess_link_without_a_port_is_refused() {
        let body =
            STANDARD.encode(r#"{"add":"example.com","id":"11111111-1111-1111-1111-111111111111"}"#);
        let profile = Profile {
            link: Some(format!("vmess://{body}#V")),
            protocol: Protocol::Vmess,
            ..Profile::default()
        };
        assert!(build(&profile, &settings(), 1000).is_err());
    }

    #[test]
    fn a_methodless_shadowsocks_link_is_refused() {
        let profile = Profile {
            link: Some("ss://justpassword@example.com:8388#S".to_owned()),
            protocol: Protocol::Shadowsocks,
            ..Profile::default()
        };
        assert!(build(&profile, &settings(), 1000).is_err());
    }

    #[test]
    fn a_wireguard_link_with_a_bad_reserved_entry_is_refused() {
        let profile = Profile {
            link: Some("wg://priv@example.com:51820?publickey=PK&reserved=1,x,3#W".to_owned()),
            protocol: Protocol::Wireguard,
            ..Profile::default()
        };
        assert!(build(&profile, &settings(), 1000).is_err());
    }

    #[test]
    fn a_wireguard_link_keeps_reserved_above_peers_and_allowed_ips_on_the_peer() {
        let profile = Profile {
            link: Some(
                "wg://priv@example.com:51820?publickey=PK&reserved=1,2,3&allowedIPs=10.0.0.0/24,10.1.0.0/16#W"
                    .to_owned(),
            ),
            protocol: Protocol::Wireguard,
            ..Profile::default()
        };
        let config = build(&profile, &settings(), 1000).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        let settings = &value["outbounds"][0]["settings"];
        assert_eq!(settings["reserved"], json!([1, 2, 3]));
        assert!(settings["peers"][0].get("reserved").is_none());
        assert_eq!(
            settings["peers"][0]["allowedIPs"],
            json!(["10.0.0.0/24", "10.1.0.0/16"])
        );
    }

    #[test]
    fn camel_case_share_parameters_are_honored() {
        let profile = Profile {
            link: Some(
                "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=TLS&type=GRPC&serviceName=svc&allowInsecure=1#V"
                    .to_owned(),
            ),
            protocol: Protocol::Vless,
            ..Profile::default()
        };
        let config = build(&profile, &settings(), 1000).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        assert_eq!(value["outbounds"][0]["streamSettings"]["network"], "grpc");
        assert_eq!(
            value["outbounds"][0]["streamSettings"]["grpcSettings"]["serviceName"],
            "svc"
        );
        assert_eq!(
            value["outbounds"][0]["streamSettings"]["tlsSettings"]["allowInsecure"],
            true
        );
    }

    #[test]
    fn a_snell_link_becomes_a_snell_outbound() {
        let profile = Profile {
            link: Some(
                "snell://the-psk@example.com:8388?version=5&obfs=http&obfs-host=cdn.example&reuse=true#S"
                    .to_owned(),
            ),
            protocol: Protocol::Snell,
            ..Profile::default()
        };
        let config = build(&profile, &settings(), 1000).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        let outbound = &value["outbounds"][0];
        assert_eq!(outbound["protocol"], "snell");
        assert_eq!(outbound["settings"]["version"], 5);
        assert_eq!(outbound["settings"]["psk"], "the-psk");
        assert_eq!(outbound["settings"]["server"], "example.com");
        assert_eq!(outbound["settings"]["server_port"], 8388);
        assert_eq!(outbound["settings"]["obfs_mode"], "http");
        assert_eq!(outbound["settings"]["obfs_host"], "cdn.example");
        assert_eq!(outbound["settings"]["reuse"], true);
    }

    #[test]
    fn a_portless_snell_link_uses_the_snell_default() {
        let profile = Profile {
            link: Some("snell://the-psk@example.com#S".to_owned()),
            protocol: Protocol::Snell,
            ..Profile::default()
        };
        let config = build(&profile, &settings(), 1000).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        assert_eq!(value["outbounds"][0]["settings"]["server_port"], 8388);
    }

    #[test]
    fn a_legacy_shadowsocks_ipv6_host_loses_its_brackets() {
        let body = STANDARD.encode("aes-256-gcm:the-password@[::1]:8388");
        let profile = Profile {
            link: Some(format!("ss://{body}#L")),
            protocol: Protocol::Shadowsocks,
            ..Profile::default()
        };
        let config = build(&profile, &settings(), 1000).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        let server = &value["outbounds"][0]["settings"]["servers"][0];
        assert_eq!(server["address"], "::1");
        assert_eq!(server["port"], 8388);
    }

    #[test]
    fn a_url_safe_shadowsocks_body_becomes_a_whole_outbound() {
        let body = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode("aes-256-gcm:~~>>??@example.com:8388");
        let profile = Profile {
            link: Some(format!("ss://{body}#U")),
            protocol: Protocol::Shadowsocks,
            ..Profile::default()
        };
        let config = build(&profile, &settings(), 1000).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        let server = &value["outbounds"][0]["settings"]["servers"][0];
        assert_eq!(server["address"], "example.com");
        assert_eq!(server["port"], 8388);
        assert_eq!(server["method"], "aes-256-gcm");
        assert_eq!(server["password"], "~~>>??");
    }

    #[test]
    fn a_url_safe_vmess_body_becomes_a_whole_outbound() {
        let body = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            r#"{"add":"edge.example","port":"8443","id":"11111111-1111-1111-1111-111111111111","ps":"U"}"#,
        );
        let profile = Profile {
            link: Some(format!("vmess://{body}#U")),
            protocol: Protocol::Vmess,
            ..Profile::default()
        };
        let config = build(&profile, &settings(), 1000).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        let server = &value["outbounds"][0]["settings"]["vnext"][0];
        assert_eq!(server["address"], "edge.example");
        assert_eq!(server["port"], 8443);
    }

    #[test]
    fn a_legacy_shadowsocks_link_becomes_a_whole_outbound() {
        let body = STANDARD.encode("aes-256-gcm:the-password@example.com:8388");
        let profile = Profile {
            link: Some(format!("ss://{body}#L")),
            protocol: Protocol::Shadowsocks,
            ..Profile::default()
        };
        let config = build(&profile, &settings(), 1000).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        let server = &value["outbounds"][0]["settings"]["servers"][0];
        assert_eq!(server["address"], "example.com");
        assert_eq!(server["port"], 8388);
        assert_eq!(server["method"], "aes-256-gcm");
        assert_eq!(server["password"], "the-password");
    }

    #[test]
    fn tun_bypass_prefixes_reach_the_tun_inbound() {
        let mut settings = settings();
        settings.tun = true;
        settings.tun_exclude = vec!["192.168.1.0/24".to_owned()];
        let lane = LaneSettings {
            kind: LaneKind::Warp,
            ..LaneSettings::default()
        };
        let config = build_lane(&lane, &settings, 1000).expect("lane config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        assert_eq!(
            value["inbounds"][1]["settings"]["route_exclude_address"][0],
            "192.168.1.0/24"
        );
    }

    #[test]
    fn the_tun_dns_hijack_toggle_reaches_the_tun_inbound() {
        let mut settings = settings();
        settings.tun = true;
        settings.dns.tun_dns_hijack = true;
        settings.dns.tun_dns_hijack_address = "192.0.2.53".to_owned();
        let lane = LaneSettings {
            kind: LaneKind::Warp,
            ..LaneSettings::default()
        };
        let config = build_lane(&lane, &settings, 1000).expect("lane config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        assert_eq!(value["inbounds"][1]["settings"]["dns_mode"], "hijack");
        assert_eq!(
            value["inbounds"][1]["settings"]["dns_address"][0],
            "192.0.2.53"
        );
    }

    #[test]
    fn a_lane_without_udp_answers_tun_dns_without_the_toggle() {
        assert!(lane_forces_dns_hijack(LaneKind::Veepn));
        assert!(!lane_forces_dns_hijack(LaneKind::Foxy));
        let dns = settings().dns;
        let inbound = tun_inbound(&[], 1500, "gvisor", &dns, true);
        assert_eq!(inbound["settings"]["dns_mode"], "hijack");
        assert_eq!(inbound["settings"]["dns_address"][0], "1.1.1.1");
    }

    #[test]
    fn a_udp_less_lane_keeps_only_the_encrypted_dns_servers() {
        let settings = settings();
        let lane = LaneSettings {
            kind: LaneKind::Veepn,
            ..LaneSettings::default()
        };
        let config = build_lane(&lane, &settings, 1000).expect("lane config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        let addresses: Vec<&str> = value["dns"]["servers"]
            .as_array()
            .expect("servers")
            .iter()
            .filter_map(|server| server["address"].as_str())
            .collect();
        assert!(!addresses.contains(&"1.1.1.1"));
        assert!(!addresses.contains(&"8.8.8.8"));
        assert!(addresses.contains(&"https://cloudflare-dns.com/dns-query"));
    }

    #[test]
    fn a_udp_lane_keeps_its_plain_dns_servers() {
        let settings = settings();
        let lane = LaneSettings {
            kind: LaneKind::Warp,
            ..LaneSettings::default()
        };
        let config = build_lane(&lane, &settings, 1000).expect("lane config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        let addresses: Vec<&str> = value["dns"]["servers"]
            .as_array()
            .expect("servers")
            .iter()
            .filter_map(|server| server["address"].as_str())
            .collect();
        assert!(addresses.contains(&"1.1.1.1"));
        assert!(addresses.contains(&"8.8.8.8"));
        assert!(addresses.contains(&"https://cloudflare-dns.com/dns-query"));
    }

    #[test]
    fn the_tun_mtu_is_clamped_to_the_reference_range() {
        let mut settings = settings();
        settings.tun = true;
        let lane = LaneSettings {
            kind: LaneKind::Warp,
            ..LaneSettings::default()
        };
        let inbound_mtu = |settings: &Settings| -> u64 {
            let config = build_lane(&lane, settings, 1000).expect("lane config");
            let value: Value = serde_json::from_str(&config.json).expect("json");
            value["inbounds"][1]["settings"]["mtu"]
                .as_u64()
                .expect("mtu")
        };
        assert_eq!(inbound_mtu(&settings), u64::from(DEFAULT_TUN_MTU));
        settings.tun_mtu = 575;
        assert_eq!(inbound_mtu(&settings), u64::from(MIN_TUN_MTU));
        settings.tun_mtu = 576;
        assert_eq!(inbound_mtu(&settings), 576);
        settings.tun_mtu = 9000;
        assert_eq!(inbound_mtu(&settings), 9000);
        settings.tun_mtu = 9001;
        assert_eq!(inbound_mtu(&settings), u64::from(MAX_TUN_MTU));
    }

    #[test]
    fn the_singbox_tun_inbound_carries_the_named_mtu() {
        let mut settings = settings();
        settings.tun = true;
        settings.tun_mtu = 1280;
        let outbound =
            serde_json::json!({"type": "socks", "server": "192.0.2.1", "server_port": 1080});
        assert_eq!(
            singbox_document(&outbound, &settings, 1000)["inbounds"][1]["mtu"].as_u64(),
            Some(1280)
        );
        settings.tun_mtu = 9001;
        assert_eq!(
            singbox_document(&outbound, &settings, 1000)["inbounds"][1]["mtu"].as_u64(),
            Some(MAX_TUN_MTU.into())
        );
    }

    /// Conflicting levels: the engine reads `settings.auto_route` first, so a top-level true must not mask a settings-level false (and routing keys alone must force capture on).
    #[test]
    fn a_conflicting_auto_route_is_forced_true_at_both_levels() {
        let mut settings = settings();
        settings.tun = true;
        let profile = Profile {
            raw: Some(
                r#"{"inbounds":[{"tag":"tun","protocol":"tun","auto_route":true,"settings":{"auto_route":false}}],"outbounds":[{"protocol":"freedom"}]}"#
                    .to_owned(),
            ),
            protocol: Protocol::Vless,
            ..Profile::default()
        };
        let config = build(&profile, &settings, 9999).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        let tun = value["inbounds"]
            .as_array()
            .expect("inbounds")
            .iter()
            .find(|i| i["protocol"] == "tun")
            .expect("tun kept");
        assert_eq!(tun["auto_route"], true);
        assert_eq!(tun["settings"]["auto_route"], true);
    }

    /// A non-object `settings` value must not defeat LAN credential injection: it is replaced, never left to serve unauthenticated.
    #[test]
    fn a_lan_listener_with_non_object_settings_still_gets_credentials() {
        let mut settings = settings();
        settings.allow_lan = true;
        settings.proxy_username = "lan-user".to_owned();
        settings.proxy_password = "lan-pass".to_owned();
        let profile = Profile {
            raw: Some(
                r#"{"inbounds":[{"tag":"mixed-in","protocol":"mixed","port":10820,"settings":null}],"outbounds":[{"protocol":"freedom"}]}"#
                    .to_owned(),
            ),
            protocol: Protocol::Vless,
            ..Profile::default()
        };
        let config = build(&profile, &settings, 9999).expect("config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        let inbound = value["inbounds"]
            .as_array()
            .expect("inbounds")
            .iter()
            .find(|i| i["tag"] == "mixed-in")
            .expect("kept");
        assert_eq!(inbound["settings"]["auth"], "password");
        assert_eq!(inbound["settings"]["accounts"][0]["user"], "lan-user");
    }

    #[test]
    fn the_singbox_document_tags_its_proxy_outbound() {
        let settings = settings();
        let outbound =
            serde_json::json!({"type": "socks", "server": "192.0.2.1", "server_port": 1080});
        let document = singbox_document(&outbound, &settings, 1000);
        assert_eq!(document["outbounds"][0]["tag"], "proxy");
        assert_eq!(document["route"]["final"], "proxy");
    }

    #[test]
    fn an_invalid_singbox_port_rule_is_not_an_unconditional_match() {
        let mut settings = settings();
        settings.routing = vec![
            RoutingRule::new(RouteKind::Port, "not-a-port", RouteAction::Block),
            RoutingRule::new(RouteKind::SourcePort, "0", RouteAction::Block),
        ];
        let outbound =
            serde_json::json!({"type": "socks", "server": "192.0.2.1", "server_port": 1080});
        let document = singbox_document(&outbound, &settings, 1000);
        assert_eq!(document["route"]["rules"].as_array().map(Vec::len), Some(0));
    }

    #[test]
    fn a_singbox_port_expression_keeps_bare_ports_valid_ranges() {
        let mut settings = settings();
        settings.routing = vec![
            RoutingRule::new(RouteKind::Port, "80,443", RouteAction::Block),
            RoutingRule::new(RouteKind::Port, "8000-8100,9000", RouteAction::Direct),
        ];
        let outbound =
            serde_json::json!({"type": "socks", "server": "192.0.2.1", "server_port": 1080});
        let document = singbox_document(&outbound, &settings, 1000);
        let rules = document["route"]["rules"].as_array().expect("rules");
        assert_eq!(rules[0]["port"], serde_json::json!([80, 443]));
        assert_eq!(
            rules[1]["port_range"],
            serde_json::json!(["8000:8100", "9000:9000"])
        );
    }

    #[test]
    fn hosts_survive_without_a_resolver_server() {
        let mut settings = settings();
        settings.dns.servers.clear();
        settings.dns.doh_servers.clear();
        settings.dns.dot_servers.clear();
        settings.dns.hosts = vec!["10.0.0.5 nas.local # comment".to_owned()];
        let lane = LaneSettings {
            kind: LaneKind::Warp,
            ..LaneSettings::default()
        };
        let config = build_lane(&lane, &settings, 1000).expect("lane config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        assert_eq!(value["dns"]["hosts"]["nas.local"][0], "10.0.0.5");
        // Proxy mode installs the same encrypted default as TUN mode: a hosts-only block must not resolve through the LAN stub.
        assert_eq!(value["dns"]["servers"].as_array().map(Vec::len), Some(1));
        assert_eq!(
            value["dns"]["servers"][0]["address"],
            "https://cloudflare-dns.com/dns-query"
        );
        settings.tun = true;
        let config = build_lane(&lane, &settings, 1000).expect("lane config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        assert_eq!(
            value["dns"]["servers"][0]["address"],
            "https://cloudflare-dns.com/dns-query"
        );
    }

    #[test]
    fn an_old_settings_document_keeps_the_automatic_tun_mtu() {
        let settings: Settings = serde_json::from_str("{}").expect("an old settings document");
        assert_eq!(settings.tun_mtu, 0);
        assert_eq!(normalize_tun_mtu(settings.tun_mtu), 0);
        assert_eq!(tun_mtu(&settings), DEFAULT_TUN_MTU);
        assert_eq!(normalize_tun_mtu(1), MIN_TUN_MTU);
        assert_eq!(normalize_tun_mtu(9001), MAX_TUN_MTU);
    }

    #[test]
    fn split_dns_answers_local_names_before_the_catch_all() {
        let mut settings = settings();
        settings.dns.split = true;
        let lane = LaneSettings {
            kind: LaneKind::Warp,
            ..LaneSettings::default()
        };
        let config = build_lane(&lane, &settings, 1000).expect("lane config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        assert_eq!(value["dns"]["servers"][0]["address"], "localhost");
        assert_eq!(value["dns"]["servers"][0]["domains"][0], "domain:local");
        assert_eq!(
            value["dns"]["servers"][1]["address"], "https://cloudflare-dns.com/dns-query",
            "encrypted servers come before plain ones (serial fallback must not downgrade first)"
        );
    }

    #[test]
    fn fake_dns_adds_its_server_and_pool() {
        let mut settings = settings();
        settings.dns.fake_dns = true;
        let lane = LaneSettings {
            kind: LaneKind::Warp,
            ..LaneSettings::default()
        };
        let config = build_lane(&lane, &settings, 1000).expect("lane config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        assert_eq!(value["dns"]["servers"][0]["address"], "fakedns");
        assert_eq!(value["fakeDns"]["ipPool"], "198.18.0.0/15");
        assert_eq!(value["fakeDns"]["poolSize"], 32768);
        assert_eq!(
            value["inbounds"][0]["sniffing"]["destOverride"][0],
            "fakedns"
        );
    }

    #[test]
    fn routing_rules_translate_to_xray_fields() {
        let rules = vec![
            RoutingRule::new(RouteKind::DomainSuffix, "example.com", RouteAction::Direct),
            RoutingRule::new(RouteKind::GeoIp, "ir", RouteAction::Proxy),
            RoutingRule::new(RouteKind::Port, "443", RouteAction::Block),
        ];
        let out = routing_rules(&rules);
        assert_eq!(out[0]["domain"][0], "domain:example.com");
        assert_eq!(out[0]["outboundTag"], "direct");
        assert_eq!(out[1]["ip"][0], "geoip:ir");
        assert_eq!(out[2]["port"], "443");
        assert_eq!(out[2]["outboundTag"], "block");
    }

    #[test]
    fn extended_routing_kinds_translate_to_xray_fields() {
        let rules = vec![
            RoutingRule::new(RouteKind::DomainRegex, r"^ads\.", RouteAction::Block),
            RoutingRule::new(RouteKind::Port, "80,8000-8100", RouteAction::Direct),
            RoutingRule::new(RouteKind::SourceIp, "192.168.1.20", RouteAction::Proxy),
            RoutingRule::new(RouteKind::SourcePort, "1000-2000", RouteAction::Direct),
            RoutingRule::new(RouteKind::InboundTag, "tun-in", RouteAction::Block),
            RoutingRule::new(RouteKind::Protocol, "bittorrent", RouteAction::Block),
            RoutingRule::new(RouteKind::User, "alice", RouteAction::Direct),
        ];
        let out = routing_rules(&rules);
        assert_eq!(out.len(), 7);
        assert_eq!(out[0]["domain"][0], r"regexp:^ads\.");
        assert_eq!(out[1]["port"], "80,8000-8100");
        assert_eq!(out[2]["source"][0], "192.168.1.20");
        assert_eq!(out[3]["sourcePort"], "1000-2000");
        assert_eq!(out[4]["inboundTag"][0], "tun-in");
        assert_eq!(out[5]["protocol"][0], "bittorrent");
        assert_eq!(out[6]["user"][0], "alice");
    }

    #[test]
    fn an_unusable_route_value_is_dropped_instead_of_matching_everything() {
        let rules = vec![RoutingRule::new(
            RouteKind::Port,
            "not-a-port",
            RouteAction::Block,
        )];
        assert_eq!(routing_rules(&rules).len(), 0);
        assert!(valid_port_expression("443"));
        assert!(valid_port_expression("80,8000-8100"));
        assert!(!valid_port_expression("0"));
        assert!(!valid_port_expression("80,"));
        assert!(!valid_port_expression("90-80-70"));
    }

    #[test]
    fn extended_dns_settings_and_the_tun_stack_reach_a_lane_document() {
        let mut settings = settings();
        settings.tun = true;
        settings.dns.servers = vec!["192.0.2.53".to_owned()];
        settings.dns.strategy = "UseIPv4".to_owned();
        settings.dns.parallel_query = true;
        settings.dns.disable_fallback = true;
        settings.dns.serve_stale = true;
        settings.dns.use_system_hosts = true;
        settings.dns.hosts = vec![
            "10.0.0.5 example.test alias.test".to_owned(),
            "nonsense ignored.test".to_owned(),
        ];
        let lane = LaneSettings {
            kind: LaneKind::Warp,
            ..LaneSettings::default()
        };
        let config = build_lane(&lane, &settings, 1000).expect("lane config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        let dns = &value["dns"];
        assert_eq!(dns["queryStrategy"], "UseIPv4");
        assert_eq!(dns["enableParallelQuery"], true);
        assert_eq!(dns["disableFallback"], true);
        assert_eq!(dns["serveStale"], true);
        assert_eq!(dns["useSystemHosts"], true);
        assert_eq!(dns["hosts"]["example.test"][0], "10.0.0.5");
        assert_eq!(dns["hosts"]["alias.test"][0], "10.0.0.5");
        assert!(dns["hosts"].get("ignored.test").is_none());
        assert_eq!(value["inbounds"][1]["settings"]["stack"], "gvisor");
        settings.tun_stack = "mixed".to_owned();
        let config = build_lane(&lane, &settings, 1000).expect("lane config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        assert_eq!(value["inbounds"][1]["settings"]["stack"], "mixed");
        settings.tun_stack = "nonsense".to_owned();
        let config = build_lane(&lane, &settings, 1000).expect("lane config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        assert_eq!(value["inbounds"][1]["settings"]["stack"], "gvisor");
    }

    #[test]
    fn an_old_settings_document_keeps_the_default_dns_strategy_and_tun_stack() {
        let settings: Settings = serde_json::from_str("{}").expect("old document");
        assert_eq!(settings.tun_stack, "gvisor");
        assert_eq!(settings.dns.strategy, "UseIP");
        assert!(!settings.dns.parallel_query);
        assert!(!settings.dns.disable_fallback);
        assert!(!settings.dns.serve_stale);
        assert!(!settings.dns.use_system_hosts);
        assert_eq!(settings.dns.hosts.len(), 0);
    }

    #[test]
    fn a_foxy_config_imports_its_account_and_exit() {
        let text = r#"{"outbounds":[{"protocol":"foxy","settings":{"email":"a@b.test","password":"p","country":"us","city":"sfo","carrier":"h2"}}]}"#;
        let import = parse_foxy_account(text)
            .expect("foxy import")
            .expect("foxy");
        assert_eq!(import.account.email, "a@b.test");
        assert_eq!(import.account.password, "p");
        let lane = import.lane.expect("lane");
        assert_eq!(lane.kind, LaneKind::Foxy);
        assert_eq!(lane.region, "us");
        assert_eq!(lane.city, "sfo");
        assert_eq!(lane.carrier, "h2");
    }

    #[test]
    fn a_foxy_link_carries_credentials_and_exit() {
        let import =
            parse_foxy_account("foxy://a%40b.test:p%3Ass@edge.test?country=NL&city=AMS&carrier=h3")
                .expect("foxy import")
                .expect("foxy");
        assert_eq!(import.account.email, "a@b.test");
        assert_eq!(import.account.password, "p:ss");
        let lane = import.lane.expect("lane");
        assert_eq!(lane.region, "NL");
        assert_eq!(lane.city, "AMS");
        assert_eq!(lane.carrier, "h3");
    }

    #[test]
    fn foxy_credentials_lines_are_not_a_profile() {
        let import = parse_foxy_account("FOXY_EMAIL='a@b.test'\nFOXY_PASS='it'\\''s'\n")
            .expect("foxy import")
            .expect("foxy");
        assert_eq!(import.account.email, "a@b.test");
        assert_eq!(import.account.password, "it's");
        assert_eq!(import.lane.expect("lane").kind, LaneKind::Foxy);
    }

    #[test]
    fn a_foxy_browser_grant_is_an_account() {
        let text = r#"{"email":"a@b.test","access_token":"grant","expires_at":0}"#;
        let import = parse_foxy_account(text)
            .expect("foxy import")
            .expect("foxy");
        assert_eq!(import.account.email, "a@b.test");
        assert_eq!(import.account.password, "");
        assert_eq!(import.token.as_deref(), Some(text));
        assert_eq!(import.lane.expect("lane").kind, LaneKind::Foxy);
    }

    #[test]
    fn a_non_foxy_config_is_left_to_the_profile_importer() {
        let text = r#"{"outbounds":[{"protocol":"vless","settings":{}}]}"#;
        assert!(parse_foxy_account(text).expect("not foxy").is_none());
    }

    #[test]
    fn lane_state_never_uses_the_cli_lanes_registry_path() {
        let dir = lane_dir().expect("lane dir");
        assert_eq!(
            dir.file_name().and_then(|name| name.to_str()),
            Some("lane-accounts")
        );
        assert_ne!(dir, crate::storage::data_dir().join("lanes"));
    }

    #[test]
    fn a_psiphon_cdn_lane_selects_cdn_fronting() {
        let lane = LaneSettings {
            kind: LaneKind::PsiphonCdn,
            region: "nl".to_owned(),
            ..LaneSettings::default()
        };
        let config = build_lane(&lane, &settings(), 1000).expect("lane config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        assert_eq!(value["outbounds"][0]["protocol"], "psiphon");
        assert_eq!(
            value["outbounds"][0]["settings"]["protocolSelection"],
            "cdn_fronting"
        );
        assert_eq!(value["outbounds"][0]["settings"]["region"], "NL");
    }

    #[test]
    fn an_opera_lane_uses_the_country_and_private_state_files() {
        let lane = LaneSettings {
            kind: LaneKind::Opera,
            region: "de".to_owned(),
            ..LaneSettings::default()
        };
        let config = build_lane(&lane, &settings(), 1000).expect("lane config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        let outbound = &value["outbounds"][0];
        assert_eq!(outbound["protocol"], "opera");
        assert_eq!(outbound["settings"]["country"], "DE");
        let state = outbound["settings"]["stateFile"]
            .as_str()
            .expect("stateFile");
        let cache = outbound["settings"]["apiCacheFile"]
            .as_str()
            .expect("apiCacheFile");
        assert!(state.contains("opera"));
        assert!(cache.contains("opera"));
        assert_ne!(state, cache);
        assert_eq!(
            crate::config::lane_regions(LaneKind::Opera, &settings())
                .expect("regions")
                .len(),
            11
        );
    }

    #[test]
    fn an_opera_lane_without_a_region_asks_for_automatic_selection() {
        let lane = LaneSettings {
            kind: LaneKind::Opera,
            ..LaneSettings::default()
        };
        let config = build_lane(&lane, &settings(), 1000).expect("lane config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        assert_eq!(value["outbounds"][0]["settings"]["country"], "auto");
    }

    #[test]
    fn a_psiphon_protocol_overrides_the_lane_kind() {
        let lane = LaneSettings {
            kind: LaneKind::Psiphon,
            psiphon_protocol: "direct".to_owned(),
            ..LaneSettings::default()
        };
        let config = build_lane(&lane, &settings(), 1000).expect("lane config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        assert_eq!(
            value["outbounds"][0]["settings"]["protocolSelection"],
            "direct"
        );
    }

    #[test]
    fn a_chained_lane_adds_a_hidden_front_and_a_warp_outbound() {
        let lane = LaneSettings {
            kind: LaneKind::Psiphon,
            region: "US".to_owned(),
            chain_warp: true,
            warp_mode: "gool".to_owned(),
            ..LaneSettings::default()
        };
        let config = build_lane(&lane, &settings(), 1000).expect("lane config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        let hidden = value["inbounds"]
            .as_array()
            .expect("inbounds")
            .iter()
            .find(|inbound| inbound["tag"] == WARP_HOP_TAG)
            .expect("hidden front");
        assert!(hidden["port"].as_u64().is_some_and(|port| port > 0));
        assert_eq!(value["outbounds"][1]["protocol"], "warp");
        assert_eq!(value["outbounds"][1]["settings"]["mode"], "gool");
        assert_eq!(
            value["outbounds"][0]["settings"]["upstreamProxy"],
            format!(
                "socks5://127.0.0.1:{}",
                hidden["port"].as_u64().unwrap_or(0)
            )
        );
        assert_eq!(value["routing"]["rules"][0]["outboundTag"], "warp");
    }

    #[test]
    fn a_warp_lane_builds_every_mode() {
        for mode in ["auto", "wireguard", "masque", "gool", "gool-classic", "mim"] {
            let lane = LaneSettings {
                kind: LaneKind::Warp,
                warp_mode: mode.to_owned(),
                ..LaneSettings::default()
            };
            let config = build_lane(&lane, &settings(), 1000).expect("lane config");
            let value: Value = serde_json::from_str(&config.json).expect("json");
            assert_eq!(value["outbounds"][0]["protocol"], "warp");
            assert_eq!(value["outbounds"][0]["settings"]["mode"], mode);
            assert_eq!(value["outbounds"][0]["settings"]["register"], true);
        }
    }

    #[test]
    fn udp_via_direct_adds_a_tagged_rule() {
        let lane = LaneSettings {
            kind: LaneKind::Psiphon,
            udp_via: "direct".to_owned(),
            ..LaneSettings::default()
        };
        let config = build_lane(&lane, &settings(), 1000).expect("lane config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        assert_eq!(value["routing"]["rules"][0]["network"], "udp");
        assert_eq!(value["routing"]["rules"][0]["outboundTag"], "udp-direct");
        assert!(
            value["outbounds"]
                .as_array()
                .expect("outbounds")
                .iter()
                .any(|outbound| outbound["tag"] == "udp-direct")
        );
    }

    #[test]
    fn an_untranslated_protocol_is_refused_not_dialled_direct() {
        let profile = Profile {
            protocol: Protocol::Unknown,
            link: Some("unknown://x@y:1".to_owned()),
            ..Profile::default()
        };
        assert!(build(&profile, &settings(), 1).is_err());
    }

    fn dns_route(document: &Value) -> (&Value, &Value) {
        let outbound = document["outbounds"]
            .as_array()
            .expect("outbounds")
            .iter()
            .find(|outbound| outbound["protocol"] == "dns")
            .expect("a dns outbound");
        (outbound, &document["routing"]["rules"][0])
    }

    #[test]
    fn a_tun_routes_port_53_to_the_dns_outbound() {
        let settings = Settings {
            tun: true,
            ..Settings::default()
        };
        let document = xray_document(
            json!({"tag": "proxy", "protocol": "vless"}),
            &settings,
            1000,
        );
        let (outbound, rule) = dns_route(&document);
        assert_eq!(outbound["tag"], DNS_OUT_TAG);
        assert_eq!(rule["port"], 53);
        assert_eq!(rule["outboundTag"], DNS_OUT_TAG);
        assert_eq!(rule["inboundTag"], json!(["tun-in"]));
    }

    #[test]
    fn a_lane_tun_routes_port_53_to_the_dns_outbound() {
        let settings = Settings {
            tun: true,
            ..Settings::default()
        };
        let lane = LaneSettings {
            kind: LaneKind::Psiphon,
            ..LaneSettings::default()
        };
        let config = build_lane(&lane, &settings, 1000).expect("lane config");
        let value: Value = serde_json::from_str(&config.json).expect("json");
        let (outbound, rule) = dns_route(&value);
        assert_eq!(outbound["tag"], DNS_OUT_TAG);
        assert_eq!(rule["port"], 53);
        assert_eq!(rule["outboundTag"], DNS_OUT_TAG);
        assert_eq!(rule["inboundTag"], json!(["tun-in"]));
    }

    #[test]
    fn sstp_form_round_trips_and_builds_native() {
        let form = SstpForm {
            server: "vpn.example.com".to_owned(),
            port: 4443,
            username: "u".to_owned(),
            password: "p".to_owned(),
            identity: "id".to_owned(),
            auth_methods: "mschapv2,eap_tls".to_owned(),
            mppe: true,
            mtu: 1400,
            server_name: "sni.example.com".to_owned(),
            insecure: false,
            disable_sni: true,
            ca_cert: "/etc/ssl/ca.pem".to_owned(),
            client_cert: "/etc/ssl/client.pem".to_owned(),
            client_key: "/etc/ssl/client.key".to_owned(),
            cert_pins: String::new(),
            spki_pins: String::new(),
            alpn: "sstp-v1".to_owned(),
        };
        let raw = sstp_outbound_json(&form);
        let value: Value = serde_json::from_str(&raw).expect("json");
        assert_eq!(value["settings"]["server"], "vpn.example.com");
        assert_eq!(
            value["settings"]["eap_tls"]["client_certificate_path"][0],
            "/etc/ssl/client.pem"
        );
        assert!(value["tls"].get("client_certificate_path").is_none());
        assert_eq!(sstp_form_from_raw(&raw).expect("round trip"), form);
        let config = build(
            &Profile {
                protocol: Protocol::Sstp,
                raw: Some(raw),
                ..Profile::default()
            },
            &settings(),
            12345,
        )
        .expect("config");
        assert_eq!(config.kind, EngineKind::Ferrox);
    }

    #[test]
    fn sstp_pins_round_trip_without_a_ca_bundle() {
        let pin = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let form = SstpForm {
            server: "vpn.example.com".to_owned(),
            port: 443,
            cert_pins: pin.to_owned(),
            ..SstpForm::default()
        };
        let raw = sstp_outbound_json(&form);
        let parsed = sstp_form_from_raw(&raw).expect("round trip");
        assert_eq!(parsed.server, form.server);
        assert_eq!(parsed.port, 443);
        assert_eq!(parsed.cert_pins, pin);
    }

    #[test]
    fn slipstream_form_round_trips_and_builds_native() {
        let form = SlipstreamForm {
            domain: "t.example.com".to_owned(),
            resolvers: "9.9.9.9:53,1.1.1.1".to_owned(),
            port: 5353,
            encoding: "cobs255".to_owned(),
            congestion: "bbr".to_owned(),
            multipath: false,
            zero_rtt: false,
            per_stream_destinations: false,
            source_port: 1234,
            server_name: "sni.example.com".to_owned(),
            ca_cert: "/etc/ssl/ca.pem".to_owned(),
            batch: true,
            tcp_batch: true,
        };
        let raw = slipstream_outbound_json(&form);
        assert_eq!(slipstream_form_from_raw(&raw).expect("round trip"), form);
        let config = build(
            &Profile {
                protocol: Protocol::Slipstream,
                raw: Some(raw),
                ..Profile::default()
            },
            &settings(),
            12345,
        )
        .expect("config");
        assert_eq!(config.kind, EngineKind::Ferrox);
    }

    #[test]
    fn ikev2_form_round_trips_and_reads_bracketed_endpoints() {
        let form = Ikev2Form {
            server: "vpn.example.com".to_owned(),
            port: 4500,
            transport: "udp_encapsulation".to_owned(),
            pre_shared_key: "secret".to_owned(),
            local_id: "client@example.com".to_owned(),
            remote_id: "vpn.example.com".to_owned(),
            mtu: 1380,
            ca_cert: "-----BEGIN CERTIFICATE-----".to_owned(),
            ..Ikev2Form::default()
        };
        let raw = ikev2_outbound_json(&form);
        assert_eq!(ikev2_form_from_raw(&raw).expect("round trip"), form);
        let bracketed = ikev2_form_from_raw(
            r#"{"protocol":"ikev2","settings":{"server":"[2001:db8::1]:4500","certificate":["a","b"]}}"#,
        )
        .expect("bracketed");
        assert_eq!(bracketed.server, "2001:db8::1");
        assert_eq!(bracketed.port, 4500);
        assert_eq!(bracketed.transport, "udp");
        assert_eq!(bracketed.ca_cert, "a\nb");
        let config = build(
            &Profile {
                protocol: Protocol::Ikev2,
                raw: Some(raw),
                ..Profile::default()
            },
            &settings(),
            12345,
        )
        .expect("config");
        assert_eq!(config.kind, EngineKind::Ferrox);
    }

    #[test]
    fn ikev2_forms_use_the_transport_default_port() {
        for (raw, port, transport) in [
            (
                r#"{"protocol":"ikev2","settings":{"server":"vpn.example.com","transport":"udp_encapsulation"}}"#,
                4500,
                "udp_encapsulation",
            ),
            (
                r#"{"protocol":"ikev2","settings":{"server":"vpn.example.com","transport":"natt"}}"#,
                4500,
                "udp_encapsulation",
            ),
            (
                r#"{"protocol":"ikev2","settings":{"server":"vpn.example.com","transport":"tcp"}}"#,
                4500,
                "tcp",
            ),
            (
                r#"{"protocol":"ikev2","settings":{"server":"vpn.example.com"}}"#,
                500,
                "udp",
            ),
            (
                r#"{"protocol":"ikev2","settings":{"server":"vpn.example.com","transport":"udp_encapsulation","server_port":500}}"#,
                500,
                "udp_encapsulation",
            ),
        ] {
            let form = ikev2_form_from_raw(raw).expect("an IKEv2 form");
            assert_eq!(form.port, port, "{raw}");
            assert_eq!(form.transport, transport, "{raw}");
        }
    }

    #[test]
    fn a_proxy_document_keeps_dns_off_the_rule_set() {
        let document = xray_document(
            json!({"tag": "proxy", "protocol": "vless"}),
            &settings(),
            1000,
        );
        assert!(
            document["outbounds"]
                .as_array()
                .expect("outbounds")
                .iter()
                .all(|outbound| outbound["protocol"] != "dns")
        );
        assert!(
            document["routing"]["rules"]
                .as_array()
                .expect("rules")
                .iter()
                .all(|rule| rule["port"] != 53)
        );
    }
}
