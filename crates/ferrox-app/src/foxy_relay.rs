//! A blocked control plane reaches a worker or hop that forwards the call, and one relay that fails hands the request to the next.

use crate::foxy_account::Endpoint;
use crate::json::Json;
use aho_corasick::AhoCorasick;
use ferrox_core::foxy::link::FoxyLink;
use std::sync::OnceLock;

/// The routes `FoxyVPN` relays by default: the account plane, its configuration and the catalogue.
pub(crate) const ALL_ROUTES: u8 = GUARDIAN | FXA | CONFIG | SERVER_LIST;
const GUARDIAN: u8 = 1;
const FXA: u8 = 2;
const CONFIG: u8 = 4;
const SERVER_LIST: u8 = 8;

/// The statuses the reference fails a relay over, and the gateway codes the shipped worker answers its own errors with.
const DEFAULT_FAILOVER: [u16; 2] = [406, 451];

#[derive(Debug, Clone)]
pub(crate) struct Relay {
    pub(crate) candidates: Vec<Endpoint>,
    pub(crate) routes: u8,
    pub(crate) failover: Vec<u16>,
}

impl Relay {
    /// The configuration as the outbound wrote it, or none when the provider is `DIRECT` or names no usable hop.
    #[must_use]
    pub(crate) fn parse(
        settings: Option<&Json>,
        link: &FoxyLink,
        roots: &ferrox_core::tls::Anchors,
    ) -> Option<Self> {
        let provider = text(settings, link, &["relayerProvider", "relayProvider"]);
        let provider = if provider.trim().is_empty() {
            "AUTOMATIC"
        } else {
            provider.trim()
        };
        if provider.eq_ignore_ascii_case("DIRECT") {
            return None;
        }
        let custom = text(
            settings,
            link,
            &["customRelayerUrl", "customRelayUrl", "relay"],
        );
        let relayers = relayers(settings);
        let urls = match provider.to_ascii_uppercase().as_str() {
            "AUTOMATIC" => {
                let mut all: Vec<String> = relayers.iter().map(|(_, url)| url.clone()).collect();
                if all.is_empty() && !custom.trim().is_empty() {
                    all.push(custom.clone());
                }
                all
            }
            "CUSTOM" => vec![custom.clone()],
            _ => match relayers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(provider))
            {
                Some((_, url)) => vec![url.clone()],
                None if looks_like_url(provider) => vec![provider.to_owned()],
                None => Vec::new(),
            },
        };
        let mut candidates: Vec<Endpoint> = Vec::with_capacity(urls.len());
        for raw in urls {
            let raw = raw.trim();
            if raw.is_empty() {
                continue;
            }
            match candidate(raw, roots) {
                Ok(endpoint)
                    if candidates.iter().any(|seen| {
                        seen.host == endpoint.host
                            && seen.port == endpoint.port
                            && seen.base == endpoint.base
                    }) => {}
                Ok(endpoint) => candidates.push(endpoint),
                Err(why) => eprintln!("foxy: relay {raw:?} is ignored: {why}"),
            }
        }
        if candidates.is_empty() {
            return None;
        }
        let routes = routes(settings, link);
        if routes == 0 {
            return None;
        }
        Some(Self {
            candidates,
            routes,
            failover: failover(settings, link),
        })
    }

    /// Take each hop's address before the capture, so a renewal after it dials the same peer.
    pub(crate) fn pin_before_capture(&mut self) {
        for candidate in &mut self.candidates {
            candidate.pin_before_capture();
        }
    }

    #[must_use]
    pub(crate) fn addresses(&self) -> Vec<std::net::SocketAddr> {
        self.candidates
            .iter()
            .filter_map(|candidate| candidate.address)
            .collect()
    }

    /// Whether the route this host and origin-form path name is one the configuration relays.
    #[must_use]
    pub(crate) fn route_matches(&self, host: &str, path: &str) -> bool {
        route_of(host, path) & self.routes != 0
    }

    #[must_use]
    pub(crate) fn failover(&self, status: u16) -> bool {
        self.failover.contains(&status)
    }
}

/// The origin-form path a worker or hop expects: its own base, then the absolute target it fetches.
#[must_use]
pub(crate) fn request_path(candidate: &Endpoint, target: &str) -> String {
    let base = if candidate.base.is_empty() {
        "/"
    } else {
        candidate.base.as_str()
    };
    let (path, query) = match base.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (base, None),
    };
    let mut out = String::with_capacity(base.len() + target.len() * 3 + 16);
    out.push_str(path);
    out.push('?');
    if let Some(query) = query {
        for pair in query.split('&').filter(|pair| !pair.is_empty()) {
            let name = pair.split_once('=').map_or(pair, |(name, _)| name);
            if name == "url" {
                continue;
            }
            out.push_str(pair);
            out.push('&');
        }
    }
    out.push_str("url=");
    encode_into(target, &mut out);
    out
}

/// The category a host and origin-form path belong to, as a route bit.
const PATH_NEEDLES: [&str; 5] = [
    "/api/v1/fpn/",
    "accounts.firefox.com",
    "FoxyConfig",
    "foxy_config",
    "vpn-serverlist",
];
const HOST_NEEDLES: [&str; 3] = ["accounts.firefox.com", "FoxyConfig", "vpn-serverlist"];

fn path_routes() -> &'static AhoCorasick {
    static ROUTES: OnceLock<AhoCorasick> = OnceLock::new();
    ROUTES.get_or_init(|| AhoCorasick::new(PATH_NEEDLES).expect("path routes are valid"))
}

fn host_routes() -> &'static AhoCorasick {
    static ROUTES: OnceLock<AhoCorasick> = OnceLock::new();
    ROUTES.get_or_init(|| AhoCorasick::new(HOST_NEEDLES).expect("host routes are valid"))
}

fn route_of(host: &str, path: &str) -> u8 {
    let hostname = host
        .rsplit_once(':')
        .filter(|(_, port)| port.parse::<u16>().is_ok())
        .map_or(host, |(host, _)| host);
    let mut route = 0;
    for found in path_routes().find_iter(path) {
        route |= match found.pattern().as_usize() {
            0 => GUARDIAN,
            1 => FXA,
            2 | 3 => CONFIG,
            4 => SERVER_LIST,
            _ => 0,
        };
    }
    for found in host_routes().find_iter(host) {
        route |= match found.pattern().as_usize() {
            0 => FXA,
            1 => CONFIG,
            2 => SERVER_LIST,
            _ => 0,
        };
    }
    if hostname.eq_ignore_ascii_case("firefox.settings.services.mozilla.com") {
        route |= SERVER_LIST;
    }
    route
}

fn text(settings: Option<&Json>, link: &FoxyLink, keys: &[&str]) -> String {
    for key in keys {
        let value = settings
            .and_then(|settings| settings.get(key))
            .and_then(Json::as_str)
            .unwrap_or("");
        if !value.trim().is_empty() {
            return value.to_owned();
        }
        let value = link.param(key);
        if !value.trim().is_empty() {
            return value.to_owned();
        }
    }
    String::new()
}

fn relayers(settings: Option<&Json>) -> Vec<(String, String)> {
    let Some(Json::Obj(pairs)) = settings.and_then(|settings| settings.get("relayers")) else {
        return Vec::new();
    };
    pairs
        .iter()
        .filter_map(|(name, url)| {
            let url = url.as_str()?.trim();
            if name.trim().is_empty() || url.is_empty() {
                None
            } else {
                Some((name.clone(), url.to_owned()))
            }
        })
        .collect()
}

fn routes(settings: Option<&Json>, link: &FoxyLink) -> u8 {
    let mut named: Vec<&str> = Vec::new();
    for key in ["relayerRoutes", "relayedEndpoints"] {
        if let Some(Json::Arr(items)) = settings.and_then(|settings| settings.get(key)) {
            named.extend(items.iter().filter_map(Json::as_str));
        }
        if named.is_empty() {
            let inline = link.param(key);
            named.extend(
                inline
                    .split(',')
                    .map(str::trim)
                    .filter(|name| !name.is_empty()),
            );
        }
        if !named.is_empty() {
            break;
        }
    }
    if named.is_empty() {
        return ALL_ROUTES;
    }
    let mut routes = 0;
    for name in named {
        match name.to_ascii_lowercase().as_str() {
            "guardian" => routes |= GUARDIAN,
            "fxa" => routes |= FXA,
            "config" => routes |= CONFIG,
            "server_list" | "server-list" => routes |= SERVER_LIST,
            other => eprintln!("foxy: relayedEndpoints names an unknown route {other:?}"),
        }
    }
    if routes == 0 {
        eprintln!("foxy: relayedEndpoints names no known route, so the relay is off");
    }
    routes
}

fn failover(settings: Option<&Json>, link: &FoxyLink) -> Vec<u16> {
    let mut codes = Vec::new();
    if let Some(Json::Arr(items)) = settings.and_then(|settings| settings.get("failoverCodes")) {
        for item in items {
            if let Some(code) = item.as_u32().and_then(|code| u16::try_from(code).ok())
                && (100..=599).contains(&code)
                && !codes.contains(&code)
            {
                codes.push(code);
            }
        }
    }
    if codes.is_empty() {
        for item in link.param("failoverCodes").split(',') {
            if let Ok(code) = item.trim().parse::<u16>()
                && (100..=599).contains(&code)
                && !codes.contains(&code)
            {
                codes.push(code);
            }
        }
    }
    if codes.is_empty() {
        DEFAULT_FAILOVER.to_vec()
    } else {
        codes
    }
}

fn looks_like_url(provider: &str) -> bool {
    provider.contains("://") || provider.contains('.') || provider.contains(':')
}

/// A hop has to be an HTTPS origin: the account's password and bearer tokens cross it.
fn candidate(raw: &str, roots: &ferrox_core::tls::Anchors) -> Result<Endpoint, &'static str> {
    let raw = raw.trim();
    if raw.bytes().any(|byte| byte.is_ascii_whitespace()) {
        return Err("a URL cannot carry whitespace");
    }
    if let Some(scheme) = raw.find("://") {
        let delimiter = raw.find(['/', '?']).unwrap_or(raw.len());
        if scheme < delimiter && !raw[..scheme].eq_ignore_ascii_case("https") {
            return Err("only https:// relays carry the account credentials");
        }
    }
    if raw.contains('#') {
        return Err("a URL cannot carry a fragment");
    }
    let body = if raw
        .get(..8)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"))
    {
        &raw[8..]
    } else {
        raw
    };
    // `Endpoint::parse` wants a slash before a query; a bare `host?token` still names the same origin and base.
    let end = body.find(['/', '?']).unwrap_or(body.len());
    let authority = &body[..end];
    let rest = &body[end..];
    if authority.is_empty() || authority.contains('@') {
        return Err("the URL needs a host and no user information");
    }
    let base = if rest.starts_with('/') {
        rest.to_owned()
    } else if rest.is_empty() {
        String::new()
    } else {
        let mut base = String::with_capacity(rest.len() + 1);
        base.push('/');
        base.push_str(rest);
        base
    };
    let endpoint = Endpoint::from_authority(authority, base, roots.clone())
        .ok_or("the URL is not an origin")?;
    if endpoint.port == 0 {
        return Err("port 0 is not a relay");
    }
    Ok(endpoint)
}

/// Percent-encode the target so the worker's `url` query parameter reads it back whole.
fn encode_into(text: &str, out: &mut String) {
    const fn unreserved() -> [bool; 256] {
        let mut table = [false; 256];
        let mut byte = 0;
        while byte < 256 {
            table[byte] = (byte >= b'0' as usize && byte <= b'9' as usize)
                || (byte >= b'A' as usize && byte <= b'Z' as usize)
                || (byte >= b'a' as usize && byte <= b'z' as usize)
                || matches!(byte, 0x2d | 0x2e | 0x5f | 0x7e);
            byte += 1;
        }
        table
    }
    const UNRESERVED: [bool; 256] = unreserved();
    for byte in text.bytes() {
        if UNRESERVED[usize::from(byte)] {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(b"0123456789ABCDEF"[usize::from(byte >> 4)]));
            out.push(char::from(b"0123456789ABCDEF"[usize::from(byte & 0x0f)]));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roots() -> ferrox_core::tls::Anchors {
        Vec::new().into()
    }

    fn link(query: &str) -> FoxyLink {
        FoxyLink::parse(&format!("foxy://x?{query}")).expect("parses")
    }

    #[test]
    fn the_defaults_are_the_references_own_routes_and_codes() {
        let relay =
            Relay::parse(None, &link("relay=relay.example"), &roots()).expect("a custom relay");
        assert_eq!(relay.routes, ALL_ROUTES);
        assert_eq!(relay.failover, DEFAULT_FAILOVER.to_vec());
        assert!(relay.route_matches("vpn.mozilla.org", "/api/v1/fpn/token"));
    }

    #[test]
    fn a_custom_relay_is_https_even_without_a_scheme() {
        let relay = Relay::parse(
            Some(&Json::Obj(vec![(
                "relayers".to_owned(),
                Json::Obj(vec![(
                    "edge".to_owned(),
                    Json::Str("relay.example/worker".to_owned()),
                )]),
            )])),
            &link(""),
            &roots(),
        )
        .expect("the relay parses");
        assert_eq!(relay.candidates[0].host, "relay.example");
        assert_eq!(relay.candidates[0].base, "/worker");
        assert_eq!(
            request_path(
                &relay.candidates[0],
                "https://vpn.mozilla.org/api/v1/fpn/token"
            ),
            "/worker?url=https%3A%2F%2Fvpn.mozilla.org%2Fapi%2Fv1%2Ffpn%2Ftoken"
        );
    }

    #[test]
    fn direct_names_no_hop_and_a_named_provider_picks_its_own() {
        assert!(
            Relay::parse(
                Some(&Json::Obj(vec![(
                    "relayerProvider".to_owned(),
                    Json::Str("DIRECT".to_owned())
                )])),
                &link(""),
                &roots()
            )
            .is_none()
        );
        let relayers = Json::Obj(vec![
            ("a".to_owned(), Json::Str("a.example".to_owned())),
            ("b".to_owned(), Json::Str("b.example".to_owned())),
        ]);
        let named = Relay::parse(
            Some(&Json::Obj(vec![
                ("relayers".to_owned(), relayers),
                ("relayerProvider".to_owned(), Json::Str("B".to_owned())),
            ])),
            &link(""),
            &roots(),
        )
        .expect("the named relay parses");
        assert_eq!(named.candidates.len(), 1);
        assert_eq!(named.candidates[0].host, "b.example");
    }

    #[test]
    fn automatic_walks_every_relay_once_in_configuration_order() {
        let relay = Relay::parse(
            Some(&Json::Obj(vec![(
                "relayers".to_owned(),
                Json::Obj(vec![
                    ("a".to_owned(), Json::Str("a.example".to_owned())),
                    ("b".to_owned(), Json::Str("b.example".to_owned())),
                    ("a-again".to_owned(), Json::Str("a.example".to_owned())),
                    ("a-path".to_owned(), Json::Str("a.example/other".to_owned())),
                ]),
            )])),
            &link(""),
            &roots(),
        )
        .expect("the relay parses");
        let paths: Vec<(&str, &str)> = relay
            .candidates
            .iter()
            .map(|candidate| (candidate.host.as_str(), candidate.base.as_str()))
            .collect();
        assert_eq!(
            paths,
            vec![
                ("a.example", ""),
                ("b.example", ""),
                ("a.example", "/other")
            ]
        );
    }

    #[test]
    fn plain_http_and_a_fragment_are_refused_by_name() {
        assert_eq!(
            candidate("http://relay.example", &roots()).err(),
            Some("only https:// relays carry the account credentials")
        );
        assert_eq!(
            candidate("httpx://relay.example", &roots()).err(),
            Some("only https:// relays carry the account credentials")
        );
        assert_eq!(
            candidate("relay.example/#x", &roots()).err(),
            Some("a URL cannot carry a fragment")
        );
        assert!(
            candidate("relay.example/worker?next=https://x", &roots()).is_ok(),
            "a query may carry a URL of its own"
        );
    }

    #[test]
    fn a_route_names_only_the_hosts_and_paths_the_reference_relays() {
        assert!(
            Relay::parse(None, &link("relay=relay.example"), &roots())
                .expect("parses")
                .route_matches("oauth.accounts.firefox.com", "/v1/account/login")
        );
        assert!(
            Relay::parse(None, &link("relay=relay.example"), &roots())
                .expect("parses")
                .route_matches(
                    "firefox.settings.services.mozilla.com",
                    "/v1/buckets/main/collections/vpn-serverlist/records"
                )
        );
        assert!(
            !Relay::parse(None, &link("relay=relay.example"), &roots())
                .expect("parses")
                .route_matches("www.cloudflare.com", "/cdn-cgi/trace")
        );
    }

    #[test]
    fn the_remote_documents_route_key_is_read_too() {
        let relay = Relay::parse(
            Some(&Json::Obj(vec![
                ("relay".to_owned(), Json::Str("relay.example".to_owned())),
                (
                    "relayerRoutes".to_owned(),
                    Json::Arr(vec![Json::Str("fxa".to_owned())]),
                ),
            ])),
            &link(""),
            &roots(),
        )
        .expect("parses");
        assert!(relay.route_matches("accounts.firefox.com", "/v1/session"));
        assert!(!relay.route_matches("vpn.mozilla.org", "/api/v1/fpn/token"));
    }

    #[test]
    fn a_link_can_name_the_failover_codes() {
        let relay = Relay::parse(
            None,
            &link("relay=relay.example&failoverCodes=406,418,999"),
            &roots(),
        )
        .expect("parses");
        assert_eq!(relay.failover, vec![406, 418]);
    }

    #[test]
    fn a_challenge_solver_path_is_not_a_guardian_route() {
        let relay = Relay::parse(None, &link("relay=relay.example"), &roots()).expect("parses");
        assert!(relay.route_matches("vpn.mozilla.org", "/api/v1/fpn/token"));
        assert!(!relay.route_matches("vpn.mozilla.org", "/_fs-ch-1234"));
    }

    #[test]
    fn an_unknown_only_route_list_turns_the_relay_off() {
        assert!(
            Relay::parse(
                Some(&Json::Obj(vec![
                    ("relay".to_owned(), Json::Str("relay.example".to_owned())),
                    (
                        "relayerRoutes".to_owned(),
                        Json::Arr(vec![Json::Str("mystery".to_owned())]),
                    ),
                ])),
                &link(""),
                &roots(),
            )
            .is_none()
        );
    }

    #[test]
    fn an_uppercase_scheme_is_still_https_and_a_bare_query_stays_a_query() {
        let upper = candidate("HTTPS://relay.example/worker", &roots()).expect("parses");
        assert_eq!(upper.host, "relay.example");
        assert_eq!(upper.base, "/worker");
        assert_eq!(
            candidate("HTTP://relay.example", &roots()).err(),
            Some("only https:// relays carry the account credentials")
        );
        let query = candidate("relay.example?token=x", &roots()).expect("parses");
        assert_eq!(query.host, "relay.example");
        assert_eq!(query.base, "/?token=x");
        assert_eq!(
            request_path(&query, "https://vpn.mozilla.org/api/v1/fpn/token"),
            "/?token=x&url=https%3A%2F%2Fvpn.mozilla.org%2Fapi%2Fv1%2Ffpn%2Ftoken"
        );
    }

    #[test]
    fn a_trailing_slash_is_kept_in_the_relay_base() {
        let endpoint = candidate("relay.example/worker/", &roots()).expect("parses");
        assert_eq!(endpoint.base, "/worker/");
        assert_eq!(
            request_path(&endpoint, "https://x.example"),
            "/worker/?url=https%3A%2F%2Fx.example"
        );
    }

    #[test]
    fn an_existing_url_parameter_is_replaced_by_the_target() {
        let endpoint = candidate(
            "relay.example/worker?url=https%3A%2F%2Fevil.example&token=x",
            &roots(),
        )
        .expect("parses");
        assert_eq!(
            request_path(&endpoint, "https://vpn.mozilla.org/api/v1/fpn/token"),
            "/worker?token=x&url=https%3A%2F%2Fvpn.mozilla.org%2Fapi%2Fv1%2Ffpn%2Ftoken"
        );
    }
}

#[cfg(test)]
mod math_order_cost {
    use super::*;
    use std::hint::black_box;

    fn roots() -> ferrox_core::tls::Anchors {
        Vec::new().into()
    }

    fn old_candidate(
        raw: &str,
        roots: &ferrox_core::tls::Anchors,
    ) -> Result<Endpoint, &'static str> {
        let raw = raw.trim();
        if raw.bytes().any(|byte| byte.is_ascii_whitespace()) {
            return Err("a URL cannot carry whitespace");
        }
        let lower = raw.to_ascii_lowercase();
        if let Some(scheme) = lower.find("://") {
            let delimiter = lower.find(['/', '?']).unwrap_or(lower.len());
            if scheme < delimiter && &lower[..scheme] != "https" {
                return Err("only https:// relays carry the account credentials");
            }
        }
        if raw.contains('#') {
            return Err("a URL cannot carry a fragment");
        }
        let body = if lower.starts_with("https://") {
            &raw[8..]
        } else {
            raw
        };
        let end = body.find(['/', '?']).unwrap_or(body.len());
        let authority = &body[..end];
        let rest = &body[end..];
        if authority.is_empty() || authority.contains('@') {
            return Err("the URL needs a host and no user information");
        }
        let url = if rest.starts_with('/') {
            format!("https://{body}")
        } else if rest.is_empty() {
            format!("https://{authority}")
        } else {
            format!("https://{authority}/{rest}")
        };
        let base = if rest.starts_with('/') {
            rest.to_owned()
        } else if rest.is_empty() {
            String::new()
        } else {
            format!("/{rest}")
        };
        let mut endpoint =
            Endpoint::parse(&url, roots.clone()).ok_or("the URL is not an origin")?;
        endpoint.base = base;
        if endpoint.port == 0 {
            return Err("port 0 is not a relay");
        }
        Ok(endpoint)
    }

    fn old_encode_into(text: &str, out: &mut String) {
        for byte in text.bytes() {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
                out.push(char::from(byte));
            } else {
                out.push('%');
                out.push(char::from(b"0123456789ABCDEF"[usize::from(byte >> 4)]));
                out.push(char::from(b"0123456789ABCDEF"[usize::from(byte & 0x0f)]));
            }
        }
    }

    fn old_route_of(host: &str, path: &str) -> u8 {
        let hostname = host
            .rsplit_once(':')
            .filter(|(_, port)| port.parse::<u16>().is_ok())
            .map_or(host, |(host, _)| host);
        let mut route = 0;
        if path.contains("/api/v1/fpn/") {
            route |= GUARDIAN;
        }
        if host.contains("accounts.firefox.com") || path.contains("accounts.firefox.com") {
            route |= FXA;
        }
        if host.contains("FoxyConfig")
            || path.contains("FoxyConfig")
            || path.contains("foxy_config")
        {
            route |= CONFIG;
        }
        if hostname.eq_ignore_ascii_case("firefox.settings.services.mozilla.com")
            || host.contains("vpn-serverlist")
            || path.contains("vpn-serverlist")
        {
            route |= SERVER_LIST;
        }
        route
    }

    fn long_url() -> String {
        let mut url = String::from("https://relay.example/worker?token=abc&url=x");
        for _ in 0..128 {
            url.push_str("/segment");
        }
        url
    }

    fn long_target() -> String {
        let mut target = String::from("https://vpn.mozilla.org/api/v1/fpn/token?q=");
        for _ in 0..160 {
            target.push_str("a b/c%");
        }
        target
    }

    fn long_route_path() -> String {
        let mut path = String::from("/");
        for _ in 0..512 {
            path.push_str("segment/");
        }
        path.push_str("vpn-serverlist");
        path
    }

    #[inline(never)]
    fn candidate_fast(rounds: usize) -> usize {
        let roots = roots();
        let raw = long_url();
        let mut total = 0;
        for _ in 0..rounds {
            let endpoint = super::candidate(black_box(raw.as_str()), &roots).expect("candidate");
            total = total
                .wrapping_add(endpoint.host.len())
                .wrapping_add(endpoint.base.len())
                .wrapping_add(usize::from(endpoint.port));
        }
        total
    }

    #[inline(never)]
    fn candidate_old(rounds: usize) -> usize {
        let roots = roots();
        let raw = long_url();
        let mut total = 0;
        for _ in 0..rounds {
            let endpoint = old_candidate(black_box(raw.as_str()), &roots).expect("old candidate");
            total = total
                .wrapping_add(endpoint.host.len())
                .wrapping_add(endpoint.base.len())
                .wrapping_add(usize::from(endpoint.port));
        }
        total
    }

    #[inline(never)]
    fn encode_fast(rounds: usize) -> usize {
        let text = long_target();
        let mut out = String::with_capacity(text.len() * 3);
        let mut total = 0;
        for _ in 0..rounds {
            out.clear();
            super::encode_into(black_box(text.as_str()), &mut out);
            total = total.wrapping_add(out.len());
        }
        total
    }

    #[inline(never)]
    fn encode_old(rounds: usize) -> usize {
        let text = long_target();
        let mut out = String::with_capacity(text.len() * 3);
        let mut total = 0;
        for _ in 0..rounds {
            out.clear();
            old_encode_into(black_box(text.as_str()), &mut out);
            total = total.wrapping_add(out.len());
        }
        total
    }

    #[inline(never)]
    fn route_fast(rounds: usize) -> usize {
        let host = "vpn.mozilla.org";
        let path = long_route_path();
        let mut total = 0;
        for _ in 0..rounds {
            total = total.wrapping_add(usize::from(super::route_of(
                black_box(host),
                black_box(path.as_str()),
            )));
        }
        total
    }

    #[inline(never)]
    fn route_old(rounds: usize) -> usize {
        let host = "vpn.mozilla.org";
        let path = long_route_path();
        let mut total = 0;
        for _ in 0..rounds {
            total = total.wrapping_add(usize::from(old_route_of(
                black_box(host),
                black_box(path.as_str()),
            )));
        }
        total
    }

    #[test]
    fn the_relay_candidate_costs_the_lowercase() {
        let roots = roots();
        let raw = long_url();
        let fast = super::candidate(&raw, &roots).expect("candidate");
        let old = old_candidate(&raw, &roots).expect("old candidate");
        assert_eq!(
            (&fast.host, fast.port, &fast.base),
            (&old.host, old.port, &old.base)
        );
        assert_eq!(candidate_fast(128), candidate_old(128));
    }

    #[test]
    fn the_target_encode_costs_the_table() {
        let text = long_target();
        let mut fast = String::new();
        let mut old = String::new();
        super::encode_into(&text, &mut fast);
        old_encode_into(&text, &mut old);
        assert_eq!(fast, old);
        assert_eq!(encode_fast(64), encode_old(64));
    }

    #[test]
    fn the_route_costs_the_contains_walk() {
        let host = "vpn.mozilla.org";
        let path = long_route_path();
        assert_eq!(super::route_of(host, &path), old_route_of(host, &path));
        assert_eq!(route_fast(64), route_old(64));
    }
}
