use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::ikev2::cert::{
    CertificateCredentials, CertificateTrust, KeyUsageRole, SignatureScheme, config_material,
    load_credentials, load_trust, verify_peer_certificate,
};
use crate::ikev2::cert_provider::{CertificateProvider, CertificateProviders};
use crate::ikev2::crypto::{
    DhExchange, EspSa, IkeKeys, IkeSkCipher, derive_intermediate_ike_keys, generate_child_spi,
    generate_ike_spi, generate_nonce,
};
use crate::ikev2::eap::{
    EapServer, EapServerConfig, EapServerOutcome, load_mschapv2_users, random_eap_identifier,
};
use crate::ikev2::eap_tls::EapTlsServerConfig;
use crate::ikev2::policy::{ChildSuite, Policy, Selection, Suite};
use crate::ikev2::rekey::{
    IncomingRekey, OutgoingRekey, ParsedRekey, RekeyKind, RekeyStep, RetiringIke, new_child_keys,
    new_ike_keys, responder_chain,
};
use crate::ikev2::session::{
    AuthPayloads, IntermediateTranscript, Reassembly, auth_body, build_configuration_reply,
    derive_child, derive_transport_keys, extract_auth, extract_init, extract_intermediate,
    flow_allowed, fragment_size, has_unrestricted_selectors, host_selector,
    initiator_signed_octets, inner_flow, intermediate_response, lifetime_window, make_esp,
    narrow_selectors, nat_notifications, open_message, outbound_inner_flow, plain_message,
    protect_many, psk_authentication, responder_signed_octets, validate_selector_selection,
    verify_initiator_shared_key, verify_server_auth, wildcard_selectors,
};
use crate::ikev2::wire::{
    AUTH_SHARED_KEY, CP_IPV4_ADDRESS, CP_IPV6_ADDRESS, CP_REQUEST, ConfigurationPayload, DH_NONE,
    EXCHANGE_AUTH, EXCHANGE_CREATE_CHILD_SA, EXCHANGE_FOLLOWUP_KE, EXCHANGE_INFORMATIONAL,
    EXCHANGE_INTERMEDIATE, EXCHANGE_SA_INIT, FLAG_INITIATOR, FLAG_RESPONSE, Header, IKE_HEADER_LEN,
    Identification, IpPrefix, NOTIFY_AUTHENTICATION_FAILED, NOTIFY_CHILD_SA_NOT_FOUND,
    NOTIFY_COOKIE, NOTIFY_FAILED_CP_REQUIRED, NOTIFY_FRAGMENTATION_SUPPORTED,
    NOTIFY_INTERMEDIATE_SUPPORTED, NOTIFY_INTERNAL_ADDRESS_FAILURE, NOTIFY_INVALID_KE,
    NOTIFY_INVALID_SYNTAX, NOTIFY_MOBIKE_SUPPORTED, NOTIFY_NAT_DESTINATION_IP,
    NOTIFY_NAT_SOURCE_IP, NOTIFY_NO_PROPOSAL_CHOSEN, NOTIFY_STATE_NOT_FOUND,
    NOTIFY_TEMPORARY_FAILURE, NOTIFY_TS_UNACCEPTABLE, NOTIFY_UNSUPPORTED_CRITICAL_PAYLOAD,
    PAYLOAD_AUTH, PAYLOAD_CERT, PAYLOAD_CERTREQ, PAYLOAD_CP, PAYLOAD_DELETE, PAYLOAD_EAP,
    PAYLOAD_IDR, PAYLOAD_KE, PAYLOAD_NONCE, PAYLOAD_NOTIFY, PAYLOAD_SA, PAYLOAD_TSI, PAYLOAD_TSR,
    PROTO_ESP, PROTO_IKE, ParsedMessage, TRANSFORM_DH, TrafficSelector, certificate_payload,
    certificate_request_payload, marshal_proposals, marshal_traffic_selectors, notify, notify_with,
    parse_delete, parse_notify, signature_hash_notification,
};
use crate::ikev2::{QUEUE, widen_udp};
use crate::json::Json;
use crate::masque_h2::Wake;
use crate::proxy::Outbound;
use crate::wg_stack::{self, Buf, Packet};

const DEFAULT_MTU: usize = 1438;
const FRONT_HEADROOM: usize = 24;
const DEFAULT_NAT_PORT: u16 = 4500;
const DEFAULT_TCP_PORT: u16 = 4500;
const IO_TICK: Duration = Duration::from_millis(1);
const ACCEPT_TICK: Duration = Duration::from_millis(50);
const PENDING_TIMEOUT: Duration = Duration::from_secs(130);
const DEFAULT_DPD_INTERVAL: Duration = Duration::from_secs(120);
const DEFAULT_IKE_LIFETIME: Duration = Duration::from_hours(4);
const DEFAULT_CHILD_LIFETIME: Duration = Duration::from_hours(2);
const DEFAULT_RETRANSMIT: Duration = Duration::from_millis(500);
const DEFAULT_RETRANSMIT_STAGES: usize = 7;
const KEEPALIVE_BYTE: u8 = 0xff;
const COOKIE_ROTATION: Duration = Duration::from_secs(120);
const COOKIE_HALF_OPEN_THRESHOLD: usize = 30;
const COOKIE_SOURCE_HALF_OPEN_THRESHOLD: usize = 3;
const UDP_SEND_BATCH: usize = 64;
const OUTPUT_BURST: usize = 128;
const TCP_SEND_FRAMES: usize = 64;
const TCP_SEND_PARTS: usize = TCP_SEND_FRAMES * 2;
#[cfg(target_os = "linux")]
const UDP_RECV_BATCH: usize = 32;

#[derive(Clone)]
enum ServerCertificate {
    Static(CertificateCredentials),
    Provider(Arc<CertificateProvider>),
}

impl ServerCertificate {
    fn credentials(&self) -> Result<CertificateCredentials, String> {
        match self {
            Self::Static(credentials) => Ok(credentials.clone()),
            Self::Provider(provider) => provider.credentials(),
        }
    }

    fn start(&self, stop: Option<Arc<AtomicBool>>) -> Result<(), String> {
        match self {
            Self::Static(_) => Ok(()),
            Self::Provider(provider) => provider.start(stop),
        }
    }
}

#[derive(Clone)]
pub(crate) struct ServerConfig {
    psk: Vec<u8>,
    local_identity: Option<String>,
    server_certificate: Option<ServerCertificate>,
    client_trust: Option<CertificateTrust>,
    eap_users: Option<HashMap<String, [u8; 16]>>,
    eap_tls: Option<EapTlsServerConfig>,
    user_addresses: HashMap<String, Vec<IpPrefix>>,
    policy: Policy,
    mtu: usize,
    dpd_interval: Duration,
    ike_lifetime: Duration,
    child_lifetime: Duration,
    nat_traversal_port: u16,
    tcp_encapsulation: bool,
    tcp_port: u16,
    local_addresses: Vec<IpAddr>,
    local_prefixes: Vec<IpPrefix>,
    pool_prefixes: Vec<IpPrefix>,
    routes: Vec<IpPrefix>,
    dns: Vec<IpAddr>,
    split_dns: Vec<String>,
    dns_hijack: bool,
}

fn field<'a>(settings: &'a Json, names: &[&str]) -> Option<&'a Json> {
    names.iter().find_map(|name| settings.get(name))
}

fn string(settings: &Json, names: &[&str]) -> Option<String> {
    field(settings, names)
        .and_then(Json::as_str)
        .map(str::to_owned)
}

fn string_list(settings: &Json, names: &[&str], label: &str) -> Result<Vec<String>, String> {
    match field(settings, names) {
        None | Some(Json::Null) => Ok(Vec::new()),
        Some(Json::Str(value)) => Ok(vec![value.clone()]),
        Some(Json::Arr(values)) => values
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| format!("IKEv2 server: {label} contains a non-string"))
            })
            .collect(),
        Some(_) => Err(format!("IKEv2 server: {label} is not an array")),
    }
}

fn has_any(settings: &Json, names: &[&str]) -> bool {
    names.iter().any(|name| match settings.get(name) {
        None | Some(Json::Null) => false,
        Some(Json::Str(value)) => !value.is_empty(),
        Some(Json::Arr(values)) => !values.is_empty(),
        Some(_) => true,
    })
}

fn duration(settings: &Json, names: &[&str]) -> Result<Option<Duration>, String> {
    let Some(node) = field(settings, names) else {
        return Ok(None);
    };
    if matches!(node, Json::Null) {
        return Ok(None);
    }
    if let Some(value) = node.as_i64()
        && value < 0
    {
        return Err(format!("IKEv2 server: negative duration for {}", names[0]));
    }
    let millis = crate::config::duration_ms(node)
        .ok_or_else(|| format!("IKEv2 server: invalid duration for {}", names[0]))?;
    Ok(Some(Duration::from_millis(millis)))
}

fn parse_prefix(text: &str, label: &str) -> Result<IpPrefix, String> {
    let text = text.trim();
    IpPrefix::parse(text)
        .map_err(|error| format!("IKEv2 server: invalid {label} `{text}`: {error}"))
}

fn parse_prefixes(settings: &Json, names: &[&str], label: &str) -> Result<Vec<IpPrefix>, String> {
    string_list(settings, names, label)?
        .into_iter()
        .map(|text| parse_prefix(&text, label))
        .collect()
}

fn prefix_bounds(prefix: IpPrefix) -> (bool, u128, u128) {
    match prefix.address {
        IpAddr::V4(address) => {
            let bits = prefix.bits.min(32);
            let base = u32::from(address)
                & if bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - bits)
                };
            let last = base
                | if bits == 0 {
                    u32::MAX
                } else {
                    u32::MAX >> bits
                };
            let (start, end) = if bits <= 30 {
                (base + 1, last.saturating_sub(1))
            } else {
                (base, last)
            };
            (true, start as u128, end as u128)
        }
        IpAddr::V6(address) => {
            let bits = prefix.bits.min(128);
            let base = u128::from(address)
                & if bits == 0 {
                    0
                } else {
                    u128::MAX << (128 - bits)
                };
            let last = base
                | if bits == 0 {
                    u128::MAX
                } else {
                    u128::MAX >> bits
                };
            let (start, end) = if bits <= 126 {
                (base + 1, last.saturating_sub(1))
            } else {
                (base, last)
            };
            (false, start, end)
        }
    }
}

fn prefix_host(address: IpAddr) -> IpPrefix {
    IpPrefix {
        address,
        bits: if address.is_ipv4() { 32 } else { 128 },
    }
}

fn address_from_u128(v4: bool, value: u128) -> IpAddr {
    if v4 {
        IpAddr::V4(Ipv4Addr::from(value as u32))
    } else {
        IpAddr::V6(Ipv6Addr::from(value))
    }
}

fn prefix_raw_bounds(prefix: IpPrefix) -> (bool, u128, u128) {
    match prefix.address {
        IpAddr::V4(address) => {
            let bits = prefix.bits.min(32);
            let base = u32::from(address)
                & if bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - bits)
                };
            let last = base
                | if bits == 0 {
                    u32::MAX
                } else {
                    u32::MAX >> bits
                };
            (true, u128::from(base), u128::from(last))
        }
        IpAddr::V6(address) => {
            let bits = prefix.bits.min(128);
            let base = u128::from(address)
                & if bits == 0 {
                    0
                } else {
                    u128::MAX << (128 - bits)
                };
            let last = base
                | if bits == 0 {
                    u128::MAX
                } else {
                    u128::MAX >> bits
                };
            (false, base, last)
        }
    }
}

fn prefixes_overlap(left: IpPrefix, right: IpPrefix) -> bool {
    let (left_v4, left_start, left_end) = prefix_raw_bounds(left);
    let (right_v4, right_start, right_end) = prefix_raw_bounds(right);
    left_v4 == right_v4 && left_start <= right_end && right_start <= left_end
}

#[allow(clippy::too_many_lines)]
type ParsedUsers = (
    Option<HashMap<String, [u8; 16]>>,
    HashMap<String, Vec<IpPrefix>>,
);

#[allow(clippy::too_many_lines)]
fn parse_users(settings: &Json, pool_prefixes: &[IpPrefix]) -> Result<ParsedUsers, String> {
    let users = match settings.get("users") {
        None | Some(Json::Null) => return Ok((None, HashMap::new())),
        Some(Json::Arr(users)) if users.is_empty() => return Ok((None, HashMap::new())),
        Some(Json::Arr(users)) => users,
        Some(_) => return Err("IKEv2 server: users is not an array".to_owned()),
    };
    let mut credentials = Vec::with_capacity(users.len());
    let mut user_addresses: HashMap<String, Vec<IpPrefix>> = HashMap::new();
    let mut all_prefixes: Vec<IpPrefix> = Vec::new();
    for (user_index, user) in users.iter().enumerate() {
        let username = match user.get("username") {
            Some(Json::Str(value)) => value.clone(),
            None | Some(Json::Null) => String::new(),
            Some(_) => {
                return Err(format!(
                    "IKEv2 server: users[{user_index}].username is not a string"
                ));
            }
        };
        let password = match user.get("password") {
            Some(Json::Str(value)) => value.clone(),
            None | Some(Json::Null) => String::new(),
            Some(_) => {
                return Err(format!(
                    "IKEv2 server: users[{user_index}].password is not a string"
                ));
            }
        };
        credentials.push((username.clone(), password));
        let raw_addresses = match user.get("address") {
            None | Some(Json::Null) => Vec::new(),
            Some(Json::Str(value)) => vec![value.clone()],
            Some(Json::Arr(items)) => items
                .iter()
                .map(|item| {
                    item.as_str().map(str::to_owned).ok_or_else(|| {
                        format!("IKEv2 server: users[{user_index}].address contains a non-string")
                    })
                })
                .collect::<Result<_, _>>()?,
            Some(_) => {
                return Err(format!(
                    "IKEv2 server: users[{user_index}].address is not a string or array"
                ));
            }
        };
        if raw_addresses.is_empty() {
            continue;
        }
        if username.is_empty() {
            return Err(format!(
                "IKEv2 server: users[{user_index}].address requires a username"
            ));
        }
        let mut prefixes = Vec::with_capacity(raw_addresses.len());
        for (prefix_index, raw) in raw_addresses.iter().enumerate() {
            let prefix = IpPrefix::parse(raw).map_err(|error| {
                format!("IKEv2 server: users[{user_index}].address[{prefix_index}]: {error}")
            })?;
            if prefix != prefix.masked() {
                return Err(format!(
                    "IKEv2 server: users[{user_index}].address[{prefix_index}]: expected a network prefix, got `{raw}`"
                ));
            }
            let (prefix_v4, prefix_start, prefix_end) = prefix_raw_bounds(prefix);
            let contained = pool_prefixes.iter().any(|pool| {
                let (pool_v4, pool_start, pool_end) = prefix_raw_bounds(*pool);
                prefix_v4 == pool_v4 && pool_start <= prefix_start && prefix_end <= pool_end
            });
            if !contained {
                return Err(format!(
                    "IKEv2 server: users[{user_index}].address[{prefix_index}]: `{raw}` is outside the server address pools"
                ));
            }
            prefixes.push(prefix);
        }
        if let Some(previous) = user_addresses.get(&username) {
            if previous != &prefixes {
                return Err(format!(
                    "IKEv2 server: users[{user_index}].address conflicts with another entry for the same username"
                ));
            }
            continue;
        }
        all_prefixes.extend(prefixes.iter().copied());
        user_addresses.insert(username, prefixes);
    }
    for left in 0..all_prefixes.len() {
        for right in left + 1..all_prefixes.len() {
            if prefixes_overlap(all_prefixes[left], all_prefixes[right]) {
                return Err(format!(
                    "IKEv2 server: overlapping user address pools: `{}/{}` and `{}/{}`",
                    all_prefixes[left].address,
                    all_prefixes[left].bits,
                    all_prefixes[right].address,
                    all_prefixes[right].bits
                ));
            }
        }
    }
    let hashes =
        load_mschapv2_users(&credentials).map_err(|error| format!("IKEv2 server: {error}"))?;
    Ok((Some(hashes), user_addresses))
}

struct AddressPool {
    ranges: Vec<(String, bool, u128, u128, u128)>,
    used: HashSet<IpAddr>,
}

impl AddressPool {
    fn new(
        prefixes: &[IpPrefix],
        reserved: &[IpAddr],
        user_addresses: &HashMap<String, Vec<IpPrefix>>,
    ) -> Result<Self, String> {
        let mut pool_ranges = Vec::with_capacity(prefixes.len());
        for prefix in prefixes {
            let (v4, start, end) = prefix_bounds(*prefix);
            if start > end {
                return Err(format!(
                    "IKEv2 server: address pool `{}/{}` has no usable addresses",
                    prefix.address, prefix.bits
                ));
            }
            pool_ranges.push((v4, start, end));
        }
        let mut ranges = Vec::new();
        if user_addresses.is_empty() {
            for (v4, start, end) in &pool_ranges {
                ranges.push((String::new(), *v4, *start, *end, *start));
            }
        } else {
            let mut blocked = Vec::new();
            for (username, prefixes) in user_addresses {
                for prefix in prefixes {
                    let (v4, user_start, user_end) = prefix_raw_bounds(*prefix);
                    let mut found = false;
                    for (pool_v4, pool_start, pool_end) in &pool_ranges {
                        if *pool_v4 != v4 {
                            continue;
                        }
                        let start = user_start.max(*pool_start);
                        let end = user_end.min(*pool_end);
                        if start <= end {
                            ranges.push((username.clone(), v4, start, end, start));
                            blocked.push((v4, start, end));
                            found = true;
                        }
                    }
                    if !found {
                        return Err(format!(
                            "IKEv2 server: address pool `{}/{}` for user `{username}` has no usable addresses",
                            prefix.address, prefix.bits
                        ));
                    }
                }
            }
            for (v4, pool_start, pool_end) in &pool_ranges {
                let mut segments = vec![(*pool_start, *pool_end)];
                for (blocked_v4, blocked_start, blocked_end) in &blocked {
                    if blocked_v4 != v4 {
                        continue;
                    }
                    let mut next = Vec::new();
                    for (start, end) in segments {
                        if *blocked_end < start || *blocked_start > end {
                            next.push((start, end));
                            continue;
                        }
                        if *blocked_start > start {
                            next.push((start, *blocked_start - 1));
                        }
                        if *blocked_end < end {
                            next.push((*blocked_end + 1, end));
                        }
                    }
                    segments = next;
                }
                for (start, end) in segments {
                    ranges.push((String::new(), *v4, start, end, start));
                }
            }
        }
        Ok(Self {
            ranges,
            used: reserved.iter().copied().collect(),
        })
    }

    fn allocate(
        &mut self,
        username: Option<&str>,
        want_v4: bool,
        want_v6: bool,
    ) -> Result<Vec<IpPrefix>, String> {
        let mut assigned = Vec::new();
        let mut errors = Vec::new();
        let Self { ranges, used } = self;
        for (wanted, v4) in [(want_v4, true), (want_v6, false)] {
            if !wanted {
                continue;
            }
            let selected = match username {
                Some(name)
                    if ranges.iter().any(|(range_name, range_v4, ..)| {
                        range_name.as_str() == name && *range_v4 == v4
                    }) =>
                {
                    name
                }
                _ => "",
            };
            let mut found = None;
            for (range_name, range_v4, start, end, next) in ranges.iter_mut() {
                if range_name.as_str() != selected || *range_v4 != v4 {
                    continue;
                }
                let first = *next;
                let mut candidate = *next;
                let mut attempts = 0u128;
                loop {
                    let address = address_from_u128(v4, candidate);
                    if !used.contains(&address) {
                        found = Some(address);
                        break;
                    }
                    if candidate == *end {
                        candidate = *start;
                    } else {
                        candidate += 1;
                    }
                    attempts += 1;
                    if attempts > end.saturating_sub(*start) || candidate == first {
                        break;
                    }
                }
                if found.is_some() {
                    *next = if candidate == *end {
                        *start
                    } else {
                        candidate + 1
                    };
                    break;
                }
            }
            match found {
                Some(address) => {
                    used.insert(address);
                    assigned.push(prefix_host(address));
                }
                None if v4 => {
                    errors.push("IPv4 address pool is exhausted or unavailable".to_owned());
                }
                None => errors.push("IPv6 address pool is exhausted or unavailable".to_owned()),
            }
        }
        if assigned.is_empty() {
            return Err(if errors.is_empty() {
                "configuration request contains no address request".to_owned()
            } else {
                errors.join("; ")
            });
        }
        Ok(assigned)
    }

    fn release(&mut self, addresses: &[IpPrefix]) {
        for prefix in addresses {
            self.used.remove(&prefix.address);
        }
    }
}

fn requested_families(cp: &ConfigurationPayload) -> Result<(bool, bool), String> {
    if cp.kind != CP_REQUEST {
        return Err("configuration payload is not a request".to_owned());
    }
    let mut v4 = false;
    let mut v6 = false;
    for (kind, _) in &cp.attributes {
        match *kind {
            CP_IPV4_ADDRESS => v4 = true,
            CP_IPV6_ADDRESS => v6 = true,
            _ => {}
        }
    }
    if !v4 && !v6 {
        return Err("configuration request contains no address request".to_owned());
    }
    Ok((v4, v6))
}

fn route_selectors(routes: &[IpPrefix], allocated: &[IpPrefix]) -> Vec<TrafficSelector> {
    let has_v4 = allocated.iter().any(|prefix| prefix.address.is_ipv4());
    let has_v6 = allocated.iter().any(|prefix| prefix.address.is_ipv6());
    let mut selectors: Vec<TrafficSelector> = if routes.is_empty() {
        wildcard_selectors()
    } else {
        routes
            .iter()
            .map(|prefix| TrafficSelector::prefix(prefix.masked()))
            .collect()
    };
    selectors.retain(|selector| {
        (selector.address_len == 4 && has_v4) || (selector.address_len == 16 && has_v6)
    });
    selectors
}

impl ServerConfig {
    fn start_providers(&self, stop: Option<Arc<AtomicBool>>) -> Result<(), String> {
        if let Some(source) = &self.server_certificate {
            source.start(stop)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn parse(settings: &Json, providers: Option<&CertificateProviders>) -> Result<Self, String> {
        let uses_users = has_any(settings, &["users"]);
        let uses_eap_tls = settings
            .get("eap_tls")
            .is_some_and(|value| !matches!(value, Json::Null));
        let psk = string(settings, &["pre_shared_key", "preSharedKey", "psk"]).unwrap_or_default();
        let server_certificate = config_material(
            settings,
            &["certificate"],
            &["certificate_path", "certificatePath"],
            "certificate",
        )?;
        let server_key = config_material(settings, &["key"], &["key_path", "keyPath"], "key")?;
        let client_ca = config_material(
            settings,
            &["client_certificate", "clientCertificate"],
            &["client_certificate_path", "clientCertificatePath"],
            "client_certificate",
        )?;
        let provider_value = field(settings, &["certificate_provider", "certificateProvider"])
            .filter(|value| !matches!(value, Json::Null));
        let certificate_set = server_certificate
            .as_ref()
            .is_some_and(|value| !value.is_empty());
        let key_set = server_key.as_ref().is_some_and(|value| !value.is_empty());
        let client_ca = client_ca.filter(|value| !value.is_empty());
        if provider_value.is_some() && (certificate_set || key_set) {
            return Err(
                "IKEv2 server: server certificate and certificate_provider cannot be configured together"
                    .to_owned(),
            );
        }
        let server_certificate = if let Some(value) = provider_value {
            let provider = match providers {
                Some(providers) => providers.resolve(value),
                None => CertificateProviders::default().resolve(value),
            }
            .map_err(|error| format!("IKEv2 server: {error}"))?;
            Some(ServerCertificate::Provider(provider))
        } else if certificate_set || key_set {
            if !(certificate_set && key_set) {
                return Err(
                    "IKEv2 server: server certificate and key must be configured together"
                        .to_owned(),
                );
            }
            Some(ServerCertificate::Static(
                load_credentials(
                    server_certificate.as_deref().unwrap_or(&[]),
                    server_key.as_deref().unwrap_or(&[]),
                    KeyUsageRole::Server,
                )
                .map_err(|error| format!("IKEv2 server: load server certificate: {error}"))?,
            ))
        } else {
            None
        };
        if (client_ca.is_some() || uses_users || uses_eap_tls) && server_certificate.is_none() {
            return Err(
                "IKEv2 server: client certificate and EAP authentication require a server certificate"
                    .to_owned(),
            );
        }
        let local_id = string(settings, &["local_id", "localId"]).filter(|value| !value.is_empty());
        if let Some(ServerCertificate::Static(credentials)) = &server_certificate {
            credentials
                .local_identity(local_id.as_deref(), None, PAYLOAD_IDR)
                .map_err(|error| {
                    format!("IKEv2 server: derive server identity from certificate: {error}")
                })?;
        } else if let Some(ref value) = local_id {
            Identification::from_config(PAYLOAD_IDR, value)
                .map_err(|error| format!("IKEv2 server: {error}"))?;
        }
        let client_trust = if client_ca.is_some() {
            Some(load_trust(client_ca.as_deref()).map_err(|error| {
                format!("IKEv2 server: load client certificate authority: {error}")
            })?)
        } else {
            None
        };
        let eap_tls = if uses_eap_tls {
            let node = settings
                .get("eap_tls")
                .ok_or("IKEv2 server: missing `eap_tls` object")?;
            if !matches!(node, Json::Obj(_)) {
                return Err("IKEv2 server: `eap_tls` is not an object".to_owned());
            }
            let credentials = match &server_certificate {
                Some(ServerCertificate::Static(credentials)) => Some(credentials.clone()),
                Some(ServerCertificate::Provider(_)) => None,
                None => {
                    return Err("IKEv2 server: EAP-TLS requires a server certificate".to_owned());
                }
            };
            if let Some(credentials) = &credentials
                && !credentials.permits_tls_role(KeyUsageRole::Server)
            {
                return Err(
                    "IKEv2 server: EAP-TLS server certificate extended key usage does not permit TLS server authentication"
                        .to_owned(),
                );
            }
            let client_ca = config_material(
                node,
                &["client_certificate", "clientCertificate"],
                &["client_certificate_path", "clientCertificatePath"],
                "eap_tls.client_certificate",
            )?;
            let client_ca = client_ca
                .filter(|value| !value.is_empty())
                .ok_or("IKEv2 server: EAP-TLS requires a client certificate authority")?;
            let client_trust = load_trust(Some(&client_ca)).map_err(|error| {
                format!("IKEv2 server: load EAP-TLS client certificate authority: {error}")
            })?;
            Some(EapTlsServerConfig {
                credentials,
                client_trust,
            })
        } else {
            None
        };

        let configured_prefixes =
            parse_prefixes(settings, &["address", "addresses", "pool"], "address")?;
        if configured_prefixes.is_empty() {
            return Err("IKEv2 server: missing address pools".to_owned());
        }
        let mut local_addresses = Vec::with_capacity(configured_prefixes.len());
        let mut pool_prefixes = Vec::with_capacity(configured_prefixes.len());
        for raw in &configured_prefixes {
            let masked = raw.masked();
            let (v4, start, end) = prefix_bounds(masked);
            let address = raw.address;
            if v4 {
                if masked.bits <= 30 {
                    if address == masked.address {
                        return Err(format!(
                            "IKEv2 server: local address `{}/{}` is the network address",
                            address, raw.bits
                        ));
                    }
                    if address == address_from_u128(true, end) {
                        return Err(format!(
                            "IKEv2 server: local address `{}/{}` is the broadcast address",
                            address, raw.bits
                        ));
                    }
                }
            } else if masked.bits <= 126 && address == masked.address {
                return Err(format!(
                    "IKEv2 server: local address `{}/{}` is the subnet-router anycast address",
                    address, raw.bits
                ));
            }
            if start > end {
                return Err(format!(
                    "IKEv2 server: address pool `{}/{}` has no usable addresses",
                    masked.address, masked.bits
                ));
            }
            local_addresses.push(address);
            pool_prefixes.push(masked);
        }
        let reserved: HashSet<IpAddr> = configured_prefixes
            .iter()
            .map(|prefix| prefix.address)
            .collect();
        let (eap_users, user_addresses) = parse_users(settings, &pool_prefixes)?;
        if psk.is_empty() && client_trust.is_none() && eap_users.is_none() && eap_tls.is_none() {
            return Err(
                "IKEv2 server: missing client authentication: pre-shared key, client certificate authority, users, or EAP-TLS"
                    .to_owned(),
            );
        }
        AddressPool::new(
            &pool_prefixes,
            &reserved.iter().copied().collect::<Vec<_>>(),
            &user_addresses,
        )?;

        let mut routes = parse_prefixes(
            settings,
            &["advertise_routes", "advertiseRoutes"],
            "advertise route",
        )?
        .into_iter()
        .map(IpPrefix::masked)
        .collect::<Vec<_>>();
        if !routes.is_empty() {
            routes.extend(pool_prefixes.iter().copied());
        }
        let dns = string_list(settings, &["dns"], "dns")?
            .into_iter()
            .map(|value| {
                value
                    .parse::<IpAddr>()
                    .map_err(|_| format!("IKEv2 server: invalid DNS address `{value}`"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let split_dns = string_list(
            settings,
            &["split_dns_domains", "splitDnsDomains"],
            "split_dns_domains",
        )?;
        let dns_hijack = field(settings, &["dns_hijack", "dnsHijack"])
            .and_then(Json::as_bool)
            .unwrap_or(false);

        let ike_proposals = string_list(
            settings,
            &["ike_proposals", "ikeProposals"],
            "ike_proposals",
        )?;
        let esp_proposals = string_list(
            settings,
            &["esp_proposals", "espProposals"],
            "esp_proposals",
        )?;
        let post_quantum = string(settings, &["post_quantum", "postQuantum"]).unwrap_or_default();
        let policy = Policy::new(&ike_proposals, &esp_proposals, &post_quantum)
            .map_err(|error| format!("IKEv2 server: {error}"))?;
        let dpd_interval = duration(settings, &["dpd_interval", "dpdInterval"])?
            .filter(|value| !value.is_zero())
            .unwrap_or(DEFAULT_DPD_INTERVAL);
        let ike_lifetime = duration(settings, &["ike_lifetime", "ikeLifetime"])?
            .filter(|value| !value.is_zero())
            .unwrap_or(DEFAULT_IKE_LIFETIME);
        let child_lifetime = duration(settings, &["child_lifetime", "childLifetime"])?
            .filter(|value| !value.is_zero())
            .unwrap_or(DEFAULT_CHILD_LIFETIME);
        let mtu = field(settings, &["mtu"])
            .and_then(Json::as_u32)
            .unwrap_or(0);
        let mtu = if mtu == 0 { DEFAULT_MTU } else { mtu as usize };
        let nat_traversal_port = field(settings, &["nat_traversal_port", "natTraversalPort"])
            .and_then(Json::as_port)
            .filter(|port| *port != 0)
            .unwrap_or(DEFAULT_NAT_PORT);
        let tcp_encapsulation = field(settings, &["tcp_encapsulation", "tcpEncapsulation"])
            .and_then(Json::as_bool)
            .unwrap_or(false);
        let tcp_port = field(settings, &["tcp_port", "tcpPort"])
            .and_then(Json::as_port)
            .filter(|port| *port != 0)
            .unwrap_or(DEFAULT_TCP_PORT);
        Ok(Self {
            psk: psk.into_bytes(),
            local_identity: local_id,
            server_certificate,
            client_trust,
            eap_users,
            eap_tls,
            user_addresses,
            policy,
            mtu,
            dpd_interval,
            ike_lifetime,
            child_lifetime,
            nat_traversal_port,
            tcp_encapsulation,
            tcp_port,
            local_addresses,
            local_prefixes: configured_prefixes,
            pool_prefixes,
            routes,
            dns,
            split_dns,
            dns_hijack,
        })
    }
}

impl ServerConfig {
    fn responder_identity(
        &self,
        local: SocketAddr,
        requested: Option<&Identification>,
    ) -> Result<Identification, String> {
        if let Some(source) = &self.server_certificate {
            let credentials = source.credentials()?;
            return credentials.local_identity(
                self.local_identity.as_deref(),
                requested,
                PAYLOAD_IDR,
            );
        }
        if let Some(configured) = &self.local_identity {
            return Identification::from_config(PAYLOAD_IDR, configured);
        }
        let address = local.ip();
        if !address.is_unspecified() {
            return Ok(Identification::from_address(PAYLOAD_IDR, address));
        }
        if let Some(requested) = requested {
            let mut identity = requested.clone();
            identity.kind = PAYLOAD_IDR;
            return Ok(identity);
        }
        Identification::from_config(PAYLOAD_IDR, "%null")
    }
}

#[derive(Clone)]
enum Path {
    Udp {
        socket: Arc<UdpSocket>,
        peer: SocketAddr,
        encapsulated: bool,
    },
    Tcp {
        conn: u64,
        writer: Arc<Mutex<TcpStream>>,
        local: SocketAddr,
        peer: SocketAddr,
    },
}

impl Path {
    fn is_datagram(&self) -> bool {
        matches!(self, Self::Udp { .. })
    }

    fn encapsulated(&self) -> bool {
        matches!(
            self,
            Self::Udp {
                encapsulated: true,
                ..
            } | Self::Tcp { .. }
        )
    }

    fn peer_addr(&self) -> SocketAddr {
        match self {
            Self::Udp { peer, .. } | Self::Tcp { peer, .. } => *peer,
        }
    }

    fn local_addr(&self) -> SocketAddr {
        match self {
            Self::Udp { socket, .. } => socket
                .local_addr()
                .unwrap_or_else(|_| SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))),
            Self::Tcp { local, .. } => *local,
        }
    }

    fn conn(&self) -> Option<u64> {
        match self {
            Self::Udp { .. } => None,
            Self::Tcp { conn, .. } => Some(*conn),
        }
    }

    fn send_ike(&self, packet: &[u8]) -> io::Result<()> {
        match self {
            Self::Udp {
                socket,
                peer,
                encapsulated,
            } => {
                if *encapsulated {
                    let mut frame = Vec::with_capacity(4 + packet.len());
                    frame.extend_from_slice(&[0u8; 4]);
                    frame.extend_from_slice(packet);
                    socket.send_to(&frame, peer).map(|_| ())
                } else {
                    socket.send_to(packet, peer).map(|_| ())
                }
            }
            Self::Tcp { writer, .. } => {
                let total = 2 + 4 + packet.len();
                let total = u16::try_from(total).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "IKE TCP frame exceeds maximum length",
                    )
                })?;
                let mut frame = Vec::with_capacity(usize::from(total));
                frame.extend_from_slice(&total.to_be_bytes());
                frame.extend_from_slice(&[0u8; 4]);
                frame.extend_from_slice(packet);
                writer
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .write_all(&frame)
            }
        }
    }
}

struct PendingEap {
    server: Option<EapServer>,
    responder_identity: Identification,
    initial: AuthPayloads,
    suffix: Vec<u8>,
    child_spi: u32,
    child_selection: Selection,
    want_v4: bool,
    want_v6: bool,
    master_session_key: Option<[u8; 64]>,
    username: Option<String>,
}

struct PendingHandshake {
    initiator_spi: u64,
    responder_spi: u64,
    initiator_nonce: Vec<u8>,
    responder_nonce: Vec<u8>,
    init_request: Vec<u8>,
    init_response: Vec<u8>,
    keys: IkeKeys,
    cipher: IkeSkCipher,
    path: Path,
    created: Instant,
    additional: Vec<(u8, u16)>,
    additional_index: usize,
    client_signature_hashes: Option<Vec<u16>>,
    next_expected_message_id: u32,
    transcript: IntermediateTranscript,
    fragmentation: bool,
    reassembly: Reassembly,
    last_intermediate_response: Vec<Vec<u8>>,
    last_intermediate_message_id: Option<u32>,
    eap: Option<PendingEap>,
    last_auth_message_id: Option<u32>,
    last_auth_response: Vec<Vec<u8>>,
}

struct ResponderAuthentication {
    identity: Identification,
    method: u8,
    authentication: Vec<u8>,
    certificates: Vec<Vec<u8>>,
}

#[allow(clippy::too_many_lines)]
fn authenticate_responder(
    config: &ServerConfig,
    pending: &PendingHandshake,
    suffix: &[u8],
    auth: &AuthPayloads,
    local: SocketAddr,
) -> Result<ResponderAuthentication, String> {
    let Some((method, data)) = auth.authentication.as_ref() else {
        return Err("IKE_AUTH request is missing authentication".to_owned());
    };
    if auth.eap.is_some() {
        return Err("invalid IKE_AUTH authentication payload combination".to_owned());
    }
    if *method == AUTH_SHARED_KEY {
        if config.psk.is_empty() {
            return Err("pre-shared key authentication is not enabled".to_owned());
        }
        verify_server_auth(
            pending.keys.suite.prf,
            &pending.keys.sk_pi,
            &config.psk,
            &pending.init_request,
            &pending.responder_nonce,
            auth,
            suffix,
        )?;
        let identity = config.responder_identity(local, auth.responder_id.as_ref())?;
        let signed = responder_signed_octets(
            pending.keys.suite.prf,
            &pending.keys.sk_pr,
            &pending.init_response,
            &pending.initiator_nonce,
            &identity,
            suffix,
        )?;
        let authentication = psk_authentication(pending.keys.suite.prf, &config.psk, &signed)?;
        return Ok(ResponderAuthentication {
            identity,
            method: AUTH_SHARED_KEY,
            authentication,
            certificates: Vec::new(),
        });
    }
    let trust = config
        .client_trust
        .as_ref()
        .ok_or("certificate authentication is not enabled")?;
    let credentials = config
        .server_certificate
        .as_ref()
        .ok_or("certificate authentication is not enabled")?
        .credentials()?;
    let initiator_identity = auth
        .initiator_id
        .as_ref()
        .ok_or("IKE_AUTH request is missing the initiator identity")?;
    let signed = initiator_signed_octets(
        pending.keys.suite.prf,
        &pending.keys.sk_pi,
        &pending.init_request,
        &pending.responder_nonce,
        initiator_identity,
        suffix,
    )?;
    let verified = verify_peer_certificate(
        &auth.certificates,
        trust,
        initiator_identity,
        "",
        KeyUsageRole::Client,
    )?;
    let peer_scheme = verified.verify_authentication(
        &signed,
        *method,
        data,
        pending.client_signature_hashes.is_some(),
    )?;
    let identity = credentials.local_identity(
        config.local_identity.as_deref(),
        auth.responder_id.as_ref(),
        PAYLOAD_IDR,
    )?;
    let responder_signed = responder_signed_octets(
        pending.keys.suite.prf,
        &pending.keys.sk_pr,
        &pending.init_response,
        &pending.initiator_nonce,
        &identity,
        suffix,
    )?;
    let peer_hashes = pending.client_signature_hashes.as_deref().unwrap_or(&[]);
    let restricted = peer_scheme
        .filter(|scheme| scheme.is_rsa() && credentials.key_is_rsa())
        .map(SignatureScheme::hash_id);
    let use_pss = peer_scheme
        .filter(|scheme| scheme.is_rsa() && credentials.key_is_rsa())
        .is_some_and(SignatureScheme::is_pss);
    let sign_hashes = restricted
        .as_ref()
        .map_or(peer_hashes, std::slice::from_ref);
    let (response_method, response_data) = credentials.sign(
        &responder_signed,
        sign_hashes,
        pending.client_signature_hashes.is_some(),
        use_pss,
    )?;
    Ok(ResponderAuthentication {
        identity,
        method: response_method,
        authentication: response_data,
        certificates: credentials.chain().to_vec(),
    })
}

struct StagedIke {
    initiator_spi: u64,
    responder_spi: u64,
    keys: IkeKeys,
    cipher: IkeSkCipher,
}

struct PendingDpd {
    message_id: u32,
    packets: Vec<Vec<u8>>,
    delays: Vec<Duration>,
    attempt: usize,
    deadline: Instant,
}

struct ServerSession {
    initiator_spi: u64,
    responder_spi: u64,
    child_spi: u32,
    peer_id: [u8; 32],
    path: Path,
    cipher: IkeSkCipher,
    ike_keys: IkeKeys,
    esp: EspSa,
    child_suite: ChildSuite,
    addresses: Vec<IpPrefix>,
    local_selectors: Vec<TrafficSelector>,
    peer_selectors: Vec<TrafficSelector>,
    auth_message_id: u32,
    auth_response: Vec<Vec<u8>>,
    fragmentation: bool,
    reassembly: Reassembly,
    last_inbound: Instant,
    local_is_initiator: bool,
    next_local_message_id: u32,
    ike_lifetime: Duration,
    child_lifetime: Duration,
    ike_soft_at: Instant,
    ike_hard_at: Instant,
    child_soft_at: Instant,
    child_hard_at: Instant,
    ike_rekey_retry_at: Option<Instant>,
    child_rekey_retry_at: Option<Instant>,
    pending_rekey: Option<OutgoingRekey>,
    incoming_rekey: Option<IncomingRekey>,
    staged_ike: Option<StagedIke>,
    retiring_delete: Option<RetiringIke>,
    pending_dpd: Option<PendingDpd>,
}

impl PendingDpd {
    fn due(&mut self, now: Instant) -> Result<bool, ()> {
        if now < self.deadline {
            return Ok(false);
        }
        self.attempt += 1;
        let Some(delay) = self.delays.get(self.attempt) else {
            return Err(());
        };
        self.deadline = now + *delay;
        Ok(true)
    }
}

impl ServerSession {
    fn send_packet(&self, packet: &[u8]) -> Result<(), String> {
        self.path
            .send_ike(packet)
            .map_err(|error| error.to_string())
    }

    fn request_flags(&self) -> u8 {
        if self.local_is_initiator {
            FLAG_INITIATOR
        } else {
            0
        }
    }

    fn remote_ike_spi(&self) -> u64 {
        if self.local_is_initiator {
            self.responder_spi
        } else {
            self.initiator_spi
        }
    }

    fn protect_message(
        &mut self,
        exchange: u8,
        flags: u8,
        message_id: u32,
        payloads: &[(u8, Vec<u8>)],
    ) -> Result<Vec<Vec<u8>>, String> {
        let header = Header {
            initiator_spi: self.initiator_spi,
            responder_spi: self.responder_spi,
            next_payload: 0,
            exchange,
            flags,
            message_id,
        };
        let size = if self.fragmentation {
            fragment_size(self.path.peer_addr().ip(), self.path.is_datagram())
        } else {
            0
        };
        protect_many(header, payloads, &mut self.cipher, size)
    }

    fn protect_response(
        &mut self,
        request: Header,
        payloads: &[(u8, Vec<u8>)],
    ) -> Result<Vec<Vec<u8>>, String> {
        let header = Header {
            initiator_spi: self.initiator_spi,
            responder_spi: self.responder_spi,
            next_payload: 0,
            exchange: request.exchange,
            flags: FLAG_RESPONSE
                | if self.local_is_initiator {
                    FLAG_INITIATOR
                } else {
                    0
                },
            message_id: request.message_id,
        };
        let size = if self.fragmentation {
            fragment_size(self.path.peer_addr().ip(), self.path.is_datagram())
        } else {
            0
        };
        protect_many(header, payloads, &mut self.cipher, size)
    }

    fn send_rekey_error(&mut self, request: Header, kind: u16) -> Result<(), String> {
        let payloads = [(PAYLOAD_NOTIFY, notify(kind, &[]))];
        let packets = self.protect_response(request, &payloads)?;
        for packet in &packets {
            self.send_packet(packet)?;
        }
        Ok(())
    }

    fn send_rekey_notify(&mut self, request: Header, body: Vec<u8>) -> Result<(), String> {
        let payloads = [(PAYLOAD_NOTIFY, body)];
        let packets = self.protect_response(request, &payloads)?;
        for packet in &packets {
            self.send_packet(packet)?;
        }
        Ok(())
    }

    fn fail_pending(&mut self, now: Instant) {
        if let Some(rekey) = self.pending_rekey.take() {
            let retry = now + Duration::from_secs(10);
            match rekey.kind {
                RekeyKind::Child => self.child_rekey_retry_at = Some(retry),
                RekeyKind::Ike => self.ike_rekey_retry_at = Some(retry),
            }
        }
    }

    fn start_rekey(
        &mut self,
        kind: RekeyKind,
        policy: &Policy,
        delays: &[Duration],
    ) -> Result<(), String> {
        let now = Instant::now();
        let message_id = self.next_local_message_id;
        self.next_local_message_id += 1;
        let rekey = match kind {
            RekeyKind::Child => OutgoingRekey::start_child(
                policy,
                &self.child_suite,
                self.ike_keys.suite.dh,
                self.esp.inbound_spi(),
                message_id,
                now,
            )?,
            RekeyKind::Ike => {
                OutgoingRekey::start_ike(policy, &self.ike_keys.suite, message_id, now)?
            }
        };
        self.pending_rekey = Some(rekey);
        self.send_pending_step(delays)
    }

    fn start_dpd(&mut self, delays: &[Duration]) -> Result<(), String> {
        let message_id = self.next_local_message_id;
        self.next_local_message_id += 1;
        let flags = self.request_flags();
        let packets = self.protect_message(EXCHANGE_INFORMATIONAL, flags, message_id, &[])?;
        for packet in &packets {
            self.send_packet(packet)?;
        }
        self.pending_dpd = Some(PendingDpd {
            message_id,
            packets,
            delays: delays.to_vec(),
            attempt: 0,
            deadline: Instant::now() + delays[0],
        });
        Ok(())
    }

    fn send_pending_step(&mut self, delays: &[Duration]) -> Result<(), String> {
        let now = Instant::now();
        let step = self
            .pending_rekey
            .as_ref()
            .ok_or("missing pending rekey")?
            .step;
        let message_id = if step == RekeyStep::Delete {
            self.pending_rekey
                .as_ref()
                .ok_or("missing pending rekey")?
                .message_id
        } else {
            let id = self.next_local_message_id;
            self.next_local_message_id += 1;
            id
        };
        let payloads = {
            let rekey = self.pending_rekey.as_mut().ok_or("missing pending rekey")?;
            rekey.message_id = message_id;
            rekey.payloads(&self.peer_selectors, &self.local_selectors)?
        };
        let exchange = match step {
            RekeyStep::Create => EXCHANGE_CREATE_CHILD_SA,
            RekeyStep::Followup => EXCHANGE_FOLLOWUP_KE,
            RekeyStep::Delete => EXCHANGE_INFORMATIONAL,
        };
        let flags = self.request_flags();
        let packets = self.protect_message(exchange, flags, message_id, &payloads)?;
        for packet in &packets {
            self.send_packet(packet)?;
        }
        let delay = delays.first().copied().unwrap_or(DEFAULT_RETRANSMIT);
        let rekey = self.pending_rekey.as_mut().ok_or("missing pending rekey")?;
        rekey.packets = packets;
        rekey.deadline = now + delay;
        rekey.attempt = 0;
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn complete_pending(
        &mut self,
        esp_index: &mut HashMap<u32, u64>,
        address_index: &mut HashMap<IpAddr, u64>,
        delays: &[Duration],
    ) -> Result<(), String> {
        let kind = self
            .pending_rekey
            .as_ref()
            .ok_or("missing pending rekey")?
            .kind;
        let now = Instant::now();
        match kind {
            RekeyKind::Child => {
                let (selection, material, old_spi, local_spi) = {
                    let rekey = self.pending_rekey.as_ref().ok_or("missing pending rekey")?;
                    let selection = rekey.selection.clone().ok_or("rekey has no selection")?;
                    (
                        selection,
                        rekey.key_material(),
                        rekey.old_child_spi,
                        rekey.local_spi,
                    )
                };
                let keys = new_child_keys(&self.ike_keys, &selection, &material)?;
                let Suite::Child(child_suite) = &selection.suite else {
                    return Err("rekey selection is not ESP".to_owned());
                };
                self.child_suite = child_suite.clone();
                self.esp = make_esp(&keys, true, local_spi, selection.peer_spi)?;
                esp_index.remove(&old_spi);
                esp_index.insert(local_spi, self.initiator_spi);
                self.child_spi = local_spi;
                let (soft, hard) = lifetime_window(now, self.child_lifetime);
                self.child_soft_at = soft;
                self.child_hard_at = hard;
                self.child_rekey_retry_at = None;
                let delete_id = self.next_local_message_id;
                self.next_local_message_id += 1;
                {
                    let rekey = self.pending_rekey.as_mut().ok_or("missing pending rekey")?;
                    rekey.step = RekeyStep::Delete;
                    rekey.message_id = delete_id;
                    rekey.old_child_spi = old_spi;
                }
                self.send_pending_step(delays)
            }
            RekeyKind::Ike => {
                let old_key = self.initiator_spi;
                let old_responder = self.responder_spi;
                let mut rekey = self.pending_rekey.take().ok_or("missing pending rekey")?;
                let selection = rekey.selection.clone().ok_or("rekey has no selection")?;
                let material = rekey.key_material();
                let new_initiator = rekey.local_ike_spi;
                let new_responder = selection.peer_ike_spi;
                let keys = new_ike_keys(
                    &self.ike_keys,
                    &selection,
                    &material,
                    &rekey.initiator_nonce,
                    &rekey.responder_nonce,
                    new_initiator,
                    new_responder,
                )?;
                let cipher = IkeSkCipher::new(&keys, true)?;
                rekey.step = RekeyStep::Delete;
                rekey.message_id = self.next_local_message_id;
                let payloads = rekey.payloads(&self.peer_selectors, &self.local_selectors)?;
                let flags = self.request_flags();
                let packets = self.protect_message(
                    EXCHANGE_INFORMATIONAL,
                    flags,
                    rekey.message_id,
                    &payloads,
                )?;
                for packet in &packets {
                    let _ = self.path.send_ike(packet);
                }
                let old_cipher = std::mem::replace(&mut self.cipher, cipher);
                let old_reassembly = std::mem::take(&mut self.reassembly);
                let deadline = now + delays.first().copied().unwrap_or(DEFAULT_RETRANSMIT);
                self.retiring_delete = Some(RetiringIke::new(
                    old_key,
                    old_responder,
                    old_cipher,
                    old_reassembly,
                    rekey.message_id,
                    packets,
                    deadline,
                ));
                self.initiator_spi = new_initiator;
                self.responder_spi = new_responder;
                self.local_is_initiator = true;
                self.ike_keys = keys;
                self.next_local_message_id = 0;
                let (soft, hard) = lifetime_window(now, self.ike_lifetime);
                self.ike_soft_at = soft;
                self.ike_hard_at = hard;
                self.ike_rekey_retry_at = None;
                self.pending_dpd = None;
                for value in esp_index.values_mut() {
                    if *value == old_key {
                        *value = new_initiator;
                    }
                }
                for value in address_index.values_mut() {
                    if *value == old_key {
                        *value = new_initiator;
                    }
                }
                Ok(())
            }
        }
    }

    fn complete_incoming(
        &mut self,
        incoming: &IncomingRekey,
        esp_index: &mut HashMap<u32, u64>,
    ) -> Result<(), String> {
        let now = Instant::now();
        let material = incoming
            .chain
            .key_material(&incoming.initiator_nonce, &incoming.responder_nonce);
        match incoming.kind {
            RekeyKind::Child => {
                let old_spi = self.esp.inbound_spi();
                let keys = new_child_keys(&self.ike_keys, &incoming.selection, &material)?;
                let Suite::Child(child_suite) = &incoming.selection.suite else {
                    return Err("rekey selection is not ESP".to_owned());
                };
                self.child_suite = child_suite.clone();
                self.esp = make_esp(
                    &keys,
                    false,
                    incoming.local_spi,
                    incoming.selection.peer_spi,
                )?;
                esp_index.remove(&old_spi);
                esp_index.insert(incoming.local_spi, self.initiator_spi);
                self.child_spi = incoming.local_spi;
                let (soft, hard) = lifetime_window(now, self.child_lifetime);
                self.child_soft_at = soft;
                self.child_hard_at = hard;
                self.child_rekey_retry_at = None;
            }
            RekeyKind::Ike => {
                let new_initiator = incoming.selection.peer_ike_spi;
                let new_responder = incoming.local_ike_spi;
                let keys = new_ike_keys(
                    &self.ike_keys,
                    &incoming.selection,
                    &material,
                    &incoming.initiator_nonce,
                    &incoming.responder_nonce,
                    new_initiator,
                    new_responder,
                )?;
                let cipher = IkeSkCipher::new(&keys, false)?;
                self.staged_ike = Some(StagedIke {
                    initiator_spi: new_initiator,
                    responder_spi: new_responder,
                    keys,
                    cipher,
                });
                self.ike_rekey_retry_at = None;
            }
        }
        self.incoming_rekey = None;
        Ok(())
    }

    fn apply_staged(&mut self) -> Option<u64> {
        let staged = self.staged_ike.take()?;
        let old = self.initiator_spi;
        self.initiator_spi = staged.initiator_spi;
        self.responder_spi = staged.responder_spi;
        self.local_is_initiator = false;
        self.cipher = staged.cipher;
        self.ike_keys = staged.keys;
        self.next_local_message_id = 0;
        self.reassembly = Reassembly::default();
        let (soft, hard) = lifetime_window(Instant::now(), self.ike_lifetime);
        self.ike_soft_at = soft;
        self.ike_hard_at = hard;
        Some(old)
    }

    fn complete_retiring_response(&mut self, header: &Header, packet: &[u8]) -> Option<bool> {
        let fragmentation = self.fragmentation;
        let retiring = self.retiring_delete.as_mut()?;
        if !retiring.matches(header) {
            return None;
        }
        let accepted = retiring.accept_response(packet, fragmentation);
        if accepted {
            self.retiring_delete = None;
        }
        Some(accepted)
    }

    fn handle_rekey_response(
        &mut self,
        payloads: &[(u8, Vec<u8>)],
        esp_index: &mut HashMap<u32, u64>,
        address_index: &mut HashMap<IpAddr, u64>,
        delays: &[Duration],
    ) -> Result<(), String> {
        let step = self
            .pending_rekey
            .as_ref()
            .ok_or("missing pending rekey")?
            .step;
        if step == RekeyStep::Delete {
            self.pending_rekey = None;
            return Ok(());
        }
        let Ok(parsed) = ParsedRekey::parse(true, payloads) else {
            self.fail_pending(Instant::now());
            return Ok(());
        };
        if parsed.error.is_some() {
            self.fail_pending(Instant::now());
            return Ok(());
        }
        if step == RekeyStep::Create {
            let old_ike_remote = self.remote_ike_spi();
            let old_child_remote = self.esp.outbound_spi();
            let result = {
                let rekey = self.pending_rekey.as_mut().ok_or("missing pending rekey")?;
                rekey.accept_create(&parsed, old_ike_remote, old_child_remote)
            };
            if result.is_err() {
                self.fail_pending(Instant::now());
                return Ok(());
            }
            let done = self
                .pending_rekey
                .as_ref()
                .is_some_and(|rekey| rekey.chain.done());
            if done {
                self.complete_pending(esp_index, address_index, delays)?;
            } else {
                let rekey = self.pending_rekey.as_mut().ok_or("missing pending rekey")?;
                rekey.step = RekeyStep::Followup;
                self.send_pending_step(delays)?;
            }
            return Ok(());
        }
        let result = {
            let rekey = self.pending_rekey.as_mut().ok_or("missing pending rekey")?;
            rekey.finish_followup(payloads)
        };
        if result.is_err() {
            self.fail_pending(Instant::now());
            return Ok(());
        }
        let done = self
            .pending_rekey
            .as_ref()
            .is_some_and(|rekey| rekey.chain.done());
        if done {
            self.complete_pending(esp_index, address_index, delays)?;
        } else {
            self.send_pending_step(delays)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn handle_create_request(
        &mut self,
        request: Header,
        payloads: &[(u8, Vec<u8>)],
        policy: &Policy,
        esp_index: &mut HashMap<u32, u64>,
    ) -> Result<(), String> {
        if self.pending_rekey.is_some()
            || self.incoming_rekey.is_some()
            || self.staged_ike.is_some()
            || self.retiring_delete.is_some()
        {
            return self.send_rekey_error(request, NOTIFY_TEMPORARY_FAILURE);
        }
        let Ok(parsed) = ParsedRekey::parse(false, payloads) else {
            return self.send_rekey_error(request, NOTIFY_INVALID_SYNTAX);
        };
        let Ok(kind) = parsed.kind() else {
            return self.send_rekey_error(request, NOTIFY_INVALID_SYNTAX);
        };
        let Some(proposals) = parsed.sa.as_ref() else {
            return self.send_rekey_error(request, NOTIFY_INVALID_SYNTAX);
        };
        let Some(nonce) = parsed.nonce.clone() else {
            return self.send_rekey_error(request, NOTIFY_INVALID_SYNTAX);
        };
        let peer_group = parsed.ke.as_ref().map_or(0, |(group, _)| *group);
        match kind {
            RekeyKind::Child => {
                let Some((_, spi, _)) = parsed.rekey.as_ref() else {
                    return self.send_rekey_error(request, NOTIFY_INVALID_SYNTAX);
                };
                let Ok(spi_bytes) = <[u8; 4]>::try_from(spi.as_slice()) else {
                    return self.send_rekey_error(request, NOTIFY_INVALID_SYNTAX);
                };
                let old_spi = u32::from_be_bytes(spi_bytes);
                if old_spi != self.esp.outbound_spi() {
                    let body =
                        notify_with(NOTIFY_CHILD_SA_NOT_FOUND, PROTO_ESP, spi.as_slice(), &[]);
                    return self.send_rekey_notify(request, body);
                }
                let Some(initiator_ts) = parsed.tsi.as_ref() else {
                    return self.send_rekey_error(request, NOTIFY_INVALID_SYNTAX);
                };
                let Some(responder_ts) = parsed.tsr.as_ref() else {
                    return self.send_rekey_error(request, NOTIFY_INVALID_SYNTAX);
                };
                if validate_selector_selection(initiator_ts, &self.local_selectors).is_err()
                    || validate_selector_selection(&self.local_selectors, initiator_ts).is_err()
                    || validate_selector_selection(responder_ts, &self.peer_selectors).is_err()
                    || validate_selector_selection(&self.peer_selectors, responder_ts).is_err()
                {
                    return self.send_rekey_error(request, NOTIFY_TS_UNACCEPTABLE);
                }
                let local_spi = generate_child_spi();
                let Ok(selection) = policy.select_esp(proposals, peer_group, local_spi) else {
                    return self.send_rekey_error(request, NOTIFY_NO_PROPOSAL_CHOSEN);
                };
                if selection.peer_spi == self.esp.outbound_spi() {
                    return self.send_rekey_error(request, NOTIFY_NO_PROPOSAL_CHOSEN);
                }
                let Ok((chain, response_ke)) =
                    responder_chain(&selection.suite, parsed.ke.as_ref())
                else {
                    return self.send_rekey_error(request, NOTIFY_NO_PROPOSAL_CHOSEN);
                };
                let responder_nonce = generate_nonce();
                let mut reply: Vec<(u8, Vec<u8>)> = vec![
                    (
                        PAYLOAD_SA,
                        marshal_proposals(std::slice::from_ref(&selection.proposal)),
                    ),
                    (PAYLOAD_NONCE, responder_nonce.clone()),
                ];
                if let Some(ke) = response_ke {
                    reply.extend(ke);
                }
                reply.push((
                    PAYLOAD_TSI,
                    marshal_traffic_selectors(PAYLOAD_TSI, &self.local_selectors),
                ));
                reply.push((
                    PAYLOAD_TSR,
                    marshal_traffic_selectors(PAYLOAD_TSR, &self.peer_selectors),
                ));
                if let Some(link) = chain.link_notification() {
                    reply.push(link);
                }
                let packets = self.protect_response(request, &reply)?;
                for packet in &packets {
                    self.send_packet(packet)?;
                }
                let done = chain.done();
                let incoming = IncomingRekey {
                    kind: RekeyKind::Child,
                    local_spi,
                    local_ike_spi: 0,
                    chain,
                    initiator_nonce: nonce,
                    responder_nonce,
                    selection,
                    last_message_id: request.message_id,
                    last_response: packets,
                };
                if done {
                    self.complete_incoming(&incoming, esp_index)?;
                } else {
                    self.incoming_rekey = Some(incoming);
                }
            }
            RekeyKind::Ike => {
                let local_ike_spi = generate_ike_spi();
                let Ok(selection) = policy.select_ike(proposals, peer_group, true, local_ike_spi)
                else {
                    return self.send_rekey_error(request, NOTIFY_NO_PROPOSAL_CHOSEN);
                };
                if selection.peer_ike_spi == 0 || selection.peer_ike_spi == self.remote_ike_spi() {
                    return self.send_rekey_error(request, NOTIFY_NO_PROPOSAL_CHOSEN);
                }
                let Ok((chain, response_ke)) =
                    responder_chain(&selection.suite, parsed.ke.as_ref())
                else {
                    return self.send_rekey_error(request, NOTIFY_NO_PROPOSAL_CHOSEN);
                };
                let responder_nonce = generate_nonce();
                let mut reply: Vec<(u8, Vec<u8>)> = vec![
                    (
                        PAYLOAD_SA,
                        marshal_proposals(std::slice::from_ref(&selection.proposal)),
                    ),
                    (PAYLOAD_NONCE, responder_nonce.clone()),
                ];
                if let Some(ke) = response_ke {
                    reply.extend(ke);
                }
                if let Some(link) = chain.link_notification() {
                    reply.push(link);
                }
                let packets = self.protect_response(request, &reply)?;
                for packet in &packets {
                    self.send_packet(packet)?;
                }
                let done = chain.done();
                let incoming = IncomingRekey {
                    kind: RekeyKind::Ike,
                    local_spi: 0,
                    local_ike_spi,
                    chain,
                    initiator_nonce: nonce,
                    responder_nonce,
                    selection,
                    last_message_id: request.message_id,
                    last_response: packets,
                };
                if done {
                    self.complete_incoming(&incoming, esp_index)?;
                } else {
                    self.incoming_rekey = Some(incoming);
                }
            }
        }
        Ok(())
    }

    fn handle_followup_request(
        &mut self,
        request: Header,
        payloads: &[(u8, Vec<u8>)],
        esp_index: &mut HashMap<u32, u64>,
    ) -> Result<(), String> {
        let Some(incoming) = self.incoming_rekey.as_ref() else {
            return self.send_rekey_error(request, NOTIFY_STATE_NOT_FOUND);
        };
        if request.message_id == incoming.last_message_id {
            let packets = incoming.last_response.clone();
            for packet in &packets {
                self.send_packet(packet)?;
            }
            return Ok(());
        }
        if !incoming.chain.matches_followup(payloads) {
            return self.send_rekey_error(request, NOTIFY_STATE_NOT_FOUND);
        }
        let (response_payloads, done) = {
            let incoming = self
                .incoming_rekey
                .as_mut()
                .ok_or("missing incoming rekey")?;
            let response = incoming
                .chain
                .handle_request(payloads)
                .map_err(|error| format!("IKEv2 followup key exchange: {error}"))?;
            (response, incoming.chain.done())
        };
        let packets = self.protect_response(request, &response_payloads)?;
        {
            let incoming = self
                .incoming_rekey
                .as_mut()
                .ok_or("missing incoming rekey")?;
            incoming.last_message_id = request.message_id;
            incoming.last_response.clone_from(&packets);
        }
        for packet in &packets {
            self.send_packet(packet)?;
        }
        if done {
            let incoming = self.incoming_rekey.take().ok_or("missing incoming rekey")?;
            self.complete_incoming(&incoming, esp_index)?;
        }
        Ok(())
    }
}

enum Incoming {
    Ike(Vec<u8>),
    Esp(Vec<u8>),
}

enum Event {
    Udp {
        socket: usize,
        packets: Vec<(SocketAddr, Vec<u8>)>,
    },
    TcpConnected {
        conn: u64,
        writer: Arc<Mutex<TcpStream>>,
        local: SocketAddr,
        peer: SocketAddr,
    },
    TcpFrame {
        conn: u64,
        data: Vec<u8>,
    },
    TcpClosed {
        conn: u64,
    },
}

fn post_event(events: &mpsc::Sender<Event>, wake: Option<&Wake>, event: Event) -> bool {
    if events.send(event).is_err() {
        return false;
    }
    if let Some(wake) = wake {
        wake.post();
    }
    true
}

fn classify(mut data: Vec<u8>, encapsulated: bool) -> Option<Incoming> {
    if data.is_empty() {
        return None;
    }
    if encapsulated {
        if data.len() == 1 && data[0] == KEEPALIVE_BYTE {
            return None;
        }
        if data.len() >= 4 && data[..4] == [0, 0, 0, 0] {
            if data.len() < 4 + IKE_HEADER_LEN {
                return None;
            }
            data.drain(..4);
            return Header::parse(&data).ok().map(|_| Incoming::Ike(data));
        }
        return Some(Incoming::Esp(data));
    }
    if data.len() >= IKE_HEADER_LEN
        && data.get(17).is_some_and(|version| *version == 0x20)
        && Header::parse(&data).is_ok()
    {
        return Some(Incoming::Ike(data));
    }
    Some(Incoming::Esp(data))
}

fn offers_dh(policy: &Policy, group: u16) -> bool {
    policy.ike.iter().any(|proposal| {
        proposal
            .transforms
            .iter()
            .any(|transform| transform.kind == TRANSFORM_DH && transform.id == group)
    })
}

fn preferred_dh(policy: &Policy) -> Option<u16> {
    policy.ike.iter().find_map(|proposal| {
        proposal
            .transforms
            .iter()
            .find(|transform| transform.kind == TRANSFORM_DH && transform.id != DH_NONE)
            .map(|transform| transform.id)
    })
}

struct CookieSecret {
    current: [u8; 32],
    previous: [u8; 32],
    version: u8,
    rotated: Instant,
}

impl CookieSecret {
    fn new() -> Self {
        let mut current = [0u8; 32];
        let _ = getrandom::fill(&mut current);
        Self {
            current,
            previous: [0u8; 32],
            version: 0,
            rotated: Instant::now(),
        }
    }

    fn secrets(&mut self) -> (u8, [u8; 32], [u8; 32]) {
        if self.rotated.elapsed() >= COOKIE_ROTATION {
            self.previous = self.current;
            let _ = getrandom::fill(&mut self.current);
            self.version = self.version.wrapping_add(1);
            self.rotated = Instant::now();
        }
        (self.version, self.current, self.previous)
    }

    fn tag(secret: [u8; 32], nonce: &[u8], source: IpAddr, spi: u64) -> Vec<u8> {
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &secret);
        let mut input = Vec::with_capacity(nonce.len() + 16 + 8);
        input.extend_from_slice(nonce);
        match source {
            IpAddr::V4(address) => input.extend_from_slice(&address.octets()),
            IpAddr::V6(address) => input.extend_from_slice(&address.octets()),
        }
        input.extend_from_slice(&spi.to_be_bytes());
        ring::hmac::sign(&key, &input).as_ref().to_vec()
    }

    fn generate(&mut self, nonce: &[u8], source: IpAddr, spi: u64) -> Vec<u8> {
        let (version, current, _) = self.secrets();
        let mut cookie = Vec::with_capacity(33);
        cookie.push(version);
        cookie.extend_from_slice(&Self::tag(current, nonce, source, spi));
        cookie
    }

    fn verify(&mut self, cookie: &[u8], nonce: &[u8], source: IpAddr, spi: u64) -> bool {
        if cookie.len() != 33 {
            return false;
        }
        let (version, current, previous) = self.secrets();
        let secret = if cookie[0] == version {
            current
        } else if cookie[0] == version.wrapping_sub(1) {
            previous
        } else {
            return false;
        };
        let expected = Self::tag(secret, nonce, source, spi);
        crate::proxy::constant_time_eq(&expected, &cookie[1..])
    }
}

struct EspPacket {
    buffer: Vec<u8>,
    start: usize,
}

impl EspPacket {
    fn bytes(&self) -> &[u8] {
        &self.buffer[self.start..]
    }
}

type UdpOutQueues = HashMap<(usize, SocketAddr), (Arc<UdpSocket>, Vec<EspPacket>)>;
type TcpOutQueues = HashMap<u64, (Arc<Mutex<TcpStream>>, Vec<TcpEspFrame>)>;

struct TcpEspFrame {
    length: [u8; 2],
    payload: EspPacket,
}

struct ServerState {
    config: ServerConfig,
    pool: AddressPool,
    sockets: Vec<(Arc<UdpSocket>, bool)>,
    tcp_paths: HashMap<u64, Path>,
    pending: HashMap<u64, PendingHandshake>,
    sessions: HashMap<u64, ServerSession>,
    esp_index: HashMap<u32, u64>,
    address_index: HashMap<IpAddr, u64>,
    packets: mpsc::SyncSender<Vec<Packet>>,
    pending_packets: Vec<Packet>,
    from_tunnel: mpsc::Receiver<Vec<u8>>,
    events: mpsc::Receiver<Event>,
    udp_out: UdpOutQueues,
    tcp_out: TcpOutQueues,
    wake: Option<Arc<Wake>>,
    stack_wake: Option<Arc<Wake>>,
    stop: Option<Arc<AtomicBool>>,
    pacing: Arc<AtomicBool>,
    next_peer: u64,
    cookies: CookieSecret,
}

impl ServerState {
    fn stopped(&self) -> bool {
        self.stop
            .as_ref()
            .is_some_and(|stop| stop.load(Ordering::Relaxed))
    }

    fn new_peer_id(&mut self) -> [u8; 32] {
        self.next_peer = self.next_peer.wrapping_add(1);
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&self.next_peer.to_be_bytes());
        id[8..16].copy_from_slice(&generate_ike_spi().to_be_bytes());
        id[16..24].copy_from_slice(&generate_ike_spi().to_be_bytes());
        id[24..].copy_from_slice(&generate_ike_spi().to_be_bytes());
        id
    }

    #[allow(clippy::too_many_lines)]
    fn run(mut self) {
        let delays = default_delays();
        loop {
            if self.stopped() {
                break;
            }
            let datagram = self
                .sessions
                .values()
                .any(|session| session.path.is_datagram());
            self.pacing.store(datagram, Ordering::Relaxed);
            self.flush_outbound_burst();
            self.flush_udp_out();
            self.flush_tcp_out();
            if let Some(wake) = &self.wake {
                if wake.wait(IO_TICK).is_err() {
                    break;
                }
            } else {
                match self.events.recv_timeout(IO_TICK) {
                    Ok(event) => self.handle_event(event),
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            self.flush_outbound_burst();
            self.flush_udp_out();
            self.flush_tcp_out();
            while let Ok(event) = self.events.try_recv() {
                self.handle_event(event);
            }
            self.flush_packets();
            let now = Instant::now();
            self.pending
                .retain(|_, pending| now.duration_since(pending.created) < PENDING_TIMEOUT);
            let dpd_interval = self.config.dpd_interval;
            let mut removed = Vec::new();
            let mut rekey_due = Vec::new();
            let mut dpd_due = Vec::new();
            for (&key, session) in &mut self.sessions {
                if let Some(active) = &mut session.pending_rekey {
                    match active.due(now, &delays) {
                        Ok(true) => {
                            if session.path.is_datagram() {
                                for packet in &active.packets {
                                    let _ = session.path.send_ike(packet);
                                }
                            }
                        }
                        Ok(false) => {}
                        Err(()) => session.fail_pending(now),
                    }
                }
                if let Some(retiring) = &mut session.retiring_delete {
                    match retiring.due(now, &delays) {
                        Ok(true) => {
                            if session.path.is_datagram() {
                                for packet in &retiring.packets {
                                    let _ = session.path.send_ike(packet);
                                }
                            }
                        }
                        Ok(false) => {}
                        Err(()) => session.retiring_delete = None,
                    }
                }
                if let Some(active) = &mut session.pending_dpd {
                    match active.due(now) {
                        Ok(true) => {
                            if session.path.is_datagram() {
                                for packet in &active.packets {
                                    let _ = session.path.send_ike(packet);
                                }
                            }
                        }
                        Ok(false) => {}
                        Err(()) => {
                            removed.push(key);
                            continue;
                        }
                    }
                }
                if now >= session.ike_hard_at || now >= session.child_hard_at {
                    removed.push(key);
                    continue;
                }
                if session.pending_rekey.is_none()
                    && session.pending_dpd.is_none()
                    && session.incoming_rekey.is_none()
                    && session.staged_ike.is_none()
                    && session.retiring_delete.is_none()
                {
                    let child_retry = session
                        .child_rekey_retry_at
                        .is_none_or(|retry| now >= retry);
                    let ike_retry = session.ike_rekey_retry_at.is_none_or(|retry| now >= retry);
                    let child_due = now >= session.child_soft_at && child_retry;
                    let ike_due = now >= session.ike_soft_at && ike_retry;
                    if child_due && (!ike_due || session.child_hard_at < session.ike_hard_at) {
                        rekey_due.push((key, RekeyKind::Child));
                    } else if ike_due {
                        rekey_due.push((key, RekeyKind::Ike));
                    } else if now.duration_since(session.last_inbound) >= dpd_interval {
                        dpd_due.push(key);
                    }
                }
            }
            for key in removed {
                self.remove_session(key);
            }
            for (key, kind) in rekey_due {
                if let Some(session) = self.sessions.get_mut(&key)
                    && let Err(error) = session.start_rekey(kind, &self.config.policy, &delays)
                {
                    eprintln!("IKEv2 server: start rekey: {error}");
                }
            }
            for key in dpd_due {
                if let Some(session) = self.sessions.get_mut(&key)
                    && let Err(error) = session.start_dpd(&delays)
                {
                    eprintln!("IKEv2 server: DPD: {error}");
                }
            }
        }
    }

    fn handle_event(&mut self, event: Event) {
        match event {
            Event::Udp { socket, packets } => {
                let Some((udp, encapsulated)) = self.sockets.get(socket).cloned() else {
                    return;
                };
                for (peer, data) in packets {
                    let path = Path::Udp {
                        socket: Arc::clone(&udp),
                        peer,
                        encapsulated,
                    };
                    self.handle_transport(path, data, encapsulated);
                }
            }
            Event::TcpConnected {
                conn,
                writer,
                local,
                peer,
            } => {
                self.tcp_out.insert(conn, (Arc::clone(&writer), Vec::new()));
                self.tcp_paths.insert(
                    conn,
                    Path::Tcp {
                        conn,
                        writer,
                        local,
                        peer,
                    },
                );
            }
            Event::TcpFrame { conn, data } => {
                let Some(path) = self.tcp_paths.get(&conn).cloned() else {
                    return;
                };
                self.handle_transport(path, data, true);
            }
            Event::TcpClosed { conn } => {
                self.tcp_paths.remove(&conn);
                self.tcp_out.remove(&conn);
                let session_ids: Vec<u64> = self
                    .sessions
                    .iter()
                    .filter(|(_, session)| session.path.conn() == Some(conn))
                    .map(|(initiator_spi, _)| *initiator_spi)
                    .collect();
                for initiator_spi in session_ids {
                    self.remove_session(initiator_spi);
                }
                self.pending
                    .retain(|_, pending| pending.path.conn() != Some(conn));
            }
        }
    }

    fn handle_transport(&mut self, path: Path, data: Vec<u8>, encapsulated: bool) {
        match classify(data, encapsulated) {
            Some(Incoming::Ike(packet)) => self.handle_ike(path, &packet),
            Some(Incoming::Esp(packet)) => self.handle_esp(path, packet),
            None => {}
        }
    }

    fn handle_ike(&mut self, path: Path, packet: &[u8]) {
        let Ok(header) = Header::parse(packet) else {
            return;
        };
        if header.is_response() {
            self.handle_ike_response(path, header, packet);
            return;
        }
        match header.exchange {
            EXCHANGE_SA_INIT => self.handle_sa_init(path, header, packet),
            EXCHANGE_INTERMEDIATE => self.handle_intermediate(&path, header, packet),
            EXCHANGE_AUTH => self.handle_auth(path, header, packet),
            EXCHANGE_INFORMATIONAL => self.handle_informational(&path, header, packet),
            EXCHANGE_CREATE_CHILD_SA | EXCHANGE_FOLLOWUP_KE => {
                self.handle_rekey_request(path, header, packet);
            }
            _ => {
                Self::send_plain_notify(&path, header, NOTIFY_UNSUPPORTED_CRITICAL_PAYLOAD, &[]);
            }
        }
    }

    fn handle_ike_response(&mut self, path: Path, header: Header, packet: &[u8]) {
        let key = if self.sessions.contains_key(&header.initiator_spi) {
            header.initiator_spi
        } else {
            match self.sessions.iter().find_map(|(&key, session)| {
                session
                    .retiring_delete
                    .as_ref()
                    .filter(|retiring| retiring.matches(&header))
                    .map(|_| key)
            }) {
                Some(key) => key,
                None => return,
            }
        };
        let Some(mut session) = self.sessions.remove(&key) else {
            return;
        };
        if let Some(accepted) = session.complete_retiring_response(&header, packet) {
            if accepted {
                session.path = path;
                session.last_inbound = Instant::now();
            }
            self.sessions.insert(session.initiator_spi, session);
            return;
        }
        if session.responder_spi != header.responder_spi
            || (header.flags & FLAG_INITIATOR != 0) == session.local_is_initiator
        {
            self.sessions.insert(session.initiator_spi, session);
            return;
        }
        let is_dpd = session.pending_dpd.as_ref().is_some_and(|pending| {
            pending.message_id == header.message_id && header.exchange == EXCHANGE_INFORMATIONAL
        });
        if is_dpd {
            session.pending_dpd = None;
            session.path = path;
            session.last_inbound = Instant::now();
            self.sessions.insert(session.initiator_spi, session);
            return;
        }
        let matches_rekey = session.pending_rekey.as_ref().is_some_and(|active| {
            let exchange = match active.step {
                RekeyStep::Create => EXCHANGE_CREATE_CHILD_SA,
                RekeyStep::Followup => EXCHANGE_FOLLOWUP_KE,
                RekeyStep::Delete => EXCHANGE_INFORMATIONAL,
            };
            header.message_id == active.message_id && header.exchange == exchange
        });
        if matches_rekey
            && let Ok(Some(protected)) = open_message(
                packet,
                &session.cipher,
                session.fragmentation,
                &mut session.reassembly,
            )
        {
            session.path = path;
            session.last_inbound = Instant::now();
            let delays = default_delays();
            if let Err(error) = session.handle_rekey_response(
                &protected.payloads,
                &mut self.esp_index,
                &mut self.address_index,
                &delays,
            ) {
                eprintln!("IKEv2 server: rekey response: {error}");
            }
        }
        self.sessions.insert(session.initiator_spi, session);
    }

    fn handle_rekey_request(&mut self, path: Path, header: Header, packet: &[u8]) {
        let Some(mut session) = self.sessions.remove(&header.initiator_spi) else {
            return;
        };
        if session.responder_spi != header.responder_spi
            || (header.flags & FLAG_INITIATOR != 0) == session.local_is_initiator
        {
            self.sessions.insert(session.initiator_spi, session);
            return;
        }
        let Ok(Some(protected)) = open_message(
            packet,
            &session.cipher,
            session.fragmentation,
            &mut session.reassembly,
        ) else {
            self.sessions.insert(session.initiator_spi, session);
            return;
        };
        session.path = path;
        session.last_inbound = Instant::now();
        let policy = self.config.policy.clone();
        let result = match header.exchange {
            EXCHANGE_CREATE_CHILD_SA => session.handle_create_request(
                header,
                &protected.payloads,
                &policy,
                &mut self.esp_index,
            ),
            EXCHANGE_FOLLOWUP_KE => {
                session.handle_followup_request(header, &protected.payloads, &mut self.esp_index)
            }
            _ => Ok(()),
        };
        if let Err(error) = result {
            eprintln!("IKEv2 server: rekey request: {error}");
        }
        self.sessions.insert(session.initiator_spi, session);
    }

    fn send_plain_notify(path: &Path, request: Header, kind: u16, data: &[u8]) {
        let response = plain_message(
            Header {
                initiator_spi: request.initiator_spi,
                responder_spi: 0,
                next_payload: 0,
                exchange: request.exchange,
                flags: FLAG_RESPONSE,
                message_id: request.message_id,
            },
            &[(PAYLOAD_NOTIFY, notify(kind, data))],
        );
        let _ = path.send_ike(&response);
    }

    #[allow(clippy::too_many_lines)]
    fn handle_sa_init(&mut self, path: Path, header: Header, packet: &[u8]) {
        if let Some(pending) = self.pending.get_mut(&header.initiator_spi) {
            if pending.init_request == packet {
                pending.path = path;
                let _ = pending.path.send_ike(&pending.init_response);
            }
            return;
        }
        let Ok(message) = ParsedMessage::parse(packet) else {
            Self::send_plain_notify(&path, header, NOTIFY_INVALID_SYNTAX, &[]);
            return;
        };
        let Ok(init) = extract_init(&message.payloads) else {
            Self::send_plain_notify(&path, header, NOTIFY_INVALID_SYNTAX, &[]);
            return;
        };
        let client_signature_hashes = init.signature_hashes.clone();
        let (Some(sa), Some((offered_group, offered_public)), Some(initiator_nonce)) =
            (init.sa, init.ke, init.nonce)
        else {
            Self::send_plain_notify(&path, header, NOTIFY_INVALID_SYNTAX, &[]);
            return;
        };
        if path.is_datagram() && !path.encapsulated() && !(init.nat_source || init.nat_destination)
        {
            Self::send_plain_notify(&path, header, NOTIFY_NO_PROPOSAL_CHOSEN, &[]);
            return;
        }
        let source = path.peer_addr().ip();
        let half_open = self.pending.len();
        let source_half_open = self
            .pending
            .values()
            .filter(|pending| pending.path.peer_addr().ip() == source)
            .count();
        if half_open >= COOKIE_HALF_OPEN_THRESHOLD
            || source_half_open >= COOKIE_SOURCE_HALF_OPEN_THRESHOLD
        {
            let valid = init.cookie.as_deref().is_some_and(|cookie| {
                self.cookies
                    .verify(cookie, &initiator_nonce, source, header.initiator_spi)
            });
            if !valid {
                let cookie = self
                    .cookies
                    .generate(&initiator_nonce, source, header.initiator_spi);
                Self::send_plain_notify(&path, header, NOTIFY_COOKIE, &cookie);
                return;
            }
        }
        if !offers_dh(&self.config.policy, offered_group) {
            if let Some(preferred) = preferred_dh(&self.config.policy) {
                Self::send_plain_notify(&path, header, NOTIFY_INVALID_KE, &preferred.to_be_bytes());
            } else {
                Self::send_plain_notify(&path, header, NOTIFY_NO_PROPOSAL_CHOSEN, &[]);
            }
            return;
        }
        let Ok(selection) = self
            .config
            .policy
            .select_ike(&sa, offered_group, init.intermediate, 0)
        else {
            Self::send_plain_notify(&path, header, NOTIFY_NO_PROPOSAL_CHOSEN, &[]);
            return;
        };
        let Suite::Ike(suite) = selection.suite.clone() else {
            Self::send_plain_notify(&path, header, NOTIFY_NO_PROPOSAL_CHOSEN, &[]);
            return;
        };
        if suite.dh != offered_group {
            Self::send_plain_notify(&path, header, NOTIFY_NO_PROPOSAL_CHOSEN, &[]);
            return;
        }
        let responder_spi = generate_ike_spi();
        let responder_nonce = generate_nonce();
        let Ok(dh) = DhExchange::generate(offered_group) else {
            Self::send_plain_notify(&path, header, NOTIFY_INVALID_SYNTAX, &[]);
            return;
        };
        let public_data = dh.public_data().to_vec();
        let Ok(shared) = dh.shared_secret(&offered_public) else {
            Self::send_plain_notify(&path, header, NOTIFY_INVALID_SYNTAX, &[]);
            return;
        };
        let mut ke = Vec::with_capacity(4 + public_data.len());
        ke.extend_from_slice(&offered_group.to_be_bytes());
        ke.extend_from_slice(&[0, 0]);
        ke.extend_from_slice(&public_data);
        let mut payloads: Vec<(u8, Vec<u8>)> = vec![
            (
                PAYLOAD_SA,
                marshal_proposals(std::slice::from_ref(&selection.proposal)),
            ),
            (PAYLOAD_KE, ke),
            (PAYLOAD_NONCE, responder_nonce.clone()),
        ];
        if let Some(trust) = &self.config.client_trust {
            payloads.push((
                PAYLOAD_CERTREQ,
                certificate_request_payload(&trust.request_hashes()),
            ));
        }
        let Ok(nat) = nat_notifications(
            header.initiator_spi,
            responder_spi,
            path.local_addr(),
            path.peer_addr(),
            path.is_datagram(),
        ) else {
            return;
        };
        for body in nat {
            payloads.push((PAYLOAD_NOTIFY, body));
        }
        if init.fragmentation {
            payloads.push((PAYLOAD_NOTIFY, notify(NOTIFY_FRAGMENTATION_SUPPORTED, &[])));
        }
        if self.config.server_certificate.is_some() {
            payloads.push((PAYLOAD_NOTIFY, signature_hash_notification()));
        }
        if init.intermediate {
            payloads.push((PAYLOAD_NOTIFY, notify(NOTIFY_INTERMEDIATE_SUPPORTED, &[])));
        }
        let response_header = Header {
            initiator_spi: header.initiator_spi,
            responder_spi,
            next_payload: 0,
            exchange: EXCHANGE_SA_INIT,
            flags: FLAG_RESPONSE,
            message_id: 0,
        };
        let init_response = plain_message(response_header, &payloads);
        let Ok(keys) = derive_transport_keys(
            &Suite::Ike(suite.clone()),
            &initiator_nonce,
            &responder_nonce,
            &shared,
            header.initiator_spi,
            responder_spi,
        ) else {
            Self::send_plain_notify(&path, header, NOTIFY_NO_PROPOSAL_CHOSEN, &[]);
            return;
        };
        let Ok(cipher) = IkeSkCipher::new(&keys, false) else {
            return;
        };
        let _ = path.send_ike(&init_response);
        let path_for_retry = path.clone();
        self.pending.insert(
            header.initiator_spi,
            PendingHandshake {
                initiator_spi: header.initiator_spi,
                responder_spi,
                initiator_nonce,
                responder_nonce,
                init_request: packet.to_vec(),
                init_response,
                keys,
                cipher,
                path: path_for_retry,
                created: Instant::now(),
                additional: suite.additional.clone(),
                additional_index: 0,
                client_signature_hashes,
                next_expected_message_id: 1,
                transcript: IntermediateTranscript::default(),
                fragmentation: init.fragmentation,
                reassembly: Reassembly::default(),
                last_intermediate_response: Vec::new(),
                last_intermediate_message_id: None,
                eap: None,
                last_auth_message_id: None,
                last_auth_response: Vec::new(),
            },
        );
    }

    fn send_exchange_error(
        pending: &mut PendingHandshake,
        path: &Path,
        request: Header,
        kind: u16,
    ) {
        let response_header = Header {
            initiator_spi: pending.initiator_spi,
            responder_spi: pending.responder_spi,
            next_payload: 0,
            exchange: request.exchange,
            flags: FLAG_RESPONSE,
            message_id: request.message_id,
        };
        let size = if pending.fragmentation {
            fragment_size(path.peer_addr().ip(), path.is_datagram())
        } else {
            0
        };
        if let Ok(packets) = protect_many(
            response_header,
            &[(PAYLOAD_NOTIFY, notify(kind, &[]))],
            &mut pending.cipher,
            size,
        ) {
            for packet in &packets {
                let _ = path.send_ike(packet);
            }
        }
    }

    fn send_auth_response(
        pending: &mut PendingHandshake,
        path: &Path,
        message_id: u32,
        payloads: &[(u8, Vec<u8>)],
    ) -> Result<Vec<Vec<u8>>, String> {
        let response_header = Header {
            initiator_spi: pending.initiator_spi,
            responder_spi: pending.responder_spi,
            next_payload: 0,
            exchange: EXCHANGE_AUTH,
            flags: FLAG_RESPONSE,
            message_id,
        };
        let response_size = if pending.fragmentation {
            fragment_size(path.peer_addr().ip(), path.is_datagram())
        } else {
            0
        };
        let responses = protect_many(
            response_header,
            payloads,
            &mut pending.cipher,
            response_size,
        )?;
        for response in &responses {
            path.send_ike(response).map_err(|error| error.to_string())?;
        }
        pending.last_auth_message_id = Some(message_id);
        pending.last_auth_response.clone_from(&responses);
        Ok(responses)
    }

    #[allow(clippy::too_many_lines)]
    fn handle_intermediate(&mut self, path: &Path, header: Header, packet: &[u8]) {
        let Some(pending) = self.pending.get_mut(&header.initiator_spi) else {
            return;
        };
        if header.responder_spi != pending.responder_spi || header.flags & FLAG_INITIATOR == 0 {
            return;
        }
        if header.message_id < pending.next_expected_message_id {
            if pending.last_intermediate_message_id == Some(header.message_id) {
                for response in &pending.last_intermediate_response {
                    let _ = path.send_ike(response);
                }
            }
            return;
        }
        if header.message_id != pending.next_expected_message_id {
            return;
        }
        let Ok(Some(protected)) = open_message(
            packet,
            &pending.cipher,
            pending.fragmentation,
            &mut pending.reassembly,
        ) else {
            return;
        };
        let Ok(intermediate) = extract_intermediate(&protected.payloads) else {
            Self::send_exchange_error(pending, path, header, NOTIFY_INVALID_SYNTAX);
            return;
        };
        if let Some(error) = intermediate.error {
            Self::send_exchange_error(pending, path, header, error);
            return;
        }
        let Some(&(_, method)) = pending.additional.get(pending.additional_index) else {
            Self::send_exchange_error(pending, path, header, NOTIFY_NO_PROPOSAL_CHOSEN);
            return;
        };
        let Some((peer_method, peer_data)) = intermediate.ke else {
            Self::send_exchange_error(pending, path, header, NOTIFY_INVALID_SYNTAX);
            return;
        };
        if peer_method != method {
            Self::send_exchange_error(pending, path, header, NOTIFY_NO_PROPOSAL_CHOSEN);
            return;
        }
        let Ok((response_payloads, shared)) = intermediate_response(method, &peer_data) else {
            Self::send_exchange_error(pending, path, header, NOTIFY_INVALID_SYNTAX);
            return;
        };
        let response_header = Header {
            initiator_spi: pending.initiator_spi,
            responder_spi: pending.responder_spi,
            next_payload: 0,
            exchange: EXCHANGE_INTERMEDIATE,
            flags: FLAG_RESPONSE,
            message_id: header.message_id,
        };
        let response_size = if pending.fragmentation {
            fragment_size(path.peer_addr().ip(), path.is_datagram())
        } else {
            0
        };
        let Ok(response_packets) = protect_many(
            response_header,
            &response_payloads,
            &mut pending.cipher,
            response_size,
        ) else {
            return;
        };
        if pending
            .transcript
            .accumulate(
                &pending.keys,
                header,
                &protected.payloads,
                response_header,
                &response_payloads,
            )
            .is_err()
        {
            Self::send_exchange_error(pending, path, header, NOTIFY_INVALID_SYNTAX);
            return;
        }
        let Ok(keys) = derive_intermediate_ike_keys(
            &pending.keys,
            &shared,
            &pending.initiator_nonce,
            &pending.responder_nonce,
            pending.initiator_spi,
            pending.responder_spi,
        ) else {
            Self::send_exchange_error(pending, path, header, NOTIFY_NO_PROPOSAL_CHOSEN);
            return;
        };
        for response in &response_packets {
            let _ = path.send_ike(response);
        }
        let Ok(cipher) = IkeSkCipher::new(&keys, false) else {
            return;
        };
        pending.keys = keys;
        pending.cipher = cipher;
        pending.additional_index += 1;
        pending.next_expected_message_id += 1;
        pending.last_intermediate_message_id = Some(header.message_id);
        pending.last_intermediate_response = response_packets;
        pending.reassembly = Reassembly::default();
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    fn accept_handshake(
        &mut self,
        mut pending: PendingHandshake,
        path: Path,
        header: Header,
        auth: &AuthPayloads,
        child_spi: u32,
        child_selection: &Selection,
        want_v4: bool,
        want_v6: bool,
        responder_identity: &Identification,
        response_method: u8,
        response_data: Vec<u8>,
        response_certificates: &[Vec<u8>],
        include_identity: bool,
        username: Option<&str>,
    ) {
        let (Some(client_space), Some(gateway_space), Some(cp_request)) = (
            auth.tsi.as_ref(),
            auth.tsr.as_ref(),
            auth.configuration.as_ref(),
        ) else {
            Self::send_exchange_error(&mut pending, &path, header, NOTIFY_INVALID_SYNTAX);
            return;
        };
        let Suite::Child(child_suite) = child_selection.suite.clone() else {
            Self::send_exchange_error(&mut pending, &path, header, NOTIFY_NO_PROPOSAL_CHOSEN);
            return;
        };
        let Ok(allocated) = self.pool.allocate(username, want_v4, want_v6) else {
            Self::send_exchange_error(&mut pending, &path, header, NOTIFY_INTERNAL_ADDRESS_FAILURE);
            return;
        };
        let routes = route_selectors(&self.config.routes, &allocated)
            .into_iter()
            .map(|selector| selector.prefix_from().masked())
            .collect::<Vec<_>>();
        let allocation_targets: Vec<TrafficSelector> = allocated
            .iter()
            .map(|prefix| host_selector(prefix.address))
            .collect();
        let Ok(tsi) = narrow_selectors(client_space, &allocation_targets) else {
            self.pool.release(&allocated);
            Self::send_exchange_error(&mut pending, &path, header, NOTIFY_TS_UNACCEPTABLE);
            return;
        };
        if !allocated.iter().all(|prefix| {
            tsi.iter().any(|selector| {
                selector.is_unrestricted() && selector.contains_address(prefix.address)
            })
        }) {
            self.pool.release(&allocated);
            Self::send_exchange_error(&mut pending, &path, header, NOTIFY_TS_UNACCEPTABLE);
            return;
        }
        let route_targets: Vec<TrafficSelector> = if routes.is_empty() {
            let has_v4 = allocated.iter().any(|prefix| prefix.address.is_ipv4());
            let has_v6 = allocated.iter().any(|prefix| prefix.address.is_ipv6());
            let mut selectors = wildcard_selectors();
            selectors.retain(|selector| {
                (selector.address_len == 4 && has_v4) || (selector.address_len == 16 && has_v6)
            });
            selectors
        } else {
            routes
                .iter()
                .map(|prefix| TrafficSelector::prefix(*prefix))
                .collect()
        };
        let Ok(tsr) = narrow_selectors(gateway_space, &route_targets) else {
            self.pool.release(&allocated);
            Self::send_exchange_error(&mut pending, &path, header, NOTIFY_TS_UNACCEPTABLE);
            return;
        };
        if !has_unrestricted_selectors(&tsr) {
            self.pool.release(&allocated);
            Self::send_exchange_error(&mut pending, &path, header, NOTIFY_TS_UNACCEPTABLE);
            return;
        }
        let Ok(child_keys) = derive_child(
            &pending.keys,
            &child_selection.suite,
            &pending.initiator_nonce,
            &pending.responder_nonce,
        ) else {
            self.pool.release(&allocated);
            Self::send_exchange_error(&mut pending, &path, header, NOTIFY_NO_PROPOSAL_CHOSEN);
            return;
        };
        let Ok(esp) = make_esp(&child_keys, false, child_spi, child_selection.peer_spi) else {
            self.pool.release(&allocated);
            Self::send_exchange_error(&mut pending, &path, header, NOTIFY_NO_PROPOSAL_CHOSEN);
            return;
        };
        let cp_reply = build_configuration_reply(
            cp_request,
            &allocated,
            &routes,
            &self.config.dns,
            &self.config.split_dns,
        );
        let mut payloads: Vec<(u8, Vec<u8>)> = Vec::new();
        if include_identity {
            payloads.push((PAYLOAD_IDR, responder_identity.marshal()));
            for certificate in response_certificates {
                payloads.push((PAYLOAD_CERT, certificate_payload(certificate)));
            }
        }
        payloads.push((PAYLOAD_AUTH, auth_body(response_method, response_data)));
        if auth.mobike {
            payloads.push((PAYLOAD_NOTIFY, notify(NOTIFY_MOBIKE_SUPPORTED, &[])));
        }
        payloads.push((PAYLOAD_CP, cp_reply.marshal()));
        payloads.push((
            PAYLOAD_SA,
            marshal_proposals(std::slice::from_ref(&child_selection.proposal)),
        ));
        payloads.push((PAYLOAD_TSI, marshal_traffic_selectors(PAYLOAD_TSI, &tsi)));
        payloads.push((PAYLOAD_TSR, marshal_traffic_selectors(PAYLOAD_TSR, &tsr)));
        let response_header = Header {
            initiator_spi: pending.initiator_spi,
            responder_spi: pending.responder_spi,
            next_payload: 0,
            exchange: EXCHANGE_AUTH,
            flags: FLAG_RESPONSE,
            message_id: header.message_id,
        };
        let response_size = if pending.fragmentation {
            fragment_size(path.peer_addr().ip(), path.is_datagram())
        } else {
            0
        };
        let Ok(responses) = protect_many(
            response_header,
            &payloads,
            &mut pending.cipher,
            response_size,
        ) else {
            self.pool.release(&allocated);
            return;
        };
        for response in &responses {
            if let Err(error) = path.send_ike(response) {
                eprintln!("IKEv2 server: write IKE_AUTH response: {error}");
                self.pool.release(&allocated);
                return;
            }
        }
        let peer_id = self.new_peer_id();
        let now = Instant::now();
        let (ike_soft_at, ike_hard_at) = lifetime_window(now, self.config.ike_lifetime);
        let (child_soft_at, child_hard_at) = lifetime_window(now, self.config.child_lifetime);
        let session = ServerSession {
            initiator_spi: pending.initiator_spi,
            responder_spi: pending.responder_spi,
            child_spi,
            peer_id,
            path,
            cipher: pending.cipher,
            ike_keys: pending.keys,
            esp,
            child_suite,
            addresses: allocated.clone(),
            local_selectors: tsi,
            peer_selectors: tsr,
            auth_message_id: header.message_id,
            auth_response: responses,
            fragmentation: pending.fragmentation,
            reassembly: Reassembly::default(),
            last_inbound: now,
            local_is_initiator: false,
            next_local_message_id: 0,
            ike_lifetime: self.config.ike_lifetime,
            child_lifetime: self.config.child_lifetime,
            ike_soft_at,
            ike_hard_at,
            child_soft_at,
            child_hard_at,
            ike_rekey_retry_at: None,
            child_rekey_retry_at: None,
            pending_rekey: None,
            incoming_rekey: None,
            staged_ike: None,
            retiring_delete: None,
            pending_dpd: None,
        };
        for prefix in &allocated {
            self.address_index
                .insert(prefix.address, session.initiator_spi);
        }
        self.esp_index.insert(child_spi, session.initiator_spi);
        self.sessions.insert(session.initiator_spi, session);
    }

    #[allow(clippy::too_many_lines)]
    fn handle_auth(&mut self, path: Path, header: Header, packet: &[u8]) {
        if let Some(session) = self.sessions.get_mut(&header.initiator_spi) {
            if session.responder_spi == header.responder_spi
                && session.auth_message_id == header.message_id
            {
                session.path = path;
                for response in &session.auth_response {
                    let _ = session.path.send_ike(response);
                }
            }
            return;
        }
        let Some(mut pending) = self.pending.remove(&header.initiator_spi) else {
            return;
        };
        if header.responder_spi != pending.responder_spi || header.flags & FLAG_INITIATOR == 0 {
            self.pending.insert(header.initiator_spi, pending);
            return;
        }
        if pending.last_auth_message_id == Some(header.message_id) {
            for response in &pending.last_auth_response {
                let _ = path.send_ike(response);
            }
            self.pending.insert(header.initiator_spi, pending);
            return;
        }
        if header.message_id != pending.next_expected_message_id {
            self.pending.insert(header.initiator_spi, pending);
            return;
        }
        let Ok(Some(protected)) = open_message(
            packet,
            &pending.cipher,
            pending.fragmentation,
            &mut pending.reassembly,
        ) else {
            self.pending.insert(header.initiator_spi, pending);
            return;
        };
        if !path.encapsulated() {
            Self::send_exchange_error(&mut pending, &path, header, NOTIFY_NO_PROPOSAL_CHOSEN);
            return;
        }
        let Ok(auth) = extract_auth(&protected.payloads) else {
            Self::send_exchange_error(&mut pending, &path, header, NOTIFY_INVALID_SYNTAX);
            return;
        };
        if let Some(mut eap) = pending.eap.take() {
            if eap.master_session_key.is_none() {
                let Some(server) = eap.server.as_mut() else {
                    Self::send_exchange_error(
                        &mut pending,
                        &path,
                        header,
                        NOTIFY_AUTHENTICATION_FAILED,
                    );
                    return;
                };
                let result = match auth.eap.as_ref() {
                    Some(packet) => match server.process(packet) {
                        Ok(result) => result,
                        Err(_) => server.reject(),
                    },
                    None => server.reject(),
                };
                let payloads = vec![(PAYLOAD_EAP, result.packet.marshal())];
                if Self::send_auth_response(&mut pending, &path, header.message_id, &payloads)
                    .is_err()
                {
                    return;
                }
                match result.outcome {
                    EapServerOutcome::Continue => {
                        pending.eap = Some(eap);
                        pending.next_expected_message_id += 1;
                        self.pending.insert(header.initiator_spi, pending);
                    }
                    EapServerOutcome::Authenticated => {
                        let Some(server) = eap.server.as_ref() else {
                            return;
                        };
                        let master_session_key = server.master_session_key().copied();
                        let username = server
                            .authenticated_identity()
                            .map(|(_, username)| username)
                            .filter(|username| !username.is_empty());
                        eap.master_session_key = master_session_key;
                        eap.username = username;
                        eap.server = None;
                        if eap.master_session_key.is_none() {
                            return;
                        }
                        pending.eap = Some(eap);
                        pending.next_expected_message_id += 1;
                        self.pending.insert(header.initiator_spi, pending);
                    }
                    EapServerOutcome::Rejected => {}
                }
                return;
            }
            let Some(master_session_key) = eap.master_session_key else {
                Self::send_exchange_error(
                    &mut pending,
                    &path,
                    header,
                    NOTIFY_AUTHENTICATION_FAILED,
                );
                return;
            };
            let suffix = eap.suffix;
            let Some(initiator_identity) = eap.initial.initiator_id.as_ref() else {
                Self::send_exchange_error(
                    &mut pending,
                    &path,
                    header,
                    NOTIFY_AUTHENTICATION_FAILED,
                );
                return;
            };
            if verify_initiator_shared_key(
                pending.keys.suite.prf,
                &pending.keys.sk_pi,
                &master_session_key,
                &pending.init_request,
                &pending.responder_nonce,
                initiator_identity,
                &suffix,
                &auth,
            )
            .is_err()
            {
                Self::send_exchange_error(
                    &mut pending,
                    &path,
                    header,
                    NOTIFY_AUTHENTICATION_FAILED,
                );
                return;
            }
            let Ok(signed) = responder_signed_octets(
                pending.keys.suite.prf,
                &pending.keys.sk_pr,
                &pending.init_response,
                &pending.initiator_nonce,
                &eap.responder_identity,
                &suffix,
            ) else {
                Self::send_exchange_error(
                    &mut pending,
                    &path,
                    header,
                    NOTIFY_AUTHENTICATION_FAILED,
                );
                return;
            };
            let Ok(response_data) =
                psk_authentication(pending.keys.suite.prf, &master_session_key, &signed)
            else {
                Self::send_exchange_error(
                    &mut pending,
                    &path,
                    header,
                    NOTIFY_AUTHENTICATION_FAILED,
                );
                return;
            };
            let username = eap.username;
            let child_spi = eap.child_spi;
            let want_v4 = eap.want_v4;
            let want_v6 = eap.want_v6;
            self.accept_handshake(
                pending,
                path,
                header,
                &eap.initial,
                child_spi,
                &eap.child_selection,
                want_v4,
                want_v6,
                &eap.responder_identity,
                AUTH_SHARED_KEY,
                response_data,
                &[],
                false,
                username.as_deref(),
            );
            return;
        }
        let Some(offered_sa) = auth.sa.clone() else {
            Self::send_exchange_error(&mut pending, &path, header, NOTIFY_INVALID_SYNTAX);
            return;
        };
        if auth.tsi.is_none() || auth.tsr.is_none() || auth.initiator_id.is_none() {
            Self::send_exchange_error(&mut pending, &path, header, NOTIFY_INVALID_SYNTAX);
            return;
        }
        let Some(cp_request) = auth.configuration.as_ref() else {
            Self::send_exchange_error(&mut pending, &path, header, NOTIFY_FAILED_CP_REQUIRED);
            return;
        };
        let Ok((want_v4, want_v6)) = requested_families(cp_request) else {
            Self::send_exchange_error(&mut pending, &path, header, NOTIFY_FAILED_CP_REQUIRED);
            return;
        };
        if auth.transport_mode {
            Self::send_exchange_error(&mut pending, &path, header, NOTIFY_NO_PROPOSAL_CHOSEN);
            return;
        }
        let child_spi = generate_child_spi();
        let Ok(child_selection) = self
            .config
            .policy
            .select_initial_esp(&offered_sa, child_spi)
        else {
            Self::send_exchange_error(&mut pending, &path, header, NOTIFY_NO_PROPOSAL_CHOSEN);
            return;
        };
        let suffix = pending.transcript.signed_octets_suffix(header.message_id);
        if auth.authentication.is_none() && auth.eap.is_none() {
            if self.config.eap_users.is_none() && self.config.eap_tls.is_none() {
                Self::send_exchange_error(
                    &mut pending,
                    &path,
                    header,
                    NOTIFY_AUTHENTICATION_FAILED,
                );
                return;
            }
            let Ok(credentials) = self
                .config
                .server_certificate
                .as_ref()
                .ok_or_else(|| "certificate authentication is not enabled".to_owned())
                .and_then(ServerCertificate::credentials)
            else {
                Self::send_exchange_error(
                    &mut pending,
                    &path,
                    header,
                    NOTIFY_AUTHENTICATION_FAILED,
                );
                return;
            };
            let Ok(identity) = credentials.local_identity(
                self.config.local_identity.as_deref(),
                auth.responder_id.as_ref(),
                PAYLOAD_IDR,
            ) else {
                Self::send_exchange_error(
                    &mut pending,
                    &path,
                    header,
                    NOTIFY_AUTHENTICATION_FAILED,
                );
                return;
            };
            let Ok(signed) = responder_signed_octets(
                pending.keys.suite.prf,
                &pending.keys.sk_pr,
                &pending.init_response,
                &pending.initiator_nonce,
                &identity,
                &suffix,
            ) else {
                Self::send_exchange_error(
                    &mut pending,
                    &path,
                    header,
                    NOTIFY_AUTHENTICATION_FAILED,
                );
                return;
            };
            let peer_hashes = pending.client_signature_hashes.as_deref().unwrap_or(&[]);
            let Ok((response_method, response_data)) = credentials.sign(
                &signed,
                peer_hashes,
                pending.client_signature_hashes.is_some(),
                false,
            ) else {
                Self::send_exchange_error(
                    &mut pending,
                    &path,
                    header,
                    NOTIFY_AUTHENTICATION_FAILED,
                );
                return;
            };
            let Ok(identifier) = random_eap_identifier() else {
                Self::send_exchange_error(
                    &mut pending,
                    &path,
                    header,
                    NOTIFY_AUTHENTICATION_FAILED,
                );
                return;
            };
            let eap_tls = match self.config.eap_tls.clone() {
                Some(mut eap_tls) => {
                    if eap_tls.credentials.is_none() {
                        if !credentials.permits_tls_role(KeyUsageRole::Server) {
                            Self::send_exchange_error(
                                &mut pending,
                                &path,
                                header,
                                NOTIFY_AUTHENTICATION_FAILED,
                            );
                            return;
                        }
                        eap_tls.credentials = Some(credentials.clone());
                    }
                    Some(eap_tls)
                }
                None => None,
            };
            let eap_server = EapServer::new(
                EapServerConfig {
                    users: self.config.eap_users.clone(),
                    eap_tls,
                },
                identifier,
            );
            let mut payloads: Vec<(u8, Vec<u8>)> = vec![(PAYLOAD_IDR, identity.marshal())];
            for certificate in credentials.chain() {
                payloads.push((PAYLOAD_CERT, certificate_payload(certificate)));
            }
            payloads.push((PAYLOAD_AUTH, auth_body(response_method, response_data)));
            payloads.push((PAYLOAD_EAP, eap_server.identity_request().marshal()));
            if Self::send_auth_response(&mut pending, &path, header.message_id, &payloads).is_err()
            {
                return;
            }
            pending.eap = Some(PendingEap {
                server: Some(eap_server),
                responder_identity: identity,
                initial: auth,
                suffix,
                child_spi,
                child_selection,
                want_v4,
                want_v6,
                master_session_key: None,
                username: None,
            });
            pending.next_expected_message_id += 1;
            self.pending.insert(header.initiator_spi, pending);
            return;
        }
        let Ok(ResponderAuthentication {
            identity: responder_identity,
            method: response_method,
            authentication: response_data,
            certificates: response_certificates,
        }) = authenticate_responder(&self.config, &pending, &suffix, &auth, path.local_addr())
        else {
            Self::send_exchange_error(&mut pending, &path, header, NOTIFY_AUTHENTICATION_FAILED);
            return;
        };
        self.accept_handshake(
            pending,
            path,
            header,
            &auth,
            child_spi,
            &child_selection,
            want_v4,
            want_v6,
            &responder_identity,
            response_method,
            response_data,
            &response_certificates,
            true,
            None,
        );
    }

    #[allow(clippy::too_many_lines)]
    fn handle_informational(&mut self, path: &Path, header: Header, packet: &[u8]) {
        let Some(mut session) = self.sessions.remove(&header.initiator_spi) else {
            return;
        };
        if session.responder_spi != header.responder_spi
            || (header.flags & FLAG_INITIATOR != 0) == session.local_is_initiator
        {
            self.sessions.insert(session.initiator_spi, session);
            return;
        }
        let Ok(Some(protected)) = open_message(
            packet,
            &session.cipher,
            session.fragmentation,
            &mut session.reassembly,
        ) else {
            self.sessions.insert(session.initiator_spi, session);
            return;
        };
        session.path = path.clone();
        session.last_inbound = Instant::now();
        let mut reply_payloads: Vec<(u8, Vec<u8>)> = Vec::new();
        let mut delete_ike = false;
        let mut nat_detection = false;
        for (kind, body) in &protected.payloads {
            match *kind {
                PAYLOAD_DELETE => {
                    if let Ok((protocol, _)) = parse_delete(body)
                        && protocol == PROTO_IKE
                    {
                        delete_ike = true;
                    }
                }
                PAYLOAD_NOTIFY => {
                    if let Ok(notification) = parse_notify(body) {
                        match notification.kind {
                            NOTIFY_NAT_SOURCE_IP | NOTIFY_NAT_DESTINATION_IP => {
                                nat_detection = true;
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        if nat_detection
            && let Ok(nat) = nat_notifications(
                session.initiator_spi,
                session.responder_spi,
                path.local_addr(),
                path.peer_addr(),
                path.is_datagram(),
            )
        {
            for body in nat {
                reply_payloads.push((PAYLOAD_NOTIFY, body));
            }
        }
        let response_header = Header {
            initiator_spi: session.initiator_spi,
            responder_spi: session.responder_spi,
            next_payload: 0,
            exchange: header.exchange,
            flags: FLAG_RESPONSE
                | if session.local_is_initiator {
                    FLAG_INITIATOR
                } else {
                    0
                },
            message_id: header.message_id,
        };
        let response_size = if session.fragmentation {
            fragment_size(path.peer_addr().ip(), path.is_datagram())
        } else {
            0
        };
        if let Ok(responses) = protect_many(
            response_header,
            &reply_payloads,
            &mut session.cipher,
            response_size,
        ) {
            for response in &responses {
                let _ = session.path.send_ike(response);
            }
        }
        if delete_ike && session.staged_ike.is_some() {
            if let Some(old) = session.apply_staged() {
                for value in self.esp_index.values_mut() {
                    if *value == old {
                        *value = session.initiator_spi;
                    }
                }
                for value in self.address_index.values_mut() {
                    if *value == old {
                        *value = session.initiator_spi;
                    }
                }
            }
            self.sessions.insert(session.initiator_spi, session);
            return;
        }
        if delete_ike {
            self.esp_index.remove(&session.child_spi);
            for prefix in &session.addresses {
                self.address_index.remove(&prefix.address);
            }
            self.pool.release(&session.addresses);
            return;
        }
        self.sessions.insert(session.initiator_spi, session);
    }

    fn handle_esp(&mut self, path: Path, packet: Vec<u8>) {
        if packet.len() < 8 {
            return;
        }
        let spi = u32::from_be_bytes([packet[0], packet[1], packet[2], packet[3]]);
        let Some(&initiator_spi) = self.esp_index.get(&spi) else {
            return;
        };
        let output = {
            let Some(session) = self.sessions.get_mut(&initiator_spi) else {
                return;
            };
            let Ok((inner, at)) = session.esp.open_vec(packet) else {
                return;
            };
            session.path = path;
            session.last_inbound = Instant::now();
            let Some(flow) = inner_flow(&inner[at..]) else {
                return;
            };
            if !flow_allowed(&session.local_selectors, &session.peer_selectors, &flow) {
                return;
            }
            if !session
                .addresses
                .iter()
                .any(|prefix| prefix.address == flow.source)
            {
                return;
            }
            Packet {
                peer: session.peer_id,
                bytes: Buf::Vec(inner),
                at,
            }
        };
        self.pending_packets.push(output);
    }

    fn flush_outbound_burst(&mut self) {
        for _ in 0..OUTPUT_BURST {
            let Ok(packet) = self.from_tunnel.try_recv() else {
                break;
            };
            self.outbound(packet);
        }
    }

    fn flush_packets(&mut self) {
        if !self.pending_packets.is_empty() {
            let batch = std::mem::take(&mut self.pending_packets);
            match self.packets.try_send(batch) {
                Ok(()) => {
                    if let Some(wake) = &self.stack_wake {
                        wake.post();
                    }
                }
                Err(mpsc::TrySendError::Full(batch)) => self.pending_packets = batch,
                Err(mpsc::TrySendError::Disconnected(_)) => {}
            }
        }
    }

    fn outbound(&mut self, packet: Vec<u8>) {
        if packet.len() <= FRONT_HEADROOM {
            return;
        }
        let inner = &packet[FRONT_HEADROOM..];
        let Some(flow) = outbound_inner_flow(inner) else {
            return;
        };
        let Some(&initiator_spi) = self.address_index.get(&flow.destination) else {
            return;
        };
        let Some(session) = self.sessions.get_mut(&initiator_spi) else {
            return;
        };
        if !flow_allowed(&session.peer_selectors, &session.local_selectors, &flow) {
            return;
        }
        let Ok((buffer, start)) = session.esp.seal_packet(packet, FRONT_HEADROOM) else {
            return;
        };
        let encrypted = EspPacket { buffer, start };
        match &session.path {
            Path::Udp { socket, peer, .. } => {
                self.udp_out
                    .entry((Arc::as_ptr(socket) as usize, *peer))
                    .or_insert_with(|| (Arc::clone(socket), Vec::new()))
                    .1
                    .push(encrypted);
            }
            Path::Tcp { conn, .. } => {
                let Ok(length) = u16::try_from(2 + encrypted.bytes().len()) else {
                    return;
                };
                if let Some((_, frames)) = self.tcp_out.get_mut(conn) {
                    frames.push(TcpEspFrame {
                        length: length.to_be_bytes(),
                        payload: encrypted,
                    });
                }
            }
        }
    }

    fn flush_udp_out(&mut self) {
        for ((_, peer), (socket, packets)) in self.udp_out.drain() {
            for chunk in packets.chunks(UDP_SEND_BATCH) {
                let _ = send_udp_to_batch(&socket, peer, chunk);
            }
        }
    }

    fn flush_tcp_out(&mut self) {
        for (writer, frames) in self.tcp_out.values_mut() {
            if frames.is_empty() {
                continue;
            }
            let mut writer = writer
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for chunk in frames.chunks(TCP_SEND_FRAMES) {
                let mut parts: [&[u8]; TCP_SEND_PARTS] = [&[]; TCP_SEND_PARTS];
                let mut count = 0;
                for frame in chunk {
                    parts[count] = &frame.length;
                    parts[count + 1] = frame.payload.bytes();
                    count += 2;
                }
                if crate::proxy::write_all_parts::<TCP_SEND_PARTS>(&mut *writer, &parts[..count])
                    .is_err()
                {
                    break;
                }
            }
            frames.clear();
        }
    }

    fn remove_session(&mut self, initiator_spi: u64) {
        let Some(session) = self.sessions.remove(&initiator_spi) else {
            return;
        };
        self.esp_index.remove(&session.child_spi);
        for prefix in &session.addresses {
            self.address_index.remove(&prefix.address);
        }
        self.pool.release(&session.addresses);
    }
}

fn default_delays() -> Vec<Duration> {
    let mut delays = Vec::with_capacity(DEFAULT_RETRANSMIT_STAGES);
    let mut delay = DEFAULT_RETRANSMIT;
    for _ in 0..DEFAULT_RETRANSMIT_STAGES {
        delays.push(delay);
        delay *= 2;
    }
    delays
}

fn read_exact_retry(
    stream: &mut TcpStream,
    mut buffer: &mut [u8],
    stop: Option<&AtomicBool>,
) -> io::Result<bool> {
    while !buffer.is_empty() {
        if stop.is_some_and(|stop| stop.load(Ordering::Relaxed)) {
            return Ok(false);
        }
        match stream.read(buffer) {
            Ok(0) => return Ok(false),
            Ok(length) => buffer = &mut buffer[length..],
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(true)
}

#[allow(clippy::needless_pass_by_value)]
fn tcp_reader(
    mut stream: TcpStream,
    conn: u64,
    events: mpsc::Sender<Event>,
    stop: Option<Arc<AtomicBool>>,
    wake: Option<Arc<Wake>>,
) {
    let mut prefix = [0u8; 6];
    if !matches!(
        read_exact_retry(&mut stream, &mut prefix, stop.as_deref()),
        Ok(true)
    ) || prefix != *b"IKETCP"
    {
        let _ = post_event(&events, wake.as_deref(), Event::TcpClosed { conn });
        return;
    }
    loop {
        let mut length = [0u8; 2];
        if !matches!(
            read_exact_retry(&mut stream, &mut length, stop.as_deref()),
            Ok(true)
        ) {
            break;
        }
        let total = usize::from(u16::from_be_bytes(length));
        if total < 2 {
            break;
        }
        let mut data = vec![0u8; total - 2];
        if !matches!(
            read_exact_retry(&mut stream, &mut data, stop.as_deref()),
            Ok(true)
        ) {
            break;
        }
        if !post_event(&events, wake.as_deref(), Event::TcpFrame { conn, data }) {
            return;
        }
    }
    let _ = post_event(&events, wake.as_deref(), Event::TcpClosed { conn });
}

#[allow(clippy::needless_pass_by_value)]
fn accept_loop(
    listener: TcpListener,
    events: mpsc::Sender<Event>,
    stop: Option<Arc<AtomicBool>>,
    wake: Option<Arc<Wake>>,
) {
    let mut next_conn = 1u64;
    while !stop
        .as_ref()
        .is_some_and(|stop| stop.load(Ordering::Relaxed))
    {
        match listener.accept() {
            Ok((stream, peer)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_nodelay(true);
                let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                let _ = stream.set_read_timeout(Some(Duration::from_millis(100)));
                let Ok(writer_stream) = stream.try_clone() else {
                    continue;
                };
                let Ok(local) = stream.local_addr() else {
                    continue;
                };
                let writer = Arc::new(Mutex::new(writer_stream));
                let conn = next_conn;
                next_conn = next_conn.wrapping_add(1).max(1);
                if !post_event(
                    &events,
                    wake.as_deref(),
                    Event::TcpConnected {
                        conn,
                        writer,
                        local,
                        peer,
                    },
                ) {
                    return;
                }
                let thread_events = events.clone();
                let thread_stop = stop.clone();
                let thread_wake = wake.clone();
                if std::thread::Builder::new()
                    .name("ferrox-ikev2-tcp".to_owned())
                    .spawn(move || {
                        tcp_reader(stream, conn, thread_events, thread_stop, thread_wake);
                    })
                    .is_err()
                {
                    let _ = post_event(&events, wake.as_deref(), Event::TcpClosed { conn });
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(ACCEPT_TICK);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
}

#[cfg(target_os = "linux")]
static UDP_GSO_SUPPORTED: AtomicBool = AtomicBool::new(!cfg!(target_arch = "aarch64"));

#[cfg(target_os = "linux")]
fn send_udp_to_batch(
    socket: &UdpSocket,
    peer: SocketAddr,
    packets: &[EspPacket],
) -> io::Result<()> {
    let (storage, name_len) = crate::proxy::sockaddr_of(peer);
    let max_payload = if peer.is_ipv4() { 65_507 } else { 65_527 };
    let mut iovecs: [libc::iovec; UDP_SEND_BATCH] = std::array::from_fn(|_| libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    });
    let mut headers: [libc::mmsghdr; UDP_SEND_BATCH] =
        std::array::from_fn(|_| unsafe { std::mem::zeroed() });
    let mut start = 0;
    while start < packets.len() {
        let gso = packets[start].bytes().len();
        let mut end = start + 1;
        let mut total = gso;
        let mut shorter = false;
        while end < packets.len() && !shorter {
            let length = packets[end].bytes().len();
            if length > gso || total + length > max_payload {
                break;
            }
            total += length;
            end += 1;
            shorter = length < gso;
        }
        if end - start > 1 && gso <= 65_535 && UDP_GSO_SUPPORTED.load(Ordering::Relaxed) {
            for (at, packet) in packets[start..end].iter().enumerate() {
                iovecs[at] = libc::iovec {
                    iov_base: packet.bytes().as_ptr().cast_mut().cast(),
                    iov_len: packet.bytes().len(),
                };
            }
            match send_udp_segments(
                socket,
                &storage,
                name_len,
                &mut iovecs[..end - start],
                gso as u16,
            ) {
                Ok(sent) if sent >= total => {
                    start = end;
                    continue;
                }
                Ok(sent) if sent >= gso => {
                    start += sent / gso;
                    continue;
                }
                Ok(_) => {}
                Err(error) => {
                    if matches!(
                        error.raw_os_error(),
                        Some(libc::EINVAL | libc::EIO | libc::ENOPROTOOPT | libc::EOPNOTSUPP)
                    ) {
                        UDP_GSO_SUPPORTED.store(false, Ordering::Relaxed);
                    }
                }
            }
        }
        send_udp_messages(
            socket,
            &storage,
            name_len,
            peer,
            &packets[start..end],
            &mut iovecs,
            &mut headers,
        )?;
        start = end;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn send_udp_messages(
    socket: &UdpSocket,
    storage: &libc::sockaddr_storage,
    name_len: libc::socklen_t,
    peer: SocketAddr,
    packets: &[EspPacket],
    iovecs: &mut [libc::iovec; UDP_SEND_BATCH],
    headers: &mut [libc::mmsghdr; UDP_SEND_BATCH],
) -> io::Result<()> {
    use std::os::fd::AsRawFd as _;

    for (at, packet) in packets.iter().enumerate() {
        iovecs[at] = libc::iovec {
            iov_base: packet.bytes().as_ptr().cast_mut().cast(),
            iov_len: packet.bytes().len(),
        };
        headers[at].msg_hdr = libc::msghdr {
            msg_name: (&raw const *storage).cast_mut().cast(),
            msg_namelen: name_len,
            msg_iov: (&raw mut iovecs[at]).cast(),
            msg_iovlen: 1,
            msg_control: std::ptr::null_mut(),
            msg_controllen: 0,
            msg_flags: 0,
        };
    }
    let mut done = 0;
    while done < packets.len() {
        // SAFETY: each header names its own iovec and packet, and `storage` outlives the call.
        let sent = unsafe {
            libc::sendmmsg(
                socket.as_raw_fd(),
                headers[done..].as_mut_ptr(),
                (packets.len() - done) as libc::c_uint,
                0,
            )
        };
        if sent < 0 {
            let error = io::Error::last_os_error();
            if matches!(error.raw_os_error(), Some(libc::EINTR | libc::EAGAIN)) {
                break;
            }
            return Err(error);
        }
        if sent == 0 {
            break;
        }
        done += usize::try_from(sent).unwrap_or(0);
    }
    for packet in &packets[done..] {
        socket.send_to(packet.bytes(), peer)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn send_udp_segments(
    socket: &UdpSocket,
    storage: &libc::sockaddr_storage,
    name_len: libc::socklen_t,
    iovecs: &mut [libc::iovec],
    gso: u16,
) -> io::Result<usize> {
    use std::os::fd::AsRawFd as _;

    const UDP_SEGMENT: libc::c_int = 103;
    #[repr(align(8))]
    struct Control([u8; 32]);
    let space = unsafe { libc::CMSG_SPACE(2) } as usize;
    let mut control = Control([0u8; 32]);
    if space > control.0.len() {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    // SAFETY: `control` is aligned and large enough for one two-byte control message, which the calls below fill before the header names it.
    unsafe {
        let header = control.0.as_mut_ptr().cast::<libc::cmsghdr>();
        (*header).cmsg_level = libc::IPPROTO_UDP;
        (*header).cmsg_type = UDP_SEGMENT;
        (*header).cmsg_len = libc::CMSG_LEN(2) as _;
        std::ptr::copy_nonoverlapping(gso.to_ne_bytes().as_ptr(), libc::CMSG_DATA(header), 2);
    }
    let message = libc::msghdr {
        msg_name: (&raw const *storage).cast_mut().cast(),
        msg_namelen: name_len,
        msg_iov: iovecs.as_mut_ptr(),
        msg_iovlen: iovecs.len(),
        msg_control: control.0.as_mut_ptr().cast(),
        msg_controllen: space as _,
        msg_flags: 0,
    };
    // SAFETY: the name, iovecs and control all outlive the call, and the kernel only reads them.
    let sent = unsafe { libc::sendmsg(socket.as_raw_fd(), &raw const message, 0) };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(sent as usize)
}

#[cfg(not(target_os = "linux"))]
fn send_udp_to_batch(
    socket: &UdpSocket,
    peer: SocketAddr,
    packets: &[EspPacket],
) -> io::Result<()> {
    for packet in packets {
        socket.send_to(packet.bytes(), peer)?;
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn spawn_udp_reader(
    socket: Arc<UdpSocket>,
    index: usize,
    events: mpsc::Sender<Event>,
    stop: Option<Arc<AtomicBool>>,
    wake: Option<Arc<Wake>>,
) -> io::Result<JoinHandle<()>> {
    widen_udp(&socket);
    socket.set_read_timeout(Some(Duration::from_millis(100)))?;
    std::thread::Builder::new()
        .name("ferrox-ikev2-udp".to_owned())
        .spawn(move || {
            #[cfg(target_os = "linux")]
            {
                let mut slots = vec![vec![0u8; 65_536]; UDP_RECV_BATCH];
                let mut iovecs: [libc::iovec; UDP_RECV_BATCH] =
                    std::array::from_fn(|_| libc::iovec {
                        iov_base: std::ptr::null_mut(),
                        iov_len: 0,
                    });
                let mut headers: [libc::mmsghdr; UDP_RECV_BATCH] =
                    std::array::from_fn(|_| unsafe { std::mem::zeroed() });
                let mut names: [libc::sockaddr_storage; UDP_RECV_BATCH] =
                    std::array::from_fn(|_| unsafe { std::mem::zeroed() });
                while !stop
                    .as_ref()
                    .is_some_and(|stop| stop.load(Ordering::Relaxed))
                {
                    use std::os::fd::AsRawFd as _;
                    let room = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                    for at in 0..UDP_RECV_BATCH {
                        iovecs[at] = libc::iovec {
                            iov_base: slots[at].as_mut_ptr().cast(),
                            iov_len: slots[at].len(),
                        };
                        headers[at].msg_hdr = libc::msghdr {
                            msg_name: (&raw mut names[at]).cast(),
                            msg_namelen: room,
                            msg_iov: (&raw mut iovecs[at]).cast(),
                            msg_iovlen: 1,
                            msg_control: std::ptr::null_mut(),
                            msg_controllen: 0,
                            msg_flags: 0,
                        };
                        headers[at].msg_len = 0;
                    }
                    // SAFETY: every header names a slot, iovec and name in this frame, and the kernel writes each only as far as the datagram it read.
                    let got = unsafe {
                        libc::recvmmsg(
                            socket.as_raw_fd(),
                            headers.as_mut_ptr(),
                            UDP_RECV_BATCH as libc::c_uint,
                            libc::MSG_WAITFORONE as libc::c_int,
                            std::ptr::null_mut(),
                        )
                    };
                    if got < 0 {
                        let error = io::Error::last_os_error();
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock
                                | io::ErrorKind::TimedOut
                                | io::ErrorKind::Interrupted
                        ) {
                            continue;
                        }
                        return;
                    }
                    let got = usize::try_from(got).unwrap_or(0).min(UDP_RECV_BATCH);
                    let mut packets = Vec::with_capacity(got);
                    for at in 0..got {
                        if headers[at].msg_hdr.msg_flags & libc::MSG_TRUNC != 0 {
                            continue;
                        }
                        let Some(peer) = crate::proxy::socket_addr_of(
                            &names[at],
                            headers[at].msg_hdr.msg_namelen,
                        ) else {
                            continue;
                        };
                        let length = usize::try_from(headers[at].msg_len)
                            .unwrap_or(0)
                            .min(slots[at].len());
                        packets.push((peer, slots[at][..length].to_vec()));
                    }
                    if !packets.is_empty()
                        && !post_event(
                            &events,
                            wake.as_deref(),
                            Event::Udp {
                                socket: index,
                                packets,
                            },
                        )
                    {
                        return;
                    }
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                let mut buffer = vec![0u8; 65_536];
                while !stop
                    .as_ref()
                    .is_some_and(|stop| stop.load(Ordering::Relaxed))
                {
                    match socket.recv_from(&mut buffer) {
                        Ok((length, peer)) => {
                            if !post_event(
                                &events,
                                wake.as_deref(),
                                Event::Udp {
                                    socket: index,
                                    packets: vec![(peer, buffer[..length].to_vec())],
                                },
                            ) {
                                return;
                            }
                        }
                        Err(error)
                            if matches!(
                                error.kind(),
                                io::ErrorKind::WouldBlock
                                    | io::ErrorKind::TimedOut
                                    | io::ErrorKind::Interrupted
                            ) => {}
                        Err(_) => return,
                    }
                }
            }
        })
}

#[allow(clippy::too_many_arguments)]
fn server_loop(
    config: ServerConfig,
    pool: AddressPool,
    sockets: Vec<(Arc<UdpSocket>, bool)>,
    tcp_listener: Option<TcpListener>,
    packets: mpsc::SyncSender<Vec<Packet>>,
    from_tunnel: mpsc::Receiver<Vec<u8>>,
    events: mpsc::Receiver<Event>,
    event_sender: mpsc::Sender<Event>,
    wake: Option<Arc<Wake>>,
    stack_wake: Option<Arc<Wake>>,
    stop: Option<Arc<AtomicBool>>,
    stop_handle: Option<Arc<crate::proxy::Stop>>,
    pacing: Arc<AtomicBool>,
) {
    if let Some(listener) = tcp_listener {
        let thread_events = event_sender.clone();
        let thread_stop = stop.clone();
        let thread_wake = wake.clone();
        let _ = std::thread::Builder::new()
            .name("ferrox-ikev2-accept".to_owned())
            .spawn(move || accept_loop(listener, thread_events, thread_stop, thread_wake));
    }
    let state = ServerState {
        config,
        pool,
        sockets,
        tcp_paths: HashMap::new(),
        pending: HashMap::new(),
        sessions: HashMap::new(),
        esp_index: HashMap::new(),
        address_index: HashMap::new(),
        packets,
        pending_packets: Vec::new(),
        from_tunnel,
        events,
        udp_out: HashMap::new(),
        tcp_out: HashMap::new(),
        wake,
        stack_wake,
        stop,
        pacing,
        next_peer: 0,
        cookies: CookieSecret::new(),
    };
    state.run();
    drop(event_sender);
    if let Some(stop) = stop_handle {
        stop.mark_closed();
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn serve_inbound(
    inbound: &Json,
    out: &Outbound,
    address: &str,
    stop: Option<&Arc<crate::proxy::Stop>>,
    providers: Option<&CertificateProviders>,
) -> Result<u16, String> {
    let settings = inbound
        .get("settings")
        .ok_or("IKEv2 server inbound has no settings")?;
    let config = ServerConfig::parse(settings, providers)?;
    let answer_dns = config.dns_hijack;
    config.start_providers(stop.map(|stop| stop.shared()))?;
    let sockopt = crate::sockopt::parse_inbound(
        inbound
            .get("streamSettings")
            .and_then(|stream| stream.get("sockopt")),
    )
    .map_err(|error| format!("IKEv2 server `{address}`: {error}"))?;
    let main_socket = crate::sockopt::bind_datagram_inbound_address(sockopt.as_ref(), address)
        .map_err(|error| format!("cannot bind IKEv2 server `{address}`: {error}"))?;
    let local = main_socket
        .local_addr()
        .map_err(|error| format!("IKEv2 server `{address}` has no local address: {error}"))?;
    let main_port = local.port();
    let main = Arc::new(main_socket);
    let mut sockets = Vec::new();
    if main_port != 0 && main_port != config.nat_traversal_port {
        let nat_address = SocketAddr::new(local.ip(), config.nat_traversal_port);
        let nat_socket = crate::sockopt::bind_datagram_inbound_address(
            sockopt.as_ref(),
            &nat_address.to_string(),
        )
        .map_err(|error| format!("cannot bind IKEv2 server `{nat_address}`: {error}"))?;
        sockets.push((Arc::new(nat_socket), true));
        sockets.push((Arc::clone(&main), false));
    } else {
        let encapsulated = main_port == config.nat_traversal_port;
        sockets.push((Arc::clone(&main), encapsulated));
    }
    let tcp_listener = if config.tcp_encapsulation {
        let tcp_address = SocketAddr::new(local.ip(), config.tcp_port);
        let v6_only = sockopt
            .as_ref()
            .is_some_and(crate::sockopt::SocketOptions::v6_only);
        let mptcp = sockopt
            .as_ref()
            .is_some_and(crate::sockopt::SocketOptions::tcp_mptcp);
        let listener = crate::sockopt::bind_tcp(tcp_address, v6_only, mptcp)
            .map_err(|error| format!("cannot bind IKEv2 TCP server `{tcp_address}`: {error}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|error| format!("IKEv2 TCP server `{tcp_address}` nonblocking: {error}"))?;
        Some(listener)
    } else {
        None
    };
    let reserved: HashSet<IpAddr> = config
        .local_prefixes
        .iter()
        .map(|prefix| prefix.address)
        .collect();
    let pool = AddressPool::new(
        &config.pool_prefixes,
        &reserved.iter().copied().collect::<Vec<_>>(),
        &config.user_addresses,
    )?;
    let (packets_tx, packets_rx) = mpsc::sync_channel::<Vec<Packet>>(QUEUE);
    let (to_tunnel, from_tunnel) = mpsc::sync_channel::<Vec<u8>>(QUEUE);
    let (event_tx, event_rx) = mpsc::channel();
    let wake = Wake::new();
    let stack_wake = Wake::new();
    let pacing = Arc::new(AtomicBool::new(false));
    let stack_pacing = Arc::clone(&pacing);
    let to_tunnel = match &wake {
        Some(wake) => wg_stack::ToTunnel::woken(to_tunnel, Arc::clone(wake)),
        None => to_tunnel.into(),
    };
    let stack_config = crate::wireguard::DeviceConfig {
        secret: [0u8; 32],
        addresses: config.local_addresses.clone(),
        peers: Vec::new(),
        mtu: config.mtu,
        reserved: [0u8; 3],
        is_client: Some(false),
        no_kernel_tun: true,
        large_segments: false,
        dns: config.dns.clone(),
    };
    let stack_out = out.clone();
    let stack_stop = stop.map(|stop| stop.shared());
    let stack_wake_for_thread = stack_wake.clone();
    let fragment = config.mtu;
    std::thread::Builder::new()
        .name("ferrox-ikev2-server-stack".to_owned())
        .spawn(move || {
            wg_stack::server_batched(
                stack_config,
                to_tunnel,
                packets_rx,
                stack_out,
                FRONT_HEADROOM,
                fragment,
                None,
                stack_stop,
                true,
                answer_dns,
                None,
                stack_wake_for_thread,
                stack_pacing,
            );
        })
        .map_err(|error| format!("IKEv2 server: cannot start the stack thread: {error}"))?;
    for (index, (socket, _)) in sockets.iter().enumerate() {
        spawn_udp_reader(
            Arc::clone(socket),
            index,
            event_tx.clone(),
            stop.map(|stop| stop.shared()),
            wake.clone(),
        )
        .map_err(|error| format!("IKEv2 server: cannot start a UDP reader: {error}"))?;
    }
    let central_events = event_tx.clone();
    let central_stop = stop.map(|stop| stop.shared());
    let stop_handle = stop.map(Arc::clone);
    if std::thread::Builder::new()
        .name("ferrox-ikev2-server".to_owned())
        .spawn(move || {
            server_loop(
                config,
                pool,
                sockets,
                tcp_listener,
                packets_tx,
                from_tunnel,
                event_rx,
                central_events,
                wake,
                stack_wake,
                central_stop,
                stop_handle,
                pacing,
            );
        })
        .is_err()
    {
        return Err("IKEv2 server: cannot start the server thread".to_owned());
    }
    Ok(main_port)
}
