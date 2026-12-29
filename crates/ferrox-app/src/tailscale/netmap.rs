#![allow(dead_code)]

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use crate::json::Json;

use super::DnsLookup;
use super::derp::DerpMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IpPrefix {
    pub(crate) addr: IpAddr,
    pub(crate) bits: u8,
}

impl IpPrefix {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let (addr, bits) = if let Some((addr, bits)) = text.split_once('/') {
            let addr: IpAddr = addr.parse().ok()?;
            let bits: u8 = bits.parse().ok()?;
            (addr, bits)
        } else {
            let addr: IpAddr = text.parse().ok()?;
            (addr, if addr.is_ipv4() { 32 } else { 128 })
        };
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if bits > max {
            return None;
        }
        Some(Self { addr, bits })
    }

    pub(crate) fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => prefix_matches(
                u128::from(u32::from(net)),
                u128::from(u32::from(ip)),
                self.bits,
                32,
            ),
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                prefix_matches(u128::from(net), u128::from(ip), self.bits, 128)
            }
            _ => false,
        }
    }
}

fn prefix_matches(net: u128, ip: u128, bits: u8, width: u8) -> bool {
    if bits == 0 {
        return true;
    }
    let shift = u32::from(width - bits);
    let mask = u128::MAX << shift;
    (net & mask) == (ip & mask)
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Default)]
pub(crate) struct NetNode {
    pub(crate) id: i64,
    pub(crate) name: String,
    pub(crate) addresses: Vec<IpAddr>,
    pub(crate) allowed_ips: Vec<IpPrefix>,
    pub(crate) endpoints: Vec<SocketAddr>,
    pub(crate) stable_id: String,
    pub(crate) exit_node_option: bool,
    pub(crate) key: Option<String>,
    pub(crate) disco_key: Option<String>,
    pub(crate) home_derp: u32,
    pub(crate) online: bool,
    pub(crate) hostname: String,
    pub(crate) os: String,
    pub(crate) tags: Vec<String>,
    pub(crate) computed_name: String,
    pub(crate) capabilities: Vec<String>,
    pub(crate) unsigned_peer_api_only: bool,
    pub(crate) services: Vec<(String, u16)>,
    pub(crate) user: Option<i64>,
    pub(crate) hostinfo: bool,
    pub(crate) peer_relay: bool,
}

impl NetNode {
    pub(crate) fn has_capability(&self, capability: &str) -> bool {
        self.capabilities.iter().any(|have| have == capability)
    }

    pub(crate) fn computed_name(&self) -> String {
        if !self.computed_name.is_empty() {
            return self.computed_name.clone();
        }
        let short = self.name.split('.').next().unwrap_or("").trim();
        if short.is_empty() {
            "unknown".to_owned()
        } else {
            short.to_owned()
        }
    }

    pub(crate) fn peerapi_port(&self, ipv6: bool) -> Option<u16> {
        let proto = if ipv6 { "peerapi6" } else { "peerapi4" };
        self.services
            .iter()
            .find(|(service, _)| service == proto)
            .map(|(_, port)| *port)
    }
}

#[derive(Clone, Debug)]
enum IpMatch {
    Any,
    Prefix(IpPrefix),
}

impl IpMatch {
    fn contains(&self, ip: IpAddr) -> bool {
        match self {
            Self::Any => true,
            Self::Prefix(prefix) => prefix.contains(ip),
        }
    }
}

#[derive(Clone, Debug)]
struct CapGrant {
    destinations: Vec<IpMatch>,
    caps: Vec<String>,
}

impl CapGrant {
    fn matches(&self, local_ip: IpAddr) -> bool {
        self.destinations.is_empty()
            || self
                .destinations
                .iter()
                .any(|destination| destination.contains(local_ip))
    }
}

#[derive(Clone, Debug)]
struct CapRule {
    sources: Vec<IpMatch>,
    grants: Vec<CapGrant>,
}

impl CapRule {
    fn matches(&self, peer_ip: IpAddr, local_ip: IpAddr) -> bool {
        self.sources.iter().any(|source| source.contains(peer_ip))
            && self.grants.iter().any(|grant| grant.matches(local_ip))
    }
}

#[derive(Clone, Debug)]
pub(crate) struct UserProfile {
    pub(crate) id: i64,
    pub(crate) login_name: String,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct SshRecorderFailure {
    pub(crate) reject_session_with_message: String,
    pub(crate) terminate_session_with_message: String,
    pub(crate) notify_url: String,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct SshRecordingMetadata {
    pub(crate) ssh_user: String,
    pub(crate) src_node: String,
    pub(crate) src_node_id: String,
    pub(crate) src_node_numeric_id: i64,
    pub(crate) src_node_tags: Vec<String>,
    pub(crate) src_node_user_id: Option<i64>,
    pub(crate) src_node_user: String,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Default)]
pub(crate) struct SshAction {
    pub(crate) accept: bool,
    pub(crate) reject: bool,
    pub(crate) message: String,
    pub(crate) hold_and_delegate: String,
    pub(crate) allow_agent_forwarding: bool,
    pub(crate) allow_local_port_forwarding: bool,
    pub(crate) allow_remote_port_forwarding: bool,
    pub(crate) session_duration: Option<Duration>,
    pub(crate) recorders: Vec<SocketAddr>,
    pub(crate) on_recording_failure: Option<SshRecorderFailure>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct SshPrincipal {
    pub(crate) any: bool,
    pub(crate) node: String,
    pub(crate) node_ip: Option<IpAddr>,
    pub(crate) user_login: String,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct SshRule {
    pub(crate) expires: Option<i64>,
    pub(crate) principals: Vec<SshPrincipal>,
    pub(crate) ssh_users: HashMap<String, String>,
    pub(crate) action: Option<SshAction>,
    pub(crate) accept_env: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct SshPolicy {
    pub(crate) rules: Vec<SshRule>,
}

#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum SshDecision {
    Accept {
        local_user: String,
        action: SshAction,
        accept_env: Vec<String>,
        metadata: SshRecordingMetadata,
    },
    Reject {
        message: Option<String>,
    },
}

#[derive(Clone, Debug)]
pub(crate) struct SshDelegate {
    pub(crate) action: SshAction,
    pub(crate) local_user: String,
    pub(crate) accept_env: Vec<String>,
    pub(crate) metadata: SshRecordingMetadata,
    pub(crate) ssh_user: String,
    pub(crate) src_node_id: i64,
    pub(crate) src_node_ip: IpAddr,
    pub(crate) dst_node_id: i64,
    pub(crate) dst_node_ip: Option<IpAddr>,
}

#[derive(Clone, Debug)]
pub(crate) enum SshPrepared {
    Accept {
        local_user: String,
        action: SshAction,
        accept_env: Vec<String>,
        metadata: SshRecordingMetadata,
    },
    Reject {
        message: Option<String>,
    },
    Hold(SshDelegate),
}

#[derive(Clone, Debug, Default)]
pub(crate) struct DnsState {
    pub(crate) magic_dns: bool,
    pub(crate) search_domains: Vec<String>,
    pub(crate) routes: Vec<(String, bool)>,
    pub(crate) extra_hosts: HashMap<String, Vec<IpAddr>>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct NetMap {
    pub(crate) domain: String,
    pub(crate) this: Option<NetNode>,
    pub(crate) peers: HashMap<i64, NetNode>,
    pub(crate) user_profiles: HashMap<i64, UserProfile>,
    pub(crate) ssh_policy: Option<SshPolicy>,
    pub(crate) dns: DnsState,
    pub(crate) derp_map: DerpMap,
    pub(crate) session_handle: String,
    pub(crate) seq: i64,
    packet_filters: HashMap<String, Vec<CapRule>>,
}

fn normalize_name(text: &str) -> String {
    text.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn opt_str<'a>(obj: &'a Json, key: &str) -> Result<Option<&'a str>, String> {
    match obj.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Str(text)) => Ok(Some(text)),
        Some(_) => Err(format!("tailscale: map field `{key}` is not a string")),
    }
}

fn opt_i64(obj: &Json, key: &str) -> Result<Option<i64>, String> {
    match obj.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(value) => value
            .as_i64()
            .map(Some)
            .ok_or_else(|| format!("tailscale: map field `{key}` is not an integer")),
    }
}

fn opt_bool(obj: &Json, key: &str) -> Result<Option<bool>, String> {
    match obj.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Bool(value)) => Ok(Some(*value)),
        Some(_) => Err(format!("tailscale: map field `{key}` is not a boolean")),
    }
}

fn opt_arr<'a>(obj: &'a Json, key: &str) -> Result<Option<&'a [Json]>, String> {
    match obj.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Arr(items)) => Ok(Some(items.as_slice())),
        Some(_) => Err(format!("tailscale: map field `{key}` is not an array")),
    }
}

fn as_object(value: &Json, what: &str) -> Result<(), String> {
    if matches!(value, Json::Obj(_)) {
        Ok(())
    } else {
        Err(format!("tailscale: `{what}` is not an object"))
    }
}

fn parse_addresses(value: &Json, key: &str) -> Result<Vec<IpPrefix>, String> {
    let Some(items) = opt_arr(value, key)? else {
        return Ok(Vec::new());
    };
    items
        .iter()
        .map(|item| {
            let text = item
                .as_str()
                .ok_or_else(|| format!("tailscale: map field `{key}` holds a non-string"))?;
            IpPrefix::parse(text).ok_or_else(|| format!("tailscale: invalid address `{text}`"))
        })
        .collect()
}

fn parse_endpoint_list(value: Option<&Json>) -> Result<Vec<SocketAddr>, String> {
    let Some(value) = value.filter(|value| !matches!(value, Json::Null)) else {
        return Ok(Vec::new());
    };
    let items = value
        .as_arr()
        .ok_or_else(|| "tailscale: map Endpoints is not an array".to_owned())?;
    items
        .iter()
        .map(|item| {
            let text = item
                .as_str()
                .ok_or_else(|| "tailscale: map endpoint is not a string".to_owned())?;
            text.parse()
                .map_err(|_| format!("tailscale: invalid endpoint `{text}`"))
        })
        .collect()
}

fn parse_host_info(value: &Json, node: &mut NetNode) -> Result<(), String> {
    let Some(info) = value
        .get("Hostinfo")
        .or_else(|| value.get("HostInfo"))
        .filter(|info| !matches!(info, Json::Null))
    else {
        return Ok(());
    };
    as_object(info, "Hostinfo")?;
    node.hostinfo = true;
    if let Some(text) = opt_str(info, "Hostname")? {
        text.clone_into(&mut node.hostname);
    }
    if let Some(text) = opt_str(info, "OS")? {
        text.clone_into(&mut node.os);
    }
    if let Some(peer_relay) = opt_bool(info, "PeerRelay")? {
        node.peer_relay = peer_relay;
    }
    Ok(())
}

fn parse_capabilities(value: &Json, target: &mut Vec<String>) -> Result<(), String> {
    if let Some(items) = opt_arr(value, "Capabilities")? {
        for item in items {
            let capability = item
                .as_str()
                .ok_or_else(|| "tailscale: map capability is not a string".to_owned())?;
            if !target.iter().any(|have| have == capability) {
                target.push(capability.to_owned());
            }
        }
    }
    let cap_map = value.get("CapMap").or_else(|| value.get("CapabilitiesMap"));
    if let Some(cap_map) = cap_map.filter(|value| !matches!(value, Json::Null)) {
        let Json::Obj(entries) = cap_map else {
            return Err("tailscale: map CapMap is not an object".to_owned());
        };
        for (capability, _) in entries {
            if !target.iter().any(|have| have == capability) {
                target.push(capability.clone());
            }
        }
    }
    Ok(())
}

fn parse_services(value: &Json, target: &mut Vec<(String, u16)>) -> Result<(), String> {
    let Some(items) = opt_arr(value, "Services")? else {
        return Ok(());
    };
    for item in items {
        as_object(item, "Service")?;
        let proto = opt_str(item, "Proto")?
            .ok_or_else(|| "tailscale: map service has no Proto".to_owned())?;
        let port = item
            .get("Port")
            .and_then(Json::as_port)
            .ok_or_else(|| "tailscale: map service has an invalid Port".to_owned())?;
        target.push((proto.to_owned(), port));
    }
    Ok(())
}

fn parse_node(value: &Json) -> Result<NetNode, String> {
    as_object(value, "Node")?;
    let mut node = NetNode {
        id: opt_i64(value, "ID")?.unwrap_or(0),
        name: normalize_name(opt_str(value, "Name")?.unwrap_or("")),
        ..NetNode::default()
    };
    let addresses = parse_addresses(value, "Addresses")?;
    node.addresses = addresses.iter().map(|prefix| prefix.addr).collect();
    node.allowed_ips = match value.get("AllowedIPs") {
        None | Some(Json::Null) => addresses,
        Some(_) => parse_addresses(value, "AllowedIPs")?,
    };
    node.endpoints = parse_endpoint_list(value.get("Endpoints"))?;
    if let Some(stable) = opt_str(value, "StableID")? {
        stable.clone_into(&mut node.stable_id);
    }
    node.exit_node_option = opt_bool(value, "ExitNodeOption")?.unwrap_or(false);
    node.key = opt_str(value, "Key")?.map(str::to_owned);
    node.disco_key = opt_str(value, "DiscoKey")?.map(str::to_owned);
    node.home_derp = match opt_i64(value, "HomeDERP")? {
        Some(id) => u32::try_from(id).map_err(|_| "tailscale: invalid HomeDERP".to_owned())?,
        None => parse_legacy_derp(opt_str(value, "DERP")?),
    };
    node.online = opt_bool(value, "Online")?.unwrap_or(false);
    parse_host_info(value, &mut node)?;
    if let Some(items) = opt_arr(value, "Tags")? {
        node.tags = items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| "tailscale: map tag is not a string".to_owned())
            })
            .collect::<Result<_, _>>()?;
    }
    if let Some(computed) = opt_str(value, "ComputedName")? {
        computed.clone_into(&mut node.computed_name);
    }
    node.unsigned_peer_api_only = opt_bool(value, "UnsignedPeerAPIOnly")?.unwrap_or(false);
    node.user = opt_i64(value, "User")?;
    parse_capabilities(value, &mut node.capabilities)?;
    parse_services(value, &mut node.services)?;
    Ok(node)
}

fn parse_legacy_derp(text: Option<&str>) -> u32 {
    let Some(text) = text else {
        return 0;
    };
    text.rsplit(':')
        .next()
        .and_then(|port| port.parse().ok())
        .unwrap_or(0)
}

fn parse_patch(value: &Json, peers: &mut HashMap<i64, NetNode>) -> Result<(), String> {
    as_object(value, "PeerChange")?;
    let Some(id) = opt_i64(value, "NodeID")? else {
        return Ok(());
    };
    let Some(peer) = peers.get_mut(&id) else {
        return Ok(());
    };
    if value
        .get("Endpoints")
        .is_some_and(|value| !matches!(value, Json::Null))
    {
        peer.endpoints = parse_endpoint_list(value.get("Endpoints"))?;
    }
    if let Some(key) = opt_str(value, "Key")? {
        peer.key = Some(key.to_owned());
    }
    if let Some(key) = opt_str(value, "DiscoKey")? {
        peer.disco_key = Some(key.to_owned());
    }
    if let Some(online) = opt_bool(value, "Online")? {
        peer.online = online;
    }
    if let Some(option) = opt_bool(value, "ExitNodeOption")? {
        peer.exit_node_option = option;
    }
    if let Some(region) = opt_i64(value, "DERPRegion")? {
        peer.home_derp =
            u32::try_from(region).map_err(|_| "tailscale: invalid DERPRegion".to_owned())?;
    }
    if let Some(computed) = opt_str(value, "ComputedName")? {
        computed.clone_into(&mut peer.computed_name);
    }
    if let Some(user) = opt_i64(value, "User")? {
        peer.user = Some(user);
    }
    if value
        .get("Hostinfo")
        .or_else(|| value.get("HostInfo"))
        .is_some_and(|info| !matches!(info, Json::Null))
    {
        parse_host_info(value, peer)?;
    }
    if let Some(items) = value.get("Capabilities").and_then(Json::as_arr) {
        for item in items {
            if let Some(capability) = item.as_str()
                && !peer.capabilities.iter().any(|have| have == capability)
            {
                peer.capabilities.push(capability.to_owned());
            }
        }
    }
    Ok(())
}

fn parse_match(text: &str, bits: Option<i64>) -> Result<IpMatch, String> {
    if text == "*" {
        return Ok(IpMatch::Any);
    }
    if text.contains('/') {
        return IpPrefix::parse(text)
            .map(IpMatch::Prefix)
            .ok_or_else(|| format!("tailscale: invalid filter prefix `{text}`"));
    }
    let addr: IpAddr = text
        .parse()
        .map_err(|_| format!("tailscale: invalid filter address `{text}`"))?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let bits = match bits {
        Some(bits) if (0..=i64::from(max)).contains(&bits) => bits as u8,
        Some(_) => {
            return Err(format!(
                "tailscale: invalid filter prefix bits for `{text}`"
            ));
        }
        None => max,
    };
    Ok(IpMatch::Prefix(IpPrefix { addr, bits }))
}

fn parse_string_items(value: &Json, key: &str) -> Result<Vec<String>, String> {
    let Some(items) = opt_arr(value, key)? else {
        return Ok(Vec::new());
    };
    items
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_owned)
                .ok_or_else(|| format!("tailscale: filter field `{key}` is not a string"))
        })
        .collect()
}

fn parse_packet_filter(value: &Json) -> Result<Vec<CapRule>, String> {
    let items = value
        .as_arr()
        .ok_or_else(|| "tailscale: PacketFilter is not an array".to_owned())?;
    let mut rules = Vec::new();
    for item in items {
        as_object(item, "FilterRule")?;
        let sources_text = parse_string_items(item, "SrcIPs")?;
        let source_bits = match opt_arr(item, "SrcBits")? {
            Some(bits) => bits
                .iter()
                .map(|value| {
                    value
                        .as_i64()
                        .ok_or_else(|| "tailscale: filter SrcBits is not an integer".to_owned())
                })
                .collect::<Result<Vec<_>, _>>()?,
            None => Vec::new(),
        };
        let sources = sources_text
            .iter()
            .enumerate()
            .map(|(index, text)| parse_match(text, source_bits.get(index).copied()))
            .collect::<Result<Vec<_>, _>>()?;
        let Some(grants) = opt_arr(item, "CapGrant")? else {
            continue;
        };
        let mut parsed = Vec::new();
        for grant in grants {
            as_object(grant, "CapGrant")?;
            let destinations = parse_string_items(grant, "Dsts")?
                .iter()
                .map(|text| parse_match(text, None))
                .collect::<Result<Vec<_>, _>>()?;
            let mut caps = parse_string_items(grant, "Caps")?;
            if let Some(cap_map) = grant
                .get("CapMap")
                .filter(|value| !matches!(value, Json::Null))
            {
                let Json::Obj(entries) = cap_map else {
                    return Err("tailscale: CapGrant CapMap is not an object".to_owned());
                };
                for (capability, _) in entries {
                    if !caps.iter().any(|have| have == capability) {
                        caps.push(capability.clone());
                    }
                }
            }
            if !caps.is_empty() {
                parsed.push(CapGrant { destinations, caps });
            }
        }
        if !parsed.is_empty() {
            rules.push(CapRule {
                sources,
                grants: parsed,
            });
        }
    }
    Ok(rules)
}

fn parse_extra_records(config: &Json, dns: &mut DnsState) -> Result<(), String> {
    let Some(items) = opt_arr(config, "ExtraRecords")? else {
        return Ok(());
    };
    for item in items {
        if matches!(item, Json::Null) {
            continue;
        }
        as_object(item, "Record")?;
        let Some(name) = opt_str(item, "Name")? else {
            continue;
        };
        let Some(value) = opt_str(item, "Value")? else {
            continue;
        };
        if let Some(kind) = opt_str(item, "Type")?
            && !kind.eq_ignore_ascii_case("a")
            && !kind.eq_ignore_ascii_case("aaaa")
        {
            continue;
        }
        let Ok(ip) = value.parse::<IpAddr>() else {
            continue;
        };
        dns.extra_hosts
            .entry(normalize_name(name))
            .or_default()
            .push(ip);
    }
    Ok(())
}

fn parse_dns(value: &Json) -> Result<DnsState, String> {
    as_object(value, "DNSConfig")?;
    let mut dns = DnsState {
        magic_dns: opt_bool(value, "Proxied")?.unwrap_or(false),
        ..DnsState::default()
    };
    if let Some(domains) = opt_arr(value, "Domains")? {
        for item in domains {
            let text = item
                .as_str()
                .ok_or_else(|| "tailscale: map search domain is not a string".to_owned())?;
            let domain = normalize_name(text);
            if !domain.is_empty() {
                dns.search_domains.push(domain);
            }
        }
    }
    if let Some(Json::Obj(routes)) = value.get("Routes") {
        for (suffix, resolvers) in routes {
            let forwarded = matches!(resolvers, Json::Arr(items) if !items.is_empty());
            dns.routes.push((normalize_name(suffix), forwarded));
        }
    }
    parse_extra_records(value, &mut dns)?;
    Ok(dns)
}

fn parse_user_profiles(
    value: &Json,
    profiles: &mut HashMap<i64, UserProfile>,
) -> Result<(), String> {
    let parse_profile =
        |value: &Json, fallback_id: Option<i64>| -> Result<Option<UserProfile>, String> {
            if matches!(value, Json::Null) {
                return Ok(None);
            }
            as_object(value, "UserProfile")?;
            let id = opt_i64(value, "ID")?.or(fallback_id).unwrap_or(0);
            let login_name = opt_str(value, "LoginName")?.unwrap_or("").to_owned();
            Ok(Some(UserProfile { id, login_name }))
        };
    match value {
        Json::Arr(items) => {
            for item in items {
                if let Some(profile) = parse_profile(item, None)? {
                    profiles.insert(profile.id, profile);
                }
            }
        }
        Json::Obj(entries) => {
            for (key, value) in entries {
                if matches!(value, Json::Null) {
                    if let Ok(id) = key.parse::<i64>() {
                        profiles.remove(&id);
                    }
                    continue;
                }
                let fallback = key.parse::<i64>().ok();
                if let Some(profile) = parse_profile(value, fallback)? {
                    profiles.insert(profile.id, profile);
                }
            }
        }
        _ => return Err("tailscale: `UserProfiles` is not an array or object".to_owned()),
    }
    Ok(())
}

fn parse_ssh_principal(value: &Json) -> Result<SshPrincipal, String> {
    as_object(value, "SSHPrincipal")?;
    Ok(SshPrincipal {
        any: opt_bool(value, "any")?.unwrap_or(false),
        node: opt_str(value, "node")?.unwrap_or("").to_owned(),
        node_ip: opt_str(value, "nodeIP")?
            .filter(|text| !text.is_empty())
            .and_then(|text| text.parse::<IpAddr>().ok()),
        user_login: opt_str(value, "userLogin")?.unwrap_or("").to_owned(),
    })
}

pub(crate) fn parse_ssh_action(value: &Json) -> Result<SshAction, String> {
    as_object(value, "SSHAction")?;
    let session_duration = match value.get("sessionDuration") {
        None | Some(Json::Null) => None,
        Some(value) => match value.as_i64() {
            Some(nanos) if nanos > 0 => Some(Duration::from_nanos(nanos as u64)),
            Some(_) => None,
            None => value
                .as_str()
                .and_then(|text| text.parse::<u64>().ok())
                .filter(|seconds| *seconds > 0)
                .map(Duration::from_secs),
        },
    };
    let mut recorders = Vec::new();
    if let Some(items) = opt_arr(value, "recorders")? {
        for item in items {
            let text = item
                .as_str()
                .ok_or_else(|| "tailscale: SSHAction recorders entry is not a string".to_owned())?;
            recorders.push(
                text.parse::<SocketAddr>()
                    .map_err(|_| format!("tailscale: invalid recorder address `{text}`"))?,
            );
        }
    }
    let on_recording_failure = match value.get("onRecordingFailure") {
        None | Some(Json::Null) => None,
        Some(failure) => {
            as_object(failure, "SSHRecorderFailureAction")?;
            let field = |camel: &str, pascal: &str| -> Result<String, String> {
                Ok(opt_str(failure, camel)?
                    .or(opt_str(failure, pascal)?)
                    .unwrap_or("")
                    .to_owned())
            };
            Some(SshRecorderFailure {
                reject_session_with_message: field(
                    "rejectSessionWithMessage",
                    "RejectSessionWithMessage",
                )?,
                terminate_session_with_message: field(
                    "terminateSessionWithMessage",
                    "TerminateSessionWithMessage",
                )?,
                notify_url: opt_str(failure, "notifyURL")?
                    .or(opt_str(failure, "NotifyURL")?)
                    .or(opt_str(failure, "notifyUrl")?)
                    .or(opt_str(failure, "NotifyUrl")?)
                    .unwrap_or("")
                    .to_owned(),
            })
        }
    };
    Ok(SshAction {
        accept: opt_bool(value, "accept")?.unwrap_or(false),
        reject: opt_bool(value, "reject")?.unwrap_or(false),
        message: opt_str(value, "message")?.unwrap_or("").to_owned(),
        hold_and_delegate: opt_str(value, "holdAndDelegate")?.unwrap_or("").to_owned(),
        allow_agent_forwarding: opt_bool(value, "allowAgentForwarding")?.unwrap_or(false),
        allow_local_port_forwarding: opt_bool(value, "allowLocalPortForwarding")?.unwrap_or(false),
        allow_remote_port_forwarding: opt_bool(value, "allowRemotePortForwarding")?
            .unwrap_or(false),
        session_duration,
        recorders,
        on_recording_failure,
    })
}

fn parse_ssh_rule(value: &Json) -> Result<SshRule, String> {
    as_object(value, "SSHRule")?;
    let expires = match value.get("ruleExpires") {
        None | Some(Json::Null) => None,
        Some(Json::Str(text)) if !text.is_empty() => Some(
            time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339)
                .map_err(|_| "tailscale: invalid SSHPolicy ruleExpires".to_owned())?
                .unix_timestamp(),
        ),
        Some(Json::Num(_)) => value.get("ruleExpires").and_then(Json::as_i64),
        Some(_) => return Err("tailscale: invalid SSHPolicy ruleExpires".to_owned()),
    };
    let mut principals = Vec::new();
    if let Some(items) = opt_arr(value, "principals")? {
        for item in items {
            if !matches!(item, Json::Null) {
                principals.push(parse_ssh_principal(item)?);
            }
        }
    }
    let mut ssh_users = HashMap::new();
    match value.get("sshUsers") {
        None | Some(Json::Null) => {}
        Some(Json::Obj(entries)) => {
            for (requested, local) in entries {
                let local = local.as_str().ok_or_else(|| {
                    "tailscale: SSHPolicy sshUsers entry is not a string".to_owned()
                })?;
                ssh_users.insert(requested.clone(), local.to_owned());
            }
        }
        Some(_) => return Err("tailscale: SSHPolicy sshUsers is not an object".to_owned()),
    }
    let action = match value.get("action") {
        None | Some(Json::Null) => None,
        Some(action) => Some(parse_ssh_action(action)?),
    };
    let accept_env = match value.get("acceptEnv") {
        None | Some(Json::Null) => Vec::new(),
        Some(Json::Arr(items)) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| "tailscale: SSHPolicy acceptEnv is not a string".to_owned())
            })
            .collect::<Result<_, _>>()?,
        Some(_) => return Err("tailscale: SSHPolicy acceptEnv is not an array".to_owned()),
    };
    Ok(SshRule {
        expires,
        principals,
        ssh_users,
        action,
        accept_env,
    })
}

fn parse_ssh_policy(value: &Json) -> Result<SshPolicy, String> {
    as_object(value, "SSHPolicy")?;
    let mut rules = Vec::new();
    if let Some(items) = opt_arr(value, "rules")? {
        for item in items {
            if !matches!(item, Json::Null) {
                rules.push(parse_ssh_rule(item)?);
            }
        }
    }
    Ok(SshPolicy { rules })
}

impl NetMap {
    #[allow(clippy::too_many_lines)]
    pub(crate) fn apply(&mut self, response: &Json) -> Result<bool, String> {
        as_object(response, "MapResponse")?;
        if let Some(handle) = opt_str(response, "MapSessionHandle")? {
            handle.clone_into(&mut self.session_handle);
        }
        if let Some(seq) = opt_i64(response, "Seq")? {
            self.seq = seq;
        }
        if let Some(domain) = opt_str(response, "Domain")? {
            let domain = normalize_name(domain);
            if !domain.is_empty() {
                self.domain = domain;
            }
        }
        if let Some(node) = response
            .get("Node")
            .filter(|node| !matches!(node, Json::Null))
        {
            let parsed = parse_node(node)?;
            if !parsed.name.is_empty() {
                self.this = Some(parsed);
            }
        }
        let has_full_peers = response
            .get("Peers")
            .is_some_and(|peers| !matches!(peers, Json::Null));
        if has_full_peers {
            let mut peers = HashMap::new();
            if let Some(items) = opt_arr(response, "Peers")? {
                for item in items {
                    let node = parse_node(item)?;
                    peers.insert(node.id, node);
                }
            }
            self.peers = peers;
        } else {
            if let Some(items) = opt_arr(response, "PeersRemoved")? {
                for item in items {
                    if let Some(id) = item.as_i64() {
                        self.peers.remove(&id);
                    }
                }
            }
            if let Some(items) = opt_arr(response, "PeersChanged")? {
                for item in items {
                    let node = parse_node(item)?;
                    self.peers.insert(node.id, node);
                }
            }
        }
        if let Some(items) = opt_arr(response, "PeersChangedPatch")? {
            for item in items {
                parse_patch(item, &mut self.peers)?;
            }
        }
        if let Some(Json::Obj(changes)) = response.get("PeerSeenChange") {
            for (key, value) in changes {
                if let Ok(id) = key.parse::<i64>()
                    && let (Some(peer), Some(false)) = (self.peers.get_mut(&id), value.as_bool())
                {
                    peer.online = false;
                }
            }
        }
        if let Some(Json::Obj(changes)) = response.get("OnlineChange") {
            for (key, value) in changes {
                if let Ok(id) = key.parse::<i64>()
                    && let (Some(peer), Some(online)) = (self.peers.get_mut(&id), value.as_bool())
                {
                    peer.online = online;
                }
            }
        }
        if let Some(profiles) = response
            .get("UserProfiles")
            .filter(|profiles| !matches!(profiles, Json::Null))
        {
            parse_user_profiles(profiles, &mut self.user_profiles)?;
        }
        if let Some(policy) = response
            .get("SSHPolicy")
            .filter(|policy| !matches!(policy, Json::Null))
        {
            self.ssh_policy = Some(parse_ssh_policy(policy)?);
        }
        if let Some(config) = response
            .get("DNSConfig")
            .filter(|config| !matches!(config, Json::Null))
        {
            self.dns = parse_dns(config)?;
        }
        if let Some(map) = response
            .get("DERPMap")
            .filter(|map| !matches!(map, Json::Null))
        {
            self.derp_map = DerpMap::parse(map)?;
        }
        if let Some(filter) = response
            .get("PacketFilter")
            .filter(|filter| !matches!(filter, Json::Null))
        {
            let rules = parse_packet_filter(filter)?;
            self.packet_filters.clear();
            self.packet_filters.insert("base".to_owned(), rules);
        }
        if let Some(filters) = response
            .get("PacketFilters")
            .filter(|filters| !matches!(filters, Json::Null))
        {
            let Json::Obj(entries) = filters else {
                return Err("tailscale: PacketFilters is not an object".to_owned());
            };
            for (key, value) in entries {
                if matches!(value, Json::Null) {
                    if key == "*" {
                        self.packet_filters.clear();
                    } else {
                        self.packet_filters.remove(key);
                    }
                } else {
                    let rules = parse_packet_filter(value)?;
                    self.packet_filters.insert(key.clone(), rules);
                }
            }
        }
        let touched = [
            "Node",
            "Peers",
            "PeersRemoved",
            "PeersChanged",
            "PeersChangedPatch",
            "DERPMap",
        ]
        .iter()
        .any(|key| {
            response
                .get(key)
                .is_some_and(|value| !matches!(value, Json::Null))
        });
        Ok(touched)
    }

    pub(crate) fn authorize_ssh(&self, requested_user: &str, remote_ip: IpAddr) -> SshDecision {
        match self.authorize_ssh_prepared(requested_user, remote_ip) {
            SshPrepared::Accept {
                local_user,
                action,
                accept_env,
                metadata,
            } => SshDecision::Accept {
                local_user,
                action,
                accept_env,
                metadata,
            },
            SshPrepared::Reject { message } => SshDecision::Reject { message },
            SshPrepared::Hold(_) => SshDecision::Reject {
                message: Some("hold-and-delegate SSH policies need the control loop".to_owned()),
            },
        }
    }

    pub(crate) fn authorize_ssh_prepared(
        &self,
        requested_user: &str,
        remote_ip: IpAddr,
    ) -> SshPrepared {
        let Some(policy) = self.ssh_policy.as_ref() else {
            return SshPrepared::Reject { message: None };
        };
        let Some(peer) = self
            .peers
            .values()
            .find(|peer| peer.addresses.contains(&remote_ip))
        else {
            return SshPrepared::Reject { message: None };
        };
        let user_profile = peer.user.and_then(|id| self.user_profiles.get(&id));
        let login_name = user_profile.map_or("", |profile| profile.login_name.as_str());
        let metadata = SshRecordingMetadata {
            ssh_user: requested_user.to_owned(),
            src_node: peer.name.trim_end_matches('.').to_owned(),
            src_node_id: peer.stable_id.clone(),
            src_node_numeric_id: peer.id,
            src_node_tags: peer.tags.clone(),
            src_node_user_id: peer.user,
            src_node_user: login_name.to_owned(),
        };
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let env_capable = self
            .this
            .as_ref()
            .is_some_and(|this| this.has_capability("ssh-env-vars"));
        for rule in &policy.rules {
            if rule.expires.is_some_and(|expires| now > expires) {
                continue;
            }
            let principal = rule.principals.iter().any(|principal| {
                principal.any
                    || (!principal.node.is_empty() && principal.node == peer.stable_id)
                    || principal.node_ip == Some(remote_ip)
                    || (!principal.user_login.is_empty() && principal.user_login == login_name)
            });
            if !principal {
                continue;
            }
            let Some(action) = rule.action.as_ref() else {
                continue;
            };
            if action.reject {
                return SshPrepared::Reject {
                    message: (!action.message.is_empty()).then(|| action.message.clone()),
                };
            }
            let local_user = rule
                .ssh_users
                .get(requested_user)
                .or_else(|| rule.ssh_users.get("*"))
                .map(String::as_str);
            let Some(local_user) = local_user.filter(|local| !local.is_empty()) else {
                continue;
            };
            let local_user = if local_user == "=" {
                requested_user.to_owned()
            } else {
                local_user.to_owned()
            };
            let accept_env = if env_capable {
                rule.accept_env.clone()
            } else {
                Vec::new()
            };
            if !action.hold_and_delegate.is_empty() {
                return SshPrepared::Hold(SshDelegate {
                    action: action.clone(),
                    local_user,
                    accept_env,
                    metadata,
                    ssh_user: requested_user.to_owned(),
                    src_node_id: peer.id,
                    src_node_ip: remote_ip,
                    dst_node_id: self.this.as_ref().map_or(0, |this| this.id),
                    dst_node_ip: self
                        .this
                        .as_ref()
                        .and_then(|this| this.addresses.first().copied()),
                });
            }
            if !action.accept {
                return SshPrepared::Reject {
                    message: (!action.message.is_empty()).then(|| action.message.clone()),
                };
            }
            return SshPrepared::Accept {
                local_user,
                action: action.clone(),
                accept_env,
                metadata,
            };
        }
        SshPrepared::Reject { message: None }
    }

    pub(crate) fn peer_capabilities(&self, peer_ip: IpAddr, local_ip: IpAddr) -> Vec<String> {
        let mut caps = Vec::new();
        for rules in self.packet_filters.values() {
            for rule in rules {
                if rule.matches(peer_ip, local_ip) {
                    for grant in &rule.grants {
                        if grant.matches(local_ip) {
                            for capability in &grant.caps {
                                if !caps.iter().any(|have| have == capability) {
                                    caps.push(capability.clone());
                                }
                            }
                        }
                    }
                }
            }
        }
        caps
    }

    fn hosts_for(&self, name: &str) -> Option<Vec<IpAddr>> {
        if let Some(addresses) = self.dns.extra_hosts.get(name) {
            return Some(addresses.clone());
        }
        for node in self.peers.values().chain(self.this.iter()) {
            if node.name == name && !node.addresses.is_empty() {
                return Some(node.addresses.clone());
            }
        }
        None
    }

    fn route_for(&self, name: &str) -> Option<bool> {
        let mut best: Option<(&str, bool)> = None;
        for (suffix, forwarded) in &self.dns.routes {
            if suffix.is_empty() {
                continue;
            }
            let matches = name == suffix
                || name
                    .strip_suffix(suffix)
                    .is_some_and(|prefix| prefix.ends_with('.'));
            if matches && best.is_none_or(|(current, _)| suffix.len() > current.len()) {
                best = Some((suffix, *forwarded));
            }
        }
        best.map(|(_, forwarded)| forwarded)
    }

    fn in_tailnet(&self, name: &str) -> bool {
        std::iter::once(self.domain.as_str())
            .chain(self.dns.search_domains.iter().map(String::as_str))
            .filter(|suffix| !suffix.is_empty())
            .any(|suffix| {
                name == suffix
                    || name
                        .strip_suffix(suffix)
                        .is_some_and(|prefix| prefix.ends_with('.'))
            })
    }

    fn classify(&self, name: &str, aaaa: bool, allow_default: bool) -> DnsLookup {
        if let Some(addresses) = self.hosts_for(name) {
            let filtered: Vec<IpAddr> = addresses
                .into_iter()
                .filter(|ip| ip.is_ipv6() == aaaa)
                .collect();
            return DnsLookup::Found(filtered);
        }
        if let Some(forwarded) = self.route_for(name) {
            return if forwarded && allow_default {
                DnsLookup::Outside
            } else {
                DnsLookup::NotFound
            };
        }
        if self.in_tailnet(name) {
            return DnsLookup::NotFound;
        }
        if allow_default {
            DnsLookup::Outside
        } else {
            DnsLookup::NotFound
        }
    }

    pub(crate) fn lookup_dns(&self, name: &str, aaaa: bool, search: bool) -> DnsLookup {
        let name = normalize_name(name);
        if name.is_empty() {
            return DnsLookup::NotFound;
        }
        if !self.dns.magic_dns {
            return DnsLookup::Outside;
        }
        if search && !name.contains('.') {
            if self.dns.search_domains.is_empty() {
                return DnsLookup::NotFound;
            }
            for suffix in &self.dns.search_domains {
                let candidate = format!("{name}.{suffix}");
                match self.classify(&candidate, aaaa, false) {
                    DnsLookup::Outside => {}
                    other => return other,
                }
            }
            return DnsLookup::NotFound;
        }
        self.classify(&name, aaaa, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn response() -> Json {
        crate::json::parse(
            r#"{
                "Domain": "tail.example.ts.net",
                "Node": {"ID": 1, "Name": "self.tail.example.ts.net.", "Addresses": ["192.0.2.1/32", "fd7a:115c:a1e0::1/128"]},
                "Peers": [
                    {"ID": 2, "Name": "peer.tail.example.ts.net.", "Addresses": ["192.0.2.2/32", "fd7a:115c:a1e0::2/128"], "AllowedIPs": ["192.0.2.2/32", "10.20.0.0/16"]}
                ],
                "DNSConfig": {
                    "Domains": ["tail.example.ts.net", "corp.example"],
                    "Proxied": true,
                    "Routes": {"corp.example": [{"Addr": "10.0.0.1:53"}], "local.example": null},
                    "ExtraRecords": [{"Name": "alias.tail.example.ts.net.", "Type": "A", "Value": "192.0.2.7"}]
                }
            }"#,
        )
        .unwrap()
    }

    #[test]
    fn parses_and_resolves_magic_dns() {
        let mut map = NetMap::default();
        map.apply(&response()).unwrap();
        assert_eq!(map.peers.len(), 1);
        assert_eq!(map.domain, "tail.example.ts.net");
        assert_eq!(
            map.lookup_dns("peer", false, true),
            DnsLookup::Found(vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))])
        );
        assert_eq!(
            map.lookup_dns("peer", true, true),
            DnsLookup::Found(vec![IpAddr::V6(
                "fd7a:115c:a1e0::2".parse::<Ipv6Addr>().unwrap()
            )])
        );
        assert_eq!(map.lookup_dns("peer", true, false), DnsLookup::Outside);
        assert_eq!(
            map.lookup_dns("alias", false, true),
            DnsLookup::Found(vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))])
        );
        assert_eq!(
            map.lookup_dns("unknown.tail.example.ts.net", false, true),
            DnsLookup::NotFound
        );
        assert_eq!(
            map.lookup_dns("example.org", false, true),
            DnsLookup::Outside
        );
        assert_eq!(
            map.lookup_dns("host.corp.example", false, true),
            DnsLookup::Outside
        );
        assert_eq!(
            map.lookup_dns("host.local.example", false, true),
            DnsLookup::NotFound
        );
        assert!(
            IpPrefix::parse("10.20.0.0/16")
                .unwrap()
                .contains("10.20.3.4".parse().unwrap())
        );
        assert!(
            IpPrefix::parse("fd7a::/64")
                .unwrap()
                .contains("fd7a::1".parse().unwrap())
        );
    }

    #[test]
    fn parses_tailscale_ssh_policy_and_profiles() {
        let mut map = NetMap::default();
        let response = crate::json::parse(
            r#"{
                "Node": {
                    "ID": 1,
                    "Name": "self.tail.example.ts.net.",
                    "Addresses": ["192.0.2.1/32"],
                    "Capabilities": ["ssh-env-vars"]
                },
                "Peers": [{
                    "ID": 2,
                    "Name": "peer.tail.example.ts.net.",
                    "Addresses": ["192.0.2.2/32"],
                    "User": 42
                }],
                "UserProfiles": [{"ID": 42, "LoginName": "alice@example.com"}],
                "SSHPolicy": {
                    "rules": [{
                        "principals": [{"userLogin": "alice@example.com"}],
                        "sshUsers": {"root": "="},
                        "acceptEnv": ["LANG"],
                        "action": {
                            "accept": true,
                            "allowLocalPortForwarding": true,
                            "allowRemotePortForwarding": true,
                            "message": "hello",
                            "sessionDuration": 60000000000
                        }
                    }]
                }
            }"#,
        )
        .unwrap();
        map.apply(&response).unwrap();
        assert_eq!(
            map.user_profiles
                .get(&42)
                .map(|profile| profile.login_name.as_str()),
            Some("alice@example.com")
        );
        match map.authorize_ssh("root", "192.0.2.2".parse().unwrap()) {
            SshDecision::Accept {
                local_user,
                action,
                accept_env,
                metadata: _,
            } => {
                assert_eq!(local_user, "root");
                assert!(action.accept);
                assert!(action.allow_local_port_forwarding);
                assert!(action.allow_remote_port_forwarding);
                assert_eq!(action.session_duration, Some(Duration::from_secs(60)));
                assert_eq!(accept_env, vec!["LANG".to_owned()]);
            }
            SshDecision::Reject { .. } => panic!("policy should accept"),
        }
    }

    #[test]
    fn parses_peer_relay_hostinfo() {
        let mut map = NetMap::default();
        let response = crate::json::parse(
            r#"{
                "Node": {
                    "ID": 1,
                    "Name": "self.tail.example.ts.net.",
                    "Addresses": ["192.0.2.1/32"]
                },
                "Peers": [{
                    "ID": 2,
                    "Name": "relay.tail.example.ts.net.",
                    "Addresses": ["192.0.2.2/32"],
                    "Hostinfo": {"PeerRelay": true}
                }]
            }"#,
        )
        .unwrap();
        map.apply(&response).unwrap();
        let peer = map.peers.get(&2).unwrap();
        assert!(peer.hostinfo);
        assert!(peer.peer_relay);
    }
}
