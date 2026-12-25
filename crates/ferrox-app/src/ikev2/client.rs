#[cfg(target_os = "linux")]
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::{Duration, Instant};

use crate::conn::Connection;
use crate::json::Json;
use crate::proxy::Destination;
use crate::wg_stack::{self, Buf, ClientFlow, Packet, ToTunnel, UdpRoutes};

use super::cert::{
    CertificateCredentials, CertificateTrust, KeyUsageRole, config_material, equal_identifications,
    load_credentials, load_tls_credentials, load_trust, verify_peer_certificate,
};
use super::crypto::{
    DhExchange, EspSa, IkeKeys, IkeSkCipher, KemKey, derive_intermediate_ike_keys,
    generate_child_spi, generate_ike_spi, generate_nonce,
};
use super::eap::EapClient;
use super::eap_tls::EapTlsClientConfig;
use super::policy::{ChildSuite, Policy, Suite, verify_selection};
use super::rekey::{
    IncomingRekey, OutgoingRekey, ParsedRekey, RekeyKind, RekeyStep, new_child_keys, new_ike_keys,
    responder_chain,
};
use super::session::{
    AuthPayloads, IntermediateTranscript, Protected, Reassembly, TunnelConfiguration, auth_body,
    authentication_payloads, build_sa_init_request, derive_child, derive_transport_keys,
    extract_auth, extract_init, extract_intermediate, flow_allowed, fragment_size,
    has_unrestricted_selectors, host_selector, initiator_signed_octets, inner_flow,
    intermediate_request, lifetime_window, make_esp, narrow_selectors, nat_matches,
    nat_notifications, open_message, outbound_inner_flow, parse_configuration_reply, protect_many,
    psk_authentication, responder_signed_octets, validate_selector_selection, verify_client_auth,
    verify_ike_selection, verify_responder_shared_key, wildcard_selectors,
};
use super::wire::{
    AUTH_SHARED_KEY, EAP_MAXIMUM_IDENTITY_LENGTH, EXCHANGE_AUTH, EXCHANGE_CREATE_CHILD_SA,
    EXCHANGE_FOLLOWUP_KE, EXCHANGE_INFORMATIONAL, EXCHANGE_INTERMEDIATE, EXCHANGE_SA_INIT,
    FLAG_INITIATOR, FLAG_RESPONSE, Header, IKE_HEADER_LEN, Identification,
    NOTIFY_AUTHENTICATION_FAILED, NOTIFY_CHILD_SA_NOT_FOUND, NOTIFY_FAILED_CP_REQUIRED,
    NOTIFY_INTERNAL_ADDRESS_FAILURE, NOTIFY_INVALID_SYNTAX, NOTIFY_NAT_DESTINATION_IP,
    NOTIFY_NAT_SOURCE_IP, NOTIFY_NO_ADDITIONAL_SAS, NOTIFY_NO_PROPOSAL_CHOSEN,
    NOTIFY_STATE_NOT_FOUND, NOTIFY_TEMPORARY_FAILURE, NOTIFY_TS_UNACCEPTABLE,
    NOTIFY_UNSUPPORTED_CRITICAL_PAYLOAD, PAYLOAD_AUTH, PAYLOAD_DELETE, PAYLOAD_EAP, PAYLOAD_IDI,
    PAYLOAD_IDR, PAYLOAD_NONCE, PAYLOAD_NOTIFY, PAYLOAD_SA, PAYLOAD_TSI, PAYLOAD_TSR, PROTO_ESP,
    PROTO_IKE, ParsedMessage, TRANSFORM_DH, TrafficSelector, marshal_proposals,
    marshal_traffic_selectors, notify, notify_with, parse_delete, parse_notify,
};
use super::{QUEUE, widen_udp};

const DEFAULT_DPD_INTERVAL: Duration = Duration::from_secs(120);
const DEFAULT_IKE_LIFETIME: Duration = Duration::from_hours(4);
const DEFAULT_CHILD_LIFETIME: Duration = Duration::from_hours(2);
const DEFAULT_MTU: usize = 1438;
const DEFAULT_DNS: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)),
];
const FRONT_HEADROOM: usize = 24;
const NAT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);
const DEFAULT_RETRANSMIT: Duration = Duration::from_millis(500);
const DEFAULT_RETRANSMIT_STAGES: usize = 7;
const TCP_FALLBACK_STAGES: usize = 3;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(130);
const HANDSHAKE_READ_TIMEOUT: Duration = Duration::from_millis(100);
const IO_TICK: Duration = Duration::from_millis(1);
const KEEPALIVE_BYTE: u8 = 0xff;
const UDP_SEND_BATCH: usize = 64;
#[cfg(target_os = "linux")]
const UDP_RECV_BATCH: usize = 32;
#[cfg(target_os = "linux")]
const UDP_SLOT: usize = 65_536;

type Ready = Arc<(Mutex<Option<Result<Arc<Tunnel>, String>>>, Condvar)>;

struct Tunnel {
    config: Arc<crate::wireguard::DeviceConfig>,
    tun: ToTunnel,
    routes: UdpRoutes,
    stop: Arc<AtomicBool>,
    dns_servers: Vec<IpAddr>,
    packets: mpsc::SyncSender<Packet>,
}

impl std::fmt::Debug for Tunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tunnel")
            .field("mtu", &self.config.mtu)
            .field("dns_servers", &self.dns_servers)
            .finish_non_exhaustive()
    }
}

pub(crate) struct Ikev2ClientOut {
    flows: mpsc::Sender<ClientFlow>,
    ready: Ready,
    stop: Arc<AtomicBool>,
}

impl std::fmt::Debug for Ikev2ClientOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ikev2ClientOut").finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Transport {
    Udp,
    UdpEncapsulation,
    Tcp,
}

#[derive(Clone)]
pub(crate) struct ClientConfig {
    server: String,
    server_port: Option<u16>,
    transport: Transport,
    nat_traversal_port: u16,
    tcp_fallback: bool,
    tcp_fallback_port: u16,
    local_id: Option<String>,
    remote_id: Option<String>,
    psk: Vec<u8>,
    username: String,
    password: String,
    server_trust: Option<CertificateTrust>,
    client_credentials: Option<CertificateCredentials>,
    certificate_identity: Option<Identification>,
    eap_tls: Option<EapTlsClientConfig>,
    mtu: usize,
    dpd_interval: Duration,
    ike_lifetime: Duration,
    child_lifetime: Duration,
    ike_proposals: Vec<String>,
    esp_proposals: Vec<String>,
    post_quantum: String,
}

fn field<'a>(settings: &'a Json, names: &[&str]) -> Option<&'a Json> {
    names.iter().find_map(|name| settings.get(name))
}

fn string(settings: &Json, names: &[&str]) -> Option<String> {
    field(settings, names)
        .and_then(Json::as_str)
        .map(str::to_owned)
}

fn string_list(settings: &Json, names: &[&str]) -> Result<Vec<String>, String> {
    match field(settings, names) {
        None | Some(Json::Null) => Ok(Vec::new()),
        Some(Json::Str(value)) => Ok(vec![value.clone()]),
        Some(Json::Arr(values)) => values
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| "IKEv2: proposal list contains a non-string".to_owned())
            })
            .collect(),
        Some(_) => Err("IKEv2: proposal list is not an array".to_owned()),
    }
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
        return Err(format!("IKEv2: negative duration for {}", names[0]));
    }
    let millis = crate::config::duration_ms(node)
        .ok_or_else(|| format!("IKEv2: invalid duration for {}", names[0]))?;
    Ok(Some(Duration::from_millis(millis)))
}

fn parse_host_port(raw: &str) -> Result<(String, Option<u16>), String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("IKEv2: server address is empty".to_owned());
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| "IKEv2: server IPv6 literal is not closed".to_owned())?;
        let host = rest[..end].to_owned();
        let port = match rest[end + 1..].strip_prefix(':') {
            Some(port) => Some(
                port.parse::<u16>()
                    .map_err(|_| "IKEv2: server port is not a number".to_owned())?,
            ),
            None if rest[end + 1..].is_empty() => None,
            None => return Err("IKEv2: server IPv6 literal has trailing bytes".to_owned()),
        };
        return Ok((host, port));
    }
    if raw.matches(':').count() == 1 {
        let (host, port) = raw.split_once(':').unwrap();
        if !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()) {
            return Ok((
                host.to_owned(),
                Some(
                    port.parse::<u16>()
                        .map_err(|_| "IKEv2: server port is not a number".to_owned())?,
                ),
            ));
        }
    }
    Ok((raw.to_owned(), None))
}

impl ClientConfig {
    fn uses_mschap(&self) -> bool {
        !self.username.is_empty()
    }

    fn uses_eap(&self) -> bool {
        self.uses_mschap() || self.eap_tls.is_some()
    }

    #[allow(clippy::too_many_lines)]
    fn parse(settings: &Json) -> Result<Self, String> {
        let (server, mut port) = match settings.get("server") {
            Some(Json::Str(value)) => parse_host_port(value)?,
            Some(Json::Obj(_)) => {
                let node = settings.get("server").unwrap();
                let host = string(node, &["address", "host", "server"])
                    .ok_or_else(|| "IKEv2: server object has no address".to_owned())?;
                let (host, embedded) = parse_host_port(&host)?;
                let port = field(node, &["port", "server_port"])
                    .and_then(Json::as_port)
                    .or(embedded);
                (host, port)
            }
            None | Some(Json::Null) => {
                let raw = string(settings, &["address", "host"])
                    .ok_or_else(|| "IKEv2: no `server`".to_owned())?;
                parse_host_port(&raw)?
            }
            Some(_) => return Err("IKEv2: `server` is not a host or object".to_owned()),
        };
        if let Some(explicit) =
            field(settings, &["server_port", "serverPort", "port"]).and_then(Json::as_port)
        {
            port = Some(explicit);
        }
        if server.is_empty() {
            return Err("IKEv2: `server` has no host".to_owned());
        }

        let transport_name = string(settings, &["transport"]).unwrap_or_else(|| "udp".to_owned());
        let mut transport = match transport_name.as_str() {
            "" | "udp" => Transport::Udp,
            "udp_encapsulation" => Transport::UdpEncapsulation,
            "tcp" => Transport::Tcp,
            other => return Err(format!("unknown IKEv2 transport: {other}")),
        };
        let nat_traversal_port = field(settings, &["nat_traversal_port", "natTraversalPort"])
            .and_then(Json::as_port)
            .unwrap_or(0);
        if nat_traversal_port != 0 && transport != Transport::Udp {
            return Err("IKEv2: nat_traversal_port requires UDP transport".to_owned());
        }
        let nat_port = if nat_traversal_port != 0 {
            nat_traversal_port
        } else {
            4500
        };
        match transport {
            Transport::Udp => {
                let effective = port.unwrap_or(500);
                port = Some(effective);
                if effective == nat_port {
                    transport = Transport::UdpEncapsulation;
                }
            }
            Transport::UdpEncapsulation | Transport::Tcp => port = Some(port.unwrap_or(4500)),
        }
        let tcp_fallback = field(settings, &["tcp_fallback", "tcpFallback"])
            .and_then(Json::as_bool)
            .unwrap_or(false);
        let tcp_fallback_setting = field(settings, &["tcp_fallback_port", "tcpFallbackPort"])
            .and_then(Json::as_port)
            .unwrap_or(0);
        let tcp_fallback_port = if tcp_fallback {
            if transport == Transport::Tcp {
                return Err("IKEv2: tcp_fallback requires UDP transport".to_owned());
            }
            if tcp_fallback_setting != 0 {
                tcp_fallback_setting
            } else {
                4500
            }
        } else {
            if tcp_fallback_setting != 0 {
                return Err("IKEv2: tcp_fallback_port requires tcp_fallback".to_owned());
            }
            0
        };

        let psk = string(settings, &["pre_shared_key", "preSharedKey", "psk"])
            .unwrap_or_default()
            .into_bytes();
        let username = string(settings, &["username"]).unwrap_or_default();
        let password = string(settings, &["password"]).unwrap_or_default();
        let server_ca = config_material(
            settings,
            &["certificate"],
            &["certificate_path", "certificatePath"],
            "certificate",
        )?;
        let client_certificate = config_material(
            settings,
            &["client_certificate", "clientCertificate"],
            &["client_certificate_path", "clientCertificatePath"],
            "client_certificate",
        )?;
        let client_key = config_material(
            settings,
            &["client_key", "clientKey"],
            &["client_key_path", "clientKeyPath"],
            "client_key",
        )?;
        let eap_tls_node = match settings.get("eap_tls") {
            None | Some(Json::Null) => None,
            Some(node @ Json::Obj(_)) => Some(node),
            Some(_) => return Err("IKEv2: `eap_tls` is not an object".to_owned()),
        };
        let uses_mschap = !username.is_empty() || !password.is_empty();
        let uses_certificate = client_certificate
            .as_ref()
            .is_some_and(|value| !value.is_empty())
            || client_key.as_ref().is_some_and(|value| !value.is_empty());
        let uses_eap_tls = eap_tls_node.is_some();
        let methods = usize::from(!psk.is_empty())
            + usize::from(uses_mschap)
            + usize::from(uses_certificate)
            + usize::from(uses_eap_tls);
        if methods != 1 {
            return Err(
                "IKEv2: exactly one client authentication method must be configured".to_owned(),
            );
        }

        let local_id = string(settings, &["local_id", "localId"]).filter(|value| !value.is_empty());
        let remote_id =
            string(settings, &["remote_id", "remoteId"]).filter(|value| !value.is_empty());
        if let Some(ref value) = local_id {
            Identification::from_config(PAYLOAD_IDI, value)
                .map_err(|error| format!("IKEv2: {error}"))?;
        }
        if let Some(ref value) = remote_id {
            Identification::from_config(PAYLOAD_IDR, value)
                .map_err(|error| format!("IKEv2: {error}"))?;
        }
        let mut eap_tls = None;
        let (server_trust, client_credentials, certificate_identity) = if uses_certificate {
            let trust = load_trust(server_ca.as_deref())
                .map_err(|error| format!("IKEv2: load server certificate authority: {error}"))?;
            let credentials = load_credentials(
                client_certificate.as_deref().unwrap_or(&[]),
                client_key.as_deref().unwrap_or(&[]),
                KeyUsageRole::Client,
            )
            .map_err(|error| format!("IKEv2: load client certificate: {error}"))?;
            let identity = credentials
                .local_identity(local_id.as_deref(), None, PAYLOAD_IDI)
                .map_err(|error| {
                    format!("IKEv2: derive client identity from certificate: {error}")
                })?;
            (Some(trust), Some(credentials), Some(identity))
        } else if uses_mschap {
            let trust = load_trust(server_ca.as_deref())
                .map_err(|error| format!("IKEv2: load server certificate authority: {error}"))?;
            EapClient::mschapv2(&username, &password).map_err(|error| format!("IKEv2: {error}"))?;
            (Some(trust), None, None)
        } else if let Some(node) = eap_tls_node {
            let outer_trust = load_trust(server_ca.as_deref())
                .map_err(|error| format!("IKEv2: load server certificate authority: {error}"))?;
            let eap_tls_ca = config_material(
                node,
                &["certificate"],
                &["certificate_path", "certificatePath"],
                "eap_tls.certificate",
            )?;
            let eap_tls_certificate = config_material(
                node,
                &["client_certificate", "clientCertificate"],
                &["client_certificate_path", "clientCertificatePath"],
                "eap_tls.client_certificate",
            )?;
            let eap_tls_key = config_material(
                node,
                &["client_key", "clientKey"],
                &["client_key_path", "clientKeyPath"],
                "eap_tls.client_key",
            )?;
            if eap_tls_certificate.as_ref().is_none_or(Vec::is_empty)
                || eap_tls_key.as_ref().is_none_or(Vec::is_empty)
            {
                return Err("IKEv2: EAP-TLS requires a client certificate and key".to_owned());
            }
            let credentials = load_tls_credentials(
                eap_tls_certificate.as_deref().unwrap_or(&[]),
                eap_tls_key.as_deref().unwrap_or(&[]),
                KeyUsageRole::Client,
            )
            .map_err(|error| format!("IKEv2: load EAP-TLS client certificate: {error}"))?;
            if !credentials.permits_tls_role(KeyUsageRole::Client) {
                return Err(
                    "IKEv2: EAP-TLS client certificate extended key usage does not permit TLS client authentication"
                        .to_owned(),
                );
            }
            let trust = match eap_tls_ca.filter(|value| !value.is_empty()) {
                Some(authority) => load_trust(Some(&authority)).map_err(|error| {
                    format!("IKEv2: load EAP-TLS server certificate authority: {error}")
                })?,
                None => outer_trust.clone(),
            };
            let server_name =
                string(node, &["server_name", "serverName"]).filter(|value| !value.is_empty());
            let server_identity = if let Some(server_name) = server_name {
                if let Ok(address) = server_name.parse::<IpAddr>() {
                    Identification::from_address(PAYLOAD_IDR, address)
                } else {
                    Identification::from_config(PAYLOAD_IDR, &format!("@{server_name}"))
                        .map_err(|error| format!("IKEv2: parse EAP-TLS server name: {error}"))?
                }
            } else if let Some(remote_id) = remote_id.as_deref() {
                Identification::from_config(PAYLOAD_IDR, remote_id)
                    .map_err(|error| format!("IKEv2: parse remote ID: {error}"))?
            } else if let Ok(address) = server.parse::<IpAddr>() {
                Identification::from_address(PAYLOAD_IDR, address)
            } else {
                Identification::from_config(PAYLOAD_IDR, &format!("@{server}"))
                    .map_err(|error| format!("IKEv2: parse server name: {error}"))?
            };
            let configured_identity = string(node, &["identity"]).unwrap_or_default();
            let (identity, default_initiator) = if configured_identity.is_empty() {
                let initiator = credentials
                    .local_identity(None, None, PAYLOAD_IDI)
                    .map_err(|error| {
                        format!("IKEv2: derive EAP-TLS identity from certificate: {error}")
                    })?;
                (initiator.text().into_bytes(), initiator)
            } else {
                if configured_identity.len() > EAP_MAXIMUM_IDENTITY_LENGTH {
                    return Err("IKEv2: EAP-TLS identity exceeds 256 bytes".to_owned());
                }
                (
                    configured_identity.as_bytes().to_vec(),
                    Identification::eap_initiator(&configured_identity),
                )
            };
            eap_tls = Some(EapTlsClientConfig {
                credentials,
                trust,
                server_identity,
                identity,
                default_initiator,
            });
            (Some(outer_trust), None, None)
        } else {
            (None, None, None)
        };

        let mtu = field(settings, &["mtu"])
            .and_then(Json::as_u32)
            .unwrap_or(0);
        let mtu = if mtu == 0 { DEFAULT_MTU } else { mtu as usize };
        let dpd_interval = duration(settings, &["dpd_interval", "dpdInterval"])?
            .filter(|value| !value.is_zero())
            .unwrap_or(DEFAULT_DPD_INTERVAL);
        let ike_lifetime = duration(settings, &["ike_lifetime", "ikeLifetime"])?
            .filter(|value| !value.is_zero())
            .unwrap_or(DEFAULT_IKE_LIFETIME);
        let child_lifetime = duration(settings, &["child_lifetime", "childLifetime"])?
            .filter(|value| !value.is_zero())
            .unwrap_or(DEFAULT_CHILD_LIFETIME);
        let ike_proposals = string_list(settings, &["ike_proposals", "ikeProposals"])?;
        let esp_proposals = string_list(settings, &["esp_proposals", "espProposals"])?;
        let post_quantum = string(settings, &["post_quantum", "postQuantum"]).unwrap_or_default();
        Policy::new(&ike_proposals, &esp_proposals, &post_quantum)
            .map_err(|error| format!("IKEv2: {error}"))?;

        Ok(Self {
            server,
            server_port: port,
            transport,
            nat_traversal_port: nat_port,
            tcp_fallback,
            tcp_fallback_port,
            local_id,
            remote_id,
            psk,
            username,
            password,
            server_trust,
            client_credentials,
            certificate_identity,
            eap_tls,
            mtu,
            dpd_interval,
            ike_lifetime,
            child_lifetime,
            ike_proposals,
            esp_proposals,
            post_quantum,
        })
    }
}

pub(crate) fn refusal(settings: Option<&Json>) -> Option<String> {
    let Some(settings) = settings else {
        return Some("IKEv2 outbound has no settings".to_owned());
    };
    ClientConfig::parse(settings)
        .err()
        .map(|reason| format!("IKEv2 outbound: {reason}"))
}

struct Link {
    kind: LinkKind,
    local: SocketAddr,
    peer: SocketAddr,
    buffer: Vec<u8>,
    read_timeout: Option<Duration>,
}

enum LinkKind {
    Udp {
        socket: UdpSocket,
        encapsulated: bool,
        batch: UdpReceiveBatch,
    },
    Tcp {
        stream: TcpStream,
        pending: Vec<u8>,
    },
}

enum Incoming {
    Ike(Vec<u8>),
    Esp(Vec<u8>),
}

struct UdpReceiveBatch {
    #[cfg(target_os = "linux")]
    slots: Vec<Vec<u8>>,
    #[cfg(target_os = "linux")]
    iovecs: Vec<libc::iovec>,
    #[cfg(target_os = "linux")]
    headers: Vec<libc::mmsghdr>,
    #[cfg(target_os = "linux")]
    names: Vec<libc::sockaddr_storage>,
    #[cfg(target_os = "linux")]
    pending: VecDeque<Incoming>,
    #[cfg(not(target_os = "linux"))]
    _private: (),
}

impl UdpReceiveBatch {
    fn new() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self {
                slots: (0..UDP_RECV_BATCH).map(|_| vec![0u8; UDP_SLOT]).collect(),
                iovecs: (0..UDP_RECV_BATCH)
                    .map(|_| libc::iovec {
                        iov_base: std::ptr::null_mut(),
                        iov_len: 0,
                    })
                    .collect(),
                headers: (0..UDP_RECV_BATCH)
                    .map(|_| libc::mmsghdr {
                        msg_hdr: libc::msghdr {
                            msg_name: std::ptr::null_mut(),
                            msg_namelen: 0,
                            msg_iov: std::ptr::null_mut(),
                            msg_iovlen: 0,
                            msg_control: std::ptr::null_mut(),
                            msg_controllen: 0,
                            msg_flags: 0,
                        },
                        msg_len: 0,
                    })
                    .collect(),
                names: (0..UDP_RECV_BATCH)
                    .map(|_| unsafe { std::mem::zeroed() })
                    .collect(),
                pending: VecDeque::new(),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self { _private: () }
        }
    }

    #[cfg(target_os = "linux")]
    fn recv(
        &mut self,
        socket: &UdpSocket,
        _buffer: &mut [u8],
        encapsulated: bool,
    ) -> io::Result<Option<Incoming>> {
        use std::os::fd::AsRawFd as _;
        if let Some(message) = self.pending.pop_front() {
            return Ok(Some(message));
        }
        let room = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        for at in 0..UDP_RECV_BATCH {
            self.iovecs[at] = libc::iovec {
                iov_base: self.slots[at].as_mut_ptr().cast(),
                iov_len: UDP_SLOT,
            };
            self.headers[at].msg_hdr = libc::msghdr {
                msg_name: (&raw mut self.names[at]).cast(),
                msg_namelen: room,
                msg_iov: (&raw mut self.iovecs[at]).cast(),
                msg_iovlen: 1,
                msg_control: std::ptr::null_mut(),
                msg_controllen: 0,
                msg_flags: 0,
            };
            self.headers[at].msg_len = 0;
        }
        // SAFETY: every header names a slot, an iovec and a name in `self`, all of which outlive the call, and the kernel writes each slot only as far as the datagram it read.
        let got = unsafe {
            libc::recvmmsg(
                socket.as_raw_fd(),
                self.headers.as_mut_ptr(),
                UDP_RECV_BATCH as libc::c_uint,
                libc::MSG_WAITFORONE as libc::c_int,
                std::ptr::null_mut(),
            )
        };
        if got < 0 {
            return Err(io::Error::last_os_error());
        }
        let got = usize::try_from(got).unwrap_or(0).min(UDP_RECV_BATCH);
        for at in 0..got {
            if self.headers[at].msg_hdr.msg_flags & libc::MSG_TRUNC != 0 {
                continue;
            }
            let len = usize::try_from(self.headers[at].msg_len)
                .unwrap_or(0)
                .min(UDP_SLOT);
            if let Some(message) = classify(&self.slots[at][..len], encapsulated) {
                self.pending.push_back(message);
            }
        }
        Ok(self.pending.pop_front())
    }

    #[cfg(not(target_os = "linux"))]
    fn recv(
        &mut self,
        socket: &UdpSocket,
        buffer: &mut [u8],
        encapsulated: bool,
    ) -> io::Result<Option<Incoming>> {
        let _ = self;
        let length = socket.recv(buffer)?;
        Ok(classify(&buffer[..length], encapsulated))
    }
}

impl Link {
    fn connect_udp(peer: SocketAddr, encapsulated: bool) -> Result<Self, String> {
        let bind = if peer.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(bind).map_err(|error| format!("IKEv2: bind UDP: {error}"))?;
        widen_udp(&socket);
        socket
            .connect(peer)
            .map_err(|error| format!("IKEv2: connect UDP: {error}"))?;
        let local = socket
            .local_addr()
            .map_err(|error| format!("IKEv2: UDP local address: {error}"))?;
        Ok(Self {
            kind: LinkKind::Udp {
                socket,
                encapsulated,
                batch: UdpReceiveBatch::new(),
            },
            local,
            peer,
            buffer: vec![0u8; 65536],
            read_timeout: None,
        })
    }

    fn connect_tcp(peer: SocketAddr) -> Result<Self, String> {
        let stream = TcpStream::connect_timeout(&peer, Duration::from_secs(10))
            .map_err(|error| format!("IKEv2: connect TCP: {error}"))?;
        let _ = stream.set_nodelay(true);
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .map_err(|error| format!("IKEv2: TCP write timeout: {error}"))?;
        let mut stream = stream;
        stream
            .write_all(b"IKETCP")
            .map_err(|error| format!("IKEv2: write IKE TCP stream prefix: {error}"))?;
        let local = stream
            .local_addr()
            .map_err(|error| format!("IKEv2: TCP local address: {error}"))?;
        Ok(Self {
            kind: LinkKind::Tcp {
                stream,
                pending: Vec::new(),
            },
            local,
            peer,
            buffer: vec![0u8; 65536],
            read_timeout: None,
        })
    }

    fn is_datagram(&self) -> bool {
        matches!(self.kind, LinkKind::Udp { .. })
    }

    fn encapsulated(&self) -> bool {
        matches!(
            self.kind,
            LinkKind::Udp {
                encapsulated: true,
                ..
            } | LinkKind::Tcp { .. }
        )
    }

    fn float_to_nat(&mut self, port: u16) -> Result<(), String> {
        let peer = SocketAddr::new(self.peer.ip(), port);
        let mut next = Self::connect_udp(peer, true)?;
        next.peer = peer;
        *self = next;
        Ok(())
    }

    fn send_ike(&mut self, packet: &[u8]) -> Result<(), String> {
        match &mut self.kind {
            LinkKind::Udp {
                socket,
                encapsulated,
                ..
            } => {
                if *encapsulated {
                    let mut frame = Vec::with_capacity(4 + packet.len());
                    frame.extend_from_slice(&[0u8; 4]);
                    frame.extend_from_slice(packet);
                    socket
                        .send(&frame)
                        .map(|_| ())
                        .map_err(|error| format!("IKEv2: write UDP IKE: {error}"))
                } else {
                    socket
                        .send(packet)
                        .map(|_| ())
                        .map_err(|error| format!("IKEv2: write UDP IKE: {error}"))
                }
            }
            LinkKind::Tcp { stream, .. } => {
                let length = 2 + 4 + packet.len();
                if length > usize::from(u16::MAX) {
                    return Err(format!("IKE TCP frame exceeds maximum length: {length}"));
                }
                let mut frame = Vec::with_capacity(length);
                frame.extend_from_slice(&(length as u16).to_be_bytes());
                frame.extend_from_slice(&[0u8; 4]);
                frame.extend_from_slice(packet);
                stream
                    .write_all(&frame)
                    .map_err(|error| format!("IKEv2: write TCP IKE: {error}"))
            }
        }
    }

    fn send_esp(&mut self, packet: &[u8]) -> Result<(), String> {
        match &mut self.kind {
            LinkKind::Udp { socket, .. } => socket
                .send(packet)
                .map(|_| ())
                .map_err(|error| format!("IKEv2: write UDP ESP: {error}")),
            LinkKind::Tcp { stream, .. } => {
                let length = 2 + packet.len();
                if length > usize::from(u16::MAX) {
                    return Err(format!("ESP TCP frame exceeds maximum length: {length}"));
                }
                let mut frame = Vec::with_capacity(length);
                frame.extend_from_slice(&(length as u16).to_be_bytes());
                frame.extend_from_slice(packet);
                stream
                    .write_all(&frame)
                    .map_err(|error| format!("IKEv2: write TCP ESP: {error}"))
            }
        }
    }

    fn send_esp_batch(&mut self, packets: &[Vec<u8>]) -> Result<(), String> {
        if packets.is_empty() {
            return Ok(());
        }
        if matches!(self.kind, LinkKind::Tcp { .. }) {
            for packet in packets {
                self.send_esp(packet)?;
            }
            return Ok(());
        }
        let LinkKind::Udp { socket, .. } = &mut self.kind else {
            unreachable!();
        };
        for chunk in packets.chunks(UDP_SEND_BATCH) {
            send_udp_batch(socket, chunk)
                .map_err(|error| format!("IKEv2: write UDP ESP: {error}"))?;
        }
        Ok(())
    }

    fn send_keepalive(&mut self) -> Result<(), String> {
        match &mut self.kind {
            LinkKind::Udp {
                socket,
                encapsulated: true,
                ..
            } => socket
                .send(&[KEEPALIVE_BYTE])
                .map(|_| ())
                .map_err(|error| format!("IKEv2: write NAT keepalive: {error}")),
            _ => Ok(()),
        }
    }

    fn recv(&mut self, timeout: Duration) -> Result<Option<Incoming>, String> {
        if self.read_timeout != Some(timeout) {
            match &self.kind {
                LinkKind::Udp { socket, .. } => socket
                    .set_read_timeout(Some(timeout))
                    .map_err(|error| format!("IKEv2: UDP read timeout: {error}"))?,
                LinkKind::Tcp { stream, .. } => stream
                    .set_read_timeout(Some(timeout))
                    .map_err(|error| format!("IKEv2: TCP read timeout: {error}"))?,
            }
            self.read_timeout = Some(timeout);
        }
        let Self { kind, buffer, .. } = self;
        match kind {
            LinkKind::Udp {
                socket,
                encapsulated,
                batch,
            } => loop {
                match batch.recv(socket, buffer.as_mut_slice(), *encapsulated) {
                    Ok(message) => return Ok(message),
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                    {
                        return Ok(None);
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => {
                        return Err(format!("IKEv2: read UDP: {error}"));
                    }
                }
            },
            LinkKind::Tcp { stream, pending } => loop {
                if pending.len() >= 2 {
                    let total = usize::from(u16::from_be_bytes([pending[0], pending[1]]));
                    if total <= 2 {
                        return Err(format!("invalid IKE TCP frame length: {total}"));
                    }
                    if pending.len() >= total {
                        let frame: Vec<u8> = pending[2..total].to_vec();
                        pending.drain(..total);
                        if let Some(message) = classify(&frame, true) {
                            return Ok(Some(message));
                        }
                        continue;
                    }
                }
                match stream.read(buffer.as_mut_slice()) {
                    Ok(0) => return Err("IKEv2: TCP connection closed".to_owned()),
                    Ok(length) => pending.extend_from_slice(&buffer[..length]),
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                    {
                        return Ok(None);
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => return Err(format!("IKEv2: read TCP: {error}")),
                }
            },
        }
    }
}

#[cfg(target_os = "linux")]
fn send_udp_batch(socket: &UdpSocket, packets: &[Vec<u8>]) -> io::Result<()> {
    use std::os::fd::AsRawFd as _;
    let mut iovecs: [libc::iovec; UDP_SEND_BATCH] = std::array::from_fn(|_| libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    });
    // SAFETY: a zeroed `mmsghdr` is the empty header the loop fills below.
    let mut headers: [libc::mmsghdr; UDP_SEND_BATCH] =
        std::array::from_fn(|_| unsafe { std::mem::zeroed() });
    for (at, packet) in packets.iter().enumerate() {
        iovecs[at] = libc::iovec {
            iov_base: packet.as_ptr().cast_mut().cast(),
            iov_len: packet.len(),
        };
        headers[at].msg_hdr = libc::msghdr {
            msg_name: std::ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: (&raw mut iovecs[at]).cast(),
            msg_iovlen: 1,
            msg_control: std::ptr::null_mut(),
            msg_controllen: 0,
            msg_flags: 0,
        };
    }
    let mut done = 0;
    while done < packets.len() {
        // SAFETY: each header names its own iovec and packet, and the socket is connected.
        let sent = unsafe {
            libc::sendmmsg(
                socket.as_raw_fd(),
                headers[done..].as_mut_ptr(),
                (packets.len() - done) as libc::c_uint,
                0,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        if sent == 0 {
            break;
        }
        done += usize::try_from(sent).unwrap_or(0);
    }
    for packet in &packets[done..] {
        socket.send(packet)?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn send_udp_batch(socket: &UdpSocket, packets: &[Vec<u8>]) -> io::Result<()> {
    for packet in packets {
        socket.send(packet)?;
    }
    Ok(())
}

fn classify(data: &[u8], encapsulated: bool) -> Option<Incoming> {
    if encapsulated {
        if data.len() == 1 && data[0] == KEEPALIVE_BYTE {
            return None;
        }
        if data.len() >= 4 && data[..4] == [0, 0, 0, 0] {
            if data.len() < 4 + IKE_HEADER_LEN {
                return None;
            }
            return Some(Incoming::Ike(data[4..].to_vec()));
        }
        if data.len() < 8 {
            return None;
        }
        Some(Incoming::Esp(data.to_vec()))
    } else {
        if data.len() < IKE_HEADER_LEN {
            return None;
        }
        Some(Incoming::Ike(data.to_vec()))
    }
}

#[derive(Debug)]
enum HandshakeError {
    Transport(String),
    Protocol(String),
}

impl HandshakeError {
    fn transport(message: impl Into<String>) -> Self {
        Self::Transport(message.into())
    }

    fn protocol(message: impl Into<String>) -> Self {
        Self::Protocol(message.into())
    }
}

impl std::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(message) | Self::Protocol(message) => f.write_str(message),
        }
    }
}

impl From<String> for HandshakeError {
    fn from(value: String) -> Self {
        Self::Protocol(value)
    }
}

struct Retransmit {
    delays: Vec<Duration>,
    attempt: usize,
    deadline: Instant,
}

impl Retransmit {
    fn new(delays: &[Duration], now: Instant) -> Self {
        Self {
            delays: delays.to_vec(),
            attempt: 0,
            deadline: now + delays[0],
        }
    }

    fn due(&mut self, now: Instant) -> Result<bool, ()> {
        if now < self.deadline {
            return Ok(false);
        }
        self.attempt += 1;
        if self.attempt >= self.delays.len() {
            return Err(());
        }
        self.deadline = now + self.delays[self.attempt];
        Ok(true)
    }
}

struct StagedIke {
    initiator_spi: u64,
    responder_spi: u64,
    keys: IkeKeys,
    cipher: IkeSkCipher,
    local_is_initiator: bool,
}

#[allow(clippy::struct_excessive_bools)]
struct Established {
    link: Link,
    cipher: IkeSkCipher,
    ike_keys: IkeKeys,
    esp: EspSa,
    child_suite: ChildSuite,
    initiator_spi: u64,
    responder_spi: u64,
    local_is_initiator: bool,
    local_selectors: Vec<TrafficSelector>,
    peer_selectors: Vec<TrafficSelector>,
    configuration: TunnelConfiguration,
    local_behind_nat: bool,
    mobike: bool,
    fragmentation: bool,
    reassembly: Reassembly,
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
}

impl Established {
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
            fragment_size(self.link.peer.ip(), self.link.is_datagram())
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
            fragment_size(self.link.peer.ip(), self.link.is_datagram())
        } else {
            0
        };
        protect_many(header, payloads, &mut self.cipher, size)
    }

    fn send_rekey_error(&mut self, request: Header, kind: u16) -> Result<(), String> {
        let payloads = [(PAYLOAD_NOTIFY, notify(kind, &[]))];
        let packets = self.protect_response(request, &payloads)?;
        for packet in &packets {
            self.link.send_ike(packet)?;
        }
        Ok(())
    }

    fn send_rekey_notify(&mut self, request: Header, body: Vec<u8>) -> Result<(), String> {
        let payloads = [(PAYLOAD_NOTIFY, body)];
        let packets = self.protect_response(request, &payloads)?;
        for packet in &packets {
            self.link.send_ike(packet)?;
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
            rekey.payloads(&self.local_selectors, &self.peer_selectors)?
        };
        let exchange = match step {
            RekeyStep::Create => EXCHANGE_CREATE_CHILD_SA,
            RekeyStep::Followup => EXCHANGE_FOLLOWUP_KE,
            RekeyStep::Delete => EXCHANGE_INFORMATIONAL,
        };
        let flags = self.request_flags();
        let packets = self.protect_message(exchange, flags, message_id, &payloads)?;
        for packet in &packets {
            self.link.send_ike(packet)?;
        }
        let delay = delays.first().copied().unwrap_or(DEFAULT_RETRANSMIT);
        let rekey = self.pending_rekey.as_mut().ok_or("missing pending rekey")?;
        rekey.packets = packets;
        rekey.deadline = now + delay;
        rekey.attempt = 0;
        Ok(())
    }

    fn complete_pending(&mut self, delays: &[Duration]) -> Result<(), String> {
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
                self.send_pending_step(delays)?;
            }
            RekeyKind::Ike => {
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
                let payloads = rekey.payloads(&self.local_selectors, &self.peer_selectors)?;
                let flags = self.request_flags();
                let packets = self.protect_message(
                    EXCHANGE_INFORMATIONAL,
                    flags,
                    rekey.message_id,
                    &payloads,
                )?;
                for packet in &packets {
                    let _ = self.link.send_ike(packet);
                }
                self.initiator_spi = new_initiator;
                self.responder_spi = new_responder;
                self.local_is_initiator = true;
                self.cipher = cipher;
                self.ike_keys = keys;
                self.next_local_message_id = 0;
                self.reassembly = Reassembly::default();
                let (soft, hard) = lifetime_window(now, self.ike_lifetime);
                self.ike_soft_at = soft;
                self.ike_hard_at = hard;
                self.ike_rekey_retry_at = None;
            }
        }
        Ok(())
    }

    fn complete_incoming(&mut self, incoming: &IncomingRekey) -> Result<(), String> {
        let now = Instant::now();
        let material = incoming
            .chain
            .key_material(&incoming.initiator_nonce, &incoming.responder_nonce);
        match incoming.kind {
            RekeyKind::Child => {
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
                    local_is_initiator: false,
                });
                self.ike_rekey_retry_at = None;
            }
        }
        self.incoming_rekey = None;
        Ok(())
    }

    fn apply_staged(&mut self) {
        let Some(staged) = self.staged_ike.take() else {
            return;
        };
        self.initiator_spi = staged.initiator_spi;
        self.responder_spi = staged.responder_spi;
        self.local_is_initiator = staged.local_is_initiator;
        self.cipher = staged.cipher;
        self.ike_keys = staged.keys;
        self.next_local_message_id = 0;
        self.reassembly = Reassembly::default();
        let (soft, hard) = lifetime_window(Instant::now(), self.ike_lifetime);
        self.ike_soft_at = soft;
        self.ike_hard_at = hard;
    }

    fn handle_rekey_response(
        &mut self,
        payloads: &[(u8, Vec<u8>)],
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
                self.complete_pending(delays)?;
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
            self.complete_pending(delays)?;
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
    ) -> Result<(), String> {
        if self.pending_rekey.is_some()
            || self.incoming_rekey.is_some()
            || self.staged_ike.is_some()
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
                if validate_selector_selection(initiator_ts, &self.peer_selectors).is_err()
                    || validate_selector_selection(&self.peer_selectors, initiator_ts).is_err()
                    || validate_selector_selection(responder_ts, &self.local_selectors).is_err()
                    || validate_selector_selection(&self.local_selectors, responder_ts).is_err()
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
                    marshal_traffic_selectors(PAYLOAD_TSI, &self.peer_selectors),
                ));
                reply.push((
                    PAYLOAD_TSR,
                    marshal_traffic_selectors(PAYLOAD_TSR, &self.local_selectors),
                ));
                if let Some(link) = chain.link_notification() {
                    reply.push(link);
                }
                let packets = self.protect_response(request, &reply)?;
                for packet in &packets {
                    self.link.send_ike(packet)?;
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
                    self.complete_incoming(&incoming)?;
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
                    self.link.send_ike(packet)?;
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
                    self.complete_incoming(&incoming)?;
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
    ) -> Result<(), String> {
        let Some(incoming) = self.incoming_rekey.as_ref() else {
            return self.send_rekey_error(request, NOTIFY_STATE_NOT_FOUND);
        };
        if request.message_id == incoming.last_message_id {
            let packets = incoming.last_response.clone();
            for packet in &packets {
                let _ = self.link.send_ike(packet);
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
            self.link.send_ike(packet)?;
        }
        if done {
            let incoming = self.incoming_rekey.take().ok_or("missing incoming rekey")?;
            self.complete_incoming(&incoming)?;
        }
        Ok(())
    }
}

fn primary_dh_group(policy: &Policy) -> Result<u16, String> {
    policy
        .ike
        .first()
        .and_then(|proposal| {
            proposal
                .transforms
                .iter()
                .find(|transform| transform.kind == TRANSFORM_DH)
        })
        .map(|transform| transform.id)
        .ok_or_else(|| "IKEv2 proposal has no key exchange method".to_owned())
}

fn offers_dh_group(policy: &Policy, group: u16) -> bool {
    policy.ike.iter().any(|proposal| {
        proposal
            .transforms
            .iter()
            .any(|transform| transform.kind == TRANSFORM_DH && transform.id == group)
    })
}

#[allow(clippy::too_many_arguments)]
fn exchange_auth_message(
    link: &mut Link,
    cipher: &mut IkeSkCipher,
    header: Header,
    payloads: &[(u8, Vec<u8>)],
    delays: &[Duration],
    started: Instant,
    fragmentation_enabled: bool,
    reassembly: &mut Reassembly,
) -> Result<Protected, HandshakeError> {
    let packets = protect_many(
        header,
        payloads,
        cipher,
        if fragmentation_enabled {
            fragment_size(link.peer.ip(), link.is_datagram())
        } else {
            0
        },
    )?;
    for packet in &packets {
        link.send_ike(packet).map_err(HandshakeError::transport)?;
    }
    let mut retransmit = Retransmit::new(delays, Instant::now());
    loop {
        if started.elapsed() >= HANDSHAKE_TIMEOUT {
            return Err(HandshakeError::transport("IKEv2 handshake timed out"));
        }
        let now = Instant::now();
        match retransmit.due(now) {
            Err(()) => {
                return Err(HandshakeError::transport(
                    "IKEv2 request retransmission limit exceeded",
                ));
            }
            Ok(true) => {
                if link.is_datagram() {
                    for packet in &packets {
                        let _ = link.send_ike(packet);
                    }
                }
            }
            Ok(false) => {}
        }
        let wait = retransmit
            .deadline
            .saturating_duration_since(now)
            .min(HANDSHAKE_READ_TIMEOUT);
        match link.recv(wait).map_err(HandshakeError::transport)? {
            Some(Incoming::Ike(packet)) => {
                let Ok(incoming_header) = Header::parse(&packet) else {
                    continue;
                };
                if incoming_header.exchange != EXCHANGE_AUTH
                    || !incoming_header.is_response()
                    || incoming_header.initiator_spi != header.initiator_spi
                    || incoming_header.responder_spi != header.responder_spi
                    || incoming_header.message_id != header.message_id
                {
                    continue;
                }
                if let Ok(Some(message)) =
                    open_message(&packet, cipher, fragmentation_enabled, reassembly)
                {
                    return Ok(message);
                }
            }
            Some(Incoming::Esp(_)) | None => {}
        }
    }
}

fn send_authentication_failed(
    link: &mut Link,
    cipher: &mut IkeSkCipher,
    initiator_spi: u64,
    responder_spi: u64,
    message_id: u32,
) {
    let header = Header {
        initiator_spi,
        responder_spi,
        next_payload: 0,
        exchange: EXCHANGE_INFORMATIONAL,
        flags: FLAG_INITIATOR,
        message_id,
    };
    if let Ok(abandon) = super::session::protect(
        header,
        &[(PAYLOAD_NOTIFY, notify(NOTIFY_AUTHENTICATION_FAILED, &[]))],
        cipher,
    ) {
        let _ = link.send_ike(&abandon);
    }
}

#[allow(clippy::too_many_lines)]
fn handshake(
    config: &ClientConfig,
    policy: &Policy,
    peer: SocketAddr,
    transport: Transport,
    delays: &[Duration],
) -> Result<Established, HandshakeError> {
    let mut link = match transport {
        Transport::Udp => Link::connect_udp(peer, false).map_err(HandshakeError::transport)?,
        Transport::UdpEncapsulation => {
            Link::connect_udp(peer, true).map_err(HandshakeError::transport)?
        }
        Transport::Tcp => Link::connect_tcp(peer).map_err(HandshakeError::transport)?,
    };
    let started = Instant::now();
    let local_identity = if let Some(identity) = &config.certificate_identity {
        identity.clone()
    } else if let Some(value) = &config.local_id {
        Identification::from_config(PAYLOAD_IDI, value)?
    } else if let Some(eap_tls) = &config.eap_tls {
        eap_tls.default_initiator.clone()
    } else if config.uses_mschap() {
        Identification::eap_initiator(&config.username)
    } else {
        Identification::random_key_id()
    };
    let remote_identity = match &config.remote_id {
        Some(value) => Some(Identification::from_config(PAYLOAD_IDR, value)?),
        None => None,
    };
    let initiator_spi = generate_ike_spi();
    let initiator_nonce = generate_nonce();
    let mut group = primary_dh_group(policy)?;
    let mut dh = DhExchange::generate(group)?;
    let mut cookie: Option<Vec<u8>> = None;
    let mut init_retries = 0usize;
    let offered_ike = policy.ike_offer(0);
    let init_nat = nat_notifications(initiator_spi, 0, link.local, link.peer, link.is_datagram())?;

    let (init_request, init_response_raw, response_payloads, selection, mut ike_keys, framed) = loop {
        let request = build_sa_init_request(
            policy,
            initiator_spi,
            &initiator_nonce,
            &dh,
            cookie.as_deref(),
            &init_nat,
            config.client_credentials.is_some() || config.uses_eap(),
        );
        link.send_ike(&request).map_err(HandshakeError::transport)?;
        let mut retransmit = Retransmit::new(delays, Instant::now());
        let response = loop {
            if started.elapsed() >= HANDSHAKE_TIMEOUT {
                return Err(HandshakeError::transport("IKEv2 handshake timed out"));
            }
            let now = Instant::now();
            match retransmit.due(now) {
                Err(()) => {
                    return Err(HandshakeError::transport(
                        "IKEv2 request retransmission limit exceeded",
                    ));
                }
                Ok(true) => {
                    if link.is_datagram() {
                        let _ = link.send_ike(&request);
                    }
                }
                Ok(false) => {}
            }
            let wait = retransmit
                .deadline
                .saturating_duration_since(now)
                .min(HANDSHAKE_READ_TIMEOUT);
            match link.recv(wait).map_err(HandshakeError::transport)? {
                Some(Incoming::Ike(packet)) => {
                    let Ok(header) = Header::parse(&packet) else {
                        continue;
                    };
                    if header.exchange != EXCHANGE_SA_INIT
                        || !header.is_response()
                        || header.initiator_spi != initiator_spi
                        || header.message_id != 0
                    {
                        continue;
                    }
                    let Ok(message) = ParsedMessage::parse(&packet) else {
                        continue;
                    };
                    break message;
                }
                Some(Incoming::Esp(_)) | None => {}
            }
        };
        let header = Header::parse(&response.raw)?;
        let init = extract_init(&response.payloads)?;
        if init.cookie.is_some() || init.invalid_ke.is_some() {
            if init.cookie.is_some() && init.invalid_ke.is_some() {
                return Err(HandshakeError::protocol(
                    "IKE_SA_INIT response combines COOKIE and INVALID_KE_PAYLOAD",
                ));
            }
            init_retries += 1;
            if init_retries > 5 {
                return Err(HandshakeError::protocol("IKE_SA_INIT retry limit exceeded"));
            }
            if let Some(new_cookie) = init.cookie {
                cookie = Some(new_cookie);
            } else if let Some(requested) = init.invalid_ke {
                if !offers_dh_group(policy, requested) {
                    return Err(HandshakeError::protocol(format!(
                        "peer requested key exchange method {requested} which was not offered"
                    )));
                }
                group = requested;
                dh = DhExchange::generate(group)?;
            }
            continue;
        }
        if let Some(error) = init.error {
            return Err(HandshakeError::protocol(notification_error(error)));
        }
        if header.responder_spi == 0 {
            return Err(HandshakeError::protocol(
                "IKE_SA_INIT response has a zero responder SPI",
            ));
        }
        if init.sa.is_none() || init.ke.is_none() || init.nonce.is_none() {
            return Err(HandshakeError::protocol(
                "IKE_SA_INIT response is missing SA, KE, or nonce",
            ));
        }
        if link.is_datagram() && !(init.nat_source && init.nat_destination) {
            return Err(HandshakeError::protocol(
                "peer does not support NAT traversal, which is required for UDP encapsulation",
            ));
        }
        let selection = verify_ike_selection(&offered_ike, &init)?;
        let Suite::Ike(ref suite) = selection.suite else {
            return Err(HandshakeError::protocol(
                "selected suite is not an IKE suite",
            ));
        };
        if suite.dh != group {
            return Err(HandshakeError::protocol(format!(
                "selected key exchange method {} does not match generated group {group}",
                suite.dh
            )));
        }
        if !suite.additional.is_empty() && !init.intermediate {
            return Err(HandshakeError::protocol(
                "peer selected IKE_INTERMEDIATE key exchange without acknowledging it",
            ));
        }
        let (response_group, response_public) = init.ke.as_ref().unwrap();
        if *response_group != group {
            return Err(HandshakeError::protocol(format!(
                "peer key exchange group {response_group} does not match selected group {group}"
            )));
        }
        let shared = dh.shared_secret(response_public)?;
        let responder_spi = header.responder_spi;
        let responder_nonce = init.nonce.as_ref().unwrap();
        let keys = derive_transport_keys(
            &selection.suite,
            &initiator_nonce,
            responder_nonce,
            &shared,
            initiator_spi,
            responder_spi,
        )?;
        break (
            request,
            response.raw,
            response.payloads,
            selection,
            keys,
            init.fragmentation,
        );
    };
    let Suite::Ike(ref suite) = selection.suite else {
        return Err(HandshakeError::protocol(
            "selected suite is not an IKE suite",
        ));
    };
    let init = extract_init(&response_payloads)?;
    let peer_signature_hashes = init.signature_hashes.clone();
    let responder_spi = Header::parse(&init_response_raw)?.responder_spi;
    let responder_nonce = init
        .nonce
        .ok_or_else(|| HandshakeError::protocol("IKE_SA_INIT response is missing nonce"))?;
    let mut cipher = IkeSkCipher::new(&ike_keys, true)?;
    let mut transcript = IntermediateTranscript::default();
    let mut next_message_id = 1u32;
    let fragmentation_enabled = framed;
    let mut intermediate_reassembly = Reassembly::default();
    for &(kind, method) in &suite.additional {
        let _ = kind;
        let user = KemKey::generate(method)?;
        let (request_payloads, user) = intermediate_request(method, user);
        let request_header = Header {
            initiator_spi,
            responder_spi,
            next_payload: 0,
            exchange: EXCHANGE_INTERMEDIATE,
            flags: FLAG_INITIATOR,
            message_id: next_message_id,
        };
        let packets = protect_many(
            request_header,
            &request_payloads,
            &mut cipher,
            if fragmentation_enabled {
                fragment_size(link.peer.ip(), link.is_datagram())
            } else {
                0
            },
        )?;
        for packet in &packets {
            link.send_ike(packet).map_err(HandshakeError::transport)?;
        }
        let mut retransmit = Retransmit::new(delays, Instant::now());
        let response = loop {
            if started.elapsed() >= HANDSHAKE_TIMEOUT {
                return Err(HandshakeError::transport("IKEv2 handshake timed out"));
            }
            let now = Instant::now();
            match retransmit.due(now) {
                Err(()) => {
                    return Err(HandshakeError::transport(
                        "IKEv2 request retransmission limit exceeded",
                    ));
                }
                Ok(true) => {
                    if link.is_datagram() {
                        for packet in &packets {
                            let _ = link.send_ike(packet);
                        }
                    }
                }
                Ok(false) => {}
            }
            let wait = retransmit
                .deadline
                .saturating_duration_since(now)
                .min(HANDSHAKE_READ_TIMEOUT);
            match link.recv(wait).map_err(HandshakeError::transport)? {
                Some(Incoming::Ike(packet)) => {
                    let Ok(header) = Header::parse(&packet) else {
                        continue;
                    };
                    if header.exchange != EXCHANGE_INTERMEDIATE
                        || !header.is_response()
                        || header.initiator_spi != initiator_spi
                        || header.message_id != next_message_id
                    {
                        continue;
                    }
                    if let Ok(Some(message)) = open_message(
                        &packet,
                        &cipher,
                        fragmentation_enabled,
                        &mut intermediate_reassembly,
                    ) {
                        break (header, message);
                    }
                }
                Some(Incoming::Esp(_)) | None => {}
            }
        };
        let (response_header, protected) = response;
        let intermediate = extract_intermediate(&protected.payloads)?;
        if let Some(error) = intermediate.error {
            return Err(HandshakeError::protocol(notification_error(error)));
        }
        let (peer_method, peer_data) = intermediate
            .ke
            .ok_or_else(|| HandshakeError::protocol("IKE_INTERMEDIATE response is missing KE"))?;
        if peer_method != method {
            return Err(HandshakeError::protocol(format!(
                "IKE_INTERMEDIATE response key exchange method {peer_method} does not match {method}"
            )));
        }
        transcript.accumulate(
            &ike_keys,
            request_header,
            &request_payloads,
            response_header,
            &protected.payloads,
        )?;
        let shared = user.shared_secret(&peer_data)?;
        ike_keys = derive_intermediate_ike_keys(
            &ike_keys,
            &shared,
            &initiator_nonce,
            &responder_nonce,
            initiator_spi,
            responder_spi,
        )?;
        cipher = IkeSkCipher::new(&ike_keys, true)?;
        next_message_id += 1;
    }

    let (destination_matched, _source_matched) = nat_matches(
        initiator_spi,
        responder_spi,
        &response_payloads,
        link.local,
        link.peer,
    )?;
    let local_behind_nat = !destination_matched;
    if link.is_datagram() && !link.encapsulated() {
        link.float_to_nat(config.nat_traversal_port)
            .map_err(HandshakeError::transport)?;
    }
    let authentication_message_id = next_message_id;
    let suffix = transcript.signed_octets_suffix(authentication_message_id);
    let signed = initiator_signed_octets(
        ike_keys.suite.prf,
        &ike_keys.sk_pi,
        &init_request,
        &responder_nonce,
        &local_identity,
        &suffix,
    )?;
    let mut eap_client = if config.uses_mschap() {
        Some(EapClient::mschapv2(&config.username, &config.password)?)
    } else if let Some(eap_tls) = &config.eap_tls {
        Some(EapClient::tls(eap_tls)?)
    } else {
        None
    };
    let (authentication_method, authentication, certificate_chain, certificate_request_hashes) =
        if let Some(credentials) = &config.client_credentials {
            let (method, data) = credentials.sign(
                &signed,
                peer_signature_hashes.as_deref().unwrap_or(&[]),
                peer_signature_hashes.is_some(),
                false,
            )?;
            let hashes = config
                .server_trust
                .as_ref()
                .ok_or_else(|| HandshakeError::protocol("server certificate authority is missing"))?
                .request_hashes();
            (method, data, credentials.chain().to_vec(), Some(hashes))
        } else if config.uses_eap() {
            let hashes = config
                .server_trust
                .as_ref()
                .ok_or_else(|| HandshakeError::protocol("server certificate authority is missing"))?
                .request_hashes();
            (AUTH_SHARED_KEY, Vec::new(), Vec::new(), Some(hashes))
        } else {
            (
                AUTH_SHARED_KEY,
                psk_authentication(ike_keys.suite.prf, &config.psk, &signed)?,
                Vec::new(),
                None,
            )
        };
    let child_spi = generate_child_spi();
    let child_offer = policy.initial_esp_offer(child_spi);
    let offered_selectors = wildcard_selectors();
    let authentication = if config.uses_eap() {
        None
    } else {
        Some(auth_body(authentication_method, authentication))
    };
    let payloads = authentication_payloads(
        policy,
        child_spi,
        &local_identity,
        remote_identity.as_ref(),
        &certificate_chain,
        certificate_request_hashes.as_deref(),
        authentication,
        true,
    );
    let mut local_message_id = authentication_message_id;
    let response_header = Header {
        initiator_spi,
        responder_spi,
        next_payload: 0,
        exchange: EXCHANGE_AUTH,
        flags: FLAG_INITIATOR,
        message_id: local_message_id,
    };
    let mut auth_reassembly = Reassembly::default();
    let protected = exchange_auth_message(
        &mut link,
        &mut cipher,
        response_header,
        &payloads,
        delays,
        started,
        fragmentation_enabled,
        &mut auth_reassembly,
    )?;
    let mut auth = extract_auth(&protected.payloads)?;
    if let Some(error) = auth.error {
        return Err(HandshakeError::protocol(notification_error(error)));
    }
    let authentication_result = if config.client_credentials.is_some() {
        verify_responder_certificate(
            config,
            ike_keys.suite.prf,
            &ike_keys.sk_pr,
            &init_response_raw,
            &initiator_nonce,
            &auth,
            remote_identity.as_ref(),
            &suffix,
            peer_signature_hashes.as_deref(),
            false,
        )
        .map_err(HandshakeError::protocol)
    } else if config.uses_eap() {
        verify_responder_certificate(
            config,
            ike_keys.suite.prf,
            &ike_keys.sk_pr,
            &init_response_raw,
            &initiator_nonce,
            &auth,
            remote_identity.as_ref(),
            &suffix,
            peer_signature_hashes.as_deref(),
            true,
        )
        .map_err(HandshakeError::protocol)
    } else {
        verify_client_auth(
            ike_keys.suite.prf,
            &ike_keys.sk_pr,
            &config.psk,
            &init_response_raw,
            &initiator_nonce,
            &auth,
            remote_identity.as_ref(),
            &suffix,
        )
        .map_err(HandshakeError::protocol)
    };
    let responder_identity = match authentication_result {
        Ok(identity) => identity,
        Err(error) => {
            if !config.uses_eap() {
                send_authentication_failed(
                    &mut link,
                    &mut cipher,
                    initiator_spi,
                    responder_spi,
                    local_message_id + 1,
                );
            }
            return Err(error);
        }
    };
    if let Some(eap) = eap_client.as_mut() {
        loop {
            let Some(eap_request) = auth.eap.as_ref() else {
                return Err(HandshakeError::protocol("IKE_AUTH response is missing EAP"));
            };
            let (reply, complete) = eap.process(eap_request).map_err(|error| {
                HandshakeError::protocol(format!("IKE_AUTH EAP authentication failed: {error}"))
            })?;
            if complete {
                let msk = eap.master_session_key();
                let final_authentication = psk_authentication(ike_keys.suite.prf, msk, &signed)?;
                local_message_id += 1;
                let header = Header {
                    initiator_spi,
                    responder_spi,
                    next_payload: 0,
                    exchange: EXCHANGE_AUTH,
                    flags: FLAG_INITIATOR,
                    message_id: local_message_id,
                };
                let protected = exchange_auth_message(
                    &mut link,
                    &mut cipher,
                    header,
                    &[(
                        PAYLOAD_AUTH,
                        auth_body(AUTH_SHARED_KEY, final_authentication),
                    )],
                    delays,
                    started,
                    fragmentation_enabled,
                    &mut auth_reassembly,
                )?;
                let final_payloads = extract_auth(&protected.payloads)?;
                if let Some(error) = final_payloads.error {
                    return Err(HandshakeError::protocol(notification_error(error)));
                }
                if let Err(error) = verify_responder_shared_key(
                    ike_keys.suite.prf,
                    &ike_keys.sk_pr,
                    msk,
                    &init_response_raw,
                    &initiator_nonce,
                    &responder_identity,
                    &suffix,
                    &final_payloads,
                ) {
                    send_authentication_failed(
                        &mut link,
                        &mut cipher,
                        initiator_spi,
                        responder_spi,
                        local_message_id + 1,
                    );
                    return Err(HandshakeError::protocol(error));
                }
                auth = final_payloads;
                break;
            }
            let Some(reply) = reply else {
                return Err(HandshakeError::protocol(
                    "EAP authentication produced no response",
                ));
            };
            local_message_id += 1;
            let header = Header {
                initiator_spi,
                responder_spi,
                next_payload: 0,
                exchange: EXCHANGE_AUTH,
                flags: FLAG_INITIATOR,
                message_id: local_message_id,
            };
            let protected = exchange_auth_message(
                &mut link,
                &mut cipher,
                header,
                &[(PAYLOAD_EAP, reply.marshal())],
                delays,
                started,
                fragmentation_enabled,
                &mut auth_reassembly,
            )?;
            let next = extract_auth(&protected.payloads)?;
            if let Some(error) = next.error {
                return Err(HandshakeError::protocol(notification_error(error)));
            }
            auth = next;
        }
    }
    let _ = responder_identity;
    if auth.transport_mode {
        return Err(HandshakeError::protocol("peer selected transport mode"));
    }
    let Some(ref proposals) = auth.sa else {
        return Err(HandshakeError::protocol(
            "IKE_AUTH response is missing SA, TSi, TSr, or CP",
        ));
    };
    let Some(ref local_traffic) = auth.tsi else {
        return Err(HandshakeError::protocol(
            "IKE_AUTH response is missing SA, TSi, TSr, or CP",
        ));
    };
    let Some(ref remote_traffic) = auth.tsr else {
        return Err(HandshakeError::protocol(
            "IKE_AUTH response is missing SA, TSi, TSr, or CP",
        ));
    };
    let Some(ref configuration_payload) = auth.configuration else {
        return Err(HandshakeError::protocol(
            "IKE_AUTH response is missing SA, TSi, TSr, or CP",
        ));
    };
    let child_selection = verify_selection(&child_offer, proposals, PROTO_ESP)?;
    validate_selector_selection(&offered_selectors, local_traffic)?;
    validate_selector_selection(&offered_selectors, remote_traffic)?;
    let mut configuration = parse_configuration_reply(configuration_payload, remote_traffic)?;
    let host_targets: Vec<TrafficSelector> = configuration
        .addresses
        .iter()
        .map(|prefix| host_selector(prefix.address))
        .collect();
    let local_selectors = narrow_selectors(local_traffic, &host_targets)?;
    if !has_unrestricted_selectors(&local_selectors) || !has_unrestricted_selectors(remote_traffic)
    {
        return Err(HandshakeError::protocol(
            "negotiated traffic selectors restrict protocols or ports",
        ));
    }
    configuration.remote_address = Some(link.peer.ip());
    let child_keys = derive_child(
        &ike_keys,
        &child_selection.suite,
        &initiator_nonce,
        &responder_nonce,
    )?;
    let esp = make_esp(&child_keys, true, child_spi, child_selection.peer_spi)?;
    let mobike = auth.mobike;
    let Suite::Child(child_suite) = &child_selection.suite else {
        return Err(HandshakeError::protocol("selected child suite is not ESP"));
    };
    let child_suite = child_suite.clone();
    let now = Instant::now();
    let (ike_soft_at, ike_hard_at) = lifetime_window(now, config.ike_lifetime);
    let (child_soft_at, child_hard_at) = lifetime_window(now, config.child_lifetime);

    Ok(Established {
        link,
        cipher,
        ike_keys,
        esp,
        child_suite,
        initiator_spi,
        responder_spi,
        local_is_initiator: true,
        local_selectors,
        peer_selectors: remote_traffic.clone(),
        configuration,
        local_behind_nat,
        mobike,
        fragmentation: fragmentation_enabled,
        reassembly: Reassembly::default(),
        next_local_message_id: local_message_id + 1,
        ike_lifetime: config.ike_lifetime,
        child_lifetime: config.child_lifetime,
        ike_soft_at,
        ike_hard_at,
        child_soft_at,
        child_hard_at,
        ike_rekey_retry_at: None,
        child_rekey_retry_at: None,
        pending_rekey: None,
        incoming_rekey: None,
        staged_ike: None,
    })
}

fn notification_error(code: u16) -> String {
    match code {
        NOTIFY_AUTHENTICATION_FAILED => "peer notification AUTHENTICATION_FAILED".to_owned(),
        NOTIFY_NO_PROPOSAL_CHOSEN => "peer notification NO_PROPOSAL_CHOSEN".to_owned(),
        NOTIFY_TS_UNACCEPTABLE => "peer notification TS_UNACCEPTABLE".to_owned(),
        NOTIFY_FAILED_CP_REQUIRED => "peer notification FAILED_CP_REQUIRED".to_owned(),
        NOTIFY_INVALID_SYNTAX => "peer notification INVALID_SYNTAX".to_owned(),
        NOTIFY_UNSUPPORTED_CRITICAL_PAYLOAD => {
            "peer notification UNSUPPORTED_CRITICAL_PAYLOAD".to_owned()
        }
        NOTIFY_INTERNAL_ADDRESS_FAILURE => "peer notification INTERNAL_ADDRESS_FAILURE".to_owned(),
        NOTIFY_TEMPORARY_FAILURE => "peer notification TEMPORARY_FAILURE".to_owned(),
        NOTIFY_NO_ADDITIONAL_SAS => "peer notification NO_ADDITIONAL_SAS".to_owned(),
        other => format!("peer notification {other}"),
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_responder_certificate(
    config: &ClientConfig,
    prf_id: u16,
    sk_pr: &[u8],
    init_response: &[u8],
    initiator_nonce: &[u8],
    auth: &AuthPayloads,
    expected_remote: Option<&Identification>,
    suffix: &[u8],
    peer_signature_hashes: Option<&[u16]>,
    allow_eap: bool,
) -> Result<Identification, String> {
    if auth.eap.is_some() && !allow_eap {
        return Err("certificate IKE_AUTH response contains EAP".to_owned());
    }
    let Some((method, data)) = auth.authentication.as_ref() else {
        return Err("IKE_AUTH response is missing responder certificate authentication".to_owned());
    };
    if auth.certificates.is_empty() {
        return Err("IKE_AUTH response is missing responder certificate authentication".to_owned());
    }
    let responder_id = auth
        .responder_id
        .clone()
        .ok_or("IKE_AUTH response is missing the responder identity")?;
    if let Some(expected) = expected_remote
        && !equal_identifications(expected, &responder_id)
    {
        return Err("unexpected responder identity".to_owned());
    }
    let trust = config
        .server_trust
        .as_ref()
        .ok_or("server certificate authority is not configured")?;
    let server_name = if expected_remote.is_none() {
        config.server.as_str()
    } else {
        ""
    };
    let verified = verify_peer_certificate(
        &auth.certificates,
        trust,
        &responder_id,
        server_name,
        KeyUsageRole::Server,
    )?;
    let signed = responder_signed_octets(
        prf_id,
        sk_pr,
        init_response,
        initiator_nonce,
        &responder_id,
        suffix,
    )?;
    verified.verify_authentication(&signed, *method, data, peer_signature_hashes.is_some())?;
    Ok(responder_id)
}

fn resolve_destination(config: &ClientConfig) -> Result<SocketAddr, String> {
    let port = config
        .server_port
        .ok_or_else(|| "IKEv2: server has no port".to_owned())?;
    crate::proxy::resolve_endpoint(&config.server, port)
        .ok_or_else(|| format!("IKEv2: cannot resolve server {}", config.server))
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

fn establish(config: &ClientConfig, policy: &Policy) -> Result<Established, String> {
    let destination = resolve_destination(config)?;
    let delays = default_delays();
    let mut attempts: Vec<(Transport, SocketAddr, &[Duration])> = Vec::new();
    match config.transport {
        Transport::Tcp => attempts.push((Transport::Tcp, destination, &delays)),
        other => {
            if config.tcp_fallback {
                let short = &delays[..delays.len().min(TCP_FALLBACK_STAGES)];
                attempts.push((other, destination, short));
                attempts.push((
                    Transport::Tcp,
                    SocketAddr::new(destination.ip(), config.tcp_fallback_port),
                    &delays,
                ));
            } else {
                attempts.push((other, destination, &delays));
            }
        }
    }
    let mut last = String::new();
    for (index, (transport, peer, attempt_delays)) in attempts.iter().enumerate() {
        match handshake(config, policy, *peer, *transport, attempt_delays) {
            Ok(established) => return Ok(established),
            Err(HandshakeError::Transport(error)) => {
                last = error;
                if index + 1 == attempts.len() {
                    return Err(format!("IKEv2 handshake failed: {last}"));
                }
            }
            Err(HandshakeError::Protocol(error)) => {
                return Err(format!("IKEv2 handshake failed: {error}"));
            }
        }
    }
    Err(format!("IKEv2 handshake failed: {last}"))
}

#[allow(clippy::too_many_arguments)]
fn run_client(
    config: &ClientConfig,
    from_tunnel: &mpsc::Receiver<Vec<u8>>,
    packets: mpsc::Receiver<Packet>,
    packets_tx: mpsc::SyncSender<Packet>,
    flows: mpsc::Receiver<ClientFlow>,
    to_tunnel: ToTunnel,
    routes: UdpRoutes,
    stop: &Arc<AtomicBool>,
    ready: &Ready,
) -> Result<(), String> {
    let policy = Policy::new(
        &config.ike_proposals,
        &config.esp_proposals,
        &config.post_quantum,
    )
    .map_err(|error| format!("IKEv2: {error}"))?;
    let mut established = establish(config, &policy)?;
    let addresses: Vec<IpAddr> = established
        .configuration
        .addresses
        .iter()
        .map(|prefix| prefix.address)
        .collect();
    if addresses.is_empty() {
        return Err("IKEv2: the server supplied no tunnel address".to_owned());
    }
    let mut dns = established.configuration.dns.clone();
    if dns.is_empty() {
        dns = DEFAULT_DNS.to_vec();
    }
    let device = Arc::new(crate::wireguard::DeviceConfig {
        secret: [0; 32],
        addresses,
        peers: Vec::new(),
        mtu: config.mtu,
        reserved: [0; 3],
        is_client: Some(true),
        no_kernel_tun: true,
        large_segments: false,
        dns: dns.clone(),
    });
    let dns_servers = dns;
    let stack_config = Arc::clone(&device);
    let stack_to_tunnel = to_tunnel.clone();
    let stack_routes = Arc::clone(&routes);
    std::thread::Builder::new()
        .name("ferrox-ikev2-stack".to_owned())
        .spawn(move || {
            wg_stack::client(
                (*stack_config).clone(),
                stack_to_tunnel,
                packets,
                flows,
                FRONT_HEADROOM,
                stack_config.mtu,
                stack_routes,
                None,
                None,
                None,
            );
        })
        .map_err(|error| format!("IKEv2: cannot start the stack thread: {error}"))?;
    let tunnel = Arc::new(Tunnel {
        config: device,
        tun: to_tunnel,
        routes,
        stop: Arc::clone(stop),
        dns_servers,
        packets: packets_tx,
    });
    {
        let (lock, condvar) = &**ready;
        let mut slot = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *slot = Some(Ok(Arc::clone(&tunnel)));
        condvar.notify_all();
    }
    run_tunnel(
        &mut established,
        from_tunnel,
        &tunnel,
        stop,
        config.dpd_interval,
        &policy,
    )
}

struct PendingDpd {
    message_id: u32,
    packets: Vec<Vec<u8>>,
    retransmit: Retransmit,
}

#[allow(clippy::too_many_lines)]
fn run_tunnel(
    established: &mut Established,
    from_tunnel: &mpsc::Receiver<Vec<u8>>,
    tunnel: &Arc<Tunnel>,
    stop: &Arc<AtomicBool>,
    dpd_interval: Duration,
    policy: &Policy,
) -> Result<(), String> {
    let started = Instant::now();
    let delays = default_delays();
    let mut last_inbound = Duration::ZERO;
    let mut next_keepalive = NAT_KEEPALIVE_INTERVAL;
    let mut pending: Option<PendingDpd> = None;
    while !stop.load(Ordering::Relaxed) {
        let mut outbound = Vec::with_capacity(UDP_SEND_BATCH);
        while let Ok(packet) = from_tunnel.try_recv() {
            let inner = packet
                .get(FRONT_HEADROOM..)
                .ok_or_else(|| "IKEv2: stack packet is shorter than its headroom".to_owned())?;
            let Some(flow) = outbound_inner_flow(inner) else {
                continue;
            };
            if !flow_allowed(
                &established.local_selectors,
                &established.peer_selectors,
                &flow,
            ) {
                continue;
            }
            if let Ok(encrypted) = established.esp.seal(inner) {
                outbound.push(encrypted);
                if outbound.len() == UDP_SEND_BATCH {
                    established.link.send_esp_batch(&outbound)?;
                    outbound.clear();
                }
            }
        }
        established.link.send_esp_batch(&outbound)?;
        match established.link.recv(IO_TICK)? {
            Some(Incoming::Esp(packet)) => {
                if let Ok((inner, at)) = established.esp.open_vec(packet)
                    && let Some(flow) = inner_flow(&inner[at..])
                    && flow_allowed(
                        &established.peer_selectors,
                        &established.local_selectors,
                        &flow,
                    )
                {
                    last_inbound = started.elapsed();
                    let _ = tunnel.packets.try_send(Packet {
                        peer: [0; 32],
                        bytes: Buf::Vec(inner),
                        at,
                    });
                }
            }
            Some(Incoming::Ike(packet)) => {
                let Ok(header) = Header::parse(&packet) else {
                    continue;
                };
                if (header.flags & FLAG_INITIATOR != 0) == established.local_is_initiator {
                    continue;
                }
                if header.is_response() {
                    let matches_rekey = established.pending_rekey.as_ref().is_some_and(|active| {
                        let exchange = match active.step {
                            RekeyStep::Create => EXCHANGE_CREATE_CHILD_SA,
                            RekeyStep::Followup => EXCHANGE_FOLLOWUP_KE,
                            RekeyStep::Delete => EXCHANGE_INFORMATIONAL,
                        };
                        header.message_id == active.message_id
                            && header.exchange == exchange
                            && header.initiator_spi == established.initiator_spi
                            && header.responder_spi == established.responder_spi
                    });
                    if matches_rekey {
                        if let Ok(Some(protected)) = open_message(
                            &packet,
                            &established.cipher,
                            established.fragmentation,
                            &mut established.reassembly,
                        ) {
                            established.handle_rekey_response(&protected.payloads, &delays)?;
                            last_inbound = started.elapsed();
                        }
                        continue;
                    }
                    if let Some(active) = &pending
                        && header.message_id == active.message_id
                        && header.exchange == EXCHANGE_INFORMATIONAL
                        && header.initiator_spi == established.initiator_spi
                        && header.responder_spi == established.responder_spi
                        && matches!(
                            open_message(
                                &packet,
                                &established.cipher,
                                established.fragmentation,
                                &mut established.reassembly,
                            ),
                            Ok(Some(_))
                        )
                    {
                        pending = None;
                        last_inbound = started.elapsed();
                    }
                    continue;
                }
                if header.initiator_spi != established.initiator_spi
                    || header.responder_spi != established.responder_spi
                    || !matches!(
                        header.exchange,
                        EXCHANGE_INFORMATIONAL | EXCHANGE_CREATE_CHILD_SA | EXCHANGE_FOLLOWUP_KE
                    )
                {
                    continue;
                }
                let Ok(Some(request)) = open_message(
                    &packet,
                    &established.cipher,
                    established.fragmentation,
                    &mut established.reassembly,
                ) else {
                    continue;
                };
                last_inbound = started.elapsed();
                match header.exchange {
                    EXCHANGE_CREATE_CHILD_SA => {
                        established.handle_create_request(header, &request.payloads, policy)?;
                        continue;
                    }
                    EXCHANGE_FOLLOWUP_KE => {
                        established.handle_followup_request(header, &request.payloads)?;
                        continue;
                    }
                    _ => {}
                }
                let mut reply_payloads: Vec<(u8, Vec<u8>)> = Vec::new();
                let mut delete_ike = false;
                let mut nat_detection = false;
                for (kind, body) in &request.payloads {
                    match *kind {
                        PAYLOAD_DELETE => {
                            if let Ok((protocol, _spis)) = parse_delete(body)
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
                                    16401 => reply_payloads
                                        .push((PAYLOAD_NOTIFY, notify(16401, &notification.data))),
                                    _ => {}
                                }
                            }
                        }
                        _ => {}
                    }
                }
                if nat_detection {
                    for body in nat_notifications(
                        established.initiator_spi,
                        established.responder_spi,
                        established.link.local,
                        established.link.peer,
                        established.link.is_datagram(),
                    )? {
                        reply_payloads.push((PAYLOAD_NOTIFY, body));
                    }
                }
                let reply_header = Header {
                    initiator_spi: established.initiator_spi,
                    responder_spi: established.responder_spi,
                    next_payload: 0,
                    exchange: header.exchange,
                    flags: FLAG_RESPONSE
                        | if established.local_is_initiator {
                            FLAG_INITIATOR
                        } else {
                            0
                        },
                    message_id: header.message_id,
                };
                let reply_packets = protect_many(
                    reply_header,
                    &reply_payloads,
                    &mut established.cipher,
                    if established.fragmentation {
                        fragment_size(established.link.peer.ip(), established.link.is_datagram())
                    } else {
                        0
                    },
                )?;
                for reply in &reply_packets {
                    established.link.send_ike(reply)?;
                }
                if delete_ike {
                    if established.staged_ike.is_some() {
                        established.apply_staged();
                    } else {
                        return Ok(());
                    }
                }
            }
            None => {}
        }

        let now = started.elapsed();
        if established.local_behind_nat
            && established.link.is_datagram()
            && established.link.encapsulated()
            && now >= next_keepalive
        {
            next_keepalive = now + NAT_KEEPALIVE_INTERVAL;
            let _ = established.link.send_keepalive();
        }
        if let Some(active) = &mut pending {
            let instant = Instant::now();
            match active.retransmit.due(instant) {
                Ok(true) => {
                    if established.link.is_datagram() {
                        for packet in &active.packets {
                            established.link.send_ike(packet)?;
                        }
                    }
                }
                Ok(false) => {}
                Err(()) => {
                    return Err(
                        "IKEv2 dead peer detection failed: request retransmission limit exceeded"
                            .to_owned(),
                    );
                }
            }
        } else if now >= last_inbound + dpd_interval && established.pending_rekey.is_none() {
            let message_id = established.next_local_message_id;
            established.next_local_message_id += 1;
            let mut payloads: Vec<(u8, Vec<u8>)> = Vec::new();
            if established.mobike && established.link.is_datagram() {
                for body in nat_notifications(
                    established.initiator_spi,
                    established.responder_spi,
                    established.link.local,
                    established.link.peer,
                    true,
                )? {
                    payloads.push((PAYLOAD_NOTIFY, body));
                }
            }
            let header = Header {
                initiator_spi: established.initiator_spi,
                responder_spi: established.responder_spi,
                next_payload: 0,
                exchange: EXCHANGE_INFORMATIONAL,
                flags: established.request_flags(),
                message_id,
            };
            let packets = protect_many(
                header,
                &payloads,
                &mut established.cipher,
                if established.fragmentation {
                    fragment_size(established.link.peer.ip(), established.link.is_datagram())
                } else {
                    0
                },
            )?;
            for packet in &packets {
                established.link.send_ike(packet)?;
            }
            pending = Some(PendingDpd {
                message_id,
                packets,
                retransmit: Retransmit::new(&delays, Instant::now()),
            });
        }
        let mut expired = false;
        if let Some(active) = &mut established.pending_rekey {
            match active.due(Instant::now(), &delays) {
                Ok(true) => {
                    if established.link.is_datagram() {
                        for packet in &active.packets {
                            let _ = established.link.send_ike(packet);
                        }
                    }
                }
                Ok(false) => {}
                Err(()) => expired = true,
            }
        }
        if expired {
            established.fail_pending(Instant::now());
        }
        let instant = Instant::now();
        if instant >= established.ike_hard_at || instant >= established.child_hard_at {
            return Err("IKEv2 SA reached its hard lifetime".to_owned());
        }
        if established.pending_rekey.is_none()
            && established.incoming_rekey.is_none()
            && established.staged_ike.is_none()
        {
            let child_retry = established
                .child_rekey_retry_at
                .is_none_or(|retry| instant >= retry);
            let ike_retry = established
                .ike_rekey_retry_at
                .is_none_or(|retry| instant >= retry);
            let child_due = instant >= established.child_soft_at && child_retry;
            let ike_due = instant >= established.ike_soft_at && ike_retry;
            if child_due && (!ike_due || established.child_hard_at < established.ike_hard_at) {
                established.start_rekey(RekeyKind::Child, policy, &delays)?;
            } else if ike_due {
                established.start_rekey(RekeyKind::Ike, policy, &delays)?;
            }
        }
    }
    Ok(())
}

impl Ikev2ClientOut {
    pub(crate) fn new(settings: &Json) -> Result<Self, String> {
        let config = ClientConfig::parse(settings)?;
        let (flows, flow_rx) = mpsc::channel();
        let (to_tunnel, from_tunnel) = mpsc::sync_channel::<Vec<u8>>(QUEUE);
        let (packets_tx, packets_rx) = mpsc::sync_channel::<Packet>(QUEUE);
        let routes: UdpRoutes = Arc::default();
        let stop = Arc::new(AtomicBool::new(false));
        let ready = Arc::new((Mutex::new(None), Condvar::new()));
        let thread_ready = Arc::clone(&ready);
        let thread_stop = Arc::clone(&stop);
        let thread_routes = Arc::clone(&routes);
        let thread_tunnel: ToTunnel = to_tunnel.into();
        std::thread::Builder::new()
            .name("ferrox-ikev2".to_owned())
            .spawn(move || {
                let outcome = run_client(
                    &config,
                    &from_tunnel,
                    packets_rx,
                    packets_tx,
                    flow_rx,
                    thread_tunnel,
                    thread_routes,
                    &thread_stop,
                    &thread_ready,
                );
                if let Err(error) = &outcome {
                    eprintln!("IKEv2: {error}");
                    let (lock, condvar) = &*thread_ready;
                    let mut slot = lock
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if slot.is_none() {
                        *slot = Some(Err(error.clone()));
                        condvar.notify_all();
                    }
                }
            })
            .map_err(|error| format!("IKEv2: cannot start the client thread: {error}"))?;
        Ok(Self { flows, ready, stop })
    }

    fn wait_ready(&self, timeout: Duration, cancel: Option<&AtomicBool>) -> Option<Arc<Tunnel>> {
        let (lock, condvar) = &*self.ready;
        let deadline = Instant::now() + timeout;
        let mut slot = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if let Some(state) = slot.as_ref() {
                return state.as_ref().ok().cloned();
            }
            if cancel.is_some_and(|cancel| cancel.load(Ordering::Relaxed)) {
                return None;
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let wait = (deadline - now).min(Duration::from_millis(50));
            let (next, _) = condvar
                .wait_timeout(slot, wait)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            slot = next;
        }
    }

    fn destinations(tunnel: &Tunnel, asked: &Destination) -> Vec<SocketAddr> {
        match asked {
            Destination::Address(address) => vec![*address],
            Destination::Name(host, port) => wg_stack::resolve_over_tunnel_within(
                &tunnel.config,
                &tunnel.tun,
                &tunnel.routes,
                &tunnel.dns_servers,
                host,
                *port,
                Duration::from_secs(5),
            )
            .into_iter()
            .collect(),
        }
    }

    pub(crate) fn serve_tcp(&self, client: Connection, asked: &Destination, prefix: &[u8]) {
        let Some(tunnel) = self.wait_ready(HANDSHAKE_TIMEOUT + Duration::from_secs(20), None)
        else {
            eprintln!("IKEv2: the tunnel is not ready");
            return;
        };
        let destinations = Self::destinations(&tunnel, asked);
        if destinations.is_empty() {
            eprintln!("IKEv2: cannot resolve {}", asked.authority());
            return;
        }
        if self
            .flows
            .send(ClientFlow {
                client,
                destinations,
                prefix: prefix.to_vec(),
                lease: None,
                ready: None,
                cancelled: Some(Arc::clone(&tunnel.stop)),
            })
            .is_err()
        {
            eprintln!("IKEv2: the userspace stack is gone");
        }
    }

    pub(crate) fn serve_udp(
        &self,
        relay: &UdpSocket,
        associate: Option<&Connection>,
        peer: Option<IpAddr>,
        cancel: Option<&AtomicBool>,
    ) {
        if cancel.is_some_and(|cancel| cancel.load(Ordering::Relaxed)) {
            return;
        }
        let Some(tunnel) = self.wait_ready(HANDSHAKE_TIMEOUT + Duration::from_secs(20), cancel)
        else {
            eprintln!("IKEv2: the tunnel is not ready");
            return;
        };
        let stop = Arc::clone(&tunnel.stop);
        let cancel = cancel.unwrap_or_else(|| stop.as_ref());
        let config = Arc::clone(&tunnel.config);
        let tun = tunnel.tun.clone();
        let routes = Arc::clone(&tunnel.routes);
        let servers = tunnel.dns_servers.clone();
        let _ = wg_stack::client_udp(
            relay,
            &config,
            &tun,
            &routes,
            associate,
            peer,
            &|host, port| {
                wg_stack::resolve_over_tunnel_within(
                    &config,
                    &tun,
                    &routes,
                    &servers,
                    host,
                    port,
                    Duration::from_secs(5),
                )
                .into_iter()
                .collect()
            },
            FRONT_HEADROOM,
            Some(cancel),
        );
    }
}

impl Drop for Ikev2ClientOut {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ikev2::wire::{AUTH_RSA, CERT_X509, CertificatePayload};
    use crate::proxy::{FreedomOut, Outbound, Stop};

    fn free_udp_port() -> u16 {
        UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn checksum(data: &[u8]) -> u16 {
        let chunks = data.as_chunks::<2>();
        let mut sum: u32 = chunks
            .0
            .iter()
            .map(|pair| u32::from(u16::from_be_bytes(*pair)))
            .sum();
        if let Some(&last) = chunks.1.first() {
            sum += u32::from(last) << 8;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn pump_rekey(
        established: &mut Established,
        policy: &Policy,
        delays: &[Duration],
    ) -> Result<(), String> {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            let settled = established.pending_rekey.is_none()
                && established.incoming_rekey.is_none()
                && established.staged_ike.is_none();
            let wait = if settled {
                Duration::from_millis(50)
            } else {
                Duration::from_millis(100)
            };
            match established.link.recv(wait)? {
                Some(Incoming::Ike(packet)) => {
                    let header = Header::parse(&packet)?;
                    if (header.flags & FLAG_INITIATOR != 0) == established.local_is_initiator {
                        continue;
                    }
                    if header.is_response() {
                        let matches = established.pending_rekey.as_ref().is_some_and(|active| {
                            let exchange = match active.step {
                                RekeyStep::Create => EXCHANGE_CREATE_CHILD_SA,
                                RekeyStep::Followup => EXCHANGE_FOLLOWUP_KE,
                                RekeyStep::Delete => EXCHANGE_INFORMATIONAL,
                            };
                            header.message_id == active.message_id
                                && header.exchange == exchange
                                && header.initiator_spi == established.initiator_spi
                                && header.responder_spi == established.responder_spi
                        });
                        if matches
                            && let Some(protected) = open_message(
                                &packet,
                                &established.cipher,
                                established.fragmentation,
                                &mut established.reassembly,
                            )?
                        {
                            established.handle_rekey_response(&protected.payloads, delays)?;
                        }
                        continue;
                    }
                    if header.initiator_spi != established.initiator_spi
                        || header.responder_spi != established.responder_spi
                    {
                        continue;
                    }
                    if let Some(request) = open_message(
                        &packet,
                        &established.cipher,
                        established.fragmentation,
                        &mut established.reassembly,
                    )? {
                        match header.exchange {
                            EXCHANGE_CREATE_CHILD_SA => {
                                established.handle_create_request(
                                    header,
                                    &request.payloads,
                                    policy,
                                )?;
                            }
                            EXCHANGE_FOLLOWUP_KE => {
                                established.handle_followup_request(header, &request.payloads)?;
                            }
                            _ => {}
                        }
                    }
                }
                Some(Incoming::Esp(_)) | None => {
                    if settled {
                        return Ok(());
                    }
                }
            }
        }
        Err("IKEv2 rekey timed out".to_owned())
    }

    #[test]
    fn psk_loopback_handshake_and_echo() {
        let port = free_udp_port();
        let inbound = crate::json::parse(&format!(
            r#"{{"settings":{{"pre_shared_key":"secret","local_id":"server","address":["10.10.0.1/24"],"nat_traversal_port":{port},"mtu":1380}}}}"#
        ))
        .unwrap();
        let stop = Arc::new(Stop::new());
        let out = Outbound::Freedom(Arc::new(FreedomOut::default()));
        let bound = crate::ikev2::server::serve_inbound(
            &inbound,
            &out,
            &format!("127.0.0.1:{port}"),
            Some(&stop),
            None,
        )
        .expect("server");
        assert_eq!(bound, port);

        let settings = crate::json::parse(&format!(
            r#"{{"server":"127.0.0.1","server_port":{port},"transport":"udp_encapsulation","pre_shared_key":"secret","local_id":"client","remote_id":"server","mtu":1380}}"#
        ))
        .unwrap();
        let config = ClientConfig::parse(&settings).expect("client config");
        let policy = Policy::new(
            &config.ike_proposals,
            &config.esp_proposals,
            &config.post_quantum,
        )
        .expect("policy");
        let peer: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let delays = [Duration::from_millis(200); 3];
        let mut established =
            handshake(&config, &policy, peer, Transport::UdpEncapsulation, &delays)
                .expect("handshake");
        let client_ip = established
            .configuration
            .addresses
            .iter()
            .find_map(|prefix| match prefix.address {
                IpAddr::V4(address) => Some(address),
                IpAddr::V6(_) => None,
            })
            .expect("assigned IPv4 address");
        let server_ip = Ipv4Addr::new(10, 10, 0, 1);
        assert_ne!(client_ip, server_ip);

        let payload = b"ping";
        let mut icmp = vec![8, 0, 0, 0, 0x12, 0x34, 0, 1];
        icmp.extend_from_slice(payload);
        let sum = checksum(&icmp);
        icmp[2..4].copy_from_slice(&sum.to_be_bytes());
        let total = u16::try_from(20 + icmp.len()).unwrap();
        let mut packet = vec![0u8; 20];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&total.to_be_bytes());
        packet[8] = 64;
        packet[9] = 1;
        packet[12..16].copy_from_slice(&client_ip.octets());
        packet[16..20].copy_from_slice(&server_ip.octets());
        let sum = checksum(&packet);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        packet.extend_from_slice(&icmp);

        let encrypted = established.esp.seal(&packet).expect("seal ESP");
        established.link.send_esp(&encrypted).expect("send ESP");
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut reply = None;
        while Instant::now() < deadline {
            match established
                .link
                .recv(Duration::from_millis(100))
                .expect("receive")
            {
                Some(Incoming::Esp(body)) => {
                    if let Ok(inner) = established.esp.open(&body) {
                        reply = Some(inner);
                        break;
                    }
                }
                Some(Incoming::Ike(_)) | None => {}
            }
        }
        let reply = reply.expect("server did not answer the ICMP echo");
        assert_eq!(reply.len(), packet.len());
        assert_eq!(reply[9], 1);
        assert_eq!(&reply[12..16], &server_ip.octets());
        assert_eq!(&reply[16..20], &client_ip.octets());
        assert_eq!(reply[20], 0);
        assert_eq!(reply[21], 0);
        assert_eq!(&reply[28..], payload);
        stop.stop();
    }

    #[test]
    fn psk_loopback_rekeys_with_post_quantum() {
        let port = free_udp_port();
        let inbound = crate::json::parse(&format!(
            r#"{{"settings":{{"pre_shared_key":"secret","local_id":"server","address":["10.10.0.1/24"],"nat_traversal_port":{port},"mtu":1380,"post_quantum":"preferred"}}}}"#
        ))
        .unwrap();
        let stop = Arc::new(Stop::new());
        let out = Outbound::Freedom(Arc::new(FreedomOut::default()));
        let bound = crate::ikev2::server::serve_inbound(
            &inbound,
            &out,
            &format!("127.0.0.1:{port}"),
            Some(&stop),
            None,
        )
        .expect("server");
        assert_eq!(bound, port);

        let settings = crate::json::parse(&format!(
            r#"{{"server":"127.0.0.1","server_port":{port},"transport":"udp_encapsulation","pre_shared_key":"secret","local_id":"client","remote_id":"server","mtu":1380,"post_quantum":"preferred"}}"#
        ))
        .unwrap();
        let config = ClientConfig::parse(&settings).expect("client config");
        let policy = Policy::new(
            &config.ike_proposals,
            &config.esp_proposals,
            &config.post_quantum,
        )
        .expect("policy");
        let peer: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let delays = [Duration::from_millis(200); 3];
        let mut established =
            handshake(&config, &policy, peer, Transport::UdpEncapsulation, &delays)
                .expect("handshake");
        assert_ne!(established.ike_keys.suite.additional.len(), 0);

        let old_child_inbound = established.esp.inbound_spi();
        let old_child_outbound = established.esp.outbound_spi();
        established
            .start_rekey(RekeyKind::Child, &policy, &delays)
            .expect("start child rekey");
        pump_rekey(&mut established, &policy, &delays).expect("child rekey");
        assert!(established.pending_rekey.is_none());
        assert_ne!(established.esp.inbound_spi(), old_child_inbound);
        assert_ne!(established.esp.outbound_spi(), old_child_outbound);

        let old_initiator = established.initiator_spi;
        established
            .start_rekey(RekeyKind::Ike, &policy, &delays)
            .expect("start ike rekey");
        pump_rekey(&mut established, &policy, &delays).expect("ike rekey");
        assert!(established.pending_rekey.is_none());
        assert_ne!(established.initiator_spi, old_initiator);
        assert!(established.local_is_initiator);
        stop.stop();
    }

    fn rsa_key() -> rcgen::KeyPair {
        let rsa = boring::rsa::Rsa::generate(2048).expect("rsa key");
        let pem = boring::pkey::PKey::from_rsa(rsa)
            .expect("rsa pkey")
            .private_key_to_pem_pkcs8()
            .expect("rsa pem");
        rcgen::KeyPair::from_pem(std::str::from_utf8(&pem).expect("rsa pem utf8"))
            .expect("rcgen rsa key")
    }

    fn escaped_pem(pem: &str) -> String {
        pem.trim_end().replace('\r', "").replace('\n', "\\n")
    }

    struct LoopbackPki {
        ca: String,
        server_certificate: String,
        server_key: String,
        client_certificate: String,
        client_key: String,
    }

    fn loopback_pki_with(server_key: &rcgen::KeyPair, client_key: &rcgen::KeyPair) -> LoopbackPki {
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("ca params");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "test authority");
        let ca_key = rcgen::KeyPair::generate().expect("ca key");
        let ca = ca_params.self_signed(&ca_key).expect("ca cert");
        let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
        let mut server_params =
            rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()]).expect("server params");
        server_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let server = server_params
            .signed_by(server_key, &issuer)
            .expect("server cert");
        let mut client_params =
            rcgen::CertificateParams::new(vec!["client.test".to_owned()]).expect("client params");
        client_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let client = client_params
            .signed_by(client_key, &issuer)
            .expect("client cert");
        LoopbackPki {
            ca: ca.pem(),
            server_certificate: server.pem(),
            server_key: server_key.serialize_pem(),
            client_certificate: client.pem(),
            client_key: client_key.serialize_pem(),
        }
    }

    fn loopback_pki() -> LoopbackPki {
        loopback_pki_with(
            &rcgen::KeyPair::generate().expect("server key"),
            &rcgen::KeyPair::generate().expect("client key"),
        )
    }

    fn loopback_handshake(server: &str, client: &str) {
        let port = free_udp_port();
        let inbound =
            crate::json::parse(&server.replace("PORT", &port.to_string())).expect("server json");
        let stop = Arc::new(Stop::new());
        let out = Outbound::Freedom(Arc::new(FreedomOut::default()));
        let bound = crate::ikev2::server::serve_inbound(
            &inbound,
            &out,
            &format!("127.0.0.1:{port}"),
            Some(&stop),
            None,
        )
        .expect("server");
        assert_eq!(bound, port);
        let settings =
            crate::json::parse(&client.replace("PORT", &port.to_string())).expect("client json");
        let config = ClientConfig::parse(&settings).expect("client config");
        let policy = Policy::new(
            &config.ike_proposals,
            &config.esp_proposals,
            &config.post_quantum,
        )
        .expect("policy");
        let peer: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let delays = [Duration::from_millis(200); 3];
        let established = handshake(&config, &policy, peer, Transport::UdpEncapsulation, &delays)
            .expect("loopback handshake");
        assert_eq!(established.configuration.addresses.len(), 1);
        stop.stop();
    }

    fn certificate_loopback(server_key: &rcgen::KeyPair, client_key: &rcgen::KeyPair) {
        let pki = loopback_pki_with(server_key, client_key);
        let server = format!(
            r#"{{"settings":{{"certificate":"{}","key":"{}","client_certificate":"{}","address":["10.10.0.1/24"],"nat_traversal_port":PORT,"mtu":1380}}}}"#,
            escaped_pem(&pki.server_certificate),
            escaped_pem(&pki.server_key),
            escaped_pem(&pki.ca),
        );
        let client = format!(
            r#"{{"server":"127.0.0.1","server_port":PORT,"transport":"udp_encapsulation","certificate":"{}","client_certificate":"{}","client_key":"{}","mtu":1380}}"#,
            escaped_pem(&pki.ca),
            escaped_pem(&pki.client_certificate),
            escaped_pem(&pki.client_key),
        );
        loopback_handshake(&server, &client);
    }

    #[test]
    fn eap_mschapv2_loopback_handshakes() {
        let pki = loopback_pki();
        let server = format!(
            r#"{{"settings":{{"certificate":"{}","key":"{}","users":[{{"username":"alice","password":"secret"}}],"address":["10.10.0.1/24"],"nat_traversal_port":PORT,"mtu":1380}}}}"#,
            escaped_pem(&pki.server_certificate),
            escaped_pem(&pki.server_key),
        );
        let client = format!(
            r#"{{"server":"127.0.0.1","server_port":PORT,"transport":"udp_encapsulation","certificate":"{}","username":"alice","password":"secret","mtu":1380}}"#,
            escaped_pem(&pki.ca),
        );
        loopback_handshake(&server, &client);
    }

    #[test]
    fn eap_tls_loopback_handshakes() {
        let pki = loopback_pki();
        let server = format!(
            r#"{{"settings":{{"certificate":"{}","key":"{}","eap_tls":{{"client_certificate":"{}"}},"address":["10.10.0.1/24"],"nat_traversal_port":PORT,"mtu":1380}}}}"#,
            escaped_pem(&pki.server_certificate),
            escaped_pem(&pki.server_key),
            escaped_pem(&pki.ca),
        );
        let client = format!(
            r#"{{"server":"127.0.0.1","server_port":PORT,"transport":"udp_encapsulation","certificate":"{}","eap_tls":{{"identity":"client.test","server_name":"127.0.0.1","certificate":"{}","client_certificate":"{}","client_key":"{}"}},"mtu":1380}}"#,
            escaped_pem(&pki.ca),
            escaped_pem(&pki.ca),
            escaped_pem(&pki.client_certificate),
            escaped_pem(&pki.client_key),
        );
        loopback_handshake(&server, &client);
    }

    #[test]
    fn certificate_loopback_handshakes_with_ecdsa_and_rsa() {
        certificate_loopback(
            &rcgen::KeyPair::generate().expect("server key"),
            &rcgen::KeyPair::generate().expect("client key"),
        );
        let server_key = rsa_key();
        let client_key = rsa_key();
        certificate_loopback(&server_key, &client_key);
    }

    #[test]
    fn certificate_response_requires_authentication_and_certificate() {
        let settings = crate::json::parse(
            r#"{"server":"127.0.0.1","server_port":1,"pre_shared_key":"secret"}"#,
        )
        .expect("client json");
        let config = ClientConfig::parse(&settings).expect("client config");
        let missing = AuthPayloads::default();
        let Err(error) = verify_responder_certificate(
            &config,
            1,
            &[0; 32],
            &[],
            &[0; 32],
            &missing,
            None,
            &[],
            None,
            false,
        ) else {
            panic!("missing authentication and certificate accepted");
        };
        assert_eq!(
            error,
            "IKE_AUTH response is missing responder certificate authentication"
        );
        let authentication_only = AuthPayloads {
            authentication: Some((AUTH_RSA, vec![0])),
            ..AuthPayloads::default()
        };
        let Err(error) = verify_responder_certificate(
            &config,
            1,
            &[0; 32],
            &[],
            &[0; 32],
            &authentication_only,
            None,
            &[],
            None,
            false,
        ) else {
            panic!("missing certificate accepted");
        };
        assert_eq!(
            error,
            "IKE_AUTH response is missing responder certificate authentication"
        );
        let certificate_only = AuthPayloads {
            certificates: vec![CertificatePayload {
                encoding: CERT_X509,
                data: Vec::new(),
            }],
            ..AuthPayloads::default()
        };
        let Err(error) = verify_responder_certificate(
            &config,
            1,
            &[0; 32],
            &[],
            &[0; 32],
            &certificate_only,
            None,
            &[],
            None,
            false,
        ) else {
            panic!("missing authentication accepted");
        };
        assert_eq!(
            error,
            "IKE_AUTH response is missing responder certificate authentication"
        );
    }
}
