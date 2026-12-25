//! The server half of the TLS key-method-2 exchange and the pushed reply.

use std::io::{Read, Write};

use super::client_handshake::{KeyMethodReadError, read_key_method2_raw};
use super::{
    CompressionSettings, KeyMethod2Message, KeySource, SessionId, TLS_IV_PROTO_CC_EXIT_NOTIFY,
    TLS_IV_PROTO_DATA_V2, TLS_IV_PROTO_REQUEST_PUSH, TlsProtocol, derive_key_material,
    peer_info_iv_proto, peer_info_mtu, peer_info_value, tls_options_string,
};

/// The network options a server pushes to its client.
#[derive(Clone, Debug, Default)]
pub struct ServerPushConfig {
    pub topology: Option<String>,
    pub ifconfig: Option<String>,
    pub route_gateway: Option<String>,
    pub routes: Vec<(String, String)>,
    pub ping: Option<u32>,
    pub ping_restart: Option<u32>,
    pub setenv: Vec<(String, String)>,
    pub dns: Vec<String>,
    pub dns6: Vec<String>,
    pub ifconfig6: Option<String>,
    pub route_gateway6: Option<String>,
    pub routes6: Vec<(String, String)>,
    pub redirect_gateway: Option<String>,
    pub dhcp_options: Vec<String>,
    pub block_outside_dns: bool,
}

/// What the server needs to complete the exchange over one TLS stream.
#[derive(Clone, Copy, Debug)]
pub struct ServerHandshakeConfig<'a> {
    pub client_session_id: &'a SessionId,
    pub server_session_id: &'a SessionId,
    pub protocol: TlsProtocol,
    pub tls_auth: bool,
    pub compression: CompressionSettings,
    pub data_ciphers: &'a [&'a str],
    pub fallback_cipher: &'a str,
    pub auth: &'a str,
    pub mtu: u32,
    pub peer_id: Option<u32>,
    pub push: &'a ServerPushConfig,
    pub users: &'a [(String, String)],
}

/// What one exchange produced.
#[derive(Debug)]
pub struct ServerHandshake {
    pub server_key_source: KeySource,
    pub key_material: [u8; 256],
    pub client_peer_info: String,
    pub client_options: String,
    pub username: String,
    pub password: String,
    pub selected_cipher: String,
    pub peer_id: Option<u32>,
    pub push_reply: String,
    pub push_pending: bool,
}

/// Why the exchange did not complete.
#[derive(Debug)]
pub enum ServerHandshakeError {
    Io(std::io::Error),
    KeyMethod(&'static str),
    CipherNegotiation,
    AuthFailed,
    Control(&'static str),
    Entropy(getrandom::Error),
}

impl std::fmt::Display for ServerHandshakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "key-method-2 io: {error}"),
            Self::KeyMethod(reason) => write!(f, "key-method-2: {reason}"),
            Self::CipherNegotiation => f.write_str("no shared data cipher"),
            Self::AuthFailed => f.write_str("authentication failed"),
            Self::Control(reason) => write!(f, "control directive: {reason}"),
            Self::Entropy(error) => write!(f, "key-method-2 entropy: {error}"),
        }
    }
}

impl From<std::io::Error> for ServerHandshakeError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<KeyMethodReadError> for ServerHandshakeError {
    fn from(error: KeyMethodReadError) -> Self {
        match error {
            KeyMethodReadError::Io(error) => Self::Io(error),
            KeyMethodReadError::KeyMethod(reason) => Self::KeyMethod(reason),
        }
    }
}

/// Select the data cipher a server and client share, in server preference order.
pub fn negotiate_server_cipher(
    peer_info: &str,
    client_options: &str,
    server_ciphers: &[&str],
    fallback_cipher: Option<&str>,
) -> Result<String, ServerHandshakeError> {
    let client_ciphers = peer_cipher_list(peer_info);
    let mut remote_cipher = extract_remote_cipher(client_options);
    if client_ciphers.is_some() {
        remote_cipher = None;
    }
    for server in server_ciphers {
        if let Some(ciphers) = &client_ciphers
            && ciphers
                .iter()
                .any(|client| client.eq_ignore_ascii_case(server))
        {
            return Ok((*server).to_owned());
        }
        if remote_cipher
            .as_deref()
            .is_some_and(|remote| remote.eq_ignore_ascii_case(server))
        {
            return Ok((*server).to_owned());
        }
    }
    if client_ciphers.is_none()
        && remote_cipher.is_none()
        && let Some(fallback) = fallback_cipher.filter(|fallback| !fallback.is_empty())
    {
        return Ok(fallback.to_owned());
    }
    Err(ServerHandshakeError::CipherNegotiation)
}

fn peer_cipher_list(peer_info: &str) -> Option<Vec<String>> {
    if let Some(value) = peer_info_value(peer_info, "IV_CIPHERS") {
        let ciphers = value
            .split(':')
            .map(str::trim)
            .filter(|cipher| !cipher.is_empty())
            .map(str::to_owned)
            .collect();
        return Some(ciphers);
    }
    let ncp = peer_info_value(peer_info, "IV_NCP")
        .and_then(|value| value.trim().parse::<u32>().ok())
        .unwrap_or(0);
    (ncp >= 2).then(|| vec!["AES-256-GCM".to_owned(), "AES-128-GCM".to_owned()])
}

fn extract_remote_cipher(options: &str) -> Option<String> {
    for token in options.split(',') {
        let token = token.trim();
        if let Some(cipher) = token.strip_prefix("cipher ") {
            let cipher = cipher.trim();
            if !cipher.is_empty() {
                return Some(cipher.to_owned());
            }
        }
    }
    None
}

/// Run the server side of key-method 2, read the push request and answer it.
pub fn accept(
    stream: &mut (impl Read + Write),
    config: &ServerHandshakeConfig<'_>,
) -> Result<ServerHandshake, ServerHandshakeError> {
    let (client_payload, _) = read_key_method2_raw(stream, false)?;
    let client = KeyMethod2Message::decode(&client_payload, false)
        .map_err(ServerHandshakeError::KeyMethod)?;
    let selected_cipher = negotiate_server_cipher(
        &client.peer_info,
        &client.options_string,
        config.data_ciphers,
        (!config.fallback_cipher.is_empty()).then_some(config.fallback_cipher),
    )?;
    let server_key_source = KeySource::generate(false).map_err(ServerHandshakeError::Entropy)?;
    let server_options = tls_options_string(
        config.protocol,
        false,
        config.tls_auth,
        config.compression,
        Some(&selected_cipher),
        Some(config.auth),
        config.mtu,
    );
    let server_message = KeyMethod2Message {
        options_string: server_options,
        username: String::new(),
        password: String::new(),
        peer_info: String::new(),
        key_source: server_key_source.clone(),
    }
    .encode(true)
    .map_err(ServerHandshakeError::KeyMethod)?;
    stream.write_all(&server_message)?;
    stream.flush()?;
    if !config.users.is_empty()
        && !config
            .users
            .iter()
            .any(|(user, password)| user == &client.username && password == &client.password)
    {
        stream.write_all(b"AUTH_FAILED\0")?;
        stream.flush()?;
        return Err(ServerHandshakeError::AuthFailed);
    }
    let key_material = derive_key_material(
        &client.key_source.pre_master,
        &client.key_source.random1,
        &server_key_source.random1,
        &client.key_source.random2,
        &server_key_source.random2,
        config.client_session_id,
        config.server_session_id,
    );
    let request_push = peer_info_iv_proto(&client.peer_info)
        .is_some_and(|proto| proto & TLS_IV_PROTO_REQUEST_PUSH != 0);
    if !request_push {
        wait_for_push_request(stream)?;
    }
    let peer_id = config.peer_id.filter(|_| {
        peer_info_iv_proto(&client.peer_info).is_some_and(|proto| proto & TLS_IV_PROTO_DATA_V2 != 0)
    });
    let push_reply = build_push_reply(
        config.push,
        &client.peer_info,
        &selected_cipher,
        peer_id,
        config.mtu,
    );
    if !request_push {
        let mut message = Vec::with_capacity(push_reply.len() + 1);
        message.extend_from_slice(push_reply.as_bytes());
        message.push(0);
        stream.write_all(&message)?;
        stream.flush()?;
    }
    Ok(ServerHandshake {
        server_key_source,
        key_material,
        client_peer_info: client.peer_info,
        client_options: client.options_string,
        username: client.username,
        password: client.password,
        selected_cipher,
        peer_id,
        push_reply,
        push_pending: request_push,
    })
}

fn wait_for_push_request(stream: &mut impl Read) -> Result<(), ServerHandshakeError> {
    loop {
        let mut directive = Vec::with_capacity(32);
        let mut byte = [0u8; 1];
        loop {
            if stream.read(&mut byte)? == 0 {
                return Err(ServerHandshakeError::Io(std::io::Error::from(
                    std::io::ErrorKind::UnexpectedEof,
                )));
            }
            if byte[0] == 0 {
                break;
            }
            if directive.len() >= 1024 {
                return Err(ServerHandshakeError::Control("directive is too long"));
            }
            directive.push(byte[0]);
        }
        let directive = String::from_utf8_lossy(&directive);
        let directive = directive.trim();
        if directive.eq_ignore_ascii_case("PUSH_REQUEST")
            || directive.eq_ignore_ascii_case("PULL_REQUEST")
        {
            return Ok(());
        }
        if directive.eq_ignore_ascii_case("EXIT") {
            return Err(ServerHandshakeError::Control("peer exited"));
        }
    }
}

fn build_push_reply(
    push: &ServerPushConfig,
    peer_info: &str,
    selected_cipher: &str,
    peer_id: Option<u32>,
    mtu: u32,
) -> String {
    let mut fields: Vec<String> = vec!["PUSH_REPLY".to_owned()];
    if let Some(topology) = push.topology.as_deref().filter(|value| !value.is_empty()) {
        fields.push(format!("topology {}", topology.trim()));
    }
    if peer_info_mtu(peer_info).is_some() && mtu > 0 {
        fields.push(format!("tun-mtu {mtu}"));
    }
    if let Some(ifconfig) = push.ifconfig.as_deref().filter(|value| !value.is_empty()) {
        fields.push(format!("ifconfig {}", ifconfig.trim()));
    }
    if let Some(gateway) = push
        .route_gateway
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        fields.push(format!("route-gateway {}", gateway.trim()));
    }
    for (destination, netmask) in &push.routes {
        fields.push(format!("route {} {}", destination.trim(), netmask.trim()));
    }
    if let Some(ping) = push.ping.filter(|value| *value > 0) {
        fields.push(format!("ping {ping}"));
    }
    if let Some(restart) = push.ping_restart.filter(|value| *value > 0) {
        fields.push(format!("ping-restart {restart}"));
    }
    if let Some(gateway) = push
        .redirect_gateway
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        fields.push(format!("redirect-gateway {}", gateway.trim()));
    }
    if let Some(ifconfig6) = push.ifconfig6.as_deref().filter(|value| !value.is_empty()) {
        fields.push(format!("ifconfig-ipv6 {}", ifconfig6.trim()));
    }
    if let Some(gateway6) = push
        .route_gateway6
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        fields.push(format!("route-gateway-ipv6 {}", gateway6.trim()));
    }
    for (destination, prefix) in &push.routes6 {
        fields.push(format!(
            "route-ipv6 {} {}",
            destination.trim(),
            prefix.trim()
        ));
    }
    for dns in &push.dns {
        fields.push(format!("dhcp-option DNS {}", dns.trim()));
    }
    for dns in &push.dns6 {
        fields.push(format!("dhcp-option DNS6 {}", dns.trim()));
    }
    for option in &push.dhcp_options {
        fields.push(format!("dhcp-option {}", option.trim()));
    }
    if push.block_outside_dns {
        fields.push("block-outside-dns".to_owned());
    }
    for (key, value) in &push.setenv {
        fields.push(format!("setenv {key} {value}"));
    }
    if peer_cipher_list(peer_info).is_some()
        || peer_info_value(peer_info, "IV_NCP")
            .and_then(|value| value.trim().parse::<u32>().ok())
            .is_some_and(|ncp| ncp >= 2)
    {
        fields.push(format!("cipher {selected_cipher}"));
    }
    if let Some(peer_id) = peer_id {
        fields.push(format!("peer-id {peer_id}"));
    }
    if peer_info_iv_proto(peer_info).is_some_and(|proto| proto & TLS_IV_PROTO_CC_EXIT_NOTIFY != 0) {
        fields.push("protocol-flags cc-exit".to_owned());
    }
    let mut out = String::with_capacity(256);
    for (index, field) in fields.iter().enumerate() {
        if index != 0 {
            out.push(',');
        }
        out.push_str(field);
    }
    out
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::openvpn::KeyMethod2Message;

    const CLIENT: SessionId = SessionId([1; 8]);
    const SERVER: SessionId = SessionId([2; 8]);

    struct Duplex {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl Read for Duplex {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.input.read(buf)
        }
    }

    impl Write for Duplex {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.output.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn the_server_answers_key_method_two_and_pushes_the_route() {
        let client_key_source = KeySource {
            pre_master: vec![9; 48],
            random1: [3; 32],
            random2: [4; 32],
        };
        let client_message = KeyMethod2Message {
            options_string: "V4,proto TCPv4_CLIENT,cipher AES-256-GCM".to_owned(),
            username: "user".to_owned(),
            password: "pass".to_owned(),
            peer_info: "IV_PROTO=130\nIV_NCP=2\nIV_CIPHERS=AES-256-GCM:AES-128-GCM\nIV_MTU=1500\n"
                .to_owned(),
            key_source: client_key_source.clone(),
        }
        .encode(false)
        .expect("client message");
        let mut input = client_message;
        input.extend_from_slice(b"PUSH_REQUEST\0");
        let mut stream = Duplex {
            input: Cursor::new(input),
            output: Vec::new(),
        };
        let netmask = std::net::Ipv4Addr::new(255, 255, 255, 0);
        let ifconfig = format!("10.8.0.2 {netmask}");
        let push = ServerPushConfig {
            topology: Some("subnet".to_owned()),
            ifconfig: Some(ifconfig.clone()),
            route_gateway: Some("10.8.0.1".to_owned()),
            routes: vec![("10.8.0.1".to_owned(), "255.255.255.255".to_owned())],
            ping: Some(10),
            ping_restart: Some(60),
            setenv: Vec::new(),
            ..ServerPushConfig::default()
        };
        let result = accept(
            &mut stream,
            &ServerHandshakeConfig {
                client_session_id: &CLIENT,
                server_session_id: &SERVER,
                protocol: TlsProtocol::Tcp4Server,
                tls_auth: false,
                compression: CompressionSettings::default(),
                data_ciphers: &["AES-256-GCM", "AES-128-GCM"],
                fallback_cipher: "AES-256-GCM",
                auth: "SHA256",
                mtu: 1500,
                peer_id: Some(7),
                push: &push,
                users: &[],
            },
        )
        .expect("the exchange completes");
        assert_eq!(
            result.client_options,
            "V4,proto TCPv4_CLIENT,cipher AES-256-GCM"
        );
        assert_eq!(
            result.client_peer_info,
            "IV_PROTO=130\nIV_NCP=2\nIV_CIPHERS=AES-256-GCM:AES-128-GCM\nIV_MTU=1500\n"
        );
        assert_eq!(result.username, "user");
        assert_eq!(result.password, "pass");
        assert_eq!(result.selected_cipher, "AES-256-GCM");
        assert_eq!(result.peer_id, Some(7));
        assert!(!result.push_pending);
        assert!(result.push_reply.starts_with("PUSH_REPLY,"));
        assert!(result.push_reply.contains("topology subnet"));
        assert!(result.push_reply.contains("tun-mtu 1500"));
        let ifconfig_field = format!("ifconfig {ifconfig}");
        assert!(result.push_reply.contains(&ifconfig_field));
        assert!(result.push_reply.contains("route-gateway 10.8.0.1"));
        assert!(result.push_reply.contains("route 10.8.0.1 255.255.255.255"));
        assert!(result.push_reply.contains("ping 10,ping-restart 60"));
        assert!(result.push_reply.contains("cipher AES-256-GCM"));
        assert!(result.push_reply.contains("peer-id 7"));
        assert!(result.push_reply.contains("protocol-flags cc-exit"));
        let marker = stream
            .output
            .windows(b"PUSH_REPLY".len())
            .position(|window| window == b"PUSH_REPLY")
            .expect("a push reply");
        let server =
            KeyMethod2Message::decode(&stream.output[..marker], true).expect("the server message");
        assert!(server.options_string.contains("tls-server"));
        assert_eq!(server.peer_info, "");
        assert_eq!(
            &stream.output[marker..],
            format!("{}\0", result.push_reply).as_bytes()
        );
        let expected = derive_key_material(
            &client_key_source.pre_master,
            &client_key_source.random1,
            &result.server_key_source.random1,
            &client_key_source.random2,
            &result.server_key_source.random2,
            &CLIENT,
            &SERVER,
        );
        assert_eq!(result.key_material, expected);
    }

    #[test]
    fn a_client_that_asks_for_the_push_reply_waits_to_acknowledge_the_key() {
        let client_message = KeyMethod2Message {
            options_string: "V4,proto TCPv4_CLIENT".to_owned(),
            username: String::new(),
            password: String::new(),
            peer_info: "IV_PROTO=134\nIV_CIPHERS=AES-256-GCM\nIV_MTU=1500\n".to_owned(),
            key_source: KeySource {
                pre_master: vec![9; 48],
                random1: [3; 32],
                random2: [4; 32],
            },
        }
        .encode(false)
        .expect("client message");
        let mut stream = Duplex {
            input: Cursor::new(client_message),
            output: Vec::new(),
        };
        let push = ServerPushConfig::default();
        let result = accept(
            &mut stream,
            &ServerHandshakeConfig {
                client_session_id: &CLIENT,
                server_session_id: &SERVER,
                protocol: TlsProtocol::Tcp4Server,
                tls_auth: false,
                compression: CompressionSettings::default(),
                data_ciphers: &["AES-256-GCM"],
                fallback_cipher: "AES-256-GCM",
                auth: "SHA256",
                mtu: 1500,
                peer_id: None,
                push: &push,
                users: &[],
            },
        )
        .expect("the server does not wait for a request");
        assert!(result.push_reply.starts_with("PUSH_REPLY"));
        assert!(result.push_pending);
        assert!(
            !stream
                .output
                .windows(10)
                .any(|bytes| bytes == b"PUSH_REPLY")
        );
    }

    #[test]
    fn cipher_negotiation_takes_the_server_order_and_reads_ncp_defaults() {
        assert_eq!(
            negotiate_server_cipher(
                "IV_NCP=2\n",
                "V4,cipher AES-128-GCM",
                &["AES-256-GCM", "AES-128-GCM"],
                Some("AES-256-GCM"),
            )
            .unwrap(),
            "AES-256-GCM"
        );
        assert_eq!(
            negotiate_server_cipher(
                "IV_CIPHERS=CHACHA20-POLY1305:AES-128-GCM\n",
                "V4",
                &["AES-256-GCM", "AES-128-GCM"],
                Some("AES-256-GCM"),
            )
            .unwrap(),
            "AES-128-GCM"
        );
        assert!(matches!(
            negotiate_server_cipher(
                "IV_CIPHERS=CHACHA20-POLY1305\n",
                "V4",
                &["AES-256-GCM"],
                Some("AES-256-GCM"),
            ),
            Err(ServerHandshakeError::CipherNegotiation)
        ));
    }
}
