//! The key-method-2 option string and peer-info a TLS client or server sends.

use super::KeySource;
use super::compression::{AllowCompression, CompressionSettings, resolve_allow_compression};

/// The `IV_VER` this client advertises, matching the reference.
pub const TLS_ADVERTISED_VERSION: &str = "2.6.14";

/// `IV_PROTO` bits the reference defines.
pub const TLS_IV_PROTO_DATA_V2: u32 = 1 << 1;
/// The client asks for a pushed configuration.
pub const TLS_IV_PROTO_REQUEST_PUSH: u32 = 1 << 2;
/// The peer derives its keys through the TLS exporter.
pub const TLS_IV_PROTO_TLS_KEY_EXPORT: u32 = 1 << 3;
/// The peer understands `AUTH_PENDING`.
pub const TLS_IV_PROTO_AUTH_PENDING_KW: u32 = 1 << 4;
/// The peer negotiates a cipher peer to peer.
pub const TLS_IV_PROTO_NCP_P2P: u32 = 1 << 5;
/// The peer sends `OCC_EXIT` over the control channel.
pub const TLS_IV_PROTO_CC_EXIT_NOTIFY: u32 = 1 << 7;
/// The peer understands a temporary authentication failure.
pub const TLS_IV_PROTO_AUTH_FAIL_TEMP: u32 = 1 << 8;

/// The default `data-ciphers` list, in advertisement order.
pub const DEFAULT_DATA_CIPHERS: [&str; 3] = ["AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"];

/// How a remote is addressed; it selects the `proto` token.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TlsProtocol {
    #[default]
    Udp4,
    Udp6,
    Tcp4Client,
    Tcp6Client,
    Tcp4Server,
    Tcp6Server,
}

impl TlsProtocol {
    /// The `proto` token a config's `network` names.
    #[must_use]
    pub fn from_network(network: &str, client: bool) -> Self {
        match network.trim() {
            "udp6" => Self::Udp6,
            "tcp" | "tcp4" => {
                if client {
                    Self::Tcp4Client
                } else {
                    Self::Tcp4Server
                }
            }
            "tcp6" => {
                if client {
                    Self::Tcp6Client
                } else {
                    Self::Tcp6Server
                }
            }
            _ => Self::Udp4,
        }
    }

    /// The token the reference writes after `proto`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Udp4 => "UDPv4",
            Self::Udp6 => "UDPv6",
            Self::Tcp4Client => "TCPv4_CLIENT",
            Self::Tcp6Client => "TCPv6_CLIENT",
            Self::Tcp4Server => "TCPv4_SERVER",
            Self::Tcp6Server => "TCPv6_SERVER",
        }
    }
}

/// The `keysize` token for a cipher name, or nothing for an unsupported one.
#[must_use]
pub fn cipher_key_bits(name: &str) -> Option<u16> {
    let bits = match name {
        "AES-128-GCM" | "AES-128-CBC" | "AES-128-CFB" | "AES-128-OFB" | "ARIA-128-CBC"
        | "ARIA-128-CFB" | "ARIA-128-OFB" | "CAMELLIA-128-CBC" | "CAMELLIA-128-CFB"
        | "CAMELLIA-128-OFB" | "SEED-CBC" | "SEED-CFB" | "SEED-OFB" | "SM4-CBC" | "SM4-CFB"
        | "SM4-OFB" | "BF-CBC" | "BF-CFB" | "BF-OFB" | "CAST5-CBC" | "CAST5-CFB" | "CAST5-OFB"
        | "DES-EDE-CBC" | "DES-EDE-CFB" | "DES-EDE-OFB" => 128,
        "AES-192-GCM" | "AES-192-CBC" | "AES-192-CFB" | "AES-192-OFB" | "ARIA-192-CBC"
        | "ARIA-192-CFB" | "ARIA-192-OFB" | "CAMELLIA-192-CBC" | "CAMELLIA-192-CFB"
        | "CAMELLIA-192-OFB" | "DES-EDE3-CBC" | "DES-EDE3-CFB" | "DES-EDE3-OFB" => 192,
        "AES-256-GCM" | "AES-256-CBC" | "AES-256-CFB" | "AES-256-OFB" | "ARIA-256-CBC"
        | "ARIA-256-CFB" | "ARIA-256-OFB" | "CAMELLIA-256-CBC" | "CAMELLIA-256-CFB"
        | "CAMELLIA-256-OFB" | "CHACHA20-POLY1305" => 256,
        "DES-CBC" | "DES-CFB" | "DES-OFB" => 64,
        "NONE" => 0,
        _ => return None,
    };
    Some(bits)
}

/// The option string a key-method-2 message carries.
#[must_use]
pub fn tls_options_string(
    protocol: TlsProtocol,
    is_client: bool,
    tls_auth: bool,
    compression: CompressionSettings,
    cipher: Option<&str>,
    auth: Option<&str>,
    tun_mtu: u32,
) -> String {
    use std::fmt::Write as _;

    let tun_mtu = if tun_mtu == 0 { 1500 } else { tun_mtu };
    let link_mtu = tun_mtu + 50;
    let mut options = String::with_capacity(192);
    options.push_str("V4,dev-type tun,link-mtu ");
    let _ = write!(
        options,
        "{link_mtu},tun-mtu {tun_mtu},proto {}",
        protocol.as_str()
    );
    if compression.framing_enabled() {
        options.push_str(",comp-lzo");
    }
    let cipher = cipher.unwrap_or("AES-256-GCM");
    options.push_str(",cipher ");
    options.push_str(cipher);
    let auth = auth.unwrap_or("SHA1");
    options.push_str(",auth ");
    options.push_str(auth);
    if let Some(bits) = cipher_key_bits(cipher) {
        options.push_str(",keysize ");
        let _ = write!(options, "{bits}");
    }
    if tls_auth {
        options.push_str(",tls-auth");
    }
    options.push_str(",key-method 2,");
    options.push_str(if is_client {
        "tls-client"
    } else {
        "tls-server"
    });
    options
}

/// Whether the advertised list lets the peer use NCP v2.
#[must_use]
pub fn supports_ncp_v2(ciphers: &[&str]) -> bool {
    let mut aes128 = false;
    let mut aes256 = false;
    for cipher in ciphers {
        match *cipher {
            "AES-128-GCM" => aes128 = true,
            "AES-256-GCM" => aes256 = true,
            _ => {}
        }
    }
    aes128 && aes256
}

/// The data ciphers a peer-info advertises: the config's list, or the default.
#[must_use]
pub fn advertised_data_ciphers(ciphers: &[String]) -> Vec<&str> {
    if ciphers.is_empty() {
        DEFAULT_DATA_CIPHERS.to_vec()
    } else {
        ciphers.iter().map(String::as_str).collect()
    }
}

fn platform_token() -> &'static str {
    match std::env::consts::OS {
        "macos" | "ios" => "mac",
        "windows" => "win",
        "freebsd" => "freebsd",
        "netbsd" => "netbsd",
        "openbsd" => "openbsd",
        "solaris" => "solaris",
        "android" => "android",
        _ => "linux",
    }
}

/// The `IV_PROTO` value a client advertises.
#[must_use]
pub fn client_iv_proto(request_push: bool) -> u32 {
    // The exporter is not carried yet, so this bit stays out and the peer keeps the PRF.
    let mut proto = TLS_IV_PROTO_DATA_V2 | TLS_IV_PROTO_CC_EXIT_NOTIFY;
    if request_push {
        proto |=
            TLS_IV_PROTO_REQUEST_PUSH | TLS_IV_PROTO_AUTH_PENDING_KW | TLS_IV_PROTO_AUTH_FAIL_TEMP;
    } else {
        proto |= TLS_IV_PROTO_NCP_P2P;
    }
    proto
}

/// The peer-info a TLS client sends.
#[must_use]
pub fn client_peer_info(
    request_push: bool,
    ciphers: &[&str],
    mtu: u32,
    allow_compression: AllowCompression,
) -> String {
    use std::fmt::Write as _;

    let mut peer_info = String::with_capacity(256);
    peer_info.push_str("IV_VER=");
    peer_info.push_str(TLS_ADVERTISED_VERSION);
    peer_info.push('\n');
    peer_info.push_str("IV_PLAT=");
    peer_info.push_str(platform_token());
    peer_info.push('\n');
    if supports_ncp_v2(ciphers) {
        peer_info.push_str("IV_NCP=2\n");
    }
    peer_info.push_str("IV_CIPHERS=");
    for (index, cipher) in ciphers.iter().enumerate() {
        if index != 0 {
            peer_info.push(':');
        }
        peer_info.push_str(cipher);
    }
    peer_info.push('\n');
    peer_info.push_str("IV_PROTO=");
    let _ = write!(peer_info, "{}", client_iv_proto(request_push));
    peer_info.push('\n');
    if request_push {
        peer_info.push_str("IV_SSO=webauth,openurl,crtext\n");
        peer_info.push_str("IV_MTU=");
        let _ = write!(peer_info, "{}", if mtu == 0 { 1500 } else { mtu });
        peer_info.push('\n');
    }
    peer_info.push_str("IV_LZ4=1\nIV_LZ4v2=1\n");
    if allow_compression == AllowCompression::StubOnly {
        peer_info.push_str("IV_LZO_STUB=1\n");
    } else {
        peer_info.push_str("IV_LZO=1\n");
    }
    peer_info.push_str("IV_COMP_STUB=1\nIV_COMP_STUBv2=1\nIV_TCPNL=1\n");
    peer_info
}

/// The peer-info a TLS server sends.
#[must_use]
pub fn server_peer_info(ciphers: &[&str]) -> String {
    use std::fmt::Write as _;

    let mut peer_info = String::with_capacity(128);
    peer_info.push_str("IV_PROTO=");
    let _ = write!(
        peer_info,
        "{}",
        TLS_IV_PROTO_DATA_V2 | TLS_IV_PROTO_CC_EXIT_NOTIFY
    );
    peer_info.push('\n');
    if supports_ncp_v2(ciphers) {
        peer_info.push_str("IV_NCP=2\n");
    }
    if !ciphers.is_empty() {
        peer_info.push_str("IV_CIPHERS=");
        for (index, cipher) in ciphers.iter().enumerate() {
            if index != 0 {
                peer_info.push(':');
            }
            peer_info.push_str(cipher);
        }
        peer_info.push('\n');
    }
    peer_info
}

/// Resolve the compression policy a client advertises.
pub fn client_allow_compression(
    requested: &str,
    compression: CompressionSettings,
) -> Result<AllowCompression, super::CompressionError> {
    resolve_allow_compression(requested, compression)
}

impl KeySource {
    /// Draw a fresh key source. A client draws the 48-byte pre-master; a
    /// server does not.
    pub fn generate(is_client: bool) -> Result<Self, getrandom::Error> {
        let mut random1 = [0u8; 32];
        let mut random2 = [0u8; 32];
        getrandom::fill(&mut random1)?;
        getrandom::fill(&mut random2)?;
        let pre_master = if is_client {
            let mut pre_master = vec![0u8; 48];
            getrandom::fill(&mut pre_master)?;
            pre_master
        } else {
            Vec::new()
        };
        Ok(Self {
            pre_master,
            random1,
            random2,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_client_option_string_matches_the_reference_layout() {
        let compression = CompressionSettings::default();
        assert_eq!(
            tls_options_string(
                TlsProtocol::Udp4,
                true,
                false,
                compression,
                None,
                None,
                1500,
            ),
            "V4,dev-type tun,link-mtu 1550,tun-mtu 1500,proto UDPv4,cipher AES-256-GCM,auth SHA1,keysize 256,key-method 2,tls-client"
        );
    }

    #[test]
    fn compression_adds_comp_lzo_and_tls_auth_adds_its_token() {
        let compression = CompressionSettings::resolve("lz4", "").unwrap();
        let options = tls_options_string(
            TlsProtocol::Tcp6Client,
            true,
            true,
            compression,
            Some("AES-128-GCM"),
            Some("SHA256"),
            1400,
        );
        assert!(options.contains(",link-mtu 1450,tun-mtu 1400,proto TCPv6_CLIENT,comp-lzo,cipher AES-128-GCM,auth SHA256,keysize 128,tls-auth,key-method 2,tls-client"));
    }

    #[test]
    fn the_client_peer_info_advertises_the_defaults_and_the_push_request() {
        let peer_info = client_peer_info(
            true,
            &DEFAULT_DATA_CIPHERS,
            1500,
            AllowCompression::StubOnly,
        );
        assert!(peer_info.contains("IV_NCP=2\n"));
        assert!(peer_info.contains("IV_CIPHERS=AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305\n"));
        assert!(peer_info.contains("IV_SSO=webauth,openurl,crtext\n"));
        assert!(peer_info.contains("IV_MTU=1500\n"));
        assert!(peer_info.contains("IV_LZO_STUB=1\n"));
        assert!(!peer_info.contains("IV_LZO=1\n"));
        assert!(peer_info.ends_with("IV_TCPNL=1\n"));
        assert_eq!(
            client_iv_proto(true) & TLS_IV_PROTO_REQUEST_PUSH,
            TLS_IV_PROTO_REQUEST_PUSH
        );
        assert_eq!(
            client_iv_proto(true) & TLS_IV_PROTO_TLS_KEY_EXPORT,
            0,
            "the client derives the PRF, so it must not offer the exporter"
        );
    }

    #[test]
    fn a_server_advertises_only_the_common_protocol_bits_and_its_ciphers() {
        let peer_info = server_peer_info(&["AES-256-GCM", "AES-128-GCM"]);
        assert!(peer_info.starts_with("IV_PROTO="));
        assert!(peer_info.contains("IV_NCP=2\nIV_CIPHERS=AES-256-GCM:AES-128-GCM\n"));
        assert!(!peer_info.contains("IV_VER="));
        assert!(
            !peer_info.contains(&format!(
                "IV_PROTO={}",
                TLS_IV_PROTO_DATA_V2 | TLS_IV_PROTO_TLS_KEY_EXPORT | TLS_IV_PROTO_CC_EXIT_NOTIFY
            )),
            "the server derives the PRF, so it must not offer the exporter"
        );
    }

    #[test]
    fn the_cipher_key_size_table_agrees_with_the_reference() {
        assert_eq!(cipher_key_bits("AES-256-GCM"), Some(256));
        assert_eq!(cipher_key_bits("AES-192-CBC"), Some(192));
        assert_eq!(cipher_key_bits("DES-CBC"), Some(64));
        assert_eq!(cipher_key_bits("NONE"), Some(0));
        assert_eq!(cipher_key_bits("made-up"), None);
    }

    #[test]
    fn a_generated_client_key_source_is_the_right_shape() {
        let source = KeySource::generate(true).unwrap();
        assert_eq!(source.pre_master.len(), 48);
        assert_ne!(source.random1, [0u8; 32]);
        assert_ne!(source.random2, [0u8; 32]);
        let server = KeySource::generate(false).unwrap();
        assert_eq!(server.pre_master.len(), 0);
    }

    #[test]
    fn ncp_needs_both_aes_gcm_widths() {
        assert!(supports_ncp_v2(&["AES-256-GCM", "AES-128-GCM"]));
        assert!(!supports_ncp_v2(&["AES-256-GCM"]));
    }
}
