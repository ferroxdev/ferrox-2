//! The client half of the TLS key-method-2 exchange and the pushed reply.

use std::io::{Read, Write};

use super::{
    KEY_METHOD_2, KeyMethod2Message, KeySource, PushedOptions, SessionId, derive_key_material,
    write_length_prefixed,
};

/// The most a pushed reply may occupy before it is refused.
const PUSH_REPLY_MAX: usize = 64 * 1024;

/// An optional key-method string never reaches this; a control directive's
/// leading two ASCII bytes always do.
const KEY_METHOD_FIELD_MAX: usize = 16 * 1024;

/// What the client sends during the exchange.
#[derive(Clone, Copy, Debug)]
pub struct ClientHandshakeConfig<'a> {
    pub client_session_id: &'a SessionId,
    pub server_session_id: &'a SessionId,
    pub options_string: &'a str,
    pub username: &'a str,
    pub password: &'a str,
    pub peer_info: &'a str,
    pub request_push: bool,
    pub pushed_remote_host: Option<std::net::IpAddr>,
}

/// The secrets and configuration one exchange produced.
#[derive(Debug)]
pub struct ClientHandshake {
    pub key_source: KeySource,
    pub server_random1: [u8; 32],
    pub server_random2: [u8; 32],
    pub key_material: [u8; 256],
    pub pushed: Option<PushedOptions>,
}

/// Why the exchange did not complete.
#[derive(Debug)]
pub enum ClientHandshakeError {
    Io(std::io::Error),
    KeyMethod(&'static str),
    PushReply,
    /// The peer selected the TLS exporter, which this client does not carry.
    UnsupportedKeyDerivation,
    Entropy(getrandom::Error),
}

impl std::fmt::Display for ClientHandshakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "key-method-2 io: {error}"),
            Self::KeyMethod(reason) => write!(f, "key-method-2: {reason}"),
            Self::PushReply => f.write_str("push reply is malformed"),
            Self::UnsupportedKeyDerivation => {
                f.write_str("the peer selected the TLS exporter, which is not carried")
            }
            Self::Entropy(error) => write!(f, "key-method-2 entropy: {error}"),
        }
    }
}

impl From<std::io::Error> for ClientHandshakeError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// Run key-method 2, and the pushed configuration when it was requested, over
/// the plaintext inside the TLS stream.
pub fn exchange(
    stream: &mut (impl Read + Write),
    config: &ClientHandshakeConfig<'_>,
) -> Result<ClientHandshake, ClientHandshakeError> {
    let key_source = KeySource::generate(true).map_err(ClientHandshakeError::Entropy)?;
    let client_message =
        encode_client_message(config, &key_source).map_err(ClientHandshakeError::KeyMethod)?;
    stream.write_all(&client_message)?;
    stream.flush()?;
    if config.request_push {
        stream.write_all(b"PUSH_REQUEST\0")?;
        stream.flush()?;
    }
    let (response, leftover) = read_key_method2_raw(stream, true)?;
    let server = KeyMethod2Message::decode_server_key_source(&response)
        .map_err(ClientHandshakeError::KeyMethod)?;
    let key_material = derive_key_material(
        &key_source.pre_master,
        &key_source.random1,
        &server.random1,
        &key_source.random2,
        &server.random2,
        config.client_session_id,
        config.server_session_id,
    );
    let pushed = if config.request_push {
        let mut replies = std::io::Cursor::new(leftover).chain(stream);
        let reply = read_push_reply(&mut replies)?;
        let pushed = PushedOptions::parse(&reply, config.pushed_remote_host)
            .ok_or(ClientHandshakeError::PushReply)?;
        if pushed
            .key_derivation
            .as_deref()
            .is_some_and(|value| value.eq_ignore_ascii_case("tls-ekm"))
            || pushed
                .protocol_flags
                .iter()
                .any(|flag| flag.eq_ignore_ascii_case("tls-ekm"))
        {
            return Err(ClientHandshakeError::UnsupportedKeyDerivation);
        }
        Some(pushed)
    } else {
        None
    };
    Ok(ClientHandshake {
        key_source,
        server_random1: server.random1,
        server_random2: server.random2,
        key_material,
        pushed,
    })
}

fn encode_client_message(
    config: &ClientHandshakeConfig<'_>,
    key_source: &KeySource,
) -> Result<Vec<u8>, &'static str> {
    let length_prefixed = |value: &str| 2 + value.len() + 1;
    let capacity = 4
        + 1
        + 48
        + 64
        + length_prefixed(config.options_string)
        + length_prefixed(config.username)
        + length_prefixed(config.password)
        + length_prefixed(config.peer_info);
    let mut out = Vec::with_capacity(capacity);
    out.extend_from_slice(&0u32.to_be_bytes());
    out.push(KEY_METHOD_2);
    if key_source.pre_master.len() != 48 {
        return Err("client key source pre-master must be 48 bytes");
    }
    out.extend_from_slice(&key_source.pre_master);
    out.extend_from_slice(&key_source.random1);
    out.extend_from_slice(&key_source.random2);
    write_length_prefixed(&mut out, config.options_string)?;
    write_length_prefixed(&mut out, config.username)?;
    write_length_prefixed(&mut out, config.password)?;
    write_length_prefixed(&mut out, config.peer_info)?;
    Ok(out)
}

/// Why a key-method-2 record could not be read off the TLS stream.
#[derive(Debug)]
pub(super) enum KeyMethodReadError {
    Io(std::io::Error),
    KeyMethod(&'static str),
}

impl From<KeyMethodReadError> for ClientHandshakeError {
    fn from(error: KeyMethodReadError) -> Self {
        match error {
            KeyMethodReadError::Io(error) => Self::Io(error),
            KeyMethodReadError::KeyMethod(reason) => Self::KeyMethod(reason),
        }
    }
}

/// Read one key-method-2 record: its five-byte header, key source, the option
/// string and the trailing strings; a server may omit the last strings, so
/// their bytes and any following control directive are returned as leftover.
pub(super) fn read_key_method2_raw(
    stream: &mut impl Read,
    from_server: bool,
) -> Result<(Vec<u8>, Vec<u8>), KeyMethodReadError> {
    let mut out = Vec::with_capacity(256);
    let mut header = [0u8; 5];
    stream
        .read_exact(&mut header)
        .map_err(KeyMethodReadError::Io)?;
    out.extend_from_slice(&header);
    if header[4] & 0x0f != 2 {
        return Err(KeyMethodReadError::KeyMethod("unsupported key-method"));
    }
    let source_len = if from_server { 64 } else { 48 + 64 };
    let start = out.len();
    out.resize(start + source_len, 0);
    stream
        .read_exact(&mut out[start..])
        .map_err(KeyMethodReadError::Io)?;
    let mut length_bytes = [0u8; 2];
    stream
        .read_exact(&mut length_bytes)
        .map_err(KeyMethodReadError::Io)?;
    let length = usize::from(u16::from_be_bytes(length_bytes));
    out.extend_from_slice(&length_bytes);
    let start = out.len();
    out.resize(start + length, 0);
    stream
        .read_exact(&mut out[start..])
        .map_err(KeyMethodReadError::Io)?;
    let mut leftover = Vec::new();
    for _ in 0..3 {
        let mut prefix = [0u8; 2];
        stream
            .read_exact(&mut prefix)
            .map_err(KeyMethodReadError::Io)?;
        let length = usize::from(u16::from_be_bytes(prefix));
        if from_server && length > KEY_METHOD_FIELD_MAX {
            leftover.extend_from_slice(&prefix);
            break;
        }
        out.extend_from_slice(&prefix);
        let start = out.len();
        out.resize(start + length, 0);
        stream
            .read_exact(&mut out[start..])
            .map_err(KeyMethodReadError::Io)?;
    }
    Ok((out, leftover))
}

fn read_push_reply(stream: &mut impl Read) -> Result<String, ClientHandshakeError> {
    let mut out = Vec::with_capacity(512);
    let mut buffer = [0u8; 512];
    loop {
        let read = stream.read(&mut buffer)?;
        if read == 0 {
            return Err(ClientHandshakeError::Io(std::io::Error::from(
                std::io::ErrorKind::UnexpectedEof,
            )));
        }
        if let Some(end) = buffer[..read].iter().position(|byte| *byte == 0) {
            if out.len() + end > PUSH_REPLY_MAX {
                return Err(ClientHandshakeError::PushReply);
            }
            out.extend_from_slice(&buffer[..end]);
            break;
        }
        out.extend_from_slice(&buffer[..read]);
        if out.len() > PUSH_REPLY_MAX {
            return Err(ClientHandshakeError::PushReply);
        }
    }
    match String::from_utf8(out) {
        Ok(text) => Ok(text),
        Err(error) => Ok(String::from_utf8_lossy(error.as_bytes()).into_owned()),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::openvpn::compression::CompressionSettings;
    use crate::openvpn::{PushedKind, TlsProtocol, tls_options_string};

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

    fn server_bytes(options: &str, push: &str) -> Vec<u8> {
        let message = KeyMethod2Message {
            options_string: options.to_owned(),
            username: String::new(),
            password: String::new(),
            peer_info: String::new(),
            key_source: KeySource {
                pre_master: Vec::new(),
                random1: [7; 32],
                random2: [8; 32],
            },
        }
        .encode(true)
        .expect("a server message");
        let mut bytes = message;
        bytes.extend_from_slice(format!("PUSH_REPLY,{push}\0").as_bytes());
        bytes
    }

    #[test]
    fn a_key_method_record_keeps_its_length_prefixes_on_the_stream() {
        let message = KeyMethod2Message {
            options_string: "V4".to_owned(),
            username: "user".to_owned(),
            password: "pass".to_owned(),
            peer_info: "IV_PROTO=134\n".to_owned(),
            key_source: KeySource {
                pre_master: vec![9; 48],
                random1: [3; 32],
                random2: [4; 32],
            },
        };
        let encoded = message.encode(false).expect("a client message");
        let mut stream = Cursor::new(encoded.clone());
        let (raw, leftover) = read_key_method2_raw(&mut stream, false).expect("the record reads");
        assert_eq!(raw, encoded);
        assert_eq!(leftover, Vec::new());
        let parsed = KeyMethod2Message::decode(&raw, false).expect("the client message decodes");
        assert_eq!(parsed, message);
    }

    #[test]
    fn the_client_sends_key_method_two_then_asks_for_the_push_reply() {
        let options = tls_options_string(
            TlsProtocol::Udp4,
            true,
            false,
            CompressionSettings::default(),
            None,
            None,
            1500,
        );
        let push =
            "ifconfig 10.8.0.2 255.255.255.255,cipher AES-256-GCM,peer-id 5,route 0.0.0.0 0.0.0.0";
        let mut stream = Duplex {
            input: Cursor::new(server_bytes(&options, push)),
            output: Vec::new(),
        };
        let config = ClientHandshakeConfig {
            client_session_id: &CLIENT,
            server_session_id: &SERVER,
            options_string: &options,
            username: "",
            password: "",
            peer_info: "IV_VER=2.6.14\n",
            request_push: true,
            pushed_remote_host: None,
        };
        let result = exchange(&mut stream, &config).expect("the exchange completes");
        assert_eq!(result.server_random1, [7; 32]);
        assert_eq!(result.server_random2, [8; 32]);
        assert_eq!(result.key_material.len(), 256);
        let pushed = result.pushed.expect("a pushed reply");
        assert_eq!(pushed.kind, PushedKind::Reply);
        assert_eq!(pushed.selected_cipher.as_deref(), Some("AES-256-GCM"));
        assert_eq!(pushed.peer_id, Some(5));
        assert_eq!(pushed.local_addresses.len(), 1);
        let sent = &stream.output;
        let client_message =
            KeyMethod2Message::decode(&sent[..sent.len() - b"PUSH_REQUEST\0".len()], false)
                .expect("the client message");
        assert_eq!(client_message.options_string, options);
        assert!(sent.ends_with(b"PUSH_REQUEST\0"));
    }

    #[test]
    fn a_server_that_omits_peer_info_still_reaches_the_push_reply() {
        let options = tls_options_string(
            TlsProtocol::Udp4,
            true,
            false,
            CompressionSettings::default(),
            None,
            None,
            1500,
        );
        let push = "ifconfig 10.8.0.2 255.255.255.255,cipher AES-256-GCM,peer-id 5";
        let mut bytes = KeyMethod2Message {
            options_string: options.clone(),
            username: String::new(),
            password: String::new(),
            peer_info: String::new(),
            key_source: KeySource {
                pre_master: Vec::new(),
                random1: [7; 32],
                random2: [8; 32],
            },
        }
        .encode(true)
        .expect("a server message");
        bytes.truncate(bytes.len() - 3);
        bytes.extend_from_slice(format!("PUSH_REPLY,{push}\0").as_bytes());
        let mut stream = Duplex {
            input: Cursor::new(bytes),
            output: Vec::new(),
        };
        let config = ClientHandshakeConfig {
            client_session_id: &CLIENT,
            server_session_id: &SERVER,
            options_string: &options,
            username: "",
            password: "",
            peer_info: "",
            request_push: true,
            pushed_remote_host: None,
        };
        let result = exchange(&mut stream, &config).expect("the exchange completes");
        let pushed = result.pushed.expect("a pushed reply");
        assert_eq!(pushed.selected_cipher.as_deref(), Some("AES-256-GCM"));
        assert_eq!(pushed.peer_id, Some(5));
        assert!(stream.output.ends_with(b"PUSH_REQUEST\0"));
    }

    #[test]
    fn the_derived_material_matches_the_public_derivation() {
        let options = "V4";
        let mut stream = Duplex {
            input: Cursor::new(server_bytes(options, "cipher AES-128-GCM")),
            output: Vec::new(),
        };
        let config = ClientHandshakeConfig {
            client_session_id: &CLIENT,
            server_session_id: &SERVER,
            options_string: options,
            username: "",
            password: "",
            peer_info: "",
            request_push: true,
            pushed_remote_host: None,
        };
        let result = exchange(&mut stream, &config).expect("the exchange completes");
        let expected = derive_key_material(
            &result.key_source.pre_master,
            &result.key_source.random1,
            &result.server_random1,
            &result.key_source.random2,
            &result.server_random2,
            &CLIENT,
            &SERVER,
        );
        assert_eq!(result.key_material, expected);
    }

    #[test]
    fn a_server_that_selects_the_exporter_is_refused() {
        let mut stream = Duplex {
            input: Cursor::new(server_bytes("V4", "key-derivation tls-ekm")),
            output: Vec::new(),
        };
        let config = ClientHandshakeConfig {
            client_session_id: &CLIENT,
            server_session_id: &SERVER,
            options_string: "V4",
            username: "",
            password: "",
            peer_info: "",
            request_push: true,
            pushed_remote_host: None,
        };
        assert!(matches!(
            exchange(&mut stream, &config),
            Err(ClientHandshakeError::UnsupportedKeyDerivation)
        ));
    }

    #[test]
    fn a_non_key_method_two_reply_is_refused() {
        let mut bytes = server_bytes("V4", "cipher AES-128-GCM");
        bytes[4] = 1;
        let mut stream = Duplex {
            input: Cursor::new(bytes),
            output: Vec::new(),
        };
        let config = ClientHandshakeConfig {
            client_session_id: &CLIENT,
            server_session_id: &SERVER,
            options_string: "V4",
            username: "",
            password: "",
            peer_info: "",
            request_push: false,
            pushed_remote_host: None,
        };
        assert!(matches!(
            exchange(&mut stream, &config),
            Err(ClientHandshakeError::KeyMethod(_))
        ));
    }

    #[test]
    fn a_push_reply_at_the_bound_is_read_and_one_byte_over_is_refused() {
        let mut exact = vec![b'a'; PUSH_REPLY_MAX];
        exact.push(0);
        assert_eq!(
            read_push_reply(&mut Cursor::new(exact)).expect("the bound reads"),
            "a".repeat(PUSH_REPLY_MAX)
        );
        let mut over = vec![b'a'; PUSH_REPLY_MAX + 1];
        over.push(0);
        assert!(matches!(
            read_push_reply(&mut Cursor::new(over)),
            Err(ClientHandshakeError::PushReply)
        ));
    }
}
