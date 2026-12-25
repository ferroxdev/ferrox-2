use std::fmt;
use std::io::{Read as _, Write as _};
use std::sync::Arc;

use rustls::SignatureScheme as TlsSignatureScheme;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    ClientConfig, ClientConnection, DistinguishedName, ProtocolVersion, ServerConfig,
    ServerConnection,
};

use crate::ikev2::cert::{
    CertificateCredentials, CertificateTrust, KeyUsageRole, certificate_identity_from_der,
    verify_tls_peer_certificate,
};
use crate::ikev2::eap::{EapServerOutcome, EapServerResult};
use crate::ikev2::wire::{
    CERT_X509, CertificatePayload, EAP_CODE_REQUEST, EAP_CODE_RESPONSE, EAP_CODE_SUCCESS,
    EAP_TYPE_TLS, EAPPacket, ID_FQDN, ID_RFC822, Identification, PAYLOAD_IDI,
};

const EAP_TLS_FLAG_LENGTH_INCLUDED: u8 = 0x80;
const EAP_TLS_FLAG_MORE_FRAGMENTS: u8 = 0x40;
const EAP_TLS_FLAG_START: u8 = 0x20;
const EAP_TLS_FLAG_RESERVED_MASK: u8 = 0x1f;
const EAP_TLS_FRAGMENT_SIZE: usize = 1024;
const EAP_TLS_MAXIMUM_MESSAGE_LENGTH: usize = 64 * 1024;
const EAP_TLS_MAXIMUM_MESSAGE_COUNT: usize = 64;
const EAP_TLS_KEY_MATERIAL_LENGTH: usize = 128;
const EAP_TLS_MASTER_SESSION_KEY_SIZE: usize = 64;
const EAP_TLS_EXPORTER_LABEL: &[u8] = b"client EAP encryption";
const EAP_TLS_EXPORTER_LABEL_TLS13: &[u8] = b"EXPORTER_EAP_TLS_Key_Material";

#[derive(Clone)]
pub(crate) struct EapTlsClientConfig {
    pub(crate) credentials: CertificateCredentials,
    pub(crate) trust: CertificateTrust,
    pub(crate) server_identity: Identification,
    pub(crate) identity: Vec<u8>,
    pub(crate) default_initiator: Identification,
}

#[derive(Clone)]
pub(crate) struct EapTlsServerConfig {
    pub(crate) credentials: Option<CertificateCredentials>,
    pub(crate) client_trust: CertificateTrust,
}

struct TlsServerVerifier {
    trust: CertificateTrust,
    identity: Identification,
    algorithms: WebPkiSupportedAlgorithms,
}

impl fmt::Debug for TlsServerVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsServerVerifier").finish_non_exhaustive()
    }
}

fn tls_payloads(
    leaf: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
) -> Vec<CertificatePayload> {
    let mut payloads = Vec::with_capacity(1 + intermediates.len());
    payloads.push(CertificatePayload {
        encoding: CERT_X509,
        data: leaf.as_ref().to_vec(),
    });
    for certificate in intermediates {
        payloads.push(CertificatePayload {
            encoding: CERT_X509,
            data: certificate.as_ref().to_vec(),
        });
    }
    payloads
}

impl ServerCertVerifier for TlsServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let payloads = tls_payloads(end_entity, intermediates);
        verify_tls_peer_certificate(
            &payloads,
            &self.trust,
            Some(&self.identity),
            KeyUsageRole::Server,
        )
        .map(|_| ServerCertVerified::assertion())
        .map_err(rustls::Error::General)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<TlsSignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

struct TlsClientVerifier {
    trust: CertificateTrust,
    algorithms: WebPkiSupportedAlgorithms,
}

impl fmt::Debug for TlsClientVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsClientVerifier").finish_non_exhaustive()
    }
}

impl ClientCertVerifier for TlsClientVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let payloads = tls_payloads(end_entity, intermediates);
        verify_tls_peer_certificate(&payloads, &self.trust, None, KeyUsageRole::Client)
            .map(|_| ClientCertVerified::assertion())
            .map_err(rustls::Error::General)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<TlsSignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn certificate_chain(credentials: &CertificateCredentials) -> Vec<CertificateDer<'static>> {
    credentials
        .chain()
        .iter()
        .cloned()
        .map(CertificateDer::from)
        .collect()
}

fn private_key(credentials: &CertificateCredentials) -> Result<PrivateKeyDer<'static>, String> {
    let der = credentials.key_pkcs8()?;
    Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der)))
}

fn build_client_tls_config(config: &EapTlsClientConfig) -> Result<Arc<ClientConfig>, String> {
    let provider = rustls::crypto::ring::default_provider();
    let algorithms = provider.signature_verification_algorithms;
    let verifier = Arc::new(TlsServerVerifier {
        trust: config.trust.clone(),
        identity: config.server_identity.clone(),
        algorithms,
    });
    let mut tls_config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("configure EAP-TLS client: {error}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(
            certificate_chain(&config.credentials),
            private_key(&config.credentials)?,
        )
        .map_err(|error| format!("configure EAP-TLS client certificate: {error}"))?;
    tls_config.enable_sni = false;
    tls_config.resumption = rustls::client::Resumption::disabled();
    tls_config.require_ems = true;
    Ok(Arc::new(tls_config))
}

fn build_server_tls_config(config: &EapTlsServerConfig) -> Result<Arc<ServerConfig>, String> {
    let credentials = config
        .credentials
        .as_ref()
        .ok_or_else(|| "EAP-TLS server certificate is unavailable".to_owned())?;
    let provider = rustls::crypto::ring::default_provider();
    let algorithms = provider.signature_verification_algorithms;
    let verifier = Arc::new(TlsClientVerifier {
        trust: config.client_trust.clone(),
        algorithms,
    });
    let mut tls_config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("configure EAP-TLS server: {error}"))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certificate_chain(credentials), private_key(credentials)?)
        .map_err(|error| format!("configure EAP-TLS server certificate: {error}"))?;
    tls_config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    tls_config.send_tls13_tickets = 0;
    tls_config.max_tls13_tickets = 0;
    tls_config.require_ems = true;
    Ok(Arc::new(tls_config))
}

struct TlsPacket<'a> {
    flags: u8,
    message_length: u32,
    data: &'a [u8],
}

impl TlsPacket<'_> {
    fn is_acknowledgement(&self) -> bool {
        self.flags == 0 && self.data.is_empty()
    }

    fn to_eap_packet(&self, code: u8, identifier: u8) -> EAPPacket {
        let mut type_data = Vec::with_capacity(5 + self.data.len());
        type_data.push(self.flags);
        if self.flags & EAP_TLS_FLAG_LENGTH_INCLUDED != 0 {
            type_data.extend_from_slice(&self.message_length.to_be_bytes());
        }
        type_data.extend_from_slice(self.data);
        EAPPacket {
            code,
            identifier,
            packet_type: EAP_TYPE_TLS,
            type_data,
        }
    }
}

fn parse_tls_packet(packet: &EAPPacket) -> Result<TlsPacket<'_>, String> {
    if packet.packet_type != EAP_TYPE_TLS {
        return Err(format!(
            "expected EAP-TLS packet, got type {}",
            packet.packet_type
        ));
    }
    let Some((&flags, mut payload)) = packet.type_data.split_first() else {
        return Err("truncated EAP-TLS packet".to_owned());
    };
    if flags & EAP_TLS_FLAG_RESERVED_MASK != 0 {
        return Err(format!("EAP-TLS packet sets reserved flags: {flags}"));
    }
    let mut message_length = 0u32;
    if flags & EAP_TLS_FLAG_LENGTH_INCLUDED != 0 {
        if payload.len() < 4 {
            return Err("truncated EAP-TLS message length".to_owned());
        }
        message_length = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
        payload = &payload[4..];
    }
    Ok(TlsPacket {
        flags,
        message_length,
        data: payload,
    })
}

struct TlsFragmentSender {
    pending: Vec<u8>,
    offset: usize,
    total: usize,
    fragmented: bool,
    started: bool,
}

impl TlsFragmentSender {
    fn new() -> Self {
        Self {
            pending: Vec::new(),
            offset: 0,
            total: 0,
            fragmented: false,
            started: false,
        }
    }

    fn reset(&mut self, message: Vec<u8>) {
        self.total = message.len();
        self.fragmented = message.len() > EAP_TLS_FRAGMENT_SIZE;
        self.pending = message;
        self.offset = 0;
        self.started = false;
    }

    fn has_pending(&self) -> bool {
        self.offset < self.pending.len()
    }

    fn next(&mut self, code: u8, identifier: u8) -> EAPPacket {
        let remaining = self.pending.len() - self.offset;
        let take = remaining.min(EAP_TLS_FRAGMENT_SIZE);
        let end = self.offset + take;
        let mut flags = 0u8;
        if remaining > EAP_TLS_FRAGMENT_SIZE {
            flags |= EAP_TLS_FLAG_MORE_FRAGMENTS;
        }
        let mut message_length = 0u32;
        if self.fragmented && !self.started {
            flags |= EAP_TLS_FLAG_LENGTH_INCLUDED;
            message_length = self.total as u32;
        }
        let mut type_data = Vec::with_capacity(5 + take);
        type_data.push(flags);
        if flags & EAP_TLS_FLAG_LENGTH_INCLUDED != 0 {
            type_data.extend_from_slice(&message_length.to_be_bytes());
        }
        type_data.extend_from_slice(&self.pending[self.offset..end]);
        self.started = true;
        self.offset = end;
        EAPPacket {
            code,
            identifier,
            packet_type: EAP_TYPE_TLS,
            type_data,
        }
    }
}

struct TlsFragmentReceiver {
    buffer: Vec<u8>,
    expected_length: u32,
    receiving: bool,
}

impl TlsFragmentReceiver {
    fn new() -> Self {
        Self {
            buffer: Vec::new(),
            expected_length: 0,
            receiving: false,
        }
    }

    fn accept(&mut self, packet: &TlsPacket<'_>) -> Result<bool, String> {
        if packet.flags & EAP_TLS_FLAG_LENGTH_INCLUDED != 0 {
            if self.receiving {
                return Err("EAP-TLS continuation fragment declares a message length".to_owned());
            }
            if u64::from(packet.message_length) > EAP_TLS_MAXIMUM_MESSAGE_LENGTH as u64 {
                return Err(format!(
                    "EAP-TLS message length exceeds limit: {}",
                    packet.message_length
                ));
            }
            if u64::try_from(packet.data.len()).unwrap_or(u64::MAX)
                > u64::from(packet.message_length)
            {
                return Err("EAP-TLS fragment exceeds the declared message length".to_owned());
            }
            self.expected_length = packet.message_length;
        }
        if self.buffer.len() + packet.data.len() > EAP_TLS_MAXIMUM_MESSAGE_LENGTH {
            return Err("EAP-TLS message exceeds limit".to_owned());
        }
        self.buffer.extend_from_slice(packet.data);
        if packet.flags & EAP_TLS_FLAG_MORE_FRAGMENTS != 0 {
            self.receiving = true;
            return Ok(false);
        }
        if self.expected_length != 0 && self.buffer.len() != self.expected_length as usize {
            return Err(format!(
                "EAP-TLS message length mismatch: {} != {}",
                self.buffer.len(),
                self.expected_length
            ));
        }
        Ok(true)
    }

    fn take(&mut self) -> Vec<u8> {
        self.expected_length = 0;
        self.receiving = false;
        std::mem::take(&mut self.buffer)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TlsStatus {
    NeedInput,
    Complete,
}

enum TlsConnection {
    Client(ClientConnection),
    Server(ServerConnection),
}

#[allow(clippy::struct_excessive_bools)]
struct TlsSession {
    connection: TlsConnection,
    client: bool,
    key: [u8; EAP_TLS_MASTER_SESSION_KEY_SIZE],
    key_loaded: bool,
    complete: bool,
    awaiting_commitment: bool,
    peer_identity: Option<String>,
}

impl TlsSession {
    fn new_client(
        config: Arc<ClientConfig>,
        server_name: ServerName<'static>,
    ) -> Result<Self, String> {
        let connection = ClientConnection::new(config, server_name)
            .map_err(|error| format!("create EAP-TLS client connection: {error}"))?;
        Ok(Self {
            connection: TlsConnection::Client(connection),
            client: true,
            key: [0u8; EAP_TLS_MASTER_SESSION_KEY_SIZE],
            key_loaded: false,
            complete: false,
            awaiting_commitment: false,
            peer_identity: None,
        })
    }

    fn new_server(config: Arc<ServerConfig>) -> Result<Self, String> {
        let connection = ServerConnection::new(config)
            .map_err(|error| format!("create EAP-TLS server connection: {error}"))?;
        Ok(Self {
            connection: TlsConnection::Server(connection),
            client: false,
            key: [0u8; EAP_TLS_MASTER_SESSION_KEY_SIZE],
            key_loaded: false,
            complete: false,
            awaiting_commitment: false,
            peer_identity: None,
        })
    }

    fn is_handshaking(&self) -> bool {
        match &self.connection {
            TlsConnection::Client(connection) => connection.is_handshaking(),
            TlsConnection::Server(connection) => connection.is_handshaking(),
        }
    }

    fn protocol_version(&self) -> Option<ProtocolVersion> {
        match &self.connection {
            TlsConnection::Client(connection) => connection.protocol_version(),
            TlsConnection::Server(connection) => connection.protocol_version(),
        }
    }

    fn feed(&mut self, input: &[u8]) -> Result<(), String> {
        let mut cursor = input;
        while !cursor.is_empty() {
            let read = match &mut self.connection {
                TlsConnection::Client(connection) => {
                    let read = connection
                        .read_tls(&mut cursor)
                        .map_err(|error| format!("read EAP-TLS client TLS record: {error}"))?;
                    if read > 0 {
                        connection.process_new_packets().map_err(|error| {
                            format!("process EAP-TLS client TLS records: {error}")
                        })?;
                    }
                    read
                }
                TlsConnection::Server(connection) => {
                    let read = connection
                        .read_tls(&mut cursor)
                        .map_err(|error| format!("read EAP-TLS server TLS record: {error}"))?;
                    if read > 0 {
                        connection.process_new_packets().map_err(|error| {
                            format!("process EAP-TLS server TLS records: {error}")
                        })?;
                    }
                    read
                }
            };
            if read == 0 {
                break;
            }
        }
        Ok(())
    }

    fn drain_outbound(&mut self) -> Result<Vec<u8>, String> {
        let mut outbound = Vec::new();
        match &mut self.connection {
            TlsConnection::Client(connection) => {
                while connection.wants_write() {
                    let written = connection
                        .write_tls(&mut outbound)
                        .map_err(|error| format!("write EAP-TLS client TLS record: {error}"))?;
                    if written == 0 {
                        break;
                    }
                }
            }
            TlsConnection::Server(connection) => {
                while connection.wants_write() {
                    let written = connection
                        .write_tls(&mut outbound)
                        .map_err(|error| format!("write EAP-TLS server TLS record: {error}"))?;
                    if written == 0 {
                        break;
                    }
                }
            }
        }
        Ok(outbound)
    }

    fn read_plaintext(&mut self) -> Result<Vec<u8>, String> {
        let mut plaintext = Vec::new();
        let mut buffer = [0u8; 32];
        loop {
            let result = match &mut self.connection {
                TlsConnection::Client(connection) => connection.reader().read(&mut buffer),
                TlsConnection::Server(connection) => connection.reader().read(&mut buffer),
            };
            match result {
                Ok(0) => break,
                Ok(length) => plaintext.extend_from_slice(&buffer[..length]),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(format!("read EAP-TLS plaintext: {error}")),
            }
        }
        Ok(plaintext)
    }

    fn load_key_and_peer(&mut self) -> Result<Vec<u8>, String> {
        let Some(version) = self.protocol_version() else {
            return Err("EAP-TLS handshake completed without a protocol version".to_owned());
        };
        let key_material = match (&self.connection, version) {
            (TlsConnection::Client(connection), ProtocolVersion::TLSv1_3) => connection
                .export_keying_material(
                    [0u8; EAP_TLS_KEY_MATERIAL_LENGTH],
                    EAP_TLS_EXPORTER_LABEL_TLS13,
                    Some(&[EAP_TYPE_TLS][..]),
                )
                .map_err(|error| format!("export EAP-TLS 1.3 key material: {error}"))?,
            (TlsConnection::Client(connection), _) => connection
                .export_keying_material(
                    [0u8; EAP_TLS_KEY_MATERIAL_LENGTH],
                    EAP_TLS_EXPORTER_LABEL,
                    None,
                )
                .map_err(|error| {
                    format!(
                        "export EAP-TLS key material, TLS 1.2 requires the extended master secret extension: {error}"
                    )
                })?,
            (TlsConnection::Server(connection), ProtocolVersion::TLSv1_3) => connection
                .export_keying_material(
                    [0u8; EAP_TLS_KEY_MATERIAL_LENGTH],
                    EAP_TLS_EXPORTER_LABEL_TLS13,
                    Some(&[EAP_TYPE_TLS][..]),
                )
                .map_err(|error| format!("export EAP-TLS 1.3 key material: {error}"))?,
            (TlsConnection::Server(connection), _) => connection
                .export_keying_material(
                    [0u8; EAP_TLS_KEY_MATERIAL_LENGTH],
                    EAP_TLS_EXPORTER_LABEL,
                    None,
                )
                .map_err(|error| {
                    format!(
                        "export EAP-TLS key material, TLS 1.2 requires the extended master secret extension: {error}"
                    )
                })?,
        };
        self.key
            .copy_from_slice(&key_material[..EAP_TLS_MASTER_SESSION_KEY_SIZE]);
        if self.client {
            return Ok(Vec::new());
        }
        let TlsConnection::Server(connection) = &self.connection else {
            return Err("EAP-TLS role mismatch".to_owned());
        };
        let Some(leaf) = connection
            .peer_certificates()
            .and_then(|certificates| certificates.first())
        else {
            return Err("EAP-TLS peer did not present a certificate".to_owned());
        };
        let identity = certificate_identity_from_der(leaf.as_ref(), PAYLOAD_IDI)?;
        self.peer_identity = Some(identity.text());
        if version == ProtocolVersion::TLSv1_3 {
            let TlsConnection::Server(connection) = &mut self.connection else {
                return Err("EAP-TLS role mismatch".to_owned());
            };
            connection
                .writer()
                .write_all(&[0])
                .map_err(|error| format!("write EAP-TLS commitment message: {error}"))?;
            return self.drain_outbound();
        }
        Ok(Vec::new())
    }

    fn advance(&mut self, input: Option<&[u8]>) -> Result<(TlsStatus, Vec<u8>), String> {
        if let Some(input) = input {
            self.feed(input)?;
        }
        let mut outbound = self.drain_outbound()?;
        if !self.complete && !self.is_handshaking() {
            if !self.key_loaded {
                let extra = self.load_key_and_peer()?;
                outbound.extend(extra);
                self.key_loaded = true;
                if self.client && self.protocol_version() == Some(ProtocolVersion::TLSv1_3) {
                    self.awaiting_commitment = true;
                } else {
                    self.complete = true;
                }
            } else if self.awaiting_commitment {
                let plaintext = self.read_plaintext()?;
                if plaintext.as_slice() != [0] {
                    return Err(format!(
                        "unexpected EAP-TLS commitment message: {plaintext:?}"
                    ));
                }
                self.awaiting_commitment = false;
                self.complete = true;
            }
        }
        if self.complete {
            Ok((TlsStatus::Complete, outbound))
        } else {
            Ok((TlsStatus::NeedInput, outbound))
        }
    }

    fn master_session_key(&self) -> &[u8; EAP_TLS_MASTER_SESSION_KEY_SIZE] {
        &self.key
    }

    fn peer_identity(&self) -> Option<&str> {
        self.peer_identity.as_deref()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TlsClientState {
    ExpectStart,
    Handshake,
    ExpectResult,
    Complete,
}

pub(crate) struct EapTlsClient {
    tls_config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
    state: TlsClientState,
    identifier: u8,
    session: Option<TlsSession>,
    sender: TlsFragmentSender,
    receiver: TlsFragmentReceiver,
    message_count: usize,
    key: [u8; EAP_TLS_MASTER_SESSION_KEY_SIZE],
    key_loaded: bool,
}

impl EapTlsClient {
    pub(crate) fn new(config: &EapTlsClientConfig) -> Result<Self, String> {
        let tls_config = build_client_tls_config(config)?;
        let server_name_text = match config.server_identity.id_type {
            ID_FQDN | ID_RFC822 => std::str::from_utf8(&config.server_identity.data)
                .map_err(|_| "EAP-TLS server identity is not UTF-8".to_owned())?
                .to_owned(),
            _ => config.server_identity.text(),
        };
        let server_name = ServerName::try_from(server_name_text).unwrap_or_else(|_| {
            ServerName::try_from("eap-tls.invalid".to_owned()).expect("static DNS name")
        });
        Ok(Self {
            tls_config,
            server_name,
            state: TlsClientState::ExpectStart,
            identifier: 0,
            session: None,
            sender: TlsFragmentSender::new(),
            receiver: TlsFragmentReceiver::new(),
            message_count: 0,
            key: [0u8; EAP_TLS_MASTER_SESSION_KEY_SIZE],
            key_loaded: false,
        })
    }

    pub(crate) fn process(
        &mut self,
        request: &EAPPacket,
    ) -> Result<(Option<EAPPacket>, bool), String> {
        if self.state == TlsClientState::Complete {
            return Err("EAP-TLS client exchange is finished".to_owned());
        }
        if request.code == EAP_CODE_SUCCESS {
            if self.state != TlsClientState::ExpectResult || request.identifier != self.identifier {
                return Err("unexpected EAP success".to_owned());
            }
            self.state = TlsClientState::Complete;
            return Ok((None, true));
        }
        if request.code != EAP_CODE_REQUEST {
            return Err("EAP-TLS client received a non-request EAP packet".to_owned());
        }
        self.message_count += 1;
        if self.message_count > EAP_TLS_MAXIMUM_MESSAGE_COUNT {
            return Err(format!(
                "EAP-TLS exchange exceeds {EAP_TLS_MAXIMUM_MESSAGE_COUNT} messages"
            ));
        }
        match self.state {
            TlsClientState::ExpectStart => self.process_start_request(request),
            TlsClientState::Handshake => self.process_handshake_request(request),
            TlsClientState::ExpectResult => {
                Err("unexpected EAP-TLS request while awaiting the EAP result".to_owned())
            }
            TlsClientState::Complete => Err("EAP-TLS client exchange is finished".to_owned()),
        }
    }

    fn process_start_request(
        &mut self,
        request: &EAPPacket,
    ) -> Result<(Option<EAPPacket>, bool), String> {
        let packet = parse_tls_packet(request)?;
        if packet.flags & EAP_TLS_FLAG_START == 0 {
            return Err("expected EAP-TLS start request".to_owned());
        }
        let mut session =
            TlsSession::new_client(self.tls_config.clone(), self.server_name.clone())?;
        let (status, outbound) = session.advance(None)?;
        if status != TlsStatus::NeedInput || outbound.is_empty() {
            return Err("EAP-TLS client did not produce a handshake message".to_owned());
        }
        self.sender.reset(outbound);
        self.session = Some(session);
        self.state = TlsClientState::Handshake;
        Ok(self.send_fragment(request.identifier))
    }

    fn process_handshake_request(
        &mut self,
        request: &EAPPacket,
    ) -> Result<(Option<EAPPacket>, bool), String> {
        let packet = parse_tls_packet(request)?;
        if self.sender.has_pending() {
            if !packet.is_acknowledgement() {
                return Err("expected EAP-TLS fragment acknowledgement".to_owned());
            }
            return Ok(self.send_fragment(request.identifier));
        }
        let complete = self.receiver.accept(&packet)?;
        if !complete {
            return Ok(self.send_acknowledgement(request.identifier));
        }
        let message = self.receiver.take();
        if message.is_empty() {
            return Err("empty EAP-TLS handshake message".to_owned());
        }
        let Some(session) = self.session.as_mut() else {
            return Err("EAP-TLS session is not started".to_owned());
        };
        let (status, outbound) = session.advance(Some(&message))?;
        if status == TlsStatus::NeedInput {
            if outbound.is_empty() {
                return Ok(self.send_acknowledgement(request.identifier));
            }
            self.sender.reset(outbound);
            return Ok(self.send_fragment(request.identifier));
        }
        self.key = *session.master_session_key();
        self.key_loaded = true;
        if outbound.is_empty() {
            return Ok(self.send_acknowledgement(request.identifier));
        }
        self.sender.reset(outbound);
        Ok(self.send_fragment(request.identifier))
    }

    fn send_fragment(&mut self, identifier: u8) -> (Option<EAPPacket>, bool) {
        let response = self.sender.next(EAP_CODE_RESPONSE, identifier);
        self.identifier = identifier;
        if self.key_loaded && !self.sender.has_pending() {
            self.state = TlsClientState::ExpectResult;
        }
        (Some(response), false)
    }

    fn send_acknowledgement(&mut self, identifier: u8) -> (Option<EAPPacket>, bool) {
        let packet = TlsPacket {
            flags: 0,
            message_length: 0,
            data: &[],
        };
        let response = packet.to_eap_packet(EAP_CODE_RESPONSE, identifier);
        self.identifier = identifier;
        if self.key_loaded {
            self.state = TlsClientState::ExpectResult;
        }
        (Some(response), false)
    }

    pub(crate) fn master_session_key(&self) -> &[u8; EAP_TLS_MASTER_SESSION_KEY_SIZE] {
        &self.key
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TlsServerState {
    ExpectHandshake,
    ExpectFinalResponse,
    Complete,
    Rejected,
}

pub(crate) struct EapTlsServer {
    tls_config: Arc<ServerConfig>,
    state: TlsServerState,
    identifier: u8,
    session: Option<TlsSession>,
    sender: TlsFragmentSender,
    receiver: TlsFragmentReceiver,
    message_count: usize,
    key: [u8; EAP_TLS_MASTER_SESSION_KEY_SIZE],
    peer_identity: String,
}

impl EapTlsServer {
    pub(crate) fn new(config: &EapTlsServerConfig) -> Result<Self, String> {
        let Some(credentials) = config.credentials.as_ref() else {
            return Err("EAP-TLS server certificate is unavailable".to_owned());
        };
        if !credentials.permits_tls_role(KeyUsageRole::Server) {
            return Err(
                "EAP-TLS server certificate extended key usage does not permit TLS server authentication"
                    .to_owned(),
            );
        }
        Ok(Self {
            tls_config: build_server_tls_config(config)?,
            state: TlsServerState::ExpectHandshake,
            identifier: 0,
            session: None,
            sender: TlsFragmentSender::new(),
            receiver: TlsFragmentReceiver::new(),
            message_count: 0,
            key: [0u8; EAP_TLS_MASTER_SESSION_KEY_SIZE],
            peer_identity: String::new(),
        })
    }

    pub(crate) fn start(&mut self, identifier: u8) -> Result<EapServerResult, String> {
        let mut session = TlsSession::new_server(self.tls_config.clone())?;
        let (status, outbound) = session.advance(None)?;
        if status != TlsStatus::NeedInput || !outbound.is_empty() {
            return Err("EAP-TLS server did not await a client hello".to_owned());
        }
        self.identifier = identifier;
        self.session = Some(session);
        let packet = TlsPacket {
            flags: EAP_TLS_FLAG_START,
            message_length: 0,
            data: &[],
        }
        .to_eap_packet(EAP_CODE_REQUEST, identifier);
        Ok(EapServerResult {
            packet,
            outcome: EapServerOutcome::Continue,
        })
    }

    pub(crate) fn process(&mut self, response: &EAPPacket) -> Result<EapServerResult, String> {
        if self.state == TlsServerState::Complete || self.state == TlsServerState::Rejected {
            return Err("EAP-TLS server exchange is finished".to_owned());
        }
        if response.identifier != self.identifier {
            return Err(format!(
                "unexpected EAP response identifier: {}",
                response.identifier
            ));
        }
        self.message_count += 1;
        if self.message_count > EAP_TLS_MAXIMUM_MESSAGE_COUNT {
            return Err(format!(
                "EAP-TLS exchange exceeds {EAP_TLS_MAXIMUM_MESSAGE_COUNT} messages"
            ));
        }
        match self.state {
            TlsServerState::ExpectHandshake => self.process_handshake_response(response),
            TlsServerState::ExpectFinalResponse => self.process_final_response(response),
            TlsServerState::Complete | TlsServerState::Rejected => {
                Err("EAP-TLS server exchange is finished".to_owned())
            }
        }
    }

    fn process_handshake_response(
        &mut self,
        response: &EAPPacket,
    ) -> Result<EapServerResult, String> {
        let packet = parse_tls_packet(response)?;
        if self.sender.has_pending() {
            if !packet.is_acknowledgement() {
                return Err("expected EAP-TLS fragment acknowledgement".to_owned());
            }
            return Ok(self.send_fragment());
        }
        let complete = self.receiver.accept(&packet)?;
        if !complete {
            return Ok(self.send_acknowledgement());
        }
        let message = self.receiver.take();
        if message.is_empty() {
            return Err("empty EAP-TLS handshake message".to_owned());
        }
        let Some(session) = self.session.as_mut() else {
            return Err("EAP-TLS session is not started".to_owned());
        };
        let (status, outbound) = session.advance(Some(&message))?;
        if status == TlsStatus::NeedInput {
            if outbound.is_empty() {
                return Ok(self.send_acknowledgement());
            }
            self.sender.reset(outbound);
            return Ok(self.send_fragment());
        }
        let Some(identity) = session.peer_identity() else {
            return Err("EAP-TLS peer identity is missing".to_owned());
        };
        self.peer_identity = identity.to_owned();
        self.key = *session.master_session_key();
        if outbound.is_empty() {
            return Ok(self.succeed());
        }
        self.sender.reset(outbound);
        self.state = TlsServerState::ExpectFinalResponse;
        Ok(self.send_fragment())
    }

    fn process_final_response(&mut self, response: &EAPPacket) -> Result<EapServerResult, String> {
        let packet = parse_tls_packet(response)?;
        if self.sender.has_pending() {
            if !packet.is_acknowledgement() {
                return Err("expected EAP-TLS fragment acknowledgement".to_owned());
            }
            return Ok(self.send_fragment());
        }
        Ok(self.succeed())
    }

    fn send_fragment(&mut self) -> EapServerResult {
        self.identifier = self.identifier.wrapping_add(1);
        let packet = self.sender.next(EAP_CODE_REQUEST, self.identifier);
        EapServerResult {
            packet,
            outcome: EapServerOutcome::Continue,
        }
    }

    fn send_acknowledgement(&mut self) -> EapServerResult {
        self.identifier = self.identifier.wrapping_add(1);
        let packet = TlsPacket {
            flags: 0,
            message_length: 0,
            data: &[],
        }
        .to_eap_packet(EAP_CODE_REQUEST, self.identifier);
        EapServerResult {
            packet,
            outcome: EapServerOutcome::Continue,
        }
    }

    fn succeed(&mut self) -> EapServerResult {
        self.session = None;
        self.state = TlsServerState::Complete;
        EapServerResult {
            packet: EAPPacket::success(self.identifier),
            outcome: EapServerOutcome::Authenticated,
        }
    }

    pub(crate) fn reject(&mut self) -> EapServerResult {
        self.session = None;
        self.state = TlsServerState::Rejected;
        EapServerResult {
            packet: EAPPacket::failure(self.identifier),
            outcome: EapServerOutcome::Rejected,
        }
    }

    pub(crate) fn master_session_key(&self) -> &[u8; EAP_TLS_MASTER_SESSION_KEY_SIZE] {
        &self.key
    }

    pub(crate) fn authenticated_identity(&self) -> (String, String) {
        (format!("eap-tls:{}", self.peer_identity), String::new())
    }
}
