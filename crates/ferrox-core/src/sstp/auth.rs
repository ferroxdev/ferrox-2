use std::sync::Arc;

use des::cipher::{BlockCipherEncrypt, KeyInit as _};
use sha2::Digest as _;

const OPTION_PAP: &[u8] = &[0xc0, 0x23];
const OPTION_CHAP: &[u8] = &[0xc2, 0x23, 0x05];
const OPTION_MSCHAP: &[u8] = &[0xc2, 0x23, 0x80];
const OPTION_MSCHAPV2: &[u8] = &[0xc2, 0x23, 0x81];
const OPTION_EAP: &[u8] = &[0xc2, 0x27];

const CHAP_CHALLENGE: u8 = 1;
const CHAP_RESPONSE: u8 = 2;
const CHAP_SUCCESS: u8 = 3;
const CHAP_FAILURE: u8 = 4;

const EAP_REQUEST: u8 = 1;
const EAP_RESPONSE: u8 = 2;
const EAP_SUCCESS: u8 = 3;
const EAP_FAILURE: u8 = 4;
const EAP_IDENTITY: u8 = 1;
const EAP_NOTIFICATION: u8 = 2;
const EAP_NAK: u8 = 3;
const EAP_MD5: u8 = 4;
const EAP_TLS: u8 = 13;
const EAP_PEAP: u8 = 25;
const EAP_MSCHAPV2: u8 = 26;

const TLS_LENGTH: u8 = 0x80;
const TLS_MORE: u8 = 0x40;
const TLS_START: u8 = 0x20;

const EAP_EXTENSIONS: u8 = 33;
const EAP_EXPANDED: u8 = 254;
const PEAP_RECORD_OVERHEAD: usize = 5 + 8 + 16 + 2;
const PEAP_RESULT_TLV: u16 = 3;
const PEAP_BINDING_TLV: u16 = 12;
const PEAP_SUCCESS: u16 = 1;
const PEAP_FAILURE: u16 = 2;

pub const ERR_AUTHENTICATION_FAILED: &str = "PPP authentication failed";

#[derive(Clone, Debug)]
pub struct AuthError {
    pub message: String,
    pub response: Option<Vec<u8>>,
}

impl AuthError {
    fn is_authentication_failed(&self) -> bool {
        self.message == ERR_AUTHENTICATION_FAILED
            || self.message.starts_with("PPP authentication failed: ")
    }

    fn with_response(message: impl Into<String>, response: Vec<u8>) -> Self {
        Self {
            message: message.into(),
            response: Some(response),
        }
    }
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for AuthError {}

impl From<String> for AuthError {
    fn from(message: String) -> Self {
        Self {
            message,
            response: None,
        }
    }
}

impl From<&str> for AuthError {
    fn from(message: &str) -> Self {
        Self {
            message: message.to_owned(),
            response: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct User {
    pub username: String,
    pub password: String,
}

#[derive(Clone)]
pub struct EapTlsConfig {
    pub client: Option<(Arc<rustls::ClientConfig>, String)>,
    pub client_cert: bool,
    pub client_identity: Option<String>,
    pub server: Option<Arc<rustls::ServerConfig>>,
    pub server_client_auth: Option<Arc<rustls::ServerConfig>>,
    pub server_verifies_client: bool,
}

impl std::fmt::Debug for EapTlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EapTlsConfig")
            .field("client", &self.client.is_some())
            .field("client_cert", &self.client_cert)
            .field("client_identity", &self.client_identity)
            .field("server", &self.server.is_some())
            .field("server_client_auth", &self.server_client_auth.is_some())
            .field("server_verifies_client", &self.server_verifies_client)
            .finish()
    }
}

#[derive(Clone, Debug, Default)]
pub struct AuthConfig {
    pub server: bool,
    pub username: String,
    pub password: String,
    pub identity: String,
    pub users: Vec<User>,
    pub methods: Vec<String>,
    pub eap: Option<EapTlsConfig>,
    passwords: Vec<(String, Vec<String>)>,
    options: Vec<Vec<u8>>,
    eap_types: Vec<u8>,
    peap_types: Vec<u8>,
}

impl AuthConfig {
    #[allow(clippy::too_many_lines)]
    pub fn validate(&mut self) -> Result<(), String> {
        let has_password;
        let has_certificate;
        let has_peap;
        self.passwords.clear();
        if self.server {
            has_password = !self.users.is_empty();
            has_peap = true;
            has_certificate = self
                .eap
                .as_ref()
                .is_some_and(|e| e.server_client_auth.is_some());
            for user in &self.users {
                if let Some(entry) = self
                    .passwords
                    .iter_mut()
                    .find(|(name, _)| name == &user.username)
                {
                    entry.1.push(user.password.clone());
                } else {
                    self.passwords
                        .push((user.username.clone(), vec![user.password.clone()]));
                }
            }
        } else {
            has_password = !self.username.is_empty() || !self.password.is_empty();
            has_peap = self.eap.as_ref().and_then(|e| e.client.as_ref()).is_some();
            has_certificate = has_peap && self.eap.as_ref().is_some_and(|e| e.client_cert);
            if self.identity.is_empty() {
                self.identity.clone_from(&self.username);
            }
            if self.identity.is_empty()
                && has_certificate
                && let Some(identity) = self
                    .eap
                    .as_ref()
                    .and_then(|eap| eap.client_identity.as_deref())
            {
                self.identity = identity.to_owned();
            }
        }
        let mut methods = self.methods.clone();
        if methods.is_empty() {
            if has_certificate {
                methods.push("eap-tls".to_owned());
            }
            if has_password {
                methods.push("mschapv2".to_owned());
                methods.push("eap-mschapv2".to_owned());
            }
            if has_peap && (has_password || has_certificate) {
                methods.push("peap".to_owned());
            }
            if has_password {
                for name in ["eap-md5", "mschap", "chap", "pap"] {
                    methods.push(name.to_owned());
                }
            }
        }
        self.options.clear();
        self.eap_types.clear();
        self.peap_types.clear();
        if has_password {
            self.peap_types.push(EAP_MSCHAPV2);
        }
        if has_certificate {
            self.peap_types.push(EAP_TLS);
        }
        for method in methods {
            let mut option = Vec::new();
            let mut eap_type = 0u8;
            match method.as_str() {
                "pap" => {
                    if !self.server && (self.username.len() > 255 || self.password.len() > 255) {
                        if self.methods.is_empty() {
                            continue;
                        }
                        return Err("PAP username or password exceeds 255 bytes".to_owned());
                    }
                    option = OPTION_PAP.to_vec();
                }
                "chap" => option = OPTION_CHAP.to_vec(),
                "mschap" => option = OPTION_MSCHAP.to_vec(),
                "mschapv2" => option = OPTION_MSCHAPV2.to_vec(),
                "eap-md5" => eap_type = EAP_MD5,
                "eap-mschapv2" => eap_type = EAP_MSCHAPV2,
                "eap-tls" => {
                    if !has_certificate {
                        return Err("missing EAP-TLS certificate configuration".to_owned());
                    }
                    eap_type = EAP_TLS;
                }
                "peap" => {
                    if !has_peap || (!has_certificate && !has_password) {
                        return Err("missing PEAP credentials or TLS configuration".to_owned());
                    }
                    eap_type = EAP_PEAP;
                }
                other => return Err(format!("unknown PPP authentication method: {other}")),
            }
            if !has_password && eap_type != EAP_TLS && eap_type != EAP_PEAP {
                return Err(format!("missing credentials for {method}"));
            }
            if eap_type != 0 {
                if !self.eap_types.contains(&eap_type) {
                    self.eap_types.push(eap_type);
                }
                option = OPTION_EAP.to_vec();
            }
            if !self.options.contains(&option) {
                self.options.push(option);
            }
        }
        Ok(())
    }

    pub fn options(&self) -> &[Vec<u8>] {
        &self.options
    }

    fn credentials(&self, username: &str) -> (String, Vec<String>) {
        if let Some((_, passwords)) = self.passwords.iter().find(|(name, _)| name == username) {
            return (username.to_owned(), passwords.clone());
        }
        let name = username.split_once('\\').map_or(username, |(_, rest)| rest);
        let passwords = self
            .passwords
            .iter()
            .find(|(user, _)| user == name)
            .map_or_else(Vec::new, |(_, passwords)| passwords.clone());
        (name.to_owned(), passwords)
    }

    pub(crate) fn start(
        &self,
        option: &[u8],
        peer_mru: u16,
    ) -> Result<(Exchange, Option<Vec<u8>>), String> {
        match option {
            OPTION_PAP => {
                let method = Protocol::Pap(Box::new(Pap {
                    config: self.clone(),
                }));
                let initial = if self.server {
                    None
                } else {
                    let mut data = vec![self.username.len() as u8];
                    data.extend_from_slice(self.username.as_bytes());
                    data.push(self.password.len() as u8);
                    data.extend_from_slice(self.password.as_bytes());
                    Some(auth_packet(1, 1, &data))
                };
                Ok((Exchange::new(method), initial))
            }
            OPTION_CHAP | OPTION_MSCHAP | OPTION_MSCHAPV2 => {
                let algorithm = option[2];
                let mut method = Chap::new(self.clone(), algorithm);
                let initial = if self.server {
                    Some(method.start(1))
                } else {
                    None
                };
                Ok((Exchange::new(Protocol::Chap(Box::new(method))), initial))
            }
            OPTION_EAP => {
                let mut method = Eap::new(self.clone(), peer_mru);
                let initial = if self.server {
                    method.identifier = 1;
                    Some(eap_packet(EAP_REQUEST, 1, EAP_IDENTITY, &[]))
                } else {
                    None
                };
                Ok((Exchange::new(Protocol::Eap(Box::new(method))), initial))
            }
            _ => Err(ERR_AUTHENTICATION_FAILED.to_owned()),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct AuthResult {
    pub method: String,
    pub username: String,
    pub hlak: [u8; 32],
    pub send_key: Vec<u8>,
    pub receive_key: Vec<u8>,
    pub lm_key: Vec<u8>,
    pub msk: Vec<u8>,
}

pub struct Exchange {
    protocol: Protocol,
    request: Vec<u8>,
    response: Vec<u8>,
}

impl std::fmt::Debug for Exchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Exchange").finish_non_exhaustive()
    }
}

enum Protocol {
    Pap(Box<Pap>),
    Chap(Box<Chap>),
    Eap(Box<Eap>),
}

impl Protocol {
    fn process(
        &mut self,
        code: u8,
        id: u8,
        data: &[u8],
    ) -> Result<(Option<Vec<u8>>, Option<AuthResult>), AuthError> {
        match self {
            Self::Pap(method) => method.process(code, id, data),
            Self::Chap(method) => method.process(code, id, data),
            Self::Eap(method) => method.process(code, id, data),
        }
    }

    fn network_started(&self) -> Option<AuthResult> {
        match self {
            Self::Eap(method) if method.method_type == Some(EAP_MSCHAPV2) => method.pending.clone(),
            _ => None,
        }
    }
}

impl Exchange {
    fn new(protocol: Protocol) -> Self {
        Self {
            protocol,
            request: Vec::new(),
            response: Vec::new(),
        }
    }

    pub fn process(
        &mut self,
        raw: &[u8],
    ) -> Result<(Option<Vec<u8>>, Option<AuthResult>), AuthError> {
        let (code, id, data) = parse_packet(raw)?;
        if raw == self.request {
            return Ok((Some(self.response.clone()), None));
        }
        let (response, result) = self.protocol.process(code, id, data)?;
        if result.is_none() && response.is_some() {
            self.request = raw.to_vec();
            self.response = response.clone().unwrap_or_default();
        }
        Ok((response, result))
    }

    pub fn network_started(&self) -> Option<AuthResult> {
        self.protocol.network_started()
    }
}

fn auth_packet(code: u8, id: u8, data: &[u8]) -> Vec<u8> {
    let mut raw = Vec::with_capacity(4 + data.len());
    raw.push(code);
    raw.push(id);
    raw.extend_from_slice(&((4 + data.len()) as u16).to_be_bytes());
    raw.extend_from_slice(data);
    raw
}

fn parse_packet(raw: &[u8]) -> Result<(u8, u8, &[u8]), String> {
    if raw.len() < 4 {
        return Err("truncated PPP authentication header".to_owned());
    }
    let length = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
    if length < 4 || length > raw.len() {
        return Err(format!(
            "invalid PPP authentication packet length: {length}"
        ));
    }
    Ok((raw[0], raw[1], &raw[4..length]))
}

fn eap_packet(code: u8, id: u8, method: u8, data: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(1 + data.len());
    payload.push(method);
    payload.extend_from_slice(data);
    auth_packet(code, id, &payload)
}

struct Pap {
    config: AuthConfig,
}

impl Pap {
    fn process(
        &self,
        code: u8,
        id: u8,
        data: &[u8],
    ) -> Result<(Option<Vec<u8>>, Option<AuthResult>), AuthError> {
        if !self.config.server {
            if id != 1 {
                return Ok((None, None));
            }
            return match code {
                2 => Ok((
                    None,
                    Some(AuthResult {
                        method: "pap".to_owned(),
                        username: self.config.username.clone(),
                        ..AuthResult::default()
                    }),
                )),
                3 => {
                    if data.len() > 1 {
                        Err(format!(
                            "{ERR_AUTHENTICATION_FAILED}: {}",
                            String::from_utf8_lossy(&data[1..])
                        )
                        .into())
                    } else {
                        Err(ERR_AUTHENTICATION_FAILED.into())
                    }
                }
                _ => Ok((None, None)),
            };
        }
        if code != 1 {
            return Ok((None, None));
        }
        if data.len() < 2 {
            return Err("truncated PAP username".into());
        }
        let name_length = usize::from(data[0]);
        if data.len() < 2 + name_length {
            return Err("truncated PAP username".into());
        }
        let raw_name = String::from_utf8_lossy(&data[1..=name_length]);
        let (username, passwords) = self.config.credentials(&raw_name);
        let rest = &data[1 + name_length..];
        if rest.is_empty() {
            return Err("truncated PAP password".into());
        }
        let password_length = usize::from(rest[0]);
        if rest.len() < 1 + password_length {
            return Err("truncated PAP password".into());
        }
        let password = String::from_utf8_lossy(&rest[1..=password_length]);
        if !passwords.iter().any(|candidate| candidate == &password) {
            return Err(AuthError::with_response(
                ERR_AUTHENTICATION_FAILED,
                auth_packet(3, id, &[0]),
            ));
        }
        Ok((
            Some(auth_packet(2, id, &[0])),
            Some(AuthResult {
                method: "pap".to_owned(),
                username,
                ..AuthResult::default()
            }),
        ))
    }
}

struct Chap {
    config: AuthConfig,
    algorithm: u8,
    identifier: u8,
    challenge: Vec<u8>,
    proof: Option<ChapProof>,
}

struct ChapProof {
    value: Vec<u8>,
    authenticator: Vec<u8>,
    result: AuthResult,
}

impl Chap {
    fn new(config: AuthConfig, algorithm: u8) -> Self {
        Self {
            config,
            algorithm,
            identifier: 0,
            challenge: Vec::new(),
            proof: None,
        }
    }

    fn start(&mut self, identifier: u8) -> Vec<u8> {
        self.identifier = identifier;
        let size = if self.algorithm == 0x80 { 8 } else { 16 };
        let mut challenge = vec![0u8; size];
        let _ = getrandom::fill(&mut challenge);
        self.challenge.clone_from(&challenge);
        let mut data = vec![size as u8];
        data.extend_from_slice(&challenge);
        data.extend_from_slice(b"SSTP");
        auth_packet(CHAP_CHALLENGE, identifier, &data)
    }

    fn generate_proof(&self, name: &str, password: &str, peer_challenge: &[u8]) -> ChapProof {
        let mut proof = ChapProof {
            value: vec![0u8; 16],
            authenticator: Vec::new(),
            result: AuthResult::default(),
        };
        match self.algorithm {
            0x05 => {
                let mut context = md5::Context::new();
                context.consume([self.identifier]);
                context.consume(password.as_bytes());
                context.consume(&self.challenge);
                proof.value = context.finalize().0.to_vec();
                "chap".clone_into(&mut proof.result.method);
            }
            0x80 => mschap_proof(&mut proof, password, &self.challenge, self.config.server),
            0x81 => mschapv2_proof(
                &mut proof,
                name,
                password,
                &self.challenge,
                peer_challenge,
                self.config.server,
            ),
            _ => {}
        }
        proof
    }

    fn respond(&mut self, identifier: u8, data: &[u8]) -> Result<Vec<u8>, String> {
        let (challenge, _) = parse_chap_value(data)?;
        if (self.algorithm == 0x80 && challenge.len() != 8)
            || (self.algorithm == 0x81 && challenge.len() != 16)
        {
            return Err(format!(
                "invalid MS-CHAP challenge length: {}",
                challenge.len()
            ));
        }
        self.identifier = identifier;
        self.challenge.clone_from(&challenge);
        let mut peer_challenge = [0u8; 16];
        let mut name = self.config.username.clone();
        if self.algorithm == 0x81 {
            let _ = getrandom::fill(&mut peer_challenge);
            if let Some((_, bare)) = name.rsplit_once('\\') {
                name = bare.to_owned();
            }
        }
        let proof = self.generate_proof(&name, &self.config.password, &peer_challenge);
        let mut response = vec![proof.value.len() as u8];
        response.extend_from_slice(&proof.value);
        response.extend_from_slice(self.config.username.as_bytes());
        let mut result = proof.result.clone();
        result.username.clone_from(&self.config.username);
        self.proof = Some(ChapProof {
            value: proof.value,
            authenticator: proof.authenticator,
            result,
        });
        Ok(response)
    }

    fn verify(&mut self, data: &[u8]) -> Result<AuthResult, String> {
        let (value, name) = parse_chap_value(data)?;
        if (self.algorithm == 0x05 && value.len() != 16)
            || (self.algorithm != 0x05 && value.len() != 49)
        {
            return Err(format!("invalid CHAP response size: {}", value.len()));
        }
        let (username, passwords) = self.config.credentials(&name);
        let passwords = if self.algorithm == 0x05 {
            passwords
        } else {
            mschap_passwords(&passwords)
        };
        let mut start = 0usize;
        let mut end = 16usize;
        if self.algorithm != 0x05 {
            start = 24;
            end = 48;
            if self.algorithm == 0x80 && value[48] == 0 {
                start = 0;
                end = 24;
            }
        }
        let mut names = vec![name.clone()];
        if let Some((_, bare)) = name.rsplit_once('\\')
            && self.algorithm == 0x81
        {
            names = vec![bare.to_owned(), name];
        }
        let peer_challenge = value.get(..16).unwrap_or(&[0u8; 16]);
        for challenge_name in &names {
            for password in &passwords {
                let proof = self.generate_proof(challenge_name, password, peer_challenge);
                if constant_time_eq(&proof.value[start..end], &value[start..end]) {
                    let mut result = proof.result;
                    result.username.clone_from(&username);
                    self.proof = Some(ChapProof {
                        value: proof.value,
                        authenticator: proof.authenticator,
                        result: result.clone(),
                    });
                    return Ok(result);
                }
            }
        }
        Err(ERR_AUTHENTICATION_FAILED.to_owned())
    }

    fn success_message(&self) -> Vec<u8> {
        if self.algorithm == 0x81 {
            let mut message = self
                .proof
                .as_ref()
                .map_or_else(Vec::new, |proof| proof.authenticator.clone());
            message.extend_from_slice(b" M=Access granted");
            message
        } else {
            b"Access granted".to_vec()
        }
    }

    fn failure_message(&self) -> Vec<u8> {
        match self.algorithm {
            0x81 => {
                let mut message = b"E=691 R=0 C=".to_vec();
                message.extend_from_slice(hex_encode(&self.challenge).as_bytes());
                message.extend_from_slice(b" V=3 M=Authentication failed");
                message
            }
            0x80 => {
                let mut message = b"E=691 R=0 C=".to_vec();
                message.extend_from_slice(hex_encode(&self.challenge).as_bytes());
                message.extend_from_slice(b" V=2");
                message
            }
            _ => b"Authentication failed".to_vec(),
        }
    }

    fn process(
        &mut self,
        code: u8,
        id: u8,
        data: &[u8],
    ) -> Result<(Option<Vec<u8>>, Option<AuthResult>), AuthError> {
        if self.config.server {
            if code != CHAP_RESPONSE || id != self.identifier {
                return Ok((None, None));
            }
            return match self.verify(data) {
                Ok(result) => Ok((
                    Some(auth_packet(CHAP_SUCCESS, id, &self.success_message())),
                    Some(result),
                )),
                Err(error) => Err(AuthError::with_response(
                    error,
                    auth_packet(CHAP_FAILURE, id, &self.failure_message()),
                )),
            };
        }
        if code == CHAP_CHALLENGE {
            let response = self.respond(id, data)?;
            return Ok((Some(auth_packet(CHAP_RESPONSE, id, &response)), None));
        }
        if self.proof.is_none() || id != self.identifier {
            return Ok((None, None));
        }
        match code {
            CHAP_FAILURE => {
                if data.is_empty() {
                    Err(ERR_AUTHENTICATION_FAILED.into())
                } else {
                    Err(format!(
                        "{ERR_AUTHENTICATION_FAILED}: {}",
                        String::from_utf8_lossy(data)
                    )
                    .into())
                }
            }
            CHAP_SUCCESS => {
                let proof = self.proof.as_ref().expect("checked");
                if self.algorithm == 0x81
                    && (data.len() < 42 || !data[..42].eq_ignore_ascii_case(&proof.authenticator))
                {
                    return Err(format!(
                        "{ERR_AUTHENTICATION_FAILED}: incorrect MS-CHAPv2 authenticator response"
                    )
                    .into());
                }
                Ok((None, Some(proof.result.clone())))
            }
            _ => Ok((None, None)),
        }
    }
}

fn parse_chap_value(data: &[u8]) -> Result<(Vec<u8>, String), String> {
    if data.is_empty() || data[0] == 0 || usize::from(data[0]) + 1 > data.len() {
        return Err("invalid CHAP value length".to_owned());
    }
    let end = usize::from(data[0]) + 1;
    let name = String::from_utf8_lossy(&data[end..]).into_owned();
    Ok((data[1..end].to_vec(), name))
}

fn mschap_passwords(passwords: &[String]) -> Vec<String> {
    let mut widened = Vec::new();
    for password in passwords {
        if password.len() == password.chars().count() {
            continue;
        }
        let mut legacy = String::new();
        for byte in password.as_bytes() {
            legacy.push(char::from(*byte));
        }
        widened.push(legacy);
    }
    let mut all = passwords.to_vec();
    all.extend(widened);
    all
}

fn nt_password_hash(password: &str) -> [u8; 16] {
    let mut data = Vec::new();
    for unit in password.encode_utf16() {
        data.extend_from_slice(&unit.to_le_bytes());
    }
    md4(&data)
}

fn des_encrypt(key: &[u8], input: &[u8]) -> [u8; 8] {
    let mut expanded = [0u8; 8];
    expanded[0] = key[0];
    for i in 1..7 {
        expanded[i] = (key[i - 1] << (8 - i)) | (key[i] >> i);
    }
    expanded[7] = key[6] << 1;
    let cipher = des::Des::new_from_slice(&expanded).expect("DES key is eight bytes");
    let mut block: des::cipher::Block<des::Des> = [0u8; 8].into();
    block.copy_from_slice(input);
    cipher.encrypt_block(&mut block);
    let mut output = [0u8; 8];
    output.copy_from_slice(&block);
    output
}

fn challenge_response(hash: &[u8; 16], challenge: &[u8]) -> [u8; 24] {
    let mut key = [0u8; 21];
    key[..16].copy_from_slice(hash);
    let mut output = [0u8; 24];
    for i in 0..3 {
        output[i * 8..i * 8 + 8]
            .copy_from_slice(&des_encrypt(&key[i * 7..i * 7 + 7], &challenge[..8]));
    }
    output
}

fn sha1_digest(parts: &[&[u8]]) -> Vec<u8> {
    let mut hash = sha1::Sha1::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize().to_vec()
}

fn mschap_proof(proof: &mut ChapProof, password: &str, challenge: &[u8], server: bool) {
    "mschap".clone_into(&mut proof.result.method);
    proof.value = vec![0u8; 49];
    let nt_hash = nt_password_hash(password);
    let response = challenge_response(&nt_hash, challenge);
    proof.value[24..48].copy_from_slice(&response);
    proof.value[48] = 1;
    let upper: String = password.to_uppercase();
    let upper_bytes = upper.as_bytes();
    let mut upper_fixed = [0u8; 14];
    let copy = upper_bytes.len().min(14);
    upper_fixed[..copy].copy_from_slice(&upper_bytes[..copy]);
    let mut lm_hash = [0u8; 16];
    for i in 0..2 {
        let piece = des_encrypt(&upper_fixed[i * 7..i * 7 + 7], b"KGS!@#$%");
        lm_hash[i * 8..i * 8 + 8].copy_from_slice(&piece);
    }
    if server {
        proof.value[..24].copy_from_slice(&challenge_response(&lm_hash, challenge));
    }
    let hash_hash = md4(&nt_hash);
    let key = &sha1_digest(&[&hash_hash, &hash_hash, challenge])[..16];
    proof.result.send_key = key.to_vec();
    proof.result.receive_key = key.to_vec();
    proof.result.lm_key = lm_hash[..8].to_vec();
    proof.result.hlak[..16].copy_from_slice(key);
    proof.result.hlak[16..].copy_from_slice(key);
}

fn mschapv2_proof(
    proof: &mut ChapProof,
    username: &str,
    password: &str,
    challenge: &[u8],
    peer_challenge: &[u8],
    server: bool,
) {
    "mschapv2".clone_into(&mut proof.result.method);
    proof.value = vec![0u8; 49];
    let copy = peer_challenge.len().min(16);
    proof.value[..copy].copy_from_slice(&peer_challenge[..copy]);
    let challenge_hash = sha1_digest(&[peer_challenge, challenge, username.as_bytes()]);
    let challenge_hash = &challenge_hash[..8];
    let nt_hash = nt_password_hash(password);
    let nt_response = challenge_response(&nt_hash, challenge_hash);
    proof.value[24..48].copy_from_slice(&nt_response);
    let hash_hash = md4(&nt_hash);
    let digest = sha1_digest(&[
        &hash_hash,
        &nt_response,
        b"Magic server to client signing constant",
    ]);
    let response = sha1_digest(&[
        &digest,
        challenge_hash,
        b"Pad to make it do more than one iteration",
    ]);
    let mut authenticator = b"S=".to_vec();
    authenticator.extend_from_slice(hex_encode_upper(&response).as_bytes());
    proof.authenticator = authenticator;
    let master = &sha1_digest(&[&hash_hash, &nt_response, b"This is the MPPE Master Key"])[..16];
    let pad1 = [0u8; 40];
    let pad2 = [0xf2u8; 40];
    let mut send = sha1_digest(&[
        master,
        &pad1,
        b"On the client side, this is the send key; on the server side, it is the receive key.",
        &pad2,
    ])[..16]
        .to_vec();
    let mut receive = sha1_digest(&[
        master,
        &pad1,
        b"On the client side, this is the receive key; on the server side, it is the send key.",
        &pad2,
    ])[..16]
        .to_vec();
    proof.result.hlak[..16].copy_from_slice(&send);
    proof.result.hlak[16..].copy_from_slice(&receive);
    if server {
        std::mem::swap(&mut send, &mut receive);
    }
    proof.result.send_key = send;
    proof.result.receive_key = receive;
    proof.result.lm_key.clear();
}

fn hex_encode(bytes: &[u8]) -> String {
    hex_encode_with(bytes, b"0123456789abcdef")
}

fn hex_encode_upper(bytes: &[u8]) -> String {
    hex_encode_with(bytes, b"0123456789ABCDEF")
}

fn hex_encode_with(bytes: &[u8], digits: &[u8; 16]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from(digits[usize::from(byte >> 4)]));
        text.push(char::from(digits[usize::from(byte & 0x0f)]));
    }
    text
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right) {
        diff |= a ^ b;
    }
    diff == 0
}

#[allow(clippy::many_single_char_names, clippy::too_many_lines)]
fn md4(data: &[u8]) -> [u8; 16] {
    let mut message = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_le_bytes());
    let mut state = [0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    for chunk in message.as_chunks::<64>().0 {
        let mut x = [0u32; 16];
        for (i, word) in x.iter_mut().enumerate() {
            *word = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (state[0], state[1], state[2], state[3]);
        let f = |x: u32, y: u32, z: u32| (x & y) | (!x & z);
        let g = |x: u32, y: u32, z: u32| (x & y) | (x & z) | (y & z);
        let h = |x: u32, y: u32, z: u32| x ^ y ^ z;
        let step =
            |a: &mut u32, b: u32, c: u32, d: u32, x: u32, s: u32, fun: fn(u32, u32, u32) -> u32| {
                *a = a.wrapping_add(fun(b, c, d)).wrapping_add(x).rotate_left(s);
            };
        let r1 = [0usize, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        for i in 0..4 {
            let k = i * 4;
            step(&mut a, b, c, d, x[r1[k]], 3, f);
            step(&mut d, a, b, c, x[r1[k + 1]], 7, f);
            step(&mut c, d, a, b, x[r1[k + 2]], 11, f);
            step(&mut b, c, d, a, x[r1[k + 3]], 19, f);
        }
        let r2 = [0usize, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15];
        for i in 0..4 {
            let k = i * 4;
            step(&mut a, b, c, d, x[r2[k]].wrapping_add(0x5a82_7999), 3, g);
            step(
                &mut d,
                a,
                b,
                c,
                x[r2[k + 1]].wrapping_add(0x5a82_7999),
                5,
                g,
            );
            step(
                &mut c,
                d,
                a,
                b,
                x[r2[k + 2]].wrapping_add(0x5a82_7999),
                9,
                g,
            );
            step(
                &mut b,
                c,
                d,
                a,
                x[r2[k + 3]].wrapping_add(0x5a82_7999),
                13,
                g,
            );
        }
        let r3 = [0usize, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
        for i in 0..4 {
            let k = i * 4;
            step(&mut a, b, c, d, x[r3[k]].wrapping_add(0x6ed9_eba1), 3, h);
            step(
                &mut d,
                a,
                b,
                c,
                x[r3[k + 1]].wrapping_add(0x6ed9_eba1),
                9,
                h,
            );
            step(
                &mut c,
                d,
                a,
                b,
                x[r3[k + 2]].wrapping_add(0x6ed9_eba1),
                11,
                h,
            );
            step(
                &mut b,
                c,
                d,
                a,
                x[r3[k + 3]].wrapping_add(0x6ed9_eba1),
                15,
                h,
            );
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
    }
    let mut out = [0u8; 16];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

struct Eap {
    config: AuthConfig,
    peer_mru: u16,
    identifier: u8,
    identity: String,
    method_type: Option<u8>,
    method: Option<EapMethod>,
    tried: Vec<u8>,
    pending: Option<AuthResult>,
}

enum EapMethod {
    Md5(Md5Method),
    MsChapV2(MsChapV2Method),
    Tls(Box<TlsMethod>),
}

impl Eap {
    fn new(config: AuthConfig, peer_mru: u16) -> Self {
        Self {
            config,
            peer_mru,
            identifier: 0,
            identity: String::new(),
            method_type: None,
            method: None,
            tried: Vec::new(),
            pending: None,
        }
    }

    fn select_method(&mut self, method: u8) {
        self.method_type = Some(method);
        self.method = Some(match method {
            EAP_MD5 => EapMethod::Md5(Md5Method {
                chap: Chap::new(self.config.clone(), 0x05),
                identity: self.identity.clone(),
            }),
            EAP_MSCHAPV2 => EapMethod::MsChapV2(MsChapV2Method {
                chap: Chap::new(self.config.clone(), 0x81),
                outcome: 0,
            }),
            _ => EapMethod::Tls(Box::new(TlsMethod::new(
                self.config.clone(),
                self.peer_mru,
                method,
            ))),
        });
    }

    #[allow(clippy::too_many_lines)]
    fn process(
        &mut self,
        code: u8,
        id: u8,
        data: &[u8],
    ) -> Result<(Option<Vec<u8>>, Option<AuthResult>), AuthError> {
        if self.config.server {
            if code != EAP_RESPONSE || id != self.identifier {
                return Ok((None, None));
            }
            if data.is_empty() {
                return Err("missing EAP response type".into());
            }
            let (response, result) = match self.process_response(data[0], &data[1..]) {
                Ok(pair) => pair,
                Err(error) => {
                    return Err(AuthError::with_response(
                        error.message,
                        auth_packet(EAP_FAILURE, id, &[]),
                    ));
                }
            };
            if let Some(mut result) = result {
                self.set_mppe_keys(&mut result);
                return Ok((Some(auth_packet(EAP_SUCCESS, id, &[])), Some(result)));
            }
            self.identifier = self.identifier.wrapping_add(1);
            let method = self.method_type.unwrap_or(0);
            let mut payload = vec![method];
            if let Some(response) = response {
                payload.extend_from_slice(&response);
            }
            return Ok((
                Some(auth_packet(EAP_REQUEST, self.identifier, &payload)),
                None,
            ));
        }
        match code {
            EAP_SUCCESS => {
                let Some(mut pending) = self.pending.take() else {
                    return Err(
                        format!("{ERR_AUTHENTICATION_FAILED}: unexpected EAP success").into(),
                    );
                };
                self.set_mppe_keys(&mut pending);
                return Ok((None, Some(pending)));
            }
            EAP_FAILURE => return Err(ERR_AUTHENTICATION_FAILED.into()),
            EAP_REQUEST => {
                if data.is_empty() {
                    return Err("missing EAP request type".into());
                }
            }
            _ => return Ok((None, None)),
        }
        let Some(&method) = data.first() else {
            return Ok((None, None));
        };
        match method {
            EAP_IDENTITY => {
                return Ok((
                    Some(eap_packet(
                        EAP_RESPONSE,
                        id,
                        method,
                        self.config.identity.as_bytes(),
                    )),
                    None,
                ));
            }
            EAP_NOTIFICATION => {
                return Ok((Some(eap_packet(EAP_RESPONSE, id, method, &[])), None));
            }
            _ => {}
        }
        if self.method.is_none() {
            if !self.config.eap_types.contains(&method) {
                return Ok((
                    Some(eap_packet(
                        EAP_RESPONSE,
                        id,
                        EAP_NAK,
                        &self.config.eap_types,
                    )),
                    None,
                ));
            }
            self.select_method(method);
        } else if self.method_type != Some(method) {
            return Err(
                format!("{ERR_AUTHENTICATION_FAILED}: unexpected EAP method: {method}").into(),
            );
        }
        let Some(inner) = self.method.as_mut() else {
            return Err("missing EAP method".into());
        };
        let outcome = match inner {
            EapMethod::Md5(method) => method.process(id, &data[1..]).map_err(AuthError::from),
            EapMethod::MsChapV2(method) => method.process(id, &data[1..]),
            EapMethod::Tls(method) => method.process(id, &data[1..]),
        };
        match outcome {
            Ok((response, result)) => {
                self.pending = result;
                Ok((
                    Some(eap_packet(
                        EAP_RESPONSE,
                        id,
                        method,
                        &response.unwrap_or_default(),
                    )),
                    None,
                ))
            }
            Err(error) => {
                let Some(response) = error.response else {
                    return Err(error);
                };
                Err(AuthError::with_response(
                    error.message,
                    eap_packet(EAP_RESPONSE, id, method, &response),
                ))
            }
        }
    }

    fn process_response(
        &mut self,
        method: u8,
        data: &[u8],
    ) -> Result<(Option<Vec<u8>>, Option<AuthResult>), AuthError> {
        if self.method.is_none() {
            if method != EAP_IDENTITY {
                return Err("expected EAP identity".into());
            }
            self.identity = String::from_utf8_lossy(data).into_owned();
        } else if method != EAP_NAK {
            if self.method_type != Some(method) {
                return Err(format!(
                    "{ERR_AUTHENTICATION_FAILED}: unexpected EAP response type: {method}"
                )
                .into());
            }
            let Some(inner) = self.method.as_mut() else {
                return Err("missing EAP method".into());
            };
            return match inner {
                EapMethod::Md5(method) => method
                    .process(self.identifier, data)
                    .map_err(AuthError::from),
                EapMethod::MsChapV2(method) => method.process(self.identifier, data),
                EapMethod::Tls(method) => method.process(self.identifier, data),
            };
        }
        for candidate in self.config.eap_types.clone() {
            if self.tried.contains(&candidate) || (method == EAP_NAK && !data.contains(&candidate))
            {
                continue;
            }
            self.tried.push(candidate);
            self.select_method(candidate);
            let id = self.identifier.wrapping_add(1);
            let request = match self.method.as_mut().expect("selected") {
                EapMethod::Md5(method) => method.start(id),
                EapMethod::MsChapV2(method) => method.start(id),
                EapMethod::Tls(_) => TlsMethod::start(),
            };
            return Ok((Some(request), None));
        }
        Err(format!("{ERR_AUTHENTICATION_FAILED}: no common EAP method").into())
    }

    fn set_mppe_keys(&self, result: &mut AuthResult) {
        if self.method_type != Some(EAP_TLS) && self.method_type != Some(EAP_PEAP) {
            return;
        }
        if result.msk.len() < 48 {
            return;
        }
        let mut send = result.msk[..16].to_vec();
        let mut receive = result.msk[32..48].to_vec();
        if self.config.server {
            std::mem::swap(&mut send, &mut receive);
        }
        result.send_key = send;
        result.receive_key = receive;
    }
}

struct Md5Method {
    chap: Chap,
    identity: String,
}

impl Md5Method {
    fn start(&mut self, id: u8) -> Vec<u8> {
        self.chap.start(id)[4..].to_vec()
    }

    fn process(
        &mut self,
        id: u8,
        data: &[u8],
    ) -> Result<(Option<Vec<u8>>, Option<AuthResult>), String> {
        if self.chap.config.server {
            let mut payload = data.to_vec();
            if !payload.is_empty() && payload.len() == 1 + usize::from(payload[0]) {
                payload.extend_from_slice(self.identity.as_bytes());
            }
            let mut result = self.chap.verify(&payload)?;
            "eap-md5".clone_into(&mut result.method);
            return Ok((None, Some(result)));
        }
        let response = self.chap.respond(id, data)?;
        let proof = self.chap.proof.as_ref().map(|proof| proof.result.clone());
        if let Some(mut result) = proof {
            "eap-md5".clone_into(&mut result.method);
            return Ok((Some(response), Some(result)));
        }
        Ok((Some(response), None))
    }
}

struct MsChapV2Method {
    chap: Chap,
    outcome: u8,
}

impl MsChapV2Method {
    fn start(&mut self, id: u8) -> Vec<u8> {
        self.chap.start(id)
    }

    fn process(
        &mut self,
        _id: u8,
        data: &[u8],
    ) -> Result<(Option<Vec<u8>>, Option<AuthResult>), AuthError> {
        if self.chap.config.server && self.outcome != 0 {
            let proof = self.chap.proof.as_ref();
            if self.outcome != CHAP_SUCCESS
                || data.first() != Some(&CHAP_SUCCESS)
                || proof.is_none()
            {
                return Err(ERR_AUTHENTICATION_FAILED.into());
            }
            let mut result = proof.map_or_default(|proof| proof.result.clone());
            "eap-mschapv2".clone_into(&mut result.method);
            result.msk = vec![0u8; 64];
            result.msk[..result.hlak.len().min(64)].copy_from_slice(&result.hlak);
            return Ok((None, Some(result)));
        }
        let (code, mut inner_id, payload) = parse_packet(data)?;
        if self.chap.config.server {
            if code != CHAP_RESPONSE || inner_id != self.chap.identifier {
                return Err("unexpected EAP-MSCHAPv2 response".into());
            }
        } else if code == CHAP_SUCCESS || code == CHAP_FAILURE {
            inner_id = self.chap.identifier;
        } else if code != CHAP_CHALLENGE {
            return Err("unexpected EAP-MSCHAPv2 request".into());
        }
        match self.chap.process(code, inner_id, payload) {
            Err(error) => {
                if self.chap.config.server {
                    if !error.is_authentication_failed() {
                        return Err(error);
                    }
                    self.outcome = CHAP_FAILURE;
                    return Ok((error.response, None));
                }
                if error.is_authentication_failed() {
                    return Err(AuthError::with_response(error.message, vec![CHAP_FAILURE]));
                }
                Err(error)
            }
            Ok((response, result)) => {
                let Some(mut result) = result else {
                    if response.is_none() {
                        return Err("incomplete EAP-MSCHAPv2 exchange".into());
                    }
                    return Ok((response, None));
                };
                "eap-mschapv2".clone_into(&mut result.method);
                result.msk = vec![0u8; 64];
                let copy = result.hlak.len().min(64);
                result.msk[..copy].copy_from_slice(&result.hlak[..copy]);
                if self.chap.config.server {
                    self.outcome = CHAP_SUCCESS;
                    return Ok((response, None));
                }
                Ok((Some(vec![CHAP_SUCCESS]), Some(result)))
            }
        }
    }
}

struct PeapSession {
    inner: Box<Eap>,
    tunnel_key: Vec<u8>,
    outer_tlvs: Vec<u8>,
    authenticated: Option<AuthResult>,
    binding: Option<PeapBinding>,
}

struct PeapBinding {
    ipmk: Vec<u8>,
    cmk: Vec<u8>,
}

impl PeapBinding {
    fn new(tunnel_key: &[u8], inner_key: &[u8; 32]) -> Self {
        let mut seed = b"Inner Methods Compound Keys".to_vec();
        seed.extend_from_slice(inner_key);
        let keys = peap_prf(&tunnel_key[..tunnel_key.len().min(40)], &seed, 60);
        Self {
            ipmk: keys[..40].to_vec(),
            cmk: keys[40..60].to_vec(),
        }
    }

    fn compound_mac(&self, tlv: &[u8], outer_tlvs: &[u8]) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&tlv[..tlv.len().min(40)]);
        data.extend_from_slice(&[0u8; 20]);
        data.push(EAP_PEAP);
        data.extend_from_slice(outer_tlvs);
        hmac_sha1(&self.cmk, &data)
    }

    fn verify_result(
        &self,
        mut data: &[u8],
        outer_tlvs: &[u8],
        server: bool,
    ) -> Result<bool, String> {
        let mut success = false;
        let mut bound = false;
        while !data.is_empty() {
            if data.len() < 4 {
                return Err("truncated PEAP TLV".to_owned());
            }
            let kind = u16::from_be_bytes([data[0], data[1]]);
            let length = usize::from(u16::from_be_bytes([data[2], data[3]]));
            if length > data.len() - 4 {
                return Err("truncated PEAP TLV value".to_owned());
            }
            let tlv = &data[..4 + length];
            data = &data[4 + length..];
            match kind & 0x3fff {
                PEAP_RESULT_TLV => {
                    if length != 2 || u16::from_be_bytes([tlv[4], tlv[5]]) != PEAP_SUCCESS {
                        return Err(ERR_AUTHENTICATION_FAILED.to_owned());
                    }
                    success = true;
                }
                PEAP_BINDING_TLV => {
                    let subtype = u8::from(server);
                    if length != 56
                        || tlv[7] != subtype
                        || !constant_time_eq(&tlv[40..], &self.compound_mac(tlv, outer_tlvs))
                    {
                        return Err(format!(
                            "{ERR_AUTHENTICATION_FAILED}: invalid PEAP crypto binding"
                        ));
                    }
                    bound = true;
                }
                other => {
                    if kind & 0x8000 != 0 {
                        return Err(format!("unsupported mandatory PEAP TLV: {other}"));
                    }
                }
            }
        }
        if !success {
            return Err("missing PEAP result".to_owned());
        }
        Ok(bound)
    }
}

fn peap_prf(key: &[u8], seed: &[u8], length: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(length + 20);
    let mut previous: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while out.len() < length {
        let mut data = Vec::new();
        data.extend_from_slice(&previous);
        data.extend_from_slice(seed);
        data.push(counter);
        data.extend_from_slice(&[0, 0]);
        previous = hmac_sha1(key, &data);
        out.extend_from_slice(&previous);
        counter = counter.wrapping_add(1);
    }
    out.truncate(length);
    out
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> Vec<u8> {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
    ring::hmac::sign(&key, data).as_ref().to_vec()
}

impl PeapSession {
    fn new(config: &AuthConfig, peer_mru: u16, tunnel_key: Vec<u8>, outer_tlvs: Vec<u8>) -> Self {
        let mut inner_config = config.clone();
        inner_config.eap_types.clone_from(&config.peap_types);
        if !inner_config.username.is_empty() {
            inner_config.identity.clone_from(&inner_config.username);
        }
        Self {
            inner: Box::new(Eap::new(
                inner_config,
                peer_mru.saturating_sub(PEAP_RECORD_OVERHEAD as u16),
            )),
            tunnel_key,
            outer_tlvs,
            authenticated: None,
            binding: None,
        }
    }

    fn process(
        &mut self,
        mut identifier: u8,
        mut data: &[u8],
    ) -> Result<(Option<Vec<u8>>, Option<AuthResult>), AuthError> {
        let server = self.inner.config.server;
        let expected_code = if server { EAP_RESPONSE } else { EAP_REQUEST };
        let mut compressed = true;
        if data.len() >= 5
            && data[0] == expected_code
            && usize::from(u16::from_be_bytes([data[2], data[3]])) == data.len()
        {
            identifier = data[1];
            data = &data[4..];
            compressed = false;
        }
        if data.is_empty() {
            return Err("empty inner EAP message".into());
        }
        if data[0] == EAP_EXTENSIONS {
            return self.finish(identifier, &data[1..]);
        }
        if self.authenticated.is_some() {
            return Err("expected PEAP result response".into());
        }
        if !server && data[0] == EAP_EXPANDED {
            if data.len() == 12
                && u32::from_be_bytes([data[0], data[1], data[2], data[3]]) == 0xfe00_0137
                && u32::from_be_bytes([data[4], data[5], data[6], data[7]]) == 0x22
            {
                let mut capabilities = data[1..8].to_vec();
                capabilities.extend_from_slice(&1u32.to_be_bytes());
                return Ok((
                    Some(eap_packet(
                        EAP_RESPONSE,
                        identifier,
                        EAP_EXPANDED,
                        &capabilities,
                    )),
                    None,
                ));
            }
            let mut nak = vec![EAP_NAK];
            nak.extend_from_slice(&self.inner.config.eap_types);
            return Ok((Some(nak), None));
        }
        self.inner.identifier = identifier;
        let (response, result) = match self.inner.process(expected_code, identifier, data) {
            Ok(pair) => pair,
            Err(error) => {
                let message = format!("PEAP inner authentication: {}", error.message);
                if server {
                    return Err(AuthError::with_response(
                        message,
                        peap_result_packet(
                            EAP_REQUEST,
                            identifier.wrapping_add(1),
                            PEAP_FAILURE,
                            None,
                            &self.outer_tlvs,
                        ),
                    ));
                }
                let mut response = error.response;
                if compressed && response.is_some() {
                    let mut payload = response.take().unwrap_or_default();
                    if payload.len() >= 4 {
                        payload.drain(..4);
                    }
                    response = Some(payload);
                }
                return Err(AuthError { message, response });
            }
        };
        if let Some(result) = result {
            self.binding = Some(PeapBinding::new(&self.tunnel_key, &result.hlak));
            self.authenticated = Some(result);
            let packet = peap_result_packet(
                EAP_REQUEST,
                identifier.wrapping_add(1),
                PEAP_SUCCESS,
                self.binding.as_ref(),
                &self.outer_tlvs,
            );
            return Ok((Some(packet), None));
        }
        if compressed && response.is_some() {
            let mut response = response.unwrap_or_default();
            if response.len() >= 4 {
                response.drain(..4);
            }
            return Ok((Some(response), None));
        }
        Ok((response, None))
    }

    fn finish(
        &mut self,
        identifier: u8,
        data: &[u8],
    ) -> Result<(Option<Vec<u8>>, Option<AuthResult>), AuthError> {
        let server = self.inner.config.server;
        if !server {
            let Some(pending) = self.inner.pending.clone() else {
                return Err(AuthError::with_response(
                    format!("{ERR_AUTHENTICATION_FAILED}: PEAP result before inner authentication"),
                    peap_result_packet(
                        EAP_RESPONSE,
                        identifier,
                        PEAP_FAILURE,
                        None,
                        &self.outer_tlvs,
                    ),
                ));
            };
            if self.authenticated.is_none() {
                self.binding = Some(PeapBinding::new(&self.tunnel_key, &pending.hlak));
                self.authenticated = Some(pending);
            }
        } else if self.authenticated.is_none() {
            return Err("unexpected PEAP result".into());
        }
        let binding = self.binding.as_ref();
        let bound = match binding {
            Some(binding) => match binding.verify_result(data, &self.outer_tlvs, server) {
                Ok(bound) => bound,
                Err(error) => {
                    if server {
                        return Err(error.into());
                    }
                    return Err(AuthError::with_response(
                        error,
                        peap_result_packet(
                            EAP_RESPONSE,
                            identifier,
                            PEAP_FAILURE,
                            None,
                            &self.outer_tlvs,
                        ),
                    ));
                }
            },
            None => false,
        };
        let msk = if bound {
            let ipmk = binding.expect("binding checked").ipmk.clone();
            peap_prf(&ipmk, b"Session Key Generating Function\x00", 128)[..64].to_vec()
        } else {
            self.binding = None;
            self.tunnel_key.clone()
        };
        let response = if server {
            None
        } else {
            Some(peap_result_packet(
                EAP_RESPONSE,
                identifier,
                PEAP_SUCCESS,
                self.binding.as_ref(),
                &self.outer_tlvs,
            ))
        };
        let mut hlak = [0u8; 32];
        let copy = msk.len().min(32);
        hlak[..copy].copy_from_slice(&msk[..copy]);
        Ok((
            response,
            Some(AuthResult {
                method: "peap".to_owned(),
                username: self
                    .authenticated
                    .as_ref()
                    .map_or_else(String::new, |result| result.username.clone()),
                msk,
                hlak,
                ..AuthResult::default()
            }),
        ))
    }
}

fn peap_result_packet(
    code: u8,
    identifier: u8,
    status: u16,
    binding: Option<&PeapBinding>,
    outer_tlvs: &[u8],
) -> Vec<u8> {
    let mut data = vec![0x80, PEAP_RESULT_TLV as u8, 0, 2, 0, status as u8];
    if status == PEAP_SUCCESS
        && let Some(binding) = binding
    {
        let mut value = [0u8; 60];
        value[1] = PEAP_BINDING_TLV as u8;
        value[3] = 56;
        if code == EAP_RESPONSE {
            value[7] = 1;
        }
        let _ = getrandom::fill(&mut value[8..40]);
        let mac = binding.compound_mac(&value, outer_tlvs);
        value[40..60].copy_from_slice(&mac[..20]);
        data.extend_from_slice(&value);
    }
    eap_packet(code, identifier, EAP_EXTENSIONS, &data)
}

enum TlsConn {
    Client(rustls::ClientConnection),
    Server(rustls::ServerConnection),
}

impl TlsConn {
    fn is_handshaking(&self) -> bool {
        match self {
            Self::Client(conn) => conn.is_handshaking(),
            Self::Server(conn) => conn.is_handshaking(),
        }
    }

    fn feed(&mut self, data: &[u8]) -> Result<(), String> {
        let mut remaining = data;
        while !remaining.is_empty() {
            let read = match self {
                Self::Client(conn) => conn
                    .read_tls(&mut remaining)
                    .map_err(|error| format!("EAP TLS read: {error}"))?,
                Self::Server(conn) => conn
                    .read_tls(&mut remaining)
                    .map_err(|error| format!("EAP TLS read: {error}"))?,
            };
            if read == 0 {
                break;
            }
            match self {
                Self::Client(conn) => conn
                    .process_new_packets()
                    .map_err(|error| format!("EAP TLS packet: {error}"))?,
                Self::Server(conn) => conn
                    .process_new_packets()
                    .map_err(|error| format!("EAP TLS packet: {error}"))?,
            };
        }
        Ok(())
    }

    fn drain(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let wrote = match self {
                Self::Client(conn) => conn.write_tls(&mut out),
                Self::Server(conn) => conn.write_tls(&mut out),
            };
            match wrote {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        out
    }

    fn write_plain(&mut self, data: &[u8]) -> Result<(), String> {
        use std::io::Write as _;
        match self {
            Self::Client(conn) => conn
                .writer()
                .write_all(data)
                .map_err(|error| format!("EAP TLS write: {error}")),
            Self::Server(conn) => conn
                .writer()
                .write_all(data)
                .map_err(|error| format!("EAP TLS write: {error}")),
        }
    }

    fn read_plain(&mut self) -> Vec<u8> {
        use std::io::Read as _;
        let mut buf = [0u8; 16384];
        let result = match self {
            Self::Client(conn) => conn.reader().read(&mut buf),
            Self::Server(conn) => conn.reader().read(&mut buf),
        };
        match result {
            Ok(n) => buf[..n].to_vec(),
            Err(_) => Vec::new(),
        }
    }

    fn export(&self, method: u8) -> Result<Vec<u8>, String> {
        let label = if self.is_tls13() {
            b"EXPORTER_EAP_TLS_Key_Material".as_slice()
        } else {
            b"client EAP encryption".as_slice()
        };
        let mut output = [0u8; 128];
        match self {
            Self::Client(conn) => conn
                .export_keying_material(
                    &mut output,
                    label,
                    self.is_tls13().then_some(&[method][..]),
                )
                .map_err(|error| format!("export EAP TLS key material: {error}"))?,
            Self::Server(conn) => conn
                .export_keying_material(
                    &mut output,
                    label,
                    self.is_tls13().then_some(&[method][..]),
                )
                .map_err(|error| format!("export EAP TLS key material: {error}"))?,
        };
        Ok(output.to_vec())
    }

    fn is_tls13(&self) -> bool {
        match self {
            Self::Client(conn) => conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3),
            Self::Server(conn) => conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3),
        }
    }

    fn peer_leaf(&self) -> Option<Vec<u8>> {
        match self {
            Self::Client(conn) => conn
                .peer_certificates()
                .and_then(|chain| chain.first())
                .map(|leaf| leaf.as_ref().to_vec()),
            Self::Server(conn) => conn
                .peer_certificates()
                .and_then(|chain| chain.first())
                .map(|leaf| leaf.as_ref().to_vec()),
        }
    }
}

struct TlsMethod {
    config: AuthConfig,
    method: u8,
    peer_mru: u16,
    started: bool,
    identifier: u8,
    outer_tlvs: Vec<u8>,
    incoming: Vec<u8>,
    length: u32,
    outgoing: Vec<u8>,
    conn: Option<TlsConn>,
    handshake_complete: bool,
    result: Option<AuthResult>,
    pending_result: Option<AuthResult>,
    peap: Option<PeapSession>,
    eap_tls_success_read: bool,
    error: Option<AuthError>,
}

impl TlsMethod {
    fn new(config: AuthConfig, peer_mru: u16, method: u8) -> Self {
        Self {
            config,
            method,
            peer_mru,
            started: false,
            identifier: 0,
            outer_tlvs: Vec::new(),
            incoming: Vec::new(),
            length: 0,
            outgoing: Vec::new(),
            conn: None,
            handshake_complete: false,
            result: None,
            pending_result: None,
            peap: None,
            eap_tls_success_read: false,
            error: None,
        }
    }

    fn server(&self) -> bool {
        self.config.server
    }

    fn start() -> Vec<u8> {
        vec![TLS_START]
    }

    fn process(
        &mut self,
        id: u8,
        data: &[u8],
    ) -> Result<(Option<Vec<u8>>, Option<AuthResult>), AuthError> {
        if data.is_empty() {
            return Err("missing EAP TLS flags".into());
        }
        let flags = data[0];
        let mut payload: Vec<u8> = data[1..].to_vec();
        if !self.started && !self.server() {
            if flags & TLS_START == 0 {
                return Err("expected EAP TLS start".into());
            }
            if self.method == EAP_PEAP {
                self.outer_tlvs.clone_from(&payload);
            }
            payload.clear();
        } else if flags & TLS_START != 0 {
            return Err("unexpected EAP TLS start".into());
        }
        if self.method == EAP_PEAP && self.server() && flags & 1 != 0 {
            return Err("unsupported PEAP version".into());
        }
        if self.outgoing.is_empty()
            && let Some(error) = self.error.take()
        {
            return Err(error);
        }
        if !self.outgoing.is_empty() {
            if !payload.is_empty() || flags & (TLS_LENGTH | TLS_MORE) != 0 {
                return Err("expected EAP TLS acknowledgment".into());
            }
            let (response, result) = self.fragment(false)?;
            return Ok((response, result));
        }
        if self.result.is_some() {
            if !payload.is_empty() || flags & (TLS_LENGTH | TLS_MORE) != 0 {
                return Err("expected EAP TLS acknowledgment".into());
            }
            return Ok((None, self.result.take()));
        }
        if flags & TLS_LENGTH != 0 {
            if payload.len() < 4 {
                return Err("truncated EAP TLS length".into());
            }
            self.length = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
            payload.drain(..4);
        }
        if flags & TLS_MORE != 0 {
            if self.incoming.len() + payload.len() >= self.length as usize {
                return Err("invalid EAP TLS fragment length".into());
            }
            self.incoming.extend_from_slice(&payload);
            return Ok((Some(vec![0]), None));
        }
        if !self.incoming.is_empty() {
            let mut joined = std::mem::take(&mut self.incoming);
            joined.extend_from_slice(&payload);
            payload = joined;
        }
        if self.length != 0 {
            if self.method == EAP_PEAP
                && self.server()
                && !self.started
                && payload.len() > self.length as usize
            {
                self.outer_tlvs = payload[self.length as usize..].to_vec();
                payload.truncate(self.length as usize);
            }
            if payload.len() != self.length as usize {
                return Err("EAP TLS message length mismatch".into());
            }
            self.length = 0;
        }
        self.started = true;
        self.identifier = id;
        self.drive(&payload)?;
        if !self.outgoing.is_empty() {
            let (response, result) = self.fragment(true)?;
            return Ok((response, result));
        }
        if self.result.is_some() {
            if self.server() {
                return Ok((None, self.result.take()));
            }
            return Ok((Some(vec![0]), self.result.take()));
        }
        Ok((Some(vec![0]), None))
    }

    fn drive(&mut self, payload: &[u8]) -> Result<(), AuthError> {
        if self.conn.is_none() {
            let conn = if self.server() {
                let eap = self.config.eap.as_ref();
                let config = if self.method == EAP_TLS {
                    eap.and_then(|eap| eap.server_client_auth.clone())
                        .ok_or("missing EAP-TLS server configuration")?
                } else {
                    eap.and_then(|eap| eap.server.clone())
                        .ok_or("missing PEAP server configuration")?
                };
                TlsConn::Server(
                    rustls::ServerConnection::new(config)
                        .map_err(|error| format!("EAP TLS server session: {error}"))?,
                )
            } else {
                let (config, name) = self
                    .config
                    .eap
                    .as_ref()
                    .and_then(|eap| eap.client.clone())
                    .ok_or("missing EAP-TLS client configuration")?;
                let name = rustls::pki_types::ServerName::try_from(name)
                    .map_err(|error| format!("EAP TLS server name: {error}"))?;
                TlsConn::Client(
                    rustls::ClientConnection::new(config, name)
                        .map_err(|error| format!("EAP TLS client session: {error}"))?,
                )
            };
            self.conn = Some(conn);
        }
        if !payload.is_empty() {
            self.conn.as_mut().expect("created").feed(payload)?;
        }
        let handshake_now = !self.conn.as_ref().expect("created").is_handshaking();
        if handshake_now {
            if !self.handshake_complete {
                self.handshake_complete = true;
                self.after_handshake()?;
            } else if self.method == EAP_PEAP {
                self.process_peap_plaintext()?;
            } else if self.method == EAP_TLS && !self.server() && !self.eap_tls_success_read {
                self.read_eap_tls_success()?;
            }
        }
        self.drain_output();
        Ok(())
    }

    fn drain_output(&mut self) {
        if let Some(conn) = self.conn.as_mut() {
            let out = conn.drain();
            self.outgoing.extend_from_slice(&out);
        }
    }

    fn after_handshake(&mut self) -> Result<(), AuthError> {
        let material = self.conn.as_ref().expect("created").export(self.method)?;
        if self.method == EAP_TLS {
            let username = if self.server() {
                self.conn
                    .as_ref()
                    .and_then(TlsConn::peer_leaf)
                    .map_or_default(|leaf| certificate_identity(&leaf))
            } else {
                self.config.identity.clone()
            };
            let mut hlak = [0u8; 32];
            hlak.copy_from_slice(&material[..32]);
            let result = AuthResult {
                method: "eap-tls".to_owned(),
                username,
                msk: material[..64].to_vec(),
                hlak,
                ..AuthResult::default()
            };
            if self.server() {
                if self.conn.as_ref().expect("created").is_tls13() {
                    let conn = self.conn.as_mut().expect("created");
                    conn.write_plain(&[0])?;
                }
                self.result = Some(result);
                self.drain_output();
            } else if self.conn.as_ref().expect("created").is_tls13() {
                self.pending_result = Some(result);
                self.read_eap_tls_success()?;
            } else {
                self.result = Some(result);
            }
            return Ok(());
        }
        let tunnel_key = material[..64].to_vec();
        let outer_tlvs = self.outer_tlvs.clone();
        let session = PeapSession::new(&self.config, self.peer_mru, tunnel_key, outer_tlvs);
        self.peap = Some(session);
        if self.server() {
            let conn = self.conn.as_mut().expect("created");
            conn.write_plain(&[EAP_IDENTITY])?;
            self.drain_output();
        }
        self.process_peap_plaintext()
    }

    fn read_eap_tls_success(&mut self) -> Result<(), AuthError> {
        if self.eap_tls_success_read || self.pending_result.is_none() {
            return Ok(());
        }
        let plain = self.conn.as_mut().expect("created").read_plain();
        if plain.is_empty() {
            return Ok(());
        }
        if plain[0] != 0 {
            return Err("invalid EAP-TLS success indication".into());
        }
        self.eap_tls_success_read = true;
        self.result = self.pending_result.take();
        Ok(())
    }

    fn process_peap_plaintext(&mut self) -> Result<(), AuthError> {
        loop {
            let plain = self.conn.as_mut().expect("created").read_plain();
            if plain.is_empty() {
                break;
            }
            let identifier = self.identifier;
            let outcome = {
                let Some(session) = self.peap.as_mut() else {
                    break;
                };
                session.process(identifier, &plain)
            };
            let (response, result) = match outcome {
                Ok(pair) => pair,
                Err(mut error) => {
                    if let Some(failure) = error.response.take() {
                        self.conn.as_mut().expect("created").write_plain(&failure)?;
                        self.drain_output();
                        self.error = Some(error);
                        break;
                    }
                    return Err(error);
                }
            };
            if let Some(response) = response {
                self.conn
                    .as_mut()
                    .expect("created")
                    .write_plain(&response)?;
            }
            self.drain_output();
            if let Some(result) = result {
                self.result = Some(result);
                break;
            }
        }
        Ok(())
    }

    fn fragment(
        &mut self,
        first: bool,
    ) -> Result<(Option<Vec<u8>>, Option<AuthResult>), AuthError> {
        let mut available = usize::from(self.peer_mru).saturating_sub(6);
        if self.outgoing.len() <= available {
            let mut data = vec![0];
            data.extend_from_slice(&self.outgoing);
            self.outgoing.clear();
            if self.server() {
                return Ok((Some(data), None));
            }
            return Ok((Some(data), self.result.take()));
        }
        let mut data = vec![TLS_MORE];
        if first {
            data[0] |= TLS_LENGTH;
            data.extend_from_slice(&(self.outgoing.len() as u32).to_be_bytes());
            available = available.saturating_sub(4);
        }
        if available == 0 {
            return Err("EAP TLS peer MRU is too small".into());
        }
        let take = available.min(self.outgoing.len());
        data.extend_from_slice(&self.outgoing[..take]);
        self.outgoing.drain(..take);
        Ok((Some(data), None))
    }
}

pub fn certificate_identity(der: &[u8]) -> String {
    use x509_parser::extensions::GeneralName;
    let Ok((_, parsed)) = x509_parser::parse_x509_certificate(der) else {
        return String::new();
    };
    if let Some(common) = parsed.subject().iter_common_name().next()
        && let Ok(name) = common.as_str()
    {
        return name.to_owned();
    }
    if let Ok(Some(extension)) = parsed.subject_alternative_name() {
        let names = &extension.value.general_names;
        if let Some(email) = names.iter().find_map(|name| match name {
            GeneralName::RFC822Name(value) => Some(*value),
            _ => None,
        }) {
            return email.to_owned();
        }
        if let Some(dns) = names.iter().find_map(|name| match name {
            GeneralName::DNSName(value) => Some(*value),
            _ => None,
        }) {
            return dns.to_owned();
        }
        if let Some(address) = names.iter().find_map(|name| match name {
            GeneralName::IPAddress(value) if matches!(value.len(), 4 | 16) => Some(*value),
            _ => None,
        }) {
            let text = if address.len() == 4 {
                std::net::Ipv4Addr::new(address[0], address[1], address[2], address[3]).to_string()
            } else {
                let mut bytes = [0u8; 16];
                bytes.copy_from_slice(address);
                std::net::Ipv6Addr::from(bytes).to_string()
            };
            return text;
        }
        if let Some(uri) = names.iter().find_map(|name| match name {
            GeneralName::URI(value) => Some(*value),
            _ => None,
        }) {
            return uri.to_owned();
        }
    }
    parsed.subject().to_string()
}
