#![allow(
    dead_code,
    clippy::assigning_clones,
    clippy::borrow_deref_ref,
    clippy::cast_precision_loss,
    clippy::clone_on_ref_ptr,
    clippy::collapsible_if,
    clippy::explicit_auto_deref,
    clippy::explicit_iter_loop,
    clippy::field_reassign_with_default,
    clippy::if_not_else,
    clippy::items_after_statements,
    clippy::manual_clamp,
    clippy::manual_is_multiple_of,
    clippy::manual_let_else,
    clippy::manual_memcpy,
    clippy::manual_range_contains,
    clippy::many_single_char_names,
    clippy::match_like_matches_macro,
    clippy::match_same_arms,
    clippy::missing_const_for_fn,
    clippy::needless_collect,
    clippy::needless_continue,
    clippy::needless_pass_by_value,
    clippy::needless_range_loop,
    clippy::option_if_let_else,
    clippy::redundant_closure_for_method_calls,
    clippy::redundant_else,
    clippy::ref_option,
    clippy::return_self_not_must_use,
    clippy::semicolon_if_nothing_returned,
    clippy::similar_names,
    clippy::single_match,
    clippy::single_match_else,
    clippy::struct_excessive_bools,
    clippy::struct_field_names,
    clippy::suboptimal_flops,
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::trivially_copy_pass_by_ref,
    clippy::type_complexity,
    clippy::unchecked_time_subtraction,
    clippy::unnested_or_patterns,
    clippy::unnecessary_lazy_evaluations,
    clippy::unnecessary_wraps,
    clippy::unused_self
)]
use std::cell::RefCell;
use std::sync::Arc;

use aes_gcm::aead::consts::U32;
use aes_gcm::aead::{AeadInOut as _, KeyInit as _};
use aes_gcm::aes::Aes256;
use aes_gcm::{AesGcm, Nonce};
use curve25519_dalek::montgomery::MontgomeryPoint;
use rustls::crypto::{
    ActiveKeyExchange, CryptoProvider, GetRandomFailed, SecureRandom, SharedSecret,
    SupportedKxGroup,
};
use rustls::pki_types::ServerName;
use rustls::quic::{ClientConnection, KeyChange, ServerConnection, Version};
use rustls::{ClientConfig, Error as TlsError, NamedGroup, ServerConfig};

const TLS13_DOWNGRADE_SENTINEL_TLS12: [u8; 8] = *b"DOWNGRD\x01";
const TLS13_DOWNGRADE_SENTINEL_TLS11_OR_BELOW: [u8; 8] = *b"DOWNGRD\x00";
const TLS13_HELLO_RETRY_REQUEST_SUFFIX: [u8; 8] = [0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C];
const ILLEGAL_FAKE_RANDOM_SUFFIXES: [&[u8; 8]; 3] = [
    &TLS13_DOWNGRADE_SENTINEL_TLS12,
    &TLS13_DOWNGRADE_SENTINEL_TLS11_OR_BELOW,
    &TLS13_HELLO_RETRY_REQUEST_SUFFIX,
];

const DEFAULT_CREDENTIAL: &str = "3070111071563328618171495819203123318";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JlsUser {
    pub user_pwd: String,
    pub user_iv: String,
}

impl Default for JlsUser {
    fn default() -> Self {
        Self {
            user_pwd: DEFAULT_CREDENTIAL.to_owned(),
            user_iv: DEFAULT_CREDENTIAL.to_owned(),
        }
    }
}

impl JlsUser {
    pub fn new(user_pwd: &str, user_iv: &str) -> Self {
        Self {
            user_pwd: user_pwd.to_owned(),
            user_iv: user_iv.to_owned(),
        }
    }

    pub fn build_fake_random(&self, random: &[u8; 16], auth_data: &[u8]) -> [u8; 32] {
        let mut iv = self.user_iv.as_bytes().to_vec();
        iv.extend_from_slice(auth_data);
        let mut pwd = self.user_pwd.as_bytes().to_vec();
        pwd.extend_from_slice(auth_data);
        let iv = sha256(&iv);
        let pwd = sha256(&pwd);
        let cipher = AesGcm::<Aes256, U32>::new_from_slice(&pwd).expect("jls key length");
        let nonce = Nonce::<U32>::try_from(&iv[..]).expect("sha256 nonce length");
        let mut buffer = random.to_vec();
        cipher
            .encrypt_in_place(&nonce, b"", &mut buffer)
            .expect("jls encrypt");
        let mut out = [0u8; 32];
        out.copy_from_slice(&buffer);
        out
    }

    pub fn check_fake_random(&self, fake_random: &[u8; 32], auth_data: &[u8]) -> bool {
        let mut iv = self.user_iv.as_bytes().to_vec();
        iv.extend_from_slice(auth_data);
        let mut pwd = self.user_pwd.as_bytes().to_vec();
        pwd.extend_from_slice(auth_data);
        let iv = sha256(&iv);
        let pwd = sha256(&pwd);
        let cipher = AesGcm::<Aes256, U32>::new_from_slice(&pwd).expect("jls key length");
        let nonce = Nonce::<U32>::try_from(&iv[..]).expect("sha256 nonce length");
        let mut buffer = fake_random.to_vec();
        cipher.decrypt_in_place(&nonce, b"", &mut buffer).is_ok()
    }
}

#[derive(Clone, Debug)]
pub struct JlsClientConfig {
    pub enable: bool,
    pub user: JlsUser,
}

impl Default for JlsClientConfig {
    fn default() -> Self {
        Self {
            enable: false,
            user: JlsUser::default(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct JlsServerConfig {
    pub enable: bool,
    pub users: Vec<JlsUser>,
    pub upstream_addr: Option<String>,
    pub upstream_sni: Option<String>,
    pub rate_limit: u64,
}

impl Default for JlsServerConfig {
    fn default() -> Self {
        Self {
            enable: false,
            users: Vec::new(),
            upstream_addr: None,
            upstream_sni: None,
            rate_limit: u64::MAX,
        }
    }
}

impl JlsServerConfig {
    pub fn add_user(mut self, pwd: String, iv: String) -> Self {
        self.users.push(JlsUser::new(&pwd, &iv));
        self
    }

    pub fn with_upstream_addr(mut self, addr: String) -> Self {
        if addr.parse::<std::net::SocketAddr>().is_err() && self.upstream_sni.is_none() {
            self.upstream_sni = addr.split(':').next().map(str::to_owned);
        }
        self.upstream_addr = Some(addr);
        self
    }

    pub fn with_server_name(mut self, server_name: String) -> Self {
        self.upstream_sni = Some(server_name);
        self
    }

    pub fn with_rate_limit(mut self, rate_limit: u64) -> Self {
        self.rate_limit = rate_limit;
        self
    }

    pub fn check_server_name(&self, server_name: Option<&str>) -> bool {
        match self.upstream_sni.as_deref() {
            Some(upstream) => server_name == Some(upstream),
            None => true,
        }
    }
}

fn sha256(parts: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    let mut hasher = sha2::Sha256::new();
    hasher.update(parts);
    hasher.finalize().into()
}

fn is_illegal_fake_random(random: &[u8; 32]) -> bool {
    ILLEGAL_FAKE_RANDOM_SUFFIXES
        .iter()
        .any(|illegal| &random[24..] == illegal.as_slice())
}

struct DeterministicStream {
    seed: [u8; 32],
    offset: u64,
}

impl DeterministicStream {
    fn new(seed: [u8; 32]) -> Self {
        Self { seed, offset: 0 }
    }

    fn fill(&mut self, out: &mut [u8]) {
        let start = self.offset;
        for (index, byte) in out.iter_mut().enumerate() {
            let position = start + index as u64;
            let block = position / 32;
            let within = usize::try_from(position % 32).expect("block offset fits");
            let mut input = [0u8; 40];
            input[..32].copy_from_slice(&self.seed);
            input[32..].copy_from_slice(&block.to_be_bytes());
            *byte = sha256(&input)[within];
        }
        self.offset += out.len() as u64;
    }
}

struct DeterministicState {
    tls: DeterministicStream,
    kx: DeterministicStream,
    override_random: Option<[u8; 32]>,
    override_used: bool,
}

thread_local! {
    static DETERMINISTIC: RefCell<Option<DeterministicState>> = const { RefCell::new(None) };
}

struct DeterministicGuard;

impl Drop for DeterministicGuard {
    fn drop(&mut self) {
        DETERMINISTIC.with(|state| {
            *state.borrow_mut() = None;
        });
    }
}

fn install_deterministic(seed: [u8; 32], override_random: Option<[u8; 32]>) -> DeterministicGuard {
    let mut tls_seed = seed;
    tls_seed[0] ^= 0x54;
    let kx_seed = seed;
    DETERMINISTIC.with(|state| {
        *state.borrow_mut() = Some(DeterministicState {
            tls: DeterministicStream::new(tls_seed),
            kx: DeterministicStream::new(kx_seed),
            override_random,
            override_used: false,
        });
    });
    DeterministicGuard
}

#[derive(Debug)]
struct JlsRandom;

impl SecureRandom for JlsRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        DETERMINISTIC.with(|state| {
            if let Some(state) = state.borrow_mut().as_mut() {
                if let Some(fake) = state.override_random
                    && !state.override_used
                    && buf.len() == 32
                {
                    buf.copy_from_slice(&fake);
                    state.tls.offset += 32;
                    state.override_used = true;
                    return Ok(());
                }
                state.tls.fill(buf);
                return Ok(());
            }
            getrandom::fill(buf).map_err(|_| GetRandomFailed)
        })
    }
}

static JLS_RANDOM: JlsRandom = JlsRandom;

fn fill_kx(seed: &mut [u8; 32]) -> Result<(), GetRandomFailed> {
    DETERMINISTIC.with(|state| {
        if let Some(state) = state.borrow_mut().as_mut() {
            state.kx.fill(seed);
            return Ok(());
        }
        getrandom::fill(seed).map_err(|_| GetRandomFailed)
    })
}

#[derive(Debug)]
struct JlsX25519;

impl SupportedKxGroup for JlsX25519 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, TlsError> {
        let mut secret = [0u8; 32];
        fill_kx(&mut secret).map_err(|_| TlsError::General("jls key share random".to_owned()))?;
        let public = MontgomeryPoint::mul_base_clamped(secret).to_bytes();
        Ok(Box::new(X25519Exchange { secret, public }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn fips(&self) -> bool {
        false
    }
}

struct X25519Exchange {
    secret: [u8; 32],
    public: [u8; 32],
}

impl Drop for X25519Exchange {
    fn drop(&mut self) {
        self.secret.fill(0);
        self.public.fill(0);
    }
}

impl ActiveKeyExchange for X25519Exchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, TlsError> {
        let peer: [u8; 32] = peer_pub_key
            .try_into()
            .map_err(|_| TlsError::General("jls invalid x25519 peer key".to_owned()))?;
        let shared = MontgomeryPoint(peer).mul_clamped(self.secret).to_bytes();
        if shared.iter().all(|byte| *byte == 0) {
            return Err(TlsError::General(
                "jls degenerate x25519 shared secret".to_owned(),
            ));
        }
        Ok(SharedSecret::from(shared.as_slice()))
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }
}

static JLS_X25519: JlsX25519 = JlsX25519;

pub fn secure_random() -> &'static dyn SecureRandom {
    &JLS_RANDOM
}

pub fn x25519_group() -> &'static dyn SupportedKxGroup {
    &JLS_X25519
}

pub fn provider() -> CryptoProvider {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.secure_random = secure_random();
    provider.kx_groups = vec![x25519_group()];
    provider
}

pub fn handshake_len_prefix(bytes: &[u8]) -> Option<(u8, usize)> {
    let header = bytes.get(..4)?;
    let length =
        (usize::from(header[1]) << 16) | (usize::from(header[2]) << 8) | usize::from(header[3]);
    Some((header[0], length.checked_add(4)?))
}

pub fn complete_handshake_message(bytes: &[u8]) -> Option<(u8, usize)> {
    let (kind, total) = handshake_len_prefix(bytes)?;
    if bytes.len() < total {
        return None;
    }
    Some((kind, total))
}

fn hello_random_span(message: &[u8]) -> Option<[u8; 32]> {
    let (kind, total) = complete_handshake_message(message)?;
    if !matches!(kind, 1 | 2) || total < 38 {
        return None;
    }
    let mut random = [0u8; 32];
    random.copy_from_slice(message.get(6..38)?);
    Some(random)
}

fn next_u8(bytes: &[u8], position: &mut usize) -> Option<u8> {
    let value = *bytes.get(*position)?;
    *position += 1;
    Some(value)
}

fn next_u16(bytes: &[u8], position: &mut usize) -> Option<u16> {
    let span = bytes.get(*position..(*position).checked_add(2)?)?;
    *position += 2;
    Some(u16::from_be_bytes([span[0], span[1]]))
}

fn extension_span(bytes: &[u8], position: &mut usize, end: usize) -> Option<(u16, usize, usize)> {
    let kind = next_u16(bytes, position)?;
    let len = usize::from(next_u16(bytes, position)?);
    let body = *position;
    let body_end = body.checked_add(len)?;
    if body_end > end {
        return None;
    }
    Some((kind, body, body_end))
}

fn zero_psk_binders(message: &mut [u8]) -> Option<()> {
    let (kind, total) = complete_handshake_message(message)?;
    if kind != 1 {
        return None;
    }
    let mut position = 4;
    position = position.checked_add(2 + 32)?;
    let session_len = usize::from(*message.get(position)?);
    position += 1;
    position = position.checked_add(session_len)?;
    let suites_len = usize::from(next_u16(message, &mut position)?);
    position = position.checked_add(suites_len)?;
    let compression_len = usize::from(*message.get(position)?);
    position += 1;
    position = position.checked_add(compression_len)?;
    if position >= total {
        return None;
    }
    let extensions_len = usize::from(next_u16(message, &mut position)?);
    let extensions_end = position.checked_add(extensions_len)?;
    if extensions_end > total {
        return None;
    }
    while position < extensions_end {
        let (extension, body, body_end) = extension_span(message, &mut position, extensions_end)?;
        if extension == 0x0029 {
            let mut cursor = body;
            let identities_len = usize::from(next_u16(message, &mut cursor)?);
            let identities_end = cursor.checked_add(identities_len)?;
            if identities_end > body_end {
                return None;
            }
            cursor = identities_end;
            let binders_len = usize::from(next_u16(message, &mut cursor)?);
            let binders_end = cursor.checked_add(binders_len)?;
            if binders_end > body_end {
                return None;
            }
            while cursor < binders_end {
                let binder_len = usize::from(next_u8(message, &mut cursor)?);
                if binder_len == 0 {
                    return None;
                }
                let binder_start = cursor;
                let binder_end = binder_start.checked_add(binder_len)?;
                if binder_end > binders_end {
                    return None;
                }
                message[binder_start..binder_end].fill(0);
                cursor = binder_end;
            }
            if cursor != binders_end {
                return None;
            }
        }
        position = body_end;
    }
    Some(())
}

fn client_hello_auth_data(message: &[u8]) -> Option<Vec<u8>> {
    let (kind, total) = complete_handshake_message(message)?;
    if kind != 1 || total < 38 {
        return None;
    }
    let mut out = message[..total].to_vec();
    out[6..38].fill(0);
    zero_psk_binders(&mut out)?;
    Some(out)
}

fn server_hello_auth_data(message: &[u8]) -> Option<Vec<u8>> {
    let (kind, total) = complete_handshake_message(message)?;
    if kind != 2 || total < 38 {
        return None;
    }
    let mut out = message[..total].to_vec();
    out[6..38].fill(0);
    Some(out)
}

fn client_hello_server_name(message: &[u8]) -> Option<String> {
    let (kind, total) = complete_handshake_message(message)?;
    if kind != 1 {
        return None;
    }
    let mut position = 4;
    position = position.checked_add(2 + 32)?;
    let session_len = usize::from(*message.get(position)?);
    position += 1;
    position = position.checked_add(session_len)?;
    let suites_len = usize::from(next_u16(message, &mut position)?);
    position = position.checked_add(suites_len)?;
    let compression_len = usize::from(*message.get(position)?);
    position += 1;
    position = position.checked_add(compression_len)?;
    if position >= total {
        return None;
    }
    let extensions_len = usize::from(next_u16(message, &mut position)?);
    let extensions_end = position.checked_add(extensions_len)?;
    if extensions_end > total {
        return None;
    }
    while position < extensions_end {
        let (extension, body, body_end) = extension_span(message, &mut position, extensions_end)?;
        if extension == 0 && body_end >= body + 2 {
            let mut cursor = body;
            let list_len = usize::from(next_u16(message, &mut cursor)?);
            let list_end = cursor.checked_add(list_len)?;
            if list_end > body_end {
                return None;
            }
            while cursor + 3 <= list_end {
                let name_type = next_u8(message, &mut cursor)?;
                let len = usize::from(next_u16(message, &mut cursor)?);
                let name_start = cursor;
                let name_end = name_start.checked_add(len)?;
                if name_end > list_end {
                    return None;
                }
                if name_type == 0 {
                    return std::str::from_utf8(&message[name_start..name_end])
                        .ok()
                        .map(str::to_owned);
                }
                cursor = name_end;
            }
        }
        position = body_end;
    }
    None
}

#[derive(Clone, Debug)]
pub enum ServerAuth {
    Disabled,
    NotAuthed,
    Success(JlsUser),
    Failed,
}

impl ServerAuth {
    pub fn is_failed(&self) -> bool {
        matches!(self, Self::Failed)
    }

    pub fn is_success(&self) -> bool {
        matches!(self, Self::Success(_))
    }

    pub fn user(&self) -> Option<&JlsUser> {
        match self {
            Self::Success(user) => Some(user),
            _ => None,
        }
    }
}

pub fn authenticate_client_hello(config: &JlsServerConfig, message: &[u8]) -> ServerAuth {
    if !config.enable {
        return ServerAuth::Disabled;
    }
    let (kind, total) = match complete_handshake_message(message) {
        Some(parsed) => parsed,
        None => return ServerAuth::NotAuthed,
    };
    if kind != 1 {
        return ServerAuth::Failed;
    }
    let hello = &message[..total];
    let Some(random) = hello_random_span(hello) else {
        return ServerAuth::Failed;
    };
    if !config.check_server_name(client_hello_server_name(hello).as_deref()) {
        return ServerAuth::Failed;
    }
    let Some(auth_data) = client_hello_auth_data(hello) else {
        return ServerAuth::Failed;
    };
    for user in &config.users {
        if user.check_fake_random(&random, &auth_data) {
            return ServerAuth::Success(user.clone());
        }
    }
    ServerAuth::Failed
}

fn os_seed() -> Result<[u8; 32], TlsError> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|_| TlsError::General("jls os seed".to_owned()))?;
    Ok(seed)
}

fn random_plain() -> [u8; 16] {
    let mut plain = [0u8; 16];
    if getrandom::fill(&mut plain).is_err() {
        let seed = os_seed().unwrap_or([0u8; 32]);
        plain.copy_from_slice(&seed[..16]);
    }
    plain
}

pub type TlsWrites = Vec<(Vec<u8>, Option<KeyChange>)>;

pub fn client_connection(
    config: &Arc<ClientConfig>,
    jls: &JlsClientConfig,
    version: Version,
    name: ServerName<'static>,
    params: Vec<u8>,
) -> Result<(ClientConnection, TlsWrites), TlsError> {
    if !jls.enable {
        let mut connection = ClientConnection::new(Arc::clone(config), version, name, params)?;
        let writes = drain_write(&mut connection);
        return Ok((connection, writes));
    }
    let seed = os_seed()?;
    let dry_hello = {
        let _guard = install_deterministic(seed, None);
        let mut connection =
            ClientConnection::new(Arc::clone(config), version, name.clone(), params.clone())?;
        drain_write(&mut connection)
            .into_iter()
            .flat_map(|(bytes, _)| bytes)
            .collect::<Vec<u8>>()
    };
    let (_, total) = complete_handshake_message(&dry_hello)
        .filter(|(kind, _)| *kind == 1)
        .ok_or_else(|| TlsError::General("jls client hello missing".to_owned()))?;
    let hello = &dry_hello[..total];
    let random = hello_random_span(hello)
        .ok_or_else(|| TlsError::General("jls client random missing".to_owned()))?;
    let auth_data = client_hello_auth_data(hello)
        .ok_or_else(|| TlsError::General("jls client auth data".to_owned()))?;
    let mut fake = [0u8; 32];
    for attempt in 0..8 {
        let plain = if attempt == 0 {
            let mut plain = [0u8; 16];
            plain.copy_from_slice(&random[..16]);
            plain
        } else {
            random_plain()
        };
        fake = jls.user.build_fake_random(&plain, &auth_data);
        if !is_illegal_fake_random(&fake) {
            break;
        }
    }
    let _guard = install_deterministic(seed, Some(fake));
    let mut connection = ClientConnection::new(Arc::clone(config), version, name, params)?;
    let writes = drain_write(&mut connection);
    Ok((connection, writes))
}

fn drain_write<C: WriteHs>(connection: &mut C) -> TlsWrites {
    let mut writes = Vec::new();
    let mut scratch = Vec::new();
    loop {
        let before = scratch.len();
        let change = connection.write_hs(&mut scratch);
        let bytes = scratch.split_off(before);
        if !bytes.is_empty() || change.is_some() {
            writes.push((bytes, change));
        }
        if bytes.is_empty() && change.is_none() {
            break;
        }
    }
    writes
}

trait WriteHs {
    fn write_hs(&mut self, out: &mut Vec<u8>) -> Option<KeyChange>;
}

impl WriteHs for ClientConnection {
    fn write_hs(&mut self, out: &mut Vec<u8>) -> Option<KeyChange> {
        (&mut **self).write_hs(out)
    }
}

impl WriteHs for ServerConnection {
    fn write_hs(&mut self, out: &mut Vec<u8>) -> Option<KeyChange> {
        (&mut **self).write_hs(out)
    }
}

pub fn verify_server_hello(user: &JlsUser, message: &[u8]) -> bool {
    let Some((kind, total)) = complete_handshake_message(message) else {
        return false;
    };
    if kind != 2 {
        return false;
    }
    let hello = &message[..total];
    let Some(random) = hello_random_span(hello) else {
        return false;
    };
    if &random[24..] == TLS13_HELLO_RETRY_REQUEST_SUFFIX.as_slice() {
        return false;
    }
    let Some(auth_data) = server_hello_auth_data(hello) else {
        return false;
    };
    user.check_fake_random(&random, &auth_data)
}

pub fn server_connection(
    config: Arc<ServerConfig>,
    jls: &JlsServerConfig,
    auth: &ServerAuth,
    version: Version,
    params: Vec<u8>,
    client_hello: &[u8],
) -> Result<(ServerConnection, TlsWrites), TlsError> {
    if !jls.enable || auth.user().is_none() {
        let mut connection = ServerConnection::new(config, version, params)?;
        connection.read_hs(client_hello)?;
        let writes = drain_write(&mut connection);
        return Ok((connection, writes));
    }
    let Some(user) = auth.user() else {
        return Err(TlsError::General("jls user missing".to_owned()));
    };
    let seed = os_seed()?;
    let dry_flight = {
        let _guard = install_deterministic(seed, None);
        let mut connection = ServerConnection::new(Arc::clone(&config), version, params.clone())?;
        connection.read_hs(client_hello)?;
        let writes = drain_write(&mut connection);
        writes
            .into_iter()
            .flat_map(|(bytes, _)| bytes)
            .collect::<Vec<u8>>()
    };
    let (_, total) = complete_handshake_message(&dry_flight)
        .filter(|(kind, _)| *kind == 2)
        .ok_or_else(|| TlsError::General("jls server hello missing".to_owned()))?;
    let hello = &dry_flight[..total];
    let auth_data = server_hello_auth_data(hello)
        .ok_or_else(|| TlsError::General("jls server auth data".to_owned()))?;
    let mut fake = [0u8; 32];
    for _ in 0..8 {
        let plain = random_plain();
        fake = user.build_fake_random(&plain, &auth_data);
        if !is_illegal_fake_random(&fake) {
            break;
        }
    }
    let _guard = install_deterministic(seed, Some(fake));
    let mut connection = ServerConnection::new(config, version, params)?;
    connection.read_hs(client_hello)?;
    let writes = drain_write(&mut connection);
    Ok((connection, writes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_random_round_trips_and_rejects_wrong_user() {
        let user = JlsUser::new("pass", "user");
        let auth = b"auth data";
        let plain = [7u8; 16];
        let fake = user.build_fake_random(&plain, auth);
        assert!(user.check_fake_random(&fake, auth));
        assert!(!user.check_fake_random(&fake, b"other"));
        assert!(!JlsUser::new("wrong", "user").check_fake_random(&fake, auth));
    }

    #[test]
    fn x25519_exchange_is_deterministic_under_stream() {
        let seed = [3u8; 32];
        let (a_secret, b_secret) = {
            let _guard = install_deterministic(seed, None);
            let a = JlsX25519.start().expect("a");
            let b = JlsX25519.start().expect("b");
            (a.pub_key().to_vec(), b.pub_key().to_vec())
        };
        let (a_secret2, b_secret2) = {
            let _guard = install_deterministic(seed, None);
            let a = JlsX25519.start().expect("a");
            let b = JlsX25519.start().expect("b");
            (a.pub_key().to_vec(), b.pub_key().to_vec())
        };
        assert_eq!(a_secret, a_secret2);
        assert_eq!(b_secret, b_secret2);
        assert_eq!(a_secret.len(), 32);
    }
}
