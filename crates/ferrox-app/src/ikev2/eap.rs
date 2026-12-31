use std::collections::HashMap;
use std::fmt::Write as _;

use boring::symm::{Cipher, Crypter, Mode};
use sha1::{Digest as _, Sha1};

use crate::ikev2::eap_tls::{EapTlsClient, EapTlsClientConfig, EapTlsServer, EapTlsServerConfig};
use crate::ikev2::wire::{
    EAP_CODE_FAILURE, EAP_CODE_REQUEST, EAP_CODE_RESPONSE, EAP_CODE_SUCCESS,
    EAP_MAXIMUM_IDENTITY_LENGTH, EAP_TYPE_IDENTITY, EAP_TYPE_MSCHAPV2, EAP_TYPE_NAK,
    EAP_TYPE_NOTIFICATION, EAP_TYPE_TLS, EAPPacket,
};

const MSCHAPV2_CHALLENGE_LENGTH: usize = 16;
const MSCHAPV2_RESPONSE_LENGTH: usize = 49;
const MSCHAPV2_NT_RESPONSE_LENGTH: usize = 24;
const MSCHAPV2_AUTHENTICATOR_LENGTH: usize = 20;

const MSCHAPV2_OPCODE_CHALLENGE: u8 = 1;
const MSCHAPV2_OPCODE_RESPONSE: u8 = 2;
const MSCHAPV2_OPCODE_SUCCESS: u8 = 3;
const MSCHAPV2_OPCODE_FAILURE: u8 = 4;

const MSCHAPV2_SERVER_NAME: &[u8] = b"sing-ikev2";

const MSCHAPV2_AUTHENTICATOR_MAGIC_1: &[u8] = b"Magic server to client signing constant";
const MSCHAPV2_AUTHENTICATOR_MAGIC_2: &[u8] = b"Pad to make it do more than one iteration";
const MSCHAPV2_MASTER_KEY_MAGIC: &[u8] = b"This is the MPPE Master Key";
const MSCHAPV2_CLIENT_SEND_MAGIC: &[u8] =
    b"On the client side, this is the send key; on the server side, it is the receive key.";
const MSCHAPV2_CLIENT_RECEIVE_MAGIC: &[u8] =
    b"On the client side, this is the receive key; on the server side, it is the send key.";

pub(crate) const EAP_CLIENT_AUTHENTICATION_FAILED: &str = "client authentication failed";

pub(crate) fn random_eap_identifier() -> Result<u8, String> {
    let mut identifier = [0u8; 1];
    loop {
        getrandom::fill(&mut identifier)
            .map_err(|error| format!("generate EAP identifier: {error}"))?;
        if identifier[0] != 0 {
            return Ok(identifier[0]);
        }
    }
}

fn random_bytes<const N: usize>(label: &str) -> Result<[u8; N], String> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|error| format!("generate EAP {label}: {error}"))?;
    Ok(bytes)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |difference, (left, right)| difference | (left ^ right))
        == 0
}

#[allow(clippy::many_single_char_names, clippy::too_many_lines)]
fn md4(data: &[u8]) -> [u8; 16] {
    let mut message = data.to_vec();
    let bit_length = (data.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_length.to_le_bytes());

    let mut a: u32 = 0x6745_2301;
    let mut b: u32 = 0xefcd_ab89;
    let mut c: u32 = 0x98ba_dcfe;
    let mut d: u32 = 0x1032_5476;

    for block in message.as_chunks::<64>().0 {
        let mut words = [0u32; 16];
        for (word, chunk) in words.iter_mut().zip(block.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*chunk);
        }
        let (mut aa, mut bb, mut cc, mut dd) = (a, b, c, d);

        for index in 0..16 {
            let shift = [3u32, 7, 11, 19][index % 4];
            match index % 4 {
                0 => {
                    aa = aa
                        .wrapping_add((bb & cc) | (!bb & dd))
                        .wrapping_add(words[index]);
                    aa = aa.rotate_left(shift);
                }
                1 => {
                    dd = dd
                        .wrapping_add((aa & bb) | (!aa & cc))
                        .wrapping_add(words[index]);
                    dd = dd.rotate_left(shift);
                }
                2 => {
                    cc = cc
                        .wrapping_add((dd & aa) | (!dd & bb))
                        .wrapping_add(words[index]);
                    cc = cc.rotate_left(shift);
                }
                _ => {
                    bb = bb
                        .wrapping_add((cc & dd) | (!cc & aa))
                        .wrapping_add(words[index]);
                    bb = bb.rotate_left(shift);
                }
            }
        }
        for index in 0..16 {
            let k = [0usize, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15][index];
            let shift = [3u32, 5, 9, 13][index % 4];
            match index % 4 {
                0 => {
                    aa = aa
                        .wrapping_add((bb & cc) | (bb & dd) | (cc & dd))
                        .wrapping_add(words[k])
                        .wrapping_add(0x5a82_7999);
                    aa = aa.rotate_left(shift);
                }
                1 => {
                    dd = dd
                        .wrapping_add((aa & bb) | (aa & cc) | (bb & cc))
                        .wrapping_add(words[k])
                        .wrapping_add(0x5a82_7999);
                    dd = dd.rotate_left(shift);
                }
                2 => {
                    cc = cc
                        .wrapping_add((dd & aa) | (dd & bb) | (aa & bb))
                        .wrapping_add(words[k])
                        .wrapping_add(0x5a82_7999);
                    cc = cc.rotate_left(shift);
                }
                _ => {
                    bb = bb
                        .wrapping_add((cc & dd) | (cc & aa) | (dd & aa))
                        .wrapping_add(words[k])
                        .wrapping_add(0x5a82_7999);
                    bb = bb.rotate_left(shift);
                }
            }
        }
        for index in 0..16 {
            let k = [0usize, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15][index];
            let shift = [3u32, 9, 11, 15][index % 4];
            match index % 4 {
                0 => {
                    aa = aa
                        .wrapping_add(bb ^ cc ^ dd)
                        .wrapping_add(words[k])
                        .wrapping_add(0x6ed9_eba1);
                    aa = aa.rotate_left(shift);
                }
                1 => {
                    dd = dd
                        .wrapping_add(aa ^ bb ^ cc)
                        .wrapping_add(words[k])
                        .wrapping_add(0x6ed9_eba1);
                    dd = dd.rotate_left(shift);
                }
                2 => {
                    cc = cc
                        .wrapping_add(dd ^ aa ^ bb)
                        .wrapping_add(words[k])
                        .wrapping_add(0x6ed9_eba1);
                    cc = cc.rotate_left(shift);
                }
                _ => {
                    bb = bb
                        .wrapping_add(cc ^ dd ^ aa)
                        .wrapping_add(words[k])
                        .wrapping_add(0x6ed9_eba1);
                    bb = bb.rotate_left(shift);
                }
            }
        }
        a = a.wrapping_add(aa);
        b = b.wrapping_add(bb);
        c = c.wrapping_add(cc);
        d = d.wrapping_add(dd);
    }

    let mut digest = [0u8; 16];
    digest[0..4].copy_from_slice(&a.to_le_bytes());
    digest[4..8].copy_from_slice(&b.to_le_bytes());
    digest[8..12].copy_from_slice(&c.to_le_bytes());
    digest[12..16].copy_from_slice(&d.to_le_bytes());
    digest
}

fn nt_password_hash(password: &str) -> Result<[u8; 16], String> {
    if password.chars().count() > 256 {
        return Err("EAP-MSCHAPv2 password exceeds 256 Unicode characters".to_owned());
    }
    let mut encoded = Vec::with_capacity(password.len() * 2);
    for unit in password.encode_utf16() {
        encoded.extend_from_slice(&unit.to_le_bytes());
    }
    Ok(md4(&encoded))
}

fn expand_des_key(compressed: [u8; 7]) -> [u8; 8] {
    let mut expanded = [0u8; 8];
    expanded[0] = compressed[0] & 0xfe;
    expanded[1] = (compressed[0] << 7 | compressed[1] >> 1) & 0xfe;
    expanded[2] = (compressed[1] << 6 | compressed[2] >> 2) & 0xfe;
    expanded[3] = (compressed[2] << 5 | compressed[3] >> 3) & 0xfe;
    expanded[4] = (compressed[3] << 4 | compressed[4] >> 4) & 0xfe;
    expanded[5] = (compressed[4] << 3 | compressed[5] >> 5) & 0xfe;
    expanded[6] = (compressed[5] << 2 | compressed[6] >> 6) & 0xfe;
    expanded[7] = (compressed[6] << 1) & 0xfe;
    for byte in &mut expanded {
        if byte.count_ones() % 2 == 0 {
            *byte |= 1;
        }
    }
    expanded
}

fn des_encrypt_block(key: [u8; 8], block: [u8; 8]) -> Result<[u8; 8], String> {
    let mut crypter = Crypter::new(Cipher::des_ecb(), Mode::Encrypt, &key, None)
        .map_err(|error| format!("EAP-MSCHAPv2 DES setup: {error}"))?;
    crypter.pad(false);
    let mut output = [0u8; 24];
    let mut length = crypter
        .update(&block, &mut output)
        .map_err(|error| format!("EAP-MSCHAPv2 DES update: {error}"))?;
    length += crypter
        .finalize(&mut output[length..])
        .map_err(|error| format!("EAP-MSCHAPv2 DES finalize: {error}"))?;
    if length < 8 {
        return Err("EAP-MSCHAPv2 DES produced a short block".to_owned());
    }
    let mut result = [0u8; 8];
    result.copy_from_slice(&output[..8]);
    Ok(result)
}

fn challenge_response(
    challenge: [u8; 8],
    password_hash: &[u8; 16],
) -> Result<[u8; MSCHAPV2_NT_RESPONSE_LENGTH], String> {
    let mut padded = [0u8; 21];
    padded[..16].copy_from_slice(password_hash);
    let mut response = [0u8; MSCHAPV2_NT_RESPONSE_LENGTH];
    for index in 0..3 {
        let mut compressed = [0u8; 7];
        compressed.copy_from_slice(&padded[index * 7..index * 7 + 7]);
        let expanded = expand_des_key(compressed);
        let encrypted = des_encrypt_block(expanded, challenge)?;
        response[index * 8..index * 8 + 8].copy_from_slice(&encrypted);
    }
    Ok(response)
}

struct KeyMaterial {
    nt_response: [u8; MSCHAPV2_NT_RESPONSE_LENGTH],
    authenticator_response: [u8; MSCHAPV2_AUTHENTICATOR_LENGTH],
    msk: [u8; 64],
}

fn derive_key_material(
    authenticator_challenge: &[u8; 16],
    peer_challenge: &[u8; 16],
    username: &[u8],
    password_hash: &[u8; 16],
) -> Result<KeyMaterial, String> {
    let password_hash_hash = md4(password_hash);
    let mut hasher = Sha1::new();
    hasher.update(peer_challenge);
    hasher.update(authenticator_challenge);
    hasher.update(username);
    let digest = hasher.finalize();
    let mut challenge_hash = [0u8; 8];
    challenge_hash.copy_from_slice(&digest[..8]);
    let nt_response = challenge_response(challenge_hash, password_hash)?;

    let mut first = Sha1::new();
    first.update(password_hash_hash);
    first.update(nt_response);
    first.update(MSCHAPV2_AUTHENTICATOR_MAGIC_1);
    let first_digest = first.finalize();
    let mut second = Sha1::new();
    second.update(first_digest);
    second.update(challenge_hash);
    second.update(MSCHAPV2_AUTHENTICATOR_MAGIC_2);
    let second_digest = second.finalize();
    let mut authenticator_response = [0u8; MSCHAPV2_AUTHENTICATOR_LENGTH];
    authenticator_response.copy_from_slice(&second_digest);

    let mut master = Sha1::new();
    master.update(password_hash_hash);
    master.update(nt_response);
    master.update(MSCHAPV2_MASTER_KEY_MAGIC);
    let master_digest = master.finalize();
    let first_pad = [0u8; 40];
    let second_pad = [0xf2u8; 40];
    let mut msk = [0u8; 64];
    for (key_index, magic) in [MSCHAPV2_CLIENT_SEND_MAGIC, MSCHAPV2_CLIENT_RECEIVE_MAGIC]
        .into_iter()
        .enumerate()
    {
        let mut key_hasher = Sha1::new();
        key_hasher.update(&master_digest[..16]);
        key_hasher.update(first_pad);
        key_hasher.update(magic);
        key_hasher.update(second_pad);
        let key_digest = key_hasher.finalize();
        msk[key_index * 16..key_index * 16 + 16].copy_from_slice(&key_digest[..16]);
    }

    Ok(KeyMaterial {
        nt_response,
        authenticator_response,
        msk,
    })
}

fn challenge_username(username: &[u8]) -> &[u8] {
    match username.iter().position(|byte| *byte == b'\\') {
        Some(index) => &username[index + 1..],
        None => username,
    }
}

enum MsBody {
    Challenge {
        challenge: [u8; MSCHAPV2_CHALLENGE_LENGTH],
    },
    Response {
        peer_challenge: [u8; MSCHAPV2_CHALLENGE_LENGTH],
        nt_response: [u8; MSCHAPV2_NT_RESPONSE_LENGTH],
        name: Vec<u8>,
    },
    Success {
        authenticator_response: [u8; MSCHAPV2_AUTHENTICATOR_LENGTH],
    },
    Failure {
        message: Vec<u8>,
    },
    Acknowledgement {
        result: u8,
    },
}

struct MsPacket {
    code: u8,
    identifier: u8,
    mschapv2_identifier: u8,
    body: MsBody,
}

impl MsPacket {
    #[allow(clippy::cast_possible_truncation)]
    fn to_eap(&self) -> EAPPacket {
        let mut type_data = Vec::new();
        match &self.body {
            MsBody::Challenge { challenge } => {
                type_data.push(MSCHAPV2_OPCODE_CHALLENGE);
                type_data.push(self.mschapv2_identifier);
                let body_length = 1 + MSCHAPV2_CHALLENGE_LENGTH + MSCHAPV2_SERVER_NAME.len();
                type_data.extend_from_slice(&((4 + body_length) as u16).to_be_bytes());
                type_data.push(MSCHAPV2_CHALLENGE_LENGTH as u8);
                type_data.extend_from_slice(challenge);
                type_data.extend_from_slice(MSCHAPV2_SERVER_NAME);
            }
            MsBody::Response {
                peer_challenge,
                nt_response,
                name,
            } => {
                type_data.push(MSCHAPV2_OPCODE_RESPONSE);
                type_data.push(self.mschapv2_identifier);
                let body_length = 1 + 16 + 8 + 24 + 1 + name.len();
                type_data.extend_from_slice(&((4 + body_length) as u16).to_be_bytes());
                type_data.push(MSCHAPV2_RESPONSE_LENGTH as u8);
                type_data.extend_from_slice(peer_challenge);
                type_data.extend_from_slice(&[0u8; 8]);
                type_data.extend_from_slice(nt_response);
                type_data.push(0);
                type_data.extend_from_slice(name);
            }
            MsBody::Success {
                authenticator_response,
            } => {
                type_data.push(MSCHAPV2_OPCODE_SUCCESS);
                type_data.push(self.mschapv2_identifier);
                let mut body = b"S=".to_vec();
                for byte in authenticator_response {
                    body.extend_from_slice(format!("{byte:02X}").as_bytes());
                }
                body.extend_from_slice(b" M=Welcome");
                type_data.extend_from_slice(&((4 + body.len()) as u16).to_be_bytes());
                type_data.extend_from_slice(&body);
            }
            MsBody::Failure { message } => {
                type_data.push(MSCHAPV2_OPCODE_FAILURE);
                type_data.push(self.mschapv2_identifier);
                type_data.extend_from_slice(&((4 + message.len()) as u16).to_be_bytes());
                type_data.extend_from_slice(message);
            }
            MsBody::Acknowledgement { result } => {
                type_data.push(*result);
            }
        }
        EAPPacket {
            code: self.code,
            identifier: self.identifier,
            packet_type: EAP_TYPE_MSCHAPV2,
            type_data,
        }
    }
}

fn decode_hex_byte(high: u8, low: u8) -> Option<u8> {
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    };
    Some((digit(high)? << 4) | digit(low)?)
}

#[allow(clippy::too_many_lines)]
fn parse_ms_packet(packet: &EAPPacket) -> Result<MsPacket, String> {
    if packet.code != EAP_CODE_REQUEST && packet.code != EAP_CODE_RESPONSE {
        return Err(format!(
            "EAP-MSCHAPv2 packet has a terminal EAP code: {}",
            packet.code
        ));
    }
    if packet.packet_type != EAP_TYPE_MSCHAPV2 {
        return Err(format!(
            "unexpected EAP type for MSCHAPv2: {}",
            packet.packet_type
        ));
    }
    let Some(&first) = packet.type_data.first() else {
        return Err("EAP-MSCHAPv2 packet has no opcode".to_owned());
    };
    let opcode = first;
    if packet.type_data.len() == 1 {
        if packet.code != EAP_CODE_RESPONSE
            || (opcode != MSCHAPV2_OPCODE_SUCCESS && opcode != MSCHAPV2_OPCODE_FAILURE)
        {
            return Err("invalid short EAP-MSCHAPv2 packet".to_owned());
        }
        return Ok(MsPacket {
            code: packet.code,
            identifier: packet.identifier,
            mschapv2_identifier: 0,
            body: MsBody::Acknowledgement { result: opcode },
        });
    }
    if packet.type_data.len() < 4 {
        return Err("truncated EAP-MSCHAPv2 header".to_owned());
    }
    let mschapv2_identifier = packet.type_data[1];
    let declared = usize::from(u16::from_be_bytes([
        packet.type_data[2],
        packet.type_data[3],
    ]));
    if declared != packet.type_data.len() {
        return Err(format!(
            "EAP-MSCHAPv2 length mismatch: declared {declared}, actual {}",
            packet.type_data.len()
        ));
    }
    let body_data = &packet.type_data[4..];
    let body = match opcode {
        MSCHAPV2_OPCODE_CHALLENGE => {
            if packet.code != EAP_CODE_REQUEST
                || body_data.len() < 1 + MSCHAPV2_CHALLENGE_LENGTH
                || body_data[0] as usize != MSCHAPV2_CHALLENGE_LENGTH
            {
                return Err("invalid EAP-MSCHAPv2 challenge".to_owned());
            }
            let mut challenge = [0u8; MSCHAPV2_CHALLENGE_LENGTH];
            challenge.copy_from_slice(&body_data[1..=MSCHAPV2_CHALLENGE_LENGTH]);
            MsBody::Challenge { challenge }
        }
        MSCHAPV2_OPCODE_RESPONSE => {
            if packet.code != EAP_CODE_RESPONSE
                || body_data.len() < 50
                || body_data[0] as usize != MSCHAPV2_RESPONSE_LENGTH
            {
                return Err("invalid EAP-MSCHAPv2 response".to_owned());
            }
            if body_data.len() - 50 > EAP_MAXIMUM_IDENTITY_LENGTH {
                return Err(format!(
                    "EAP-MSCHAPv2 response name is too large: {}",
                    body_data.len() - 50
                ));
            }
            if body_data[17..25].iter().any(|byte| *byte != 0) || body_data[49] != 0 {
                return Err("EAP-MSCHAPv2 response reserved fields are non-zero".to_owned());
            }
            let mut peer_challenge = [0u8; MSCHAPV2_CHALLENGE_LENGTH];
            peer_challenge.copy_from_slice(&body_data[1..17]);
            let mut nt_response = [0u8; MSCHAPV2_NT_RESPONSE_LENGTH];
            nt_response.copy_from_slice(&body_data[25..49]);
            MsBody::Response {
                peer_challenge,
                nt_response,
                name: body_data[50..].to_vec(),
            }
        }
        MSCHAPV2_OPCODE_SUCCESS => {
            if packet.code != EAP_CODE_REQUEST {
                return Err("EAP-MSCHAPv2 success is not a request".to_owned());
            }
            if body_data.len() < 42 || body_data[0] != b'S' || body_data[1] != b'=' {
                return Err("invalid EAP-MSCHAPv2 success message".to_owned());
            }
            let mut authenticator_response = [0u8; MSCHAPV2_AUTHENTICATOR_LENGTH];
            for (index, target) in authenticator_response.iter_mut().enumerate() {
                let high = body_data[2 + index * 2];
                let low = body_data[2 + index * 2 + 1];
                *target = decode_hex_byte(high, low)
                    .ok_or("decode EAP-MSCHAPv2 authenticator response")?;
            }
            MsBody::Success {
                authenticator_response,
            }
        }
        MSCHAPV2_OPCODE_FAILURE => {
            if packet.code != EAP_CODE_REQUEST {
                return Err("EAP-MSCHAPv2 failure is not a request".to_owned());
            }
            MsBody::Failure {
                message: body_data.to_vec(),
            }
        }
        _ => {
            return Err(format!("unsupported EAP-MSCHAPv2 opcode: {opcode}"));
        }
    };
    Ok(MsPacket {
        code: packet.code,
        identifier: packet.identifier,
        mschapv2_identifier,
        body,
    })
}

pub(crate) fn load_mschapv2_users(
    users: &[(String, String)],
) -> Result<HashMap<String, [u8; 16]>, String> {
    let mut password_hashes = HashMap::with_capacity(users.len());
    for (index, (username, password)) in users.iter().enumerate() {
        if username.is_empty() || password.is_empty() {
            return Err(format!(
                "user at index {index} has an empty username or password"
            ));
        }
        if username.len() > EAP_MAXIMUM_IDENTITY_LENGTH {
            return Err(format!(
                "username `{username}` is not valid UTF-8 or exceeds 256 bytes"
            ));
        }
        if password_hashes.contains_key(username) {
            return Err(format!("duplicate username `{username}`"));
        }
        let password_hash = nt_password_hash(password)
            .map_err(|error| format!("hash password of user `{username}`: {error}"))?;
        password_hashes.insert(username.clone(), password_hash);
    }
    Ok(password_hashes)
}

pub(crate) struct Mschapv2Client {
    username: Vec<u8>,
    password_hash: [u8; 16],
    state: Mschapv2ClientState,
    identifier: u8,
    authenticator_response: [u8; MSCHAPV2_AUTHENTICATOR_LENGTH],
    msk: [u8; 64],
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mschapv2ClientState {
    ExpectChallenge,
    ExpectSuccessRequest,
    ExpectResult,
    Complete,
    Rejected,
}

impl Mschapv2Client {
    pub(crate) fn new(username: &str, password: &str) -> Result<Self, String> {
        if username.is_empty() || password.is_empty() {
            return Err("EAP-MSCHAPv2 username and password are required".to_owned());
        }
        if username.len() > EAP_MAXIMUM_IDENTITY_LENGTH {
            return Err("EAP-MSCHAPv2 username exceeds 256 bytes".to_owned());
        }
        let password_hash = nt_password_hash(password)
            .map_err(|error| format!("hash EAP-MSCHAPv2 password: {error}"))?;
        Ok(Self {
            username: username.as_bytes().to_vec(),
            password_hash,
            state: Mschapv2ClientState::ExpectChallenge,
            identifier: 0,
            authenticator_response: [0u8; MSCHAPV2_AUTHENTICATOR_LENGTH],
            msk: [0u8; 64],
        })
    }

    pub(crate) fn process(
        &mut self,
        request: &EAPPacket,
    ) -> Result<(Option<EAPPacket>, bool), String> {
        if self.state == Mschapv2ClientState::Complete
            || self.state == Mschapv2ClientState::Rejected
        {
            return Err("EAP-MSCHAPv2 client exchange is finished".to_owned());
        }
        if request.code == EAP_CODE_SUCCESS {
            if self.state != Mschapv2ClientState::ExpectResult
                || request.identifier != self.identifier
            {
                return Err("unexpected EAP success".to_owned());
            }
            self.state = Mschapv2ClientState::Complete;
            return Ok((None, true));
        }
        match self.state {
            Mschapv2ClientState::ExpectChallenge => self.process_challenge(request),
            Mschapv2ClientState::ExpectSuccessRequest => self.process_success(request),
            _ => Err("unexpected EAP-MSCHAPv2 request while awaiting the EAP result".to_owned()),
        }
    }

    fn process_challenge(
        &mut self,
        request: &EAPPacket,
    ) -> Result<(Option<EAPPacket>, bool), String> {
        let packet = parse_ms_packet(request)?;
        let challenge = match packet.body {
            MsBody::Challenge { challenge } => challenge,
            MsBody::Failure { .. } => {
                self.state = Mschapv2ClientState::Rejected;
                return Err(EAP_CLIENT_AUTHENTICATION_FAILED.to_owned());
            }
            _ => return Err("expected EAP-MSCHAPv2 challenge".to_owned()),
        };
        let peer_challenge = random_bytes::<16>("peer challenge")?;
        let key_material = derive_key_material(
            &challenge,
            &peer_challenge,
            challenge_username(&self.username),
            &self.password_hash,
        )?;
        let response = MsPacket {
            code: EAP_CODE_RESPONSE,
            identifier: request.identifier,
            mschapv2_identifier: packet.mschapv2_identifier,
            body: MsBody::Response {
                peer_challenge,
                nt_response: key_material.nt_response,
                name: self.username.clone(),
            },
        };
        self.authenticator_response = key_material.authenticator_response;
        self.msk = key_material.msk;
        self.state = Mschapv2ClientState::ExpectSuccessRequest;
        Ok((Some(response.to_eap()), false))
    }

    fn process_success(
        &mut self,
        request: &EAPPacket,
    ) -> Result<(Option<EAPPacket>, bool), String> {
        let packet = parse_ms_packet(request)?;
        let authenticator_response = match packet.body {
            MsBody::Success {
                authenticator_response,
            } => authenticator_response,
            MsBody::Failure { .. } => {
                self.state = Mschapv2ClientState::Rejected;
                return Err(EAP_CLIENT_AUTHENTICATION_FAILED.to_owned());
            }
            _ => return Err("expected EAP-MSCHAPv2 success request".to_owned()),
        };
        if !constant_time_eq(&self.authenticator_response, &authenticator_response) {
            self.state = Mschapv2ClientState::Rejected;
            return Err(EAP_CLIENT_AUTHENTICATION_FAILED.to_owned());
        }
        let response = MsPacket {
            code: EAP_CODE_RESPONSE,
            identifier: request.identifier,
            mschapv2_identifier: 0,
            body: MsBody::Acknowledgement {
                result: MSCHAPV2_OPCODE_SUCCESS,
            },
        };
        self.identifier = request.identifier;
        self.state = Mschapv2ClientState::ExpectResult;
        Ok((Some(response.to_eap()), false))
    }

    pub(crate) fn master_session_key(&self) -> &[u8; 64] {
        &self.msk
    }
}

pub(crate) struct Mschapv2Server {
    password_hashes: HashMap<String, [u8; 16]>,
    state: Mschapv2ServerState,
    identifier: u8,
    mschapv2_identifier: u8,
    username: String,
    authenticator_challenge: [u8; 16],
    pending_msk: [u8; 64],
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mschapv2ServerState {
    ExpectResponse,
    ExpectSuccess,
    CredentialsRejected,
    ExpectFailure,
    Complete,
    Rejected,
}

impl Mschapv2Server {
    fn new(password_hashes: HashMap<String, [u8; 16]>) -> Self {
        Self {
            password_hashes,
            state: Mschapv2ServerState::ExpectResponse,
            identifier: 0,
            mschapv2_identifier: 0,
            username: String::new(),
            authenticator_challenge: [0u8; 16],
            pending_msk: [0u8; 64],
        }
    }

    fn start(&mut self, identifier: u8) -> Result<EapServerResult, String> {
        self.authenticator_challenge = random_bytes::<16>("authenticator challenge")?;
        let packet = MsPacket {
            code: EAP_CODE_REQUEST,
            identifier,
            mschapv2_identifier: identifier,
            body: MsBody::Challenge {
                challenge: self.authenticator_challenge,
            },
        };
        self.identifier = identifier;
        self.mschapv2_identifier = identifier;
        self.state = Mschapv2ServerState::ExpectResponse;
        Ok(EapServerResult {
            packet: packet.to_eap(),
            outcome: EapServerOutcome::Continue,
        })
    }

    fn process(&mut self, response: &EAPPacket) -> Result<EapServerResult, String> {
        if self.state == Mschapv2ServerState::Complete
            || self.state == Mschapv2ServerState::Rejected
        {
            return Err("EAP-MSCHAPv2 server exchange is finished".to_owned());
        }
        if response.identifier != self.identifier {
            return Err(format!(
                "unexpected EAP response identifier: {}",
                response.identifier
            ));
        }
        match self.state {
            Mschapv2ServerState::ExpectResponse => self.process_challenge_response(response),
            Mschapv2ServerState::ExpectFailure => Ok(self.reject()),
            _ => self.process_success_response(response),
        }
    }

    fn process_challenge_response(
        &mut self,
        response: &EAPPacket,
    ) -> Result<EapServerResult, String> {
        if response.packet_type != EAP_TYPE_MSCHAPV2 {
            return Err(format!(
                "expected EAP-MSCHAPv2 response, got type {}",
                response.packet_type
            ));
        }
        let packet = parse_ms_packet(response)?;
        if let MsBody::Acknowledgement { result } = packet.body
            && result == MSCHAPV2_OPCODE_FAILURE
        {
            return Ok(self.reject());
        }
        if packet.mschapv2_identifier != self.mschapv2_identifier {
            return Err(format!(
                "unexpected MSCHAPv2 response identifier: {}",
                packet.mschapv2_identifier
            ));
        }
        let MsBody::Response {
            peer_challenge,
            nt_response,
            name,
        } = packet.body
        else {
            return Err("expected EAP-MSCHAPv2 challenge response".to_owned());
        };
        if name.is_empty() || name.len() > EAP_MAXIMUM_IDENTITY_LENGTH {
            return Err("invalid EAP-MSCHAPv2 response name length".to_owned());
        }
        let username_text = String::from_utf8_lossy(&name);
        let found_hash = std::str::from_utf8(&name)
            .ok()
            .and_then(|username| self.password_hashes.get(username))
            .copied();
        let password_hash = match found_hash {
            Some(hash) => hash,
            None => random_bytes::<16>("dummy password hash")?,
        };
        let key_material = derive_key_material(
            &self.authenticator_challenge,
            &peer_challenge,
            challenge_username(&name),
            &password_hash,
        )?;
        if found_hash.is_none() || !constant_time_eq(&key_material.nt_response, &nt_response) {
            self.state = Mschapv2ServerState::CredentialsRejected;
            return Err(format!(
                "invalid EAP-MSCHAPv2 credentials for user `{username_text}`"
            ));
        }
        let next_identifier = self.identifier.wrapping_add(1);
        let packet = MsPacket {
            code: EAP_CODE_REQUEST,
            identifier: next_identifier,
            mschapv2_identifier: self.mschapv2_identifier,
            body: MsBody::Success {
                authenticator_response: key_material.authenticator_response,
            },
        };
        self.identifier = next_identifier;
        self.username = username_text.into_owned();
        self.pending_msk = key_material.msk;
        self.state = Mschapv2ServerState::ExpectSuccess;
        Ok(EapServerResult {
            packet: packet.to_eap(),
            outcome: EapServerOutcome::Continue,
        })
    }

    fn process_success_response(
        &mut self,
        response: &EAPPacket,
    ) -> Result<EapServerResult, String> {
        if response.packet_type != EAP_TYPE_MSCHAPV2 {
            return Err(format!(
                "expected EAP-MSCHAPv2 success response, got type {}",
                response.packet_type
            ));
        }
        let packet = parse_ms_packet(response)?;
        let MsBody::Acknowledgement { result } = packet.body else {
            return Err("expected EAP-MSCHAPv2 success acknowledgement".to_owned());
        };
        if result == MSCHAPV2_OPCODE_FAILURE {
            return Ok(self.reject());
        }
        self.state = Mschapv2ServerState::Complete;
        Ok(EapServerResult {
            packet: EAPPacket::success(self.identifier),
            outcome: EapServerOutcome::Authenticated,
        })
    }

    fn reject(&mut self) -> EapServerResult {
        if self.state == Mschapv2ServerState::CredentialsRejected {
            let next_identifier = self.identifier.wrapping_add(1);
            let mut challenge_hex = String::with_capacity(32);
            for byte in self.authenticator_challenge {
                let _ = write!(challenge_hex, "{byte:02X}");
            }
            let message = format!("E=691 R=0 C={challenge_hex} V=3 M=Authentication failed");
            let packet = MsPacket {
                code: EAP_CODE_REQUEST,
                identifier: next_identifier,
                mschapv2_identifier: self.mschapv2_identifier,
                body: MsBody::Failure {
                    message: message.into_bytes(),
                },
            };
            self.identifier = next_identifier;
            self.state = Mschapv2ServerState::ExpectFailure;
            return EapServerResult {
                packet: packet.to_eap(),
                outcome: EapServerOutcome::Continue,
            };
        }
        self.state = Mschapv2ServerState::Rejected;
        EapServerResult {
            packet: EAPPacket::failure(self.identifier),
            outcome: EapServerOutcome::Rejected,
        }
    }

    fn master_session_key(&self) -> &[u8; 64] {
        &self.pending_msk
    }

    fn authenticated_identity(&self) -> (String, String) {
        (
            format!("eap-mschapv2:{}", self.username),
            self.username.clone(),
        )
    }
}

pub(crate) enum EapClientMethod {
    Mschapv2(Mschapv2Client),
    Tls(Box<EapTlsClient>),
}

impl EapClientMethod {
    fn process(&mut self, request: &EAPPacket) -> Result<(Option<EAPPacket>, bool), String> {
        match self {
            Self::Mschapv2(method) => method.process(request),
            Self::Tls(method) => method.process(request),
        }
    }

    fn master_session_key(&self) -> &[u8; 64] {
        match self {
            Self::Mschapv2(method) => method.master_session_key(),
            Self::Tls(method) => method.master_session_key(),
        }
    }
}

pub(crate) struct EapClient {
    identity: Vec<u8>,
    method_type: u8,
    method: EapClientMethod,
    started: bool,
}

impl EapClient {
    pub(crate) fn mschapv2(username: &str, password: &str) -> Result<Self, String> {
        Ok(Self {
            identity: username.as_bytes().to_vec(),
            method_type: EAP_TYPE_MSCHAPV2,
            method: EapClientMethod::Mschapv2(Mschapv2Client::new(username, password)?),
            started: false,
        })
    }

    pub(crate) fn tls(config: &EapTlsClientConfig) -> Result<Self, String> {
        Ok(Self {
            identity: config.identity.clone(),
            method_type: EAP_TYPE_TLS,
            method: EapClientMethod::Tls(Box::new(EapTlsClient::new(config)?)),
            started: false,
        })
    }

    pub(crate) fn process(
        &mut self,
        request: &EAPPacket,
    ) -> Result<(Option<EAPPacket>, bool), String> {
        match request.code {
            EAP_CODE_FAILURE => return Err(EAP_CLIENT_AUTHENTICATION_FAILED.to_owned()),
            EAP_CODE_SUCCESS => return self.method.process(request),
            EAP_CODE_REQUEST => {}
            _ => return Err("EAP client received a response EAP packet".to_owned()),
        }
        match request.packet_type {
            EAP_TYPE_IDENTITY => Ok((
                Some(EAPPacket::response(
                    request.identifier,
                    EAP_TYPE_IDENTITY,
                    self.identity.clone(),
                )),
                false,
            )),
            EAP_TYPE_NOTIFICATION => Ok((
                Some(EAPPacket::response(
                    request.identifier,
                    EAP_TYPE_NOTIFICATION,
                    Vec::new(),
                )),
                false,
            )),
            packet_type if packet_type == self.method_type => {
                self.started = true;
                self.method.process(request)
            }
            other => {
                if self.started {
                    return Err(format!(
                        "EAP server switched from type {} to {other}",
                        self.method_type
                    ));
                }
                Ok((
                    Some(EAPPacket::response(
                        request.identifier,
                        EAP_TYPE_NAK,
                        vec![self.method_type],
                    )),
                    false,
                ))
            }
        }
    }

    pub(crate) fn master_session_key(&self) -> &[u8; 64] {
        self.method.master_session_key()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EapServerOutcome {
    Continue,
    Authenticated,
    Rejected,
}

pub(crate) struct EapServerResult {
    pub(crate) packet: EAPPacket,
    pub(crate) outcome: EapServerOutcome,
}

enum EapServerMethod {
    Mschapv2(Mschapv2Server),
    Tls(Box<EapTlsServer>),
}

impl EapServerMethod {
    fn start(&mut self, identifier: u8) -> Result<EapServerResult, String> {
        match self {
            Self::Mschapv2(method) => method.start(identifier),
            Self::Tls(method) => method.start(identifier),
        }
    }

    fn process(&mut self, response: &EAPPacket) -> Result<EapServerResult, String> {
        match self {
            Self::Mschapv2(method) => method.process(response),
            Self::Tls(method) => method.process(response),
        }
    }

    fn reject(&mut self) -> EapServerResult {
        match self {
            Self::Mschapv2(method) => method.reject(),
            Self::Tls(method) => method.reject(),
        }
    }

    fn master_session_key(&self) -> &[u8; 64] {
        match self {
            Self::Mschapv2(method) => method.master_session_key(),
            Self::Tls(method) => method.master_session_key(),
        }
    }

    fn authenticated_identity(&self) -> (String, String) {
        match self {
            Self::Mschapv2(method) => method.authenticated_identity(),
            Self::Tls(method) => method.authenticated_identity(),
        }
    }
}

#[derive(Clone)]
pub(crate) struct EapServerConfig {
    pub(crate) users: Option<HashMap<String, [u8; 16]>>,
    pub(crate) eap_tls: Option<EapTlsServerConfig>,
}

impl EapServerConfig {
    fn methods(&self) -> Vec<u8> {
        let mut types = Vec::new();
        if self.users.is_some() {
            types.push(EAP_TYPE_MSCHAPV2);
        }
        if self.eap_tls.is_some() {
            types.push(EAP_TYPE_TLS);
        }
        types
    }

    fn new_method(&self, method_type: u8) -> Result<EapServerMethod, String> {
        match method_type {
            EAP_TYPE_MSCHAPV2 => {
                let users = self
                    .users
                    .clone()
                    .ok_or("EAP-MSCHAPv2 authentication is not enabled")?;
                Ok(EapServerMethod::Mschapv2(Mschapv2Server::new(users)))
            }
            EAP_TYPE_TLS => {
                let config = self
                    .eap_tls
                    .as_ref()
                    .ok_or("EAP-TLS authentication is not enabled")?;
                Ok(EapServerMethod::Tls(Box::new(EapTlsServer::new(config)?)))
            }
            other => Err(format!("unsupported EAP method type demanded: {other}")),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EapServerState {
    ExpectIdentity,
    MethodStarted,
    Method,
    Finished,
}

pub(crate) struct EapServer {
    config: EapServerConfig,
    tried: Vec<u8>,
    state: EapServerState,
    identifier: u8,
    method: Option<EapServerMethod>,
}

impl EapServer {
    pub(crate) fn new(config: EapServerConfig, identifier: u8) -> Self {
        Self {
            config,
            tried: Vec::new(),
            state: EapServerState::ExpectIdentity,
            identifier,
            method: None,
        }
    }

    pub(crate) fn identity_request(&self) -> EAPPacket {
        EAPPacket::request(self.identifier, EAP_TYPE_IDENTITY, Vec::new())
    }

    pub(crate) fn process(&mut self, response: &EAPPacket) -> Result<EapServerResult, String> {
        if self.state == EapServerState::Finished {
            return Err("EAP exchange is finished".to_owned());
        }
        if response.code != EAP_CODE_RESPONSE {
            return Err("EAP server received a non-response EAP packet".to_owned());
        }
        match self.state {
            EapServerState::ExpectIdentity => {
                if response.identifier != self.identifier {
                    return Err(format!(
                        "unexpected EAP response identifier: {}",
                        response.identifier
                    ));
                }
                if response.packet_type != EAP_TYPE_IDENTITY {
                    return Err(format!(
                        "expected EAP identity response, got type {}",
                        response.packet_type
                    ));
                }
                if response.type_data.len() > EAP_MAXIMUM_IDENTITY_LENGTH {
                    return Err("EAP identity response exceeds limit".to_owned());
                }
                let methods = self.config.methods();
                let first = methods
                    .first()
                    .copied()
                    .ok_or("EAP authentication is not enabled")?;
                self.start_method(first)
            }
            EapServerState::MethodStarted => {
                if response.packet_type == EAP_TYPE_NAK {
                    if response.identifier != self.identifier {
                        return Err(format!(
                            "unexpected EAP response identifier: {}",
                            response.identifier
                        ));
                    }
                    return self.process_nak(&response.type_data);
                }
                self.state = EapServerState::Method;
                self.process_with_method(response)
            }
            EapServerState::Method => self.process_with_method(response),
            EapServerState::Finished => Err("EAP exchange is finished".to_owned()),
        }
    }

    fn process_with_method(&mut self, response: &EAPPacket) -> Result<EapServerResult, String> {
        let method = self.method.as_mut().ok_or("EAP method is not started")?;
        let result = method.process(response)?;
        if result.outcome != EapServerOutcome::Continue {
            self.state = EapServerState::Finished;
        }
        Ok(result)
    }

    fn process_nak(&mut self, desired_types: &[u8]) -> Result<EapServerResult, String> {
        let configured = self.config.methods();
        for desired in desired_types {
            if self.tried.contains(desired) {
                continue;
            }
            if !configured.contains(desired) {
                continue;
            }
            self.method = None;
            return self.start_method(*desired);
        }
        self.method = None;
        let formatted: Vec<String> = desired_types.iter().map(ToString::to_string).collect();
        Err(format!(
            "EAP peer refused all configured methods, desired types: [{}]",
            formatted.join(", ")
        ))
    }

    fn start_method(&mut self, method_type: u8) -> Result<EapServerResult, String> {
        let mut method = self.config.new_method(method_type)?;
        self.tried.push(method_type);
        self.identifier = self.identifier.wrapping_add(1);
        let result = method.start(self.identifier)?;
        self.method = Some(method);
        self.state = EapServerState::MethodStarted;
        Ok(result)
    }

    pub(crate) fn reject(&mut self) -> EapServerResult {
        self.state = EapServerState::Finished;
        if let Some(method) = self.method.as_mut() {
            let result = method.reject();
            if result.outcome == EapServerOutcome::Continue {
                self.state = EapServerState::Method;
            }
            return result;
        }
        EapServerResult {
            packet: EAPPacket::failure(self.identifier),
            outcome: EapServerOutcome::Rejected,
        }
    }

    pub(crate) fn master_session_key(&self) -> Option<&[u8; 64]> {
        self.method
            .as_ref()
            .map(EapServerMethod::master_session_key)
    }

    pub(crate) fn authenticated_identity(&self) -> Option<(String, String)> {
        self.method
            .as_ref()
            .map(EapServerMethod::authenticated_identity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md4_matches_rfc_1320_vectors() {
        assert_eq!(
            md4(b""),
            [
                0x31, 0xd6, 0xcf, 0xe0, 0xd1, 0x6a, 0xe9, 0x31, 0xb7, 0x3c, 0x59, 0xd7, 0xe0, 0xc0,
                0x89, 0xc0
            ]
        );
        assert_eq!(
            md4(b"a"),
            [
                0xbd, 0xe5, 0x2c, 0xb3, 0x1d, 0xe3, 0x3e, 0x46, 0x24, 0x5e, 0x05, 0xfb, 0xdb, 0xd6,
                0xfb, 0x24
            ]
        );
        assert_eq!(
            md4(b"abc"),
            [
                0xa4, 0x48, 0x01, 0x7a, 0xaf, 0x21, 0xd8, 0x52, 0x5f, 0xc1, 0x0a, 0xe8, 0x7a, 0xa6,
                0x72, 0x9d
            ]
        );
        assert_eq!(
            md4(b"message digest"),
            [
                0xd9, 0x13, 0x0a, 0x81, 0x64, 0x54, 0x9f, 0xe8, 0x18, 0x87, 0x48, 0x06, 0xe1, 0xc7,
                0x01, 0x4b
            ]
        );
    }

    #[test]
    fn mschapv2_known_vector() {
        assert_eq!(
            nt_password_hash("password").unwrap(),
            [
                0x88, 0x46, 0xf7, 0xea, 0xee, 0x8f, 0xb1, 0x17, 0xad, 0x06, 0xbd, 0xd8, 0x30, 0xb7,
                0x58, 0x6c
            ]
        );
        let hash = nt_password_hash("clientPass").unwrap();
        assert_eq!(
            hash,
            [
                0x44, 0xeb, 0xba, 0x8d, 0x53, 0x12, 0xb8, 0xd6, 0x11, 0x47, 0x44, 0x11, 0xf5, 0x69,
                0x89, 0xae
            ]
        );
        let authenticator_challenge =
            *b"\x5b\x5d\x7c\x7d\x7b\x3f\x2f\x3e\x3c\x2c\x60\x21\x32\x26\x62\x58";
        let peer_challenge = *b"\x21\x40\x23\x24\x25\x26\x27\x28\x29\x2a\x2b\x2c\x2d\x2e\x2f\x30";
        let username = b"User";
        let material =
            derive_key_material(&authenticator_challenge, &peer_challenge, username, &hash)
                .unwrap();
        assert_eq!(
            material.nt_response,
            [
                0x74, 0x84, 0x19, 0xbc, 0x39, 0xde, 0xe5, 0x82, 0x2d, 0xbd, 0x00, 0x69, 0xe7, 0x3f,
                0x3f, 0xfe, 0xee, 0x3d, 0xac, 0x5b, 0xf8, 0xa2, 0xca, 0xfd
            ]
        );
    }

    #[test]
    fn mschapv2_exchange_completes() {
        let users = load_mschapv2_users(&[("alice".to_owned(), "secret".to_owned())]).unwrap();
        let mut server = EapServer::new(
            EapServerConfig {
                users: Some(users),
                eap_tls: None,
            },
            7,
        );
        let mut client = EapClient::mschapv2("alice", "secret").unwrap();
        let identity = server.identity_request();
        let (response, complete) = client.process(&identity).unwrap();
        assert!(!complete);
        let mut result = server.process(&response.unwrap()).unwrap();
        let mut complete = false;
        while !complete {
            let (reply, done) = client.process(&result.packet).unwrap();
            complete = done;
            if let Some(reply) = reply {
                result = server.process(&reply).unwrap();
            }
        }
        assert_eq!(result.outcome, EapServerOutcome::Authenticated);
        assert_eq!(result.packet.code, EAP_CODE_SUCCESS);
        assert_eq!(
            client.master_session_key(),
            server.master_session_key().unwrap()
        );
    }
}
