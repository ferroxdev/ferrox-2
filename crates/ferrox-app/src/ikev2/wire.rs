use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use x509_parser::prelude::{FromDer as _, X509Name};

pub(crate) const IKE_HEADER_LEN: usize = 28;
pub(crate) const IKE_ENCRYPTED_HEADER_LEN: usize = 32;
pub(crate) const FLAG_INITIATOR: u8 = 0x08;
pub(crate) const FLAG_RESPONSE: u8 = 0x20;

pub(crate) const PAYLOAD_NONE: u8 = 0;
pub(crate) const PAYLOAD_SA: u8 = 33;
pub(crate) const PAYLOAD_KE: u8 = 34;
pub(crate) const PAYLOAD_IDI: u8 = 35;
pub(crate) const PAYLOAD_IDR: u8 = 36;
pub(crate) const PAYLOAD_CERT: u8 = 37;
pub(crate) const PAYLOAD_CERTREQ: u8 = 38;
pub(crate) const PAYLOAD_AUTH: u8 = 39;
pub(crate) const PAYLOAD_NONCE: u8 = 40;
pub(crate) const PAYLOAD_NOTIFY: u8 = 41;
pub(crate) const PAYLOAD_DELETE: u8 = 42;
pub(crate) const PAYLOAD_VENDOR: u8 = 43;
pub(crate) const PAYLOAD_TSI: u8 = 44;
pub(crate) const PAYLOAD_TSR: u8 = 45;
pub(crate) const PAYLOAD_SK: u8 = 46;
pub(crate) const PAYLOAD_CP: u8 = 47;
pub(crate) const PAYLOAD_EAP: u8 = 48;
pub(crate) const PAYLOAD_SKF: u8 = 53;

pub(crate) const EXCHANGE_SA_INIT: u8 = 34;
pub(crate) const EXCHANGE_AUTH: u8 = 35;
pub(crate) const EXCHANGE_CREATE_CHILD_SA: u8 = 36;
pub(crate) const EXCHANGE_INFORMATIONAL: u8 = 37;
pub(crate) const EXCHANGE_INTERMEDIATE: u8 = 43;
pub(crate) const EXCHANGE_FOLLOWUP_KE: u8 = 44;

pub(crate) const PROTO_IKE: u8 = 1;
pub(crate) const PROTO_ESP: u8 = 3;

pub(crate) const TRANSFORM_ENCRYPTION: u8 = 1;
pub(crate) const TRANSFORM_PRF: u8 = 2;
pub(crate) const TRANSFORM_INTEGRITY: u8 = 3;
pub(crate) const TRANSFORM_DH: u8 = 4;
pub(crate) const TRANSFORM_ESN: u8 = 5;
pub(crate) const TRANSFORM_KE1: u8 = 6;
pub(crate) const TRANSFORM_KE7: u8 = 12;

pub(crate) const ENC_AES_CBC: u16 = 12;
pub(crate) const ENC_AES_GCM_16: u16 = 20;
pub(crate) const ENC_CHACHA20_POLY1305: u16 = 28;
pub(crate) const PRF_HMAC_SHA1: u16 = 2;
pub(crate) const PRF_HMAC_SHA256: u16 = 5;
pub(crate) const PRF_HMAC_SHA384: u16 = 6;
pub(crate) const PRF_HMAC_SHA512: u16 = 7;
pub(crate) const INTEGRITY_NONE: u16 = 0;
pub(crate) const INTEGRITY_HMAC_SHA1_96: u16 = 2;
pub(crate) const INTEGRITY_HMAC_SHA256_128: u16 = 12;
pub(crate) const INTEGRITY_HMAC_SHA384_192: u16 = 13;
pub(crate) const INTEGRITY_HMAC_SHA512_256: u16 = 14;
pub(crate) const DH_NONE: u16 = 0;
pub(crate) const DH_MODP1024: u16 = 2;
pub(crate) const DH_MODP2048: u16 = 14;
pub(crate) const DH_MODP3072: u16 = 15;
pub(crate) const DH_MODP4096: u16 = 16;
pub(crate) const DH_ECP256: u16 = 19;
pub(crate) const DH_ECP384: u16 = 20;
pub(crate) const DH_ECP521: u16 = 21;
pub(crate) const DH_CURVE25519: u16 = 31;
pub(crate) const KE_MLKEM768: u16 = 36;
pub(crate) const KE_MLKEM1024: u16 = 37;
pub(crate) const ESN_DISABLED: u16 = 0;

pub(crate) const NOTIFY_UNSUPPORTED_CRITICAL_PAYLOAD: u16 = 1;
pub(crate) const NOTIFY_INVALID_SYNTAX: u16 = 7;
pub(crate) const NOTIFY_NO_PROPOSAL_CHOSEN: u16 = 14;
pub(crate) const NOTIFY_INVALID_KE: u16 = 17;
pub(crate) const NOTIFY_AUTHENTICATION_FAILED: u16 = 24;
pub(crate) const NOTIFY_NO_ADDITIONAL_SAS: u16 = 35;
pub(crate) const NOTIFY_INTERNAL_ADDRESS_FAILURE: u16 = 36;
pub(crate) const NOTIFY_FAILED_CP_REQUIRED: u16 = 37;
pub(crate) const NOTIFY_TS_UNACCEPTABLE: u16 = 38;
pub(crate) const NOTIFY_STATE_NOT_FOUND: u16 = 42;
pub(crate) const NOTIFY_TEMPORARY_FAILURE: u16 = 43;
pub(crate) const NOTIFY_CHILD_SA_NOT_FOUND: u16 = 44;
pub(crate) const NOTIFY_INITIAL_CONTACT: u16 = 16384;
pub(crate) const NOTIFY_REKEY_SA: u16 = 16393;
pub(crate) const NOTIFY_NAT_SOURCE_IP: u16 = 16388;
pub(crate) const NOTIFY_NAT_DESTINATION_IP: u16 = 16389;
pub(crate) const NOTIFY_MOBIKE_SUPPORTED: u16 = 16396;
pub(crate) const NOTIFY_FRAGMENTATION_SUPPORTED: u16 = 16430;
pub(crate) const NOTIFY_INTERMEDIATE_SUPPORTED: u16 = 16438;
pub(crate) const NOTIFY_ADDITIONAL_KEY_EXCHANGE: u16 = 16441;
pub(crate) const NOTIFY_COOKIE: u16 = 16390;
pub(crate) const NOTIFY_SIGNATURE_HASH_ALGORITHMS: u16 = 16431;

pub(crate) const ID_IPV4: u8 = 1;
pub(crate) const ID_FQDN: u8 = 2;
pub(crate) const ID_RFC822: u8 = 3;
pub(crate) const ID_IPV6: u8 = 5;
pub(crate) const ID_ASN1_DN: u8 = 9;
pub(crate) const ID_KEY_ID: u8 = 11;
pub(crate) const ID_NULL: u8 = 13;

pub(crate) const AUTH_RSA: u8 = 1;
pub(crate) const AUTH_SHARED_KEY: u8 = 2;
pub(crate) const AUTH_ECDSA_P256: u8 = 9;
pub(crate) const AUTH_ECDSA_P384: u8 = 10;
pub(crate) const AUTH_ECDSA_P521: u8 = 11;
pub(crate) const AUTH_GENERIC: u8 = 14;

pub(crate) const CERT_X509: u8 = 4;
pub(crate) const SIG_HASH_SHA256: u16 = 2;
pub(crate) const SIG_HASH_SHA384: u16 = 3;
pub(crate) const SIG_HASH_SHA512: u16 = 4;
pub(crate) const SIG_HASH_IDENTITY: u16 = 5;

pub(crate) const CP_REQUEST: u8 = 1;
pub(crate) const CP_REPLY: u8 = 2;

pub(crate) const CP_IPV4_ADDRESS: u16 = 1;
pub(crate) const CP_IPV4_NETMASK: u16 = 2;
pub(crate) const CP_IPV4_DNS: u16 = 3;
pub(crate) const CP_IPV6_ADDRESS: u16 = 8;
pub(crate) const CP_IPV6_DNS: u16 = 10;
pub(crate) const CP_IPV4_SUBNET: u16 = 13;
pub(crate) const CP_IPV6_SUBNET: u16 = 15;
pub(crate) const CP_DNS_DOMAIN: u16 = 25;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Header {
    pub(crate) initiator_spi: u64,
    pub(crate) responder_spi: u64,
    pub(crate) next_payload: u8,
    pub(crate) exchange: u8,
    pub(crate) flags: u8,
    pub(crate) message_id: u32,
}

impl Header {
    pub(crate) fn encode(&self, total_len: usize) -> [u8; IKE_HEADER_LEN] {
        let mut out = [0u8; IKE_HEADER_LEN];
        out[..8].copy_from_slice(&self.initiator_spi.to_be_bytes());
        out[8..16].copy_from_slice(&self.responder_spi.to_be_bytes());
        out[16] = self.next_payload;
        out[17] = 0x20;
        out[18] = self.exchange;
        out[19] = self.flags;
        out[20..24].copy_from_slice(&self.message_id.to_be_bytes());
        out[24..28].copy_from_slice(&(total_len as u32).to_be_bytes());
        out
    }

    pub(crate) fn parse(data: &[u8]) -> Result<Self, String> {
        if data.len() < IKE_HEADER_LEN {
            return Err("truncated IKE header".to_owned());
        }
        let declared = u32::from_be_bytes(data[24..28].try_into().unwrap());
        if declared as usize != data.len() {
            return Err(format!(
                "IKE message length mismatch: declared {declared}, received {}",
                data.len()
            ));
        }
        if data[17] >> 4 != 2 {
            return Err("unsupported IKE major version".to_owned());
        }
        if data[17] & 0x0f != 0 {
            return Err("unsupported IKE minor version".to_owned());
        }
        let header = Self {
            initiator_spi: u64::from_be_bytes(data[..8].try_into().unwrap()),
            responder_spi: u64::from_be_bytes(data[8..16].try_into().unwrap()),
            next_payload: data[16],
            exchange: data[18],
            flags: data[19],
            message_id: u32::from_be_bytes(data[20..24].try_into().unwrap()),
        };
        if header.initiator_spi == 0 {
            return Err("zero IKE initiator SPI".to_owned());
        }
        if header.flags & !(FLAG_INITIATOR | FLAG_RESPONSE) != 0 {
            return Err("unsupported IKE header flag".to_owned());
        }
        if header.exchange == EXCHANGE_SA_INIT {
            if header.message_id != 0 {
                return Err("IKE_SA_INIT message ID is not zero".to_owned());
            }
            if header.flags & FLAG_RESPONSE == 0 {
                if header.flags & FLAG_INITIATOR == 0 || header.responder_spi != 0 {
                    return Err("invalid IKE_SA_INIT request header".to_owned());
                }
            } else if header.flags & FLAG_INITIATOR != 0 {
                return Err("IKE_SA_INIT response has initiator flag".to_owned());
            }
        } else if header.responder_spi == 0 {
            return Err("zero responder SPI outside IKE_SA_INIT".to_owned());
        }
        Ok(header)
    }

    pub(crate) fn is_response(&self) -> bool {
        self.flags & FLAG_RESPONSE != 0
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Proposal {
    pub(crate) number: u8,
    pub(crate) protocol: u8,
    pub(crate) spi: Vec<u8>,
    pub(crate) transforms: Vec<Transform>,
}

#[derive(Clone, Debug)]
pub(crate) struct Transform {
    pub(crate) kind: u8,
    pub(crate) id: u16,
    pub(crate) attributes: Vec<TransformAttribute>,
}

#[derive(Clone, Debug)]
pub(crate) struct TransformAttribute {
    pub(crate) kind: u16,
    pub(crate) typed: bool,
    pub(crate) value: Vec<u8>,
}

impl Transform {
    pub(crate) fn simple(kind: u8, id: u16) -> Self {
        Self {
            kind,
            id,
            attributes: Vec::new(),
        }
    }

    pub(crate) fn encryption(id: u16, bits: u16) -> Self {
        Self {
            kind: TRANSFORM_ENCRYPTION,
            id,
            attributes: if bits == 0 {
                Vec::new()
            } else {
                vec![TransformAttribute {
                    kind: 14,
                    typed: true,
                    value: bits.to_be_bytes().to_vec(),
                }]
            },
        }
    }

    pub(crate) fn key_length_bits(&self) -> Option<u16> {
        self.attributes.iter().find_map(|attribute| {
            (attribute.kind == 14 && attribute.typed && attribute.value.len() == 2)
                .then(|| u16::from_be_bytes(attribute.value.as_slice().try_into().unwrap()))
        })
    }
}

impl PartialEq for Transform {
    fn eq(&self, other: &Self) -> bool {
        if self.kind != other.kind || self.id != other.id {
            return false;
        }
        if self.kind != TRANSFORM_ENCRYPTION || self.id == ENC_CHACHA20_POLY1305 {
            return true;
        }
        self.key_length_bits() == other.key_length_bits()
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Identification {
    pub(crate) kind: u8,
    pub(crate) id_type: u8,
    pub(crate) data: Vec<u8>,
}

impl Identification {
    pub(crate) fn from_config(kind: u8, configured: &str) -> Result<Self, String> {
        let (id_type, data) = if configured.is_empty() {
            return Err("empty IKE identity".to_owned());
        } else if configured == "%null" {
            (ID_NULL, Vec::new())
        } else if let Some(rest) = configured.strip_prefix("dn:") {
            let encoded = encode_dn(rest)?;
            (ID_ASN1_DN, encoded)
        } else if let Some(rest) = configured.strip_prefix("@#") {
            let bytes = decode_hex(rest)?;
            (ID_KEY_ID, bytes)
        } else if let Some(rest) = configured.strip_prefix("@@") {
            (ID_RFC822, rest.as_bytes().to_vec())
        } else if let Some(rest) = configured.strip_prefix('@') {
            (ID_FQDN, rest.as_bytes().to_vec())
        } else if let Ok(address) = configured.parse::<IpAddr>() {
            match address {
                IpAddr::V4(address) => (ID_IPV4, address.octets().to_vec()),
                IpAddr::V6(address) => (ID_IPV6, address.octets().to_vec()),
            }
        } else if configured.contains('@') {
            (ID_RFC822, configured.as_bytes().to_vec())
        } else {
            (ID_FQDN, configured.as_bytes().to_vec())
        };
        let payload = Self {
            kind,
            id_type,
            data,
        };
        payload.validate()?;
        Ok(payload)
    }

    pub(crate) fn from_address(kind: u8, address: IpAddr) -> Self {
        match address {
            IpAddr::V4(address) => Self {
                kind,
                id_type: ID_IPV4,
                data: address.octets().to_vec(),
            },
            IpAddr::V6(address) => Self {
                kind,
                id_type: ID_IPV6,
                data: address.octets().to_vec(),
            },
        }
    }

    pub(crate) fn random_key_id() -> Self {
        let mut data = vec![0u8; 16];
        getrandom::fill(&mut data).expect("os random");
        Self {
            kind: PAYLOAD_IDI,
            id_type: ID_KEY_ID,
            data,
        }
    }

    pub(crate) fn eap_initiator(identity: &str) -> Self {
        let mut payload = Self {
            kind: PAYLOAD_IDI,
            id_type: if identity.contains('@') {
                ID_RFC822
            } else {
                ID_FQDN
            },
            data: identity.as_bytes().to_vec(),
        };
        if payload.validate().is_err() {
            payload.id_type = ID_KEY_ID;
        }
        payload
    }

    pub(crate) fn text(&self) -> String {
        match self.id_type {
            ID_IPV4 => {
                let octets: [u8; 4] = self.data.as_slice().try_into().unwrap_or([0; 4]);
                std::net::Ipv4Addr::from(octets).to_string()
            }
            ID_IPV6 => {
                let octets: [u8; 16] = self.data.as_slice().try_into().unwrap_or([0; 16]);
                std::net::Ipv6Addr::from(octets).to_string()
            }
            ID_FQDN | ID_RFC822 => String::from_utf8_lossy(&self.data).into_owned(),
            ID_NULL => "%null".to_owned(),
            ID_ASN1_DN => {
                format_distinguished_name(&self.data).unwrap_or_else(|| prefixed_hex(&self.data))
            }
            _ => prefixed_hex(&self.data),
        }
    }

    fn validate(&self) -> Result<(), String> {
        match self.id_type {
            ID_IPV4 if self.data.len() != 4 => Err("invalid IPv4 identification length".to_owned()),
            ID_IPV6 if self.data.len() != 16 => {
                Err("invalid IPv6 identification length".to_owned())
            }
            ID_NULL if !self.data.is_empty() => Err("ID_NULL has identification data".to_owned()),
            ID_FQDN => {
                if self.data.is_empty()
                    || self.data.iter().any(|byte| !(0x21..=0x7e).contains(byte))
                {
                    return Err("invalid FQDN identification".to_owned());
                }
                Ok(())
            }
            ID_RFC822 => {
                if self.data.is_empty()
                    || self
                        .data
                        .iter()
                        .any(|byte| matches!(byte, 0 | b'\r' | b'\n'))
                    || std::str::from_utf8(&self.data).is_err()
                {
                    return Err("invalid RFC822 identification".to_owned());
                }
                Ok(())
            }
            ID_KEY_ID if self.data.is_empty() => Err("empty key ID identification".to_owned()),
            ID_ASN1_DN => {
                let Ok((rest, _)) = X509Name::from_der(&self.data) else {
                    return Err("invalid ASN.1 DN identification".to_owned());
                };
                if !rest.is_empty() {
                    return Err("trailing data after ASN.1 DN identification".to_owned());
                }
                Ok(())
            }
            ID_IPV4 | ID_IPV6 | ID_NULL | ID_KEY_ID => Ok(()),
            _ => Err("unsupported IKE identity type".to_owned()),
        }
    }

    pub(crate) fn marshal(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.data.len());
        out.push(self.id_type);
        out.extend_from_slice(&[0, 0, 0]);
        out.extend_from_slice(&self.data);
        out
    }

    pub(crate) fn parse(kind: u8, data: &[u8]) -> Result<Self, String> {
        if data.len() < 4 {
            return Err("truncated identification payload".to_owned());
        }
        let payload = Self {
            kind,
            id_type: data[0],
            data: data[4..].to_vec(),
        };
        if payload.id_type == 0 {
            return Err("zero identification type".to_owned());
        }
        payload.validate()?;
        Ok(payload)
    }
}

fn prefixed_hex(data: &[u8]) -> String {
    let mut text = String::from("#");
    for byte in data {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

fn format_distinguished_name(der: &[u8]) -> Option<String> {
    let (rest, name) = X509Name::from_der(der).ok()?;
    if !rest.is_empty() {
        return None;
    }
    let mut text = String::new();
    for (set_index, set) in name.iter_rdn().enumerate() {
        if set_index > 0 {
            text.push_str(", ");
        }
        for (attribute_index, attribute) in set.iter().enumerate() {
            if attribute_index > 0 {
                text.push('+');
            }
            let oid = attribute.attr_type();
            match oid.as_bytes() {
                b"\x55\x04\x03" => text.push_str("CN"),
                b"\x55\x04\x04" => text.push_str("SN"),
                b"\x55\x04\x05" => text.push_str("SERIALNUMBER"),
                b"\x55\x04\x06" => text.push('C'),
                b"\x55\x04\x07" => text.push('L'),
                b"\x55\x04\x08" => text.push_str("ST"),
                b"\x55\x04\x09" => text.push_str("STREET"),
                b"\x55\x04\x0a" => text.push('O'),
                b"\x55\x04\x0b" => text.push_str("OU"),
                b"\x55\x04\x0c" => text.push('T'),
                b"\x55\x04\x11" => text.push_str("POSTALCODE"),
                b"\x55\x04\x2a" => text.push_str("GN"),
                b"\x09\x92\x26\x89\x93\xf2\x2c\x64\x01\x19" => text.push_str("DC"),
                b"\x09\x92\x26\x89\x93\xf2\x2c\x64\x01\x01" => text.push_str("UID"),
                b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x01" => text.push('E'),
                _ => text.push_str(&oid.to_id_string()),
            }
            text.push('=');
            let value = attribute.attr_value();
            let string = if matches!(value.tag().0, 12 | 18 | 19 | 20 | 22 | 26 | 27) {
                std::str::from_utf8(value.data).ok()
            } else {
                None
            };
            if let Some(string) = string {
                text.push_str(&escape_distinguished_name_value(string));
            } else {
                text.push('#');
                let tag = u8::try_from(value.tag().0).unwrap_or(0);
                for byte in encode_der(tag, value.data) {
                    let _ = write!(text, "{byte:02x}");
                }
            }
        }
    }
    Some(text)
}

fn escape_distinguished_name_value(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    for (index, &byte) in bytes.iter().enumerate() {
        let special = matches!(byte, b',' | b'+' | b'"' | b'\\' | b'<' | b'>' | b';' | b'=')
            || (byte == b'#' && index == 0)
            || (byte == b' ' && (index == 0 || index == bytes.len() - 1));
        if special {
            out.push(b'\\');
            out.push(byte);
        } else if byte < 0x20 || byte == 0x7f {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            out.push(b'\\');
            out.push(HEX[usize::from(byte >> 4)]);
            out.push(HEX[usize::from(byte & 0x0f)]);
        } else {
            out.push(byte);
        }
    }
    String::from_utf8(out).unwrap_or_default()
}

fn decode_hex(text: &str) -> Result<Vec<u8>, String> {
    if !text.len().is_multiple_of(2) {
        return Err("invalid hexadecimal key ID".to_owned());
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    for pair in bytes.as_chunks::<2>().0 {
        let digit = |byte: u8| match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        };
        let high = digit(pair[0]).ok_or("invalid hexadecimal key ID")?;
        let low = digit(pair[1]).ok_or("invalid hexadecimal key ID")?;
        out.push((high << 4) | low);
    }
    Ok(out)
}

#[allow(clippy::too_many_lines)]
fn encode_dn(text: &str) -> Result<Vec<u8>, String> {
    let mut rdns: Vec<Vec<(Vec<u8>, Vec<u8>)>> = Vec::new();
    let mut current: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut chars = text.chars().peekable();
    loop {
        let mut name = String::new();
        while let Some(&character) = chars.peek() {
            if character == '=' {
                break;
            }
            name.push(character);
            chars.next();
        }
        if chars.next() != Some('=') {
            return Err("missing '=' in distinguished name".to_owned());
        }
        let key = name.trim().to_ascii_uppercase();
        let oid: Vec<u8> = match key.as_str() {
            "CN" => vec![0x55, 0x04, 0x03],
            "SN" | "SURNAME" => vec![0x55, 0x04, 0x04],
            "SERIALNUMBER" => vec![0x55, 0x04, 0x05],
            "C" => vec![0x55, 0x04, 0x06],
            "L" => vec![0x55, 0x04, 0x07],
            "ST" => vec![0x55, 0x04, 0x08],
            "STREET" => vec![0x55, 0x04, 0x09],
            "O" => vec![0x55, 0x04, 0x0a],
            "OU" => vec![0x55, 0x04, 0x0b],
            "T" | "TITLE" => vec![0x55, 0x04, 0x0c],
            "POSTALCODE" => vec![0x55, 0x04, 0x11],
            "GN" | "GIVENNAME" => vec![0x55, 0x04, 0x2a],
            "DC" => vec![0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x19],
            "UID" => vec![0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x01],
            "E" | "EMAILADDRESS" => vec![0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01],
            _ => return Err(format!("unsupported distinguished name attribute `{key}`")),
        };
        let quoted = chars.peek() == Some(&'"');
        if quoted {
            chars.next();
        }
        let mut value = String::new();
        let mut escaped = false;
        let mut closed = false;
        for character in chars.by_ref() {
            if escaped {
                value.push(character);
                escaped = false;
                continue;
            }
            if character == '\\' {
                escaped = true;
                continue;
            }
            if quoted {
                if character == '"' {
                    closed = true;
                    break;
                }
                value.push(character);
                continue;
            }
            if character == ',' || character == '+' {
                current.push((oid.clone(), value.clone().into_bytes()));
                if character == ',' {
                    rdns.push(std::mem::take(&mut current));
                }
                value.clear();
                name.clear();
                break;
            }
            value.push(character);
        }
        if quoted && !closed {
            return Err("unterminated quoted distinguished name value".to_owned());
        }
        if quoted {
            current.push((oid.clone(), value.clone().into_bytes()));
            match chars.next() {
                None => {
                    rdns.push(current);
                    break;
                }
                Some(',') => {
                    rdns.push(std::mem::take(&mut current));
                }
                Some('+') => {}
                Some(_) => return Err("invalid distinguished name separator".to_owned()),
            }
            continue;
        }
        if chars.peek().is_none() {
            current.push((oid.clone(), value.clone().into_bytes()));
            rdns.push(current);
            break;
        }
    }
    let mut body = Vec::new();
    for rdn in &rdns {
        let mut set_body = Vec::new();
        for (oid, value) in rdn {
            let mut attr = Vec::new();
            attr.extend_from_slice(&encode_der(0x06, oid));
            attr.extend_from_slice(&encode_der(0x0c, value));
            set_body.extend_from_slice(&encode_der(0x30, &attr));
        }
        body.extend_from_slice(&encode_der(0x31, &set_body));
    }
    Ok(encode_der(0x30, &body))
}

fn encode_der(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 6);
    out.push(tag);
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TrafficSelector {
    pub(crate) kind: u8,
    pub(crate) protocol: u8,
    pub(crate) start_port: u16,
    pub(crate) end_port: u16,
    pub(crate) start: [u8; 16],
    pub(crate) end: [u8; 16],
    pub(crate) address_len: usize,
}

impl TrafficSelector {
    pub(crate) fn prefix(prefix: IpPrefix) -> Self {
        let address = prefix.address;
        let mut start = [0u8; 16];
        let mut end = [0u8; 16];
        let (address_len, kind) = match address {
            IpAddr::V4(address) => {
                let bits = prefix.bits.min(32);
                let base = u32::from(address);
                let mask = if bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - bits)
                };
                let last = (base & mask) | !mask;
                start[..4].copy_from_slice(&(base & mask).to_be_bytes());
                end[..4].copy_from_slice(&last.to_be_bytes());
                (4, 7)
            }
            IpAddr::V6(address) => {
                let bits = prefix.bits.min(128);
                let base = u128::from(address);
                let mask = if bits == 0 {
                    0
                } else {
                    u128::MAX << (128 - bits)
                };
                let last = (base & mask) | !mask;
                start.copy_from_slice(&(base & mask).to_be_bytes());
                end.copy_from_slice(&last.to_be_bytes());
                (16, 8)
            }
        };
        Self {
            kind,
            protocol: 0,
            start_port: 0,
            end_port: u16::MAX,
            start,
            end,
            address_len,
        }
    }

    pub(crate) fn prefix_from(&self) -> IpPrefix {
        if self.address_len == 4 {
            let mut bytes = [0u8; 4];
            bytes.copy_from_slice(&self.start[..4]);
            let start = u32::from_be_bytes(bytes);
            let mut last_bytes = [0u8; 4];
            last_bytes.copy_from_slice(&self.end[..4]);
            let last = u32::from_be_bytes(last_bytes);
            let bits = (start ^ last).leading_zeros().min(32) as u8;
            IpPrefix {
                address: IpAddr::V4(Ipv4Addr::from(start)),
                bits,
            }
        } else {
            let start = u128::from_be_bytes(self.start);
            let last = u128::from_be_bytes(self.end);
            let bits = (start ^ last).leading_zeros().min(128) as u8;
            IpPrefix {
                address: IpAddr::V6(Ipv6Addr::from(start)),
                bits,
            }
        }
    }

    pub(crate) fn is_wildcard_ports(&self) -> bool {
        self.start_port == 0 && self.end_port == u16::MAX
    }

    pub(crate) fn is_opaque(&self) -> bool {
        self.start_port == u16::MAX && self.end_port == 0
    }

    pub(crate) fn is_unrestricted(&self) -> bool {
        self.protocol == 0 && self.is_wildcard_ports()
    }

    pub(crate) fn contains_address(&self, address: IpAddr) -> bool {
        match address {
            IpAddr::V4(address) if self.kind == 7 && self.address_len == 4 => {
                let bytes = address.octets();
                self.start[..4] <= bytes[..] && bytes[..] <= self.end[..4]
            }
            IpAddr::V6(address) if self.kind == 8 && self.address_len == 16 => {
                let bytes = address.octets();
                self.start <= bytes && bytes <= self.end
            }
            _ => false,
        }
    }

    pub(crate) fn matches_flow(&self, address: IpAddr, protocol: u8, port: u16) -> bool {
        if !self.contains_address(address) {
            return false;
        }
        if self.protocol == 0 {
            return true;
        }
        if self.protocol != protocol {
            return false;
        }
        if matches!(protocol, 6 | 17) {
            self.start_port <= port && port <= self.end_port
        } else {
            true
        }
    }

    pub(crate) fn contains(&self, other: &Self) -> bool {
        if self.kind != other.kind || self.protocol != 0 && self.protocol != other.protocol {
            return false;
        }
        if self.start[..self.address_len] > other.start[..other.address_len]
            || self.end[..self.address_len] < other.end[..other.address_len]
        {
            return false;
        }
        if other.is_opaque() {
            return self.is_opaque() || self.is_wildcard_ports();
        }
        if self.is_opaque() {
            return false;
        }
        self.start_port <= other.start_port && self.end_port >= other.end_port
    }

    pub(crate) fn intersect(&self, other: &Self) -> Option<Self> {
        if self.kind != other.kind {
            return None;
        }
        let protocol = if self.protocol == 0 {
            other.protocol
        } else if other.protocol != 0 && other.protocol != self.protocol {
            return None;
        } else {
            self.protocol
        };
        let start = if self.start[..self.address_len] >= other.start[..other.address_len] {
            self.start
        } else {
            other.start
        };
        let end = if self.end[..self.address_len] <= other.end[..other.address_len] {
            self.end
        } else {
            other.end
        };
        if start[..self.address_len] > end[..self.address_len] {
            return None;
        }
        let (start_port, end_port) = self.intersect_ports(other)?;
        Some(Self {
            kind: self.kind,
            protocol,
            start_port,
            end_port,
            start,
            end,
            address_len: self.address_len,
        })
    }

    fn intersect_ports(&self, other: &Self) -> Option<(u16, u16)> {
        if self.is_opaque() || other.is_opaque() {
            if self.is_opaque() && (other.is_opaque() || other.is_wildcard_ports()) {
                return Some((self.start_port, self.end_port));
            }
            if other.is_opaque() && self.is_wildcard_ports() {
                return Some((other.start_port, other.end_port));
            }
            return None;
        }
        let start_port = self.start_port.max(other.start_port);
        let end_port = self.end_port.min(other.end_port);
        (start_port <= end_port).then_some((start_port, end_port))
    }

    pub(crate) fn prefixes(&self) -> Vec<IpPrefix> {
        let address_bits = self.address_len * 8;
        let max_value = if self.address_len == 4 {
            u128::from(u32::MAX)
        } else {
            u128::MAX
        };
        let mut current = Self::numeric_address(&self.start, self.address_len);
        let end = Self::numeric_address(&self.end, self.address_len);
        let mut prefixes = Vec::new();
        loop {
            let mut selected_bits = address_bits;
            for prefix_bits in 0..=address_bits {
                let host_mask = if prefix_bits == 0 {
                    max_value
                } else if prefix_bits == address_bits {
                    0
                } else {
                    (1u128 << (address_bits - prefix_bits)) - 1
                };
                let masked = current & !host_mask & max_value;
                let last = current | host_mask;
                if masked == current && last <= end {
                    selected_bits = prefix_bits;
                    break;
                }
            }
            prefixes.push(Self::prefix_from_numeric(
                current,
                selected_bits as u8,
                self.address_len,
            ));
            let host_mask = if selected_bits == 0 {
                max_value
            } else if selected_bits == address_bits {
                0
            } else {
                (1u128 << (address_bits - selected_bits)) - 1
            };
            let selected_end = current | host_mask;
            if selected_end == end {
                return prefixes;
            }
            current = selected_end + 1;
        }
    }

    fn numeric_address(bytes: &[u8; 16], address_len: usize) -> u128 {
        if address_len == 4 {
            u128::from(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        } else {
            u128::from_be_bytes(*bytes)
        }
    }

    fn prefix_from_numeric(value: u128, bits: u8, address_len: usize) -> IpPrefix {
        if address_len == 4 {
            IpPrefix {
                address: IpAddr::V4(Ipv4Addr::from(value as u32)),
                bits,
            }
        } else {
            IpPrefix {
                address: IpAddr::V6(Ipv6Addr::from(value)),
                bits,
            }
        }
    }

    pub(crate) fn marshal(&self, out: &mut Vec<u8>) {
        let length = 8 + 2 * self.address_len;
        out.push(self.kind);
        out.push(self.protocol);
        out.extend_from_slice(&(length as u16).to_be_bytes());
        out.extend_from_slice(&self.start_port.to_be_bytes());
        out.extend_from_slice(&self.end_port.to_be_bytes());
        out.extend_from_slice(&self.start[..self.address_len]);
        out.extend_from_slice(&self.end[..self.address_len]);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IpPrefix {
    pub(crate) address: IpAddr,
    pub(crate) bits: u8,
}

impl IpPrefix {
    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        let (address, bits) = text
            .split_once('/')
            .ok_or_else(|| format!("prefix `{text}` has no length"))?;
        let address: IpAddr = address
            .parse()
            .map_err(|_| format!("invalid prefix address `{text}`"))?;
        let bits: u8 = bits
            .parse()
            .map_err(|_| format!("invalid prefix length `{text}`"))?;
        let max = if address.is_ipv4() { 32 } else { 128 };
        if bits > max {
            return Err(format!("prefix length out of range: `{text}`"));
        }
        Ok(Self { address, bits })
    }

    pub(crate) fn masked(self) -> Self {
        let address = match self.address {
            IpAddr::V4(address) => {
                let value = u32::from(address);
                let mask = if self.bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.bits)
                };
                IpAddr::V4(Ipv4Addr::from(value & mask))
            }
            IpAddr::V6(address) => {
                let value = u128::from(address);
                let mask = if self.bits == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.bits)
                };
                IpAddr::V6(Ipv6Addr::from(value & mask))
            }
        };
        Self {
            address,
            bits: self.bits,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ConfigurationPayload {
    pub(crate) kind: u8,
    pub(crate) attributes: Vec<(u16, Vec<u8>)>,
}

impl ConfigurationPayload {
    pub(crate) fn parse(data: &[u8]) -> Result<Self, String> {
        if data.len() < 4 {
            return Err("truncated configuration payload".to_owned());
        }
        let mut attributes = Vec::new();
        let mut remaining = &data[4..];
        while !remaining.is_empty() {
            if remaining.len() < 4 {
                return Err("truncated configuration attribute".to_owned());
            }
            let kind = u16::from_be_bytes([remaining[0], remaining[1]]) & 0x7fff;
            let length = u16::from_be_bytes([remaining[2], remaining[3]]) as usize;
            if length > remaining.len() - 4 {
                return Err("truncated configuration attribute value".to_owned());
            }
            attributes.push((kind, remaining[4..4 + length].to_vec()));
            remaining = &remaining[4 + length..];
        }
        Ok(Self {
            kind: data[0],
            attributes,
        })
    }

    pub(crate) fn marshal(&self) -> Vec<u8> {
        let mut out = vec![self.kind, 0, 0, 0];
        for (kind, value) in &self.attributes {
            out.extend_from_slice(&kind.to_be_bytes());
            out.extend_from_slice(&(value.len() as u16).to_be_bytes());
            out.extend_from_slice(value);
        }
        out
    }

    pub(crate) fn request() -> Self {
        let attributes = [
            CP_IPV4_ADDRESS,
            CP_IPV4_NETMASK,
            CP_IPV4_DNS,
            CP_IPV4_SUBNET,
            CP_IPV6_ADDRESS,
            CP_IPV6_DNS,
            CP_IPV6_SUBNET,
            CP_DNS_DOMAIN,
        ]
        .into_iter()
        .map(|kind| (kind, Vec::new()))
        .collect();
        Self {
            kind: CP_REQUEST,
            attributes,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ParsedMessage {
    pub(crate) payloads: Vec<(u8, Vec<u8>)>,
    pub(crate) raw: Vec<u8>,
}

impl ParsedMessage {
    pub(crate) fn parse(data: &[u8]) -> Result<Self, String> {
        let header = Header::parse(data)?;
        let payloads = parse_payloads(header.next_payload, &data[IKE_HEADER_LEN..])?;
        Ok(Self {
            payloads,
            raw: data.to_vec(),
        })
    }
}

pub(crate) fn encode_payloads(payloads: &[(u8, Vec<u8>)]) -> (u8, Vec<u8>) {
    if payloads.is_empty() {
        return (PAYLOAD_NONE, Vec::new());
    }
    let mut out = Vec::new();
    for (index, (_kind, body)) in payloads.iter().enumerate() {
        let next = payloads
            .get(index + 1)
            .map_or(PAYLOAD_NONE, |(kind, _)| *kind);
        out.push(next);
        out.push(0);
        out.extend_from_slice(&((4 + body.len()) as u16).to_be_bytes());
        out.extend_from_slice(body);
    }
    (payloads[0].0, out)
}

pub(crate) fn parse_payloads(mut next: u8, mut data: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, String> {
    let mut payloads = Vec::new();
    while next != PAYLOAD_NONE {
        if data.len() < 4 {
            return Err("truncated payload header".to_owned());
        }
        if matches!(next, PAYLOAD_SK | PAYLOAD_SKF) {
            return Err("nested encrypted payload".to_owned());
        }
        let following = data[0];
        let critical = data[1] & 0x80 != 0;
        let length = u16::from_be_bytes([data[2], data[3]]) as usize;
        if length < 4 || length > data.len() {
            return Err("invalid payload length".to_owned());
        }
        let body = data[4..length].to_vec();
        let known = parse_known_payload(next, &body)?;
        if known {
            payloads.push((next, body));
        } else if critical {
            return Err(format!("unsupported critical payload type {next}"));
        }
        data = &data[length..];
        next = following;
    }
    if !data.is_empty() {
        return Err("trailing bytes after payload chain".to_owned());
    }
    Ok(payloads)
}

fn parse_known_payload(kind: u8, body: &[u8]) -> Result<bool, String> {
    match kind {
        PAYLOAD_SA => {
            parse_proposals(body).map(|_| ())?;
            Ok(true)
        }
        PAYLOAD_KE => {
            parse_ke(body)?;
            Ok(true)
        }
        PAYLOAD_IDI | PAYLOAD_IDR => {
            Identification::parse(kind, body)?;
            Ok(true)
        }
        PAYLOAD_CERT => {
            parse_certificate(body)?;
            Ok(true)
        }
        PAYLOAD_CERTREQ => {
            parse_certificate_request(body)?;
            Ok(true)
        }
        PAYLOAD_AUTH => {
            if body.len() < 5 {
                return Err("truncated authentication payload".to_owned());
            }
            if body[0] == 0 {
                return Err("zero authentication method".to_owned());
            }
            Ok(true)
        }
        PAYLOAD_EAP => {
            parse_eap(body)?;
            Ok(true)
        }
        PAYLOAD_NONCE => {
            if !(16..=256).contains(&body.len()) {
                return Err("invalid nonce length".to_owned());
            }
            Ok(true)
        }
        PAYLOAD_NOTIFY => {
            parse_notify(body)?;
            Ok(true)
        }
        PAYLOAD_TSI | PAYLOAD_TSR => {
            parse_traffic_selectors(kind, body)?;
            Ok(true)
        }
        PAYLOAD_CP => {
            ConfigurationPayload::parse(body)?;
            Ok(true)
        }
        PAYLOAD_DELETE => {
            parse_delete(body)?;
            Ok(true)
        }
        PAYLOAD_VENDOR => Ok(true),
        _ => Ok(false),
    }
}

pub(crate) fn parse_ke(data: &[u8]) -> Result<(u16, &[u8]), String> {
    if data.len() < 5 {
        return Err("truncated key exchange payload".to_owned());
    }
    let group = u16::from_be_bytes([data[0], data[1]]);
    if group == 0 {
        return Err("zero key exchange group".to_owned());
    }
    Ok((group, &data[4..]))
}

#[derive(Clone, Debug)]
pub(crate) struct CertificatePayload {
    pub(crate) encoding: u8,
    pub(crate) data: Vec<u8>,
}

pub(crate) fn parse_certificate(body: &[u8]) -> Result<CertificatePayload, String> {
    if body.len() < 2 {
        return Err("truncated certificate payload".to_owned());
    }
    if body[0] == 0 {
        return Err("zero certificate encoding".to_owned());
    }
    Ok(CertificatePayload {
        encoding: body[0],
        data: body[1..].to_vec(),
    })
}

pub(crate) fn parse_certificate_request(body: &[u8]) -> Result<(), String> {
    if body.is_empty() {
        return Err("truncated certificate request payload".to_owned());
    }
    if body[0] == 0 {
        return Err("zero certificate request encoding".to_owned());
    }
    if matches!(body[0], 4 | 14) && !(body.len() - 1).is_multiple_of(20) {
        return Err(format!(
            "certificate request hash list length is not a multiple of 20: {}",
            body.len() - 1
        ));
    }
    Ok(())
}

pub(crate) fn certificate_payload(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + data.len());
    out.push(CERT_X509);
    out.extend_from_slice(data);
    out
}

pub(crate) fn certificate_request_payload(hashes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + hashes.len());
    out.push(CERT_X509);
    out.extend_from_slice(hashes);
    out
}

pub(crate) const EAP_CODE_REQUEST: u8 = 1;
pub(crate) const EAP_CODE_RESPONSE: u8 = 2;
pub(crate) const EAP_CODE_SUCCESS: u8 = 3;
pub(crate) const EAP_CODE_FAILURE: u8 = 4;

pub(crate) const EAP_TYPE_IDENTITY: u8 = 1;
pub(crate) const EAP_TYPE_NOTIFICATION: u8 = 2;
pub(crate) const EAP_TYPE_NAK: u8 = 3;
pub(crate) const EAP_TYPE_TLS: u8 = 13;
pub(crate) const EAP_TYPE_MSCHAPV2: u8 = 26;

pub(crate) const EAP_MAXIMUM_IDENTITY_LENGTH: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EAPPacket {
    pub(crate) code: u8,
    pub(crate) identifier: u8,
    pub(crate) packet_type: u8,
    pub(crate) type_data: Vec<u8>,
}

impl EAPPacket {
    pub(crate) fn request(identifier: u8, packet_type: u8, type_data: Vec<u8>) -> Self {
        Self {
            code: EAP_CODE_REQUEST,
            identifier,
            packet_type,
            type_data,
        }
    }

    pub(crate) fn response(identifier: u8, packet_type: u8, type_data: Vec<u8>) -> Self {
        Self {
            code: EAP_CODE_RESPONSE,
            identifier,
            packet_type,
            type_data,
        }
    }

    pub(crate) fn success(identifier: u8) -> Self {
        Self {
            code: EAP_CODE_SUCCESS,
            identifier,
            packet_type: 0,
            type_data: Vec::new(),
        }
    }

    pub(crate) fn failure(identifier: u8) -> Self {
        Self {
            code: EAP_CODE_FAILURE,
            identifier,
            packet_type: 0,
            type_data: Vec::new(),
        }
    }

    pub(crate) fn marshal(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + self.type_data.len());
        out.push(self.code);
        out.push(self.identifier);
        let length = 4 + usize::from(self.packet_type != 0) + self.type_data.len();
        out.extend_from_slice(&(length as u16).to_be_bytes());
        if self.packet_type != 0 {
            out.push(self.packet_type);
            out.extend_from_slice(&self.type_data);
        }
        out
    }
}

pub(crate) fn parse_eap(data: &[u8]) -> Result<EAPPacket, String> {
    if data.len() < 4 {
        return Err("truncated EAP packet".to_owned());
    }
    let declared = usize::from(u16::from_be_bytes([data[2], data[3]]));
    if declared != data.len() {
        return Err(format!(
            "EAP packet length mismatch: declared {declared}, actual {}",
            data.len()
        ));
    }
    match data[0] {
        1 | 2 => {
            if data.len() < 5 {
                return Err("EAP request/response has no type".to_owned());
            }
            if data[4] == 0 {
                return Err("EAP request or response has type zero".to_owned());
            }
            Ok(EAPPacket {
                code: data[0],
                identifier: data[1],
                packet_type: data[4],
                type_data: data[5..].to_vec(),
            })
        }
        3 | 4 => {
            if data.len() != 4 {
                return Err("EAP success/failure has trailing data".to_owned());
            }
            Ok(EAPPacket {
                code: data[0],
                identifier: data[1],
                packet_type: 0,
                type_data: Vec::new(),
            })
        }
        0 => Err("zero EAP code".to_owned()),
        code => Err(format!("unsupported EAP code: {code}")),
    }
}

pub(crate) fn signature_hash_notification() -> Vec<u8> {
    let mut data = Vec::with_capacity(8);
    for hash in [
        SIG_HASH_SHA256,
        SIG_HASH_SHA384,
        SIG_HASH_SHA512,
        SIG_HASH_IDENTITY,
    ] {
        data.extend_from_slice(&hash.to_be_bytes());
    }
    notify(NOTIFY_SIGNATURE_HASH_ALGORITHMS, &data)
}

pub(crate) fn parse_signature_hashes(notify: &Notify) -> Result<Vec<u16>, String> {
    if !notify.spi.is_empty() {
        return Err("signature hash algorithms notification has a protocol ID or SPI".to_owned());
    }
    let mut hashes = Vec::new();
    let (chunks, _) = notify.data.as_chunks::<2>();
    for chunk in chunks {
        let hash = u16::from_be_bytes(*chunk);
        if matches!(
            hash,
            SIG_HASH_SHA256 | SIG_HASH_SHA384 | SIG_HASH_SHA512 | SIG_HASH_IDENTITY
        ) && !hashes.contains(&hash)
        {
            hashes.push(hash);
        }
    }
    Ok(hashes)
}

#[derive(Clone, Debug)]
pub(crate) struct Notify {
    pub(crate) protocol_id: u8,
    pub(crate) spi: Vec<u8>,
    pub(crate) kind: u16,
    pub(crate) data: Vec<u8>,
}

pub(crate) fn parse_notify(data: &[u8]) -> Result<Notify, String> {
    if data.len() < 4 {
        return Err("truncated notification payload".to_owned());
    }
    let spi_len = data[1] as usize;
    if spi_len > data.len() - 4 {
        return Err("notification SPI exceeds payload length".to_owned());
    }
    let kind = u16::from_be_bytes([data[2], data[3]]);
    let payload = Notify {
        protocol_id: if spi_len == 0 { 0 } else { data[0] },
        spi: data[4..4 + spi_len].to_vec(),
        kind,
        data: data[4 + spi_len..].to_vec(),
    };
    let valid = match kind {
        NOTIFY_UNSUPPORTED_CRITICAL_PAYLOAD => payload.data.len() == 1,
        NOTIFY_INVALID_KE => payload.data.len() == 2,
        NOTIFY_NAT_SOURCE_IP | NOTIFY_NAT_DESTINATION_IP => payload.data.len() == 20,
        16390 => (1..=64).contains(&payload.data.len()),
        16401 => (8..=64).contains(&payload.data.len()),
        16397 => payload.data.len() == 4,
        16398 => payload.data.len() == 16,
        16431 => payload.data.len().is_multiple_of(2),
        NOTIFY_REKEY_SA => {
            payload.protocol_id == PROTO_ESP
                && payload.spi.len() == 4
                && !payload.spi.iter().all(|byte| *byte == 0)
                && payload.data.is_empty()
        }
        NOTIFY_ADDITIONAL_KEY_EXCHANGE => {
            payload.protocol_id == 0 && payload.spi.is_empty() && !payload.data.is_empty()
        }
        NOTIFY_INVALID_SYNTAX
        | NOTIFY_NO_PROPOSAL_CHOSEN
        | NOTIFY_AUTHENTICATION_FAILED
        | NOTIFY_NO_ADDITIONAL_SAS
        | NOTIFY_INTERNAL_ADDRESS_FAILURE
        | NOTIFY_FAILED_CP_REQUIRED
        | NOTIFY_TS_UNACCEPTABLE
        | NOTIFY_STATE_NOT_FOUND
        | NOTIFY_TEMPORARY_FAILURE
        | NOTIFY_CHILD_SA_NOT_FOUND
        | 40
        | 47
        | NOTIFY_INITIAL_CONTACT
        | 16391
        | NOTIFY_MOBIKE_SUPPORTED
        | 16399
        | 16400
        | 16402
        | NOTIFY_FRAGMENTATION_SUPPORTED
        | NOTIFY_INTERMEDIATE_SUPPORTED => payload.data.is_empty(),
        _ => true,
    };
    if !valid {
        return Err(format!("invalid notify data length for type {kind}"));
    }
    Ok(payload)
}

pub(crate) fn notify(kind: u16, data: &[u8]) -> Vec<u8> {
    notify_with(kind, 0, &[], data)
}

pub(crate) fn notify_with(kind: u16, protocol_id: u8, spi: &[u8], data: &[u8]) -> Vec<u8> {
    let spi_len = u8::try_from(spi.len()).unwrap_or(0);
    let mut out = Vec::with_capacity(4 + spi.len() + data.len());
    out.push(protocol_id);
    out.push(spi_len);
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(spi);
    out.extend_from_slice(data);
    out
}

pub(crate) fn parse_proposals(data: &[u8]) -> Result<Vec<Proposal>, String> {
    if data.is_empty() {
        return Err("security association has no proposals".to_owned());
    }
    let mut proposals = Vec::new();
    let mut remaining = data;
    while !remaining.is_empty() {
        if remaining.len() < 8 {
            return Err("truncated proposal header".to_owned());
        }
        let length = u16::from_be_bytes([remaining[2], remaining[3]]) as usize;
        if length < 8 || length > remaining.len() {
            return Err("invalid proposal length".to_owned());
        }
        let expected_marker = if length < remaining.len() { 2 } else { 0 };
        if remaining[0] != expected_marker {
            return Err("invalid proposal last marker".to_owned());
        }
        let spi_len = remaining[6] as usize;
        if 8 + spi_len > length {
            return Err("proposal SPI exceeds proposal length".to_owned());
        }
        let number = remaining[4];
        let protocol = remaining[5];
        if number == 0 {
            return Err("proposal number is zero".to_owned());
        }
        let spi = remaining[8..8 + spi_len].to_vec();
        validate_proposal_spi(protocol, &spi)?;
        let transform_count = remaining[7] as usize;
        if transform_count == 0 {
            return Err("proposal has no transforms".to_owned());
        }
        let transforms = parse_transforms(&remaining[8 + spi_len..length], transform_count)?;
        proposals.push(Proposal {
            number,
            protocol,
            spi,
            transforms,
        });
        remaining = &remaining[length..];
    }
    validate_proposal_numbers(&proposals, false)?;
    Ok(proposals)
}

pub(crate) fn validate_proposal_spi(protocol: u8, spi: &[u8]) -> Result<(), String> {
    match protocol {
        PROTO_IKE => {
            if !spi.is_empty() && spi.len() != 8 {
                return Err("IKE proposal SPI length is not 0 or 8".to_owned());
            }
            Ok(())
        }
        PROTO_ESP => {
            if spi.len() != 4 {
                return Err("ESP proposal SPI length is not 4".to_owned());
            }
            Ok(())
        }
        _ => Err("invalid proposal protocol ID".to_owned()),
    }
}

pub(crate) fn validate_proposal_numbers(
    proposals: &[Proposal],
    offered: bool,
) -> Result<(), String> {
    if proposals.is_empty() || proposals.len() > 255 {
        return Err("invalid security association proposal count".to_owned());
    }
    for (index, proposal) in proposals.iter().enumerate() {
        if proposal.number == 0 {
            return Err("proposal number is zero".to_owned());
        }
        if !offered && proposals.len() == 1 {
            continue;
        }
        if proposal.number as usize != index + 1 {
            return Err("non-consecutive proposal number".to_owned());
        }
    }
    Ok(())
}

fn parse_transforms(data: &[u8], count: usize) -> Result<Vec<Transform>, String> {
    let mut transforms = Vec::new();
    let mut remaining = data;
    while !remaining.is_empty() {
        if remaining.len() < 8 {
            return Err("truncated transform header".to_owned());
        }
        let length = u16::from_be_bytes([remaining[2], remaining[3]]) as usize;
        if length < 8 || length > remaining.len() {
            return Err("invalid transform length".to_owned());
        }
        let expected_marker = if length < remaining.len() { 3 } else { 0 };
        if remaining[0] != expected_marker {
            return Err("invalid transform last marker".to_owned());
        }
        let attributes = parse_transform_attributes(&remaining[8..length])?;
        transforms.push(Transform {
            kind: remaining[4],
            id: u16::from_be_bytes([remaining[6], remaining[7]]),
            attributes,
        });
        remaining = &remaining[length..];
    }
    if transforms.len() != count {
        return Err("transform count mismatch".to_owned());
    }
    Ok(transforms)
}

fn parse_transform_attributes(data: &[u8]) -> Result<Vec<TransformAttribute>, String> {
    let mut attributes: Vec<TransformAttribute> = Vec::new();
    let mut remaining = data;
    while !remaining.is_empty() {
        if remaining.len() < 4 {
            return Err("truncated transform attribute".to_owned());
        }
        let field = u16::from_be_bytes([remaining[0], remaining[1]]);
        let kind = field & 0x7fff;
        if attributes.iter().any(|attribute| attribute.kind == kind) {
            return Err("duplicate transform attribute type".to_owned());
        }
        if field & 0x8000 != 0 {
            attributes.push(TransformAttribute {
                kind,
                typed: true,
                value: remaining[2..4].to_vec(),
            });
            remaining = &remaining[4..];
        } else {
            if kind == 14 {
                return Err("key length transform attribute uses TLV format".to_owned());
            }
            let length = u16::from_be_bytes([remaining[2], remaining[3]]) as usize;
            if length > remaining.len() - 4 {
                return Err("truncated TLV transform attribute".to_owned());
            }
            attributes.push(TransformAttribute {
                kind,
                typed: false,
                value: remaining[4..4 + length].to_vec(),
            });
            remaining = &remaining[4 + length..];
        }
    }
    Ok(attributes)
}

pub(crate) fn marshal_proposals(proposals: &[Proposal]) -> Vec<u8> {
    let mut out = Vec::new();
    for (proposal_index, proposal) in proposals.iter().enumerate() {
        let start = out.len();
        let marker = if proposal_index + 1 < proposals.len() {
            2
        } else {
            0
        };
        out.extend_from_slice(&[
            marker,
            0,
            0,
            0,
            proposal.number,
            proposal.protocol,
            proposal.spi.len() as u8,
            proposal.transforms.len() as u8,
        ]);
        out.extend_from_slice(&proposal.spi);
        for (transform_index, transform) in proposal.transforms.iter().enumerate() {
            let transform_start = out.len();
            let marker = if transform_index + 1 < proposal.transforms.len() {
                3
            } else {
                0
            };
            out.extend_from_slice(&[marker, 0, 0, 0, transform.kind, 0]);
            out.extend_from_slice(&transform.id.to_be_bytes());
            for attribute in &transform.attributes {
                if attribute.typed {
                    out.extend_from_slice(&(attribute.kind | 0x8000).to_be_bytes());
                } else {
                    out.extend_from_slice(&attribute.kind.to_be_bytes());
                    out.extend_from_slice(&(attribute.value.len() as u16).to_be_bytes());
                }
                out.extend_from_slice(&attribute.value);
            }
            let transform_len = (out.len() - transform_start) as u16;
            out[transform_start + 2..transform_start + 4]
                .copy_from_slice(&transform_len.to_be_bytes());
        }
        let proposal_len = (out.len() - start) as u16;
        out[start + 2..start + 4].copy_from_slice(&proposal_len.to_be_bytes());
    }
    out
}

pub(crate) fn parse_traffic_selectors(
    kind: u8,
    data: &[u8],
) -> Result<Vec<TrafficSelector>, String> {
    if data.len() < 4 {
        return Err("truncated traffic selector payload".to_owned());
    }
    let count = data[0] as usize;
    if count == 0 {
        return Err("traffic selector count is zero".to_owned());
    }
    let mut selectors = Vec::new();
    let mut remaining = &data[4..];
    while !remaining.is_empty() {
        if remaining.len() < 8 {
            return Err("truncated traffic selector".to_owned());
        }
        let length = u16::from_be_bytes([remaining[2], remaining[3]]) as usize;
        if length < 8 || length > remaining.len() {
            return Err("invalid traffic selector length".to_owned());
        }
        let selector_kind = remaining[0];
        let address_len = match selector_kind {
            7 => 4,
            8 => 16,
            _ => return Err("unsupported traffic selector type".to_owned()),
        };
        if length != 8 + 2 * address_len {
            return Err("invalid traffic selector length for type".to_owned());
        }
        let start_port = u16::from_be_bytes([remaining[4], remaining[5]]);
        let end_port = u16::from_be_bytes([remaining[6], remaining[7]]);
        if start_port > end_port && !(start_port == u16::MAX && end_port == 0) {
            return Err("invalid traffic selector port range".to_owned());
        }
        if remaining[1] == 0 && (start_port != 0 || end_port != u16::MAX) {
            return Err("wildcard protocol requires full port range".to_owned());
        }
        let mut start = [0u8; 16];
        let mut end = [0u8; 16];
        start[..address_len].copy_from_slice(&remaining[8..8 + address_len]);
        end[..address_len].copy_from_slice(&remaining[8 + address_len..length]);
        if start[..address_len] > end[..address_len] {
            return Err("traffic selector start exceeds end".to_owned());
        }
        selectors.push(TrafficSelector {
            kind: selector_kind,
            protocol: remaining[1],
            start_port,
            end_port,
            start,
            end,
            address_len,
        });
        if selectors.len() > count {
            return Err("more traffic selectors than declared".to_owned());
        }
        remaining = &remaining[length..];
    }
    if selectors.len() != count {
        return Err("traffic selector count mismatch".to_owned());
    }
    let _ = kind;
    Ok(selectors)
}

pub(crate) fn marshal_traffic_selectors(kind: u8, selectors: &[TrafficSelector]) -> Vec<u8> {
    let mut out = vec![selectors.len() as u8, 0, 0, 0];
    for selector in selectors {
        selector.marshal(&mut out);
    }
    let _ = kind;
    out
}

pub(crate) fn marshal_delete(protocol: u8, spis: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + spis.len() * 4);
    out.push(protocol);
    out.push(if protocol == PROTO_ESP { 4 } else { 0 });
    out.extend_from_slice(&(spis.len() as u16).to_be_bytes());
    for spi in spis {
        out.extend_from_slice(&spi.to_be_bytes());
    }
    out
}

pub(crate) fn parse_delete(data: &[u8]) -> Result<(u8, Vec<u32>), String> {
    if data.len() < 4 {
        return Err("truncated delete payload".to_owned());
    }
    let protocol = data[0];
    let spi_len = data[1] as usize;
    let count = u16::from_be_bytes([data[2], data[3]]) as usize;
    match protocol {
        PROTO_IKE => {
            if spi_len != 0 || count != 0 {
                return Err("IKE delete payload has non-zero SPI size or count".to_owned());
            }
            Ok((protocol, Vec::new()))
        }
        PROTO_ESP => {
            if spi_len != 4 || count == 0 {
                return Err("ESP delete payload has invalid SPI size or count".to_owned());
            }
            if data.len() != 4 + 4 * count {
                return Err("delete payload length mismatch".to_owned());
            }
            let mut spis = Vec::with_capacity(count);
            for chunk in data[4..].as_chunks::<4>().0 {
                spis.push(u32::from_be_bytes(*chunk));
            }
            Ok((protocol, spis))
        }
        _ => Err("invalid delete protocol ID".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notify_without_spi_normalizes_protocol_id() {
        let parsed = parse_notify(&[17, 0, 0x40, 0x2f, 1, 2, 3, 4]).expect("notify");
        assert_eq!(parsed.protocol_id, 0);
        assert_eq!(parsed.spi, [] as [u8; 0]);
        assert_eq!(parsed.data, vec![1, 2, 3, 4]);
        let with_spi = parse_notify(&[1, 4, 0, 0, 9, 8, 7, 6]).expect("notify");
        assert_eq!(with_spi.protocol_id, 1);
        assert_eq!(with_spi.spi, vec![9, 8, 7, 6]);
        let encoded = notify(NOTIFY_SIGNATURE_HASH_ALGORITHMS, &[0, 2, 0, 3, 0, 2]);
        let parsed = parse_notify(&encoded).expect("signature hashes");
        assert_eq!(
            parse_signature_hashes(&parsed).expect("hashes"),
            vec![SIG_HASH_SHA256, SIG_HASH_SHA384]
        );
    }

    #[test]
    fn certificate_and_eap_payloads_validate_lengths() {
        assert_eq!(
            parse_certificate(&[4, 1, 2]).expect("certificate").encoding,
            CERT_X509
        );
        assert!(parse_certificate(&[4]).is_err());
        assert!(parse_certificate(&[0, 1]).is_err());
        assert!(parse_certificate_request(&[]).is_err());
        assert!(parse_certificate_request(&[0]).is_err());
        assert!(parse_certificate_request(&[4; 20]).is_err());
        assert!(parse_certificate_request(&[4; 21]).is_ok());
        assert!(parse_eap(&[3, 1, 0, 4]).is_ok());
        assert!(parse_eap(&[2, 1, 0, 4]).is_err());
        assert!(parse_eap(&[2, 1, 0, 5]).is_err());
        assert!(parse_eap(&[1, 1, 0, 4]).is_err());
        assert!(parse_eap(&[3, 1, 0, 5, 0]).is_err());
        assert!(parse_eap(&[0, 1, 0, 4]).is_err());
    }
}
