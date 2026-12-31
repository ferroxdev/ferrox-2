use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use boring::bn::BigNum;
use boring::ecdsa::EcdsaSig;
use boring::hash::MessageDigest;
use boring::pkey::{Id, PKey, Private, Public};
use boring::rsa::Padding;
use boring::sign::{RsaPssSaltlen, Signer, Verifier};
use boring::stack::Stack;
use boring::x509::store::{X509Store, X509StoreBuilder};
use boring::x509::{X509, X509StoreContext};
use sha1::{Digest as _, Sha1};
use sha2::{Sha256, Sha384, Sha512};
use x509_parser::extensions::GeneralName;
use x509_parser::pem::Pem;
use x509_parser::prelude::{FromDer as _, X509Name};

use crate::ikev2::wire::{
    AUTH_ECDSA_P256, AUTH_ECDSA_P384, AUTH_ECDSA_P521, AUTH_GENERIC, AUTH_RSA, CERT_X509,
    CertificatePayload, ID_ASN1_DN, ID_FQDN, ID_IPV4, ID_IPV6, ID_RFC822, Identification,
    SIG_HASH_IDENTITY, SIG_HASH_SHA256, SIG_HASH_SHA384, SIG_HASH_SHA512,
};
use crate::json::Json;

const OID_SHA256_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_SHA384_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
const OID_SHA512_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
const OID_RSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
const OID_ECDSA_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04];
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_MGF1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];
const OID_HASH_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_HASH_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_HASH_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
const OID_EKU_IPSEC_IKE: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x11];
const OID_EKU_IKE_INTERMEDIATE: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x08, 0x02, 0x02];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyUsageRole {
    Server,
    Client,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SignatureScheme {
    RsaPkcs1 { hash: u16 },
    RsaPss { hash: u16, salt: usize },
    Ecdsa { hash: u16 },
    Ed25519,
}

impl SignatureScheme {
    pub(crate) fn is_rsa(self) -> bool {
        matches!(self, Self::RsaPkcs1 { .. } | Self::RsaPss { .. })
    }

    pub(crate) fn is_pss(self) -> bool {
        matches!(self, Self::RsaPss { .. })
    }

    pub(crate) fn hash_id(self) -> u16 {
        match self {
            Self::RsaPkcs1 { hash } | Self::RsaPss { hash, .. } | Self::Ecdsa { hash } => hash,
            Self::Ed25519 => SIG_HASH_IDENTITY,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Curve {
    P256,
    P384,
    P521,
}

impl Curve {
    fn hash_id(self) -> u16 {
        match self {
            Self::P256 => SIG_HASH_SHA256,
            Self::P384 => SIG_HASH_SHA384,
            Self::P521 => SIG_HASH_SHA512,
        }
    }

    fn legacy_method(self) -> u8 {
        match self {
            Self::P256 => AUTH_ECDSA_P256,
            Self::P384 => AUTH_ECDSA_P384,
            Self::P521 => AUTH_ECDSA_P521,
        }
    }

    fn component_len(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
            Self::P521 => 66,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyKind {
    Rsa,
    Ecdsa(Curve),
    Ed25519,
    Unsupported,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Clone)]
struct CertInfo {
    spki: Vec<u8>,
    subject: Vec<u8>,
    subject_present: bool,
    dns_names: Vec<String>,
    ip_addresses: Vec<IpAddr>,
    email_addresses: Vec<String>,
    key_usage: Option<u16>,
    eku_present: bool,
    eku_any: bool,
    eku_server: bool,
    eku_client: bool,
    eku_other: Vec<Vec<u8>>,
    key: PKey<Public>,
    key_kind: KeyKind,
}

impl CertInfo {
    fn parse(der: &[u8]) -> Result<Self, String> {
        let (rest, certificate) = x509_parser::parse_x509_certificate(der)
            .map_err(|error| format!("parse certificate: {error}"))?;
        if !rest.is_empty() {
            return Err("trailing data after certificate".to_owned());
        }
        let subject = certificate.subject();
        if !valid_dn_name(subject) || !valid_dn_name(certificate.issuer()) {
            return Err("certificate contains an invalid distinguished name".to_owned());
        }
        let spki = certificate.public_key().raw.to_vec();
        let mut dns_names = Vec::new();
        let mut ip_addresses = Vec::new();
        let mut email_addresses = Vec::new();
        if let Some(san) = certificate
            .subject_alternative_name()
            .map_err(|error| format!("parse certificate subject alternative name: {error}"))?
        {
            for name in &san.value.general_names {
                match name {
                    GeneralName::DNSName(value) => dns_names.push((*value).to_owned()),
                    GeneralName::RFC822Name(value) => email_addresses.push((*value).to_owned()),
                    GeneralName::IPAddress(bytes) => {
                        ip_addresses.push(ip_from_slice(bytes).ok_or_else(|| {
                            "certificate contains an invalid IP subject alternative name".to_owned()
                        })?);
                    }
                    _ => {}
                }
            }
        }
        let key_usage = certificate
            .key_usage()
            .map_err(|error| format!("parse certificate key usage: {error}"))?
            .map(|usage| usage.value.flags);
        let extended_key_usage = certificate
            .extended_key_usage()
            .map_err(|error| format!("parse certificate extended key usage: {error}"))?;
        let (eku_any, eku_server, eku_client, eku_other, eku_present) = match extended_key_usage {
            Some(usage) => {
                let other: Vec<Vec<u8>> = usage
                    .value
                    .other
                    .iter()
                    .map(|oid| oid.as_bytes().to_vec())
                    .collect();
                let present = usage.value.any
                    || usage.value.server_auth
                    || usage.value.client_auth
                    || usage.value.code_signing
                    || usage.value.email_protection
                    || usage.value.time_stamping
                    || usage.value.ocsp_signing
                    || !other.is_empty();
                (
                    usage.value.any,
                    usage.value.server_auth,
                    usage.value.client_auth,
                    other,
                    present,
                )
            }
            None => (false, false, false, Vec::new(), false),
        };
        let key = X509::from_der(der)
            .map_err(|error| format!("parse certificate: {error}"))?
            .public_key()
            .map_err(|error| format!("read certificate public key: {error}"))?;
        let key_kind = key_kind(&key);
        Ok(Self {
            spki,
            subject: subject.as_raw().to_vec(),
            subject_present: subject.iter_attributes().next().is_some(),
            dns_names,
            ip_addresses,
            email_addresses,
            key_usage,
            eku_present,
            eku_any,
            eku_server,
            eku_client,
            eku_other,
            key,
            key_kind,
        })
    }

    fn allows_role(&self, role: KeyUsageRole) -> bool {
        !self.eku_present
            || self.eku_any
            || match role {
                KeyUsageRole::Server => self.eku_server,
                KeyUsageRole::Client => self.eku_client,
            }
    }

    fn allows_any(&self) -> bool {
        !self.eku_present || self.eku_any
    }

    fn allows_signatures(&self) -> bool {
        self.key_usage
            .is_none_or(|flags| flags == 0 || flags & 0x3 != 0)
    }
}

fn ip_from_slice(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => Some(IpAddr::V4(Ipv4Addr::new(
            bytes[0], bytes[1], bytes[2], bytes[3],
        ))),
        16 => Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?)).to_canonical()),
        _ => None,
    }
}

fn key_kind(key: &PKey<Public>) -> KeyKind {
    match key.id() {
        Id::RSA => KeyKind::Rsa,
        Id::EC => key
            .ec_key()
            .ok()
            .and_then(|key| key.group().curve_name())
            .and_then(|nid| {
                if nid == boring::nid::Nid::X9_62_PRIME256V1 {
                    Some(Curve::P256)
                } else if nid == boring::nid::Nid::SECP384R1 {
                    Some(Curve::P384)
                } else if nid == boring::nid::Nid::SECP521R1 {
                    Some(Curve::P521)
                } else {
                    None
                }
            })
            .map_or(KeyKind::Unsupported, KeyKind::Ecdsa),
        Id::ED25519 => KeyKind::Ed25519,
        _ => KeyKind::Unsupported,
    }
}

fn validate_signing_key(certificate: &CertInfo) -> Result<(), String> {
    if !certificate.allows_signatures() {
        return Err("certificate is not valid for digital signatures".to_owned());
    }
    match certificate.key_kind {
        KeyKind::Rsa if certificate.key.bits() < 2048 => {
            Err("RSA certificate key is smaller than 2048 bits".to_owned())
        }
        KeyKind::Rsa | KeyKind::Ecdsa(_) | KeyKind::Ed25519 => Ok(()),
        KeyKind::Unsupported => Err("unsupported certificate public key type".to_owned()),
    }
}

fn chain_permits_ike(chain: &[CertInfo], role: KeyUsageRole) -> bool {
    if chain
        .iter()
        .all(|certificate| certificate.allows_role(role))
    {
        return true;
    }
    [OID_EKU_IPSEC_IKE, OID_EKU_IKE_INTERMEDIATE]
        .iter()
        .any(|usage| {
            chain.iter().all(|certificate| {
                certificate.allows_any()
                    || certificate
                        .eku_other
                        .iter()
                        .any(|candidate| candidate.as_slice() == *usage)
            })
        })
}

#[derive(Clone)]
pub(crate) struct CertificateCredentials {
    leaf: CertInfo,
    chain: Vec<Vec<u8>>,
    key: PKey<Private>,
}

impl CertificateCredentials {
    pub(crate) fn chain(&self) -> &[Vec<u8>] {
        &self.chain
    }

    pub(crate) fn key_is_rsa(&self) -> bool {
        matches!(self.leaf.key_kind, KeyKind::Rsa)
    }

    pub(crate) fn key_is_ecdsa(&self) -> bool {
        matches!(self.leaf.key_kind, KeyKind::Ecdsa(_))
    }

    pub(crate) fn permits_tls_role(&self, role: KeyUsageRole) -> bool {
        self.leaf.allows_role(role)
    }

    pub(crate) fn key_pkcs8(&self) -> Result<Vec<u8>, String> {
        self.key
            .private_key_to_der_pkcs8()
            .map_err(|error| format!("encode certificate private key: {error}"))
    }

    pub(crate) fn local_identity(
        &self,
        configured: Option<&str>,
        requested: Option<&Identification>,
        kind: u8,
    ) -> Result<Identification, String> {
        build_certificate_local_identity(&self.leaf, configured, requested, kind)
    }

    pub(crate) fn sign(
        &self,
        signed_octets: &[u8],
        peer_hashes: &[u16],
        generic: bool,
        use_pss: bool,
    ) -> Result<(u8, Vec<u8>), String> {
        if !generic {
            return match self.leaf.key_kind {
                KeyKind::Rsa => {
                    let signature = sign_rsa_sha1(&self.key, signed_octets)?;
                    Ok((AUTH_RSA, signature))
                }
                KeyKind::Ecdsa(curve) => {
                    let der = sign_digest(&self.key, curve.hash_id(), signed_octets)?;
                    let signature = EcdsaSig::from_der(&der)
                        .map_err(|error| format!("parse ECDSA signature: {error}"))?;
                    let len = curve.component_len();
                    let mut raw = signature
                        .r()
                        .to_vec_padded(len)
                        .map_err(|error| format!("encode ECDSA signature: {error}"))?;
                    raw.extend(
                        signature
                            .s()
                            .to_vec_padded(len)
                            .map_err(|error| format!("encode ECDSA signature: {error}"))?,
                    );
                    Ok((curve.legacy_method(), raw))
                }
                KeyKind::Ed25519 | KeyKind::Unsupported => Err(
                    "legacy certificate authentication is only defined for RSA and ECDSA; Ed25519 requires RFC 7427"
                        .to_owned(),
                ),
            };
        }
        let scheme = select_scheme(self.leaf.key_kind, peer_hashes, use_pss)?;
        let signature = sign_scheme(&self.key, scheme, signed_octets)?;
        let identifier = marshal_algorithm_identifier(scheme)?;
        let identifier_len = u8::try_from(identifier.len())
            .map_err(|_| "signature algorithm identifier is too long".to_owned())?;
        let mut authentication = Vec::with_capacity(1 + identifier.len() + signature.len());
        authentication.push(identifier_len);
        authentication.extend_from_slice(&identifier);
        authentication.extend_from_slice(&signature);
        Ok((AUTH_GENERIC, authentication))
    }
}

#[derive(Clone)]
pub(crate) struct CertificateTrust {
    store: Arc<X509Store>,
    hashes: Vec<u8>,
}

impl CertificateTrust {
    pub(crate) fn request_hashes(&self) -> Vec<u8> {
        self.hashes.clone()
    }

    pub(crate) fn from_store(store: X509Store) -> Self {
        Self {
            store: Arc::new(store),
            hashes: Vec::new(),
        }
    }
}

pub(crate) fn load_trust(authority: Option<&[u8]>) -> Result<CertificateTrust, String> {
    if let Some(authority) = authority.filter(|bytes| !bytes.is_empty()) {
        let mut builder = X509StoreBuilder::new()
            .map_err(|error| format!("create certificate authority: {error}"))?;
        let mut seen = Vec::new();
        let mut hashes = Vec::new();
        for block in Pem::iter_from_buffer(authority) {
            let Ok(block) = block else {
                continue;
            };
            if block.label != "CERTIFICATE" {
                continue;
            }
            let info = CertInfo::parse(&block.contents)
                .map_err(|error| format!("parse certificate authority: {error}"))?;
            let certificate = X509::from_der(&block.contents)
                .map_err(|error| format!("parse certificate authority: {error}"))?;
            let _ = builder.add_cert(&certificate);
            let hash = Sha1::digest(&info.spki).to_vec();
            if !seen.contains(&hash) {
                seen.push(hash.clone());
                hashes.extend_from_slice(&hash);
            }
        }
        if seen.is_empty() {
            return Err("no certificate found in certificate authority".to_owned());
        }
        return Ok(CertificateTrust {
            store: Arc::new(builder.build()),
            hashes,
        });
    }
    let result = rustls_native_certs::load_native_certs();
    let mut builder = X509StoreBuilder::new()
        .map_err(|error| format!("create native certificate trust: {error}"))?;
    for certificate in result.certs {
        if let Ok(certificate) = X509::from_der(certificate.as_ref()) {
            let _ = builder.add_cert(&certificate);
        }
    }
    Ok(CertificateTrust {
        store: Arc::new(builder.build()),
        hashes: Vec::new(),
    })
}

pub(crate) fn load_credentials(
    certificate_pem: &[u8],
    key_pem: &[u8],
    role: KeyUsageRole,
) -> Result<CertificateCredentials, String> {
    load_credentials_inner(certificate_pem, key_pem, role, false)
}

pub(crate) fn load_tls_credentials(
    certificate_pem: &[u8],
    key_pem: &[u8],
    role: KeyUsageRole,
) -> Result<CertificateCredentials, String> {
    load_credentials_inner(certificate_pem, key_pem, role, true)
}

pub(crate) struct IssuedCertificate {
    pub(crate) not_before: i64,
    pub(crate) not_after: i64,
    pub(crate) hostnames: Vec<String>,
    pub(crate) ip_addresses: Vec<std::net::IpAddr>,
    pub(crate) key_is_rsa: bool,
    pub(crate) key_is_ecdsa: bool,
}

fn load_credentials_unchecked(
    certificate_pem: &[u8],
    key_pem: &[u8],
) -> Result<CertificateCredentials, String> {
    let mut chain = Vec::new();
    for block in Pem::iter_from_buffer(certificate_pem) {
        let Ok(block) = block else {
            continue;
        };
        if block.label == "CERTIFICATE" {
            chain.push(block.contents);
        }
    }
    if chain.is_empty() {
        return Err("certificate chain is empty".to_owned());
    }
    let mut key_der = None;
    for block in Pem::iter_from_buffer(key_pem) {
        let Ok(block) = block else {
            continue;
        };
        if block.label == "PRIVATE KEY" || block.label.ends_with(" PRIVATE KEY") {
            key_der = Some(block.contents);
            break;
        }
    }
    let Some(key_der) = key_der else {
        return Err("certificate private key is missing".to_owned());
    };
    let leaf = CertInfo::parse(&chain[0])?;
    let key = PKey::private_key_from_der(&key_der)
        .map_err(|error| format!("parse certificate private key: {error}"))?;
    if !leaf.key.public_eq(&key) {
        return Err("certificate private key does not match the leaf".to_owned());
    }
    validate_signing_key(&leaf)?;
    Ok(CertificateCredentials { leaf, chain, key })
}

fn load_credentials_inner(
    certificate_pem: &[u8],
    key_pem: &[u8],
    role: KeyUsageRole,
    tls: bool,
) -> Result<CertificateCredentials, String> {
    let credentials = load_credentials_unchecked(certificate_pem, key_pem)?;
    let permitted = if tls {
        credentials.leaf.allows_role(role)
    } else {
        chain_permits_ike(std::slice::from_ref(&credentials.leaf), role)
    };
    if !permitted {
        let message = if tls {
            match role {
                KeyUsageRole::Server => {
                    "certificate extended key usage does not permit TLS server authentication"
                        .to_owned()
                }
                KeyUsageRole::Client => {
                    "certificate extended key usage does not permit TLS client authentication"
                        .to_owned()
                }
            }
        } else {
            "certificate extended key usage does not permit IKE authentication".to_owned()
        };
        return Err(message);
    }
    Ok(credentials)
}

pub(crate) fn load_issued_credentials(
    certificate_pem: &[u8],
    key_pem: &[u8],
) -> Result<IssuedCertificate, String> {
    let credentials = load_credentials_unchecked(certificate_pem, key_pem)?;
    let (remaining, certificate) = x509_parser::parse_x509_certificate(&credentials.chain[0])
        .map_err(|error| format!("parse certificate: {error}"))?;
    if !remaining.is_empty() {
        return Err("trailing data after certificate".to_owned());
    }
    let validity = certificate.validity();
    let mut hostnames = credentials.leaf.dns_names.clone();
    if hostnames.is_empty()
        && let Some(common_name) = certificate
            .subject()
            .iter_common_name()
            .find_map(|attribute| attribute.as_str().ok())
    {
        hostnames.push(common_name.to_owned());
    }
    let key_is_rsa = credentials.key_is_rsa();
    let key_is_ecdsa = credentials.key_is_ecdsa();
    Ok(IssuedCertificate {
        not_before: validity.not_before.timestamp(),
        not_after: validity.not_after.timestamp(),
        hostnames,
        ip_addresses: credentials.leaf.ip_addresses.clone(),
        key_is_rsa,
        key_is_ecdsa,
    })
}

pub(crate) fn certificate_identity_from_der(
    der: &[u8],
    kind: u8,
) -> Result<Identification, String> {
    let leaf = CertInfo::parse(der)?;
    build_certificate_local_identity(&leaf, None, None, kind)
}

pub(crate) fn config_material(
    settings: &Json,
    inline_names: &[&str],
    path_names: &[&str],
    label: &str,
) -> Result<Option<Vec<u8>>, String> {
    let mut inline = None;
    for name in inline_names {
        if let Some(value) = settings.get(name)
            && !matches!(value, Json::Null)
        {
            inline = match value {
                Json::Str(text) => Some(text.as_bytes().to_vec()),
                Json::Arr(values) => {
                    let mut text = Vec::new();
                    for (index, value) in values.iter().enumerate() {
                        let Some(value) = value.as_str() else {
                            return Err(format!("IKEv2: {name} contains a non-string"));
                        };
                        if index != 0 {
                            text.push(b'\n');
                        }
                        text.extend_from_slice(value.as_bytes());
                    }
                    if values.is_empty() { None } else { Some(text) }
                }
                _ => return Err(format!("IKEv2: {name} is not a string or string array")),
            };
            break;
        }
    }
    let mut path = None;
    for name in path_names {
        if let Some(value) = settings.get(name)
            && !matches!(value, Json::Null)
        {
            let Json::Str(text) = value else {
                return Err(format!("IKEv2: {name} is not a string"));
            };
            if !text.is_empty() {
                path = Some((name, text));
            }
            break;
        }
    }
    if inline.is_some() && path.is_some() {
        return Err(format!(
            "IKEv2: {label} and {label}_path are mutually exclusive"
        ));
    }
    if let Some((_, path)) = path {
        let content = crate::config::read_cert_file(path)
            .ok_or_else(|| format!("IKEv2: read {label}: `{path}`"))?;
        if content.is_empty() {
            return Err(format!("IKEv2: empty {label}: {path}"));
        }
        return Ok(Some(content));
    }
    Ok(inline)
}

#[derive(Clone)]
pub(crate) struct VerifiedCertificate {
    leaf: CertInfo,
}

impl VerifiedCertificate {
    pub(crate) fn verify_authentication(
        &self,
        signed_octets: &[u8],
        method: u8,
        data: &[u8],
        generic: bool,
    ) -> Result<Option<SignatureScheme>, String> {
        verify_certificate_authentication(&self.leaf, signed_octets, method, data, generic)
    }
}

fn verify_certificate_authentication(
    certificate: &CertInfo,
    signed_octets: &[u8],
    method: u8,
    data: &[u8],
    generic: bool,
) -> Result<Option<SignatureScheme>, String> {
    if generic && method != AUTH_GENERIC {
        return Err(
            "peer downgraded from negotiated generic digital signature authentication".to_owned(),
        );
    }
    match method {
        AUTH_GENERIC => {
            if !generic {
                return Err(
                    "generic digital signature authentication was not negotiated in both directions"
                        .to_owned(),
                );
            }
            if data.len() < 3 || data[0] == 0 || usize::from(data[0]) >= data.len() - 1 {
                return Err("truncated generic digital signature authentication data".to_owned());
            }
            let identifier_end = 1 + usize::from(data[0]);
            let scheme = parse_algorithm_identifier(&data[1..identifier_end])?;
            verify_scheme(certificate, scheme, signed_octets, &data[identifier_end..])
                .map_err(|error| format!("verify certificate authentication signature: {error}"))?;
            Ok(Some(scheme))
        }
        AUTH_RSA => {
            if !matches!(certificate.key_kind, KeyKind::Rsa) {
                return Err("legacy RSA authentication used with a non-RSA certificate".to_owned());
            }
            let mut verifier =
                Verifier::new(MessageDigest::sha1(), &certificate.key).map_err(|error| {
                    format!("verify legacy RSA certificate authentication signature: {error}")
                })?;
            verifier.set_rsa_padding(Padding::PKCS1).map_err(|error| {
                format!("verify legacy RSA certificate authentication signature: {error}")
            })?;
            verifier.update(signed_octets).map_err(|error| {
                format!("verify legacy RSA certificate authentication signature: {error}")
            })?;
            let valid = verifier.verify(data).map_err(|error| {
                format!("verify legacy RSA certificate authentication signature: {error}")
            })?;
            if !valid {
                return Err("invalid legacy RSA certificate authentication signature".to_owned());
            }
            Ok(None)
        }
        AUTH_ECDSA_P256 | AUTH_ECDSA_P384 | AUTH_ECDSA_P521 => {
            let KeyKind::Ecdsa(curve) = certificate.key_kind else {
                return Err(
                    "legacy ECDSA authentication used with a non-ECDSA certificate".to_owned(),
                );
            };
            if method != curve.legacy_method() {
                return Err(
                    "legacy ECDSA authentication method does not match the certificate curve"
                        .to_owned(),
                );
            }
            let len = curve.component_len();
            if data.len() != 2 * len {
                return Err(format!(
                    "invalid legacy ECDSA signature length: {}",
                    data.len()
                ));
            }
            let r = BigNum::from_slice(&data[..len])
                .map_err(|error| format!("decode legacy ECDSA signature: {error}"))?;
            let s = BigNum::from_slice(&data[len..])
                .map_err(|error| format!("decode legacy ECDSA signature: {error}"))?;
            let signature = EcdsaSig::from_private_components(r, s)
                .map_err(|error| format!("decode legacy ECDSA signature: {error}"))?;
            let digest = hash_bytes(curve.hash_id(), signed_octets)?;
            let key = certificate
                .key
                .ec_key()
                .map_err(|error| format!("read ECDSA certificate key: {error}"))?;
            let valid = signature.verify(&digest, &key).map_err(|error| {
                format!("verify legacy ECDSA certificate authentication signature: {error}")
            })?;
            if !valid {
                return Err("invalid legacy ECDSA certificate authentication signature".to_owned());
            }
            Ok(None)
        }
        _ => Err(format!(
            "unsupported certificate authentication method: {method}"
        )),
    }
}

fn select_scheme(
    key_kind: KeyKind,
    peer_hashes: &[u16],
    use_pss: bool,
) -> Result<SignatureScheme, String> {
    let preferred: &[u16] = match key_kind {
        KeyKind::Rsa => &[SIG_HASH_SHA256, SIG_HASH_SHA384, SIG_HASH_SHA512],
        KeyKind::Ecdsa(curve) => match curve {
            Curve::P256 => &[SIG_HASH_SHA256, SIG_HASH_SHA384, SIG_HASH_SHA512],
            Curve::P384 => &[SIG_HASH_SHA384, SIG_HASH_SHA256, SIG_HASH_SHA512],
            Curve::P521 => &[SIG_HASH_SHA512, SIG_HASH_SHA256, SIG_HASH_SHA384],
        },
        KeyKind::Ed25519 => &[SIG_HASH_IDENTITY],
        KeyKind::Unsupported => return Err("unsupported certificate public key type".to_owned()),
    };
    for &hash in preferred {
        if !peer_hashes.contains(&hash) {
            continue;
        }
        match key_kind {
            KeyKind::Rsa if use_pss => {
                return Ok(SignatureScheme::RsaPss {
                    hash,
                    salt: hash_len(hash)?,
                });
            }
            KeyKind::Rsa => return Ok(SignatureScheme::RsaPkcs1 { hash }),
            KeyKind::Ecdsa(_) => return Ok(SignatureScheme::Ecdsa { hash }),
            KeyKind::Ed25519 => return Ok(SignatureScheme::Ed25519),
            KeyKind::Unsupported => {}
        }
    }
    Err(format!(
        "peer offered no supported signature hash for {} authentication",
        key_kind_name(key_kind)
    ))
}

fn key_kind_name(key_kind: KeyKind) -> &'static str {
    match key_kind {
        KeyKind::Rsa => "RSA",
        KeyKind::Ecdsa(_) => "ECDSA",
        KeyKind::Ed25519 => "Ed25519",
        KeyKind::Unsupported => "unsupported",
    }
}

fn hash_len(hash: u16) -> Result<usize, String> {
    match hash {
        SIG_HASH_SHA256 => Ok(32),
        SIG_HASH_SHA384 => Ok(48),
        SIG_HASH_SHA512 => Ok(64),
        _ => Err(format!("unsupported signature hash: {hash}")),
    }
}

fn digest(hash: u16) -> Result<MessageDigest, String> {
    match hash {
        SIG_HASH_SHA256 => Ok(MessageDigest::sha256()),
        SIG_HASH_SHA384 => Ok(MessageDigest::sha384()),
        SIG_HASH_SHA512 => Ok(MessageDigest::sha512()),
        _ => Err(format!("unsupported signature hash: {hash}")),
    }
}

fn hash_bytes(hash: u16, data: &[u8]) -> Result<Vec<u8>, String> {
    match hash {
        SIG_HASH_SHA256 => Ok(Sha256::digest(data).to_vec()),
        SIG_HASH_SHA384 => Ok(Sha384::digest(data).to_vec()),
        SIG_HASH_SHA512 => Ok(Sha512::digest(data).to_vec()),
        _ => Err(format!("unsupported signature hash: {hash}")),
    }
}

fn sign_rsa_sha1(key: &PKey<Private>, data: &[u8]) -> Result<Vec<u8>, String> {
    let mut signer = Signer::new(MessageDigest::sha1(), key)
        .map_err(|error| format!("sign certificate authentication: {error}"))?;
    signer
        .set_rsa_padding(Padding::PKCS1)
        .map_err(|error| format!("sign certificate authentication: {error}"))?;
    signer
        .update(data)
        .map_err(|error| format!("sign certificate authentication: {error}"))?;
    signer
        .sign_to_vec()
        .map_err(|error| format!("sign certificate authentication: {error}"))
}

fn sign_digest(key: &PKey<Private>, hash: u16, data: &[u8]) -> Result<Vec<u8>, String> {
    let mut signer = Signer::new(digest(hash)?, key)
        .map_err(|error| format!("sign certificate authentication: {error}"))?;
    signer
        .update(data)
        .map_err(|error| format!("sign certificate authentication: {error}"))?;
    signer
        .sign_to_vec()
        .map_err(|error| format!("sign certificate authentication: {error}"))
}

fn pss_salt_len(salt: usize) -> Result<RsaPssSaltlen, String> {
    i32::try_from(salt)
        .map(RsaPssSaltlen::custom)
        .map_err(|_| "RSA-PSS salt length is too large".to_owned())
}

fn sign_scheme(
    key: &PKey<Private>,
    scheme: SignatureScheme,
    data: &[u8],
) -> Result<Vec<u8>, String> {
    match scheme {
        SignatureScheme::RsaPkcs1 { hash } => {
            let md = digest(hash)?;
            let mut signer = Signer::new(md, key)
                .map_err(|error| format!("sign certificate authentication: {error}"))?;
            signer
                .set_rsa_padding(Padding::PKCS1)
                .map_err(|error| format!("sign certificate authentication: {error}"))?;
            signer
                .update(data)
                .map_err(|error| format!("sign certificate authentication: {error}"))?;
            signer
                .sign_to_vec()
                .map_err(|error| format!("sign certificate authentication: {error}"))
        }
        SignatureScheme::RsaPss { hash, salt } => {
            let md = digest(hash)?;
            let mut signer = Signer::new(md, key)
                .map_err(|error| format!("sign certificate authentication: {error}"))?;
            signer
                .set_rsa_padding(Padding::PKCS1_PSS)
                .map_err(|error| format!("sign certificate authentication: {error}"))?;
            signer
                .set_rsa_pss_saltlen(pss_salt_len(salt)?)
                .map_err(|error| format!("sign certificate authentication: {error}"))?;
            signer
                .set_rsa_mgf1_md(md)
                .map_err(|error| format!("sign certificate authentication: {error}"))?;
            signer
                .update(data)
                .map_err(|error| format!("sign certificate authentication: {error}"))?;
            signer
                .sign_to_vec()
                .map_err(|error| format!("sign certificate authentication: {error}"))
        }
        SignatureScheme::Ecdsa { hash } => sign_digest(key, hash, data),
        SignatureScheme::Ed25519 => {
            let mut signer = Signer::new_without_digest(key)
                .map_err(|error| format!("sign certificate authentication: {error}"))?;
            signer
                .sign_oneshot_to_vec(data)
                .map_err(|error| format!("sign certificate authentication: {error}"))
        }
    }
}

fn verify_scheme(
    certificate: &CertInfo,
    scheme: SignatureScheme,
    data: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    match scheme {
        SignatureScheme::RsaPkcs1 { hash } => {
            if !matches!(certificate.key_kind, KeyKind::Rsa) {
                return Err("RSA signature used with a non-RSA certificate".to_owned());
            }
            let mut verifier = Verifier::new(digest(hash)?, &certificate.key)
                .map_err(|error| format!("prepare RSA signature verification: {error}"))?;
            verifier
                .set_rsa_padding(Padding::PKCS1)
                .map_err(|error| format!("prepare RSA signature verification: {error}"))?;
            verifier
                .update(data)
                .map_err(|error| format!("verify certificate authentication signature: {error}"))?;
            let valid = verifier
                .verify(signature)
                .map_err(|error| format!("verify certificate authentication signature: {error}"))?;
            if valid {
                Ok(())
            } else {
                Err("invalid RSA certificate authentication signature".to_owned())
            }
        }
        SignatureScheme::RsaPss { hash, salt } => {
            if !matches!(certificate.key_kind, KeyKind::Rsa) {
                return Err("RSA signature used with a non-RSA certificate".to_owned());
            }
            let md = digest(hash)?;
            let mut verifier = Verifier::new(md, &certificate.key)
                .map_err(|error| format!("prepare RSA signature verification: {error}"))?;
            verifier
                .set_rsa_padding(Padding::PKCS1_PSS)
                .map_err(|error| format!("prepare RSA signature verification: {error}"))?;
            verifier
                .set_rsa_pss_saltlen(pss_salt_len(salt)?)
                .map_err(|error| format!("prepare RSA signature verification: {error}"))?;
            verifier
                .set_rsa_mgf1_md(md)
                .map_err(|error| format!("prepare RSA signature verification: {error}"))?;
            verifier
                .update(data)
                .map_err(|error| format!("verify certificate authentication signature: {error}"))?;
            let valid = verifier
                .verify(signature)
                .map_err(|error| format!("verify certificate authentication signature: {error}"))?;
            if valid {
                Ok(())
            } else {
                Err("invalid RSA certificate authentication signature".to_owned())
            }
        }
        SignatureScheme::Ecdsa { hash } => {
            if !matches!(certificate.key_kind, KeyKind::Ecdsa(_)) {
                return Err("ECDSA signature used with a non-ECDSA certificate".to_owned());
            }
            let mut verifier = Verifier::new(digest(hash)?, &certificate.key)
                .map_err(|error| format!("prepare ECDSA signature verification: {error}"))?;
            verifier
                .update(data)
                .map_err(|error| format!("verify certificate authentication signature: {error}"))?;
            let valid = verifier
                .verify(signature)
                .map_err(|error| format!("verify certificate authentication signature: {error}"))?;
            if valid {
                Ok(())
            } else {
                Err("invalid ECDSA certificate authentication signature".to_owned())
            }
        }
        SignatureScheme::Ed25519 => {
            if !matches!(certificate.key_kind, KeyKind::Ed25519) {
                return Err("Ed25519 signature used with a non-Ed25519 certificate".to_owned());
            }
            let mut verifier = Verifier::new_without_digest(&certificate.key)
                .map_err(|error| format!("prepare Ed25519 signature verification: {error}"))?;
            let valid = verifier
                .verify_oneshot(signature, data)
                .map_err(|error| format!("verify certificate authentication signature: {error}"))?;
            if valid {
                Ok(())
            } else {
                Err("invalid Ed25519 certificate authentication signature".to_owned())
            }
        }
    }
}

fn der_len(length: usize) -> Vec<u8> {
    if length < 128 {
        return vec![length as u8];
    }
    let bytes = length.to_be_bytes();
    let start = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len() - 1);
    let mut out = Vec::with_capacity(1 + bytes.len() - start);
    out.push(0x80 | (bytes.len() - start) as u8);
    out.extend_from_slice(&bytes[start..]);
    out
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 3 + content.len());
    out.push(tag);
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn der_sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut content = Vec::new();
    for part in parts {
        content.extend_from_slice(part);
    }
    der_tlv(0x30, &content)
}

fn der_oid(oid: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid)
}

fn der_integer(value: usize) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let start = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len() - 1);
    let mut content = Vec::new();
    if bytes[start] & 0x80 != 0 {
        content.push(0);
    }
    content.extend_from_slice(&bytes[start..]);
    der_tlv(0x02, &content)
}

fn algorithm_identifier(oid: &[u8], parameters: Option<Vec<u8>>) -> Vec<u8> {
    let mut parts = vec![der_oid(oid)];
    if let Some(parameters) = parameters {
        parts.push(parameters);
    }
    der_sequence(&parts)
}

fn marshal_algorithm_identifier(scheme: SignatureScheme) -> Result<Vec<u8>, String> {
    match scheme {
        SignatureScheme::RsaPkcs1 { hash } => {
            let oid = match hash {
                SIG_HASH_SHA256 => OID_SHA256_RSA,
                SIG_HASH_SHA384 => OID_SHA384_RSA,
                SIG_HASH_SHA512 => OID_SHA512_RSA,
                _ => return Err(format!("unsupported RSA signature hash: {hash}")),
            };
            Ok(algorithm_identifier(oid, Some(der_tlv(0x05, &[]))))
        }
        SignatureScheme::RsaPss { hash, .. } => {
            let hash_oid = match hash {
                SIG_HASH_SHA256 => OID_HASH_SHA256,
                SIG_HASH_SHA384 => OID_HASH_SHA384,
                SIG_HASH_SHA512 => OID_HASH_SHA512,
                _ => return Err(format!("unsupported RSA-PSS hash: {hash}")),
            };
            let hash_identifier = algorithm_identifier(hash_oid, Some(der_tlv(0x05, &[])));
            let mgf_identifier = algorithm_identifier(OID_MGF1, Some(hash_identifier.clone()));
            let parameters = der_sequence(&[
                der_tlv(0xa0, &hash_identifier),
                der_tlv(0xa1, &mgf_identifier),
                der_tlv(0xa2, &der_integer(hash_len(hash)?)),
            ]);
            Ok(algorithm_identifier(OID_RSA_PSS, Some(parameters)))
        }
        SignatureScheme::Ecdsa { hash } => {
            let oid = match hash {
                SIG_HASH_SHA256 => OID_ECDSA_SHA256,
                SIG_HASH_SHA384 => OID_ECDSA_SHA384,
                SIG_HASH_SHA512 => OID_ECDSA_SHA512,
                _ => return Err(format!("unsupported ECDSA signature hash: {hash}")),
            };
            Ok(algorithm_identifier(oid, None))
        }
        SignatureScheme::Ed25519 => Ok(algorithm_identifier(OID_ED25519, None)),
    }
}

fn take_tlv(data: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    let (&tag, rest) = data.split_first().ok_or("truncated ASN.1 value")?;
    let (&length_byte, rest) = rest.split_first().ok_or("truncated ASN.1 length")?;
    let (length, rest) = if length_byte & 0x80 == 0 {
        (usize::from(length_byte), rest)
    } else {
        let count = usize::from(length_byte & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return Err("invalid ASN.1 length".to_owned());
        }
        if rest[0] == 0 {
            return Err("invalid ASN.1 length".to_owned());
        }
        let mut length = 0usize;
        for byte in &rest[..count] {
            length = (length << 8) | usize::from(*byte);
        }
        if length < 128 {
            return Err("invalid ASN.1 length".to_owned());
        }
        (length, &rest[count..])
    };
    if rest.len() < length {
        return Err("truncated ASN.1 value".to_owned());
    }
    Ok((tag, &rest[..length], &rest[length..]))
}

struct AlgorithmIdentifier<'a> {
    oid: &'a [u8],
    parameters: Option<(u8, &'a [u8])>,
}

fn parse_algorithm_identifier_value(data: &[u8]) -> Result<AlgorithmIdentifier<'_>, String> {
    let (tag, content, rest) = take_tlv(data)?;
    if tag != 0x30 || !rest.is_empty() {
        return Err("invalid signature AlgorithmIdentifier".to_owned());
    }
    let (tag, oid, rest) = take_tlv(content)?;
    if tag != 0x06 || oid.is_empty() {
        return Err("invalid signature AlgorithmIdentifier".to_owned());
    }
    let parameters = if rest.is_empty() {
        None
    } else {
        let (tag, value, trailing) = take_tlv(rest)?;
        if !trailing.is_empty() {
            return Err("trailing data after signature AlgorithmIdentifier".to_owned());
        }
        Some((tag, value))
    };
    Ok(AlgorithmIdentifier { oid, parameters })
}

fn parameters_are_absent_or_null(identifier: &AlgorithmIdentifier<'_>) -> bool {
    match identifier.parameters {
        None => true,
        Some((0x05, value)) => value.is_empty(),
        _ => false,
    }
}

fn signature_hash_from_identifier(identifier: &AlgorithmIdentifier<'_>) -> Result<u16, String> {
    if identifier.oid.is_empty() {
        return Err("RSASSA-PSS with default SHA-1 hash is not supported".to_owned());
    }
    if !parameters_are_absent_or_null(identifier) {
        return Err("unexpected RSASSA-PSS hash parameters".to_owned());
    }
    match identifier.oid {
        OID_HASH_SHA256 => Ok(SIG_HASH_SHA256),
        OID_HASH_SHA384 => Ok(SIG_HASH_SHA384),
        OID_HASH_SHA512 => Ok(SIG_HASH_SHA512),
        _ => Err("unsupported RSASSA-PSS hash algorithm".to_owned()),
    }
}

fn parse_integer_field(data: &[u8]) -> Result<usize, String> {
    let (tag, content, trailing) =
        take_tlv(data).map_err(|_| "invalid RSASSA-PSS integer".to_owned())?;
    if tag != 0x02 || !trailing.is_empty() || content.is_empty() {
        return Err("invalid RSASSA-PSS integer".to_owned());
    }
    if content.len() > 1 && content[0] == 0 && content[1] & 0x80 == 0 {
        return Err("invalid RSASSA-PSS integer".to_owned());
    }
    if content[0] & 0x80 != 0 {
        return Err("negative RSASSA-PSS salt length".to_owned());
    }
    let mut value = 0usize;
    for &byte in content {
        value = value
            .checked_mul(256)
            .and_then(|value| value.checked_add(usize::from(byte)))
            .ok_or_else(|| "RSASSA-PSS integer is too large".to_owned())?;
    }
    Ok(value)
}

fn parse_rsa_pss_parameters(content: &[u8]) -> Result<SignatureScheme, String> {
    let mut rest = content;
    let mut hash = None;
    let mut mgf_hash = None;
    let mut salt = None;
    let mut last_index: Option<usize> = None;
    while !rest.is_empty() {
        let (tag, value, trailing) =
            take_tlv(rest).map_err(|_| "parse RSASSA-PSS parameters: invalid data".to_owned())?;
        rest = trailing;
        let index = match tag {
            0xa0 => 0,
            0xa1 => 1,
            0xa2 => 2,
            0xa3 => 3,
            _ => return Err("parse RSASSA-PSS parameters: invalid field".to_owned()),
        };
        if last_index.is_some_and(|last| index <= last) {
            return Err("parse RSASSA-PSS parameters: invalid field order".to_owned());
        }
        last_index = Some(index);
        match index {
            0 => {
                let identifier = parse_algorithm_identifier_value(value)
                    .map_err(|_| "parse RSASSA-PSS parameters: invalid hash".to_owned())?;
                hash = Some(signature_hash_from_identifier(&identifier)?);
            }
            1 => {
                let identifier = parse_algorithm_identifier_value(value)
                    .map_err(|_| "invalid RSASSA-PSS MGF1 parameters".to_owned())?;
                if identifier.oid != OID_MGF1 {
                    return Err("unsupported RSASSA-PSS mask generation function".to_owned());
                }
                let Some((0x30, parameters)) = identifier.parameters else {
                    return Err("invalid RSASSA-PSS MGF1 parameters".to_owned());
                };
                let encoded = der_tlv(0x30, parameters);
                let identifier = parse_algorithm_identifier_value(&encoded)
                    .map_err(|_| "invalid RSASSA-PSS MGF1 parameters".to_owned())?;
                mgf_hash = Some(signature_hash_from_identifier(&identifier)?);
            }
            2 => salt = Some(parse_integer_field(value)?),
            3 => {
                let trailer = parse_integer_field(value)?;
                if trailer != 1 {
                    return Err("unsupported RSASSA-PSS trailer field".to_owned());
                }
            }
            _ => {}
        }
    }
    let hash = hash.ok_or("RSASSA-PSS with default SHA-1 hash is not supported")?;
    let Some(mgf_hash) = mgf_hash else {
        return Err("unsupported RSASSA-PSS mask generation function".to_owned());
    };
    if mgf_hash != hash {
        return Err("RSASSA-PSS MGF1 hash differs from the message hash".to_owned());
    }
    Ok(SignatureScheme::RsaPss {
        hash,
        salt: salt.unwrap_or(20),
    })
}

fn parse_algorithm_identifier(data: &[u8]) -> Result<SignatureScheme, String> {
    let identifier = parse_algorithm_identifier_value(data)?;
    if identifier.oid != OID_RSA_PSS {
        if !parameters_are_absent_or_null(&identifier) {
            return Err("unexpected signature algorithm parameters".to_owned());
        }
        return match identifier.oid {
            OID_SHA256_RSA => Ok(SignatureScheme::RsaPkcs1 {
                hash: SIG_HASH_SHA256,
            }),
            OID_SHA384_RSA => Ok(SignatureScheme::RsaPkcs1 {
                hash: SIG_HASH_SHA384,
            }),
            OID_SHA512_RSA => Ok(SignatureScheme::RsaPkcs1 {
                hash: SIG_HASH_SHA512,
            }),
            OID_ECDSA_SHA256 => Ok(SignatureScheme::Ecdsa {
                hash: SIG_HASH_SHA256,
            }),
            OID_ECDSA_SHA384 => Ok(SignatureScheme::Ecdsa {
                hash: SIG_HASH_SHA384,
            }),
            OID_ECDSA_SHA512 => Ok(SignatureScheme::Ecdsa {
                hash: SIG_HASH_SHA512,
            }),
            OID_ED25519 => Ok(SignatureScheme::Ed25519),
            _ => Err("unsupported signature algorithm".to_owned()),
        };
    }
    let Some((0x30, parameters)) = identifier.parameters else {
        return Err("parse RSASSA-PSS parameters: invalid data".to_owned());
    };
    parse_rsa_pss_parameters(parameters)
}

#[allow(clippy::too_many_lines)]
fn host_name_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.to_ascii_lowercase();
    let host = host.to_ascii_lowercase();
    let host = host.strip_suffix('.').unwrap_or(&host);
    if pattern.is_empty() || host.is_empty() {
        return false;
    }
    let pattern_parts: Vec<&str> = pattern.split('.').collect();
    let host_parts: Vec<&str> = host.split('.').collect();
    if pattern_parts.len() != host_parts.len() {
        return false;
    }
    pattern_parts
        .iter()
        .zip(&host_parts)
        .enumerate()
        .all(|(index, (pattern, host))| (index == 0 && *pattern == "*") || *pattern == *host)
}

fn valid_hostname(host: &str, pattern: bool) -> bool {
    let host = if pattern {
        host
    } else {
        host.strip_suffix('.').unwrap_or(host)
    };
    if host.is_empty() || host == "*" {
        return false;
    }
    for (index, label) in host.split('.').enumerate() {
        if label.is_empty() {
            return false;
        }
        if pattern && index == 0 && label == "*" {
            continue;
        }
        for (position, character) in label.chars().enumerate() {
            if character.is_ascii_alphanumeric()
                || character == '_'
                || (character == '-' && position != 0)
            {
                continue;
            }
            return false;
        }
    }
    true
}

fn match_exactly(pattern: &str, host: &str) -> bool {
    if pattern.is_empty() || pattern == "." || host.is_empty() || host == "." {
        return false;
    }
    pattern.eq_ignore_ascii_case(host)
}

fn parse_host_ip(text: &str) -> Option<IpAddr> {
    if let Ok(address) = text.parse::<IpAddr>() {
        return Some(address.to_canonical());
    }
    let (address, zone) = text.split_once('%')?;
    if zone.is_empty() {
        return None;
    }
    let Ok(address) = address.parse::<IpAddr>() else {
        return None;
    };
    if address.is_ipv4() {
        return None;
    }
    Some(address.to_canonical())
}

fn verify_hostname(certificate: &CertInfo, name: &str) -> Result<(), String> {
    let candidate_ip = if name.len() >= 3 && name.starts_with('[') && name.ends_with(']') {
        &name[1..name.len() - 1]
    } else {
        name
    };
    if let Some(address) = parse_host_ip(candidate_ip) {
        if certificate.ip_addresses.contains(&address) {
            return Ok(());
        }
        return Err(format!(
            "certificate does not match IP address {candidate_ip}"
        ));
    }
    let candidate = name.to_ascii_lowercase();
    let valid_candidate = valid_hostname(&candidate, false);
    for pattern in &certificate.dns_names {
        if valid_candidate && valid_hostname(pattern, true) {
            if host_name_matches(pattern, &candidate) {
                return Ok(());
            }
        } else if match_exactly(pattern, &candidate) {
            return Ok(());
        }
    }
    Err(format!("certificate does not match hostname {name}"))
}

fn verify_certificate_identity(
    certificate: &CertInfo,
    identity: &Identification,
) -> Result<(), String> {
    match identity.id_type {
        ID_FQDN => {
            let host = std::str::from_utf8(&identity.data)
                .map_err(|_| "IKE FQDN identity is not UTF-8".to_owned())?;
            verify_hostname(certificate, host)
                .map_err(|error| format!("match IKE FQDN identity to certificate: {error}"))
        }
        ID_IPV4 | ID_IPV6 => {
            let address = ip_from_slice(&identity.data)
                .ok_or_else(|| "IKE IP identity is invalid".to_owned())?;
            verify_hostname(certificate, &address.to_string())
                .map_err(|error| format!("match IKE IP address identity to certificate: {error}"))
        }
        ID_RFC822 => {
            let email = std::str::from_utf8(&identity.data)
                .map_err(|_| "IKE RFC822 identity is not UTF-8".to_owned())?;
            if certificate
                .email_addresses
                .iter()
                .any(|candidate| equal_fold(candidate, email))
            {
                Ok(())
            } else {
                Err(
                    "IKE RFC822 identity does not match a certificate subject alternative name"
                        .to_owned(),
                )
            }
        }
        ID_ASN1_DN => {
            if equal_distinguished_names(&certificate.subject, &identity.data) {
                Ok(())
            } else {
                Err("IKE ASN.1 DN identity does not match the certificate subject".to_owned())
            }
        }
        kind => Err(format!(
            "IKE identity type {kind} cannot identify an X.509 certificate"
        )),
    }
}

pub(crate) fn equal_identifications(left: &Identification, right: &Identification) -> bool {
    if left.id_type != right.id_type {
        return false;
    }
    match left.id_type {
        ID_FQDN | ID_RFC822 => equal_fold(
            &String::from_utf8_lossy(&left.data),
            &String::from_utf8_lossy(&right.data),
        ),
        ID_ASN1_DN => equal_distinguished_names(&left.data, &right.data),
        _ => left.data == right.data,
    }
}

fn equal_fold(left: &str, right: &str) -> bool {
    let mut left = left.chars();
    let mut right = right.chars();
    loop {
        match (left.next(), right.next()) {
            (None, None) => return true,
            (Some(left), Some(right))
                if left == right
                    || left.to_lowercase().eq(right.to_lowercase())
                    || left.to_uppercase().eq(right.to_uppercase()) => {}
            _ => return false,
        }
    }
}

fn equal_distinguished_names(left: &[u8], right: &[u8]) -> bool {
    if left == right {
        return true;
    }
    let Ok((left_rest, left_name)) = X509Name::from_der(left) else {
        return false;
    };
    let Ok((right_rest, right_name)) = X509Name::from_der(right) else {
        return false;
    };
    if !left_rest.is_empty() || !right_rest.is_empty() {
        return false;
    }
    if !valid_dn_name(&left_name) || !valid_dn_name(&right_name) {
        return false;
    }
    let left_rdns: Vec<_> = left_name.iter_rdn().collect();
    let right_rdns: Vec<_> = right_name.iter_rdn().collect();
    if left_rdns.len() != right_rdns.len() {
        return false;
    }
    left_rdns
        .iter()
        .zip(&right_rdns)
        .all(|(left_set, right_set)| {
            let left_attributes: Vec<_> = left_set.iter().collect();
            let right_attributes: Vec<_> = right_set.iter().collect();
            if left_attributes.len() != right_attributes.len() {
                return false;
            }
            left_attributes.iter().all(|left_attribute| {
                right_attributes
                    .iter()
                    .any(|right_attribute| equal_dn_attribute(left_attribute, right_attribute))
            })
        })
}

fn is_dn_string_tag(tag: u32) -> bool {
    matches!(tag, 0x0c | 0x12 | 0x13 | 0x14 | 0x16 | 0x1e)
}

fn valid_dn_name(name: &X509Name<'_>) -> bool {
    name.iter_rdn().all(|rdn| {
        rdn.iter().all(|attribute| {
            let value = attribute.attr_value();
            let tag = value.tag().0;
            !is_dn_string_tag(tag) || dn_string_value(tag, value.data).is_some()
        })
    })
}

fn dn_string_value(tag: u32, data: &[u8]) -> Option<String> {
    match tag {
        0x0c => std::str::from_utf8(data).ok().map(str::to_owned),
        0x12 => {
            if !data
                .iter()
                .all(|byte| byte.is_ascii_digit() || *byte == b' ')
            {
                return None;
            }
            std::str::from_utf8(data).ok().map(str::to_owned)
        }
        0x13 => {
            if !data.iter().all(|byte| {
                byte.is_ascii_alphanumeric()
                    || (b'\''..=b')').contains(byte)
                    || (b'+'..=b'/').contains(byte)
                    || matches!(*byte, b' ' | b':' | b'=' | b'?' | b'*' | b'&')
            }) {
                return None;
            }
            std::str::from_utf8(data).ok().map(str::to_owned)
        }
        0x14 => Some(data.iter().map(|byte| char::from(*byte)).collect()),
        0x16 => {
            if !data.is_ascii() {
                return None;
            }
            std::str::from_utf8(data).ok().map(str::to_owned)
        }
        0x1e => {
            if !data.len().is_multiple_of(2) {
                return None;
            }
            let mut end = data.len();
            if end >= 2 && data[end - 1] == 0 && data[end - 2] == 0 {
                end -= 2;
            }
            let mut text = String::with_capacity(end / 2);
            let (chunks, _) = data[..end].as_chunks::<2>();
            for chunk in chunks {
                let point = u16::from_be_bytes(*chunk);
                if matches!(point, 0xfffe | 0xffff)
                    || (0xfdd0..=0xfdef).contains(&point)
                    || (0xd800..=0xdfff).contains(&point)
                {
                    return None;
                }
                text.push(char::from_u32(u32::from(point))?);
            }
            Some(text)
        }
        _ => None,
    }
}

fn equal_dn_attribute(
    left: &x509_parser::x509::AttributeTypeAndValue<'_>,
    right: &x509_parser::x509::AttributeTypeAndValue<'_>,
) -> bool {
    if left.attr_type().as_bytes() != right.attr_type().as_bytes() {
        return false;
    }
    let left_value = left.attr_value();
    let right_value = right.attr_value();
    let left_tag = left_value.tag().0;
    let right_tag = right_value.tag().0;
    if is_dn_string_tag(left_tag) || is_dn_string_tag(right_tag) {
        let (Some(left_value), Some(right_value)) = (
            dn_string_value(left_tag, left_value.data),
            dn_string_value(right_tag, right_value.data),
        ) else {
            return false;
        };
        return equal_fold(&left_value, &right_value);
    }
    left_tag == right_tag && left_value.data == right_value.data
}

fn build_certificate_local_identity(
    certificate: &CertInfo,
    configured: Option<&str>,
    requested: Option<&Identification>,
    kind: u8,
) -> Result<Identification, String> {
    if let Some(configured) = configured.filter(|value| !value.is_empty()) {
        let mut identity = Identification::from_config(kind, configured)?;
        verify_certificate_identity(certificate, &identity)
            .map_err(|error| format!("bind local IKE identity to certificate: {error}"))?;
        if identity.id_type == ID_ASN1_DN {
            identity.data.clone_from(&certificate.subject);
        }
        return Ok(identity);
    }
    if let Some(requested) = requested
        && verify_certificate_identity(certificate, requested).is_ok()
    {
        let mut identity = requested.clone();
        identity.kind = kind;
        if identity.id_type == ID_ASN1_DN {
            identity.data.clone_from(&certificate.subject);
        }
        return Ok(identity);
    }
    if let Some(name) = certificate
        .dns_names
        .iter()
        .find(|name| !name.contains('*'))
    {
        return Ok(Identification {
            kind,
            id_type: ID_FQDN,
            data: name.as_bytes().to_vec(),
        });
    }
    if let Some(address) = certificate.ip_addresses.first() {
        return Ok(match address {
            IpAddr::V4(address) => Identification {
                kind,
                id_type: ID_IPV4,
                data: address.octets().to_vec(),
            },
            IpAddr::V6(address) => Identification {
                kind,
                id_type: ID_IPV6,
                data: address.octets().to_vec(),
            },
        });
    }
    if let Some(email) = certificate.email_addresses.first() {
        return Ok(Identification {
            kind,
            id_type: ID_RFC822,
            data: email.as_bytes().to_vec(),
        });
    }
    if certificate.subject_present {
        return Ok(Identification {
            kind,
            id_type: ID_ASN1_DN,
            data: certificate.subject.clone(),
        });
    }
    Err("certificate has no DNS, IP, email, or non-empty subject identity".to_owned())
}

pub(crate) fn verify_peer_certificate(
    payloads: &[CertificatePayload],
    trust: &CertificateTrust,
    identity: &Identification,
    server_name: &str,
    role: KeyUsageRole,
) -> Result<VerifiedCertificate, String> {
    verify_peer_certificate_with(payloads, trust, Some(identity), server_name, role, true)
}

pub(crate) fn verify_tls_peer_certificate(
    payloads: &[CertificatePayload],
    trust: &CertificateTrust,
    identity: Option<&Identification>,
    role: KeyUsageRole,
) -> Result<VerifiedCertificate, String> {
    verify_peer_certificate_with(payloads, trust, identity, "", role, false)
}

fn verify_peer_certificate_with(
    payloads: &[CertificatePayload],
    trust: &CertificateTrust,
    identity: Option<&Identification>,
    server_name: &str,
    role: KeyUsageRole,
    allow_ike_eku: bool,
) -> Result<VerifiedCertificate, String> {
    if payloads.is_empty() {
        return Err("missing peer certificate".to_owned());
    }
    let mut infos = Vec::with_capacity(payloads.len());
    for payload in payloads {
        if payload.encoding != CERT_X509 {
            return Err(format!(
                "unsupported peer certificate encoding: {}",
                payload.encoding
            ));
        }
        infos.push(
            CertInfo::parse(&payload.data)
                .map_err(|error| format!("parse peer certificate: {error}"))?,
        );
    }
    let leaf = &infos[0];
    validate_signing_key(leaf).map_err(|error| format!("peer certificate: {error}"))?;
    let leaf_x509 = X509::from_der(&payloads[0].data)
        .map_err(|error| format!("parse peer certificate: {error}"))?;
    let mut intermediates =
        Stack::new().map_err(|error| format!("prepare peer certificate chain: {error}"))?;
    for payload in &payloads[1..] {
        let certificate = X509::from_der(&payload.data)
            .map_err(|error| format!("parse peer certificate: {error}"))?;
        intermediates
            .push(certificate)
            .map_err(|error| format!("prepare peer certificate chain: {error}"))?;
    }
    let mut context = X509StoreContext::new()
        .map_err(|error| format!("verify peer certificate chain: {error}"))?;
    let mut failure = None;
    let verified = context
        .init(
            trust.store.as_ref(),
            &leaf_x509,
            &intermediates,
            |context| {
                if !context.verify_cert()? {
                    failure = Some(match context.verify_result().err() {
                        Some(error) => format!("{error}"),
                        None => "certificate verification failed".to_owned(),
                    });
                    return Ok(None);
                }
                let Some(chain) = context.chain() else {
                    failure = Some("certificate verification produced no chain".to_owned());
                    return Ok(None);
                };
                if chain.is_empty() {
                    failure = Some("certificate verification produced no chain".to_owned());
                    return Ok(None);
                }
                let mut certificates = Vec::with_capacity(chain.len());
                for certificate in chain {
                    certificates.push(certificate.to_der()?);
                }
                Ok(Some(certificates))
            },
        )
        .map_err(|error| format!("verify peer certificate chain: {error}"))?;
    let Some(chain_der) = verified else {
        return Err(format!(
            "verify peer certificate chain: {}",
            failure.unwrap_or_else(|| "certificate verification failed".to_owned())
        ));
    };
    let mut verified_infos = Vec::with_capacity(chain_der.len());
    for der in &chain_der {
        verified_infos.push(CertInfo::parse(der)?);
    }
    if !server_name.is_empty() {
        verify_hostname(leaf, server_name)
            .map_err(|error| format!("verify peer certificate chain: {error}"))?;
    }
    let permitted = if allow_ike_eku {
        chain_permits_ike(&verified_infos, role)
    } else {
        verified_infos
            .iter()
            .all(|certificate| certificate.allows_role(role))
    };
    if !permitted {
        return Err(if allow_ike_eku {
            "peer certificate extended key usage does not permit IKE authentication"
        } else {
            "peer certificate extended key usage does not permit TLS authentication"
        }
        .to_owned());
    }
    if let Some(identity) = identity {
        verify_certificate_identity(leaf, identity)?;
    }
    Ok(VerifiedCertificate { leaf: leaf.clone() })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn authority() -> (rcgen::CertificateParams, rcgen::KeyPair) {
        let mut params =
            rcgen::CertificateParams::new(Vec::<String>::new()).expect("authority params");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "test authority");
        let key = rcgen::KeyPair::generate().expect("authority key");
        (params, key)
    }

    fn leaf(
        authority: &(rcgen::CertificateParams, rcgen::KeyPair),
        names: Vec<String>,
        usage: rcgen::ExtendedKeyUsagePurpose,
    ) -> rcgen::CertifiedKey<rcgen::KeyPair> {
        let mut params = rcgen::CertificateParams::new(names).expect("leaf params");
        params.extended_key_usages = vec![usage];
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "test leaf");
        let key = rcgen::KeyPair::generate().expect("leaf key");
        let cert = params
            .signed_by(
                &key,
                &rcgen::Issuer::from_params(&authority.0, &authority.1),
            )
            .expect("leaf cert");
        rcgen::CertifiedKey {
            cert,
            signing_key: key,
        }
    }

    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag, u8::try_from(content.len()).expect("short DER")];
        out.extend_from_slice(content);
        out
    }

    fn distinguished_name(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut attribute = vec![0x06, 0x03, 0x55, 0x04, 0x03];
        attribute.extend_from_slice(&der(tag, value));
        let atv = der(0x30, &attribute);
        der(0x30, &der(0x31, &atv))
    }

    #[test]
    fn credentials_parse_only_leaf_and_require_role() {
        let authority = authority();
        let ca = authority
            .0
            .self_signed(&authority.1)
            .expect("authority cert");
        let server = leaf(
            &authority,
            vec!["server.test".to_owned()],
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
        );
        let mut chain = server.cert.pem();
        chain.push_str("-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n");
        let key = server.signing_key.serialize_pem();
        let loaded = load_credentials(chain.as_bytes(), key.as_bytes(), KeyUsageRole::Server)
            .expect("leaf-only credentials");
        assert_eq!(loaded.chain().len(), 2);
        let error = load_credentials(chain.as_bytes(), key.as_bytes(), KeyUsageRole::Client)
            .err()
            .expect("server certificate accepted for client role");
        assert!(error.contains("extended key usage"));
        let duplicated = format!("{}{}", ca.pem(), ca.pem());
        let trust = load_trust(Some(duplicated.as_bytes())).expect("trusted authority");
        assert_eq!(trust.request_hashes().len(), 20);
    }

    #[test]
    fn empty_extended_key_usage_extension_is_absent() {
        let key = rcgen::KeyPair::generate().expect("key");
        let mut params =
            rcgen::CertificateParams::new(vec!["eku.test".to_owned()]).expect("params");
        params
            .custom_extensions
            .push(rcgen::CustomExtension::from_oid_content(
                &[2, 5, 29, 37],
                vec![0x30, 0x00],
            ));
        let cert = params.self_signed(&key).expect("cert");
        let info = CertInfo::parse(cert.der().as_ref()).expect("parsed");
        assert!(!info.eku_present);
        let pem = cert.pem();
        let key_pem = key.serialize_pem();
        assert!(load_credentials(pem.as_bytes(), key_pem.as_bytes(), KeyUsageRole::Server).is_ok());
        assert!(load_credentials(pem.as_bytes(), key_pem.as_bytes(), KeyUsageRole::Client).is_ok());
    }

    #[test]
    fn non_ike_extended_key_usage_is_not_ignored() {
        let key = rcgen::KeyPair::generate().expect("key");
        let mut params =
            rcgen::CertificateParams::new(vec!["code.test".to_owned()]).expect("params");
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::CodeSigning];
        let cert = params.self_signed(&key).expect("cert");
        let info = CertInfo::parse(cert.der().as_ref()).expect("parsed");
        assert!(info.eku_present);
        assert!(!info.allows_any());
        assert!(!info.allows_role(KeyUsageRole::Server));
        assert!(!info.allows_role(KeyUsageRole::Client));
        let pem = cert.pem();
        let key_pem = key.serialize_pem();
        let error = load_credentials(pem.as_bytes(), key_pem.as_bytes(), KeyUsageRole::Server)
            .err()
            .expect("code-signing certificate accepted for IKE");
        assert!(error.contains("extended key usage"));
    }

    #[test]
    fn distinguished_names_follow_go_string_rules() {
        assert_eq!(dn_string_value(0x14, &[0xe9]), Some("é".to_owned()));
        assert_eq!(dn_string_value(0x1e, &[0x00, b'A']), Some("A".to_owned()));
        assert_eq!(
            dn_string_value(0x1e, &[0x00, b'A', 0x00, 0x00]),
            Some("A".to_owned())
        );
        assert_eq!(dn_string_value(0x1e, &[0xd8, 0x00]), None);
        assert_eq!(dn_string_value(0x13, b"wild*&"), Some("wild*&".to_owned()));
        assert_eq!(dn_string_value(0x13, b"bad_"), None);
        assert_eq!(dn_string_value(0x16, &[0x80]), None);
        assert!(equal_distinguished_names(
            &distinguished_name(0x0c, b"Example"),
            &distinguished_name(0x13, b"example"),
        ));
        assert!(equal_distinguished_names(
            &distinguished_name(0x14, &[0xe9]),
            &distinguished_name(0x0c, "é".as_bytes()),
        ));
        assert!(equal_distinguished_names(
            &distinguished_name(0x02, &[0x01]),
            &distinguished_name(0x02, &[0x01]),
        ));
        assert!(!equal_distinguished_names(
            &distinguished_name(0x02, &[0x01]),
            &distinguished_name(0x02, &[0x02]),
        ));
    }

    #[test]
    fn hostname_matching_handles_wildcards_dots_and_scoped_ipv6() {
        assert!(host_name_matches("*.example.test", "node.example.test."));
        assert!(!host_name_matches(
            "node.example.test",
            "node.example.test.."
        ));
        assert_eq!(
            parse_host_ip("fe80::1%eth0"),
            Some("fe80::1".parse().expect("IPv6"))
        );
        assert_eq!(parse_host_ip("192.0.2.1%eth0"), None);
        let key = rcgen::KeyPair::generate().expect("key");
        let mut params =
            rcgen::CertificateParams::new(vec!["*.example.test".to_owned(), "fe80::1".to_owned()])
                .expect("params");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "ignored.test");
        let cert = params.self_signed(&key).expect("cert");
        let info = CertInfo::parse(cert.der().as_ref()).expect("parsed");
        assert!(verify_hostname(&info, "node.example.test.").is_ok());
        assert!(verify_hostname(&info, "[fe80::1%eth0]").is_ok());
        assert!(verify_hostname(&info, "ignored.test").is_err());
        assert!(verify_hostname(&info, "other.test").is_err());
    }

    #[test]
    fn signature_algorithm_identifiers_round_trip() {
        let cases = [
            SignatureScheme::RsaPkcs1 {
                hash: SIG_HASH_SHA384,
            },
            SignatureScheme::RsaPss {
                hash: SIG_HASH_SHA256,
                salt: 32,
            },
            SignatureScheme::RsaPss {
                hash: SIG_HASH_SHA512,
                salt: 64,
            },
            SignatureScheme::Ecdsa {
                hash: SIG_HASH_SHA512,
            },
            SignatureScheme::Ed25519,
        ];
        for scheme in cases {
            let encoded = marshal_algorithm_identifier(scheme).expect("encode");
            assert_eq!(
                parse_algorithm_identifier(&encoded).expect("decode"),
                scheme
            );
        }
    }

    #[test]
    fn rsa_authentication_supports_generic_and_legacy_modes() {
        let rsa = boring::rsa::Rsa::generate(2048).expect("rsa key");
        let key_pem = PKey::from_rsa(rsa)
            .expect("rsa pkey")
            .private_key_to_pem_pkcs8()
            .expect("rsa pem");
        let key_text = std::str::from_utf8(&key_pem).expect("rsa pem utf8");
        let key = rcgen::KeyPair::from_pem(key_text).expect("rcgen rsa key");
        let mut params =
            rcgen::CertificateParams::new(vec!["rsa.test".to_owned()]).expect("params");
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let cert = params.self_signed(&key).expect("cert");
        let credentials = load_credentials(cert.pem().as_bytes(), &key_pem, KeyUsageRole::Client)
            .expect("rsa credentials");
        let verified = VerifiedCertificate {
            leaf: credentials.leaf.clone(),
        };
        let signed_octets = b"signed octets";
        let (method, data) = credentials
            .sign(signed_octets, &[SIG_HASH_SHA256], true, true)
            .expect("pss sign");
        assert_eq!(method, AUTH_GENERIC);
        let scheme = verified
            .verify_authentication(signed_octets, method, &data, true)
            .expect("verify pss")
            .expect("pss scheme");
        assert_eq!(
            scheme,
            SignatureScheme::RsaPss {
                hash: SIG_HASH_SHA256,
                salt: 32,
            }
        );
        let (method, data) = credentials
            .sign(signed_octets, &[], false, false)
            .expect("legacy sign");
        assert_eq!(method, AUTH_RSA);
        assert_eq!(
            verified
                .verify_authentication(signed_octets, method, &data, false)
                .expect("verify legacy"),
            None
        );
        let (method, data) = credentials
            .sign(signed_octets, &[SIG_HASH_SHA384], true, false)
            .expect("pkcs1 sign");
        assert_eq!(method, AUTH_GENERIC);
        let scheme = verified
            .verify_authentication(signed_octets, method, &data, true)
            .expect("verify pkcs1")
            .expect("pkcs1 scheme");
        assert_eq!(
            scheme,
            SignatureScheme::RsaPkcs1 {
                hash: SIG_HASH_SHA384,
            }
        );
    }
}
