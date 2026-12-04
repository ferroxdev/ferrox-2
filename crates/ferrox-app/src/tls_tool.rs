//! The `tls` utility group xray ships: `cert`, `hash`, `ping` and `ech`.
//!
//! `cert` and `ech` mint local material, `hash` reads a chain from disk, and `ping` reads a
//! server's offered chain over a loopback-capable handshake. The generated key is PKCS#8 under
//! the `PRIVATE KEY` label, not the reference's `RSA PRIVATE KEY`: the reference wraps an ECDSA
//! `PKCS#8` key in the RSA label, which its own Go parser tolerates but label-driven parsers do not.

use crate::cli_util::fail;
use base64::Engine as _;
use sha2::{Digest as _, Sha256};
use std::borrow::Cow;
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;

const ECH_VERSION: u16 = 0xfe0d;
const ECH_KEM_X25519: u16 = 0x0020;
const ECH_CIPHERS: [(u16, u16); 9] = [
    (0x0001, 0x0001),
    (0x0001, 0x0002),
    (0x0001, 0x0003),
    (0x0002, 0x0001),
    (0x0002, 0x0002),
    (0x0002, 0x0003),
    (0x0003, 0x0001),
    (0x0003, 0x0002),
    (0x0003, 0x0003),
];

/// `tls cert|hash|ping|ech`, the four tools xray registers under `tls`.
pub(crate) fn tls_command<I: Iterator<Item = String>>(args: &mut I, usage: fn() -> !) {
    match args.next().as_deref() {
        Some("cert") => cert_command(args, usage),
        Some("hash") => hash_command(args, usage),
        Some("ping") => ping_command(args, usage),
        Some("ech") => ech_command(args, usage),
        _ => usage(),
    }
}

fn inline_value(arg: &str) -> (&str, Option<&str>) {
    if !arg.starts_with('-') {
        return (arg, None);
    }
    match arg.split_once('=') {
        Some((flag, value)) => (flag, Some(value)),
        None => (arg, None),
    }
}

fn take_value<I: Iterator<Item = String>>(
    inline: Option<&str>,
    args: &mut I,
    usage: fn() -> !,
) -> String {
    match inline {
        Some(value) => value.to_owned(),
        None => args.next().unwrap_or_else(|| usage()),
    }
}

fn bool_flag(inline: Option<&str>, usage: fn() -> !) -> bool {
    match inline {
        Some(value) => parse_go_bool(value).unwrap_or_else(|| usage()),
        None => true,
    }
}

fn parse_go_bool(value: &str) -> Option<bool> {
    match value {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

// ----- cert -----------------------------------------------------------------------------------

fn cert_command<I: Iterator<Item = String>>(args: &mut I, usage: fn() -> !) {
    let mut domains: Vec<String> = Vec::new();
    let mut name = "Xray Inc".to_owned();
    let mut organization = "Xray Inc".to_owned();
    let mut is_ca = false;
    let mut json = true;
    let mut file: Option<String> = None;
    let mut expire = time::Duration::days(90);
    while let Some(arg) = args.next() {
        let (flag, inline) = inline_value(&arg);
        match flag {
            "-domain" | "--domain" => {
                let domain = take_value(inline, args, usage);
                if domain.is_empty() {
                    fail("failed to generate TLS certificate", "empty domain");
                }
                domains.push(domain);
            }
            "-name" | "--name" => name = take_value(inline, args, usage),
            "-org" | "--org" => organization = take_value(inline, args, usage),
            "-ca" | "--ca" => is_ca = bool_flag(inline, usage),
            "-json" | "--json" => json = bool_flag(inline, usage),
            "-file" | "--file" => file = Some(take_value(inline, args, usage)),
            "-expire" | "--expire" => {
                let text = take_value(inline, args, usage);
                expire = parse_go_duration(&text)
                    .unwrap_or_else(|| fail("failed to generate TLS certificate", "bad -expire"));
            }
            "--" => break,
            _ if flag.starts_with('-') && flag != "-" => usage(),
            _ => break,
        }
    }
    let (cert_pem, key_pem) = mint_certificate(&name, &organization, &domains, is_ca, expire)
        .unwrap_or_else(|error| fail("failed to generate TLS certificate", error));
    if json {
        print!("{}", certificate_json(&cert_pem, &key_pem));
    }
    if let Some(base) = file.filter(|base| !base.is_empty()) {
        for (suffix, pem) in [(".crt", &cert_pem), (".key", &key_pem)] {
            std::fs::write(format!("{base}{suffix}"), pem.as_bytes())
                .unwrap_or_else(|error| fail("failed to save file", error));
        }
    }
}

fn mint_certificate(
    name: &str,
    organization: &str,
    domains: &[String],
    is_ca: bool,
    expire: time::Duration,
) -> Result<(String, String), &'static str> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|_| "the P-256 key could not be generated")?;
    let now = time::OffsetDateTime::now_utc();
    let mut params = rcgen::CertificateParams::default();
    params.not_before = now - time::Duration::hours(1);
    params.not_after = now
        .checked_add(expire)
        .ok_or("the expire time is out of range")?;
    let mut serial = [0u8; 16];
    getrandom::fill(&mut serial).map_err(|_| "the serial number could not be generated")?;
    params.serial_number = Some(rcgen::SerialNumber::from_slice(&serial));
    let mut distinguished = rcgen::DistinguishedName::new();
    distinguished.push(rcgen::DnType::CommonName, name);
    distinguished.push(rcgen::DnType::OrganizationName, organization);
    params.distinguished_name = distinguished;
    params.is_ca = if is_ca {
        rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained)
    } else {
        rcgen::IsCa::ExplicitNoCa
    };
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyEncipherment,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    if is_ca {
        params.key_usages.push(rcgen::KeyUsagePurpose::KeyCertSign);
    }
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    for domain in domains {
        let san = rcgen::SanType::DnsName(
            domain
                .clone()
                .try_into()
                .map_err(|_| "the domain is not a valid DNS name")?,
        );
        params.subject_alt_names.push(san);
    }
    let certificate = params
        .self_signed(&key)
        .map_err(|_| "the certificate could not be signed")?;
    Ok((certificate.pem(), key.serialize_pem()))
}

fn certificate_json(cert_pem: &str, key_pem: &str) -> String {
    let mut out = String::from("{\n  \"certificate\": [\n");
    push_json_lines(&mut out, cert_pem);
    out.push_str("\n  ],\n  \"key\": [\n");
    push_json_lines(&mut out, key_pem);
    out.push_str("\n  ]\n}\n");
    out
}

fn push_json_lines(out: &mut String, pem: &str) {
    let mut first = true;
    for line in pem.trim().lines() {
        if !first {
            out.push_str(",\n");
        }
        first = false;
        out.push_str("    \"");
        if line.bytes().any(|byte| matches!(byte, b'"' | b'\\')) {
            for character in line.chars() {
                match character {
                    '"' | '\\' => {
                        out.push('\\');
                        out.push(character);
                    }
                    _ => out.push(character),
                }
            }
        } else {
            out.push_str(line);
        }
        out.push('"');
    }
}

fn parse_go_duration(text: &str) -> Option<time::Duration> {
    if let Some(duration) = parse_integer_duration(text) {
        return Some(duration);
    }
    parse_go_duration_float(text)
}

fn parse_integer_duration(text: &str) -> Option<time::Duration> {
    let (negative, mut rest) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    if rest == "0" {
        return Some(time::Duration::ZERO);
    }
    if rest.is_empty() {
        return None;
    }
    let mut total: i128 = 0;
    while !rest.is_empty() {
        let number_end = rest
            .find(|character: char| !character.is_ascii_digit())
            .unwrap_or(rest.len());
        if number_end == 0 {
            return None;
        }
        let number: i128 = rest[..number_end].parse().ok()?;
        rest = &rest[number_end..];
        let unit_end = rest
            .find(|character: char| character.is_ascii_digit() || character == '.')
            .unwrap_or(rest.len());
        let nanos_per_unit: i128 = match &rest[..unit_end] {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => return None,
        };
        rest = &rest[unit_end..];
        total = total.checked_add(number.checked_mul(nanos_per_unit)?)?;
        if total > 1_i128 << 53 {
            return None;
        }
    }
    let total = if negative { -total } else { total };
    i64::try_from(total).ok().map(time::Duration::nanoseconds)
}

fn parse_go_duration_float(text: &str) -> Option<time::Duration> {
    let (negative, mut rest) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    if rest == "0" {
        return Some(time::Duration::ZERO);
    }
    if rest.is_empty() {
        return None;
    }
    let mut total: i128 = 0;
    while !rest.is_empty() {
        let number_end = rest
            .find(|character: char| !(character.is_ascii_digit() || character == '.'))
            .unwrap_or(rest.len());
        if number_end == 0 {
            return None;
        }
        let number: f64 = rest[..number_end].parse().ok()?;
        rest = &rest[number_end..];
        let unit_end = rest
            .find(|character: char| character.is_ascii_digit() || character == '.')
            .unwrap_or(rest.len());
        let nanos_per_unit: f64 = match &rest[..unit_end] {
            "ns" => 1.0,
            "us" | "µs" | "μs" => 1e3,
            "ms" => 1e6,
            "s" => 1e9,
            "m" => 60e9,
            "h" => 3_600e9,
            _ => return None,
        };
        rest = &rest[unit_end..];
        total = total.checked_add((number * nanos_per_unit).round() as i128)?;
    }
    let total = if negative { -total } else { total };
    i64::try_from(total).ok().map(time::Duration::nanoseconds)
}

// ----- hash -----------------------------------------------------------------------------------

fn hash_command<I: Iterator<Item = String>>(args: &mut I, usage: fn() -> !) {
    let mut path = "fullchain.pem".to_owned();
    while let Some(arg) = args.next() {
        let (flag, inline) = inline_value(&arg);
        match flag {
            "-cert" | "--cert" => path = take_value(inline, args, usage),
            "--" => break,
            _ if flag.starts_with('-') && flag != "-" => usage(),
            _ => break,
        }
    }
    let data = match std::fs::read(&path) {
        Ok(data) => data,
        Err(error) => {
            println!("{error}");
            return;
        }
    };
    print!("{}", hash_output(&data));
}

fn hash_output(data: &[u8]) -> String {
    let certificates = match parse_certificates(data) {
        Ok(certificates) => certificates,
        Err(error) => return format!("{error}\n"),
    };
    if certificates.is_empty() {
        return "No certificates found\n".to_owned();
    }
    let width = certificates
        .iter()
        .enumerate()
        .map(|(index, (_, ca))| hash_label_width(index, ca))
        .max()
        .unwrap_or(0);
    let mut out = String::with_capacity(certificates.len() * (width + 66));
    for (index, (der, ca)) in certificates.iter().enumerate() {
        if index > 0 {
            out.push('\n');
        }
        if index == 0 {
            out.push_str("Leaf SHA256:");
        } else {
            out.push_str("CA <");
            out.push_str(ca);
            out.push_str("> SHA256:");
        }
        for _ in 0..width + 2 - hash_label_width(index, ca) {
            out.push(' ');
        }
        out.push_str(&hex_digest(der.as_ref()));
    }
    out.push('\n');
    out
}

fn hash_label_width(index: usize, common_name: &str) -> usize {
    if index == 0 {
        "Leaf SHA256:".len()
    } else {
        4 + common_name.chars().count() + 9
    }
}

fn parse_certificates(data: &[u8]) -> Result<Vec<(Cow<'_, [u8]>, String)>, String> {
    let mut certificates = Vec::new();
    if data.windows(5).any(|window| window == b"BEGIN".as_slice()) {
        let mut rest = data;
        while let Ok((next, pem)) = x509_parser::pem::parse_x509_pem(rest) {
            rest = next;
            let (_, certificate) = x509_parser::parse_x509_certificate(&pem.contents)
                .map_err(|error| format!("Unable to decode certificate: {error}"))?;
            let common_name = common_name(&certificate);
            certificates.push((Cow::Owned(pem.contents), common_name));
        }
    } else {
        let mut rest = data;
        while !rest.is_empty() {
            let (next, certificate) = x509_parser::parse_x509_certificate(rest)
                .map_err(|error| format!("Unable to parse certificates: {error}"))?;
            certificates.push((
                Cow::Borrowed(&rest[..rest.len() - next.len()]),
                common_name(&certificate),
            ));
            rest = next;
        }
    }
    Ok(certificates)
}

fn common_name(certificate: &x509_parser::certificate::X509Certificate<'_>) -> String {
    certificate
        .subject()
        .iter_common_name()
        .next()
        .and_then(|attribute| attribute.as_str().ok())
        .unwrap_or_default()
        .to_owned()
}

fn hex_digest(der: &[u8]) -> String {
    ferrox_core::hex::encode(&Sha256::digest(der))
}

fn align_rows(rows: &[(String, String)]) -> Vec<String> {
    let width = rows
        .iter()
        .map(|(label, _)| label.chars().count())
        .max()
        .unwrap_or(0);
    rows.iter()
        .map(|(label, value)| {
            let pad = width + 2 - label.chars().count();
            let mut line = String::with_capacity(label.len() + pad + value.len());
            line.push_str(label);
            for _ in 0..pad {
                line.push(' ');
            }
            line.push_str(value);
            line
        })
        .collect()
}

// ----- ech ------------------------------------------------------------------------------------

fn ech_command<I: Iterator<Item = String>>(args: &mut I, usage: fn() -> !) {
    let mut input = String::new();
    let mut server_name = "cloudflare-ech.com".to_owned();
    let mut pem = false;
    while let Some(arg) = args.next() {
        let (flag, inline) = inline_value(&arg);
        match flag {
            "-i" | "--i" => input = take_value(inline, args, usage),
            "-serverName" | "--serverName" => server_name = take_value(inline, args, usage),
            "-pem" | "--pem" => pem = bool_flag(inline, usage),
            "--" => break,
            _ if flag.starts_with('-') && flag != "-" => usage(),
            _ => break,
        }
    }
    let (config_buffer, key_buffer) = if input.is_empty() {
        match mint_ech(&server_name) {
            Ok(buffers) => buffers,
            Err(error) => fail("failed to generate ECH keys", error),
        }
    } else {
        match restore_ech(&input) {
            Ok(buffers) => buffers,
            Err(error) => {
                println!("Failed to decode ECHServerKeys: {error}");
                return;
            }
        }
    };
    if pem {
        print!("{}", pem_block("ECH CONFIGS", &config_buffer));
        print!("{}", pem_block("ECH KEYS", &key_buffer));
    } else {
        println!(
            "ECH config list: \n{}",
            base64::engine::general_purpose::STANDARD.encode(&config_buffer)
        );
        println!(
            "ECH server keys: \n{}",
            base64::engine::general_purpose::STANDARD.encode(&key_buffer)
        );
    }
}

fn mint_ech(server_name: &str) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
    let mut private = [0u8; 32];
    getrandom::fill(&mut private).map_err(|_| "the private key could not be generated")?;
    Ok(ech_from_private(&private, server_name))
}

fn ech_from_private(private: &[u8; 32], server_name: &str) -> (Vec<u8>, Vec<u8>) {
    let secret = x25519_dalek::StaticSecret::from(*private);
    let public = x25519_dalek::PublicKey::from(&secret);
    let config = ech_config(public.as_bytes(), server_name);
    let config_buffer = length_prefixed(&config);
    let mut key_buffer = length_prefixed(private);
    key_buffer.extend_from_slice(&length_prefixed(&config));
    (config_buffer, key_buffer)
}

fn ech_config(public_key: &[u8], server_name: &str) -> Vec<u8> {
    let name = server_name.as_bytes();
    let mut contents =
        Vec::with_capacity(7 + public_key.len() + ECH_CIPHERS.len() * 4 + name.len());
    contents.push(0);
    contents.extend_from_slice(&ECH_KEM_X25519.to_be_bytes());
    push_length(&mut contents, public_key.len());
    contents.extend_from_slice(public_key);
    push_length(&mut contents, ECH_CIPHERS.len() * 4);
    for (kdf, aead) in ECH_CIPHERS {
        contents.extend_from_slice(&kdf.to_be_bytes());
        contents.extend_from_slice(&aead.to_be_bytes());
    }
    contents.push(0);
    contents.push(u8::try_from(name.len()).unwrap_or(u8::MAX));
    contents.extend_from_slice(name);
    push_length(&mut contents, 0);
    let mut config = Vec::with_capacity(4 + contents.len());
    config.extend_from_slice(&ECH_VERSION.to_be_bytes());
    push_length(&mut config, contents.len());
    config.extend_from_slice(&contents);
    config
}

fn restore_ech(input: &str) -> Result<(Vec<u8>, Vec<u8>), String> {
    let keys = base64::engine::general_purpose::STANDARD
        .decode(input)
        .map_err(|error| error.to_string())?;
    let mut config_buffer = Vec::new();
    let mut at = 0;
    while at < keys.len() {
        let _private = read_sequence(&keys, &mut at)?;
        let config = read_sequence(&keys, &mut at)?;
        config_buffer.extend_from_slice(&length_prefixed(config));
    }
    if config_buffer.is_empty() {
        return Err("invalid length".to_owned());
    }
    Ok((config_buffer, keys))
}

fn read_sequence<'a>(data: &'a [u8], at: &mut usize) -> Result<&'a [u8], String> {
    let length_bytes = data
        .get(*at..*at + 2)
        .ok_or_else(|| "invalid length".to_owned())?;
    let length = usize::from(u16::from_be_bytes([length_bytes[0], length_bytes[1]]));
    *at += 2;
    let sequence = data
        .get(*at..*at + length)
        .ok_or_else(|| "invalid length".to_owned())?;
    *at += length;
    Ok(sequence)
}

fn push_length(out: &mut Vec<u8>, length: usize) {
    out.extend_from_slice(&u16::try_from(length).unwrap_or(u16::MAX).to_be_bytes());
}

fn length_prefixed(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + data.len());
    push_length(&mut out, data.len());
    out.extend_from_slice(data);
    out
}

fn pem_block(label: &str, data: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(data);
    let mut out = String::with_capacity(32 + 2 * label.len() + encoded.len() + encoded.len() / 64);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for line in encoded.as_bytes().chunks(64) {
        // SAFETY: STANDARD base64 emits only ASCII.
        out.push_str(unsafe { std::str::from_utf8_unchecked(line) });
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

// ----- ping -----------------------------------------------------------------------------------

struct PingReport {
    version: String,
    group: String,
    chain_len: usize,
    count: usize,
    signature: Option<String>,
    public_key: Option<String>,
    leaf_hash: Option<String>,
    authorities: Vec<(String, String)>,
    domains: Vec<String>,
}

fn ping_command<I: Iterator<Item = String>>(args: &mut I, usage: fn() -> !) {
    let mut ip_text = String::new();
    let mut target = None;
    while let Some(arg) = args.next() {
        let (flag, inline) = inline_value(&arg);
        match flag {
            "-ip" | "--ip" => ip_text = take_value(inline, args, usage),
            "--" => {
                target = args.next();
                break;
            }
            _ if flag.starts_with('-') && flag != "-" => usage(),
            _ => {
                target = Some(arg);
                break;
            }
        }
    }
    let target = target.unwrap_or_else(|| fail("domain not specified", "missing domain"));
    println!("TLS ping:  {target}");
    let (domain, port) = split_host_port(&target);
    let ip = if ip_text.is_empty() {
        match (domain.as_str(), port).to_socket_addrs() {
            Ok(mut addresses) => match addresses.next() {
                Some(address) => address.ip(),
                None => fail("Failed to resolve IP", "no address"),
            },
            Err(error) => fail("Failed to resolve IP", error),
        }
    } else {
        ip_text
            .parse()
            .unwrap_or_else(|error| fail("invalid IP", error))
    };
    println!("Using IP:  {ip}:{port}");
    println!("-------------------");
    println!("Pinging without SNI");
    let no_sni = rustls::pki_types::ServerName::IpAddress(ip.into());
    ping_pass(ip, port, no_sni, false);
    println!("-------------------");
    println!("Pinging with SNI");
    match rustls::pki_types::ServerName::try_from(domain.clone()) {
        Ok(name) => ping_pass(ip, port, name, true),
        Err(error) => println!("Handshake failure:  {error}"),
    }
    println!("-------------------");
    println!("TLS ping finished");
}

fn split_host_port(target: &str) -> (String, u16) {
    if let Ok(address) = target.parse::<std::net::SocketAddr>() {
        return (address.ip().to_string(), address.port());
    }
    if target.parse::<IpAddr>().is_ok() {
        return (target.to_owned(), 443);
    }
    match target.rsplit_once(':') {
        Some((host, port)) => match port.parse::<u16>() {
            Ok(port) => (host.to_owned(), port),
            Err(_) => (target.to_owned(), 443),
        },
        None => (target.to_owned(), 443),
    }
}

fn ping_pass(
    ip: IpAddr,
    port: u16,
    server_name: rustls::pki_types::ServerName<'static>,
    verify: bool,
) {
    match handshake(ip, port, server_name, verify) {
        Ok(report) => {
            println!("Handshake succeeded");
            for line in report_lines(&report) {
                println!("{line}");
            }
        }
        Err(HandshakeError::Dial(error)) => fail("Failed to dial tcp", error),
        Err(HandshakeError::Handshake(error)) => println!("Handshake failure:  {error}"),
    }
}

#[derive(Debug)]
enum HandshakeError {
    Dial(String),
    Handshake(String),
}

fn handshake(
    ip: IpAddr,
    port: u16,
    server_name: rustls::pki_types::ServerName<'static>,
    verify: bool,
) -> Result<PingReport, HandshakeError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|error| HandshakeError::Handshake(error.to_string()))?;
    let mut config = if verify {
        let native = rustls_native_certs::load_native_certs();
        let mut roots = rustls::RootCertStore::empty();
        for certificate in native.certs {
            let _ = roots.add(certificate);
        }
        builder.with_root_certificates(roots).with_no_client_auth()
    } else {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth()
    };
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let mut stream =
        TcpStream::connect((ip, port)).map_err(|error| HandshakeError::Dial(error.to_string()))?;
    let mut connection = rustls::ClientConnection::new(Arc::new(config), server_name)
        .map_err(|error| HandshakeError::Handshake(error.to_string()))?;
    while connection.is_handshaking() {
        connection
            .complete_io(&mut stream)
            .map_err(|error| HandshakeError::Handshake(error.to_string()))?;
    }
    let version = match connection.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => "TLS 1.3",
        Some(rustls::ProtocolVersion::TLSv1_2) => "TLS 1.2",
        Some(_) => "TLS 1.1 or older",
        None => "unknown",
    };
    let group = connection.negotiated_key_exchange_group().map_or_else(
        || "RSA Exchange".to_owned(),
        |group| group.name().as_str().unwrap_or("unknown").to_owned(),
    );
    let mut report = PingReport {
        version: version.to_owned(),
        group,
        chain_len: 0,
        count: 0,
        signature: None,
        public_key: None,
        leaf_hash: None,
        authorities: Vec::new(),
        domains: Vec::new(),
    };
    if let Some(chain) = connection.peer_certificates() {
        report.count = chain.len();
        for certificate in chain {
            let der = certificate.as_ref();
            report.chain_len += der.len();
            let Ok((_, parsed)) = x509_parser::parse_x509_certificate(der) else {
                continue;
            };
            let domains = dns_names(&parsed);
            if domains.is_empty() {
                report
                    .authorities
                    .push((common_name(&parsed), hex_digest(der)));
            } else {
                report.signature = Some(signature_name(&parsed.signature_algorithm.algorithm));
                report.public_key = Some(key_name(&parsed.public_key().algorithm.algorithm));
                report.leaf_hash = Some(hex_digest(der));
                report.domains = domains;
            }
        }
    }
    Ok(report)
}

fn dns_names(certificate: &x509_parser::certificate::X509Certificate<'_>) -> Vec<String> {
    let Ok(Some(extension)) = certificate.subject_alternative_name() else {
        return Vec::new();
    };
    extension
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            x509_parser::extensions::GeneralName::DNSName(name) => Some((*name).to_owned()),
            _ => None,
        })
        .collect()
}

const SIGNATURE_NAMES: [(&[u64], &str); 7] = [
    (&[1, 2, 840, 10045, 4, 3, 2], "ECDSA-SHA256"),
    (&[1, 2, 840, 10045, 4, 3, 3], "ECDSA-SHA384"),
    (&[1, 2, 840, 10045, 4, 3, 4], "ECDSA-SHA512"),
    (&[1, 2, 840, 113_549, 1, 1, 11], "SHA256-RSA"),
    (&[1, 2, 840, 113_549, 1, 1, 12], "SHA384-RSA"),
    (&[1, 2, 840, 113_549, 1, 1, 13], "SHA512-RSA"),
    (&[1, 3, 101, 112], "Ed25519"),
];

const KEY_NAMES: [(&[u64], &str); 3] = [
    (&[1, 2, 840, 113_549, 1, 1, 1], "RSA"),
    (&[1, 2, 840, 10045, 2, 1], "ECDSA"),
    (&[1, 3, 101, 112], "Ed25519"),
];

fn oid_is(algorithm: &x509_parser::asn1_rs::Oid<'_>, arcs: &[u64]) -> bool {
    algorithm
        .iter()
        .is_some_and(|ids| ids.eq(arcs.iter().copied()))
}

fn signature_name(algorithm: &x509_parser::asn1_rs::Oid<'_>) -> String {
    SIGNATURE_NAMES
        .iter()
        .find(|(arcs, _)| oid_is(algorithm, arcs))
        .map_or_else(|| algorithm.to_id_string(), |(_, name)| (*name).to_owned())
}

fn key_name(algorithm: &x509_parser::asn1_rs::Oid<'_>) -> String {
    KEY_NAMES
        .iter()
        .find(|(arcs, _)| oid_is(algorithm, arcs))
        .map_or_else(|| algorithm.to_id_string(), |(_, name)| (*name).to_owned())
}

fn report_lines(report: &PingReport) -> Vec<String> {
    let mut rows = vec![
        ("TLS Version:".to_owned(), report.version.clone()),
        (
            "TLS Post-Quantum key exchange:".to_owned(),
            format!(
                "{} ({})",
                report.group.to_ascii_uppercase().contains("MLKEM"),
                report.group
            ),
        ),
        (
            "Certificate chain's total length:".to_owned(),
            format!("{} (certs count: {})", report.chain_len, report.count),
        ),
    ];
    if let Some(signature) = &report.signature {
        rows.push(("Cert's signature algorithm:".to_owned(), signature.clone()));
    }
    if let Some(public_key) = &report.public_key {
        rows.push(("Cert's publicKey algorithm:".to_owned(), public_key.clone()));
    }
    if let Some(leaf_hash) = &report.leaf_hash {
        rows.push(("Cert's leaf SHA256:".to_owned(), leaf_hash.clone()));
    }
    for (common_name, hash) in &report.authorities {
        rows.push((format!("Cert's CA <{common_name}> SHA256:"), hash.clone()));
    }
    if !report.domains.is_empty() {
        rows.push((
            "Cert's allowed domains:".to_owned(),
            format!("[{}]", report.domains.join(" ")),
        ));
    }
    align_rows(&rows)
}

#[derive(Debug)]
struct NoVerify;

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    const ECH_PRIVATE: [u8; 32] = [
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
        26, 27, 28, 29, 30, 31, 32,
    ];

    fn standard(data: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(data)
    }

    fn pem_armor(label: &str) -> (String, String) {
        (
            format!("-----BEGIN {label}-----"),
            format!("-----END {label}-----"),
        )
    }

    fn pem_contents(text: &str) -> Vec<u8> {
        let (_, pem) = x509_parser::pem::parse_x509_pem(text.as_bytes()).expect("pem");
        pem.contents
    }

    fn now_seconds() -> i64 {
        time::OffsetDateTime::now_utc().unix_timestamp()
    }

    #[test]
    fn go_durations_parse_like_the_reference() {
        assert_eq!(parse_go_duration("2160h"), Some(time::Duration::days(90)));
        assert_eq!(parse_go_duration("90m"), Some(time::Duration::minutes(90)));
        assert_eq!(parse_go_duration("1.5h"), Some(time::Duration::minutes(90)));
        assert_eq!(
            parse_go_duration("1h30m"),
            Some(time::Duration::minutes(90))
        );
        assert_eq!(parse_go_duration("-1h"), Some(time::Duration::hours(-1)));
        assert_eq!(parse_go_duration("0"), Some(time::Duration::ZERO));
        for invalid in ["", "10", "h", "1x", "1..5h", "1h-30m"] {
            assert_eq!(parse_go_duration(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn certificate_matches_the_reference_fields() {
        let before = now_seconds();
        let (cert_pem, key_pem) = mint_certificate(
            "Xray Inc",
            "Xray Inc",
            &["example.com".to_owned(), "*.example.com".to_owned()],
            true,
            time::Duration::hours(24),
        )
        .expect("mint");
        let after = now_seconds();
        assert!(cert_pem.starts_with(&pem_armor("CERTIFICATE").0));
        assert!(key_pem.starts_with(&pem_armor("PRIVATE KEY").0));
        rcgen::KeyPair::from_pem(&key_pem).expect("a label-driven parser reads the key");
        let der = pem_contents(&cert_pem);
        let (_, parsed) = x509_parser::parse_x509_certificate(&der).expect("parse");
        assert_eq!(
            parsed
                .subject()
                .iter_common_name()
                .next()
                .unwrap()
                .as_str()
                .unwrap(),
            "Xray Inc"
        );
        assert_eq!(
            parsed
                .subject()
                .iter_organization()
                .next()
                .unwrap()
                .as_str()
                .unwrap(),
            "Xray Inc"
        );
        assert!(parsed.is_ca());
        let usage = parsed.key_usage().unwrap().unwrap();
        assert!(usage.value.digital_signature());
        assert!(usage.value.key_encipherment());
        assert!(usage.value.key_cert_sign());
        assert!(
            parsed
                .extended_key_usage()
                .unwrap()
                .unwrap()
                .value
                .server_auth
        );
        assert_eq!(
            dns_names(&parsed),
            vec!["example.com".to_owned(), "*.example.com".to_owned()]
        );
        let serial = parsed.raw_serial();
        let significant = serial.strip_prefix(&[0]).unwrap_or(serial);
        assert!(!significant.is_empty() && significant.len() <= 16);
        assert!((parsed.validity().not_before.timestamp() - (before - 3600)).abs() <= 5);
        assert!((parsed.validity().not_after.timestamp() - (after + 86_400)).abs() <= 5);
    }

    #[test]
    fn a_non_ca_certificate_has_no_cert_sign_usage() {
        let (cert_pem, key_pem) =
            mint_certificate("leaf", "org", &[], false, time::Duration::hours(1)).expect("mint");
        let der = pem_contents(&cert_pem);
        let (_, parsed) = x509_parser::parse_x509_certificate(&der).expect("parse");
        assert!(!parsed.is_ca());
        assert!(!parsed.key_usage().unwrap().unwrap().value.key_cert_sign());
        assert_eq!(dns_names(&parsed), Vec::<String>::new());
        assert_ne!(cert_pem, key_pem);
    }

    #[test]
    fn certificate_json_is_the_reference_shape() {
        let (cert_begin, cert_end) = pem_armor("CERTIFICATE");
        let (key_begin, key_end) = pem_armor("PRIVATE KEY");
        let output = certificate_json(
            &format!("{cert_begin}\nAAAA\n{cert_end}\n"),
            &format!("{key_begin}\nBBBB\n{key_end}\n"),
        );
        let expected = format!(
            "{{\n  \"certificate\": [\n    \"{cert_begin}\",\n    \"AAAA\",\n    \"{cert_end}\"\n  ],\n  \"key\": [\n    \"{key_begin}\",\n    \"BBBB\",\n    \"{key_end}\"\n  ]\n}}\n"
        );
        assert_eq!(output, expected);
    }

    #[test]
    fn hashing_uses_the_whole_der_and_matches_the_reference_layout() {
        let (leaf_pem, _) = mint_certificate(
            "Leaf CN",
            "org",
            &["leaf.example".to_owned()],
            false,
            time::Duration::hours(1),
        )
        .expect("leaf");
        let (ca_pem, _) =
            mint_certificate("Inter CN", "org", &[], true, time::Duration::hours(1)).expect("ca");
        let leaf_der = pem_contents(&leaf_pem);
        let ca_der = pem_contents(&ca_pem);
        let pem_chain = format!("{leaf_pem}{ca_pem}");
        let der_chain: Vec<u8> = [leaf_der.clone(), ca_der.clone()].concat();
        let expected = format!(
            "Leaf SHA256:           {}\nCA <Inter CN> SHA256:  {}\n",
            hex_digest(&leaf_der),
            hex_digest(&ca_der)
        );
        assert_eq!(hash_output(pem_chain.as_bytes()), expected);
        assert_eq!(hash_output(&der_chain), expected);
        assert_eq!(hash_output(b""), "No certificates found\n");
        assert!(hash_output(&[0x30, 0x00]).starts_with("Unable to parse certificates: "));
    }

    #[test]
    fn ech_matches_the_go_reference_vector() {
        let (config_buffer, key_buffer) = ech_from_private(&ECH_PRIVATE, "example.com");
        assert_eq!(
            standard(&config_buffer),
            "AF7+DQBaAAAgACAHo3y8FCCTyLdV3BsQ6Gy0JjdK0WqoU+0L38CyuG0cfAAkAAEAAQABAAIAAQADAAIAAQACAAIAAgADAAMAAQADAAIAAwADAAtleGFtcGxlLmNvbQAA"
        );
        assert_eq!(
            standard(&key_buffer),
            "ACABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fIABe/g0AWgAAIAAgB6N8vBQgk8i3VdwbEOhstCY3StFqqFPtC9/AsrhtHHwAJAABAAEAAQACAAEAAwACAAEAAgACAAIAAwADAAEAAwACAAMAAwALZXhhbXBsZS5jb20AAA=="
        );
        let (restored_config, restored_keys) =
            restore_ech(&standard(&key_buffer)).expect("restore");
        assert_eq!(restored_config, config_buffer);
        assert_eq!(restored_keys, key_buffer);
        assert!(restore_ech("not base64!").is_err());
        assert!(restore_ech("AAAA").is_err());
        assert_eq!(
            pem_block("ECH KEYS", &[1, 2, 3]),
            "-----BEGIN ECH KEYS-----\nAQID\n-----END ECH KEYS-----\n"
        );
    }

    #[test]
    fn rows_align_to_the_widest_label_plus_two_spaces() {
        assert_eq!(
            align_rows(&[
                ("A:".to_owned(), "1".to_owned()),
                ("Long:".to_owned(), "2".to_owned())
            ]),
            vec!["A:     1".to_owned(), "Long:  2".to_owned()]
        );
        assert_eq!(
            align_rows(&[
                ("A:".to_owned(), "1".to_owned()),
                ("é:".to_owned(), "2".to_owned())
            ]),
            vec!["A:  1".to_owned(), "é:  2".to_owned()]
        );
        let report = PingReport {
            version: "TLS 1.3".to_owned(),
            group: "X25519MLKEM768".to_owned(),
            chain_len: 123,
            count: 2,
            signature: Some("ECDSA-SHA256".to_owned()),
            public_key: Some("ECDSA".to_owned()),
            leaf_hash: Some("aa".to_owned()),
            authorities: vec![("Root".to_owned(), "bb".to_owned())],
            domains: vec!["example.com".to_owned()],
        };
        let lines = report_lines(&report);
        assert!(lines[1].contains("true (X25519MLKEM768)"));
        assert!(
            lines
                .iter()
                .any(|line| line.contains("123 (certs count: 2)"))
        );
        assert!(
            lines
                .iter()
                .any(|line| line.contains("Cert's CA <Root> SHA256:"))
        );
        assert!(lines.iter().any(|line| line.contains("[example.com]")));
    }

    #[test]
    fn host_ports_split_like_the_reference() {
        assert_eq!(
            split_host_port("example.com"),
            ("example.com".to_owned(), 443)
        );
        assert_eq!(
            split_host_port("example.com:8443"),
            ("example.com".to_owned(), 8443)
        );
        assert_eq!(split_host_port("127.0.0.1"), ("127.0.0.1".to_owned(), 443));
        assert_eq!(
            split_host_port("127.0.0.1:8443"),
            ("127.0.0.1".to_owned(), 8443)
        );
        assert_eq!(split_host_port("::1"), ("::1".to_owned(), 443));
        assert_eq!(split_host_port("[::1]:8443"), ("::1".to_owned(), 8443));
    }

    fn loopback_server(name: &str) -> (u16, std::thread::JoinHandle<()>) {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
        let mut params = rcgen::CertificateParams::default();
        let mut distinguished = rcgen::DistinguishedName::new();
        distinguished.push(rcgen::DnType::CommonName, name);
        params.distinguished_name = distinguished;
        params.subject_alt_names = vec![rcgen::SanType::DnsName(
            name.to_owned().try_into().expect("dns"),
        )];
        let certificate = params.self_signed(&key).expect("cert");
        let certificates = vec![CertificateDer::from(certificate.der().to_vec())];
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let handle = std::thread::spawn(move || {
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let config = rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("versions")
                .with_no_client_auth()
                .with_single_cert(certificates, private_key)
                .expect("server config");
            let config = Arc::new(config);
            for stream in listener.incoming().take(3) {
                let mut stream = stream.expect("accept");
                let mut connection = rustls::ServerConnection::new(config.clone()).expect("conn");
                while connection.is_handshaking() {
                    if connection.complete_io(&mut stream).is_err() {
                        break;
                    }
                }
                if connection.is_handshaking() {
                    continue;
                }
                connection.send_close_notify();
                let _ = connection.complete_io(&mut stream);
            }
        });
        (port, handle)
    }

    #[test]
    fn ping_handshakes_without_and_with_sni() {
        let (port, server) = loopback_server("localhost");
        let ip: IpAddr = "127.0.0.1".parse().expect("ip");
        let no_sni = handshake(
            ip,
            port,
            rustls::pki_types::ServerName::IpAddress(ip.into()),
            false,
        )
        .expect("no-sni handshake");
        assert_eq!(no_sni.version, "TLS 1.3");
        assert_eq!(no_sni.count, 1);
        assert!(no_sni.chain_len > 0);
        assert!(no_sni.leaf_hash.is_some());
        assert_eq!(no_sni.domains, vec!["localhost".to_owned()]);
        let sni = handshake(
            ip,
            port,
            rustls::pki_types::ServerName::try_from("localhost".to_owned()).expect("sni"),
            false,
        )
        .expect("sni handshake");
        assert_eq!(sni.leaf_hash, no_sni.leaf_hash);
        let insecure_only = handshake(
            ip,
            port,
            rustls::pki_types::ServerName::try_from("localhost".to_owned()).expect("sni"),
            true,
        );
        assert!(matches!(insecure_only, Err(HandshakeError::Handshake(_))));
        server.join().expect("server");
    }
}

#[cfg(test)]
mod tls_cost {
    use super::*;
    use base64::Engine as _;
    use sha2::{Digest as _, Sha256};
    use std::hint::black_box;

    const ECH_PRIVATE: [u8; 32] = [
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
        26, 27, 28, 29, 30, 31, 32,
    ];

    fn old_hex_digest(der: &[u8]) -> String {
        let digest = Sha256::digest(der);
        let mut out = String::with_capacity(64);
        for byte in digest {
            out.push(char::from(b"0123456789abcdef"[usize::from(byte >> 4)]));
            out.push(char::from(b"0123456789abcdef"[usize::from(byte & 0x0f)]));
        }
        out
    }

    #[inline(never)]
    fn digest_fast(der: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(super::hex_digest(black_box(der)).len());
        }
        total
    }

    #[inline(never)]
    fn digest_old(der: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(old_hex_digest(black_box(der)).len());
        }
        total
    }

    #[test]
    fn the_certificate_digest_costs_one_table_walk() {
        let der = vec![0xa5u8; 1024];
        assert_eq!(digest_fast(&der, 4), digest_old(&der, 4));
        assert_eq!(super::hex_digest(&der), old_hex_digest(&der));
    }

    fn old_push_json_lines(out: &mut String, pem: &str) {
        let lines: Vec<&str> = pem.trim().lines().collect();
        for (index, line) in lines.iter().enumerate() {
            if index > 0 {
                out.push_str(",\n");
            }
            out.push_str("    \"");
            for character in line.chars() {
                match character {
                    '"' | '\\' => {
                        out.push('\\');
                        out.push(character);
                    }
                    _ => out.push(character),
                }
            }
            out.push('"');
        }
    }

    #[inline(never)]
    fn json_fast(pem: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut out = String::new();
            super::push_json_lines(&mut out, black_box(pem));
            total = total.wrapping_add(black_box(out).len());
        }
        total
    }

    #[inline(never)]
    fn json_old(pem: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut out = String::new();
            old_push_json_lines(&mut out, black_box(pem));
            total = total.wrapping_add(black_box(out).len());
        }
        total
    }

    #[test]
    fn the_pem_json_lines_cost_the_copy() {
        let line = "A".repeat(64);
        let pem = format!("-----BEGIN CERTIFICATE-----\n{line}\n-----END CERTIFICATE-----\n");
        assert_eq!(json_fast(&pem, 4), json_old(&pem, 4));
        let mut fast = String::new();
        let mut old = String::new();
        super::push_json_lines(&mut fast, &pem);
        old_push_json_lines(&mut old, &pem);
        assert_eq!(fast, old);
        let escaped = "a\"b\\c";
        super::push_json_lines(&mut fast, escaped);
        old_push_json_lines(&mut old, escaped);
        assert_eq!(fast, old);
    }

    fn old_align_rows(rows: &[(String, String)]) -> Vec<String> {
        let width = rows
            .iter()
            .map(|(label, _)| label.chars().count())
            .max()
            .unwrap_or(0);
        rows.iter()
            .map(|(label, value)| {
                let pad = width + 2 - label.chars().count();
                format!("{label}{}{value}", " ".repeat(pad))
            })
            .collect()
    }

    #[inline(never)]
    fn align_fast(rows: &[(String, String)], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(super::align_rows(black_box(rows)).join("\n").len());
        }
        total
    }

    #[inline(never)]
    fn align_old(rows: &[(String, String)], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(old_align_rows(black_box(rows)).join("\n").len());
        }
        total
    }

    #[test]
    fn the_aligned_rows_cost_the_format() {
        let rows: Vec<(String, String)> = (0..8)
            .map(|index| (format!("Label {index}:"), "value".repeat(index + 1)))
            .collect();
        assert_eq!(align_fast(&rows, 4), align_old(&rows, 4));
        assert_eq!(super::align_rows(&rows), old_align_rows(&rows));
    }

    fn old_pem_block(label: &str, data: &[u8]) -> String {
        let encoded = base64::engine::general_purpose::STANDARD.encode(data);
        let mut out = format!("-----BEGIN {label}-----\n");
        for line in encoded.as_bytes().chunks(64) {
            out.push_str(&String::from_utf8_lossy(line));
            out.push('\n');
        }
        out.push_str("-----END ");
        out.push_str(label);
        out.push_str("-----\n");
        out
    }

    #[inline(never)]
    fn pem_fast(label: &str, data: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(super::pem_block(black_box(label), black_box(data)).len());
        }
        total
    }

    #[inline(never)]
    fn pem_old(label: &str, data: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(old_pem_block(black_box(label), black_box(data)).len());
        }
        total
    }

    #[test]
    fn the_pem_block_costs_the_line_copy() {
        let data = vec![0x5au8; 1024];
        assert_eq!(
            pem_fast("ECH KEYS", &data, 4),
            pem_old("ECH KEYS", &data, 4)
        );
        assert_eq!(
            super::pem_block("ECH KEYS", &data),
            old_pem_block("ECH KEYS", &data)
        );
    }

    fn old_length_prefixed(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + data.len());
        out.extend_from_slice(&u16::try_from(data.len()).unwrap_or(u16::MAX).to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    fn old_ech_config(public_key: &[u8], server_name: &str) -> Vec<u8> {
        let name = server_name.as_bytes();
        let mut contents = Vec::new();
        contents.push(0);
        contents.extend_from_slice(&ECH_KEM_X25519.to_be_bytes());
        contents.extend_from_slice(&old_length_prefixed(public_key));
        let mut ciphers = Vec::with_capacity(ECH_CIPHERS.len() * 4);
        for (kdf, aead) in ECH_CIPHERS {
            ciphers.extend_from_slice(&kdf.to_be_bytes());
            ciphers.extend_from_slice(&aead.to_be_bytes());
        }
        contents.extend_from_slice(&old_length_prefixed(&ciphers));
        contents.push(0);
        contents.push(u8::try_from(name.len()).unwrap_or(u8::MAX));
        contents.extend_from_slice(name);
        contents.extend_from_slice(&old_length_prefixed(&[]));
        let mut config = ECH_VERSION.to_be_bytes().to_vec();
        config.extend_from_slice(&old_length_prefixed(&contents));
        config
    }

    #[inline(never)]
    fn ech_fast(public_key: &[u8], name: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total =
                total.wrapping_add(super::ech_config(black_box(public_key), black_box(name)).len());
        }
        total
    }

    #[inline(never)]
    fn ech_old(public_key: &[u8], name: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total =
                total.wrapping_add(old_ech_config(black_box(public_key), black_box(name)).len());
        }
        total
    }

    #[test]
    fn the_ech_config_costs_the_length_copies() {
        let key = [0x33u8; 32];
        assert_eq!(
            ech_fast(&key, "example.com", 4),
            ech_old(&key, "example.com", 4)
        );
        assert_eq!(
            super::ech_config(&key, "example.com"),
            old_ech_config(&key, "example.com")
        );
    }

    fn old_restore_ech(input: &str) -> Result<(Vec<u8>, Vec<u8>), String> {
        let keys = base64::engine::general_purpose::STANDARD
            .decode(input)
            .map_err(|error| error.to_string())?;
        let mut config_buffer = Vec::new();
        let mut at = 0;
        while at < keys.len() {
            let _private = super::read_sequence(&keys, &mut at)?;
            let config = super::read_sequence(&keys, &mut at)?;
            config_buffer.extend_from_slice(&old_length_prefixed(config));
        }
        if config_buffer.is_empty() {
            return Err("invalid length".to_owned());
        }
        Ok((config_buffer, keys))
    }

    #[inline(never)]
    fn restore_fast(input: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let (config, keys) = super::restore_ech(black_box(input)).expect("restores");
            total = total.wrapping_add(config.len() + keys.len());
        }
        total
    }

    #[inline(never)]
    fn restore_old(input: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let (config, keys) = old_restore_ech(black_box(input)).expect("restores");
            total = total.wrapping_add(config.len() + keys.len());
        }
        total
    }

    #[test]
    fn the_restored_ech_costs_the_length_copies() {
        let (_, key_buffer) = ech_from_private(&ECH_PRIVATE, "example.com");
        let mut repeated = Vec::new();
        for _ in 0..16 {
            repeated.extend_from_slice(&key_buffer);
        }
        let input = base64::engine::general_purpose::STANDARD.encode(&repeated);
        assert_eq!(restore_fast(&input, 4), restore_old(&input, 4));
        assert_eq!(
            super::restore_ech(&input).expect("restores"),
            old_restore_ech(&input).expect("restores")
        );
    }

    fn old_hash_output(data: &[u8]) -> String {
        let certificates = match super::parse_certificates(data) {
            Ok(certificates) => certificates,
            Err(error) => return format!("{error}\n"),
        };
        if certificates.is_empty() {
            return "No certificates found\n".to_owned();
        }
        let rows: Vec<(String, String)> = certificates
            .iter()
            .enumerate()
            .map(|(index, (der, ca))| {
                let hash = super::hex_digest(der.as_ref());
                if index == 0 {
                    ("Leaf SHA256:".to_owned(), hash)
                } else {
                    (format!("CA <{ca}> SHA256:"), hash)
                }
            })
            .collect();
        let mut out = old_align_rows(&rows).join("\n");
        out.push('\n');
        out
    }

    #[inline(never)]
    fn hash_fast(data: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(super::hash_output(black_box(data)).len());
        }
        total
    }

    #[inline(never)]
    fn hash_old(data: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(old_hash_output(black_box(data)).len());
        }
        total
    }

    #[test]
    fn the_hash_report_costs_the_join() {
        let (leaf, _) = mint_certificate(
            "Leaf CN",
            "org",
            &["leaf.example".to_owned()],
            false,
            time::Duration::hours(1),
        )
        .expect("leaf");
        let (ca, _) =
            mint_certificate("Inter CN", "org", &[], true, time::Duration::hours(1)).expect("ca");
        let chain = format!("{leaf}{ca}");
        assert_eq!(
            hash_fast(chain.as_bytes(), 4),
            hash_old(chain.as_bytes(), 4)
        );
        assert_eq!(
            super::hash_output(chain.as_bytes()),
            old_hash_output(chain.as_bytes())
        );
    }

    fn old_split_host_port(target: &str) -> (String, u16) {
        if let Ok(address) = target.parse::<std::net::SocketAddr>() {
            return (address.ip().to_string(), address.port());
        }
        if target.parse::<IpAddr>().is_ok() {
            return (target.to_owned(), 443);
        }
        match target.rsplit_once(':') {
            Some((host, port)) if port.parse::<u16>().is_ok() => {
                (host.to_owned(), port.parse().unwrap_or(443))
            }
            _ => (target.to_owned(), 443),
        }
    }

    #[inline(never)]
    fn split_fast(target: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let (host, port) = super::split_host_port(black_box(target));
            total = total.wrapping_add(host.len() + usize::from(port));
        }
        total
    }

    #[inline(never)]
    fn split_old(target: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let (host, port) = old_split_host_port(black_box(target));
            total = total.wrapping_add(host.len() + usize::from(port));
        }
        total
    }

    #[test]
    fn the_host_port_costs_one_parse() {
        let target = "example.com:8443";
        assert_eq!(split_fast(target, 4), split_old(target, 4));
        assert_eq!(super::split_host_port(target), old_split_host_port(target));
    }

    #[inline(never)]
    fn duration_fast(text: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                super::parse_go_duration(black_box(text))
                    .expect("duration")
                    .whole_nanoseconds() as usize,
            );
        }
        total
    }

    #[inline(never)]
    fn duration_old(text: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                super::parse_go_duration_float(black_box(text))
                    .expect("duration")
                    .whole_nanoseconds() as usize,
            );
        }
        total
    }

    #[test]
    fn the_integer_duration_costs_one_parse() {
        assert_eq!(duration_fast("2160h", 4), duration_old("2160h", 4));
        for text in ["2160h", "90m", "1h30m", "-1h", "0", "1.5h", "10"] {
            assert_eq!(
                super::parse_go_duration(text),
                super::parse_go_duration_float(text),
                "{text}"
            );
        }
    }

    fn old_dns_names(certificate: &x509_parser::certificate::X509Certificate<'_>) -> Vec<String> {
        let Ok(Some(extension)) = certificate.subject_alternative_name() else {
            return Vec::new();
        };
        extension
            .value
            .general_names
            .iter()
            .filter_map(|name| match name {
                x509_parser::extensions::GeneralName::DNSName(name) => Some((*name).to_owned()),
                _ => None,
            })
            .collect()
    }

    #[inline(never)]
    fn dns_fast(
        certificate: &x509_parser::certificate::X509Certificate<'_>,
        rounds: usize,
    ) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(super::dns_names(black_box(certificate)).len());
        }
        total
    }

    #[inline(never)]
    fn dns_old(
        certificate: &x509_parser::certificate::X509Certificate<'_>,
        rounds: usize,
    ) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(old_dns_names(black_box(certificate)).len());
        }
        total
    }

    #[test]
    fn the_dns_names_cost_one_allocation() {
        let domains: Vec<String> = (0..64).map(|index| format!("d{index}.example")).collect();
        let (pem, _) =
            mint_certificate("Leaf CN", "org", &domains, false, time::Duration::hours(1))
                .expect("leaf");
        let (_, pem) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).expect("pem");
        let (_, certificate) = x509_parser::parse_x509_certificate(&pem.contents).expect("parse");
        assert_eq!(dns_fast(&certificate, 4), dns_old(&certificate, 4));
        assert_eq!(super::dns_names(&certificate), old_dns_names(&certificate));
    }
}

#[cfg(test)]
mod tls_cost_more {
    use super::*;
    use base64::Engine as _;
    use std::hint::black_box;

    fn old_push_json_lines(out: &mut String, pem: &str) {
        let lines: Vec<&str> = pem.trim().lines().collect();
        for (index, line) in lines.iter().enumerate() {
            if index > 0 {
                out.push_str(",\n");
            }
            out.push_str("    \"");
            for character in line.chars() {
                match character {
                    '"' | '\\' => {
                        out.push('\\');
                        out.push(character);
                    }
                    _ => out.push(character),
                }
            }
            out.push('"');
        }
    }

    fn old_certificate_json(cert_pem: &str, key_pem: &str) -> String {
        let mut out = String::from("{\n  \"certificate\": [\n");
        old_push_json_lines(&mut out, cert_pem);
        out.push_str("\n  ],\n  \"key\": [\n");
        old_push_json_lines(&mut out, key_pem);
        out.push_str("\n  ]\n}\n");
        out
    }

    #[inline(never)]
    fn cert_json_fast(cert: &str, key: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total =
                total.wrapping_add(super::certificate_json(black_box(cert), black_box(key)).len());
        }
        total
    }

    #[inline(never)]
    fn cert_json_old(cert: &str, key: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(old_certificate_json(black_box(cert), black_box(key)).len());
        }
        total
    }

    #[test]
    fn the_certificate_json_costs_the_line_copy() {
        let line = "A".repeat(64);
        let cert = format!("-----BEGIN CERTIFICATE-----\n{line}\n-----END CERTIFICATE-----\n");
        let key = format!("-----BEGIN PRIVATE KEY-----\n{line}\n-----END PRIVATE KEY-----\n");
        assert_eq!(
            cert_json_fast(&cert, &key, 4),
            cert_json_old(&cert, &key, 4)
        );
        assert_eq!(
            super::certificate_json(&cert, &key),
            old_certificate_json(&cert, &key)
        );
    }

    fn old_align_rows(rows: &[(String, String)]) -> Vec<String> {
        let width = rows
            .iter()
            .map(|(label, _)| label.chars().count())
            .max()
            .unwrap_or(0);
        rows.iter()
            .map(|(label, value)| {
                let pad = width + 2 - label.chars().count();
                format!("{label}{}{value}", " ".repeat(pad))
            })
            .collect()
    }

    fn old_report_lines(report: &PingReport) -> Vec<String> {
        let mut rows = vec![
            ("TLS Version:".to_owned(), report.version.clone()),
            (
                "TLS Post-Quantum key exchange:".to_owned(),
                format!(
                    "{} ({})",
                    report.group.to_ascii_uppercase().contains("MLKEM"),
                    report.group
                ),
            ),
            (
                "Certificate chain's total length:".to_owned(),
                format!("{} (certs count: {})", report.chain_len, report.count),
            ),
        ];
        if let Some(signature) = &report.signature {
            rows.push(("Cert's signature algorithm:".to_owned(), signature.clone()));
        }
        if let Some(public_key) = &report.public_key {
            rows.push(("Cert's publicKey algorithm:".to_owned(), public_key.clone()));
        }
        if let Some(leaf_hash) = &report.leaf_hash {
            rows.push(("Cert's leaf SHA256:".to_owned(), leaf_hash.clone()));
        }
        for (common_name, hash) in &report.authorities {
            rows.push((format!("Cert's CA <{common_name}> SHA256:"), hash.clone()));
        }
        if !report.domains.is_empty() {
            rows.push((
                "Cert's allowed domains:".to_owned(),
                format!("[{}]", report.domains.join(" ")),
            ));
        }
        old_align_rows(&rows)
    }

    fn sample_report() -> PingReport {
        PingReport {
            version: "TLS 1.3".to_owned(),
            group: "X25519MLKEM768".to_owned(),
            chain_len: 1234,
            count: 3,
            signature: Some("ECDSA-SHA256".to_owned()),
            public_key: Some("ECDSA".to_owned()),
            leaf_hash: Some("aa".repeat(32)),
            authorities: (0..4)
                .map(|index| (format!("Root {index}"), "bb".repeat(32)))
                .collect(),
            domains: (0..8).map(|index| format!("d{index}.example")).collect(),
        }
    }

    #[inline(never)]
    fn report_fast(report: &PingReport, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(super::report_lines(black_box(report)).join("\n").len());
        }
        total
    }

    #[inline(never)]
    fn report_old(report: &PingReport, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(old_report_lines(black_box(report)).join("\n").len());
        }
        total
    }

    #[test]
    fn the_ping_rows_cost_the_format() {
        let report = sample_report();
        assert_eq!(report_fast(&report, 4), report_old(&report, 4));
        assert_eq!(super::report_lines(&report), old_report_lines(&report));
    }

    fn old_parse_certificates(data: &[u8]) -> Result<Vec<(Vec<u8>, String)>, String> {
        let mut certificates = Vec::new();
        if data.windows(5).any(|window| window == b"BEGIN".as_slice()) {
            let mut rest = data;
            while let Ok((next, pem)) = x509_parser::pem::parse_x509_pem(rest) {
                rest = next;
                let (_, certificate) = x509_parser::parse_x509_certificate(&pem.contents)
                    .map_err(|error| format!("Unable to decode certificate: {error}"))?;
                certificates.push((
                    certificate.as_raw().to_vec(),
                    super::common_name(&certificate),
                ));
            }
        } else {
            let mut rest = data;
            while !rest.is_empty() {
                let (next, certificate) = x509_parser::parse_x509_certificate(rest)
                    .map_err(|error| format!("Unable to parse certificates: {error}"))?;
                certificates.push((
                    rest[..rest.len() - next.len()].to_vec(),
                    super::common_name(&certificate),
                ));
                rest = next;
            }
        }
        Ok(certificates)
    }

    #[inline(never)]
    fn parse_fast(data: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let certificates = super::parse_certificates(black_box(data)).expect("parses");
            total =
                total.wrapping_add(certificates.iter().map(|(der, _)| der.len()).sum::<usize>());
        }
        total
    }

    #[inline(never)]
    fn parse_old(data: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let certificates = old_parse_certificates(black_box(data)).expect("parses");
            total =
                total.wrapping_add(certificates.iter().map(|(der, _)| der.len()).sum::<usize>());
        }
        total
    }

    #[test]
    fn the_der_chain_costs_the_der_copy() {
        let (leaf, _) = mint_certificate(
            "Leaf CN",
            "org",
            &["leaf.example".to_owned()],
            false,
            time::Duration::hours(1),
        )
        .expect("leaf");
        let (ca, _) =
            mint_certificate("Inter CN", "org", &[], true, time::Duration::hours(1)).expect("ca");
        let mut chain = Vec::new();
        for pem in [leaf, ca] {
            let (_, pem) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).expect("pem");
            chain.extend_from_slice(&pem.contents);
        }
        assert_eq!(parse_fast(&chain, 4), parse_old(&chain, 4));
        let fast = super::parse_certificates(&chain).expect("parses");
        let old = old_parse_certificates(&chain).expect("parses");
        assert_eq!(fast.len(), old.len());
        for ((fast_der, fast_ca), (old_der, old_ca)) in fast.iter().zip(&old) {
            assert_eq!(fast_der.as_ref(), old_der.as_slice());
            assert_eq!(fast_ca, old_ca);
        }
    }

    fn old_hash_output(data: &[u8]) -> String {
        let certificates = match old_parse_certificates(data) {
            Ok(certificates) => certificates,
            Err(error) => return format!("{error}\n"),
        };
        if certificates.is_empty() {
            return "No certificates found\n".to_owned();
        }
        let rows: Vec<(String, String)> = certificates
            .iter()
            .enumerate()
            .map(|(index, (der, ca))| {
                let hash = super::hex_digest(der);
                if index == 0 {
                    ("Leaf SHA256:".to_owned(), hash)
                } else {
                    (format!("CA <{ca}> SHA256:"), hash)
                }
            })
            .collect();
        let mut out = old_align_rows(&rows).join("\n");
        out.push('\n');
        out
    }

    #[inline(never)]
    fn hash_fast(data: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(super::hash_output(black_box(data)).len());
        }
        total
    }

    #[inline(never)]
    fn hash_old(data: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(old_hash_output(black_box(data)).len());
        }
        total
    }

    #[test]
    fn the_der_chain_costs_the_copy_and_the_join() {
        let (leaf, _) = mint_certificate(
            "Leaf CN",
            "org",
            &["leaf.example".to_owned()],
            false,
            time::Duration::hours(1),
        )
        .expect("leaf");
        let (ca, _) =
            mint_certificate("Inter CN", "org", &[], true, time::Duration::hours(1)).expect("ca");
        let mut chain = Vec::new();
        for pem in [leaf, ca] {
            let (_, pem) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).expect("pem");
            chain.extend_from_slice(&pem.contents);
        }
        assert_eq!(hash_fast(&chain, 4), hash_old(&chain, 4));
        assert_eq!(super::hash_output(&chain), old_hash_output(&chain));
    }
}
