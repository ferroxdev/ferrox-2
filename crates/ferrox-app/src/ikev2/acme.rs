use std::fmt::Write as _;
use std::fs;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use boring::bn::{BigNum, BigNumContext};
use boring::ec::{EcGroup, EcKey};
use boring::ecdsa::EcdsaSig;
use boring::hash::MessageDigest;
use boring::nid::Nid;
use boring::pkey::{Id, PKey, Private};
use boring::rsa::Rsa;
use boring::sign::Signer;
use boring::ssl::{AlpnError, SslAcceptor, SslMethod, select_next_proto};
use boring::x509::X509;
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha1::Sha1;
use sha2::{Digest as _, Sha256};

use crate::foxy_account::{Endpoint, Reply, ask_within};
use crate::json::{self, Json};

const REQUEST_BUDGET: Duration = Duration::from_secs(45);
const POLL_BUDGET: Duration = Duration::from_secs(180);
const ZEROSSL_DIRECTORY: &str = "https://acme.zerossl.com/v2/DV90";
const ZEROSSL_EAB_URL: &str = "https://api.zerossl.com/acme/eab-credentials-email";

type EabBinding = (Vec<u8>, Vec<u8>, Vec<u8>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyType {
    Ed25519,
    P256,
    P384,
    Rsa2048,
    Rsa4096,
}

#[derive(Clone)]
pub(crate) struct DnsOptions {
    pub(crate) ttl: u32,
    pub(crate) propagation_delay: Duration,
    pub(crate) propagation_timeout: Option<Duration>,
    pub(crate) resolvers: Vec<String>,
    pub(crate) override_domain: String,
    pub(crate) provider: DnsProvider,
}

#[derive(Clone)]
pub(crate) enum DnsProvider {
    Cloudflare {
        api_token: String,
        zone_token: String,
    },
    AliDns {
        access_key_id: String,
        access_key_secret: String,
        region_id: String,
        security_token: String,
    },
    AcmeDns {
        username: String,
        password: String,
        subdomain: String,
        server_url: String,
    },
    Tailscale {
        endpoint: String,
    },
}

pub(crate) struct AcmeOptions {
    pub(crate) domains: Vec<String>,
    pub(crate) directory_url: String,
    pub(crate) data_directory: std::path::PathBuf,
    pub(crate) default_server_name: String,
    pub(crate) email: String,
    pub(crate) account_key: Option<String>,
    pub(crate) disable_http_challenge: bool,
    pub(crate) disable_tls_alpn_challenge: bool,
    pub(crate) alternative_http_port: Option<u16>,
    pub(crate) alternative_tls_port: Option<u16>,
    pub(crate) external_account: Option<(String, String)>,
    pub(crate) dns: Option<DnsOptions>,
    pub(crate) key_type: KeyType,
    pub(crate) profile: String,
    pub(crate) endpoint: Endpoint,
    pub(crate) headers: Vec<(String, String)>,
}

struct AcmeSession<'a> {
    options: &'a AcmeOptions,
    key: PKey<Private>,
    jwk: Json,
    algorithm: &'static str,
    coordinates: usize,
    nonce: Option<String>,
    kid: Option<String>,
    eab: Option<(String, String)>,
}

struct DnsRecord {
    provider: DnsProvider,
    endpoint: Endpoint,
    headers: Vec<(String, String)>,
    id: String,
    zone: String,
}

#[derive(Clone)]
struct HttpConfig {
    endpoint: Endpoint,
    headers: Vec<(String, String)>,
}

impl HttpConfig {
    fn request(
        &self,
        method: &str,
        url: &str,
        extra: &[(&str, &str)],
        body: &[u8],
    ) -> Result<Reply, String> {
        let (endpoint, path) = resolve_url(&self.endpoint, url)?;
        let mut headers: Vec<(&str, &str)> = self
            .headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        for (name, value) in extra {
            headers.retain(|(existing, _)| !existing.eq_ignore_ascii_case(name));
            headers.push((name, value));
        }
        let reply = ask_within(&endpoint, method, &path, &headers, body, REQUEST_BUDGET)?;
        Ok(reply)
    }
}

fn resolve_url(base: &Endpoint, url: &str) -> Result<(Endpoint, String), String> {
    if url.starts_with("https://") {
        let parsed = Endpoint::parse(url, base.roots.clone())
            .ok_or_else(|| format!("invalid ACME URL: {url}"))?;
        let path = parsed.base.clone();
        let mut endpoint = base.clone();
        endpoint.host.clone_from(&parsed.host);
        endpoint.port = parsed.port;
        endpoint.base.clone_from(&parsed.base);
        endpoint.address = parsed.address;
        endpoint.dial = None;
        endpoint.host_header = None;
        return Ok((endpoint, path));
    }
    if url.starts_with("http://") {
        return Err(format!("ACME URL must use HTTPS: {url}"));
    }
    if url.starts_with('/') {
        return Ok((base.clone(), url.to_owned()));
    }
    let directory = base
        .base
        .rsplit_once('/')
        .map_or("/", |(directory, _)| directory);
    let path = format!("{directory}/{url}");
    Ok((base.clone(), path))
}

fn absolute_url(endpoint: &Endpoint, path: &str) -> String {
    let host = if endpoint.host.contains(':') {
        format!("[{}]", endpoint.host)
    } else {
        endpoint.host.clone()
    };
    let authority = if endpoint.port == 443 {
        host
    } else {
        format!("{host}:{}", endpoint.port)
    };
    format!("https://{authority}{path}")
}

fn resolve_absolute_url(base: &Endpoint, url: &str) -> Result<String, String> {
    if url.starts_with("https://") {
        return Ok(url.to_owned());
    }
    let (endpoint, path) = resolve_url(base, url)?;
    Ok(absolute_url(&endpoint, &path))
}

fn object_body(pairs: Vec<(&str, Json)>) -> String {
    let mut out = String::new();
    json::write(
        &Json::Obj(
            pairs
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value))
                .collect(),
        ),
        &mut out,
    );
    out
}

fn required_str<'a>(value: &'a Json, name: &str) -> Result<&'a str, String> {
    value
        .get(name)
        .and_then(Json::as_str)
        .ok_or_else(|| format!("ACME response is missing `{name}`"))
}

fn optional_str<'a>(value: &'a Json, name: &str) -> Option<&'a str> {
    value.get(name).and_then(Json::as_str)
}

fn acme_error(value: &Json) -> String {
    let kind = optional_str(value, "type").unwrap_or("");
    let detail = optional_str(value, "detail").unwrap_or("");
    let subproblems =
        value
            .get("subproblems")
            .and_then(Json::as_arr)
            .map_or_else(String::new, |items| {
                items
                    .iter()
                    .filter_map(|item| {
                        let detail = optional_str(item, "detail")?;
                        Some(detail.to_owned())
                    })
                    .collect::<Vec<_>>()
                    .join("; ")
            });
    if detail.is_empty() && subproblems.is_empty() {
        return kind.to_owned();
    }
    let mut message = detail.to_owned();
    if !subproblems.is_empty() {
        if !message.is_empty() {
            message.push_str(": ");
        }
        message.push_str(&subproblems);
    }
    if kind.is_empty() {
        message
    } else {
        format!("{kind}: {message}")
    }
}

fn parse_reply_body(reply: &Reply, label: &str) -> Result<Option<Json>, String> {
    if reply.body.is_empty() {
        return Ok(None);
    }
    let text =
        std::str::from_utf8(&reply.body).map_err(|_| format!("{label}: response is not UTF-8"))?;
    json::parse_expanded(text, false)
        .map(Some)
        .map_err(|error| format!("{label}: decode response: {error}"))
}

fn status_error(reply: &Reply, label: &str) -> String {
    let detail = parse_reply_body(reply, label)
        .ok()
        .flatten()
        .map(|document| acme_error(&document))
        .filter(|message| !message.is_empty())
        .unwrap_or_else(|| {
            let text = String::from_utf8_lossy(&reply.body);
            text.chars().take(256).collect()
        });
    format!("{label}: HTTP {}: {detail}", reply.status)
}

fn check_status(reply: &Reply, label: &str) -> Result<Option<Json>, String> {
    if !(200..300).contains(&reply.status) {
        return Err(status_error(reply, label));
    }
    parse_reply_body(reply, label)
}

fn check_ok(reply: &Reply, label: &str) -> Result<(), String> {
    if (200..300).contains(&reply.status) {
        return Ok(());
    }
    Err(status_error(reply, label))
}

fn retry_after(reply: &Reply) -> Duration {
    reply
        .header("retry-after")
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map_or(Duration::from_secs(1), |seconds| {
            Duration::from_secs(seconds.clamp(1, 10))
        })
}

fn generate_key(kind: KeyType, label: &str) -> Result<PKey<Private>, String> {
    match kind {
        KeyType::Ed25519 => {
            PKey::generate(Id::ED25519).map_err(|error| format!("generate {label}: {error}"))
        }
        KeyType::P256 => generate_ec(Nid::X9_62_PRIME256V1, label),
        KeyType::P384 => generate_ec(Nid::SECP384R1, label),
        KeyType::Rsa2048 => Rsa::generate(2048)
            .map_err(|error| format!("generate {label}: {error}"))
            .and_then(|rsa| {
                PKey::from_rsa(rsa).map_err(|error| format!("generate {label}: {error}"))
            }),
        KeyType::Rsa4096 => Rsa::generate(4096)
            .map_err(|error| format!("generate {label}: {error}"))
            .and_then(|rsa| {
                PKey::from_rsa(rsa).map_err(|error| format!("generate {label}: {error}"))
            }),
    }
}

fn generate_ec(curve: Nid, label: &str) -> Result<PKey<Private>, String> {
    let group =
        EcGroup::from_curve_name(curve).map_err(|error| format!("generate {label}: {error}"))?;
    let key = EcKey::generate(&group).map_err(|error| format!("generate {label}: {error}"))?;
    PKey::from_ec_key(key).map_err(|error| format!("generate {label}: {error}"))
}

fn load_account_key(options: &AcmeOptions, directory: &Path) -> Result<PKey<Private>, String> {
    if let Some(configured) = &options.account_key {
        let trimmed = configured.trim();
        if trimmed.is_empty() {
            return Err("ACME account_key is empty".to_owned());
        }
        return PKey::private_key_from_pem(trimmed.as_bytes())
            .map_err(|error| format!("parse ACME account_key: {error}"));
    }
    let mut hasher = Sha256::new();
    hasher.update(options.directory_url.as_bytes());
    let digest = hasher.finalize();
    let mut name = String::with_capacity(20);
    name.push_str("account-");
    for byte in &digest[..8] {
        let _ = std::fmt::Write::write_fmt(&mut name, format_args!("{byte:02x}"));
    }
    name.push_str(".key");
    let path = directory.join(name);
    if let Ok(text) = fs::read_to_string(&path)
        && !text.trim().is_empty()
    {
        match PKey::private_key_from_pem(text.as_bytes()) {
            Ok(key) => return Ok(key),
            Err(error) => eprintln!("ACME account key at {} is invalid: {error}", path.display()),
        }
    }
    let key = generate_key(KeyType::P256, "ACME account key")?;
    let pem = key
        .private_key_to_pem_pkcs8()
        .map_err(|error| format!("encode ACME account key: {error}"))?;
    write_private(&path, &pem)?;
    Ok(key)
}

fn write_private(path: &Path, contents: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "ACME storage path has no parent".to_owned())?;
    if !parent.exists() {
        fs::create_dir_all(parent)
            .map_err(|error| format!("create ACME data directory: {error}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|error| format!("open {}: {error}", path.display()))?;
    file.write_all(contents)
        .map_err(|error| format!("write {}: {error}", path.display()))?;
    file.flush()
        .map_err(|error| format!("flush {}: {error}", path.display()))
}

fn algorithm_for(key: &PKey<Private>) -> Result<(&'static str, usize), String> {
    match key.id() {
        Id::RSA => Ok(("RS256", 0)),
        Id::ED25519 => Ok(("EdDSA", 0)),
        Id::EC => {
            let ec = key
                .ec_key()
                .map_err(|error| format!("read ACME key curve: {error}"))?;
            let curve = ec
                .group()
                .curve_name()
                .ok_or_else(|| "ACME EC key has an unnamed curve".to_owned())?;
            match curve {
                Nid::X9_62_PRIME256V1 => Ok(("ES256", 32)),
                Nid::SECP384R1 => Ok(("ES384", 48)),
                _ => Err("unsupported ACME account key curve; expected P-256 or P-384".to_owned()),
            }
        }
        _ => Err("unsupported ACME account key type".to_owned()),
    }
}

fn jwk_for(key: &PKey<Private>) -> Result<Json, String> {
    match key.id() {
        Id::RSA => {
            let rsa = key
                .rsa()
                .map_err(|error| format!("read ACME RSA key: {error}"))?;
            Ok(Json::Obj(vec![
                ("kty".to_owned(), Json::Str("RSA".to_owned())),
                (
                    "n".to_owned(),
                    Json::Str(URL_SAFE_NO_PAD.encode(rsa.n().to_vec())),
                ),
                (
                    "e".to_owned(),
                    Json::Str(URL_SAFE_NO_PAD.encode(rsa.e().to_vec())),
                ),
            ]))
        }
        Id::EC => {
            let ec = key
                .ec_key()
                .map_err(|error| format!("read ACME EC key: {error}"))?;
            let group = ec.group();
            let curve = group
                .curve_name()
                .ok_or_else(|| "ACME EC key has an unnamed curve".to_owned())?;
            let (name, len) = match curve {
                Nid::X9_62_PRIME256V1 => ("P-256", 32),
                Nid::SECP384R1 => ("P-384", 48),
                _ => return Err("unsupported ACME EC key curve".to_owned()),
            };
            let mut context =
                BigNumContext::new().map_err(|error| format!("create ACME EC context: {error}"))?;
            let mut x = BigNum::new().map_err(|error| format!("create ACME EC point: {error}"))?;
            let mut y = BigNum::new().map_err(|error| format!("create ACME EC point: {error}"))?;
            ec.public_key()
                .affine_coordinates(group, &mut x, &mut y, &mut context)
                .map_err(|error| format!("read ACME EC public point: {error}"))?;
            let x = x
                .to_vec_padded(len)
                .map_err(|error| format!("encode ACME EC x coordinate: {error}"))?;
            let y = y
                .to_vec_padded(len)
                .map_err(|error| format!("encode ACME EC y coordinate: {error}"))?;
            Ok(Json::Obj(vec![
                ("kty".to_owned(), Json::Str("EC".to_owned())),
                ("crv".to_owned(), Json::Str(name.to_owned())),
                ("x".to_owned(), Json::Str(URL_SAFE_NO_PAD.encode(x))),
                ("y".to_owned(), Json::Str(URL_SAFE_NO_PAD.encode(y))),
            ]))
        }
        Id::ED25519 => {
            let len = key
                .raw_public_key_len()
                .map_err(|error| format!("read ACME Ed25519 key: {error}"))?;
            let mut raw = vec![0u8; len];
            let public = key
                .raw_public_key(&mut raw)
                .map_err(|error| format!("read ACME Ed25519 public key: {error}"))?;
            Ok(Json::Obj(vec![
                ("kty".to_owned(), Json::Str("OKP".to_owned())),
                ("crv".to_owned(), Json::Str("Ed25519".to_owned())),
                ("x".to_owned(), Json::Str(URL_SAFE_NO_PAD.encode(public))),
            ]))
        }
        _ => Err("unsupported ACME account key type".to_owned()),
    }
}

fn sign_jws_data(
    algorithm: &str,
    key: &PKey<Private>,
    coordinates: usize,
    data: &[u8],
) -> Result<Vec<u8>, String> {
    let signer = match algorithm {
        "RS256" | "ES256" | "ES384" => {
            let digest = if algorithm == "ES384" {
                MessageDigest::sha384()
            } else {
                MessageDigest::sha256()
            };
            Signer::new(digest, key).map_err(|error| format!("create ACME signer: {error}"))?
        }
        "EdDSA" => Signer::new_without_digest(key)
            .map_err(|error| format!("create ACME Ed25519 signer: {error}"))?,
        _ => return Err(format!("unsupported ACME signature algorithm: {algorithm}")),
    };
    let mut signer = signer;
    let signature = if algorithm == "EdDSA" {
        signer
            .sign_oneshot_to_vec(data)
            .map_err(|error| format!("sign ACME request: {error}"))?
    } else {
        signer
            .update(data)
            .map_err(|error| format!("sign ACME request: {error}"))?;
        signer
            .sign_to_vec()
            .map_err(|error| format!("sign ACME request: {error}"))?
    };
    if coordinates == 0 {
        return Ok(signature);
    }
    let parsed = EcdsaSig::from_der(&signature)
        .map_err(|error| format!("parse ACME ECDSA signature: {error}"))?;
    let mut raw = parsed
        .r()
        .to_vec_padded(coordinates)
        .map_err(|error| format!("encode ACME ECDSA signature: {error}"))?;
    raw.extend(
        parsed
            .s()
            .to_vec_padded(coordinates)
            .map_err(|error| format!("encode ACME ECDSA signature: {error}"))?,
    );
    Ok(raw)
}

fn replay_nonce(reply: &Reply) -> Option<String> {
    reply
        .header("replay-nonce")
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

impl AcmeSession<'_> {
    fn http(&self) -> HttpConfig {
        HttpConfig {
            endpoint: self.options.endpoint.clone(),
            headers: self.options.headers.clone(),
        }
    }

    fn discover(&mut self, directory_url: &str) -> Result<Json, String> {
        let mut request_headers = self.options.headers.clone();
        request_headers.retain(|(name, _)| !name.eq_ignore_ascii_case("content-type"));
        request_headers.push(("content-type".to_owned(), "application/json".to_owned()));
        let reply = HttpConfig {
            endpoint: self.options.endpoint.clone(),
            headers: request_headers,
        }
        .request("GET", directory_url, &[], &[])?;
        if let Some(nonce) = replay_nonce(&reply) {
            self.nonce = Some(nonce);
        }
        let directory = check_status(&reply, "fetch ACME directory")?
            .ok_or_else(|| "fetch ACME directory: empty response".to_owned())?;
        if self.nonce.is_none() {
            self.refresh_nonce(&directory)?;
        }
        Ok(directory)
    }

    fn refresh_nonce(&mut self, directory: &Json) -> Result<(), String> {
        let url = required_str(directory, "newNonce")?;
        let reply = self.http().request("HEAD", url, &[], &[])?;
        let mut nonce = replay_nonce(&reply);
        if nonce.is_none() && !(200..300).contains(&reply.status) {
            let reply = self.http().request("GET", url, &[], &[])?;
            nonce = replay_nonce(&reply);
        }
        self.nonce = Some(
            nonce
                .or_else(|| self.nonce.clone())
                .ok_or_else(|| "ACME server returned no Replay-Nonce header".to_owned())?,
        );
        Ok(())
    }

    fn post(
        &mut self,
        directory: &Json,
        url: &str,
        payload: Option<&str>,
    ) -> Result<Reply, String> {
        let signed_url = resolve_absolute_url(&self.options.endpoint, url)?;
        if self.nonce.is_none() {
            self.refresh_nonce(directory)?;
        }
        for attempt in 0..2 {
            let nonce = self
                .nonce
                .take()
                .ok_or_else(|| "ACME nonce is unavailable".to_owned())?;
            let mut protected = vec![
                ("alg".to_owned(), Json::Str(self.algorithm.to_owned())),
                ("nonce".to_owned(), Json::Str(nonce)),
                ("url".to_owned(), Json::Str(signed_url.clone())),
            ];
            if let Some(kid) = &self.kid {
                protected.push(("kid".to_owned(), Json::Str(kid.clone())));
            } else {
                protected.push(("jwk".to_owned(), self.jwk.clone()));
            }
            let mut protected_json = String::new();
            json::write(&Json::Obj(protected), &mut protected_json);
            let protected_b64 = URL_SAFE_NO_PAD.encode(protected_json.as_bytes());
            let payload_b64 = URL_SAFE_NO_PAD.encode(payload.unwrap_or("").as_bytes());
            let signing_input = format!("{protected_b64}.{payload_b64}");
            let signature = sign_jws_data(
                self.algorithm,
                &self.key,
                self.coordinates,
                signing_input.as_bytes(),
            )?;
            let body = object_body(vec![
                ("protected", Json::Str(protected_b64)),
                ("payload", Json::Str(payload_b64.clone())),
                ("signature", Json::Str(URL_SAFE_NO_PAD.encode(signature))),
            ]);
            let reply = self.http().request(
                "POST",
                &signed_url,
                &[("content-type", "application/jose+json")],
                body.as_bytes(),
            )?;
            if let Some(nonce) = replay_nonce(&reply) {
                self.nonce = Some(nonce);
            }
            if reply.status == 400
                && attempt == 0
                && let Ok(Some(document)) = parse_reply_body(&reply, "ACME request")
                && optional_str(&document, "type").is_some_and(|kind| kind.ends_with(":badNonce"))
            {
                if self.nonce.is_none() {
                    self.refresh_nonce(directory)?;
                }
                continue;
            }
            return Ok(reply);
        }
        Err("ACME request failed after retrying a bad nonce".to_owned())
    }

    fn signed_json(
        &mut self,
        directory: &Json,
        url: &str,
        payload: Option<&str>,
        label: &str,
    ) -> Result<(Reply, Option<Json>), String> {
        let reply = self.post(directory, url, payload)?;
        let document = check_status(&reply, label)?;
        Ok((reply, document))
    }

    fn create_account(&mut self, directory: &Json) -> Result<(), String> {
        let url = required_str(directory, "newAccount")?.to_owned();
        let mut pairs = vec![("termsOfServiceAgreed", Json::Bool(true))];
        if !self.options.email.is_empty() {
            let email = format!("mailto:{}", self.options.email);
            pairs.push(("contact", Json::Arr(vec![Json::Str(email)])));
        }
        if let Some((key_id, mac_key)) = &self.eab {
            let eab = self.external_account_binding(&url, key_id, mac_key)?;
            pairs.push((
                "externalAccountBinding",
                Json::Obj(vec![
                    (
                        "protected".to_owned(),
                        Json::Str(URL_SAFE_NO_PAD.encode(&eab.0)),
                    ),
                    (
                        "payload".to_owned(),
                        Json::Str(URL_SAFE_NO_PAD.encode(&eab.1)),
                    ),
                    (
                        "signature".to_owned(),
                        Json::Str(URL_SAFE_NO_PAD.encode(&eab.2)),
                    ),
                ]),
            ));
        }
        let payload = object_body(pairs);
        let (reply, _) =
            self.signed_json(directory, &url, Some(&payload), "create ACME account")?;
        let location = reply
            .header("location")
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| "create ACME account: response is missing Location".to_owned())?;
        self.kid = Some(resolve_absolute_url(&self.options.endpoint, &location)?);
        Ok(())
    }

    fn obtain_zero_ssl_eab(&mut self) -> Result<(), String> {
        if self.options.directory_url != ZEROSSL_DIRECTORY || self.eab.is_some() {
            return Ok(());
        }
        if self.options.email.trim().is_empty() {
            return Ok(());
        }
        let body = format!("email={}", percent_encode(self.options.email.trim()));
        let reply = self.http().request(
            "POST",
            ZEROSSL_EAB_URL,
            &[("content-type", "application/x-www-form-urlencoded")],
            body.as_bytes(),
        )?;
        let document = check_status(&reply, "request ZeroSSL EAB credentials")?
            .ok_or_else(|| "request ZeroSSL EAB credentials: empty response".to_owned())?;
        if document.get("success").and_then(Json::as_bool) == Some(false) {
            return Err(format!(
                "request ZeroSSL EAB credentials: {}",
                acme_error(&document)
            ));
        }
        let key_id = required_str(&document, "eab_kid")?.to_owned();
        let mac_key = required_str(&document, "eab_hmac_key")?.to_owned();
        self.eab = Some((key_id, mac_key));
        Ok(())
    }

    fn external_account_binding(
        &self,
        url: &str,
        key_id: &str,
        mac_key: &str,
    ) -> Result<EabBinding, String> {
        let protected = object_body(vec![
            ("alg", Json::Str("HS256".to_owned())),
            ("kid", Json::Str(key_id.to_owned())),
            ("url", Json::Str(url.to_owned())),
        ]);
        let mut jwk = String::new();
        json::write(&self.jwk, &mut jwk);
        let protected_b64 = URL_SAFE_NO_PAD.encode(protected.as_bytes());
        let payload_b64 = URL_SAFE_NO_PAD.encode(jwk.as_bytes());
        let signing_input = format!("{protected_b64}.{payload_b64}");
        let key = URL_SAFE_NO_PAD
            .decode(mac_key.trim())
            .or_else(|_| base64::engine::general_purpose::STANDARD.decode(mac_key.trim()))
            .unwrap_or_else(|_| mac_key.as_bytes().to_vec());
        let mut mac = Hmac::<Sha256>::new_from_slice(&key)
            .map_err(|error| format!("create ACME EAB HMAC: {error}"))?;
        mac.update(signing_input.as_bytes());
        let signature = mac.finalize().into_bytes().to_vec();
        Ok((protected.into_bytes(), jwk.into_bytes(), signature))
    }
}

fn authorization_domain(authorization: &Json) -> Option<String> {
    let identifier = authorization.get("identifier")?;
    let value = identifier.get("value")?.as_str()?;
    Some(value.to_ascii_lowercase())
}

fn select_challenge(
    authorization: &Json,
    dns: bool,
    disable_http: bool,
    disable_tls: bool,
) -> Option<&Json> {
    let challenges = authorization.get("challenges")?.as_arr()?;
    let find = |kind: &str| {
        challenges.iter().find(|challenge| {
            challenge.get("type").and_then(Json::as_str) == Some(kind)
                && challenge
                    .get("status")
                    .and_then(Json::as_str)
                    .is_some_and(|status| matches!(status, "pending" | "processing" | "valid"))
        })
    };
    if dns && let Some(challenge) = find("dns-01") {
        return Some(challenge);
    }
    if !disable_tls && let Some(challenge) = find("tls-alpn-01") {
        return Some(challenge);
    }
    if !disable_http && let Some(challenge) = find("http-01") {
        return Some(challenge);
    }
    None
}

fn thumbprint(jwk: &Json) -> String {
    let canonical = json::canonical(jwk);
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

#[allow(clippy::too_many_lines)]
fn validate_authorization(
    session: &mut AcmeSession<'_>,
    directory: &Json,
    authorization_url: &str,
    authorization: &Json,
) -> Result<(), String> {
    if optional_str(authorization, "status") == Some("valid") {
        return Ok(());
    }
    let domain = authorization_domain(authorization)
        .ok_or_else(|| "ACME authorization is missing its identifier".to_owned())?;
    let challenge = select_challenge(
        authorization,
        session.options.dns.is_some(),
        session.options.disable_http_challenge,
        session.options.disable_tls_alpn_challenge,
    )
    .ok_or_else(|| format!("no usable ACME challenge is available for {domain}"))?;
    let kind = required_str(challenge, "type")?.to_owned();
    let url = required_str(challenge, "url")?.to_owned();
    let token = required_str(challenge, "token")?.to_owned();
    let already_valid = optional_str(challenge, "status") == Some("valid");
    let key_authorization = format!("{token}.{}", thumbprint(&session.jwk));
    let poll_budget = match session
        .options
        .dns
        .as_ref()
        .and_then(|dns| dns.propagation_timeout)
    {
        Some(timeout) if timeout.is_zero() => Duration::from_secs(120),
        Some(timeout) => timeout,
        None => POLL_BUDGET,
    }
    .max(Duration::from_secs(10));
    let mut cleanup = None;
    let mut server = None;
    let mut propagation = None;
    match kind.as_str() {
        "http-01" => {
            let port = session.options.alternative_http_port.unwrap_or(80);
            server = Some(start_http_challenge(port, &token, &key_authorization)?);
        }
        "tls-alpn-01" => {
            let port = session.options.alternative_tls_port.unwrap_or(443);
            server = Some(start_tls_alpn_challenge(port, &domain, &key_authorization)?);
        }
        "dns-01" => {
            let options = session
                .options
                .dns
                .as_ref()
                .ok_or_else(|| "ACME DNS-01 challenge has no DNS provider".to_owned())?;
            let propagation_delay = options.propagation_delay;
            let propagation_timeout = options.propagation_timeout;
            let resolvers = options.resolvers.clone();
            let fqdn = dns_record_name(&domain, &options.override_domain);
            let digest = URL_SAFE_NO_PAD.encode(Sha256::digest(key_authorization.as_bytes()));
            let record = present_dns(session, &fqdn, &digest)?;
            propagation = Some((
                fqdn,
                digest,
                resolvers,
                propagation_delay,
                propagation_timeout,
            ));
            cleanup = Some(record);
        }
        _ => return Err(format!("unsupported ACME challenge type: {kind}")),
    }
    let result = (|| {
        if let Some((fqdn, expected, resolvers, delay, timeout)) = &propagation {
            super::acme_dns::wait_for_txt(fqdn, expected, resolvers, *delay, *timeout)?;
        }
        if !already_valid {
            let _ = session.signed_json(directory, &url, Some("{}"), "accept ACME challenge")?;
        }
        let poll_deadline = Instant::now() + poll_budget;
        loop {
            let (reply, document) = session.signed_json(
                directory,
                authorization_url,
                None,
                "poll ACME authorization",
            )?;
            let document = document.ok_or_else(|| "ACME authorization is empty".to_owned())?;
            let status = optional_str(&document, "status").unwrap_or("");
            match status {
                "valid" => return Ok(()),
                "pending" | "processing" => {}
                "invalid" | "deactivated" | "expired" | "revoked" => {
                    return Err(format!(
                        "ACME authorization for {domain} is {status}: {}",
                        acme_error(&document)
                    ));
                }
                _ => return Err(format!("ACME authorization returned status {status}")),
            }
            if Instant::now() >= poll_deadline {
                return Err(format!("ACME authorization for {domain} timed out"));
            }
            let delay = retry_after(&reply);
            if Instant::now() + delay >= poll_deadline {
                return Err(format!("ACME authorization for {domain} timed out"));
            }
            std::thread::sleep(delay);
        }
    })();
    if let Some(server) = server {
        server.stop();
    }
    if let Some(record) = cleanup
        && let Err(error) = cleanup_dns(&record)
    {
        eprintln!("ACME DNS-01 cleanup failed: {error}");
    }
    result
}

fn dns_record_name(domain: &str, override_domain: &str) -> String {
    if override_domain.is_empty() {
        let stripped = domain.strip_prefix("*.").unwrap_or(domain);
        format!("_acme-challenge.{stripped}")
    } else {
        override_domain.to_owned()
    }
}

#[allow(clippy::too_many_lines)]
fn present_dns(
    session: &mut AcmeSession<'_>,
    fqdn: &str,
    value: &str,
) -> Result<DnsRecord, String> {
    let options = session
        .options
        .dns
        .as_ref()
        .ok_or_else(|| "ACME DNS provider is unavailable".to_owned())?;
    let mut endpoint = session.options.endpoint.clone();
    let mut headers = session.options.headers.clone();
    headers.retain(|(name, _)| !name.eq_ignore_ascii_case("content-type"));
    match &options.provider {
        DnsProvider::Tailscale { endpoint: tag } => {
            let body = crate::tailscale::set_dns(tag, fqdn, value)?;
            Ok(DnsRecord {
                provider: options.provider.clone(),
                endpoint,
                headers,
                id: body,
                zone: String::new(),
            })
        }
        DnsProvider::Cloudflare {
            api_token,
            zone_token,
        } => {
            let parsed = Endpoint::parse("https://api.cloudflare.com", endpoint.roots.clone())
                .ok_or_else(|| "invalid Cloudflare API endpoint".to_owned())?;
            endpoint.host = parsed.host;
            endpoint.port = parsed.port;
            endpoint.base = parsed.base;
            endpoint.address = parsed.address;
            endpoint.dial = None;
            endpoint.host_header = None;
            let record_token = if api_token.trim().is_empty() {
                zone_token.trim()
            } else {
                api_token.trim()
            };
            headers.retain(|(name, _)| !name.eq_ignore_ascii_case("authorization"));
            headers.push(("authorization".to_owned(), format!("Bearer {record_token}")));
            let zone_token = if zone_token.trim().is_empty() {
                record_token
            } else {
                zone_token.trim()
            };
            let mut zone_headers = headers.clone();
            zone_headers.retain(|(name, _)| !name.eq_ignore_ascii_case("authorization"));
            zone_headers.push(("authorization".to_owned(), format!("Bearer {zone_token}")));
            let zone = cloudflare_zone(&endpoint, &zone_headers, fqdn)?;
            let record = cloudflare_create(&endpoint, &headers, &zone, fqdn, value, options.ttl)?;
            Ok(DnsRecord {
                provider: options.provider.clone(),
                endpoint,
                headers,
                id: record,
                zone,
            })
        }
        DnsProvider::AcmeDns {
            username,
            password,
            subdomain,
            server_url,
        } => {
            if username.trim().is_empty() {
                return Err("ACME-DNS username cannot be empty".to_owned());
            }
            if password.trim().is_empty() {
                return Err("ACME-DNS password cannot be empty".to_owned());
            }
            if subdomain.trim().is_empty() {
                return Err("ACME-DNS subdomain cannot be empty".to_owned());
            }
            if server_url.trim().is_empty() {
                return Err("ACME-DNS server_url cannot be empty".to_owned());
            }
            let parsed = Endpoint::parse(server_url.trim(), endpoint.roots.clone())
                .ok_or_else(|| format!("invalid ACME-DNS server URL: {}", server_url.trim()))?;
            endpoint.host = parsed.host;
            endpoint.port = parsed.port;
            endpoint.base = parsed.base;
            endpoint.address = parsed.address;
            endpoint.dial = None;
            endpoint.host_header = None;
            let payload = object_body(vec![
                ("subdomain", Json::Str(subdomain.clone())),
                ("txt", Json::Str(value.to_owned())),
            ]);
            headers.retain(|(name, _)| {
                !name.eq_ignore_ascii_case("content-type")
                    && !name.eq_ignore_ascii_case("x-api-user")
                    && !name.eq_ignore_ascii_case("x-api-key")
            });
            headers.push(("content-type".to_owned(), "application/json".to_owned()));
            headers.push(("X-Api-User".to_owned(), username.clone()));
            headers.push(("X-Api-Key".to_owned(), password.clone()));
            let header_refs: Vec<(&str, &str)> = headers
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str()))
                .collect();
            let path = if endpoint.base == "/" {
                "/update".to_owned()
            } else {
                format!("{}/update", endpoint.base.trim_end_matches('/'))
            };
            let response = ask_within(
                &endpoint,
                "POST",
                &path,
                &header_refs,
                payload.as_bytes(),
                REQUEST_BUDGET,
            )?;
            check_ok(&response, "update ACME-DNS record")?;
            Ok(DnsRecord {
                provider: options.provider.clone(),
                endpoint,
                headers,
                id: String::new(),
                zone: String::new(),
            })
        }
        DnsProvider::AliDns {
            access_key_id,
            access_key_secret,
            region_id,
            security_token,
        } => {
            let parsed = Endpoint::parse("https://alidns.aliyuncs.com", endpoint.roots.clone())
                .ok_or_else(|| "invalid AliDNS endpoint".to_owned())?;
            endpoint.host = parsed.host;
            endpoint.port = parsed.port;
            endpoint.base = parsed.base;
            endpoint.address = parsed.address;
            endpoint.dial = None;
            endpoint.host_header = None;
            headers.retain(|(name, _)| !name.eq_ignore_ascii_case("content-type"));
            let zone = alidns_zone(
                &endpoint,
                access_key_id,
                access_key_secret,
                region_id,
                security_token,
                fqdn,
            )?;
            let relative = fqdn
                .strip_suffix(&format!(".{zone}"))
                .unwrap_or(fqdn)
                .to_owned();
            let record = alidns_add(
                &endpoint,
                access_key_id,
                access_key_secret,
                region_id,
                security_token,
                &zone,
                &relative,
                value,
                options.ttl,
            )?;
            Ok(DnsRecord {
                provider: options.provider.clone(),
                endpoint,
                headers,
                id: record,
                zone,
            })
        }
    }
}

fn cleanup_dns(record: &DnsRecord) -> Result<(), String> {
    match &record.provider {
        DnsProvider::Tailscale { endpoint: tag } => {
            crate::tailscale::clear_dns(tag, &record.id);
            Ok(())
        }
        DnsProvider::Cloudflare { .. } => {
            cloudflare_delete(&record.endpoint, &record.headers, &record.zone, &record.id)
        }
        DnsProvider::AcmeDns { .. } => Ok(()),
        DnsProvider::AliDns {
            access_key_id,
            access_key_secret,
            region_id,
            security_token,
        } => alidns_delete(
            &record.endpoint,
            access_key_id,
            access_key_secret,
            region_id,
            security_token,
            &record.id,
        ),
    }
}

fn cloudflare_zone(
    endpoint: &Endpoint,
    headers: &[(String, String)],
    fqdn: &str,
) -> Result<String, String> {
    let mut suffix = fqdn.to_owned();
    while let Some((_, rest)) = suffix.split_once('.') {
        suffix = rest.to_owned();
        let path = format!("/client/v4/zones?name={suffix}");
        let header_refs: Vec<(&str, &str)> = headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        let reply = ask_within(endpoint, "GET", &path, &header_refs, &[], REQUEST_BUDGET)?;
        let document = check_status(&reply, "find Cloudflare DNS zone")?
            .ok_or_else(|| "find Cloudflare DNS zone: empty response".to_owned())?;
        if let Some(zone) = document
            .get("result")
            .and_then(Json::as_arr)
            .and_then(|items| items.first())
            .and_then(|item| item.get("id"))
            .and_then(Json::as_str)
        {
            return Ok(zone.to_owned());
        }
    }
    Err(format!("Cloudflare DNS zone not found for {fqdn}"))
}

fn cloudflare_create(
    endpoint: &Endpoint,
    headers: &[(String, String)],
    zone: &str,
    fqdn: &str,
    value: &str,
    ttl: u32,
) -> Result<String, String> {
    let mut all_headers = headers.to_vec();
    all_headers.push(("content-type".to_owned(), "application/json".to_owned()));
    let mut fields = vec![
        ("type", Json::Str("TXT".to_owned())),
        ("name", Json::Str(fqdn.to_owned())),
        ("content", Json::Str(format!("\"{value}\""))),
    ];
    if ttl > 0 {
        fields.push(("ttl", Json::Num(f64::from(ttl))));
    }
    let payload = object_body(fields);
    let header_refs: Vec<(&str, &str)> = all_headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let reply = ask_within(
        endpoint,
        "POST",
        &format!("/client/v4/zones/{zone}/dns_records"),
        &header_refs,
        payload.as_bytes(),
        REQUEST_BUDGET,
    )?;
    let document = check_status(&reply, "create Cloudflare DNS record")?
        .ok_or_else(|| "create Cloudflare DNS record: empty response".to_owned())?;
    document
        .get("result")
        .and_then(|result| result.get("id"))
        .and_then(Json::as_str)
        .map(str::to_owned)
        .ok_or_else(|| "create Cloudflare DNS record: missing record id".to_owned())
}

fn cloudflare_delete(
    endpoint: &Endpoint,
    headers: &[(String, String)],
    zone: &str,
    id: &str,
) -> Result<(), String> {
    let header_refs: Vec<(&str, &str)> = headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let reply = ask_within(
        endpoint,
        "DELETE",
        &format!("/client/v4/zones/{zone}/dns_records/{id}"),
        &header_refs,
        &[],
        REQUEST_BUDGET,
    )?;
    check_status(&reply, "delete Cloudflare DNS record")?;
    Ok(())
}

fn percent_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            let _ = write!(out, "{byte:02X}");
        }
    }
    out
}

fn alidns_signed_query(
    access_key_id: &str,
    access_key_secret: &str,
    security_token: &str,
    mut parameters: Vec<(String, String)>,
) -> String {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs());
    let nonce = format!("{}-{}", std::process::id(), timestamp);
    parameters.push(("Format".to_owned(), "JSON".to_owned()));
    parameters.push(("Version".to_owned(), "2015-01-09".to_owned()));
    parameters.push(("AccessKeyId".to_owned(), access_key_id.to_owned()));
    parameters.push(("SignatureMethod".to_owned(), "HMAC-SHA1".to_owned()));
    parameters.push(("SignatureVersion".to_owned(), "1.0".to_owned()));
    parameters.push(("SignatureNonce".to_owned(), nonce));
    parameters.push(("Timestamp".to_owned(), {
        let seconds = i64::try_from(timestamp).unwrap_or(0);
        format_utc_timestamp(seconds)
    }));
    if !security_token.is_empty() {
        parameters.push(("SecurityToken".to_owned(), security_token.to_owned()));
    }
    parameters.sort_by(|left, right| left.0.cmp(&right.0));
    let canonical = parameters
        .iter()
        .map(|(key, value)| format!("{}={}", percent_encode(key), percent_encode(value)))
        .collect::<Vec<_>>()
        .join("&");
    let string_to_sign = format!("POST&%2F&{}", percent_encode(&canonical));
    let mut mac = Hmac::<Sha1>::new_from_slice(format!("{access_key_secret}&").as_bytes())
        .expect("HMAC accepts any key length");
    mac.update(string_to_sign.as_bytes());
    let signature = base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes());
    format!("{canonical}&Signature={}", percent_encode(&signature))
}

fn format_utc_timestamp(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let remaining = seconds.rem_euclid(86_400);
    let hour = remaining / 3600;
    let minute = (remaining % 3600) / 60;
    let second = remaining % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    (year + i64::from(month <= 2), month, day)
}

fn alidns_call(
    endpoint: &Endpoint,
    access_key_id: &str,
    access_key_secret: &str,
    security_token: &str,
    parameters: Vec<(String, String)>,
) -> Result<Json, String> {
    let query = alidns_signed_query(access_key_id, access_key_secret, security_token, parameters);
    let reply = ask_within(
        endpoint,
        "POST",
        &format!("/?{query}"),
        &[("content-type", "application/x-www-form-urlencoded")],
        &[],
        REQUEST_BUDGET,
    )?;
    check_status(&reply, "AliDNS request")?
        .ok_or_else(|| "AliDNS request: empty response".to_owned())
}

fn alidns_zone(
    endpoint: &Endpoint,
    access_key_id: &str,
    access_key_secret: &str,
    region_id: &str,
    security_token: &str,
    fqdn: &str,
) -> Result<String, String> {
    let mut parameters = vec![
        ("Action".to_owned(), "DescribeDomains".to_owned()),
        ("PageSize".to_owned(), "100".to_owned()),
    ];
    if !region_id.is_empty() {
        parameters.push(("RegionId".to_owned(), region_id.to_owned()));
    }
    let document = alidns_call(
        endpoint,
        access_key_id,
        access_key_secret,
        security_token,
        parameters,
    )?;
    let mut best = None;
    if let Some(items) = document
        .get("Domains")
        .and_then(|domains| domains.get("Domain"))
        .and_then(Json::as_arr)
    {
        for item in items {
            if let Some(name) = item.get("DomainName").and_then(Json::as_str)
                && (fqdn == name || fqdn.ends_with(&format!(".{name}")))
                && best
                    .as_ref()
                    .is_none_or(|current: &String| name.len() > current.len())
            {
                best = Some(name.to_owned());
            }
        }
    }
    best.ok_or_else(|| format!("AliDNS zone not found for {fqdn}"))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn alidns_add(
    endpoint: &Endpoint,
    access_key_id: &str,
    access_key_secret: &str,
    region_id: &str,
    security_token: &str,
    zone: &str,
    relative: &str,
    value: &str,
    ttl: u32,
) -> Result<String, String> {
    let mut parameters = vec![
        ("Action".to_owned(), "AddDomainRecord".to_owned()),
        ("DomainName".to_owned(), zone.to_owned()),
        ("RR".to_owned(), relative.to_owned()),
        ("Type".to_owned(), "TXT".to_owned()),
        ("Value".to_owned(), value.to_owned()),
        ("TTL".to_owned(), ttl.max(600).to_string()),
    ];
    if !region_id.is_empty() {
        parameters.push(("RegionId".to_owned(), region_id.to_owned()));
    }
    let document = alidns_call(
        endpoint,
        access_key_id,
        access_key_secret,
        security_token,
        parameters,
    )?;
    document
        .get("RecordId")
        .and_then(Json::as_str)
        .map(str::to_owned)
        .ok_or_else(|| "AliDNS add record: missing RecordId".to_owned())
}

fn alidns_delete(
    endpoint: &Endpoint,
    access_key_id: &str,
    access_key_secret: &str,
    region_id: &str,
    security_token: &str,
    record_id: &str,
) -> Result<(), String> {
    let mut parameters = vec![
        ("Action".to_owned(), "DeleteDomainRecord".to_owned()),
        ("RecordId".to_owned(), record_id.to_owned()),
    ];
    if !region_id.is_empty() {
        parameters.push(("RegionId".to_owned(), region_id.to_owned()));
    }
    let _ = alidns_call(
        endpoint,
        access_key_id,
        access_key_secret,
        security_token,
        parameters,
    )?;
    Ok(())
}

struct ChallengeServer {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ChallengeServer {
    fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn start_http_challenge(
    port: u16,
    token: &str,
    key_authorization: &str,
) -> Result<ChallengeServer, String> {
    let listener = TcpListener::bind(("0.0.0.0", port))
        .map_err(|error| format!("bind ACME HTTP-01 challenge on port {port}: {error}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|error| format!("configure ACME HTTP-01 listener: {error}"))?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = Arc::clone(&stop);
    let path = format!("/.well-known/acme-challenge/{token}");
    let response_body = key_authorization.to_owned();
    let thread = std::thread::Builder::new()
        .name("ferrox-acme-http".to_owned())
        .spawn(move || {
            while !stop_thread.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                        let mut buffer = [0u8; 2048];
                        let read = stream.read(&mut buffer).unwrap_or(0);
                        let head = String::from_utf8_lossy(&buffer[..read]);
                        let requested = head
                            .lines()
                            .next()
                            .and_then(|line| line.split_whitespace().nth(1))
                            .unwrap_or("");
                        let (status, body) = if requested == path {
                            ("200 OK", response_body.as_str())
                        } else {
                            ("404 Not Found", "")
                        };
                        let response = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(response.as_bytes());
                        let _ = stream.flush();
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        })
        .map_err(|error| format!("start ACME HTTP-01 challenge: {error}"))?;
    Ok(ChallengeServer {
        stop,
        thread: Some(thread),
    })
}

fn start_tls_alpn_challenge(
    port: u16,
    domain: &str,
    key_authorization: &str,
) -> Result<ChallengeServer, String> {
    let digest = Sha256::digest(key_authorization.as_bytes());
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|error| format!("generate ACME TLS-ALPN challenge key: {error}"))?;
    let mut params = rcgen::CertificateParams::new(vec![domain.to_owned()])
        .map_err(|error| format!("create ACME TLS-ALPN challenge certificate: {error}"))?;
    params.custom_extensions = vec![rcgen::CustomExtension::new_acme_identifier(&digest)];
    let certificate = params
        .self_signed(&key)
        .map_err(|error| format!("sign ACME TLS-ALPN challenge certificate: {error}"))?;
    let cert_der = certificate.der().as_ref().to_vec();
    let key_pem = key.serialize_pem();
    let x509 = X509::from_der(&cert_der)
        .map_err(|error| format!("parse ACME TLS-ALPN challenge certificate: {error}"))?;
    let pkey = PKey::private_key_from_pem(key_pem.as_bytes())
        .map_err(|error| format!("parse ACME TLS-ALPN challenge key: {error}"))?;
    let mut acceptor = SslAcceptor::mozilla_intermediate(SslMethod::tls())
        .map_err(|error| format!("create ACME TLS-ALPN acceptor: {error}"))?;
    acceptor
        .set_certificate(&x509)
        .map_err(|error| format!("set ACME TLS-ALPN certificate: {error}"))?;
    acceptor
        .set_private_key(&pkey)
        .map_err(|error| format!("set ACME TLS-ALPN private key: {error}"))?;
    acceptor
        .check_private_key()
        .map_err(|error| format!("check ACME TLS-ALPN private key: {error}"))?;
    acceptor.set_alpn_select_callback(|_ssl, client| {
        select_next_proto(b"\x0aacme-tls/1", client).ok_or(AlpnError::NOACK)
    });
    let acceptor = acceptor.build();
    let listener = TcpListener::bind(("0.0.0.0", port))
        .map_err(|error| format!("bind ACME TLS-ALPN-01 challenge on port {port}: {error}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|error| format!("configure ACME TLS-ALPN listener: {error}"))?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = Arc::clone(&stop);
    let thread = std::thread::Builder::new()
        .name("ferrox-acme-tls".to_owned())
        .spawn(move || {
            while !stop_thread.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                        let _ = acceptor.accept(stream);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        })
        .map_err(|error| format!("start ACME TLS-ALPN-01 challenge: {error}"))?;
    Ok(ChallengeServer {
        stop,
        thread: Some(thread),
    })
}

#[allow(clippy::too_many_lines)]
pub(crate) fn issue(options: &AcmeOptions) -> Result<(Vec<u8>, Vec<u8>), String> {
    if options.domains.is_empty() {
        return Err("ACME requires at least one domain".to_owned());
    }
    fs::create_dir_all(&options.data_directory)
        .map_err(|error| format!("create ACME data directory: {error}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(&options.data_directory, fs::Permissions::from_mode(0o700));
    }
    let key = load_account_key(options, &options.data_directory)?;
    let (algorithm, coordinates) = algorithm_for(&key)?;
    let jwk = jwk_for(&key)?;
    let mut session = AcmeSession {
        options,
        key,
        jwk,
        algorithm,
        coordinates,
        nonce: None,
        kid: None,
        eab: options.external_account.clone(),
    };
    let directory = session.discover(&options.directory_url)?;
    session.obtain_zero_ssl_eab()?;
    session.create_account(&directory)?;
    let new_order = required_str(&directory, "newOrder")?.to_owned();
    let mut pairs = vec![(
        "identifiers",
        Json::Arr(
            options
                .domains
                .iter()
                .map(|domain| {
                    let kind = if domain.parse::<std::net::IpAddr>().is_ok() {
                        "ip"
                    } else {
                        "dns"
                    };
                    Json::Obj(vec![
                        ("type".to_owned(), Json::Str(kind.to_owned())),
                        ("value".to_owned(), Json::Str(domain.clone())),
                    ])
                })
                .collect(),
        ),
    )];
    if !options.profile.is_empty() {
        pairs.push(("profile", Json::Str(options.profile.clone())));
    }
    let order_payload = object_body(pairs);
    let (order_reply, order) = session.signed_json(
        &directory,
        &new_order,
        Some(&order_payload),
        "create ACME order",
    )?;
    let order = order.ok_or_else(|| "create ACME order: empty response".to_owned())?;
    let order_location = order_reply
        .header("location")
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "create ACME order: response is missing Location".to_owned())?;
    let order_url = resolve_absolute_url(&options.endpoint, &order_location)?;
    let status = optional_str(&order, "status").unwrap_or("");
    if !matches!(status, "pending" | "ready" | "processing") {
        return Err(format!(
            "create ACME order returned status {status}: {}",
            acme_error(&order)
        ));
    }
    if let Some(authorizations) = order.get("authorizations").and_then(Json::as_arr) {
        for authorization_url in authorizations {
            let url = authorization_url
                .as_str()
                .ok_or_else(|| "ACME order authorization is not a string".to_owned())?;
            let (_, authorization) =
                session.signed_json(&directory, url, None, "fetch ACME authorization")?;
            let authorization = authorization
                .ok_or_else(|| "fetch ACME authorization: empty response".to_owned())?;
            validate_authorization(&mut session, &directory, url, &authorization)?;
        }
    }
    let deadline = Instant::now() + POLL_BUDGET;
    let order = loop {
        let (reply, order) =
            session.signed_json(&directory, &order_url, None, "poll ACME order")?;
        let order = order.ok_or_else(|| "poll ACME order: empty response".to_owned())?;
        let status = optional_str(&order, "status").unwrap_or("");
        match status {
            "ready" | "valid" => break order,
            "pending" | "processing" => {}
            "invalid" => return Err(format!("ACME order is invalid: {}", acme_error(&order))),
            _ => return Err(format!("ACME order returned status {status}")),
        }
        if Instant::now() >= deadline {
            return Err("ACME order did not become ready".to_owned());
        }
        let delay = retry_after(&reply);
        if Instant::now() + delay >= deadline {
            return Err("ACME order did not become ready".to_owned());
        }
        std::thread::sleep(delay);
    };
    let key = generate_key(options.key_type, "ACME certificate key")?;
    let key_pem = key
        .private_key_to_pem_pkcs8()
        .map_err(|error| format!("encode ACME certificate key: {error}"))?;
    let key_pair = String::from_utf8(key_pem.clone())
        .map_err(|_| "encode ACME certificate key: not UTF-8".to_owned())?;
    let certificate_key = rcgen::KeyPair::from_pem(&key_pair)
        .map_err(|error| format!("parse ACME certificate key: {error}"))?;
    let mut params = rcgen::CertificateParams::new(options.domains.clone())
        .map_err(|error| format!("create ACME certificate request: {error}"))?;
    let mut name = rcgen::DistinguishedName::new();
    name.push(
        rcgen::DnType::CommonName,
        options
            .domains
            .first()
            .map_or(options.default_server_name.as_str(), String::as_str),
    );
    params.distinguished_name = name;
    let csr = params
        .serialize_request(&certificate_key)
        .map_err(|error| format!("create ACME certificate request: {error}"))?
        .der()
        .as_ref()
        .to_vec();
    if optional_str(&order, "status") != Some("valid") {
        let finalize = required_str(&order, "finalize")?.to_owned();
        let payload = object_body(vec![("csr", Json::Str(URL_SAFE_NO_PAD.encode(csr)))]);
        let _ =
            session.signed_json(&directory, &finalize, Some(&payload), "finalize ACME order")?;
    }
    let final_deadline = Instant::now() + POLL_BUDGET;
    let order = loop {
        let (reply, order) =
            session.signed_json(&directory, &order_url, None, "poll ACME finalized order")?;
        let order = order.ok_or_else(|| "poll ACME finalized order: empty response".to_owned())?;
        let status = optional_str(&order, "status").unwrap_or("");
        match status {
            "valid" => break order,
            "processing" | "ready" | "pending" => {}
            "invalid" => {
                return Err(format!(
                    "finalized ACME order is invalid: {}",
                    acme_error(&order)
                ));
            }
            _ => return Err(format!("finalized ACME order returned status {status}")),
        }
        if Instant::now() >= final_deadline {
            return Err("finalized ACME order timed out".to_owned());
        }
        let delay = retry_after(&reply);
        if Instant::now() + delay >= final_deadline {
            return Err("finalized ACME order timed out".to_owned());
        }
        std::thread::sleep(delay);
    };
    let certificate_pem = download_certificate(&mut session, &directory, &order)?;
    let parsed = crate::ikev2::cert::load_issued_credentials(certificate_pem.as_bytes(), &key_pem)
        .map_err(|error| format!("parse issued ACME certificate: {error}"))?;
    let mut names = parsed.hostnames.clone();
    names.extend(parsed.ip_addresses.iter().map(ToString::to_string));
    names.sort();
    names.dedup();
    let mut wanted = options.domains.clone();
    wanted.sort();
    wanted.dedup();
    if names != wanted {
        return Err("ACME issued certificate does not match the requested domains".to_owned());
    }
    Ok((certificate_pem.into_bytes(), key_pem))
}

fn download_certificate(
    session: &mut AcmeSession<'_>,
    directory: &Json,
    order: &Json,
) -> Result<String, String> {
    let url = required_str(order, "certificate")?.to_owned();
    let reply = session.post(directory, &url, None)?;
    if !(200..300).contains(&reply.status) {
        let detail = parse_reply_body(&reply, "download ACME certificate")
            .ok()
            .flatten()
            .map(|document| acme_error(&document))
            .filter(|message| !message.is_empty())
            .unwrap_or_else(|| {
                let text = String::from_utf8_lossy(&reply.body);
                text.chars().take(256).collect()
            });
        return Err(format!(
            "download ACME certificate: HTTP {}: {detail}",
            reply.status
        ));
    }
    String::from_utf8(reply.body)
        .map_err(|_| "download ACME certificate: response is not UTF-8".to_owned())
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;

    use super::start_http_challenge;

    #[test]
    fn http_challenge_answers_a_polled_accept_with_the_key_authorization() {
        let probe = TcpListener::bind(("127.0.0.1", 0)).expect("a free port");
        let port = probe.local_addr().expect("probe address").port();
        drop(probe);
        let server = start_http_challenge(port, "token", "key-auth").expect("starts");
        let mut client = TcpStream::connect(("127.0.0.1", port)).expect("connects");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        client
            .write_all(
                b"GET /.well-known/acme-challenge/token HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n",
            )
            .expect("writes");
        let mut reply = String::new();
        client.read_to_string(&mut reply).expect("reads");
        server.stop();
        assert!(reply.starts_with("HTTP/1.1 200 OK"), "{reply}");
        assert!(reply.ends_with("key-auth"), "{reply}");
    }
}
