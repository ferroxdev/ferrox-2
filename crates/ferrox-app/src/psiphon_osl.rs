//! The client half of Psiphon's obfuscated server lists (OSL) and server alerts.

use crate::json::{self, Json};
use crate::psiphon_ssh::ServerRequests;
use crypto_secretbox::aead::{Aead, KeyInit};
use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;

/// The seeded SLOKs, keyed by ID, with a durable copy under the lane's state directory.
pub(crate) struct SlokStore {
    path: Option<PathBuf>,
    keys: Mutex<HashMap<Vec<u8>, Vec<u8>>>,
    dirty: AtomicBool,
    blocked: bool,
}

impl SlokStore {
    pub(crate) fn open(path: Option<PathBuf>) -> Arc<Self> {
        let (keys, blocked) = match path.as_deref() {
            None => (HashMap::new(), false),
            Some(path) => match std::fs::File::open(path).and_then(|mut file| {
                use std::io::Read as _;
                let mut text = String::new();
                std::io::Read::by_ref(&mut file)
                    .take(16 * 1024 * 1024 + 1)
                    .read_to_string(&mut text)?;
                if text.len() > 16 * 1024 * 1024 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "slok store is too large",
                    ));
                }
                Ok(text)
            }) {
                Ok(text) => (load(&text), false),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    (HashMap::new(), false)
                }
                Err(_) => (HashMap::new(), true),
            },
        };
        Arc::new(Self {
            path,
            keys: Mutex::new(keys),
            dirty: AtomicBool::new(false),
            blocked,
        })
    }

    pub(crate) fn get(&self, id: &[u8]) -> Option<Vec<u8>> {
        self.keys.lock().ok()?.get(id).cloned()
    }

    fn seed(&self, id: Vec<u8>, key: Vec<u8>) -> bool {
        if id.is_empty() || id.len() > 512 || key.len() != KEY_LEN {
            return true;
        }
        match self.keys.lock() {
            Ok(mut keys) => {
                if keys.len() >= 4096 && !keys.contains_key(&id) {
                    return true;
                }
                let duplicate = keys.get(&id).is_some_and(|existing| existing == &key);
                if !duplicate {
                    self.dirty.store(true, Ordering::Release);
                }
                keys.insert(id, key);
                duplicate
            }
            Err(_) => true,
        }
    }

    fn clear(&self) {
        if let Ok(mut keys) = self.keys.lock() {
            keys.clear();
            self.dirty.store(true, Ordering::Release);
        }
    }

    fn save(&self) -> Result<(), String> {
        if self.blocked {
            return Err("slok store: the saved keys could not be read; keeping them".to_owned());
        }
        if !self.dirty.load(Ordering::Acquire) {
            return Ok(());
        }
        let Some(path) = self.path.as_deref() else {
            self.dirty.store(false, Ordering::Release);
            return Ok(());
        };
        let keys = self
            .keys
            .lock()
            .map_err(|_| "slok store lock is poisoned".to_owned())?;
        let mut text = String::new();
        for (id, key) in keys.iter() {
            text.push_str(&ferrox_core::b64::encode(id));
            text.push(' ');
            text.push_str(&ferrox_core::b64::encode(key));
            text.push('\n');
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| format!("create state directory: {error}"))?;
            crate::ownership::hand_back(parent);
        }
        let mut temporary = path.as_os_str().to_owned();
        temporary.push(format!(".{}.tmp", std::process::id()));
        let temporary = PathBuf::from(temporary);
        let mut file = create_temp(&temporary)?;
        if let Err(error) = file.write_all(text.as_bytes()) {
            let _ = std::fs::remove_file(&temporary);
            return Err(format!("write state file: {error}"));
        }
        if let Err(error) = file.sync_all() {
            let _ = std::fs::remove_file(&temporary);
            return Err(format!("sync state file: {error}"));
        }
        drop(file);
        if let Err(error) = std::fs::rename(&temporary, path) {
            let _ = std::fs::remove_file(&temporary);
            return Err(format!("replace state file: {error}"));
        }
        crate::ownership::hand_back(path);
        #[cfg(unix)]
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            let directory = std::fs::File::open(parent)
                .map_err(|error| format!("open state directory: {error}"))?;
            directory
                .sync_all()
                .map_err(|error| format!("sync state directory: {error}"))?;
        }
        self.dirty.store(false, Ordering::Release);
        Ok(())
    }
}

fn create_temp(temporary: &std::path::Path) -> Result<std::fs::File, String> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut opened = None;
    for _ in 0..8 {
        match options.open(temporary) {
            Ok(file) => {
                opened = Some(file);
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                match std::fs::symlink_metadata(temporary) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        return Err("create temporary state file: the path is a symlink".to_owned());
                    }
                    Ok(meta) if meta.file_type().is_file() => {
                        if std::fs::remove_file(temporary).is_err() {
                            return Err(
                                "create temporary state file: cannot clear a stale file".to_owned()
                            );
                        }
                    }
                    Ok(_) => {
                        return Err(
                            "create temporary state file: the path is not a file".to_owned()
                        );
                    }
                    Err(_) => {}
                }
            }
            Err(error) => return Err(format!("create temporary state file: {error}")),
        }
    }
    let Some(file) = opened else {
        return Err("create temporary state file: the path stayed occupied".to_owned());
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if let Err(error) = file.set_permissions(std::fs::Permissions::from_mode(0o600)) {
            let _ = std::fs::remove_file(temporary);
            return Err(format!("restrict temporary state file: {error}"));
        }
    }
    Ok(file)
}

fn load(text: &str) -> HashMap<Vec<u8>, Vec<u8>> {
    let mut keys = HashMap::new();
    for line in text.lines() {
        let Some((id, key)) = line.split_once(' ') else {
            continue;
        };
        let Some(id) = ferrox_core::b64::decode(id.as_bytes()) else {
            continue;
        };
        let Some(key) = ferrox_core::b64::decode(key.as_bytes()) else {
            continue;
        };
        if !id.is_empty() && id.len() <= 512 && key.len() == KEY_LEN && keys.len() < 4096 {
            keys.insert(id, key);
        }
    }
    keys
}

fn escaped_name(name: &[u8]) -> String {
    name.escape_ascii().to_string()
}

/// The server-initiated SSH requests a Psiphon client must answer.
pub(crate) struct ServerEvents {
    pub(crate) sloks: Arc<SlokStore>,
    pub(crate) seeded: Arc<AtomicBool>,
    pub(crate) emit_alerts: bool,
    pub(crate) emit_sloks: bool,
}

impl ServerRequests for ServerEvents {
    fn handle(&self, name: &[u8], payload: &[u8]) -> Result<Vec<u8>, String> {
        match name {
            b"psiphon-osl" => self.osl(payload),
            b"psiphon-alert" => self.alert(payload),
            _ => Err(format!(
                "psiphon ssh: unexpected server request {}",
                escaped_name(name)
            )),
        }
    }
}

impl ServerEvents {
    fn osl(&self, payload: &[u8]) -> Result<Vec<u8>, String> {
        let text = std::str::from_utf8(payload)
            .map_err(|_| "psiphon osl: request is not UTF-8".to_owned())?;
        let request = json::parse_expanded(text, false)
            .map_err(|_| "psiphon osl: request is not JSON".to_owned())?;
        if let Some(seed) = request.get("seed_payload")
            && !matches!(seed, Json::Obj(_))
        {
            return Err("psiphon osl: seed_payload is not an object".to_owned());
        }
        let clear = request
            .get("clear_local_sloks")
            .and_then(Json::as_bool)
            .unwrap_or(false);
        if clear {
            self.sloks.clear();
        }
        let Some(sloks) = request
            .get("seed_payload")
            .and_then(|seed| seed.get("SLOKs"))
            .and_then(Json::as_arr)
        else {
            self.sloks
                .save()
                .map_err(|error| format!("psiphon osl: {error}"))?;
            return Ok(Vec::new());
        };
        for slok in sloks {
            let Some(id) = slok
                .get("ID")
                .and_then(Json::as_str)
                .and_then(|value| ferrox_core::b64::decode(value.as_bytes()))
            else {
                continue;
            };
            let Some(key) = slok
                .get("Key")
                .and_then(Json::as_str)
                .and_then(|value| ferrox_core::b64::decode(value.as_bytes()))
            else {
                continue;
            };
            let duplicate = self.sloks.seed(id.clone(), key);
            if !duplicate {
                self.seeded.store(true, Ordering::Release);
            }
            if self.emit_sloks {
                eprintln!(
                    "psiphon: SLOK {} duplicate={duplicate}",
                    ferrox_core::b64::encode(&id)
                );
            }
        }
        self.sloks
            .save()
            .map_err(|error| format!("psiphon osl: {error}"))?;
        Ok(Vec::new())
    }

    fn alert(&self, payload: &[u8]) -> Result<Vec<u8>, String> {
        let text = std::str::from_utf8(payload)
            .map_err(|_| "psiphon alert: request is not UTF-8".to_owned())?;
        let alert = json::parse_expanded(text, false)
            .map_err(|_| "psiphon alert: request is not JSON".to_owned())?;
        if self.emit_alerts {
            let reason = alert.get("reason").and_then(Json::as_str).unwrap_or("");
            let subject = alert.get("subject").and_then(Json::as_str).unwrap_or("");
            eprintln!(
                "psiphon: server alert: {}: {}",
                escaped_name(reason.as_bytes()),
                escaped_name(subject.as_bytes())
            );
            if let Some(actions) = alert.get("action").and_then(Json::as_arr) {
                for action in actions.iter().filter_map(Json::as_str) {
                    eprintln!(
                        "psiphon: server alert action: {}",
                        escaped_name(action.as_bytes())
                    );
                }
            }
        }
        Ok(Vec::new())
    }
}

/// One OSL registry entry: the file ID and the shares that reconstruct its key.
pub(crate) struct FileSpec {
    pub(crate) id: Vec<u8>,
    pub(crate) md5: Option<[u8; 16]>,
    shares: KeyShares,
}

impl FileSpec {
    /// Whether enough seeded SLOKs are present to reconstruct this file's key.
    pub(crate) fn seeded(&self, lookup: &dyn Fn(&[u8]) -> Option<Vec<u8>>) -> bool {
        self.shares
            .reassemble(lookup, false)
            .is_ok_and(|key| key.is_some())
    }
}

struct KeyShares {
    threshold: usize,
    boxed: Vec<Vec<u8>>,
    slok_ids: Vec<Vec<u8>>,
    children: Vec<KeyShares>,
}

impl KeyShares {
    fn reassemble(
        &self,
        lookup: &dyn Fn(&[u8]) -> Option<Vec<u8>>,
        unbox: bool,
    ) -> Result<Option<Vec<u8>>, String> {
        let by_id = !self.slok_ids.is_empty();
        let by_child = !self.children.is_empty();
        if (by_id && (by_child || self.slok_ids.len() != self.boxed.len()))
            || (by_child && self.children.len() != self.boxed.len())
            || self.threshold == 0
        {
            return Err("psiphon osl: malformed key shares".to_owned());
        }
        let mut shares: Vec<Option<Vec<u8>>> = vec![None; self.boxed.len()];
        let mut count = 0usize;
        if by_id {
            for (index, id) in self.slok_ids.iter().enumerate() {
                if count >= self.threshold {
                    break;
                }
                let Some(key) = lookup(id) else {
                    continue;
                };
                count += 1;
                if unbox {
                    shares[index] = Some(open(&key, &self.boxed[index])?);
                }
            }
        } else {
            for (index, child) in self.children.iter().enumerate() {
                if count >= self.threshold {
                    break;
                }
                let Some(key) = child.reassemble(lookup, unbox)? else {
                    continue;
                };
                count += 1;
                if unbox {
                    shares[index] = Some(open(&key, &self.boxed[index])?);
                }
            }
        }
        if count < self.threshold {
            return Ok(None);
        }
        if !unbox {
            return Ok(Some(Vec::new()));
        }
        Ok(Some(combine(&shares)))
    }
}

/// Authenticate and parse an OSL registry, keeping only well-formed file specs.
pub(crate) fn parse_registry(package: &[u8], public_key: &str) -> Result<Vec<FileSpec>, String> {
    let data = crate::psiphon::unpack(package, public_key)?;
    let decoded = ferrox_core::b64::decode(data.as_bytes())
        .ok_or_else(|| "psiphon osl: registry payload is not base64".to_owned())?;
    let registry = json::parse_expanded(&String::from_utf8_lossy(&decoded), false)
        .map_err(|_| "psiphon osl: registry is not JSON".to_owned())?;
    let Some(specs) = registry.get("FileSpecs").and_then(Json::as_arr) else {
        return Ok(Vec::new());
    };
    Ok(specs.iter().filter_map(parse_file_spec).collect())
}

fn parse_file_spec(spec: &Json) -> Option<FileSpec> {
    let id = spec
        .get("ID")
        .and_then(Json::as_str)
        .and_then(|value| ferrox_core::b64::decode(value.as_bytes()))?;
    let shares = parse_key_shares(spec.get("KeyShares")?)?;
    let md5 = match spec.get("MD5Sum") {
        None | Some(Json::Null) => None,
        Some(value) => {
            Some(<[u8; 16]>::try_from(ferrox_core::b64::decode(value.as_str()?.as_bytes())?).ok()?)
        }
    };
    Some(FileSpec { id, md5, shares })
}

fn parse_key_shares(shares: &Json) -> Option<KeyShares> {
    let threshold = shares.get("Threshold").and_then(Json::as_u32)? as usize;
    let boxed = parse_bytes(shares.get("BoxedShares")?)?;
    let slok_ids = match shares.get("SLOKIDs") {
        Some(Json::Null) | None => Vec::new(),
        Some(value) => parse_bytes(value)?,
    };
    let children = match shares.get("KeyShares") {
        Some(Json::Null) | None => Vec::new(),
        Some(value) => value
            .as_arr()?
            .iter()
            .map(parse_key_shares)
            .collect::<Option<Vec<_>>>()?,
    };
    let by_id = !slok_ids.is_empty();
    let by_child = !children.is_empty();
    if threshold == 0
        || threshold > boxed.len()
        || boxed.len() > 254
        || by_id == by_child
        || (by_id && slok_ids.len() != boxed.len())
        || (by_child && children.len() != boxed.len())
    {
        return None;
    }
    Some(KeyShares {
        threshold,
        boxed,
        slok_ids,
        children,
    })
}

fn parse_bytes(value: &Json) -> Option<Vec<Vec<u8>>> {
    value
        .as_arr()?
        .iter()
        .map(|item| {
            item.as_str()
                .and_then(|item| ferrox_core::b64::decode(item.as_bytes()))
        })
        .collect()
}

/// Decrypt one OSL file and return its signed server-entry payload.
pub(crate) fn decrypt_osl(
    boxed: &[u8],
    spec: &FileSpec,
    lookup: &dyn Fn(&[u8]) -> Option<Vec<u8>>,
    public_key: &str,
) -> Result<String, String> {
    let key = spec
        .shares
        .reassemble(lookup, true)?
        .ok_or_else(|| "psiphon osl: file is not seeded".to_owned())?;
    let payload = open(&key, boxed)?;
    crate::psiphon::unpack(&payload, public_key)
}

fn open(key: &[u8], boxed: &[u8]) -> Result<Vec<u8>, String> {
    if key.len() != KEY_LEN {
        return Err("psiphon osl: key is not 32 bytes".to_owned());
    }
    let cipher = crypto_secretbox::XSalsa20Poly1305::new_from_slice(key)
        .map_err(|_| "psiphon osl: key is not 32 bytes".to_owned())?;
    let nonce = crypto_secretbox::Nonce::from_slice(&[0u8; NONCE_LEN]);
    cipher
        .decrypt(nonce, boxed)
        .map_err(|_| "psiphon osl: unbox failed".to_owned())
}

/// The AES field's nonzero elements as powers of three: `EXP` is doubled past 255 so a product's
/// two logarithms add without a modulus, and `LOG` maps an octet back to its exponent.
const GF: ([u8; 512], [u8; 256]) = gf_tables();

const fn gf_tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut value = 1u16;
    let mut exponent = 0usize;
    while exponent < 255 {
        exp[exponent] = value as u8;
        log[value as usize] = exponent as u8;
        value ^= value << 1;
        if value & 0x100 != 0 {
            value ^= 0x11b;
        }
        exponent += 1;
    }
    let mut at = 255usize;
    while at < 512 {
        exp[at] = exp[at - 255];
        at += 1;
    }
    (exp, log)
}

/// Lagrange interpolation at zero over GF(2^8) with the AES polynomial. The weights depend only
/// on the share indices, so they are computed once and each secret octet costs one multiply per
/// share instead of a full divide per pair per octet.
fn combine(shares: &[Option<Vec<u8>>]) -> Vec<u8> {
    let present: Vec<(u8, &[u8])> = shares
        .iter()
        .enumerate()
        .filter_map(|(index, share)| {
            share
                .as_deref()
                .map(|share| (u8::try_from(index + 1).unwrap_or(u8::MAX), share))
        })
        .collect();
    if present.len() == 1 {
        return present[0].1.to_vec();
    }
    let length = present
        .iter()
        .map(|(_, share)| share.len())
        .min()
        .unwrap_or(0);
    let weights: Vec<u8> = (0..present.len())
        .map(|index| {
            let ax = present[index].0;
            present
                .iter()
                .enumerate()
                .filter(|(other, _)| *other != index)
                .fold(1u8, |weight, (_, (bx, _))| {
                    mul(weight, divide(*bx, ax ^ *bx))
                })
        })
        .collect();
    let mut secret = vec![0u8; length];
    for (at, byte) in secret.iter_mut().enumerate() {
        let mut value = 0u8;
        for (weight, (_, share)) in weights.iter().zip(&present) {
            value ^= mul(*weight, share[at]);
        }
        *byte = value;
    }
    secret
}

fn mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    GF.0[usize::from(GF.1[usize::from(a)]) + usize::from(GF.1[usize::from(b)])]
}

fn divide(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    GF.0[usize::from(GF.1[usize::from(a)]) + 255 - usize::from(GF.1[usize::from(b)])]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shares(secret: &[u8], degree: u8) -> Vec<Option<Vec<u8>>> {
        let mut polynomial: Vec<Vec<u8>> = vec![secret.to_vec()];
        for coefficient in 1..=degree {
            polynomial.push(vec![coefficient; secret.len()]);
        }
        (1..=3u8)
            .map(|x| {
                let mut share = vec![0u8; secret.len()];
                for (at, byte) in share.iter_mut().enumerate() {
                    let mut value = 0u8;
                    for coefficient in polynomial.iter().rev() {
                        value = mul(value, x) ^ coefficient[at];
                    }
                    *byte = value;
                }
                Some(share)
            })
            .collect()
    }

    #[test]
    fn a_peer_controlled_request_name_cannot_forge_a_log_line() {
        assert_eq!(escaped_name(b"psiphon-osl\nforged"), "psiphon-osl\\nforged");
        assert_eq!(escaped_name(b"alert\x1b[31m"), "alert\\x1b[31m");
    }

    #[test]
    fn three_shares_recover_the_secret() {
        let secret: Vec<u8> = (0..32).collect();
        let all = shares(&secret, 2);
        assert_eq!(combine(&all), secret);
        assert_ne!(combine(&[all[0].clone(), None, all[2].clone()]), secret);
        let all = shares(&secret, 1);
        assert_eq!(combine(&[all[0].clone(), None, all[2].clone()]), secret);
    }

    #[cfg(unix)]
    #[test]
    fn a_stale_temporary_file_is_restricted_before_the_keys_are_written() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory =
            std::env::temp_dir().join(format!("ferrox-osl-stale-{}", std::process::id()));
        std::fs::create_dir_all(&directory).expect("directory");
        let path = directory.join("osl-sloks");
        let temporary = directory.join(format!("osl-sloks.{}.tmp", std::process::id()));
        std::fs::write(&temporary, b"stale").expect("stale temporary");
        std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o644))
            .expect("widen the stale file");
        let store = SlokStore::open(Some(path.clone()));
        store.seed(b"id".to_vec(), vec![7u8; KEY_LEN]);
        store.save().expect("save");
        let mode = std::fs::metadata(&path)
            .expect("slok file")
            .permissions()
            .mode()
            & 0o777;
        let _ = std::fs::remove_dir_all(&directory);
        assert_eq!(mode, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_temporary_file_is_not_followed() {
        use std::os::unix::fs::symlink;
        let directory =
            std::env::temp_dir().join(format!("ferrox-osl-symlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("directory");
        let path = directory.join("osl-sloks");
        let victim = directory.join("victim");
        std::fs::write(&victim, b"do not touch").expect("victim");
        let temporary = directory.join(format!("osl-sloks.{}.tmp", std::process::id()));
        symlink(&victim, &temporary).expect("symlink");
        let store = SlokStore::open(Some(path));
        store.seed(b"id".to_vec(), vec![7u8; KEY_LEN]);
        let saved = store.save();
        let victim_after = std::fs::read(&victim).expect("victim after");
        let _ = std::fs::remove_dir_all(&directory);
        assert!(saved.is_err(), "a symlink at the temporary path is refused");
        assert_eq!(victim_after, b"do not touch");
    }

    #[cfg(unix)]
    #[test]
    fn a_hardlinked_temporary_file_does_not_truncate_its_target() {
        let directory =
            std::env::temp_dir().join(format!("ferrox-osl-hardlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("directory");
        let path = directory.join("osl-sloks");
        let victim = directory.join("victim");
        std::fs::write(&victim, b"do not touch").expect("victim");
        let temporary = directory.join(format!("osl-sloks.{}.tmp", std::process::id()));
        std::fs::hard_link(&victim, &temporary).expect("hard link");
        let store = SlokStore::open(Some(path));
        store.seed(b"id".to_vec(), vec![7u8; KEY_LEN]);
        store.save().expect("save");
        let victim_after = std::fs::read(&victim).expect("victim after");
        let _ = std::fs::remove_dir_all(&directory);
        assert_eq!(victim_after, b"do not touch");
    }

    #[cfg(unix)]
    #[test]
    fn the_slok_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory =
            std::env::temp_dir().join(format!("ferrox-osl-owner-{}", std::process::id()));
        let path = directory.join("osl-sloks");
        let store = SlokStore::open(Some(path.clone()));
        store.seed(b"id".to_vec(), vec![7u8; KEY_LEN]);
        store.save().expect("save");
        let mode = std::fs::metadata(&path)
            .expect("slok file")
            .permissions()
            .mode()
            & 0o777;
        let _ = std::fs::remove_dir_all(&directory);
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn a_registry_file_spec_carries_its_md5_sum() {
        let md5 = ferrox_core::b64::encode(&[7u8; 16]);
        let text = format!(
            r#"{{"ID":"AQ==","MD5Sum":"{md5}","KeyShares":{{"Threshold":1,"BoxedShares":["Ag=="],"SLOKIDs":["Aw=="]}}}}"#
        );
        let spec = parse_file_spec(&json::parse(&text).expect("spec")).expect("file spec");
        assert_eq!(spec.md5, Some([7u8; 16]));
        let text = r#"{"ID":"AQ==","KeyShares":{"Threshold":1,"BoxedShares":["Ag=="],"SLOKIDs":["Aw=="]}}"#;
        let spec = parse_file_spec(&json::parse(text).expect("spec")).expect("file spec");
        assert_eq!(spec.md5, None);
        let text = r#"{"ID":"AQ==","MD5Sum":null,"KeyShares":{"Threshold":1,"BoxedShares":["Ag=="],"SLOKIDs":["Aw=="]}}"#;
        let spec = parse_file_spec(&json::parse(text).expect("spec")).expect("file spec");
        assert_eq!(spec.md5, None);
        let text = r#"{"ID":"AQ==","MD5Sum":"AQ==","KeyShares":{"Threshold":1,"BoxedShares":["Ag=="],"SLOKIDs":["Aw=="]}}"#;
        assert!(parse_file_spec(&json::parse(text).expect("spec")).is_none());
    }

    #[test]
    fn registry_shares_accept_null_slok_ids_and_children() {
        let text = r#"{"Threshold":1,"BoxedShares":["AQ=="],"SLOKIDs":null,"KeyShares":[{"Threshold":1,"BoxedShares":["Ag=="],"SLOKIDs":["Aw=="],"KeyShares":null}]}"#;
        let shares = json::parse(text).expect("shares");
        let shares = parse_key_shares(&shares).expect("key shares");
        assert_eq!(shares.slok_ids.len(), 0);
        assert_eq!(shares.children.len(), 1);
        assert_eq!(shares.children[0].slok_ids.len(), 1);
        assert_eq!(shares.children[0].children.len(), 0);
    }

    #[test]
    fn impossible_share_trees_are_rejected() {
        let too_high = r#"{"Threshold":2,"BoxedShares":["AQ=="],"SLOKIDs":["Ag=="]}"#;
        assert!(parse_key_shares(&json::parse(too_high).expect("shares")).is_none());

        let both_sources = r#"{"Threshold":1,"BoxedShares":["AQ=="],"SLOKIDs":["Ag=="],"KeyShares":[{"Threshold":1,"BoxedShares":["Aw=="],"SLOKIDs":["BA=="]}]}"#;
        assert!(parse_key_shares(&json::parse(both_sources).expect("shares")).is_none());

        let mismatched = r#"{"Threshold":1,"BoxedShares":["AQ=="],"SLOKIDs":["Ag==","Aw=="]}"#;
        assert!(parse_key_shares(&json::parse(mismatched).expect("shares")).is_none());
    }

    #[test]
    fn an_invalid_seed_payload_does_not_clear_sloks() {
        let store = SlokStore::open(None);
        let events = ServerEvents {
            sloks: Arc::clone(&store),
            seeded: Arc::new(AtomicBool::new(false)),
            emit_alerts: false,
            emit_sloks: false,
        };
        let id = ferrox_core::b64::encode(&[1u8; 16]);
        let key = ferrox_core::b64::encode(&[2u8; 32]);
        let payload = format!(r#"{{"seed_payload":{{"SLOKs":[{{"ID":"{id}","Key":"{key}"}}]}}}}"#);
        events
            .handle(b"psiphon-osl", payload.as_bytes())
            .expect("seeds");
        assert!(
            events
                .handle(
                    b"psiphon-osl",
                    br#"{"clear_local_sloks":true,"seed_payload":7}"#
                )
                .is_err(),
            "a numeric seed payload is refused"
        );
        assert_eq!(
            store.get(&[1u8; 16]),
            Some(vec![2u8; 32]),
            "the refused request left the store intact"
        );
    }

    #[test]
    fn a_single_share_is_the_secret() {
        let secret = vec![7u8; 32];
        assert_eq!(combine(&[Some(secret.clone())]), secret);
    }

    #[test]
    fn an_osl_request_seeds_and_clears_sloks() {
        let store = SlokStore::open(None);
        let seeded = Arc::new(AtomicBool::new(false));
        let events = ServerEvents {
            sloks: Arc::clone(&store),
            seeded: Arc::clone(&seeded),
            emit_alerts: false,
            emit_sloks: false,
        };
        let id = ferrox_core::b64::encode(&[1u8; 16]);
        let key = ferrox_core::b64::encode(&[2u8; 32]);
        let payload = format!(r#"{{"seed_payload":{{"SLOKs":[{{"ID":"{id}","Key":"{key}"}}]}}}}"#);
        assert!(events.handle(b"psiphon-osl", payload.as_bytes()).is_ok());
        assert_eq!(store.get(&[1u8; 16]), Some(vec![2u8; 32]));
        assert!(seeded.load(Ordering::Acquire));
        assert!(
            events
                .handle(b"psiphon-osl", br#"{"clear_local_sloks":true}"#)
                .is_ok()
        );
        assert_eq!(store.get(&[1u8; 16]), None);
    }

    #[test]
    fn an_alert_request_is_accepted_and_an_unknown_one_is_refused() {
        let events = ServerEvents {
            sloks: SlokStore::open(None),
            seeded: Arc::new(AtomicBool::new(false)),
            emit_alerts: false,
            emit_sloks: false,
        };
        assert!(
            events
                .handle(
                    b"psiphon-alert",
                    br#"{"reason":"r","subject":"s","action":["a"]}"#,
                )
                .is_ok()
        );
        assert!(events.handle(b"unexpected", b"").is_err());
    }

    #[test]
    fn a_store_round_trips_through_its_file() {
        let path = std::env::temp_dir().join(format!("ferrox-osl-{}", std::process::id()));
        let store = SlokStore::open(Some(path.clone()));
        assert!(!store.seed(vec![1; 32], vec![2; 32]));
        store.save().expect("save");
        drop(store);
        let reopened = SlokStore::open(Some(path.clone()));
        assert_eq!(reopened.get(&[1; 32]), Some(vec![2; 32]));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn a_replaced_slok_is_persisted() {
        let directory =
            std::env::temp_dir().join(format!("ferrox-osl-replace-{}", std::process::id()));
        let path = directory.join("sloks");
        let store = SlokStore::open(Some(path.clone()));
        assert!(!store.seed(vec![1; 32], vec![2; 32]));
        store.save().expect("save");
        assert!(!store.seed(vec![1; 32], vec![3; 32]));
        store.save().expect("replace");
        drop(store);
        let reopened = SlokStore::open(Some(path));
        assert_eq!(reopened.get(&[1; 32]), Some(vec![3; 32]));
        let _ = std::fs::remove_dir_all(directory);
    }

    #[cfg(unix)]
    #[test]
    fn a_store_whose_file_cannot_be_read_is_not_replaced() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory =
            std::env::temp_dir().join(format!("ferrox-osl-unreadable-{}", std::process::id()));
        std::fs::create_dir_all(&directory).expect("directory");
        let path = directory.join("sloks");
        std::fs::write(&path, b"original").expect("original");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000))
            .expect("unreadable");
        let store = SlokStore::open(Some(path.clone()));
        assert!(!store.seed(vec![1; 32], vec![2; 32]));
        assert!(store.save().is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("readable");
        assert_eq!(std::fs::read(&path).expect("kept"), b"original");
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn a_failed_save_stays_dirty_and_is_retried() {
        let directory =
            std::env::temp_dir().join(format!("ferrox-osl-dirty-{}", std::process::id()));
        std::fs::create_dir_all(&directory).expect("directory");
        let blocked = directory.join("blocked");
        std::fs::create_dir(&blocked).expect("blocked path");
        let store = SlokStore::open(Some(blocked));
        assert!(!store.seed(vec![1; 32], vec![2; 32]));
        assert!(store.save().is_err());
        assert!(store.dirty.load(Ordering::Acquire));
        assert!(store.save().is_err());
        assert!(store.dirty.load(Ordering::Acquire));
        let _ = std::fs::remove_dir_all(directory);
    }
}

#[cfg(test)]
mod gf_cost {
    fn old_mul(mut a: u8, mut b: u8) -> u8 {
        let mut product = 0u8;
        for _ in 0..8 {
            if b & 1 != 0 {
                product ^= a;
            }
            let carry = a & 0x80;
            a <<= 1;
            if carry != 0 {
                a ^= 0x1b;
            }
            b >>= 1;
        }
        product
    }

    fn old_inverse(value: u8) -> u8 {
        let mut result = 1u8;
        let mut base = value;
        let mut exponent = 254u16;
        while exponent > 0 {
            if exponent & 1 != 0 {
                result = old_mul(result, base);
            }
            base = old_mul(base, base);
            exponent >>= 1;
        }
        result
    }

    fn old_divide(a: u8, b: u8) -> u8 {
        if a == 0 || b == 0 {
            return 0;
        }
        old_mul(a, old_inverse(b))
    }

    fn old_interpolate(points: &[(u8, &[u8])], at: usize) -> u8 {
        let mut value = 0u8;
        for (index, (ax, share)) in points.iter().enumerate() {
            let mut weight = 1u8;
            for (other, (bx, _)) in points.iter().enumerate() {
                if index != other {
                    weight = old_mul(weight, old_divide(*bx, *ax ^ *bx));
                }
            }
            value ^= old_mul(weight, share[at]);
        }
        value
    }

    fn old_combine(shares: &[Option<Vec<u8>>]) -> Vec<u8> {
        let present: Vec<(u8, &[u8])> = shares
            .iter()
            .enumerate()
            .filter_map(|(index, share)| {
                share
                    .as_deref()
                    .map(|share| (u8::try_from(index + 1).unwrap_or(u8::MAX), share))
            })
            .collect();
        if present.len() == 1 {
            return present[0].1.to_vec();
        }
        let length = present
            .iter()
            .map(|(_, share)| share.len())
            .min()
            .unwrap_or(0);
        let mut secret = vec![0u8; length];
        for (at, byte) in secret.iter_mut().enumerate() {
            *byte = old_interpolate(&present, at);
        }
        secret
    }

    fn shares(secret: &[u8], degree: u8) -> Vec<Option<Vec<u8>>> {
        let mut polynomial: Vec<Vec<u8>> = vec![secret.to_vec()];
        for coefficient in 1..=degree {
            polynomial.push(vec![coefficient; secret.len()]);
        }
        (1..=3u8)
            .map(|x| {
                let mut share = vec![0u8; secret.len()];
                for (at, byte) in share.iter_mut().enumerate() {
                    let mut value = 0u8;
                    for coefficient in polynomial.iter().rev() {
                        value = super::mul(value, x) ^ coefficient[at];
                    }
                    *byte = value;
                }
                Some(share)
            })
            .collect()
    }

    #[inline(never)]
    fn combine_fast(shares: &[Option<Vec<u8>>], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(super::combine(std::hint::black_box(shares)).len());
        }
        total
    }

    #[inline(never)]
    fn combine_old(shares: &[Option<Vec<u8>>], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(old_combine(std::hint::black_box(shares)).len());
        }
        total
    }

    #[test]
    fn the_field_tables_agree_with_the_bit_loop_at_every_pair() {
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                assert_eq!(super::mul(a, b), old_mul(a, b), "{a} * {b}");
            }
        }
    }

    #[test]
    fn the_gf_combine_costs_the_weights_once() {
        let secret: Vec<u8> = (0..256).map(|at| at as u8).collect();
        let shares = shares(&secret, 2);
        assert_eq!(combine_fast(&shares, 2), combine_old(&shares, 2));
        assert_eq!(super::combine(&shares), secret);
    }
}
