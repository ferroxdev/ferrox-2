#![allow(dead_code)]

use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use x25519_dalek::{PublicKey, StaticSecret};

const STATE_FILE: &str = "tailscaled.state";
const NOISE_PARAMS: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";

#[derive(Clone, Debug)]
pub(crate) struct KeyPair {
    pub(crate) private: [u8; 32],
    pub(crate) public: [u8; 32],
}

#[derive(Clone, Debug)]
pub(crate) struct KeyState {
    pub(crate) machine: KeyPair,
    pub(crate) node: KeyPair,
    pub(crate) network_lock: KeyPair,
    pub(crate) disco: KeyPair,
}

impl KeyPair {
    pub(crate) fn random() -> Result<Self, String> {
        let params = NOISE_PARAMS
            .parse()
            .map_err(|_| "tailscale: invalid noise parameters".to_owned())?;
        let pair = snow::Builder::new(params)
            .generate_keypair()
            .map_err(|error| format!("tailscale: generate key: {error}"))?;
        let private: [u8; 32] = pair
            .private
            .try_into()
            .map_err(|_| "tailscale: generated key has the wrong length".to_owned())?;
        Ok(Self {
            public: public_of(&private),
            private,
        })
    }

    pub(crate) fn from_private(private: [u8; 32]) -> Self {
        Self {
            public: public_of(&private),
            private,
        }
    }

    pub(crate) fn public_text(&self, prefix: &str) -> String {
        format!("{prefix}:{}", hex_encode(&self.public))
    }

    pub(crate) fn private_text(&self, prefix: &str) -> String {
        format!("{prefix}:{}", hex_encode(&self.private))
    }
}

fn public_of(private: &[u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(*private)).to_bytes()
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn hex_decode(text: &str) -> Option<[u8; 32]> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (at, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let high = nibble(pair[0])?;
        let low = nibble(pair[1])?;
        out[at] = (high << 4) | low;
    }
    Some(out)
}

fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn decode_public_text(value: &str, prefix: &str) -> Option<[u8; 32]> {
    let rest = value
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_prefix(':'))?;
    hex_decode(rest)
}

fn decode_secret(value: &str, prefix: &str) -> Result<KeyPair, String> {
    let rest = value
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_prefix(':'))
        .ok_or_else(|| format!("tailscale: state key lacks `{prefix}:`"))?;
    let private =
        hex_decode(rest).ok_or_else(|| "tailscale: state key is not 32-byte hex".to_owned())?;
    Ok(KeyPair::from_private(private))
}

fn state_path(directory: &Path) -> PathBuf {
    directory.join(STATE_FILE)
}

fn read_state(path: &Path) -> Result<KeyState, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("tailscale: read {}: {error}", path.display()))?;
    let document = crate::json::parse_expanded(&text, false)
        .map_err(|error| format!("tailscale: parse {}: {error}", path.display()))?;
    let field = |name: &str| -> Result<KeyPair, String> {
        let value = document
            .get(name)
            .and_then(crate::json::Json::as_str)
            .ok_or_else(|| format!("tailscale: state lacks `{name}`"))?;
        decode_secret(
            value,
            if name == "network_lock_key" {
                "nlpriv"
            } else {
                "privkey"
            },
        )
    };
    Ok(KeyState {
        machine: field("machine_key")?,
        node: field("node_key")?,
        network_lock: field("network_lock_key")?,
        disco: KeyPair::random()?,
    })
}

fn write_state(path: &Path, directory: &Path) -> Result<(), String> {
    std::fs::create_dir_all(directory)
        .map_err(|error| format!("tailscale: create {}: {error}", directory.display()))?;
    let machine = KeyPair::random()?;
    let node = KeyPair::random()?;
    let network_lock = KeyPair::random()?;
    let mut payload = String::from("{\"machine_key\":");
    crate::json::write_string(&machine.private_text("privkey"), &mut payload);
    payload.push_str(",\"node_key\":");
    crate::json::write_string(&node.private_text("privkey"), &mut payload);
    payload.push_str(",\"network_lock_key\":");
    crate::json::write_string(&network_lock.private_text("nlpriv"), &mut payload);
    payload.push_str("}\n");
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(mut file) => file
            .write_all(payload.as_bytes())
            .map_err(|error| format!("tailscale: write {}: {error}", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(format!("tailscale: create {}: {error}", path.display())),
    }
}

pub(crate) fn load_or_create(directory: &Path) -> Result<KeyState, String> {
    let path = state_path(directory);
    if !path.exists() {
        write_state(&path, directory)?;
    }
    read_state(&path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_round_trips_and_keeps_keys() {
        let unique = format!(
            "ferrox-tailscale-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos())
        );
        let directory = std::env::temp_dir().join(unique);
        let first = load_or_create(&directory).unwrap();
        let second = load_or_create(&directory).unwrap();
        assert_eq!(first.machine.public, second.machine.public);
        assert_eq!(first.node.private, second.node.private);
        assert_eq!(first.network_lock.private, second.network_lock.private);
        assert_ne!(first.disco.public, second.disco.public);
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn public_key_matches_private() {
        let pair = KeyPair::random().unwrap();
        let decoded = hex_decode(&hex_encode(&pair.private)).unwrap();
        assert_eq!(decoded, pair.private);
        let again = KeyPair::from_private(pair.private);
        assert_eq!(again.public, pair.public);
    }
}
