//! The `vlessenc` utility xray ships beside its server: a VLESS Encryption decryption/encryption
//! JSON pair, one for an X25519 key and one for an ML-KEM-768 key.
//!
//! Both halves derive from a fresh random key, so the command prints a pair rather than a pinned
//! vector; `vlessenc_lines` is pinned with fixed inputs, and a second test proves the printed
//! decryption key regenerates the printed encryption key.

use crate::cli_util::fail;
use crate::{pq_keys, wg_keys};
use base64::Engine as _;

/// `vlessenc`: the VLESS Encryption decryption/encryption JSON pair for X25519 and ML-KEM-768.
pub(crate) fn vlessenc_command<I: Iterator<Item = String>>(_args: &mut I, _usage: fn() -> !) {
    let mut private = [0u8; 32];
    getrandom::fill(&mut private).unwrap_or_else(|error| fail("failed to read randomness", error));
    let mut seed = [0u8; 64];
    getrandom::fill(&mut seed).unwrap_or_else(|error| fail("failed to read randomness", error));
    for line in vlessenc_lines(private, seed) {
        println!("{line}");
    }
}

fn vlessenc_lines(private: [u8; 32], seed: [u8; 64]) -> [String; 9] {
    let (private, public) = wg_keys::clamped_x25519(private);
    let mlkem = pq_keys::mlkem768_client(seed);
    [
        "Choose one Authentication to use, do not mix them. Ephemeral key exchange is Post-Quantum safe anyway.".to_owned(),
        String::new(),
        "Authentication: X25519, not Post-Quantum".to_owned(),
        format!(
            "\"decryption\": \"{}\"",
            dot("600s", &pq_keys::RAW_URL.encode(private))
        ),
        format!(
            "\"encryption\": \"{}\"",
            dot("0rtt", &pq_keys::RAW_URL.encode(public))
        ),
        String::new(),
        "Authentication: ML-KEM-768, Post-Quantum".to_owned(),
        format!(
            "\"decryption\": \"{}\"",
            dot("600s", &pq_keys::RAW_URL.encode(seed))
        ),
        format!(
            "\"encryption\": \"{}\"",
            dot("0rtt", &pq_keys::RAW_URL.encode(mlkem))
        ),
    ]
}

fn dot(seconds: &str, key: &str) -> String {
    let mut out = String::with_capacity(18 + 1 + 6 + 1 + seconds.len() + 1 + key.len());
    out.push_str("mlkem768x25519plus.native.");
    out.push_str(seconds);
    out.push('.');
    out.push_str(key);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq_keys::tests::{MLKEM_CLIENT, MLKEM_SEED};

    const X25519_PRIVATE: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHl8";
    const X25519_PUBLIC: &str = "j0DFrbaPJWJK5bIU6nZ6bslNgp09e14a0bpvPiE4KF8";

    #[test]
    fn vlessenc_matches_the_reference_pair() {
        let lines = vlessenc_lines(
            core::array::from_fn(|index| index as u8),
            core::array::from_fn(|index| index as u8),
        );
        assert_eq!(
            lines[0],
            "Choose one Authentication to use, do not mix them. Ephemeral key exchange is Post-Quantum safe anyway."
        );
        assert_eq!(lines[1], "");
        assert_eq!(lines[2], "Authentication: X25519, not Post-Quantum");
        assert_eq!(
            lines[3],
            format!("\"decryption\": \"mlkem768x25519plus.native.600s.{X25519_PRIVATE}\"")
        );
        assert_eq!(
            lines[4],
            format!("\"encryption\": \"mlkem768x25519plus.native.0rtt.{X25519_PUBLIC}\"")
        );
        assert_eq!(lines[5], "");
        assert_eq!(lines[6], "Authentication: ML-KEM-768, Post-Quantum");
        assert_eq!(
            lines[7],
            format!("\"decryption\": \"mlkem768x25519plus.native.600s.{MLKEM_SEED}\"")
        );
        assert_eq!(
            lines[8],
            format!("\"encryption\": \"mlkem768x25519plus.native.0rtt.{MLKEM_CLIENT}\"")
        );
    }

    #[test]
    fn the_printed_decryption_keys_regenerate_the_printed_encryption_keys() {
        let mut private = [0u8; 32];
        getrandom::fill(&mut private).expect("entropy");
        let mut seed = [0u8; 64];
        getrandom::fill(&mut seed).expect("entropy");
        let lines = vlessenc_lines(private, seed);
        let keys = [
            key(
                &lines[3],
                "\"decryption\": \"mlkem768x25519plus.native.600s.",
            ),
            key(
                &lines[4],
                "\"encryption\": \"mlkem768x25519plus.native.0rtt.",
            ),
            key(
                &lines[7],
                "\"decryption\": \"mlkem768x25519plus.native.600s.",
            ),
            key(
                &lines[8],
                "\"encryption\": \"mlkem768x25519plus.native.0rtt.",
            ),
        ];

        let scalar: [u8; 32] = pq_keys::RAW_URL
            .decode(keys[0])
            .expect("x25519 scalar")
            .as_slice()
            .try_into()
            .expect("32 bytes");
        let public = pq_keys::RAW_URL.decode(keys[1]).expect("x25519 public");
        let (_, regenerated) = wg_keys::clamped_x25519(scalar);
        assert_eq!(public.as_slice(), &regenerated[..]);

        let decoded_seed: [u8; 64] = pq_keys::RAW_URL
            .decode(keys[2])
            .expect("mlkem seed")
            .as_slice()
            .try_into()
            .expect("64 bytes");
        assert_eq!(
            pq_keys::RAW_URL.encode(pq_keys::mlkem768_client(decoded_seed)),
            keys[3]
        );
    }

    fn key<'a>(line: &'a str, prefix: &str) -> &'a str {
        line.strip_prefix(prefix)
            .and_then(|rest| rest.strip_suffix('"'))
            .expect("a quoted key")
    }
}

#[cfg(test)]
mod dot_cost {
    fn old_dot(seconds: &str, key: &str) -> String {
        ["mlkem768x25519plus", "native", seconds, key].join(".")
    }

    #[inline(never)]
    fn dot_fast(seconds: &str, key: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                super::dot(std::hint::black_box(seconds), std::hint::black_box(key)).len(),
            );
        }
        total
    }

    #[inline(never)]
    fn dot_old(seconds: &str, key: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                old_dot(std::hint::black_box(seconds), std::hint::black_box(key)).len(),
            );
        }
        total
    }

    #[test]
    fn the_key_join_costs_the_separator() {
        let key = "A".repeat(43);
        assert_eq!(dot_fast("600s", &key, 4), dot_old("600s", &key, 4));
        for (seconds, key) in [("600s", key.as_str()), ("0rtt", "B"), ("", "")] {
            assert_eq!(super::dot(seconds, key), old_dot(seconds, key));
        }
    }
}
