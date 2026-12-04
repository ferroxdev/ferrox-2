//! The `wg` utility xray ships beside its server: a `WireGuard` X25519 keypair and its blake3 hash.
//!
//! A private key pins the whole output: the public key is X25519 over the clamped scalar, and the
//! hash is blake3 of that public key. Go's `StdEncoding` vector pins the bytes; the decoder keeps
//! Go's leniency, which ignores CR/LF, discards a trailing decode error, and keeps the 32 bytes it
//! decoded before it.

use crate::cli_util::{fail, flag_input};
use base64::Engine as _;
use base64::alphabet;
use base64::engine::general_purpose::{GeneralPurpose, PAD};

/// Go's `StdEncoding` ignores non-zero trailing bits; this engine matches it.
const STD: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    PAD.with_decode_allow_trailing_bits(true),
);

/// `wg [-i PRIVATE]`: clamp a 32-byte private key, then print its public key and `blake3(public)`.
pub(crate) fn wg_command<I: Iterator<Item = String>>(args: &mut I, usage: fn() -> !) {
    let input = flag_input(args, usage);
    let private = if input.is_empty() {
        let mut private = [0u8; 32];
        getrandom::fill(&mut private)
            .unwrap_or_else(|error| fail("failed to read randomness", error));
        private
    } else {
        let Some(private) = decode_private(&input) else {
            println!("Invalid length of X25519 private key.");
            return;
        };
        private
    };
    for line in wg_lines(private) {
        println!("{line}");
    }
}

/// Go's `StdEncoding` drops CR/LF, decodes the first 44 characters (32 bytes), and discards the
/// error a trailing character raises, so a valid key followed by junk still decodes.
fn decode_private(input: &str) -> Option<[u8; 32]> {
    if input.is_ascii()
        && !input
            .as_bytes()
            .iter()
            .any(|byte| matches!(byte, b'\r' | b'\n'))
    {
        if let Some(head) = input.as_bytes().get(..44) {
            return STD.decode(head).ok()?.as_slice().try_into().ok();
        }
    }
    let data: String = input
        .chars()
        .filter(|character| !matches!(character, '\r' | '\n'))
        .take(44)
        .collect();
    STD.decode(data.as_str()).ok()?.as_slice().try_into().ok()
}

pub(crate) fn clamped_x25519(mut private: [u8; 32]) -> ([u8; 32], [u8; 32]) {
    private[0] &= 0xF8;
    private[31] &= 0x7F;
    private[31] |= 0x40;
    let public = x25519_dalek::x25519(private, x25519_dalek::X25519_BASEPOINT_BYTES);
    (private, public)
}

fn wg_lines(private: [u8; 32]) -> [String; 3] {
    let (private, public) = clamped_x25519(private);
    let hash = blake3::hash(&public);
    [
        format!("PrivateKey: {}", STD.encode(private)),
        format!("Password (PublicKey): {}", STD.encode(public)),
        format!("Hash32: {}", STD.encode(hash.as_bytes())),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRIVATE_INPUT: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    const PRIVATE_CLAMPED: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHl8=";
    const PUBLIC: &str = "j0DFrbaPJWJK5bIU6nZ6bslNgp09e14a0bpvPiE4KF8=";
    const HASH32: &str = "wzCTZNjYhKndYN54x2fTYV8lSnpIYocwiNdA50+jmiw=";

    #[test]
    fn wg_matches_go_crypto_ecdh_and_blake3() {
        let private = decode_private(PRIVATE_INPUT).expect("the Go private key");
        let lines = wg_lines(private);
        assert_eq!(lines[0], format!("PrivateKey: {PRIVATE_CLAMPED}"));
        assert_eq!(lines[1], format!("Password (PublicKey): {PUBLIC}"));
        assert_eq!(lines[2], format!("Hash32: {HASH32}"));
    }

    #[test]
    fn wg_accepts_the_inputs_go_discards_an_error_for() {
        let key = decode_private(PRIVATE_INPUT);
        assert_eq!(key, Some(core::array::from_fn(|index| index as u8)));
        for input in [
            format!("{PRIVATE_INPUT}!!!"),
            format!("{PRIVATE_INPUT}="),
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9=".to_owned(),
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwd\nHh8=".to_owned(),
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwd\r\nHh8=".to_owned(),
            format!("\n{PRIVATE_INPUT}"),
        ] {
            assert_eq!(decode_private(&input), key, "input {input:?}");
        }
    }

    #[test]
    fn wg_rejects_everything_go_does() {
        for input in [
            "short",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHg==",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8-",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8_",
        ] {
            assert_eq!(decode_private(input), None, "input {input}");
        }
    }

    #[test]
    fn wg_fresh_key_is_clamped_and_consistent() {
        let mut private = [0u8; 32];
        getrandom::fill(&mut private).expect("entropy");
        let lines = wg_lines(private);
        let printed = STD
            .decode(lines[0].strip_prefix("PrivateKey: ").expect("private"))
            .expect("base64");
        assert_eq!(printed[0] & 0x07, 0);
        assert_eq!(printed[31] & 0x80, 0);
        assert_eq!(printed[31] & 0x40, 0x40);
        let public = STD
            .decode(
                lines[1]
                    .strip_prefix("Password (PublicKey): ")
                    .expect("public"),
            )
            .expect("base64");
        let hash = STD
            .decode(lines[2].strip_prefix("Hash32: ").expect("hash"))
            .expect("base64");
        assert_eq!(hash.as_slice(), blake3::hash(&public).as_bytes());
    }
}

#[cfg(test)]
mod decode_cost {
    use base64::Engine as _;

    fn decode_old(input: &str) -> Option<[u8; 32]> {
        let data: String = input
            .chars()
            .filter(|character| !matches!(character, '\r' | '\n'))
            .take(44)
            .collect();
        super::STD
            .decode(data.as_str())
            .ok()?
            .as_slice()
            .try_into()
            .ok()
    }

    #[inline(never)]
    fn decode_fast(input: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let key = super::decode_private(std::hint::black_box(input)).expect("key");
            total = total.wrapping_add(key[0] as usize);
        }
        total
    }

    #[inline(never)]
    fn decode_slow(input: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let key = decode_old(std::hint::black_box(input)).expect("key");
            total = total.wrapping_add(key[0] as usize);
        }
        total
    }

    #[test]
    fn the_private_key_costs_the_filtered_copy() {
        let input = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        assert_eq!(decode_fast(input, 4), decode_slow(input, 4));
        for value in [
            input.to_owned(),
            format!("{input}!!!"),
            format!("{input}="),
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9=".to_owned(),
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwd\nHh8=".to_owned(),
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwd\r\nHh8=".to_owned(),
            format!("\n{input}"),
        ] {
            assert_eq!(
                super::decode_private(&value),
                decode_old(&value),
                "{value:?}"
            );
        }
    }
}
