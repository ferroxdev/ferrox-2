//! The post-quantum key utilities xray ships beside its server: `mldsa65` and `mlkem768`.
//!
//! Both derive one public value from a fixed-size seed, so a seed pins the whole output. The
//! `mlkem768` client key is Go's `crypto/mlkem` byte for byte (pinned to a vector); the
//! `mldsa65` verifying key is the one the REALITY handshake already checks against xray, and a
//! sign/verify round trip here proves it matches its seed.

use crate::cli_util::fail;
use base64::Engine as _;
use base64::alphabet;
use base64::engine::general_purpose::{GeneralPurpose, NO_PAD};

/// Go's `RawURLEncoding` ignores non-zero trailing bits; this engine matches it.
const RAW_URL: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    NO_PAD.with_decode_allow_trailing_bits(true),
);

/// `mldsa65 [-i SEED]`: the ML-DSA-65 verifying key for a 32-byte seed, or a fresh one.
pub(crate) fn mldsa65_command<I: Iterator<Item = String>>(args: &mut I, usage: fn() -> !) {
    let input = flag_input(args, usage);
    let seed = match seed_from_input::<32>(&input, "ML-DSA-65") {
        Ok(seed) => seed,
        Err(message) => {
            println!("{message}");
            return;
        }
    };
    for line in mldsa65_lines(seed) {
        println!("{line}");
    }
}

/// `mlkem768 [-i SEED]`: the ML-KEM-768 client key and its hash for a 64-byte seed, or a fresh one.
pub(crate) fn mlkem768_command<I: Iterator<Item = String>>(args: &mut I, usage: fn() -> !) {
    let input = flag_input(args, usage);
    let seed = match seed_from_input::<64>(&input, "ML-KEM-768") {
        Ok(seed) => seed,
        Err(message) => {
            println!("{message}");
            return;
        }
    };
    for line in mlkem768_lines(seed) {
        println!("{line}");
    }
}

/// Go's `flag` parser: `-i V`, `-i=V`, `--i V` and `--i=V` all set `i`, and parsing stops at
/// the first positional or `--`; the command ignores the rest.
fn flag_input<I: Iterator<Item = String>>(args: &mut I, usage: fn() -> !) -> String {
    let mut input = String::new();
    while let Some(arg) = args.next() {
        if arg == "--" || arg == "-" || !arg.starts_with('-') {
            break;
        }
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) => (name, Some(value.to_owned())),
            None => (arg.as_str(), None),
        };
        match name {
            "-i" | "--i" => {
                input = inline.unwrap_or_else(|| args.next().unwrap_or_else(|| usage()));
            }
            _ => usage(),
        }
    }
    input
}

/// A `-i` value decodes to exactly `N` bytes; an empty value means "generate a fresh seed".
fn seed_from_input<const N: usize>(input: &str, name: &str) -> Result<[u8; N], String> {
    if input.is_empty() {
        let mut seed = [0u8; N];
        getrandom::fill(&mut seed).unwrap_or_else(|error| fail("failed to read randomness", error));
        return Ok(seed);
    }
    decode_seed(input).ok_or_else(|| format!("Invalid length of {name} seed."))
}

fn decode_seed<const N: usize>(input: &str) -> Option<[u8; N]> {
    let mut seed = [0u8; N];
    let written = RAW_URL.decode_slice(input, &mut seed).ok()?;
    (written == N).then_some(seed)
}

fn mldsa65_lines(seed: [u8; 32]) -> [String; 2] {
    use ml_dsa::Keypair as _;
    let signing = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&seed.into());
    let verify = signing.verifying_key().encode();
    let seed_text = RAW_URL.encode(seed);
    let verify_text = RAW_URL.encode(verify.as_slice());
    [
        format!("Seed: {seed_text}"),
        format!("Verify: {verify_text}"),
    ]
}

fn mlkem768_lines(seed: [u8; 64]) -> [String; 3] {
    use ml_kem::KeyExport as _;
    let decapsulation = ml_kem::DecapsulationKey::<ml_kem::MlKem768>::from_seed(seed.into());
    let client = decapsulation.encapsulation_key().to_bytes();
    let hash = blake3::hash(client.as_slice());
    let seed_text = RAW_URL.encode(seed);
    let client_text = RAW_URL.encode(client.as_slice());
    let hash_text = RAW_URL.encode(hash.as_bytes());
    [
        format!("Seed: {seed_text}"),
        format!("Client: {client_text}"),
        format!("Hash32: {hash_text}"),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    const MLKEM_SEED: &str =
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0-Pw";
    const MLKEM_CLIENT: &str = "KYqhDUI8jdoGnQK8WebN8DoJa4s9pMq5uAykoUkHZyzO8exPryNKC8W36dRz8rMTOzsmodF1y2engFkZaZwC92UxuZxfiRgHBLtMpFNcW4lyZ5xmCgfF5RS4cAnIYuuPUVdpXvs_xAqd72uBwcwCokmuTwlK0Nm9NIXBwcaAgFIKfIxjIDLO5zgVTlxRdsB9pWAkd2pDD-durPZlo_e4MhAiFbyC8Qk5yDVXBDNqj6wdgeS7BIWqXXx01rWbvlxelyoNi6xBG1W11VV81oChqPcbTrhrxIyaBQlzGlS9nXKQsnlj5DctybGZz9ysCwGs0opiOVES5MQ2SNYixIyCNNAUQOjMN2ySfyOlr8msBHTGYidOQkUlyFUuzjs_4mUW3pAbx9UVveiVWOYmyVyAuTNC-AEABPOebGyUhxxeNEyrOWbINfmpalmv0xxAKGs4scGnhHC6uUdRiTRFPOhnNqkZ8fWm1RCob1RU_DmAy1x2W9K9X3s2sUENZjXIzrR8TdoNdqKOrJOcccMCSASGbHFiZlhEIWPCwiEX5QrO_OY3iphWUjAqTvDCzgzHFrd5bitrLjd336GsPaJZoxtam1MPjLY4qBpirDAYSauvlacwG9owBokJv9t-Z9vMuzilVRolsaOg9oV0itV1PYiA8AFsYnSGFmOExVcf4jZZADZNA4MR4th12zZmhpMrXsYCQwo2noem71wzh4ZleCW9TAV6zrkj6wk15pBeY7TO1_gIV6dz3WSxUNJmEuqawSBS2yAXvxhDzLSzKBtpDccorfqFwAKBuOPAkoczX4VrT8KJL2mi9XkhraAZFMQJiGYtV3aWYqeGNRubZkk9q3lZTZht4hANZboP9OpYuBU40kpENaJY-sJUBKp_QfZYsThQZeFY3LYBFXMnIPQEWaqsFeQGlTqQrFKZfRzNBwBg78ZdueZTNURn-tVuxxPIbnVAxCOs8mafUvpvSsaIjYce8-hHwCmoqvu5LheySqB5sfQZumF1tEKvsRkJ1KVrcKAzWyhzkhiqfJNI4sPC8-s9FaQeZBfA3ZS_6yFBmzEae7E6GAu-gzIYqaaxdEfMhfIlhZWHpzB3BJrLz9RNDwJUOOFdFTgnDVhuG_gxkqlFnPY8DpcvhSl2eYMezxIVCYUcuDQPbxB7D6Gg79GzaoGJvAhcT1y3hOVT9BuRj4A5fOGVb3hb7jd8qaqL5pmK2jDCa3w9jGtVJUzJYgOyDEKu4KxOHrtAjkmp4_h50KsHhetwJUJdEwWiKZwBXhINFjsOGUlM5XJT0CRtGCdFy4GXq3Q4s8G7eXK-xaMG66NWeFXAFGmf72WuVMdwoNhcGEAM9kKu3GYHd7pLE4UCvVp4EvYh-EpIKWuY3UMitvFYKLio8OAKi6RKU8OosUNXGwdAq9Vn2vHN6cecIEttXiWdF2ajG7vLTmoFz0UCF2swHBwvQSR3UBV7zshegJswpNYNd0fN0PW5mqjIJph1F3k6qoCAoLEkqFWN9yu-N7dfTtu2voIW1sYz-ysigOJRE9hpXkNIHD7rOX6xklBSKbZ6IB6ok8PiyzLai8NC-k3qBXg";

    #[test]
    fn mlkem768_matches_go_stdlib() {
        let seed: [u8; 64] = core::array::from_fn(|index| index as u8);
        assert_eq!(RAW_URL.encode(seed), MLKEM_SEED);
        let lines = mlkem768_lines(seed);
        assert_eq!(lines[0], format!("Seed: {MLKEM_SEED}"));
        assert_eq!(lines[1], format!("Client: {MLKEM_CLIENT}"));
        let client = RAW_URL.decode(MLKEM_CLIENT).expect("the Go client key");
        let hash = blake3::hash(&client);
        assert_eq!(
            lines[2],
            format!("Hash32: {}", RAW_URL.encode(hash.as_bytes()))
        );
    }

    #[test]
    fn mldsa65_prints_the_seeds_verifying_key() {
        use ml_dsa::{Signer as _, Verifier as _};
        let seed = [0x42u8; 32];
        let lines = mldsa65_lines(seed);
        assert_eq!(lines[0], format!("Seed: {}", RAW_URL.encode(seed)));
        let verify = lines[1].strip_prefix("Verify: ").expect("a verify line");
        let verify_bytes = RAW_URL.decode(verify).expect("a base64 verifying key");
        assert_eq!(verify_bytes.len(), 1952);

        let signing = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&seed.into());
        let message = b"ferrox mldsa65";
        let signature = signing.sign(message);
        let encoded =
            ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(verify_bytes.as_slice())
                .expect("1952 bytes");
        let verifying = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(&encoded);
        assert!(verifying.verify(message, &signature).is_ok());
    }

    #[test]
    fn a_wrong_length_seed_is_rejected() {
        assert_eq!(
            seed_from_input::<32>("short", "ML-DSA-65").unwrap_err(),
            "Invalid length of ML-DSA-65 seed."
        );
        let short = RAW_URL.encode([0u8; 32]);
        assert_eq!(
            seed_from_input::<64>(&short, "ML-KEM-768").unwrap_err(),
            "Invalid length of ML-KEM-768 seed."
        );
    }

    fn panic_usage() -> ! {
        panic!("the parser must not ask for usage here")
    }

    #[test]
    fn the_i_flag_matches_go_syntax() {
        let mut spaced = ["-i", "a", "ignored"].into_iter().map(String::from);
        assert_eq!(flag_input(&mut spaced, panic_usage), "a");

        let mut inline = ["-i=a"].into_iter().map(String::from);
        assert_eq!(flag_input(&mut inline, panic_usage), "a");

        let mut long = ["--i=a"].into_iter().map(String::from);
        assert_eq!(flag_input(&mut long, panic_usage), "a");

        let mut positional = ["positional", "-i", "a"].into_iter().map(String::from);
        assert_eq!(flag_input(&mut positional, panic_usage), "");

        let mut terminator = ["--", "-i", "a"].into_iter().map(String::from);
        assert_eq!(flag_input(&mut terminator, panic_usage), "");
    }

    #[test]
    fn non_canonical_trailing_bits_decode_like_go() {
        let canonical = RAW_URL.encode([0u8; 32]);
        let noisy = format!("{}B", &canonical[..canonical.len() - 1]);
        assert_ne!(noisy, canonical);
        assert_eq!(decode_seed::<32>(&canonical), Some([0u8; 32]));
        assert_eq!(decode_seed::<32>(&noisy), Some([0u8; 32]));
    }

    #[test]
    fn blake3_matches_the_official_empty_vector() {
        assert_eq!(
            RAW_URL.encode(blake3::hash(b"").as_bytes()),
            "rxNJufX5oaagQE3qNtzJSZvLJcmtwRK3zJqTyuQfMmI"
        );
    }
}

#[cfg(test)]
mod seed_cost {
    use base64::Engine as _;

    #[inline(never)]
    fn seed_stack(input: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let seed = super::decode_seed::<64>(std::hint::black_box(input)).expect("a seed");
            total = total.wrapping_add(seed[0] as usize);
        }
        total
    }

    #[inline(never)]
    fn seed_vec(input: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let bytes = super::RAW_URL
                .decode(std::hint::black_box(input))
                .expect("a seed");
            let seed: [u8; 64] = bytes.as_slice().try_into().expect("64 bytes");
            total = total.wrapping_add(seed[0] as usize);
        }
        total
    }

    fn decode_old<const N: usize>(input: &str) -> Option<[u8; N]> {
        let bytes = super::RAW_URL.decode(input).ok()?;
        bytes.as_slice().try_into().ok()
    }

    #[test]
    fn the_stack_decode_costs_the_bytes_and_nothing_else() {
        let seed = [0x42u8; 64];
        let encoded = super::RAW_URL.encode(seed);
        assert_eq!(seed_stack(&encoded, 4), seed_vec(&encoded, 4));
        assert_eq!(super::decode_seed::<64>(&encoded), Some(seed));
        for value in [
            String::new(),
            "!".to_owned(),
            super::RAW_URL.encode([0x42u8; 63]),
            super::RAW_URL.encode([0x42u8; 65]),
            format!("{encoded}A"),
            encoded[..encoded.len() - 1].to_owned(),
        ] {
            assert_eq!(
                super::decode_seed::<64>(&value),
                decode_old::<64>(&value),
                "{value:?}"
            );
        }
        assert_eq!(
            super::decode_seed::<32>(&super::RAW_URL.encode([0x24u8; 32])),
            Some([0x24u8; 32])
        );
    }
}
