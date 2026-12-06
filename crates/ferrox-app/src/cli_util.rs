//! The offline utility subcommands xray ships beside its server: `uuid` and `base64`.
//!
//! Both read only local bytes and write one value, so they prove without a socket: the `UUIDv5`
//! vector is xray's own (`common/uuid/uuid_test.go`), and the round trip crosses the same
//! `base64:`/`base64+gzip:` prefixes and the same standard alphabet xray writes.

use std::io::{Read, Write};

const B64_PREFIX: &str = "base64:";
const B64_GZIP_PREFIX: &str = "base64+gzip:";

/// `uuid [-i INPUT]`: a fresh `UUIDv4`, or the `UUIDv5` xray derives from an input of at most 30 bytes.
pub(crate) fn uuid_command<I: Iterator<Item = String>>(args: &mut I, usage: fn() -> !) {
    let mut input = String::new();
    while let Some(arg) = args.next() {
        if arg == "-i" {
            input = args.next().unwrap_or_else(|| usage());
        } else {
            // xray's flag parser stops at the first positional; the command ignores the rest.
            break;
        }
    }
    println!("{}", uuid_output(&input));
}

/// `base64 encode|decode`: the two halves share the prefix and gzip rules in this module.
pub(crate) fn base64_command<I: Iterator<Item = String>>(args: &mut I, usage: fn() -> !) {
    match args.next().as_deref() {
        Some("encode") => base64_encode(args, usage),
        Some("decode") => base64_decode(args, usage),
        _ => usage(),
    }
}

fn uuid_output(input: &str) -> String {
    if input.is_empty() {
        format_uuid(&uuid_v4())
    } else if input.len() <= 30 {
        format_uuid(&uuid_v5(input.as_bytes()))
    } else {
        "Input must be within 30 bytes.".to_string()
    }
}

fn uuid_v4() -> [u8; 16] {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).unwrap_or_else(|error| fail("failed to read randomness", error));
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    bytes
}

/// xray's `UUIDv5`: SHA-1 over sixteen zero bytes and the input, then the version and variant bits.
fn uuid_v5(input: &[u8]) -> [u8; 16] {
    use sha1::Digest as _;
    let mut hasher = sha1::Sha1::new();
    hasher.update([0u8; 16]);
    hasher.update(input);
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    bytes
}

fn format_uuid(bytes: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(36);
    for (index, &byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn base64_encode<I: Iterator<Item = String>>(args: &mut I, usage: fn() -> !) {
    let (gzip, positional) = split_flags(args);
    let [input] = positional.as_slice() else {
        usage()
    };
    let data = read_input(input);
    println!("{}", encode_base64(&data, gzip));
}

fn base64_decode<I: Iterator<Item = String>>(args: &mut I, usage: fn() -> !) {
    let (gzip, positional) = split_flags(args);
    let [value, output @ ..] = positional.as_slice() else {
        usage()
    };
    if output.len() > 1 {
        usage();
    }
    let mut value = if value.as_str() == "-" || value == "stdin:" {
        let mut text = String::new();
        std::io::stdin()
            .read_to_string(&mut text)
            .unwrap_or_else(|error| fail("failed to read input", error));
        text
    } else {
        value.clone()
    };
    value = value.trim().to_string();
    if gzip && !value.starts_with(B64_GZIP_PREFIX) {
        let stripped = value.strip_prefix(B64_PREFIX).unwrap_or(value.as_str());
        value = format!("{B64_GZIP_PREFIX}{stripped}");
    }
    let data = decode_base64(&value);
    match output {
        [file] if file.as_str() != "-" => {
            std::fs::write(file, &data)
                .unwrap_or_else(|error| fail("failed to write output", error));
        }
        _ => std::io::stdout()
            .write_all(&data)
            .unwrap_or_else(|error| fail("failed to write output", error)),
    }
}

/// Go's `flag` parser for a command whose only flag is `-i`: `-i V`, `-i=V`, `--i V` and `--i=V`
/// all set it, and parsing stops at the first positional or `--`; the command ignores the rest.
pub(crate) fn flag_input<I: Iterator<Item = String>>(args: &mut I, usage: fn() -> !) -> String {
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

/// Flags precede the positionals, as Go's `flag` parser reads them.
fn split_flags<I: Iterator<Item = String>>(args: &mut I) -> (bool, Vec<String>) {
    let mut gzip = false;
    let mut positional = Vec::new();
    for arg in args.by_ref() {
        if arg == "-gzip" {
            gzip = true;
        } else {
            positional.push(arg);
            break;
        }
    }
    positional.extend(args.by_ref());
    (gzip, positional)
}

fn read_input(arg: &str) -> Vec<u8> {
    if arg == "-" || arg == "stdin:" {
        let mut data = Vec::new();
        std::io::stdin()
            .read_to_end(&mut data)
            .unwrap_or_else(|error| fail("failed to read input", error));
        data
    } else {
        std::fs::read(arg).unwrap_or_else(|error| fail("failed to read input", error))
    }
}

fn encode_base64(data: &[u8], gzip: bool) -> String {
    use base64::Engine as _;
    if gzip {
        let mut encoder = flate2::GzBuilder::new().write(Vec::new(), flate2::Compression::best());
        encoder
            .write_all(data)
            .unwrap_or_else(|error| fail("failed to compress input", error));
        let compressed = encoder
            .finish()
            .unwrap_or_else(|error| fail("failed to compress input", error));
        let b64 = base64::engine::general_purpose::STANDARD.encode(compressed);
        format!("{B64_GZIP_PREFIX}{b64}")
    } else {
        let b64 = base64::engine::general_purpose::STANDARD.encode(data);
        format!("{B64_PREFIX}{b64}")
    }
}

fn decode_base64(value: &str) -> Vec<u8> {
    use base64::Engine as _;
    let (payload, gzip) = match value.strip_prefix(B64_GZIP_PREFIX) {
        Some(rest) => (rest, true),
        None => (value.strip_prefix(B64_PREFIX).unwrap_or(value), false),
    };
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(payload)
        .unwrap_or_else(|error| fail("failed to decode input", error));
    if !gzip {
        return decoded;
    }
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(decoded.as_slice())
        .take(256 * 1024 * 1024 + 1)
        .read_to_end(&mut out)
        .unwrap_or_else(|error| fail("failed to decompress input", error));
    if out.len() > 256 * 1024 * 1024 {
        fail("failed to decompress input", "gzip output above 256 MiB");
    }
    out
}

pub(crate) fn fail(context: &str, error: impl std::fmt::Display) -> ! {
    eprintln!("{context}: {error}");
    std::process::exit(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_v5_matches_xrays_own_vectors() {
        assert_eq!(
            uuid_output("example"),
            "feb54431-301b-52bb-a6dd-e1e93e81bb9e"
        );
        assert_eq!(uuid_output("test"), "e8b764da-5fe5-51ed-8af8-c5c6eca28d7a");
        assert_eq!(uuid_output("hello"), "b7502f40-1152-59f2-ba10-69aeed522cdf");
    }

    #[test]
    fn uuid_v5_is_deterministic_and_sets_the_version() {
        let first = uuid_output("example");
        assert_eq!(first, uuid_output("example"));
        assert_eq!(&first[14..15], "5");
        assert!(matches!(&first[19..20], "8" | "9" | "a" | "b"));
    }

    #[test]
    fn uuid_v4_is_random_and_sets_the_version() {
        let first = uuid_output("");
        let second = uuid_output("");
        assert_ne!(first, second);
        assert_eq!(first.len(), 36);
        assert_eq!(&first[14..15], "4");
        assert!(matches!(&first[19..20], "8" | "9" | "a" | "b"));
        assert!(first.chars().all(|c| c == '-' || c.is_ascii_hexdigit()));
    }

    #[test]
    fn uuid_rejects_more_than_thirty_bytes() {
        assert_eq!(
            uuid_output(&"x".repeat(31)),
            "Input must be within 30 bytes."
        );
        assert_eq!(&uuid_output(&"x".repeat(30))[14..15], "5");
    }

    #[test]
    fn base64_encode_carries_the_prefix() {
        assert_eq!(encode_base64(b"x", false), "base64:eA==");
        assert_eq!(encode_base64(b"", false), "base64:");
        assert!(encode_base64(b"", true).starts_with("base64+gzip:"));
    }

    #[test]
    fn base64_decode_accepts_prefixed_unprefixed_and_empty() {
        assert_eq!(decode_base64("base64:eA=="), b"x");
        assert_eq!(decode_base64("eA=="), b"x");
        assert_eq!(decode_base64("base64:"), b"");
    }

    #[test]
    fn base64_gzip_round_trips() {
        let encoded = encode_base64(b"hello hello hello", true);
        assert!(encoded.starts_with("base64+gzip:"));
        assert_eq!(decode_base64(&encoded), b"hello hello hello");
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
}
