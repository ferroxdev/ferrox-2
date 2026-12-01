use std::panic::{AssertUnwindSafe, catch_unwind};

use ferrox_core::alloc_count::{Counts, measure};
use ferrox_core::blake2s::Blake2s;
use ferrox_core::poly1305::Poly1305;

#[test]
fn the_mac_debug_output_redacts_the_accumulator() {
    let mut mac = Poly1305::new(&[0x5a; 32]);
    mac.update(b"a secret that moves the accumulator");
    let shown = format!("{mac:?}");
    assert!(
        !shown.contains("h:"),
        "the one-time accumulator is secret state, not a Debug field: {shown}"
    );
}

#[test]
fn the_keyed_hash_debug_output_redacts_its_state() {
    let mut hash = Blake2s::new(b"a secret key", 32);
    hash.update(b"a secret input");
    let shown = format!("{hash:?}");
    assert!(
        !shown.contains("h:") && !shown.contains("buffer:"),
        "the chaining state and padded key block are secret state, not Debug fields: {shown}"
    );
}

#[test]
fn a_panicking_measurement_does_not_poison_the_next_window() {
    let first = catch_unwind(AssertUnwindSafe(|| {
        measure(|| panic!("a measured closure failed"));
    }));
    assert!(first.is_err(), "the closure must panic");

    let ((), counts) = measure(|| {});
    assert_eq!(
        counts,
        Counts {
            allocs: 0,
            bytes: 0,
            zeroed: 0,
            zeroed_bytes: 0,
        },
        "the next window counts its own closure, not the failed one"
    );
}

#[test]
fn a_nested_window_panics_instead_of_deadlocking() {
    let outer = catch_unwind(AssertUnwindSafe(|| {
        measure(|| {
            let _ = measure(|| {});
        });
    }));
    assert!(outer.is_err(), "a nested window is refused");
    let ((), counts) = measure(|| {
        let buf = vec![0u8; 8];
        std::hint::black_box(&buf);
    });
    assert_eq!(
        counts.zeroed, 1,
        "the guard is released for the next window"
    );
}

#[test]
fn the_shadowsocks_cipher_debug_output_redacts_the_subkey() {
    let cipher = ferrox_core::shadowsocks::Cipher::new(
        ferrox_core::shadowsocks::Method::Aes256Gcm,
        "pw",
        &[7u8; 32],
    )
    .expect("a key and salt of the method length build a cipher");
    let shown = format!("{cipher:?}");
    assert!(
        shown.contains("<redacted>") && !shown.contains("key: ["),
        "the session subkey is secret state, not a Debug field: {shown}"
    );
}

#[test]
fn the_rc4_debug_output_redacts_the_schedule() {
    let rc4 =
        ferrox_core::shadowsocks::Rc4::new(b"a secret key").expect("a non-empty key builds RC4");
    let shown = format!("{rc4:?}");
    assert!(
        shown.contains("<redacted>") && !shown.contains("s: ["),
        "the RC4 schedule is the key, not a Debug field: {shown}"
    );
}

#[test]
fn the_shadowsocks2022_cipher_debug_output_redacts_the_subkey() {
    let cipher = ferrox_core::shadowsocks2022::Cipher::from_subkey(
        ferrox_core::shadowsocks2022::Method::Aes256Gcm,
        &[3u8; 32],
    )
    .expect("a subkey of the method length builds a cipher");
    let shown = format!("{cipher:?}");
    assert!(
        shown.contains("<redacted>") && !shown.contains("key: ["),
        "the 2022 session subkey is secret state, not a Debug field: {shown}"
    );
}

fn test_identity() -> ferrox_core::tls::CertEntry {
    ferrox_core::tls::CertEntry {
        cert_chain: vec![vec![0x30, 0x82]],
        key_der: vec![0x11, 0x22, 0x33, 0x44],
        key_kind: ferrox_core::tls::ServerKeyKind::Pkcs8,
        reload: None,
        ocsp: None,
    }
}

#[test]
fn the_cert_entry_debug_output_redacts_the_private_key() {
    let shown = format!("{:?}", test_identity());
    assert!(
        shown.contains("<redacted>") && !shown.contains("key_der: ["),
        "the private key bytes are secret state, not a Debug field: {shown}"
    );
}

#[test]
fn the_tls_server_config_debug_output_redacts_ech_keys() {
    let config = ferrox_core::tls::TlsServerConfig {
        certs: vec![test_identity()],
        alpn: Vec::new(),
        min_version: None,
        max_version: None,
        cipher_suites: Vec::new(),
        curves: Vec::new(),
        send_tickets: true,
        reject_unknown_sni: false,
        server_config_cache: std::sync::Arc::default(),
        issuer: None,
        ech_server_keys: Some(std::sync::Arc::from(&[0xABu8; 32][..])),
        master_key_log: None,
        kernel_tx: false,
        kernel_rx: false,
    };
    let shown = format!("{config:?}");
    assert!(
        !shown.contains("ech_server_keys: Some([") && !shown.contains("key_der: ["),
        "the ECH server keys and identity key bytes are secret state, not Debug fields: {shown}"
    );
}
