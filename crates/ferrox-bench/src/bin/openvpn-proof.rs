#![allow(clippy::too_many_lines)]
#![allow(
    clippy::cast_precision_loss,
    reason = "counters become floats only for the printed rate"
)]

use std::fmt::Write as _;
use std::hint::black_box;
use std::time::{Duration, Instant};

use ferrox_core::alloc_count::{Counting, Counts, measure};
use ferrox_core::openvpn::{
    AllowCompression, AuthDigest, CBC_BLOCK_SIZE, CbcCipher, CbcDataCodec, CompressionSettings,
    ControlAuth, ControlChannel, ControlCrypt, ControlProtection, DEFAULT_REPLAY_WINDOW,
    FragmentReassembler, IncomingReliableState, KeyMethod2Message, KeySource, Opcode,
    OutgoingReliableState, Packet, PushedOptions, SessionId, StaticKey, StreamCipher,
    StreamDataCodec, TlsProtocol, client_peer_info, fragment_payload, openvpn_prf,
    push_reply_options, push_reply_value, tls_options_string, unwrap_tls_crypt_v2_client_key,
};

const FRAGMENT_PARTIAL: u8 = 1;
const FRAGMENT_LAST: u8 = 2;
const WRAPPED_CLIENT_KEY: [u8; 290] = [
    0xc3, 0x53, 0xce, 0x91, 0x14, 0x16, 0x38, 0x03, 0x9c, 0x7d, 0x02, 0xa4, 0xe0, 0x29, 0xc0, 0x5a,
    0xb9, 0x85, 0x27, 0x16, 0x4a, 0x34, 0x28, 0xe5, 0x78, 0xa3, 0xb1, 0x8d, 0x3a, 0x4b, 0xaa, 0x7e,
    0xff, 0x2d, 0xde, 0x02, 0x3d, 0x06, 0xbe, 0x70, 0x67, 0x8f, 0xf4, 0x42, 0xbc, 0xca, 0x08, 0xe3,
    0x55, 0xaf, 0xe1, 0x4c, 0xbd, 0x96, 0x5b, 0x39, 0xb5, 0x0e, 0x09, 0xf1, 0x92, 0x15, 0x79, 0xa8,
    0x7a, 0xf9, 0xac, 0x0c, 0x49, 0x1c, 0x9b, 0x93, 0xd4, 0xd7, 0x82, 0x9e, 0x7c, 0x0d, 0x7f, 0x1a,
    0xe7, 0xce, 0x60, 0xbe, 0xc6, 0x89, 0x47, 0xe8, 0xf0, 0xa6, 0x7f, 0x89, 0xc9, 0x3b, 0x47, 0xcf,
    0x7f, 0x6d, 0xc7, 0x24, 0x3d, 0x1f, 0x27, 0x0b, 0x1f, 0xb0, 0x26, 0x4e, 0x1d, 0x1c, 0x5f, 0xa8,
    0x85, 0xae, 0x14, 0x68, 0x56, 0xd1, 0xdc, 0x83, 0x01, 0x19, 0xba, 0x15, 0xe1, 0x6a, 0x21, 0x6e,
    0xb1, 0x4c, 0xc9, 0xba, 0x5d, 0x5c, 0x46, 0x7e, 0x72, 0x79, 0x12, 0x7c, 0x27, 0x88, 0x89, 0x47,
    0xe2, 0x23, 0x1d, 0x99, 0x47, 0x82, 0xcd, 0x25, 0x6a, 0x30, 0x4d, 0x6d, 0x72, 0xe9, 0xea, 0xfc,
    0xbb, 0x80, 0x79, 0xde, 0x00, 0x9c, 0xe4, 0x43, 0xdb, 0x71, 0x1c, 0x39, 0x95, 0x5a, 0x90, 0x2d,
    0xa3, 0xb6, 0x73, 0x97, 0xab, 0xa8, 0x1e, 0x93, 0x5a, 0x25, 0xbc, 0x2e, 0x8f, 0x74, 0x1d, 0x96,
    0x49, 0x2d, 0x48, 0x1c, 0x99, 0xed, 0x87, 0x1e, 0x73, 0x19, 0x6e, 0x0b, 0x4f, 0x7f, 0x2b, 0xd2,
    0xde, 0x03, 0x65, 0x05, 0xb4, 0x77, 0x1e, 0xc9, 0x11, 0x38, 0x11, 0x2f, 0xfd, 0x45, 0x9b, 0xc5,
    0xaf, 0x94, 0x12, 0x43, 0x45, 0xb2, 0xe4, 0x7e, 0x0a, 0x38, 0x67, 0x56, 0xb4, 0x9e, 0xda, 0xea,
    0x31, 0x7d, 0x67, 0xe6, 0x1d, 0x74, 0x5a, 0xf8, 0x39, 0xe8, 0xf1, 0x89, 0x37, 0x7e, 0xf0, 0x95,
    0x86, 0xb8, 0x32, 0xf4, 0xe8, 0x01, 0x17, 0x48, 0x9e, 0xc7, 0xa3, 0x8c, 0x4c, 0xc7, 0xb3, 0x04,
    0x6f, 0x35, 0x77, 0x95, 0x14, 0x0c, 0xdd, 0x28, 0x97, 0x99, 0xaa, 0x30, 0x80, 0x93, 0xb3, 0x34,
    0x01, 0x22,
];

#[global_allocator]
static ALLOC: Counting = Counting;

struct Bench {
    checksum: u64,
    counts: Counts,
    time_ns: u128,
    cpu_ticks: u64,
}

fn hash_bytes(hash: &mut u64, bytes: &[u8]) {
    for &byte in bytes {
        *hash ^= u64::from(byte);
        *hash = (*hash).wrapping_mul(0x0100_0000_01b3);
    }
}

fn bytes_checksum(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    hash_bytes(&mut hash, bytes);
    hash
}

fn debug_checksum<T: std::fmt::Debug>(value: &T) -> u64 {
    bytes_checksum(format!("{value:?}").as_bytes())
}

fn option_bytes_checksum(value: Option<Vec<u8>>) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    if let Some(bytes) = value {
        hash ^= 1;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
        hash_bytes(&mut hash, &bytes);
    } else {
        hash ^= 2;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn frames_checksum(frames: &[Vec<u8>]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    hash_bytes(&mut hash, &(frames.len() as u64).to_le_bytes());
    for frame in frames {
        hash_bytes(&mut hash, &(frame.len() as u64).to_le_bytes());
        hash_bytes(&mut hash, frame);
    }
    hash
}

fn cpu_ticks() -> u64 {
    let Ok(stat) = std::fs::read_to_string("/proc/self/stat") else {
        return 0;
    };
    let Some(end) = stat.rfind(')') else {
        return 0;
    };
    let mut fields = stat[end + 1..].split_whitespace().skip(11);
    let user = fields
        .next()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0);
    let system = fields
        .next()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0);
    user.saturating_add(system)
}

fn status_kib(field: &str) -> u64 {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix(field) {
            return rest
                .trim()
                .trim_start_matches(':')
                .split_whitespace()
                .next()
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0);
        }
    }
    0
}

fn report(name: &str, iters: u64, bench: &Bench) {
    let rss = status_kib("VmRSS:");
    let hwm = status_kib("VmHWM:");
    let ops_per_sec = if bench.time_ns == 0 {
        0.0
    } else {
        iters as f64 * 1_000_000_000.0 / bench.time_ns as f64
    };
    println!(
        "{{\"scenario\":\"{name}\",\"iters\":{iters},\"checksum\":{},\"allocs\":{},\"alloc_bytes\":{},\"zeroed\":{},\"zeroed_bytes\":{},\"time_ns\":{},\"cpu_ticks\":{},\"rss_kib\":{rss},\"hwm_kib\":{hwm},\"ops_per_sec\":{ops_per_sec:.3}}}",
        bench.checksum,
        bench.counts.allocs,
        bench.counts.bytes,
        bench.counts.zeroed,
        bench.counts.zeroed_bytes,
        bench.time_ns,
        bench.cpu_ticks,
    );
}

fn persisted<S, R>(
    iters: u64,
    mut prepare: impl FnMut() -> S,
    mut op: impl FnMut(&mut S) -> R,
    hash: impl FnOnce(R) -> u64,
) -> Bench {
    let mut state = prepare();
    let (result, counts) = measure(|| op(&mut state));
    let checksum = hash(result);
    let mut state = prepare();
    let cpu0 = cpu_ticks();
    let started = Instant::now();
    for _ in 0..iters {
        let _ = black_box(op(&mut state));
    }
    let time_ns = started.elapsed().as_nanos();
    let cpu_ticks = cpu_ticks().saturating_sub(cpu0);
    Bench {
        checksum,
        counts,
        time_ns,
        cpu_ticks,
    }
}

fn stateless<R>(iters: u64, mut op: impl FnMut() -> R, hash: impl FnOnce(R) -> u64) -> Bench {
    let (result, counts) = measure(&mut op);
    let checksum = hash(result);
    let cpu0 = cpu_ticks();
    let started = Instant::now();
    for _ in 0..iters {
        let _ = black_box(op());
    }
    let time_ns = started.elapsed().as_nanos();
    let cpu_ticks = cpu_ticks().saturating_sub(cpu0);
    Bench {
        checksum,
        counts,
        time_ns,
        cpu_ticks,
    }
}

fn decode_wires<S, R>(
    wires: &[Vec<u8>],
    mut prepare: impl FnMut() -> S,
    mut op: impl FnMut(&mut S, &[u8]) -> R,
    hash: impl FnOnce(R) -> u64,
) -> Bench {
    let mut state = prepare();
    let (result, counts) = measure(|| op(&mut state, &wires[0]));
    let checksum = hash(result);
    let mut state = prepare();
    let cpu0 = cpu_ticks();
    let started = Instant::now();
    for wire in wires {
        let _ = black_box(op(&mut state, wire));
    }
    let time_ns = started.elapsed().as_nanos();
    let cpu_ticks = cpu_ticks().saturating_sub(cpu0);
    Bench {
        checksum,
        counts,
        time_ns,
        cpu_ticks,
    }
}

fn material(seed: u8) -> [u8; 256] {
    std::array::from_fn(|index| (index as u8).wrapping_mul(17).wrapping_add(seed))
}

fn key_material(seed: u8) -> Vec<u8> {
    material(seed).to_vec()
}

fn control_key() -> StaticKey {
    StaticKey::from_material(&material(3))
}

fn control_raw(payload_len: usize) -> Vec<u8> {
    let mut packet = Packet::new(Opcode::CONTROL_V1, 0, vec![0x3c; payload_len]);
    packet.local_session_id = SessionId([1, 2, 3, 4, 5, 6, 7, 8]);
    packet.id = 9;
    packet.serialize().unwrap()
}

fn fragment_frame(
    fragment_type: u8,
    sequence: u8,
    fragment_id: u8,
    max_size: usize,
    payload: &[u8],
) -> Vec<u8> {
    let size = u32::try_from(max_size >> 2).unwrap_or(0) & 0x3fff;
    let flags = u32::from(fragment_type)
        | (u32::from(sequence) << 2)
        | (u32::from(fragment_id) << 10)
        | (size << 15);
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&flags.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn packet_parse() -> Bench {
    let mut packet = Packet::new(Opcode::CONTROL_V1, 2, vec![0x5a; 100]);
    packet.local_session_id = SessionId([4, 3, 2, 1, 8, 7, 6, 5]);
    packet.acknowledgment_ids = (1..=16).collect();
    packet.remote_session_id = SessionId([9, 10, 11, 12, 13, 14, 15, 16]);
    packet.id = 77;
    let raw = packet.serialize().unwrap();
    stateless(
        200_000,
        || Packet::parse(&raw).unwrap(),
        |packet| debug_checksum(&packet),
    )
}

fn packet_serialize() -> Bench {
    let mut packet = Packet::new(Opcode::CONTROL_V1, 2, vec![0x5a; 100]);
    packet.local_session_id = SessionId([4, 3, 2, 1, 8, 7, 6, 5]);
    packet.acknowledgment_ids = (1..=16).collect();
    packet.remote_session_id = SessionId([9, 10, 11, 12, 13, 14, 15, 16]);
    packet.id = 77;
    stateless(
        200_000,
        || packet.serialize().unwrap(),
        |wire| bytes_checksum(&wire),
    )
}

fn static_key_parse() -> Bench {
    let material = material(9);
    let mut text = String::from("-----BEGIN OpenVPN Static key V1-----\n");
    for (index, byte) in material.iter().enumerate() {
        write!(&mut text, "{byte:02x}").unwrap();
        if (index + 1) % 16 == 0 {
            text.push('\n');
        }
    }
    text.push_str("-----END OpenVPN Static key V1-----");
    stateless(
        100_000,
        || StaticKey::parse(text.as_bytes()).unwrap(),
        |key| debug_checksum(&key),
    )
}

fn fragment_payload_bench() -> Bench {
    let payload = vec![0x6du8; 32 * 1024];
    stateless(
        5_000,
        || fragment_payload(&payload, 1024, 7).unwrap(),
        |frames| frames_checksum(&frames),
    )
}

fn pushed_options_parse() -> Bench {
    let payload = concat!(
        "PUSH_REPLY,topology net30,tun-mtu 1500,ifconfig 10.8.0.6 10.8.0.5,",
        "dhcp-option DNS 10.8.0.1,dhcp-option DOMAIN example.test,",
        "route 10.0.0.0 0.0.0.0,route 10.8.0.0 0.0.0.0,",
        "Route 10.9.0.0 0.0.0.0,route-gateway 10.8.0.1,dns 10.8.0.1,dns 192.0.2.53,",
        "redirect-gateway def1,block-ipv6,ping 10,ping-restart 60,",
        "auth-token token123,auth-token-user user123,cipher AES-256-GCM,auth SHA256,",
        "peer-id 3,protocol-flags cc-exit,compress stub-v2,inactive 3600"
    );
    stateless(
        20_000,
        || PushedOptions::parse(payload, None).unwrap(),
        |options| debug_checksum(&options),
    )
}

fn openvpn_prf_bench() -> Bench {
    let secret = [0x27u8; 48];
    let client_seed = [0x11u8; 32];
    let server_seed = [0x22u8; 32];
    let client_session = [0x33u8; 8];
    let server_session = [0x44u8; 8];
    stateless(
        10_000,
        || {
            openvpn_prf(
                &secret,
                b"OpenVPN master secret",
                &client_seed,
                &server_seed,
                &client_session,
                &server_session,
                256,
            )
        },
        |output| bytes_checksum(&output),
    )
}

fn control_channel_decode_none() -> Bench {
    let raw = control_raw(32);
    persisted(
        200_000,
        || ControlChannel::new(SessionId([7; 8]), ControlProtection::None),
        |channel| channel.decode(&raw, 0).unwrap(),
        |packet| debug_checksum(&packet),
    )
}

fn control_auth_encode() -> Bench {
    let key = control_key();
    let raw = control_raw(32);
    persisted(
        100_000,
        || ControlAuth::new(&key, 0, AuthDigest::Sha1),
        |auth| auth.encode(&raw, 1_000),
        |wire| bytes_checksum(&wire),
    )
}

fn control_crypt_encode() -> Bench {
    let key = control_key();
    let raw = control_raw(64);
    persisted(
        50_000,
        || ControlCrypt::new(&key, 0),
        |crypt| crypt.encode(&raw, 1_000),
        |wire| bytes_checksum(&wire),
    )
}

fn control_crypt_decode() -> Bench {
    let key = control_key();
    let raw = control_raw(64);
    let mut client = ControlCrypt::new(&key, 0);
    let mut wires = Vec::with_capacity(50_000);
    for _ in 0..50_000 {
        wires.push(client.encode(&raw, 1_000));
    }
    decode_wires(
        &wires,
        || ControlCrypt::new(&key, 1),
        ControlCrypt::decode,
        option_bytes_checksum,
    )
}

fn cbc_encode() -> Bench {
    let key = key_material(6);
    let codec = CbcDataCodec::new(
        &key,
        false,
        CbcCipher::Aes128Cbc,
        Some(AuthDigest::Sha1),
        DEFAULT_REPLAY_WINDOW,
    )
    .unwrap();
    let iv = [0x11u8; CBC_BLOCK_SIZE];
    let payload = [0x55u8; 64];
    persisted(
        100_000,
        || (),
        |()| codec.encode(7, &iv, &payload),
        |wire| bytes_checksum(&wire),
    )
}

fn cbc_decode() -> Bench {
    let key = key_material(6);
    let client = CbcDataCodec::new(
        &key,
        false,
        CbcCipher::Aes128Cbc,
        Some(AuthDigest::Sha1),
        DEFAULT_REPLAY_WINDOW,
    )
    .unwrap();
    let iv = [0x11u8; CBC_BLOCK_SIZE];
    let payload = [0x55u8; 64];
    let mut wires = Vec::with_capacity(50_000);
    for packet_id in 1..=50_000 {
        wires.push(client.encode(packet_id, &iv, &payload));
    }
    decode_wires(
        &wires,
        || {
            CbcDataCodec::new(
                &key,
                true,
                CbcCipher::Aes128Cbc,
                Some(AuthDigest::Sha1),
                DEFAULT_REPLAY_WINDOW,
            )
            .unwrap()
        },
        CbcDataCodec::decode,
        |output| match output {
            Some((packet_id, plaintext)) => {
                let mut hash = bytes_checksum(&plaintext);
                hash_bytes(&mut hash, &packet_id.to_le_bytes());
                hash
            }
            None => 0,
        },
    )
}

fn stream_encode() -> Bench {
    let key = key_material(7);
    let codec = StreamDataCodec::new(
        &key,
        false,
        StreamCipher::Aes128Cfb,
        Some(AuthDigest::Sha1),
        DEFAULT_REPLAY_WINDOW,
    )
    .unwrap();
    let payload = [0x55u8; 64];
    persisted(
        100_000,
        || (),
        |()| codec.encode(7, 123_456, &payload),
        |wire| bytes_checksum(&wire),
    )
}

fn key_method2_encode() -> Bench {
    let message = KeyMethod2Message {
        options_string: "V4,dev-type tun,link-mtu 1550,tun-mtu 1500,proto UDPv4,cipher AES-256-GCM,auth SHA256,key-method 2,tls-client".to_owned(),
        username: "a-rather-long-test-username-for-key-method".to_owned(),
        password: "a-long-test-password".to_owned(),
        peer_info: "IV_VER=2.6.14\nIV_PLAT=linux\nIV_PROTO=34\nIV_MTU=1400\nIV_CIPHERS=AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305\n".to_owned(),
        key_source: KeySource {
            pre_master: vec![5u8; 48],
            random1: [6u8; 32],
            random2: [7u8; 32],
        },
    };
    stateless(
        200_000,
        || message.encode(false).unwrap(),
        |wire| bytes_checksum(&wire),
    )
}

fn fragment_expire_bench() -> Bench {
    let template_count = 3_000usize;
    let mut templates = Vec::with_capacity(template_count);
    for _ in 0..template_count {
        let mut reassembler = FragmentReassembler::new();
        for sequence in 0u8..20 {
            for fragment_id in 0u8..4 {
                let frame = fragment_frame(FRAGMENT_PARTIAL, sequence, fragment_id, 64, &[0x41; 8]);
                assert!(reassembler.push(&frame, 100).unwrap().is_none());
            }
        }
        templates.push(reassembler);
    }
    let frame = fragment_frame(FRAGMENT_LAST, 20, 0, 64, b"fresh");
    let mut first = templates[0].clone();
    let (result, counts) = measure(|| first.push(&frame, 200));
    let checksum = option_bytes_checksum(result.unwrap());
    let cpu0 = cpu_ticks();
    let started = Instant::now();
    for mut reassembler in templates {
        let _ = black_box(reassembler.push(&frame, 200));
    }
    let time_ns = started.elapsed().as_nanos();
    let cpu_ticks = cpu_ticks().saturating_sub(cpu0);
    Bench {
        checksum,
        counts,
        time_ns,
        cpu_ticks,
    }
}

fn fragment_advance_bench() -> Bench {
    let template_count = 2_000usize;
    let mut templates = Vec::with_capacity(template_count);
    for _ in 0..template_count {
        let mut reassembler = FragmentReassembler::new();
        for sequence in 0u8..25 {
            for fragment_id in 0u8..4 {
                let frame = fragment_frame(FRAGMENT_PARTIAL, sequence, fragment_id, 64, &[0x42; 8]);
                assert!(reassembler.push(&frame, 100).unwrap().is_none());
            }
        }
        templates.push(reassembler);
    }
    let frame = fragment_frame(FRAGMENT_LAST, 48, 0, 64, b"advance");
    let mut first = templates[0].clone();
    let (result, counts) = measure(|| first.push(&frame, 110));
    let checksum = option_bytes_checksum(result.unwrap());
    let cpu0 = cpu_ticks();
    let started = Instant::now();
    for mut reassembler in templates {
        let _ = black_box(reassembler.push(&frame, 110));
    }
    let time_ns = started.elapsed().as_nanos();
    let cpu_ticks = cpu_ticks().saturating_sub(cpu0);
    Bench {
        checksum,
        counts,
        time_ns,
        cpu_ticks,
    }
}

fn incoming_reliable_batch() -> (u32, [u32; 12], usize) {
    let mut state = IncomingReliableState::new();
    let order = [6u32, 3, 10, 1, 12, 2, 8, 5, 4, 11, 7, 9, 6];
    let mut accepted = 0u32;
    for id in order {
        let mut packet = Packet::new(Opcode::CONTROL_V1, 1, Vec::new());
        packet.id = id;
        if state.try_insert_incoming_packet(packet) {
            accepted += 1;
        }
    }
    let ready = state.next_ordered_sequence();
    let mut ids = [0u32; 12];
    for (slot, packet) in ids.iter_mut().zip(&ready) {
        *slot = packet.id;
    }
    (accepted, ids, ready.len())
}

struct OutgoingBatch {
    initial_len: usize,
    initial_ids: [u32; 6],
    fast_len: usize,
    fast_ids: [u32; 2],
    all_len: usize,
    all_ids: [u32; 3],
}

fn outgoing_reliable_batch(ack: &Packet) -> OutgoingBatch {
    let mut state = OutgoingReliableState::new();
    for id in [6u32, 5, 4, 3, 2, 1] {
        let mut packet = Packet::new(Opcode::CONTROL_V1, 0, Vec::new());
        packet.id = id;
        assert!(state.insert_packet(packet));
    }
    let initial = state.packets_ready_to_send(Duration::ZERO);
    let mut initial_ids = [0u32; 6];
    for (slot, packet) in initial_ids.iter_mut().zip(&initial) {
        *slot = packet.id;
    }
    let initial_len = initial.len();
    drop(initial);
    state.on_incoming_packet(ack);
    let fast = state.packets_ready_to_send(Duration::from_millis(100));
    let mut fast_ids = [0u32; 2];
    for (slot, packet) in fast_ids.iter_mut().zip(&fast) {
        *slot = packet.id;
    }
    let fast_len = fast.len();
    drop(fast);
    let all = state.packets_ready_to_send(Duration::from_secs(100));
    let mut all_ids = [0u32; 3];
    for (slot, packet) in all_ids.iter_mut().zip(&all) {
        *slot = packet.id;
    }
    OutgoingBatch {
        initial_len,
        initial_ids,
        fast_len,
        fast_ids,
        all_len: all.len(),
        all_ids,
    }
}

fn outgoing_reliable_bench() -> Bench {
    let mut ack = Packet::new(Opcode::ACK_V1, 0, Vec::new());
    ack.acknowledgment_ids = vec![3, 4, 5];
    stateless(
        50_000,
        || outgoing_reliable_batch(&ack),
        |batch| {
            let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
            hash_bytes(&mut hash, &(batch.initial_len as u64).to_le_bytes());
            for id in batch.initial_ids {
                hash_bytes(&mut hash, &id.to_le_bytes());
            }
            hash_bytes(&mut hash, &(batch.fast_len as u64).to_le_bytes());
            for id in batch.fast_ids {
                hash_bytes(&mut hash, &id.to_le_bytes());
            }
            hash_bytes(&mut hash, &(batch.all_len as u64).to_le_bytes());
            for id in batch.all_ids {
                hash_bytes(&mut hash, &id.to_le_bytes());
            }
            hash
        },
    )
}

fn incoming_reliable_bench() -> Bench {
    stateless(50_000, incoming_reliable_batch, |(accepted, ids, len)| {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        hash_bytes(&mut hash, &accepted.to_le_bytes());
        hash_bytes(&mut hash, &(len as u64).to_le_bytes());
        for id in ids {
            hash_bytes(&mut hash, &id.to_le_bytes());
        }
        hash
    })
}

fn tls_crypt_v2_unwrap() -> Bench {
    let server_key = [0x11u8; 128];
    persisted(
        100_000,
        || (),
        |()| unwrap_tls_crypt_v2_client_key(&WRAPPED_CLIENT_KEY, &server_key),
        |value| match value {
            Some(material) => bytes_checksum(&material),
            None => 0,
        },
    )
}

fn push_reply_value_bench() -> Bench {
    let payload = concat!(
        "PUSH_REPLY,topology net30,tun-mtu 1500,ifconfig 10.8.0.6 10.8.0.5,",
        "dhcp-option DNS 10.8.0.1,dhcp-option DOMAIN example.test,",
        "route 10.0.0.0 0.0.0.0,route 10.8.0.0 0.0.0.0,",
        "route-gateway 10.8.0.1,dns 10.8.0.1,dns 192.0.2.53,",
        "redirect-gateway def1,block-ipv6,ping 10,ping-restart 60"
    );
    stateless(
        100_000,
        || push_reply_value(payload, "ifconfig"),
        |value| match value {
            Some(value) => bytes_checksum(value.as_bytes()),
            None => 0,
        },
    )
}

fn push_reply_options_bench() -> Bench {
    let payload = concat!(
        "PUSH_REPLY,topology net30,tun-mtu 1500,ifconfig 10.8.0.6 10.8.0.5,",
        "dhcp-option DNS 10.8.0.1,dhcp-option DOMAIN example.test,",
        "route 10.0.0.0 0.0.0.0,route 10.8.0.0 0.0.0.0,",
        "route-gateway 10.8.0.1,dns 10.8.0.1,dns 192.0.2.53,",
        "redirect-gateway def1,block-ipv6,ping 10,ping-restart 60"
    );
    stateless(
        50_000,
        || push_reply_options(payload).unwrap(),
        |options| debug_checksum(&options),
    )
}

fn tls_options_string_bench() -> Bench {
    stateless(
        100_000,
        || {
            tls_options_string(
                TlsProtocol::Udp4,
                true,
                true,
                CompressionSettings::default(),
                Some("AES-256-GCM"),
                Some("SHA1"),
                1500,
            )
        },
        |options| bytes_checksum(options.as_bytes()),
    )
}

fn client_peer_info_bench() -> Bench {
    let ciphers = ["AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"];
    stateless(
        100_000,
        || client_peer_info(true, &ciphers, 1400, AllowCompression::Yes),
        |peer_info| bytes_checksum(peer_info.as_bytes()),
    )
}

fn main() {
    let mut args = std::env::args().skip(1);
    let scenario = args.next().unwrap_or_else(|| {
        eprintln!("usage: openvpn-proof <scenario>");
        std::process::exit(2);
    });
    if args.next().is_some() {
        eprintln!("usage: openvpn-proof <scenario>");
        std::process::exit(2);
    }
    let (name, iters, bench) = match scenario.as_str() {
        "packet_parse" => ("packet_parse", 200_000, packet_parse()),
        "packet_serialize" => ("packet_serialize", 200_000, packet_serialize()),
        "static_key_parse" => ("static_key_parse", 100_000, static_key_parse()),
        "fragment_payload" => ("fragment_payload", 5_000, fragment_payload_bench()),
        "pushed_options_parse" => ("pushed_options_parse", 20_000, pushed_options_parse()),
        "openvpn_prf" => ("openvpn_prf", 10_000, openvpn_prf_bench()),
        "control_channel_decode_none" => (
            "control_channel_decode_none",
            200_000,
            control_channel_decode_none(),
        ),
        "control_auth_encode" => ("control_auth_encode", 100_000, control_auth_encode()),
        "control_crypt_encode" => ("control_crypt_encode", 50_000, control_crypt_encode()),
        "control_crypt_decode" => ("control_crypt_decode", 50_000, control_crypt_decode()),
        "tls_crypt_v2_unwrap" => ("tls_crypt_v2_unwrap", 100_000, tls_crypt_v2_unwrap()),
        "push_reply_value" => ("push_reply_value", 100_000, push_reply_value_bench()),
        "push_reply_options" => ("push_reply_options", 50_000, push_reply_options_bench()),
        "tls_options_string" => ("tls_options_string", 100_000, tls_options_string_bench()),
        "client_peer_info" => ("client_peer_info", 100_000, client_peer_info_bench()),
        "cbc_encode" => ("cbc_encode", 100_000, cbc_encode()),
        "cbc_decode" => ("cbc_decode", 50_000, cbc_decode()),
        "stream_encode" => ("stream_encode", 100_000, stream_encode()),
        "key_method2_encode" => ("key_method2_encode", 200_000, key_method2_encode()),
        "fragment_expire" => ("fragment_expire", 3_000, fragment_expire_bench()),
        "fragment_advance" => ("fragment_advance", 2_000, fragment_advance_bench()),
        "incoming_reliable" => ("incoming_reliable", 50_000, incoming_reliable_bench()),
        "outgoing_reliable" => ("outgoing_reliable", 50_000, outgoing_reliable_bench()),
        other => {
            eprintln!("unknown scenario: {other}");
            std::process::exit(2);
        }
    };
    report(name, iters, &bench);
}
