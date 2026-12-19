//! Wire vectors for Soar v1, checked against published conformance data.

use x25519_dalek::PublicKey;

use super::crypto::{self, Cipher};
use super::{base32, dns, frames, packet, varint};

fn h(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

fn h32(text: &str) -> [u8; 32] {
    h(text).try_into().expect("32 bytes")
}

fn h12(text: &str) -> [u8; 12] {
    h(text).try_into().expect("12 bytes")
}

#[test]
fn varints_match_the_quic_encoding() {
    let cases = [
        ("00", 0u64),
        ("25", 37),
        ("3f", 63),
        ("4040", 64),
        ("7bbd", 15293),
        ("7fff", 16383),
        ("80004000", 16384),
        ("9d7f3e7d", 494_878_333),
        ("bfffffff", 1_073_741_823),
        ("c000000040000000", 1_073_741_824),
        ("c2197c5eff14e88c", 151_288_809_941_952_652),
        ("ffffffffffffffff", varint::MAX),
    ];
    for (encoded, value) in cases {
        let mut out = Vec::new();
        varint::put(&mut out, value);
        assert_eq!(out, h(encoded), "encoding {value}");
        assert_eq!(out.len(), varint::len(value), "length {value}");
        let mut pos = 0;
        assert_eq!(varint::get(&out, &mut pos), Some(value));
        assert_eq!(pos, out.len());
    }
}

#[test]
fn base32_is_lowercase_and_unpadded() {
    let cases = [
        ("", ""),
        ("00", "aa"),
        ("ff", "74"),
        ("66", "my"),
        ("666f", "mzxq"),
        ("666f6f", "mzxw6"),
        ("666f6f62", "mzxw6yq"),
        ("666f6f6261", "mzxw6ytb"),
        ("666f6f626172", "mzxw6ytboi"),
    ];
    for (data, encoded) in cases {
        assert_eq!(base32::encode(&h(data)), encoded);
        assert_eq!(base32::decode(encoded), Some(h(data)));
        assert_eq!(base32::decode(&encoded.to_uppercase()), Some(h(data)));
    }
    assert_eq!(
        base32::encode(&h("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")),
        "6dy7f47u6x3pp6hz7l57z7p674"
    );
    let data = h("00112233445566778899aabbccddeeff00");
    let encoded = base32::encode(&data);
    for max in [1usize, 7, 63, 255] {
        let mut expected = Vec::new();
        for chunk in encoded.as_bytes().chunks(max) {
            expected.push(chunk.len() as u8);
            expected.extend_from_slice(chunk);
        }
        let mut labeled = Vec::new();
        base32::encode_labeled(&data, &mut labeled, max);
        assert_eq!(labeled, expected, "labels of {max}");
    }
    for bytes in [0usize, 1, 4, 5, 39, 40, 78, 79] {
        let data: Vec<u8> = (0..bytes).map(|byte| byte as u8).collect();
        let encoded = base32::encode(&data);
        for max in [1usize, 7, 63, 64, 255] {
            let mut expected = Vec::new();
            for chunk in encoded.as_bytes().chunks(max) {
                expected.push(chunk.len() as u8);
                expected.extend_from_slice(chunk);
            }
            let mut labeled = Vec::new();
            base32::encode_labeled(&data, &mut labeled, max);
            assert_eq!(labeled, expected, "labels of {max} at {bytes} bytes");
            let decoded = base32::decode_labels(encoded.as_bytes().chunks(max), encoded.len())
                .expect("decode");
            assert_eq!(decoded, data, "streamed labels of {max} at {bytes} bytes");
            assert_eq!(decoded.capacity(), encoded.len() * 5 / 8);
        }
    }
    assert_eq!(base32::decode_labels([&b"AA"[..], &b"!!"[..]], 4), None);
}

#[test]
#[should_panic(expected = "base32 label length")]
fn base32_label_encoding_rejects_an_unrepresentable_length() {
    let mut out = Vec::new();
    base32::encode_labeled(&[0], &mut out, 256);
}

#[test]
fn base32_decodes_in_place_without_reallocating() {
    for bytes in 0..=17 {
        let data: Vec<u8> = (0..bytes).map(|byte| byte as u8).collect();
        let encoded = base32::encode(&data);
        let text = encoded.into_bytes();
        let base = text.as_ptr();
        let capacity = text.capacity();
        let decoded = base32::decode_in_place(text).expect("decodes");
        assert_eq!(decoded, data, "in-place decode at {bytes} bytes");
        assert_eq!(decoded.as_ptr(), base);
        assert_eq!(decoded.capacity(), capacity);
    }
    assert!(base32::decode_in_place(b"!!!!".to_vec()).is_none());
}

#[test]
fn a_query_with_more_than_sixteen_labels_decodes_in_place() {
    let zone = dns::Zone::parse("h.example.com").expect("zone");
    let mut msg = Vec::new();
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for _ in 0..17 {
        msg.push(1);
        msg.push(b'a');
    }
    msg.extend_from_slice(zone.wire());
    msg.push(0);
    msg.extend_from_slice(&dns::TYPE_TXT.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    let query = dns::parse_query(&msg, &zone).expect("query");
    assert!(query.in_zone);
    assert_eq!(query.payload, base32::decode(&"a".repeat(17)));
}

#[test]
fn a_zone_reports_the_payload_its_names_carry() {
    for (zone, name, payload) in [
        ("t.example.com", 101, 53),
        ("t.example.com", 150, 83),
        ("t.example.com", 253, 147),
        ("x.y", 101, 60),
        ("x.y", 150, 90),
        ("x.y", 253, 153),
    ] {
        let zone = dns::Zone::parse(zone).expect("zone");
        assert_eq!(zone.max_payload(name), payload, "zone at name {name}");
    }
}

#[test]
fn truncated_packet_numbers_expand_by_quic_rules() {
    let cases = [
        (false, 0, 0, 0),
        (false, 0, 5, 5),
        (true, 0, 1, 1),
        (true, 65534, 65537, 1),
        (true, 65541, 65535, 65535),
        (true, 2_821_665_002, 2_821_692_210, 39730),
        (true, 100, 90, 90),
        (true, 196_607, 229_376, 32768),
        (true, 196_608, 229_375, 32767),
    ];
    for (have, largest, pn, truncated) in cases {
        let got = crypto::decode_pn(have.then_some(largest), truncated);
        assert_eq!(got, Some(pn), "largest {largest} truncated {truncated}");
    }
}

#[test]
fn frames_encode_exactly() {
    let out = vec![frames::PING];
    assert_eq!(out, h("01"));

    let mut out = Vec::new();
    frames::append_ack(&mut out, &[(0, 1)]);
    assert_eq!(out, h("02010000"));

    let mut out = Vec::new();
    frames::append_ack(&mut out, &[(1, 3), (5, 6), (9, 20)]);
    assert_eq!(out, h("0203130a02000101"));
    assert_eq!(frames::ack_len(&[(1, 3), (5, 6), (9, 20)]), out.len());

    let mut out = Vec::new();
    frames::append_lost(&mut out, &[40, 7, 6, 0]);
    assert_eq!(out, h("060428200005"));

    let mut out = Vec::new();
    frames::append_stream(&mut out, 0, 0, b"hello", false, false);
    assert_eq!(out, h("0a000568656c6c6f"));

    let mut out = Vec::new();
    frames::append_stream(&mut out, 2, 100, b"tail", true, false);
    assert_eq!(out, h("0f024064047461696c"));

    let mut out = Vec::new();
    frames::append_stream(&mut out, 1, 4096, &[], true, false);
    assert_eq!(out, h("0f01500000"));

    let mut out = Vec::new();
    frames::append_stream(&mut out, 7, 0, b"rest", true, true);
    assert_eq!(out, h("090772657374"));

    assert_eq!(frames::parse(&h("0100000055")).expect("frames").len(), 1);
    let encoded = h("090772657374");
    let parsed = frames::parse(&encoded).expect("frames");
    assert!(matches!(
        parsed[0],
        frames::Frame::Stream {
            id: 7,
            fin: true,
            ..
        }
    ));
    match &parsed[0] {
        frames::Frame::Stream { data, .. } => {
            let data: &[u8] = data;
            assert_eq!(data.as_ptr(), encoded.as_ptr().wrapping_add(2));
            assert_eq!(data, b"rest".as_slice());
        }
        _ => panic!("stream frame"),
    }
}

#[test]
fn ack_len_matches_the_encoder_at_every_varint_width() {
    let mut cases = vec![
        vec![],
        vec![(0, 1)],
        vec![(0, 1), (2, 3)],
        vec![(1, 3), (5, 6), (9, 20)],
        vec![
            (0, 1),
            (63, 64),
            (16383, 16384),
            (1u64 << 30, (1u64 << 30) + 1),
        ],
        vec![(0, 1), ((1u64 << 62) - 2, (1u64 << 62) - 1)],
    ];
    cases.push(
        (0..frames::MAX_ACK_RANGES + 8)
            .map(|index| (index as u64 * 2, index as u64 * 2 + 1))
            .collect(),
    );
    for ranges in cases {
        let mut encoded = Vec::new();
        frames::append_ack(&mut encoded, &ranges);
        assert_eq!(frames::ack_len(&ranges), encoded.len(), "{ranges:?}");
    }
}

#[test]
fn ranges_remove_in_place() {
    let mut ranges = Vec::with_capacity(4);
    ranges.extend_from_slice(&[(0, 10), (20, 30)]);
    let base = ranges.as_ptr();
    let capacity = ranges.capacity();
    frames::remove(&mut ranges, 100, 200);
    assert_eq!(ranges, vec![(0, 10), (20, 30)]);
    assert_eq!(ranges.as_ptr(), base);
    assert_eq!(ranges.capacity(), capacity);
    frames::remove(&mut ranges, 2, 4);
    assert_eq!(ranges, vec![(0, 2), (4, 10), (20, 30)]);
    assert_eq!(ranges.as_ptr(), base);
    assert_eq!(ranges.capacity(), capacity);
    frames::remove(&mut ranges, 5, 25);
    assert_eq!(ranges, vec![(0, 2), (4, 5), (25, 30)]);
    assert_eq!(ranges.as_ptr(), base);
    assert_eq!(ranges.capacity(), capacity);
    frames::remove(&mut ranges, 0, 30);
    assert!(ranges.is_empty());
}

#[test]
fn ranges_remove_matches_the_append_only_form() {
    fn reference(rs: &[(u64, u64)], lo: u64, hi: u64) -> Vec<(u64, u64)> {
        let mut out = Vec::with_capacity(rs.len() + 1);
        for &(rlo, rhi) in rs {
            if rhi <= lo || rlo >= hi {
                out.push((rlo, rhi));
                continue;
            }
            if rlo < lo {
                out.push((rlo, lo));
            }
            if rhi > hi {
                out.push((hi, rhi));
            }
        }
        out
    }
    let ranges = [(0, 5), (10, 20), (30, 40), (50, 60)];
    let points = [
        0, 2, 5, 7, 10, 12, 18, 20, 25, 30, 35, 40, 45, 50, 55, 60, 65,
    ];
    for lo in points {
        for hi in points {
            if lo >= hi {
                continue;
            }
            let mut got = ranges.to_vec();
            frames::remove(&mut got, lo, hi);
            assert_eq!(got, reference(&ranges, lo, hi), "remove {lo}..{hi}");
        }
    }
}

#[test]
fn malformed_frames_are_refused() {
    for encoded in [
        "10",
        "0540",
        "0200",
        "024041",
        "02010205",
        "02020a000900",
        "06020506",
        "064081",
        "0a00056162",
    ] {
        assert!(frames::parse(&h(encoded)).is_err(), "accepted {encoded}");
    }
}

#[test]
fn the_handshake_transcript_keys_and_signature_are_shared() {
    let client_public = h32("358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254");
    let server_public = h32("03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8");
    let server_ephemeral = h32("79a631eede1bf9c98f12032cdeadd0e7a079398fc786b88cc846ec89af85a51a");
    let secret = x25519_dalek::StaticSecret::from(h32(
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
    ));
    assert_eq!(
        crypto::public(&secret).as_bytes(),
        &client_public,
        "client key"
    );
    let ee = crypto::diffie(&secret, &PublicKey::from(server_ephemeral));
    let transcript = crypto::transcript(&client_public, &server_ephemeral, 10844);
    assert_eq!(
        transcript,
        h(
            "736f61722076312068656c6c6f358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd16625479a631eede1bf9c98f12032cdeadd0e7a079398fc786b88cc846ec89af85a51a2a5c"
        )
    );
    assert_eq!(
        ee.as_slice(),
        h("04c304fb1ca83cee75e206344231f33797e07d9929db670994b7c6fbeb1dc255").as_slice()
    );
    let reply = h(
        "79a631eede1bf9c98f12032cdeadd0e7a079398fc786b88cc846ec89af85a51a2a5c441e87ccd480e10e632b4b04d44027e36be6952a685e0c4943273142f3f4887e236c0fc96efdb1fe716284231caa3116a4b9b2f9a798cb6afb34a1b2d9dad60c",
    );
    assert_eq!(reply.len(), super::HELLO_REPLY);
    assert!(crypto::verify(&server_public, &transcript, &reply[34..98]));
    let (sid, _) = crypto::client_finish(&server_public, &secret, &reply).expect("finish");
    assert_eq!(sid, 10844);
}

#[test]
fn packets_seal_and_open_to_the_published_bytes() {
    let up = Cipher::from_parts(
        h32("185abc116b61e4ed1cd8e79112ea4169fd6f7f24fbc75dfaa1ebabca7e758ff5"),
        h12("332c7fabcdf6075eabedcc77"),
        h32("b73eb021cf3fce1c6f2c21d79838d49ea3a88c2c5cfb0dcb79e59a065e6cfb0d"),
    );
    let down = Cipher::from_parts(
        h32("ca437d6a7228022d1f15a6a32eeebd8ab8f9c5d74a220c3277eb0791c8d61a8f"),
        h12("9ff010da4854631ef2fb1979"),
        h32("98887f14f5e7e68d154bbcd93c7fafdb0ba9b3664953096e379b895a20059254"),
    );
    let up_cases = [
        (
            0u64,
            None,
            "500a00100f6578616d706c652e636f6d3a343433",
            "2a5c6c6a445f6663caf90c7516f5eee40c08ff1570133ccd4362544c9b8508ec",
        ),
        (
            1,
            Some(0),
            "5f01000000",
            "2a5c3fb005a2a35d9f39c0b100a0497b92",
        ),
        (
            74565,
            Some(74564),
            "0002010808",
            "2a5c7ca6b98625fde23cb00918c046123a",
        ),
    ];
    for (pn, largest, plain, payload) in up_cases {
        let plain = h(plain);
        let mut wire = Vec::with_capacity(plain.len() + 4 + super::TAG);
        wire.extend_from_slice(&plain);
        let base = wire.as_ptr();
        let capacity = wire.capacity();
        packet::seal_up(&up, 10844, pn, &mut wire);
        assert_eq!(wire, h(payload), "up pn {pn}");
        assert_eq!(wire.as_ptr(), base);
        assert_eq!(wire.capacity(), capacity);
        let len = wire.len();
        let opened = packet::open_up(&up, &mut wire, largest).expect("open up");
        assert_eq!(opened.0, pn);
        assert_eq!(opened.1.as_ptr(), base.wrapping_add(4));
        assert_eq!(opened.1, plain.as_slice());
        assert_eq!(wire.as_ptr(), base);
        assert_eq!(wire.len(), len);
    }
    let down_cases = [
        (
            0u64,
            0u64,
            None,
            "00000700000a0011485454502f312e3120323030204f4b0d0a",
            "d1836a0a30c19f0c72e6fb9c73309299f89e9dfddbf3ea7a4ba08046d0ccf9a2719c7c",
        ),
        (
            1,
            1,
            Some(0),
            "320300000000",
            "1e5398d48695a5b28ff0f333a9de9e87",
        ),
        (
            65536,
            74565,
            Some(65535),
            "ffff05000000",
            "6e655d6d4a33e0b52523b84a5faba017",
        ),
    ];
    for (pn, up_pn, largest, plain, payload) in down_cases {
        let plain = h(plain);
        let mut wire = Vec::with_capacity(plain.len() + 2 + super::TAG);
        wire.extend_from_slice(&plain);
        let base = wire.as_ptr();
        let capacity = wire.capacity();
        packet::seal_down(&down, pn, up_pn, &mut wire);
        assert_eq!(wire, h(payload), "down pn {pn}");
        assert_eq!(wire.as_ptr(), base);
        assert_eq!(wire.capacity(), capacity);
        let len = wire.len();
        let opened = packet::open_down(&down, &mut wire, up_pn, largest).expect("open down");
        assert_eq!(opened.0, pn);
        assert_eq!(opened.1.as_ptr(), base.wrapping_add(2));
        assert_eq!(opened.1, plain.as_slice());
        assert_eq!(wire.as_ptr(), base);
        assert_eq!(wire.len(), len);
    }
}

#[test]
fn altered_packets_do_not_open() {
    let up = Cipher::from_parts(
        h32("185abc116b61e4ed1cd8e79112ea4169fd6f7f24fbc75dfaa1ebabca7e758ff5"),
        h12("332c7fabcdf6075eabedcc77"),
        h32("b73eb021cf3fce1c6f2c21d79838d49ea3a88c2c5cfb0dcb79e59a065e6cfb0d"),
    );
    for payload in [
        "2a5c7be29fcb44cfc3cb8493f82859a893",
        "2a5c7be29fca44cfc3cb8493f82859a892",
        "2a5d7be29fcb44cfc3cb8493f82859a892",
        "2a5c7be29fcb44cfc3cb8493f82859",
    ] {
        let original = h(payload);
        let mut wire = original.clone();
        let base = wire.as_ptr();
        assert!(
            packet::open_up(&up, &mut wire, Some(2)).is_none(),
            "opened {payload}"
        );
        assert_eq!(wire, original, "forged packet changed its bytes");
        assert_eq!(wire.as_ptr(), base);
    }
}

#[test]
fn dns_queries_and_answers_match_the_wire() {
    let zone = dns::Zone::parse("t.example.com").expect("zone");
    let payload = h("0000808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    let query = h(
        "123401000001000000000001376161616962616d63716f63696c627568726365797663346d7277686937656572736b6a7a6a666d7773366d6a7467753374736f7a3568790174076578616d706c6503636f6d000010000100002904d0000000000000",
    );
    assert_eq!(
        dns::append_query(4660, &payload, &zone, dns::TYPE_TXT, 1232),
        query
    );
    let parsed = dns::parse_query(&query, &zone).expect("query");
    assert!(parsed.in_zone && !parsed.apex);
    assert_eq!(parsed.payload.as_deref(), Some(payload.as_slice()));
    let base = query.as_ptr();
    let capacity = query.capacity();
    let question = dns::query_question(&query).expect("question");
    assert_eq!(question.as_ptr(), base.wrapping_add(12));
    assert_eq!(query.as_ptr(), base);
    assert_eq!(query.capacity(), capacity);
    assert_eq!(question, parsed.question.as_slice());
    assert_eq!(dns::query_question(&query[..22]), None);
    let answer = h(
        "123485000001000100000001376161616962616d63716f63696c627568726365797663346d7277686937656572736b6a7a6a666d7773366d6a7467753374736f7a3568790174076578616d706c6503636f6d0000100001c00c0010000100000000006362000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606100002904d0000000000000",
    );
    let body = h(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f6061",
    );
    let mut built = Vec::new();
    dns::append_answer(&mut built, &parsed, 0, Some(&body));
    assert_eq!(built, answer);
    let base = answer.as_ptr();
    let capacity = answer.capacity();
    let (parsed_answer, counts) = ferrox_core::alloc_count::measure(|| dns::parse_answer(&answer));
    let parsed_answer = parsed_answer.expect("answer");
    assert_eq!(
        counts.allocs, 1,
        "parse_answer allocated more than the TXT body"
    );
    assert_eq!(parsed_answer.question.as_ptr(), answer[12..].as_ptr());
    assert_eq!(answer.as_ptr(), base);
    assert_eq!(answer.capacity(), capacity);
    assert_eq!(parsed_answer.txt, body);

    let aaaa = dns::parse_query(
        &dns::append_query(9, &body, &zone, dns::TYPE_AAAA, 1232),
        &zone,
    )
    .expect("aaaa query");
    let mut encoded = Vec::new();
    dns::append_answer(&mut encoded, &aaaa, 0, Some(&body));
    let decoded = dns::parse_answer(&encoded).expect("aaaa answer");
    assert_eq!(decoded.txt, body);
    assert!(decoded.txt.capacity() >= (body.len() + 2).div_ceil(15) * 15);
}

#[test]
fn aaaa_answers_round_trip_at_every_chunk_boundary() {
    let zone = dns::Zone::parse("t.example.com").expect("zone");
    for len in 0..=40 {
        let payload: Vec<u8> = (0..len).map(|byte| byte as u8).collect();
        let query = dns::parse_query(
            &dns::append_query(9, &payload, &zone, dns::TYPE_AAAA, 1232),
            &zone,
        )
        .expect("aaaa query");
        let mut answer = Vec::new();
        dns::append_answer(&mut answer, &query, 0, Some(&payload));
        assert_eq!(
            dns::parse_answer(&answer).expect("aaaa answer").txt,
            payload,
            "payload of {len} bytes"
        );
    }
}
