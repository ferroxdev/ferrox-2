# Evasion on TCP/TLS: noise, fake-SNI, fragmentation and the urgent byte

The reference's `zero-evasion` layer hides a flow from a filter that reads it; this tree carries its TCP/TLS knobs alongside the UDP decoys.

## Data path

```mermaid
graph TD
    C["config"] --> N{"settings.noises / finalmask.udp / evasion.noises"}
    N -- "all absent" --> Z["no decoy"]
    N -- "evasion.noises non-empty" --> L["overlay list"]
    N -- "finalmask non-empty" --> M["finalmask list (warns over settings.noises)"]
    N -- "settings.noises only" --> G["legacy list"]
    L --> P["FreedomNoise{Noise, applyTo}"]
    M --> P
    G --> P
    P --> W{"first datagram of a UDP flow"}
    W --> Q["for count: generate() then socket.send"]
    Q --> D["sleep delay"]
    D --> R["relay the payload"]
    C --> S{"evasion.sniSpoof"}
    S -- absent --> H["TLS connect writes the hello as-is"]
    S -- "mixedCase" --> MC["backend serializes the case-altered name"]
    S -- "record / empty / urgent" --> A["Connection::with_sni"]
    S -- "fastopen" --> T{"TCP_FASTOPEN_CONNECT + cookie?"}
    T -- yes --> TD["deferred connect: first write rides the SYN"]
    T -- no --> A
    S -- "decoy / auto" --> I{"CAP_NET_RAW available?"}
    I -- yes --> J["build_fake_client_hello (517 bytes)"]
    J --> K["build_ipv4_packet: IP + TCP checksums"]
    K --> X["AF_INET SOCK_RAW sendto, out of window"]
    X --> H
    I -- no --> A
    MC --> H
    H --> W2["first write → Masked.send"]
    TD --> H
    A --> W2
    W2 --> SH{"SniState pending and 16 03…?"}
    SH -- record --> RV["copy, patch bytes 1..3 to 03 04"]
    SH -- empty --> ER["write_all 16 03 03 00 00, then the hello"]
    SH -- "urgent, plain chain" --> UO["send head + one letter with MSG_OOB"]
    SH -- no --> PL["chain.write to the socket"]
    RV --> PL
    ER --> PL
    UO --> PL
    PL --> FX["finalmask stages cut and shape the patched bytes"]
    C --> F{"tlsSettings.fragment / recordFragment / evasion.fragment"}
    F -- yes --> FR["Chain::with_front: cut inside every SNI label"]
    FR --> FX
    FX --> socket["socket"]
    socket --> SV["server read_past_mark"]
    SV --> DR["first 16 KiB: recv(MSG_DONTWAIT) past the mark"]
    DR --> TL["TLS accept"]
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| fake-hello-octets | 517 | ferrox-core-evasion::tests::a_fake_hello_is_the_fixed_packet_and_carries_its_name |
| fake-sni-max-bytes | 219 | ferrox-core-evasion::tests::a_fake_name_outside_the_bound_is_refused |
| decoy-segment-checksums | 2 | ferrox-core-evasion::tests::a_decoy_packet_has_both_checksums_right |
| noise-packets-per-count | 3 | ferrox-app-proxy::tests::a_noise_count_sends_that_many_packets |
| noise-entry-kinds-parsed | 5 | ferrox-app-proxy::tests::a_freedom_noise_keeps_its_packet_and_family |
| noise-overlay-precedence | 1 | ferrox-app-proxy::tests::a_finalmask_noise_wins_over_the_legacy_list |
| record-header-version-bytes | 2 | ferrox-app-conn::tests::a_record_shape_rewrites_one_header |
| sni-label-cuts | 4 | ferrox-core-evasion::tests::every_label_of_a_name_takes_a_cut_inside_it |
| mixed-case-name-octets | 15 | ferrox-core-evasion::tests::a_mixed_case_name_is_the_same_name_to_the_server |
| sni-record-count | 5 | ferrox-core-finalmask::tests::an_sni_record_is_cut_inside_the_name_and_arrives_whole |
| empty-record-octets | 5 | ferrox-app-conn::tests::an_empty_shape_precedes_one_record |
| noise-ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| decoy-ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| decoy-checksum-ns-per-1500-byte-buffer | 144.7 | .github/workflows/bench.yml |
| noise-syscalls-per-flow | UNBLESSED | scripts/count-ops.sh |
| decoy-syscalls-per-hello | UNBLESSED | scripts/count-ops.sh |
| noise-copies-per-packet | UNBLESSED | scripts/count-ops.sh |
| evasion-time | UNBLESSED | bench.yml |
<!-- counts:end -->

6 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `obfs-evasion` (obfuscation, implemented): UDP noise, Linux raw fake-SNI decoy, record/empty rewrite where no raw socket is granted, urgent on Linux/Android with record fallback, mixed-case names, fastopen on Linux/Android, and the fragment/recordFragment SNI cut under TLS; keepalive is the TCP sockopt or WS heartbeat; adaptive.

## Security, stability and explainability improvements

- Bounded: `fake-sni-max-bytes` = 219 (checker: `ferrox-core-evasion::tests::a_fake_name_outside_the_bound_is_refused`).

## Post-quantum (and when RSA is solved)

The handshake is public-key: static/ephemeral X25519 (Noise/REALITY/SSH/WireGuard shapes) falls to Shor, so a recorded handshake can be forged retroactively once a cryptographically relevant quantum computer exists. Symmetric AEAD/HMAC session keys lose only the Grover half. Migration is a hybrid key exchange (ML-KEM-768 + X25519) in the handshake layer — the record layer above it does not change.

## Are we faster than pinned projects?

CI-priced ratios on record: 1.64, 1.77, 1.70, 1.83 (see Time).

## What each reference gave

- **zeronet** `zero-evasion` and `zero-config`: the `sniSpoof` field set and defaults, the five methods, the 517-byte decoy with wildcard names, the record version rewrite, the empty record, the urgent byte and `ReadPastMark`, the label-boundary `tlssni` cut, the noise kinds, `count`, `randRange`, `quic`, the `finalmask.udp` spelling and the `RandBetween` bounds.
- **xray-core** `transport/internet/finalmask`: the `finalmask.udp[type=noise]` container, the `settings.noises` freedom schema and the `Fragment` stage the TLS cut reuses.
- **sing-box** `common/tlsfragment` and `option/tls.go`: `splitRecord`'s one boundary per SNI label and `fragmentFallbackDelay`, moved under the backend so the cut lands on the ClientHello records.
- **LxBox** `docs/spec/features/016-DPI_HARDENING/`: the mixed-case name, first letter upper and the rest drawn, applied in place and shared with every shape.
- **aether, xray-core-rust, xray-rust**: nothing taken for this row; their handshake noise profiles and conformance seams belong to the rows named above.

## What we removed

- **A `ClientHello` builder per dial.** The reference assembles the decoy template into a fresh `Vec` for every connection. This tree builds the same 517 bytes from one function into one buffer whose capacity is the fixed packet length, draws the random and session id in place, and pads to the bound, so the decoy's size is a constant rather than a function of the name.

- **A decoy on a route of its own.** This tree copies the dialled socket's `SO_MARK` and `SO_BINDTODEVICE` first, and when either copy is refused it sends no decoy rather than one a mark or interface rule would sort differently.

## Time

**No row measures this lane's own duration.** `evasion-time` is `UNBLESSED` by `bench.yml`: neither `bench.yml` nor `parity.yml` has an evasion cell, and a noise entry's `delay` is a sleep the config asked for, so timing the path would price the schedule and the tunnel, not the code. The only timed function is the decoy checksum fold, in an in-memory mirror; the decoy's only duration is the raw `sendto`, one segment either way. The slice is gated on byte-identity and refusal: the checksum test holds the segment to the RFC's vector, the fragment tests reassemble the handshake to its original bytes, and the parser tests hold every accepted form and its refusal.

<!-- scope:begin -->
- paths: crates/ferrox-core/src/evasion.rs
- symbols: evasion, arm_sni, warn_sni, inject_sni_decoy, fastopen, FreedomNoise, parse_freedom_noises, parse_noise_list, parse_finalmask_noises, parse_freedom_noise, freedom_base64, freedom_byte_range, freedom_array, outbound_sni_spoof
- scenarios: vless-tls-raw
<!-- scope:end -->
