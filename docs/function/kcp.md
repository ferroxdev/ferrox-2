# KCP / mKCP

The core rung is real, bit-identical and proved against the pinned Go, and the carrier is wired: VLESS, VMess, Trojan and Shadowsocks all serve and dial over plaintext KCP, and all four carry TLS over it both roles, the session above the connection as it is upstream; REALITY is carried both roles by VLESS and Trojan, and the finalmask stack — the `mkcp-legacy` families, the `salamander` wrapper and the `noise` wrapper, both roles, plus the client-only `udphop` rotation.

## Data path

```mermaid
graph TD
    A["app config: kcpSettings"] --> A2["parsed into kcp::Config:<br/>mtu, tti, capacities, multiplier,<br/>window, both casings"]
    B["core: plaintext to dial or listen"] --> S["segment: cmd, sn, una, ts, rto,<br/>18 B overhead"]
    S --> W["sending window: queue, flush, fast-ack"]
    W --> P["RTO estimator: srtt, rttvar,<br/>rto capped at 10 s"]
    P --> Q["receiving window: ack list, fast ack"]
    Q --> A2["delivered in order"]
    W -.->|test only| K["the scripted clock"]
    K -.-> O["segments compared byte for byte<br/>against the pinned Go's output"]
    W --> N["noise: items or Lua script,<br/>a burst per peer on reset"]
    N --> X["Encoder::encode: gap copy, then<br/>cascade, fake header or AES-GCM"]
    X --> U["udphop: move source and/or<br/>destination on stay_ms"]
    U --> Y["plain lane: one UDP_SEGMENT sendmsg for a<br/>two-segment run, else one sendmmsg per<br/>batch (Linux); masked lane: one sendto per datagram"]
    Y --> Y2["plain lane: one recv per UDP_GRO run"]
    Y2 --> Z["decode_in_place on recv;<br/>None drops the datagram"]
    Z --> Q
```

A flush hands the socket writer every due segment in batches of up to sixteen: on a plain UDP lane Linux writes an equal-sized run (plus at most one shorter tail) as one `sendmsg` carrying `UDP_SEGMENT` on x86_64, writes the rest of the batch with one `sendmmsg`, and leaves a lone datagram as one `sendto` so acks and.

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-datagram | UNBLESSED | scripts/count-ops.sh |
| seconds-per-datagram | UNBLESSED | CI bench.yml (no cell yet) |
| maximum-transmission-unit-bytes | 1350 | ferrox-core-kcp::tests::the_upstream_defaults_are_these |
| command-only-segment-bytes | 16 | ferrox-core-kcp::tests::the_command_only_layout_is_sixteen_bytes |
| oracle-runs-against-the-pinned-go | 1 | ferrox-core-kcp::oracle::the_scripted_core_matches_the_pinned_go |
| rto-cap-seconds | 10 | ferrox-core-kcp::tests::rto_is_capped_at_ten_seconds_and_widened |
| app-rows-serving-over-kcp | 4 | ferrox-app-proxy::tests::kcp_carries_vless_echo_over_loopback |
| send-payload-buffers-per-window | 1 | ferrox-core-kcp::window::tests::the_arena_serves_every_segment_without_growing |
| send-payload-reallocations-per-window | 0 | ferrox-core-kcp::window::tests::the_arena_serves_every_segment_without_growing |
| send-payload-staging-copies-per-segment | 0 | ferrox-core-kcp::window::tests::the_writer_gets_the_arena_range_and_not_a_copy_of_it |
| send-writer-calls-per-three-segment-flush | 1 | ferrox-core-kcp::window::tests::a_flush_hands_every_due_segment_to_the_writer_as_one_batch |
| send-segments-per-batch | 16 | ferrox-core-kcp::window::tests::a_flush_hands_every_due_segment_to_the_writer_as_one_batch |
| gso-equal-segments-per-run | 2 | ferrox-core-kcp::listener::tests::a_gso_run_is_equal_segments_and_one_short_tail |
| gso-max-segments-per-run | 2 | ferrox-core-kcp::listener::tests::a_gso_run_is_equal_segments_and_one_short_tail |
| receive-calls-per-gro-run | 1 | ferrox-core-kcp::listener::tests::a_gro_run_is_one_read_and_many_segments |
| receive-segments-per-gro-run | 2 | ferrox-core-kcp::listener::tests::a_gro_run_is_one_read_and_many_segments |
| receive-payload-reallocations-per-window | 0 | ferrox-core-kcp::connection::tests::the_receive_pool_serves_every_segment_without_growing |
| receive-window-reallocations-per-window | 0 | ferrox-core-kcp::window::tests::the_receive_window_indexes_a_fixed_ring |
| receive-window-allocations-per-segment | 0 | ferrox-core-kcp::window::tests::the_receive_window_does_not_allocate_per_segment |
| receive-parse-allocations-per-segment | 0 | ferrox-core-kcp::segment::tests::a_data_segment_is_parsed_into_the_lent_buffer |
| ack-number-list-reallocations-per-flush | 0 | ferrox-core-kcp::window::tests::the_ack_list_reuses_its_scratch_across_flushes |
| ack-numbers-reallocations-per-cycle | 0 | ferrox-core-kcp::segment::tests::a_received_ack_reuses_its_number_list |
| segment-header-staging-copies-per-segment | 0 | ferrox-core-kcp::segment::tests::a_borrowed_payload_serialises_identically_to_an_owned_one |
| segment-list-vectors-per-datagram | 1 | ferrox-core-kcp::connection::tests::a_datagram_leaves_the_callers_segment_buffer_ready_for_the_next |
| reader-wakeups-per-datagram | 1 | ferrox-core-kcp::connection::tests::a_datagram_wakes_the_reader_once_however_many_segments_it_carries |
| ack-wake-threshold-segments | 16 | ferrox-core-kcp::connection::tests::an_ack_batch_flushes_before_the_tick |
| receiving-lock-acquisitions-per-multi-segment-datagram | 1 | ferrox-core-kcp::connection::tests::a_multi_segment_datagram_takes_the_receiving_lock_once |
| mask-families-implemented | 9 | ferrox-core-kcp::listener::tests::every_mask_family_echoes_over_loopback |
| filter-verdicts-from-one-list | 5 | ferrox-app-config::tests::a_finalmask_filter_reads_both_lists |
| mask-chain-wire-overhead-bytes | 32 | ferrox-core-kcp::listener::tests::the_wire_under_a_masked_session_carries_the_mask |
| mask-read-side-payload-copies-per-datagram | 0 | ferrox-core-kcp::mask::tests::the_original_frame_round_trips_and_the_checks_fire |
| mask-encode-buffer-allocations-per-frame | 0 | ferrox-core-kcp::mask::tests::the_scratch_holds_its_capacity_across_frames |
| datagram-room-zero-filled-bytes | 65536 | ferrox-core-kcp::listener::tests::the_datagram_room_is_zeroed_once |
| listener-session-cap | 256 | ferrox-core-kcp::listener::tests::the_listener_caps_sessions_before_accept |
| udphop-ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| udphop-syscalls-per-datagram | UNBLESSED | scripts/count-ops.sh |
| udphop-copies-per-datagram | UNBLESSED | scripts/count-ops.sh |
| udphop-time | UNBLESSED | CI bench.yml (no cell yet) |
| noise-ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| empty-mask-copy-probe-ops | 395819 | scripts/count-ops.sh |
| empty-mask-borrow-probe-ops | 378279 | scripts/count-ops.sh |
| noise-syscalls-per-datagram | UNBLESSED | scripts/count-ops.sh |
| noise-copies-per-datagram | UNBLESSED | scripts/count-ops.sh |
| noise-time | UNBLESSED | CI bench.yml (no cell yet) |
| noise-reset-window-sends-per-destination | 1 | ferrox-core-kcp::noise::tests::the_reset_window_is_per_destination |
| noise-inner-mask-passes-the-packet | 1 | ferrox-app-noise::tests::noise_passes_through_the_inner_mask |
| noise-script-packets | 3 | ferrox-app-noise::tests::a_script_gets_the_plan_and_address |
| noise-datagrams-before-first-segment | 1 | ferrox-core-kcp::listener::tests::a_noise_stage_sends_its_packets_before_the_first_datagram |
| oracle-mask-lines-against-the-pinned-go | 86 | ferrox-core-kcp::oracle::the_scripted_core_matches_the_pinned_go |
| xdns-ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| xdns-syscalls-per-datagram | UNBLESSED | scripts/count-ops.sh |
| xdns-copies-per-datagram | UNBLESSED | scripts/count-ops.sh |
| xdns-seconds-per-datagram | UNBLESSED | CI bench.yml (no cell yet) |
<!-- counts:end -->

11 hot-path quantities gated at exactly 0; 15 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `kcp` (carrier, implemented): core oracle-proven against the pinned Go; the app seam is P29 and P36; method string vless-kcp.

## Security, stability and explainability improvements

- Zero on the measured path: `send-payload-reallocations-per-window` = 0 (checker: `ferrox-core-kcp::window::tests::the_arena_serves_every_segment_without_growing`).
- Zero on the measured path: `send-payload-staging-copies-per-segment` = 0 (checker: `ferrox-core-kcp::window::tests::the_writer_gets_the_arena_range_and_not_a_copy_of_it`).
- Zero on the measured path: `receive-payload-reallocations-per-window` = 0 (checker: `ferrox-core-kcp::connection::tests::the_receive_pool_serves_every_segment_without_growing`).
- Bounded: `rto-cap-seconds` = 10 (checker: `ferrox-core-kcp::tests::rto_is_capped_at_ten_seconds_and_widened`).
- Bounded: `gso-max-segments-per-run` = 2 (checker: `ferrox-core-kcp::listener::tests::a_gso_run_is_equal_segments_and_one_short_tail`).
- Bounded: `listener-session-cap` = 256 (checker: `ferrox-core-kcp::listener::tests::the_listener_caps_sessions_before_accept`).

## Post-quantum (and when RSA is solved)

No public-key handshake and no certificates: authentication and confidentiality are symmetric, so Shor changes nothing here; Grover only halves the effective strength of the AEAD/HMAC keys. When RSA falls, nothing here needs replacement — the carrier/TLS layer migrates underneath it.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `send-payload-reallocations-per-window` = 0, `send-payload-staging-copies-per-segment` = 0, `receive-payload-reallocations-per-window` = 0, `receive-window-reallocations-per-window` = 0. The CI-priced ratios are recorded in the [benchmark matrix](../benchmarks/matrix.md).

## Masks



The stack this replaces is `upstream/xray-core/transport/internet/finalmask/mkcp/`: three families and a manager that chains them, plus the `salamander` wrapper the same `udpmaskLoader` accepts. `original` is the legacy mKCP header — an FNV-1a hash of the payload, its length, and a lag-4 XOR cascade over the whole frame. `header` fakes one of six packet shapes: `dns`, `dtls`, `srtp`, `utp`, `wechat`, `wireguard`. `aes128gcm` keys itself with SHA-256 of the password truncated to sixteen bytes and frames `nonce ‖ ciphertext ‖ tag`. The `salamander` wrapper is Hysteria v2's: `salt(8 random bytes) ‖ payload ^ BLAKE2b-256(password ‖ salt)`, a fresh salt per datagram, the same construction `hysteria.rs` already carries. The spelling is the reference's:

```json
"streamSettings": { "network": "kcp", "finalmask": { "udp": [
  { "type": "mkcp-legacy", "settings": { "header": "srtp" } },
  { "type": "mkcp-legacy", "settings": { "header": "dns", "value": "example.com" } },
  { "type": "mkcp-legacy", "settings": { "value": "password" } }
] } }
```


## What we removed



- **The two 64 KiB zeroings per connection.** The receive rooms are opened with `vec![0u8; DATAGRAM_MAX]`, so a connection pays the two zero passes once, then reuses both rooms for every receive. Handing `recv_from` a slice over spare capacity instead was undefined behaviour, so the fill is back; the counting allocator's `zeroed` counter is the witness: `the_datagram_room_is_zeroed_once` holds one room at 65536 zeroed bytes. What did not move: the room's length, the datagrams that come out of it, and the shape of the receive. Read against the pinned Go implementation, which is the reference here because it is the one this rung replaces:

- **A `Vec<Segment>` allocated and freed per received datagram.** `Connection::input` took `Vec<Segment>` by value, so the socket thread's `parse_segments` had to build a fresh one — `Vec::new()` then a `push` per segment — and it was dropped the moment the datagram was consumed. At the default MTU that is one `malloc`/`free` pair per 1 332 received bytes. `input` takes `&mut Vec<Segment>` and `drain`s it, which hands every `Segment` over by value while leaving the caller's capacity intact: the same vector serves every datagram the socket ever receives. `a_datagram_leaves_the_callers_segment_buffer_ready_for_the_next` is the gate, and it is the same capacity-identity idiom as `frames_reuse_the_callers_buffers`. Go's `kcp-go` has no equivalent object to drop here — it decodes into a slice header and a fixed `seg` array — so this is a place where the Go reference is structurally cheaper and this tree matches it.
- **A `Vec<Vec<u8>>` allocated and freed per `read`.** `read_multi_buffer` drained the receiving window into a fresh outer `Vec` only for `read` to move it straight into a `VecDeque`, one entry per segment, and then walk two layers of indirection to reach the payload. The outer `Vec` is gone: `drain_window` pushes straight into `left_over`, which keeps its capacity, so a read that finds the window non-empty allocates nothing.


## What is not removed



- **A fresh 8 KiB buffer per received segment** is gone too: the payload buffer is reused across a segment's lifetime and the ACK path reuses one staging buffer, which is what the `app-rows-serving-over-kcp` row above is measuring the consequence of — four proxy rows reach a target over KCP that had no KCP carrier at all.
- **Noise keeps a server reset map and counter per stage, and the script state is shared by every dial of a config.** That is the reference shape: it wraps the listening socket once and caches one script engine per `Config`, so every accepted session shares the server's burst key and header counters. A client dial forks the whole chain, so it gets a fresh reset map, `<c>` counter and header encoders; a server stage is one owner. Burst packets and their payload pass the same inner encoders, so the header counters do not restart between a burst and its payload. Script calls to one shared state are serialized; the reference pools several states, so independent sessions may run scripts in parallel. A server script that carries mutable globals sees every session's calls in order.

- **Mux does not change the carrier below it.** A mux flow over KCP still pays one KCP segment and one socket send per segment when its frames arrive separately; the mux layer batches frames above that, not datagrams below it, so batching only coalesces segments already due in one flush. What is carried is real: VLESS, VMess, Trojan and Shadowsocks all open mux over KCP (`vless_mux_kcp`, `open_vmess_mux_kcp`, `trojan_mux_kcp`, `open_ss_mux_kcp`, `open_ss_mux_2022_kcp`), TCP and XUDP alike.


## Open rows



`ferrox-core/examples/kcp_bench.rs` is not wired to a workflow that runs it on a named runner, so no method-level throughput figure is quoted; the end-to-end `vless-kcp-down-8` cells are the only throughput this page carries. The oracle proves the wire format; nothing in CI yet proves the loss behaviour under a real packet layer. The same no-figure rule covers the mask: the 86 lines prove bytes, not speed. The `xicmp` family frames a datagram in an ICMP echo request and reads the reply, with the client's unprivileged (`dgram`) or raw sockets and the server's raw sockets; the framing is proven by `ferrox-core::kcp::icmp::tests::the_echo_request_matches_the_reference_layout` and `ferrox-core::kcp::icmp::tests::the_synthetic_address_is_the_clients_fd00_slot`, but a raw socket needs root, so CI exercises the framing, not a live ICMP exchange. The remaining `finalmask.udp` family, the UDP `sudoku` spelling, is not in this slice and routes to a `prompts.md` add-on; the TCP masks are their own row.

- **`security: reality` over KCP is carried both roles by VLESS and Trojan**: `vless_kcp_reality_echoes` and the `kcp-reality` mux pairs for both protocols hold the session, while VMess and Shadowsocks still refuse it at parse rather than send it plain. `security: tls` carries the session in both roles for all four protocols — `a_vless_kcp_session_with_tls_echoes_over_loopback` and `a_shadowsocks_kcp_inbound_that_declares_tls_answers_the_session` / `a_shadowsocks_kcp_dial_under_tls_wraps_the_header_in_the_session` hold their pairs, `a_trojan_kcp_inbound_that_declares_tls_answers_the_session` / `a_trojan_kcp_dial_under_tls_wraps_the_header_in_the_session` and `vmess_tls_serves_udp_over_kcp` / `a_vmess_kcp_dial_under_tls_wraps_the_header_in_the_session` theirs, `a_fingerprint_shapes_the_hello_a_kcp_session_dials` the hello a `fingerprint` writes above the session, and `vless_tls_outbound_parses_diallable_carriers` / `trojan_tls_outbound_parses_diallable_carriers` / `vmess_tls_outbound_parses_diallable_carriers` / `a_vmess_kcp_tls_outbound_parses_and_carries_udp` the parse.


## Time

**No dedicated KCP benchmark yet.** `ferrox-core/examples/kcp_bench.rs` exists and is not wired to a workflow that runs it on a named runner, so no method-level throughput figure is quoted. The end-to-end `vless-kcp-down-8` cells in the [benchmark matrix](../benchmarks/matrix.md) quote carrier throughput; they do not isolate the KCP core. A KCP number measured over a VPN is a measurement of the VPN.

<!-- scope:begin -->
- paths: crates/ferrox-core/src/kcp/*
- symbols: kcp
- scenarios: vless-kcp
- go: ./transport/internet/kcp/...
<!-- scope:end -->
