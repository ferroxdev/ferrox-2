# The MASQUE carrier

MASQUE is the RFC 9484 CONNECT-IP row, carried as the `masque` transport and as a `protocol: masque` inbound. The client uses quiche/HTTP-3 unless the configured ALPN names `h2` without `h3` (TLS/HTTP-2) or `http/1.1` with neither (TLS/HTTP-1.1), and uses cleartext prior-knowledge HTTP/2 only when `security: none` is explicit.

## Data path

```mermaid
graph TD
    A["SOCKS / app flow"] --> B["wg_stack client:<br/>source from local CIDR,<br/>probed or configured MTU"]
    B -- "IP packet" --> C["datagram_prefix(stream,<br/>context 0)"]
    C --> D["QUIC DATAGRAM"]
    B -- "IP packet (h2)" --> HC["capsule → DATA"]
    HC --> HT["TLS / TCP"]
    HT --> H2S
    B -- "IP packet (h1)" --> H1C["capsule stream"]
    H1C --> H1T["TLS / TCP (ALPN http/1.1)"]
    B -- "IP packet (h2c)" --> H2CC["capsule → DATA"]
    H2CC --> H2CT["TCP (prior knowledge)"]
    D --> E["quiche server conn"]
    E --> F["datagram_split:<br/>h3 stream + packet"]
    H2["TCP + TLS (ALPN h2)"] --> H2F["HTTP/2 frames:<br/>SETTINGS + HEADERS"]
    H2F --> H2S["capsule stream<br/>(DATA frames)"]
    H2S -- "IP packet (capsule)" --> G
    H1T --> H1S["GET + Upgrade: connect-ip → 101"]
    H2CT --> H2CS["HTTP/2 preface + CONNECT"]
    H1S -- "IP packet (capsule)" --> G
    H2CS -- "IP packet (capsule)" --> G
    F --> G{"TCP or UDP?"}
    G -- TCP --> H["freedom dial, relay"]
    G -- UDP --> I["freedom datagram, relay"]
    G -- "ICMP echo to own address" --> IC["icmp_echo_reply:<br/>swap, flip type, checksum"]
    H & I & IC --> J["reply packet"]
    J -- "h3 reply" --> C
    J -- "h2 reply" --> JC["capsule → DATA"]
    JC --> JT["TLS / TCP"]
    J -- "h2c reply" --> JC2["capsule → DATA"]
    JC2 --> JT2["TCP (prior knowledge)"]
    J -- "h1 reply" --> JH1["capsule stream"]
    JH1 --> JH1T["TLS / TCP (ALPN http/1.1)"]
    S["quiche server socket"] --> T["Header::from_slice<br/>local CID length 16"]
    T --> U{"known SCID?"}
    U -- no --> V["accept + worker thread"]
    U -- yes --> W["route to its stream"]
    V --> X["parse request:<br/>path → :protocol → auth"]
    X -- "CONNECT-IP, wrong auth" --> Y["401 WWW-Authenticate, close"]
    X -- "CONNECT-UDP, wrong auth" --> Y2["407 Proxy-Authenticate, close"]
    X -- "200" --> Z["AssignAddresses,<br/>AdvertiseRoute"]
    Z --> E
    Z --> AA["register address → conn"]
    AA --> AB{"packet's destination<br/>in this conn's pool?"}
    AB -- yes --> F
    AB -- no --> AC["drop"]
```

The row 91 noise hook is the HTTP/3 client's: `masqueSettings.noize` is read into `ClientSpec`, and `attempt` sends that profile's junk and `i1`/`i2` before `quiche::connect`, so the QUIC ClientHello follows them.

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| h1-staged-read-probe-ops | 9200701 | scripts/count-ops.sh |
| h1-tail-read-probe-ops | 8159464 | scripts/count-ops.sh |
| tcp-echo-round-trips | 1 | ferrox-app-masque::tests::a_tcp_flow_crosses_the_tunnel_to_a_freedom_dial |
| ipv6-tcp-echo-round-trips | 1 | ferrox-app-masque::tests::a_tcp_flow_crosses_the_tunnel_over_ipv6 |
| udp-echo-round-trips | 1 | ferrox-app-masque::tests::a_datagram_flow_crosses_the_tunnel_to_a_freedom_dial |
| wrong-password-status | 401 | ferrox-app-masque::tests::a_wrong_password_is_refused_with_401 |
| path-forms-witnessed | 5 | ferrox-app-masque::tests::a_request_path_reads_the_way_xray_parses_it |
| reference-edge-spellings | 2 | ferrox-app-masque::tests::the_reference_settings_spellings_read_the_same_edge |
| reference-user-spellings | 4 | ferrox-app-masque::tests::the_reference_user_spellings_serve_the_same_table |
| pool-contained-addresses-witnessed | 2 | ferrox-app-masque::tests::a_pool_holds_every_address_its_prefix_covers |
| pool-outside-addresses-witnessed | 1 | ferrox-app-masque::tests::a_pool_holds_every_address_its_prefix_covers |
| subnet-grants-witnessed | 2 | ferrox-app-masque::tests::a_subnet_grant_names_its_first_host |
| datagram-prefix-round-trips | 1 | ferrox-app-masque::tests::the_datagram_prefix_round_trips |
| assignment-outcomes-witnessed | 5 | ferrox-app-masque::tests::an_address_capsule_withdraws_what_it_no_longer_grants |
| icmp-too-big-shapes | 2 | ferrox-core-foxy::connectip::tests::a_packet_too_big_swaps_the_addresses_and_verifies_at_both_versions |
| icmp-too-big-edges | 5 | ferrox-core-foxy::connectip::tests::a_packet_too_big_copies_options_and_refuses_a_narrow_mtu |
| icmp-mtu-narrows | 2 | ferrox-app-wg-stack::tests::a_packet_too_big_narrows_the_device_mtu |
| icmp-too-big-responses | 1 | ferrox-app-masque::tests::a_packet_wider_than_one_datagram_is_answered_with_icmp |
| datagram-send-queue-depth | 32 | ferrox-app-masque::tests::a_full_datagram_queue_refuses_the_next_packet |
| dials-per-ten-second-flap | 4 | ferrox-app-masque::tests::a_flapping_edge_is_dialled_on_the_backoff_not_per_packet |
| echo-replies | 2 | ferrox-core-connectip::tests::an_echo_request_is_answered_at_both_families |
| echo-refusals | 3 | ferrox-core-connectip::tests::a_message_that_is_not_an_echo_request_leaves_the_buffer_alone |
| echo-answers-on-the-client | 2 | ferrox-app-wg-stack::tests::an_echo_to_the_devices_own_address_is_answered_on_the_tunnel |
| echo-answers-on-the-server | 1 | ferrox-app-wg-stack::tests::a_server_answers_an_echo_to_its_own_address |
| h2-datagram-round-trips | 1 | ferrox-app-masque-h2::tests::an_h2_tunnel_assigns_and_carries_a_datagram |
| h2-dialer-round-trips | 1 | ferrox-app-masque::tests::a_datagram_flow_crosses_the_h2_tunnel_to_a_freedom_dial |
| h2-tcp-echo-round-trips | 1 | ferrox-app-masque::tests::a_tcp_flow_crosses_the_h2_tunnel_to_a_freedom_dial |
| h1-tcp-echo-round-trips | 1 | ferrox-app-masque::tests::a_tcp_flow_crosses_the_h1_tunnel_to_a_freedom_dial |
| h2c-tcp-echo-round-trips | 1 | ferrox-app-masque::tests::a_tcp_flow_crosses_the_h2c_tunnel_to_a_freedom_dial |
| carrier-alpn-choices-witnessed | 8 | ferrox-app-masque::tests::the_carrier_follows_the_alpn_list |
| h3-datagram-send-allocations | 0 | ferrox-app-masque::tests::a_queued_datagram_is_the_buffer_the_caller_built |
| h3-forward-buffer-reallocations | 0 | ferrox-app-masque::tests::a_forwarded_datagram_is_the_buffer_that_arrived |
| h3-deliver-buffer-reallocations | 0 | ferrox-app-masque::tests::a_delivered_datagram_is_the_buffer_that_arrived |
| h3-forward-stack-prefix-bytes-moved | 0 | ferrox-app-masque::tests::a_forwarded_datagram_is_the_buffer_that_arrived |
| h3-deliver-stack-prefix-bytes-moved | 0 | ferrox-app-masque::tests::a_delivered_datagram_is_the_buffer_that_arrived |
| h2-frame-body-allocations | 0 | ferrox-app-masque-h2::tests::a_frame_body_is_read_where_it_landed |
| h2-capsule-staging-allocations | 0 | ferrox-app-masque-h2::tests::a_whole_capsule_is_read_where_it_landed |
| h2-datagram-packet-queue-copies | 0 | ferrox-app-masque-h2::tests::a_datagram_capsule_goes_straight_to_its_lane |
| h2-queued-capsule-cap | 64 | ferrox-app-masque-h2::tests::a_stalled_send_window_bounds_the_queued_capsules |
| h2-capsules-in-a-four-packet-burst | 4 | ferrox-app-masque-h2::tests::a_burst_leaves_as_one_data_frame |
| h2-downlink-frame-body-cap | 16384 | ferrox-app-masque-h2::tests::a_burst_keeps_every_body_inside_the_frame_limit |
| h2-writes-per-immediate-data-frame | 1 | ferrox-app-masque-h2::tests::a_data_frame_leaves_the_wire_in_one_write |
| h2-writes-per-queued-data-frame | 1 | ferrox-app-masque-h2::tests::a_partially_credited_capsule_leaves_one_write_per_frame |
| early-datagram-cap | 64 | ferrox-app-masque::tests::poll_refuses_a_pre_stack_datagram_flood |
| early-datagram-byte-cap | 1048576 | ferrox-app-masque::tests::early_h3_datagrams_are_bounded_by_count_and_bytes |
| quic-v2-generic-default | off | ferrox-app-masque::tests::the_quic_v2_setting_is_opt_in_for_generic_masque |
| quic-v2-bait-bytes | 1200 | ferrox-app-masque::tests::the_bait_is_a_v2_versioned_long_header_of_the_minimum_size |
| quic-v2-bait-answer | consumed | ferrox-app-masque::tests::the_bait_triggers_a_version_negotiation_from_a_v1_only_server |
| h3-lane-prefix-bytes-moved-per-datagram | 0 | ferrox-app-masque::tests::a_lane_datagram_keeps_its_prefix |
| paced-write-clock-reads | 1 | ferrox-app-masque::tests::a_paced_write_reads_one_clock |
| paced-sleep-clock-reads | 2 | ferrox-app-masque::tests::a_paced_sleep_reads_the_clock_again_to_charge_itself_once |
<!-- counts:end -->

9 hot-path quantities gated at exactly 0; 1 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `carrier-masque` (carrier, implemented): quiche ALPN h3; client and terminating server, CONNECT-IP capsules, one address per family, Basic auth, UA selector, path/host mapping, remoteDNS over the tunnel, WARP mutual TLS + SPKI pin; ICMP echo at both families, other ICMP not generated.

## Security, stability and explainability improvements

- Zero on the measured path: `h3-datagram-send-allocations` = 0 (checker: `ferrox-app-masque::tests::a_queued_datagram_is_the_buffer_the_caller_built`).
- Zero on the measured path: `h3-forward-buffer-reallocations` = 0 (checker: `ferrox-app-masque::tests::a_forwarded_datagram_is_the_buffer_that_arrived`).
- Zero on the measured path: `h3-deliver-buffer-reallocations` = 0 (checker: `ferrox-app-masque::tests::a_delivered_datagram_is_the_buffer_that_arrived`).
- Bounded: `h2-capsule-staging-allocations` = 0 (checker: `ferrox-app-masque-h2::tests::a_whole_capsule_is_read_where_it_landed`).
- Bounded: `h2-queued-capsule-cap` = 64 (checker: `ferrox-app-masque-h2::tests::a_stalled_send_window_bounds_the_queued_capsules`).
- Bounded: `h2-capsules-in-a-four-packet-burst` = 4 (checker: `ferrox-app-masque-h2::tests::a_burst_leaves_as_one_data_frame`).

## Post-quantum (and when RSA is solved)

The handshake is TLS 1.3: X25519 key exchange and any RSA/ECDSA certificates fall to Shor, so recorded handshakes must be treated as forgeable by a future quantum adversary. AEAD session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the TLS layer; this method's wire does not change.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `h3-datagram-send-allocations` = 0, `h3-forward-buffer-reallocations` = 0, `h3-deliver-buffer-reallocations` = 0, `h2-frame-body-allocations` = 0. CI-priced ratios on record: 0.15, 0.02, 0.13 (see Time).

## What we removed



- **A second clock read per paced write.** `Pacer::account` read `Instant::now()` to earn tokens and read it again to move `last`, so an h3 datagram the pacer held back cost two reads; a write that does not sleep reads once now, and a sleeping one re-reads only after the sleep it must not credit to the next write. `a_paced_write_reads_one_clock` accounts three writes against a full token bucket and pins three reads (`paced-write-clock-reads 1`); the tokens earned and the sleep are the same. The budget reads through one counted `clock()`, so the reconciliation is observable: `a_paced_sleep_reads_the_clock_again_to_charge_itself_once` pins the sleep path at two reads and the bucket back at zero (`paced-sleep-clock-reads 2`), and an empty `account` reads none.

- **A clock read per drained h2 frame.** `Client::pump` stamped `last_frame` inside the per-frame handler, so a burst of k frames read the clock k times. The stamp is one read per pump, after the drain; the keepalive compare only asks whether a frame arrived since the ping, so the gated value is unchanged. No row: a clock read the tree does not count.


## Time

No duration is quoted here. The matrix's `masque-down-8` h3 cell, the `masque-h2` cell, the ferrox-only `masque-h1`/`masque-h2c` cells, and the `TestMasque*` conformance runs are CI-only; a local number would measure this machine's tunnel, so the page carries `UNBLESSED` for the retired-instruction count until the `ops.yml` artefact is read.

The server leg's 0.15x ack clock points at the inner congestion window: the peer coalesces acknowledgements, and a window that grows by one segment per acknowledgement turns slow start into a linear ramp. Removing that window collapsed the server leg on its first `masque-down-8` run; bounding it at 64 KiB lifted the ferrox client to 176.67 MiB/s but left the xray-core client at 0.02x (a CI run), so the accepted socket keeps Cubic. The rerun after the worker-wakeup fix measured 9.56 against 70.94 MiB/s (0.13x, a CI run), still below the 0.15x floor. What the counts above witness is shape, not speed: one TCP echo per family, one UDP datagram, the 401 and 407 challenges, the pool's containment rule, five assignment outcomes, the Packet Too Big at both families, the echo answers and refusals, one h2 tunnel's assignment and echoed datagram, the h2 dialer's assignment and TCP echo, the eight ALPN choices, the h1 and h2c TCP echoes, the reference's flat and nested outbound spellings, and the ICMP shapes.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/masque.rs, crates/ferrox-app/src/masque_h1.rs, crates/ferrox-app/src/masque_h2.rs
- symbols: masque
- go: ./proxy/masque/...
<!-- scope:end -->
