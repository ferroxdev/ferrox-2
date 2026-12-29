# VLESS over TCP

VLESS has no framing. One request header, then the stream is the stream, and the whole method's cost is in reading that header without copying it and encoding it without allocating.

## Data path

```mermaid
graph TD
    A["outbound needs a request"] --> B["request_command_len: the exact length<br/>for the command, computed, not discovered"]
    B --> C["encode_request_into: version, uuid, addons,<br/>command, then port and address<br/>only for the TCP and UDP commands"]
    C --> D["one write_all with header +<br/>the first payload in the same call"]
    D --> E(("wire"))
    F(("wire")) --> G["server: read the header<br/>address parsed in place"]
    G --> H["connect to the target"]
    H --> I["relay: copy in, copy out,<br/>no framing bytes added"]
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-request | UNBLESSED | no syscall checker yet |
| request-header-allocations | 0 | ferrox-bench-gate-2 |
| request-header-bytes-zero-filled | 0 | ferrox-bench-gate-2 |
| address-families-encoded | 4 | ferrox-core-vless::tests::header_address_families_encode_stably |
| reality-outbound-rows-dialled | 6 | ferrox-app-proxy::tests::vless_outbound_with_reality_dials_raw_and_every_carrier |
| vision-header-targets-matching-core | 2 | ferrox-app-proxy::tests::vision_header_matches_the_core_encoder |
| dial-header-reallocations | 0 | ferrox-app-proxy::tests::dial_headers_are_sized_to_the_bytes_they_hold |
| dial-header-allocations | 0 | ferrox-app-proxy::tests::the_vless_dial_header_allocates_nothing |
| request-header-reads | 4 | ferrox-app-proxy::tests::the_vless_request_header_costs_four_reads_not_six |
| request-parse-allocations | 0 | ferrox-core-vless::tests::the_request_parse_allocates_nothing_and_borrows_the_name |
| request-parse-name-copies | 0 | ferrox-core-vless::tests::the_request_parse_allocates_nothing_and_borrows_the_name |
| request-flow-decisions | 1 | ferrox-core-vless::tests::the_flow_is_named_without_building_a_string |
| handshake-pump-buffer-reallocations | 0 | ferrox-app-proxy::tests::the_pump_forwards_its_buffer_by_pointer_and_holds_capacity_steady |
| udp-relay-buffer-reused | 1 | ferrox-app-proxy::tests::a_udp_buffer_returns_to_the_relay_pool |
| sealed-relay-min-window-bytes | 16384 | ferrox-app-proxy::tests::a_sealed_relay_reads_at_least_one_record |
| sealed-record-read-buffers | 1 | ferrox-core-vless::tests::a_record_is_opened_in_the_buffer_it_landed_in |
| sealed-record-buffer-moves | 0 | ferrox-core-vless::tests::a_record_is_opened_in_the_buffer_it_landed_in |
| sealed-record-buffer-growth | 0 | ferrox-core-vless::tests::a_record_is_opened_in_the_buffer_it_landed_in |
| sealed-record-sizes-swept | 12 | ferrox-core-vless::tests::a_record_of_any_size_reads_back_the_octets_that_were_written |
| sealed-record-writes-per-batch | 1 | ferrox-core-vless::tests::a_batched_record_write_is_one_call_and_the_same_bytes |
| sealed-record-copies | 2 | ferrox-core-vless::tests::a_record_inside_one_part_is_sealed_from_that_part |
| sealed-record-write-instructions | 50928526 | scripts/count-ops.sh |
| request-into-instructions | 2724352 | ferrox-core-vless::tests::request_new |
| request-vector-instructions | 3009746 | ferrox-core-vless::tests::header_new |
<!-- counts:end -->

9 hot-path quantities gated at exactly 0; 2 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `vless` (protocol, implemented): both roles; method strings vless-tcp, vless-tcp-tls, vless-tcp-tls-vision, vless-tcp-none.

## Security, stability and explainability improvements

- Zero on the measured path: `request-header-allocations` = 0 (checker: `ferrox-bench-gate-2`).
- Zero on the measured path: `dial-header-reallocations` = 0 (checker: `ferrox-app-proxy::tests::dial_headers_are_sized_to_the_bytes_they_hold`).
- Zero on the measured path: `dial-header-allocations` = 0 (checker: `ferrox-app-proxy::tests::the_vless_dial_header_allocates_nothing`).
- Bounded: `reality-outbound-rows-dialled` = 6 (checker: `ferrox-app-proxy::tests::vless_outbound_with_reality_dials_raw_and_every_carrier`).

## Post-quantum (and when RSA is solved)

The handshake is X25519-based (Noise/SSH/REALITY shapes): ephemeral and static ECDH fall to Shor, so recorded handshakes become forgeable and static-key authentication spoofable once a cryptographically relevant quantum computer exists. Symmetric AEAD/HMAC session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the handshake; the record layer above it does not change.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `request-header-allocations` = 0, `dial-header-reallocations` = 0, `dial-header-allocations` = 0, `request-parse-allocations` = 0. The [benchmark matrix](../benchmarks/matrix.md) carries the priced cells.

## Fallbacks



An inbound with a fallback table spends the reference's first read — one `Read` of up to 8 KiB — before it parses anything, and the header decode is replayed through those bytes. A first read shorter than 18 bytes, an unknown version or an unknown user hands the flow to the table; a header that names this inbound but does not parse is dropped, because the reference's decoder reports those errors without its fallback flag. The table is three nested maps (`name`, `alpn`, `path`) built with the reference's two inheritance passes: the unnamed group's alpn maps reach every named group, a group's `""` rows fill its other alpn maps, and the unnamed group's paths fill the same-alpn map of every named group. A front no name contains walks the unnamed group, and a request path is read only from the first read's own window, the way the reference scans it. The chosen row dials `tcp`/`udp`/`unix` (a bare number is `localhost:<port>`), an `@` name is padded to a Linux abstract socket, and its `xver` 1/2 head is written ahead of the probe's bytes; a `serve-ws-none` row keeps no dialable address. A served flow writes no fallback byte at all. Every `clients` entry is served and lookup masks bytes 6–7, the mux route the reference's `ProcessUUID` zeroes; a masked duplicate collapses to the last entry. The wire's flow must be the account's own: `xtls-rprx-vision` needs a client whose account names it and a front that frames Vision, an empty flow on a Vision account is refused for a stream command (UDP association and mux excepted), and any other name is refused.

Both directions ride the relay lanes, and one direction ending does not end the session: the leg whose sibling has already ended keeps its `RELAY_POLL` read until `RELAY_RESPONSE_IDLE` has passed, so a reply the target writes after the client's FIN still reaches the carrier. `a_finished_upload_does_not_drop_the_response` finishes the upload before the target answers and drops the `reply` when that leg ends on its first timeout instead.


## What we removed



- **Three heap allocations per request.** The server's request header used to build a `String` for the flow the add-ons named, a `Vec` for a domain target and a second `String` for that domain's bytes — three mallocs and three copies before the request could be answered. The parse now lives beside the encoder in `ferrox-core::vless` and allocates nothing: the flow is a decision (`None`, `Vision`, `Other`) read out of the add-on protobuf without building a string, and a domain is *borrowed* from the buffer the header was read into, so the name that comes back is the name that arrived. `the_request_parse_allocates_nothing_and_borrows_the_name` is the gate: the counting allocator in this crate's own test binary holds the parse at zero allocations, zero allocated bytes and zero zero-fills, and the name's base pointer lies inside the caller's buffer while the buffer's own pointer does not move. The bytes on the wire are the same four reads in the same order — `the_vless_request_header_costs_four_reads_not_six` still counts four, and the loopback decodes that dial every reader still read the same header.

- **The request header's per-field copies and a second target parse.** `write_request` called through a closure per field, so `encode_into` copied the version, UUID, addons, command, port, family and body in six or more slice copies and `encode_request_header` reserved, copied each through `extend_from_slice` and scanned the target once to size the vector and again to write it. `write_request_at` writes every field straight at the destination pointer into the one asserted or reserved window, and both encoders parse `Addr::of` once; `the_request_header_writes_into_one_window` compares the old and new bytes, lengths and unchanged buffers across every command, both flows, IPv4, IPv6, domain, empty and oversized names and boundary ports, priced in `scripts/method-ops.txt` as the matching `request_old`/`request_new` and `header_old`/`header_new` pairs, and `the_request_header_parses_its_target_once` counts one parse for the vector and slice paths. The old copies were of fields, not payload bytes; the window still copies every field once.

- **A byte at a time through the share link's escapes.** `percent_decode` wrote every decoded or literal octet through `Vec::push`, which tests capacity and updates the length on each byte. It now writes each octet straight into the reserved output window through a raw cursor and sets the length once at the end, so the bytes and the lossy conversion are unchanged; `vless::percent_cost::the_no_escape_path_costs_the_copy` and `the_escape_path_costs_the_copy` price it and the differential sweep beside them holds the lossy and malformed shapes.

- **A map walk per header.** The header encoder asked the query map for the flow every time it wrote one — a `BTreeMap` descent with string compares, per header, to learn a fact the link was parsed with. The link decides its flow once, when it is parsed, and the encoder reads the decision. The measurement is gate 4's framing row, which times the tree's encode against the bench's own reference build of the same bytes in one interleaved run, so each run's ratio to its own reference is the figure and the nanoseconds are not; per-run ratios live in the [benchmark matrix](../benchmarks/matrix.md). The bytes are unchanged: the same header, the same add-ons, the same target, and the row asserts that byte equality before it times anything. The single-loop `encode_into` line `compare.yml` also prints cannot resolve a change of this size: it moves with the runner rather than the code.


## Client relay mode



A vless outbound names its client relay mode with a top-level `"relay": "copy"` or `"relay": "splice"`, defaulting to `copy`, and the share link carries the same choice as `?relay=splice`. Copy is the default because it keeps a latency-sensitive server fed: against an xray-core server the copy client moves the `vless-raw-up-1` upload faster than the splice client, whose `local → pipe → server` hop starves that server's reply even though the client itself is idle, not CPU-bound. Splice wins against this tree's own server, whose handoff already splices, so the matrix's ferrox-server cell sets `relay=splice` for the ferrox client while every other cell keeps the copy default; the `vless-raw-up-1` cells are the gate. Copy and splice name the **upload** leg: `copy` keeps the user-space `local → server` copy that a latency-sensitive server needs, and `splice` hands it to the descriptor pump too. On Linux the reply is spliced in either mode, since a download has no server reply to starve and is where the bytes are; a copy-mode flow allocates one pipe, not two, and its upload is a nonblocking window on the same pump rather than a lane. The choice gates only the client: the server's `relay_handoff` splices unconditionally, and a masked or metered leg keeps the lane pool in either mode. `vless_relay_splice` reads the key and warns on an unknown value, `tls_carried_vless` and the raw/REALITY constructors carry it, and `relay_handoff_with` refuses the descriptor pump's upload when the mode is copy.


## Rows that are dialled



`security=reality` outbounds dial raw TCP and every carried carrier (`vless_outbound_with_reality_dials_raw_and_every_carrier`): the dial seals the session id into a stock hello, verifies the bound leaf, and relays with or without Vision. A carried REALITY row rides the same `ws`, `httpupgrade`, `grpc`, `xhttp` and `http-header` framings a plain-`TLS` row does, over the one seal the raw dial pays; only the UDP-carrier set stays a server row, so those shapes are still skipped rather than dialled. The dial writes the same header bytes the core encoder writes (`vision_header_matches_the_core_encoder`).

An encrypted `http-header` row never falls back to the raw rung: a failed sealed handshake skips it and climbs to the carried rungs, because raw would put the user id and destination on the wire. `a_failed_encrypted_httpheader_handshake_never_writes_the_plain_header` watches every byte the edge receives for the id.


## Time

Durations come from CI only: `.github/workflows/parity.yml` and `.github/workflows/benchmark-matrix.yml` run the `vless-raw` scenario across the pinned engines, and `.github/workflows/compare.yml` times the header encode against the bench's own reference build of the same bytes and uploads its report as an artefact. Per-run ratios and topologies live in the [benchmark matrix](../benchmarks/matrix.md); no ratio is taken across two cells.

<!-- scope:begin -->
- paths: crates/ferrox-core/src/vless.rs, crates/ferrox-core/src/vless_encryption.rs, crates/ferrox-core/tests/vless_zero_rtt.rs
- symbols: vless
- scenarios: vless-raw, vless-tls-raw, vless-tls-ws, vless-tls-grpc, vless-encryption-raw, vless-encryption-tls-raw, vless-encryption-reality-raw
- oracle: vless
- go: ./proxy/vless/...
<!-- scope:end -->
