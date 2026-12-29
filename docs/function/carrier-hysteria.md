# The Hysteria carrier

Hysteria is a both-roles, both-shapes row: the reference's v1 binary protocol and its v2 HTTP/3 protocol share the `hysteria` transport name. Both run over quiche, the pinned QUIC stack.

## Data path

```mermaid
graph TD
    S["SOCKS inbound (Mux rides one flow per pooled connection)"] --> P{"live pooled connection<br/>for this outbound?"}
    P -- yes --> F["stream 4, 8, 12 …: 0x401 + VLESS header"]
    P -- no --> D["quiche dial, ALPN h3,<br/>SNI from tlsSettings.serverName,<br/>cc from hysteriaSettings,<br/>windows/idle/keep-alive,<br/>and the parrot's empty source ID,<br/>from quicParams"]
    D --> KA["keepAlivePeriod: send an ack-eliciting<br/>packet when nothing new was sent"]
    D --> A["POST https://hysteria/auth<br/>on stream 0<br/>(Hysteria-CC-RX: brutalDown)"]
    A -- 233 --> F
    F --> R["relay TCP both ways<br/>first read consumes the [0, 0] reply"]
    A -- else --> X["404, close, relay nothing"]
    H["serve: UDP socket + SCID routes"] --> A
    V1["version: 1 inbound"] --> VH["stream 0: ClientHello → ServerHello"]
    VH --> VF["stream 4, 8, 12 …: UDP flag + host + port"]
    VF -- "TCP" --> VT["ServerResponse, then raw relay"]
    VF -- "UDP" --> VU["ServerResponse: session id,<br/>then session-tagged datagrams"]
    VU --> VD["fragments_udp / Defrag<br/>(packet id, fragID, fragCount)"]
    VD -. "xplus: salt ⊕ SHA-256(pw‖salt)" .-> M
    P2["protocol: hysteria inbound"] --> Q["stream 4, 8, 12 …: 0x401 + address + padding"]
    Q -- "ok, then dial" --> T["freedom target, relay raw"]
    Q -- "dial refused" --> C["close after the ack"]
    G["serve: QUIC datagram"] --> D2["decode_udp: borrowed payload"]
    G -. "obfs: salamander" .-> M["Datagram seal/unmask:<br/>salt ⊕ BLAKE2b(pw‖salt)"]
    M -. "unmasked to the same socket" .-> G
    D2 --> E2{"session 0 in route table?"}
    E2 -- no --> O["open: resolve, connect target, spawn reader"]
    E2 -- yes --> F2["Defrag.feed"]
    O --> F2
    F2 -- whole --> U["one send to target"]
    U -- "reply " --> V["fragments_udp to dgram_max_writable_len"]
    V -- "dgram_send + flush" --> G
    W["SOCKS UDP associate, hysteria outbound"] --> N["serve_udp: one association per destination,<br/>id never reused"]
    N -- "fragment + dgram_send + flush" --> G
    G -. "client_reader: decode, Defrag, socks frame" .-> W
    B["browser GET / on the same port"] --> MS{"first varint:<br/>0x401 or H3 HEADERS?"}
    MS -- "H3 HEADERS/DATA" --> SM["serve_masquerade"]
    MS -- "0x401" --> Q
    SM --> K1["404 page"]
    SM --> K2["canned response"]
    SM --> K3["static file:<br/>safe_path → index/listing"]
    SM --> K4["reverse proxy:<br/>HTTP/1.1 over http/unix/https<br/>(client TLS), 502 on error"]
    D --> HP{"hysteriaSettings<br/>names serverPorts?"}
    HP -- "yes" --> HH["Datagram::hopped:<br/>fresh socket per stay,<br/>dest port = pick_next,<br/>reply source → nominal"]
    HP -- "no" --> HF["fixed server port"]
    HF --> GK{"obfs: gecko?"}
    GK -- "yes" --> GF["Datagram::gecked:<br/>long-header split 2..=8,<br/>frame+pad into [min,max],<br/>reassemble by (peer,id)"]
    GK -- "no" --> M
    GF -. "each chunk sealed" .-> M
    M -. "reassembled" .-> GF
    HH -. "seals, same socket" .-> M
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| client-hello-instructions | 160157 | ferrox-core-hysteria_v1::tests::client_hello_new |
| server-hello-instructions | 164260 | ferrox-core-hysteria_v1::tests::server_hello_new |
| server-response-instructions | 155894 | ferrox-core-hysteria_v1::tests::server_response_new |
| xplus-keystream-instructions | 29589504 | ferrox-core-hysteria_v1::tests::xplus_keystream_new |
| keystream-encrypt-instructions | 11832 | ferrox-core-hysteria_v1::tests::encrypt_fast |
| keystream-unshift-instructions | 57798 | ferrox-core-hysteria_v1::tests::unshift_fast |
| ordered-walk-instructions | 12299 | ferrox-core-hysteria_v1::tests::ordered_scan_new |
| tcp-flows-per-handshake | 2 | ferrox-app-proxy::tests::hysteria_shares_one_connection_between_two_flows |
| closed-connections-reused | 0 | ferrox-app-proxy::tests::hysteria_redials_when_a_pooled_connection_closes |
| datagrams-per-turn-witnessed | 16 | ferrox-app-hysteria::tests::a_turn_takes_the_datagrams_queued_behind_its_first |
| request-parse-reallocations | 0 | ferrox-app-hysteria::tests::a_parsed_request_leaves_its_payload_where_it_landed |
| request-parse-moves | 0 | ferrox-app-hysteria::tests::a_parsed_request_leaves_its_payload_where_it_landed |
| wrong-password-bytes-relayed | 0 | ferrox-app-proxy::tests::hysteria_refuses_a_wrong_password_without_relaying |
| non-v2-configs-carried | 1 | ferrox-app-proxy::tests::hysteria_settings_parse_with_guarded_fallbacks |
| hysteria-v1-tcp-echo-round-trips | 1 | ferrox-app-proxy::tests::hysteria_v1_carries_a_tcp_echo_over_loopback |
| hysteria-v1-udp-echo-round-trips | 2 | ferrox-app-proxy::tests::hysteria_v1_carries_a_udp_echo_over_loopback |
| hysteria-v1-xplus-round-trips | 1 | ferrox-app-proxy::tests::hysteria_v1_carries_a_flow_through_xplus_over_loopback |
| hysteria-v1-fragments-witnessed | 200 | ferrox-core-hysteria_v1::tests::every_length_survives_fragment_then_defrag_intact |
| hysteria-v1-xplus-masked-bytes | 10 | ferrox-core-hysteria_v1::tests::the_xplus_mask_matches_an_independent_sha256_computation |
| datagram-lane-client-round-trips | 1 | ferrox-app-proxy::tests::hysteria_carries_a_udp_association_over_the_carrier |
| udp-datagram-decode-copies | 0 | ferrox-core-hysteria::tests::a_decoded_datagram_leaves_its_payload_where_it_landed |
| udp-fragments-witnessed | 200 | ferrox-core-hysteria::tests::every_length_survives_fragment_then_defrag_intact |
| udp-fragment-list-allocations-per-datagram | 0 | ferrox-core-hysteria::tests::a_fragment_run_takes_no_heap |
| udp-datagram-reassembly-allocations-per-whole-packet | 0 | ferrox-core-hysteria::tests::an_unfragmented_datagram_is_handed_over_without_a_buffer |
| obfuscated-datagram-heap-copies | 0 | ferrox-core-hysteria::tests::a_sealed_datagram_never_touches_the_heap |
| pinned-hysteria-client-verdicts | 1 | scripts/run-upstream-suite.sh |
| masquerade-answers-browser-on-same-port | 1 | ferrox-app-proxy::tests::hysteria_serves_a_canned_masquerade_response |
| masquerade-answer-allocations-per-response | 0 | ferrox-core-hysteria::tests::an_h3_answer_writes_its_block_straight_into_the_callers_buffer |
| auth-request-allocations-per-block | 0 | ferrox-core-hysteria::tests::an_auth_request_carries_post_auth_and_the_brutal_hint |
| auth-padding-witnessed | 512 | ferrox-app-hysteria::tests::an_auth_padding_is_alphanumeric_inside_the_reference_range |
| masquerade-file-bytes-served | 1 | ferrox-app-proxy::tests::hysteria_serves_a_file_from_the_masquerade_directory |
| masquerade-file-type-allocations | 0 | ferrox-core-hysteria::tests::a_static_files_type_is_decided_without_an_allocation |
| masquerade-chunked-dechunk-allocations | 1 | ferrox-core-hysteria::tests::a_chunked_body_deframes_into_one_buffer |
| masquerade-path-decode-allocations | 0 | ferrox-app-hysteria::tests::a_path_with_no_escape_is_lent_back_undecoded |
| masquerade-static-answer-allocations | 4 | ferrox-app-hysteria::tests::a_static_file_answer_opens_only_the_path_and_the_file |
| masquerade-proxied-round-trips | 1 | ferrox-app-proxy::tests::hysteria_proxies_a_masquerade_request_to_an_origin |
| masquerade-escapes-served | 0 | ferrox-app-proxy::tests::hysteria_refuses_a_masquerade_path_that_escalates_the_directory |
| hop-port-set-expanded | 4 | ferrox-core-hysteria::tests::the_plan_expands_overlapping_ranges_into_one_sorted_set |
| hop-port-expansion-allocations | 1 | ferrox-core-hysteria::tests::every_plan_expands_to_the_bytes_the_contains_scan_wrote |
| hop-config-forms-parsed | 2 | ferrox-app-config::tests::a_hysteria_carrier_reads_a_port_hopping_plan |
| hop-plan-pool-keys | 2 | ferrox-app-hysteria::tests::a_hop_plan_is_its_own_pool_key |
| hopped-datagrams-delivered | 200 | ferrox-app-quic::tests::a_hopped_dial_spreads_its_datagrams_over_more_than_one_server_port |
| hopped-reply-source-normalized | 1 | ferrox-app-quic::tests::a_reply_from_a_hopped_port_reads_back_as_the_nominal_server |
| hop-recv-allocations-per-datagram | 0 | ferrox-app-quic::tests::a_reply_from_a_lingering_socket_is_read_without_an_allocation |
| gecko-frame-bytes-encoded | 10 | ferrox-core-hysteria::tests::a_gecko_frame_is_the_exact_bytes_the_reference_emits |
| gecko-frame-decode-copies | 0 | ferrox-core-hysteria::tests::a_gecko_frame_decodes_its_payload_without_a_copy |
| gecko-packet-reassembled-bytes | 1234 | ferrox-core-hysteria::tests::a_fragmented_long_header_packet_reassembles_bit_identical |
| gecko-window-forms-parsed | 3 | ferrox-app-config::tests::a_hysteria_carrier_reads_a_gecko_window |
| gecko-loopback-reassembled-bytes | 900 | ferrox-app-quic::tests::a_gecko_dial_reassembles_its_split_long_header |
| udp-fragment-reassembly-allocations-per-datagram | 0 | ferrox-core-hysteria::tests::a_fragmented_datagram_assembles_in_one_buffer_without_a_fresh_allocation |
| udp-fragment-reassembly-payload-passes | 1 | ferrox-core-hysteria::tests::a_fragmented_datagram_assembles_in_one_buffer_without_a_fresh_allocation |
| udp-v1-fragment-reassembly-allocations-per-datagram | 0 | ferrox-core-hysteria_v1::tests::a_fragmented_v1_datagram_assembles_in_one_buffer_without_a_fresh_allocation |
| udp-v1-fragment-reassembly-payload-passes | 1 | ferrox-core-hysteria_v1::tests::a_fragmented_v1_datagram_assembles_in_one_buffer_without_a_fresh_allocation |
| udp-v1-reply-payload-copies | 0 | ferrox-app-hysteria_v1::tests::a_reply_is_the_socks_head_and_the_arenas_own_bytes |
| udp-v1-reply-allocations | 0 | ferrox-app-hysteria_v1::tests::a_reply_costs_no_allocation |
| udp-v1-queued-reply-allocations | 0 | ferrox-app-hysteria_v1::tests::a_drained_queue_keeps_the_room_a_steady_lane_needs |
| gecko-message-reassembly-allocations-per-message | 0 | ferrox-app-quic::tests::a_gecko_message_reassembles_without_a_fresh_allocation |
| gecko-message-copies-per-message | 2 | ferrox-app-quic::tests::a_gecko_message_reassembles_without_a_fresh_allocation |
| gecko-table-walks-per-unexpired-datagram | 0 | ferrox-app-quic::tests::a_gecko_table_is_walked_only_when_a_message_can_expire |
| masquerade-https-origin-served-bytes | 6 | ferrox-app-proxy::tests::hysteria_proxies_a_masquerade_request_to_an_https_origin |
| masquerade-https-untrusted-refusals | 1 | ferrox-app-proxy::tests::hysteria_refuses_a_masquerade_https_origin_whose_chain_is_untrusted |
| masquerade-unix-origin-served-bytes | 6 | ferrox-app-proxy::tests::hysteria_proxies_a_masquerade_request_to_a_unix_origin |
| stun-binding-exchange-allocations | 0 | ferrox-core-stun::tests::a_binding_exchange_takes_no_heap |
| realm-punch-allocations | 0 | ferrox-core-realm::tests::an_encoded_and_decoded_packet_takes_no_heap |
| realm-keyed-decode-instructions | 941847 | ferrox-core-realm::tests::one_digest_decode_probe |
| realm-configs-parsed | 3 | ferrox-app-config::tests::a_hysteria_carrier_reads_a_realm_rendezvous |
| realm-candidate-sorts | 1 | ferrox-core-realm::tests::a_candidate_walk_sorts_once_and_an_expansion_sorts_twice |
| realm-expansion-sorts | 2 | ferrox-core-realm::tests::a_candidate_walk_sorts_once_and_an_expansion_sorts_twice |
| upnp-mapped-externals | 1 | ferrox-app-hysteria-realm::tests::a_gateway_maps_the_port_and_names_its_external_address |
| datagram-host-allocations-per-datagram | 0 | ferrox-app-hysteria-v1::tests::a_datagram_host_is_the_address_text_without_the_heap |
| established-destination-allocations-per-datagram | 0 | ferrox-app-hysteria-v1::tests::an_established_destination_costs_no_key_and_no_insert |
| queued-datagram-allocations-per-datagram | 0 | ferrox-app-hysteria_v1::tests::an_established_destination_costs_no_key_and_no_insert |
| established-destination-comparisons-per-datagram | 1 | ferrox-app-hysteria_v1::tests::a_known_destination_is_one_comparison_not_a_walk |
| evicted-association-hint-answers | 0 | ferrox-app-hysteria_v1::tests::a_known_destination_is_one_comparison_not_a_walk |
| waiting-list-scans-per-unqueued-datagram | 0 | ferrox-app-hysteria_v1::tests::a_datagram_that_queued_nothing_does_not_walk_the_waiting_lists |
| waiting-list-flows-per-queued-datagram | 1 | ferrox-app-hysteria_v1::tests::a_datagram_that_queued_nothing_does_not_walk_the_waiting_lists |
| queue-buffer-allocations-after-the-first | 0 | ferrox-app-hysteria_v1::tests::a_drained_queue_keeps_its_buffer_for_the_next_datagram |
| hello-cap-bytes | 16384 | ferrox-app-hysteria_v1::tests::a_hello_chunk_is_kept_to_the_cap_and_a_late_one_is_dropped |
| client-request-instructions | 188850 | ferrox-core-hysteria_v1::tests::client_request_new |
| udp-header-instructions | 418190 | ferrox-core-hysteria_v1::tests::udp_unchecked_new |
| udp-v2-header-instructions | 1311817 | ferrox-core-hysteria::tests::udp_v2_new |
<!-- counts:end -->

30 hot-path quantities gated at exactly 0; 1 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `carrier-hysteria` (carrier, implemented): quiche, ALPN h3; one handshake per pooled outbound carrying both the TCP streams and the UDP datagram lane, with salamander + gecko obfs, the masquerade site and client port-hop; method string vless-hysteria.

## Security, stability and explainability improvements

- Zero on the measured path: `request-parse-reallocations` = 0 (checker: `ferrox-app-hysteria::tests::a_parsed_request_leaves_its_payload_where_it_landed`).
- Zero on the measured path: `udp-datagram-decode-copies` = 0 (checker: `ferrox-core-hysteria::tests::a_decoded_datagram_leaves_its_payload_where_it_landed`).
- Zero on the measured path: `udp-fragment-list-allocations-per-datagram` = 0 (checker: `ferrox-core-hysteria::tests::a_fragment_run_takes_no_heap`).
- Bounded: `masquerade-escapes-served` = 0 (checker: `ferrox-app-proxy::tests::hysteria_refuses_a_masquerade_path_that_escalates_the_directory`).
- Bounded: `hello-cap-bytes` = 16384 (checker: `ferrox-app-hysteria_v1::tests::a_hello_chunk_is_kept_to_the_cap_and_a_late_one_is_dropped`).

## Post-quantum (and when RSA is solved)

The handshake is TLS 1.3: X25519 key exchange and any RSA/ECDSA certificates fall to Shor, so recorded handshakes must be treated as forgeable by a future quantum adversary. AEAD session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the TLS layer; this method's wire does not change.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `request-parse-reallocations` = 0, `udp-datagram-decode-copies` = 0, `udp-fragment-list-allocations-per-datagram` = 0, `udp-datagram-reassembly-allocations-per-whole-packet` = 0. Benchmark comparisons live in the [benchmark matrix](../benchmarks/matrix.md).

## What we removed



- **A second SHA-256 hash per pending realm meta while screening a punch.** `RealmState`'s punch demux screened each pending meta with `punch_salt_key` and then called `decode_punch`, which derived the same salt mask a second time; `decode_punch_with_key` now takes the key the screen already derived, so each candidate meta is hashed once and the magic check and full decode share the mask (`realm-keyed-decode-instructions` 941,847 Ir against the two-digest probe's 1,840,407 Ir). `a_keyed_decode_matches_the_screening_form` holds both forms to the same packet, same wrong-meta refusal and same wrong-key refusal, and `a_punch_passes_decoy_metas_to_its_waiter` proves a screened-out decoy still receives nothing. What is not removed: every pending meta still pays its own salt hash and magic screen in order until one matches, and `decode_punch` keeps its own derivation as the standalone entry point.

- **The QPACK field list on Hysteria v2 auth reads, browser requests and informational origin responses.** The auth readers and `parse_h3_request` now walk plain-literal QPACK through `visit_plain_qpack`, handing each name and value straight to the caller; the request parser validates and fills `H3Draft` from the slices in one pass, checking an ASCII value and copying its text in that same pass instead of building `qpack_fields` and walking a second list. `parse_origin_response` detects an informational `1xx` status (except `101`) and skips the header-count scan and header `String` materialization while still validating `Transfer-Encoding` and `Content-Length`; `101` and final responses keep the full path. Static-table and Huffman-coded blocks fall back to `qpack_fields` and allocate that list; final origin response headers still become `String`s; invalid UTF-8 in a retained field is replaced lossily as before. CI's Hysteria proof harness (`scripts/hysteria-proof.py`, comparing base and head binaries) keeps all twenty rows bit-identical and at or below the base allocation counts; time, CPU, ops/s, RSS and HWM are reported beside the bytes rather than speed-gated, and every row's byte checksum is unchanged.

- **The control headers, UDP datagram and XPlus prefix.** `encode_client_hello`, `encode_server_hello`, `encode_server_response`, `encode_client_request` and `encode_udp_unchecked` staged each fixed header in a stack array or separate pushes and then `extend_from_slice`d it into the `Vec`; each now reserves once and writes its head, field words and payload straight into the free window at the length, setting the length once. Hysteria v2's `encode_udp_unchecked` likewise writes its eight-byte head, QUIC varint address length, address and payload into one reserved window, with `frames::quic_varint_to` shared by both varint writers. `XPlus` keeps the SHA-256 prefix of the password and clones that midstate per salt instead of hashing the password every datagram. `Defrag` records whether the pieces arrived in packet order instead of walking the slot table again; `the_xplus_prefix_is_hashed_once`, `the_reserved_header_writes_append_the_same_bytes_at_every_length`, `a_client_hello_header_is_one_write`, `a_server_hello_header_is_one_write`, `a_server_response_header_is_one_write`, `a_client_request_header_is_one_write`, `the_udp_header_writes_in_one_reserved_window` (priced in `scripts/method-ops.txt` as `udp_unchecked_old` against `udp_unchecked_new`), `the_v2_udp_header_writes_in_one_reserved_window` (priced as `udp_v2_old` against `udp_v2_new`) and `the_ordered_walk_is_a_flag` hold the old and new bytes or state equal.
- **A second certificate reader and its temp file.** Both versions now share `tls_identity_from_settings`, so inline `certificate`/`key` and the whole `certificates` list work as on `security: tls`. `a_carrier_that_owns_tls_reads_the_same_certificate_list`, `hysteria_serves_the_certificate_the_sni_names` and `hysteria_v1_serves_the_certificate_the_sni_names` gate the parse and both serves. The file staging, its PEM pass and the second config reader are gone; BoringSSL still parses each DER entry.


## Time

The matrix's `vless-hysteria` cells on `ubuntu-latest`, full tier: `vless-hysteria-down-8`, `vless-hysteria-duplex-8` and `vless-hysteria-up-1`. The client leg is ferrox's median against xray-core's as clients of the xray-core server; the server leg is the same xray-core client on the ferrox server against the xray-core server, each divided by its own cell's harness ceiling. Comparisons live in the [benchmark matrix](../benchmarks/matrix.md).

Up-1 clears both legs. Duplex-8's client figure rests on `split` `srv-ferrox` cells in a subset of runs, so the stable claim is narrow. Remaining filed legs: down-8's server threads and duplex-8's server CPU and server threads, the relay's per-connection thread cost.

The `ops.yml` artefact prices `serve_loop`, `serve_stream`, `read_request`, `drive_once`, `auth_exchange` and `open_pooled`: `serve_loop`, `serve_stream` and `read_request` are `inlined-not-a-frame`, and `drive_once` is scheduler-dependent.

<!-- scope:begin -->
- paths: crates/ferrox-core/src/hysteria.rs, crates/ferrox-app/src/hysteria.rs, crates/ferrox-core/src/hysteria_v1.rs, crates/ferrox-app/src/hysteria_v1.rs, crates/ferrox-app/src/hysteria_realm.rs
- symbols: hysteria, hysteria_v1
- scenarios: vless-hysteria, hysteria-v1
- oracle: xray-rust-hysteria=rejects_wrong_auth
- go: ./transport/internet/hysteria/...
<!-- scope:end -->
