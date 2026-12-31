# The Foxy lane

The Foxy lane is an account-authenticated CONNECT tunnel to a CDN edge: a Firefox Accounts login, a Guardian proxy pass, an edge list pinned to one country, and then the tunnel. The page above it is the account plane; this one is the four ways the tunnel's bytes can be carried, because that is what a connection method is:

## Data path

```mermaid
graph TD
    S["SOCKS front, no Mux"] --> V{"exit pinned and a probe set?"}
    V -- "once per lane, off the flow's clock" --> P["verify_exit: disposable H3 probes, every stage on the probe budget, until one exits in the pin"]
    P -- "verdict held: the verified edge replaces the stored one" --> O["dial_order: the verified edge, else the stored edge when present, then the pin's candidates in list order"]
    V -- "no pin / already verified" --> O
    V -- "pinned, probe still running: the stored edge first when present, then the pin's candidates" --> O
    O --> T{"which carrier?"}
    O -. "the order is held, not built: no copy of an edge per flow" .-> ON["DialOrder: a fixed array of borrowed edges"]
    T -- "auto: h2, h1, h3" --> G
    T -- "h3: h3, then h2, then h1" --> Pq["pooled QUIC connection, one handshake per server"]
    Pq --> H["QPACK CONNECT on a new stream"]
    T -- h2 --> G{"a session to this edge is registered?"}
    G -- "yes: a stream of its own" --> R
    G -- "no: preface + settings + HEADERS" --> R
    T -- h1 --> L["HTTP/1.1 CONNECT, head walked a window at a time"]
    H --> R{"status"}
    G --> R
    L --> R
    R -- 2xx --> D["tunnel: frames in, frames out"]
    D --> D2["h3: the caller's buffer is filled across frame boundaries, one read per buffer and not per frame"]
    R -- 401/403/407 --> X["the pass, so every carrier stops"]
    R -- 429 --> Y["the account is limited, one attempt per flow"]
    U["SOCKS UDP association"] --> Q{"connect-udp"}
    Q -- h3 --> C["DATAGRAM capsule in h3 DATA frames, one header peeked at a time"]
    Q -- h2 --> E["DATAGRAM capsule in one h2 DATA frame"]
    Q -- h1 --> E1["RFC 9298 §4 GET upgrade, then DATAGRAM capsules on the TLS byte stream"]
    Q -- "one tunnel, every destination" --> I["CONNECT-IP: the packet is built in the lane's scratch and read into the caller's buffer"]
    S1["server: connect-udp path, h1/h2/h2c/h3"] --> S2["udp_target: host + port"]
    S2 --> S3["Proxy-Authorization: Bearer or Basic"]
    S3 --> S4["one UdpLane: socket + drain thread"]
    S4 --> S5["DATAGRAM capsule each way"]
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| payload-staging-copies-per-byte-written | 0 | ferrox-app-foxy::loopback::a_relayed_byte_is_copied_once_on_its_way_through_the_lane |
| payload-staging-copies-per-byte-read | 0 | ferrox-app-foxy::loopback::a_relayed_byte_is_copied_once_on_its_way_through_the_lane |
| read-buffer-bytes-per-staged-remainder | 0 | ferrox-app-foxy::loopback::half_a_frame_reaches_the_caller_with_the_rest_left_on_the_wire |
| connect-request-allocations-per-open | 0 | ferrox-core-tls::rustls_backend::tests::the_connect_request_gathers_without_a_heap_buffer |
| write-calls-per-h1-open | 1 | ferrox-core-tls::rustls_backend::tests::the_connect_request_gathers_without_a_heap_buffer |
| qpack-connect-allocations-per-open | 0 | ferrox-core-foxy::hpack::tests::a_connect_block_is_written_without_touching_the_heap |
| qpack-status-patterns-understood | 3 | ferrox-core-foxy::hpack::tests::the_status_reader_understands_every_pattern_the_edge_may_send |
| head-read-calls-per-open | 1 | ferrox-app-foxy::tests::the_head_walk_reads_the_answer_in_one_call |
| head-tail-bytes-held-after-they-reach-the-caller | 0 | ferrox-app-foxy::tests::the_pipelined_tail_is_released_by_the_read_that_spends_it |
| hop-connect-allocations-per-open | 0 | ferrox-app-foxy::loopback::a_hop_connect_allocates_nothing |
| hop-head-tunnel-bytes-held-after-the-open | 0 | ferrox-app-foxy::loopback::a_hop_head_leaves_the_tunnel_s_first_bytes_on_the_socket |
| h3-window-peek-bytes-per-delivered-frame | 16 | ferrox-app-foxy::loopback::the_h3_downlink_hands_the_caller_the_frame_without_staging_it |
| h3-frame-window-bytes | 16 | ferrox-app-foxy::loopback::the_h3_downlink_hands_the_caller_the_frame_without_staging_it |
| h3-window-bytes-per-frame-ahead-of-the-answer | 16 | ferrox-app-foxy::loopback::a_frame_ahead_of_the_answer_is_consumed_rather_than_waited_on |
| h3-bytes-lost-at-a-frame-boundary | 0 | ferrox-app-foxy::loopback::a_quic_capsule_split_over_frames_arrives_as_one_datagram |
| h3-bytes-lost-behind-a-parked-frame | 0 | ferrox-app-foxy::loopback::a_quic_trailer_that_parks_mid_block_keeps_the_frames_behind_it |
| h3-empty-frames-called-the-end | 0 | ferrox-app-foxy::loopback::an_empty_data_frame_is_not_the_end_of_the_tunnel |
| h3-datagram-write-staging-bytes | 19 | ferrox-app-foxy::loopback::the_masque_carrier_opens_connect_udp_over_quic_and_echoes_a_datagram |
| h3-datagram-read-staging-copies-per-byte | 0 | ferrox-app-foxy::loopback::a_quic_datagram_in_one_frame_never_enters_the_capsule_buffer |
| h3-connect-ip-read-staging-copies-per-packet | 0 | ferrox-app-foxy::loopback::a_connect_ip_packet_in_one_frame_is_read_into_the_caller |
| h3-bytes-lost-in-a-block-arriving-in-pieces | 0 | ferrox-app-foxy::loopback::a_quic_block_that_arrives_in_pieces_keeps_the_pieces_it_already_holds |
| h2-bytes-lost-at-a-read-quantum | 0 | ferrox-app-foxy::loopback::a_frame_that_straddles_a_read_quantum_arrives_whole |
| uplink-bytes-blocked-by-a-parked-leg | 0 | ferrox-app-foxy::loopback::a_parked_downlink_leg_does_not_hold_the_uplink_behind_its_wait |
| edge-socket-dups-after-the-first-h1-park | 0 | ferrox-app-foxy::loopback::a_parked_http11_lane_hands_out_one_socket |
| edge-socket-dups-after-the-first-h2-park | 0 | ferrox-app-foxy::loopback::a_parked_http2_session_hands_out_one_socket |
| h2-open-scratch-reallocations-after-first-flow | 0 | ferrox-app-foxy::loopback::a_warm_h2_open_reuses_the_session_scratch |
| udp-session-handshakes-after-the-first-flow | 0 | ferrox-app-foxy::loopback::a_second_udp_flow_rides_the_first_session |
| foreign-capsules-handed-to-the-wrong-lane | 0 | ferrox-app-foxy::loopback::a_second_udp_flow_rides_the_first_session |
| session-killed-by-a-foreign-reset | 0 | ferrox-app-foxy::loopback::a_reset_of_one_stream_leaves_the_session_to_the_others |
| udp-streams-held-after-their-lane-drops | 0 | ferrox-app-foxy::loopback::a_dropped_udp_lane_returns_its_stream |
| status-head-bytes-held-after-the-open | 0 | ferrox-app-foxy::loopback::a_status_for_a_stream_opening_elsewhere_is_kept |
| foreign-status-heads-dropped | 0 | ferrox-app-foxy::loopback::a_status_for_a_stream_opening_elsewhere_is_kept |
| h2-upload-bytes-blocked-by-an-unread-grant | 0 | ferrox-app-foxy::loopback::an_upload_is_paced_by_the_grants_the_edge_sends_rather_than_by_the_bytes_it_reads |
| h2-write-calls-per-full-window | 2 | ferrox-app-foxy::loopback::a_full_window_upload_coalesces_its_frames_into_two_writes |
| window-update-frames-per-floor-crossing | 2 | ferrox-app-foxy::loopback::credit_crossing_the_floor_costs_one_pair_not_one_per_frame |
| window-update-frames-below-the-floor | 0 | ferrox-app-foxy::loopback::credit_held_under_the_floor_never_reaches_the_wire |
| stalled-flow-window-update-frames | 0 | ferrox-app-foxy::loopback::a_flow_that_does_not_read_returns_no_stream_credit |
| padded-frame-credit-octets | 0 | ferrox-app-foxy::loopback::a_padded_frame_credits_its_whole_wire_payload |
| padded-frame-pad-octets-delivered | 0 | ferrox-app-foxy::loopback::a_padded_frame_hands_back_only_its_payload |
| padded-frame-staged-bytes-per-payload-byte | 1 | ferrox-app-foxy::loopback::a_padded_frame_hands_back_only_its_payload |
| padded-frame-pad-octets-delivered-in-pieces | 0 | ferrox-app-foxy::loopback::a_padded_frame_read_in_pieces_hands_back_only_its_payload |
| padding-only-frame-window-octets-lost | 0 | ferrox-app-foxy::loopback::a_frame_of_only_padding_hands_the_caller_nothing_and_still_credits_its_wire |
| staged-frame-bytes-dropped | 0 | ferrox-app-foxy::loopback::a_frame_wider_than_the_edge_s_own_send_limit_is_read_whole |
| oversized-frame-buffer-bytes | 0 | ferrox-app-foxy::loopback::a_frame_wider_than_the_lane_ever_asked_for_is_refused_not_allocated |
| foreign-stream-ends-that-end-this-lane | 0 | ferrox-app-foxy::loopback::a_foreign_stream_s_end_does_not_end_our_lane |
| midflow-settings-frames-wider-than-the-ask | 0 | ferrox-app-foxy::loopback::a_settings_that_arrives_mid_flow_bounds_the_frames_we_send |
| midflow-settings-read-without-an-answer | 0 | ferrox-app-foxy::loopback::a_settings_that_arrives_mid_flow_bounds_the_frames_we_send |
| ip-capsule-buffer-bytes-over-the-ceiling | 0 | ferrox-app-foxy::loopback::a_capsule_stream_that_never_parses_stops_at_the_lane_s_ceiling |
| push-refusals-on-the-tunnel-s-own-stream | 0 | ferrox-app-foxy::loopback::a_push_promise_is_refused_on_the_stream_it_promises |
| push-refusals-without-refused-stream | 0 | ferrox-app-foxy::loopback::a_push_promise_is_refused_on_the_stream_it_promises |
| push-refusals-after-the-status | 0 | ferrox-app-foxy::loopback::a_push_promise_after_the_status_is_refused_too |
| dead-carrier-dials-per-connect-ip-packet | 0 | ferrox-app-proxy::tests::the_connect_ip_lane_leaves_a_dead_carrier_dead |
| carriers-dialled | 3 | ferrox-app-foxy::tests::the_carriers_are_ordered_by_what_the_edge_answers_best |
| udp-carriers-dialled | 3 | ferrox-app-foxy::tests::the_carriers_are_ordered_by_what_the_edge_answers_best |
| auto-carrier-opened-on | H2 | ferrox-app-foxy::tests::the_carriers_are_ordered_by_what_the_edge_answers_best |
| datagram-frames-per-capsule | 1 | ferrox-app-foxy::loopback::the_masque_carrier_opens_connect_udp_over_quic_and_echoes_a_datagram |
| capsules-reassembled-across-frames | 1 | ferrox-app-foxy::loopback::a_capsule_split_over_frames_reassembles_as_one_datagram |
| datagrams-out-of-one-frame | 2 | ferrox-app-foxy::loopback::a_frame_of_two_datagrams_arrives_as_two_datagrams |
| quic-datagrams-out-of-one-frame | 2 | ferrox-app-foxy::loopback::a_quic_frame_of_two_datagrams_arrives_as_two_datagrams |
| h2-bytes-lost-at-a-short-datagram-read | 0 | ferrox-app-foxy::loopback::a_datagram_wider_than_the_caller_s_buffer_keeps_its_tail |
| h3-bytes-lost-at-a-short-datagram-read | 0 | ferrox-app-foxy::loopback::a_quic_datagram_wider_than_the_caller_s_buffer_keeps_its_tail |
| h1-bytes-lost-at-a-short-datagram-read | 0 | ferrox-app-foxy::loopback::a_h1_datagram_wider_than_the_caller_s_buffer_keeps_its_tail |
| stream-write-staging-copies-per-byte | 0 | ferrox-app-foxy::loopback::the_quic_carrier_sends_the_block_reads_the_status_and_carries_the_bytes |
| datagram-write-staging-copies-per-byte | 0 | ferrox-app-foxy::loopback::the_masque_carrier_opens_connect_udp_and_echoes_a_datagram |
| ip-read-staging-copies-per-byte | 0 | ferrox-app-foxy::loopback::the_connect_ip_carrier_opens_one_tunnel_and_carries_a_datagram |
| connect-udp-h1-round-trips | 1 | ferrox-app-masque::tests::an_h1_connect_udp_tunnel_carries_a_datagram_to_its_target |
| connect-udp-h2-round-trips | 1 | ferrox-app-masque-h2::tests::an_h2_connect_udp_tunnel_carries_a_datagram_to_its_target |
| connect-udp-h2c-round-trips | 1 | ferrox-app-masque-h2::tests::an_h2c_connect_udp_tunnel_carries_a_datagram_to_its_target |
| connect-udp-h3-round-trips | 1 | ferrox-app-masque::tests::an_h3_connect_udp_tunnel_carries_a_datagram_to_its_target |
| connect-udp-h2-streams-per-connection | 1 | ferrox-app-masque-h2::tests::a_second_h2_connect_udp_stream_is_refused_rather_than_left_waiting |
| connect-udp-wrong-bearer-status | 401 | ferrox-app-masque::tests::an_h1_connect_udp_tunnel_refuses_a_wrong_bearer_with_a_proxy_challenge |
| connect-udp-path-forms-witnessed | 8 | ferrox-app-masque::tests::a_udp_template_path_names_its_target_and_decodes_only_the_host |
| connect-udp-auth-schemes-witnessed | 5 | ferrox-app-masque::tests::a_udp_pass_is_a_bearer_secret_or_a_basic_credential |
| platform-store-reads-per-flow | 0 | ferrox-app-quic::tests::the_platform_anchors_are_read_once |
| server-roles | 0 | ferrox-app-proxy::tests::quic_serve_closes_without_handshake |
| dialled-without-ca-cert-file | 0 | ferrox-app-proxy::tests::quic_outbound_reads_ca_cert_file |
| address-assign-capsule-bytes-per-grant | 9 | ferrox-core-foxy::connectip::tests::the_assign_a_proxy_writes_is_the_assign_the_lane_reads |
| route-advert-capsule-bytes-per-route | 12 | ferrox-core-foxy::connectip::tests::the_route_advert_a_proxy_writes_is_the_route_advert_the_lane_reads |
| word-sum-blocks-compared | 42 | ferrox-core-foxy::connectip::tests::the_vector_block_sum_is_the_walk_sum |
| word-sum-magnitudes-agreed | 135 | ferrox-core-foxy::connectip::tests::the_parallel_accumulators_hold_the_single_accumulator_word_sum |
| word-sum-probe-octets | 1342 | ferrox-core-foxy::connectip::tests::the_word_sum_costs_the_words_it_reads |
| edges-preferred-by-verified-exit | 1 | ferrox-app-proxy::foxy_exit_tests::the_preferred_edge_is_the_first_one_whose_exit_agrees_not_the_first_one_opened |
| tcp-connections-asked-of-an-untrusted-edge | 1 | ferrox-app-foxy::loopback::an_untrusted_edge_is_named_and_asked_once |
| catalogue-edges-kept-across-a-failed-fetch | 4 | ferrox-app-foxy_catalog::tests::a_fetch_that_failed_keeps_the_edges_already_known |
| catalogue-edges-rewritten-from-the-cache-file | 5 | ferrox-app-foxy_catalog::tests::the_cache_file_one_process_writes_is_the_one_the_next_reads |
| dials-of-a-silent-tcp-carrier | 1 | ferrox-app-proxy::tests::a_silent_carrier_is_dialled_once_rather_than_once_per_rung |
| dials-across-three-flows-of-a-rested-carrier | 2 | ferrox-app-proxy::tests::a_silent_carrier_is_dialled_once_rather_than_once_per_rung |
| relay-legs-held-after-their-lane-ended | 0 | ferrox-app-foxy::loopback::a_lane_that_ends_releases_the_leg_parked_on_its_client |
| relay-legs-held-after-their-client-ended | 0 | ferrox-app-foxy::loopback::a_client_that_ends_releases_the_leg_parked_on_its_lane |
| pool-workers-held-after-a-finished-burst | 0 | ferrox-app-proxy::tests::a_finished_burst_hands_its_workers_back_to_the_process |
| pool-directions-lost-on-a-gone-worker | 0 | ferrox-app-proxy::tests::a_claim_that_reaches_a_gone_worker_keeps_its_direction |
| rate-limits-that-stopped-a-renewal | 0 | ferrox-app-foxy_account::tests::a_refused_credential_is_the_only_answer_a_second_ask_cannot_change |
| named-waits-dropped-from-a-renewal-pause | 0 | ferrox-app-foxy_account::tests::a_rate_limit_carries_the_wait_its_head_names |
| renewal-pauses-past-their-own-ceiling | 0 | ferrox-app-foxy_account::tests::the_next_ask_waits_the_gap_the_plane_names_or_a_curve_that_caps |
| edge-peer-read-allocations-per-open | 0 | ferrox-core-foxy::tests::a_literal_edge_address_is_read_without_a_buffer_of_its_own |
| edge-authority-allocations-per-lane-open | 0 | ferrox-core-foxy::tests::an_edge_authority_brackets_an_address_and_borrows_a_plain_default_port_name |
| huffman-literal-allocations-per-decode | 1 | ferrox-core-foxy::hpack::tests::a_coded_literal_is_decoded_into_one_allocation |
| huffman-decode-instructions | 28033 | ferrox_core::foxy::hpack::huffman_decode |
| ip-packet-allocations-per-datagram | 0 | ferrox-app-foxy::loopback::the_packet_scratch_is_the_lanes_own_buffer_and_it_stays_there |
| ip-read-packet-allocations-per-datagram | 0 | ferrox-app-foxy::loopback::the_read_packet_is_the_callers_own_buffer_and_it_stays_there |
| pass-token-copies-per-dial | 0 | ferrox-core-foxy::tests::a_cloned_pass_shares_its_token_rather_than_copying_it |
| h3-read-calls-per-16k-download | 5 | ferrox-app-foxy::loopback::an_h3_read_crosses_the_frames_under_it |
| h3-bytes-lost-when-the-peer-finishes | 0 | ferrox-app-foxy::loopback::an_h3_stream_the_peer_finished_ends_the_tunnel |
| carrier-cache-lookup-allocations | 0 | ferrox-core-foxy::tests::a_carrier_cache_lookup_allocates_nothing |
| h2-connections-per-two-flows | 1 | ferrox-app-foxy::loopback::two_live_flows_ride_one_session |
| dial-order-allocations-per-flow | 0 | ferrox-core-foxy::tests::a_dial_order_walks_without_touching_the_heap |
| ladder-walk-allocations-per-flow | 0 | ferrox-app-proxy::tests::a_flow_walks_the_ladder_without_touching_the_heap |
| edge-name-copies-per-flow | 0 | ferrox-core-foxy::tests::an_edge_name_is_shared_rather_than_copied |
| edge-strike-lookup-allocations | 0 | ferrox-core-foxy::tests::an_edge_strike_lookup_allocates_nothing |
| carrier-alpn-allocations-per-dial | 0 | ferrox-app-foxy::tests::a_carriers_alpn_list_is_shared_rather_than_built_per_dial |
| hello-cut-segments-first-byte | 2 | ferrox-core-finalmask::tests::a_first_byte_cut_splits_the_hello_into_two_raw_segments |
| hello-cut-segments-sni | 3 | ferrox-core-finalmask::tests::an_sni_cut_hands_the_name_over_one_octet_at_a_time |
| hello-cut-bytes-staged | 0 | ferrox-core-finalmask::tests::a_raw_cut_hands_the_socket_the_callers_octets |
| callback-percent-decode-instructions | 21110 | ferrox_app::foxy_browser::percent_cost::percent_fast |
| callback-query-encode-instructions | 19781 | ferrox_app::foxy_challenge::percent_cost::encode_fast |
| callback-page-decode-instructions | 2121 | ferrox_app::foxy_challenge::page_body_cost::page_fast |
<!-- counts:end -->

71 hot-path quantities gated at exactly 0; 1 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `carrier-foxy` (carrier, implemented): this tree's own lane: h1/h2/h3 plus CONNECT-UDP; socket-proven over real QUIC, TCP and TLS; matrix cells run the ferrox client against the ferrox server.

## Security, stability and explainability improvements

- Zero on the measured path: `payload-staging-copies-per-byte-written` = 0 (checker: `ferrox-app-foxy::loopback::a_relayed_byte_is_copied_once_on_its_way_through_the_lane`).
- Zero on the measured path: `payload-staging-copies-per-byte-read` = 0 (checker: `ferrox-app-foxy::loopback::a_relayed_byte_is_copied_once_on_its_way_through_the_lane`).
- Zero on the measured path: `connect-request-allocations-per-open` = 0 (checker: `ferrox-core-tls::rustls_backend::tests::the_connect_request_gathers_without_a_heap_buffer`).
- Bounded: `h3-bytes-lost-at-a-frame-boundary` = 0 (checker: `ferrox-app-foxy::loopback::a_quic_capsule_split_over_frames_arrives_as_one_datagram`).
- Bounded: `foreign-capsules-handed-to-the-wrong-lane` = 0 (checker: `ferrox-app-foxy::loopback::a_second_udp_flow_rides_the_first_session`).
- Bounded: `ip-capsule-buffer-bytes-over-the-ceiling` = 0 (checker: `ferrox-app-foxy::loopback::a_capsule_stream_that_never_parses_stops_at_the_lane_s_ceiling`).

## Post-quantum (and when RSA is solved)

The handshake is TLS 1.3: X25519 key exchange and any RSA/ECDSA certificates fall to Shor, so recorded handshakes must be treated as forgeable by a future quantum adversary. AEAD session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the TLS layer; this method's wire does not change.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `payload-staging-copies-per-byte-written` = 0, `payload-staging-copies-per-byte-read` = 0, `connect-request-allocations-per-open` = 0, `qpack-connect-allocations-per-open` = 0. Benchmark comparisons live in the [benchmark matrix](../benchmarks/matrix.md).

## The pinned anchor

`spkiPins` names a leaf key. `Pinned::verify_server_cert` does not merely narrow the stock chain verifier: it runs the stock verifier first and checks the pin against what has already verified, and when the store fails while this leaf's SPKI is one of the pins, it verifies the same leaf, intermediates, name and instant again against a one-anchor store of the leaf itself — rustls's ordinary path, which still enforces the SAN and the validity window. The newest upstream client in this lane's family fixed the same hazard from the other side: FoxyVPN v1.0.5 ships the GlobalSign E46/R46 roots so an out-of-date Android store can build the chain again.

This lane does not need a bundled root: the pin replaces **who signed the leaf** and nothing else.

## What we removed

- **A fixed 16 KiB relay window that never promoted.** A flow's two legs read through a zero-filled 16 KiB stack array, while every other relay in the tree reads through the pooled `RelayBuf` that starts at `RELAY_SMALL_BUFFER` (16 KiB) and promotes to `RELAY_BUFFER` (64 KiB) once a read fills it — the comparator's own copy size. The legs take that same buffer, so a short flow keeps the 16 KiB window and pays no larger zero-fill, and a sustained transfer reads and hands on 64 KiB at a time: a 64 KiB socket read is one `copy_locked` turn instead of four, and an `h3` downlink of 64 KiB is one client write and one lane lock instead of four. The lane still frames at the carrier's own frame size (the edge's `SETTINGS_MAX_FRAME_SIZE` on `h2`, `H3_FRAME` on `h3`), so the write side does not merge frames. `RelayBuf`'s promotion is held by `the_window_promotes_to_the_cap_and_holds_it_over_push_and_drain` and `a_promoted_buffer_returns_the_bytes_that_were_read`; the relay's own bytes are unchanged, and the syscall and lock counts it moves are the CI `ops.yml`/`foxy-relay.yml` runner's to price, not a loopback's, so no figure is pasted here. What is **not** removed: the window is still per leg, so a duplex flow holds two; a cold pool still pays one first-touch zeroing; and the lane's mutex still serializes the two directions.

- **A second string for the challenge page body.** `foxy_challenge::get_as` and the JSON replies moved every received `reply.body` through `String::from_utf8_lossy(...).into_owned()`, copying the body into a second allocation; `page_string` now moves the received `Vec` into the `String` for valid UTF-8 and keeps the lossy fallback only for invalid bytes. `ferrox_app::foxy_challenge::page_body_cost::the_challenge_page_costs_one_buffer` sweeps valid, non-UTF-8 and truncated pages against the old copy, keeps the input-sized capacity, and prices `page_fast` at 2121 Ir against 10277 Ir (`callback-page-decode-instructions`), asserting one allocation against the old two.
- **A second string for a callback form value.** `foxy_browser::percent_decode` scans for the first `%` through `foxy::octet_in`, copies literal runs and decoded escapes through a raw cursor into one input-sized `Vec`, and moves a valid UTF-8 result into the `String` with `String::from_utf8`, running the lossy conversion only for invalid bytes instead of copying through `from_utf8_lossy(...).into_owned()`. `ferrox_app::foxy_browser::percent_cost::the_callback_percent_decode_costs_the_run` sweeps malformed escapes and invalid bytes, keeps the input-sized capacity, prices `percent_fast` at 21110 Ir against 22576 Ir for the previous `octet_in` writer and 68950 Ir for the old lossy copy (`callback-percent-decode-instructions`), and asserts one allocation against the old two.
- **A byte at a time through a query value's escapes.** `foxy_challenge::encode` counted the output length, then pushed each unreserved byte or `%XX` escape through `Vec` checks; it now writes kept bytes and the `%` plus two hex digits straight into the reserved window and sets the length once, with the previous special `%20` branch falling out of the same hex table. `foxy_challenge::percent_cost::the_query_value_costs_the_hex_table` holds the encoded bytes, exact capacity and full sweep equal, and prices `encode_fast` at 19781 Ir against 21693 Ir before and 25847 Ir for the original byte-push encoder (`callback-query-encode-instructions`).
- **A base64 heap buffer for the Hawk MAC and JWT expiry, and a `Vec` for a long escaped link field.** `Signed::header` encodes the 32-byte HMAC into a 44-byte stack window and borrows it; `jwt_expiry` decodes a canonical JWT payload into a stack buffer and falls back to the allocating decoder for padding, whitespace, or overlength input; a link field over 64 raw bytes that decodes into an inline value, or into one smaller heap value, decodes on the stack before copying into `InlineString`. The `foxy-proof` rows `signed_header_short`, `signed_header_long`, `jwt_expiry`, `link_parse_long_escapes` and `link_parse_long_escapes_overflow` gate the bit-identical allocation deltas. What remains: non-canonical JWT payloads still allocate, link fields over 128 raw bytes still stage a `Vec`, and every link's `params` vector still allocates.

- **A redundant HPACK Huffman refill above the longest code.** `huffman_decode` refilled its bit register whenever it held 56 bits or fewer, even though the longest Huffman code is 30 bits; it now tops up only while the register holds fewer than 30 bits and input remains, so a short tail is not re-read into the register after a full code is already held. It also decodes into the capacity `reserve` already opened instead of pushing through the Vec length check, and after the symbol loop it skips the all-ones padding prefix without re-walking it. On CI the decode probe costs 28033 instructions: 43711 before the refill threshold, 43199 after it, and 28033 after the reserved-capacity writes and tail skip, and `the_huffman_probe_costs_the_decode_and_nothing_else` decodes the same coded host with the same fold. What is **not** removed: the refill still reads eight bytes at a time when available and one byte at a time in the tail.

- **Substring scans through the byte cursor.** `foxy::bytes_in` finds a needle with the same eight-octet `octet_in` mask on its first byte and checks the rest only at a hit, instead of a `windows(needle.len()).position` scan; `cloudflared` PEM parsing and `quic` CA PEM parsing use it. `foxy::head_end` and `foxy::line_end` back the head terminators in Tailscale control/Taildrop and Slipstream DoH, and `cloudflared` origin lines use `octet_in` instead of `iter().position`. `the_bytes_scan_is_the_window_walk_at_every_start` compares every needle, length, start and overlapping candidate against the window oracle, and CI's `bytes_old`/`bytes_new` and `head_old`/`head_new` rows price the scans. What is **not** removed: at each candidate the rest of the needle is still compared byte-wise, and tails shorter than a word are still read one octet at a time.

- **Per-call allocations across the Foxy account, pin, QPACK, capsule, JSON and framing paths.** CI's Foxy proof harness (`scripts/foxy-proof.py`, comparing base and head binaries) keeps every row bit-identical and at or below the base allocation counts; time, CPU, ops/s, RSS and HWM are reported beside the bytes rather than speed-gated. The optimized paths keep their work out of per-call heap buffers: sparse JSON escaping reuses the scan's first escape, and dense JSON escaping writes escapes directly into the reserved output; QPACK field parsing counts structurally then fast-paths unchanged literal lines; Connect-IP assignment/route parsers count structurally then parse directly into one exact vector; authority sizes the exact capacity and writes the bracketed host, colon and port directly; and `quic_varint` reserves its width then writes directly. What is **not** removed: JSON escaping still starts from the sparse or dense heuristic capacity, growing dense only when the escaped length exceeds it; QPACK still allocates a name and value buffer per field; Connect-IP still allocates the caller's vector once; long email salt, Hawk credentials and long HKDF info use stack buffers or chunked HMAC contexts, with heap fallbacks above 512 bytes, 256 decoded bytes and 223 info bytes; exact-reserve attempts for `connect_udp_h1`, `huffman_encode`, invalid `hex_to_bytes` and long link escapes remain reverted and `checked`.

- **A TCP and TLS handshake for every UDP target.** `open_udp` opened a fresh session per CONNECT-UDP stream, so a browser's DNS, QUIC and STUN targets each paid a full handshake to an edge that was already reachable on the previous flow. UDP and CONNECT-IP each ride their own capsule session pool, where the second target is a new stream on the session the first opened; TCP CONNECT keeps its own pool because a foreign TCP frame stages raw bytes in `carry` while a capsule frame stages into `capsule_buf`, and UDP and CONNECT-IP stay apart because their capsules are different formats in that same buffer, so a session that mixed them would hand one lane's capsule to the other's parser. `udp-session-handshakes-after-the-first-flow 0` is gated by `a_second_udp_flow_rides_the_first_session`, which opens two targets on one dial and holds the session's `Arc` identical and the stream ids apart, sends one datagram on each, answers the second flow first so the first lane's read sees a frame that is not its own, and sends an early capsule on the first stream while the second lane is opening: `foreign-capsules-handed-to-the-wrong-lane 0` is the same read. What is **not** removed: the first UDP flow still dials; a session older than `POOL_TTL` still pays a handshake; and a UDP or CONNECT-IP session and a TCP session to the same edge are two connections rather than one.


## The rested edge



The pre-flight proves an edge *answers*; it does not prove a tunnel through it *holds*. An exit the edge's own rule refuses opens a CONNECT the edge grants and then ends on arrival, so the `verified`/`stored` edge the dial order puts first is dialed again by every flow. `count_tunnel_end` rests such an edge after `EDGE_REST_STRIKES` quick ends in a row and keeps it out of the order for `EDGE_REST`; a tunnel that stayed up `TUNNEL_STAYED_UP` clears the streak, so a good edge a network change briefly dropped is not punished for ending.

This is a TCP-front behavior: the association that ends is the relayed flow, so `EdgeStrikes` is keyed on the edge's own name and port and consulted once when a flow is dialed (skip rested edges, dial them anyway when every one rests rather than black-hole the flow) and once when its relay returns. The key was a joined `host:port` string, so every lookup allocated one and hashed the joined bytes; it is the two fields the entry already held, and the lookup takes them by reference — `edge-strike-lookup-allocations 0`, gated by `an_edge_strike_lookup_allocates_nothing`, which holds the allocator window over 4096 lookups and reads `0` allocations. The ejection itself is checked by `ferrox-core::foxy::tests` — `count_tunnel_end` and the two-ends-rest / long-tunnel-frees round trip are deterministic there. The consequence that matters, *the next dial reaching a different live edge*, is only observable against the real MASQUE edge, so it belongs to `foxy-relay.yml`, not to a loopback test that cannot stand in for an exit rule. What the flow gains for that is two `Mutex` acquisitions and one walk of a short list per tunnel, off the byte path and unchanged in count when no edge has rested.


## Time

**Measured against the real edge on CI.** `.github/workflows/foxy-relay.yml` downloads 1 MB per carrier (`h1`, `h2`, `h3`, `auto`) on all three runners, with the ubuntu job adding a second exit country, the `http` front, the UDP datagram path and a 10 MB bulk leg. Each leg's seconds split into `proxy open` / `tls` / `first byte` / `transfer tail` so a flow-open cost cannot wear a rate claim. A duration from a machine behind a VPN measures the tunnel, not the lane. Comparisons are recorded in the [benchmark matrix](../benchmarks/matrix.md).

The answer to "which carrier is fastest" is `h2` — the `auto` ladder opens on it. The `h3` rung prices lowest at every size (roughly a third of `h2`'s line rate at 1 MB, a third-to-eighth of it on the 10 MB bulk). Absolute rates are the runner's minute, so the *ordering* is the claim and it is narrow on purpose. On the bulk leg `h2` outruns `h3` after the second-reader removal ([carrier-quic.md](carrier-quic.md) names it).

Uploads are measured by the same A/B harness, on the same edge and the same 16 MiB body. No cell is consistently slower; no cell is a `1.2x` win. The upload row is not a local gate; the runner is the only place a real edge answers.

What the reorder costs, named rather than hidden: an edge whose TCP is filtered pays two refused rungs — the `h1` one cheap (one handshake against an edge that will not speak HTTP/1.1), the `h2` one the rung that used to answer — before the QUIC rung hears of it, on that network and no other. Refusals are not silence, so nothing is cached and the edge is re-asked per flow. `h3` is still the ladder's third rung and still the first carrier a datagram asks (`udp_order()` is `[H3, H2, H1]`), so the datagram walk keeps its own order rather than borrowing `auto`'s.

**The h2 write coalescing is a write count, not a rate.** The writer queues every frame that fits `PLAINTEXT_QUEUE` and flushes once, so a full 65535-byte window drains in two writes instead of four (`h2-write-calls-per-full-window 2`). The coalescing is claimed as fewer writes, not as a rate win; the h2 upload deficit stays open and is not the flush count.

One duration is read locally by design, a shape rather than a line rate: four uplink bytes written while the downlink parks on a 500 ms wait — `a_parked_downlink_leg_does_not_hold_the_uplink_behind_its_wait` on one loopback pair, measuring how long the flow's own mutex makes a first byte after a quiet edge wait, a stall a VPN path cannot be told apart from, which is why a loopback is the only honest place for it. Moving the wait outside the lane lock keeps the uplink moving.

TLS sessions resume: repeated TCP-carrier dials of one edge cache the client config per (trust inputs, ALPN) — rustls resumes only under a pointer-equal verifier, so a config rebuilt per dial would throw the ticket away — checked by `the_second_dial_to_one_edge_resumes` reporting `HandshakeKind::Resumed` on a second dial of one listener.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/foxy.rs, crates/ferrox-app/src/foxy_account.rs, crates/ferrox-app/src/foxy_browser.rs, crates/ferrox-app/src/foxy_catalog.rs, crates/ferrox-app/src/foxy_challenge.rs, crates/ferrox-app/src/foxy_live.rs, crates/ferrox-core/src/foxy/*, scripts/update-firefox-version.py, .github/workflows/update-firefox-version.yml
- symbols: foxy, FoxyOpen, probe_edge_exit
- go: ./transport/internet/masque/...
<!-- scope:end -->
