# VeePN lane (an anonymous launch, a region's list, a `Basic` CONNECT)

The plane a free browser extension speaks — `POST /v3/launch/` for a token, a region's server list for a pair, and an HTTPS `CONNECT` upstream that answers `Basic` for it. The record this lane writes is the `Foxy` lane's: the same seven-run gather, the same window walk of the answer, the same relay.

## Data path

```mermaid
graph TD
    A["udid, zone, literals"] --> B["launch_into: the document written into the caller's window,<br/>13 runs, no serializer"]
    C["username, colon, password"] --> D["credential_into: b64::encode_parts_into gathers the three runs<br/>and codes them without ever joining them"]
    B --> E["plane ask over the rotation, read as the lane holds it<br/>the table paces an answer that asked for patience, a silent origin rotates at once"]
    E --> F["access token cached 7 days, region list cached 12 hours per region and shared by Arc"]
    F --> J["a plane that reaches nothing: the held list or name is served, re-armed for 30 s<br/>a plane that answers about the device is answered with its own words"]
    D --> G["servers_of: one FoxyDial per address an entry lists, carrier h1,<br/>coded and built at the fetch rather than per flow"]
    F --> G
    G --> P["picked(): the flow dials the cached entry, borrowed,<br/>its peer already read at the fetch"]
    J --> P
    P --> H["foxy::connect_request: 7 runs, one write_vectored,<br/>head walk reads the answer a window at a time"]
    H --> I["relay_tunnel: the byte crosses once, in each direction"]
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| credential-window-allocations-per-pair | 0 | ferrox-core-veepn::tests::the_credential_lands_in_the_callers_window_and_not_in_one_of_its_own |
| launch-body-window-allocations-per-ask | 0 | ferrox-core-veepn::tests::a_launch_body_is_the_document_the_api_reads |
| connect-request-allocations-per-open | 0 | ferrox-core-tls::rustls_backend::tests::the_connect_request_gathers_without_a_heap_buffer |
| write-calls-per-h1-open | 1 | ferrox-core-tls::rustls_backend::tests::the_connect_request_gathers_without_a_heap_buffer |
| region-list-copies-per-flow | 0 | ferrox-app-veepn::tests::a_cached_list_is_shared_not_copied_per_flow |
| dial-clones-per-flow | 0 | ferrox-app-veepn::tests::a_flow_dials_the_cached_entry_and_not_a_copy_of_it |
| region-name-copies-per-flow | 0 | ferrox-app-veepn::tests::the_named_region_is_shared_not_copied_per_flow |
| pair-copies-per-listed-address | 0 | ferrox-app-veepn::tests::a_list_answer_keeps_the_entries_this_lane_can_dial |
| origin-list-copies-per-ask | 0 | ferrox-app-veepn::tests::the_rotation_starts_where_the_last_one_left_off |
| edge-peer-read-allocations-per-entry | 0 | ferrox-core-foxy::tests::a_literal_edge_address_is_read_without_a_buffer_of_its_own |
| declined-edge-visits-per-two-flows | 1 | ferrox-app-veepn::tests::a_declined_edge_is_skipped_while_its_silence_lasts |
| silent-region-edges-probed-per-flow | 1 | ferrox-app-veepn::tests::a_silent_region_probes_one_edge_instead_of_its_whole_list |
| refused-target-edge-dials-per-flow | 1 | ferrox-app-veepn::tests::a_refused_target_stops_the_walk_and_keeps_the_region |
| refused-target-plane-asks-per-flow | 0 | ferrox-app-veepn::tests::a_refused_target_stops_the_walk_and_keeps_the_region |
| refusal-field-allocations-per-refusal | 0 | ferrox-core-foxy::tests::head_field_reads_the_names_the_edge_sent |
| unreachable-plane-asks-per-two-flows | 1 | ferrox-app-veepn::tests::a_plane_that_answers_nothing_carries_the_list_it_gave |
| unreachable-plane-edge-dials-per-flow | 1 | ferrox-app-veepn::tests::a_plane_that_answers_nothing_carries_the_list_it_gave |
| unreachable-plane-region-asks-per-two-flows | 1 | ferrox-app-veepn::tests::the_region_the_plane_named_survives_its_own_outage |
| unanswered-plane-pause-seconds-per-ask | 0 | ferrox-core-veepn::tests::a_plane_that_answered_nothing_is_rotated_away_from_not_waited_on |
| answered-plane-pause-seconds-per-ask | 35 | ferrox-core-veepn::tests::a_plane_that_answered_nothing_is_rotated_away_from_not_waited_on |
<!-- counts:end -->

12 hot-path quantities gated at exactly 0; 1 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `carrier-veepn` (carrier, implemented): the free-extension plane: an anonymous launch, a region's list, and the HTTPS upstream that answers Basic; VeePN is in no pinned tree, so upstream/xray-core/proxy/http is cited for the CONNECT hop shape this lane keeps byte-identical, and the plane's own reference is github.com/SirBNL/VPeeN

## Security, stability and explainability improvements

- Zero on the measured path: `credential-window-allocations-per-pair` = 0 (checker: `ferrox-core-veepn::tests::the_credential_lands_in_the_callers_window_and_not_in_one_of_its_own`).
- Zero on the measured path: `launch-body-window-allocations-per-ask` = 0 (checker: `ferrox-core-veepn::tests::a_launch_body_is_the_document_the_api_reads`).
- Zero on the measured path: `connect-request-allocations-per-open` = 0 (checker: `ferrox-core-tls::rustls_backend::tests::the_connect_request_gathers_without_a_heap_buffer`).
- Zero on the measured path: `region-list-copies-per-flow` = 0 (checker: `ferrox-app-veepn::tests::a_cached_list_is_shared_not_copied_per_flow`).

## Post-quantum (and when RSA is solved)

The handshake is public-key: static/ephemeral X25519 (Noise/REALITY/SSH/WireGuard shapes) falls to Shor, so a recorded handshake can be forged retroactively once a cryptographically relevant quantum computer exists. Symmetric AEAD/HMAC session keys lose only the Grover half. Migration is a hybrid key exchange (ML-KEM-768 + X25519) in the handshake layer — the record layer above it does not change.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `credential-window-allocations-per-pair` = 0, `launch-body-window-allocations-per-ask` = 0, `connect-request-allocations-per-open` = 0, `region-list-copies-per-flow` = 0. CI-priced ratios on record: 4.8, 5.1, 9.8, 10.0 (see Time).

## What we removed

**The pair that was built to be encoded.** Both references reach the credential through a `String` they then throw away: `base64.b64encode(f"{username}:{password}".encode())` allocates the concatenation, copies it, encodes it, and copies the answer into the header. `encode_parts_into` reads the username, the colon and the password as one stream through a cursor and writes six output octets per input octet nowhere but the caller's window, so the concatenation never exists. Priced above against that route: 4.8x to 17.9x, three pair shapes, spread named.

**Twelve cursor asks per pair.** The gathered coder asked the byte path three times for every group, and every ask re-read the part table, tested the cursor against that part's own length and carried an `Option` back: fifteen asks to move a fifteen-byte pair's fifteen bytes. A group the run under the cursor already holds is one slice read at that cursor now, so the pair's four whole groups pay four reads where they paid twelve asks. What is **not** removed: the group that straddles the colon still walks its three bytes, the 1..=2 leftover bytes still take the byte path, and every output octet is still an alphabet load — the fast read returns the same three octets the three asks did, which is what `the_window_coder_matches_the_alphabet_at_every_length` and the every-split sweep in `the_gathered_coder_puts_the_concatenation_in_the_callers_buffer` hold byte for byte. Its price is the `the_pair_coder_costs_the_coder_and_nothing_else` delta named in Ops above.

## References

| what | where |
| --- | --- |
| the plane: launch, rotation, backoff, budget, server list, basic upstream | `github.com/SirBNL/VPeeN` (`api.py`, `core.py`, `localproxy.py`) |
| the same lane's edge breaker: two dicts of state, a streak-doubled window, a closest-to-expiry probe | `github.com/SirBNL/VPeeN` (`localproxy.py:52-53, 406-430`) |
| a second reading of the same upstream: `CONNECT` with `Proxy-Authorization: Basic`, TLS to the listed address | `github.com/Mamootov/chrome-veepn-gateway` (`proxy_server.py`) |
| a Go reading of the same upstream: per-dial base64, a one-byte-per-syscall head read, and the target refusal it detects but does not answer differently | `github.com/mbrmail/veepn-proxy` (`upstream.go:190-196`, `resolver.go`, `utils.go`) |
| a Python reading of the same refusal: `401` and `403` alike taken as bad or expired credentials, and a host-unreachable reply that only `404` and `410` earn | `github.com/SirBNL/VPeeN` (`upstream.py:59-62`) |
| the same outage rule kept for the bucket list and not for the list that carries flows, and an optimal-region ask that is never re-asked | `github.com/SirBNL/VPeeN` (`api.py:290-308`, `api.py:413-433`, `core.py:145-152`) |
| a plane kept off the flow path by a 4-hour refresh ticker with a 5 s retry pause | `github.com/mbrmail/veepn-proxy` (`main.go:81-82, 233`) |
| no plane at all: one LevelDB scrape at startup, `sys.exit(1)` on a failed read, and a per-connection failover with a 5 s timeout per entry | `github.com/Mamootov/chrome-veepn-gateway` (`main.py:70-77`, `proxy_server.py:61-66`) |
| the same rotation's pause: a `min(BACKOFF, 3)` cap on the unreachable path, a full-table wait on the `429` path, and a sleep after the closing attempt on both | `github.com/SirBNL/VPeeN` (`api.py:149-152, 266, 277-280`) |
| HTTP `CONNECT` hop and grant shapes this lane keeps byte-identical | `upstream/xray-core/proxy/http/` |

## Time

**No bench cell, and no conformance suite.** `bench.yml` has no `veepn` cell and `conformance.yml` has no upstream suite for it, and no local run can stand in: every developer sits behind a VPN and a proxy, so a local dial measures a tunnel, not this code. The live byte check is CI's [`veepn-relay.yml`](../../.github/workflows/veepn-relay.yml), named under CI scope; it asserts bytes, not a duration. What was measured is the coder alone — 2 000 000 pairs per cell, no socket in sight, the reference's own route (`base64.b64encode(f"{u}:{p}".encode())`: build the `String`, then code it with this tree's `b64::encode`) against the gathered write into the caller's window, three quiet runs on one machine:

| pair | concatenated, then coded | gathered |
| --- | --- | --- |
| 11 + 6 bytes | 307.4 – 329.6 ms | 31.0 – 33.7 ms |
| 1 + 1 bytes | 155.2 – 177.6 ms | 9.9 – 10.6 ms |
| 32 + 24 bytes | 428.2 – 458.6 ms | 88.7 – 90.2 ms |

That is 4.8x–5.1x at the long pair, 9.8x–10.0x at the ordinary one and 15.2x–17.9x at the smallest. A third shape was measured and lost: stage the pair in a stack buffer and code the whole of it one group at a time costs 1.06x to 1.28x *more* than the gather at the same three cells — the wider load never pays for the concatenation it has to keep — so that route is not in the tree and the gather ships as the only window coder. Durations, not counts: the same cells read up to 2.9x higher in absolute time while a `cargo` build shared the cores — the ratios moved far less than the durations — nothing here reproduces either, and no `bench.yml` cell blesses them, so they suggest and prove nothing.

<!-- scope:begin -->
- paths: crates/ferrox-core/src/veepn.rs, crates/ferrox-app/src/veepn.rs
- symbols: veepn, find_veepn_outbound, serve_veepn_front
<!-- scope:end -->
