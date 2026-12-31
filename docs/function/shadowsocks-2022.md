# Shadowsocks 2022

SIP022 (`2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305`) on the same relay shape as the AEAD rung: one buffer per relay read, one write per read, seals and opens in place.

## Data path

```mermaid
graph TD
    A["plaintext read, 16 KiB<br/>one read syscall"] --> B["one chunk of 16384 B<br/>max is 65535"]
    B --> C1["seal length, 2 B"]
    C1 --> C2["seal payload, 16384 B"]
    C2 --> E["payload seals in place<br/>copies of payload: 0"]
    E --> F["write_all, one write syscall"]
    F --> G(("wire"))
    H["wire, one windowed read of a batch<br/>lengths served from the window"] --> I["open the length chunk in place"]
    I --> J["a chunk still arriving is not waited for"]
    J --> K["open in place, zero copies"]
    K --> L["one writev of the whole batch<br/>to the target"]
    M["wire datagram AES"] --> N["header block decrypt<br/>session subkey from session id"]
    N --> O["open body in place<br/>no allocation"]
    O --> P["payload is a subslice<br/>after the address"]
    P --> Q(("target"))
    R["wire datagram ChaCha"] --> S["XChaCha open<br/>24-byte nonce"]
    S --> Q
    T["wire datagram, multi"] --> U["one 16 B EIH per hop<br/>pinned to the session"]
    U --> N
    V["wire datagram at relay"] --> W["re-encrypt header<br/>strip 16 B, forward body raw"]
    W --> Q
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| seconds-per-megabyte | UNBLESSED | CI benchmark-matrix.yml (no per-cipher cell) |
| aead-calls-per-chunk | 2 | ferrox-core-shadowsocks2022::tests::every_method_round_trips_a_chunk_and_refuses_a_forged_tag |
| maximum-payload-per-chunk | 65535 | ferrox-core-shadowsocks2022::tests::every_method_round_trips_a_chunk_and_refuses_a_forged_tag |
| write-syscalls-per-16KiB-relay-read | 1 | ferrox-app-shadowsocks2022::tests::one_relay_read_becomes_one_write_and_reads_back_whole |
| client-handshake-write-syscalls | 1 | ferrox-app-shadowsocks2022::tests::a_client_handshake_leaves_in_one_write |
| response-head-segments-before-the-payload | 1 | ferrox-app-shadowsocks2022::tests::the_response_salt_and_fixed_header_leave_in_one_write |
| payload-chunks-per-16KiB-relay-read | 1 | ferrox-app-shadowsocks2022::tests::one_relay_read_becomes_one_write_and_reads_back_whole |
| user-space-copies-per-byte-written | 0 | ferrox-app-shadowsocks2022::tests::one_relay_read_becomes_one_write_and_reads_back_whole |
| user-space-copies-per-byte-read | 0 | ferrox-app-shadowsocks2022::tests::chunks_open_that_seal_sealed_and_reject_damage |
| zero-filled-bytes-per-chunk | 0 | ferrox-app-shadowsocks2022::tests::chunks_open_that_seal_sealed_and_reject_damage |
| chunk-buffer-allocations-per-connection | 1 | ferrox-app-shadowsocks2022::tests::chunks_open_that_seal_sealed_and_reject_damage |
| downlink-stage-bytes-per-connection | 0 | ferrox-app-shadowsocks2022::tests::the_carrier_and_the_window_ask_the_socket_as_one |
| downlink-chunks-per-opened-batch | 8 | ferrox-app-shadowsocks2022::tests::a_bulk_read_serves_every_buffered_chunk |
| target-write-syscalls-per-opened-batch | 1 | ferrox-app-shadowsocks2022::tests::a_bulk_read_serves_every_buffered_chunk |
| reads-spent-waiting-for-an-incomplete-chunk | 0 | ferrox-app-shadowsocks2022::tests::a_batch_never_waits_for_a_chunk_that_has_not_arrived |
| udp-payload-buffers-per-datagram | 0 | ferrox-app-shadowsocks2022::tests::an_opened_payload_is_the_datagrams_own_bytes |
| udp-multi-user-eih-bytes-per-packet | 16 | ferrox-app-shadowsocks2022::tests::udp_multi_user_packs_one_eih_and_opens_with_the_pinned_psk |
| udp-relay-header-bytes-stripped-per-packet | 16 | ferrox-app-shadowsocks2022::tests::udp_relay_strips_one_header_and_still_opens |
| udp-relay-forward-reallocations-after-the-first | 0 | ferrox-app-shadowsocks2022::tests::a_forwarded_datagram_is_written_into_a_buffer_that_stops_growing |
| udp-relay-reply-reallocations-after-the-first | 0 | ferrox-app-shadowsocks2022::tests::a_reply_body_is_opened_into_a_buffer_that_stops_growing |
| udp-relay-forward-block-builds-per-85-datagrams | 2 | ferrox-app-shadowsocks2022::tests::eighty_five_forwarded_datagrams_build_two_block_keys |
| udp-relay-return-body-builds-per-session | 1 | ferrox-app-shadowsocks2022::tests::eighty_five_relayed_replies_build_one_body_key |
| udp-server-reply-client-session-bytes | 8 | ferrox-app-shadowsocks2022::tests::udp_server_replies_are_server_typed_and_stay_with_their_session |
| subkey-heap-buffers-per-connection-aes | 1 | ferrox-core-shadowsocks2022::tests::a_cipher_holds_one_heap_buffer_for_aes_and_none_for_chacha |
| subkey-heap-buffers-per-connection-chacha | 0 | ferrox-core-shadowsocks2022::tests::a_cipher_holds_one_heap_buffer_for_aes_and_none_for_chacha |
| subkey-heap-buffers-per-derivation | 0 | ferrox-core-shadowsocks2022::tests::deriving_a_session_subkey_costs_no_heap_buffer |
| udp-session-body-key-derivations-per-session | 1 | ferrox-app-shadowsocks2022::tests::a_datagram_costs_one_derivation_one_clock_and_one_window |
| udp-monotonic-reads-per-datagram | 1 | ferrox-app-shadowsocks2022::tests::a_datagram_costs_one_derivation_one_clock_and_one_window |
| udp-window-checks-per-datagram | 1 | ferrox-app-shadowsocks2022::tests::a_datagram_costs_one_derivation_one_clock_and_one_window |
| aead-body-opens-per-replayed-datagram | 0 | ferrox-app-shadowsocks2022::tests::a_replayed_datagram_does_not_open_the_body_again |
| udp-user-list-builds-per-list | 1 | ferrox-app-shadowsocks2022::tests::a_multi_user_list_is_hashed_once_and_not_a_datagram |
| entropy-fills-per-85-datagrams | 1 | ferrox-app-shadowsocks2022::tests::eighty_five_chacha_datagrams_cost_one_entropy_fill |
| entropy-fills-per-85-client-datagrams | 1 | ferrox-app-shadowsocks2022::tests::eighty_five_client_chacha_datagrams_cost_one_entropy_fill |
| client-inplace-seal-instructions | 72881 | ferrox_app::shadowsocks2022::seal_cost::client_inplace_probe |
| list-inplace-seal-instructions | 106203 | ferrox_app::shadowsocks2022::seal_cost::list_inplace_probe |
| reply-inplace-seal-instructions | 115118 | ferrox_app::shadowsocks2022::seal_cost::reply_inplace_probe |
| mux-vectored-write-carrier-chunks | 2 | ferrox-app-shadowsocks2022::tests::a_mux_vectored_write_packs_segments_into_full_chunks |
| mux-server-vectored-write-carrier-chunks | 16 | ferrox-app-shadowsocks2022::tests::a_mux_server_vectored_write_seals_each_frame_part |

<!-- counts:end -->

11 hot-path quantities gated at exactly 0; 2 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `shadowsocks-2022` (protocol, partial): 2022-blake3-*, EIH identity, TCP+UDP relay; the client's handshake leaves in three writes, not the one SIP022 §3.1.4 asks for.

## Security, stability and explainability improvements

- Zero on the measured path: `user-space-copies-per-byte-written` = 0 (checker: `ferrox-app-shadowsocks2022::tests::one_relay_read_becomes_one_write_and_reads_back_whole`).
- Zero on the measured path: `user-space-copies-per-byte-read` = 0 (checker: `ferrox-app-shadowsocks2022::tests::chunks_open_that_seal_sealed_and_reject_damage`).
- Zero on the measured path: `udp-relay-forward-reallocations-after-the-first` = 0 (checker: `ferrox-app-shadowsocks2022::tests::a_forwarded_datagram_is_written_into_a_buffer_that_stops_growing`).

## Post-quantum (and when RSA is solved)

Crypto in play here: AES-256-GCM, AES-128-GCM, ChaCha20-Poly1305, BLAKE3. No public-key handshake and no certificates: authentication and confidentiality are symmetric, so Shor changes nothing here; Grover only halves the effective strength of the AEAD/HMAC keys. When RSA falls, nothing here needs replacement — the carrier/TLS layer migrates underneath it.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `user-space-copies-per-byte-written` = 0, `user-space-copies-per-byte-read` = 0, `udp-relay-forward-reallocations-after-the-first` = 0, `udp-relay-reply-reallocations-after-the-first` = 0.

## What we removed



- **The client handshake's separate writes.** `client_send_handshake` wrote the salt on its own, one write per EIH hop, and the sealed fixed and variable chunks on another. SIP022 §3.1.4 and xray-core's `WriteTCPRequest` stage all of it in one buffer and write once. The handshake builds the salt, EIH chain, fixed chunk and variable chunk in one staging buffer and seals the two chunks where they lie, so a single write carries the whole handshake. `a_client_handshake_leaves_in_one_write` counts the writer calls and parses the bytes back; `client-handshake-write-syscalls 1`. The named cost: the salt and EIH chain are copied into the staging buffer once, and the staging buffer is one allocation per handshake; the header vectors it replaces are gone.
- **A `host:port` string per datagram.** The datagram lane's target was re-serialised into a `host:port` string for the resolver, so every datagram that named a host paid a string the resolver then had to take apart again. The resolver is asked for a host and a port, the way this tree asks on the flow's own dial, and the `host:port` spelling is gone from the tree. Read against the pinned implementations, all of which are in `upstream/` for reading and never copied:

- **A second chunk per 16 KiB read.** The AEAD rung caps at 16383, so a relay read is two chunks and four AEAD calls. The 2022 cap is 65535, so the same read is one chunk and two calls. The wire bytes are the same stream in the same order, only fewer length headers.
- **The MD5 chain and HKDF-SHA1.** The AEAD rung derives the master from the password with one or two MD5s and the subkey with HKDF-SHA1 per direction. The 2022 PSK is base64 or raw at the key length, and the subkey is one `blake3::derive_key` over `PSK || salt`. No chain, no HMAC, one hash.
- **A staging buffer and payload copy on every sealed UDP datagram.** `Datagrams::seal`, `seal_list` and `seal_server` built each datagram in a `Vec`, copying the payload in and then sending that borrowed slice. The in-place forms write the nonce, session block, EIH chain, prefix and address into the pooled headroom before the payload and the tag right after it, so the payload stays where the socket put it. `a_sealed_datagram_is_the_callers_own_buffer` asserts for every method, IPv4 and IPv6, single, multi-user and server reply that the returned slice starts inside the caller's buffer, the buffer's pointer does not move and its capacity stays steady; `an_in_place_seal_matches_the_staged_bytes` asserts the AES client, list and server bytes equal the staged bytes. `the_in_place_seal_costs_no_copy` and its `scripts/method-ops.txt` probe rows price staged against in-place sealing for all three shapes. The named cost: the shared datagram buffer takes `SEAL_ROOM` = 78 bytes of headroom (the longest XChaCha server reply head), so `DATAGRAM_MAX` grows by 27 bytes; a multi-user list whose EIH chain exceeds that room or a caller without enough headroom falls back to the staged seal unchanged.
- **The read-side copy and the per-chunk allocation.** `open_chunk` decrypts the length and the payload inside the caller's `WIRE_MAX` buffer and returns a subslice, the same shape as the AEAD rung. UDP opens inside the caller's datagram and returns a subslice, both for client datagrams and server replies; `an_opened_payload_is_the_datagrams_own_bytes` asserts the pointer lies inside the datagram, so the `opened` buffer and its copy are gone (`udp-payload-buffers-per-datagram 0`).
- **The mux downlink's staging copy.** `MuxReader` opened each batch into its `pending` `Vec` and then copied that buffer into the caller's `Read` buffer, so every reply payload crossed user space twice. The sink writes the caller's buffer first and keeps only the overflow in `pending`; `a_mux_read_that_fits_the_caller_never_stages_the_payload` pins the empty staging capacity and `a_mux_read_fills_the_caller_before_it_keeps_a_remainder` covers a caller buffer shorter than the batch. The named cost: a short read still stages its remainder once.
- **The 2 KiB cap on the request's variable header.** The parser refused a request whose `var_len` exceeded 2048, but SIP022 bounds it only by its `u16` field, and every pinned client folds its first payload into that header after the padding — up to 8 KiB in xray-core-rust. A bulk upload from that client lost its handshake after the fixed chunk, so the peer saw a truncated upload. The header accepts the full `u16` length, reads it once into a buffer sized by the wire, and drains the address and padding out of that same allocation; the fixed chunk reads through a stack array. `a_large_variable_header_is_a_request_not_a_refusal` drives an 8 KiB first write at an AES-128 request, recovers the destination and the early bytes, and measures exactly one allocation for the whole header; the server half is measured by `shadowsocks2022-raw-up-1` and `shadowsocks2022-raw-duplex-8` in the CI matrix.
- **An eager zero-length response head.** The older server shape sent `salt || AEAD(fixed)` with `first_len 0` before reading the target, then every downlink byte in a length-prefixed chunk. xray-core and ferrox clients accepted that shape, but xray-core-rust and zray-core did not: both parse the first payload from the head, and zray-core rejects a zero `first_len` outright. The head leaves with the first downlink read, `salt || AEAD(fixed) || AEAD(first payload)`, matching the pinned xray-core server; `the_response_head_folds_the_first_downlink_chunk` is the witness. The named cost: a target that sends nothing until the client writes still gets its head only when the first downlink byte arrives, which is the reference's lazy shape.
- **A carrier write per mux frame part.** `MuxWriter::write_vectored` sealed every `IoSlice` as its own 2022 chunk, so an eight-frame batch of headers and 8 KiB payloads cost sixteen carrier writes. The client now packs the vectored runs into full 65535-byte chunks before sealing, so that batch is two writes (`mux-vectored-write-carrier-chunks 2`); `a_mux_vectored_write_packs_segments_into_full_chunks` counts the carrier writes and reads the exact plaintext back through `MuxReader`. The server seals each vectored frame part as its own chunk (`mux-server-vectored-write-carrier-chunks 16`), matching xray-core's mux server so xray-core's mux client reads each 8 KiB payload as one whole buffer instead of splitting payloads across carrier chunks; `a_mux_server_vectored_write_seals_each_frame_part` counts the carrier chunks and reads the batch back. The named cost: the bytes still pass through the writer's staging buffer and a `pending` error is reported on the next call, as on the scalar path.
- **A response head split across carrier frames.** The head went out as three vectored segments, which a socket gathers into one `writev` but a TLS record and a WebSocket frame do not: those carriers write the first segment per call, so xray's client — which reads salt and the fixed header in one `Read` and refuses a short one (SIP022 §3.1.4) — saw 16 or 32 bytes of salt alone and dropped every TLS and WS session at the handshake. The salt and the sealed fixed header share one stack buffer and leave as one segment, with the payload as the second; `the_response_salt_and_fixed_header_leave_in_one_write` models the per-write carrier and asserts the first write is exactly `salt || fixed || tag` at both key lengths (`response-head-segments-before-the-payload 1`), and `shadowsocks2022-tls-raw-down-8`/`shadowsocks2022-ws-down-8` in the CI matrix hold the interop. The named cost: on a plain socket the head and payload are two `writev` segments in one syscall instead of three, so no syscall moves.


## Time

**Not measured.** Wall clock for this method needs the same `ferrox-bench` cipher gate the AEAD rung uses, extended to the three 2022 methods at the same chunk lengths, run on a named CI runner. `benchmark-matrix.yml` times `shadowsocks2022-raw-*` end to end (see [`docs/benchmarks/matrix.md`](../benchmarks/matrix.md)), but that is the lane's throughput, not the codec's per-cipher clock; until the matrix carries a per-cipher 2022 timing cell the time row stays unmeasured. This page quotes no duration. Timing needs a named runner; a number from a laptop behind a VPN measures the tunnel.

<!-- scope:begin -->
- paths: crates/ferrox-core/src/shadowsocks2022.rs, crates/ferrox-app/src/shadowsocks2022.rs
- symbols: shadowsocks2022
- scenarios: shadowsocks2022-raw, shadowsocks2022-tls-raw, shadowsocks2022-ws
- go: ./proxy/shadowsocks_2022/...
<!-- scope:end -->
