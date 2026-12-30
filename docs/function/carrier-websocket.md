# The WebSocket carrier

`ferrox-app`'s WebSocket carrier reads a socket window once: a frame header is 2 bytes, then 0, 2 or 8 bytes of length, then a 4-byte mask, then the payload, and all three header groups and the payload are parsed out of the buffer that one `read` filled rather than costing one syscall per header group and one on the payload.

## Data path

```mermaid
graph TD
    Q["`?ed=N` budget"] --> E["dial: `early_encode_into`,<br/>64 groups into a 256-byte block,<br/>one validated push"]
    E --> RQ["request opened to its own length,<br/>one allocation"]
    RQ --> S["socket"]
    S --> R["one read, up to 32 KiB,<br/>into `have`"]
    R --> P["parse the header out of `have`<br/>2 + 0|2|8 + 0|4 bytes, no syscall"]
    P --> M{"masked?"}
    M -- yes --> U["unmask in place,<br/>32-byte ymm or 16-byte xmm per pass"]
    M -- no --> D["payload is already in `have`"]
    U --> D
    D --> C["`Read` path: copy out to the caller<br/>1 copy per byte"]
    D --> RW["relay path: spans into `have`<br/>0 copies, a vectored write per batch<br/>(one `writev` when it takes the whole list)"]
    C --> L["proxy above"]
    RW --> L
    L --> W1{"masked?"}
    W1 -- no --> V1["writev: head + payload<br/>1 syscall, 0 copies"]
    W1 -- yes --> V2["copy-and-mask into a thread-local frame,<br/>one ladder pass, 1 syscall"]
    S4["accept: one kept head read, one `from_utf8`,<br/>key and subprotocol read once"] --> ED["`early_decode`: four table loads<br/>per group into one buffer"]
    ED --> HP["the bytes behind the head<br/>stay the reader's `have`"]
    HP --> R
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| read-syscalls-per-64-frames | 1 | ferrox-app-ws::tests::a_read_covers_a_window_not_one_frame_header |
| read-ahead-window-bytes | 32768 | ferrox-app-ws::tests::a_read_covers_a_window_not_one_frame_header |
| write-syscalls-per-frame | 1 | ferrox-app-ws::tests::frames_round_trip_masked_and_plain |
| user-space-copies-per-byte-unmasked-write | 0 | ferrox-app-ws::tests::frames_round_trip_masked_and_plain |
| user-space-copies-per-byte-masked-write | 1 | ferrox-app-ws::tests::frames_round_trip_masked_and_plain |
| user-space-copies-per-byte-read | 1 | ferrox-app-ws::tests::a_read_covers_a_window_not_one_frame_header |
| relay-window-copies-per-byte | 0 | ferrox-app-ws::tests::the_relay_window_is_the_readers_own_buffer |
| relay-window-max-bytes | 65536 | ferrox-app-ws::tests::a_frame_larger_than_the_relay_window_keeps_its_remainder |
| read-calls-per-two-buffered-frames | 1 | ferrox-app-ws::tests::two_buffered_frames_leave_in_one_read |
| relay-window-messages-per-handoff | 3 | ferrox-app-ws::tests::small_frames_fill_one_window |
| transport-reads-after-a-ready-message | 0 | ferrox-app-ws::tests::a_partial_next_frame_does_not_hold_the_ready_message |
| request-buffer-reallocations-per-dial | 0 | ferrox-app-ws::tests::the_request_is_sized_for_its_bytes |
| response-buffer-reallocations-per-accept | 0 | ferrox-app-ws::tests::the_101_is_the_key_and_the_echoed_subprotocol |
| early-data-copies-of-the-pipelined-bytes | 0 | ferrox-app-ws::tests::the_pipelined_prefix_is_the_readers_own_buffer |
| head-tail-read-syscalls | 0 | ferrox-app-ws::tests::a_frame_that_rode_in_with_the_head_costs_no_syscall |
| head-tail-allocations | 0 | ferrox-app-ws::tests::the_record_head_hands_over_the_buffer_it_filled |
| early-data-encode-allocations-per-line | 0 | ferrox-bench-gate-8 |
| early-data-encode-buffers-grown-per-2048-byte-line | 0 | ferrox-core-transport::tests::the_early_data_line_costs_the_encode_and_nothing_else |
| accept-key-allocations-per-connection | 0 | ferrox-app-ws::tests::the_keys_are_not_allocated |
| fresh-key-allocations-per-dial | 0 | ferrox-app-ws::tests::the_keys_are_not_allocated |
| pinned-threads-per-silent-vless-request | 0 | ferrox-app-proxy::tests::a_silent_peer_cannot_pin_a_ws_handshake |
| pinned-threads-per-silent-vmess-request | 0 | ferrox-app-vmess::tests::a_silent_peer_cannot_pin_a_ws_vmess_request |
| entropy-fills-per-128-dials | 1 | ferrox-app-ws::tests::a_hundred_and_twenty_eight_dials_cost_one_entropy_fill |
| entropy-fills-per-1000-dials | 8 | ferrox-app-ws::tests::a_thousand_dials_cost_eight_entropy_fills |

<!-- counts:end -->

14 hot-path quantities gated at exactly 0; 1 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `carrier-websocket` (carrier, implemented): early data both roles; method strings vless-ws, vless-ws-tls.

## Security, stability and explainability improvements

- Zero on the measured path: `user-space-copies-per-byte-unmasked-write` = 0 (checker: `ferrox-app-ws::tests::frames_round_trip_masked_and_plain`).
- Zero on the measured path: `relay-window-copies-per-byte` = 0 (checker: `ferrox-app-ws::tests::the_relay_window_is_the_readers_own_buffer`).
- Zero on the measured path: `request-buffer-reallocations-per-dial` = 0 (checker: `ferrox-app-ws::tests::the_request_is_sized_for_its_bytes`).
- Bounded: `relay-window-max-bytes` = 65536 (checker: `ferrox-app-ws::tests::a_frame_larger_than_the_relay_window_keeps_its_remainder`).

## Post-quantum (and when RSA is solved)

The handshake is TLS 1.3: X25519 key exchange and any RSA/ECDSA certificates fall to Shor, so recorded handshakes must be treated as forgeable by a future quantum adversary. AEAD session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the TLS layer; this method's wire does not change.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `user-space-copies-per-byte-unmasked-write` = 0, `relay-window-copies-per-byte` = 0, `request-buffer-reallocations-per-dial` = 0, `response-buffer-reallocations-per-accept` = 0. The pinned comparisons and current timing cells live in [`docs/benchmarks/matrix.md`](../benchmarks/matrix.md); the matrix workflow is the only timing gate.

## Request headers



A dial writes the configured `wsSettings.headers` and, where the config names none of them, the reference's masked Chrome set: `User-Agent`, `Accept`, `Accept-Language`, `Cache-Control`, `DNT`, `Pragma`, `Sec-CH-UA*` and `Sec-Fetch-*` for the `ws` variant. `crate::headers::masked` owns the merge: a configured name replaces its default, a `User-Agent` naming `chrome`, `firefox`, `safari`, `edge`, `curl` or `golang` selects a mask rather than sending the literal, and the handshake's own names (`Host`, `Connection`, `Upgrade`, `Sec-WebSocket-Key`, `Sec-WebSocket-Version`) stay the builder's. `outbound_carrier` takes `Host` from the header map before `wsSettings.host`, the TLS server name and the dialled address, in that order, and `ws::tests::a_configured_header_reaches_the_handshake` holds a configured `X-Custom` and the default UA on the wire. `heartbeatPeriod` starts a timer on the shared writer that writes an `OP_PING` every period seconds and stops when the session closes or the control write fails; `ws::tests::a_configured_heartbeat_writes_a_ping_on_an_idle_session` reads that frame after one second of silence. The bytes are the reference's names and values, not a second spelling.


## Kept head



The handshake read does not `peek` for `\r\n\r\n`, prove the head there, and re-read exactly those octets so the frame behind the delimiter stays in the socket; that shape crossed a head of `H` octets through user space twice and cost two read-family calls per round of a dribbled head. `proxy::read_http_head_kept` reads once into the buffer it hands back and returns the offset where the head ends, so the head crosses once and a round costs one call — and the frame that rode in with the head is already the reader's own `have`, `at` that offset, because `split_halves` takes the cursor instead of being handed an empty buffer. `ws::tests::a_frame_that_rode_in_with_the_head_costs_no_syscall` drives that shape from an in-memory buffer: two frames delivered with `reads()` still `0`, the buffer's base and capacity unchanged; a wrong cursor fails the bytes, a re-read fails the counter. The halves that cannot peek take the same shape: `proxy::read_exact_head` *is* that loop, so `accept_split` and `connect_split` hand `split_halves` the buffer the read filled with `at` past the head instead of a `split_off`'d tail, which was a second allocation that copied the riding bytes out of the buffer they arrived in (`head-tail-allocations 0`). `ws::tests::the_record_head_hands_over_the_buffer_it_filled` watches the handover: `have` is as long as the head plus the frame, and the frame's base is the buffer's base plus the cursor — a tail of its own moves it.

What is *not* removed: `proxy::read_http_head` still answers the `http` front, whose prefix has one buffer and nowhere else to go, and the Shadowsocks rung, which waits inside a `peek` for the first byte of a request packet and must not take it.


## The poll it hands back



A relay lane owns the socket's poll quantum, so a read that comes back empty-handed is the lane's turn to move another flow, not an invitation to wait again. The VMess opening request runs under the same arm: `under_handshake` gives the frame reader the socket's poll and its own wall clock, so a peer that completes the `101` and sends no request ends at the handshake budget instead of pinning the carrier thread, and a well-formed request still decodes byte-for-byte. `WsReader` keeps a half-parsed frame at the cursor and returns the timeout: `frame` does not move the cursor until the whole frame is in `have`, so the next step resumes on the same frame. `assembling` only records that a fragmented message is open: `message` hands each complete fragment's payload over as it lands, and `compact` drops the delivered prefix even while the message is open, so a peer that never sends FIN costs one frame rather than the sum of its fragments. A handshake still in flight waits to its own deadline, and a spent clock is a hard end rather than a timeout `read_exact` would retry forever. The socket-read count per frame is unchanged; what moves is the number of `read_window` returns — one per window instead of one per message — and, with it, the lane steps and the relay writes behind them. A peer that sends only empty data frames cannot hold the lane inside a window either: sixteen of them add no span and no room, so the window returns empty-handed and the lane gets its turn, with the frames' bytes (there are none) and the bytes behind them still in order (`ws::tests::a_run_of_empty_frames_hands_the_lane_back`). Witnessed by `proxy::tests::production_tls_first_ws_matches_the_seam`, and the frame-atomic parse is the one `ws::tests::frames_round_trip_masked_and_plain` drives. A control frame buffered behind ready data is left for the next call, so a reply cannot hold a completed message behind the shared write lock, and that next call unmasks the control payload before echoing it once — `ws::tests::ready_data_leaves_before_a_buffered_ping_reply` drives the ping and the resumed fragments.


## What we removed



- **A heap buffer for each of the two keys.** The accept key is twenty-eight bytes of base64 and the fresh key is twenty-four, and both lived on the heap: the server paid one allocation per connection to echo the accept, and the client paid one to compare it. Both are stack arrays now, coded by `b64::encode_parts_into` into the caller's own window, and the `101` and the `check_response` comparison are cut around bytes, so the accept goes out and comes back without a walk. The counting allocator is the witness: `the_keys_are_not_allocated` holds both at zero allocations. What did not move: the bytes on the wire — the RFC's example is the same accept, and the request's own key is walked once into the head's `String`, twenty-four bytes once a dial, because the early-data line is written into that `String` and the request's head is its buffer.
### The handshake that carries the `?ed=N` budget

- **Three passes over the whole head per accepted connection, and a fourth to echo a header that had already been read.** `check_request` read the request line, `Sec-WebSocket-Key` and `Sec-WebSocket-Protocol` through three functions that each ran `from_utf8` over the entire head — up to `HEAD_LIMIT`, 16 KiB — and then `accept` and `accept_split` each looked the subprotocol up a *second* time to write it back into the `101`. The references each hold the head as text once and take every field off it: Xray's `ServeHTTP` reads `request.URL.Path` and one `request.Header.Get` off the `*http.Request` `net/http` built (`hub.go:47`, `hub.go:55`) and hands the *raw* offered string to `Upgrade` (`hub.go:58`); sing-box's handler reads `request.URL` and `request.Header` off the parsed request and hands the decoded bytes to `bufio.NewCachedConn` as a buffer ahead of the connection (`v2raywebsocket/server.go:87`, `:107`); Zray-Core's `read_head` finds the delimiter in one pass, converts the head to text **once** and takes the key and the subprotocol off that string (`zero-transport/src/ws/stream.rs:351-372`). One `from_utf8` buys the whole handshake: `proxy::request_path_in` and `proxy::header_value_in` take the validated `&str`, `header_value` and `request_path` delegate to them, and `check_request` hands the offered subprotocol back in `Upgrade` so the `101` echoes the slice the first read found. The two header lookups walked the head twice; `header_values_in` takes both names in one line walk and stops once both are found, with `header_value_in` the one-name case. `the_two_field_walk_is_two_lookups_at_every_head` holds the one walk to the old two scans, and `ops.yml` prices the instruction count. The bytes are pinned by `the_101_is_the_key_and_the_echoed_subprotocol`; `the_head_was_validated_three_times_over` is the old-path mirror over the same 64 rounds.
- **A second scan for a delimiter the head reader had already stopped at.** The `Connection` path's `read_head` peeks until `head.ends_with("\r\n\r\n")` and reads exactly up to that offset, so `head[head.len() - 4..]` is the whole tail and `head[head.len()..]` is always empty — the `foxy::head_end` scan the client ran over the head to find that offset, a full SWAR pass over up to 16 KiB, bought an empty `Vec`. The bytes behind the `101` are whatever the socket still holds, so `connect` splits with nothing behind it. The `read_exact_head` half (xhttp, httpUpgrade, the halves that cannot peek) still needs the offset, because there the read is not bounded by the delimiter.
- **A copy of every pipelined byte, and a realloc with it.** `accept_split` held the decoded early data in a `Vec` sized exactly for the digits, then `early.extend_from_slice(&prefix)` copied the pipelined frame behind the head into it — a realloc that copied the decoded bytes again and the prefix once more. Xray wraps the decoded `ed` in a `bytes.Reader` and reads the frames after it, which is the same two sources and no merge; Zray's server keeps the bytes behind the head as their own buffer (`early.rs:294`) and hands them forward. Now the prefix *is* the reader's `have` buffer: the reader already delivers `early` before it parses a frame out of `have`, so the two halves are already in the order it reads them. `the_pipelined_prefix_is_the_readers_own_buffer` proves the removal by pointer identity — the reader's base is the base of the `Vec` those bytes were already in — and `the_early_data_lands_before_the_pipelined_frame` pins the order.
- **Two `format!` buffers per handshake.** `format!` opens its `String` from the *literal* parts of the template only, so a request carrying a host, a path and a 24-byte key always reallocated at least once and copied the prefix again; the `?ed=` line then grew it a second time. Both the request and the `101` are pushed into a buffer opened to their own length, six `push_str` calls and no `fmt::Write` in between — Zray-Core's `build_request` is the shape this drops: a `format!` per header line, each one a fresh allocation, plus a `into_bytes()` that copies the whole thing again (`zero-transport/src/ws/handshake.rs:69`). `the_request_is_sized_for_its_bytes` and `the_101_is_the_key_and_the_echoed_subprotocol` assert `capacity() == len()`, which is what "one allocation, no growth" means for a per-call buffer, over the payload lengths that are not a multiple of three (191, 192, 193) and over both sides of the budget.
- **A capacity check and a UTF-8 decision per encoded character.** `early_encode_into` pushed four `char`s per three input bytes, and each `String::push` re-derives `len_utf8`, reloads the length, the capacity and the pointer, and stores one byte. Sixty-four groups land in a 256-byte block — one 4-byte store per group, no branch per character — and one `push_str` carries the block after one validation per 256 characters. The differential against the byte path sweeps every length 0-600 (`the_windowed_load_encodes_the_bytes_the_byte_path_encoded`, covering two block boundaries and a tail), the RFC vectors and the 0-192 round trip are unchanged, and gate 8 holds the shipped encode at zero allocations per line with the counting allocator while the four references' shape stays at two. `ops.yml`'s probe prices the encode against the four-`String::push` body over 16 lines of 2048 bytes.
- **A string the path parse built and threw away.** `EarlyData::split` opened `out` and copied the base and every kept query pair *before* it knew whether an `ed` was there, so `/tunnel`, `/p?ed=` and `/p?ed=&ed=4` — the shapes the rewrite does not fire on, and the common one among them — paid two allocations and two full copies of the path. The first `ed=` decides and the string is built once, only when the rewrite fires, on the same `Go Atoi` arithmetic the 24 oracle vectors pin. **No checker in this tree counts that allocation**: the differential in `early_data_split_matches_go_arithmetic` and the 192-case sweep in `crates/ferrox-core/tests/parsers.rs` see the bytes and not the allocation, so the count of two-to-one is not a row here.
- **A cross-lane packing chain in the aarch64 base64 decoder.** `neon::decode_prefix` took the even and odd sextets through `vuzp1q_u8`/`vuzp2q_u8`, widened them to sixteen and thirty-two bit lanes, shifted, reversed and table-packed each sixteen-byte block. It now selects each output lane's pair with two `vqtbl1q_u8` lookups plus a shift and an or, writing twelve bytes directly, and takes two sixteen-byte blocks per turn. Gate 11's `b64 decode` rows hold the shipped decoder against the scalar pair walk at 12 through 8192 bytes on all four platforms, and `the_one_pass_decoder_is_the_staged_decoder_at_every_input` holds it to `decode_staged` over every prefix and later every byte. What did not move: the bytes and the verdicts.
- **A scalar fallthrough below thirty-two base64 octets.** `b64::decode` gated its SSSE3 block on the AVX2 width, so a 20..=31-octet coding — a 24-octet token or a 28-octet credential — walked only the scalar eight-byte pair loop, while `decode_canonical_into` already entered the same block at sixteen. The gate is now twenty for SSSE3 (a lone sixteen-octet coding is one wide block) and stays thirty-two for AVX2 from `x86::decode_prefix`'s loop; on x86_64 a canonical sixteen-octet coding takes `decode_sixteen`, which decodes its four groups without the pair loop and falls back on any byte outside the alphabet, and the output allocation still reserves the four-byte slack before the first store. `the_wide_block_is_the_scalar_walk_at_every_byte` sweeps every length 16..=32, every fill and every byte at every position against `decode_staged` on both verdict and bytes, and `ops.yml` prices `decode_fast` against the old scalar route in `decode_short_old` (`the_short_block_costs_the_wide_lane`). What did not move: the alphabet, the padding and whitespace verdicts, and the bytes on the wire.


## What is not removed, and where



- **The decoded early data is still a fresh `Vec`.** Xray's server decodes into `ed` and wraps it in a `bytes.NewReader`, and Zray decodes into the `early` field of its stream; both allocate what they return. Folding it into the reader's `have` instead would need the pipelined bytes *prepended*, which is the merge this implementation avoids.
- **The `?ed=` budget is still parsed per configuration**, not per connection — `resolve_ws` and `resolve_httpupgrade` call `EarlyData::split` while the config is read. What the rewrite removes there is the second allocation and the rebuild, not a per-connection cost.
- **The masked-write staging copy itself stays**, fused into the single ladder pass above — the payload still crosses into the frame once — and the aarch64 mask step stays 16 bytes for Zray's published reason.
- **The `Read` path still copies once.** Sealed carried sessions and any relay whose reader is not a `WsReader` go through `Copied`, which reads into a `RelayBuf`; that payload crosses into the relay's buffer once. Only the WS relay moved to the window.
- **A frame is still read whole before its payload is delivered.** `frame` waits for the header and the complete payload (up to `FRAME_LIMIT`, 16 MiB) in `have`; the streaming bound is per fragment, not per byte. A control frame interleaved between fragments is answered on the spot and does not hold the fragments already whole.


## Time

**The carrier.** The carrier is timed end to end rather than in isolation: `.github/workflows/parity.yml` runs `scripts/run-parity.sh` for `upload`, `download` and `full-duplex` across the pinned engines, and `.github/workflows/benchmark-matrix.yml` runs `vless-ws-down-8` in the standard tier on both runners. Both are CI-only because every developer machine is behind a VPN; the current cells and ratios are recorded in [`docs/benchmarks/matrix.md`](../benchmarks/matrix.md). The 8 KiB server frames and the lane step per frame were the throughput deficit, and the window's one handoff per 64 KiB is what closes it. The wide mask pass still has no duration row to ask for: every `vless-ws` cell measures a *download*, where the server writes unmasked frames, so the masked direction never reaches the timer. Its evidence is the instruction count above, which is what `ops.yml` can see.

**The `?ed=` line, in gate 8.** `bench.yml` times the shipped encode against the shape the four implementations have, on both platforms, each row byte-checked before it is timed, at 8, 120, 256 and 2048 bytes, every row gated at 0.95x with zero allocations per encode on this side. Those are ratios against the reference's shape, not against this tree's previous body; `ops.yml` prices the instruction difference against the previous body, and the current ratios live in [`docs/benchmarks/matrix.md`](../benchmarks/matrix.md).

<!-- scope:begin -->
- paths: crates/ferrox-app/src/ws.rs
- symbols: ws, websocket
- scenarios: vless-ws, vless-tls-ws, vmess-tls-ws, trojan-tls-ws
- oracle: ws
- go: ./transport/internet/websocket/...
<!-- scope:end -->
