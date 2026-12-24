# XTLS Vision

Vision is the one framing in this tree that *stops existing*. Once the inner TLS handshake is over, the padding frames stop; command `1` (`end`) leaves the outer TLS session in place and only ends the Vision framing, while command `2` (`direct`) hands the raw socket over. Either way the framing's cost should be zero from that point on — not amortised, not small.

## Data path

```mermaid
graph TD
    W1["inner TLS writes, 8 buffers"] --> W2["frame: uuid once, then<br/>cmd | len | padLen | content | padding"]
    W2 --> W3["observe the record header<br/>filter budget 8 → 0 as it is spent"]
    W3 --> W4{"switched?"}
    W4 -- no --> W5["delivery walk: socket → have → caller<br/>1 copy per byte"]
    W4 -- yes --> W6["raw write straight to the socket<br/>0 further copies"]
    R1["socket read"] --> R2{"framing live?"}
    R2 -- yes --> R3["delivery walk: have → caller<br/>1 copy per byte, bounded by the 16 KiB window"]
    R2 -- no --> R4["read straight into the caller's buffer<br/>0 copies per byte"]
    R3 --> R5["command 1 ends the framing, outer TLS stays<br/>command 2 hands over the raw socket"]
    R4 --> R6(("caller"))
    R5 --> R6
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | 26304 | scripts/count-ops.sh |
| syscalls-per-framed-read | UNBLESSED | scripts/count-ops.sh |
| seconds-per-framed-read | 8.995e-9 | CI bench.yml |
| padding-command-bytes | 5 | ferrox-app-vision::tests::writing_frames_the_payload_and_heads_the_first_with_the_uuid |
| first-frame-uuid-bytes | 16 | ferrox-app-vision::tests::writing_frames_the_payload_and_heads_the_first_with_the_uuid |
| largest-framed-block-bytes | 8171 | ferrox-app-vision::tests::a_bulk_write_frames_every_block_inside_the_bound |
| tls-buffers-inspected-before-the-switch | 8 | ferrox-app-vision::tests::both_directions_spend_the_same_filter_budget |
| feed-bytes-zeroed-per-steady-read | 0 | ferrox-app-vision::tests::a_steady_read_builds_no_feed |
| user-space-copies-per-byte-while-framed | 1 | ferrox-app-vision::tests::the_framing_switch_ends_the_staging |
| user-space-copies-per-byte-after-the-switch | 0 | ferrox-app-vision::tests::the_framing_switch_ends_the_staging |
| user-space-copies-per-byte-written-while-framed | 0 | ferrox-app-vision::tests::the_writer_hands_the_callers_payload_by_pointer |
| uuid-bytes-copied-per-link | 0 | ferrox-app-vision::tests::the_writer_hands_the_uuid_by_pointer_on_the_first_frame |
| framed-staging-buffer-bytes | 16384 | ferrox-app-vision::tests::the_framed_staging_buffers_stay_at_one_record |
| framed-staging-bytes-held-after-the-switch | 0 | ferrox-app-vision::tests::the_framed_staging_buffers_stay_at_one_record |
| parked-prefix-copies-into-the-walk | 0 | ferrox-app-vision::tests::a_preloaded_prefix_is_the_walk_window_without_a_copy |
| command-bytes-validated-per-frame | 1 | ferrox-app-vision::tests::a_frame_validates_its_command_once |
| sealed-write-allocations | 0 | ferrox-core-vless::tests::a_sliced_record_write_allocates_nothing_after_warmup |
| commands-the-validator-accepts | 3 | ferrox-core-vless::tests::the_command_validator_accepts_three_commands |
| seal-open-staging-allocations | 0 | ferrox-bench-gate-2 |
| coalesce-segment-allocations | 0 | ferrox-core-tls::rustls_backend::tests::the_framer_path_coalesces_without_a_heap_buffer |
| vision-read-waits-outside-the-lock | 0 | ferrox-app-proxy::tests::a_vision_read_waits_outside_the_lock |
| driven-session-opens-per-steady-read | 1 | ferrox-app-proxy::tests::a_steady_read_opens_the_session_once |
| shared-state-acquisitions-per-steady-framed-write | 1 | ferrox-app-vision::tests::a_steady_framed_write_takes_the_shared_state_once |
| shared-state-acquisitions-per-spent-direct-read | 0 | ferrox-app-vision::tests::a_spent_direct_read_takes_no_shared_state |
<!-- counts:end -->

11 hot-path quantities gated at exactly 0; 2 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `xtls-vision` (security, implemented): padding commands 0/1/2, 16-byte first frame, NumberOfPacketToFilter 8.

## Security, stability and explainability improvements

- Zero on the measured path: `user-space-copies-per-byte-after-the-switch` = 0 (checker: `ferrox-app-vision::tests::the_framing_switch_ends_the_staging`).
- Zero on the measured path: `user-space-copies-per-byte-written-while-framed` = 0 (checker: `ferrox-app-vision::tests::the_writer_hands_the_callers_payload_by_pointer`).
- Zero on the measured path: `framed-staging-bytes-held-after-the-switch` = 0 (checker: `ferrox-app-vision::tests::the_framed_staging_buffers_stay_at_one_record`).

## Post-quantum (and when RSA is solved)

The handshake is X25519-based (Noise/SSH/REALITY shapes): ephemeral and static ECDH fall to Shor, so recorded handshakes become forgeable and static-key authentication spoofable once a cryptographically relevant quantum computer exists. Symmetric AEAD/HMAC session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the handshake; the record layer above it does not change.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `user-space-copies-per-byte-after-the-switch` = 0, `user-space-copies-per-byte-written-while-framed` = 0, `framed-staging-bytes-held-after-the-switch` = 0, `parked-prefix-copies-into-the-walk` = 0. CI-priced ratios on record: 3.2 (see Time).

## What we removed



- **A parked prefix copied before the walk could see it.** The fallback probe hands the Vision relay the bytes it read past the request header; the relay cloned that prefix for the driven link and `Link::preload` copied it into a `source` buffer, which `fill` copied into the window. `driven_link` now drains the owned prefix into `preload`, which adopts it as the walk's window: no clone, no `source`, no `source_at`, and no copy when the prefix fits the window — `a_preloaded_prefix_is_the_walk_window_without_a_copy` holds `have`'s base at the prefix's own allocation and still reads the prefix frame before the session's remainder. The writer half no longer preallocates a window it never walks. The mux front handed the same probe prefix to `serve_mux_tunnel` raw, so a client that pipelined its first XUDP frame with the request header never crossed the Vision walk; `vision_stream` now takes the prefix and the mux reader starts empty, and `a_pipelined_vision_xudp_frame_reaches_the_mux_reader` is the witness. What was not removed: the prefix was still built from the probe's first read, and a prefix the walk cannot finish before the session must grow the window copies only the leftover into the larger allocation.

- **A client that waited for the answer before it relayed.** `pump_vision_answer` read `[0, 0]` through the session before handing the link to the relay, and an xray-core server withholds that answer until it has downstream bytes to flush it with (`proxy/vless/inbound/inbound.go`), so an upload-only flow never relayed: the pump drained the upload, then parked with no downstream write to wake it. The `Link` reader now strips the answer on the read that first sees it, and the client hands the relay a split link at dial time. `vless_vision_relays_an_upload_a_server_never_answers` never writes `[0, 0]`, asserts the server reads the upload's first frame, and bounds the relay's end at five seconds; `a_client_link_strips_the_answer_before_the_first_frame` holds the strip itself. The bytes on the wire, the framing and the relay's splice did not move; the non-Vision plain-TLS dial still reads its answer eagerly through `pump_tls_answer`.
- **A raw six-byte scan at every offset, and the false switch it could take.** The handshake filter searched each extent for `00 2b 00 02 03 04`, so a version-shaped run in the random, session id or another extension could select Direct; a five-byte bridge carried the pattern across reads. The filter now parses the ServerHello in order — record and handshake headers, version, session id, cipher, compression, extension length, then each extension's type, length and data — and only `supported_versions` (`0x002b`) with exactly `03 04` sets the switch. The parser consumes each extent once, keeps its position across split reads, and stops at the end of the extension list. `a_version_pattern_outside_the_extension_list_is_not_tls13` holds the random field, a TLS 1.2 offer and the real extension to their verdicts, and `the_version_parser_finds_every_cut_of_a_split_hello` feeds the same hello at every cut, including an empty extension list that must not invent the switch. The row that gates this page is **unmoved at 26 304**, and that is the honest reading: the probe runs with the filter spent, so the parser is not in its frame — this is a handshake-time change with no per-byte path in it, and no matrix leg prices it. `every_record_run_answers_as_the_byte_walk_did` still holds the record walk's rewrite over every cut and every single-byte corruption of two records, and `is_record_run` walks one five-byte header and steps the body per record. What was **not** removed: the parser still walks every extension the server sends and still reads the record header once; it still runs only while the eight-buffer budget is live; and it is still linear in the bytes an extent carries — the O(1) parts are the `found` latch and the budget, not a new one. The old word filter's 3.2x claim is gone with the filter, not relocated.
- **A Vision upload that waited out the payload grace, and a raw pump that framed nothing.** The Vision TLS rung wrote its header, then handed the app's first bytes to the same raw `TlsHalf` pump the non-Vision lane uses; an xray server that holds `[0, 0]` until payload therefore saw unframed bytes, and a pump that started before the answer corrupted the Vision stream. The answer wait pumped through the `Link` the relay keeps: the first upload is a Vision frame, the UUID and filter state survive the handoff, and the link goes back to the relay once the answer lands; the pump is gone now, and the answer rides the first relay read instead (above). `vless_vision_pumps_the_upload_before_the_payload_grace_expires` arms a 500 ms grace and a 200 ms server read window, asserts the first 16 bytes the server sees are the UUID, then answers and carries a second upload through the same link; `vless_over_tls_vision_carries_an_echo` holds the framed echo. What did not move: the wire bytes after the switch, the read path, and the relay's splice.
- **The caller window and the frame's end were read again on every frame.** `pump` matched the caller's `Option` per frame to find the room and advanced `dot` twice, once past the header and once past the content and padding, so every bounds check reloaded the cursor and the window length. The caller's length is hoisted once per walk, and `at = dot + 5` / `next = at + content + padding` name the frame's end before the cursor moves. The probe fell from `30848` to `26240` retired instructions — 4,608 fewer, 14.9% — with the frames, commands and bytes unchanged; #161's window-not-gate check then added 64 back, for `26304`. What was not removed: a frame that crosses the window still parks its remaining lengths, and a header split across reads still takes the byte-by-byte arm.


## Time

**The duration is measured; the syscall count is not yet.** `bench.yml` (linux x86_64, run `49233377177`) runs the `#[ignore]d` `vision::tests::the_framed_read_timing` — the same eight-frame walk the ops probe prices, six content bytes and four padding bytes per frame with the filter spent — over `800000` frames and reports **8.995e-9 s per framed read** (9.00 ns). The step publishes the figure and asserts no bound, so the duration is reported, not gated. A syscall count for the framed read stays `UNBLESSED` until an `ops.yml` artefact measures this method; local measurement is unavailable on macOS/aarch64 because Valgrind does not run there, and a duration is a runner's and not a contributor's, so both remain CI-only. `ferrox-bench` runs a Vision allocation gate (`gate_vision_allocs`) over content lengths 0, 1, 64, 1400 and 8171 and refuses any allocation, any allocated byte and any zero-fill. Allocation counts are deterministic and are gated; durations are not. `Link`'s own working set is gated by capacity, not by an allocator window, and the next paragraphs say what that gate sees.

One row on this page names a gate that does not cover it, and it is renamed rather than deleted so the claim stays true: `seal-open-staging-allocations 0` is `ferrox-bench-gate-2`, and gate 2 drives the **stateless** `vless::VisionSeal`/`vless::VisionOpen` pair in `ferrox-core`. That pair is a second, independent implementation of this framing. It shares nothing with `vision::Link` in `ferrox-app` — no `have`, no `out`, no `hat`/`oat`, no `tls.budget` filter, no `read_direct` — and the data path above is `Link` throughout.

**`vision::Link` was the one buffer in this tree sized for a whole relay and paid for whether the relay used it or not.** `Link::new` opened `have` and `out` at `Vec::with_capacity(RELAY_BUFFER)`, 256 KiB each, and `fill` read a full `RELAY_BUFFER` per framed pass — 512 KiB resident per endpoint for the life of the connection, on a window that exists only until the switch. Past the switch neither buffer is touched again: reads go through `read_direct` into the caller's buffer and writes go direct, so the reservation bought nothing after the handshake and was never freed. The window is now `RELAY_SMALL_BUFFER`, 16 KiB, one `rustls` record and the relay's own first read.

What the smaller window changes is the **read granularity of the framed pass**, not the bytes: a handshake larger than one record drains over more `fill`s. That is exactly the case the framing already had to survive — `unpad` carries a frame across reads (`a_frame_split_across_reads_is_reassembled`, and `seeded_splits_read_back_as_whole_content` replays one seeded chunking against whole content) — so the count moved and the output did not. The bulk, which is every byte after the switch, never read through `have` and reads no more or fewer syscalls than before.

The gate is the capacity, held steady: `the_framed_staging_buffers_stay_at_one_record` drains 24 padded frames plus a 40 KiB tail, asserts the bytes round-trip, and asserts `have.capacity()` equals the 16 KiB window rather than the 256 KiB it used to reach — red at 262144 on the old size, green at 16384 on the new one.

The two rows beside the renamed one are properly gated: all three `user-space-copies-per-byte-*` rows name tests under `vision::tests` that really drive `Link`.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/vision.rs
- symbols: vision
- scenarios: vless-vision
- oracle: vision
<!-- scope:end -->
