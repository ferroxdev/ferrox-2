# ShadowTLS

ShadowTLS v1–v3 is a TLS handshake used as camouflage, followed by a record layer that proves the password. Both roles are served.

## Data path

```mermaid
graph TD
    C["client TLS record"] --> P["patch v3 ClientHello<br/>session ID = 28 random + HMAC-SHA1"]
    P --> T["shaped TLS connect<br/>to the handshake edge"]
    T --> H{"v3 authenticated?"}
    H -- no --> R["raw relay<br/>to handshake edge"]
    H -- yes --> X["inner record reader<br/>HMAC + optional XOR"]
    X --> D["detour inbound<br/>raw Trojan or socks/http handler in-process<br/>(loopback fallback)"]
    D --> Y["inner record writer<br/>HMAC chain"]
    Y --> C
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-connect | UNBLESSED | scripts/count-ops.sh |
| payload-copies-per-record | UNBLESSED | scripts/count-ops.sh |
| relay-buffer-allocations-per-pump | 0 | ferrox-app-shadowtls::math_order11_frame_cost::the_relay_pump_reuses_its_thread_buffer |
| relay-window-allocations-per-raw-relay | 0 | ferrox-app-shadowtls::math_order11_frame_cost::the_raw_relay_takes_the_pooled_window |
| nanoseconds-per-record | UNBLESSED | .github/workflows/bench.yml |
<!-- counts:end -->

2 hot-path quantities gated at exactly 0; 4 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `shadowtls` (protocol, implemented): versions 1–3 both roles, wildcard_sni, strict_mode, handshake detour, listener detour; the outbound is a transport hop and does not carry UDP.

## Security, stability and explainability improvements

- Zero on the measured path: `relay-buffer-allocations-per-pump` = 0 (checker: `ferrox-app-shadowtls::math_order11_frame_cost::the_relay_pump_reuses_its_thread_buffer`).
- Zero on the measured path: `relay-window-allocations-per-raw-relay` = 0 (checker: `ferrox-app-shadowtls::math_order11_frame_cost::the_raw_relay_takes_the_pooled_window`).

## Post-quantum (and when RSA is solved)

The handshake is TLS 1.3: X25519 key exchange and any RSA/ECDSA certificates fall to Shor, so recorded handshakes must be treated as forgeable by a future quantum adversary. AEAD session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the TLS layer; this method's wire does not change.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `relay-buffer-allocations-per-pump` = 0, `relay-window-allocations-per-raw-relay` = 0.

## Versions



- **v1** dials a TLS 1.2-shaped handshake, then relays raw records. The server forwards the client's records until it sees ChangeCipherSpec followed by the first post-CCS record, then hands both sockets to the shared descriptor relay so the bulk copy splices where the platform has it.
- **v2** hashes every server-to-client handshake byte with `HMAC-SHA1(password)`. The client prefixes its first application record with the first eight bytes of that hash; the server accepts the current or previous snapshot because the client may not have read a late ticket, and falls back to the handshake edge after a third unmatched application record. The client offers no `psk_modes`, so a TLS 1.3 cover sends no ticket to deliver late, and the server-side snapshot is the fallback. Post-handshake payloads stay wrapped in TLS application-data records; the reader strips the 5-byte header and reads the payload straight into the caller's buffer, with no frame copy.
- **v3** puts 28 random bytes and a 4-byte `HMAC-SHA1(password)` over the ClientHello (with the last four session-ID bytes zeroed) into a 32-byte session ID. The server verifies that value against `users`, extracts SNI, and chooses `handshake_for_server_name` or the default handshake. During the handshake, server application records are `4-byte HMAC || XOR(payload)`, seeded by `password || serverRandom`; the XOR key is `SHA256(password || serverRandom)`. After the handshake, both directions carry `4-byte HMAC || payload`, the client-to-server chain is seeded with `b"C"`, the server-to-client chain with `b"S"`, and each chain includes the payload and its tag. The client ignores one early record that matches the bare-`serverRandom` chain, which is `hmacIgnore`.
- **strict mode** refuses a non-TLS-1.3 ServerHello for v3 and falls back to raw relay. Without strict mode, v3 continues over TLS 1.2. An invalid client authentication, a missing ServerHello random, or a strict refusal relays raw bytes to the configured handshake edge.
- **wildcard SNI** is `off`, `authed` or `all`. `authed` uses the client's SNI for the handshake edge only after authentication; `all` also uses it for the unauthenticated fallback; `off` always uses the configured handshake server.


## What was removed



ShadowTLS is new here, so there is no earlier ShadowTLS path to remove. Against sing-box's `protocol/shadowtls/` and the pinned `sing-shadowtls` module, this is a rewrite: one `Reader`/`Writer` pair carries both roles, the TLS handshake is the existing shaped client instead of a second TLS stack, and the v3 ClientHello is patched in the record already being written instead of rebuilt as a second hello. The v2 snapshot is the counter the hash reader already keeps, not a reconstructed test value. The inner relay reuses the same record codec for client and server. On the server a raw Trojan or `socks`/`http`/`mixed` detour is served in-process for v1, v2 and v3: the raw v1 stream or the decoded v2/v3 stream is handed to the detour's handler directly, so a flow skips the loopback TCP hop and the detour listener's accept thread, and `serve_socks` sniffs the first byte through a decoded `peek` rather than the tunnel framing; any detour this tree does not build in process keeps the loopback dial. As a `dialerProxy` the outbound returns the plaintext stream directly (`dial_stream`) for every version: v2/v3 hand back the codec stream, and v1 hands back the raw tunnel socket when no prefix is waiting or the prefixed pass-through codec when it is, so the client relay writes straight onto the tunnel instead of going through a loopback pipe and a second relay stage. The read leg hands each v3 frame's payload slice straight to the destination through the same `pump_to` the inbound serves, charging the meter the bytes it moves rather than copying them through the relay window; the v2 decode lane reads up to four records into one read buffer and offers their payload spans in one vectored write (`a_v2_lane_step_reads_several_records_and_relays_them`, `a_v2_lane_step_resumes_a_peeked_record_without_losing_payload`), while v1 keeps the generic relay buffer. When a v2 or v3 codec is unmasked and a lane worker can start, both legs run on a dedicated codec lane pool rather than a thread pair: the v3 decode lane reads ahead a 64 KiB block of up to four full-size records into one buffer, verifies every complete record it holds, and hands up to eight payload slices at a time to one vectored write — one read for the block's records and one write per eight records instead of a header and body read per record and one write per record (`a_lane_step_reads_several_records_into_one_buffer_and_relays_them`, `a_lane_step_flushes_payloads_before_a_terminal_record`), with a partial write resuming the same spans; the v3 encode lane frames up to eight records ahead and writes their headers and the caller's payload slices in one `writev`, so a 128 KiB encode batch is one socket call rather than eight, and a partial write resumes the prepared records across calls (`a_batched_v3_write_keeps_the_record_chain_intact`, `a_partial_batch_write_resumes_every_prepared_record`). Both lanes park on their descriptors between bursts, so a detour held open costs pool workers instead of two threads per flow. The codec's lanes are sized apart from the plain relay's, two workers per core floored at eight and capped at sixteen, so a wide download parks its extra lanes on the reaper without queueing behind a VLESS relay or opening a thread per leg. The listener's accept loop hands each accepted connection to a per-inbound bounded setup pool, so a burst runs handshakes on a small worker set instead of one OS thread per connection and a handshake that dials an in-process cover cannot wait on the shared lanes that answer it (`setup_lanes_run_apart_from_the_shared_setup_pool`). A masked codec, v1, or a host whose worker cannot start keeps the blocking pair-thread copy above.

The record reader reuses one frame buffer across records and defines only newly allocated room through `init_room`, so a reused frame is not zero-filled again before each record's header and body arrive; `read_frame_into_reuses_the_frame_buffer` asserts the pointer and capacity hold over two frames, and `ferrox_core::read::tests::a_reused_tail_keeps_its_allocation_and_stays_zeroed` holds the initialized tail and its zeroes across a reuse. A partial read now keeps the rest of the record in that frame instead of copying it to a second vector; `a_partial_read_keeps_the_frame_instead_of_copying_it` holds the allocation count at zero and the frame's pointer and capacity steady. The `Tap` reuses its output buffer, the relay loops reuse a local frame, and the relay pump and both raw relay loops take a 64 KiB window from the shared relay pool and return it on drop, so a warm pool allocates nothing (`the_relay_pump_reuses_its_thread_buffer`, `the_raw_relay_takes_the_pooled_window`) and a full window is one `read` and one `write_all` instead of four. The v3 HMAC-SHA1 runs on the `sha1` crate's runtime SHA-NI backend instead of ring's portable SHA-1, and the matrix cell is the checker that it is cheaper. The v3 reader and `Tap` advance the HMAC context once and tag it, instead of cloning the context and hashing the same payload twice; a mismatch abandons the reader, so the advancing context leaves nothing to undo. A v3 unmasked writer gathers up to eight records' headers and tags with the caller's payload slices in one `writev`, so a block of records no longer burns one write syscall per 16 KiB record and the payload is never copied into a staging vector; an unmasked v2 writer uses the same batch, its first record carrying the eight-byte handshake digest and later records only their five-byte headers; `a_full_record_write_does_not_stage_the_payload` holds the allocation count, scratch capacity and pending capacity over a full record, and `a_partial_batch_write_resumes_every_prepared_record` holds the resumed header and body counts. A masked writer still stages the whole record, because its chain answers one gathered part at a time. A v2 reader reads the payload straight into the caller's buffer; `v2_reads_the_payload_straight_into_the_caller` holds the frame buffer empty. A v3 reader relay hands its frame's payload slice to the sink, so the payload is not copied through a second buffer; `v3_pump_writes_the_payload_from_the_frame_without_copying_it` asserts the written pointer lies inside the frame. A v1 flow hands both sockets to the shared descriptor relay once the handshake reaches ChangeCipherSpec, so its bulk copy uses the same splice as a VLESS relay. The v3 upstream reader reads the header and the tag gap before the body, so the body lands at its final offset and the old four-byte shift copy is gone.


## Time

No CI benchmark has measured ShadowTLS, so `nanoseconds-per-record` is `UNBLESSED` and no local duration is quoted.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/shadowtls.rs
- symbols: shadowtls
- scenarios: shadowtls
<!-- scope:end -->
