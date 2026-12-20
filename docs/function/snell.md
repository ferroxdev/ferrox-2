# Snell

Snell v4–v6 is a PSK-authenticated tunnel over TCP. Both roles are served: a `protocol: snell` inbound parses `settings.version`, `settings.psk`, `settings.users[].userkey`, `settings.obfs_mode`, and v6 `settings.mode`; an outbound reads the first `settings.servers` entry, the flat settings, or the sing-box top-level `server`/`server_port` spelling, with `psk`, `userkey`, `reuse`, `obfs_mode`, `obfs_host` and v6 `mode`. Version is required, as sing-box requires it.

## Data path

```mermaid
graph TD
    S["SOCKS / routed flow"] --> R{"reuse and idle session?"}
    R -- yes --> Q["pooled session<br/>CONNECT_V2 + payload"]
    R -- no --> T["TCP dial to the edge<br/>obfs prefix if configured"]
    T --> Q
    Q --> W["record writer<br/>salt once, growth window, padding swap"]
    W --> A["Snell inbound<br/>salt replay check (v5), request parse, userkey auth"]
    A --> D{"command"}
    D -- connect --> F["dial the target<br/>freedom-gated, direct"]
    D -- udp --> P["packet tunnel<br/>one record per datagram"]
    F --> W2["record writer<br/>reply byte on first write"]
    W2 --> S
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-connect | UNBLESSED | scripts/count-ops.sh |
| payload-copies-per-record | UNBLESSED | scripts/count-ops.sh |
| relay-window-allocations-per-pump | 0 | ferrox-app-snell::math_order11_pump_cost::the_relay_window_is_pooled |
| udp-request-frame-allocations | 0 | ferrox-app-snell::tests::udp_frames_grow_in_the_reused_buffers |
| udp-reply-frame-allocations | 0 | ferrox-app-snell::tests::udp_frames_grow_in_the_reused_buffers |
| nanoseconds-per-record | UNBLESSED | .github/workflows/bench.yml |
<!-- counts:end -->

3 hot-path quantities gated at exactly 0; 4 still `UNBLESSED` pending CI pricing.

## Why we're a superset

No ledger row cites this page yet; the matrix row's supported-by column is the reference list.

## Security, stability and explainability improvements

- Zero on the measured path: `relay-window-allocations-per-pump` = 0 (checker: `ferrox-app-snell::math_order11_pump_cost::the_relay_window_is_pooled`).
- Zero on the measured path: `udp-request-frame-allocations` = 0 (checker: `ferrox-app-snell::tests::udp_frames_grow_in_the_reused_buffers`).
- Zero on the measured path: `udp-reply-frame-allocations` = 0 (checker: `ferrox-app-snell::tests::udp_frames_grow_in_the_reused_buffers`).

## Post-quantum (and when RSA is solved)

No public-key handshake and no certificates: authentication and confidentiality are symmetric, so Shor changes nothing here; Grover only halves the effective strength of the AEAD/HMAC keys. When RSA falls, nothing in this method needs replacement — the carrier/TLS layer migrates underneath it.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `relay-window-allocations-per-pump` = 0, `udp-request-frame-allocations` = 0, `udp-reply-frame-allocations` = 0.

## What was removed

Snell is new here, so there is no earlier Snell path to remove. Against sing-box's `protocol/snell/` and the pinned `sing-snell` module, this is a rewrite: one request/reply/packet codec and one record reader/writer family serve all three versions and both roles (v6 mode is a writer/reader kind, not a second protocol), the v4 and v5 writers are the reference's two pacing shapes behind one `write` seam, and the server's plain, reuse, and packet sessions share the session writer including its salt-first construction. Sealing is in place in the record buffer the writer already owns, and the buffer's capacity is held across writes (`v45_writer_buffer_capacity_holds_steady`); the stream reader decodes the next record into the buffer the last one left, so a record no larger than the previous one pays no allocation and no refill of the bytes it overwrites (one buffer per connection instead of one per record; only a larger record zeroes the new tail), proven by the counting allocator seeing zero allocations on the second equal-sized record (`v45_reader_reuses_its_record_buffer`) and by `the_record_buffer_keeps_its_filled_tail` holding the plaintext pointer and capacity while the probe reads the same records with and without the old up-front clear; the relay pumps start at a 16 KiB window from the shared relay pool and promote to the pooled 64 KiB window once a bulk flow has moved a window, so a warm pool allocates nothing (`the_relay_window_is_pooled`) while a full v4/v5 record (payload plus its tag is 16399 bytes) now opens in place in the pump buffer instead of staging through the cache and copying out, and a plain-target pump reads 64 KiB at a time so a batch of records goes out in one write instead of four, and a fixed-header record that fits the caller's read buffer is opened in place there, skipping the cache copy and its zero-fill, proven by the returned bytes starting at the caller's buffer base, that buffer keeping its pointer and capacity, and the reader's cache staying empty (`stream_read_lands_in_the_callers_buffer`); on the upload leg the v4 client frames one record in place in the pump's front-headroom buffer and writes that slice straight to the socket, so the payload is no longer copied into the writer's own buffer, and the pump reads at most `MAX_PAYLOAD_V45` bytes per `read`, so a full v4 upload read is one completed record instead of 16 KiB split into a 16383-byte record and a 1-byte tail (raising the read/syscall granularity; the first record and a read that outgrows the still-growing frame limit still take the copy path), proven by the in-place record matching the batched write byte-for-byte while the socket sink reads at the caller buffer's base (`in_place_v4_record_matches_the_batched_write_and_skips_the_copy`); the hardware AES-GCM in `ferrox-core` replaces the reference's generic AES-GCM. `argon2id_key_matches_go_vectors`, `v6_profile_matches_reference_derivation`, `shaped_writer_matches_reference_bytes`, `shaped_reader_decodes_reference_bytes`, `unshaped_and_raw_match_reference_bytes`, and `v4_second_record_and_zero_match_reference` pin the KDF, the profile, and the deterministic wire bytes against independent computations, and the loopback tests drive the client to the server over a real socket for TCP, reuse, UDP, and both obfuscation modes, and a download-only flow proves the connect request is sent without waiting for an upload (`v4_client_downloads_without_uploading`). The v6 profile and shaped records are byte-identical to the reference at a fixed salt; v4/v5 first-record padding content is random in the reference itself, so there the identity claimed is the record shape (lengths, header fields, nonce walk, growth limits) and decryptability by the reference, which the conformance matrix exercises.

The packet tunnel's reply reader and the relay pumps' windows now draw from the shared relay pool (the UDP quantum for the packet tunnel), with each pump starting at a 16 KiB window and promoting to the pooled 64 KiB window after a window has moved, so a warm pool allocates none of them, a bulk record opens in the pump buffer rather than the cache, and a plain-target pump batches four records into one write; reads still return one record per call, and the bytes and packet boundaries are unchanged. What was not removed: the Argon2id derivation still runs once per connection direction, a shaped record and any record larger than the caller's read buffer still stage through the cache and its copy, the shaped mode still derives its whole profile from the PSK, every record still pays two AEAD seals, the v4/v5 first record still pays the bit-shaped padding fill, the v4 upload still copies into the writer's buffer for the first record and for a read longer than the still-growing frame limit, the reuse pool still cannot carry two logical connections at once, and a session aborted by its client is closed rather than drained back to the pool in the waiting state the reference keeps. Pooled sessions expire lazily on take and release instead of on the reference's 20-second ticker, the http obfuscation server stamps its fake `Date` in UTC where the reference stamps local time under the GMT label, a dial failure is mapped from the dial's error class, so a dial timeout reports `0x03` where the reference reports `0x05` because the raw errno does not survive the dial, and no operation, syscall, copy or duration has been blessed yet; the four rows above stay `UNBLESSED` until `scripts/count-ops.sh`, `bench.yml`, or a named test measures them.

## Time

No CI benchmark has measured a Snell record, so `nanoseconds-per-record` is `UNBLESSED` and no local duration is quoted.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/snell.rs
- symbols: snell
- scenarios: snell
<!-- scope:end -->
