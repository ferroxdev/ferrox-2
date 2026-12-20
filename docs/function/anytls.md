# AnyTLS

AnyTLS v2 is a password-authenticated stream multiplexer carried over TLS, or plain TCP on an inbound. Both roles are served: a `protocol: anytls` inbound reads `settings.users`/`clients` or `settings.password`, and an outbound reads the first `settings.servers` entry or the flat settings. The prologue is `sha256(password)` followed by a two-byte padding length and that many zero bytes.

Frames carry a one-byte command, a four-byte big-endian stream id and a two-byte length. A stream opens with `SYN`, carries its SOCKS destination in the first `PSH`, and ends with `FIN`; `SETTINGS` must arrive before the first `SYN`. A v2 peer gets an empty `SYNACK` for a successful dial or a `SYNACK` error for a failed one, followed by `FIN`. `UPDATE_PADDING_SCHEME` replaces the client's padding factory, and a client advertising `v >= 2` gets `SERVER_SETTINGS` back. The default padding scheme is the reference's `stop=8` table: the handshake uses record 0's 30 bytes, and later records both split long writes and add `WASTE` frames to the generated payload size. Padding is random, so only its structure is claimed, never its bytes. A window just past the `0xffff` length field is split into two balanced frames, so a 64 KiB read does not leave a one-byte tail that would cost a whole extra TLS record (`frame_chunks_balances_the_window_past_the_length_field`).

One authenticated session carries every stream. The outbound keeps up to eight idle sessions and reuses a live one; the server keeps one `Shared` per connection and spawns a worker per `SYN`. A `sp.v2.udp-over-tcp.arpa` or `sp.udp-over-tcp.arpa` stream is served as the shared UoT relay: the server sends the empty success `SYNACK`, reads the v2 request, and frames replies back on the same stream; the outbound opens one magic stream per destination and source, so `udp_lane_supported` returns true and `server_networks` advertises both TCP and UDP. An outbound requires `streamSettings.security: "tls"` as sing-box does. An inbound serves TLS when `security` is `tls`; plaintext is served only when `security` is explicitly `none`, so an omitted security is refused rather than accepting the password digest in cleartext. A listener admits 256 connection workers before the password is read, and a session admits 128 stream workers (1024 across the listener) before it spawns one, so neither an unauthenticated connection flood nor an authenticated `SYN` flood grows threads without bound. A plaintext listener is not restricted to loopback: a non-loopback bind warns at startup that the password digest is visible on the path, while still serving, because Xray accepts `security: none` and the drop-in rule forbids refusing it.

## Data path

```mermaid
graph TD
    S["SOCKS TCP or UDP"] --> G{"UoT destination?"}
    G -- yes --> Q["UoT stream<br/>sp.v2.udp-over-tcp.arpa / sp.udp-over-tcp.arpa"]
    G -- no --> P{"idle session?"}
    Q --> P
    P -- yes --> O["SYN + PSH on the pooled session"]
    P -- no --> T["TLS connect<br/>sha256(password) + padding + SETTINGS"]
    T --> O
    O --> F["frame reader<br/>PSH / FIN / SYNACK / SETTINGS"]
    F --> R["relay both directions"]
    R --> A["AnyTLS inbound<br/>TLS or plain TCP"]
    A --> C["password + SETTINGS gate"]
    C --> M{"UoT magic?"}
    M -- yes --> V["UDP4/UDP6 sockets<br/>datagram relay"]
    M -- no --> D["dial the PSH destination"]
    D --> R
    V --> R
```

## Measured

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| frame-header-instructions | 61825 | ferrox-app-anytls::tests::frame_header_new |
| settings-bytes-instructions | 1254557 | ferrox-app-anytls::tests::settings_bytes_new |
| padded-packet-instructions | 15503 | ferrox-app-anytls::tests::padded_fast |
| padded-write-instructions | 14414 | ferrox-app-anytls::tests::write_record_fast |
| padded-write-allocations | 0 | ferrox-app-anytls::tests::a_padded_write_does_not_stage_the_payload |
| pending-lock-instructions | 12375 | ferrox-app-anytls::math_order19_pending_cost::fast_probe |
| syscalls-per-connect | UNBLESSED | scripts/count-ops.sh |
| payload-copies-per-frame | UNBLESSED | scripts/count-ops.sh |
| frame-buffer-allocations-per-frame | 0 | ferrox-app-anytls::tests::a_recycled_frame_room_allocates_nothing |
| upload-frame-allocations-per-frame | 0 | ferrox-app-anytls::math_order11_server_frame_cost::the_server_frame_read_returns_the_pooled_room |
| frame-scheme-copies | 0 | ferrox-app-anytls::tests::a_frame_does_not_copy_the_padding_scheme |
| step-list-walk-allocations | 0 | ferrox-app-anytls::tests::a_step_list_is_walked_not_collected |
| nanoseconds-per-frame | UNBLESSED | .github/workflows/bench.yml |
| address-families | 3 | ferrox-app-anytls::tests::addresses_round_trip |
| padding-scheme-md5 | 75cff2ad89aadf5e257059ee571ebe11 | ferrox-app-anytls::tests::the_default_padding_md5_is_the_reference_one |
| outbound-spellings-parsed | 2 | ferrox-app-anytls::tests::outbound_spellings_parse |
<!-- counts:end -->

## What was removed

- **The frame header and the SETTINGS string.** `push_header` wrote the command, stream and length through three extends; it now fills one seven-byte array. `settings_bytes` sorted a `BTreeMap` into a new `String` and copied it; it now pushes the three keys in their fixed order and appends the fields once. A CI run reads the frame header against the body it replaces **114707 → 61825** (1.86x) and against the pre-slice three-extend body **221855 → 61825**; the settings string against the body it replaces **5228548 → 1254557** (4.17x) and against the pre-slice sort-and-copy body **13132609 → 1254557**. `a_frame_header_is_one_write` / `the_settings_string_is_built_in_order` hold the old and new bytes equal. The name and IP address headers were tried the same way and reverted: **210648 → 329551** and **112196 → 193582`.
- **The padded packet and the padded write.** A single-step padding scheme now appends its waste to the frame that already owns the payload instead of building a second packet, and a multi-step write sends its header and static zero runs through batched slices instead of a per-record `Vec`. A CI run reads the one-step packet against the body it replaces **85537 → 15503** (5.52x), the multi-step write against its staged body **42118 → 14414** (2.92x), and the write holds its allocation count at zero across the same bytes. `a_padded_packet_stays_where_it_lies` compares the two packets, and `a_padded_write_does_not_stage_the_payload` holds the bytes equal and the new path's allocations at zero.
- **The pending-packet lock on the hot write path.** `push` and `settle` took `Shared::pending`'s mutex to learn the queue was empty, and `try_fast_push` took it again before every sealed window; a `pending_set` flag now answers the empty case without the lock. A CI run reads the probe **15255 → 12375** (1.23x), and `a_complete_push_skips_the_pending_lock` holds the old and new wire bytes equal. What was not removed: a parked write still takes the mutex to hand its bytes to the next caller.
- **The sealed window's staging copy.** A sealed TLS record cannot report a partial take, so `try_fast_push` used to fall back to building the whole packet in a `Vec` and hand that to the session. It now offers the window's header and payload as the caller's own slices — one offer for the two frames a 64 KiB relay window holds — so the session seals the header with the payload it prefixes and the relay buffer's bytes are sealed in place instead of copied first. `a_sealed_window_is_offered_from_the_caller_slice` holds the offered payload pointers to the caller's buffer's base and split offset, and the wire bytes to two headers and the payload. What was not removed: a window past two frames (never produced by the 64 KiB relay) still stages, and a padded write still frames before padding.
- **The downlink queue-to-relay copy.** The download lane read each queued frame into the relay buffer and wrote that buffer, so a payload crossed one user-space copy and, at 32 KiB frames, two client writes per 64 KiB. The anytls download now adopts each whole queued frame — the allocation the session queued, untouched — and gathers a batch of them into one `writev`/`WSASend` on the client socket, so the payload is neither copied into the relay nor cut into an extra socket call per frame. `a_whole_frame_is_adopted_without_a_copy` holds the adopted frame's pointer and capacity to the queued allocation, `a_waited_frame_is_adopted_without_a_copy` does the same for the frame a drained lane waits for, and `a_partly_read_front_is_not_adopted` proves a front the read path already consumed a prefix of stays on that path. What was not removed: a front the fallback read has partly consumed is still read out of the queue, the upload direction is unchanged, and a batch wider than `DOWNLOAD_FRAMES` takes a later turn.

Against sing-box's `protocol/anytls/`, sing-anytls and xray-core-rust's `xray-proxy-anytls`, this is a rewrite: one frame codec and one `Shared` table serve both roles, and the server and client share the same `AnyTlsStream`. Xray-core as pinned has no AnyTLS wire implementation, and ZeroNet's `zero-protocol::anytls` is a single-stream subset with no session pool; against those two there is no pooled route to remove. The reference client keeps a pending-settings buffer that is prepended to the first frame write; this implementation does the same through `Shared::queue_pending`, so the first stream's `SYN` and `PSH` leave in one padded packet. The server keeps one `Shared` per connection instead of allocating a session per accepted `SYN`. The frame reader owns each frame's payload `Vec`, so a read hands that `Vec` to the stream's queue and no copy enters the queue while the stream holds fewer than `QUEUE_CHUNKS` buffers — past that limit a payload is appended to the tail buffer. A frame a client received returns its buffer to a process-wide pool once the stream drains it, so after the first frame of a size the client's reader neither allocates nor zero-fills the room it is about to overwrite: `frame-buffer-allocations-per-frame` stays at zero over a take and return, and the recycled room keeps its pointer, capacity and bytes while only a longer frame zeroes the tail past the old length. The first frame of a size and a frame above `FRAME_BUF_CAP` still allocate. The server's upload reader takes the same process-wide room pool and returns a PSH payload when the stream drains or the frame is discarded, so an equal-sized upload frame after the first allocates nothing (`the_server_frame_read_returns_the_pooled_room`); the first frame of a size and a frame above `FRAME_BUF_CAP` still allocate. A stream read memcpys out of whole queued frames instead of one byte at a time. A padded write used to clone the whole scheme — its `BTreeMap` of records, each record's step `Vec`, the raw scheme and its MD5 — on every packet while the session's writer lock was held; the session now pins one `Arc<Padding>` snapshot (an `UPDATE_PADDING_SCHEME` swaps the pointer) and a frame takes a reference count, so the frame's allocation count no longer grows with the scheme: the wide default table and a one-step table cost the same calls, and eight records around the written one cost the same calls and bytes as one, which is the `frame-scheme-copies` row's witness. The frame's own bytes, its padding sizes and their ranges are unchanged. The record's step list is likewise walked instead of collected into a `Vec` per frame, and each range's length is drawn when the packet reaches it, so a short packet no longer draws — and no longer buffers — the ranges it never consumes: `step-list-walk-allocations` is the walk's zero-allocation witness, and the padding octets remain random within the same ranges, which is why only their structure is claimed.

The datagram half adds no second UoT codec: AnyTLS streams use the shared borrowed-payload framing in `uot.rs`, whose zero-copy and allocation rows are checked by the Naive page's `a_uot_frame_lands_in_the_reused_buffer` and `a_uot_payload_is_sent_where_it_lies` tests. The AnyTLS side only opens the magic stream, sends the v2 request once per destination, and hands the framed datagrams to the same relay; it adds no per-datagram copy beyond that codec's u16 length and request headers.

What is not removed: the auth prologue still hashes the password with SHA-256, every frame still has a seven-byte header, the client still copies each write into a frame before padding, padding still emits `WASTE` frames (now from one static zero run), the server keeps one `Shared` per connection while every stream shares it, and UoT still opens one stream per destination and source with its own request head and u16 length prefix. The syscall and bench rows above stay `UNBLESSED`; a CI run measured the frame-header and settings-bytes instruction rows, and `bench.yml` has no AnyTLS cell yet. The address-family row is a differential round trip over IPv4, IPv6 and a domain; the padding row pins the reference scheme's MD5; the outbound row proves both the nested and flat spellings parse.

## Time

No CI benchmark has measured an AnyTLS frame, so `nanoseconds-per-frame` is `UNBLESSED` and no local duration is quoted.

What the armed read costs, measured by `benchmark-matrix.yml` (standard tier, ubuntu, five repeats, a CI run against base a CI run). A served flow's read of the tunnel is the leg that finds whether the peer has bytes; it waited a 100 ms frame's worth of time, and with eight flows every relay lane worker was held in that wait, so the downlink only moved one window per wait. Arming it at the relay's own 1 ms grain lets the worker come back and pump the other direction: `anytls-tls-raw-down-8--srv-ferrox` went 236.6 to 989.6 MiB/s for our client, and 233.1 to 996.1 for the sing-box client riding the same listener — the server was the cap for every client, not this engine. `anytls-tls-raw-duplex-8--srv-ferrox` went 1115.8 to 1479.1, and the `--srv-sing-box` cells (where the reference serves) moved 0.74x with every engine, so the difference is runner state and not this change; `vless-raw-down-1` controls ran 1.03 to 1.08x faster and pay nothing. The read still wakes on the stream's own condvar, so a busy leg is notified rather than polled.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/anytls.rs
- symbols: anytls
- scenarios: anytls
<!-- scope:end -->
