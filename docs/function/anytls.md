# AnyTLS

AnyTLS v2 is a password-authenticated stream multiplexer carried over TLS, or plain TCP on an inbound. Both roles are served: a `protocol: anytls` inbound reads `settings.users`/`clients` or `settings.password`, and an outbound reads the first `settings.servers` entry or the flat settings. The prologue is `sha256(password)` followed by a two-byte padding length and that many zero bytes.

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

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| frame-header-instructions | 61808 | ferrox-app-anytls::tests::frame_header_new |
| settings-bytes-instructions | 1254557 | ferrox-app-anytls::tests::settings_bytes_new |
| padded-packet-instructions | 15302 | ferrox-app-anytls::tests::padded_fast |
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

5 hot-path quantities gated at exactly 0; 4 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `anytls` (protocol, implemented): both roles, TLS or plain TCP inbound, padding scheme, session pooling, client metadata, UoT v1/v2 datagrams over AnyTLS streams.

## Security, stability and explainability improvements

- Zero on the measured path: `padded-write-allocations` = 0 (checker: `ferrox-app-anytls::tests::a_padded_write_does_not_stage_the_payload`).
- Zero on the measured path: `frame-buffer-allocations-per-frame` = 0 (checker: `ferrox-app-anytls::tests::a_recycled_frame_room_allocates_nothing`).
- Zero on the measured path: `upload-frame-allocations-per-frame` = 0 (checker: `ferrox-app-anytls::math_order11_server_frame_cost::the_server_frame_read_returns_the_pooled_room`).
- Bounded: `outbound-spellings-parsed` = 2 (checker: `ferrox-app-anytls::tests::outbound_spellings_parse`).

## Post-quantum (and when RSA is solved)

The handshake is TLS 1.3: X25519 key exchange and any RSA/ECDSA certificates fall to Shor, so recorded handshakes must be treated as forgeable by a future quantum adversary. AEAD session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the TLS layer; this method's wire does not change.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `padded-write-allocations` = 0, `frame-buffer-allocations-per-frame` = 0, `upload-frame-allocations-per-frame` = 0, `frame-scheme-copies` = 0. Benchmark comparisons live in the [benchmark matrix](../benchmarks/matrix.md).

## What was removed



- **The frame header and the SETTINGS string.** `push_header` wrote the command, stream and length through three extends; it now fills one seven-byte array. `settings_bytes` sorted a `BTreeMap` into a new `String` and copied it; it now pushes the three keys in their fixed order and appends the fields once. `a_frame_header_is_one_write` / `the_settings_string_is_built_in_order` hold the old and new bytes equal. The name and IP address headers were tried the same way and reverted because their instruction count regressed.
- **The padded packet and the padded write.** A single-step padding scheme appends its waste to the frame that already owns the payload instead of building a second packet, and a multi-step write sends its header and static zero runs through batched slices instead of a per-record `Vec`. The write holds its allocation count at zero across the same bytes. `a_padded_packet_stays_where_it_lies` compares the two packets, and `a_padded_write_does_not_stage_the_payload` holds the bytes equal and the new path's allocations at zero.
- **The pending-packet lock on the hot write path.** `push` and `settle` took `Shared::pending`'s mutex to learn the queue was empty, and `try_fast_push` took it again before every sealed window; a `pending_set` flag answers the empty case without the lock. `a_complete_push_skips_the_pending_lock` holds the old and new wire bytes equal. What was not removed: a parked write still takes the mutex to hand its bytes to the next caller.
- **The sealed window's staging copy.** A sealed TLS record cannot report a partial take, so `try_fast_push` used to fall back to building the whole packet in a `Vec` and hand that to the session. It now offers the window's header and payload as the caller's own slices — one offer for the two frames a 64 KiB relay window holds — so the session seals the header with the payload it prefixes and the relay buffer's bytes are sealed in place instead of copied first. `a_sealed_window_is_offered_from_the_caller_slice` holds the offered payload pointers to the caller's buffer's base and split offset, and the wire bytes to two headers and the payload. What was not removed: a window past two frames (never produced by the 64 KiB relay) still stages, and a padded write still frames before padding.
- **The downlink queue-to-relay copy.** The download lane read each queued frame into the relay buffer and wrote that buffer, so a payload crossed one user-space copy and, at 32 KiB frames, two client writes per 64 KiB. The anytls download now adopts each whole queued frame — the allocation the session queued, untouched — and gathers a batch of them into one `writev`/`WSASend` on the client socket, so the payload is neither copied into the relay nor cut into an extra socket call per frame. `a_whole_frame_is_adopted_without_a_copy` holds the adopted frame's pointer and capacity to the queued allocation, `a_waited_frame_is_adopted_without_a_copy` does the same for the frame a drained lane waits for, and `a_partly_read_front_is_not_adopted` proves a front the read path already consumed a prefix of stays on that path. What was not removed: a front the fallback read has partly consumed is still read out of the queue, the upload direction is unchanged, and a batch wider than `DOWNLOAD_FRAMES` takes a later turn.
- **The client reader thread.** Each client session ran a background reader thread that decrypted every frame into the stream queue while the download lane slept on the stream's condvar. The download lane now drives the session's read half directly from a plaintext window and dispatches bounded frame batches itself, so eight flows keep eight fewer threads and a frame no longer crosses a thread wake-up. `a_pull_waited_frame_survives_split_reads_and_ends_on_fin`, `a_pull_read_returns_bytes_and_an_idle_wire_waits`, and `a_pull_stops_dispatching_at_the_stream_queue_limit` exercise the pull path, and `an_offered_frame_reaches_the_tls_session_without_staging` proves the unpaced offer seals the caller's slices in one record with the caller's pointer and capacity unchanged. What was not removed: the client's sealed transport still holds its lock across the offer.
- **The client pull's per-frame queue hand-off.** A pull-driven frame used to be dispatched through `Shared::streams` (lock, table lookup, `Arc` clone), charged to `QueueBudget`, pushed under the stream's mutex with a condvar wake, and popped by the waiting lane behind a second lock and notify. The waiting lane now takes the first frame for its own stream straight back from `pull_once` as an adopted frame while that stream is attached and its queue is empty, keeping the staged batch limit and leaving later frames on the queue as before. `a_pull_frame_borrows_the_plaintext_window_without_a_copy` holds the adopted frame's pointer inside the reader's window with base and capacity unchanged, `a_direct_pull_frame_ignores_a_full_session_budget` proves the waited frame returns while the session queue budget is full and untaken, and `a_pull_stops_dispatching_at_the_stream_queue_limit` keeps the batch limit and follow-up staging unchanged. What was not removed: frames for other streams and follow-up frames for the waiting stream still take the table lookup, queue budget, stream queue and condvar, and `read_pull` still dispatches through the queue.
- **The client plaintext-frame copy.** Pulled frames used to copy their payload out of the decrypted plaintext window into a pooled buffer; each frame now borrows the window through an `Arc<PlainWindow>` slice and the download lane writes those slices directly. A refill with room left appends past an unread frame tail instead of moving it to the window front, so a frame split across reads lands in place: `a_partial_tail_refills_without_moving_while_the_window_has_room` holds the second frame's payload at its unreduced offset in a window whose base and capacity did not move. `a_pull_frame_borrows_the_plaintext_window_without_a_copy` holds the adopted frame's pointer to the header offset inside the reader's window with its base and capacity unchanged, and `a_borrowed_window_rotates_around_its_unread_tail` proves a window still held by a frame moves only its unread tail to a fresh allocation while the borrowed bytes keep their pointer and contents. What was not removed: a full window still compacts its unread tail (into a fresh window when a frame holds the old one), a per-session pool keeps up to two plaintext windows resident, and the server's upload read still takes the process-wide pooled frame room.

- **The server's per-session and per-flow threads.** Each accepted session ran a session reader thread, and each stream added a setup thread plus two relay threads (or UoT reader and reply threads). The session demux, stream setup, relay legs and UoT lanes now run on one protocol-scoped four-worker pool (`ANYTLS_SERVER_LANES`): the demux keeps a partial header or payload across a parked turn, a stream read drains queued frames and parks on the stream's `Wake` generation, and a descriptor wait parks on the socket reactor instead of polling. `anytls_uot_server_relays_a_connected_datagram` drives the pooled UoT lanes, and the standard-tier AnyTLS cells in `benchmark-matrix.yml` (`scripts/check-matrix-legs.py`) measure the server thread ceiling and unchanged wire bytes. What was not removed: setup still shares the setup pool, an idle TLS session read holds its lane for one relay poll grain before parking, and client `AnyTLS` keeps the shared relay pool.
- **The server TLS socket timeout wait.** The server halves read ciphertext through the ordinary blocking `Read` with a 1 ms socket timeout, so every idle read held its lane in the kernel until a jiffy-rounded timeout (about 4 ms on Linux) elapsed before the reactor could park it; UoT and mixed cells against the ferrox server showed a 4 ms median round trip and fell to 4.6 MiB/s. The relay-owned TLS half now sets a driven-read hook to `Connection::read_ready` (`MSG_DONTWAIT`, with the descriptor noted for reactor parking) and takes that path only while the lane holds a relay step; `ServerFrames::next` turns the would-block into an idle park on the shared `Wake`/reactor source instead of a kernel sleep. Wire bytes and frame boundaries are unchanged. What was not removed: an idle session still takes one relay poll turn before parking, and the plain-TCP inbound and non-relay setup reads keep the timeout read.
- **The single-lane UoT open, writer and copy.** An AnyTLS UoT association used to spawn an open thread and a per-lane writer thread and copy every received datagram into a queued `Vec`, even when it carried one destination. A single-lane association now opens its stream and frames each datagram directly from the receive buffer as the header and payload slices the transport takes, with no queue, thread wake or payload copy; a second destination isolates the lanes back onto writer threads as before. `a_uot_inline_lane_frames_the_receive_slice_without_copying_it` holds the payload slice to the caller's buffer base with its pointer and capacity unchanged and compares the v2 wire bytes, and `a_uot_inline_lane_keeps_v1_framing_bytes` compares the v1 bytes. What was not removed: the reply reader still has one thread per lane, the first dial is synchronous on a new single-lane association, and a multi-destination association still queues and copies onto per-lane writer threads.
- **The UoT reply payload copy.** The UoT reply reader copied each payload out of its read window into a reusable frame `Vec` and sent that buffer. It now builds only the SOCKS5 header and hands the payload slice straight from the reader's window to `send_to_two` (`sendmsg`/`WSASendTo`), so the reply crosses one fewer user-space copy. `a_uot_reply_payload_is_sent_from_the_readers_window` holds the handed-over payload pointer inside the reader buffer with the buffer base and capacity unchanged, and the existing `a_udp_reply_hands_the_payload_over_by_pointer` covers the two-part send. What was not removed: the stream read still copies queued payload bytes into `UotPacketReader`'s buffer, and the kernel copies the datagram out.

Against sing-box's `protocol/anytls/`, sing-anytls and xray-core-rust's `xray-proxy-anytls`, this is a rewrite: one frame codec and one `Shared` table serve both roles, and the server and client share the same `AnyTlsStream`. Xray-core as pinned has no AnyTLS wire implementation, and Zray-Core's `zero-protocol::anytls` is a single-stream subset with no session pool; against those two there is no pooled route to remove. The reference client keeps a pending-settings buffer that is prepended to the first frame write; this implementation does the same through `Shared::queue_pending`, so the first stream's `SYN` and `PSH` leave in one padded packet. The server keeps one `Shared` per connection instead of allocating a session per accepted `SYN`. The frame reader owns each frame's payload `Vec`, so a read hands that `Vec` to the stream's queue and no copy enters the queue while the stream holds fewer than `QUEUE_CHUNKS` buffers — past that limit a payload is appended to the tail buffer. A frame the server's reader receives returns its buffer to a process-wide pool once the stream drains it, so after the first frame of a size the server's upload reader neither allocates nor zero-fills the room it is about to overwrite: `frame-buffer-allocations-per-frame` stays at zero over a take and return, and the recycled room keeps its pointer, capacity and bytes while only a longer frame zeroes the tail past the old length. On the client, a pulled frame borrows the session's plaintext window directly instead of taking a pooled room. The first frame of a size and a frame above `FRAME_BUF_CAP` still allocate. The server's upload reader takes the same process-wide room pool and returns a PSH payload when the stream drains or the frame is discarded, so an equal-sized upload frame after the first allocates nothing (`the_server_frame_read_returns_the_pooled_room`); the first frame of a size and a frame above `FRAME_BUF_CAP` still allocate. A stream read memcpys out of whole queued frames instead of one byte at a time. A padded write previously cloned the whole scheme — its `BTreeMap` of records, each record's step `Vec`, the raw scheme and its MD5 — on every packet while the session's writer lock was held; the session pins one `Arc<Padding>` snapshot (an `UPDATE_PADDING_SCHEME` swaps the pointer) and a frame takes a reference count, so the frame's allocation count does not grow with the scheme: the wide default table and a one-step table cost the same calls, and eight records around the written one cost the same calls and bytes as one, which is the `frame-scheme-copies` row's witness. The frame's own bytes, its padding sizes and their ranges are unchanged. The record's step list is likewise walked instead of collected into a `Vec` per frame, and each range's length is drawn when the packet reaches it, so a short packet no longer draws — and no longer buffers — the ranges it never consumes: `step-list-walk-allocations` is the walk's zero-allocation witness, and the padding octets remain random within the same ranges, which is why only their structure is claimed.


## Time

No CI benchmark has measured an AnyTLS frame, so `nanoseconds-per-frame` is `UNBLESSED` and no local duration is quoted.

The armed read is measured by `benchmark-matrix.yml` in the standard tier; comparisons against the pinned engines are in the [benchmark matrix](../benchmarks/matrix.md). A served flow's read of the tunnel is the leg that finds whether the peer has bytes; waiting a 100 ms frame's worth of time holds every relay lane worker in that wait, so the downlink moves only one window per wait. Arming it at the relay's own 1 ms grain lets the worker come back and pump the other direction. A server stream's relay read now drains queued frames without a condvar wait and parks its lane on the queue's `Wake` generation or descriptor when empty, while setup reads still wait on the stream condvar; a pull-driven client leg reads and dispatches the frame on the lane that waits for it. The server TLS read takes the nonblocking ready read on a relay lane, so a would-block parks on the descriptor instead of sleeping to the 1 ms timeout: in benchmark run `52391324764` (the host ran every engine at roughly half the speed of run `52381762733`), `--srv-ferrox` udp-8 ferrox recovered from 4.60 MiB/s and a 4000 µs median round trip to 54.39 MiB/s and 248 µs, and mixed-8 from 5.98 MiB/s and 4029 µs to 34.27 MiB/s and 216 µs. That run still puts ferrox below concord on mixed-8 (0.83 ratio) and udp-8 (0.91 ratio) with ferrox as server, which stays open.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/anytls.rs
- symbols: anytls
- scenarios: anytls
<!-- scope:end -->
