# Mux variants

The three sing-mux sessions are one stream layer with three frame formats. `smux` and `yamux` frame a byte stream by session id; `h2mux` wraps the same stream requests in HTTP/2 CONNECT frames. The session request is the reference's own: `[version][protocol]`, with version 1 adding a padding flag and a length-prefixed pad.

## Data path

```mermaid
graph TD
    C["client flow"] --> Q["stream request<br/>flags + destination + first payload"]
    Q --> W["session writer"]
    W --> F{"frame format"}
    F -- smux --> S["[version][cmd][len LE][sid LE]"]
    F -- yamux --> Y["[version][type][flags BE][sid BE][len BE]"]
    F -- h2mux --> H["HTTP/2 DATA on a CONNECT stream"]
    S --> T(("rendezvous carrier"))
    Y --> T
    H --> T
    T --> R["session reader"]
    R --> A["accept: flags + destination"]
    A --> O["origin TCP stream"]
    O --> D["length-prefixed reply"]
    D --> C
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-session | UNBLESSED | scripts/count-ops.sh |
| user-space-copies-per-byte-written | UNBLESSED | no copy checker yet |
| seconds-per-megabyte | UNBLESSED | CI parity.yml (no cell yet) |
| tcp-protocols-round-trip | 3 | ferrox-app-singmux::tests::streams_round_trip_over_each_protocol |
| udp-protocols-round-trip | 3 | ferrox-app-singmux::tests::datagrams_round_trip_over_each_protocol |
| padding-protocols-round-trip | 3 | ferrox-app-singmux::tests::padding_round_trips_over_each_protocol |
| packet-addr-protocols-round-trip | 3 | ferrox-app-singmux::tests::packet_addr_frames_each_datagram_with_its_destination |
| carrier-protocols-round-trip | 3 | ferrox-app-proxy::tests::a_vless_singmux_carries_a_tcp_stream_on_each_protocol |
| absent-protocol-keeps-mux-cool | 1 | ferrox-app-proxy::tests::an_absent_mux_protocol_keeps_mux_cool_and_an_explicit_one_selects_singmux |
| frame-buffer-allocations-per-frame | 0 | ferrox-app-singmux::tests::a_mux_frame_is_read_into_the_sessions_own_buffer |
| delivered-frame-copies-per-frame | 0 | ferrox-app-singmux::tests::a_delivered_frame_keeps_the_buffer_the_parser_read |
| drained-frame-buffer-reused | 1 | ferrox-app-singmux::tests::a_drained_frame_returns_its_buffer_to_the_session |
| written-reply-frame-reused | 1 | ferrox-app-singmux::tests::a_recycled_reply_returns_its_frame_to_the_session |
| padded-frame-copies-per-frame | 0 | ferrox-app-singmux::tests::a_padded_h2_frame_compacts_in_the_sessions_own_buffer |
| padded-frame-write-allocations | 0 | ferrox-app-singmux::tests::a_padded_write_reuses_its_frame |
| carrier-writes-per-frame | 1 | ferrox-app-singmux::tests::a_frame_reaches_a_vectored_carrier_in_one_call |
| udp-packet-buffer-allocations-per-packet | 0 | ferrox-app-singmux::tests::a_mux_udp_packet_is_read_into_the_sessions_own_buffer |
| udp-datagram-read-allocations-per-established-lane | 0 | ferrox-app-proxy::datagram_room_tests::a_datagram_read_reuses_one_room_over_a_stream |
<!-- counts:end -->

6 hot-path quantities gated at exactly 0; 4 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `mux-variants` (multiplex, implemented): smux, yamux and h2mux both roles over the VLESS/Trojan/Shadowsocks/VMess rendezvous; absent mux.protocol stays Mux.Cool; connected UDP is one flow per destination and the server accepts full-cone flagAddr packets; in-tree round trips are the gate.

## Security, stability and explainability improvements

- Zero on the measured path: `frame-buffer-allocations-per-frame` = 0 (checker: `ferrox-app-singmux::tests::a_mux_frame_is_read_into_the_sessions_own_buffer`).
- Zero on the measured path: `delivered-frame-copies-per-frame` = 0 (checker: `ferrox-app-singmux::tests::a_delivered_frame_keeps_the_buffer_the_parser_read`).
- Zero on the measured path: `padded-frame-copies-per-frame` = 0 (checker: `ferrox-app-singmux::tests::a_padded_h2_frame_compacts_in_the_sessions_own_buffer`).
- Zero on the measured path: `padded-frame-write-allocations` = 0 (checker: `ferrox-app-singmux::tests::a_padded_write_reuses_its_frame`).

## Post-quantum (and when RSA is solved)

No public-key handshake and no certificates: authentication and confidentiality are symmetric, so Shor changes nothing here; Grover only halves the effective strength of the AEAD/HMAC keys. When RSA falls, nothing in this method needs replacement — the carrier/TLS layer migrates underneath it.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `frame-buffer-allocations-per-frame` = 0, `delivered-frame-copies-per-frame` = 0, `padded-frame-copies-per-frame` = 0, `padded-frame-write-allocations` = 0.

## What was not removed

- **Connected datagrams still use one flow per destination.** Connected UDP is carried with `[u16 len][payload]` in both directions and the success byte on the first reply; the client pool never opens the full-cone form. The server accepts a `flagAddr` request, binds one wildcard socket, and frames every packet as `address | u16 len | payload` in both directions, with the success byte on the first reply.
- **The h2mux write path splits the first request.** The request is now written through the same stream and connection window as a data frame, so a small first window sends part of it and the next frame carries the rest; the server's request reader joins the pieces, and the bytes on the wire are unchanged.
- **A frame is read into the session's own buffer, and a delivered payload keeps it.** The smux, yamux and h2mux loops used to build a fresh vector per frame (`vec![0u8; len]`), so every frame read cost one allocation; each now reads into one buffer per session, grown to the largest frame seen and reused across frames, and the UDP reader does the same for its datagram. `a_mux_frame_is_read_into_the_sessions_own_buffer` doubles eight frames to sixteen for each protocol and finds the allocation count unmoved by the second eight (`frame-buffer-allocations-per-frame` 0), where the old shape built one vector per frame, and `a_mux_udp_packet_is_read_into_the_sessions_own_buffer` does the same for the reader and checks every payload's bytes off the callback (`udp-packet-buffer-allocations-per-packet` 0). The parser now reads each payload directly into its owned frame buffer in bounded chunks instead of a zeroed 16 KiB stack scratch copied twice, and hands that vector to the queue without `to_vec`; `a_delivered_frame_keeps_the_buffer_the_parser_read` seeds the session pool, runs the smux parser over a PSH frame and asserts the queued message's base pointer, length and capacity are that seeded buffer's own (`delivered-frame-copies-per-frame` 0). When `Stream::read` finishes a message it clears and returns the allocation to the session's pool (up to eight buffers of at most 64 KiB), and the parser takes from that pool before allocating; `a_drained_frame_returns_its_buffer_to_the_session` holds the base pointer and capacity steady across a second deliver/drain cycle (`drained-frame-buffer-reused` 1). A written downlink reply now returns its frame through the same session pool instead of the allocator, and `a_recycled_reply_returns_its_frame_to_the_session` holds the returned base and capacity (`written-reply-frame-reused` 1). A padded h2mux frame now compacts its payload inside the frame buffer the parser read rather than copying out of the padding, so it is delivered and recycled like an unpadded one; `a_padded_h2_frame_compacts_in_the_sessions_own_buffer` seeds the session pool, reads a padded DATA frame and requires the queued message's base pointer to be that buffer's own (`padded-frame-copies-per-frame` 0). What remains, named: a buffer larger than 64 KiB or a burst deeper than eight queued messages still allocates, and the awaiting-status path drains one byte once per stream.
- **A frame's head and body are one vectored call only when the carrier takes a vector.** `write_two` hands `[head, body]` to `write_vectored` and retries the remainder after a short accept, so a carrier that implements the vector (a `Connection` is one `writev`) takes a frame in one call (`carrier-writes-per-frame` 1, `a_frame_reaches_a_vectored_carrier_in_one_call`). The same test also runs a writer on the trait's default `write_vectored`, which accepts only the first nonempty slice, and asserts both slices still arrive in order in two writes: the count is a claim about a vector-capable carrier, not about every `Write`, and a carrier that does not implement the vector pays two calls for the same bytes.
- **Padding is not free.** The first sixteen writes stage `[u16 data][u16 pad]` in one reused frame and send it in one call, as the reference does; the first write allocates the frame and later writes in the session reuse it without reallocating or zeroing a fresh allocation (`padded-frame-write-allocations` 0, `a_padded_write_reuses_its_frame` holds the allocator window over sixteen writes), while the payload copy and the padding zero fill are still paid on each of those writes. The gate covers smux, yamux and h2mux, including the HTTP/2 preface and settings frames.
- **smux v1 has no receive-window frame.** The reference's default smux version is 1, so there is no `cmdUPD`; the 64 KiB stream queue is the local `MaxStreamBuffer` backpressure, and a 1,024-stream admission cap bounds the aggregate. yamux and h2mux return credit only when the consumer drains a message, so their queues are bounded by the advertised 256 KiB and 4 MiB windows; a stalled reader stops both protocols at the window, not at process memory.
- **No conformance arm.** The pinned sing-mux tree has no test suite and no seam that injects `ferrox-app`, so `conformance.yml` has nothing to run for this row; the round trips prove this tree against itself, not against sing-mux.

## References

| what | where |
| --- | --- |
| stream request, padding, protocol names | `upstream/sing-box/common/mux/`, `sagernet/sing-mux` |
| smux frame layout | `sagernet/smux` |
| yamux frame layout | `hashicorp/yamux` |
| h2mux CONNECT framing | `sagernet/sing-mux/h2mux.go` |

## Time

**Not measured yet.** The clock is CI's `parity.yml`; no artefact has been read. This page makes no duration claim.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/singmux.rs
- symbols: singmux, serve_singmux_tunnel, spawn_singmux_halves, serve_direct_singmux_tunnel, spawn_direct_singmux_connection, tcp_pool, udp_pool, mux_pool_downlink, PooledFlow, PooledReplies, relay_pool_flow, Mux
- go: ./common/mux/...
<!-- scope:end -->
