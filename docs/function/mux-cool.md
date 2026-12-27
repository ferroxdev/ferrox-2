# Mux.Cool

Mux is the only method here whose bytes are not the caller's bytes: the frame header is ours, the payload is not. That single fact decides the whole design.

## Data path

```mermaid
graph TD
    subgraph downlink["origin -> client"]
        A["up to 64 KiB from the origin's read buffer"] --> B["split into <=8 frames;<br/>encode each Keep header once<br/>per flow: id, status, option, length"]
        B --> C["patch each 2-byte data length"]
        C --> D["heads and payloads are 2N parts,<br/>payloads not copied"]
        D --> E["one writev on a direct carrier;<br/>a tunnel writer seals the whole list"]
        E --> W(("wire"))
    end
    subgraph uplink["client -> origin"]
        W --> R["read up to 64 KiB into the session's buffer"]
        R --> S["parse the metadata in place"]
        S --> T{"status"}
        T -- keep --> U["copy the payload once<br/>into the flow's queue,<br/>parking when it is full"]
        U --> Q["the flow's lane owns the origin:<br/>16 pending, then the session<br/>parks until it drains"]
        Q --> O(("origin"))
        T -- new --> V["queue its first data,<br/>dial in the flow's lane"]
        V --> O
    end
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | 610304 | scripts/count-ops.sh |
| seconds-per-framed-megabyte | UNBLESSED | CI parity.yml |
| frame-encode-ops-retired-instructions | 876544 | scripts/count-ops.sh |
| header-encode-ops-retired-instructions | 507904 | scripts/count-ops.sh |
| maximum-frame-payload-bytes | 8192 | ferrox-core-mux::tests::the_decoder_refuses_only_what_it_cannot_frame |
| downlink-copies-per-byte-written | 0 | ferrox-app-proxy::tests::a_two_part_write_hands_the_payload_over_by_pointer |
| xudp-uplink-copies-per-byte-written | 0 | ferrox-app-proxy::tests::xudp_uplink_hands_the_payload_over_by_pointer |
| xudp-reply-copies-per-byte-written | 0 | ferrox-app-proxy::tests::a_udp_reply_hands_the_payload_over_by_pointer |
| downlink-writes-per-read-batch | 1 | ferrox-app-proxy::tests::a_mux_downlink_hands_a_batch_of_frames_over_in_one_call |
| server-downlink-frames-per-write | 8 | ferrox-app-proxy::tests::a_mux_write_batch_hands_every_frame_over_in_one_call |
| tunnel-downlink-writes-per-batch | 1 | ferrox-app-proxy::tests::a_tunnel_mux_batch_hands_every_frame_over_in_one_call |
| demux-read-room-bytes | 65536 | ferrox-app-muxpool::tests::a_demux_read_asks_for_a_whole_batch_of_frames |
| codec-copies-per-byte-written | 1 | ferrox-core-mux::tests::a_header_plus_a_patched_length_is_the_whole_frame |
| mux-frame-allocations | 0 | ferrox-bench-gate-6 |
| reply-window-allocations | 0 | ferrox-app-muxpool::tests::a_reply_buffer_returns_to_the_pool |
| client-session-cap | 8 | ferrox-core-mux::tests::the_concurrency_cap_counts_live_sessions_and_not_the_ids_used |
| xudp-frame-layout-matches-upstream | 1 | ferrox-app-proxy::tests::xudp_frames_match_the_upstream_layout |
| sessions-per-carrier | 128 | ferrox-app-muxpool::tests::a_pool_runs_a_hundred_and_twenty_eight_flows_on_one_carrier |
| carrier-staging-header-reallocations | 0 | ferrox-app-muxpool::tests::the_frame_header_holds_its_staging_across_a_push_drain_cycle |
| datagram-sessions-freed-on-peer-end | 1 | ferrox-app-muxpool::tests::a_peer_end_frees_a_datagram_session |
| id-reuses-before-end | 0 | ferrox-app-muxpool::tests::an_id_is_not_reused_before_its_end_is_written |
| answer-head-reads-before-the-first-frame | 0 | ferrox-app-proxy::tests::vless_mux_opener_does_not_wait_for_the_answer_head |
| uplink-frames-per-write | 8 | ferrox-app-muxpool::tests::a_bulk_uplink_frames_eight_keeps_in_one_write |
| server-upload-window-allocations | 0 | ferrox-app-proxy::tests::a_mux_upload_buffer_returns_to_the_pool |
| read-window-allocations | 0 | ferrox-app-proxy::tests::the_mux_window_is_one_allocation_per_thread |

<!-- counts:end -->

10 hot-path quantities gated at exactly 0; 1 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `mux-cool` (multiplex, implemented): Xray-core removed its own mux, so this row is a superset row, not a parity row.

## Security, stability and explainability improvements

- Zero on the measured path: `downlink-copies-per-byte-written` = 0 (checker: `ferrox-app-proxy::tests::a_two_part_write_hands_the_payload_over_by_pointer`).
- Zero on the measured path: `xudp-uplink-copies-per-byte-written` = 0 (checker: `ferrox-app-proxy::tests::xudp_uplink_hands_the_payload_over_by_pointer`).
- Zero on the measured path: `xudp-reply-copies-per-byte-written` = 0 (checker: `ferrox-app-proxy::tests::a_udp_reply_hands_the_payload_over_by_pointer`).
- Bounded: `client-session-cap` = 8 (checker: `ferrox-core-mux::tests::the_concurrency_cap_counts_live_sessions_and_not_the_ids_used`).

## Post-quantum (and when RSA is solved)

No public-key handshake and no certificates: authentication and confidentiality are symmetric, so Shor changes nothing here; Grover only halves the effective strength of the AEAD/HMAC keys. When RSA falls, nothing here needs replacement — the carrier/TLS layer migrates underneath it.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `downlink-copies-per-byte-written` = 0, `xudp-uplink-copies-per-byte-written` = 0, `xudp-reply-copies-per-byte-written` = 0, `mux-frame-allocations` = 0.

## A stalled origin



Earlier, the session thread wrote every client `Keep` straight to its origin under that flow's mutex: once an origin stopped reading, its window filled, the write parked with no slack ahead of it, and the session read nothing for any flow until it returned. The session side of that stalled-origin failure follows from that one blocking call; its other half is the uplink read that never timed out.

Each TCP flow is one lane in a fixed pool. The session never writes to an origin: it hands the payload to the flow's `sync_channel(MUX_PENDING = 16)` and goes back to reading, parking only once that flow's own queue is sixteen frames behind. The lane owns both handles: it drains up to `MUX_UPLOAD_BATCH = 8` queued frames into one `write_all_parts`, arms `relay_stall` once before the write, and half-closes after the queue drains, so a client `End` still sends FIN behind every byte that was queued. A full queue is back-pressure, not a fault: the session parks on that flow's `send` until the lane drains, so the tunnel's own window slows the client, and the lane's `relay_stall` ends an origin that never drains — where removing the flow on a full queue ended every duplex download at zero bytes against a slow origin. A send also flushes the pool's timer-parked lanes, so the frame is drained at once instead of at the next poll: the upload arrives on a channel the origin's descriptor cannot report. The origin-bound copy is what buys that, and it is prose rather than a row because a pointer gate witnesses a copy removed, not one paid deliberately.


## What we removed



- **A full `memcpy` of every inbound byte, on all three read loops.** The accept loop, `mux_dial_downlink` and the XUDP reader each read into an 8 KiB stack array and then did `buf.extend_from_slice(&probe[..n])`, so every byte off the socket was copied once before the framing loop could see it — while `mux::decode` was already handing out a *borrowed* subslice of `buf`, which the consumer then writes straight to its socket. The framing buffer's own tail is the read destination, via `proxy::read_into_tail_room`, the same idiom `ws.rs::pull` and `vision.rs::fill` already used and for the same reason; the tail is zeroed once where no earlier read filled it, because a slice over uninitialised spare capacity is not a value to hand `read`. The mux session asks for a whole batch (`MUX_SESSION_ROOM`) where the other loops keep `READ_SLICE`; the buffer is sized once with `with_capacity(MUX_SESSION_ROOM)` and `clear`ed between reads, so the relay loop does not grow it geometrically; a retained partial frame can still force the one reallocation the qualification below names. The user-space copy count on the read side goes from one to zero; the syscall count is unchanged, because a TCP read is a read either way. The removal is argued from the read destination itself, not claimed as a gated count: `a_read_into_the_tail_appends_exactly_what_the_stream_held` drains a stream through a five-bytes-at-a-time reader — 3 300-odd short reads over 16.5 KiB — and checks after *every* read that the buffer holds exactly the prefix the source held, but it pins bytes rather than pointer identity. A second test covers the two ways the `set_len` can be rolled back, the failing reader and the empty one, because a buffer left longer than the bytes read is how this idiom reads uninitialised memory.

**Not claimed: the buffer does not reallocate.** `decode` returns `Short` with a partial frame still buffered, and the largest mux frame is `2 + META_MAX + 2 + 8192`, so a read can leave the buffer holding a near-maximal partial frame before `MUX_SESSION_ROOM` is appended. `with_capacity(MUX_SESSION_ROOM)` plus `reserve` reaches that on the first growth and stays there, so the new code reallocates at most once per connection where the old `Vec::new()` grew geometrically — better, but not zero, and no row claims otherwise. Sizing the buffer to `2 + META_MAX + 2 + 8192 + MUX_SESSION_ROOM` up front would make it zero, and is not worth an over-sized first allocation on the evidence available.
- **The uplink's one payload copy per byte.** A mux payload is *framed*, not sealed: it goes on the wire behind a two-byte length with nothing else done to it. So the payload does not have to be moved into the frame buffer at all. The uplink's former shape read into a stack buffer and then `encode_into`d the whole frame — a full `memcpy` of every relayed byte. It encodes the header into the carrier's reusable staging buffer, patches its two-byte payload length, and hands the kernel the header and the read buffer as two `writev` parts, so the payload reaches the socket from where it was read. One syscall, unchanged; one `memcpy` of every relayed byte, gone.
- **The server's per-read header rebuild.** `MuxTcpFlow` sent every client-bound `Keep` through `write_mux_keep`, which built the same `Outgoing`, called `encode_header_into`, patched the length and wrote the pair — the metadata was re-encoded on every read even though only the length moves. The flow builds its Keep header once into the scratch its `End` later reuses, patches the two length bytes per read, and hands the pair to `MuxWire::write_parts`, which is the same two-part writer the per-frame path uses. The bytes are unchanged (`the_mux_uplink_frames_every_relay_read_the_same_way` still decodes every frame off the pair), and the encode probes above price the header writer the loop calls.


## Carriers



A mux request is command 3 with no address, and xray answers every transport the same way: the response header, then frames. So the codec does not belong to raw. VLESS carries it over ws, httpUpgrade, gRPC, xhttp and httpheader too, plain, under TLS and under REALITY, and over KCP plain or under TLS; a KCP REALITY inbound answers the same session. The server sends `[0,0]` on the carrier's own writer before handing the halves to `serve_mux_tunnel`; a VMess command-3 session whose carrier exposes a descriptor instead takes `serve_mux_lane_tunnel`, which parks the session on the shared mux reactor. The pooled client dials through `open_vless_mux`/`open_trojan_mux`/`open_ss_mux`/`open_vmess_mux`, whose opener writes the header once and hands the frames to the pool. The answer head is only flushed with xray's first reply frame (`EncodeResponseHeader` into a `SetFlushNext` writer), so the opener must not read it before a frame is sent: the demux strips it on the first read — including the add-ons the header length declares — and `vless_mux_opener_does_not_wait_for_the_answer_head` and `a_vless_answer_with_addons_is_stripped_whole` hold that. VMess answers command 3 as well (`proxy/vmess/encoding/server.go:208`), its client naming `v1.mux.cool` and sending no address, and KCP carries it through `open_vmess_mux_kcp`, which writes the request and its response seal above the session instead of a loopback. MASQUE, plain HTTP and an unknown carrier still refuse VMess mux with one warning and dial directly: xray-core at the pin does not pair those transports with mux either. Encryption seals the carrier stream before the header, as it does for a direct flow. `a_vless_mux_carries_a_tcp_stream_over_every_carrier` drives the six connection carriers in all three security shapes and KCP plain, under TLS and against a REALITY inbound through `assert_vless_mux_against_inbound`, and its ws arm adds the sealed carrier; XUDP reuses `open_vless_mux`, so `serve_socks_udp_vless_xudp` gains the same carriers without a second path.

Shadowsocks 2022 rides the same session. Its request salt and fixed header frame the first payload chunk, so `MuxReader` sits behind the codec's `Downlink` and `MuxWriter` seats the server's salt and fixed header in front of the first frame; the stream carriers loop through the ordinary `dial_shadowsocks` rather than a second implementation, while KCP, Hysteria and xdrive write the handshake on their own session. `shadowsocks2022_mux_carries_a_stream_through_one_session`, `shadowsocks2022_mux_carries_a_datagram_through_one_session`, `a_shadowsocks_ws_mux_carries_a_tcp_stream` and `a_shadowsocks_kcp_mux_carries_a_tcp_stream` are the gates, and `a_socks_udp_association_rides_a_vless_ws_mux_session` holds the XUDP dispatch for the carriers that previously fell through to direct.


## The sender-side pool



xray keeps every outbound mux session under a worker that owns up to `MaxConcurrency` live sessions and disappears after `MaxConnection` of them (`common/mux/client.go`, `session.go`), with one mutex writer per worker so concurrent flows cannot interleave a frame. `crates/ferrox-app/src/muxpool.rs` is that shape: a `Manager` hands a flow to the first carrier with room or dials a fresh one, a carrier encodes under a single writer lock and demuxes its replies on its own lane into per-flow channels, and a carrier is retired once its lifetime opens are spent, draining the flows it already carries. A per-flow channel that is full parks the demux on its own `send` until the app drains, so the carrier's window carries the back-pressure; a dropped reply would end a download short, and `a_full_reply_channel_parks_the_demux_and_keeps_every_reply` holds that every reply of eighty crosses in order. The park has an exit, because the app's socket carries the relay's stall budget: an app that stops reading ends its own flow, its receiver drops, and the demux resumes for the rest, which `a_dropped_reply_receiver_unparks_the_demux_for_another_flow` holds.

VLESS, Trojan, Shadowsocks and VMess all dial through it, TCP and XUDP alike: `dial_pooled_mux` relays the caller's socket against one `Flow`, and `serve_socks_udp_pool` keeps one `UdpFlow` per destination with the association's relay pinned in the deliver closure. A peer `End` on a datagram session frees its id immediately and refuses the next `send`, so a flow the peer removed is reopened on the next datagram instead of writing into it forever.


## The open-ended pass



Four things the earlier shape paid for that this shape does not. Each one is a copy, an allocation, a syscall or a bounds check that a count or a pointer can see; none of them moves a byte on the wire, which is why the frame vectors and the codec differential are unchanged.

- **The XUDP uplink staged every datagram.** `serve_socks_udp_vless_xudp` sized a `UDP_BUF + 64` buffer and `encode_into`d the payload into it, so every byte a SOCKS association sent was copied once, and every association held a 64 KiB buffer to hold one datagram. A mux payload is framed, not sealed: the header goes into a 64-byte buffer and the payload goes to the socket from where it was read, as the second `writev` part. One copy per byte removed, one syscall unchanged, 64 KiB of per-association memory gone. `xudp_uplink_hands_the_payload_over_by_pointer` is the gate: the returned second part's base **is** the relay's read buffer, and header-plus-payload still equals `encode_into`'s single-buffer frame at 1 400 bytes. The framer keeps the refusal `encode_into` had — a payload longer than the two-byte length field is a panic, not a wrap — which `an_xudp_datagram_longer_than_a_frame_is_refused_not_truncated` holds. The reply reader's source slot is also written only when the client's source changes, so the steady state takes no lock per datagram; the association loopback still answers every datagram on the right socket.
- **The XUDP reply gathered the datagram before sending it.** The reader built `[0,0,0] | socks address | payload` in a `UDP_BUF` buffer and called `send_to`, so every reply carried one copy of its payload and one more 64 KiB buffer per association. The head is 22 bytes at most and `sendmsg` takes it and the payload as two segments: one call, unchanged, and no payload byte enters user space a second time. `a_udp_reply_hands_the_payload_over_by_pointer` asserts the second segment's base is the payload's and that the two parts parse back as the same SOCKS5 datagram; `socks_associate_reaches_two_udp_targets_over_one_mux_connection` still pins the bytes on a real socket. Where the platform has no `sendmsg` — std has no vectored UDP send — the two parts are gathered into one buffer per datagram, so the fallback keeps the copy it cost before and one allocation it did not; that is the trade, and the pointer gate is what separates the forms.
- **The client's mux downlink wrote once per frame.** A read that held eight frames cost eight `write` calls to the app's socket. `mux_pool_downlink` gathers up to `MUX_DOWN_BATCH` replies and hands their own buffers to one `write_all_parts`, so 64 KiB is one call where a frame at a time was eight. What it removes is calls, not copies: `dispatch` still copies each payload out of the demux's framing buffer, because the reply crosses to the flow's writer thread. `a_mux_downlink_hands_a_batch_of_frames_over_in_one_call` drives eight replies through a sink that records its call shape: one call, eight segments, and each segment's base **is** the reply's own buffer.
- **The client's uplink wrote once per 8 KiB read.** `relay_pool_flow` read an 8 KiB slice and handed the carrier its own two-part write, so a bulk upload paid one read and one `writev` per 8 KiB. It reads `MUX_READ_SLICE`, eight frame-sized chunks, and the carrier encodes the eight heads ahead of the write and hands the kernel sixteen parts — head, payload, head, payload — as one `writev`: 64 KiB costs one read and one call where the former shape cost eight of each. The read fills the thread's shared window, not a per-flow buffer: the window is allocated and zeroed once per thread and refilled, where every connection paid its own 64 KiB zeroed allocation before; `the_mux_window_is_one_allocation_per_thread` holds the base and capacity across 1 024 refills and counts zero allocations, which is `read-window-allocations`. No payload byte is copied: every part is a slice of the read buffer, so the uplink copy `## What we removed` took out stays gone. The wire is the same eight 8 KiB keeps in the same order, which `a_bulk_uplink_frames_eight_keeps_in_one_write` proves by decoding the recorded call and requiring every payload byte, and `uplink-frames-per-write 8` is the count that test reads.
- **The server's downlink wrote once per origin read.** The flow read 8 KiB and wrote one `Keep`, so a 64 KiB echo cost eight reads and eight `writev`s. It reads `MUX_READ_SLICE` (64 KiB) through the same per-thread window, splits the read into at most eight `Keep`s, encodes their heads ahead of the payloads and hands the kernel up to sixteen parts as one `writev`; the session's framing buffer reads the same 64 KiB, so the client-to-origin side pays one read per batch too. The lane owns no payload buffer, so a carrier's downlink memory is one window per `MUX_LANES` worker rather than one per live flow; `two_mux_lanes_share_the_thread_read_window` steps two lanes on one thread and requires the same payload base. `server-downlink-frames-per-write 8` is the count, `a_mux_write_batch_hands_every_frame_over_in_one_call` drives eight frames through a sink that records one call and each payload's own base, and `a_mux_server_downlink_moves_a_batch_per_step` drives a 64 KiB origin read through one `step` and sees one call where the old 8 KiB chunk cost eight; the loopback carriers pin the bytes. The payload stays where the read put it, so the zero-copy claim is unchanged. The batch holds the shared write lock across the whole 64 KiB where the old code took it once per 8 KiB frame: one acquisition for the same bytes, and the session's write timeout still bounds a client that stops reading.
- **The server's downlink over a shared carrier wrote one pair at a time.** `MuxWire::Tunnel` looped the encoded batch and called `write_frame_parts` for each frame, so a sealed carrier saw sixteen writes for one 64 KiB batch and the Shadowsocks writer sealed every 8-byte head and every 8 KiB payload as its own chunk. The tunnel hands the whole part list to its carrier under one lock. `SsMuxWriter::write_vectored` puts four of those same part-sized chunks in its four slots and hands the four sealed runs to one `write_all_runs`, so 64 KiB is four sealed writes where it was sixteen, with every chunk boundary, length and sealed byte unchanged; `CarriedWriter::write_vectored` stages each part as its own frame in the existing buffer and writes once, so the frame bytes and order are unchanged and sixteen carrier writes become one. `a_sealed_mux_batch_groups_the_old_chunks_into_four_writes` is the Shadowsocks byte-for-byte differential, `a_carried_mux_batch_reaches_the_carrier_in_one_write` is the VMess one, and `a_tunnel_mux_batch_hands_every_frame_over_in_one_call` drives all sixteen parts through the tunnel into one vectored call. What is **not** removed: the sealed writer still copies each part into its seal or staging buffer, because the AEAD seals in place; the direct `MuxWire::Conn` path is unchanged and still writes the caller's buffers; and neither writer adds a buffer.
- **`mux::decode` read the fixed head four times.** `meta[0]`, `meta[1]`, `meta[2]` and `meta[3]` were four indexed reads, each with its own length check and panic path, even though `meta_len >= FIXED` had already proved the bytes were in the slice. One `split_first_chunk::<FIXED>` replaces them: one length compare instead of four. The bytes are identical by construction and `every_domain_length_survives_a_round_trip` plus the frame vectors still walk every status, option and length.
- **`mux::decode` asked whether a `Keep` carried a destination on every frame, whatever its status.** A `let udp = meta.get(at) == Some(&Network::Udp.byte())` ran before the status branch, so `New` computed it and short-circuited past it, `End` and `KeepAlive` computed it and never read it, and the bulk TCP `Keep` — the frame a settled session is almost entirely made of — built an `Option` and compared two `Some`s just to answer "is there a byte here, and is it UDP." The head split already cut the metadata at `FIXED`, so `meta_rest` is that byte-or-nothing; a `match` on the status the frame already carries asks `meta_rest` only for a `Keep`, and the empty `meta_rest` of a plain `Keep` short-circuits on one length test with no option and no compare. The target/no-target decision and the consumed length are unchanged for every status against a bare head, a head naming UDP, and a head forging the TCP destination the encoder itself refuses — `every_status_decides_its_target_from_the_bytes_a_head_split_reveals` walks all of them.


## Time

**Not measured yet.** `ferrox-bench` gate 6 compares Mux rows field-for-field and requires zero allocations on both sides; that is a correctness and allocation gate, not a clock. The clock is `.github/workflows/parity.yml`, and its cells are listed in the [benchmark matrix](../benchmarks/matrix.md). No CI artefact has been read.

<!-- scope:begin -->
- paths: crates/ferrox-core/src/mux.rs
- symbols: mux
- scenarios: vless-raw-mux, vmess-raw-mux, trojan-raw-mux, shadowsocks-raw-mux, shadowsocks2022-raw-mux
- go: ./common/mux/..., ./common/xudp/...
<!-- scope:end -->
