# The HTTP masquerade carrier

VLESS and VMess and Shadowsocks and Trojan all ride this carrier, which is the cheapest one in the matrix: a request head with `Connection: upgrade` and a matching response, and then no framing at all. It exists so a connection looks like HTTP to something in the middle, and it costs one `memcmp`-shaped scan.

`read_http_head_kept` is the interesting part and it is shared with every carrier that has a handshake head and a place to put the tail. It reads once into the buffer it hands back, finds `\r\n\r\n` there, and returns the offset where the head ends: one call per round instead of the `peek`-then-re-read it replaces, and whatever rode in behind the delimiter is already the reader's own prefix instead of a second trip through the socket. `httpheader::tests::the_bytes_behind_the_head_reach_the_relay_without_a_syscall` hands the reader that buffer over a delegate that panics on any `read`, so the row is zero because the reader never reaches it. The first round opens at 2048 octets, so a common camouflage head is one allocation rather than the 512-byte round that reallocated and re-copied it; `proxy::tests::a_common_head_is_one_allocation_and_a_full_window_is_three` holds that count over twelve dials, and the 8 KiB limit stays a limit rather than a per-handshake buffer. The two callers that have nowhere to put a tail — the `http` front, whose prefix goes to a one-buffer `CONNECT` writer, and the Shadowsocks rung, which waits inside a `peek` for the first byte of a request packet — keep `read_http_head` and pay its `peek` plus its re-read.

The record halves, which have no `peek` to lose, took the same shape when `read_exact_head` became that loop: `HeadReader { prefix, at }` is handed the read's own buffer with the cursor past the head, so the octets behind the delimiter never leave the allocation they were read into (`head-tail-allocations 0`, witnessed by `httpheader::tests::the_record_head_hands_over_the_buffer_it_filled`, which fails the base arithmetic if the tail is `split_off` into a buffer of its own).

## Request headers

The camouflage request now carries the configured `header.request.headers` after its `Host` line. `tcp_http_request` resolves the request block from `rawSettings` first and `tcpSettings` second, and only when `header.type` is `http`, so a raw carrier's request is read the way the reference builds it. The configured lines reach the gathered write unchanged, and `httpheader::tests::a_configured_header_reaches_the_camouflage_request` reads a configured `X-Custom` off the wire. This carrier does not add the browser default set: the reference's tcp-http writer emits the request's own header list, and that is what this builder does.

## Data path

```mermaid
graph TD
    C["client: POST or GET with the<br/>camouflage head"] --> S["server: one read into the buffer<br/>it hands on, scan CRLFCRLF there"]
    S --> S2["the head ends at the returned offset,<br/>its tail stays in that buffer"]
    S2 --> V["validate path and host"]
    V --> B["inner socket: bytes in, bytes out"]
    B --> Z["0 framing bytes added<br/>1 copy per byte, the relay's own"]
```

## Measured

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| framing-bytes-added | 0 | ferrox-app-httpheader::tests::header_carries_an_echo_over_loopback |
| head-tail-read-syscalls | 0 | ferrox-app-httpheader::tests::the_bytes_behind_the_head_reach_the_relay_without_a_syscall |
| head-tail-allocations | 0 | ferrox-app-httpheader::tests::the_record_head_hands_over_the_buffer_it_filled |
| chunked-body-line-allocations | 0 | ferrox-app-httpheader::tests::a_chunked_body_is_skipped_without_a_line_allocation |
| prefix-bytes-held-after-walk | 0 | ferrox-app-httpheader::tests::the_bytes_behind_the_head_reach_the_relay_without_a_syscall |
| write-calls-per-dial | 1 | ferrox-app-httpheader::tests::the_request_reaches_the_write_as_the_runs_it_is_made_of |
| request-staging-copies-per-dial | 0 | ferrox-app-httpheader::tests::the_request_reaches_the_write_as_the_runs_it_is_made_of |
| request-buffer-allocations-per-dial | 0 | ferrox-app-httpheader::tests::the_request_reaches_the_write_as_the_runs_it_is_made_of |
| record-lane-segment-allocations-per-dial | 0 | ferrox-core-tls::rustls_backend::tests::the_camouflage_gather_coalesces_without_a_heap_buffer |
| user-space-copies-per-byte-relayed | 1 | ferrox-app-proxy::tests::carried_streams_round_trip_behind_the_http_camouflage |
| pinned-threads-per-silent-vmess-request | 0 | ferrox-app-vmess::tests::a_silent_peer_cannot_pin_an_httpheader_vmess_request |
<!-- counts:end -->

## Ops

```bash
./scripts/count-ops.sh report \
  httpheader::tests::header_carries_an_echo_over_loopback 'proxy::kept_head_rounds'
```

`UNBLESSED`, as above. The reader named here is the one this carrier reaches; the `read_http_head` the page named before it is the `peek` reader row 49 left behind.

## Time

**Not measured yet.** The HTTP camouflage scenarios run in `benchmark-matrix.yml` and `parity.yml`; no CI artefact has been read.

## What we removed

The dial's own request. It was formatted into a `String` — one allocation per handshake, and every octet of it copied there before the socket read it again — and it is now five runs handed to the carrier's coalescing write, so the path and host octets reach the socket where they lie. `request-staging-copies-per-dial` and `request-buffer-allocations-per-dial` are both `0`, witnessed by `the_request_reaches_the_write_as_the_runs_it_is_made_of`, which asserts the segment pointers *are* the caller's `path` and `host` — what a staged buffer cannot imitate — and that the bytes it concatenates are the ones the removed formatter wrote. One write call per dial either way, which the same gate counts as `write-calls-per-dial 1`: a `writev` of five segments on a socket, one coalesced record on a TLS session. The serve side had nothing to lose: its `200` is one static octet string already, and it stays one `write`.

The Rust reference still stages it: `render_request` renders into `String::with_capacity(256)` and returns `into_bytes()` (`xray-transport/src/headers/http.rs:201-225`), so a dial there pays a 256-byte heap buffer and a copy of every octet into it; this carrier pays neither.

The price is named: the segment list is the shared `VECTOR_PARTS`-wide stack array every other carrier's frame write already fills, and the kernel copies five runs where it copied one. The user-space count is what `ops.yml` reads for this row, and a measured rise goes back. On the record lane the same five runs crossed the framer's four-slot stack bound and paid a heap `Vec<IoSlice>` every dial until this slice; the fix widened the bound, and the named price of that is a discarded empty-slot initialisation on every coalesced write narrower than the bound — three of them on the Vision framer's four-run writes now, because a `CONNECT` request is seven runs and the bound grew from five to seven so the foxy lane's own open could ride the stack too ([`carrier-foxy`](carrier-foxy.md)).

The head buffer after its walk. `HeadReader` keeps the read's own `Vec` so the octets pipelined behind the delimiter are delivered from where they landed, but once the last of them has been handed over nothing reads that buffer again, and a `clear` left its whole capacity — every byte of an 8 KiB-capped head — held idle for the life of the tunnel it was built on. The reader now drops it back to an empty `Vec` on the read that finishes the walk (the same shape `carrier-httpupgrade` already uses), so `prefix-bytes-held-after-walk` is `0`, witnessed by `the_bytes_behind_the_head_reach_the_relay_without_a_syscall`: the gate delivers the tail from the buffer it arrived in, asserts a zero-capacity prefix once it is spent, and then reaches the handle it had not touched for the tail. The ordinary head ends exactly at the delimiter, so there is no tail to deliver at all: the constructor drops the buffer at birth instead of holding it across every relay read that follows, and the same gate asserts a zero-capacity prefix for that shape over two reads that reach the handle straight away. The handoff itself is unchanged — the release moves the single `dealloc` that used to wait for the connection to close up to the last delivered byte, so the syscall count, the copies, and the bytes on the wire are all exactly what they were.

The head's zero fill after its first room. `kept_head_into` used to `resize` every read round against zero, so a head that arrived in four rounds wrote the same zeroed tail three times before the socket overwrote it. It now asks `ferrox_core::read::init_room` for the round and carries a watermark: the allocation's first room is zeroed once, a round that reuses that room writes the socket's bytes over bytes that already have a value, and only a round that grows the allocation zeroes the new bytes. The head's bytes, the round size and the limit are unchanged; no counter observes a `memset`, so this is prose and the allocation and syscall rows above are its checkers.

The chunked body's line-at-a-time read. `skip_chunked` used to ask the reader for one octet at a time to find each size line, its extension and its CRLF, so a body of many small chunks paid a read-family call per line byte before any payload was skipped. It now reads a 4 KiB `SKIP_ROOM` into one reused `pending`, scans each line where the read landed, copies only the chunk bytes the caller asked for, and hands whatever followed the end of the body back to `HeadReader::prepend`; `skip_exact` takes the same 4 KiB room instead of 512. The chunk sizes, the payload bytes and the tunnel's first bytes are unchanged, and the handoff is what keeps a pipelined tunnel byte from being eaten by the body skip. Each line is now borrowed from that `pending` and scanned where it lies, so the size line and every trailer line cost no allocation; `chunked-body-line-allocations` is `0`, witnessed by `a_chunked_body_is_skipped_without_a_line_allocation`, which skips a 64-chunk body out of an in-memory reader in one counted window. No counter here observes the read-call count, so that part stays prose rather than a row; the counted read-side claims above are unchanged.

The fifth run's heap trip. The dial hands the carrier five runs, one piece wider than the segment stack `coalesce` laid out for the Vision framer's four, so every TLS dial of this carrier entered the allocator for a `Vec<IoSlice>` it threw away one record later. The stack carried five for this gather and now carries seven, for the CONNECT open the foxy lane needed; this gather rides it either way: same segments, same single `write_vectored`, same record count, same bytes. `record-lane-segment-allocations-per-dial` is `0`, witnessed by `the_camouflage_gather_coalesces_without_a_heap_buffer`, which counts allocations across three gathers in one window — the shape the allocation rule demands, flat over a push/drain cycle, and it reads six when the stack is cut back to four, so the number sees the removal. The in-memory `request-buffer-allocations-per-dial` gate could never see this: its `Runs` sink is not the rustls framer, which is why the record lane needed a checker of its own.

Three things on the read side are named because they are easy to get wrong rather than because they were fixed:

- The 8 KiB head limit (`HEAD_LIMIT = 8192`) is a *limit*, not a buffer. A carrier that reads its head into a 64 KiB window to be safe pays 64 KiB of allocation per handshake to reject the same request one round later. `proxy::tests::a_kept_head_without_a_delimiter_is_refused` is the gate — it refuses an unterminated head and asserts the reader stopped at the limit — and `header_rejects_a_wrong_path` is the gate beside it for the wrong path.
- `read_http_head`'s `peek`-then-`read` is two syscalls per round and no allocation: the tail is `read_exact`'d straight into the head's own spare capacity, so the bytes are never staged in a second buffer and zero-filled before they are overwritten. `bytes_pipelined_behind_a_head_stay_in_the_kernel` is the gate that the second pass leaves the pipelined tail untouched.
- A timed-out read is retried until the head's own budget runs out (`proxy::budgets::head_arrival()`, `HEAD_DEADLINE`'s twenty seconds unless the config's `budgets` object restated it, the header budget the rest of this binary already gives a handshake), and the socket is armed with `RELAY_POLL` for the rounds if the caller armed nothing — so a peer that connects and stays quiet is a refused handshake, not a thread parked in `peek` or a loop that wakes once per poll forever. The price is two `setsockopt` per handshake (arm, restore); the socket is handed back with the timeout it came with, which the gate asserts. `a_quiet_peer_ends_both_head_readers_at_their_budget` is the gate. The `VMess` opening request behind this head runs under the same rule: `serve_httpheader` arms `RELAY_POLL` and decodes through `accept_request_bounded`, so a peer that answers the `200` and sends no request ends at `budgets::handshake()` instead of pinning the worker. The `mixed` front's one-byte sniff is the same rule now: it arms the greeting's own budget (`budgets::handshake()`, what the SOCKS path behind it already pays the sniff with) and restores untimed before the dispatch, so a client that connects and never speaks is a closed session, not a pinned thread — `proxy::tests::the_mixed_front_gives_up_a_client_that_never_speaks` is its gate.

## Pins

| what | where |
| --- | --- |
| head read, `BufferedReader`, `http.ReadRequest` | `upstream/xray-core/transport/internet/headers/` |
| `render_request`: the mask as a 256-byte `String`, then `into_bytes()` | `upstream/xray-core-rust/crates/xray-transport/src/headers/http.rs` |
| head read, pooled buffer | `upstream/sing-box` → `transport/v2rayhttp/` |
| `scanned` head scan, no over-read | `upstream/zeronet/crates/zero-transport/src/httpupgrade.rs` |

## CI scope

What a change here owes, read by `scripts/ci-scope.py`; see [`docs/ci-scope.md`](../ci-scope.md).

The record-lane gate sits in `ferrox-core`'s TLS framer, which `xtls-vision` also gates (`coalesce-segment-allocations`): `coalesce` stays shared infrastructure rather than joining this page's `paths`, so a change to it takes both rows' runs.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/httpheader.rs
- symbols: httpheader
- go: ./transport/internet/headers/...
<!-- scope:end -->
