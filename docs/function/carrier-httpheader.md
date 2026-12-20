# The HTTP masquerade carrier

VLESS and VMess and Shadowsocks and Trojan all ride this carrier, which is the cheapest one in the matrix: a request head with `Connection: upgrade` and a matching response, and then no framing at all. It exists so a connection looks like HTTP to something in the middle, and it costs one `memcmp`-shaped scan.

## Data path

```mermaid
graph TD
    C["client: POST or GET with the<br/>camouflage head"] --> S["server: one read into the buffer<br/>it hands on, scan CRLFCRLF there"]
    S --> S2["the head ends at the returned offset,<br/>its tail stays in that buffer"]
    S2 --> V["validate path and host"]
    V --> B["inner socket: bytes in, bytes out"]
    B --> Z["0 framing bytes added<br/>1 copy per byte, the relay's own"]
```

## Counts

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

9 hot-path quantities gated at exactly 0; 1 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `carrier-httpheader` (carrier, implemented): one-shot request/response camouflage, both roles

## Security, stability and explainability improvements

- Zero on the measured path: `head-tail-allocations` = 0 (checker: `ferrox-app-httpheader::tests::the_record_head_hands_over_the_buffer_it_filled`).
- Zero on the measured path: `chunked-body-line-allocations` = 0 (checker: `ferrox-app-httpheader::tests::a_chunked_body_is_skipped_without_a_line_allocation`).
- Zero on the measured path: `request-staging-copies-per-dial` = 0 (checker: `ferrox-app-httpheader::tests::the_request_reaches_the_write_as_the_runs_it_is_made_of`).
- Zero on the measured path: `request-buffer-allocations-per-dial` = 0 (checker: `ferrox-app-httpheader::tests::the_request_reaches_the_write_as_the_runs_it_is_made_of`).

## Post-quantum (and when RSA is solved)

The handshake is TLS 1.3: X25519 key exchange and any RSA/ECDSA certificates fall to Shor, so recorded handshakes must be treated as forgeable by a future quantum adversary. AEAD session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the TLS layer; this method's wire does not change.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `head-tail-allocations` = 0, `chunked-body-line-allocations` = 0, `request-staging-copies-per-dial` = 0, `request-buffer-allocations-per-dial` = 0.

## Request headers

The camouflage request now carries the configured `header.request.headers` after its `Host` line. `tcp_http_request` resolves the request block from `rawSettings` first and `tcpSettings` second, and only when `header.type` is `http`, so a raw carrier's request is read the way the reference builds it. The configured lines reach the gathered write unchanged, and `httpheader::tests::a_configured_header_reaches_the_camouflage_request` reads a configured `X-Custom` off the wire. This carrier does not add the browser default set: the reference's tcp-http writer emits the request's own header list, and that is what this builder does.

## What we removed

The dial's own request. It was formatted into a `String` — one allocation per handshake, and every octet of it copied there before the socket read it again — and it is now five runs handed to the carrier's coalescing write, so the path and host octets reach the socket where they lie. `request-staging-copies-per-dial` and `request-buffer-allocations-per-dial` are both `0`, witnessed by `the_request_reaches_the_write_as_the_runs_it_is_made_of`, which asserts the segment pointers *are* the caller's `path` and `host` — what a staged buffer cannot imitate — and that the bytes it concatenates are the ones the removed formatter wrote. One write call per dial either way, which the same gate counts as `write-calls-per-dial 1`: a `writev` of five segments on a socket, one coalesced record on a TLS session. The serve side had nothing to lose: its `200` is one static octet string already, and it stays one `write`.

The Rust reference still stages it: `render_request` renders into `String::with_capacity(256)` and returns `into_bytes()` (`xray-transport/src/headers/http.rs:201-225`), so a dial there pays a 256-byte heap buffer and a copy of every octet into it; this carrier pays neither.

## Time

**Not measured yet.** The HTTP camouflage scenarios run in `benchmark-matrix.yml` and `parity.yml`; no CI artefact has been read.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/httpheader.rs
- symbols: httpheader
- go: ./transport/internet/headers/...
<!-- scope:end -->
