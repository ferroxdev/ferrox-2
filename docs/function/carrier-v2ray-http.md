# The v2ray HTTP carrier

This carrier is the sing-box `v2rayhttp` transport: plaintext is HTTP/1.1, TLS or REALITY is HTTP/2, and `network: "h3"` is HTTP/3 over TLS. The TCP listener accepts HTTP/1.1 and HTTP/2 on one address by checking for the HTTP/2 connection preface before reading an HTTP/1.1 head; H3 is a QUIC listener on UDP. A request is only an envelope: once the request or response head has been consumed, the connection is a byte pipe for the protocol above it.

## Data path

```mermaid
graph TD
    C["payload from the protocol above"] --> P{"plaintext or TLS/REALITY?"}
    P -- "plaintext: HTTP/1.1" --> H["lazy request head: METHOD path HTTP/1.1,<br/>Host and configured headers"]
    H --> W["first payload write coalesces the head<br/>and payload into one gathered write"]
    W --> S1["server: sniff the HTTP/2 preface,<br/>otherwise read the head, validate it,<br/>write 200 and keep the bytes that rode behind it"]
    P -- "TLS/REALITY: HTTP/2" --> H2["HEADERS block: :method :path :scheme :authority<br/>plus configured headers; then DATA frames"]
    H2 --> S2["H2 stream service: validate method, path,<br/>host and escaping, answer :status 200,<br/>serve the protocol on H2StreamReader and HttpSink"]
    P -- "TLS: HTTP/3" --> H3["QPACK HEADERS block: :method :path :scheme :authority<br/>plus configured headers; then DATA frames<br/>on one QUIC bidirectional stream"]
    H3 --> S3["H3 stream service: validate method, path,<br/>host and escaping, answer :status 200,<br/>serve the protocol on H3Reader and HttpSink::h3"]
    S1 --> R["protocol payload"]
    S2 --> R
    S3 --> R
    R --> X["the next protocol's relay path:<br/>no framing bytes and no extra sink buffer"]
```

The HTTP/1.1 request is written lazily on the first payload write. Its head and that payload go out as one gathered write, and a failed first write restores the pending head so the next write cannot silently drop it. On plaintext relays, later offers use the socket's nonblocking write path: a partial write reports the taken prefix and a full or timed-out write parks the lane, so the relay retries the remainder instead of treating a write timeout as a dead carrier. The response reader accepts only status `200`, strips the response head and keeps every byte that arrived with it. The server writes `200 OK`, `Cache-Control: no-store` and configured response headers once, then hands the same buffered prefix and socket to the protocol handler; its HTTP/1.1 `413` carries those headers too, while a bad host, path or method answer is bare.

Over TLS or REALITY without `network: "h3"` the request uses HTTP/2 directly; H3 is the TLS-only QUIC shape described below. There is no `Content-Length`, `Transfer-Encoding` or default `User-Agent` on the HTTP/1.1 request, matching the reference. Configured `httpSettings.host`/`h2Settings.host`/`h3Settings.host` is the HTTP authority (rotated per request when the list has several; plaintext `headers.Host` wins for HTTP/1.1), not the TLS SNI; without one, plaintext uses the dialled host and HTTP/2 and HTTP/3 use `www.example.com`. The client escapes the configured path as a URL path (preserving valid `%XX` escapes); the server checks any configured host (when any), the configured path prefix and the configured method, and answers `400` for a bad host or malformed escape, `404` for a bad path or method and `413` for an HTTP/1.1 `Content-Length` above 72 KiB (73728 bytes). HTTP/1.0 without a `Host` is still served when no host allow-list is configured.

The HTTP/2 side does not add a second HTTP implementation: it uses the same `H2Client`/`H2Service` demux and `H2StreamOut` as xHTTP and gRPC. `HttpSink` passes DATA through `H2StreamOut` batches, and the H2 stream's own flow-control window is the relay's read window; the underlying H2 connection remains open for the listener's other streams. Each H2 request is one stream, and the sink ends that stream when it is closed or its last clone is dropped. Outbound TLS/REALITY clients share one pooled H2 connection per destination, server host, HTTP settings, TLS/REALITY identity and key-log sink; a stream lease stays with the sink until the last clone drops. This covers the VLESS/VMess/Trojan/Shadowsocks tunnel, mux, UDP and TLS-carried SOCKS/HTTP outbound dials. When that connection is at its stream limit, an extra dial is one-off rather than added to the pool.

The HTTP/3 side reuses the xHTTP H3 primitives (`H3Client`, `H3Reader`, `H3StreamOut`) and quiche rather than a second HTTP/3 stack. `network: "h3"` parses as `Carrier::Http` with `httpSettings.h3 = true`; `h3Settings` is the preferred block when present, otherwise `httpSettings`/`h2Settings`, and the host/path/method/headers validation matches the HTTP/2 shape. H3 requires `security: tls`: a plaintext H3 dial, a REALITY+H3 dial and an H3 inbound without a certificate are refused, never downgraded to H1/H2 or TCP. Outbound H3 pools one QUIC connection per destination, host, HTTP settings, TLS identity and log sink; a pooled connection with a live request stream is never evicted as idle, a closed connection is retired and replaced, and a connection at its stream limit is bypassed with a one-off dial. `idleTimeout` bounds the QUIC idle clock on both roles and the pool evicts an idle entry; `pingTimeout` makes an idle client send an ack-eliciting PING through quiche's `send_ack_eliciting` on each timer sweep, rescheduling the peer's QUIC idle clock. The server binds a UDP listener and serves each QUIC stream as one bidirectional request. `H3StreamOut` writes blocking DATA frames and sends FIN when the sink closes; a client H3 write hands the caller's slice to `quiche::stream_send`, one copy into the connection's send buffer, instead of staging it in `Bytes` first. No allocation checker covers that H3 path yet. The VLESS/VMess/Trojan tunnel, mux and UDP paths select the H3 branch; Shadowsocks datagrams ride H3 through mux, or raw UDP without a stream carrier. Both roles pin ALPN `h3` for the QUIC endpoint.

## What was removed, and what remains

Against sing-box, this removes the Go `net/http` server and `http2.Transport` stack from the hot path: no per-connection `bufio` pool, no separate `BadHTTP` wrapper, and no second copy between the HTTP body and the proxy protocol. Against xray-core there was no HTTP transport to port; the implementation reuses this tree's H2 frames, HPACK decoder and window accounting instead of introducing another framing layer. Against Zray-Core there is no equivalent v2ray HTTP carrier.

What is not removed: the HTTP/1.1 head is read into one small owned buffer and the bytes that arrive with that head are consumed from that same buffer without a second copy; TLS/REALITY keep their record copies; HTTP/2 DATA is framed by the shared carrier, with a small scatter building its frame group on the stack, and the response writer keeps its stream cell so a body write finds its window without the stream-table lookup, gated by `xhttp_h2::tests::a_cached_response_writer_uses_its_stream_cell`; H3 DATA is framed on a QUIC stream and its writes are blocking rather than readiness-driven. The H2 and H3 pools each hold one connection and start a one-off dial beyond its stream capacity; H3 idle expiry, its QUIC idle clock and its client keepalive PING are driven by `idleTimeout` and `pingTimeout`, while H2 `idleTimeout`/`pingTimeout` are parsed and accepted but do not yet drive expiry or keepalive pings. The HTTP/1.1 response reader trusts the `200` status and passes the body through without decoding `Transfer-Encoding` or `Content-Length`; that matches the tunnel response the pinned servers write, but it is not a general HTTP client.

## Measured

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-relayed-byte | UNBLESSED | scripts/count-ops.sh |
| memory-copies-per-relayed-byte | UNBLESSED | no copy checker yet |
| nanoseconds-per-relayed-byte | UNBLESSED | .github/workflows/benchmark-matrix.yml |
<!-- counts:end -->

`v2rayhttp::tests::a_failed_first_write_keeps_the_pending_request_head` gates the pending-head restoration over an in-memory writer, `a_timed_out_plain_http_offer_parks_the_lane` and `a_partial_plain_http_offer_reports_the_taken_prefix` gate plaintext readiness and partial takes, `h1_response_keeps_the_tail_in_the_head_buffer` and `h2_sink_batches_a_small_scatter_without_allocation` gate the removed copies and allocation, and `dropping_the_last_sink_closes_the_transport_once` gates the last-clone teardown. `proxy::tests::vless_over_plain_http_carries_an_echo`, `vless_over_tls_v2ray_http_h2_carries_an_echo` and `vless_over_tls_v2ray_http_h3_carries_an_echo` drive the end-to-end VLESS round trip over a real loopback socket for the HTTP/1.1, TLS HTTP/2 and TLS HTTP/3 shapes. The unit tests for request parsing, path decoding and status validation pin the host/path/method verdicts without a connection; `h3_request_block_uses_qpack_fields` pins the HTTP/3 request block as QPACK literals, `http_pools_partition_by_identity_and_settings` and `h3_pools_partition_by_tls_identity_and_settings` pin pool keys, `xhttp_h3::tests::an_h3_ping_keeps_an_idle_connection_alive` gates the `pingTimeout` keepalive, and `xmux` tests gate H2 connection reuse and expiry. Share-link decoding keeps the HTTP method and headers in query links and VMess links; `http_share_links_keep_their_method_and_headers`, `an_h3_http_share_link_imports_as_h3`, and `a_http_share_with_malformed_headers_is_refused` gate the client config, and `http_method_and_headers_survive_a_vmess_round_trip` plus `http_method_and_headers_survive_a_query_link_round_trip` gate the share round trip.

## Time

Cells exist in `scripts/lib-matrix.sh`: `vless-http-down-8`, `vless-tls-http-down-8`, `vless-reality-http-down-8`, `vless-tls-http-h3-down-8`, the protocol-by-carrier `vmess`/`trojan` HTTP and `tls-http-h3` download rows, and the full-tier VLESS HTTP/HTTP3 up/duplex rows. The full matrix omits Shadowsocks HTTP and H3 cells because no pinned reference serves Shadowsocks over `v2rayhttp`. The standard VLESS HTTP/1.1 and HTTP/2 cells measure this carrier against sing-box because xray-core has no HTTP transport at its pin; the native H3 cells are ferrox-only single-engine measurements because no pinned reference serves native `v2rayhttp` over H3, and they still cover VLESS, VMess and Trojan both roles through the workspace loopbacks and matrix rows. The four counts above stay `UNBLESSED` until a CI runner reports them, rather than quoting a local run. Comparisons live in the [benchmark matrix](../benchmarks/matrix.md).

<!-- scope:begin -->
- paths: crates/ferrox-app/src/v2rayhttp.rs, crates/ferrox-app/src/xhttp_h3.rs
- symbols: HttpSettings, resolve_http, http_settings, serve_ss_v2ray_http, serve_ss_http3_inbound, serve_vless_v2ray_http, serve_vless_http3_inbound, serve_vless_http_session, relay_vless_http, serve_vmess_v2ray_http, serve_vmess_http3_inbound, tls_v2ray_http, tls_http_pool, reality_http_pool, pooled_http_pair, open_vless_http_mux, open_trojan_http_mux, open_vmess_http_udp, reality_identity, reality_log_sink, relay_vmess_http_carried, relay_trojan_http_carried, relay_vless_http_carried, serve_trojan_v2ray_http, serve_trojan_http3_inbound, serve_trojan_http_session
- scenarios: vless-http, vless-tls-http, vless-reality-http, vless-tls-http-h3, vmess-http, vmess-tls-http, vmess-tls-http-h3, trojan-http, trojan-tls-http, trojan-tls-http-h3
<!-- scope:end -->
