# The v2ray HTTP carrier

This carrier is the sing-box `v2rayhttp` transport: plaintext is HTTP/1.1, and TLS or REALITY is HTTP/2. The server accepts both shapes on one listener by checking for the HTTP/2 connection preface before reading an HTTP/1.1 head. A request is only an envelope: once the request or response head has been consumed, the connection is a byte pipe for the protocol above it.

## Data path

```mermaid
graph TD
    C["payload from the protocol above"] --> P{"plaintext or TLS/REALITY?"}
    P -- "plaintext: HTTP/1.1" --> H["lazy request head: METHOD path HTTP/1.1,<br/>Host and configured headers"]
    H --> W["first payload write coalesces the head<br/>and payload into one gathered write"]
    W --> S1["server: sniff the HTTP/2 preface,<br/>otherwise read the head, validate it,<br/>write 200 and keep the bytes that rode behind it"]
    P -- "TLS/REALITY: HTTP/2" --> H2["HEADERS block: :method :path :scheme :authority<br/>plus configured headers; then DATA frames"]
    H2 --> S2["H2 stream service: validate method, path,<br/>host and escaping, answer :status 200,<br/>serve the protocol on H2StreamReader and HttpSink"]
    S1 --> R["protocol payload"]
    S2 --> R
    R --> X["the next protocol's relay path:<br/>no framing bytes and no extra sink buffer"]
```

The HTTP/1.1 request is written lazily on the first payload write. Its head and that payload go out as one gathered write, and a failed first write restores the pending head so the next write cannot silently drop it. On plaintext relays, later offers use the socket's nonblocking write path: a partial write reports the taken prefix and a full or timed-out write parks the lane, so the relay retries the remainder instead of treating a write timeout as a dead carrier. The response reader accepts only status `200`, strips the response head and keeps every byte that arrived with it. The server writes `200 OK`, `Cache-Control: no-store` and configured response headers once, then hands the same buffered prefix and socket to the protocol handler; its HTTP/1.1 `413` carries those headers too, while a bad host, path or method answer is bare.

Over TLS or REALITY the request uses HTTP/2 directly. There is no `Content-Length`, `Transfer-Encoding` or default `User-Agent` on the HTTP/1.1 request, matching the reference. Configured `httpSettings.host`/`h2Settings.host` is the HTTP authority (rotated per request when the list has several; plaintext `headers.Host` wins for HTTP/1.1), not the TLS SNI; without one, plaintext uses the dialled host and HTTP/2 uses `www.example.com`. The client escapes the configured path as a URL path (preserving valid `%XX` escapes); the server checks any configured host (when any), the configured path prefix and the configured method, and answers `400` for a bad host or malformed escape, `404` for a bad path or method and `413` for an HTTP/1.1 `Content-Length` above 72 KiB (73728 bytes). HTTP/1.0 without a `Host` is still served when no host allow-list is configured.

The HTTP/2 side does not add a second HTTP implementation: it uses the same `H2Client`/`H2Service` demux and `H2StreamOut` as xHTTP and gRPC. `HttpSink` passes DATA through `H2StreamOut` batches, and the H2 stream's own flow-control window is the relay's read window; the underlying H2 connection remains open for the listener's other streams. Each H2 request is one stream, and the sink ends that stream when it is closed or its last clone is dropped. Outbound TLS/REALITY clients share one pooled H2 connection per destination, server host, HTTP settings, TLS/REALITY identity and key-log sink; a stream lease stays with the sink until the last clone drops. This covers the VLESS/VMess/Trojan/Shadowsocks tunnel, mux, UDP and TLS-carried SOCKS/HTTP outbound dials. When that connection is at its stream limit, an extra dial is one-off rather than added to the pool.

## What was removed, and what remains

Against sing-box, this removes the Go `net/http` server and `http2.Transport` stack from the hot path: no per-connection `bufio` pool, no separate `BadHTTP` wrapper, and no second copy between the HTTP body and the proxy protocol. Against xray-core there was no HTTP transport to port; the implementation reuses this tree's H2 frames, HPACK decoder and window accounting instead of introducing another framing layer. Against ZeroNet there is no equivalent v2ray HTTP carrier.

What is not removed: the HTTP/1.1 head is parsed into a small owned buffer and the bytes that arrive with that head are copied into the reader's prefix; TLS/REALITY keep their record copies; HTTP/2 DATA is framed by the shared carrier. The pool holds one connection and starts a one-off dial beyond its stream capacity; `idleTimeout`/`pingTimeout` are parsed and accepted but do not yet drive idle expiry or keepalive pings. The HTTP/1.1 response reader trusts the `200` status and passes the body through without decoding `Transfer-Encoding` or `Content-Length`; that matches the tunnel response the pinned servers write, but it is not a general HTTP client.

## Measured

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-relayed-byte | UNBLESSED | scripts/count-ops.sh |
| memory-copies-per-relayed-byte | UNBLESSED | no copy checker yet |
| nanoseconds-per-relayed-byte | UNBLESSED | .github/workflows/benchmark-matrix.yml |
<!-- counts:end -->

`v2rayhttp::tests::a_failed_first_write_keeps_the_pending_request_head` gates the pending-head restoration over an in-memory writer, `a_timed_out_plain_http_offer_parks_the_lane` and `a_partial_plain_http_offer_reports_the_taken_prefix` gate plaintext readiness and partial takes, and `dropping_the_last_sink_closes_the_transport_once` gates the last-clone teardown. `proxy::tests::vless_over_plain_http_carries_an_echo` and `vless_over_tls_v2ray_http_h2_carries_an_echo` drive the end-to-end VLESS round trip over a real loopback socket for the HTTP/1.1 and TLS HTTP/2 shapes. The unit tests for request parsing, path decoding and status validation pin the host/path/method verdicts without a connection; `http_pools_partition_by_identity_and_settings` pins pool keys, and `xmux` tests gate connection reuse and expiry. Share-link decoding keeps the HTTP method and headers in query links and VMess links; `http_share_links_keep_their_method_and_headers`, `an_h3_http_share_link_is_refused`, and `a_http_share_with_malformed_headers_is_refused` gate the client config, and `http_method_and_headers_survive_a_vmess_round_trip` plus `http_method_and_headers_survive_a_query_link_round_trip` gate the share round trip.

## Time

Cells now exist in `scripts/lib-matrix.sh`: `vless-http-down-8`, `vless-tls-http-down-8`, `vless-reality-http-down-8`, the protocol-by-carrier `vmess`/`trojan` HTTP download rows, and the full-tier VLESS HTTP up/duplex rows. The full matrix omits Shadowsocks HTTP cells because no pinned reference serves Shadowsocks over `v2rayhttp`. The standard VLESS cells measure this carrier against sing-box because xray-core has no HTTP transport at its pin. No CI run has reported their numbers yet, so the four counts above stay `UNBLESSED` rather than quoting a local run.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/v2rayhttp.rs
- symbols: HttpSettings, resolve_http, http_settings, serve_ss_v2ray_http, serve_vless_v2ray_http, serve_vless_http_session, relay_vless_http, serve_vmess_v2ray_http, tls_v2ray_http, tls_http_pool, reality_http_pool, pooled_http_pair, open_vless_http_mux, open_trojan_http_mux, open_vmess_http_udp, reality_identity, reality_log_sink, relay_vmess_http_carried, relay_trojan_http_carried, relay_vless_http_carried, serve_trojan_v2ray_http, serve_trojan_http_session
- scenarios: vless-http, vless-tls-http, vless-reality-http, vmess-http, vmess-tls-http, trojan-http, trojan-tls-http
<!-- scope:end -->
