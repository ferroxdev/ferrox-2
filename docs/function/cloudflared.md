# cloudflared

A `protocol: cloudflared` inbound carries an Argo tunnel. The edge is reached over QUIC (`argotunnel` ALPN, SNI `quic.cftunnel.com`) or HTTP/2 (`h2.cftunnel.com`), with `auto` falling back from QUIC to HTTP/2 after five consecutive failures and `post_quantum` keeping QUIC. `http2` and `h2mux` select HTTP/2 directly.

Requests arrive as Cap'n Proto connect requests over QUIC data streams or as HTTP/2 data streams. The inbound resolves them against the remote ingress table, applies access checks and IP rules, and forwards to `http`, `https`, `unix`, `unix_tls`, `tcp`, `http_status`, `http://`, `https://`, `stream`, `bastion`, and `socks-proxy` services. HTTP/2 origins are used when requested and negotiated; WebSockets keep HTTP/1.1 and are relayed over HTTP/1.1 or RFC 6455 frames. The SOCKS and Bastion services use the websocket transport as their byte stream. UDP is carried through datagram v2 (`payload || 16-byte session || 0`) and v3 (registration, payload, and response frames), with a shared active-flow limiter across TCP streams and UDP sessions.

## Data path

```mermaid
graph TD
    E["Cloudflare edge<br/>QUIC or HTTP/2"] --> R["register connection<br/>Cap'n Proto over control stream"]
    E --> C["connect request<br/>ingress + access + IP rules"]
    C --> S{"service kind"}
    S -- "http_status" --> H["status response"]
    S -- "http / https / unix / unix_tls" --> O["origin HTTP/1.1 or HTTP/2"]
    S -- "stream / bastion / socks-proxy" --> W["websocket bytes<br/>relay or SOCKS dial"]
    E --> D["datagram v2 / v3<br/>UDP session lane"]
    O --> B["relay response + body"]
    W --> B
    H --> B
```

## Measured

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-connect | UNBLESSED | scripts/count-ops.sh |
| payload-copies-per-frame | UNBLESSED | scripts/count-ops.sh |
| nanoseconds-per-connect | UNBLESSED | .github/workflows/bench.yml |
<!-- counts:end -->

## What was removed

No CI count has been retired or measured for cloudflared yet, so the count and time rows stay `UNBLESSED`. The implementation keeps the reference's wire behavior and spelling: same protocol selection and fallback, same Cap'n Proto and datagram layouts, same ingress and origin-request defaults, same SOCKS and access verdicts, and one shared flow limiter instead of a separate one per transport. What is not carried is named in the README row: response trailers, ICMP bridging, a TCP origin connection pool, and full OIDC JWKS signature verification.

## Time

No CI benchmark cell measures a cloudflared flow, so `nanoseconds-per-connect` is `UNBLESSED` and no local duration is quoted.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/cloudflared.rs, crates/ferrox-core/src/cloudflared.rs, crates/ferrox-app/src/proxy.rs, crates/ferrox-app/src/xhttp_h2.rs, crates/ferrox-app/src/quic.rs
- symbols: cloudflared
- scenarios: cloudflared
<!-- scope:end -->
