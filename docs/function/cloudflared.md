# cloudflared

A `protocol: cloudflared` inbound carries an Argo tunnel. The edge is reached over QUIC (`argotunnel` ALPN, SNI `quic.cftunnel.com`) or HTTP/2 (`h2.cftunnel.com`), with `auto` falling back from QUIC to HTTP/2 after five consecutive failures and `post_quantum` keeping QUIC. `http2` and `h2mux` select HTTP/2 directly.

Requests arrive as Cap'n Proto connect requests over QUIC data streams or as HTTP/2 data streams. The inbound resolves them against the remote ingress table, applies access checks and IP rules, and forwards to `http`, `https`, `unix`, `unix_tls`, `tcp`, `http_status`, `http://`, `https://`, `stream`, `bastion`, and `socks-proxy` services. HTTP/2 origins are used when requested and negotiated; WebSockets keep HTTP/1.1 and are relayed over HTTP/1.1 or RFC 6455 frames. The SOCKS and Bastion services use the websocket transport as their byte stream. UDP is carried through datagram v2 (`payload || 16-byte session || 0`) and v3 (registration, payload, and response frames), with a shared active-flow limiter across TCP streams and UDP sessions. ICMP echo packets in datagram v2/v3 are bridged with TTL/hop-limit decrement, Time Exceeded replies, trace registration, and direct DGRAM/RAW sockets. Direct Unix and Unix-TLS origins reuse HTTP/1.1 and HTTP/2 connections under `keepAliveConnections` and `keepAliveTimeout`, resetting the pool when a config applies. Access-required requests verify the `Cf-Access-Jwt-Assertion` against the issuer JWKS (RS/PS/ES, including P-521) with a cached key set, and the auto datagram version is refreshed from the remote `dv3_2` feature record at startup and hourly.

## Data path

```mermaid
graph TD
    E["Cloudflare edge<br/>QUIC or HTTP/2"] --> R["register connection<br/>Cap'n Proto over control stream"]
    E --> C["connect request<br/>ingress + access + IP rules"]
    C --> S{"service kind"}
    S -- "http_status" --> H["status response"]
    S -- "http / https / unix / unix_tls" --> O["origin HTTP/1.1 or HTTP/2"]
    S -- "stream / bastion / socks-proxy" --> W["websocket bytes<br/>relay or SOCKS dial"]
    E --> D["datagram v2 / v3<br/>UDP sessions + ICMP bridge"]
    O --> P["direct Unix origin pool<br/>HTTP/1.1 + HTTP/2 idle"]
    O --> B["relay response + body"]
    W --> B
    H --> B
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-connect | UNBLESSED | scripts/count-ops.sh |
| payload-copies-per-frame | UNBLESSED | scripts/count-ops.sh |
| origin-head-reads-whole-response | 1 | ferrox-app-cloudflared::tests::an_origin_response_head_is_one_buffered_read_and_leaves_the_body |
| nanoseconds-per-connect | UNBLESSED | .github/workflows/bench.yml |
| socks-host-decode-instructions | 1280 | ferrox_app::cloudflared::socks_host_cost::host_fast |
<!-- counts:end -->

4 still `UNBLESSED`; CI's `ops.yml` `method-ops` artifact prices the origin line scan against a preserved byte loop, the queued-datagram drain against the copied scratch path, the ICMPv6 checksum against the pseudo-header copy, and the v3 stack payload encoder against its heap-framed form. An HTTP/1 origin response head that arrives in one source read costs one read call, not one per byte; the buffered reader drains any bytes past the head before asking the source again, and an upgrade keeps the read tail for its relay.

## Why we're a superset

Ledger row `cloudflared` (protocol, implemented, matrix row 162): an Argo tunnel inbound with QUIC and HTTP/2 edge transports, Cap'n Proto control and config streams, remote ingress with access and IP-rule verdicts, HTTP/1.1 and HTTP/2 origins, WebSocket special services, datagram v2/v3, an ICMP bridge, pooled direct Unix origins, and OIDC JWKS verification.

## Security, stability and explainability improvements

- Counts above are the stability gate: every quantity measured here is named in the table, and unmeasured quantities stay `UNBLESSED` instead of being quoted.
- The active-flow limiter is shared by TCP streams and UDP sessions, and a limit of zero means unlimited in the reference's spelling.
- Access-required requests verify the signed Access JWT against the issuer JWKS before service dispatch; a missing or invalid assertion gets the reference's 403.
- Direct Unix and Unix-TLS origins reuse idle HTTP/1.1 and HTTP/2 connections, and the pool is cleared when a config applies.

## Post-quantum (and when RSA is solved)

The edge handshake is TLS 1.3: P-256 by default, with `post_quantum` selecting the hybrid X25519MLKEM768 group. Certificates on both the edge and origin sides still fall to Shor when RSA or ECDSA signatures are used, so recorded handshakes must be treated as forgeable by a future quantum adversary; AEAD session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the TLS layer, which the edge already offers behind `post_quantum`; the origin side follows the system TLS defaults.

## Are we faster than pinned projects?

Not yet priced against a pinned comparator in CI; the counts above are the gate, and unmeasured cells stay `UNBLESSED`.

## What was removed

No CI count has been retired or measured for cloudflared yet, so the count and time rows stay `UNBLESSED`. There was no earlier cloudflared path in this tree, so this is a rewrite against the pinned `sing-cloudflared` rather than a port; upstream code and tests are not copied. The implementation keeps the reference's wire behavior and spelling: same protocol selection and fallback, same Cap'n Proto and datagram layouts, same ingress and origin-request defaults, same SOCKS and access verdicts, and one shared flow limiter instead of a separate one per transport. HTTP/1.1 and HTTP/2 origin response trailers are relayed on HTTP/2 edge streams. Direct Unix origins pool idle connections rather than opening a fresh transport per request; the pool is cleared on a successful config apply. ICMP bridging and OIDC signature verification carry no relaxed reference path. A byte-at-a-time source read on HTTP/1 origin response heads and chunk sizes is gone: one 8 KiB stack buffer parses the head, carries the tail into the body, and is handed to a `101` upgrade relay intact, while body reads of 16 KiB bypass the buffer once the tail drains; the duplicate length-body copier was also folded into one helper. Header bytes and body bytes in the same source read are still staged through memory, and the body bytes in that tail pay one extra copy, in exchange for removing one `Read::read` call per header byte. Response-head and chunk lines are scanned and copied as buffer slices instead of pushing and checking one byte at a time, including a CRLF split across refills; a line at the 64 KiB cap leaves the remaining bytes for the next read. Origin lines now find their line feed through the shared eight-octet `foxy::octet_in` walk instead of `iter().position`, and PEM block search uses `foxy::bytes_in` instead of `windows(...).position`; `the_buffered_line_scan_costs_less_than_the_byte_loop` prices the line scan against the byte-at-a-time reader and `the_pem_needle_scan_costs_the_word_scan` sweeps every prefix and prices `pem_old`/`pem_new` in CI's ops artifact. What is not removed as part of that: the line probe still copies each line into its caller's `Vec`, and the PEM needle scan still compares the needle bytes at each candidate.
QUIC edge datagrams leave the connection queue as owned `Bytes` instead of being copied through a per-pump 64 KiB buffer and a fresh `Vec` per datagram, and that queue vector is reused across pumps. Datagram v2 frames reuse one caller-owned `Vec`, v3 payload frames encode into a stack buffer, and the ICMPv6 checksum sums the pseudo-header and message words directly instead of building a temporary pseudo-header packet. The datagram v2/v3 ingress still copies an ICMP packet into `PacketInfo::raw` and then into a send frame; those two copies remain. Cap'n Proto builders reserve one exact message buffer and write the stream header in place instead of growing and repacking, connect decoders read the first segment without copying it through `CapnpMessage`, metadata lists pre-size their vector, and `CapnpMessage::parse`/`read` keep the common single segment inline in a `SmallVec`; the `cloudflared-proof` CI rows compare head with base for byte-identical output and no allocation increase.

A SOCKS destination host read from the request now moves its received `Vec` into the `String` for valid UTF-8 and keeps the lossy fallback only for invalid bytes, instead of copying it through `String::from_utf8_lossy(...).into_owned()` every time. `cloudflared::socks_host_cost::the_socks_host_costs_one_buffer` sweeps valid, non-UTF-8 and truncated hosts against the old copy, keeps the input-sized capacity, and prices `host_fast` at 1280 Ir against 3312 Ir (`socks-host-decode-instructions`), asserting one allocation against the old two. What was not removed: edge, origin, and tunnel payloads are still copied through relay buffers, control and connect encoders still own one output `Vec`, `CapnpMessage::parse`/`read` still copy segment bytes, and the QUIC and HTTP/2 edge paths each carry their own framing code. The reference's `control_dialer` and `tunnel_dialer` overrides are not carried; edge discovery and edge dials use the system path. V3 UDP sessions live in one service-wide manager and their sender migrates when the same `requestID` registers on a new edge connection.

## Time

No CI benchmark cell measures a cloudflared flow, so `nanoseconds-per-connect` is `UNBLESSED` and no local duration is quoted.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/cloudflared.rs, crates/ferrox-app/src/cloudflared/*.rs, crates/ferrox-core/src/cloudflared.rs
- symbols: cloudflared
<!-- scope:end -->
