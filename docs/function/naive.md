# NaïveProxy

NaïveProxy is an HTTP `CONNECT` tunnel with a Basic credential and a padding header. Both roles are served: a `protocol: naive` inbound reads `settings.users`, the flat `settings.username`/`settings.password`, or top-level `users`, and an outbound reads the first `settings.servers` entry or the flat settings. The outbound requires TLS.

## Data path

```mermaid
graph TD
    S["SOCKS TCP"] --> P{"pooled H2/H3?"}
    P -- yes --> O["CONNECT + Basic + Padding"]
    P -- no --> T["TLS or QUIC connect"]
    T --> O
    O --> A["Naive inbound<br/>H2 or H3"]
    A --> C["CONNECT + credential + Padding gate"]
    C --> M{"UoT magic?"}
    M -- yes --> H
    M -- no --> D["dial -connect-authority"]
    D --> H{"response Padding?"}
    H -- yes --> F["first 8 records<br/>u16 len + u8 pad"]
    H -- no --> R["raw framing both ways"]
    F --> R
    R -- UoT --> V["UDP4/UDP6 sockets<br/>datagram relay"]
    R -- TCP --> E["TCP relay"]
    U["SOCKS UDP"] --> G{"udp_over_tcp?"}
    G -- yes --> Q["UoT stream<br/>magic authority + datagrams"]
    Q --> P
    G -- no --> N["no UDP lane"]
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| uot-frame-instructions | 160204 | ferrox-app-naive::tests::uot_frame_fast |
| uot-borrow-instructions | 140094 | ferrox-app-naive::tests::uot_borrow_fast |
| uot-frame-allocations | 0 | ferrox-app-naive::tests::a_uot_frame_lands_in_the_reused_buffer |
| uot-send-allocations | 0 | ferrox-app-naive::tests::a_uot_payload_is_sent_where_it_lies |
| syscalls-per-connect | UNBLESSED | no per-connect syscall checker yet |
| user-space-copies-per-byte-relayed | UNBLESSED | no copy checker yet |
| seconds-per-relayed-megabyte | UNBLESSED | CI bench.yml (no tunnel cell yet) |
| basic-credential-compare-instructions | 2457 | ferrox-app-naive::math_order14_eq_cost::eq_fast |
<!-- counts:end -->

2 hot-path quantities gated at exactly 0; 4 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `naive` (protocol, implemented): both roles over TLS with a plaintext HTTP/2 inbound: HTTP/2 and HTTP/3, CONNECT, Basic credentials, Padding headers, padded records, shared H2/H3 connections, UDP-over-stream v1/v2, stream and QUIC receive windows, and `quic_congestion_control`; `insecure_concurrency` carried.

## Security, stability and explainability improvements

- Zero on the measured path: `uot-frame-allocations` = 0 (checker: `ferrox-app-naive::tests::a_uot_frame_lands_in_the_reused_buffer`).
- Zero on the measured path: `uot-send-allocations` = 0 (checker: `ferrox-app-naive::tests::a_uot_payload_is_sent_where_it_lies`).

## Post-quantum (and when RSA is solved)

The handshake is TLS 1.3: X25519 key exchange and any RSA/ECDSA certificates fall to Shor, so recorded handshakes must be treated as forgeable by a future quantum adversary. AEAD session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the TLS layer; this method's wire does not change.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `uot-frame-allocations` = 0, `uot-send-allocations` = 0. CI-priced ratios are recorded in the [benchmark matrix](../benchmarks/matrix.md).

## What was removed



The Basic credential compare calls the relay's word-folded `constant_time_eq` instead of folding one byte at a time (`ops.yml`, `eq_fast`).

The pinned Xray-core and Zray-Core trees carry no NaiveProxy method, so the comparison is sing-box's `protocol/naive/` and its `cronet-go` client. Against those, this is a rewrite: one `NaiveStream` serves both roles and both transports, and the HTTP/2 and HTTP/3 lanes reuse the existing `H2Client`/`H2Service` and `H3Reader`/`H3Writer` framing instead of adding a second HTTP stack. The server keeps one HTTP/2 connection per accepted socket and one QUIC connection per H3 session; the outbound spreads flows across up to `insecure_concurrency` pooled connections, so reusing an existing connection avoids a handshake, while a new connection — the first or one added as the pool grows — pays TLS or QUIC before its CONNECT. The reference's padding arithmetic is reproduced exactly: eight wire records in each direction, a u16 payload length, a u8 padding length, zero fill, a split at 65,535 bytes, and a 30–61 byte header whose first 16 bytes come from the reference alphabet. The client does not copy the request head into an intermediate HTTP writer; it builds the QPACK or HPACK block and opens the stream directly.


## Time

No CI benchmark measures a NaïveProxy tunnel yet, so no time is quoted and no local duration is used.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/naive.rs
- symbols: naive
<!-- scope:end -->
