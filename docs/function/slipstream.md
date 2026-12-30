# SlipStream

A `protocol: slipstream` outbound carries TCP streams through the pinned SlipStream DNS tunnel: DNS queries carry one complete QUIC packet each, and TXT answers carry the replies. The client and server share a small-packet QUIC v1 engine written against `rustls::quic` (TLS 1.3, ALPN `picoquic_sample`, SNI `test.example.com`), with query names encoded in lower-case base32 labels under the configured zone and inline labels split every 57 encoded characters. The client maps configured resolvers onto draft-11 QUIC paths when multipath is enabled (the default), binds an optional source port (including 53), selects DCUBIC or BBR, and can verify the server against a configured CA or SNI; Ferrox peers can advertise per-stream destination names behind a private transport parameter, while the upstream reference keeps its fixed target.

## Data path

```mermaid
graph TD
    S["SOCKS / routed flow"] --> C["SlipstreamClient<br/>small-packet QUIC over DNS"]
    C --> Q["DNS query builder<br/>lowercase base32 labels + zone"]
    Q --> R["resolver candidate rotation"]
    R --> X["SlipstreamServer UDP socket"]
    X --> P["DNS parser<br/>query name, TXT payload"]
    P --> E["Engine<br/>QUIC initial / handshake / 0-RTT / 1-RTT"]
    E --> B["stream bridge<br/>nonblocking target socket"]
    B --> T["stream target or fixed target TCP"]
    T --> B
    B --> E
    E --> A["TXT response builder<br/>EDNS payload, max 1232"]
    A --> R
    R --> C
    C --> S
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-connect | UNBLESSED | scripts/count-ops.sh |
| payload-copies-per-record | UNBLESSED | no copy checker yet |
| nanoseconds-per-record | 674000 | .github/workflows/slipstream.yml |
<!-- counts:end -->

3 still `UNBLESSED` pending CI pricing; `nanoseconds-per-record` is one warm 4 KiB fetch.

## Why we're a superset

Ledger row `slipstream` (obfuscation, partial): Small-packet QUIC over DNS TXT queries, per-stream targets behind a private transport parameter, parallel resolver carrier, source-port binding, DCUBIC/BBR, CA/SNI trust options, 0-RTT application data from a stored TLS 1.3 ticket, and draft-11 multipath: the multipath transport parameter advertising the local maximum path id, `PATH_ID` packet framing and `PATH_ACK` acknowledgments, `PATH_NEW_CID`/`PATH_RETIRE_CID`/`PATH_ABANDON`/`PATH_AVAILABLE`/`PATH_BACKUP`/`PATH_MAX_PATH_ID`/`PATH_BLOCKED` frames, per-path CID routing and path validation. Connection migration follows the peer path by CID. CI parity negotiates multipath with the pinned C, `slipstream-turbo` and `slipstream-rust` engines and passes every ordered pairing; the harness configures one resolver per role, so only path 0 is active in that cell. Turbo-compatible COBS-255 and Base64-CI query encodings, UDP/TCP response batching, DNS-over-TCP truncation fallback, DoT/DoH resolver transports, multi-domain zones and UDP fallback forwarding are implemented and exercised by the `features` job; adaptive multi-IP transport autoselection remains open.

## Security, stability and explainability improvements

- Counts above are the stability gate: every bound the wire carries is a checked row, and unmeasured quantities stay `UNBLESSED` instead of being quoted.

## Post-quantum (and when RSA is solved)

The handshake is TLS 1.3: X25519 key exchange and any RSA/ECDSA certificates fall to Shor, so recorded handshakes must be treated as forgeable by a future quantum adversary. AEAD session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the TLS layer; this method's wire does not change.

## Are we faster than pinned projects?

`.github/workflows/slipstream.yml` compares the pinned reference, `slipstream-turbo` and `slipstream-rust` against Ferrox on the same runner across cold start, warm 4 KiB and 1 MiB fetches, CPU after preflight, resident memory and queries per KiB, and gates parity on received bytes, including 1 MiB fetches from the Ferrox server to the C, turbo and rust clients. Current ratios are in that workflow's run report and the benchmark matrix at [`docs/benchmarks/matrix.md`](../benchmarks/matrix.md).

## What was removed

There was no earlier SlipStream path in this tree, so this is a rewrite against the pinned C implementation rather than a port. `quiche` 0.30 was rejected as the carrier because it enforces a 1200-byte minimum QUIC packet; the custom engine emits the small packets SlipStream needs, with its own packet-number spaces, recovery timers, stream flow control and DNS codec. Upstream C sources and certificates are not copied; the server builds its rustls identity from Ferrox's `CertEntry`, the client accepts the reference's test certificate by default, and a configured CA certificate replaces that permissive verifier.

DoH response handling reads the head terminator through `foxy::head_end` and chunk lines through `foxy::line_end`, keeps the header block as raw bytes instead of lower-casing a lossy `String` copy, and scans for the terminal zero chunk and header colons with `foxy::octet_in`; `http_cost::the_http_complete_scan_costs_the_word_scan`, `the_chunked_decode_scan_costs_the_word_scan` and `the_http_body_parse_costs_the_header_walk` sweep every prefix and malformed shape against the old string path, and CI prices `complete_old`/`complete_new`, `chunked_old`/`chunked_new` and `parse_old`/`parse_new`. What was not removed: the returned DoH body is still copied into a `Vec`, header value comparisons still walk bytes, and chunk sizes and status codes still parse from UTF-8 text.

What was not removed: DNS query and response payloads are copied into wire buffers each way, the client's pending query map and the server's per-connection packet queue own a `Vec<u8>` per packet, and stream data is copied through the per-stream `send`/`recv` buffers and the non-blocking bridge queues. Draft-11 multipath and connection migration are implemented in the engine; the parity cell exercises negotiated multipath on path 0, not simultaneous resolver paths. The server maps every stream to its configured target unless the peer advertises the per-stream destination transport parameter. 0-RTT application data is implemented for Ferrox peers: a stored TLS 1.3 ticket lets the client send streams before the handshake completes, and early data the server rejects is replayed in the 1-RTT space.


## Time

`slipstream.yml` exercises the tunnel against the pinned reference, `slipstream-turbo` and `slipstream-rust` over 4 KiB and 1 MiB fetches; the `nanoseconds-per-record` row records one warm 4 KiB fetch and the workflow's run report carries the current times and CPU-after-preflight figures. The measurement is the whole client/server fetch, not one DNS packet; no local duration is quoted.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/slipstream/*.rs
- symbols: slipstream, dial_slipstream, find_slipstream_outbound, slipstream_outbound_options
<!-- scope:end -->
