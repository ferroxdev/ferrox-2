# SlipStream

A `protocol: slipstream` outbound carries TCP streams through the pinned SlipStream DNS tunnel: DNS queries carry one complete QUIC packet each, and TXT answers carry the replies. The client and server share a small-packet QUIC v1 engine written against `rustls::quic` (TLS 1.3, ALPN `picoquic_sample`, SNI `test.example.com`), with query names encoded in lower-case base32 labels under the configured zone and inline labels split every 57 encoded characters.

## Data path

```mermaid
graph TD
    S["SOCKS / routed flow"] --> C["SlipstreamClient<br/>small-packet QUIC over DNS"]
    C --> Q["DNS query builder<br/>lowercase base32 labels + zone"]
    Q --> R["resolver candidate rotation"]
    R --> X["SlipstreamServer UDP socket"]
    X --> P["DNS parser<br/>query name, TXT payload"]
    P --> E["Engine<br/>QUIC initial / handshake / 1-RTT"]
    E --> B["stream bridge<br/>nonblocking target socket"]
    B --> T["fixed target TCP"]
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
| nanoseconds-per-record | UNBLESSED | not measured |
<!-- counts:end -->

4 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `slipstream` (obfuscation, partial): Small-packet QUIC over DNS TXT queries with a fixed-target server bridge; multipath, 0-RTT and per-stream destinations remain open.

## Security, stability and explainability improvements

- Counts above are the stability gate: every bound the wire carries is a checked row, and unmeasured quantities stay `UNBLESSED` instead of being quoted.

## Post-quantum (and when RSA is solved)

The handshake is TLS 1.3: X25519 key exchange and any RSA/ECDSA certificates fall to Shor, so recorded handshakes must be treated as forgeable by a future quantum adversary. AEAD session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the TLS layer; this method's wire does not change.

## Are we faster than pinned projects?

Not yet priced against a pinned comparator in CI; the counts above are the gate, and unmeasured cells stay `UNBLESSED`.

## What was removed



There was no earlier SlipStream path in this tree, so this is a rewrite against the pinned C implementation rather than a port. `quiche` 0.30 was rejected as the carrier because it enforces a 1200-byte minimum QUIC packet; the custom engine emits the small packets SlipStream needs, with its own packet-number spaces, recovery timers, stream flow control and DNS codec. Upstream C sources and certificates are not copied; the server builds its rustls identity from Ferrox's `CertEntry`, and the client accepts the reference's test certificate with a permissive verifier; there is no trust-path option yet.

What was not removed: DNS query and response payloads are copied into wire buffers each way, the client's pending query map and the server's per-connection packet queue own a `Vec<u8>` per packet, and stream data is copied through the per-stream `send`/`recv` buffers and the non-blocking bridge queues. Multi-path QUIC, 0-RTT, connection migration and per-stream destination names are not implemented; the server maps every stream to its configured target.


## Time

No CI benchmark has exercised the SlipStream tunnel yet, so `nanoseconds-per-record` is `UNBLESSED` and no local duration is quoted. The workspace build compiles the client, server, DNS codec and QUIC engine on both CI platforms; official interoperability and throughput checks remain to be added in a benchmark workflow before these claims can be promoted from `UNBLESSED`.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/slipstream/*.rs
- symbols: slipstream, dial_slipstream, find_slipstream_outbound
<!-- scope:end -->
