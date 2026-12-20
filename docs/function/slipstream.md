# SlipStream

A `protocol: slipstream` outbound carries TCP streams through the pinned SlipStream DNS tunnel: DNS queries carry one complete QUIC packet each, and TXT answers carry the replies. The client and server share a small-packet QUIC v1 engine written against `rustls::quic` (TLS 1.3, ALPN `picoquic_sample`, SNI `test.example.com`), with query names encoded in lower-case base32 labels under the configured zone and inline labels split every 57 encoded characters. The client rotates or fans out across configured resolvers, binds an optional source port (including 53), selects DCUBIC or BBR, and can verify the server against a configured CA or SNI; Ferrox peers can advertise per-stream destination names behind a private transport parameter, while the upstream reference keeps its fixed target.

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
| nanoseconds-per-record | 370000 | .github/workflows/slipstream.yml |
<!-- counts:end -->

3 still `UNBLESSED` pending CI pricing; `nanoseconds-per-record` is one warm 512-byte fetch.

## Why we're a superset

Ledger row `slipstream` (obfuscation, partial): Small-packet QUIC over DNS TXT queries, per-stream targets behind a private transport parameter, parallel resolver carrier, source-port binding, DCUBIC/BBR, CA/SNI trust options and 0-RTT application data from a stored TLS 1.3 ticket; full draft multipath PATH_ID/ADD_PATH and connection migration remain open

## Security, stability and explainability improvements

- Counts above are the stability gate: every bound the wire carries is a checked row, and unmeasured quantities stay `UNBLESSED` instead of being quoted.

## Post-quantum (and when RSA is solved)

The handshake is TLS 1.3: X25519 key exchange and any RSA/ECDSA certificates fall to Shor, so recorded handshakes must be treated as forgeable by a future quantum adversary. AEAD session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the TLS layer; this method's wire does not change.

## Are we faster than pinned projects?

Yes in CI's own cells: `.github/workflows/slipstream.yml` compares the pinned reference and Ferrox on the same runner, and on run `50664422201` every cell passed its floor; cold start was 1.06x, warm fetch 1.36x at 512 B, 1.59x at 4 KiB, 11.45x at 64 KiB, 3.40x at 256 KiB and 8.21x at 1 MiB, CPU after preflight was 1.09x, queries per KiB 1.24x and resident memory 1.14x. Parity passed every client/server pairing against the received bytes.

## What was removed

There was no earlier SlipStream path in this tree, so this is a rewrite against the pinned C implementation rather than a port. `quiche` 0.30 was rejected as the carrier because it enforces a 1200-byte minimum QUIC packet; the custom engine emits the small packets SlipStream needs, with its own packet-number spaces, recovery timers, stream flow control and DNS codec. Upstream C sources and certificates are not copied; the server builds its rustls identity from Ferrox's `CertEntry`, the client accepts the reference's test certificate by default, and a configured CA certificate replaces that permissive verifier.

What was not removed: DNS query and response payloads are copied into wire buffers each way, the client's pending query map and the server's per-connection packet queue own a `Vec<u8>` per packet, and stream data is copied through the per-stream `send`/`recv` buffers and the non-blocking bridge queues. Full draft multipath QUIC (`PATH_ID`, `ADD_PATH`/`RETIRE_PATH`) and connection migration are not implemented; resolver fan-out is carrier-level round-robin, and the server maps every stream to its configured target unless the peer advertises the per-stream destination transport parameter. 0-RTT application data is implemented for Ferrox peers: a stored TLS 1.3 ticket lets the client send streams before the handshake completes, and early data the server rejects is replayed in the 1-RTT space.


## Time

`slipstream.yml` exercises the tunnel against the pinned reference with six trials over 512 B, 4 KiB, 64 KiB, 256 KiB and 1 MiB; run `50664422201` measured a 0.37 ms warm 512-byte fetch (the `nanoseconds-per-record` row, 370000 ns) against 0.50 ms for the reference, and CPU after preflight was 252.32 ms against 275.99 ms. The measurement is the whole client/server fetch, not one DNS packet; no local duration is quoted.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/slipstream/*.rs
- symbols: slipstream, dial_slipstream, find_slipstream_outbound, slipstream_outbound_options
<!-- scope:end -->
