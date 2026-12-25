# SSTP

The SSTP endpoint carries both the client and the server roles over TLS on TCP, with xray-style and sing-box-style configuration spellings.

## Data path

```mermaid
graph TD
    C["a config naming `sstp`"] --> R{"outbound or inbound?"}
    R -- outbound --> T["TCP dial + TLS + SSTP handshake"]
    R -- inbound --> L["TCP listener + TLS SNI certificate"]
    T --> P["SSTP call loop"]
    L --> P
    P --> A["PPP link: PAP/CHAP/MSCHAP/MSCHAPv2/EAP"]
    A --> N["IPCP/IPv6CP + discovery"]
    N --> S["userspace stack"]
    S --> D["SSTP data records over TLS"]
    D --> P
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-connect | UNBLESSED | scripts/count-ops.sh |
| payload-copies-per-data-record | UNBLESSED | scripts/count-ops.sh |
| nanoseconds-per-data-record | UNBLESSED | .github/workflows/bench.yml |
<!-- counts:end -->

4 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `sstp` (protocol, implemented): Microsoft SSTP client and server over TLS/HTTPS. The core call engine carries the SSTP wire handshake, call/connect/echo/disconnect records, PPP negotiation, PAP/CHAP/MSCHAP/MSCHAPv2/EAP authentication with optional MPPE, IPCP/IPv6CP discovery, address pools and lease handling. The app endpoint accepts xray `settings`/`streamSettings`, flat sing-box fields, `sstp-client`/`sstp-server` aliases, certificate/SPKI pins, client certificates, EAP-TLS, outer inbound TLS client authentication (`no`/`request`/`require-any`/`verify-if-given`/`require-and-verify`) with CA and certificate/SPKI pins, DNS/WINS/routes/search domains, and maps both roles onto the tree's userspace stack. The server accepts and advertises DNS, WINS, routes and search domains; the client consumes discovered DNS and search domains, refreshes address, MTU, DNS and search-domain updates from later discovery, and resolves single-label names through the search list. Route advertisements are retained in discovery configuration; neither route nor WINS advertisements alter the userspace stack's routes or name resolution, and WINS remains a server-side option, matching the reference client.

## Security, stability and explainability improvements

- Counts above are the stability gate: every bound the wire carries is a checked row, and unmeasured quantities stay `UNBLESSED` instead of being quoted.
- TLS verification uses the tree's existing certificate, SPKI-pin, client-certificate, ALPN and SNI machinery; the server selects the leaf for the negotiated SNI before binding it to the SSTP call.
- Unsupported role aliases and malformed TLS/auth/pool configurations refuse at load instead of silently falling back to plaintext or a different role.
- Call termination follows the Go reference: cancellation sends an LCP terminate and the outer SSTP disconnect, while PPP termination and authentication failures send a bounded five-second `CallDisconnect` exchange instead of an unconditional drop write.

## Post-quantum (and when RSA is solved)

Crypto in play here: RSA/ECDSA server certificates, MPPE RC4, and TLS 1.3. The TLS handshake uses X25519 key exchange and server certificates, so recorded handshakes fall to Shor's algorithm against a future quantum adversary; AEAD session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the TLS layer; the SSTP and MPPE wire formats do not change.

## Are we faster than pinned projects?

`benchmark-matrix.yml` run `51701653436` (standard tier, Linux x86_64, three repeats, commit `958f61ac`) priced eight `sstp-tls-raw` rows against sing-box. Ferrox's median led all eight priced rows: download on the ferrox server 414 vs 255 MiB/s (1.62x, better), download on the sing-box server 434 vs 278 (1.56x, better), duplex on ferrox 611 vs 382 (1.60x, better), duplex on sing-box 374 vs 370 (1.01x, within-noise), upload on ferrox 764 vs 545 (1.40x, better), upload on sing-box 498 vs 419 (1.19x, better), and latency 215 vs 296 us on the ferrox server (1.38x) and 243 vs 314 us on the sing-box server (1.28x), both unproven at that resolution. The leg table marked no sub-0.90 ratio; the lowest was the down-8 server leg under the reference client at 0.92x.

## What was removed

SSTP is new here, so there is no earlier SSTP path to remove. The implementation is a rewrite against the pinned sing-box `protocol/sstp` and Go `sing-sstp` references, not a port: one call state machine, one PPP/MPPE link, one address-pool router and one userspace-stack bridge serve both roles, and the endpoint reuses the tree's TLS and dial/listener machinery instead of adding a second stack. Within that path, one call reuses its SSTP read scratch across records; each TLS plaintext chunk is read once, DATA payloads are sliced as `Bytes` from that chunk, and the receive path keeps the chunk allocation and carries the PPP header offset instead of shifting or copying each record. Uncompressed data records are written as header and payload slices straight to the TLS session instead of staging the batch in `Conn.out`; pointer-identity tests pin the receive slices.

What was not removed: the uncompressed write path still copies once into the TLS session's plaintext buffer, MPPE still allocates one encrypted packet per record, and control records and `Conn::write_data_batch` keep the staging buffer. The SSTP read path still copies each socket read into the `Bytes` chunk once, so the chunk allocation rather than the raw socket buffer is shared by its records.

What was not removed, and is open: no operation, syscall, copy or per-record duration has been blessed, so the four rows above stay `UNBLESSED`. The operations, syscalls and copies still need checker-backed counts, and the matrix's throughput cells do not replace a per-data-record clock.

## Time

`benchmark-matrix.yml` run `51701653436` measured the four `sstp-tls-raw` cells above, but it reports throughput and round-trip latency, not the cost of one data record. `nanoseconds-per-data-record` therefore stays `UNBLESSED` and no local duration is quoted.

<!-- scope:begin -->
- scenarios: sstp
- paths: crates/ferrox-app/src/sstp.rs
- paths: crates/ferrox-core/src/sstp/mod.rs
- paths: crates/ferrox-core/src/sstp/auth.rs
- paths: crates/ferrox-core/src/sstp/ppp.rs
- paths: crates/ferrox-core/src/sstp/ip.rs
- paths: crates/ferrox-core/src/sstp/wire.rs
- symbols: serve_addresses, preflight_inbound, canonical_protocol, sstp
<!-- scope:end -->
