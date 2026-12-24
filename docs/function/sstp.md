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

`benchmark-matrix.yml` run `51218881662` (standard tier, Linux x86_64, three repeats, commit `ab838b48`) priced eight `sstp-tls-raw` rows against sing-box. Ferrox's median led all eight: download on the ferrox server 371 vs 346 MiB/s (1.07x, within-noise), download on the sing-box server 421 vs 379 (1.11x, within-noise), duplex on ferrox 387 vs 237 (1.63x, better), duplex on sing-box 309 vs 271 (1.14x, within-noise), upload on ferrox 629 vs 595 (1.06x, within-noise), upload on sing-box 607 vs 561 (1.08x, within-noise), and latency 1 ms on both servers (1.38x and 1.29x, unproven at that resolution). The leg table still marked two sub-0.90 ratios: the copy server leg on down-8 at 0.88x (371 vs 421 MiB/s) and the server leg under the reference client on duplex-8 at 0.88x (237 vs 271 MiB/s).

## What was removed

SSTP is new here, so there is no earlier SSTP path to remove. The implementation is a rewrite against the pinned sing-box `protocol/sstp` and Go `sing-sstp` references, not a port: one call state machine, one PPP/MPPE link, one address-pool router and one userspace-stack bridge serve both roles, and the endpoint reuses the tree's TLS and dial/listener machinery instead of adding a second stack. Within that path, one call reuses its SSTP read and write buffers across records, the receive path keeps the frame allocation and carries the PPP header offset instead of shifting the payload, and a pointer-identity test pins the receive allocation.

What was not removed, and is open: no operation, syscall, copy or per-record duration has been blessed, so the four rows above stay `UNBLESSED`. The operations, syscalls and copies still need checker-backed counts, and the matrix's throughput cells do not replace a per-data-record clock.

## Time

`benchmark-matrix.yml` run `51218881662` measured the four `sstp-tls-raw` cells above, but it reports throughput and round-trip latency, not the cost of one data record. `nanoseconds-per-data-record` therefore stays `UNBLESSED` and no local duration is quoted.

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
