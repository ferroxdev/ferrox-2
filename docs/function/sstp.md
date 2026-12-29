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

Ledger row `sstp` (protocol, implemented): Microsoft SSTP client and server over TLS/HTTPS. The core call engine carries the SSTP wire handshake, call/connect/echo/disconnect records, PPP negotiation, PAP/CHAP/MSCHAP/MSCHAPv2/EAP authentication with optional MPPE, IPCP/IPv6CP discovery, address pools and lease handling. The app endpoint accepts xray `settings`/`streamSettings`, flat sing-box fields, `sstp-client`/`sstp-server` aliases, certificate/SPKI pins, client certificates, EAP-TLS, outer inbound TLS client authentication (`no`/`request`/`require-any`/`verify-if-given`/`require-and-verify`) with CA and certificate/SPKI pins, DNS/WINS/routes/search domains, and maps both roles onto the tree's userspace stack.

## Security, stability and explainability improvements

- Counts above are the stability gate: every bound the wire carries is a checked row, and unmeasured quantities stay `UNBLESSED` instead of being quoted.
- TLS verification uses the tree's existing certificate, SPKI-pin, client-certificate, ALPN and SNI machinery; the server selects the leaf for the negotiated SNI before binding it to the SSTP call.
- Unsupported role aliases and malformed TLS/auth/pool configurations refuse at load instead of silently falling back to plaintext or a different role.
- Call termination follows the Go reference: cancellation sends an LCP terminate and the outer SSTP disconnect, while PPP termination and authentication failures send a bounded five-second `CallDisconnect` exchange instead of an unconditional drop write.

## Post-quantum (and when RSA is solved)

Crypto in play here: RSA/ECDSA server certificates, MPPE RC4, and TLS 1.3. The TLS handshake uses X25519 key exchange and server certificates, so recorded handshakes fall to Shor's algorithm against a future quantum adversary; AEAD session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the TLS layer; the SSTP and MPPE wire formats do not change.

## Are we faster than pinned projects?

`benchmark-matrix.yml` prices the `sstp-tls-raw` cells against sing-box; the per-run throughput and latency figures live in the [benchmark matrix](../benchmarks/matrix.md). No per-data-record duration is claimed here.

## What was removed

SSTP is new here, so there is no earlier SSTP path to remove. The implementation is a rewrite against the pinned sing-box `protocol/sstp` and Go `sing-sstp` references, not a port: one call state machine, one PPP/MPPE link, one address-pool router and one userspace-stack bridge serve both roles, and the endpoint reuses the tree's TLS and dial/listener machinery instead of adding a second stack.

What was not removed, and is open: no operation, syscall, copy or per-record duration has been blessed, so the four rows above stay `UNBLESSED`. The operations, syscalls and copies still need checker-backed counts, and the matrix's throughput cells do not replace a per-data-record clock.

- **Three allocations and two copies per outbound PPP frame.** `Framing::header` built a heap `Vec` for a one-to-four-byte protocol header on every packet, and `encode_packet` allocated a `to_vec` copy of the payload before allocating and filling the frame, so an uncompressed data record paid three allocations and two payload copies. The header now writes into a stack array and returns its length, and `encode_packet` writes the payload straight into the one reserved frame, with compression keeping its single temporary only when CCP is active. `the_ppp_packet_frame_is_written_once` compares old and new bytes across every PFC/ACFC framing combination, LCP and non-LCP protocols and empty through full-MTU payloads, holds the compressed-free path to one allocation and zero zero-filled bytes where the old path took three allocations, and is priced in `scripts/method-ops.txt` as the matching `framing_old`/`framing_new` and `packet_old`/`packet_new` pairs. The one frame allocation and its one payload copy remain; the discarded header allocation and intermediate payload copy are what was removed.
- **A zeroed stack scratch and a second inbound payload copy per data record.** `Conn::read_more` read every SSTP record into a freshly zeroed 4 KiB stack scratch buffer and copied each piece into a `Vec` that `read_packet_raw` then handed away with `mem::take`, so the next record reallocated the frame from zero capacity, and an inbound DATA payload was copied twice: once out of the frame, once more inside `Link::decode_frame`. The read frame is now persistent with a tracked initialized tail (`crate::read::init_room`), the read fills it in place without the stack scratch, and `Call::receive_data` decodes an owned DATA payload by draining its PPP header in the same allocation. `the_inbound_packet_reads_into_one_persistent_frame` checks the old and new readers agree on data, control and empty records while holding the persistent frame's base pointer and capacity steady over reuse, counts one allocation per returned payload where the old reader allocated at least two and took the frame's buffer away each time, and is priced in `scripts/method-ops.txt` as the `read_old`/`read_new` pair. `the_uncompressed_payload_keeps_the_inbound_buffer` checks every framing and protocol header drains in place with the same base pointer and capacity at zero allocations, where the old `decode_frame` copied the payload into a new `Vec`.
- **A frame vector and a second payload copy per outbound batch.** `Call::send_ips` pushed one `encode_packet` allocation per packet into a fresh `frames` vector and then handed those frames to `write_data_batch`, which copied every frame a second time into the connection's staging buffer. `wire::Conn::write_data_records` now lets the batch fill that staging buffer directly, and `Link::encode_packet_into` appends each PPP header and payload where it will be written; one flush still serves the batch. `the_data_records_write_straight_into_the_reserved_window` compares the old and new SSTP wire bytes across empty, short and full-MTU packets, holds the new path at zero allocations with the staging buffer's base and capacity unchanged where the old path took four allocations for three packets, and is priced in `scripts/method-ops.txt` as the `records_old`/`records_new` pair. The staging buffer's first allocation and one payload copy into it remain; the per-packet frames and the second copy are what was removed.

## Time

`benchmark-matrix.yml` measures the `sstp-tls-raw` cells above, but it reports throughput and round-trip latency, not the cost of one data record. `nanoseconds-per-data-record` therefore stays `UNBLESSED` and no local duration is quoted.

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
