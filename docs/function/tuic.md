# TUIC v5 over QUIC

TUIC v5 is a QUIC protocol with one authenticated unidirectional stream, bidirectional CONNECT streams and a PACKET lane. Both roles are served: a `protocol: tuic` inbound reads `settings.users`/`clients`, while an outbound reads the first `settings.servers` entry or the settings themselves. The ALPN is `h3`; the authentication token is the TLS exporter keyed by the raw 16-byte UUID with the password as context.

## Data path

```mermaid
graph TD
    S["SOCKS TCP / UDP"] --> O{"live TUIC lane?"}
    O -- no --> H["quiche handshake<br/>ALPN h3, exporter auth on the first client uni stream"]
    O -- yes --> C["CONNECT on stream 0, 4, 8 …"]
    H --> C
    O -- "resumed ticket" --> Z["CONNECT/PACKET in 0-RTT<br/>auth after the handshake"]
    Z --> C
    C --> R["relay TCP both ways"]
    S --> U{"udp_relay_mode"}
    U -- native --> D["fragment at dgram_max_writable_len<br/>or stream fallback"]
    U -- quic --> Q["one PACKET stream per datagram"]
    D --> P["server association socket"]
    Q --> P
    P --> E["target echo"]
    E --> D
    E --> Q
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| auth-header-instructions | 45435 | ferrox-core-tuic::tests::auth_header_new |
| dissociate-header-instructions | 20831 | ferrox-core-tuic::tests::dissociate_header_new |
| connect-header-instructions | 702340 | ferrox-core-tuic::tests::connect_header_new |
| syscalls-per-connect | UNBLESSED | scripts/count-ops.sh |
| packet-run-clock-reads | 1 | ferrox-app-tuic::tests::a_packet_run_stamps_its_associations_from_one_clock |
| single-fragment-payload-copies-per-packet | 0 | ferrox-app-tuic::tests::a_single_fragment_packet_payload_is_not_copied |
| ordered-reassembly-handover-allocations | 0 | ferrox-app-tuic::tests::an_ordered_reassembly_hands_over_the_fragments_own_buffer |
| nanoseconds-per-packet | 13.8 | .github/workflows/bench.yml |
| burst-walk-ns-per-frame | 9.7 | .github/workflows/bench.yml |
| sweep-dedupe-ns-per-session | 15.6 | .github/workflows/bench.yml |
| sink-lookup-ns-per-datagram | 4.7 | .github/workflows/bench.yml |
| address-families | 3 | ferrox-core-tuic::tests::the_three_address_families_match_the_wire |
| outbound-spellings-parsed | 1 | ferrox-app-tuic::tests::a_tuic_outbound_reads_the_reference_spellings |
| uni-read-buffer-allocations-per-run | 1 | ferrox-app-tuic::tests::a_uni_run_is_one_allocation |
| uni-read-copies-per-packet | 0 | ferrox-app-tuic::tests::a_uni_run_shares_one_buffer_across_its_packets |
| uni-read-first-frame-tail-allocations | 0 | ferrox-app-tuic::tests::a_uni_run_keeps_only_the_partial_tail |
| expiry-map-passes-per-sweep | 2 | ferrox-app-tuic::tests::every_expired_association_costs_one_pass_per_map |
| uuid-compare-instructions | 2844 | ferrox-app-tuic::math_order14_eq_cost::eq_fast |
<!-- counts:end -->

4 hot-path quantities gated at exactly 0; 2 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `tuic` (protocol, implemented): v5 both roles, CONNECT, native and QUIC UDP relay; a resumed lane returns before the handshake and CONNECT/PACKET traffic rides 0-RTT while authentication follows the handshake, as in sing-quic; certificate pins verify the handshake itself, including when the device trust store cannot build the chain.

## Security, stability and explainability improvements

- Zero on the measured path: `single-fragment-payload-copies-per-packet` = 0 (checker: `ferrox-app-tuic::tests::a_single_fragment_packet_payload_is_not_copied`).
- Zero on the measured path: `ordered-reassembly-handover-allocations` = 0 (checker: `ferrox-app-tuic::tests::an_ordered_reassembly_hands_over_the_fragments_own_buffer`).
- Zero on the measured path: `uni-read-copies-per-packet` = 0 (checker: `ferrox-app-tuic::tests::a_uni_run_shares_one_buffer_across_its_packets`).
- Bounded: `outbound-spellings-parsed` = 1 (checker: `ferrox-app-tuic::tests::a_tuic_outbound_reads_the_reference_spellings`).

## Post-quantum (and when RSA is solved)

The handshake is TLS 1.3: X25519 key exchange and any RSA/ECDSA certificates fall to Shor, so recorded handshakes must be treated as forgeable by a future quantum adversary. AEAD session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the TLS layer; this method's wire does not change.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `single-fragment-payload-copies-per-packet` = 0, `ordered-reassembly-handover-allocations` = 0, `uni-read-copies-per-packet` = 0, `uni-read-first-frame-tail-allocations` = 0. CI-priced ratios on record: 0.29, 0.96 (see Time).

## What was removed



The UUID compare folded one byte at a time; it now calls the relay's word-folded `constant_time_eq`, taking the warm 24-byte compare from **5398** to **2844** retired instructions (`ops.yml`, `eq_fast`).

Against sing-box and Zray-Core this is a rewrite, not a port: no upstream line or test enters this tree. One wire codec and one association table serve both roles, where the references keep separate inbound and outbound framing. Against Xray-core no removal is claimed: the pinned tree carries no TUIC transport to compare with.


## Time

CI's `bench.yml` run (`23ef3f4`) measured the PACKET parse at **13.8 ns** on linux x86_64, **18.5 ns** on linux aarch64, **9.5 ns** on macos aarch64 and **24.0 ns** on windows x86_64. The same run's stream section prices the removed second pass: one parse against two read **4.1** against **14.7 ns** on linux x86_64, **6.1** against **19.4** on linux aarch64, **4.0** against **10.5** on macos aarch64 and **7.7** against **27.8** on windows, so the one-parse path saves **10.6**, **13.3**, **6.5** and **20.1 ns** per packet. These are the codec's dispatch costs, not the QUIC/TLS relay; no local duration is quoted.

CI's `bench.yml` run prices the removed per-frame tail shift on a 512-frame, 1220-byte burst: the drain shape read **5179.7 ns/frame** against **9.7** for the offset walk on linux x86_64, **6992.3** against **6.4** on linux aarch64, **6487.1** against **11.9** on macos aarch64 and **2377.1** against **4.5** on windows x86_64. The offset row is the codec walk alone; the difference is the tail the old shape moved once per frame.

CI's `bench.yml` run sweeps a worker's 1024 sessions, the cap the map holds: scanning the touched list costs **98.6 ns** per session against **15.6** marking the identity set on linux x86_64, **90.2** against **13.7** on linux aarch64 and **85.8** against **12.5** on windows x86_64. The set's per-session cost is fixed overhead spread over the sweep, so the row reads the cap rather than a session count the map cannot reach; the visits and their order are the same in both shapes. That run's macos cell was cancelled by the runner, not by a failure.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/tuic.rs, crates/ferrox-core/src/tuic.rs
- symbols: tuic
<!-- scope:end -->
