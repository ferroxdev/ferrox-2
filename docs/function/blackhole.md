# The blackhole sink

Row 37: a `blackhole` outbound swallows the flow, and the same sink is an inbound: every flow that reaches its listener gets the same answer. It answers the client with one of the reference's three answers — nothing, the 403 its own `http.Response.Write` serialises, or the bytes the config carries — and then ends the flow: the peer's read side ends with the answer, and an answer that was written reads the peer's bytes until their end or the `sinkGrace` deadline.

## Data path

```mermaid
graph TD
    C["client: SOCKS / HTTP / dokodemo / tun"] --> G["the front grants the flow,<br/>the rules pick the lane"]
    G --> B["blackhole outbound:<br/>the answer, the half-close, the drain"]
    L["blackhole inbound:<br/>the listener accepts"] --> B
    B --> A["the answer: the config's own bytes,<br/>one write, no copy"]
    B --> D["the peer's bytes, read in 16 KiB windows,<br/>and only when an answer waits to be taken in"]
    D --> E["the close: a finish when the peer ends<br/>inside the grace, a reset if bytes remain"]
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-answered-flow | UNBLESSED | scripts/count-ops.sh |
| answer-bytes-the-reference-writes | 101 | ferrox-core-blackhole::tests::the_answer_is_the_bytes_the_pinned_go_writes |
| inbound-http-answer-bytes | 101 | ferrox-app-proxy::tests::a_blackhole_inbound_serves_all_three_answers |
| answer-writes-per-flow | 1 | ferrox-core-blackhole::tests::the_answer_is_one_write |
| answer-copies-per-byte-written | 0 | ferrox-core-blackhole::tests::the_answer_reaches_the_writer_uncopied |
| answer-allocations-per-flow | 0 | ferrox-core-blackhole::tests::the_answer_reaches_the_writer_uncopied |
| answer-buffer-moves-per-clone | 0 | ferrox-core-blackhole::tests::the_answer_reaches_the_writer_uncopied |
| custom-answer-bytes-written-verbatim | 3 | ferrox-core-blackhole::tests::the_answer_is_the_bytes_the_pinned_go_writes |
| peer-reads-per-window | 1 | ferrox-app-blackhole::tests::the_peers_bytes_are_read_in_windows |
| peer-reads-for-the-end | 1 | ferrox-app-blackhole::tests::the_peers_bytes_are_read_in_windows |
| drain-allocations-per-flow | 0 | ferrox-app-blackhole::tests::the_peers_bytes_are_read_in_windows |
| upstream-connections-per-flow | 0 | ferrox-app-proxy::tests::a_blackhole_front_answers_the_client_and_dials_nothing |
| scenario-map-tests-passing | 1 | scripts/run-xray-scenario-map.sh |
| seconds-per-answered-flow | UNBLESSED | CI bench.yml (no cell yet) |
<!-- counts:end -->

5 hot-path quantities gated at exactly 0; 3 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `blackhole` (protocol, implemented): both roles: the outbound and a TCP listener share the none/http/custom reader and the 403's bytes the reference's own; an answered flow drains within sinkGrace, a silent one closes at once; the datagram lane refuses the association with 0x07

## Security, stability and explainability improvements

- Zero on the measured path: `answer-copies-per-byte-written` = 0 (checker: `ferrox-core-blackhole::tests::the_answer_reaches_the_writer_uncopied`).
- Zero on the measured path: `answer-allocations-per-flow` = 0 (checker: `ferrox-core-blackhole::tests::the_answer_reaches_the_writer_uncopied`).
- Zero on the measured path: `drain-allocations-per-flow` = 0 (checker: `ferrox-app-blackhole::tests::the_peers_bytes_are_read_in_windows`).
- Bounded: `inbound-http-answer-bytes` = 101 (checker: `ferrox-app-proxy::tests::a_blackhole_inbound_serves_all_three_answers`).

## Post-quantum (and when RSA is solved)

No public-key handshake and no certificates: authentication and confidentiality are symmetric, so Shor changes nothing here; Grover only halves the effective strength of the AEAD/HMAC keys. When RSA falls, nothing in this method needs replacement — the carrier/TLS layer migrates underneath it.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `answer-copies-per-byte-written` = 0, `answer-allocations-per-flow` = 0, `drain-allocations-per-flow` = 0.

## What we removed

The reference's second. `xray-core`'s handler writes its answer, sleeps a second so the client has time to take it in, and closes — a second of a held goroutine per answered flow, and the flow's end is a timer rather than the peer's own. This one writes the answer, ends its own write side so the client reads the answer and the end of the flow in one go, and reads the peer's bytes until the peer is done: the flow ends when the client closes, and the grace bounds a peer that never does. A sink with no answer has nothing to take in and ends the flow at once, the way the reference's does — the reference sleeps only when it has answered something.

The copy the answer used to cost. `xray-core` stages the answer in a fresh `buf.Buffer` per flow (`mbc.Write(h.response)`), and `xray-core-rust` copies the configured bytes again per handler (`data.clone()`) and allocates a `Vec` per write (`HTTP_403_RESPONSE.as_bytes().to_vec()`). The answer here is the config's own `Arc<[u8]>` — or, for the 403, a static — and it is written from there: `the_answer_reaches_the_writer_uncopied` asserts the writer saw the answer's own base pointer and that a clone of the answer does not move it.

## What was not removed

The peer's bytes are read, not skipped, when there is an answer to protect, and that is a read per window the reference does not pay: `xray-core` never reads the TCP lane's request at all, so its close earns the reset an unread request earns, and the answer it wrote a moment earlier can be swallowed by it. Reading them is what makes the close a finish when the peer ends inside the grace, and the window is the price. The `http` answer's own shape is Go's serialisation and not this tree's: 101 bytes with Go's header order and its empty-body length line, because the bytes on the wire are the reference's and not ours. The datagram lane still refuses the association with `0x07` instead of answering the first datagram the way the reference's UDP ray does — that is the routing row's decision, and this row does not reopen it. The inbound is TCP only, as the pinned inbound is; the outbound's datagram lane remains the only answer either role gives a datagram, and no reference serves a blackhole UDP listener. The one-second hold the reference keeps is not gone but bounded by `sinkGrace`, 500 ms by default; a configured grace above one second can hold a sink longer, and a peer that closes sooner ends it sooner.

## Time

**Not measured.** `scripts/lib-matrix.sh` carries no benchmark cell for this row — no `blackhole-*` scenario id exists — so `bench.yml` and `parity.yml` gate nothing here. What the flow's cost is is argued on the page: the answer is one write of the answer's own bytes, the flow ends when the peer is done rather than after a second, and the peer's bytes are read in windows. A duration would come from a CI runner, and no CI artefact has been read for this row.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/blackhole.rs, crates/ferrox-core/src/blackhole.rs
- symbols: find_blackhole_outbound, blackhole_settings, blackhole_response, serve_blackhole_inbound
- go: ./proxy/blackhole/...
<!-- scope:end -->
