# The HTTPUpgrade carrier

After the 101, HTTPUpgrade is not a carrier. It is a byte pipe with a handshake in front of it, and the cheapest correct implementation is the one that stops framing the moment the handshake ends.

## Data path

```mermaid
graph TD
    C["client: the GET, then the 101,<br/>then the payload"] --> S["server: read into the head buffer,<br/>scan the first empty line, CRLF or bare LF,<br/>three octets back from the seam"]
    S --> R["one `read` per round: the head is consumed, not peeked and re-read"]
    R --> P["keep whatever came with it, in the same buffer"]
    P --> X["UpReader: walk the prefix by cursor,<br/>then delegate"]
    X --> B["inner socket: bytes in, bytes out"]
    B --> Z["0 framing bytes added<br/>plaintext: flush the riding prefix, then splice, 0 copies<br/>copy path: 1 copy per byte, the relay's own"]
    Z --> Q["teardown: `quiet` drains what is pending<br/>4 KiB per read, bounded by `HEAD_LIMIT`"]
    Q --> F["close sends FIN, so the peer keeps the `101`"]
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| framing-bytes-after-the-101 | 0 | ferrox-app-httpupgrade::tests::upgrade_carries_an_echo_over_loopback |
| user-space-copies-per-byte-relayed | 1 | ferrox-app-httpupgrade::tests::upgrade_carries_an_echo_over_loopback |
| writes-per-upgraded-dial-with-a-payload | 2 | ferrox-app-httpupgrade::tests::the_payload_leaves_after_the_request_in_its_own_write |
| writes-per-upgraded-dial-without-a-payload | 1 | ferrox-app-httpupgrade::tests::the_payload_leaves_after_the_request_in_its_own_write |
| request-reallocations-per-dial | 0 | ferrox-app-httpupgrade::tests::the_request_buffer_holds_its_capacity_over_a_dial_cycle |
| host-check-allocations-per-served-connection | 0 | ferrox-app-httpupgrade::tests::the_host_check_allocates_nothing |
| accept-answer-allocations-per-served-connection | 0 | ferrox-app-httpupgrade::tests::a_keyed_answer_is_written_without_an_allocation |
| round-trips-per-upgraded-dial | 1 | ferrox-app-httpupgrade::tests::a_payload_waits_for_a_switch_that_dropped_what_rode_behind_it |
| head-reads-per-window | 1 | ferrox-app-httpupgrade::tests::a_head_costs_one_read_per_window |
| head-tail-allocations | 0 | ferrox-app-httpupgrade::tests::the_record_head_hands_over_the_buffer_it_filled |
| inner-reads-per-pipelined-prefix | 0 | ferrox-app-httpupgrade::tests::the_pipelined_prefix_reaches_the_reader_without_a_socket_read |
| prefix-bytes-held-after-walk | 0 | ferrox-app-httpupgrade::tests::the_pipelined_prefix_reaches_the_reader_without_a_socket_read |
| sweep-head-cases | 108 | ferrox-app-httpupgrade::tests::sweep::the_head_sweep_agrees_with_the_reference_on_every_length_and_split |
| sweep-head-lengths | 93 | ferrox-app-httpupgrade::tests::sweep::the_head_sweep_agrees_with_the_reference_on_every_length_and_split |
| sweep-head-end-offsets-that-differ | 0 | ferrox-app-httpupgrade::tests::sweep::the_head_sweep_agrees_with_the_reference_on_every_length_and_split |
| sweep-head-verdicts-that-differ | 0 | ferrox-app-httpupgrade::tests::sweep::the_head_sweep_agrees_with_the_reference_on_every_length_and_split |
| sweep-served-cases | 13 | ferrox-app-httpupgrade::tests::sweep::the_served_sweep_agrees_with_the_reference_on_every_head |
| sweep-served-verdicts-that-differ | 0 | ferrox-app-httpupgrade::tests::sweep::the_served_sweep_agrees_with_the_reference_on_every_head |
| sweep-served-answers-that-differ | 0 | ferrox-app-httpupgrade::tests::sweep::the_served_sweep_agrees_with_the_reference_on_every_head |
| sweep-tails-the-reference-dropped | 2 | ferrox-app-httpupgrade::tests::sweep::the_served_sweep_agrees_with_the_reference_on_every_head |
| sweep-dialled-cases | 9 | ferrox-app-httpupgrade::tests::sweep::the_dialled_sweep_agrees_with_the_reference_on_every_answer |
| sweep-dialled-verdicts-that-differ | 2 | ferrox-app-httpupgrade::tests::sweep::the_dialled_sweep_agrees_with_the_reference_on_every_answer |
| sweep-dialled-payload-orders-that-differ | 1 | ferrox-app-httpupgrade::tests::sweep::the_dialled_sweep_agrees_with_the_reference_on_every_answer |
| sweep-dialled-payload-bytes-that-differ | 0 | ferrox-app-httpupgrade::tests::sweep::the_dialled_sweep_agrees_with_the_reference_on_every_answer |
| sweep-request-header-lines-the-reference-adds-per-dial | 3 | ferrox-app-httpupgrade::tests::sweep::the_dialled_sweep_agrees_with_the_reference_on_every_answer |
| pinned-threads-per-silent-vmess-request | 0 | ferrox-app-vmess::tests::a_silent_peer_cannot_pin_an_httpupgrade_vmess_request |
<!-- counts:end -->

13 hot-path quantities gated at exactly 0; 1 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `carrier-httpupgrade` (carrier, implemented): method strings vless-httpupgrade, vless-httpupgrade-tls; ?ed= carried both roles.

## Security, stability and explainability improvements

- Zero on the measured path: `request-reallocations-per-dial` = 0 (checker: `ferrox-app-httpupgrade::tests::the_request_buffer_holds_its_capacity_over_a_dial_cycle`).
- Zero on the measured path: `host-check-allocations-per-served-connection` = 0 (checker: `ferrox-app-httpupgrade::tests::the_host_check_allocates_nothing`).
- Zero on the measured path: `accept-answer-allocations-per-served-connection` = 0 (checker: `ferrox-app-httpupgrade::tests::a_keyed_answer_is_written_without_an_allocation`).

## Post-quantum (and when RSA is solved)

The handshake is TLS 1.3: X25519 key exchange and any RSA/ECDSA certificates fall to Shor, so recorded handshakes must be treated as forgeable by a future quantum adversary. AEAD session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the TLS layer; this method's wire does not change.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `request-reallocations-per-dial` = 0, `host-check-allocations-per-served-connection` = 0, `accept-answer-allocations-per-served-connection` = 0, `head-tail-allocations` = 0.

## The teardown



The other thing worth writing down is what happens when a served connection ends. `?ed` exists so the client can ride payload in ahead of the `101`, which means a served connection routinely holds received bytes nobody has read — every exit after the `101` (decode refused, id refused, no uplink) reads the head and never touches them. A socket whose last handle closes with received bytes unread is answered with an RST, and an RST makes the peer discard whatever it has not read yet, including the `101` written a moment earlier.

That is the whole of the Windows failure this lane carried: the bare-path test was red there and green here, because macOS delivers the already-buffered `101` and reports the reset on the *next* read, while Windows discards it. `quiet` drains the pending bytes before the close with one 4 KiB scratch: **one** read when nothing is pending (it ends on the `SESSION_POLL` timeout), draining up to **16 KiB** (four full 4 KiB scratch reads; a peer that sends less per read makes more calls) when one keeps talking, which reduces the chance of an RST; a peer with more than 16 KiB queued can still force one, and the answer may be lost. The bound is deliberate — an unbounded drain would let a chatty peer postpone the teardown forever.


## The opening request



The `VMess` opening request behind this head is bounded too: `serve_httpupgrade` arms `RELAY_POLL` and decodes through `accept_request_bounded`, so a peer that takes the `101` and sends no request ends at `budgets::handshake()` instead of pinning the worker. `a_silent_peer_cannot_pin_an_httpupgrade_vmess_request` is the witness: it completes the upgrade, sends nothing, and asserts the serve thread returns inside the budget.


## Request headers



The upgrade request writes the configured `httpupgradeSettings.headers` under the same `crate::headers::masked` merge the WebSocket dial uses, with the `ws` default set when the config names none of those names. `httpupgrade::tests::a_configured_header_reaches_the_upgrade_request` holds a configured `X-Custom` and `Sec-Fetch-Mode: websocket` in the head. The configured `Host` is not written twice: it reaches the request line's single `Host` through `outbound_carrier`'s precedence, and the shared merge leaves it to the builder. The header list is a slice borrowed from the parsed settings; the request is still one gathered write.

A configured path that omits the leading slash gains it at config load, matching the reference's `GetNormalizedPath`, so `upgrade` and `/upgrade` produce the same request line. `xray_pb::tests::an_httpupgrade_stream_selects_the_carrier_key` feeds the bridge's `upgrade` through the loader and checks the `/upgrade` that reaches the carrier.


## The sweep against the pinned reference



The handshake is where this carrier can be wrong, and everything above it is an argument. So the argument is replaced with a differential sweep. `scripts/httpupgrade-oracle` asks the pinned xray-core — the code under `upstream/xray-core/transport/internet/httpupgrade` at the rev named in `upstream/pins.toml` — what it does with a given head, request and answer, and writes two files: the script of cases and the golden of what the reference did. `httpupgrade::tests::sweep` then replays the tree's own paths against that golden, so every number below is a comparison that runs rather than a reading of the reference's source.

The script names, per case, the fields on which the two sides are known to differ, so the golden holds only what the reference did and the Rust side is told where a difference is expected; a difference in a field the script does not name fails the sweep.


## What we removed



**The `peek` that only proved what the next call would take.** The fd handshake `peek`ed into a 512-byte stack probe, scanned it for `\r\n\r\n`, then `read_exact`ed the same octets into the head buffer — because a `peek` cannot consume, and the bytes behind the delimiter had to stay in the socket for the reader. So the head crossed user space **twice** and each round of a dribbled head cost **two** read-family calls. `read_upgrade_head` reads straight into the buffer it hands back, finds the delimiter there, and returns the buffer with the offset where the head ends: the head crosses **once**, a round costs **one** call, and the octets behind the delimiter are already in the caller's hands as the prefix — which is what makes the `?ed` payload arrive without a second trip to the socket. `proxy::read_http_head_kept` carries the same shape for `ws`, `xhttp` and `httpheader`. Counted on a `Counted` reader over an in-memory stream (`head-reads-per-window 1`, `a_head_costs_one_read_per_window`), and the straddling delimiter is held by `a_kept_head_straddling_a_round_is_proved_by_two_reads` and `a_head_that_straddles_a_read_round_keeps_its_riding_payload`, since the three-octet look-back is the one thing a one-shot read cannot show. ZrayCore keeps the same shape (`PrefixedStream`); sing-box pays an allocation for it (`buf.NewSize(Buffered())` plus `ReadFullFrom`).

**The record read's second copy of its own head.** A stream with no file descriptor cannot `peek`, so `read_exact_head` read into a 512-byte stack probe, copied every octet again into the head `Vec` it returned, and `split_off`'d the tail into a third trip through user space. It is the kept loop now, so a head of `H` crosses once and both record arms hand `UpReader` the buffer the read filled with the cursor past the head (`head-tail-allocations 0`), which `httpupgrade::tests::the_record_head_hands_over_the_buffer_it_filled` holds: the base arithmetic is off by the head's length the moment the tail gets a buffer of its own.

**The bare-LF scan's per-octet walk.** After `foxy::head_end` proved the CRLF terminator, `upgrade_head_end` still walked every octet of the head one byte at a time looking for a bare-LF empty line (`\n\n` or `\n\r\n`), although a forwarded head is mostly header octets that are neither. The LF candidates now come from `foxy::octet_in`, the same eight-octet mask equation the HTTP front uses, and only a `\n` found is checked for the octet or two that close the line; a lone final `\n` still does not end a head, and the earlier of the CRLF and LF offsets still wins. `httpupgrade::tests::the_octet_lf_walk_is_the_byte_loop_at_every_head` holds every shape over `{?, \r, \n}` exhaustively to eight octets, every planted terminator at every start across the word lengths up to 513, and 5000 random heads against the old byte loop; `ops.yml` prices `head_fast` against `head_byte` in `the_head_end_costs_the_two_scans`. What did not move: the bytes consumed, the offset returned, and `foxy::head_end`'s own CRLF scan, which still runs first.


## Time

The matrix carries a `vless-httpupgrade` cell, so a change here owes that comparison: `plan the tier and its cells` selects it from the scope block below, and the standard tier measures it against both servers. The parity walk reads the same `scenarios` list in `scripts/lib-matrix.sh`.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/httpupgrade.rs, scripts/httpupgrade-oracle/*
- symbols: httpupgrade
- scenarios: vless-httpupgrade
- oracle: httpupgrade
- go: ./transport/internet/httpupgrade/...
<!-- scope:end -->
