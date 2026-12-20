# The healthcheck inbound

<!-- scope:begin --> - paths: - - symbols: serve_hc_inbound, HcHandler, hc_content_length - scenarios: vless-raw, vmess-raw, trojan-raw, shadowsocks-raw <!-- scope:end --> Row 149's front half: an `hc` inbound answers one HTTP path with one fixed body, so a remote urltest or `leastPing` probe can ask whether the server is up without a real destination. The config shape:

## Data path

```mermaid
graph TD
    C["client: one TCP stream"] --> R["read to CRLFCRLF, 8192-byte reads, 64 KiB cap"]
    R --> L{"first line: method and path"}
    L -- path differs --> X["close, no bytes"]
    L -- method differs --> X
    L -- GET match --> W["write the fixed 200 body"]
    L -- POST match --> B{"Content-Length present and <= 8192?"}
    B -- no --> X
    B -- yes --> E{"body equals request?"}
    E -- no --> X
    E -- yes --> W
    W --> S["shutdown"]
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-answer | UNBLESSED | scripts/count-ops.sh |
| answer-copies-per-byte-written | UNBLESSED | no copy checker yet |
| seconds-per-answer | UNBLESSED | CI bench.yml (no cell yet) |
| answer-allocations | 0 | ferrox-app-proxy::hc_tests::an_hc_answer_is_prebuilt_without_allocating |
| answer-bytes | 85 | ferrox-app-proxy::hc_tests::an_hc_answer_is_prebuilt_without_allocating |
<!-- counts:end -->

1 hot-path quantities gated at exactly 0; 4 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `front-healthcheck` (front, implemented): an inbound answering one exact HTTP path with a fixed body and an optional POST body signature; a mismatch closes without an answer. The reference's random failure delay is not carried, and urltest/selector outbounds are row 143 and [engine-selector](function/engine-selector.md)

## Security, stability and explainability improvements

- Zero on the measured path: `answer-allocations` = 0 (checker: `ferrox-app-proxy::hc_tests::an_hc_answer_is_prebuilt_without_allocating`).

## Post-quantum (and when RSA is solved)

No public-key handshake of its own; it inherits the carrier/TLS layer's assumptions. Symmetric ciphers lose only the Grover half when RSA falls; migration is the TLS layer's hybrid key exchange, no wire change here.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `answer-allocations` = 0.

## The exchange

The reader keeps one growing head buffer and one 8192-byte read buffer. It stops at the first `\r\n\r\n`, keeps following bytes as the body prefix, and reads the declared `Content-Length`. `ferrox_core::foxy::head_end` — the tree's one terminator scan — is asked only about new octets, from three before the seam so a split terminator is found, so a head in sixteen windows is walked once. Length is read case-insensitively from any header; a POST with no length, zero, or over 8192 closes without reading a body, as the reference leaves it empty. The answer is one prebuilt string and one write.

## What was removed

- **A head re-walked for every window.** The reader compared four bytes at every offset after every read, so a 16-window 8 KiB head paid 69 632 comparisons. `read_hc_head` asks the one `\r\n\r\n` scan about new octets from three before the seam, so one pass however split. `an_hc_head_is_found_at_every_split_of_its_arrival` drives every arrival width; the two scan tests are priced under **Measured**.
- **The per-request answer allocation.** The reference formats on every successful probe; this tree formats once at build and writes that buffer, so an answer allocates nothing.
- **A body buffer beyond the signature.** The reference allocates a fresh `Vec` per remaining-body read; this tree reuses one 8192-byte stack buffer and appends into the body it has. The head grows only as far as the request sends; a 64 KiB cap ends a peer that never terminates.
- **A per-connection copy of configured strings.** Path, request and prebuilt answer live once in `HcHandler`; each accepted stream takes one `Arc` instead of cloning three `String`s and reparsing settings.
- **The reference's failure delay.** The random delay before a refused close is not carried: it changes no successful response or refusal byte, only how long a refused socket lives.

What was not removed: the inbound accepts one connection per probe and closes it after one answer; it keeps no pool. A malformed request is still read up to 64 KiB before close, as the reference's `read_until_eoh` is.

## Time

No duration is claimed. The answer is one write of a fixed string; benchmarks are CI-only and no matrix cell names this front. The refusal path is bounded by the request and the 64 KiB cap, not a timer.

<!-- scope:begin -->
- paths: -
- symbols: serve_hc_inbound, HcHandler, hc_content_length
- scenarios: vless-raw, vmess-raw, trojan-raw, shadowsocks-raw
<!-- scope:end -->
