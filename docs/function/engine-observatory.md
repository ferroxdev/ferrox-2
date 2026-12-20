# The health observatory

<!-- scope:begin --> - paths: crates/ferrox-app/src/observatory.rs - symbols: probe_stream, tunnel_stream, observatory_settings, burst_observatory_settings, healthping_settings - scenarios: vless-raw, vmess-raw, trojan-raw, shadowsocks-raw <!-- scope:end --> Row 144's engine half: xray's `observatory`/`burstObservatory` probe the outbounds a balancer selects, and the strategy reads that history.

## Data path

```mermaid
graph TD
    C["config: observatory or burstObservatory"] --> S["subjectSelector prefixes"]
    S --> T["selected outbounds, built once, sorted by tag"]
    T --> L{"legacy?"}
    L -- yes --> G["legacy GET through the outbound;<br/>headers stop the clock"]
    L -- no --> B["burst HEAD/GET samples spread over<br/>interval x sampling; GET reads the body"]
    G --> D["OutboundStatus: alive, delay ms; failure 99999999"]
    B --> R["ring of sampling samples, validity 2 windows"]
    R --> H["HealthPing: all, fail, average, deviation"]
    D --> P["published snapshot"]
    H --> P
    P --> Q["Balancer::pick: leastPing / leastLoad / random / roundRobin"]
    Q --> O["one tagged outbound"]
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| burst-ring-samples | 10 | ferrox-app-observatory::tests::a_burst_ring_holds_the_sampling_window_and_puts_without_allocating |
| sample-allocations-per-put | 0 | ferrox-app-observatory::tests::a_burst_ring_holds_the_sampling_window_and_puts_without_allocating |
| failed-legacy-delay-ms | 99999999 | ferrox-app-observatory::tests::a_failed_legacy_probe_keeps_the_reference_delay |
| default-burst-samples | 10 | ferrox-app-observatory::tests::burst_settings_default_to_ten_samples_and_head |
<!-- counts:end -->

1 hot-path quantities gated at exactly 0; 1 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `engine-observatory` (engine, implemented): legacy and burst probe loops from JSON or protobuf apps, the published alive/delay/HealthPing status, and the leastPing/leastLoad selection; the 10-rung connection-planner ladder is row 147, and urltest/selector outbounds are row 143

## Security, stability and explainability improvements

- Zero on the measured path: `sample-allocations-per-put` = 0 (checker: `ferrox-app-observatory::tests::a_burst_ring_holds_the_sampling_window_and_puts_without_allocating`).

## Post-quantum (and when RSA is solved)

No public-key handshake of its own beyond the carrier/TLS layer: TLS 1.3 key exchange (X25519) and any RSA/ECDSA certificates fall to Shor; AEAD session keys lose only the Grover half. Migration lands in the TLS layer (hybrid ML-KEM key exchange) without changing this method's wire.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `sample-allocations-per-put` = 0.

## The probe

The probe speaks through the selected outbound, never around it. There is no dial-to-stream seam for an arbitrary outbound, so `probe_stream` opens a loopback TCP pair and runs `serve_connect` on the server half with a front that writes no grant; the client half is the HTTP connection. A probe therefore pays the outbound's own handshake and carrier, and a SOCKS-only lane is not bypassed.

The request is HTTP/1.1 with browser-shaped headers, `Connection: close`, and the URL authority as `Host` (a default port is omitted unless named). `https` wraps the stream in the tree's rustls client with `system_roots`; SNI is the URL host. The head is read to `\r\n\r\n` with a 64 KiB cap by `ferrox_core::foxy::head_end` — the tree's one terminator scan — asked only about the octets that just arrived, from three octets before the seam so a split terminator is found. A `GET` consumes `Content-Length` or drains to EOF; a `HEAD` stops at the head, and a blank method sends `GET` without reading the body. Status is not consulted: any response means alive. The clock starts before the dial and stops when the reference's read is done.

## The strategies

`leastPing` keeps the smallest `delay_ms` among alive candidates and returns the first minimum (`99999999` is the floor). `leastLoad` takes only alive candidates, rejects a sample at or over `maxRTT` when non-zero, and a health ratio above `tolerance` when both are non-zero. Cost is `deviation * sqrt(weight)`, weight from the first cost whose `match` is a non-empty substring/regexp hit, its positive `value`, else the first number in the match, else 1. Sort is cost, average, fewer failures, more samples, tag. `baselines` walk the sorted list until `expected` (at least one) is met; a non-positive expected with baselines that never reach selects nothing and the fallback answers. The final pick is uniform.

`random`/`roundRobin` see only candidates whose status is absent or alive, and only when `fallbackTag` is set: the reference injects the observatory under that condition. Without it they do not filter. The round-robin counter is per balancer.

## What was removed

- **A head re-walked after every read by a second terminator scan.** The reader compared four octets at every offset after every read, so an 8 KiB head arriving as sixteen 512-octet windows paid 69 632 comparisons for a terminator in its last four. `read_head` asks `ferrox_core::foxy::head_end` only about the new octets, from three before the seam, so the walk is one pass however the head splits. `an_answer_head_is_found_at_every_split_of_its_arrival` drives every arrival width; the two scan tests are priced apart in `ops.yml`.
- **A per-probe HTTP client and pool.** The reference builds `http.Client`/`Transport` per probe; this tree writes one request into the tunnel it already opened, so there is no idle pool, redirect machinery or cookie jar. Redirects are not followed either way.
- **A second copy of the response body.** A `GET` reads only enough for `Content-Length` (or drains to EOF); the reference's `io.Copy(io.Discard, resp.Body)` does the same without a transport buffer.
- **A status map rebuilt on every read.** The burst ring stores each sample's value and instant in slots fixed at construction; a read walks slots and allocates no vector. `a_burst_ring_holds_the_sampling_window_and_puts_without_allocating` holds the slot count and zero allocations. Legacy statuses are one in-place vector, not a map plus a parallel vector.
- **A per-flow observatory lookup.** The route plan takes one snapshot reference per decision and hands its slice to the balancer; a flow never clones the status vector. The per-balancer weight cache holds computed weights by tag, as the reference's `WeightManager` does.

What was not removed: a selected outbound is built at startup even if no balancer reads it, as the reference's handler exists before the observatory starts; the probe loop still owns one thread per check, as the reference's goroutine does; the legacy status vector keeps every selected tag after a failure because `leastPing` ranks the sentinel. A loopback tag is skipped with one warning: a re-inject has no stream.

## Time

No duration is claimed: benchmarks are CI-only, and a local probe measures this machine's path to a connectivity URL. The ops gate needs valgrind, absent on macOS/aarch64, so the ops row is `UNBLESSED` and the gate is the `ops.yml` artefact. Tests here see the ring window and the zero allocations of a sample put.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/observatory.rs
- symbols: probe_stream, tunnel_stream, observatory_settings, burst_observatory_settings, healthping_settings
- scenarios: vless-raw, vmess-raw, trojan-raw, shadowsocks-raw
<!-- scope:end -->
