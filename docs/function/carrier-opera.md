# Opera lane (SurfEasy registration, TLS-without-SNI CONNECT, warm pool)

The free Opera browser VPN (SurfEasy): anonymous subscriber and device registration over HTTP Digest, DoH-first API discovery, geo/server discovery with a bundled fallback catalogue, a TLS-without-SNI CONNECT front with an optional fake SNI, parallel probing and ranking, a failover pool with a warm idle TLS pool, persistent state, and a local HTTP CONNECT / SOCKS5 front. The whole lane is synchronous blocking Rust on fixed worker pools, with the shared wire types and state file in `ferrox-core` and the tunnel, pool and fronts in `ferrox-app`.

## Data path

```mermaid
graph TD
    A["CLI/config: country, state, upstream/API-proxy hops, relay, SNI, selection,<br/>blacklist, bypass, selection timeout, workers"] --> B["OperaOut::with_settings: validate, load blacklist/bypass,<br/>load 0600 state or register anonymous subscriber + device via Digest"]
    B --> C["resolve_api: pooled DoH by literal IP + DoT + system fallback<br/>cache API IP (--api-cache; CLI $CONF_DIR/opera{suffix}.api, fallback <state dir>/opera_api.txt)"]
    C --> C2["API proxy candidates: URL/file list, parallel race<br/>through HTTP/HTTPS/SOCKS4/4a/SOCKS5 hops with auth"]
    C2 --> D["geo_list plus configured wanted region then parallel discover/geo (repeatable) -> Endpoint list<br/>country/region/blacklist filters; bundled servers.csv only when no live endpoint survives"]
    D --> E["rank_endpoints: fixed probe pool, 8 s probe budget,<br/>1200 ms grace after the first probe success, first/random/fastest"]
    E --> F["Pool: ordered endpoints + feed cooldown/promotion<br/>WarmPool: idle TLS target 10 spread across the selected ranked head, retargeted on selection change, max age 20 s, generation guard"]
    F --> G["CONNECT host:port with Proxy-Authorization: Basic<br/>TLS verified against real edge name, SNI omitted or fake"]
    G --> H["Tunnel -> HTTP CONNECT + SOCKS5 front<br/>DNS policy filter, .ir bypass, relay_tunnel"]
    G --> V["verify_once: requested target then cp.cloudflare.com and<br/>connectivitycheck.gstatic.com /generate_204, any HTTP answer, once per generation"]
    B --> I["state file: opera-state=2 key/value, legacy tab migration<br/>0600 temp-and-rename, 4 h refresh, new identity on 407"]
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-connect | UNBLESSED | scripts/count-ops.sh |
| memory-copies-per-relayed-byte | UNBLESSED | no copy checker yet |
| nanoseconds-per-connect | UNBLESSED | .github/workflows/bench.yml |
| connect-request-allocations-per-open | 0 | ferrox-core-opera::tests::opera_connect_head_gathers_without_a_heap_buffer |
| state-file-mode-bits | 600 | ferrox-app-opera::tests::state_file_is_private_atomic_and_ignores_garbage |
| digest-retries-per-401 | 2 | ferrox-core-opera::tests::digest_retry_budget_is_one_retry_after_a_401 |
| probe-timeout-seconds | 8 | ferrox-app-opera::tests::probe_timeout_is_eight_seconds_capped_by_the_setting |
| warm-idle-connections-target | 10 | ferrox-app-opera::tests::warm_pool_targets_ten_idle_tls_edges |
| query-log-entries-max | 300 | ferrox-app-opera::tests::dns_policy_blocks_synthetically_and_logs_a_ring |
<!-- counts:end -->

10 counts declared; 4 `UNBLESSED` for ops, syscalls, copies and time pending CI pricing.

## Why we're a superset

Ledger row `carrier-opera` (carrier, implemented): anonymous SurfEasy subscriber/device registration, API discovery, geo/server discovery with repeatable queries and the bundled fallback, TLS-without-SNI CONNECT with a fixed fake-SNI host override, credential refresh, parallel probing and selection modes with a bounded selection timeout, failover with a warm TLS pool spread across the ranked head and generation guard, persistent sessions and offline cold start, feed cache, API relay backoff, fake-SNI learning, upstream/API-proxy hops speaking http, https (TLS-wrapped), socks5, socks5h, socks4 and socks4a with optional userinfo and Basic auth, API-proxy list URL/file candidates raced in parallel, proxy blacklist and bypass CSV filters with a bundled `proxy-bypass.txt` fallback, freeproxy pagination fetcher, HTTP CONNECT + SOCKS5 front with `--bind-address` host:port and `--socks-mode` selection, TUN packet handling with split-app settings carried for the Android wrapper, in-tunnel DoH and DNS policy filtering, port-53 UDP bridged to DNS-over-TCP, and retry/verify/health budgets plus JSON/YAML/TOML config and CLI/env surfaces. It is a synchronous Rust rewrite of `x-vpn/src/engine/opera` with no tokio and no async TLS. The references `x-vpn`, `opera-proxy-cli` and `opera-vpn-proxy` are pinned and compared live by `.github/workflows/opera-live.yml`. The `vpn-client` lane exposes Opera in the Rust service and the Slint, native macOS/Linux and Android UIs, with a region or automatic country choice, private state/API cache under `lane-accounts/opera`, and optional chained WARP upstream. Not shipped: UDP relay frames or ICMP over the tunnel (the edge is TCP-only), TUN route learning / handover reconnect / Fake-IP modes, and a conformance/parity suite.

## Security, stability and explainability improvements

- Zero-copy CONNECT request and Digest helpers in `ferrox-core::opera`, gated by the unit tests named in the counts table.
- State is written atomically at mode 0600 beside the operator's config directory; malformed or expired state is ignored and re-registered, and a cold start seeds the fake-SNI learner from the saved host so a known-good name is not rotated away.
- Every registration/refresh/API exchange bounds its wait; retry and relay-407 backoff are bounded and do not tear down live flows. Discovery always queries the configured wanted region even when `/v4/geo_list` omits it, matching the reference's direct `Discover("EU")` request so a registration restricted to other regions cannot silently skip EU.
- Liveness verification tries the configured target then both bundled 204 hosts and accepts any HTTP status line as carriage, recording the attempt per generation so a blocked plain-HTTP status cannot repeat the probe on every flow.
- Probe ranking opens one 1200 ms grace window from the first success (capped by the hard selection timeout) instead of holding the first flow behind every slow endpoint, and once no flow has been active for a short debounce, clean read-only file pages and free heap pages return to the OS (and again if late warm handshakes fault pages back) so a burst keeps its working set while steady RSS tracks the live working set. A flow whose endpoint, fake SNI and feed are unchanged skips state encoding entirely, and the background health loop parks until its next health, DoH or block-list deadline instead of waking every second.
- The prepared pool starts on the first ranked endpoint of the requested region, and the warm pool tracks that selected endpoint's ranked head: when selection moves, stale idle slots are discarded and in-flight handshakes from the old target are ignored before refilling the new target, so a region choice cannot leave the warm pool serving another continent.
- DNS policy answers blocked names with a synthetic refusal locally and keeps a 300-entry query log and per-rule hit counts.
- The local front refuses non-loopback binds without `--proxy-user`/`--proxy-pass`, and `.ir` destinations plus normalized bypass globs (explicit CSV or `proxy-bypass.txt`) bypass the tunnel. CLI secrets accept `--api-password-file`, `--relay-password-file` or `--proxy-pass-file` (`-` reads standard input), explicit flags win over `OPERA_*` environment values, and invalid environment values are refused with a message before anything starts.
- HTTP(S) list, block-list and freeproxy fetches share bounded timeouts, redirect resolution with HTTPS-to-HTTP refusal and local-address redirect guard, explicit status reasons, and no credential leak across origins; proxy lists and blocklists accept explicit files, URL loading errors surface without a stealth fallback, and freeproxy output is written atomically at 0644 with trailing newline.

## Post-quantum (and when RSA is solved)

TLS 1.3 with X25519 key exchange protects the edge and API legs; recorded sessions fall to Shor against the certificate and key exchange, and AEAD keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the shared TLS layer; the CONNECT wire does not change.

## Are we faster than pinned projects?

Blocking Rust on fixed worker pools with a warm idle TLS pool, parallel probing and an in-process HTTP/SOCKS front removes the async runtime and per-flow handshake from the hot path; cold-page trimming is debounced so sequential flows reuse one warm working set, and unchanged state is neither encoded nor rewritten. The live comparison is `.github/workflows/opera-live.yml` (weekly schedule and dispatch): `ferrox-app` and each pinned reference run one at a time on one runner over 5 × 10 MB per front, with every lane pinned to the same CLI-discovered EU edge endpoint (native `overrideProxyAddress`, the CLI state cache, and the CI adapter/wrapper endpoint selection), reporting throughput as native/reference and CPU seconds, steady RSS after an idle settle, small-request median latency and jitter (median absolute deviation over 32 trace probes) as reference/native ratios that gate at 1.0x by default with the shared runner's 5% noise band on speed, latency and jitter and a 20 ms absolute MAD floor on jitter; reference failures are warning lines and native legs gate. The generated `x-vpn` adapter logs the available and current locations, retries bounded sessions until the requested region is present and selected, and exits non-zero instead of serving another region when it is unavailable; live logs redact password, token, username, device ID/hash and email values anywhere in a line, including timestamped reference logs. No local benchmark or connection-dependent run is quoted; comparisons live in the [benchmark matrix](../benchmarks/matrix.md).

## What we removed

**The async runtime and duplicate pool state.** The Go/tokio references keep a tokio runtime, a watch channel, separate probe and SOCKS listeners, and per-flow handshake state. This lane runs on one bounded blocking `JobPool` per lane with one shared `OperaOut`, one ordered endpoint pool, one warm TLS pool with a generation guard, and one front path that serves both HTTP CONNECT and SOCKS5.

**The blocking system resolver on the API path.** The API address is resolved DoH by literal-IP anycast resolvers raced with custom DoT and only then the system resolver, with the chosen address cached; explicit `--api-address` skips the race.

## References

| what | where |
| --- | --- |
| registration, Digest auth, discovery, discovery payloads | `x-vpn/src/engine/opera/se.rs` (pinned: `x-vpn`) |
| edge TLS without SNI, API accept-any TLS | `x-vpn/src/engine/opera/tls.rs` |
| probe/ranking, failover pool, warm pool, local SOCKS front | `x-vpn/src/engine/opera/proxy.rs` |
| lane lifecycle, refresh loop, bundled endpoint catalogue | `x-vpn/src/engine/opera/mod.rs`, `x-vpn/src/engine/opera/servers.csv` |
| Go HTTP CONNECT + SOCKS5 fronts, state/cache/relay/feed flags | `FossilizedProgrammer/opera-proxy-cli` (pinned: `opera-proxy-cli`) |
| Python EU-only HTTP CONNECT reference | `bitstuffing/opera-vpn-proxy` (pinned: `opera-vpn-proxy`) |
| HTTP CONNECT grant/refusal shapes kept byte-identical | `upstream/xray-core/proxy/http/` |

## Time

**Live comparison, no local numbers.** `.github/workflows/opera-live.yml` runs `ferrox-app`, pinned `opera-proxy-cli`, a CI-generated headless adapter around the pinned `x-vpn` engine, and pinned `opera-vpn-proxy` one at a time on the same runner and loopback ports with fresh state; each front carries 5 × 10 MB and the summary reports throughput as native/reference and CPU seconds, RSS, median small-request latency and jitter as reference/native ratios (default gate 1.0x, higher favours native; speed, latency and jitter allow the shared runner's 5% noise band, and jitter a 20 ms absolute MAD floor). Every lane pins to one CLI-discovered EU endpoint (`overrideProxyAddress`, the CLI state cache, and the CI adapter/wrapper endpoint selection) so all ratios share a server. Native legs and ratios against complete references gate; reference failures are warning lines. No local dial or duration is quoted. The unit tests named in the counts table prove wire and state invariants; ops, syscalls, copies and per-connect nanoseconds stay `UNBLESSED` until CI's `ops.yml` and a bench cell price them. Comparisons live in the [benchmark matrix](../benchmarks/matrix.md).

<!-- scope:begin -->
- paths: crates/ferrox-core/src/opera.rs, crates/ferrox-app/src/opera.rs, crates/ferrox-cli/src/opera_catalogue.rs, scripts/opera-live.py, .github/workflows/opera-live.yml
- symbols: opera, Opera, OperaCli, OperaEnvSecrets, fetch_freeproxy, effective_fronts, effective_front_list, find_opera_outbound, serve_opera_front, OperaFlow, trim_cold_pages, cold_file_ranges, map_header, memory_summary
<!-- scope:end -->
