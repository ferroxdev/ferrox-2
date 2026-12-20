# The built-in DNS app

Row 140: a `dns` block builds the resolver the relay's own lookups use. A question rides one server's transport — UDP, length-framed TCP, that stream under TLS, an HTTP/2 POST, or one QUIC stream — and reuses the DNS outbound's `build_query`/`parse_answer` (row 38), already replayed against pinned Go. The app keeps A and AAAA per server, honours the reference cache policy, serves `hosts` with a 10 s TTL, and allocates fake addresses from configured pools.

## Data path

```mermaid
graph TD
    C["config: dns block and fakeDns"] --> P["Resolver::from_root: strategy, servers, hosts, pools"]
    L["one hostname lookup"] --> H{"hosts map matches?"}
    H -- yes --> A["the mapped IPs, TTL 10,<br/>or the rule's rcode"]
    H -- no --> S{"queryStrategy"}
    S -- UseSys --> Y["system resolver: the system's<br/>addresses, deduped and<br/>family-filtered"]
    S -- UseIP / UseIP4 / UseIP6 / unset --> M["match servers by domains,<br/>then fall back"]
    M --> G["policyID groups:<br/>race on the server pool,<br/>then the next"]
    G --> Z{"per-server cache hit?"}
    Z -- yes --> F["expected / unexpected<br/>IP filter (a cache hit too)"]
    Z -- no --> W{"after the miss: +local / DoQ?"}
    W -- yes --> X["direct dial"]
    W -- no --> R["route: the configured outbound"]
    R --> U["UDP datagram"]
    R --> T["TCP / TLS framed message"]
    R --> D["DoH POST over HTTP/2"]
    R --> AU["auto: UDP first, then TCP<br/>on truncation or silence"]
    X --> U
    X --> T
    X --> D
    X --> Q["DoQ over QUIC"]
    X --> AU
    AU --> U
    AU --> T
    U --> K["cache: A and AAAA per server<br/>written only after a miss"]
    T --> K
    D --> K
    Q --> K
    K --> F
    F --> N["the first non-empty filtered<br/>server answer, or the last<br/>rcode / empty / failed"]
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-udp-exchange | UNBLESSED | scripts/count-ops.sh |
| allocations-per-cached-lookup | 4 | ferrox-app-dnsapp::resolver_tests::a_cache_hit_copies_only_the_answer_vector |
| fake-hit-allocations | 0 | ferrox-app-dnsapp::resolver_tests::a_fake_hit_allocates_nothing |
| fake-name-allocations | 1 | ferrox-app-dnsapp::resolver_tests::a_fake_name_is_held_once |
| seconds-per-lookup | UNBLESSED | CI bench.yml (no cell yet) |
<!-- counts:end -->

1 hot-path quantities gated at exactly 0; 3 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `engine-dns` (engine, implemented): UDP/TCP/DoT/DoH/DoQ transports, per-resolver auto (UDP first, TCP on a truncated or silent answer, remembered), per-server A/AAAA cache with stale/expired policy, hosts with #rcode, expected/unexpected IP filters, FakeDNS pools, query strategy and fallback fields; server addresses ride the configured outbounds, +local and DoQ keep the direct dial, each query carries its server tag, parallel queries start every policy group; Lua script warns and leaves the server list in order.

## Security, stability and explainability improvements

- Zero on the measured path: `fake-hit-allocations` = 0 (checker: `ferrox-app-dnsapp::resolver_tests::a_fake_hit_allocates_nothing`).

## Post-quantum (and when RSA is solved)

No public-key handshake of its own; it inherits the carrier/TLS layer's assumptions. Symmetric ciphers lose only the Grover half when RSA falls; migration is the TLS layer's hybrid key exchange, no wire change here.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `fake-hit-allocations` = 0.

## What was removed



- **A walk of every held name on every fake hit.** The pool held each name three times and a hit walked a `VecDeque`, then pushed a fresh copy: `O(held)` string comparisons and one allocation. Recency is now a linked list threaded through one slot arena; a hit is the map index and four index writes, eviction is the head, and a freed slot is reused. Each name is one `Arc<str>` shared by key and slot. `a_fake_hit_allocates_nothing` holds zero allocations over 4096 names; `a_fake_name_is_held_once` holds one buffer (`fake-name-allocations` 1); `the_slot_pool_is_the_queue_pool_at_every_request` is the oracle over 3000 draws / 200 names / 64-name pool. An `ops.yml` CI run: 23 206 471 instructions through the queue vs 12 812 327 through slots — 0.552×, 1.81× fewer. Neither is a gate; the oracle is.
- **A thread and a socket per server per lookup.** With `enableParallelQuery`, `ask_parallel` spawned a thread per server per lookup, each holding its transport to `timeoutMs`, so unique names multiplied threads and descriptors. One pool now serves every parallel lookup: one worker per configured server, created once, so a burst queues instead of multiplying. `a_parallel_lookup_runs_on_a_pool_bounded_by_its_servers` holds `peak_queries` at 3 over eight lookups and three servers; the pool closes with the resolver. Not removed: a losing query runs to its own timeout on a worker, and a server hostname resolved through this resolver still nests.
- **A cache key allocation per lookup.** The cache was one map keyed by `(server, name.to_owned())`, so a hit built a `String`. Each server now owns a map keyed by name, and a hit borrows the caller's. The answer vector is still copied, and routing vectors still open: `allocations-per-cached-lookup 4`.
- **A lowercase copy with no rules to match.** `lookup_inner`/`host_lookup` folded unconditionally; they now fold only when a host rule or server matcher exists, so the common lookup reaches the cache without a fold.
- **A second DoH client.** `ech_dns` carried its own UDP/TCP/H2 exchange; it now calls the same `dnsnet` functions, so one place owns framing, preface and response read.
- **A query for the proxy's own server name routed through that proxy.** Outbound addresses resolve through the resolver's local dial, so opening the tunnel never asks the tunnel to resolve its far end.
- **A system resolve of the configured DoH/DoT endpoint.** The endpoint's name was handed to the route, whose dial asked the system resolver and got a hijacked address; it is now dialled at the bootstrap pair's address while TLS still verifies the name. `a_known_doh_name_has_a_bootstrap_address` and `a_known_resolver_name_dials_its_bootstrap_address` hold it.

What is **not** removed: the cache record owns its `Vec<IpAddr>` and answers clone it; routing order and focus vectors allocate per lookup; DoQ ignores configured socket options; the Lua `script` warns and falls back to ordered queries; slower parallel requests run to timeout after the first answer; a UDP server hostname resolves through the system; the routed datagram pays a loopback relay and a thread per uncached query; a fake answer is still a one-element `Vec<IpAddr>` plus one name allocation on the miss that first holds it.


## Time

No duration is claimed: a local run would measure the tunnel, and neither `bench.yml` nor `parity.yml` has a DNS cell. Ops and syscall counts are `UNBLESSED` until `ops.yml` measures this method; `scripts/count-ops.sh` is CI-only on macOS/aarch64.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/dnsapp.rs, crates/ferrox-app/src/dnsnet.rs
- symbols: build_query, parse_answer, resolve_endpoint
- go: ./app/dns/..., ./app/dns/fakedns/..., ./infra/conf/...
<!-- scope:end -->
