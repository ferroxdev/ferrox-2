# Routing rules and the geosite/geoip assets

A rule is a set of selectors that must all hold, and one outbound tag the first match decides. An inbound may name a `default-outbound`: the plan uses it as the fallback lane when no rule matches, falls back to the global default when it is unknown or removed, and a direct-only server inbound proves that lane instead of the global default. A rule may instead name a `balancerTag`: the balancer draws a candidate from the outbound tags its selector prefixes match, ordered by tag as the reference handler manager sorts them, with `random` when no strategy is given and an atomic counter for `roundRobin`.

## Data path

```mermaid
graph TD
    C["config routing block"] --> P["Routing::parse: strategy, selectors, rule sets, script"]
    P --> A["Assets: geosite.dat / geoip.dat, one mapping per name"]
    G["top-level geodata: cron grammar, each asset's https url and statable file"] --> A
    P --> X["ScriptRouter: source once, <=16 idle Lua states"]
    P --> E["RuleSet: inline, local or remote; source JSON or .srs, one matcher tree"]
    E -- "type: remote" --> RF["direct HTTP(S) fetch, optional cache path"]
    A --> R["registry: default = first outbound, every rule tag built once"]
    R --> I["per-inbound RoutePlan: tag, preferred default-outbound, source/local availability, UDP association"]
    F["one flow: name or address, port, source, local, network, inbound tag, HTTP head, process owner"] --> H{"routing.script?"}
    H -- yes --> L["HandleRoute: 6s hook, tag or nil; error closes"]
    H -- no --> S{"domainStrategy"}
    L -- tag --> O
    L -- nil --> S
    S -- AsIs --> M["scan rules in file order"]
    S -- IpOnDemand --> M
    S -- IpIfNonMatch --> M
    M -- "first rule whose selectors all hold" --> T["rule's outbound tag"]
    T -- "the rule names a webhook" --> WH["POST the event on its own thread, 5 s budget"]
    E -- "ruleSet selector: any tag in the list" --> M
    M -- "no match, first pass" --> D["inbound default-outbound, then global default"]
    S -- "no match, second pass after a name lookup" --> M
    T --> O["tagged Outbound: freedom, blackhole, or a protocol lane"]
    D --> O
    U["SOCKS UDP association"] --> Q{"every reachable rule before the first stable one agrees?"}
    Q -- yes --> O
    Q -- no --> W["split: one lane per datagram's tag"]
    W --> O
    V["server inbound"] --> SP["startup proof: every deciding rule, balancer candidate, fallback and forced target is freedom without a hop"]
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-flow | UNBLESSED | scripts/count-ops.sh |
| flow-decision-allocations | 0 | ferrox-app-router::tests::a_flow_without_a_domain_matcher_allocates_nothing |
| host-lowercase-buffers-lowercase | 0 | ferrox-app-router::tests::a_lowercase_host_matches_without_a_buffer |
| host-lowercase-buffers-mixed-case | 1 | ferrox-app-router::tests::a_mixed_case_host_takes_one_lowercase_buffer |
| host-lowercase-buffers-mixed-case-two-rules | 1 | ferrox-app-router::tests::a_mixed_case_host_is_lowercased_once_for_the_table |
| host-lowercase-buffers-before-a-domain-rule | 0 | ferrox-app-router::tests::a_mixed_case_host_matched_before_a_domain_rule_is_not_lowered |
| geosite-shared-entry-copies | 0 | ferrox-app-router::tests::a_code_named_by_two_rules_shares_its_entries |
| geosite-unwanted-code-allocations | 0 | ferrox-app-router::tests::an_unwanted_geosite_code_is_not_decoded |
| geoip-unwanted-code-allocations | 0 | ferrox-app-router::tests::an_unwanted_geoip_code_is_not_decoded |
| geosite-unrequested-attribute-allocations | 0 | ferrox-app-router::tests::attributes_are_not_decoded_unless_requested |
| domain-table-reads-ip-if-non-match-candidate | 1 | ferrox-app-router::tests::a_candidate_is_not_re_evaluated_under_ip_if_non_match |
| literal-route-allocations | 0 | ferrox-app-proxy::tests::a_route_decision_on_a_literal_address_allocates_nothing |
| dns-lookups-per-rule-matched-name | 0 | ferrox-app-router::tests::ip_if_non_match_resolves_only_after_no_rule_matched |
| dns-lookups-per-unmatched-name | 1 | ferrox-app-router::tests::ip_if_non_match_resolves_only_after_no_rule_matched |
| dns-lookups-ip-if-non-match-no-ip-rule | 0 | ferrox-app-router::tests::ip_if_non_match_does_not_resolve_without_an_ip_rule |
| dns-lookups-ip-on-demand-source-failed | 0 | ferrox-app-router::tests::ip_on_demand_does_not_resolve_when_a_later_selector_fails |
| gunzip-write-chunk-bytes | 65536 | ferrox-app-geodata::tests::a_gzipped_asset_is_written_while_it_is_decompressed |
| lua-ip-mask-instructions | 10391 | ferrox-app-router::tests::mask_ip_fast |
| seconds-per-decision | UNBLESSED | CI benchmark-matrix.yml (no routing cell) |
<!-- counts:end -->

11 hot-path quantities gated at exactly 0; 3 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `engine-router` (engine, implemented): field rules with AND selectors and first match, tags, blackhole, per-inbound tags and `default-outbound` fallback lanes, strategies, server-inbound direct proof, per-destination UDP lanes, and balancers with prefix selectors and random/roundRobin/leastPing/leastLoad/fallbackTag, from JSON or protobuf; inline, local, binary `.srs` and remote rule sets; Lua scripts run first with `xray.router`, `xray.dns` and `xray.geodata`; `webhook` action and geodata refresh carried; urltest/selector row 143.

## Security, stability and explainability improvements

- Zero on the measured path: `flow-decision-allocations` = 0 (checker: `ferrox-app-router::tests::a_flow_without_a_domain_matcher_allocates_nothing`).
- Zero on the measured path: `geosite-shared-entry-copies` = 0 (checker: `ferrox-app-router::tests::a_code_named_by_two_rules_shares_its_entries`).
- Zero on the measured path: `geosite-unwanted-code-allocations` = 0 (checker: `ferrox-app-router::tests::an_unwanted_geosite_code_is_not_decoded`).

## Post-quantum (and when RSA is solved)

No public-key handshake of its own; it inherits the carrier/TLS layer's assumptions. Symmetric ciphers lose only the Grover half when RSA falls; migration is the TLS layer's hybrid key exchange, no wire change here.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `flow-decision-allocations` = 0, `geosite-shared-entry-copies` = 0, `geosite-unwanted-code-allocations` = 0, `geoip-unwanted-code-allocations` = 0.

## What a flow carries



A flow has a network, a destination (a name stays a name; only a lane that carries no destination resolves it), a port, and — where the transport can answer them — the client's source address, the local address the inbound accepted on, the email of the account a socks or http front authenticated, the head an HTTP front or the sniffer read, and the process that owns the client socket. An absent field matches no rule, which is what keeps a selector from turning into an unconditional match. A rule with no selector is a catch-all, as the reference's selector-free rule is; a rule naming a selector this tree cannot evaluate is skipped with one warning, because applying its other selectors would widen it.

`AsIs` never looks a name up. `IpOnDemand` resolves on the first IP matcher the scan reaches, and the address test is last in a rule: a rule that already failed a source or local selector resolves nothing. `IpIfNonMatch` runs the match once, and only if nothing matched, the destination is a name, and a rule whose other selectors held still names an address set does it resolve and revisit just those rules. A literal destination and a table with no address rule both short-circuit the lookup: tests drive each path and count the resolver calls. A domain matcher hashes a name once from its last byte to its first, and each parent suffix falls out of that pass into an open-addressed probe that compares the string on a hit; the name itself is the last suffix probed, and an empty table is never probed. No label is allocated, and no byte of the name is hashed twice by one matcher.


## Lanes the transport cannot route



A server inbound in this tree dials direct whatever the rules say. Rather than ignore the table per flow, startup walks the rules in order over the networks the inbound serves (its tag, the current OS, and a rule set's own network selector) and requires every rule still able to decide a flow to target a freedom outbound that dials itself, with no `dialerProxy` or `detour` — including a rule naming a fact the server flow does not carry, which is checked by its target rather than skipped. For a balancer, every candidate, its `fallbackTag` and an active forced target must pass the same test; when no fallback or forced target covers a strategy with no pick, the default is held to it too. Once a direct rule matches every flow of a network for the inbound, later rules cannot decide that network and are not checked; a network no rule covers must fall to a direct default. Anything else refuses the config with the tag named.

A `tun` flow has no source or local address the rules could read. If any rule that could reach the tun tag names `source`, `sourcePort`, `localIP`, `localPort` or a rule set with a source selector, the config is refused naming that selector instead of letting the rule silently never match. A `process` rule is not refused: a tun flow carries no source address to look an owner up by, so the rule is carried and never holds. A routing script can still answer a tun flow by its destination, so a tun inbound is not refused for naming one. A catch-all UDP rule still fixes the tun's datagram lane: `device_datagram` reads the association from the live table before the handler opens its lane and resolves it again at the open, so it skips the front's loopback association when that lane is a static SOCKS outbound and a rule the management API changed before the first datagram is the one dialled; a destination-dependent rule keeps the split path.


## Time

No duration is claimed here. Benchmarks are CI-only in this tree, and the pinned routing references have no per-flow durations that a local run could compare without the tunnel this machine sits behind. The operation-count gate (`scripts/count-ops.sh`) needs valgrind, which does not exist for macOS/aarch64, so on this host the figure is `UNBLESSED` and the gate is the `ops.yml` artefact in CI. The allocation and lookup counts above are the parts a test here can see exactly. The syscall row is `UNBLESSED` for the same reason rather than zero: the decision itself reads the table in process, but a flow's socket syscalls belong to the lane the rule picked, and the filter that would slice the decision from that dial is the same CI artefact, so no local run may quote a number here.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/router.rs, crates/ferrox-app/src/router_script.rs, crates/ferrox-app/src/router_script/lua.rs, crates/ferrox-app/src/geodata.rs
- symbols: router, router_script, router_settings, router_rule, network_name, balancing_rule, least_load_settings, strategy_weight, skip, Outbound, RouteShared, RoutePlan, Association, inbound_tag, build_outbound, route_shared, prove_server_route, serve_root, serve_socks, serve_connect, serve_socks_udp, serve_dokodemo, serve_tun_inbound, dial_socks_outbound
- scenarios: vless-raw, vmess-raw, trojan-raw, shadowsocks-raw
<!-- scope:end -->
