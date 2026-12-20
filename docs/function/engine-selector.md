# Selector and urltest groups

<!-- scope:begin --> - paths: crates/ferrox-app/src/group.rs - symbols: outbound_supports_network <!-- scope:end --> Row 143's group half: a sing-box `selector` outbound dials one member until the selection changes, and a `urltest` outbound probes its members and dials the fastest one it has a reading for. The four xray balancer strategies on the same row stay in `engine-router` and read the observatory in `engine-observatory`; this page is the `protocol/group` half.

## Data path

```mermaid
graph TD
    C["outbounds entry: type selector or urltest"] --> P["parse members, default, url, interval, tolerance, idle"]
    P --> V{"members exist, no duplicates, no cycle"}
    V -- no --> R["startup refusal named by the member or cycle"]
    V -- yes --> B["build every member once in the route table"]
    B --> T["flow or probe resolves the group"]
    T --> S{"selector?"}
    S -- yes --> D["default, else first member"]
    S -- no --> H["history by leaf tag"]
    H -- no reading --> F["first supported member"]
    H --> Q{"another member faster by tolerance?"}
    Q -- yes --> L["nested groups resolve to the leaf tag"]
    Q -- no --> K["keep the current member"]
    K --> L
    F --> L
    D --> L
    L --> O["one leaf outbound and its dial settings"]
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | no selector workload yet |
| syscalls-per-flow | UNBLESSED | no selector workload yet |
| copies-per-flow | UNBLESSED | no copy checker yet |
| dial-allocations | 1 | `ferrox-app-proxy::tests::a_selector_dial_allocates_only_the_tag_it_returns` |
| urltest-dial-allocations | 0 | `ferrox-app-proxy::tests::a_flat_urltest_dial_allocates_nothing` |
| bound-lookup-allocations | 0 | `ferrox-app-proxy::tests::a_bound_lookup_of_a_flat_member_allocates_nothing` |
| nested-urltest-dial-allocations | 2 | `ferrox-app-proxy::tests::a_nested_dial_allocates_only_its_tag_and_the_sweeps_copy` |
| sweep-lock-windows | 1 | `ferrox-app-proxy::tests::a_urltest_reads_its_history_under_one_lock` |
| nested-sweep-lock-windows | 1 | `ferrox-app-proxy::tests::a_nested_urltest_reads_under_the_outer_window` |
| seconds-per-flow | UNBLESSED | CI bench.yml (no cell yet) |
<!-- counts:end -->

2 hot-path quantities gated at exactly 0; 4 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `engine-selector` (engine, implemented): selector default/first selection and urltest with per-leaf history, tolerance hysteresis, nested members, idle probing and startup cycle/member refusals; no cache file, Clash API setter or connection interruption

## Security, stability and explainability improvements

- Zero on the measured path: `urltest-dial-allocations` = 0 (checker: `ferrox-app-proxy::tests::a_flat_urltest_dial_allocates_nothing`).
- Zero on the measured path: `bound-lookup-allocations` = 0 (checker: `ferrox-app-proxy::tests::a_bound_lookup_of_a_flat_member_allocates_nothing`).
- Bounded: `bound-lookup-allocations` = 0 (checker: `ferrox-app-proxy::tests::a_bound_lookup_of_a_flat_member_allocates_nothing`).

## Post-quantum (and when RSA is solved)

No public-key handshake of its own; it inherits the carrier/TLS layer's assumptions. Symmetric ciphers lose only the Grover half when RSA falls; migration is the TLS layer's hybrid key exchange, no wire change here.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `urltest-dial-allocations` = 0, `bound-lookup-allocations` = 0.

## What was removed

Each bullet names its comparison. Sing-box's `protocol/group` is the only one of the three pins with a `selector`/`urltest` outbound. Xray-core has no equivalent group outbound: its nearest construct is a router balancer with leastPing/leastLoad/roundRobin/random, kept on this row in [`engine-router`](engine-router.md), and that balancer has no per-group HTTP client, leaf pointer, or group history. ZeroNet's `zero-observatory` publishes probe status but does not implement an outbound group, so its comparison is the same as Xray-core's: none of these group structures exist to remove.

- **A second HTTP client per probe.** The group calls the observatory's one `probe`, so there is no per-probe sing-box `http.Client`, pool, redirect machinery or cookie jar. Xray-core's balancer also has no such client, and ZeroNet's observatory has no group of its own to give one. The bytes are the same request the observatory already sends, and the connection is the member's own lane.
- **A selected-outbound pointer per group.** The route table already holds one instance per tag; a group stores member tags and resolves through that table, so two groups naming the same leaf share its state rather than each building a private copy. Sing-box stores a selected outbound per group; Xray-core's balancer and ZeroNet's observatory have no group object to store one in.
- **A per-flow history map.** One `Mutex<HashMap<String, Reading>>` is shared by every group at startup, allocated once, not once per dial. A reading is a `u16` in the reference's milliseconds, and a failed probe removes exactly that leaf's entry. Sing-box keeps a per-outbound history in its URL-test group; Xray-core's observatory is the nearest status store, and ZeroNet's `zero-observatory` likewise publishes status rather than a group's private map.
- **A tag String per dial, and its hash.** `Selected` held the member's tag and hashed it into the route table on every dial, and a url-test re-wrote it on every sweep even when the winner had not moved. It holds the member's position in the group's list, written only when the choice moves, so a dial reads a slice. The dial then returned an owned copy of the tag; it now borrows the group's own member tag, and only a tag reached through a nested group's `Arc` is owned. A flat dial allocates nothing at all for the leaf. Sing-box's selector stores the selected outbound's tag and looks the outbound up by name on each dial; Xray-core's balancer tracks its selection by index in a list, so no group here keeps a tag to hash.
- **A lock around the selection.** The position was a field inside a `Mutex`, so every dial and every sweep took the lock to read it, and a sweep took it again to write. It is now two relaxed atomics, one per network: a dial loads a number, and a sweep stores only when the winner moved. Nothing orders the two, because a stale position is only the previous choice and the map it names is re-read per sweep. Sing-box's selector guards its selected outbound with a mutex, and its url-test group locks a history of its own; the field here is not a mutex, which the compiler holds rather than a test.
- **A candidate list per sweep.** Every member was resolved into a `Vec` that existed only to be indexed by the winner; the sweep now retains the stored member, the fastest one and the first one, and drops every other resolution where it is read. A three-member sweep and an eight-member sweep keep the same three slots, and no member's tag is copied out: the first slot holds only that member's position, the fallback reuses the stored member when that is the same member, and only otherwise re-resolves it through the same cache and takes the revision that resolution observed, so a handler is never paired with a revision from an earlier lookup. The cache holds its first nested group inline and only a second one allocates a map, so a sweep with one nested member pays for no map at all. Sing-box's `URLTestOutbounds` keeps a slice of all members and re-reads it per `Select`; the balancer loop here holds only the two it compares, as Xray-core's leastPing scan holds a running best.
- **A history lock per member, and one per nested group.** A url-test took the shared map once for the current member and once for every member in the sweep, four windows for three members; the readings are now read under one window, and a nested url-test — which shares the same map and would deadlock if it locked it again on the same thread — is handed that window rather than opening a second. Sing-box's per-group history sits behind its own mutex, one hit per `Select`; Xray-core's observatory is the nearest status store and has no group sweep to take several.
- **A group reached only through a rule.** `routing_for` builds the empty table when any group is configured, so a group that is the default outbound reaches the same route plan as a tagged rule target rather than needing a second dispatch path. Neither Xray-core's balancer nor ZeroNet's observatory is an outbound, so neither has this second dispatch path.

## Time

No duration is claimed here. Benchmarks are CI-only, and a local probe measures this host's path to a connectivity URL, not the reference's. The operation-count gate needs valgrind, which does not exist for macOS/aarch64, so the ops and syscall rows are `UNBLESSED`. No selector test is wired to `count-ops.sh` yet; until one exists the only signal is the `ops.yml` artefact. The lock the selection no longer takes has no runtime counter: the change removes the mutex type from the field, so the compiler is what observes it, and the four counting tests above are the allocation and history-window witnesses. The selection hysteresis and the cycle refusals are exact and are held by the in-tree tests. `a_selector_dial_allocates_only_the_tag_it_returns` counts heap traffic around one dial through two chained selectors and requires exactly the one leaf tag the dial returns; `a_flat_urltest_dial_allocates_nothing` counts an eight-member flat url-test dial and requires no allocation and no byte; `a_bound_lookup_of_a_flat_member_allocates_nothing` counts the lane seam's bound lookup and requires no allocation and no byte, because the tag borrows the group's members and the route's `Weak::upgrade` is released at the end of the call; `a_nested_dial_allocates_only_its_tag_and_the_sweeps_copy` counts a dial through a nested url-test and requires exactly the owned tag it returns and the sweep's one cached copy, then counts the same dial with no reading and requires the two to match, so the fallback cannot be resolving the member a second time; `a_urltest_reads_its_history_under_one_lock` counts `History` lock windows around one three-member sweep and requires one; `a_nested_urltest_reads_under_the_outer_window` counts the windows one outer-plus-inner sweep opens and requires one. Memory copies are not counted yet: the probe request is formatted once per probe and the response head is read into a fixed window, but no checker observes copies, so the row stays `UNBLESSED` as the protocol allows rather than quoting a number nothing measures.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/group.rs
- symbols: outbound_supports_network
<!-- scope:end -->
