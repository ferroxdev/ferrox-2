# Commander gRPC management API

The API is xray's `app/commander`: a `HandlerService` spoken over HTTP/2 in clear text, reached either on its own `listen` address or by routing a flow to the app's tag. This tree carries all ten HandlerService calls, all seven StatsService calls, `LoggerService.RestartLogger`, `ObservatoryService.GetOutboundStatus` and the routing service's `ListRule`, `TestRoute`, `GetBalancerInfo` and `OverrideBalancerTarget`.

## Data path

```mermaid
graph TD
    L["listen socket or routed flow"] --> M["HTTP/2 preface and SETTINGS"]
    M --> H["HEADERS: :path selects the HandlerService call"]
    H --> D["DATA: five-byte gRPC prefix, then the protobuf request"]
    D --> S{"service carries this call?"}
    S -- no --> E["trailers-only grpc-status 12"]
    S -- List --> R["raw handler bytes from the protobuf seed<br/>or a tag-only JSON config"]
    S -- AddIn --> B["decode handler, open listener,<br/>register the same stop a startup handler gets"]
    S -- AddOut --> O["build outbound, insert into the live route table"]
    S -- Remove --> T["stop flag + wake dial, wait for close<br/>then drop the registry entry"]
    S -- RemoveOut --> P["drop tag; a flow naming it resolves to blackhole"]
    S -- Alter --> U["VMess account table: add or remove under one lock"]
    S -- AlterOut --> Q["trailers-only grpc-status 2<br/>not an outbound operation / unknown operation"]
    S -- Stats --> V["counter map: read or reset by name<br/>inbound and user bytes registered at the flow"]
    S -- Logger --> W["reopen the access path<br/>rotated file picked up, old sink kept on failure"]
    S -- Observatory --> X["observatory snapshot<br/>one OutboundStatus per tag"]
    S -- Routing --> Y["rule table: list, test a rebuilt flow,<br/>balancer pick and forced override"]
    R --> A["HEADERS 200, DATA message, trailers grpc-status 0"]
    B --> A
    O --> A
    T --> A
    P --> A
    U --> A
    V --> A
    W --> A
    X --> A
    Y --> A
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-api-call | UNBLESSED | scripts/count-ops.sh |
| seconds-per-api-call | UNBLESSED | CI bench.yml (no cell yet) |
| newline-scan-first-instructions | 185809 | ferrox-app-accesslog::math_order16_scan_cost::scan_first_word |
| newline-scan-last-instructions | 14242 | ferrox-app-accesslog::math_order16_scan_cost::scan_last_word |
<!-- counts:end -->

3 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `engine-api` (engine, implemented): docs/matrix.md row 146: every commander service, including AddRule/RemoveRule over the live table; gRPC services, HTTP management and the v2ray API surface.

## Security, stability and explainability improvements

- Counts above are the stability gate: every bound the wire carries is a checked row, and unmeasured quantities stay `UNBLESSED` instead of being quoted.

## Post-quantum (and when RSA is solved)

No public-key handshake of its own; it inherits the carrier/TLS layer's assumptions. Symmetric ciphers lose only the Grover half when RSA falls; migration is the TLS layer's hybrid key exchange, no wire change here.

## Are we faster than pinned projects?

No CI timing cell isolates an API call (see Time); the counts above gate the hot path, and [`docs/benchmarks/matrix.md`](../benchmarks/matrix.md) records the cells the matrix carries.

## What is not removed



The API still does not reload the config: `AddInbound` and `AddOutbound` change one handler or one tag, not the route rules or the process's other lanes, and the old generation keeps running. `AddRule` and `RemoveRule` are served over the live table, so an added rule routes the next flow and a removed tag stops; a rule an add names for a server inbound must target a direct outbound, because that inbound never evaluates rules, so the call refuses it with an error and leaves the table unchanged (`a_rule_that_cannot_reach_a_server_inbound_is_refused_by_add_rule`), and the proof includes a balancer's active forced target so an override cannot leave it pointing at a lane the inbound refuses. A tested context names its ports apart from its addresses, as the reference's does, so a context that names only a port still routes; a non-zero `vlessRoute` matches the rule's route list, though no live flow this tree routes carries an id. `TestRoute` fires the matched rule's webhook as the reference's `PickRoute` does, with a tested event's `originalTarget`, `routeTarget`, `level` and `inboundName` null because no session backs it. `GetOutboundStatus` reports only the fields the tree already keeps: the burst `max`/`min` health values are absent from its sample, so they marshal as zero. A JSON handler lists without its receiver and proxy settings, and a JSON outbound lists its tag only; the VMess account table is the only user store the API can change, so VLESS and Trojan users still come from startup only. The online map is live state rebuilt from active flows, not something the API persists across a restart; the policy's outbound gates register the outbound tags' own counters when they are enabled.


## Time

`seconds-per-api-call` is `UNBLESSED`: no matrix cell isolates a commander call, and the upstream Commander suite runs in CI only. A local run measures the network path between the developer and the reference, not this code.

No copy row is claimed. The allocation and copy counts a test here can see belong to the methods this page calls — the router's decision, the observatory sample, the access log's scan — and their pages carry those rows; no test in this tree observes the copies an API call itself makes, so a row with no checker that can see it would be prose dressed as a number.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/commander.rs, crates/ferrox-app/src/accesslog.rs, crates/ferrox-app/src/stats.rs
- symbols: Stop, Runtime, serve_dynamic_inbounds, serve_inbounds_counted, serve_vmess_inbound, serve_inbounds, handler_tag, inbound, outbound
- engines: xray-core
- go: ./app/commander/..., ./app/proxyman/command/..., ./app/log/command/..., ./app/observatory/..., ./app/stats/..., ./app/policy/...
<!-- scope:end -->
