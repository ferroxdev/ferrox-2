# The loopback re-inject outbound

A `loopback` outbound names an inbound by tag. In a routed config, a flow that reaches it is re-injected under that tag: the outbound's own `sniffing` runs first, then the named tag's rules run a second time without resolving a name, and the lane they choose is served in-process. A `routeOnly` sniffer routes by the name it found while the dial keeps the address the front asked for, the reference dispatcher's `RouteTarget`/`Target` split.

## Data path

```mermaid
graph TD
    C["front: SOCKS / HTTP / mixed<br/>parses the destination"] --> R["routing: first pass picks the loopback"]
    R --> N["loopback sniffing, when enabled<br/>HTTP Host / TLS SNI → a name"]
    N --> P["named tag: second routing pass<br/>same rules, same balancers, no DNS<br/>routeOnly: name routes, original dials"]
    P --> O["chosen lane: freedom / proxy / block<br/>served in-process"]
    P -->|same tag or depth cap| D["named inbound's own dial<br/>when one was built"]
    D --> S["named inbound serves<br/>checks its own id, key or password"]
    S --> F["freedom dials the target"]
    O --> Z["0 bytes added by the re-inject<br/>relay copy count: UNBLESSED<br/>no checker yet"]
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| tcp-echo-bytes-preserved | 65536 | ferrox-app-proxy::tests::a_re_injected_tcp_stream_carries_an_echo |
| udp-datagram-bytes-preserved | 4 | ferrox-app-proxy::tests::a_re_injected_udp_association_carries_a_datagram |
| sniffed-http-host-dials-the-sniffed-name | 1 | ferrox-app-proxy::tests::a_loopback_sniffing_overrides_the_re_inject_destination |
| route-targets-resolved-at-startup | 1 | ferrox-app-proxy::tests::a_loopback_outbound_is_a_route_target |
| named-inbound-rules-consulted | 1 | ferrox-app-proxy::tests::a_loopback_consults_the_named_inbounds_rules |
| protobuf-outbound-decoded | 1 | ferrox-app-xray_pb::tests::the_loopback_outbound_decodes_to_the_json_this_tree_serves |
<!-- counts:end -->

1 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `loopback` (protocol, implemented): re-inject into a named inbound tag; the outbound's own sniffing runs first, then the named tag's rules run a second pass in-process, capped at eight hops; the unrouted path keeps the named-inbound dial for TCP and datagrams; protobuf xray.proxy.loopback.Config is carried.

## Security, stability and explainability improvements

- Bounded: `named-inbound-rules-consulted` = 1 (checker: `ferrox-app-proxy::tests::a_loopback_consults_the_named_inbounds_rules`).
- Bounded: `protobuf-outbound-decoded` = 1 (checker: `ferrox-app-xray_pb::tests::the_loopback_outbound_decodes_to_the_json_this_tree_serves`).

## Post-quantum (and when RSA is solved)

No public-key handshake and no certificates: authentication and confidentiality are symmetric, so Shor changes nothing here; Grover only halves the effective strength of the AEAD/HMAC keys. When RSA falls, nothing here needs replacement — the carrier/TLS layer migrates underneath it.

## Are we faster than pinned projects?

Not yet priced against a pinned comparator in CI; the counts above are the gate, and unmeasured cells stay `UNBLESSED`.

## What we removed



The resolver call. The named tag's second pass reads the same rules with `SkipDNSResolve`, so an IP rule cannot turn a name by an address the reference would not look up. The recursion. Xray's `Loopback::Process` hands the live link back to the dispatcher, which routes again under the new tag; Zray-Core caps that second look at `MAX_LOOPBACK_DEPTH` and xray-core-rust injects it through a `LoopbackSink` that errors aloud when unassembled. This tree runs the same second look as a loop inside `serve_connect`, not as a call back into the connector, so the stack stays flat; the depth cap is Zray-Core's eight. The unrouted startup desugaring remains only where there is no routing table to consult.

The routed path's old startup refusals are gone. A named inbound whose first user asks for Vision, a PROXY-header listener, a relay-shaped Shadowsocks inbound and a datagram carrier all redial nothing now: the second pass picks the lane, and only the unrouted convenience or the datagram fallback ever builds that dial. The sniffer no longer refuses. An enabled `sniffing` block is parsed with the reference's fields and applied before the TCP re-inject; when it is absent or disabled the outbound keeps the plain dial, so the unsniffed path allocates and reads exactly what it did before. The datagram half delegates to the named dial unchanged, because the reference's loopback `Process` has no UDP arm.


## What was not removed



The local hop on the unrouted path. An in-process dispatch moves no handshake; that path dials `127.0.0.1` and handshakes as any client would, which costs one connect and the inbound's handshake bytes per flow. A routed named server inbound still builds that dial for its datagram lane, so a redial that cannot be built warns and loses only that lane. The reference has no loopback UDP arm, so a routed front tag carries TCP only.


## Time

**Not measured yet.** Durations in this repository come from CI runners (`bench.yml`, `parity.yml`); no CI artefact has been read, and a laptop behind a VPN measures a tunnel either way.

<!-- scope:begin -->
- paths: -
- symbols: find_loopback_outbound, resolve_loopback, resolve_routed_loopback, loopback_out, loopback_dial, loopback_dial_for_inbound, loopback_carrier, loopback_carrier_of, loopback_sniffing, loopback_sniffed, loopback_settings, LoopbackOut, MAX_LOOPBACK_DEPTH
- go: ./proxy/loopback/...
<!-- scope:end -->
