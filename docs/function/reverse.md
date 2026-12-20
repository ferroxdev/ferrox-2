# The reverse tunnel: bridge and portal

A bridge behind NAT opens a VLESS request with command 4; the header names no address. The portal answers with an empty header and treats the rest as a mux session. The portal picks that session for any flow its rules send to the inbound user's `reverse.tag`, and the bridge dials on the portal's behalf.

## Data path

```mermaid
graph TD
    B["bridge: vless outbound<br/>settings.reverse.tag"] -->|"cmd 4, no address"| P["portal: vless inbound user<br/>reverse.tag"]
    P -->|"[0,0] response"| B
    B --> M["serve_mux_wire over the tunnel<br/>MuxWire::Tunnel, worker state"]
    P --> S["Session per tunnel<br/>read_loop + 2s heartbeat"]
    S -->|"control New: reverse:0"| M
    M -->|"Control{state, pad}"| W["WorkerState<br/>active / stale / connections"]
    C["portal front: socks / http / dokodemo"] --> R["route: Outbound::ReversePortal"]
    R -->|"pick least-loaded session"| S
    S -->|"mux New + Keep"| M
    M -->|"TCP: bridge dial: routed outbound"| T["target"]
    M -->|"UDP: loopback relay + routed lane"| U["target"]
    T -->|"origin bytes"| M
    U -->|"framed reply"| M
    M -->|"mux Keep"| S
    S -->|"flow.down queue"| C
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | 90338 | scripts/count-ops.sh |
| tcp-echo-bytes-preserved | 5 | ferrox-app-proxy::reverse_tests::a_portal_flow_reaches_the_bridge_and_comes_back |
| fixed-bridge-route-allocations-per-datagram | 0 | ferrox-app-proxy::tests::a_bridge_datagram_route_borrows_its_lane |
<!-- counts:end -->

1 hot-path quantities gated at exactly 0.

## Why we're a superset

Ledger row `reverse` (engine, implemented): bridge and portal on modern VLESS reverse: cmd 4 opens the mux session, Control ACTIVE/DRAIN rides a mux UDP flow, DRAIN past 256 flows, a bridge worker is replaced on the next monitor tick past 16 flows, 60 s idle sweep; TCP flows leave through any routed outbound, UDP through any that serves it.

## Security, stability and explainability improvements

- Zero on the measured path: `fixed-bridge-route-allocations-per-datagram` = 0 (checker: `ferrox-app-proxy::tests::a_bridge_datagram_route_borrows_its_lane`).

## Post-quantum (and when RSA is solved)

The handshake is public-key: static/ephemeral X25519 (Noise/REALITY/SSH/WireGuard shapes) falls to Shor, so a recorded handshake can be forged retroactively once a cryptographically relevant quantum computer exists. Symmetric AEAD/HMAC session keys lose only the Grover half. Migration is a hybrid key exchange (ML-KEM-768 + X25519) in the handshake layer — the record layer above it does not change.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `fixed-bridge-route-allocations-per-datagram` = 0.

## What we removed

**The downlink's second copy of a whole frame.** `read_loop` parses in place; only a straddling frame is carried. 80,066 Ir vs 109,108 (-29,042, -26.6%); the 16 KiB echo and 5-byte flow hold the bytes.

**The reference's separate dispatcher and mux client.** The portal registers one `Outbound::ReversePortal` in the config's route registry; the session is a mux client used by nothing else; the bridge serves portal flows through the same `serve_mux_wire` as a VLESS mux inbound. The three command-4 checks (header, user, flow) live in one `reverse_ask`. sing-box has no VLESS reverse at this pin.

## What was not removed

The local hop: `dial_vless` returns a relayed `Connection`, so each worker opens an extra loopback TCP pair and bytes cross it; removing it means a `dial_vless` that hands back its halves instead of pumping them, and it is the largest cost here.

A TCP bridge flow through a non-`freedom` outbound adds a loopback pair and relay; direct `freedom` keeps the shorter path. A routed UDP flow adds a loopback relay pair and one lane per tag; fixed-`freedom` keeps only the mux socket. A lane lives until its idle budget or flow end, so a silent datagram flow holds it; a replaced outbound opens a fresh lane, a dynamic outbound carries a never-reused generation, and finished obsolete/default lanes are reaped on the next datagram. Draining closes the control writer and tunnel but sends `End` for the control id rather than interrupting the reader, so bytes differ on that teardown only. Per-flow queued downlink is a fixed 32 KiB, not `bufferSize`.

## Time

**Not measured.** Durations come from CI runners (`bench.yml`, `parity.yml`); a laptop behind a VPN measures a tunnel.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/reverse.rs
- symbols: reverse_portals, reverse_carried, reverse_ask, ReverseAsk, attach_reverse, attach_reverse_session, serve_reverse_tcp, vless_reverse_header, BridgeLane, bridge_tunnel, serve_bridge_mux, serve_bridge_udp, reap_finished_lanes, udp_route, recv_mux_udp, UdpMux, start_bridges, find_bridges, dial_vless_reverse, dial_vless_kcp_header, dial_vless_xdrive_header, reverse_tests, portal_echo, a_portal_flow_reaches_the_bridge_and_comes_back, a_sixteen_kib_downlink_is_echoed_whole, a_reverse_account_attaches_a_kcp_session_without_freedom, a_bridge_lane_routes_a_flow_through_a_socks_outbound, a_bridge_udp_name_crosses_a_socks_outbound_unresolved, a_bridge_udp_flow_reaches_an_echo_through_a_non_freedom_outbound, connection_closer, into_tunnel
- go: ./proxy/vless/..., ./app/reverse/...
<!-- scope:end -->
