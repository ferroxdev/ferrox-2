# Xray-core drop-in gaps

Pinned reference: `upstream/xray-core` @ `c456141815359e1d2c00dfc673f5f26adf22fae2`
(`upstream/pins.toml`). The rule this page measures against is in `README.md`:

> xray-core is the floor, not the ceiling. Anything a xray config can do must work
> here … never answer a config xray runs with a failure or a silently different
> verdict.

This page records the CI scenario-map verdict and the static audit behind it.
The map ran twice in CI (`conformance.yml`, two runs
on 2026-11-29) because the suite needs Go module fetches and a spawned
reference; local durations and local pass/fail are not evidence (`AGENTS.md`).

## 1. The gate covers all 74 scenario tests

`upstream/pins.toml:8` gates 74 tests. The pinned tree holds **74** `Test*`
functions under `upstream/xray-core/testing/scenarios/`, and the gate names
every one.

| family | test | verdict |
| --- | --- | --- |
| metrics | `TestMetrics` | gated — the pprof and expvar handlers are served (`metrics.rs`) |
| reverse | `TestReverseProxy` | gated — the VMess nonce counter wraps like `GenerateChunkNonce` (`vmess.rs`) |
| reverse | `TestReverseProxyLongRunning` | gated — portal drain, worker rotation and stale-session close (`reverse.rs`) |

The counts this page replaces were 43/21/9 (`README.md:44`), 44/20/9
(`upstream/pins.toml:12`) and 44/73 (`docs/xray-parity.md:5`); all three now
read 74/0/0; `conformance.yml` is the checker, and local pass/fail is not evidence. The pin note's old failure list (KCP, WebSocket/gRPC,
auto-issued certificates, forward, observability, reverse, VMess length-auth)
is resolved: those tests pass.

## 2. Config-path gap: the protobuf bridge is narrower than the JSON dialect

The JSON path is complete for the upstream network and protocol names: the
`Carrier` enum covers `Raw`, `Ws`, `HttpUpgrade`, `Grpc`, `Xhttp`, `HttpHeader`,
`Quic`, `Kcp`, `Hysteria`, `Masque`, `Xdrive` and `Http`
(`crates/ferrox-app/src/config.rs:2101`), and `canonical_protocol` covers
`direct`/`block`/`tunnel` (`proxy.rs:45295`). A JSON config xray runs is read
here.

The protobuf path (`xray.core.Config`, what xray writes with `-format=pb` and
what the scenario harness feeds on stdin) refuses by name anything outside the
shapes below:

| kind | carried in `xray_pb.rs` | refused |
| --- | --- | --- |
| inbound protocol | http, dokodemo-door, vmess, vless, trojan (`:209`), shadowsocks (+2022), socks, wireguard, masque (`:222`), hysteria (`:223`), tun | — |
| outbound protocol | freedom, vmess, vless, trojan (`:303`), shadowsocks (+2022), socks, http, blackhole, loopback, wireguard, masque, dns (`:322`), hysteria (`:347`) | — (xray registers tun inbound only) |
| transport/network | `tcp`/`raw`, `masque`, `kcp`/`mkcp`, `ws`, `grpc` (`:1378`), `httpupgrade` (`:1384`), `hysteria` (`:1396`), `xdrive` (`:1402`), `splithttp/xhttp` (`:1390`) | `http`/`h2`/`h3` and `quic` — xray removed these at this pin, so JSON refuses them too |

Consequence: the only protobuf carrier divergence was the tun inbound, now
carried. The `http`/`h2`/`h3` and `quic` names are refused by both paths because
the pinned reference removed them (`transport_internet.go:35`), so the protobuf
refusal is parity, not a gap. A tun inbound is
carried, gated by
`xray_pb::tests::a_tun_inbound_carries_its_device_and_auto_system_settings`,
`xray_pb::tests::a_tun_inbound_without_a_port_or_settings_is_a_device` and
`xray_pb::tests::a_tun_inbound_ignores_a_receiver_port_list`; its receiver names
no port list, and `a_non_tun_inbound_without_a_port_is_still_refused` holds the
socket protocols to their port. The tun config is inbound-only in
xray's loader, so the outbound row is not a shape xray runs. Trojan is carried on both sides, gated by
`xray_pb::tests::a_trojan_scenario_decodes_both_sides`; HTTPUpgrade is carried
beyond the scenario shapes, gated by
`xray_pb::tests::an_httpupgrade_stream_selects_the_carrier_key` and
`xray_pb::tests::an_httpupgrade_transport_carries_its_host_path_headers_proxy_protocol_and_ed`.
Its `ed` timing hint is accepted and ignored, as the JSON dialect ignores it.
Hysteria is carried beyond the scenario shapes, gated by
`xray_pb::tests::a_hysteria_stream_selects_the_carrier_key` and
`xray_pb::tests::a_hysteria_transport_carries_auth_idle_and_masquerade`.
The hysteria protocol is carried on both sides, gated by
`xray_pb::tests::a_hysteria_inbound_carries_its_users`,
`xray_pb::tests::a_hysteria_outbound_carries_its_endpoint_and_drops_the_user` and
`xray_pb::tests::a_hysteria_outbound_ignores_a_foreign_user_and_truncates_the_port`;
its endpoint user is dropped, as the reference client ignores it, and its port
keeps the low 16 bits as `net.Port` does.
Xdrive is carried beyond the scenario shapes, gated by
`xray_pb::tests::an_xdrive_transport_carries_its_store_and_budgets` and
`xray_pb::tests::an_xdrive_transport_carries_its_s3_addressing_mode`.
XHTTP is carried, gated by
`xray_pb::tests::a_splithttp_transport_carries_its_host_path_mode_headers_and_budgets`,
`xray_pb::tests::a_splithttp_stream_selects_the_carrier_key`,
`xray_pb::tests::a_splithttp_download_settings_keep_the_auto_mode_signal` and
`xray_pb::tests::a_splithttp_transport_drops_the_server_tunings_the_json_parser_ignores`;
`host`, `path`, `mode`, `headers`, padding, session/seq/uplink placements, the post
pacing and `xmux` decode; `downloadSettings` keeps its presence as the auto-mode
signal, while its settings, `scStreamUpServerSecs`, `serverMaxHeaderBytes` and
`h2Params` are named on stderr and dropped, as the JSON dialect drops them
(`docs/function/carrier-xhttp.md` Open rows).
This table is the exact boundary.

## 3. Feature-depth gaps inside carried protocols

These are rows the matrix marks partial or that code shows are incomplete:

- **finalmask.** Shipped: `fragment`, `filter`, `sudoku`, `header-custom`, `xmc`
  on TCP (`config.rs:2730`–`2778`), and `salamander`, `filter`, `mkcp-legacy`,
  `noise` on UDP/KCP (`config.rs:2381`–`2517`, `crates/ferrox-app/src/noise.rs`);
  `realm` rides hysteria's rendezvous, and `udphop` is a client-only KCP/masque
  stage (`crates/ferrox-core/src/kcp/hop.rs`, `crates/ferrox-app/src/quic.rs:2883`).
  `noise` carries item lists and Lua scripts, both roles, and its checkers are
  `ferrox-app-config::tests::a_noise_stage_parses_alone_and_over_a_byte_mask`,
  `ferrox-core-kcp::noise::tests::the_reset_window_is_per_destination`,
  `ferrox-core-kcp::listener::tests::a_noise_stage_sends_its_packets_before_the_first_datagram`
  and `ferrox-app-noise::tests::a_script_gets_the_plan_and_address`. The
  `xray.transport.internet.finalmask.noise.Config` protobuf decodes on UDP and
  is refused by name on TCP; checkers are
  `xray_pb::tests::a_udp_noise_mask_decodes_its_items_and_segments` and
  `xray_pb::tests::a_tcp_noise_mask_and_an_out_of_window_noise_are_refused`.
  `xicmp` ships both roles: unprivileged `dgram` client sockets, raw
  `ip4:icmp`/`ip6:ipv6-icmp` server sockets (root), `ips` filtering, the
  eight-byte client id, synthetic `fd00::` server addresses and the `udphop`
  exclusivity; checkers are
  `ferrox-core::kcp::icmp::tests::the_echo_request_matches_the_reference_layout`,
  `ferrox-core::kcp::icmp::tests::the_synthetic_address_is_the_clients_fd00_slot`,
  `ferrox-app-config::tests::a_xicmp_stage_parses_dgram_and_ips`,
  `xray_pb::tests::a_udp_xicmp_mask_decodes_dgram_and_ips` and
  `xray_pb::tests::a_tcp_xicmp_mask_is_refused`.
  Two divergences are named, not measured: it opens one family when the other
  cannot where the reference needs both, and it does not read Linux
  `IP_PKTINFO`, so a multi-homed server replies from the source the kernel
  picks rather than the address the request arrived on.
  `xdns` ships both roles on KCP over pooled UDP/TCP/DoH-H2/H3 resolvers.
  Freedom's separate `noises` field ships at `proxy.rs:31606`.
- **dial sockopt.** `mark`, `tcpFastOpen`, `tcpCongestion`, `tcpUserTimeout`,
  `tcpMaxSeg`, `interface`, `customSockopt` and `dialerProxy` are parsed and
  applied (`crates/ferrox-app/src/sockopt.rs:124`, `apply` at `:912`, `apply_custom`
  at `:965`). **`happyEyeballs`** ships the dual-stack race dial: the resolved set
  is interleaved by `prioritizeIPv6`/`interleave`, started `tryDelayMs` apart up
  to `maxConcurrentTry`, and the first TCP connect wins; a `dialerProxy` keeps
  its single hop. Checker:
  `proxy::tests::a_happy_eyeballs_race_reaches_the_reachable_family`.
  **`tcpMptcp`** opens the stream with `IPPROTO_MPTCP` on Linux and falls back
  to TCP when the MPTCP socket or its bind/connect fails, as Go's
  `SetMultipathTCP` does; it reaches both the dial (`dial_from_stopping`,
  `connect_to`) and every TCP listener, including the masque h2/h2c pair.
  Checker: `sockopt::tests::tcp_mptcp_is_the_protocol_the_kernel_answers`,
  `sockopt::tests::an_mptcp_listener_binds_mptcp_or_falls_back_to_tcp`,
  `sockopt::tests::an_mptcp_attempt_that_fails_retries_plain_tcp_once` and
  `sockopt::tests::mptcp_is_typed_and_reads_the_inbound_setting`.
  `penetrate`, `receiveOriginalDestAddress` and `trustedXForwardedFor` warn and
  fall back (`sockopt.rs` `warn_unsupported`).
- **inbound `v6only`.** xray reads this one only on the inbound path:
  `applyInboundSocketOptions` sets `IPV6_V6ONLY`, while
  `applyOutboundSocketOptions` never touches it. It ships before the bind on
  every TCP listener (the plain, dokodemo and transparent doors),
  `bind_datagram_inbound` for KCP, the VLESS/VMess/Trojan QUIC carriers, and the
  masque h3/h2/h2c listeners; an outbound `v6only` is ignored exactly as the
  reference ignores it. Checker:
  `sockopt::tests::v6only_is_set_on_an_ipv6_socket_and_refused_on_an_ipv4_one`,
  `sockopt::tests::a_v6only_listener_refuses_a_v4_peer` and
  `sockopt::tests::v6only_applies_before_a_datagram_bind`. The hysteria (v1 and
  v2), wireguard and xhttp-h3 (QUIC) inbounds and dokodemo's UDP socket now read
  the inbound `v6only` before they bind: the QUIC lanes bind v6-only, and the
  wireguard and dokodemo UDP sockets bind through the parsed inbound sockopt.
  Checker: `hysteria::tests::a_v6only_prepare_binds_the_quic_socket_v6_only`,
  `hysteria_v1::tests::a_v6only_lane_binds_the_quic_socket_v6_only`,
  `quic::tests::a_plain_v6only_lane_sets_the_option_before_the_bind`,
  `wg::tests::a_wireguard_inbound_reads_v6only_before_it_binds` and
  `proxy::tests::a_v6only_dokodemo_udp_door_serves_v6_and_refuses_v4`.
- **standalone UDP transport / full-cone.** mux-cool carries XUDP, but the
  `transport/internet/udp` full-cone carrier is not carried
  (`docs/xray-parity.md:54`).
- **router depth.** Rule sets and scripts are partial, and the `webhook` action
  is partial (`docs/xray-parity.md:62`, row 141). The router itself, balancers
  and geodata refresh ship.

## 4. Tooling gap (CLI, not config execution)

`crates/ferrox-app/src/main.rs` dispatches `run`, `version`, `x25519`, `uuid`,
`base64`, `mldsa65`, `mlkem768`, `wg`, `vlessenc`, `tls`, `check`,
`mint-foxy-pass`, `browser-login`, `warp-register`, `edges` and the
`psiphon-*` commands. `uuid`, `base64`, `mldsa65`, `mlkem768`, `wg`, `vlessenc`
and the `tls` group (`cert`, `hash`, `ping`, `ech`) now ship, gated by
`cli_util::tests`, `pq_keys::tests` (the `mlkem768` client key is pinned to Go's
`crypto/mlkem`), `wg_keys::tests` (the `wg` public key is pinned to Go's
`crypto/ecdh`), `vlessenc::tests` (the pair reuses those two primitives) and
`tls_tool::tests` (the ECH config and key buffers are pinned to xray's Go
encoder for a fixed private key; the `cert` fields, the `hash` layout and a
loopback `ping` handshake are covered). `cert` writes the PKCS#8 key under
`PRIVATE KEY`, not the reference's `RSA PRIVATE KEY`: the reference labels an
ECDSA PKCS#8 key as RSA, which its own parser tolerates and label-driven
parsers do not. Xray's remaining utility subcommands are absent: **`api`** and
**`convert`**. `lua` is not one of them: at the pin its registrar lines are
commented out (`main/commands/all/commands.go`), so xray does not expose it
either. None of the remaining two is needed to run a config, so they do not
break drop-in execution; they are a drop-in *CLI* surface gap.

## 5. Repository prose reconciled

These were prose contradictions, not engine gaps. They are fixed, and
`scripts/check-method-superset.sh` now fails when the README or this page drifts
back:

- README row **171** and `docs/xray-parity.md` now read `implemented` for the
  REALITY post-quantum binding. The external oracle is
  `scripts/check-mldsa65-oracle.sh`, which has Go `crypto/mldsa` sign the fixed
  digest with `SignDeterministic`; `mldsa65_binding_matches_the_pinned_go_oracle`
  replays the signature through the shipped leaf builder.
- README rows **169** (`acceptProxyProtocol`), **170** (freedom `proxyProtocol`
  send) and **172** (`customSockopt`) now read `implemented`. The code paths are
  `crates/ferrox-app/src/conn.rs` (inbound PROXY v1/v2), `proxy.rs` (freedom
  send) and `sockopt.rs` (`customSockopt`), each with its named test.
- `docs/method-superset.md` now marks `engine-api`, `engine-stats` and
  `engine-policy` implemented, matching README row 152 and
  `docs/xray-parity.md`.
- The finalmask rows in `README.md`, `docs/xray-parity.md` and
  `docs/method-superset.md` now name `filter` beside the other shipped masks.
- §2 records that pinned xray refuses `http`/`h2`/`h3` and `quic` in JSON too,
  so the protobuf refusal is parity, not a gap.
- The conformance counts in §1 are reconciled to 74/0/0 across `README.md`,
  `upstream/pins.toml` and `docs/xray-parity.md`.

## 6. Ordered work to close the gap

Each item names the checker that proves it:

1. **Hold the gate at 74**: the pprof handlers, the reverse nonce wrap and the
   portal drain/rotation are gated. Checker: `conformance.yml` (CI only).
2. **Reconciled: the prose and the protobuf table.** Checker:
   `scripts/check-method-superset.sh`, the `xray_pb.rs` tun tests and the
   `transport_internet.go` removed-feature verdict; no work remains.
3. **Reconciled: finalmask `xdns`.** `xdns` ships both roles, with checkers
   `ferrox-core-kcp::xdns::tests::a_datagram_rides_as_a_dns_query_and_answer`
   and `ferrox-app-config::tests::a_xdns_stage_parses_domains_resolvers_and_rides_any_position`;
   `xicmp` ships both roles, with checkers
   `ferrox-app-config::tests::a_xicmp_stage_parses_dgram_and_ips` and
   `xray_pb::tests::a_udp_xicmp_mask_decodes_dgram_and_ips`; `noise` ships both
   roles for item lists and Lua scripts
   (`ferrox-app-noise::tests::a_script_gets_the_plan_and_address`), and
   `udphop` ships as a client-only KCP/masque stage; its checker is
   `ferrox-app-config::tests::a_udphop_stage_parses_its_modes_interval_and_destinations`
   plus `ferrox-app-quic::tests::a_finalmask_hop_spreads_its_datagrams_over_more_than_one_server_port`,
   with reference conformance in CI. Resolver transports are pooled per worker:
   UDP, TCP, DoH-H2 and DoH-H3 keep one session across successful exchanges,
   replace a failed reuse and retry the query once on the fresh session, and the
   UDP session refuses an answer whose transaction id is not the query's. Checkers:
   `ferrox-app-xdns::tests::one_udp_worker_keeps_one_resolver_socket`,
   `ferrox-app-xdns::tests::a_closed_tcp_resolver_is_replaced_for_the_query`,
   `ferrox-app-dnsnet::tests::one_tcp_session_reuses_one_connection`,
   `ferrox-app-dnsnet::tests::one_h2_session_carries_two_queries_on_two_streams`,
   `ferrox-app-dnsnet::tests::a_goaway_that_keeps_the_query_stream_stops_the_next_one`,
   `ferrox-app-dnsnet::tests::a_non_200_answer_keeps_the_session_for_the_next_query`
   and `ferrox-app-xhttp_h3::tests::a_second_h3_open_completes_while_the_first_waits_for_credit`.
   Still open: masks after `xdns` on the client.
4. **Reconciled: the `mldsa65` oracle row.** Checker:
   `scripts/check-mldsa65-oracle.sh` and
   `ferrox-core-reality::tests::mldsa65_binding_matches_the_pinned_go_oracle`.
5. **Standalone UDP transport / full-cone.** Checker: a full-cone scenario.
6. **CLI utility subcommands.** `uuid`, `base64`, `mldsa65`, `mlkem768`,
   `wg`, `vlessenc` and `tls` ship, gated by `cli_util::tests`,
   `pq_keys::tests`, `wg_keys::tests`, `vlessenc::tests` and `tls_tool::tests`;
   `api` and `convert` remain, each needing a smoke test; none gates config
   execution.
