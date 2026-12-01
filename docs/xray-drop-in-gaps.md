# Xray-core drop-in gaps

Pinned reference: `upstream/xray-core` @ `c456141815359e1d2c00dfc673f5f26adf22fae2`
(`upstream/pins.toml`). The rule this page measures against is in `README.md`:

> xray-core is the floor, not the ceiling. Anything a xray config can do must work
> here … never answer a config xray runs with a failure or a silently different
> verdict.

This page records the CI scenario-map verdict and the static audit behind it.
The map ran twice in CI (`conformance.yml`, runs `46286086078` and `46289232397`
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
| transport/network | `tcp`/`raw`, `masque`, `kcp`/`mkcp`, `ws`, `grpc` (`:1378`), `httpupgrade` (`:1384`), `hysteria` (`:1396`), `xdrive` (`:1402`), `splithttp/xhttp` (`:1390`) | **http (h2)**, **quic** |

Consequence: a user who hands `ferrox-app` an xray protobuf config that uses
either missing carrier is refused, while the same config in JSON runs. That is
a drop-in divergence in the config path, not in the engine. A tun inbound is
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

- **finalmask.** Shipped: `fragment`, `sudoku`, `header-custom`, `xmc`, `filter`
  on TCP (`config.rs:2516`–`2538`), and `salamander`, `filter`, `mkcp-legacy`
  on UDP/KCP (`config.rs:2323`–`2346`). Missing xray types: **`noise`**,
  **`udphop`**, **`xdns`**, **`xicmp`**. (Freedom's separate `noises` field does
  ship at `proxy.rs:31606`; the parity table omits `filter`, which also ships.)
- **dial sockopt.** `mark`, `tcpFastOpen`, `tcpCongestion`, `tcpUserTimeout`,
  `tcpMaxSeg`, `interface`, `customSockopt` and `dialerProxy` are parsed and
  applied (`crates/ferrox-app/src/sockopt.rs:124`, `apply` at `:912`, `apply_custom`
  at `:965`). **`happyEyeballs`** ships the dual-stack race dial: the resolved set
  is interleaved by `prioritizeIPv6`/`interleave`, started `tryDelayMs` apart up
  to `maxConcurrentTry`, and the first TCP connect wins; a `dialerProxy` keeps
  its single hop. Checker:
  `proxy::tests::a_happy_eyeballs_race_reaches_the_reachable_family`.
  `tcpMptcp`, `penetrate`, `v6only`, `receiveOriginalDestAddress` and
  `trustedXForwardedFor` warn and fall back (`sockopt.rs:473`).
- **REALITY post-quantum binding.** `mldsa65` is generated and checked in both
  roles, but the external oracle row is not wired (`README.md:352`, row 171
  "partial"). The gap is a missing independent checker, not a missing handshake.
- **standalone UDP transport / full-cone.** mux-cool carries XUDP, but the
  `transport/internet/udp` full-cone carrier is not carried
  (`docs/xray-parity.md:54`).
- **router depth.** Rule sets and scripts are partial, and the `webhook` action
  is partial (`docs/xray-parity.md:62`, row 123). The router itself, balancers
  and geodata refresh ship.

## 4. Tooling gap (CLI, not config execution)

`crates/ferrox-app/src/main.rs:700`–`777` dispatches `run`, `version`,
`x25519`, `check`, `mint-foxy-pass`, `browser-login`, `warp-register`, `edges`
and the `psiphon-*` commands. Xray's utility subcommands are absent: **`api`**,
**`convert`**, **`tls`**, **`wg`**, **`uuid`**, **`mlkem768`**, **`mldsa65`**,
**`vlessenc`**, **`lua`**, **`base64`**. None of these is needed to run a
config, so they do not break drop-in execution; they are a drop-in *CLI*
surface gap.

## 5. Repository prose that code contradicts

These are not engine gaps, but they make any gap list unreliable until fixed:

- `README.md:350`–`354` still marks rows **169** (`acceptProxyProtocol`),
  **170** (freedom `proxyProtocol` send) and **172** (`customSockopt`) as
  `planned`. Code implements all three: inbound PROXY v1/v2 is parsed in
  `crates/ferrox-app/src/conn.rs:2291` and wrapped at `proxy.rs:1930`; freedom
  writes the header at `proxy.rs:31606`; `customSockopt` is applied at
  `sockopt.rs:965`. Row **173** is implemented for `happyEyeballs`; `tcpMptcp`
  and `penetrate` still warn and fall back.
- `docs/method-superset.md` marks `engine-api`, `engine-stats` and
  `engine-policy` planned while `README.md:174`/`:289` and
  `docs/xray-parity.md` mark the same apps implemented. `check-method-superset.sh`
  does not reconcile the two.
- The conformance counts in §1 are now reconciled to 74/0/0 across `README.md`,
  `upstream/pins.toml` and `docs/xray-parity.md`.

## 6. Ordered work to close the gap

Each item names the checker that proves it:

1. **Hold the gate at 74**: the pprof handlers, the reverse nonce wrap and the
   portal drain/rotation are gated. Checker: `conformance.yml` (CI only).
2. **Reconcile the prose** — fix rows 169/170/172, the finalmask list and the
   `engine-*` ledger. Checker: `scripts/check-method-superset.sh` plus a doc
   review.
3. **Extend the protobuf bridge**: the `http` and `quic` carriers; the tun
   inbound is carried. Checker: a decode test per shape in `xray_pb.rs`.
4. **finalmask `noise`, `udphop`, `xdns`, `xicmp`.** Checker: a config test that
   accepts each and a wire test against the reference.
5. **Wire the `mldsa65` oracle row.** Checker: the ZeroNet oracle seam.
6. **Standalone UDP transport / full-cone.** Checker: a full-cone scenario.
7. **CLI utility subcommands.** Checker: a `version`/`-test`-style smoke test per
   command; none gates config execution.
