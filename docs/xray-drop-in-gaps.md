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

## 1. The gate now covers 71 of 74 scenario tests

`upstream/pins.toml:8` gates 71 tests. The pinned tree holds **74** `Test*`
functions under `upstream/xray-core/testing/scenarios/`. The two map runs
answered **72 then 71** of 74, so the gate is their intersection. The three
outside the gate are the whole work list:

| family | test | verdict |
| --- | --- | --- |
| metrics | `TestMetrics` | fail both runs — unexpected pprof status and body (`metrics_test.go:81`, `:88`) |
| reverse | `TestReverseProxy` | fail both runs — EOF at `reverse_test.go:187` |
| reverse | `TestReverseProxyLongRunning` | pass then fail — connection reset at `reverse_test.go:372`; not gated while intermittent |

The counts this page replaces were 43/21/9 (`README.md:44`), 44/20/9
(`upstream/pins.toml:12`) and 44/73 (`docs/xray-parity.md:5`); all three now
read 71/3/0. The pin note's old failure list (KCP, WebSocket/gRPC,
auto-issued certificates, forward, observability, reverse, VMess length-auth)
is resolved: those tests pass.

The remaining three are concrete: `TestMetrics` probes the pprof handlers,
which the metrics app does not serve; `TestReverseProxy` closes a flow the
long-running variant keeps open; `TestReverseProxyLongRunning` resets one
connection out of 4096. Gate all three once fixed and stable.

## 2. Config-path gap: the protobuf bridge is narrower than the JSON dialect

The JSON path is complete for the upstream network and protocol names: the
`Carrier` enum covers `Raw`, `Ws`, `HttpUpgrade`, `Grpc`, `Xhttp`, `HttpHeader`,
`Quic`, `Kcp`, `Hysteria`, `Masque`, `Xdrive` and `Http`
(`crates/ferrox-app/src/config.rs:2101`), and `canonical_protocol` covers
`direct`/`block`/`tunnel` (`proxy.rs:45295`). A JSON config xray runs is read
here.

The protobuf path (`xray.core.Config`, what xray writes with `-format=pb` and
what the scenario harness feeds on stdin) refuses by name anything outside the
shapes the gated scenarios use:

| kind | carried in `xray_pb.rs` | refused |
| --- | --- | --- |
| inbound protocol | http, dokodemo-door, vmess, vless, shadowsocks (+2022), socks, wireguard, masque (`:204`) | **trojan**, **hysteria**, **tun** |
| outbound protocol | freedom, vmess, vless, shadowsocks (+2022), socks, http, blackhole, loopback, wireguard, masque (`:284`) | **trojan**, **dns**, **hysteria**, **tun** |
| transport/network | `tcp`/`raw`, `masque`, `kcp`/`mkcp`, `ws`, `grpc` (`:1086`) | **http (h2)**, **quic**, **httpupgrade**, **splithttp/xhttp**, **hysteria**, **xdrive** |

Consequence: a user who hands `ferrox-app` an xray protobuf config that uses
trojan, the DNS outbound, hysteria, a tun inbound/outbound, or any of the six
missing carriers is refused, while the same config in JSON runs. That is a
drop-in divergence in the config path, not in the engine. `docs/xray-parity.md`
already states the bridge covers only the scenario shapes; this table is the
exact boundary.

## 3. Feature-depth gaps inside carried protocols

These are rows the matrix marks partial or that code shows are incomplete:

- **finalmask.** Shipped: `fragment`, `sudoku`, `header-custom`, `xmc`, `filter`
  on TCP (`config.rs:2516`–`2538`), and `salamander`, `filter`, `mkcp-legacy`
  on UDP/KCP (`config.rs:2323`–`2346`). Missing xray types: **`noise`**,
  **`udphop`**, **`xdns`**, **`xicmp`**. (Freedom's separate `noises` field does
  ship at `proxy.rs:31436`; the parity table omits `filter`, which also ships.)
- **dial sockopt.** `mark`, `tcpFastOpen`, `tcpCongestion`, `tcpUserTimeout`,
  `tcpMaxSeg`, `interface`, `customSockopt` and `dialerProxy` are parsed and
  applied (`crates/ferrox-app/src/sockopt.rs:200`–`340`, `apply_custom` at
  `:671`). **`happyEyeballs` is parsed but not wired** — the dialer prints a
  warning and dials one address (`sockopt.rs:314`). `tcpMptcp`, `penetrate`,
  `v6only`, `receiveOriginalDestAddress` and `trustedXForwardedFor` likewise
  warn and fall back (`sockopt.rs:318`–`340`).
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
  writes the header at `proxy.rs:31344`; `customSockopt` is applied at
  `sockopt.rs:671`. Row **173** is genuinely partial only for `happyEyeballs`
  and the warn-and-fall-back fields above.
- `docs/method-superset.md` marks `engine-api`, `engine-stats` and
  `engine-policy` planned while `README.md:174`/`:289` and
  `docs/xray-parity.md` mark the same apps implemented. `check-method-superset.sh`
  does not reconcile the two.
- The conformance counts in §1 are now reconciled to 71/3/0 across `README.md`,
  `upstream/pins.toml` and `docs/xray-parity.md`.

## 6. Ordered work to close the gap

Each item names the checker that proves it:

1. **Gate the last three**: serve the pprof handlers `TestMetrics` probes, and
   root-cause the reverse family's EOF and connection reset. The other 71 are
   gated. Checker: `conformance.yml` (CI only).
2. **Reconcile the prose** — fix rows 169/170/172, the finalmask list and the
   `engine-*` ledger. Checker: `scripts/check-method-superset.sh` plus a doc
   review.
3. **Extend the protobuf bridge**: trojan, hysteria, tun and dns protocols;
   `http`, `quic`, `httpupgrade`, `splithttp/xhttp`, `hysteria` and `xdrive`
   carriers. Checker: a decode test per shape in `xray_pb.rs`.
4. **finalmask `noise`, `udphop`, `xdns`, `xicmp`.** Checker: a config test that
   accepts each and a wire test against the reference.
5. **Wire `happyEyeballs`** (dual-stack race dial). Checker: a dial test with one
   family unreachable.
6. **Wire the `mldsa65` oracle row.** Checker: the ZeroNet oracle seam.
7. **Standalone UDP transport / full-cone.** Checker: a full-cone scenario.
8. **CLI utility subcommands.** Checker: a `version`/`-test`-style smoke test per
   command; none gates config execution.
