# Xray-core drop-in gaps

Pinned reference: `upstream/xray-core` @ `c456141815359e1d2c00dfc673f5f26adf22fae2`
(`upstream/pins.toml`). The rule this page measures against is in `README.md`:

> xray-core is the floor, not the ceiling. Anything a xray config can do must work
> here … never answer a config xray runs with a failure or a silently different
> verdict.

This page is a static audit of the tree at the pin. It names what is provably
missing from code and what the repository's own prose says that code no longer
agrees with. It does **not** claim a pass/fail verdict for any scenario test: the
scenario map needs Go module fetches and a spawned reference, so it is a CI
(`conformance.yml`) measurement, not a local one (`AGENTS.md`). Where a claim is
"likely now passes" it is labelled as such and carries the code that changed.

## 1. The proof gap: 23 of 74 scenario tests are outside the gate

`upstream/pins.toml:8` gates 51 tests. The pinned tree holds **74** `Test*`
functions under `upstream/xray-core/testing/scenarios/`, not the 73 the prose
says. The 23 not gated, by family:

| family | tests outside the gate |
| --- | --- |
| feature | `TestForward`, `TestUDPConnection`, `TestDomainSniffing`, `TestDialXray` |
| http | `TestHttpBasicAuth`, `TestHTTPOutboundServerFirst` |
| metrics | `TestMetrics` |
| reverse | `TestReverseProxy`, `TestReverseProxyLongRunning` |
| tls | `TestAutoIssuingCertificate`, `TestTLSOverKCP`, `TestTLSOverWebSocket`, `TestGRPC`, `TestGRPCMultiMode` |
| transport | `TestHTTPConnectionHeader` |
| vless | `TestVlessBlockDelay` |
| vmess | `TestVMessGCMUDP`, `TestVMessKCP`, `TestVMessKCPLarge`, `TestVMessGCMMux`, `TestVMessGCMMuxUDP`, `TestVMessGCMLengthAuth`, `TestVMessGCMLengthAuthPlusNoTerminationSignal` |

Three documents disagree about the verdicts, so none of them is authoritative:

| source | claim |
| --- | --- |
| `README.md:44` | 43 green, 21 fail, 9 have no verdict |
| `upstream/pins.toml:12` | map answers 44, 20 fail, 9 carry no verdict |
| `docs/xray-parity.md:5` | map answers 44 of 73, gate 51 |

The pin note's stated failure reasons are stale. It says the remaining failures
"need KCP, WebSocket/gRPC transports, auto-issued certificates, forward,
observability, reverse or VMess length-auth". Code added after that note now
covers the transport and config legs those tests exercise:

- protobuf transports include `kcp`/`mkcp`, `ws` and `grpc` (`crates/ferrox-app/src/xray_pb.rs:1086`);
- `AUTHORITY_ISSUE` certificate usage is decoded and auto-issued (`xray_pb.rs:2315`, `CertIssuer`/`issuer_usable`);
- HTTP accounts (basic auth) are decoded (`xray_pb.rs:2900`) and 407 is served (`crates/ferrox-app/src/proxy.rs:33050`);
- sniffing is decoded (`xray_pb.rs:368`, `:690`);
- VMess `AuthenticatedLength` is decoded (`xray_pb.rs:4082`, test `:6887`);
- metrics, reverse, observatory, policy, stats, router, dns and commander apps are decoded (`xray_pb.rs:55`–`103`).

So the honest state is: **the gate is 51; 23 tests have no gate and no current
verdict; the next `conformance.yml` scenario-map run decides them.** The fix is
to widen the gate to all 74 and record each verdict, not to keep quoting a note
that predates the bridge.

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
- The conformance counts in §1 disagree three ways.

## 6. Ordered work to close the gap

Each item names the checker that proves it:

1. **Widen the conformance gate to all 74 tests** and record a verdict per test
   in the scenario map. Checker: `conformance.yml` (CI only).
2. **Reconcile the prose** — fix rows 169/170/172, the finalmask list, the
   `engine-*` ledger and the three conformance counts. Checker:
   `scripts/check-method-superset.sh` plus a doc review.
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
