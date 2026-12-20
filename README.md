# Ferrox

FERROX — Fast Efficient Relay Router Overlay X. *ferro*, iron, for Rust; *X*, for Xray.

A from-scratch proxy core, **targeting bit-identical output to the implementations it replaces** and a **measured-parity target of never slower than any of them**; the cells where that target is not met yet are named in [the benchmark matrix](docs/benchmarks/matrix.md). Coverage is partial; planned rows are marked in the tables below.

## Goals

1. **Everything shipped is faster and leaner.** Bit-identical output, fewer operations, zero surviving copies, no allocation; counts prove, durations suggest.
2. **Drop-in replacement for xray-core and sing-box.** Run xray-core's pinned test suites unmodified against a Ferrox binary in CI, plus every suite with a seam to inject it through; where sing-box spells a capability xray-core also carries, both spellings are accepted.
3. **A TUN engine, hev-socks5-tunnel first**: TUN to TCP/UDP/ICMP through a SOCKS5 or direct handler, `userspace`/`hybrid`/`system` stacks, with our own synchronous Rust translator as the alternative.
4. **Feature-complete where quiche, slipstream and aether are ahead** — QUIC/MASQUE, DNS-tunnel carriers, nested tunnels, multi-path schedulers, domain fronting.
5. **Spoof SNI without root.** DPI circumvention by injecting a fake TLS ClientHello with an allowlisted SNI ahead of the real handshake, via `VpnService` TUN plus a userspace TCP stack.

**The drop-in rule:** xray-core is the floor, not the ceiling. Anything a xray config can do must work here — and where xray has one way, we may have two (a cert path resolves against the working directory *and* against the executable's, as `xray-core` does). Ship more, refuse less, and never answer a config xray runs with a failure or a silently different verdict; when behaviour diverges, the fix is to accept both ways, faster and leaner, not to narrow.

**The ratio rule:** a cell is read against the engines in that same cell, never against a local run. Ferrox is never slower than a comparator at the same work, and at least 1.2x faster wherever the cell measures the same thing; a ratio under 1.0 is a defect to root-cause — name the leg that lost, the operation behind it, and the row that gates its removal — not variance to note. Counts prove, durations suggest, and the durations that decide are CI's.

## How it is built

- **One algorithm, four widths.** The record layer is one generic function over a `Lanes` trait — portable, NEON, SSE2, AVX2 — so backends execute the *same source*. The portable path is safe Rust (Miri-interpretable); the SIMD modules stay tiny.
- **Rewrite, not port.** The minimal subset covering the matrix, proven faster down to the parsing. No upstream line enters this tree.
- **Counts prove, durations suggest.** Instruction, allocation, copy and syscall counts are gated exact; each method page names the checker for every number. An unmeasured count is `UNBLESSED`, not a figure.
- **One TLS stack, one interface.** `TlsProvider` is implemented by rustls and *is* `Read + Write`, so nothing above depends on the stack underneath.
- **quiche is the default QUIC.** Any other QUIC backend must name the rung, the library and the measurement that won.
- **The reference is not as fast as it looks.** Comparators often ship SIMD behind a cfg nothing sets; every report prints both backends, and a ratio without both names is not a measurement.
- **Lints and operation counts are local; nothing connection-dependent is.** `./scripts/check.sh` runs before every push; benchmarks, parity, upstream suites and Miri are CI-only.
- **One automatic PR gate.** `ci` is the only workflow a change normally starts; `deps` and `pins` join it only when their own files move. Upstream, conformance, interop, baselines, exact counts and the full benchmark matrix are manual dispatch, and `main` is covered by schedules including the nightly standard matrix.
- **Fixed-worker readiness seam on raw TCP; pooled blocking relay on carrier legs.** Raw flows hand their descriptors to `min(cores, 8)` workers and the accept thread returns. Carrier legs hold a thread per parked leg; see [concurrency](docs/concurrency.md).

## What is checked

| claim | checked by |
| --- | --- |
| compiles | `ci.yml`: `cargo test --workspace` on linux x86_64, macos aarch64, windows x86_64; clippy clean |
| no test stalls unnoticed | `scripts/watch-test.sh` names the test that does not return and prints each thread's wait |
| bit-identical output | differential test against the pinned reference, run before any timing |
| no use-after-free, no leak | Miri weekly (safe paths); differential tests (SIMD) |
| no allocation, no zero-fill | counting global allocator, gated at exactly 0 |
| no work generated and discarded | ladder returns its blocks; gate 2 vs `ceil(len / 64)` |
| no operation added or removed | `scripts/count-ops.sh` against `scripts/expected-ops.txt` |
| not slower at any length ≥ 65 B | benchmark gate; one regressing length fails after a re-measure |
| upstream conformance | pinned suites run unmodified against `ferrox-app` |
| xray-core scenario coverage | `conformance.yml` maps all 74 `testing/scenarios` tests; all 74 gated at this pin |
| parsers never panic on untrusted bytes | seeded cases over every untrusted entry point |
| dependency licence and provenance | `deny.toml` + `scripts/check-dependency-policy.sh`; GPL/AGPL refused as dependencies |
| roadmap coherence | `ferrox-prompt check`: no duplicate id, no gate-less slice, no cycle |
| method pages match one manifest | `scripts/check-method-docs.sh` against `scripts/method-counts.txt` |
| no conflict left half-resolved | `scripts/check-merge-markers.sh` over every tracked file |
| change measured against what it touches | `scripts/check-ci-scope.sh` against each page's scope block — see [`docs/ci-scope.md`](docs/ci-scope.md) |

Not claimed: that this is the fastest implementation. What is built is the machinery that notices when it is not.

```bash
./scripts/check.sh    # fmt, clippy, docs, policy checks, counts, prompt library, tests
```

## Method pages

Every implemented method has a page under [`docs/function/`](docs/function) carrying four counts — **ops**, **syscalls**, **memory copies**, **time** — each naming its checker, a `graph TD` of the data path, and what was removed against Xray-core, sing-box and ZeroNet. Every number is a row in [`scripts/method-counts.txt`](scripts/method-counts.txt); `scripts/check-method-docs.sh` fails if a page and that file disagree in either direction.

```bash
printf '%s %s %s %s\n' '<doc>' '<key>' '<value>' '<checker>' >> scripts/method-counts.txt
./scripts/check-method-docs.sh
```

| method | page | syscalls | copies/byte | ops | time |
| --- | --- | --- | --- | --- | --- |
| record layer (ChaCha20) | [record-layer](docs/function/record-layer.md) | 0 | 0 (in place) | `UNBLESSED` | not measured |
| Shadowsocks AEAD | [shadowsocks](docs/function/shadowsocks.md) | 1 read + 1 write per 64 KiB | **0** | `UNBLESSED` | 1.394× xray-core throughput (CI) |
| Shadowsocks 2022 | [shadowsocks-2022](docs/function/shadowsocks-2022.md) | 1 write per 16 KiB read | 1 written, 0 read | `UNBLESSED` | not measured |
| VMess AEAD | [vmess](docs/function/vmess.md) | 1 write per 128 KiB batch | 1 written, 0 read | `UNBLESSED` | 2.34× xray-core throughput, 1.64× cpu per GiB (CI) |
| VLESS TCP | [vless](docs/function/vless.md) | 1 write per header | 1 (relay's own) | `UNBLESSED` | not measured |
| Trojan TCP | [trojan](docs/function/trojan.md) | 1 write per header | 1 (relay's own) | 1170 | not measured |
| XTLS Vision | [xtls-vision](docs/function/xtls-vision.md) | 0 framing after switch | 2 framed, 0 after | `UNBLESSED` | not measured |
| Mux.Cool + XUDP | [mux-cool](docs/function/mux-cool.md) | 1 write per uplink frame | 0 written, 1 read | `UNBLESSED` | `*-raw-mux-*` arms (CI); carried-carrier mux not measured |
| WebSocket | [carrier-websocket](docs/function/carrier-websocket.md) | 1 read per 32 KiB window | 0 unmasked, 1 masked | `UNBLESSED` | not measured |
| HTTPUpgrade | [carrier-httpupgrade](docs/function/carrier-httpupgrade.md) | 1 read, 1 write | 1 (relay's own) | `UNBLESSED` | not measured |
| HTTP masquerade | [carrier-httpheader](docs/function/carrier-httpheader.md) | 1 read, 1 write | 1 (relay's own) | `UNBLESSED` | not measured |
| gRPC | [carrier-grpc](docs/function/carrier-grpc.md) | 1 write per 64 KiB read | 0 written, 1 read | `UNBLESSED` | not measured |
| Commander management API | [engine-api](docs/function/engine-api.md) | not measured | not measured | `UNBLESSED` | not measured |
| xHTTP | [carrier-xhttp](docs/function/carrier-xhttp.md) | 1 write per chunk | 1 written | `UNBLESSED` | `vless-tls-xhttp-h2-streamone-mux-*` arms (CI; H2 pool, not Mux.Cool framing); clock not measured |
| QUIC | [carrier-quic](docs/function/carrier-quic.md) | 1 handshake per server | quiche's | `UNBLESSED` | `vless-quic-*`, `vmess-quic-*`, `trojan-quic-*` arms (CI) |
| Foxy lane (h1/h2/h3 + CONNECT-UDP) | [carrier-foxy](docs/function/carrier-foxy.md) | 1 write per DATA frame | 0 staged | `UNBLESSED` | not measured |
| VeePN lane (`Basic` CONNECT) | [carrier-veepn](docs/function/carrier-veepn.md) | 1 write per open | 0 staged: pair, request, region list | `UNBLESSED` | not measured (two local coder runs, no cell to reproduce them) |
| Psiphon lane (native SSH/OSSH, SOCKS + HTTP edges, upstream hop) | [carrier-psiphon](docs/function/carrier-psiphon.md) | 1 handshake per tunnel | 0 per flow clone | `UNBLESSED` | native vs console client, live (CI) |
| Hysteria v2 | [carrier-hysteria](docs/function/carrier-hysteria.md) | 1 handshake per pooled outbound | 0 extra on datagram lane | `UNBLESSED` | not measured |
| Evasion (noise, fake-SNI, fragment, urgent) | [obfs-evasion](docs/function/obfs-evasion.md) | 1 raw sendto per decoy; 1 `writev` for a merged SNI cut; 1 `send` for the urgent byte | 1 decoy buffer per dial | `UNBLESSED` | not measured |
| REALITY / TLS | [reality-tls](docs/function/reality-tls.md) | per handshake | per handshake | `UNBLESSED` | `vless-tls-raw-*` arm (CI) |
| KCP | [kcp](docs/function/kcp.md) | plain lane: 1 `UDP_SEGMENT` `sendmsg` for a two-segment run (Linux x86_64), else 1 `sendmmsg` per batch (Linux), 1 send per segment elsewhere; masked: 1 send per segment | in place, pooled | `UNBLESSED` | not measured |
| Hex (shared encoders/decoders) | [hex](docs/function/hex.md) | 0 (in memory) | 0 (table slice) | `UNBLESSED` | not measured |
| TLS tool (cert/hash/ping/ech) | [tls-tool](docs/function/tls-tool.md) | not measured | not measured | `UNBLESSED` | not measured |
| dokodemo-door inbound | [front-dokodemo](docs/function/front-dokodemo.md) | 1 send + 1 recv per datagram; 1 recvmsg + 1 sendto per transparent datagram | 1 (the relay's own) + 1 reply socket per transparent `(client, original)` | `UNBLESSED` | not measured |
| redirect + tproxy inbounds | [front-redirect](docs/function/front-redirect.md) | the door's transparent ladders; not measured | the door's lane; a reply socket per transparent `(client, original)`; not measured | `UNBLESSED` | not measured |
| health observatory + `leastPing`/`leastLoad` | [engine-observatory](docs/function/engine-observatory.md) | 1 dial per probe | 0 per sample put | `UNBLESSED` | not measured |
| healthcheck inbound | [front-healthcheck](docs/function/front-healthcheck.md) | 1 answer write | 0 (prebuilt) | `UNBLESSED` | not measured |
| SOCKS5 + SOCKS4, both roles | [socks](docs/function/socks.md) | 2–3 writes + 3–4 reads per dial | 1 (the relay's own) | `UNBLESSED` | not measured |
| Reverse tunnel (bridge + portal) | [reverse](docs/function/reverse.md) | 1 write per mux frame | 1 downlink, 0 uplink | `UNBLESSED` | not measured |

Many `ops` and `time` cells are still `UNBLESSED`/not measured; the rows that carry a number name the test and CI workflow behind it. The Foxy, VeePN, Psiphon and WARP lanes end at services and edges outside this tree; their availability and behaviour can change without a commit here, so a lane row is the implementation's state, not a promise that the upstream service accepts it. `scripts/expected-ops.txt` records the exact blessed rows; `scripts/method-ops.txt` is the open list that `ops.yml` measures into the `method-ops` artefact. Every duration comes from a named CI runner (`bench.yml`, `parity.yml`, `compare.yml`, `speedtest.yml`, `benchmark-matrix.yml`); no page quotes a one-off result from a laptop behind a VPN. The per-server grid, its tables and its charts are in [`docs/benchmarks/matrix.md`](docs/benchmarks/matrix.md). A matrix run also publishes `table.md`, `table.csv` and `distribution.csv` in the small `benchmark-matrix-table-*` artifact, so the tables and repeat spread are downloadable without the image bundle; every workflow publishes a `result-*` artifact with the same status facts as the job summary.

## Connection methods

The live matrix — 268 numbered rows across the proxy-protocol world (A), engine surfaces (B, J), VPN/tunnel carriers (C), DNS ways (D), circumvention engines (E–F), chaining and Tor (G–H), SNI spoofing (I), sing-box/mihomo-only protocols (K), the ZeroNet/LxBox superset (L–N), client and TUN surfaces (O–R), Foxy/Aether client surfaces (S–T) and quality-of-life gaps (U) — lives in [docs/matrix.md](docs/matrix.md), with the per-method ledger in [docs/method-superset.md](docs/method-superset.md) gated by `scripts/check-method-superset.sh`. `planned` marks an upstream surface this tree does not carry yet, refused by name at startup rather than silently misdialled; a row claims `implemented` only where a checker (method page counts, differential tests, CI matrix cells) exists.

```bash
cargo run -p ferrox-prompt -- rows          # the 268 rows, open ones first-class
cargo run -p ferrox-prompt -- next          # the next slice the advisor draws, prompt to clipboard
```

## Layout

```
crates/ferrox-core       record layer, ChaCha20, AES-GCM, TLS interface + rustls, protocol parsers, transport superset, failure taxonomy
crates/ferrox-bench      counting allocator, gates, benchmark report, comparator
crates/ferrox-app        ZeroNet-compatible app on ferrox-core (MIT)
crates/ferrox-prompt     roadmap advisor; reads prompts.md, the only place a slice is written down
docs/function            one page per connection method: counts, data-path graph, CI scope
upstream/                pins plus derived reading copies, re-fetched by scripts/fetch-upstream.sh
scripts/                 pin checking, upstream fetching, gate and policy checks, count manifests
```

## Driving this with an agent

The roadmap is `crates/ferrox-prompt/prompts.md`: reusable templates, each filled from the live matrix here and the pins in `upstream/pins.toml`.

```bash
cargo run -p ferrox-prompt -- next        # the slice, the reason, prompt → clipboard
cargo run -p ferrox-prompt -- issue 661 # a P0/P1 regression prompt, filled and copied
cargo run -p ferrox-prompt -- list        # roadmap progress and what is ready now
cargo run -p ferrox-prompt -- check       # is the library still coherent?
cargo run -p ferrox-prompt -- rows        # the matrix rows a slice can be about
```

`next` records each (template, matrix row) pair in `.ferrox/slices.log` and points the same template at the next outstanding row, walking the matrix toward completeness. A row can also be picked by hand: `render 1 --row A13` renders one template for one row, and `next --row A13` lets the advisor choose the template that draws it. An explicit `--row` is honored even when the template's target class differs — `render 2 --row 111` works, and a mismatched matrix template renders with a warning naming the templates that normally draw the row; a fixed slice still refuses. Each handout names the worktree the slice runs in; create it with `scripts/new-worktree.sh`. Pinned checkouts under `upstream/` are for reading only; a duration is evidence only from a named runner.

## Contributing

```bash
./scripts/new-worktree.sh <name>      # worktree with a debug-only copy-on-write warm target
./scripts/claim-target.sh             # claim/re-clone this worktree's target from the seed
./scripts/link-shared-target.sh       # repair config/upstream links (--all claims every worktree)
./scripts/gc-target.sh --lean --apply # drop release/doc/incremental from worktrees
./scripts/gc-target.sh --apply        # reclaim dead incremental sessions and stranded target dirs
./scripts/fetch-upstream.sh           # only what the links missed
cargo run -p ferrox-prompt -- next    # the slice
./scripts/check.sh --fast             # fmt, clippy and tests while iterating
./scripts/check.sh                    # everything ci.yml runs, before the push

# benchmarks and comparisons run in CI only: dispatch bench.yml or benchmark-matrix.yml
cargo run -p ferrox-app -- check 'vless://...'        # parse offline; `run` dials TCP, sends nothing
```

Worktree first, so branches never share a working tree. Re-run the fetch whenever `upstream/pins.toml` changes under you.

## Licence

`MIT OR Apache-2.0` — see `LICENSE-MIT` and `LICENSE-APACHE`. Every dependency permits both; Apache-2.0 adds the express patent grant a cryptographic core should carry.
