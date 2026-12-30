# Ferrox

FERROX — Fast Efficient Relay Router Overlay X. *ferro*, iron, for Rust; *X*, for Xray.

A from-scratch proxy core, **targeting bit-identical output to the implementations it replaces** and a **measured-parity target of never slower than any of them**; the cells where that target is not met yet are named in [the benchmark matrix](docs/benchmarks/matrix.md). Coverage is tracked in the live matrix in [docs/matrix.md](docs/matrix.md): every row is `implemented`, `partial`, `planned` or `not-scheduled`.

## Goals

1. **Everything shipped is faster and leaner.** Bit-identical output, fewer operations, zero surviving copies, no allocation; counts prove, durations suggest.
2. **Drop-in replacement for xray-core.** Run xray-core's pinned test suites unmodified against a Ferrox binary in CI, plus every suite with a seam to inject it through; where sing-box spells a capability xray-core also carries, both spellings are accepted.
3. **A TUN engine, hev-socks5-tunnel first**: TUN to TCP/UDP/ICMP through a SOCKS5 or direct handler, `userspace`/`hybrid`/`system` stacks, with our own synchronous Rust translator as the alternative.
4. **Feature-complete where quiche, slipstream and aether are ahead** — QUIC/MASQUE, DNS-tunnel carriers, nested tunnels, multi-path schedulers, domain fronting.
5. **Spoof SNI without root.** DPI circumvention by injecting a fake TLS ClientHello with an allowlisted SNI ahead of the real handshake, via `VpnService` TUN plus a userspace TCP stack.

**The drop-in rule:** xray-core is the floor, not the ceiling. Anything a xray config can do must work here — and where xray has one way, we may have two (a cert path resolves against the working directory *and* against the executable's, as `xray-core` does). Ship more, refuse less, and never answer a config xray runs with a failure or a silently different verdict; when behaviour diverges, the fix is to accept both ways, faster and leaner, not to narrow.

**The ratio rule:** a cell is read against the engines in that same cell, never against a local run. Never slower at the same work, ≥1.2× faster where a cell measures the same thing; a ratio under 1.0 is a defect to root-cause (leg, operation, gating row), not variance.

## How it is built

- **Rewrite, not port.** The minimal subset covering the matrix, proven faster down to the parsing. No upstream line enters this tree.
- **Counts prove, durations suggest.** Instruction, allocation, copy and syscall counts are gated exact; each method page names the checker for every number. An unmeasured count is `UNBLESSED`, not a figure.
- **One algorithm, four widths; one TLS stack.** The record layer is one generic function over portable/NEON/SSE2/AVX2 backends (portable path safe Rust, Miri-interpretable); `TlsProvider` is rustls behind a `Read + Write` interface. quiche is the default QUIC — any other backend must name the rung, the library and the measurement that won.
- **Local gates, CI measurements.** `./scripts/check.sh` runs before every push; benchmarks, parity, upstream suites and Miri are CI-only, and `ci` is the only workflow a change normally starts.
- **Concurrency shape.** Raw TCP flows hand descriptors to a fixed readiness pool, one lane per flow of the widest cell; carrier legs share a fixed relay lane pool — see [concurrency](docs/concurrency.md).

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
| dependency licence and provenance | `deny.toml` + `scripts/check-dependency-policy.sh`; GPL/AGPL refused as dependencies, tokio and async Rust refused everywhere |
| roadmap coherence | `ferrox-prompt check`: no duplicate id, no gate-less slice, no cycle |
| method pages match one manifest | `scripts/check-method-docs.sh` against `scripts/method-counts.txt` |
| no conflict left half-resolved | `scripts/check-merge-markers.sh` over every tracked file |
| change measured against what it touches | `scripts/check-ci-scope.sh` against each page's scope block — see [`docs/ci-scope.md`](docs/ci-scope.md) |

Not claimed: that this is the fastest implementation. What is built is the machinery that notices when it is not.

```bash
./scripts/check.sh    # fmt, clippy, docs, policy checks, counts, prompt library, tests
```

## Method pages

Every connection method has a page under [`docs/function/`](docs/function) with ops/syscalls/copies/time counts and its checker; the live matrix lives in [docs/matrix.md](docs/matrix.md), and [`scripts/method-counts.txt`](scripts/method-counts.txt) is the machine-readable manifest gated by `scripts/check-method-docs.sh`.

## Connection methods

The live matrix — 316 numbered rows grouped as protocols (A), transports (B), security (C), TUN/VPN (D), DNS (E), engine (F), lanes (G), circumvention engines (H), serverless (I) and quality of life (J) — lives in [docs/matrix.md](docs/matrix.md); the per-method ledger is [docs/method-superset.md](docs/method-superset.md). `planned` marks an upstream surface not yet carried, refused by name rather than silently misdialled.

Browse it with `cargo run -p ferrox-prompt -- rows` (see "Driving this with an agent" below).

## Layout

```
crates/ferrox-core       record layer, ChaCha20, AES-GCM, TLS interface + rustls, protocol parsers, transport superset, failure taxonomy
crates/ferrox-bench      counting allocator, gates, benchmark report, comparator
crates/ferrox-app        Zray-Core-compatible app on ferrox-core (MIT)
crates/ferrox-prompt     roadmap advisor; reads prompts.md, the only place a slice is written down
docs/function            one page per connection method: counts, data-path graph, CI scope
upstream/                pins plus derived reading copies, re-fetched by scripts/fetch-upstream.sh
scripts/                 pin checking, upstream fetching, gate and policy checks, count manifests
```

## Driving this with an agent

The roadmap is `crates/ferrox-prompt/prompts.md`: reusable templates, each filled from the live matrix in `docs/matrix.md` and the pins in `upstream/pins.toml`.

```bash
cargo run -p ferrox-prompt -- next        # the slice, the reason, prompt → clipboard
cargo run -p ferrox-prompt -- issue <n> # a P0/P1 regression prompt, filled and copied
cargo run -p ferrox-prompt -- list        # roadmap progress and what is ready now
cargo run -p ferrox-prompt -- check       # is the library still coherent?
cargo run -p ferrox-prompt -- rows        # the matrix rows a slice can be about
```

`next` records each (template, matrix row) pair in `.ferrox/slices.log` and points the same template at the next outstanding row, walking the matrix toward completeness. A row can also be picked by hand: `render 1 --row A13` renders one template for one row, and `next --row A13` lets the advisor choose the template that draws it. An explicit `--row` is honored even when the template's target class differs — `render 2 --row 119` works, and a mismatched matrix template renders with a warning naming the templates that normally draw the row; a fixed slice still refuses. Each handout names the worktree the slice runs in; create it with `scripts/new-worktree.sh`. Pinned checkouts under `upstream/` are for reading only; a duration is evidence only from a named runner.

## Contributing

```bash
./scripts/new-worktree.sh <name>      # worktree with a debug-only copy-on-write warm target
./scripts/claim-target.sh             # claim/re-clone this worktree's target from the seed
./scripts/link-shared-target.sh       # repair config/upstream links (--all claims every worktree)
./scripts/gc-target.sh --lean --apply # drop release/doc/incremental from worktrees
./scripts/gc-target.sh --apply        # reclaim dead incremental sessions and stranded target dirs
./scripts/fetch-upstream.sh           # only what the links missed
./scripts/check.sh --fast             # fmt, clippy and tests while iterating
./scripts/check.sh                    # everything ci.yml runs, before the push

# benchmarks and comparisons run in CI only: dispatch bench.yml or benchmark-matrix.yml
cargo run -p ferrox-app -- check 'vless://...'        # parse offline; `run` dials TCP, sends nothing
```

Worktree first, so branches never share a working tree. Re-run the fetch whenever `upstream/pins.toml` changes under you.

## Licence

`MIT OR Apache-2.0` — see `LICENSE-MIT` and `LICENSE-APACHE`. Every dependency permits both; Apache-2.0 adds the express patent grant a cryptographic core should carry.
