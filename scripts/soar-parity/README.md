# soar-parity

The checker for README row 119: ferrox's Soar DNS tunnel against the pinned
`getlantern/soar` build, in the same process-per-role shape the reference's own
`bench/dnsbench` uses.

Every role is a real process behind a scripted recursive resolver, so the wire is
the only thing shared:

```
origin (TCP echo)  <-  server (ref or ferrox)  <-  relay (recursive resolver)  <-  client (ref or ferrox)  <-  fetcher
```

The relay rewrites the DNS transaction id and forwards one UDP query at a time,
exactly as a recursive resolver would, and reports how many queries crossed it
and how many bytes went each way. Nothing about the tunnel is injected: a
pairing passes only when both engines speak the same wire.

## What it proves

- `parity` runs all four pairings — reference/reference, ferrox/ferrox,
  reference/ferrox, ferrox/reference — against one payload digest. A digest
  mismatch means the two implementations do not interoperate in that direction.
- `bench` runs reference/reference and every registered contender against the
  reference over the same relay. It gates the cold start, the warm median at
  each configured size, the client+server CPU time, the client+server resident
  anonymous memory and the queries per KiB. Peak RSS is reported beside the
  gates: on 4 KiB-page Linux, ferrox-app splits its read-only file mappings into
  12 KiB VMAs so fault-around does not pull 64 KiB of code per fault; each idle
  role now sits near the Go harness at 7.5 MiB. The floors are flags, so a run
  can demand more than parity.

Both roles of ferrox are exercised through `ferrox-app` itself: a generated
config starts an authoritative `soar` inbound for the server role and a
`protocol: soar` outbound for the client role, so the config parser, the proxy
seams and the tunnel all run in the process under test.

## Usage

```bash
# from the repository root, after ./scripts/fetch-upstream.sh --only soar
cd scripts/soar-parity && go build -o /tmp/soar-parity . && cd ../..

# every pairing of the registered contenders, one digest per size
/tmp/soar-parity parity -ferrox target/release/ferrox-app -trials 2 -sizes 4096,102400

# the ratio gates (Linux only: memory is RssAnon from /proc/<pid>/status)
/tmp/soar-parity bench -ferrox target/release/ferrox-app \
  -trials 6 -sizes 4096,102400 \
  -min-speed 1.0 -min-cpu-ratio 1.0 -min-mem-ratio 1.0 -min-query-ratio 1.0

# measure only named contenders
/tmp/soar-parity bench -ferrox target/release/ferrox-app -engines ferrox
```

The individual roles are also runnable (`origin`, `relay`, `ref-server`,
`ref-client`, `pair`) for debugging a single leg; each prints one JSON
readiness line so a parent can wait on it. `pair -server ref -client ferrox`
measures one direction only.

CI runs this as `.github/workflows/soar.yml`: `parity` on every platform, and
`bench` on Linux with the ratio floors as the gate.

The contender registry is `contenders` in `main.go`; adding an implementation
means adding its two role starters and its name there, with no empty matrix row.

## What it does not prove

- The memory gate reads `RssAnon` from `/proc/<pid>/status`, so the bench job
  stays on Linux; `usage_windows.go` returns zero.
- The relay is a loopback recursive resolver: it measures query economy and
  round-trips, not a public resolver's latency.
- Discovery (the reference's bundled country/range data) is not shipped;
  candidates are the configured resolvers, which is what ferrox supports.
