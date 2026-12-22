# slipstream-parity

The checker for the SlipStream DNS tunnel against the pinned C implementation at
`upstream/slipstream`, plus the pinned Rust comparators `slipstream-rust` and
`slipstream-turbo`. Every role is a real process behind a scripted UDP
resolver, so only DNS packets cross the seam:

```
origin (TCP pattern) <- server (ref, ferrox, turbo or rust) <- relay (UDP resolver) <- client (ref, ferrox, turbo or rust) <- fetcher
```

The relay rewrites DNS transaction IDs and forwards UDP queries, counting
queries and bytes in both directions. The origin is in-process; both tunnel
roles are child processes.

## What it proves

- `parity` runs every ordered pairing of `ref`, `ferrox`, `turbo` and `rust`
  against one payload digest. A digest mismatch means the two implementations
  do not interoperate in that direction.
- `bench` measures `ref`, `ferrox`, `turbo` and `rust` over the same relay and
  gates Ferrox against the reference and against every selected Rust
  comparator. It gates cold fetch, warm fetch at each size, client + server CPU,
  resident anonymous memory and queries per KiB. CPU is the child CPU after the
  preflight fetch, measured by subtracting a baseline run that stops immediately
  after preflight, so process startup and the handshake are excluded. Peak RSS
  is reported beside the gates. Memory is Linux `RssAnon`; the floor is a flag.
- Both roles of ferrox run through `ferrox-app` itself: a `slipstream` inbound
  on the server and a `dokodemo-door` inbound plus a `slipstream` outbound on
  the client. The official binaries use the same zone, fixed target and server
  certificate. The Rust comparators use their base32-compatible CLI defaults,
  because `slipstream-turbo` hardcodes its COBS/batch/DoH client switches off.

The preflight fetch establishes both tunnels before the relay counters reset and
the cold/warm measurements start. Child stderr and stdout stay in `-log` for
diagnosis. The harness defaults to the server certificates shipped in the
pinned reference tree; pass `-cert` and `-key` to select other PEM files.

## Usage

```bash
# from the repository root, after building the reference into target/slipstream-ref
cd scripts/slipstream-parity && go build -o /tmp/slipstream-parity . && cd ../..

/tmp/slipstream-parity parity -ferrox target/release/ferrox-app \
  -ref-dir target/slipstream-ref -trials 2 -sizes 4096,102400

/tmp/slipstream-parity bench -ferrox target/release/ferrox-app \
  -ref-dir target/slipstream-ref -trials 6 -sizes 4096,102400 \
  -min-speed 1.0 -min-cpu-ratio 1.0 -min-mem-ratio 1.0 -min-query-ratio 1.0
```

CI runs this as `.github/workflows/slipstream.yml`, building the pinned C
reference from its Meson project and the two Rust comparators from their
picoquic submodules.

## What it does not prove

- The relay is a loopback UDP resolver: it measures query economy and round
  trips, not a public recursive resolver's latency.
- The harness configures one resolver, so the reference and the Rust
  comparators negotiate multipath but carry the measured stream on path 0.
  Resolver rotation, a second live path, 0-RTT, connection migration and
  per-stream destinations are not exercised here; the reference and Ferrox
  both carry every stream to the configured target.
- Memory gates run on Linux only; CPU and timing ratios are from the runner
  cell in CI, never from a local machine.
