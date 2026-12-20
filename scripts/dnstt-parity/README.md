# dnstt-parity

The checker for README row 120: ferrox's DNSTT implementation against the
pinned official `bamsoftware.com/git/dnstt`, `anonvector/dnstt` and
`getlantern/dnstt` implementations.

Every role is a real process behind one scripted UDP resolver:

```
origin (TCP/HTTP)  <-  server  <-  relay  <-  client  <-  fetcher
```

The relay rewrites only the DNS transaction id and forwards each query to the
configured server address, counting queries and bytes in both directions. The
origin answers the official/anonvector/ferrox raw request (`N\n` followed by
`N` bytes) and HTTP `GET`/`HEAD /pattern?size=N` for the getlantern server.
The relay also listens for DoH `POST` requests (`application/dns-message`) and
forwards them to the same UDP target, so getlantern's DoH transport goes
through the same counted path.

`parity` runs every available same-engine pairing and both directions against
the official reference, requiring each pairing to return the same payload
digest. `bench` pairs each contender with itself when its server is available
(falling back to the reference server otherwise), compares its cold flow, warm
fetch, client+server CPU, resident anonymous memory and queries per KiB
against the reference, and prints the per-size numbers. The `min-*` floors gate
`ferrox` against the reference, and the same run gates `ferrox` against every
other contender it measured: ferrox must not lose any cold-flow, warm-fetch,
CPU, resident anonymous memory or query-economy cell. The
cold flow is the median of the first three timed requests after one untimed
preflight request has brought both clients' sessions up: the official client
opens its tunnel at process start while some contenders open it on first use,
so timing the preflight would compare session setup with request latency.

## Contenders

- `ref` / `ferrox` / `anonvector` provide both server and client.
- `anonvector` drives its goptlib `dnstt` client with
  `TOR_PT_MANAGED_TRANSPORT_VER=1` and `TOR_PT_CLIENT_TRANSPORTS=dnstt`, reads
  the advertised `CMETHOD dnstt socks5 ADDR`, and passes
  `udp=...;pubkey=...;domain=...` through SOCKS5 RFC1929 auth.
- `getlantern`'s client is library-only; `getlantern-client/` is the checked-in
  adapter that exposes it as a local TCP endpoint and speaks HTTP through the
  tunnel. Its server is available only as Linux root because it binds port 53
  to skip the fork's iptables redirect; elsewhere `pairFor` uses the reference
  server for its client and the parity matrix omits the unsupported server
  pairs. The Linux bench runs under `sudo` when passwordless sudo is available.
- The fetched/reference directory must contain `dnstt-server` and
  `dnstt-client` for the official reference, `dnstt-anonvector-server` and
  `dnstt-anonvector-client`, and `dnstt-getlantern-server` plus the adapter
  binary `dnstt-getlantern-client`.

## Build and run

```bash
./scripts/fetch-upstream.sh --only dnstt,dnstt-anonvector,dnstt-getlantern
mkdir -p target/dnstt-refs
(cd upstream/dnstt && go build -o ../../target/dnstt-refs/dnstt-server ./dnstt-server && go build -o ../../target/dnstt-refs/dnstt-client ./dnstt-client)
(cd upstream/dnstt-anonvector && go build -o ../../target/dnstt-refs/dnstt-anonvector-server ./dnstt-server && go build -o ../../target/dnstt-refs/dnstt-anonvector-client ./dnstt-client)
(cd upstream/dnstt-getlantern && go build -o ../../target/dnstt-refs/dnstt-getlantern-server ./server)
(cd scripts/dnstt-parity/getlantern-client && go mod tidy && go build -o ../../../target/dnstt-refs/dnstt-getlantern-client .)
cargo build --locked --release -p ferrox-app
cd scripts/dnstt-parity
go build -o /tmp/dnstt-parity .
cd ../..
/tmp/dnstt-parity parity -ferrox target/release/ferrox-app -ref-dir target/dnstt-refs
/tmp/dnstt-parity bench -ferrox target/release/ferrox-app -ref-dir target/dnstt-refs \
  -trials 8 -sizes 4096,102400 \
  -min-speed 1.0 -min-cpu-ratio 1.0 -min-mem-ratio 1.0 -min-query-ratio 1.0
```

In CI the reference binaries live directly in `$RUNNER_TEMP` and the getlantern
server is built on Linux only; `.github/workflows/dnstt.yml` runs parity on
Linux, macOS and Windows, and the speed/CPU/memory floors on Linux where
`RssAnon` and child rusage are reported. No local duration is a gate; the
numbers come from the workflow's `bench` job.

## What it does not prove

- The relay is a loopback UDP resolver, so it measures query economy and tunnel
  round-trips, not a public resolver's latency or packet loss.
- The harness uses one fixed upstream origin, matching the official DNSTT
  client/server contract; per-flow destination framing is not part of DNSTT.
- The getlantern server carries HTTP through its tunnel while the other servers
  forward raw TCP, and the getlantern client speaks HTTP while the other
  clients use a local forwarding or SOCKS interface; those cells compare each
  implementation's own wire path, not byte-identical application work.
- Microsoft Windows reports no resident anonymous memory or CPU rusage here, so
  its parity run gates interoperability only.
