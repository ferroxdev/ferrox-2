# dnstt-parity

The checker for README row 161: ferrox's DNSTT implementation against the pinned
official `bamsoftware.com/git/dnstt` client and server.

Every role is a real process behind one scripted UDP resolver:

```
origin (TCP echo)  <-  server (official or ferrox)  <-  relay  <-  client (official or ferrox)  <-  fetcher
```

The official `dnstt-client` is a fixed-upstream TCP forwarder, not a SOCKS
proxy; the harness connects directly to it for the `ref` client role and sends a
SOCKS5 CONNECT to ferrox's `mixed` inbound for the `ferrox` client role. The
relay rewrites only the DNS transaction id and forwards each query to the
configured server address, counting queries and bytes in both directions.

`parity` runs all four pairings — reference/reference, ferrox/ferrox,
reference/ferrox and ferrox/reference — and requires every pairing to return the
same payload digest. `bench` pairs each contender with itself, compares its warm
think time, client+server CPU, resident anonymous memory and queries per KiB
against the reference, and prints the per-size cold-flow and warm numbers. The
cold flow is the median of the first three timed requests after one untimed
preflight request has brought both clients' sessions up: the official client
opens its tunnel at process start while Ferrox opens it on first use, so timing
the preflight would compare session setup with request latency.

The reference binaries are the official `dnstt-server` and `dnstt-client`
built from `upstream/dnstt`:

```bash
./scripts/fetch-upstream.sh --only dnstt
(cd upstream/dnstt && go build -o dnstt-server ./dnstt-server && go build -o dnstt-client ./dnstt-client)
cargo build --locked --release -p ferrox-app
cd scripts/dnstt-parity
go build -o /tmp/dnstt-parity .
cd ../..
/tmp/dnstt-parity parity -ferrox target/release/ferrox-app -ref-dir upstream/dnstt
/tmp/dnstt-parity bench -ferrox target/release/ferrox-app -ref-dir upstream/dnstt \
  -trials 8 -sizes 4096,102400 \
  -min-speed 1.0 -min-cpu-ratio 1.0 -min-mem-ratio 1.0 -min-query-ratio 1.0
```

CI runs this as `.github/workflows/dnstt.yml`: parity on Linux, macOS and
Windows, and the memory/CPU floors on Linux where `RssAnon` and child rusage are
reported. No local duration is a gate; the numbers come from the workflow's
`bench` job.

## What it does not prove

- The relay is a loopback UDP resolver, so it measures query economy and tunnel
  round-trips, not a public resolver's latency or packet loss.
- The harness uses one fixed upstream origin, matching the official DNSTT
  client/server contract; per-flow destination framing is not part of DNSTT.
- Microsoft Windows reports no resident anonymous memory or CPU rusage here, so
  its parity run gates interoperability only.
