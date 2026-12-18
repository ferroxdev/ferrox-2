# DNSTT

A `protocol: dnstt` outbound carries streams over DNS queries and TXT replies, the way bamsoftware's DNSTT does: a KCP session for reliability, a Noise NK handshake for authentication and encryption, smux v2 for streams, and DNS framing underneath. One client session polls the configured resolver candidates and opens smux streams through the KCP tunnel; the server accepts encrypted queries on a local UDP socket, decodes the DNS payload, and bridges each accepted stream to its upstream target.

The client reads `domain`/`zone`, `publicKey`/`pubkey`, `address`, `port` and optional `resolvers` from the outbound settings. The server inbound reads `domain`, `privateKey`/`privkey` and `upstream`; a client sends a random client ID with each query so replies are routed back to that client's queue, and polling queries are rate-limited to the configured queue bundle. The server's response is the official query handling: QR-set packets are ignored, duplicate OPT records are `FORMERR`, unsupported EDNS versions take `BADVERS`, malformed questions are refused, and a valid query receives `AA` plus a TXT answer containing the encoded payload, or an empty answer when no packet is waiting. Response payload sizing searches the largest encoded payload that fits the DNS response size, and the query bundle is bounded to the official queue size so a DNS packet never carries more than the reference can.

The wire pieces are direct Rust rewrites rather than ports: DNS names, compression pointers, TXT rdata and lowercase base32 are in `dns.rs`; KCP's reliable ordered stream, window, retransmission and acknowledgement rules are in `kcp.rs`; the Noise NK handshake and transport use `snow` with ChaCha20-Poly1305 and BLAKE2s; smux v2 framing, stream open/accept, flow-control windows and keepalives are in `smux.rs`; and the per-client outgoing queues, one-packet stash, idle expiry and wake callback are in `queue.rs`. The DNS carrier adds the official prefixes: client packets start with `0xE0|3` plus three random bytes and a length byte, poll requests use `0xE0|8` plus eight random bytes, and names are lower-case base32 labels of at most 63 bytes under the configured zone.

## Data path

```mermaid
graph TD
    S["SOCKS / routed flow"] --> C["dnstt client<br/>KCP session + Noise NK + smux v2"]
    C --> Q["client queue<br/>bounded outgoing packets"]
    Q --> D["DNS query builder<br/>0xE0|3 data or 0xE0|8 poll"]
    D --> R["resolver candidate rotation"]
    R --> X["DNSTT server UDP socket"]
    X --> P["DNS parser<br/>OPT/EDNS checks, payload decode"]
    P --> T["server per-client queue<br/>packet + one-packet stash"]
    T --> B["response bundler<br/>max payload fit, TC truncation"]
    B --> R
    R --> C
    C --> U["KCP + Noise + smux<br/>stream relay"]
    U --> E["upstream TCP target"]
    E --> U
    U --> S
```

## What was removed

There was no earlier DNSTT path in this tree, so this is a rewrite against the pinned Go implementation rather than a port. The Go runtime dependencies — KCP-go, smux, Noise and the DNS packet codec — are replaced by direct Rust implementations under `crates/ferrox-app/src/dnstt`; the DNS path uses one packet queue and one responder loop, and the server keeps at most one stashed packet per client instead of an unbounded backlog.

What was not removed: the DNS carrier still copies each tunnel packet into the base32 label buffer and each reply out of its TXT rdata, the KCP queue owns a `Vec<u8>` per packet, and the Noise transport retains its own plaintext/ciphertext buffers per KCP payload. The query path is poll-driven per data packet rather than a kernel UDP tunnel, and the client serializes access to its smux session and stream table behind one mutex. The loopback test in `server.rs` proves the bytes and stream flow end to end, not that these copies are gone; no copy-removal claim is made here.

## Measured

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-connect | UNBLESSED | scripts/count-ops.sh |
| payload-copies-per-record | UNBLESSED | no copy checker yet |
| nanoseconds-per-record | UNBLESSED | .github/workflows/dnstt.yml (bench) |
<!-- counts:end -->

## Time

No CI benchmark has scaled a DNSTT record to a per-record duration, so `nanoseconds-per-record` is `UNBLESSED` and no local duration is quoted. The loopback test (`ferrox-app-dnstt::server::tests::a_dnstt_client_echoes_over_the_tunnel`) proves the stream echo through KCP, Noise, smux and DNS, and the deterministic DNS/Noise tests cover their byte paths; none of those is a timing gate. `.github/workflows/dnstt.yml` carries the official, anonvector and getlantern binary parity pairings on every platform and the client+server bench with speed, CPU, resident-memory and query-economy ratios on Linux; its numbers are recorded only when the workflow runs in CI.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/dnstt/*.rs
- symbols: dnstt, inbound_sockets, SERVED_INBOUNDS, udp_lane_supported, chain_hop_can_dial_through, outbound_refusal, find_outbound_with, dial_dnstt, find_dnstt_outbound
<!-- scope:end -->
