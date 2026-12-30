# DNSTT

A `protocol: dnstt` outbound carries streams over DNS queries and TXT replies, the way bamsoftware's DNSTT does: a KCP session for reliability, a Noise NK handshake for authentication and encryption, smux v2 for streams, and DNS framing underneath.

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

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| query-encode-instructions | 84928 | ferrox_app::dnstt::dns::write_query |
| syscalls-per-connect | UNBLESSED | scripts/count-ops.sh |
| payload-copies-per-record | UNBLESSED | no copy checker yet |
| nanoseconds-per-record | UNBLESSED | .github/workflows/dnstt.yml (bench) |
<!-- counts:end -->

4 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `dnstt` (obfuscation, implemented): protocol: dnstt outbound and server inbound over DNS TXT queries: KCP, Noise NK, smux v2, per-client queues, official query validation and response bundling.

## Security, stability and explainability improvements

- Counts above are the stability gate: every bound the wire carries is a checked row, and unmeasured quantities stay `UNBLESSED` instead of being quoted.

## Post-quantum (and when RSA is solved)

The handshake is X25519-based (Noise/SSH/REALITY shapes): ephemeral and static ECDH fall to Shor, so recorded handshakes become forgeable and static-key authentication spoofable once a cryptographically relevant quantum computer exists. Symmetric AEAD/HMAC session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the handshake; the record layer above it does not change.

## Are we faster than pinned projects?

Not yet priced against a pinned comparator in CI; the counts above are the gate, and unmeasured cells stay `UNBLESSED`.

## What was removed



There was no earlier DNSTT path in this tree, so this is a rewrite against the pinned Go implementation rather than a port. The Go runtime dependencies — KCP-go, smux, Noise and the DNS packet codec — are replaced by direct Rust implementations under `crates/ferrox-app/src/dnstt`; the DNS path uses one packet queue and one responder loop, and the server keeps at most one stashed packet per client instead of an unbounded backlog.

The query hot path decodes base32 through fixed lookup tables and encodes each ten-bit pair through a precomputed two-byte table, writing the eight characters of a five-byte quantum as four stores instead of eight alphabet shifts and lookups; CI's ops probe prices `write_query` at 84928 instructions against 115584 before the pair table. It writes the labels and DNS header into the caller's buffer instead of staging a per-query `Vec`, and draws padding from one ChaCha20 stream seeded per send loop instead of a system-entropy call per query; `query_wire_matches_message_builder` checks the bytes, `a_query_is_written_into_the_callers_buffer` asserts the returned slice lies in that buffer and its capacity does not move, and `query_rng_matches_a_continuous_chacha20_stream` pins the stream across a block boundary. Server queries decode into one scratch buffer and replies are written into one retained wire buffer, while the client borrows a single TXT answer chunk and uses its scratch only for multi-chunk or legacy replies; `server_query_and_reply_buffers_stay_fixed_across_repeats` holds the server decode scratch and reply wire capacity steady across repeated queries, and `a_single_txt_chunk_is_borrowed_and_a_larger_reply_reuses_the_scratch` pins the borrowed base inside the DNS response and holds the scratch capacity steady. When the answer name uses the standard pointer back to the question, the response parser reuses the question labels instead of walking the name twice; `fast_query_and_response_match_wire` checks the byte path and `the_response_borrow_probe_costs_the_parse_and_nothing_else` measures it, and the pointer path now checks the zone suffix directly instead of filling an answer-label array first. KCP queues pop their fronts in one pass instead of counting and draining ranges, the packet header is assembled in a stack array before one append, and an idle flush leaves its output vector unallocated; `the_kcp_queue_front_drain_probes_agree` compares old and new drains, `the_kcp_flush_queue_probe_costs_the_queue_drain`, `the_kcp_budget_flush_probe_costs_the_queue_drain`, `the_kcp_recv_queue_probe_costs_the_queue_drain`, `the_kcp_parse_una_probe_costs_the_buffer_drain`, `the_kcp_header_encode_probe_costs_the_header` and `the_kcp_idle_flush_probe_costs_no_work` price them, and `an_idle_flush_allocates_nothing` gates the zero allocation. What was not removed there: queued segments still own payload vectors recycled through the eight-buffer pool, a non-idle flush still allocates one output vector per packet, and a parsed UNA still returns its drained payloads to the pool. KCP's `read_some` reuses its leftover buffer for small caller reads, and an eight-buffer pool recycles segment payloads on send, acknowledgement drain, receive drain and rejected input; `read_some_reuses_the_leftover_buffer` and `data_pool_reuses_segment_buffers_in_both_directions` pin the pointers and capacities. Noise keeps its ciphertext, pending plaintext and encrypted frame buffers on the stream instead of allocating and zero-filling them per message or chunk, and smux keeps one outbound frame buffer behind its write lock; `the_transport_reuses_its_message_and_frame_buffers` and `a_frame_reuses_the_write_buffer` assert those pointers and capacities stay fixed across repeated messages.


## Time

No CI benchmark has scaled a DNSTT record to a per-record duration, so `nanoseconds-per-record` is `UNBLESSED` and no local duration is quoted. The loopback test (`ferrox-app-dnstt::server::tests::a_dnstt_client_echoes_over_the_tunnel`) proves the stream echo through KCP, Noise, smux and DNS, and the deterministic DNS/Noise tests cover their byte paths; none of those is a timing gate. `.github/workflows/dnstt.yml` carries the official, anonvector and getlantern binary parity pairings on every platform and the client+server bench with speed, CPU, resident-memory and query-economy ratios on Linux; its numbers are recorded only when the workflow runs in CI.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/dnstt/*.rs
- symbols: dnstt, inbound_sockets, SERVED_INBOUNDS, udp_lane_supported, chain_hop_can_dial_through, outbound_refusal, find_outbound_with, dial_dnstt, find_dnstt_outbound
<!-- scope:end -->
