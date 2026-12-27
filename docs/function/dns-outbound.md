# The DNS outbound

Row 33: a `dns` outbound answers DNS questions the way the reference's `proxy/dns` does. One flow opens a SOCKS CONNECT or a SOCKS association with the `dns` tag, and the lane behind it reads framed questions, decides each one against the rules, and answers from the resolver or relays the question out.

## Data path

```mermaid
graph TD
    C["client: SOCKS CONNECT / association"] --> G["the tag picks the DNS lane"]
    G --> D["decide: rules first,<br/>then the inline resolve"]
    D --> H["hijack / reject:<br/>the answer, written framed"]
    D --> F["forward:<br/>the question out, the answer back"]
    H --> C
    F --> C
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | 53416368 | scripts/count-ops.sh |
| syscalls-per-forwarded-question | UNBLESSED | scripts/count-ops.sh |
| user-space-copies-per-forwarded-question | UNBLESSED | no copy checker yet |
| seconds-per-forwarded-question | UNBLESSED | CI bench.yml (no cell yet) |
| answer-cases-replayed | 21 | ferrox-core-dns::tests::the_answer_is_the_bytes_the_pinned_go_writes |
| parse-refusals-replayed | 8 | ferrox-core-dns::tests::the_parse_refuses_what_the_reference_refuses |
| pointer-hop-cap | 10 | ferrox-core-dns::tests::the_pointer_loop_refuses_at_the_cap |
| maximum-name-bytes | 254 | ferrox-core-dns::tests::the_name_bound_matches_the_reference |
| allocations-per-forwarded-question | 0 | ferrox-core-dns::tests::a_forwarded_question_is_decided_without_an_allocation |
| allocations-per-hijacked-question | 1 | ferrox-core-dns::tests::a_hijacked_question_opens_only_its_answer |
| name-folds-per-rule-list | 1 | ferrox-core-dns::tests::a_mixed_case_name_is_folded_once_for_the_rule_list |
| name-folds-per-lowercase-rule-list | 0 | ferrox-core-dns::tests::a_lowercase_name_matches_the_rule_list_without_a_fold |
| allocations-per-literal-lookup | 2 | ferrox-app-proxy::dns_lane_tests::a_literal_lookup_answers_without_a_socket_addr_buffer |
| allocations-per-cached-lookup | 2 | ferrox-app-proxy::dns_lane_tests::a_cached_lookup_answers_without_a_copy_of_the_cache |
| allocations-per-eight-stream-messages | 1 | ferrox-app-proxy::dns_lane_tests::the_stream_lane_reads_every_message_into_one_buffer |
| stream-answer-bytes-per-query | 38 | ferrox-app-proxy::dns_lane_tests::the_dns_stream_lane_relays_a_direct_query_byte_for_byte |
| datagram-query-bytes-per-datagram | 43 | ferrox-app-proxy::dns_lane_tests::the_dns_datagram_lane_relays_a_direct_datagram_byte_for_byte |
| datagram-answer-bytes-per-datagram | 58 | ferrox-app-proxy::dns_lane_tests::the_dns_datagram_lane_relays_a_direct_datagram_byte_for_byte |
<!-- counts:end -->

2 hot-path quantities gated at exactly 0; 3 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `dns-outbound` (protocol, implemented): both lanes: TCP-framed and UDP-raw; rules direct/drop/return/hijack, rewriteNetwork/rewriteAddress/rewritePort with the legacy aliases, A/AAAA hijack from the resolver; the resolver itself is engine-dns.

## Security, stability and explainability improvements

- Zero on the measured path: `allocations-per-forwarded-question` = 0 (checker: `ferrox-core-dns::tests::a_forwarded_question_is_decided_without_an_allocation`).
- Bounded: `pointer-hop-cap` = 10 (checker: `ferrox-core-dns::tests::the_pointer_loop_refuses_at_the_cap`).

## Post-quantum (and when RSA is solved)

No public-key handshake and no certificates: authentication and confidentiality are symmetric, so Shor changes nothing here; Grover only halves the effective strength of the AEAD/HMAC keys. When RSA falls, nothing here needs replacement — the carrier/TLS layer migrates underneath it.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `allocations-per-forwarded-question` = 0. The pinned comparisons and current timing cells live in [`docs/benchmarks/matrix.md`](../benchmarks/matrix.md); no DNS cell is timed locally (see Time).

## The lanes



The stream lane rides `serve_connect` after the refuse gate: one connection, framed questions each carrying their own two-byte length, answers framed by `write_all_parts` from the question's own buffers — the header and body leave in one loop and no third buffer exists. A lane end is the upstream's idle read, the reference's 300-second `ConnectionIdle` read, and a reply the lane cannot read whole (the length prefix over the maximum, the read ending early) ends the lane with the connection.

The datagram lane is `serve_socks_udp`'s shape: one association, one lane per client address keyed by the rewritten destination, the first datagram the payload that opens the lane, and the answers written back from the client-named destination. An upstream that has not dialled when the first datagram arrives dials it there, and the handoff parks the answer thread on the dial instead of polling.


## The probe's frames



The probe runs four valid queries and one malformed query 4096 times against `return` and `direct` rules. The frames it calls — `parse_query`, the rule walk with its one fold, `resolve_step`, `ip_answer` and `reject` — are measured beside it under the same filter, so the row is a sum of measured parts and a change to one frame is visible as its own number.


## What we removed



- **A copy of the resolver's address vector on every cache hit.** `cached_lookup` cloned the cached `Vec<SocketAddr>` and the answer was built from the clone; the entry now holds an `Arc<[SocketAddr]>`, so a hit is one refcount and the answer's own buffers are the only allocations, gated by `a_cached_lookup_answers_without_a_copy_of_the_cache` (`allocations-per-cached-lookup 2` — the record list and its one address). The entry and the first answer share the same address bytes, which the decision copies out of as before.
- **A second parse and a `Vec<SocketAddr>` for every literal name.** `dns_lookup` parsed the literal, discarded the address, and asked `to_socket_addrs` to parse it again into a vector it copied out of; the parsed address is now the answer, one allocation less (`allocations-per-literal-lookup 2`).
- **A heap buffer for every question, and one for every domain rule it matched.** `parse_query` built the name in a `Vec::with_capacity(NAME_MAX)` — a 254-byte allocation per message — and `Rule::applies` lowercased that name into a `String` per domain rule the question reached, a second allocation on the common forwarded path. The name now rides the `Question` (the `NAME_MAX` bytes the widest parse accepts, inline) and one fold per question lands in a stack buffer — a name already lowercase is borrowed, not copied — so `decide` opens nothing for a question it forwards: `allocations-per-forwarded-question 0` is gated by `a_forwarded_question_is_decided_without_an_allocation`, which drives a mixed-case name through a full-match domain rule under the counting allocator, and `allocations-per-hijacked-question 1` by `a_hijacked_question_opens_only_its_answer`, which holds the returned answer as the only buffer a type-A hijack opens. The resolver's record list is handed to `ip_answer` as it stands instead of being collected into a `Vec<&[u8]>`, one allocation the answered path no longer pays. The bytes are unchanged: the replay against the pinned handler (`answer-cases-replayed`) still matches octet for octet, because the parse stores the same name bytes and `pack_name` writes them the same way. What is **not** removed: the resolver's own `rdata` vectors, one per address, which the decision receives rather than opens.
- **A fold of the same name for every domain rule the question reached.** `Rule::applies` copied and lowercased the question's name inside each domain rule's test, so a rule list paid one stack fold per rule. The fold is now computed once per question — and a name already lowercase is borrowed rather than copied — so three domain rules cost one fold, gated by `name-folds-per-rule-list 1` and `name-folds-per-lowercase-rule-list 0`. The matcher sees the same bytes either way, so the replay is unchanged.
- **A heap buffer for every message the stream lane reads.** `read_dns_source` opened a `Vec` per framed question and handed it to the decision; it now reads the frame into the buffer the lane owns, so eight messages cost one buffer, gated by `the_stream_lane_reads_every_message_into_one_buffer` (`allocations-per-eight-stream-messages 1`), which also holds that buffer's base pointer and capacity steady across them. The room is initialised before each read, and only a tail a prior frame did not fill is zeroed, so a message never lands in spare capacity. The message bytes are the frame's own either way.
- **A message-sized string for every answer owner, and a growing answer list.** `read_wire_name` reserved a `String` at the message length and appended each label, and `parse_answer`/`reachable_owners` grew their record list from empty, so a header's answer count reached four, eight, sixteen and so on through reallocations. The name is now joined in a `NAME_MAX` stack buffer and handed to one `String`, while both record lists reserve the declared count bounded by the bytes left in the message (`remaining / 11`, the smallest possible record). `reachable_owners` also sizes its CNAME index by the CNAME count it reads. `ip_answer` computes its exact capacity from the packed name length and a record prefix built once, `build_query` does the same for its header, question and OPT record without asking `rdata_len` twice, and `reject` sizes its one buffer exactly. The bytes are unchanged: the `scripts/dns-proof.py` proof drives 23 base/head release rows over single, batch, compressed, root and uppercase inputs for six alternating repeats and requires the same checksum and no increase in allocations or allocation bytes; time, CPU, ops/s, RSS and HWM are reported beside the bytes rather than speed-gated.

- **A clone of every reachable owner and a `Vec` of indices per CNAME owner.** `reachable_owners` cloned each owner string into the reachable set, and its CNAME index allocated a `Vec<usize>` for every owner with a CNAME. That change made the reachable set take the owner string and replaced the per-owner vectors with one `HashMap<&str, usize>` plus one `next` `Vec` over all answer records. The `dns-proof.py` rows `reachable_cname_chain32`, `reachable_unrelated8`, `reachable_unrelated16` and `reachable_unrelated32` compare head with base for byte-identical output and no allocation increase. What is **not** removed: the answer record list, the owner `String`s and the reachable set's strings, and the response parse.
- **A pending-owner queue and CNAME target strings when no CNAME is reachable.** A query whose owner has no CNAME now enters the reachable set and returns before the pending `Vec` is opened, while reachable CNAME targets are read into the existing stack buffer, lowercased there, and allocated only when they are new and queued. The `dns-proof` rows `reachable_a_only64`, `reachable_unrelated8`, `reachable_unrelated16`, `reachable_unrelated32` and `reachable_cname_self_loop` compare head with base for byte-identical output and no allocation increase; non-reachable targets, the owner strings and the CNAME index are still allocated as before.


## Time

Nothing here is timed by a local run — every dial through this outbound is a connection a contributor's tunnel would measure. Neither `bench.yml` nor `parity.yml` has a DNS cell, so this page carries no duration number and does not quote one; the measured cost is the ops probe below. The lane's own waits are the reference's: the upstream read that ends a lane is its idle timeout, and nothing in the decision path spins between a question and its answer.

<!-- scope:begin -->
- paths: -
- symbols: find_dns_outbound, build_dns_outbound, decode_dns_rules, decode_dns_rule, decode_dns_legacy, decode_dns_network, serve_dns_tcp, serve_dns_udp, dns_lookup, dial_dns, read_dns_source, answer_handle, reachable_owners, read_wire_name, read_wire_name_into, write_dns_frame, send_dns_query, dns_lane_tests, the_decide_probe_costs_the_parse_rules_and_answer_and_nothing_else
- go: ./proxy/dns/..., ./features/dns/...
<!-- scope:end -->
