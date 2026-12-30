# Trojan over TCP

Trojan is a header and then nothing, which makes it the cheapest method in the matrix to relay and the easiest to get subtly wrong.

## Data path

```mermaid
graph TD
    C["client: hex of sha224(password)"] --> H1["56 bytes, then CRLF"]
    H1 --> H2["command: 1 byte"]
    H2 --> H3["address and port"]
    H3 --> H4["CRLF"]
    H4 --> H5["one write_all"]
    H5 --> W(("wire"))
    W --> S["server: read 56 bytes,<br/>compare in constant time"]
    S --> S2["skip CRLF, read command, address, port, CRLF"]
    S2 --> S3["connect, then relay:<br/>0 framing bytes added"]
    S3 --> U["UDP association: SOCKS address,<br/>2-byte length, CRLF, payload"]
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | 1285 | scripts/count-ops.sh |
| syscalls-per-handshake | UNBLESSED | scripts/count-ops.sh |
| trojan-tls-raw-down-8-ubuntu-x86-64-mib-per-second | 2814.1 | CI benchmark-matrix.yml trojan-tls-raw-down-8 |
| password-bytes-on-the-wire | 56 | ferrox-app-proxy::tests::trojan_key_is_sha224_hex |
| framing-bytes-added-after-the-header | 0 | ferrox-app-proxy::tests::trojan_relay_round_trips_and_refuses_strangers |
| udp-length-prefix-bytes-per-datagram | 2 | ferrox-app-proxy::tests::trojan_udp_frames_carry |
| udp-carriers-holding-an-association | 7 | ferrox-app-proxy::tests::a_trojan_udp_association_crosses_every_carrier |
| reality-tcp-carriers-holding-an-echo | 6 | ferrox-app-proxy::tests::a_trojan_reality_inbound_answers_every_tcp_carrier |
| reality-kcp-pairs-holding-an-echo | 1 | ferrox-app-proxy::tests::a_trojan_reality_kcp_inbound_answers_the_session |
| mux-tcp-carriers-holding-a-stream | 21 | ferrox-app-proxy::tests::a_trojan_mux_carries_a_tcp_stream_over_every_carrier |
| mux-udp-carriers-holding-an-association | 4 | ferrox-app-proxy::tests::a_trojan_mux_carries_a_udp_association_over_raw_and_reality |
| header-reads-numeric-address | 2 | ferrox-app-proxy::tests::the_trojan_header_costs_two_reads_not_seven |
| header-reads-domain-address | 3 | ferrox-app-proxy::tests::the_trojan_header_costs_two_reads_not_seven |
| header-bytes-copied-out-of-the-buffer | 0 | ferrox-app-proxy::tests::the_trojan_header_costs_two_reads_not_seven |
| key-bytes-compared-early-exit | 0 | ferrox-app-proxy::tests::the_key_compare_reads_every_byte |
| numeric-domain-header-allocations | 0 | ferrox-app-proxy::tests::the_trojan_numeric_domain_header_allocates_nothing |
| header-into-instructions | 5083624 | ferrox-core-trojan::tests::header_new |
| header-vector-instructions | 5927784 | ferrox-core-trojan::tests::header_vec_new |
<!-- counts:end -->

4 hot-path quantities gated at exactly 0; 1 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `trojan` (protocol, implemented): 56-byte SHA-224 key, commands 1/3, TCP+UDP.

## Security, stability and explainability improvements

- Zero on the measured path: `numeric-domain-header-allocations` = 0 (checker: `ferrox-app-proxy::tests::the_trojan_numeric_domain_header_allocates_nothing`).
- Unsupported shapes are refused by name at startup, never silently downgraded.

## Post-quantum (and when RSA is solved)

No public-key handshake and no certificates: authentication and confidentiality are symmetric, so Shor changes nothing here; Grover only halves the effective strength of the AEAD/HMAC keys. When RSA falls, nothing here needs replacement — the carrier/TLS layer migrates underneath it.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `numeric-domain-header-allocations` = 0.

## What we removed



- **Seven header reads down to two, and eight down to three for a domain.** The header is `56 + 2 + 1 + addr + port + 2` bytes. The old `decode_trojan_request` read it a field at a time: `read_exact` for the 56 key bytes, then CRLF, then the command, then `read_socks_addr`, which is another `read_exact` for `atyp` and one each for the address, the port and the closing CRLF. `decode_trojan_request` now fills one stack buffer through a cursor and parses it in place, so a numeric address costs two reads and a domain three — the domain cannot do better in two because its length byte has to arrive before the name's extent is known. `the_trojan_header_costs_two_reads_not_seven` drives all three address forms over a fixed byte source and counts the reads exactly.
- **A key compare that returned on the first wrong byte, then walked it a byte at a time.** `got != *key` short-circuits, so the time it took said how much of the key was right. `key_agrees` folds the 56 bytes as seven `u64` words into one accumulator — seven XOR/OR pairs instead of fifty-six byte folds, every byte still read — and refuses a short read outright. `the_key_compare_reads_every_byte` is the gate.
- **An MD5 or SHA-1 chain per connection.** The password arrives as its SHA-224 hex, so there is nothing to derive: 56 bytes on the wire, 56 bytes compared. Contrast Shadowsocks, where the MD5 chain and HKDF are real work and are named in [that page](shadowsocks.md).
- **The `host:port` `String` a domain header serialised for the resolver.** `resolve_endpoint` did `format!("{host}:{port}").to_socket_addrs()`: it built one owned `String` and the `str` form then re-scanned it for the last `:` to split host and port back apart. The `(&str, u16)` tuple hands the resolver both as separate arguments — no serialisation, no `String`, no port re-scan — and a bracketless IPv6 host is no longer mangled by that split. The tuple still carries a real name to the resolver; see the literal arm below for the numeric form.

- **A zero-filled header vector and a second target parse.** `encode_header` sized itself through `header_len` and then called `encode_into`, which parsed `Addr::of` again and wrote every field through a bounds-checked slice; it allocated the vector zeroed. Both encoders now parse the target once and write the key, command, family, address, port and closing CRLF straight at the destination pointer into the one asserted or reserved window, with no zero fill and no per-field bounds checks. `the_trojan_header_writes_into_one_window` compares the old and new bytes and lengths across both commands, empty, short, IPv4, IPv6, domain and oversized names and boundary ports, and holds the caller buffer's base pointer steady; `the_trojan_header_parses_its_target_once` counts one parse for the vector and slice paths, priced in `scripts/method-ops.txt` as the matching `header_old`/`header_new` and `header_vec_old`/`header_vec_new` pairs.
- **The UTF-8 check and generic address parser a numeric domain paid for.** The domain form's bytes are already a slice, but the parser turned them into `&str` and then asked `IpAddr::from_str` to try IPv4 and IPv6 before `resolve_name`'s own literal arm. A byte-level IPv4 reader now consumes the same digits with the same leading-zero and three-digit rules, so a numeric host never crosses into UTF-8 validation or the generic parser. `the_trojan_ipv4_reader_matches_the_standard_parser` holds a table of valid and malformed literals against `Ipv4Addr::from_str`; the reads, wire bytes and resolver path for a real name are unchanged.


## Time

`benchmark-matrix.yml` prices the `trojan-tls-raw-down-8` cell (download, 8 connections, 16 384 × 65 536 B, standard tier) against `xray-core` and `zray-core` across runners; per-run throughput, CPU and RSS medians live in the [benchmark matrix](../benchmarks/matrix.md). Each cell is one runner's own median, and no ratio is taken across two runners.

<!-- scope:begin -->
- paths: -
- symbols: trojan
- scenarios: trojan-raw, trojan-tls, trojan-quic
- go: ./proxy/trojan/...
<!-- scope:end -->
