# Engine sniffing

An inbound's `sniffing` block reads the first bytes of a flow before routing and before the outbound dials, so a destination that arrived as an address can become the `Host` or SNI the client itself named. The engine registers one parsed config per listener, inspects TCP through a bounded `peek` and UDP per datagram, and hands the router both a `protocol` and a `domain`. The same result can override the dial target, replace a FakeDNS address with its domain, or leave the original destination in place while still selecting a `protocol` rule.

The carried protocols are xray's five: HTTP/1 (`GET`, `POST`, `HEAD`, `PUT`, `DELETE`, `OPTIONS`, `CONNECT`, with the first `Host` head, IPv6 brackets and an optional port), TLS 1.2/1.3 ClientHello SNI, QUIC Initial SNI for v1, v2 and draft-29, BitTorrent/µTP handshakes, and FakeDNS metadata. `destOverride` accepts `http`, `tls`/`https`/`ssl`, `quic`, `bittorrent`, and `fakedns`/`fakedns+others`; matching is prefix-based, so the `http1`/`http2`/`http3` protocol names a rule may read still match an `http` override. `domainsExcluded` and `ipsExcluded` use the router's own domain and IP matchers, and a blocked override keeps the original address. `metadataOnly` still resolves FakeDNS but reads no payload; `routeOnly` keeps the dial address unless the result is a FakeDNS domain. A loopback outbound applies its own block before the TCP re-inject, so the named inbound receives the sniffed name; its datagram half keeps the named dial's lane, as the reference's loopback handler is TCP-only.

A config that arrives through the protobuf bridge gets the same block: `enabled`, `destOverride`, `metadataOnly` and `routeOnly` decode into the JSON the engine parses.

## Data path

```mermaid
graph TD
    C["inbound sniffing config<br/>register per listener"] --> P["parse: protocols,<br/>domain/IP exclusions"]
    P --> T["TCP: peek up to 32 KiB<br/>HTTP Host, TLS SNI, BitTorrent"]
    P --> U["UDP: one datagram<br/>FakeDNS, BitTorrent/µTP, QUIC SNI"]
    T --> R["router Flow: protocol + domain"]
    U --> R
    R --> D{"override and permitted?"}
    D -->|yes| O["dial the sniffed name<br/>same port"]
    D -->|no| K["dial the address asked for"]
```

## Measured

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | 1228 | scripts/count-ops.sh |
| http-host-and-tls-sni-recognized | 2 | ferrox-app-sniff::tests::reads_http_host_and_tls_sni |
| quic-initial-sni-recognized | 1 | ferrox-app-sniff::tests::reads_a_quic_initial_sni |
| quic-sniff-packet-copies | 0 | ferrox-app-sniff::tests::sniffing_a_quic_initial_leaves_the_datagram_untouched |
| bittorrent-and-utp-recognized | 2 | ferrox-app-sniff::tests::reads_bittorrent_and_utp |
| excluded-targets-kept | 2 | ferrox-app-sniff::tests::exclusions_keep_the_original_destination |
| loopback-sniffed-host-overrides | 1 | ferrox-app-proxy::tests::a_loopback_sniffing_overrides_the_re_inject_destination |
| routed-protocol-selectors | 1 | ferrox-app-router::tests::a_protocol_rule_reads_the_sniffed_protocol |
<!-- counts:end -->

Syscalls: one TCP probe issues `peek` calls on the client until the HTTP head or TLS ClientHello is whole, the 32 KiB buffer fills, or 200 ms pass; UDP adds no syscall beyond the datagram already read. Copies: one QUIC Initial is unmasked and restored in the datagram the lane already holds, never copied; `sniffing_a_quic_initial_leaves_the_datagram_untouched` holds the arrived bytes equal after the sniff, and sniffs the same Initial twice — alone and with 4096 bytes appended past it — to find the same allocation count and byte count both times, so no allocation follows the datagram's length. The probe fills one 32 KiB buffer per worker thread, held across flows, and the detected domain is one `String`; the buffer has a pointer-and-capacity test that separates its reuse from a per-flow allocation, and the `String` has none, so only the buffer is claimed. The worst case the TCP tests do not reach is a header split across `peek` boundaries: the loop re-peeks with the same buffer until the 200 ms deadline, so a slow client delays the dial rather than truncating the name; a full 32 KiB buffer with no match falls through to the original destination.

## Ops

```bash
./scripts/count-ops.sh report \
  sniff::tests::a_warm_probe_costs_the_documented_instructions 'ferrox_app::sniff::Sniffing::inspect'
```

1228 retired instructions for one pre-warmed inspection, reported by `ops.yml` from `scripts/method-ops.txt` rather than gated: the loopback probe's frame has read 1228 and 1231 on the same source, so no exact row is a gate. The test filter is the row's symbol because the default filter never calls the sniffer. The buffer is resized and zeroed before the counted call, so the row prices the peek and the host parse rather than the 32 KiB growth the first call pays — `the_probe_buffer_is_the_worker_threads_not_the_flows` still holds that buffer's base and capacity across two flows, and holds the second inspection at zero zeroed allocations and one allocation.

## Time

**Not measured yet.** Durations in this repository come from CI runners (`bench.yml`, `parity.yml`); no cell isolates a sniffer, and no CI artefact has been read. A local run behind a VPN would measure a tunnel either way.

## What we removed

- **A buffer per protocol.** One 32 KiB `peek` buffer feeds HTTP, TLS and BitTorrent in order, and the parse functions borrow it; QUIC and µTP read the datagram the UDP lane already holds.
- **A copy of every sniffed QUIC datagram.** The Initial's header protection cannot be removed
  without patching the header, so the parse copied the whole packet into a `Vec`, unmasked the
  copy and read the retry from it. The two masked regions are now patched in the datagram itself
  and XORed back before it is left, which is the same two bytes and the packet-number run; the
  copy, its allocation and the second pass over the payload are gone, and the bytes the caller
  forwards are the bytes that arrived. `sniff_quic` takes `&mut`, so the two SOCKS UDP lanes parse
  their destination with `parse_socks_udp_dest_mut` and hand the payload over mutably; the
  immutable parse is the same header split and stays for the lanes that only read.
- **A buffer per flow.** The 32 KiB probe buffer is the worker thread's, resized once and reused by every flow that thread accepts, so a flow no longer allocates or zeroes it; `the_probe_buffer_is_the_worker_threads_not_the_flows` holds its base and capacity across two flows and counts no zeroed bytes on the second. xray keeps the same buffer in `bytespool`, but acquires and releases it around every probe.
- **A second routing lookup for a sniffed name.** The probe returns `protocol` and `domain` together, the router reads both from one `Flow`, and the override is applied to the same plan that selected the outbound.
- **A byte-at-a-time line walk.** The HTTP sniffer found its request line's end, each following line's end and each field-name colon with `iter().position` over the peeked head; all three are now `ferrox_core::foxy::octet_in`, the eight-octet scan the http front's own head walk uses, and the rule that the name ends at the first colon and the line at the first `\n` is unchanged — `reads_http_host_and_tls_sni` and `parses_the_fields_xray_names` hold the fields the walk yields, and `an_attrs_rule_reads_the_head_the_sniffer_read` (in the app's proxy tests) holds that the attributes derived from it still route a sniffed flow.
- **A config rebuild for loopback.** A loopback outbound reuses its parsed `Sniffing` `Arc` on the re-inject; the named inbound's dial is unchanged.

- **A staged copy of every HTTP attribute.** The HTTP head wrote each field into a temporary `Vec`, then cleared the caller's attributes and extended them from the stage; the caller's vector is now the only one written. The host path still returns `None` for an incomplete head, and the caller's attributes are left empty rather than publicly half-filled; `the_http_head_fills_the_callers_attributes` holds the fast path and the old staging to the same host and attribute list. What is **not** removed: the field names and values are still owned `String`s in the caller's vector.
- **A square scan for every duplicate header.** `set_attr` walked every attribute already stored to find a repeated name, so a head with *n* distinct fields retired *n(n+1)/2* name comparisons. A 64-bit first-appearance filter now pushes a fresh name without that walk and only scans a name whose bit is already set, so distinct fields cost one comparison each while a real repeat still finds and overwrites its slot. `the_http_head_fills_the_callers_attributes` holds the filtered path to the old linear scan on the same host and attribute list. What is **not** removed: a repeated name still scans the vector, and a hash collision can add a scan that finds nothing.
- **A per-width QUIC varint loop.** `quic_varint` shifted and ORed one byte at a time; it now reads the 1-, 2-, 4- or 8-octet width as one big-endian word and masks the prefix bits, leaving truncated and invalid widths as `None`. `the_quic_varint_costs_one_read_per_width` holds every width and both short forms against the old loop.
- **A formatted string and a heap `Vec` per HKDF label.** The QUIC key-derivation label was built with `format!("{} hp", ...)` and its siblings, allocating and formatting before the HKDF expansion; the prefix and suffix now fill a 64-octet stack array, and the expansion reads that slice directly. `the_hkdf_label_costs_no_formatted_string` holds every label to the old formatter and heap `Vec`. What is **not** removed: the `Vec` that carries the expanded key.
- **A lowercased copy of every `destOverride` name.** The config parser lowercased each protocol name before matching it; the name is now compared case-insensitively in place, and only an unknown name is lowercased for the error text. `the_dest_override_costs_no_lowercase` holds each spelling to the old parser. What is **not** removed: the one `Vec` that holds the parsed protocol list.
What was **not** removed: the 200 ms wait on a TCP flow that sends nothing recognizable, and the 32 KiB probe buffer a worker thread keeps for its life once it has sniffed one flow, whether or not later flows parse. A plain HTTP forward sets `http/1.1` from its own request head and runs no second sniff over the forwarded origin-form bytes, so its `protocol` selector sees the forward without a content-domain override. The loopback outbound's own sniffing and the named inbound's second routing pass are row 30, not an engine claim.

## Pins

| what | where |
| --- | --- |
| dispatcher sniff, 32 KiB cache, 200 ms deadline, override and `routeOnly` | `upstream/xray-core/app/dispatcher/default.go` |
| protocol order and `ErrNoClue` / `ErrProtoNeedMoreData` | `upstream/xray-core/app/dispatcher/sniffer.go` |
| FakeDNS metadata sniffer | `upstream/xray-core/app/dispatcher/fakednssniffer.go` |
| HTTP `Host`, TLS SNI, QUIC Initial, BitTorrent parsers | `upstream/xray-core/common/protocol/{http,tls,quic,bittorrent}/` |
| `protocol` routing selector | `upstream/xray-core/app/router/config.go` |

## CI scope

What a change here owes, read by `scripts/ci-scope.py`; see [`docs/ci-scope.md`](../ci-scope.md).

<!-- scope:begin -->
- paths: crates/ferrox-app/src/sniff.rs
- symbols: sniff_lane, inbound_sniffing, register_inbound_sniffing, serve_socks_udp_sniffed
- go: ./app/dispatcher/..., ./common/protocol/http/..., ./common/protocol/tls/..., ./common/protocol/quic/..., ./common/protocol/bittorrent/...
<!-- scope:end -->
