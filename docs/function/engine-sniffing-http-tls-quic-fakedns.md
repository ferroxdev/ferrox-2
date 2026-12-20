# Engine sniffing

An inbound's `sniffing` block reads the first bytes of a flow before routing and before the outbound dials, so a destination that arrived as an address can become the `Host` or SNI the client itself named. The engine registers one parsed config per listener, inspects TCP through a bounded `peek` and UDP per datagram, and hands the router both a `protocol` and a `domain`.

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

## Counts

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

1 hot-path quantities gated at exactly 0.

## Why we're a superset

Ledger row `engine-sniffing-http-tls-quic-fakedns` (engine, implemented): http/1, tls, quic, fakedns and bittorrent sniffers on TCP and UDP, exclusions, metadataOnly/routeOnly, protocol selectors, the loopback outbound's own sniffing and the named inbound's second routing pass (row 39)

## Security, stability and explainability improvements

- Zero on the measured path: `quic-sniff-packet-copies` = 0 (checker: `ferrox-app-sniff::tests::sniffing_a_quic_initial_leaves_the_datagram_untouched`).

## Post-quantum (and when RSA is solved)

No public-key handshake and no certificates: authentication and confidentiality are symmetric, so Shor changes nothing here; Grover only halves the effective strength of the AEAD/HMAC keys. When RSA falls, nothing in this method needs replacement — the carrier/TLS layer migrates underneath it.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `quic-sniff-packet-copies` = 0. CI-priced ratios on record: 3.09, 3.52 (see Time).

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
- **A per-width QUIC varint loop.** `quic_varint` shifted and ORed one byte at a time; it now reads the 1-, 2-, 4- or 8-octet width as one big-endian word and masks the prefix bits, leaving truncated and invalid widths as `None`. `the_quic_varint_costs_one_read_per_width` holds every width and both short forms against the old loop; the CI `ops.yml` artefact prices the new read at 309 Ir against 954 (3.09x).
- **A lowercased copy of every `destOverride` name.** The config parser lowercased each protocol name before matching it; the name is now compared case-insensitively in place, and only an unknown name is lowercased for the error text. `the_dest_override_costs_no_lowercase` holds each spelling to the old parser; the CI `ops.yml` artefact prices the in-place compare at 3 651 Ir against 12 851 for the lowercase copy (3.52x). What is **not** removed: the one `Vec` that holds the parsed protocol list.
What was **not** removed: the 200 ms wait on a TCP flow that sends nothing recognizable, and the 32 KiB probe buffer a worker thread keeps for its life once it has sniffed one flow, whether or not later flows parse. A plain HTTP forward sets `http/1.1` from its own request head and runs no second sniff over the forwarded origin-form bytes, so its `protocol` selector sees the forward without a content-domain override. The loopback outbound's own sniffing and the named inbound's second routing pass are row 39, not an engine claim.

## Time

**Not measured yet.** Durations in this repository come from CI runners (`bench.yml`, `parity.yml`); no cell isolates a sniffer, and no CI artefact has been read. A local run behind a VPN would measure a tunnel either way.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/sniff.rs
- symbols: sniff_lane, inbound_sniffing, register_inbound_sniffing, serve_socks_udp_sniffed
- go: ./app/dispatcher/..., ./common/protocol/http/..., ./common/protocol/tls/..., ./common/protocol/quic/..., ./common/protocol/bittorrent/...
<!-- scope:end -->
