# The WireGuard tunnel, both roles

Row 101: a `wireguard` handler carries IP packets over UDP. The outbound dials the peer's endpoint, raises a handshake on the first flow, and puts every inner packet through the tunnel; the inbound answers an initiation, routes the decrypted packet by the peer's allowed IPs, and hands a TCP flow to the tree's outbound or a datagram flow to the tree's lane. Both roles carry IPv4 and IPv6 TCP and UDP, and answer an ICMP echo to the device's own address at both families.

## Data path

```mermaid
graph TD
    A["client app: SOCKS / HTTP / dokodemo / tun"] --> B["serve_connect / serve_udp_lane"]
    B --> C["WireGuardOut: name → remoteDNS query through the tunnel<br/>(UDP, TCP on truncation); TCP races up to eight peer-routed answers in configured address families, while UDP sends inner datagrams directly"]
    C --> K{"kernel mode?"}
    K -->|yes, Linux| L["marked TCP / UDP socket<br/>private table + fwmark and iif rules"]
    L --> M["kernel wireguard link:<br/>address, MTU, key, peers"]
    K -->|no / fallback| N["smoltcp client: connect the destination"]
    N --> D["inner IP packet (server TCP up to 65 KiB)"]
    D --> D2{"wider than the configured MTU?"}
    D2 -->|no| E
    D2 -->|"yes: IP fragments"| E["Tunnel::send_prefixed: trigger a handshake when needed; queue data until a session is ready<br/>seal transport records in the caller's buffer using the reserved 16-byte header"]
    E --> F["UDP socket to the peer's endpoint<br/>(Linux x86_64: same-size records coalesced with UDP_SEGMENT)"]
    M --> F
    F --> G["server: Tunnel::receive, allowed-IP check"]
    G --> H["TCP: ServerStack, any_ip listener,<br/>SYN MSS kept, 65 KiB segments,<br/>handoff to serve_device_flow"]
    H --> H2["fragment to the configured MTU"]
    H2 --> E
    G --> I["UDP: lane keyed by peer + source + target,<br/>serve_udp_lane, reply wrapped as inner UDP"]
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-transport-record | UNBLESSED | scripts/count-ops.sh |
| wireguard-raw-down-8-client-ubuntu-arm-mib-per-second | 220 | CI benchmark-matrix.yml |
| seconds-per-relayed-megabyte | 0.0045 | CI benchmark-matrix.yml (220 MiB/s down-8) |
| route-scan-instructions | 68609 | scripts/count-ops.sh |
| route-table-instructions | 585 | scripts/count-ops.sh |
| transport-header-bytes | 16 | ferrox-core-wireguard::tests::the_reference_message_sizes |
| initiation-bytes | 148 | ferrox-core-wireguard::tests::the_reference_message_sizes |
| response-bytes | 92 | ferrox-core-wireguard::tests::the_reference_message_sizes |
| default-mtu | 1420 | ferrox-app-wireguard::tests::the_defaults_are_the_reference_ones |
| inner-mtu-bytes | 65535 | ferrox-app-wg-stack::tests::a_client_cannot_narrow_the_server_mtu |
| tunnel-fragment-bytes | 1344 | ferrox-app-wg-stack::tests::a_large_inner_packet_fragments_to_the_tunnel_and_reassembles |
| wireguard-fragment-bytes | 1420 | ferrox-app-wg-stack::tests::the_fragment_limit_follows_the_carrier |
| reassembly-set-cap | 1024 | ferrox-app-wg-stack::tests::a_flood_of_first_fragments_is_bounded_by_count |
| reassembly-peer-set-cap | 64 | ferrox-app-wg-stack::tests::one_peers_fragments_do_not_evict_anothers |
| reassembly-peer-byte-cap | 524288 | ferrox-app-wg-stack::tests::a_peer_cannot_take_the_whole_reassembly_byte_budget |
| reassembly-range-cap | 256 | ferrox-app-wg-stack::tests::range_metadata_is_bounded |
| range-merge-allocations | 0 | ferrox-app-wg-stack::tests::merging_fragment_ranges_reuses_the_list |
| reassembly-clock-reads-per-fragment | 1 | ferrox-app-wg-stack::tests::a_fragment_stream_reads_one_clock_per_fragment |
| idle-turn-clock-reads | 0 | ferrox-app-wg-stack::tests::an_idle_turn_reads_no_clock |
| timeout-walks-per-unexpired-fragment | 0 | ferrox-app-wg-stack::tests::an_unexpired_fragment_does_not_walk_the_sets |
| reassembly-byte-cap | 8388608 | ferrox-app-wg-stack::tests::a_growing_set_cannot_exceed_the_reassembly_byte_cap |
| large-segment-fragments | 4 | ferrox-app-wg-stack::tests::a_large_inner_packet_fragments_to_the_tunnel_and_reassembles |
| ipv4-fragment-round-trips | 1 | ferrox-app-wg-stack::tests::a_large_inner_packet_fragments_to_the_tunnel_and_reassembles |
| download-bytes-reassembled | 16384 | ferrox-app-wg-stack::tests::a_server_download_leaves_as_fragments_the_client_reassembles |
| ipv6-fragment-round-trips | 1 | ferrox-app-wg-stack::tests::an_ipv6_packet_fragments_and_reassembles_without_its_fragment_header |
| ipv6-first-fragment-buffer-reused | 1 | ferrox-app-wg-stack::tests::an_ipv6_fragmented_packet_keeps_its_first_buffer |
| syn-conservative-mss-bytes | 1380 | ferrox-app-wg-stack::tests::the_client_keeps_the_tunnel_mss_without_large_segments |
| syn-advertised-mss-bytes | 65495 | ferrox-app-wg-stack::tests::the_client_advertises_the_inner_mss |
| syn-ack-advertised-mss-bytes | 1380 | ferrox-app-wg-stack::tests::the_server_keeps_the_syn_mss_and_lowers_its_answer |
| tcp-bytes-echoed | 9 | ferrox-app-wg::tests::a_tcp_flow_crosses_the_tunnel_to_a_freedom_dial |
| client-datagram-bytes-echoed | 6 | ferrox-app-wg-stack::tests::a_client_datagram_lane_frames_and_unframes |
| server-datagram-bytes-echoed | 2 | ferrox-app-wg-stack::tests::a_server_datagram_lane_echoes_through_freedom |
| echo-answers-on-the-client | 2 | ferrox-app-wg-stack::tests::an_echo_to_the_devices_own_address_is_answered_on_the_tunnel |
| echo-answers-on-the-server | 1 | ferrox-app-wg-stack::tests::a_server_answers_an_echo_to_its_own_address |
| prefixed-record-allocations | 0 | ferrox-core-wireguard::tests::a_prefixed_record_reuses_the_stack_headroom |
| prefixed-record-zeroed-bytes | 0 | ferrox-core-wireguard::tests::a_prefixed_record_reuses_the_stack_headroom |
| received-record-copies | 0 | ferrox-core-wireguard::tests::an_owned_transport_record_keeps_the_received_allocation |
| kernel-rule-priority | 32765 | ferrox-app-wg-kernel::tests::the_rule_marks_the_table |
| kernel-iif-priority | 32764 | ferrox-app-wg-kernel::tests::the_iif_rule_keeps_the_reverse_path_inside_the_tunnel |
| routed-destination-list-allocations | 1 | ferrox-app-wg::tests::a_routed_destination_costs_one_list_and_a_cached_name_no_copy |
| cached-name-lookup-allocations | 0 | ferrox-app-wg::tests::a_routed_destination_costs_one_list_and_a_cached_name_no_copy |
| routed-lane-target-allocations | 0 | ferrox-app-wg-stack::tests::a_datagrams_targets_never_reach_the_allocator |
| routed-lane-targets-kept-in-answer-order | 2 | ferrox-app-wg-stack::tests::a_datagrams_targets_never_reach_the_allocator |
| routed-lane-datagram-copies-per-datagram | 0 | ferrox-app-wg::tests::a_routed_datagram_reaches_its_lane_in_the_readers_buffer |
| stack-reply-copies-per-datagram | 0 | ferrox-app-wg-stack::tests::a_reply_datagram_reaches_its_lane_in_the_readers_buffer |
| receiver-lookups-per-transport-packet | 1 | ferrox-app-wg::tests::a_learned_receiver_reaches_its_peer_without_a_walk |
| stale-receiver-hint-answers | 0 | ferrox-app-wg::tests::a_learned_receiver_reaches_its_peer_without_a_walk |
| cookie-compare-instructions | 3227 | ferrox-core-wireguard-transport::math_order14_ct_cost::ct_fast |
| mac1-compare-instructions | 2844 | ferrox-core-wireguard-handshake::math_order14_ct_cost::ct_fast |
| shared-secret-zero-check-instructions | 2256 | ferrox-core-wireguard-handshake::math_order14_zero_cost::zero_fast |
<!-- counts:end -->

11 hot-path quantities gated at exactly 0; 2 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `wireguard` (protocol, partial): both roles over one smoltcp 0.14 stack, no kernel TUN; reserved bytes, longest-prefix routing, IPv4/IPv6 TCP and UDP, reference defaults; remoteDNS queries through the tunnel; no cookie reply.

## Security, stability and explainability improvements

- Zero on the measured path: `range-merge-allocations` = 0 (checker: `ferrox-app-wg-stack::tests::merging_fragment_ranges_reuses_the_list`).
- Zero on the measured path: `prefixed-record-allocations` = 0 (checker: `ferrox-core-wireguard::tests::a_prefixed_record_reuses_the_stack_headroom`).
- Zero on the measured path: `received-record-copies` = 0 (checker: `ferrox-core-wireguard::tests::an_owned_transport_record_keeps_the_received_allocation`).
- Bounded: `reassembly-set-cap` = 1024 (checker: `ferrox-app-wg-stack::tests::a_flood_of_first_fragments_is_bounded_by_count`).
- Bounded: `reassembly-peer-set-cap` = 64 (checker: `ferrox-app-wg-stack::tests::one_peers_fragments_do_not_evict_anothers`).
- Bounded: `reassembly-peer-byte-cap` = 524288 (checker: `ferrox-app-wg-stack::tests::a_peer_cannot_take_the_whole_reassembly_byte_budget`).

## Post-quantum (and when RSA is solved)

The handshake is X25519-based (Noise/SSH/REALITY shapes): ephemeral and static ECDH fall to Shor, so recorded handshakes become forgeable and static-key authentication spoofable once a cryptographically relevant quantum computer exists. Symmetric AEAD/HMAC session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the handshake; the record layer above it does not change.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `range-merge-allocations` = 0, `prefixed-record-allocations` = 0, `received-record-copies` = 0, `cached-name-lookup-allocations` = 0. CI-priced ratios on record: 1.20, 1.03, 1.33, 1.22 (see Time).

## What we removed



The cookie, MAC1 and shared-secret zero checks folded one byte at a time; each now folds a 64-bit word, taking the warm compares from **3477** to **3227**, **5398** to **2844** and **2761** to **2256** retired instructions (`ops.yml`).

- **The peer walk a transport packet paid.** A datagram names only the receiver index it answers to, so the reader asked every peer whether it owned the index, up to four comparisons each. A 64-slot direct-mapped memory now holds the peer that answered an index, believed only while that peer still owns the index, so the packets after the first are one comparison, a session rotation falls back to the walk, and a stale entry can never name a peer that does not own the index (`a_learned_receiver_reaches_its_peer_without_a_walk` counts two probes for the first packet and one for each of the next 64, checks the memory against the walk, and plants a wrong entry to prove it falls through). The walk still fills the memory on the first packet of every index, so a peer whose sessions rotate pays one walk per session; an index colliding in its low six bits replaces the learned entry.


## What was not removed



No syscall claim is made. The batch is Linux-only, so the per-record `send_to` remains on Windows, macOS and the fallback. On transmit, non-prefixed userspace paths copy or shift an inner packet into a transport record; the prefixed stack path reuses the caller's buffer, seals in place and writes the record without zero-filling it. On receive, the Linux batch path moves the opened record instead of copying its payload; the macOS and Windows loops and any Linux batch that has spent its spare-buffer budget keep the old copy. The stack owns a 512 KiB receive ring and a 1 MiB send ring on each dialed flow, a 1 MiB receive ring on each listener, and up to eight dialed flow pairs while a TCP flow races resolved answers; a server datagram lane owns a loopback relay and two threads, reclaimed after the UDP idle budget within the 4096 cap. Remote DNS races up to eight peer-routed answers: TCP prefers its primary candidate once established, UDP sends to up to eight until one name's reply pins that name, and the kernel lane stops at 64 connected sockets. Kernel mode is Linux-only and needs `CAP_NET_ADMIN` and the `wireguard` module; when unavailable the userspace stack serves the same config, and the server role always uses it. A non-zero `reserved` also stays on the userspace stack, because the kernel device has no field for WARP's routing id. An explicit `isClient` that contradicts the handler's position is a startup refusal. A client whose peers name endpoints in both families binds one dual-stack UDP socket and maps IPv4 endpoints through it; when the host cannot open it, it falls back to IPv4 and skips IPv6 candidates.

The handshake-noise hook is WARP's (row 91): `WireGuardOut::with_noise` carries a profile into `io`, where the first initiation is preceded by that profile's IKEv2-framed `i1` and junk, followed by post-handshake junk, and a transport keepalive by its own junk. The default is `off`, the WebSocket carrier and every ordinary `wireguard` outbound keep their bytes, and a Linux kernel device cannot carry the hook, so an enabled profile serves the userspace stack and says so once. The profile's datagrams are additional handshake writes, not a changed transport record; the server role takes none.


## Time

`benchmark-matrix.yml` measures both paths. The userspace cells set `noKernelTun: true`; the Linux kernel cells set it false and run only the ferrox client, while xray-core and sing-box still serve; a runner without the module skips the cell. The numbers below are the userspace cells: tier `full`, five repeats on 2026-11-11 (`ubuntu-24.04-arm`, `wireguard-raw-*`, a CI run). Legs are ferrox against xray-core in the same cell: down-8 client 1.20x and server 1.03x; duplex-8 client 1.33x and server 1.22x; up-1 client 1.25x and server 1.12x. The median throughputs are 220/184, 209/190, 229/172, 222/211, 238/190 and 230/213 MiB/s. A server leg normalises each side by its own raw-pipe ceiling, so the 1.22x duplex server leg is ceiling-corrected while 222/211 is the raw pair. Ferrox is best on four of the nine priced rows and 0.99x on the third down cell; the remaining deficits are against sing-box's kernel-TCP client (up 0.71-0.94x) and its duplex cell, filed under 1214. That duplex cell is bimodal in both trees: main (a CI run, nine repeats) split 183-194 MiB/s in five repeats and 53-102 in four, this branch (a CI run, nine repeats) 179-260 in four and 100-115 in five, all at 4.6-6.0 s CPU per GiB, so the median is the count of slow repeats. Client CPU per GiB through the xray-core server is 5.36 s against 8.00 for down-8, 5.12 against 8.56 for duplex-8, and 4.72 against 8.80 for up-1; client peak RSS is 13-34 MiB against 49-69 MiB. The down-8 server leg's xray client is bimodal on arm: 74/189/190/192/194 against the ferrox server in this run and 69/74/74/75/192 in a CI run, while the ferrox server held 208-213.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/wg.rs, crates/ferrox-app/src/wg_kernel.rs, crates/ferrox-app/src/wg_stack.rs, crates/ferrox-app/src/wireguard.rs, crates/ferrox-core/src/wireguard/device.rs, crates/ferrox-core/src/wireguard/handshake.rs, crates/ferrox-core/src/wireguard/transport.rs
- symbols: find_wireguard_outbound, wireguard_settings, a_wireguard_server_datagram_takes_its_udp_lane_and_redirect
- scenarios: wireguard-raw, wireguard-kernel-raw
- engines: xray-core, sing-box
- go: ./proxy/wireguard/...
<!-- scope:end -->
