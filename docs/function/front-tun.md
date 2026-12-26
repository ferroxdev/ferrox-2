# TUN device inbound (native)

A `tun` inbound opens a virtual network device and reads raw IPv4 or IPv6 packets off it — this native handler is the default engine (`stack: "hev"`, also `loopback`, `native` and `tun2socks`), while `smoltcp`/`gvisor` and the Linux `system`/`hybrid` stacks are the alternatives in `front-tun-smoltcp.md`; every TCP flow the packets form becomes a proxy dial through the machinery the tree already had, every UDP flow becomes a datagram dial through a SOCKS5 UDP association.

## Data path

```mermaid
graph TD
    A["inbound config: protocol tun"] --> B["Device::open_all<br/>every configured address attached<br/>FERROX_TUN_FD, TUNSETIFF, or utun<br/>one handler per queue, one shared Flows table"]
    B --> C["serve loop: one read_packet per device read"]
    C --> O["dispatch drains ended first<br/>flows and legs both lose the entry"]
    O --> D["ip_head walks IPv4 or IPv6,<br/>then tcp_head or udp_head<br/>borrowed slices, no staging"]
    D --> IC{"protocol 1 or 58:<br/>echo request?"}
    IC -- "type 8/0 or 128/0" --> ICa["build_icmp_reply:<br/>type→0/129, swap src/dst,<br/>recompute checksum"]
    ICa --> C
    IC -- "quoted v4/v6 error" --> ICe["icmp_error_flow:<br/>RST the named TCP flow"]
    ICe --> C
    IC -- "else" --> ICx["unanswered,<br/>as the reference returns"]
    D --> E["SYN: accept_flow<br/>the lane is dialed before the SYN-ACK"]
    E --> FD["dial-only lane (socks, no TLS):<br/>connect_socks on the flow's own thread,<br/>no pair and no relay thread"]
    E --> F["every other lane: AF_UNIX pair,<br/>serve_connect over it, Front::Socks"]
    D --> G["segment with payload: write_all to the live pipe<br/>rcv_nxt advances; delayed ACK at push, finish, or MTU"]
    FD --> HD["response thread: reads the dialed stream<br/>armed at the idle budget;<br/>ACK folds ack and its scaled window into the flow"]
    F --> HP["response thread: reads the pair's other half<br/>armed at the idle budget;<br/>ACK folds ack and its scaled window into the flow"]
    F --> HC["relay result: Ok closes cleanly, Err refused"]
    HD --> I["room = window&lt;&lt;scale - (snd_nxt - una)<br/>take = min(read, room);<br/>read into pkt[head..],<br/>render_tcp_headers_ip in place PSH|ACK"]
    HP --> I
    I --> IG{"take > MSS and<br/>virtio GSO?"}
    IG -- "yes" --> IGa["partial TCP checksum<br/>+ virtio GSO header<br/>write_gso"]
    IG -- "no" --> C
    IGa --> C
    HD --> HF["one close packet per flow:<br/>FIN|ACK on clean EOF,<br/>RST|ACK on refusal, read error,<br/>a dropped response write, idle,<br/>or a window shut past the budget"]
    HP --> HF
    HC --> HF
    D --> JD{"static SOCKS5,<br/>no TLS?"}
    JD -- "yes: the outbound's own association" --> KD["device_datagram: one UDP ASSOCIATE<br/>straight to the outbound's server,<br/>no loopback pair and no front server"]
    JD -- "no (SOCKS4/4a, TLS, or no datagram dial)" --> JA["Association::open once<br/>SOCKS5 UDP ASSOCIATE over a loopback pair"]
    JA --> KA["serve_socks_udp on its other half,<br/>then a second UDP hop to the outbound"]
    KD --> L["per-destination leg, or one per client source<br/>under endpoint_independent_nat; a hijacked query stays<br/>per asked destination: reused frame buffer,<br/>RSV|FRAG|address|data to the relay"]
    KA --> L
    L --> M["leg reader: parse_socks_udp header,<br/>substitute the pinned endpoint when set,<br/>reply source off the frame"]
    M --> C
    HF --> N["shutdown both halves, name the ended flow"]
    M --> N
    N --> O
```

`auto_route` is the one part of the TUN front that touches state outside the process.

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-tun-packet | UNBLESSED | no syscall checker yet |
| dial-set-flows-matching-the-pinned-stack | 3 | ferrox-app-tun::tests::the_dial_set_matches_the_pinned_stream |
| reverse-role-response-round-trips | 1 | ferrox-app-tun::tests::the_response_bytes_come_back_as_ip_packets |
| parse-copies-per-packet | 0 | ferrox-app-tun::tests::the_payload_is_borrowed_from_the_read_buffer |
| duplicate-fragment-header-copies | 0 | ferrox-app-tun::tests::math_order12_tun_cost::a_duplicate_fragment_does_not_copy_its_header |
| flows-handed-back-at-the-idle-budget | 2 | ferrox-app-tun::tests::a_quiet_tun_flow_hands_its_threads_back |
| flows-finished-with-fin-on-proxy-close | 1 | ferrox-app-tun::tests::a_closed_proxy_leg_sends_fin_after_its_bytes |
| refused-proxy-legs-reset | 1 | ferrox-app-tun::tests::a_refused_proxy_leg_resets_the_device_flow |
| datagram-association-round-trips | 1 | ferrox-app-tun::tests::a_datagram_flow_frames_the_association_and_returns_the_echo |
| datagram-parse-copies-per-packet | 0 | ferrox-app-tun::tests::the_datagram_is_borrowed_from_the_read_buffer |
| datagram-reply-packets-checksummed | 1 | ferrox-app-tun::tests::the_reply_packet_verifies_at_the_reference_reader |
| writes-after-a-refused-packet | 2 | ferrox-app-tun::tests::a_refused_packet_does_not_end_the_flow |
| datagram-dial-set-flows-matching-the-pinned-stack | 5 | ferrox-app-tun::tests::the_datagram_dial_set_matches_the_pinned_stream |
| icmp-echo-replies-verified | 1 | ferrox-app-tun::tests::an_icmp_echo_request_is_answered_as_a_reply |
| icmp-non-echo-messages-refused | 3 | ferrox-app-tun::tests::a_non_echo_icmp_message_is_refused |
| ipv6-tcp-packets-parsed | 1 | ferrox-app-tun::tests::an_ipv6_tcp_packet_parses_and_renders_with_its_checksum |
| ipv6-extension-headers-walked | 1 | ferrox-app-tun::tests::an_ipv6_extension_header_is_walked_to_the_transport |
| icmpv6-echo-replies-verified | 1 | ferrox-app-tun::tests::a_v6_echo_request_flips_to_a_v6_reply |
| icmp-error-quoted-flows-named | 1 | ferrox-app-tun::tests::an_icmp_error_quotes_the_flow_it_ends |
| virtio-gso-headers-written | 1 | ferrox-app-tun::tests::a_virtio_gso_header_names_the_tcp_segment |
| gso-frames-per-large-response-read | 1 | ferrox-app-tun::tests::a_large_response_read_leaves_as_one_gso_frame |
| emit-packet-reallocations-per-render | 0 | ferrox-app-tun::tests::an_emitted_packet_reuses_its_render_buffer |
| response-payload-copies-per-read | 0 | ferrox-app-tun::tests::a_response_is_rendered_where_the_relay_read_landed |
| flows-served-off-the-queue-that-opened-them | 1 | ferrox-app-tun::tests::a_flow_opened_on_one_queue_is_served_from_another |
| direct-lane-flows-without-a-pair | 1 | ferrox-app-tun::tests::a_direct_lane_carries_the_flow_without_the_pair |
| direct-datagram-lanes-without-the-association | 1 | ferrox-app-tun::tests::a_direct_datagram_lane_frames_the_relay_without_the_association |
| time-tcp-up-1 | ferrox=26.737Gbit/s,hev=23.474Gbit/s,ratio=1.14 | tun-bench.yml |
| time-tcp-up-10 | ferrox=43.763Gbit/s,hev=40.103Gbit/s,ratio=1.09 | tun-bench.yml |
| time-tcp-down-1 | ferrox=26.873Gbit/s,hev=16.039Gbit/s,ratio=1.68 | tun-bench.yml |
| time-tcp-down-10 | ferrox=48.259Gbit/s,hev=43.298Gbit/s,ratio=1.11 | tun-bench.yml |
| time-rr | ferrox=25801tps,hev=17785tps,ratio=1.45 | tun-bench.yml |
| time-rr-8x1k | ferrox=95637tps,hev=93763tps,ratio=1.02 | tun-bench.yml |
| time-udp-100k | ferrox=99296pps,hev=99301pps,ratio=1.00 | tun-bench.yml |
| route-default-halves-per-family | 2 | ferrox-app-tun_route::tests::a_route_default_captures_two_halves_per_family |
| kept-prefixes-excluded-from-the-capture | 1 | ferrox-app-tun_route::tests::a_named_route_inside_a_kept_prefix_is_dropped |
| hijacked-queries-riding-the-resolver | 1 | ferrox-app-tun::tests::a_hijacked_query_rides_the_dns_server_and_the_answer_keeps_its_address |
| hijacked-tcp-flows-dialing-the-resolver | 1 | ferrox-app-tun::tests::a_hijacked_tcp_flow_dials_the_resolver_and_answers_from_the_asked_address |
| cpu-cores-at-tcp-down-10 | ferrox=1.79cores,hev=2.06cores | tun-bench.yml |
| rss-mb-at-tcp-down-10 | ferrox=15.2MB,hev=2.5MB | tun-bench.yml |
| rss-above-start-mb-at-tcp-down-10 | ferrox=1.0MB,hev=0.7MB | tun-bench.yml |
<!-- counts:end -->

5 hot-path quantities gated at exactly 0; 2 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `front-tun` (front, implemented): IPv4/IPv6 TCP/UDP flows read off the device dial through serve_connect and return as IP packets, gated by the dial-set differential against smoltcp; echo, quoted ICMP errors and packet-too-big MSS drop; Linux GSO/TSO and macOS utun framing; privileged open via tun-rs.

## Security, stability and explainability improvements

- Zero on the measured path: `parse-copies-per-packet` = 0 (checker: `ferrox-app-tun::tests::the_payload_is_borrowed_from_the_read_buffer`).
- Zero on the measured path: `duplicate-fragment-header-copies` = 0 (checker: `ferrox-app-tun::tests::math_order12_tun_cost::a_duplicate_fragment_does_not_copy_its_header`).
- Zero on the measured path: `datagram-parse-copies-per-packet` = 0 (checker: `ferrox-app-tun::tests::the_datagram_is_borrowed_from_the_read_buffer`).
- Bounded: `kept-prefixes-excluded-from-the-capture` = 1 (checker: `ferrox-app-tun_route::tests::a_named_route_inside_a_kept_prefix_is_dropped`).

## Post-quantum (and when RSA is solved)

Crypto in play here: RSA. No public-key handshake of its own; it inherits the carrier/TLS layer's assumptions. Symmetric ciphers lose only the Grover half when RSA falls; migration is the TLS layer's hybrid key exchange, no wire change here.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `parse-copies-per-packet` = 0, `duplicate-fragment-header-copies` = 0, `datagram-parse-copies-per-packet` = 0, `emit-packet-reallocations-per-render` = 0.

## Config



The reference TUN blocks are read in full. Applied: `name` or `interface_name` for the device; `mtu`; `address` as a string or a list with `inet4_address`/`inet6_address` as the older spellings and `prefix` filling a missing CIDR; `queues`, or `multi_queue` where `false` narrows to one queue and `true` keeps the platform's count; `fd` (or `file_descriptor`/`file-descriptor`) on a Unix host for a descriptor the host already opened, which is one queue so a larger `queues` says so in one line, and which rides this handler only when `stack` is omitted or names the native engine, because a userspace/system stack or Windows rejects it before opening a device; `tap`, which opens a macOS `feth` pair instead of a `utun` and makes the native engine carry Ethernet frames — the bridge answers ARP for every configured IPv4 address and IPv6 neighbour solicitation for every configured IPv6 address — and, when `auto_route` captured the table with no gateway on the routes, for every destination, so the kernel's on-link lookup finds this side instead of stalling in ARP — learns the peer's link address from the first frame, answers an unspecified-source solicitation to all-nodes with the solicited flag clear, strips the link header on read and writes it back on emit, so the IP path above is unchanged; `peer` (or `peer_feth`) names the pair's kernel half and defaults to a fresh unique `feth` interface, while a named pair is opened without reuse so a collision fails instead of taking ownership of another inbound's peer; a `tap` config is served by the native engine because the userspace and system engines take IP packets, and both say so in one line, as does a `queues` above one; `stack`, where an omitted value, `hev`, `loopback`, `native` and `tun2socks` select this native handler while `gvisor` maps to the userspace engine, `mixed` to the hybrid one, and an explicit empty string takes the unknown-stack fallback to userspace; `udp_timeout` as seconds or a Go-style duration (`500ms`, `1m30s`), which is the idle budget each datagram leg arms; `endpoint_independent_nat`, which keys a leg on the client source alone; and `gso: false`, which opens the device without the TCP offloads. `auto_route` installs the captured default route as two half-default routes per family the device carries, pins the outbound's own server edges in the families the device captures (and any `route_exclude_address`) where they already routed so the proxy's dials cannot re-enter the device, binds a dial to the live underlay that carries its destination instead of adding a host route, binds the relay leg a `UDP ASSOCIATE` answer names to the underlay because it can differ from the server the config names, shares underlay pins between live inbounds while a second capture of the same half-default on another interface is refused, and leaves a shared route to the last guard that closes, and `route_address` (or the deprecated `inet4_route_address`/`inet6_route_address`) adds the named prefixes; a bare `route_address` or `route_exclude_address` entry names one host (`/32` or `/128`), while a bare device `address` keeps its family default prefix; a kept default prefix suppresses the halves it contains, and an outbound that dials destinations directly is named in one line because no edge can be pinned. `dns_mode: "hijack"` sends every port-53 query to the first `dns_address`; `system`, `none`, `forward` and the empty mode leave DNS to the device, and any other word is refused rather than read as a silent forward. xray's `DNS` list is its Windows interface resolver and does not redirect port-53 traffic; this build reads it, names it in one line and leaves queries to the routing rules. The `gvisor` userspace stack hijacks port-53 datagrams too, dialing the resolver while rendering the answer from the address the device asked: `a_hijacked_datagram_dials_the_resolver_and_keeps_the_asked_address_per_lane` reads the SOCKS header and the lane key, and a second asked server keeps a second lane. The kernel-NAT `mixed` and `system` stacks rewrite a port-53 TCP dial target in `tun_system::accept_loop` to the configured resolver while passing the original destination to `serve_device_flow`, so the TCP half takes the hijack too. A routing key without `auto_route` says so in one line. xray's own spelling reads too: `gateway` names the same device addresses when `address` names none, its `dns`/`DNS` list is read as the Windows interface resolver it is and named in one line, and a non-empty `autoSystemRoutingTable` (or this build's `auto_system_routing_table`) captures the default into the main table, with a named table other than `main`/`254` said aloud; `auto_system_dns_to_gateway` without a resolver, `auto_outbounds_interface`, `auto_system_wfp_block_leak`, `user_level` and `desc` are accepted and named in one startup line. Every other key the reference accepts — `auto_redirect`, `strict_route`, `netns`, `iproute2_*`, the `include_*`/`exclude_*` interface, UID, package and MAC filters, `udp_mapping`/`udp_filtering`/`udp_nat_max`, `platform` — loads and is named in one startup line as accepted but not applied, so a config written for another TUN front runs instead of being refused. What is refused is a malformed value: a non-boolean switch, a non-string or unparseable address entry, or a zero or unparseable `udp_timeout` fails before the device opens. Every `address` entry is parsed and attached: `address` is the list every spelling defers to, both deprecated `inet4_address` and `inet6_address` are read together when it names no address (an empty list is read as absent), the builder's single IPv4 slot carries the first and every other address goes on the open device, and a platform that cannot attach one says so in a line rather than refusing the inbound. The limits are named rather than silent: `udp_timeout` and `endpoint_independent_nat` configure this handler, a `gvisor`/`mixed` stack says so in one line and keeps its own datagram idle, the kernel-NAT `system` stack translates towards the first address, which it names when the config carries more, and the `gvisor`/`mixed` interface keeps its own `/24` and `/64` on-link prefixes because the shared device config carries addresses without prefixes, so a custom prefix reaches the kernel device and not those interfaces; an address the userspace interface's eight slots cannot take is named in a line; and a leg whose reader timed out keeps its socket until the next packet drains the end notice, so a silent device holds one descriptor per source. With `queues` above one every queue reads one leg table, so a client source keeps one socket wherever the kernel hashes its datagrams; the table is a mutex a datagram takes once to test for an existing leg and once to enter it, and a source whose leg vanished between those takes it again after selecting a lane. `the_tun_spec_accepts_the_reference_spellings` loads a config carrying every key of the pinned sing-box block, `the_reference_stack_names_map_to_the_engines` pins the `gvisor`/`mixed` mapping, and `a_tun_field_with_the_wrong_type_is_refused` pins the refusals, `a_tun_inbound_reads_an_inherited_descriptor` pins all three `fd` spellings and the `2` refusal.

Steering is the routing table's, not a second TUN layer: a rule's `network` sends one flow's TCP and another's UDP to different outbounds, a domain, IP or geodata rule names sites for their own lane, and a `balancerTag` draws per flow from a `roundRobin`, `random`, `leastPing` or `leastLoad` balancer with its `fallbackTag` and the observatory's health readings. A device dial asks `resolved_lane_with_protocol` with `Network::Tcp` and a datagram asks the front with `Network::Udp`, so both halves read the same rules. `auto_route` pins every lane a route plan can dial, balancer candidates included, because `Outbound::edges` walks the plan's tagged table; `a_rule_splits_tcp_and_udp_and_a_named_site_across_lanes` pins the per-network and per-site picks, and `a_route_plan_names_an_edge_for_every_lane_it_can_dial` pins the multi-server pin set. A direct lane that refuses a datagram falls back to the front's association and the retry budget (`a_refused_direct_datagram_lane_falls_back_to_the_association`); the TCP half reuses the lane it selected through `serve_device_flow` on the same fallback, so a per-flow balancer is consulted once on that path, and it has no count of its own here.


## Feature matrix



| capability | this tree | checker | references |
|---|---|---|---|
| native packet handler, default | an omitted `stack`, or `hev`/`loopback`/`native`/`tun2socks`, serves IP packets without a netstack; an explicit empty string takes the unknown-stack fallback | `the_reference_stack_names_map_to_the_engines`; tun-bench cells `ferrox-native` | xray `proxy/tun` has one lightweight stack and no selection; sing-box selects `system`/`gvisor`/`mixed` |
| userspace stack | `gvisor` runs smoltcp, `mixed` hands TCP to the kernel, `system` uses kernel NAT for TCP and keeps UDP and ICMP in userspace | `the_reference_stack_names_map_to_the_engines`; tun-bench `ferrox` against `singbox-gvisor` and `singbox-system` | sing-box ships the same three names; xray ships one |
| macOS TAP | `tap: true` opens a `feth` pair through tun-rs `Layer::L2`, and the bridge answers ARP and IPv6 neighbour solicitation (proxy-ARP/NDP for every destination once `auto_route` captured the table), strips and writes the link header | bridge tests `a_tap_answers_an_arp_request_for_an_address_it_carries_and_ignores_another`, `a_tap_answers_a_unicast_solicitation_and_a_proxy_one_for_an_address_it_does_not_carry`, `a_tap_leaves_a_duplicate_probe_for_the_hosts_address_to_the_host`, `a_tap_leaves_a_frame_for_another_address_alone`, `a_spec_carries_the_tap_and_the_peer_half`; `a_real_feth_pair_carries_an_arp_request_to_the_bridge` opens a real pair under `sudo` in `ci.yml` on macOS, which a contributor machine does not run | xray's Darwin `tun_darwin.go` is a utun; sing-box has no TAP |
| inherited descriptor (mobile) | `fd`/`file_descriptor` on Unix (Linux, macOS, Android, iOS) with the native stack, `dup`ed with `FD_CLOEXEC`, shared nonblocking mode retried in the serve loop; Windows rejects it before Wintun opens | `a_spec_fd_opens_the_inherited_descriptor_once`, `a_tun_inbound_reads_an_inherited_descriptor`; `mobile.yml` compiles android and ios | xray reads `XRAY_TUN_FD` on Linux; sing-box takes a platform fd |
| per-network and per-lane routing | the shared routing table picks a lane per flow, so TCP can leave one outbound and UDP another, and a rule naming a site splits it the same way | `a_rule_splits_tcp_and_udp_and_a_named_site_across_lanes`, `a_route_plan_names_an_edge_for_every_lane_it_can_dial`, `a_balancer_rule_picks_its_lane_per_flow` | both references read rule tables; neither routes the device's TCP and UDP to different outbounds from one rule in their shipped tun block |
| concurrent inbounds | each `auto_route` handler keeps its own capture, underlay pins are shared with a later dial, a conflicting capture of the same half-default on another interface is refused, and a shared route is deleted by the last guard that closes | the capture list is `Mutex<Vec<Weak<Guard>>>`, `Plan` containment is the pure gate, and `a_real_guard_installs_pins_and_retires_a_route` checks the table by installing, sharing and deleting routes under `sudo` in `ci.yml` on Linux | not a reference feature: both expect one tun inbound |
| several servers per lane | a balancer tag picks one of its servers per flow | `a_balancer_rule_picks_its_lane_per_flow` | same rule vocabulary in both |
| dual-stack device | every `address` entry is attached, v4 and v6 captured independently, a v4-only tunnel leaves v6 alone | `a_spec_carries_every_address_its_config_names`, `a_v4_device_captures_only_the_v4_halves`, `a_dual_device_captures_both_halves` | both |
| xray config spelling | `gateway`, `dns`/`DNS` and `autoSystemRoutingTable` (or `auto_system_routing_table`) are read; the switches this build cannot install are named in one line | `the_tun_spec_accepts_the_reference_spellings` | — |
| measured against both | tun-bench runs `xray` as an engine beside `hev-socks5-tunnel` and sing-box; a default dispatch measures the sing-box HEAD builds (`singbox-head-system`, `singbox-head-gvisor`), while the workflow downloads pinned `1.14.4` for `singbox-system`/`singbox-gvisor` | `tun-bench.yml`; the `time-*` cells are in Counts above | — |


## What we removed



Against the pinned references, which is where the bar is:

- **The whole userspace stack, for the traffic a relay can answer without one.** Xray's `proxy/tun/tcp_lightweight.go` is ~1 000 lines: `hold`/`loss` reassembly lists, SACK blocks, an RTO timer goroutine per connection, delayed-ACK and PTO timers, and window growth. zero-tun instantiates a real smoltcp `TcpSocket` per flow with 32 KiB rx/tx buffers, and sing-box's tun runs its own netstack over its device API. This inbound keeps three sequence numbers and a window scale per flow — `rcv_nxt`, `snd_nxt`, `last_acked` — one delayed-ACK rule (answer at a push, at the finish, or once a full MTU has gone unacknowledged, never for a segment that brought nothing), and no timer at all. What was kept is the convention the differential can see and the handshake-number rule of `newTCPConn`; the stack machinery was removed down to the smallest thing that still produces the reference's dial set, and the removed reassembly and retransmit are named below rather than claimed away. The same rule holds the flow's *lifetime*: xray keeps a reassembly list and an RTO goroutine per connection and smoltcp a socket timer per flow, here one armed `SO_RCVTIMEO` on the pair's read half plus a channel of ended keys expires a quiet flow and reaps it — no timer, no reaper thread, and no clock read in the serve loop.
- **A second dialer.** The tun2socks shape this tree could have grown is a bespoke outbound call from the packet handler. It does not: a lane that reaches its edge with the destination alone hands `accept_flow` its connected stream, and a fallback lane opens one `AF_UNIX` socket pair (a loopback TCP pair only where the host has no `AF_UNIX`) whose far half calls the same `serve_connect(conn, out, dest, Front::Socks, &[])` every other front reaches, while `handle_udp` either opens the outbound's own association once or falls back to one loopback association whose other half runs the same `serve_socks_udp` the SOCKS inbound reaches — the greeting, the `UDP ASSOCIATE` request and the relay-address reply are the bytes a SOCKS5 client writes, so the outbound's UDP arms cannot tell a device from a proxy client. The destination from the IP header rides the existing front either way and no protocol code is duplicated — the idea a tun2socks engine sells (translate the device onto the SOCKS machinery, do not re-implement it), taken without its translator thread. The pair carries no IP tuple, so a front that asks its client for a peer address — an access log's source, a process-owner rule — gets none for a fallback lane instead of the pair's `127.0.0.1`, which named the handler's own far end rather than the device's source. `is_device` refuses `utun`/`wintun`/`tun2socks` as *protocol* names while serving `tun` with all three device spellings, so the config surface keeps one way in.
- **The loopback pair and the relay thread, where the lane can skip them.** A socks outbound with no TLS reaches its edge with the destination alone, so `device_dial` hands `accept_flow` the connected stream: the device's bytes cross the upstream socket directly, the response thread reads that same stream, and the flow opens no `socketpair`, spawns no relay thread and holds no second descriptor in either direction. The SYN-ACK leaves after the stream exists, so a lane whose edge refuses is reset without a half-open handshake, and an upstream EOF closes only the download: the device's upload stays live until its own `FIN` or a stall budget that a segment moving the receive window extends, where the pair's EOF is the whole flow; the download's `FIN` takes a sequence number, so the upload's later ACKs name the one after it. `a_direct_lane_carries_the_flow_without_the_pair` drives one such flow end to end, including an upload after the download's `FIN`, and is the `direct-lane-flows-without-a-pair` row; the pair remains for every lane whose handshake reads the client's own bytes, and the syscall row stays `UNBLESSED` because a loopback test cannot count what the seam saves.
- **The response thread's wake on a ping-pong.** A request-and-reply on a direct lane paid two wakes: the queue wrote the request, and a second thread had to be scheduled to read the answer and render it. `serve_inline` lets the queue take the answer it earned, because a flow's read side is one stream and the thread already holding it is the cheapest reader. A flow learns whether an answer is due rather than being told by its size: a size-based wait stalled a queue that carried a second flow, so the flow counts answers that did not arrive, may wait `PING_PONG_MISSES` of them once, and then reads once per segment with no wait and no clock — a ping-pong keeps hitting and keeps waiting, a bulk upload stops after four windows that cost it under a millisecond. A flow that would wait also asks the device first, with one `poll(2)` and no timeout: a packet already in the ring belongs to another flow, and waiting for this one's answer would hold that packet back for a wait that helps only the flow that spun. The answer leaves as one segment carrying the segment's ack, so the standalone ACK is skipped and the client is acknowledged by the data; what it carried is what `last_acked` stores, not whatever another queue had advanced by then. Two readers over one stream need one rule, so `Flow::read_gate` covers the dequeue, the `snd_nxt` reservation and the room the peer's window leaves, and the response thread parks on the descriptor with the gate released — a limit counted before the gate would let both readers spend one window twice. A device that refuses the segment ends the flow, as the response thread's own refusal already did: those bytes left the stream and no retransmit buffer here can replay them. The gates are `an_armed_flow_serves_the_answer_the_lane_already_holds` (an answer already in the lane leaves as one `PSH | ACK` with the request's ack, the cursor advances by what it carried, a miss is counted, and a flow at the miss limit is not waited on), `each_ready_segment_takes_the_cursor_the_one_before_it_left` (two reads through the gate number the stream in order), `a_read_whose_window_closed_under_it_spends_nothing` (a shut window is read as `None`, not as an empty socket), and `a_refused_inline_answer_ends_the_flow`. What it costs is named where it is paid: waiting burns a core for as long as the answer takes, which is why the window is one measured answer long, the wait is bounded, learned, and gone the moment a flow stops landing answers, and a queue with a packet already in the ring does not wait at all.
- **The loopback association and the front's own SOCKS server, where the lane can skip them.** A static SOCKS5 outbound with no TLS answers `UDP ASSOCIATE` itself, so `device_datagram` opens one control connection and hands the handler the relay address the server names; every leg frames its datagram at that address and the leg reader renders the framed answer, exactly the bytes the association path writes, with one socket hop and one thread fewer in each direction. The association the front serves stays for every other lane and is still gated by the oracle differential; the direct lane is `direct-datagram-lanes-without-the-association`, and `a_direct_datagram_lane_frames_the_relay_without_the_association` drives it with a relay that echoes the frame it was handed and requires the answer back as a device packet.
- **The 64 KiB window and the 536-byte upload MSS.** A SYN-ACK with no options is legal and costs nothing to write, and it was costing both directions: a peer with no MSS option must assume 536 bytes, and one with no scale is held to the sixteen-bit window no matter how much bandwidth the path has. The handshake answers the device's MSS and, only when the SYN offered one, a scale of five — four bytes on one packet per connection, eight when it also carries the scale, and no option the peer did not ask for, and no reassembly, SACK or timestamp machinery to carry. The gates are `a_syn_that_offers_a_scale_is_answered_with_one`, `a_syn_flow_replies_syn_ack_over_a_socketpair` (the MSS alone for a SYN without options), `a_window_scale_is_read_past_the_options_a_client_sends`, `a_scaled_peer_window_is_room_in_bytes`, and `a_tiny_mtu_still_answers_the_syn_with_options` for a device small enough that the eight-byte option set is longer than its own MSS.
- **The parsing copy.** The references stage each packet: xray's stack reads through a `buf.Buffer` it copies into segments, smoltcp parses into its own `IoBuffers`. Here `ip_head` (IPv4 or IPv6) and `tcp_head` hand back slices *of the read buffer*, the payload goes from that borrowed slice straight into the pair's `write_all`, and the pointer-identity rows above are the gate. A segment with TCP options parses at its real data offset (`a_syn_with_options_leaves_the_payload_where_the_header_ends`), and a forged length or short header is refused, not repaired (`a_forged_packet_is_refused_not_repaired`, `udp_head_refuses_a_forged_length`).
- **The fragment walk, its completion check and its header copy.** The removed fragment walk scanned every held set on every fragment just to learn none had expired, re-walked the whole part map to decide a datagram was complete, and copied the IP header before knowing the fragment was even new. The expiry walk runs only when the oldest set's TTL can have elapsed, completion is a constant-time look at the covered byte count and the highest end, the overlap test reads only the last part that starts before the new one, and a fragment borrows the packet's header until the set actually keeps it. CI's `ops.yml` per-method counts gate the four probes — fragment acceptance, the live-set expiry walk, completeness and the last-part overlap; `a_duplicate_fragment_does_not_copy_its_header` requires the duplicate's allocation count at zero where the removed path copied one header (the `duplicate-fragment-header-copies` row).
- **The extra datagram leg under `endpoint_independent_nat`.** A per-destination mapping opens one UDP socket, one reader thread and one `udp_buffer()` for every (source, destination) pair; the reference's endpoint-independent mode keys the mapping on the source alone, so a client talking to five destinations holds one leg and five framed destinations. `an_endpoint_independent_leg_serves_every_destination` drives two destinations from one source and requires one entry in the leg table and one reply per destination, with each reply's IP source read off the frame the association wrote; `the_default_datagram_leg_is_per_destination` pins the default shape at two legs. A hijacked query is the exception: `a_hijacked_query_keeps_its_own_leg_under_endpoint_independent_nat` requires two asked destinations from one source to keep two legs.


## What was not removed



Named rather than claimed, with the worst input worked out first:

- **Per-flow and per-handler buffers, grown once.** The response thread holds one buffer for its flow's life — the packet itself, its payload read straight into the hole the headers leave — sized for one IPv6/TCP header past the MSS when GSO is off, or the full packet window when it is on; the handler's reused `emit` grows to a first oversized packet. These are per-flow and per-handler, not per-packet — the steady-traffic emit the reuse row counts is allocation-free, and only flow establishment pays. A shared slab across the handler and its response threads would need an owner and a lifetime the single-`emit`-per-thread shape does not carry, and nothing here has justified that yet, so it stays a named cost.


## Time

The `ferrox-native` engine rides `tun-bench.yml` with four queues over one shared flow table, 8 s and three repeats, medians. The `time-*`, `cpu-*` and `rss-*` rows in Counts above are its gated cells, and the benchmark matrix lives in [`docs/benchmarks/matrix.md`](../benchmarks/matrix.md). A runner is not a constant, so the ratio inside one run is the comparable figure and the absolute median belongs to the machine that produced it; only a cell with a row in `scripts/method-counts.txt` is quoted as a numeric claim. No local duration is claimed.

What remains is named rather than averaged away. A fallback flow whose lane needs the client's own bytes still crosses the `AF_UNIX` pair, so its path is three descriptors deep where an inline translator's is two, and the down cells carry that cost plus no congestion control and no retransmit behind a drop; the static socks lanes skip it. Pacing follows the peer's advertised window and a response that cannot be written resets the flow, because this handler keeps no retransmit buffer. The handler's DNS hijack keys on the destination port alone and never filters by source, so a link-local source is already caught. The static socks lanes use the direct seam described above, while `serve_connect_at` keeps the pair for every lane it reports `Fallback` for. The datagram lane's direct form — the outbound's own association, no loopback pair and no front server — is the same seam, and what remains there is the leg thread, the handler's per-datagram table lock, and the outbound's own server hop, all named below. A device read over a real interface involves the kernel routing the packet, and every contributor machine sits behind a VPN — a local dial would measure that, not this code.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/tun.rs
- symbols: tun
<!-- scope:end -->
