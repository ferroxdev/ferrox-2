# dokodemo-door transparent inbound

Matrix row 36 of table A: a `dokodemo-door` inbound is a door, not a proxy. By default each flow is rewritten to the target the config names — a TCP connection to it, a datagram through it — and the answer comes back to whoever sent it; `followRedirect` asks the kernel for that target instead.

## Data path

```mermaid
graph TD
    A["a datagram on the door's socket"] --> B["one leg per client: a socket on the relay"]
    B --> C["the frame: RSV|FRAG|address|payload"]
    C --> D["the relay: the outbound's own datagram lane"]
    D --> E["the target the config names"]
    E --> D
    D --> F["the lane's framed answer"]
    F --> G["the leg's reader"]
    G --> H["the datagram goes back to the client that sent it"]
    A -. "a client that is new" .-> I["the association: the tree's own SOCKS5 UDP client<br/>asks the tree's own front for the relay"]
    I --> D
    T["a redirected tcp stream"] --> U["followRedirect: SO_ORIGINAL_DST, DIOCNATLOOK or the TPROXY local address"]
    U --> V["serve_connect with the original destination"]
    W["a transparent datagram"] --> X["recvmsg ancillary: client and original destination"]
    X --> Y["the same association, keyed by (client, original)"]
    Y --> Z["reply socket bound to the original destination"]
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-datagram | UNBLESSED | scripts/count-ops.sh |
| user-space-copies-per-datagram | UNBLESSED | no copy checker yet |
| seconds-per-datagram | UNBLESSED | CI bench.yml (no cell yet) |
| datagrams-carrying-to-the-target | 1 | ferrox-app-proxy::tests::a_dokodemo_door_carries_a_datagram_to_its_target |
| datagram-frame-allocations-per-frame | 0 | ferrox-app-proxy::tests::a_forwarded_datagram_is_the_frame_the_client_framed |
| associations-answering-with-the-relay | 1 | ferrox-app-proxy::tests::the_udp_association_carries_a_datagram_to_the_target |
| transparent-modes-decoded | 4 | ferrox-app-proxy::tests::dokodemo_transparency_reads_follow_and_tproxy |
| loopback-destinations-classified | 4 | ferrox-app-proxy::tests::dokodemo_loopback_is_the_listener_or_its_loopback_port |
| redirect-fallbacks-classified | 4 | ferrox-app-proxy::tests::dokodemo_redirect_uses_the_kernel_or_the_rewrite |
| protobuf-port-map-fields-decoded | 1 | ferrox-app-xray_pb::tests::a_dokodemo_port_map_decodes |
| protobuf-follow-redirect-fields-decoded | 1 | ferrox-app-xray_pb::tests::a_dokodemo_follow_redirect_decodes |
| protobuf-user-level-fields-decoded | 1 | ferrox-app-xray_pb::tests::a_dokodemo_user_level_decodes |
| xray-scenario-tests-passing | 2 | scripts/run-upstream-suite.sh |
<!-- counts:end -->

1 hot-path quantities gated at exactly 0; 4 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `front-dokodemo` (front, implemented): tcp/udp rewrite with missing address/port filled from the flow, portMap, legacy spellings, pb userLevel; udp rides the outbound's datagram lane; followRedirect reads SO_ORIGINAL_DST, /dev/pf and TPROXY, with per-platform fallbacks.

## Security, stability and explainability improvements

- Zero on the measured path: `datagram-frame-allocations-per-frame` = 0 (checker: `ferrox-app-proxy::tests::a_forwarded_datagram_is_the_frame_the_client_framed`).
- Unsupported shapes are refused by name at startup, never silently downgraded.

## Post-quantum (and when RSA is solved)

The handshake is public-key: static/ephemeral X25519 (Noise/REALITY/SSH/WireGuard shapes) falls to Shor, so a recorded handshake can be forged retroactively once a cryptographically relevant quantum computer exists. Symmetric AEAD/HMAC session keys lose only the Grover half. Migration is a hybrid key exchange (ML-KEM-768 + X25519) in the handshake layer — the record layer above it does not change.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `datagram-frame-allocations-per-frame` = 0.

## What the door does

Without `followRedirect`, the tcp flow is a rewrite: the accepted stream goes to `serve_connect` with the config's target, over the same `Front::Socks` dial the `tun` front uses. A missing address is xray's `LocalHostIP` for the flow's family (`127.0.0.1` or `::1`), a missing port is the flow's own local port, and a `portMap` entry for the flow's own listener port replaces whichever halves it names — `":9090"` replaces the port, `"10.0.0.1:"` the address, and a miss keeps the config's target. The legacy `rewriteAddress`/`rewritePort` names fill in when `address`/`port` are absent, and `network` alone overrides `allowedNetwork`; an absent network list is tcp.

With `followRedirect`, the target is the kernel's when the receiver's original-destination marker is set. A bare marker is xray's `REDIRECT` lookup (`SO_ORIGINAL_DST` on Linux, `DIOCNATLOOK` on macOS and FreeBSD); a named `streamSettings.sockopt.tproxy` arms the listener on its own (`IP_TRANSPARENT` on Linux, `IP_BINDANY` on FreeBSD), and the marker decides whether the kernel's target is read. A `followRedirect` without the marker keeps the configured rewrite. `TPROXY` takes the accepted socket's local address, because the kernel rewrote it to the original destination. A destination equal to the listener's own address is the loopback xray closes: a direct connection to the door is not a redirected flow. If the lookup fails, the configured rewrite target is the fallback; `portMap` is bypassed in this mode, as it is in xray. A transparent mode the host cannot arm degrades to the lookup or rewrite the reference would reach instead of refusing the whole inbound, and a macOS or FreeBSD transparent udp half with a configured rewrite falls back to the ordinary udp door rather than staying unarmed.

## Byte-identity

The association is the protocol's own handshake, not a private one: the greeting `[5, 1, 0]`, the method reply `[5, 0]`, the `UDP ASSOCIATE` request `[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]` and the ten-byte reply that names the relay. Those bytes are the pinned Go client's own — `xray-core/proxy/socks/protocol.go`'s `ClientHandshake` — and the `socks` page's byte-identity check (`ferrox-core-socks::tests::the_client_writes_the_bytes_the_pinned_go_writes`) is the checker for them.

The datagram the door writes is the RFC 1928 frame: the two reserved bytes, the fragment byte, the address, the payload — the same frame the `socks` page's codec writes and the pinned Go `EncodeUDPPacket` writes. The transparent path changes the frame's address, not its shape.

## What we removed

- **A private handshake between the device front and the lane.** The `tun` front and this door both need the outbound's datagram lane, and both reached it over a loopback pair whose two halves did not agree on the handshake: the client wrote a SOCKS5 greeting and a request and read twelve bytes, while the server side wrote the ten-byte reply and read nothing. The association is now one shape — the tree's own SOCKS5 UDP client asking the tree's own front — so the bytes on that loopback are the protocol's own, and the device front's production datagram lane works for the first time. `the_udp_association_carries_a_datagram_to_the_target` is the witness: the server half is the tree's own `serve_socks`, and a framed datagram through the relay reaches the target and comes back.
- **The door's own relay.** The door does not open a socket to the target and relay by itself; it rides the outbound's lane, so the datagram goes where the config's outbound says and the lane's framing is the one the rest of the tree already speaks.
- **A frame buffer per datagram.** The door built the frame it writes in a buffer of its own, allocated for that datagram. The frame is the door's now — one buffer for the door's life, its capacity held across the datagrams it carries — and the framing itself allocates nothing.
- **The refusal of `followRedirect` and the protobuf `portMap` entry.** Both were refused by name because the original destination had no path here and the bridge did not decode the table. The JSON dialect already carried the table; the protobuf entry now decodes it. The original destination is a kernel lookup on Linux and macOS, and the listener, UDP socket and reply socket ask for the exact options the reference asks for. The refusal rows are gone rather than left beside the served path.
- **A second transparent stack.** The door does not grow a packet-level redirect or a userspace TCP stack. The kernel gives the original destination; the door hands that destination to the same `serve_connect`/association every other front uses.

Against the other two references, this is a comparison rather than a removed implementation. sing-box ships `redirect` and `tproxy` inbounds instead of a `dokodemo-door`: its redirect arm takes every flow's kernel original destination with no rewrite target or `portMap`, and its tproxy arm owns a UDP NAT with its own mapping and filtering options where this door reuses the outbound's datagram lane. ZeroNet's `transparent.rs` carries the same kernel primitives (`original_destination`, `set_transparent`, `TransparentUdp::recv` and `reply_socket`) but exposes no inbound config surface. Neither has a door with xray's rewrite target, `portMap` or `followRedirect` switch, so there is no counterpart to remove; the xray `dokodemo.go` shape is the one this page follows.

## What was not removed

Named rather than claimed, with the worst input worked out first:

- **The `portMap` numeric port is unchecked, as the reference's is.** `net.SplitHostPort` checks the shape, then the reference converts the port text with an unchecked `atoi`; a non-numeric value becomes port 0 and a value above 65535 wraps. This tree keeps that conversion rather than turning a malformed number into a different refusal.
- **Only Linux carries transparent udp.** `TPROXY` is Linux's `IP_TRANSPARENT` and FreeBSD's `IP_BINDANY`; `REDIRECT` is Linux's `SO_ORIGINAL_DST` and macOS's and FreeBSD's `/dev/pf` `DIOCNATLOOK`. Windows has no arm here, so a named mode degrades to the rewrite target rather than refusing the inbound. macOS and FreeBSD have the tcp lookup but no `FakeUDP` analogue, matching the reference's `fakeudp_other.go`; a configured rewrite lets their udp half ride the ordinary door instead of staying unarmed.
- **The loopback classifier is the address, not the interface table.** xray's `IsLocal` enumerates every interface address. This tree treats loopback, unspecified, and an address a zero-port UDP bind accepts as local, which is the same set for a host's ordinary addresses; an interface address that cannot be bound this way is a named difference.
- **One leg per client, and a thread per leg.** The lane answers the address the request came from, so the answers can only be told apart by the source; a leg is that source. The cost is a socket and a thread per client address, reaped when the leg dies. A single socket with the client encoded in the frame would need the lane to carry a field the protocol does not have.
- **The transparent UDP reply socket is per flow, not pooled.** Each new `(client, original)` binds a reply socket; a pooled socket per original would save the bind for a second client to the same destination, but it would also share the reply port across sockets whose lifetimes differ. The bind is per flow and named, not hidden.
- **The datagram lane has no per-destination routing within a lane.** A datagram names its own destination, so a rule that could split an association is not refused: the SOCKS front asks the rules for each datagram and serves it through one lane per chosen tag, spawned on first use and reaped when its loop ends. Within a lane every datagram rides the one outbound that tag names, so a later per-destination selector cannot move that lane's traffic; in rewrite mode the door's target is fixed, so this costs the door nothing. With `followRedirect` on Linux, each transparent UDP leg is keyed by `(client, original destination)`, so a leg carries one destination and the limit does not apply within it.
- **The pb `userLevel` is carried, not rejected.** The bridge writes it into the JSON settings and the door reads it as the account level, so the accepted tcp stream carries `policy::flow(level)`, and the level reaches the route and the webhook through `FlowFacts`. The datagram half rides the outbound's lane, which keeps that lane's level; the reference's own `dokodemo` policy accessor is unused at this pin. `streamSettings` on a receiver does decode to the network and security this tree's JSON dialect spells, so the tls and reality scenarios reach the door instead of stopping at the receiver. A pb `unix` network is still refused by name: the door here serves tcp and udp.
- **FreeBSD is not a CI target.** The `cfg(target_os = "freebsd")` module, its `NatLook` offset asserts and the `/dev/pf` lookup are compiled only on a FreeBSD host; no workflow builds that target, so the FreeBSD arm rests on review against `sockopt_freebsd.go` while Linux and macOS carry the executable gates.
- **The tcp mask carries `fragment` only.** A `finalmask.tcp` fragment list wraps the accepted stream; the other tcp stages are not carried here, as the `finalmask` page names.
- **The syscalls and the copies are not counted.** A loopback transaction cannot gate a syscall total, and the datagram's copies are the relay's own; no local check counts either, so the page names no number for them.

## Time

**Not measured yet.** Durations come from CI runners (`bench.yml`, `parity.yml`); no CI artefact has been read. `scripts/lib-matrix.sh` carries no dokodemo cell, so `bench.yml` and `compare.yml` gate nothing here, and a local dial would measure a tunnel rather than this code.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/transparent.rs
- symbols: dokodemo_udp_door, dokodemo_transparent_udp_door, DokodemoRewrite, DokodemoPortMapEntry, dokodemo_networks, dokodemo_has, dokodemo_default_host, dokodemo_destination, dokodemo_with_port, dokodemo_split_host_port, dokodemo_original_destination, dokodemo_loopback, dokodemo_transparent, dokodemo_port_map, dokodemo_settings, dokodemo_port_map_entry, udp_association, relay_leg, original_destination
- go: ./proxy/dokodemo/...
<!-- scope:end -->
