# Tailscale

The Tailscale endpoint is a client carried in two equivalent config shapes: a
sing-box `endpoints[]` entry with `type: "tailscale"` (normalized into an
`outbounds[]` entry with `protocol: "tailscale"`) and the outbound form itself.
`crates/ferrox-app/src/tailscale.rs` builds the endpoint once at startup. A
dedicated thread owns the Tokio runtime that drives the embedded `tailscale`
crate; protocol flows run on the endpoint's userspace netstack and never open a
kernel TUN device.

The endpoint accepts the reference fields `state_directory`, `auth_key`,
`control_url`, `ephemeral`, `hostname`, `accept_routes`, `exit_node`,
`exit_node_allow_lan_access`, `advertise_routes`, `advertise_exit_node`,
`advertise_tags`, `listen_port`, `relay_server_port`,
`relay_server_static_endpoints`, `system_interface`, `system_interface_name`,
`system_interface_mtu`, `udp_timeout`, `ssh_server`, `taildrop_directory`,
`on_demand`, and the LxBox `disable_taildrop`. The config is validated at load:
wrong field shapes fail closed, `advertise_routes` requires a prefix and refuses
a default route, and `exit_node` conflicts with `advertise_exit_node`.

A TCP flow connects to a tailnet peer (or an address destination) through
`Device::tcp_connect`; the resulting netstack stream is adapted to the tree's
blocking relay loop with a small `TsIo` bridge. A UDP flow binds one netstack
socket per address family lazily and keeps the relay's SOCKS-style datagram
framing. Names resolve against peer names, the local node name, and, for a
single label, the node's tailnet search domain. MagicDNS is exposed as a DNS
server object with `type: "tailscale"` and `endpoint` naming the endpoint tag;
`accept_default_resolvers` falls back to the local resolver for names outside
the tailnet, and `accept_search_domain` enables the single-label search domain.

## Data path

```mermaid
graph TD
    C["a flow routed to the tailscale endpoint"] --> E{"endpoint ready?"}
    E -- no --> W["warn and close"]
    E -- yes --> R{"destination kind"}
    R -- TCP --> T["Device.tcp_connect"]
    T --> S["netstack TcpStream"]
    S --> B["TsIo blocking bridge"]
    B --> F["relay bytes"]
    R -- UDP --> U["bind one netstack UdpSocket per family"]
    U --> D["send_to_blocking / recv_from"]
    D --> F
```

## Measured

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-connect | UNBLESSED | scripts/count-ops.sh |
| payload-copies-per-data-record | UNBLESSED | scripts/count-ops.sh |
| nanoseconds-per-data-record | UNBLESSED | .github/workflows/bench.yml |
<!-- counts:end -->

There is no Tailscale matrix cell yet, so no operation, syscall, copy or
duration has been blessed; all four rows stay `UNBLESSED`.

## What was removed

Tailscale is new here, so there is no earlier Tailscale path to remove. The
endpoint is a rewrite against `sing-box`'s `protocol/tailscale`, not a port: one
runtime thread owns the device, one registry maps endpoint tags to live
endpoints for MagicDNS, and the relay reuses the tree's `Connection` and
SOCKS-datagram framing rather than adding a second packet path.

What was not carried, and stays open: selecting an exit node, route
advertisement, incoming tailnet TCP/UDP listeners, Taildrop, the built-in SSH
server, a system TUN interface, and the server role. Those endpoint fields are
accepted with a runtime warning per configured field rather than refusing the
whole config. `preferred_by` route and DNS rule matching is also not carried:
the routing parser refuses such a rule, and DNS rules are not applied. No
exit-node, route-advertisement, Taildrop, SSH or system-interface behavior is
claimed here.

## Time

No CI benchmark has measured a Tailscale data record, so
`nanoseconds-per-data-record` is `UNBLESSED` and no local duration is quoted.
There is no `lib-matrix.sh` cell for a Tailscale lane yet.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/tailscale.rs
<!-- scope:end -->
