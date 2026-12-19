# Tailscale

The Tailscale endpoint is a client carried in two equivalent config shapes: a
sing-box `endpoints[]` entry with `type: "tailscale"` (normalized into an
`outbounds[]` entry with `protocol: "tailscale"`) and the outbound form itself.
`crates/ferrox-app/src/tailscale.rs` builds the endpoint once at startup. The
implementation is synchronous and in-tree: persisted machine, node, network-lock
and disco keys feed the TS2021 Noise control connection, the registration and
map requests, and a userspace WireGuard device that never opens a kernel TUN.

The endpoint accepts the reference fields `state_directory`, `auth_key`,
`control_url`, `ephemeral`, `hostname`, `accept_routes`, `exit_node`,
`exit_node_allow_lan_access`, `advertise_routes`, `advertise_exit_node`,
`advertise_tags`, `listen_port`, `relay_server_port`,
`relay_server_static_endpoints`, `system_interface`, `system_interface_name`,
`system_interface_mtu`, `udp_timeout`, `ssh_server`, `taildrop_directory`,
`on_demand`, and the LxBox `disable_taildrop`. The config is validated at load:
wrong field shapes fail closed, `advertise_routes` requires a prefix and refuses
a default route, and `exit_node` conflicts with `advertise_exit_node`.

The runtime registers with the control plane, reads map frames, applies full and
delta peer updates, and exports a netmap. Peer endpoints and configured
`listen_port` feed the WireGuard sockets; peer allowed IPs feed the route table;
`advertise_routes` and `advertise_exit_node` feed the node's host info. Exit
selection accepts a node ID, a Tailscale IP, a stable ID, a hostname or a
MagicDNS name and resolves the stable ID from the latest map before requesting
it. Names resolve against peer names, the local node name, and, for a single
label, the node's tailnet search domain. MagicDNS is exposed as a DNS server
object with `type: "tailscale"` and `endpoint` naming the endpoint tag;
`accept_default_resolvers` falls back to the local resolver for names outside
the tailnet, and `accept_search_domain` enables the single-label search domain.

## Data path

```mermaid
graph TD
    C["a flow routed to the tailscale endpoint"] --> E{"runtime ready?"}
    E -- no --> W["warn and close"]
    E -- yes --> R{"destination kind"}
    R -- TCP --> T["WireGuardOut.serve_tcp"]
    R -- UDP --> U["WireGuardOut.serve_udp_resolving"]
    T --> G["WireGuard userspace netstack"]
    U --> G
    G --> K["Noise peer handshakes"]
    K --> P["UDP peer endpoints"]
    M["control map stream"] --> N["NetMap peers, routes and DNS"]
    N --> G
    N --> D["MagicDNS lookup and DNS object"]
    H["persisted key state"] --> Q["TS2021 Noise control connection"]
    Q --> M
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
endpoint is a rewrite against `sing-box`'s `protocol/tailscale`, not a port: it
does not embed an upstream client, run an async runtime, open a kernel TUN, or
install system DNS, and it reuses the tree's synchronous connections and
userspace WireGuard stack.

What was not carried, and stays open: DERP/disco relay reachability for peers
with no direct endpoint, incoming tailnet TCP/UDP listeners, Taildrop delivery,
the built-in SSH server, a system TUN interface, `exit_node_allow_lan_access`,
relay-server settings, `on_demand`, and the server role. Unsupported endpoint
fields are accepted with a runtime warning per configured field rather than
refusing the whole config. `preferred_by` route and DNS rule matching is also
not carried: the routing parser refuses such a rule, and DNS rules are not
applied. No DERP, inbound, Taildrop, SSH or system-interface behavior is claimed
here.

## Time

No CI benchmark has measured a Tailscale data record, so
`nanoseconds-per-data-record` is `UNBLESSED` and no local duration is quoted.
There is no `lib-matrix.sh` cell for a Tailscale lane yet.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/tailscale.rs, crates/ferrox-app/src/tailscale/
<!-- scope:end -->
