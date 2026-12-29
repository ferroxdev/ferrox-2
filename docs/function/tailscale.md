# Tailscale

Tailscale is a client carried in two equivalent config shapes: a sing-box `endpoints[]` entry with `type: "tailscale"` (normalized into an `outbounds[]` entry with `protocol: "tailscale"`) and the outbound form itself. `crates/ferrox-app/src/tailscale.rs` builds the endpoint once at startup. The implementation is synchronous and in-tree: persisted machine, node, network-lock and disco keys feed the TS2021 Noise control connection, the registration and map requests, and a userspace WireGuard device that never opens a kernel TUN. `on_demand` defers the control loop until the first TCP, UDP, DNS or Taildrop use; start is idempotent so concurrent first uses share one control thread, and the control loop suspends after 30 seconds with no active TCP, UDP, DNS or Taildrop operation, restarting on the next use.

The endpoint accepts the reference fields `state_directory`, `auth_key`, `control_url`, `ephemeral`, `hostname`, `accept_routes`, `exit_node`, `exit_node_allow_lan_access`, `advertise_routes`, `advertise_exit_node`, `advertise_tags`, `listen_port`, `relay_server_port`, `relay_server_static_endpoints`, `system_interface`, `system_interface_name`, `system_interface_mtu`, `udp_timeout`, `ssh_server`, `taildrop_directory`, `on_demand`, and the LxBox `disable_taildrop`. The config is validated at load: wrong field shapes fail closed, `advertise_routes` requires a prefix, canonicalizes the network address and refuses a default route; `exit_node` conflicts with `advertise_exit_node`. When set, `udp_timeout` (seconds or a Go-style duration string) overrides the tree's UDP idle budget for every client and inbound lane the endpoint's userspace stack opens; `null` or an absent field keeps the tree budget. `relay_server_port`, `relay_server_static_endpoints`, `ssh_server`, `system_interface`, `system_interface_name` and `exit_node_allow_lan_access` are accepted for config compatibility but are warned and ignored at startup; there is no embedded DERP relay server, SSH server or system TUN/routing.

Taildrop is carried as a tap on the endpoint's own tailnet address at the fixed peer API port 41112; host info advertises both `peerapi4` and `peerapi6`. The peer API serves `/v0/put/` partial listing and SHA-256 block checksums, resumable `PUT` with `Range`, collision-safe finalization, `.partial` and `.deleted` markers, and the one-hour cleanup timers. The manager keeps the inbox, unread and sender-name state, hides partial and deleted entries, and sorts the inbox by modification time then name. `disable_taildrop` refuses new receives while files already in the inbox remain listable, openable and deletable. Access requires an untagged local node or a peer granted `file-sharing-send` by the packet filter, plus the local `file-sharing` node capability; peers resolve by tailnet source address and stable ID.

Sending resolves a peer by stable ID, requires the local `file-sharing` capability, a valid peer hostinfo whose OS is not `tvOS`, the peer's advertised `peerapi4`/`peerapi6` service, and `file-sharing-target` for a different user. It probes `/v0/put/` for matching 64 KiB SHA-256 block records, keeps the first partial or mismatched block, and uploads over the userspace WireGuard dataplane through a loopback peer API bridge with `Range`, known-size `Content-Length` or unknown-size chunked framing, cumulative progress and the reference cancellation error. `disable_taildrop` keeps the local inbox accessible but refuses receiving and sending.

The runtime registers with the control plane, reads map frames, applies full and delta peer updates, and exports a netmap. Peer endpoints and configured `listen_port` feed the WireGuard sockets; `system_interface_mtu`, when non-zero, sets the userspace WireGuard device MTU (default 1280); peer allowed IPs feed the route table; `advertise_routes` and `advertise_exit_node` feed the node's host info. Exit selection accepts a node ID, a Tailscale IP, a stable ID, a hostname or a MagicDNS name, requires the peer's `ExitNodeOption`, and resolves the stable ID from the latest map before requesting it. `exit_node_allow_lan_access` is accepted only for config parity, warned and ignored; this endpoint installs no system routes, so local LAN access remains governed by ferrox routing rules.

The map's `DERPMap` runs a synchronous in-tree DERP client for peers that have a region node. Each such peer gets a deterministic virtual IPv4 relay endpoint in `198.18.0.0/15`, derived from its node public key, beside any direct endpoints; the direct endpoint stays first and handshake candidates keep both. The runtime spawns one DERP connection per used region and a dispatcher between the WireGuard lane and the region threads. Outbound records are sent to the peer's node key through its region; inbound DERP packets are reverse-mapped to the virtual endpoint and re-enter the WireGuard transport. No kernel TUN or async runtime is involved.

Decrypted packets are split by role: a TCP flow the client stack opened keeps its replies, while every other TCP/UDP flow enters a second server stack whose wildcard listeners are raised from each SYN destination port. Inbound flows carry the endpoint tag into the shared route plan, and a destination equal to the node's own tailnet address is rewritten to loopback before route matching and dialing, as the reference does. TCP replies keep the tailnet source address; UDP lanes keep the original target so answers are NAT-ed back. This is generic inbound TCP/UDP routing. The Taildrop receive side is claimed before that route plan on the peer API port; Taildrop sending uses a fresh loopback peer API connection through the same WireGuard dataplane, while the SSH application protocol remains open work.

Names resolve against peer names, the local node name, and, for a single label, the node's tailnet search domain. MagicDNS is exposed as a DNS server object with `type: "tailscale"` and `endpoint` naming the endpoint tag; `accept_default_resolvers` falls back to the local resolver for names outside the tailnet, and `accept_search_domain` enables the single-label search domain.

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
    K --> L["DERP relay lane"]
    L --> I["per-region DERP client threads"]
    I --> J["DERP servers"]
    A["incoming tailnet packet"] --> B{"client reply or new flow?"}
    B -- reply --> G
    B -- new flow --> S["inbound server netstack"]
    S --> P{"peer API port?"}
    P -- yes --> Y["Taildrop manager and inbox"]
    P -- no --> V["route plan tagged with the endpoint"]
    V --> X["shared outbound rules"]
    SD["send_taildrop_file"] --> SG{"peer and capability checks"}
    SG -- yes --> SL["loopback peer API bridge"]
    SL --> G
    SD --> SR["resume probe and streaming PUT"]
    SR --> SL
    M["control map stream"] --> N["NetMap peers, routes, DNS and DERPMap"]
    N --> G
    N --> L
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
| percent-decode-instructions | 13040 | ferrox_app::tailscale::taildrop::percent_cost::percent_fast |
| derp-health-decode-instructions | 1296 | ferrox_app::tailscale::derp::health_cost::health_fast |
<!-- counts:end -->

There is no Tailscale matrix cell yet, so no operation, syscall, copy or duration has been blessed; those four core rows stay `UNBLESSED`.

## What was removed

Tailscale is new here, so there is no earlier Tailscale path to remove. The endpoint is a rewrite against `sing-box`'s `protocol/tailscale`, not a port: it does not embed an upstream client, run an async runtime, open a kernel TUN, install system DNS or install system routes, and it reuses the tree's synchronous connections and userspace WireGuard stack.

Generic incoming tailnet TCP/UDP routing is carried through the second userspace stack and the endpoint-tagged route plan. Taildrop receive and its peer API are carried through an inbound tap before that plan. The client control, netmap, MagicDNS, DERP client, userspace WireGuard, Taildrop and `on_demand` paths are carried. The embedded DERP relay server, CallMeMaybe/discovery lane, built-in SSH server and system TUN/LAN route integration are not carried; their configuration fields are parsed and warned rather than silently ignored. The DERP client tries every usable node in a region, rotating to the next after a connect, send or receive failure, and polls its reader. `on_demand` defers the initial control loop until the first TCP, UDP, DNS or Taildrop use and suspends it after 30 idle seconds. `preferred_by` route and DNS rule matching is not carried: the routing parser refuses such a rule and DNS rules are not applied.

**A byte at a time through a Taildrop file name's escapes.** `taildrop::percent_decode` keeps an `octet_in` scan to return an unescaped name as the caller's own string, then writes each decoded or literal octet into the reserved output window through a raw cursor and sets the length once at the end; `tailscale::taildrop::percent_cost::the_taildrop_percent_decode_costs_the_run` prices it against the per-octet walk and the exhaustive sweep beside it holds the malformed and lossy shapes to the same answer. What was not removed: the decoded name is still owned as a `String` and the UTF-8 check still walks the output.

**A header head walked four bytes at a time.** Control and Taildrop response heads find `\r\n\r\n` through the shared `foxy::head_end` scan instead of `windows(4).position`; `tailscale::control::head_cost::the_control_head_scan_costs_the_word_scan` and `tailscale::taildrop::head_cost::the_taildrop_head_scan_costs_the_word_scan` compare the old window walk against it at every prefix, and CI prices `head_old`/`head_new` for both. What was not removed: the Taildrop head is still copied into an owned `String` before parsing.

**A DERP health frame body copied into a second string.** The DERP reader converted each health frame body with `String::from_utf8_lossy(&frame.body).into_owned()`, copying the received `Vec`; it now moves that buffer into the `String` for valid UTF-8 and keeps the lossy fallback only for invalid bytes. `tailscale::derp::health_cost::the_derp_health_body_costs_one_buffer` sweeps valid, non-UTF-8 and truncated bodies against the old copy, keeps the input-sized capacity, and prices `health_fast` at 1296 Ir against 3780 Ir (`derp-health-decode-instructions`), asserting one allocation against the old two. What was not removed: the health body is still parsed into an owned `String` because the event carries it across threads.

## Time

No CI benchmark has measured a Tailscale data record, so `nanoseconds-per-data-record` is `UNBLESSED` and no local duration is quoted. There is no `lib-matrix.sh` cell for a Tailscale lane yet.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/tailscale.rs, crates/ferrox-app/src/tailscale/
<!-- scope:end -->
