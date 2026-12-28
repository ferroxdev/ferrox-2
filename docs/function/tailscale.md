# Tailscale

The Tailscale endpoint is a client carried in two equivalent config shapes: a
sing-box `endpoints[]` entry with `type: "tailscale"` (normalized into an
`outbounds[]` entry with `protocol: "tailscale"`) and the outbound form itself.
`crates/ferrox-app/src/tailscale.rs` builds the endpoint once at startup. The
implementation is synchronous and in-tree: persisted machine, node, network-lock
and disco keys feed the TS2021 Noise control connection, the registration and
map requests, and a userspace WireGuard device that opens a host TUN only when `system_interface` asks for it.
`on_demand` defers the control loop until the first TCP, UDP, DNS or Taildrop
use; start is idempotent so concurrent first uses share one control thread, and
the control loop suspends after 30 seconds with no active TCP, UDP, DNS or
Taildrop operation, restarting on the next use.

The endpoint accepts the reference fields `state_directory`, `auth_key`,
`control_url`, `ephemeral`, `hostname`, `accept_routes`, `exit_node`,
`exit_node_allow_lan_access`, `advertise_routes`, `advertise_exit_node`,
`advertise_tags`, `listen_port`, `relay_server_port`,
`relay_server_static_endpoints`, `system_interface`, `system_interface_name`,
`system_interface_mtu`, `udp_timeout`, `ssh_server`, `taildrop_directory`,
`on_demand`, and the LxBox `disable_taildrop`. The config is validated at load:
wrong field shapes fail closed, `advertise_routes` requires a prefix,
canonicalizes the network address and refuses a default route; `exit_node`
conflicts with `advertise_exit_node`. When set, `udp_timeout` (seconds or a
Go-style duration string) overrides the tree's UDP idle budget for every
client and inbound lane the endpoint's userspace stack opens; `null` or an
absent field keeps the tree budget. `ssh_server` (boolean or an object with `enabled`, `disable_pty`,
`disable_sftp` and `disable_forwarding`) starts the in-tree SSH server on port
22 of the endpoint's tailnet address. It uses policy-driven none authentication
from `SSHPolicy` and `UserProfiles`: peers match by `any`, node stable ID, node
IP or login name; `sshUsers` maps the requested user (with `=` meaning the same
user and `*` as fallback); expired rules are skipped; reject rules and messages
are returned before authentication; session duration, local TCP forwarding and
remote TCP forwarding are enforced per action. Environment requests honour
`LANG`, `LC_*` and `TERM`, gate rule `acceptEnv` patterns on the local node's
`ssh-env-vars` capability, and refuse loader and shell variables. The server
persists an Ed25519 host key in the state directory as `ssh_host_ed25519_key`,
advertises it in host info as `sshHostKeys`, and serves session, PTY, shell,
exec, SFTP, direct TCP forwarding, remote TCP forwarding, Unix agent forwarding
and `direct-streamlocal@openssh.com` Unix-socket forwarding channels.
Hold-and-delegate follows TS2021 control GET responses up to ten hops, retries
until a 30-second per-hop deadline, expands the reference source/destination
node and user placeholders, and fails closed on a rejection, timeout or broken
chain. Tailscale SSH session recording follows action `recorders` and
`onRecordingFailure`: output is uploaded as an asciicast v2 stream over the V1
`POST /record` HTTP/1.1 chunked protocol with `Expect: 100-continue`, a
per-connection ID and cast metadata, or over the V2 h2c `HEAD /v2/record` probe
and HTTP/2 upload with a 30-second ack window. Rejection accepts the channel,
writes stderr and exits 254; a termination message is written as
`\r\n\r\n{message}\r\n\r\n`; metadata-only sessions omit payload, and
`NotifyURL` control POSTs carry recording events. `system_interface` opens a TUN device named by
`system_interface_name` (`utun` on macOS), assigns every tailnet address,
installs peer allowed and tailnet routes, and pins configured control, relay
and endpoint addresses outside the capture. `exit_node_allow_lan_access` keeps
RFC1918, link-local, loopback, multicast, ULA and link-local IPv6 prefixes
outside a captured default route. Without `system_interface`, no host TUN or
system route is created.

Taildrop is carried as a tap on the endpoint's own tailnet address at the fixed
peer API port 41112; host info advertises both `peerapi4` and `peerapi6`. The
peer API serves `/v0/put/` partial listing and SHA-256 block checksums, resumable
`PUT` with `Range`, collision-safe finalization, `.partial` and `.deleted`
markers, and the one-hour cleanup timers. The manager keeps the inbox, unread
and sender-name state, hides partial and deleted entries, and sorts the inbox by
modification time then name. `disable_taildrop` refuses new receives while files
already in the inbox remain listable, openable and deletable. Access requires an
untagged local node or a peer granted `file-sharing-send` by the packet filter,
plus the local `file-sharing` node capability; peers resolve by tailnet source
address and stable ID.

Sending resolves a peer by stable ID, requires the local `file-sharing`
capability, a valid peer hostinfo whose OS is not `tvOS`, the peer's advertised
`peerapi4`/`peerapi6` service, and `file-sharing-target` for a different user.
It probes `/v0/put/` for matching 64 KiB SHA-256 block records, keeps the first
partial or mismatched block, and uploads over the userspace WireGuard dataplane
through a loopback peer API bridge with `Range`, known-size `Content-Length` or
unknown-size chunked framing, cumulative progress and the reference cancellation
error. `disable_taildrop` keeps the local inbox accessible but refuses receiving
and sending.

The runtime registers with the control plane, reads map frames, applies full and
delta peer updates, and exports a netmap. Peer endpoints and configured
`listen_port` feed the WireGuard sockets; `system_interface_mtu`, when non-zero,
sets the userspace WireGuard device MTU (default 1280); peer allowed IPs feed the route table;
`advertise_routes` and `advertise_exit_node` feed the node's host info. Exit
selection accepts a node ID, a Tailscale IP, a stable ID, a hostname or a
MagicDNS name, requires the peer's `ExitNodeOption`, and resolves the stable ID
from the latest map before requesting it. With `system_interface`, exit
selection installs a TUN default route and `exit_node_allow_lan_access` keeps
the LAN prefixes out of it; in userspace mode no system routes exist, so LAN
access remains governed by ferrox routing rules.

`relay_server_port` turns on the Tailscale peer-relay server role. The node
advertises `PeerRelay` in host info, and a map capability
`disable-relay-server` suppresses the local server. Binding uses a mandatory
IPv4 UDP socket and an optional separate IPv6 socket; port `0` asks the host
stack for a port. Advertised relay candidates are the configured
`relay_server_static_endpoints` plus local interface addresses found by routing
a probe toward each DERP node. The relay server does not perform STUN,
cloud-metadata lookups or periodic NAT mapping refresh, so a relay behind NAT
needs a static endpoint or an address reachable through the local-interface
candidate.

Allocation arrives as a sealed `AllocateUDPRelayEndpointRequest` over DERP. The
server decrypts and authenticates the disco sender, requires the request to
name that sender as one of its two client disco keys, maps the DERP node key to
a known map peer with the same disco key, and checks the peer's
`tailscale.com/cap/relay` capability for the server's tailnet address before
allocating. Sessions are keyed by the sorted client disco-key pair, keep a
24-bit VNI and Lamport ID, return the same allocation while live, and expire
after 30 seconds unbound or 300 seconds without traffic once bound. The
response is sealed to the requester over the same DERP connection.

The relay's UDP path accepts Geneve protocol `0x7A11` control datagrams and
arbitrary data datagrams. Control datagrams complete the three-step
`BindUDPRelayEndpoint` / challenge / answer handshake: the challenge carries a
keyed BLAKE2s MAC over VNI, generation, remote disco key and the sender's
Go-`AddrPort` binary form, MAC secrets rotate every two minutes with the
previous secret retained for in-flight answers, and both endpoint legs must bind
to distinct source addresses before data is forwarded. Bound data is forwarded
unchanged only from one bound socket address to the other, and both legs are
refreshed on traffic.

The peer-relay client runs beside the DERP lane. A peer is a relay candidate
when it advertises `Hostinfo.PeerRelay` and the packet filter grants it
`tailscale.com/cap/relay-target`; the client sends a sealed
`AllocateUDPRelayEndpointRequest` to a candidate over DERP, sends the returned
endpoint to the target peer as `CallMeMaybeVia`, completes the Geneve bind,
challenge, answer and relayed ping/pong exchange over UDP, and then carries
WireGuard packets to that target through the relay as Geneve protocol `0x7A12`.
A failed or unavailable peer-relay path falls back to DERP.

Direct discovery rides on the same client UDP sockets. While a target has no
direct route, the client advertises its local interface addresses, probed toward
the DERP nodes, plus STUN-mapped addresses from binding requests sent to the
DERP STUN endpoints every 30 seconds, in a sealed `CallMeMaybe` sent over the
target's DERP endpoint, pings the target's configured and advertised endpoints
with sealed `Ping` datagrams, and replies to an authenticated direct `Ping` with
`Pong`. A direct `Pong`, or an authenticated inbound `Ping`, installs a direct
route for the target; outbound packets then bypass Geneve on the client socket,
and direct inbound packets are reverse-mapped to the target's virtual DERP
endpoint for the WireGuard lane. A direct send failure or a 30-second pong stall
drops the route and falls back to the peer-relay or DERP path. STUN responses
are authenticated by transaction ID and their mapped address is advertised only
after the binding response.

Top-level `services[]` entries with `type: "derp"` start an embedded DERP relay
service. It requires TLS (`tls.certificate_path`/`tls.key_path` or inline
`certificate`/`key`), reads or creates `config_path` with a `privkey:` key,
listens on `listen`/`listen_port` (default `::` and 443), and optionally binds
the STUN responder on `stun` (a port or an object with `enabled`, `listen` and
`listen_port`, default 3478). Clients complete the TLS HTTP/1.1 `Upgrade: DERP`
handshake or a WebSocket upgrade with `Sec-WebSocket-Protocol: derp`, exchange
the DERP key and encrypted server info, send and receive relay packets by node
key, and receive peer-gone, ping/pong and keepalive frames. Regular routes
(`/derp/probe`, `/derp/latency-check`, `/generate_204`, `/robots.txt`,
`/bootstrap-dns`, home and redirect) are served over HTTP/1.1 and HTTP/2; DERP
itself remains an HTTP/1.1 Upgrade or WebSocket, as the reference does. The
service supports `mesh_with` (single or array, `server`, `server_port`, `host`
and `tls`), `mesh_psk`/`mesh_psk_file`, mesh-forwarded packets, watcher
PeerPresent/PeerGone propagation, close-peer for the named target, and
`verify_client_key`, `verify_client_url` (string or object with `url` and
optional `tls`) and `verify_client_endpoint` admission; mesh peers are exempt.
`verify_client_inbound` names a Tailcat inbound in the same config, adds the
inbound's public key and its `users[].public_key` entries to the verifier key
set, and refuses an unknown tag, a non-Tailcat inbound, or an inbound with no
users. `verify_client_url` accepts headers, `connect_timeout`, `timeout`,
IPv4/IPv6 bind addresses, `bind_interface`, `routing_mark`, `tcp_fast_open`,
`tcp_multi_path`, `keep_alive`, `detour` and HTTP `1.0`/`1.1` beside TLS.

Top-level `tailcat` inbounds and outbounds carry a userspace WireGuard tunnel
over DERP without a control plane. The configuration accepts `private_key`,
`pre_shared_key`, `users[].public_key`, `server_public_key`,
`server_disco_key`, `derp_region`, `derp_map_url` and `derp_servers` (with
optional `host`, `derp_port`, `stun_port`, `ipv4`, `ipv6` and `cert_name`).
The client exchanges the DERP `meow` ping/pong with the server node before
dialing, gives each user the `fd7a:115c:a1e0::/96` address derived from its
public key, and carries WireGuard packets through the embedded DERP relay.
The outbound resolves destination names through the configured outbound
resolver and the host resolver before passing them to the userspace stack.

The map's `DERPMap` runs a synchronous in-tree DERP client for peers that have a
region node. Each such peer gets a deterministic virtual IPv4 relay endpoint in
`198.18.0.0/15`, derived from its node public key, beside any direct endpoints;
the direct endpoint stays first and handshake candidates keep both. The runtime
spawns one DERP connection per used region and a dispatcher between the
WireGuard lane and the region threads. Outbound records are sent to the peer's
node key through its region; inbound DERP packets are reverse-mapped to the
virtual endpoint and re-enter the WireGuard transport. No kernel TUN or async
runtime is involved.

Decrypted packets are split by role: a TCP flow the client stack opened keeps its
replies, while every other TCP/UDP flow enters a second server stack whose
wildcard listeners are raised from each SYN destination port. With
`system_interface`, `SystemTap` records host-TUN outbound flows and claims
their replies, sends other unknown packets to the TUN, and leaves peer API,
DNS and configured SSH service ports on the server stack; known client and
server flows keep their existing side. Inbound flows carry the endpoint tag
into the shared route plan, and a destination equal to the node's own tailnet
address is rewritten to loopback before route matching and dialing, as the
reference does. TCP replies keep the tailnet source address; UDP lanes keep the
original target so answers are NAT-ed back. This is generic inbound TCP/UDP
routing. The Taildrop receive side is claimed before that route plan on the
peer API port; Taildrop sending uses a fresh loopback peer API connection
through the same WireGuard dataplane, and SSH sessions and forwarding use the
same server tap.

Names resolve against
peer names, the local node name, and, for a single label, the node's tailnet
search domain. MagicDNS is exposed as a DNS server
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
    K --> L["DERP relay lane"]
    L --> I["per-region DERP client threads"]
    I --> J["DERP servers"]
    J --> RA["sealed allocation request"]
    RA --> RB["peer-relay ACL check and allocation"]
    RB --> RC["bound Geneve UDP forwarding"]
    L --> PC["peer-relay client allocation"]
    PC --> J
    RB --> CM["CallMeMaybeVia to target peer"]
    CM --> CV["bind, challenge, answer and relayed ping/pong"]
    CV --> RC
    G --> GD["peer-relay Geneve WireGuard"]
    GD --> RC
    RC --> PD["inbound relayed WireGuard payload"]
    PD --> G
    L --> DC["direct CallMeMaybe over DERP"]
    L --> ST["STUN binding to DERP"]
    ST --> DC
    DC --> DP["sealed direct ping and pong"]
    DP --> DW["direct UDP WireGuard"]
    G --> DW
    DW --> G
    A["incoming tailnet packet"] --> B{"client reply or new flow?"}
    B -- reply --> G
    B -- new flow --> S["inbound server netstack"]
    S --> P{"peer API port?"}
    P -- yes --> Y["Taildrop manager and inbox"]
    P -- no --> SH["SSH server, including Unix-socket forwarding"]
    P -- no --> V["route plan tagged with the endpoint"]
    V --> X["shared outbound rules"]
    TI["host TUN device"] --> TS{"SystemTap flow and service classification"}
    TS -- client or server flow --> G
    TS -- host flow --> TJ["WireGuardOut.inject_packet"]
    TJ --> G
    G --> KR["raw tap delivery"]
    KR --> TI
    TR["system route plan, pins and LAN keep"] --> TI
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

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-connect | UNBLESSED | scripts/count-ops.sh |
| payload-copies-per-data-record | UNBLESSED | scripts/count-ops.sh |
| nanoseconds-per-data-record | UNBLESSED | .github/workflows/bench.yml |
<!-- counts:end -->

The Tailscale/Tailcat matrix cells (`tailcat-raw-down-8`, `tailcat-raw-up-1`,
`tailcat-raw-duplex-8`) are wired; no operation, syscall, copy or duration has
been blessed yet, so all four rows stay `UNBLESSED` until CI measures them.

## Why we're a superset

Ledger row `105` (Tailscale endpoint, implemented): the endpoint accepts
`endpoints[]` and `outbounds[]`, registers over synchronous TS2021 Noise, maps
peers and routes into userspace WireGuard TCP/UDP, relays through synchronous
DERP clients, resolves MagicDNS names, serves DNS `type: "tailscale"`, routes
incoming tailnet TCP/UDP through an endpoint-tagged route plan, and serves the
Taildrop peer API with resumable receives, inbox state, sending, resume,
progress and cancellation, `on_demand`, peer-relay allocation and Geneve/disco
forwarding, direct CallMeMaybe discovery with STUN, and policy-driven SSH with
PTY, exec, SFTP, environment filtering, session duration, Unix agent/TCP/remote
forwarding and `direct-streamlocal` Unix-socket forwarding, plus V1/V2 SSH
session recording uploads, `NotifyURL` events and an embedded top-level DERP
relay service with TLS, Upgrade/WebSocket, relay frames, mesh forwarding/watch
and client verification, and optional STUN. Hold-and-delegate is carried over
the control plane; `system_interface` opens a TUN and installs captured routes
with endpoint/control pins and LAN excludes. Tailcat inbounds and outbounds,
`verify_client_inbound`, and per-URL HTTP-client dial fields are carried.
Tailcat matrix cells are wired; CI measurement is pending.

## Security, stability and explainability improvements

- System TUN routes are installed through `tun_route::Guard` with address pins
  for control, relay and peer endpoints, and are withdrawn on drop; route
  installation fails closed instead of silently leaking traffic.
- `exit_node_allow_lan_access` applies LAN keep prefixes only when a default
  route is captured; userspace mode has no system route to alter.
- Hold-and-delegate retries a per-hop response until its 30-second deadline,
  caps the chain at ten hops, and rejects on any control error or stop signal.
- SSH forwarding remains behind the per-action forwarding permissions; Unix
  sockets use `UnixStream` and the same stream pump as TCP channels.
- No local duration or operation count is claimed: all counts are `UNBLESSED`
  until CI measures them.

## Post-quantum (and when RSA is solved)

No public-key handshake of its own: TS2021 Noise, WireGuard and SSH use
Curve25519/X25519 and Ed25519 in this endpoint, with no hybrid post-quantum
exchange. When RSA falls, these lanes inherit the SSH host-key and TLS layers'
choices; a post-quantum migration needs a protocol-level key-exchange change
here rather than a local wire tweak.

## Are we faster than pinned projects?

The Tailscale/Tailcat matrix cells are wired in `scripts/lib-matrix.sh`, and
their ratios are measured in CI; no local duration is quoted. The system TUN
path adds a host device hop only when configured; no allocation, copy or
duration removal is claimed without a checker, and
`payload-copies-per-data-record` is `UNBLESSED`.

## What a flow carries

A host flow carries its TUN IP packet through `SystemTap` and
`WireGuardOut::inject_packet`; flows opened by the userspace client and server
stacks keep their existing dispatch side. The dispatcher tracks TCP flow sides
and host-TUN outbound TCP/UDP keys, expires stale entries and bounds its table
at 4096 entries. Unknown packets are offered to the TUN only when `SystemTap`
classifies them; local peer API, DNS and configured SSH ports stay on the server
stack. Control and relay endpoints are pinned outside captured routes. A
Tailscale control map is parsed into peers, routes, DNS, DERPMap, SSH policy
and netmap state; a peer identifies a Taildrop target by stable ID and a
forwarded flow by the endpoint tag.

## Time

The Tailscale/Tailcat cells are wired in `scripts/lib-matrix.sh`; no operation,
syscall, copy or duration count has been blessed yet, so
`nanoseconds-per-data-record` remains `UNBLESSED` and no local duration is
quoted.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/tailscale.rs, crates/ferrox-app/src/tailscale/
<!-- scope:end -->
