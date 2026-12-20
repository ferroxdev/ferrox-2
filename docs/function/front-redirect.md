# redirect + tproxy transparent inbounds

Matrix row 42 of table A: sing-box's `redirect` and `tproxy` inbounds, plus the redirect outbound. Both inbounds are the kernel's original-destination spellings, already behind `dokodemo-door`'s `followRedirect`; this slice gives them their own protocol names, their own network defaults, and the outbound spelling. The kernel lookups, the transparent udp door and the reply socket are the ones `front-dokodemo` carries; this page names what the dedicated spelling adds.

## Data path

```mermaid
graph TD
    A["a redirected tcp stream"] --> B["redirect: SO_ORIGINAL_DST or DIOCNATLOOK"]
    B --> C["no answer: close"]
    B --> D["serve_connect with the original destination"]
    E["a tproxy tcp stream"] --> F["IP_TRANSPARENT listener: the local address is the destination"]
    F --> D
    G["a tproxy datagram"] --> H["recvmsg ancillary: client and original destination"]
    H --> I["the outbound's udp lane, keyed by (client, original)"]
    I --> J["reply socket bound to the original destination"]
    K["Redirect outbound"] --> L["FreedomRedirect::Address"]
    L --> D
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-flow | UNBLESSED | scripts/count-ops.sh |
| user-space-copies-per-flow | UNBLESSED | no copy checker yet |
| seconds-per-flow | UNBLESSED | CI bench.yml (no cell yet) |
| dedicated-inbound-protocols-registered | 2 | ferrox-app-proxy::tests::transparent_inbounds_name_their_networks |
| transparent-networks-classified | 5 | ferrox-app-proxy::tests::transparent_inbounds_name_their_networks |
| redirect-outbounds-decoded | 2 | ferrox-app-proxy::tests::a_redirect_outbound_names_its_target |
| redirect-outbounds-rewriting | 1 | ferrox-app-proxy::tests::a_redirect_outbound_rewrites_the_requested_target |
| redirect-inbounds-closing-without-a-lookup | 1 | ferrox-app-proxy::tests::a_redirect_inbound_closes_without_a_kernel_answer |
<!-- counts:end -->

4 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `front-redirect` (front, implemented): dedicated redirect (tcp, kernel original destination) and tproxy (tcp plus udp on Linux, transparent listener, network list defaults both and drops udp where no transparent datagram listener exists) inbounds, reusing the dokodemo transparent path.

## Security, stability and explainability improvements

- Bounded: `dedicated-inbound-protocols-registered` = 2 (checker: `ferrox-app-proxy::tests::transparent_inbounds_name_their_networks`).
- Bounded: `redirect-outbounds-decoded` = 2 (checker: `ferrox-app-proxy::tests::a_redirect_outbound_names_its_target`).
- Bounded: `redirect-outbounds-rewriting` = 1 (checker: `ferrox-app-proxy::tests::a_redirect_outbound_rewrites_the_requested_target`).
- Bounded: `redirect-inbounds-closing-without-a-lookup` = 1 (checker: `ferrox-app-proxy::tests::a_redirect_inbound_closes_without_a_kernel_answer`).

## Post-quantum (and when RSA is solved)

No public-key handshake and no certificates: authentication and confidentiality are symmetric, so Shor changes nothing here; Grover only halves the effective strength of the AEAD/HMAC keys. When RSA falls, nothing in this method needs replacement — the carrier/TLS layer migrates underneath it.

## Are we faster than pinned projects?

Not yet priced against a pinned comparator in CI; the counts above are the gate, and unmeasured cells stay `UNBLESSED`.

## What the inbounds do

`redirect` is the kernel's REDIRECT target. The listener is ordinary — a REDIRECT rule is set up outside this process, so the inbound must not demand `CAP_NET_ADMIN` — and each accepted tcp stream asks the kernel where it was going: `SO_ORIGINAL_DST` on Linux, `DIOCNATLOOK` on macOS and FreeBSD. A flow the kernel has no answer for closes, as sing-box's `protocol/redirect/redirect.go` closes it. On macOS and FreeBSD the lookup opens `/dev/pf`, which only root may open, so startup refuses a redirect inbound when that open fails and names the privilege; Linux reads the answer from the accepted socket. It is tcp only.

`tproxy` is the TPROXY target. The listener is bound with `IP_TRANSPARENT` on Linux or `IP_BINDANY` on FreeBSD, the tcp destination is the accepted socket's local address, and on Linux udp is read with `recvmsg` ancillary data. Its network list defaults to `[tcp, udp]`, as sing-box's `NetworkList.Build()` defaults an empty list; `settings.network` (or the legacy `allowedNetwork`) narrows it. A host with no transparent udp listener (FreeBSD) serves tcp only and drops udp from the list rather than arming tcp and failing the udp bind behind it, warning once in the log. On a host with no TPROXY the inbound is refused by name rather than reading a conntrack table no TPROXY rule populates.

## What we removed

- **The refusal of the two names.** `redirect` and `tproxy` were unserved protocol names; they are now in the served set and reach the same transparent path as `dokodemo-door`.
- **The listener arming a REDIRECT lookup does not need.** `dokodemo-door` arms `IP_TRANSPARENT` for a named REDIRECT, as xray does. The dedicated `redirect` inbound binds ordinarily, so it works when the REDIRECT rule is installed by a privileged setup and the proxy itself is not privileged. TPROXY still arms, because it owns the foreign address.
- **A second udp NAT and a second outbound lane.** `tproxy`'s datagrams ride the door's existing association and reply socket, and the outbound is the freedom lane with one field set rather than a new dial path.
- **A second spelling of the outbound target.** The `address`/`port` and xray's `settings.redirect` both resolve to `FreedomRedirect`, so one rewrite applies to tcp and udp.

## What was not removed

Named rather than claimed, with the worst input worked out first:

- **`tproxy`'s udp policy options are accepted but not carried.** sing-box's `udp_mapping`, `udp_filtering`, `udp_nat_max` and `udp_timeout` tune its userspace NAT. This tree keys a leg by `(client, original destination)`, which is address-and-port dependent, and uses the door's idle budget; it does not ask for endpoint-independent mapping, so a peer that needs that mapping — P2P or NAT traversal — can fail, while an ordinary flow keeps the stricter mapping.
- **`redirect` is tcp only.** sing-box's redirect inbound carries no udp; a `network` list naming udp is ignored there rather than served.
- **Transparent udp is Linux only.** `bind_udp`, `receive_original` and `reply_socket` are Linux arms; FreeBSD has the TPROXY tcp bind but no original-destination ancillary read, so a `tproxy` inbound there serves tcp and names the missing udp once. A config that asks for udp alone is refused by the existing "no flow to serve" rather than served partially.
- **The transparent flows have no kernel gate in CI.** The tests prove the listener arms, the outbound rewrites, and a no-answer flow closes. They do not install iptables or pf rules, so `SO_ORIGINAL_DST`, `DIOCNATLOOK` and `IP_RECVORIGDSTADDR` success paths are the shared `front-dokodemo` paths and remain CI-only.
- **A direct-server inbound applies one redirect.** The VLESS direct paths — raw (plain and encrypted), websocket, xhttp, gRPC, httpupgrade, httpheader, QUIC, and their Mux.Cool substreams — read the startup lane's `redirect` and apply it before resolving the requested name, so a name that does not resolve still reaches the configured target; a port-only redirect resolves that name at the new port, and `finalRules` match the redirected address on tcp and udp. VMess, Trojan and Shadowsocks dial their requested target. A rule or a management replacement naming a tagged freedom lane whose redirect differs from the startup lane's is refused at startup: the direct handler has no per-lane route, and taking another lane's redirect (or dropping this one's) silently is worse than a refusal. A config that needs two direct redirects on one server inbound does not start.
- **The udp reply source differs.** The reference reports the session destination; this tree reports the rewritten target, matching xray's `DestinationOverride`. The bytes on the wire are the SOCKS UDP frame either way, but the address field is not the same.
- **No matrix cell or upstream suite seam.** `scripts/lib-matrix.sh` has no redirect or tproxy scenario, and the pinned suites expose no `ferrox-app` seam for them: sing-box's tests are disabled at the pin, and xray-core's scenario map names only `TestDokodemoTCP`/`TestDokodemoUDP`. `conformance.yml`, `bench.yml` and `parity.yml` therefore stay unchanged, and the Linux kernel behaviour is the shared door's CI-only arm.
- **FreeBSD is not a CI target.** The `IP_BINDANY` and `/dev/pf` arms compile only on a FreeBSD host; no workflow builds that target.

## Time

**Not measured yet.** Durations come from CI runners (`bench.yml`, `parity.yml`); no CI artefact has been read. `scripts/lib-matrix.sh` carries no redirect or tproxy cell, so the workflows gate nothing here, and a local dial would measure a tunnel rather than this code.

<!-- scope:begin -->
- paths: -
- symbols: transparent_networks
<!-- scope:end -->
