# Cellular keepalive and handover rebind

Row 205: a quiet Foxy h2 lane proves the edge is still there, and a session a handover took away is retired instead of lent to the next flow. The engine half is the probe; the mobile half is the service following the validated default network and reconnecting its spawned engine. This page is both halves.

## Data path

```mermaid
graph TD
    R["Tls2::read"] --> W["with_frame_locked<br/>read_frame"]
    W -->|frame| S["saw_frame = true<br/>PING ack clears ping_at"]
    W -->|timeout| T["keepalive_tick<br/>one clock read"]
    T -->|frame since sample| L["last_rx = now"]
    T -->|ping unanswered past 25 s| F["fail(Keepalive)<br/>ConnectionAborted"]
    T -->|idle 15 s| P["17-byte PING<br/>write_scratch + flush"]
    P --> T
    A["Android default network<br/>validated, not VPN"] --> U["setUnderlyingNetworks"]
    A -->|new anchor| D["500 ms settle"]
    D --> C["startVpn(replace = true)<br/>fresh TUN, engine restart"]
    X["onLost"] --> N["clear reported + anchor<br/>setUnderlyingNetworks(null)"]
    N --> A
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| unanswered-pings-before-retire | 1 | ferrox-app::foxy::loopback::an_unanswered_ping_retires_the_session |
| syscalls-per-megabyte | UNBLESSED | scripts/count-ops.sh |
| user-space-copies-per-megabyte | UNBLESSED | no copy checker yet |
| seconds-per-megabyte | UNBLESSED | CI bench.yml (gate 3) |
<!-- counts:end -->

4 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `engine-keepalive` (engine, partial): row 205: the Foxy h2 lane sends a 17-byte idle PING after 15 s and retires the session when the answer misses 25 s, with the clock read only on a read timeout and a peer ACK (or any later frame) clearing the outstanding probe; unsolicited PINGs are still echoed. No config knob exists for the fixed 15 s/25 s, the Android half is CI-built only, and a TCP session cannot migrate.

## Security, stability and explainability improvements

- Counts above are the stability gate: every bound the wire carries is a checked row, and unmeasured quantities stay `UNBLESSED` instead of being quoted.

## Post-quantum (and when RSA is solved)

No public-key handshake of its own; it inherits the carrier/TLS layer's assumptions. Symmetric ciphers lose only the Grover half when RSA falls; migration is the TLS layer's hybrid key exchange, no wire change here.

## Are we faster than pinned projects?

Not yet priced against a pinned comparator in CI; the counts above are the gate, and unmeasured cells stay `UNBLESSED`.

## The probe



`Keepalive` keeps `last_rx`, an optional `ping_at`, a `saw_frame` bool and two durations: `KEEPALIVE_IDLE` (15 s, FoxyVPN's `keep_alive_period`) and `KEEPALIVE_TIMEOUT` (25 s, chosen above the probe period and below the 30 s `FoxyVPN` lets a lane idle). The clock is not read per frame: a successful `read_frame` only sets `saw_frame`, and `keepalive_tick` samples `Instant::now()` on a read timeout, folds the frames that arrived since the last sample into `last_rx`, and then decides. A PING already answered clears itself: the edge's ACK lands in `with_frame_locked` and clears `ping_at`, and any frame that arrived after the PING also proves the peer alive without waiting for the ACK. An unanswered PING past the timeout calls `fail(Terminal::Keepalive)`, which maps to `ConnectionAborted` so the relay treats it as a dead flow rather than an idle retry and `pool_find` does not lend the session. A write or flush failure while sending the probe retires the session the same way.

The probe is one 17-byte PING frame (nine header bytes and eight zero payload bytes) written through the session's own `write_scratch`, so it allocates no buffer and the lane's scratch stays where it was. `h2_frame` and the `PING` constant are the same pair the peer-PING echo already uses.


## The rebind



A TCP session cannot move to another address, so the h2 lane's handover is detect-and-redial, not migration: the keepalive retires the dead lane, the flow fails, and the client reconnects. QUIC carriers already rebind in place. On Android, `FerroxVpnService` registers `ConnectivityManager.registerDefaultNetworkCallback` when the tunnel is up and hops every callback onto Main, where the service's own state lives. It ignores the VPN transport, stale callbacks (`activeNetwork` is not the reporting network) and networks that are not `NET_CAPABILITY_VALIDATED`; a validated default becomes the underlying network through `setUnderlyingNetworks(arrayOf(network))`. A move off the network the tunnel was established on (`anchor`) schedules a 500 ms settle and then runs `startVpn(replace = true)` — a fresh TUN and engine restart on the new network — so a burst of callbacks collapses to one rebind. `onLost` clears `reported`, drops the underlying network and the anchor, and lets the next validated network rebind, so a handover with no replacement waits rather than restarting into nothing. The callback is unregistered on stop and destroy. The service's existing failed-connection restart remains the fallback when a handover is not signalled.


## What was removed



- **A clock read on the hot path.** The lane sets one bool per frame and samples the clock only when a read times out, so a busy session pays nothing for the probe.
- **A dead session in the pool.** An unanswered probe retires the session before `pool_find` can lend it, instead of letting the next flow open on a handover-killed connection.
- **A second buffer for the probe.** The PING uses the session's existing write scratch, the same place the PEER's PING echo and the stream resets go.

What is **not** removed: the probe is driven by a lane's read timeout, so a pooled TCP session nobody is reading is not probed until the next flow is lent it — the persistent CONNECT-IP lane, which always reads, is the one a handover strands. The probe does not discover a path MTU and does not migrate a TCP session (impossible without MPTCP, row 68); the desktop frontends still rely on the reconnect after a failed flow rather than a platform network callback; and the Android half is built only by `client.yml` because no Android SDK is installed on a contributor machine. The fixed 15 s/25 s cadence is not exposed as a config knob, and the Android restart is detect-and-redial, not a socket migration.


## Time

Nothing here is timed by a local run: a contributor's tunnel would measure the proxy, not this code, so `bench.yml` and `parity.yml` have no keepalive cell and this page quotes no duration. The probe's cost is one clock read per idle timeout and a 17-byte write per idle period; `ops.yml` can measure the method path. `scripts/count-ops.sh` does not exist on macOS/aarch64, so the instruction and syscall counts stay CI-only here and `UNBLESSED` until an artefact measures them.

<!-- scope:begin -->
- paths: -
- symbols: Keepalive
<!-- scope:end -->
