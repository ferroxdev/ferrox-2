# ShadowQUIC

ShadowQUIC is a QUIC proxy with mandatory JLS authentication, a SOCKS-style request and address codec, TCP `REQ_BIND`, two UDP associate shapes (QUIC DATAGRAM or a uni-stream frame channel over the control bi-directional stream), mihomo brutal-negotiation request handling and the user-management extension. Both roles are implemented in `ferrox-app`; the wire codec is shared by `ferrox-core`.

The outbound reads `protocol: "shadowquic"` with `address`, `port`, `username`, `password`, optional `server_name`, `alpn`, `quic-versions`, `congestion_control`, `brutal` (`bandwidth`, `min_window`, `cwnd_gain`, `min_ack_rate`, `min_sample_count`, `ack_compensate`), `up`/`down` brutal rates, `cwnd`, `bbr-profile`, `max-datagram-frame-size`, `zero_rtt`, `over_stream`, `gso`, `blackhole-detection`/`blackhole-threshold`, separate bidi/uni stream limits, MTU fields, keep-alive in milliseconds and separate stream/connection receive windows plus send window, `half_close_timeout` in milliseconds, `cipher_suite_preference` (TLS 1.3 suites in preference order with `aes128-gcm` appended), and `port_hopping` (`enable`, `interval`, `interval_jitter`; JSON object or boolean, reference camelCase and kebab-case spellings, 120 s default interval and 30 s jitter). It also reads `bind-interface` and `fw-mark` (flattened or inside `socket_opt`), binding an address value directly and a device name through the shared socket options; a loopback peer skips the device bind, and port hopping re-applies the same bind and options. `streamSettings.sockopt` supplies the same socket options for xray-shaped configs, while `protect-path`, `dns` and `addr-resolver` are parsed and warned as not wired rather than refused. The inbound additionally reads `user_store` (YAML path) and `store_flush_interval` in seconds. The reference defaults are GSO on, MTU discovery at the 90 s interval and 120 s black-hole cooldown, 500 outbound streams, 5 MB stream window, 10 MB datagram window and server send window 40 MB. The inbound reads `users` (or one top-level `username`/`password`), `server_name`, `alpn`, `quic-versions`, `congestion_control`/`brutal`, `up`/`down`, `ignore-client-bandwidth`, `max-idle-time` in milliseconds, `max-datagram-frame-size`, `cwnd`, `bbr-profile`, `gso`/`blackhole-detection`/`blackhole-threshold`, separate bidi/uni stream limits, optional `jls_upstream` with `addr`/`sni`/`rate-limit`/`proxy`, MTU fields, keep-alive in milliseconds, max streams and separate stream/connection receive windows plus send window. `quic-versions` accepts v1 and v2 in either order, sends every configured version in transport parameters, retries the remaining versions on version negotiation, and validates the peer's version-information transport parameter. The outbound opens the mihomo brutal-negotiation stream when `up` or `down` is set, swaps its congestion controller after the reply and keeps the full configured `BrutalParams` across every later live swap; the inbound validates the versioned request, applies the reference `up`/`down`/`ignore-client-bandwidth` policy, answers with the configured receive rate and auto flag, swaps each accepted connection's controller live, and applies `jls_upstream` rate limits in both directions through the chosen outbound when `proxy` is set. Datagram receive buffering is 10 MB independently of the advertised frame limit, with incoming datagrams capped at the configured frame size; GSO transmits are split at `segment_size` or sent with Linux `UDP_SEGMENT` and fall back to per-segment datagrams. The outbound supports source-port hopping by rebinding the live UDP socket at each sampled interval without closing the QUIC connection. The inbound merges persisted users from `user_store`, restores traffic counters, flushes the store periodically and on shutdown, and serves the eight `EXTENSION_USER` operations (`AddUser`, `RemoveUser`, `ListUsers`, `GetUserStats`, `KillUserConn`, `GetAllStats`, `ClearUserStats`, `ClearAllStats`) with the reference big-endian framing, `admin` username-prefix authorization and error codes. Per-user TCP/UDP byte and connection counters are updated from stream reads/writes and UDP paths; `REQ_BIND` binds a local TCP listener, returns the bound address, filters the peer and relays the accepted stream. Its extension dispatcher answers connection-stats requests with the 31-byte reply; `REQ_AUTHENTICATE` checks the 64-byte SHA-256 `username:password` credential, finishes the stream on a match and closes with code 263 on a mismatch. When JLS authentication fails, the inbound forwards the flow to `jls_upstream` in its own UDP socket instead of revealing the server.

```mermaid
graph TD
    A[client TCP or UDP lane] --> B[ShadowOut::dial / serve_udp]
    B --> C[in-tree shadowquic_quic connection and JLS handshake]
    C --> D[REQ_CONNECT or REQ_ASSOCIATE_* plus SocksAddr]
    D --> E[server dispatch_loop and handler]
    E --> F[direct_destination or connected UDP target]
    F --> G[relay_shadow_stream or QUIC DATAGRAM / uni-stream frames]
    G --> H[AssocSender::send control header and payload]
```

<!-- counts:begin -->
| key | value | checker |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-connect | UNBLESSED | scripts/count-ops.sh |
| udp-control-allocations | 0 | ferrox-core-shadowquic::tests::udp_control_frame_lands_in_the_callers_buffer |
| nanoseconds-per-control-frame | 10.5 | .github/workflows/bench.yml |
<!-- counts:end -->

1 hot-path quantity gated at exactly 0; 2 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `shadowquic` (protocol, implemented): both roles, TCP CONNECT, UDP associate as QUIC datagrams or uni-stream frames, QUIC v1 and v2, mandatory JLS with optional failed-auth forwarding to `jls_upstream` through the chosen outbound, rate-limited forwarding, mihomo brutal-negotiation request handling, live controller switching with preserved brutal parameters, profile-aware BBRv2-style congestion control, the user-management extension with YAML persistence and per-user statistics, `REQ_BIND`, half-close relay grace, cipher-suite preference, port hopping and reference JSON spellings. The pinned upstream at `3995810f` ships both a client and a server binary: CI run `52075662991`'s `shadowquic-proof` job `161020443071` (`.github/workflows/ci.yml`, `scripts/shadowquic-proof.py`) proved 20 live rows against it — 16 interop rows with Ferrox as client or server over CONNECT datagram/stream and UDP associate datagram/stream, IPv4 and domain targets, QUIC v1; two QUIC v2-to-v1 fallback rows; and one wrong-password rejection in each direction. The proof gates exact echoed bytes, not duration. The proof does not exercise the tree's extra `REQ_BIND` server, JLS failed-auth forwarding target, brutal negotiation or user-management rows.

## Security, stability and explainability improvements

- Zero on the measured path: `udp-control-allocations` = 0 (checker: `ferrox-core-shadowquic::tests::udp_control_frame_lands_in_the_callers_buffer`). The request prefix and address are appended into the caller's existing `Vec` without a staging buffer; pointer and capacity are asserted unchanged.
- JLS authentication is mandatory on both roles: non-JLS handshakes and a missing exporter key fail closed, and an inbound with `jls_upstream` forwards a failed authentication to that upstream rather than accepting it.
- Framing bounds every address, UDP header and brutal-extension field before allocation, and per-stream / per-UDP control state is torn down with the stop flag.
- Stream reads consume at most the caller's slice and keep buffered bytes, a failed stream open resets the stream, and replacing a JLS forward stops the previous forward.
- In-tree transport and JLS: `shadowquic_quic/` owns packet protection, ACK/loss recovery, key updates, congestion, flow control and streams; `shadowquic_jls.rs` owns the JLS handshake pump; and `shadowquic_crypto.rs` owns QUIC v2 packet-type normalization, v2 retry integrity, version information and 1-RTT key-change derivation over `rustls`'s TLS 1.3/QUIC key schedule. Live client/server controller swaps use a synchronizing controller factory, and separate datagram receive-buffer and advertised-frame-size controls sit above the transport.

## Post-quantum (and when RSA is solved)

The handshake is TLS 1.3 inside QUIC: X25519 key exchange and any RSA/ECDSA certificates fall to Shor, so recorded handshakes must be treated as forgeable by a future quantum adversary. AEAD session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the TLS layer; this method's wire does not change.

## Are we faster than pinned projects?

`udp-control-allocations` = 0 on the measured request path. CI prices one domain control frame at **10.5 ns** in the caller's buffer against **52.8 ns** through a staging allocation, **5.04x** faster. No live tunnel throughput ratio is claimed: `scripts/shadowquic-proof.py` proves the 20 live interoperability and rejection rows by exact bytes, not by timing; a timed comparator would need its own gate.

## What was removed

This is a rewrite against the pinned `shadowquic`/`jls-quic-go`/`jls-tls` and mihomo sources, not a port: one request/address codec serves both roles, the server listener and outbound lane share the `ShadowOut`/wire types, and the UDP control encode path appends into the caller's buffer and CI measures that shape against the staging allocation it replaced. The direct `quinn-proto-jls` dependency and its transitive `rustls-jls` stack were removed: `shadowquic_quic/` is the in-tree QUIC transport (packets, loss recovery, key updates, congestion, flow control, streams) and `shadowquic_jls.rs` is the JLS handshake pump. What was not removed: TLS 1.3/QUIC key scheduling stays in `rustls` with `ring`, brutal pacing stays in the owned `BrutalCore` controller in `ferrox-core` (the `brutal-core` dependency was removed), `bbr-profile` selects a local BBRv2-style controller (startup, drain and probe phases, min-RTT/max-bandwidth filters, ECN/loss inflight caps, profile gains and loss multipliers) over the in-tree congestion-controller interface, and UDP payloads are still framed (the datagram payload frame adds a 2-byte association id; the uni-stream adds a length prefix). No instruction or syscall reduction is claimed until `scripts/count-ops.sh` blesses them in CI.

## Time

CI's `bench.yml` run (`51366789638`) measured the UDP control frame at **10.5 ns** on linux x86_64, **6.8 ns** on linux aarch64, **6.4 ns** on macos aarch64 and **6.2 ns** on windows x86_64, against **52.8**, **53.9**, **75.8** and **151.7 ns** through a staging allocation: **5.04x**, **7.96x**, **11.76x** and **24.35x** faster. These are the codec's dispatch and allocation costs, not a live QUIC tunnel, and no local duration is quoted.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/shadowquic.rs, crates/ferrox-app/src/shadowquic_crypto.rs, crates/ferrox-app/src/shadowquic_jls.rs, crates/ferrox-app/src/shadowquic_quic/*.rs, crates/ferrox-core/src/shadowquic.rs, scripts/shadowquic-proof.py
- symbols: shadowquic
<!-- scope:end -->
