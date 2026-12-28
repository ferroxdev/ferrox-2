# Juicity over QUIC

Juicity is a QUIC protocol with one authenticated unidirectional stream, trojanc-framed bidirectional streams and UDP-over-stream associations. Both roles are served: a `protocol: juicity` inbound reads `settings.users`/`clients` or a single `settings.uuid`/`password`, while an outbound reads the first `settings.servers` entry or the settings themselves; `id` and `pass` are accepted as aliases for `uuid` and `password`. The ALPN is `h3`; the authentication token is the TLS exporter keyed by the raw 16-byte UUID with the password as context.

An outbound also reads `underlay`, `fwmark`, `protect_path` and `pinned_certchain_sha256` (or `pinnedCertChainSha256`), and the link form carries `underlay`, the pin, and the `peer`/`allowinsecure`/`skipVerify`/`sni` and `allow_insecure` spellings. `fwmark` accepts the native decimal, hexadecimal, octal or binary form and falls back to the socket's mark when `streamSettings.sockopt.mark` does not name one; `protect_path` hands each dial socket to the Unix-socket protector before bind and connect on Linux and Android. A chain pin accepts URL-safe base64, standard base64 or hex and checks the folded SHA-256 hash of the server's DER certificate chain. Underlay UDP keeps the auth uni stream for per-destination salt, key and destination records, then sends each datagram directly to the server's UDP port under ChaCha20-Poly1305; the client sends its first auth record and then payloads directly, while the server keeps bounded pending auth, queued packets and active sessions.

A Juicity inbound reads the native server `users`, `send_through`, `fwmark`, `disable_outbound_udp443`, timers and `enable_0rtt` from `settings` or the inbound itself. Both ride the target TCP and UDP dials, including underlay upstream sockets; an IPv6 source keeps its `%zone` scope index for the bind, and a source that is not a literal address or a mark that is not a uint32 refuses the inbound instead of serving unbound. An inbound without `streamSettings` builds its TLS identity from flat `certificate`/`private_key` fields on the inbound or its `settings`, and explicit xray `sendThrough` accepts a scoped IPv6 literal whose scope reaches TCP, QUIC and hop-rebinding binds. A Juicity server also resolves each flow's picked freedom lane through the route plan, so a `dialerProxy` freedom lane is honored for TCP, UDP-over-stream replies and underlay upstream sockets instead of being refused as unprovable; the server's outbound sockets keep the client-facing QUIC listener on its configured address.

A standalone native Juicity JSON file is rewritten before the rest of the config is read: a server file becomes a `juicity` inbound plus a `freedom` outbound, and a client file becomes a `mixed` listener, `dokodemo-door` forward listeners and a `juicity` outbound. A native server's `dialer_link` is translated into a freedom outbound whose `dialerProxy` names the generated hop chain: `A->B` dials the target through `A` then `B`, hops are ordered direct-first, `send_through` and `fwmark` ride the direct-most hop, and `https://`, `trojan-go` and the link scheme aliases are accepted while `ssr` is refused. A client `protect_path` hands each dial socket to the Unix-socket protector before bind and connect on Linux and Android (and warns elsewhere); a `dialerProxy` hop inherits it until that hop names its own `protect_path`, and `log_level` has no Ferrox setting to map to.

## Data path

```mermaid
graph TD
    S["SOCKS TCP / UDP"] --> O{"live Juicity lane?"}
    O -- no --> H["quiche handshake<br/>ALPN h3, exporter auth on the first client uni stream"]
    O -- yes --> C["bidirectional stream on 0, 4, 8 …"]
    H --> C
    C --> T["TCP: proxy header, then relay both ways"]
    S --> Q{"underlay UDP enabled?"}
    Q -- no --> U["UDP association: one stream per socket"]
    U --> F["write frames in place: metadata, u16 length, payload"]
    F --> P["server per-stream socket"]
    Q -- yes --> K["auth stream: salt, key, destination record"]
    K --> L["direct UDP: salt, ChaCha20-Poly1305 payload"]
    L --> M["server bounded source-to-session map"]
    M --> P
    P --> E["target echo"]
    E --> R["reply frames or sealed underlay datagrams"]
    R --> S
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-connect | UNBLESSED | scripts/count-ops.sh |
| udp-frame-payload-copies-per-frame | 0 | ferrox-core-juicity::tests::a_udp_frame_payload_is_a_slice_of_the_read_buffer |
| nanoseconds-per-frame | UNBLESSED | .github/workflows/bench.yml |
| address-families | 3 | ferrox-core-juicity::tests::trojanc_addresses_use_the_reference_tags |
| outbound-spellings-parsed | 1 | ferrox-app-juicity::tests::a_juicity_outbound_reads_the_reference_spellings |
| users-shapes-read | 3 | ferrox-app-juicity::tests::juicity_users_are_read_from_each_reference_shape |
| address-encode-instructions | 833370 | ferrox-core-juicity::tests::address_new |
| metadata-encode-instructions | 967792 | ferrox-core-juicity::tests::metadata_new |
| auth-encode-instructions | 106922 | ferrox-core-juicity::tests::auth_new |
| proxy-header-encode-instructions | 1018504 | ferrox-core-juicity::tests::proxy_header_new |
| udp-frame-encode-instructions | 2989774 | ferrox-core-juicity::tests::udp_frame_new |
| underlay-auth-encode-instructions | 1137507 | ferrox-core-juicity::tests::underlay_auth_new |
| percent-decode-instructions | 18189 | ferrox_app::juicity::dialer_percent_cost::dialer_fast |
| stream-host-decode-instructions | 1256 | ferrox_app::juicity::host_cost::host_fast |
<!-- counts:end -->

1 hot-path quantity gated at exactly 0; 3 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `juicity` (protocol, implemented): both roles, TLS 1.3 with the exporter token, trojanc TCP and UDP-over-stream framing, an optional encrypted underlay UDP lane, certificate-chain pinning, a pooled client lane with keep-alive and 0-RTT tickets, and a server that authenticates before opening streams. The outbound reads the reference server-entry spellings and the flat settings, plus a native `fwmark` and `protect_path` for its QUIC and underlay sockets, with `protect_path` inherited through `dialerProxy` hops until one names its own; the inbound reads `users`/`clients` as a list or object map plus the single-user form, and native `send_through` and `fwmark` for its target dials. Explicit xray-style socket options keep precedence over the native fallback, and a native server `dialer_link` becomes a generated freedom `dialerProxy` chain whose direct-most hop carries `send_through` and `fwmark`.

The underlay lane and chain-pin spelling are carried on top of the base protocol: links read `underlay=1` and the pin, outbound configs accept either spelling and ignore an empty pin, and standalone native Juicity server and client JSON files are rewritten into the xray-shaped config the rest of the tree reads. A server UDP association drains replies for up to ten seconds after the client half-closes.

## Security, stability and explainability improvements

- Zero on the measured path: `udp-frame-payload-copies-per-frame` = 0 (checker: `ferrox-core-juicity::tests::a_udp_frame_payload_is_a_slice_of_the_read_buffer`).
- Bounded: `address-families` = 3 (checker: `ferrox-core-juicity::tests::trojanc_addresses_use_the_reference_tags`).
- Bounded: `outbound-spellings-parsed` = 1 (checker: `ferrox-app-juicity::tests::a_juicity_outbound_reads_the_reference_spellings`).
- Bounded: `users-shapes-read` = 3 (checker: `ferrox-app-juicity::tests::juicity_users_are_read_from_each_reference_shape`).
- Bounded: underlay pending entries, active sessions, adoption threads, queue depth, queued bytes, outbound UDP sockets, underlay flows and the per-stream UDP domain cache are capped by constants in `crates/ferrox-app/src/juicity.rs`; malformed auth records end the auth stream.
- Bounded: chain pins accept URL-safe base64, standard base64 and hex into exactly 32 bytes; malformed pins are refused before a lane is built (checkers: `ferrox-core-juicity::tests::a_chain_pin_reads_url_standard_and_hex_forms`, `ferrox-app-juicity::tests::a_juicity_outbound_refuses_a_bad_chain_pin`).

## Post-quantum (and when RSA is solved)

The handshake is TLS 1.3: X25519 key exchange and any RSA/ECDSA certificates fall to Shor, so recorded handshakes must be treated as forgeable by a future quantum adversary. AEAD session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the TLS layer; this method's wire does not change.

## Are we faster than pinned projects?

CI's `.github/workflows/benchmark-matrix.yml` carries the `juicity-raw-up-1` cell; its current ratios are in the [benchmark matrix](../benchmarks/matrix.md). Juicity advertises quic-go's 1452-byte QUIC datagram ceiling while the shared QUIC default stays 1350. The operation, syscall and timing rows remain `UNBLESSED` until `bench.yml` prices the Juicity codec, lane and underlay path. The UDP frame payload is a slice of the read buffer, not a copy. Underlay UDP avoids QUIC stream framing and runs its own AEAD, but no count or ratio for it is blessed on this page yet.

## What was removed

The Juicity server caches its read timeout instead of re-arming the socket on every batch, relayed streams leave the per-stream wake registry, and their parked reads wait for the connection driver's drained wake instead of socket readability, so an incoming datagram no longer wakes a lane before the driver has fed it to QUIC. UDP datagrams on an open association and server UDP replies place the frame header directly before the datagram in the receive buffer and send it in one contiguous write instead of staging a full payload copy, falling back to staging only when a narrower SOCKS header leaves no room for the frame header, and complete frames are parsed in place from the read buffer. Against the pinned Juicity implementations this is a rewrite, not a port: no upstream line or test enters this tree. One `ferrox-core::juicity` codec serves both roles, the stream framing and the underlay record/AEAD path, where the references carry separate protocol definitions, and the client shares the QUIC datagram worker and buffered factory with the other carried QUIC lanes. `Address::encode`, `Address::encode_metadata`, `encode_auth`, `encode_proxy_header_at`, `encode_udp_frame_at` and `encode_underlay_auth_at` reserve one window and write the tag, length, address, port and payload straight at the length, keeping the old error-path bytes; `seal_underlay` writes the salt, ciphertext and tag directly into that window from the caller's payload instead of staging the plaintext for an in-place seal. `a_trojanc_address_writes_into_one_window`, `a_trojanc_auth_and_proxy_header_are_one_write`, `a_trojanc_udp_frame_writes_into_one_window` and `an_underlay_auth_record_writes_into_one_window` hold the old and new bytes, error results and pointer/capacity steady across IPv4, IPv6, domain, oversized-domain and every port, priced in `scripts/method-ops.txt` as the matching `_old`/`_new` pairs. `an_underlay_packet_seals_into_one_reserved_window` holds the sealed bytes to the old seal across every length and keeps the caller buffer's base and capacity steady; its pair is not blessed as an instruction row because the copy it removed ran in the `memcpy` callee, outside a frame's self instructions, while the new inlined keystream lands inside the frame, so the self count rises even though the plaintext staging copy is gone. Against Xray-core no removal is claimed: the pinned tree carries no Juicity transport to compare with.

**A second string for a stream destination host.** `host_string` moves the stream's received `Vec` into the `String` for a valid UTF-8 host and keeps the lossy fallback only for invalid bytes instead of copying every host through `from_utf8_lossy(...).into_owned()`. `juicity::host_cost::the_stream_host_costs_one_buffer` sweeps valid, non-UTF-8 and truncated hosts against the old copy, keeps the input-sized capacity, asserts one allocation against the old two, and prices `host_fast` at 1256 Ir against 3724 Ir (`stream-host-decode-instructions`).

**A second string for the dialer's decoded value.** `dialer_percent_decode` scans for `%` through `foxy::octet_in`, copies each literal run in one slice, decodes pairs through `hex_pair` (keeping the `+` percent spelling and malformed escapes), writes through a raw cursor into one input-sized `Vec`, and when the decoded bytes are valid UTF-8 moves that buffer into the `String` with `String::from_utf8`, falling back to the lossy conversion only for invalid bytes instead of copying through `from_utf8_lossy(...).into_owned()` every time. `juicity::dialer_percent_cost::the_dialer_percent_decode_costs_one_buffer` sweeps malformed escapes, UTF-8 and non-UTF-8 shapes against the old decoder, keeps the input-sized capacity, and prices the probe at 18189 Ir against 42509 Ir for the previous lossy-buffer writer and 53957 Ir for the old `from_str_radix` decoder (`percent-decode-instructions`) while asserting one allocation against the old two.
The eight client QUIC lanes each kept a sixteen-slot receive batch alive for the lane's lifetime — about 1 MiB per lane — so they now ask `Batch::with_slots` for four slots (`CLIENT_RECV_SLOTS`), enough for a GSO burst, and the pool returns each size only to a matching lane (`a_sized_batch_allocates_and_reuses_matching_slots` in `ferrox-app-quic` gates the clamp and reuse). The named cost: a non-coalesced burst reads at most four datagrams per `recvmmsg` instead of sixteen.

The Juicity server caches its read timeout instead of re-arming the socket on every batch, relayed streams leave the per-stream wake registry, and their parked reads wait for the connection driver's drained wake instead of socket readability, so an incoming datagram no longer wakes a lane before the driver has fed it to QUIC. UDP datagrams on an open association and server UDP replies place the frame header directly before the datagram in the receive buffer and send it in one contiguous write instead of staging a full payload copy, falling back to staging only when a narrower SOCKS header leaves no room for the frame header, and complete frames are parsed in place from the read buffer. Against the pinned Juicity implementations this is a rewrite, not a port: no upstream line or test enters this tree. One `ferrox-core::juicity` codec serves both roles, the stream framing and the underlay record/AEAD path, where the references carry separate protocol definitions, and the client shares the QUIC datagram worker and buffered factory with the other carried QUIC lanes. Against Xray-core no removal is claimed: the pinned tree carries no Juicity transport to compare with. No copy-count removal is claimed for underlay; its codec is new and its CI pricing is still `UNBLESSED`.

## Time

CI's `bench.yml` has no Juicity cell yet, so `nanoseconds-per-frame` is `UNBLESSED`. No local duration is quoted.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/juicity.rs, crates/ferrox-core/src/juicity.rs
- symbols: juicity
<!-- scope:end -->
