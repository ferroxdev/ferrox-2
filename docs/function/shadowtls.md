# ShadowTLS

ShadowTLS v1–v3 is a TLS handshake used as camouflage, followed by a record layer that proves the password. Both roles are served. A `protocol: shadowtls` inbound parses `settings.version`, `settings.password`, `settings.users`, `settings.handshake`, `settings.handshake_for_server_name`, `settings.wildcard_sni`, `settings.strict_mode` and `settings.detour`; an outbound reads the first `settings.servers` entry or the flat settings, and its TLS block is either the sing-box `tls` object or xray's `streamSettings.security: "tls"`.

The outbound is a transport hop, not a target connector: it ignores the destination, returns the decrypted tunnel, and is useful as a `dialerProxy` or `detour` for another outbound. Used as the default outbound it would forward raw tunnel bytes. UDP is not carried, so the protocol advertises TCP only and `udp_lane_supported` is false. A server needs `detour` to name a served inbound: a `socks`, `http` or `mixed` detour is served in-process, the decoded v3 stream handed straight to that inbound's handler, and any other detour is relayed to its `listen`/`port` over loopback. The handshake edge is a separate `handshake` object, and `handshake.detour` names an outbound that the handshake dial is carried through.

A sing-box `tls` object is read through the same `outbound_tls` parser as xray: `server_name`, `insecure`, `alpn`, `min_version`/`max_version`, `utls.fingerprint` (enabled defaults false), `cipher_suites`, `curve_preferences`, `certificate`/`certificate_path`, `client_certificate`/`client_key` with their paths, `handshake_timeout`, `fragment`/`record_fragment`/`fragment_fallback_delay`, `kernel_tx`/`kernel_rx`, `ech.config` when `ech.enabled`, and the base64 `certificate_sha256`/`certificate_public_key_sha256` pins. `handshake_timeout` defaults to 15 seconds and a zero value keeps that default. A certificate pin or public-key pin conflict with `certificate`/`certificate_path` is refused, as is half a client certificate pair; both pin kinds in one config accept either leaf digest. `reality`, a non-`go` `engine`, `spoof`/`spoof_method`, `ech.config_path` and `ech.query_server_name` are warned and ignored. The test `sing_box_tls_reads_the_whole_tls_object` reads a populated object.

## Versions

- **v1** dials a TLS 1.2-shaped handshake, then relays raw records. The server forwards the client's records until it sees ChangeCipherSpec followed by the first post-CCS record, then hands both sockets to the shared descriptor relay so the bulk copy splices where the platform has it.
- **v2** hashes every server-to-client handshake byte with `HMAC-SHA1(password)`. The client prefixes its first application record with the first eight bytes of that hash; the server accepts the current or previous snapshot because the client may not have read a late ticket, and falls back to the handshake edge after a third unmatched application record. The client offers no `psk_modes`, so a TLS 1.3 cover sends no ticket to deliver late, and the server-side snapshot is the fallback. Post-handshake payloads stay wrapped in TLS application-data records; the reader strips the 5-byte header and reads the payload straight into the caller's buffer, with no frame copy.
- **v3** puts 28 random bytes and a 4-byte `HMAC-SHA1(password)` over the ClientHello (with the last four session-ID bytes zeroed) into a 32-byte session ID. The server verifies that value against `users`, extracts SNI, and chooses `handshake_for_server_name` or the default handshake. During the handshake, server application records are `4-byte HMAC || XOR(payload)`, seeded by `password || serverRandom`; the XOR key is `SHA256(password || serverRandom)`. After the handshake, both directions carry `4-byte HMAC || payload`, the client-to-server chain is seeded with `b"C"`, the server-to-client chain with `b"S"`, and each chain includes the payload and its tag. The client ignores one early record that matches the bare-`serverRandom` chain, which is `hmacIgnore`.
- **strict mode** refuses a non-TLS-1.3 ServerHello for v3 and falls back to raw relay. Without strict mode, v3 continues over TLS 1.2. An invalid client authentication, a missing ServerHello random, or a strict refusal relays raw bytes to the configured handshake edge.
- **wildcard SNI** is `off`, `authed` or `all`. `authed` uses the client's SNI for the handshake edge only after authentication; `all` also uses it for the unauthenticated fallback; `off` always uses the configured handshake server.

## Data path

```mermaid
graph TD
    C["client TLS record"] --> P["patch v3 ClientHello<br/>session ID = 28 random + HMAC-SHA1"]
    P --> T["shaped TLS connect<br/>to the handshake edge"]
    T --> H{"v3 authenticated?"}
    H -- no --> R["raw relay<br/>to handshake edge"]
    H -- yes --> X["inner record reader<br/>HMAC + optional XOR"]
    X --> D["detour inbound<br/>socks/http handler in-process<br/>(loopback fallback)"]
    D --> Y["inner record writer<br/>HMAC chain"]
    Y --> C
```

## Measured

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-connect | UNBLESSED | scripts/count-ops.sh |
| payload-copies-per-record | UNBLESSED | scripts/count-ops.sh |
| relay-buffer-allocations-per-pump | 0 | ferrox-app-shadowtls::math_order11_frame_cost::the_relay_pump_reuses_its_thread_buffer |
| relay-window-allocations-per-raw-relay | 0 | ferrox-app-shadowtls::math_order11_frame_cost::the_raw_relay_takes_the_pooled_window |
| nanoseconds-per-record | UNBLESSED | .github/workflows/bench.yml |
<!-- counts:end -->

## What was removed

ShadowTLS is new here, so there is no earlier ShadowTLS path to remove. Against sing-box's `protocol/shadowtls/` and the pinned `sing-shadowtls` module, this is a rewrite: one `Reader`/`Writer` pair carries both roles, the TLS handshake is the existing shaped client instead of a second TLS stack, and the v3 ClientHello is patched in the record already being written instead of rebuilt as a second hello. The v2 snapshot is the counter the hash reader already keeps, not a reconstructed test value. The inner relay reuses the same record codec for client and server. On the server the v3 detour is served in-process too: the decoded stream is handed to the detour's `socks`/`http`/`mixed` role directly, so a flow skips the loopback TCP hop and the detour listener's accept thread, and `serve_socks` sniffs the first byte through a decoded `peek` rather than the tunnel framing; a detour that is any other protocol keeps the loopback dial. As a `dialerProxy` the v2/v3 outbound returns the plaintext codec stream directly (`dial_stream`), so the client relay writes the codec's records straight onto the stream and reads replies straight from the frame instead of going through a loopback pipe and a second relay stage; v1 keeps the pipe handoff. The write leg is one blocking copy; the read leg hands each v3 frame's payload slice straight to the destination through the same `pump_to` the inbound serves, charging the meter the bytes it moves rather than copying them through the relay window, while v1 and v2 keep the relay's copy. When the v3 codec is unmasked and a lane worker can start, both legs run on a dedicated codec lane pool rather than a thread pair: a decode lane offers each record's payload from the frame and an encode lane frames the reverse stream, each parking on its descriptor between bursts, so a detour held open costs pool workers instead of two threads per flow. The codec's lanes are sized apart from the plain relay's, eight workers per core capped at the widest cell's flows, so a wide download keeps its legs in flight without queueing behind a VLESS relay. A masked codec, v1/v2, or a host whose worker cannot start keeps the blocking pair-thread copy above.

The record reader reuses one frame buffer across records; `read_frame_into_reuses_the_frame_buffer` asserts the pointer and capacity hold over two frames. A partial read now keeps the rest of the record in that frame instead of copying it to a second vector; `a_partial_read_keeps_the_frame_instead_of_copying_it` holds the allocation count at zero and the frame's pointer and capacity steady. The `Tap` reuses its output buffer, the relay loops reuse a local frame, and the relay pump and both raw relay loops take a 64 KiB window from the shared relay pool and return it on drop, so a warm pool allocates nothing (`the_relay_pump_reuses_its_thread_buffer`, `the_raw_relay_takes_the_pooled_window`) and a full window is one `read` and one `write_all` instead of four. The v3 HMAC-SHA1 runs on the `sha1` crate's runtime SHA-NI backend instead of ring's portable SHA-1, and the matrix cell is the checker that it is cheaper. The v3 reader and `Tap` advance the HMAC context once and tag it, instead of cloning the context and hashing the same payload twice; a mismatch abandons the reader, so the advancing context leaves nothing to undo. An unmasked writer gathers the header, tag and caller payload in one `writev`, so a full record no longer copies the payload into a staging vector; `a_full_record_write_does_not_stage_the_payload` holds the allocation count, scratch capacity and pending capacity over a full record. A masked writer still stages the whole record, because its chain answers one gathered part at a time. A v2 reader reads the payload straight into the caller's buffer; `v2_reads_the_payload_straight_into_the_caller` holds the frame buffer empty. A v3 reader relay hands its frame's payload slice to the sink, so the payload is not copied through a second buffer; `v3_pump_writes_the_payload_from_the_frame_without_copying_it` asserts the written pointer lies inside the frame. A v1 flow hands both sockets to the shared descriptor relay once the handshake reaches ChangeCipherSpec, so its bulk copy uses the same splice as a VLESS relay. The v3 upstream reader reads the header and the tag gap before the body, so the body lands at its final offset and the old four-byte shift copy is gone.

What was not removed: every mode still runs the TLS handshake, every v3 record still pays one HMAC over its payload, the handshake records still XOR the payload, the masked writer still copies each record into its staging buffer, v2 and v3 still rebuild each TLS record header, the first `read_frame` caller still allocates a fresh frame, a cold relay pool allocates each 64 KiB window once, the codec lane relay still copies each payload through the process (a TLS record's HMAC rules out `splice`) and its workers are still threads, a detour inbound that is not `socks`/`http`/`mixed` still reaches the named `listen`/`port` over a loopback TCP hop, and the in-process download leg still stages each record through a 16 KiB relay window before the writer frames it. The handshake detour owns an outbound dial through the route table rather than bypassing it. No operation, syscall, copy or duration has been blessed yet; the four rows above stay `UNBLESSED` until `scripts/count-ops.sh`, `bench.yml` or a named test measures them.

## Time

No CI benchmark has measured ShadowTLS, so `nanoseconds-per-record` is `UNBLESSED` and no local duration is quoted.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/shadowtls.rs
- symbols: shadowtls
- scenarios: shadowtls
<!-- scope:end -->
