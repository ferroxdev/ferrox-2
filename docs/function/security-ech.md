# ECH

`tlsSettings.echConfigList` carries an ECH config list as raw base64 or as `name+udp://…` / `name+https://…/dns-query`, and one list feeds both client lanes: the stock rustls dial in `crates/ferrox-core/src/tls/rustls_backend.rs` and the shaped dial in `crates/ferrox-core/src/tls/shaped/client.rs`. `tlsSettings.echServerKeys` is the base64 `u16 key || u16 config` TLV a TLS listener answers through BoringSSL.

## Data path

```mermaid
graph TD
    C["config: echConfigList<br/>or echServerKeys"] --> R["resolve: raw base64,<br/>or DNS SVCB over UDP/DoH"]
    R --> L["ECHConfigList: config id,<br/>X25519 key, HPKE suites"]
    L --> T["TLS: rustls or shaped ClientHello<br/>with an inner name"]
    L --> Q["QUIC: quiche connects,<br/>then set_ech_config_list"]
    T --> S["Server: BoringSSL answers<br/>or rejects with a retry list"]
    Q --> S
    S -->|accepted| W(("inner handshake<br/>on the wire"))
    S -->|TLS rejected| D["one redial with<br/>the retry list (superset)"]
    D --> W
    S -->|QUIC rejected| X["that dial fails:<br/>no QUIC retry"]
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| aes256-gcm-seal-retired-instructions | 14957 | scripts/count-ops.sh |
| aes256-gcm-open-retired-instructions | 15329 | scripts/count-ops.sh |
| syscalls-per-ech-handshake | UNBLESSED | scripts/count-ops.sh |
| user-space-copies-per-ech-handshake | UNBLESSED | no copy checker yet |
| seconds-per-ech-handshake | UNBLESSED | CI bench.yml (no cell yet) |
| ech-offers-accepted-by-the-stock-lane | 1 | ferrox-app-proxy::tests::vless_over_ech_tls_carries_an_echo |
| rejected-ech-offers-retried-once | 1 | ferrox-app-proxy::tests::a_rejected_ech_offer_retries_once_with_the_servers_list |
| ech-retries-that-ask-at-most-twice | 1 | ferrox-app-proxy::tests::a_retry_is_the_dials_last_ask |
| ech-offers-built-by-the-shaped-lane | 1 | ferrox-core-tls::shaped::hello::tests::a_real_ech_offer_hides_the_inner_name_under_the_public_one |
| quic-ech-offers-accepted | 1 | ferrox-app-quic::tests::an_ech_serving_lane_accepts_an_offer |
| quic-dials-that-offer-the-configured-list | 1 | ferrox-app-quic::tests::a_client_dial_offers_the_configured_ech_list |
| quic-lanes-that-fall-back-without-an-offer | 1 | ferrox-app-quic::tests::an_ech_serving_lane_answers_a_client_without_an_offer |
| heap-buffers-for-an-ech-cover | 1 | ferrox-core-tls::shaped::hello::tests::an_ech_cover_is_written_into_one_buffer |
| heap-buffers-for-an-hpke-context | 0 | ferrox-core-tls::hpke::tests::a_context_costs_no_allocations |
| heap-buffers-for-a-shaped-sealer | 0 | ferrox-core-tls::hpke::tests::a_shaped_sealer_costs_no_allocations |
| heap-buffers-for-an-ech-config | 1 | ferrox-core-tls::ech::tests::an_encoded_config_is_one_buffer |
| heap-buffers-for-a-real-ech-offer | 8 | ferrox-core-tls::shaped::hello::tests::an_enable_ech_offer_parses_in_place |
| seal-plaintext-buffer-moves | 0 | ferrox-core-tls::hpke::tests::an_owned_seal_appends_where_the_plaintext_lay |
<!-- counts:end -->

3 hot-path quantities gated at exactly 0; 3 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `security-ech` (security, implemented): client config list (raw, SVCB or DoH) offered and confirmed by both client lanes, sealed with RFC 9180 HPKE; ECH KEYS answered by a BoringSSL-backed listener, cached per identity and shared with quiche; the QUIC dial offers the same list; a rejected TLS offer redials once, a rejected QUIC dial fails; echSockopt marks the DNS socket.

## Security, stability and explainability improvements

- Bounded: `ech-retries-that-ask-at-most-twice` = 1 (checker: `ferrox-app-proxy::tests::a_retry_is_the_dials_last_ask`).

## Post-quantum (and when RSA is solved)

Crypto in play here: X25519. The handshake is TLS 1.3: X25519 key exchange and any RSA/ECDSA certificates fall to Shor, so recorded handshakes must be treated as forgeable by a future quantum adversary. AEAD session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the TLS layer; this method's wire does not change.

## Are we faster than pinned projects?

Not yet priced against a pinned comparator in CI; the counts above are the gate, and unmeasured cells stay `UNBLESSED`.

## What we removed



- **A boxed sealer and its encapsulation buffer.** The shaped offer keeps the 32-byte encapsulation and the sealer's context on the stack, and the cover's zero payload is written in place rather than staged.
- **The real offer's staged cover.** The cover header and its zero payload are written straight into the outer hello, so the offer no longer allocates a cover buffer or copies it in.
- **The inner hello's ciphertext buffer and the plaintext copy into it.** The inner body is reserved with room for its padding and tag, then sealed where it lies; the tag is appended and the caller copies one ciphertext into the cover instead of allocating a second buffer and copying the plaintext through it.
- **The parse copies and staged hello frames.** The config list is walked where it lies, the HPKE info is hashed from the config's own fields, and the inner transcript and outer hello are framed where they are written.
- **The cipher list's reallocations.** The outer hello reserves its cipher list to the table's exact length before the first suite, so a 16-entry profile no longer grows it through two reallocations.
- **The hidden name's clone and the public name's DNS temporary.** The offer moves the hello's hidden name instead of cloning it, and validates the public name as the borrowed config slice, so neither the old copy nor a validation `String` is allocated.
- **A config rebuild for the retry.** The rejected offer clones the parsed `TlsConfig`, replaces its `ech_config_list` `Arc`, and reuses every other field; no text is parsed again and no server name is resolved again.
- **A second accept loop for QUIC.** The listener's BoringSSL context is built once per identity and shared with quiche; the dial sets the list on the connection it already made.

What was **not** removed: the TLS retry costs one extra connection when a server rejects, and BoringSSL requires at least one retry config where Go/xray's `SendAsRetry=false` sends none. That list is kept on purpose: it lets a TLS xray or sing-box client recover without a second DNS query, so the rejected answer is a superset of xray's rather than a byte-for-byte copy, while an accepted offer is unchanged. QUIC pays no such extra connection because it has no rejection retry.


## Time

No matrix cell isolates ECH: the bench cells time a relay after the handshake, and a TLS ECH dial does one extra TCP/TLS handshake only when the server rejects the offer. No duration is quoted here. The byte order is the gate: accepted offers keep xray's inner handshake, while a rejected TLS offer follows this tree's one-retry path with the list BoringSSL returns where xray's `SendAsRetry=false` sends none.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/ech_dns.rs, crates/ferrox-core/src/tls/ech.rs, crates/ferrox-core/src/tls/hpke.rs
- go: ./transport/internet/tls/...
<!-- scope:end -->
