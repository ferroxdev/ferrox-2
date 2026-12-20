# TLS options

`tlsSettings.minVersion` and `maxVersion` are one protocol window on both roles. A dial applies the window to every client lane: the stock rustls builder, the shaped hello (its `supported_versions` list, its TLS 1.3 suites, its hybrid group and its key share), and the legacy BoringSSL context.

## Data path

```mermaid
graph TD
    C["config: tlsSettings"] --> V["version window:<br/>minVersion, maxVersion"]
    C --> U["curve list:<br/>curvePreferences"]
    C --> P["pins, rejectUnknownSni,<br/>masterKeyLog"]
    V --> S["stock rustls:<br/>builder_with_provider"]
    V --> H["shaped hello:<br/>versions, suites, shares"]
    V --> L["legacy BoringSSL:<br/>min/max proto"]
    U --> S
    U --> H
    U --> L
    P --> S
    P --> H
    P --> L
    S --> W(("handshake<br/>on the wire"))
    H --> W
    L --> W
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-tls-handshake | UNBLESSED | scripts/count-ops.sh |
| user-space-copies-per-tls-handshake | UNBLESSED | no copy checker yet |
| seconds-per-tls-handshake | UNBLESSED | CI bench.yml (no cell yet) |
| client-version-ceilings-narrowing-the-shaped-hello | 1 | ferrox-core-tls::shaped::hello::tests::a_client_version_ceiling_narrows_the_shaped_hello |
| client-version-ceilings-refused-by-the-stock-lane | 1 | ferrox-core-tls::rustls_backend::tests::a_client_version_ceiling_refuses_a_newer_listener |
| server-curve-lists-ordered-by-the-stock-lane | 1 | ferrox-core-tls::rustls_backend::tests::a_configured_server_curve_orders_the_listener_provider |
| server-curve-lists-picked-by-the-shaped-lane | 1 | ferrox-core-tls::shaped::server::tests::a_configured_server_curve_is_the_one_the_listener_picks |
<!-- counts:end -->

4 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `security-tls-options` (security, implemented): min/max version, curves, cipher suites, masterKeyLog, pinnedPeerCertSha256 and rejectUnknownSni on both roles; client bounds reach stock, shaped and legacy dials; server curves reach rustls, BoringSSL and the shaped listener; enableSessionResumption read but the shaped hello keeps no ticket.

## Security, stability and explainability improvements

- Counts above are the stability gate: every bound the wire carries is a checked row, and unmeasured quantities stay `UNBLESSED` instead of being quoted.

## Post-quantum (and when RSA is solved)

The handshake is public-key: static/ephemeral X25519 (Noise/REALITY/SSH/WireGuard shapes) falls to Shor, so a recorded handshake can be forged retroactively once a cryptographically relevant quantum computer exists. Symmetric AEAD/HMAC session keys lose only the Grover half. Migration is a hybrid key exchange (ML-KEM-768 + X25519) in the handshake layer — the record layer above it does not change.

## Are we faster than pinned projects?

Not yet priced against a pinned comparator in CI; the counts above are the gate, and unmeasured cells stay `UNBLESSED`.

## What we removed

- **A second hello for a version ceiling.** The shaped hello filters its existing version, cipher and group lists in place and re-encodes the message it already owns; it does not build a second preset.
- **A per-dial provider copy for server curves.** The rustls listener orders the provider it already clones for the cipher list, and BoringSSL sets the curve list on the context it already builds.
- **A cache key that could cross windows.** The client config key now holds both bounds, so two dials with different windows cannot share one built config.

What was **not** removed: P-521 remains unreachable on the rustls and shaped lanes because neither carries the group, and `useSystemCA`'s base-pool choice is still not read. A shaped ECH dial with a ceiling below 1.3 is refused, because the reference's ECH path is TLS 1.3 only.

## Time

No matrix cell isolates these fields: the bench cells time a relay after the handshake, and a window or group list changes which handshake is offered, not the per-byte path. No duration is quoted here.

<!-- scope:begin -->
- paths: -
- symbols: inbound_tls_identity, tls_identity_from_settings, tls_curves, tls_version, outbound_tls, curve_list, client_versions, server_versions, outbound_tls_reads_the_client_version_bounds, inbound_tls_identity_reads_the_version_bounds_and_suites
- go: ./transport/internet/tls/...
<!-- scope:end -->
