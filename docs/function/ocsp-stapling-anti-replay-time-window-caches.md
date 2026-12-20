# OCSP stapling and the anti-replay / time-window caches

xray-core's `ocspStapling` is a seconds interval on a `certificates` entry: its `setupOcspTicker` fetches the leaf's OCSP status on that interval and staples the answer into the handshake, and its cert-file reload rides the same interval, so one ticker serves both.

## Data path

```mermaid
graph TD
    C["config: ocspStapling N,<br/>oneTimeLoading"] --> P["tls_cert_entries:<br/>interval N, preload fetch"]
    P --> E["CertEntry.ocsp = interval + response"]
    E --> R{"lane"}
    R -->|rustls, REALITY| K["CertifiedKey.ocsp = response"]
    R -->|BoringSSL| B["context stapling on;<br/>status set per connection"]
    R -->|shaped| S["CertificateStatus after<br/>the chain"]
    K --> W(("handshake"))
    B --> W
    S --> W
    W --> V["client: staple into the<br/>chain verifier"]
    F["renew ticker"] --> O["staple_for: AIA, CertID,<br/>HTTP POST"]
    O --> E
    H["vmess header"] --> SH["SessionHistory:<br/>user+key+iv, 3 min"]
    SH --> A["admit or refuse"]
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-relayed-megabyte | UNBLESSED | scripts/count-ops.sh |
| relay-staging-copies-per-byte | UNBLESSED | no copy checker yet |
| seconds-per-relayed-megabyte | UNBLESSED | .github/workflows/bench.yml |
| ocsp-fetch-unit-tests | 11 | ferrox-core-tls::ocsp::tests |
| ocsp-handshake-witness-tests | 5 | ferrox-core-tls::rustls_backend::tests::a_stapled_identity_reaches_the_client_and_is_checked |
| vmess-history-tests | 4 | ferrox-app-vmess::tests::the_history_refuses_a_session_within_its_lifetime |
| ocsp-config-tests | 1 | ferrox-app-config::tests::an_ocsp_stapling_entry_records_the_ticker_and_renews_with_it |
<!-- counts:end -->

4 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `ocsp-stapling-anti-replay-time-window-caches` (security, implemented): ocspStapling fetches the leaf's OCSP status on the shared ticker and staples it on rustls, BoringSSL and shaped lanes; VMess session history refuses a header's user, body key and IV inside 3 min (30 s sweep) beside the auth-id and salt windows.

## Security, stability and explainability improvements

- Counts above are the stability gate: every bound the wire carries is a checked row, and unmeasured quantities stay `UNBLESSED` instead of being quoted.

## Post-quantum (and when RSA is solved)

The handshake is public-key: static/ephemeral X25519 (Noise/REALITY/SSH/WireGuard shapes) falls to Shor, so a recorded handshake can be forged retroactively once a cryptographically relevant quantum computer exists. Symmetric AEAD/HMAC session keys lose only the Grover half. Migration is a hybrid key exchange (ML-KEM-768 + X25519) in the handshake layer — the record layer above it does not change.

## Are we faster than pinned projects?

Not yet priced against a pinned comparator in CI; the counts above are the gate, and unmeasured cells stay `UNBLESSED`.

## What was removed, and what was not

- **The "parse `ocspStapling` as a ticker only" shape.** The field already named the reload interval; now it names the staple fetch on the same one, for file-backed and inline entries alike, and `reload_interval` takes the min of both. `reread` compares a fresh fetch against what the listener serves, not what the config started with, so one new response swaps the config once and a steady cache re-reads forever returns false (`a_renewed_staple_swaps_the_served_response`, `a_file_backed_listener_reloads_the_certificate_it_serves`).
- **The missing VMess session cache.** `SessionHistory`-less headers were admitted twice; the admission now refuses inside the lifetime, with the sweep folded into the check itself so no extra thread exists. `the_history_refuses_a_session_within_its_lifetime`, `the_history_names_the_user_and_the_body_material` and `the_history_sweeps_its_expired_entries` carry the three verdicts.
- **The shaped lane's refusal of a status message.** A shaped server now answers with `CertificateStatus` after the chain when its cert staples, and the shaped client consumes it before the exchange instead of reading it as unexpected (`a_shaped_client_consumes_a_stapled_chains_status`).
- **No second stapling mechanism.** xray-core-rust wraps the resolver in `ocsp-stapler`'s background worker; this tree staples by attaching the response to the `CertifiedKey` every lane already builds, and refreshes through the cert ticker it already runs. The costs that were *not* removed: no client lane in this tree validates the staple — the rustls verifier traces it, the Boring lane passes an empty response to its verify callback, and the shaped client carries it to the same chain verifier — and the configured `https` responder is refused: Go's `http.Post` would dial it, and this fetch is `http`-only, so a cert naming only `https` responders staples nothing, warned once at load.
- **The fetch is bounded once connected, not in total.** xray's fetch blocks dialing with no bound; the fetch here bounds each read and write at 10 s and caps the response at 64 KiB, and the connect runs on the process's own timeout the way `reality`'s splice dials, so a slow drip responder can hold the ticker thread far longer than any one timeout. That is the named ceiling: a slower responder gives up where Go holds a single write open.

## Time

**Not measured yet.** Stapling changes handshake bytes, not a relay hot path; the `benchmark-matrix.yml`, `bench.yml` and `parity.yml` CI cells that would exercise a stapled listener run in CI, and no CI artefact has been read. The benchmark is the dispatch, never a laptop run.

<!-- scope:begin -->
- paths: crates/ferrox-core/src/tls/ocsp.rs
- symbols: server_config, reality_server_config, tls_cert_entries, start_cert_ticker, http
- go: ./common/ocsp/..., ./transport/internet/tls/..., ./proxy/vmess/aead/..., ./proxy/vmess/encoding/..., ./proxy/shadowsocks_2022/..., ./proxy/vless/encryption/...
<!-- scope:end -->
