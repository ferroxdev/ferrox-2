# The `tls` utility group

The `tls` command carries the four tools xray registers beside its transport config: `cert` mints a P-256 leaf or CA, `hash` reads a PEM or DER chain and prints one SHA-256 row per certificate, `ping` reads the offered chain over a TLS handshake, and `ech` mints or restores an ECH config list. The parsers and wire shapes are the reference's; the fast paths here only replace copies, per-character pushes and repeated scans with the same bytes.

## Data path

```mermaid
graph TD
    A["tls cert|hash|ping|ech"] --> B{"subcommand"}
    B -- cert --> C["mint_certificate: rcgen P-256"]
    B -- hash --> D["parse_certificates: PEM or DER chain"]
    B -- ping --> E["handshake: rustls ClientConnection"]
    B -- ech --> F["ech_from_private / restore_ech"]
    C --> G["certificate_json / pem_block"]
    D --> H["hex_digest: shared hex table"]
    E --> H
    F --> I["ech_config: direct length prefixes"]
    H --> J["hash_output / report_lines: direct rows"]
    I --> K["ECH config and key buffers"]
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
<!-- counts:end -->

Every count names its checker inline.

## Why we're a superset

Ledger row `tls-tool` (surface, implemented): the `docs/function` table: the `tls cert`/`hash`/`ping`/`ech` tools share the reference's parsers and wire shapes; counts live on the page.

## Security, stability and explainability improvements

- Counts above are the stability gate: every bound the wire carries is a checked row, and unmeasured quantities stay `UNBLESSED` instead of being quoted.

## Post-quantum (and when RSA is solved)

The handshake is TLS 1.3: X25519 key exchange and any RSA/ECDSA certificates fall to Shor, so recorded handshakes must be treated as forgeable by a future quantum adversary. AEAD session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the TLS layer; this method's wire does not change.

## Are we faster than pinned projects?

Not yet priced against a pinned comparator in CI; the counts above are the gate, and unmeasured cells stay `UNBLESSED`.

## Time

Not measured as a duration yet. `scripts/method-ops.txt` carries the paired `tls_tool::tls_cost` probes this page reads; `ops.yml` publishes their retired-instruction counts in the `method-ops` artefact. Every fast path is asserted against its old walk by the same test.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/tls_tool.rs
<!-- scope:end -->
