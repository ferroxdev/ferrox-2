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

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
<!-- counts:end -->

## Time

Not measured as a duration yet. `scripts/method-ops.txt` carries the paired `tls_tool::tls_cost` probes this page reads; `ops.yml` publishes their retired-instruction counts in the `method-ops` artefact. Every fast path is asserted against its old walk by the same test.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/tls_tool.rs
<!-- scope:end -->
