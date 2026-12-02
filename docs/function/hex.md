# Hex

One pair table and one value table replace the per-nibble char push and the four-arm range match every hex reader in the tree carried separately. `realm`, `foxy::account`, `psiphon_dns`, `httpheader`, `masque`, `trojan` and `hysteria` call this module, so a rendezvous nonce, a header field and a config key pay the same two loads a byte.

## Data path

```mermaid
graph TD
    A["bytes: a rendezvous nonce, a header field, a config key"] --> B["encode: PAIRS[byte * 2 .. + 2]"]
    B --> C["Vec<u8>, then String::from_utf8"]
    D["text: even-length hex"] --> E["decode: VALUES[hi] | VALUES[lo]"]
    E -->|any 0xFF| F["None: odd length or a bad digit"]
    E -->|both < 16| G["hi << 4 | lo"]
    C --> H["the wire or the config"]
    G --> H
```

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-encode | UNBLESSED | scripts/count-ops.sh |
| staging-copies-per-byte | UNBLESSED | not measured |
| seconds-per-encode | UNBLESSED | .github/workflows/bench.yml |
<!-- counts:end -->

## Time

Not measured yet. `scripts/method-ops.txt` carries the two probe pairs this page reads: `hex::tests::the_hex_tables_cost_one_load_a_byte` prices `encode_into` against a per-nibble char push and `decode_into` against a four-arm range match, and the `ops.yml` artefact turns the four rows from `UNBLESSED` into numbers. The behavioural gate is `hex::tests::the_tables_agree_with_the_range_match_at_every_octet`, which walks every octet for encode and every two-octet pair for decode.

<!-- scope:begin -->
- paths: crates/ferrox-core/src/hex.rs
<!-- scope:end -->
