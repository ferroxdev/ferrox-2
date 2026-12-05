# Hex

One pair table and one value table replace the per-nibble char push and the four-arm range match every hex reader in the tree carried separately. `realm`, `foxy::account`, `psiphon_dns`, `httpheader`, `masque`, `trojan` and `hysteria` call this module, so a rendezvous nonce, a header field and a config key pay the same two loads a byte. The wide path goes further where the host answers: decode reads thirty-two ASCII octets as one SSSE3 block into sixteen bytes, and encode writes sixty-four lowercase octets per AVX2 block. A shorter tail, or a CPU without the feature, keeps the table path and the same bytes.

## Data path

```mermaid
graph TD
    A["bytes: a rendezvous nonce, a header field, a config key"] --> B["encode: AVX2 32-octet block,<br/>then PAIRS[byte * 2 .. + 2]"]
    B --> C["Vec<u8>, then String::from_utf8"]
    D["text: even-length hex"] --> E["decode: SSSE3 32-octet block,<br/>then VALUES[hi] | VALUES[lo]"]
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

The `ops.yml` artefact prices the three probe pairs this page reads. `hex::tests::the_vector_block_costs_one_lane_a_pair` holds the 16-octet table encode at 1 865 Ir against 5 001 for the scalar pair loop (2.68x); `hex::tests::the_decode_kernel_costs_the_nibble_table` holds the SSSE3 block at 3 438 Ir against 16 448 for the scalar pair loop (4.78x); `hex::tests::the_wide_hex_kernel_costs_the_table` holds the AVX2 block at 918 Ir against 5 310 for the scalar table loop (5.78x). The behavioural gate is `hex::tests::the_tables_agree_with_the_range_match_at_every_octet`, which walks every octet for encode and every two-octet pair for decode.

<!-- scope:begin -->
- paths: crates/ferrox-core/src/hex.rs
<!-- scope:end -->
