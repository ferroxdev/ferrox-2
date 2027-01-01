# Foxy crypto provider proof

This document records the red/green tests, checksum equivalence, and before/after
benchmarks for the Foxy crypto provider change.

## Change under review

- The default safe path selects `tls.awslc` and `crypto.awslc`.
- `--unaudited` (and the existing aliases) selects `tls.Unaudited` and
  `crypto.Unaudited`.
- `crypto.Crypto` backs the Foxy password stretch (`auth_pw`, PBKDF2-SHA256) and
  the Hawk request MAC (`signed_header`). HKDF, unkeyed hashing, and the
  long-token Hawk credential branch stay on `std.crypto` for performance.
- The binary still contains the bundled native libraries for both providers;
  this change selects providers at runtime and does not remove native linkage.
  The unaudited path is not audited and must not be used for untrusted traffic.

## Test proof: red before, green after

The provider regression test is `blood/foxy/crypto_provider_tests.blood`. It
asserts the Rust proof checksums through both the safe `crypto.awslc` provider
and the unaudited `crypto.Unaudited` provider.

An initial test-only commit (`687be4e71`) was created on top of the pre-change
baseline (`335bab2d6`). It fails before the provider wiring:

```sh
cd blood/foxy
BLOOD_CC=/tmp/clang-gcompat blood test .
# exit 2
# [load] rejected unbound_name: crypto.awslc.Sys is not bound
# [load] rejected unbound_name: crypto.Unaudited is not bound
# listed=0 picked=0 executed=0 passed=0 failed=0 skipped=0 refused=1
```

After applying the TLS and crypto provider commits (`48e860e9b`,
`cafff7577`), the same command is green:

```sh
BLOOD_CC=/tmp/clang-gcompat blood test .
# ok listed=0 picked=110 executed=110 passed=110 failed=0 skipped=0 refused=0
```

Raw logs: `proof-results/crypto-red-before.txt` and
`proof-results/crypto-green-after.txt`.

`BLOOD_CC=/tmp/clang-gcompat` is only the local Alpine/musl link wrapper for
AWS-LC's `__fprintf_chk`; CI supplies its own linker setup.

## Functional and checksum proof

The two new tests assert these Rust proof checksums through both providers:

| Operation | Input | Expected checksum |
| --- | --- | --- |
| `auth_pw` | 300-byte email + `stretched-password-value` | `12063032925846273872` |
| `signed_header` | POST 4096-byte body, `nonce-0123456789` | `1856774645188589415` |

Both benchmark runs below compare all 71 shared Blood/Rust proof scenarios for
3 alternating repetitions per implementation. Every run had `same=True` for
every scenario and `mismatches 0`; the failing command exits non-zero on any
mismatch.

## Performance proof

Environment: Linux `7.0.14-linuxkit` aarch64 container, Blood `0.2.0` release
build (`--release --opt 3 --lto full`, `BLOOD_CPU=native`), Rust baseline
`/workspace/.ferrox-target/release/foxy-proof`. Each scenario runs three times
per side in alternating order and the table uses the median wall time. Wins are
`speedup > 1.05`, losses are `speedup < 0.95`, and the remainder are ties.

### Before/after summary

| Configuration | Mode | Scenarios | Mismatches | Geomean Rust/Blood | Wins | Ties | Losses |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| TLS-only baseline (`091e33a5f`, before crypto wiring) | unsafe TLS / std crypto | 71 | 0 | 1.765x | 70 | 1 | 0 |
| Initial full AWS-LC routing (rejected experiment) | safe | 71 | 0 | 1.597x | 59 | 2 | 10 |
| Current PR | safe `awslc` | 71 | 0 | 1.798x | 69 | 2 | 0 |
| Current PR | unaudited | 71 | 0 | 1.782x | 70 | 1 | 0 |

The initial full routing sent HKDF and the long Hawk credential branch through
`crypto.awslc` as well, causing 10 safe-mode losses. Those hot paths were
returned to `std.crypto`; only PBKDF2 and the Hawk request MAC use the selectable
provider. The final safe and unaudited configurations have no losses. Repeated
runs varied by about 0.02x in geomean (for example safe runs measured 1.779x
and 1.798x), while preserving zero mismatches and zero losses.

Raw logs: `proof-results/baseline-tls-only.txt`,
`proof-results/experiment-full-aws-lc-safe.txt`,
`proof-results/crypto-safe-awslc.txt`, and
`proof-results/crypto-unaudited.txt`.

### Representative scenarios

| Scenario | Rust ms | Safe Blood ms | Safe speedup | Unaudited Blood ms | Unaudited speedup |
| --- | ---: | ---: | ---: | ---: | ---: |
| `link_parse_long` | 148.073 | 14.261 | 10.383x | 14.554 | 10.210x |
| `escape_json_into_sparse_long` | 61.283 | 14.406 | 4.254x | 14.203 | 4.343x |
| `escape_json_control` | 39.330 | 10.217 | 3.849x | 10.105 | 4.019x |
| `catalog_country` | 7.970 | 2.303 | 3.460x | 2.396 | 3.267x |
| `auth_pw_long_email` | 124.349 | 86.868 | 1.431x | 98.728 | 1.265x |
| `signed_header` | 199.778 | 197.926 | 1.009x | 184.694 | 1.077x |
| `signed_header_long` | 179.646 | 177.116 | 1.014x | 170.886 | 1.041x |
| `hkdf_expand_32` | 22.229 | 11.210 | 1.983x | 11.184 | 2.083x |

The slowest safe rows are `signed_header` (1.009x), `signed_header_long`
(1.014x), and `hawk_normalised` (1.095x); the slowest unaudited rows are
`signed_header_long` (1.041x), `signed_header` (1.077x), and `hawk_normalised`
(1.090x). No scenario in any accepted configuration is a loss.

## Reproduction

From this worktree after building the Blood release binary:

```sh
cd blood/foxy
BLOOD_CC=/tmp/clang-gcompat blood test .
BLOOD_CC=/tmp/clang-gcompat BLOOD_CPU=native \
  blood build . --release --opt 3 --lto full -o /tmp/foxy-pr-v020
cd ../..

python3 scripts/compare-foxy-crypto.py \
  --blood-bin /tmp/foxy-pr-v020 \
  --rust-bin /workspace/.ferrox-target/release/foxy-proof

FOXY_TLS_UNAUDITED=1 python3 scripts/compare-foxy-crypto.py \
  --blood-bin /tmp/foxy-pr-v020 \
  --rust-bin /workspace/.ferrox-target/release/foxy-proof
```

## Limits

- The 40 newer Rust-only proof scenarios are not implemented in Blood and are
  not covered by these results.
- These are synthetic proof scenarios, not a full production service workload;
  full CLI RSS/CPU comparison remains blocked on this musl host.
- No RSS reduction is claimed. The common binary still links the native
  libraries needed by both provider modes.
- The unaudited crypto/TLS providers have no security guarantee.
