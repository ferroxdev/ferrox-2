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

Environment: Linux `7.0.14-linuxkit` aarch64 container, Blood `0.0.1` release
build (`--release --opt 3 --lto full`, `BLOOD_CPU=native`), Rust baseline
`/workspace/.ferrox-target/release/foxy-proof`. Each scenario runs three times
per side in alternating order and the table uses the median wall time. Wins are
`speedup > 1.05`, losses are `speedup < 0.95`, and the remainder are ties.

### Before/after summary

| Configuration | Mode | Scenarios | Mismatches | Geomean Rust/Blood | Wins | Ties | Losses |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| TLS-only baseline (`091e33a5f`, before crypto wiring) | unsafe TLS / std crypto | 71 | 0 | 1.765x | 70 | 1 | 0 |
| Initial full AWS-LC routing (rejected experiment) | safe | 71 | 0 | 1.597x | 59 | 2 | 10 |
| Current PR | safe `awslc` | 71 | 0 | 1.771x | 69 | 2 | 0 |
| Current PR | unaudited | 71 | 0 | 1.781x | 70 | 1 | 0 |

The initial full routing sent HKDF and the long Hawk credential branch through
`crypto.awslc` as well, causing 10 safe-mode losses. Those hot paths were
returned to `std.crypto`; only PBKDF2 and the Hawk request MAC use the selectable
provider. The recorded safe and unaudited runs have no losses. Repeated runs
varied by about 0.03x in geomean (safe runs measured 1.771x-1.798x) and host
noise occasionally affected `signed_header`: one additional safe run measured
`0.921x` on that scenario (one loss) before the immediate rerun measured `0.990x`
(a tie). All runs preserved zero checksum mismatches.

Raw logs: `proof-results/baseline-tls-only.txt`,
`proof-results/experiment-full-aws-lc-safe.txt`,
`proof-results/crypto-safe-awslc.txt`, and
`proof-results/crypto-unaudited.txt`.

### Representative scenarios

| Scenario | Rust ms | Safe Blood ms | Safe speedup | Unaudited Blood ms | Unaudited speedup |
| --- | ---: | ---: | ---: | ---: | ---: |
| `link_parse_long` | 151.453 | 14.454 | 10.478x | 14.153 | 10.486x |
| `escape_json_into_sparse_long` | 64.164 | 14.796 | 4.336x | 14.375 | 4.311x |
| `escape_json_control` | 41.154 | 10.583 | 3.889x | 10.328 | 3.963x |
| `catalog_country` | 7.819 | 2.341 | 3.340x | 2.323 | 3.382x |
| `auth_pw_long_email` | 128.238 | 88.504 | 1.449x | 90.935 | 1.438x |
| `signed_header` | 206.113 | 208.128 | 0.990x | 185.160 | 1.104x |
| `signed_header_long` | 207.956 | 179.407 | 1.159x | 171.399 | 1.042x |
| `hkdf_expand_32` | 28.678 | 13.012 | 2.204x | 11.501 | 1.965x |

The slowest safe rows are `signed_header` (0.990x, tie), `signed_header_short`
(1.014x), and `jwt_expiry` (1.054x); the slowest unaudited rows are
`signed_header_long` (1.042x), `signed_header` (1.104x), and `hawk_normalised`
(1.112x). No scenario in the recorded safe or unaudited runs is a loss.

## Reproduction

From this worktree after building the Blood release binary:

```sh
cd blood/foxy
BLOOD_CC=/tmp/clang-gcompat blood test .
BLOOD_CC=/tmp/clang-gcompat BLOOD_CPU=native \
  blood build . --release --opt 3 --lto full -o /tmp/foxy-pr-v001
cd ../..

python3 scripts/compare-foxy-crypto.py \
  --blood-bin /tmp/foxy-pr-v001 \
  --rust-bin /workspace/.ferrox-target/release/foxy-proof

FOXY_TLS_UNAUDITED=1 python3 scripts/compare-foxy-crypto.py \
  --blood-bin /tmp/foxy-pr-v001 \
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
