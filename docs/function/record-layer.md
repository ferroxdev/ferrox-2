# The record layer: one ChaCha20 ladder, one Poly1305, one AES-GCM

Every AEAD method in this tree ends here. Shadowsocks, VMess and XTLS Vision never touch a cipher primitive of their own; they call `record::fill_exact` and `record::fill_exact_with_head`, and the only thing above this rung that knows a block is 64 bytes long is `ferrox-bench`.

## Data path

```mermaid
graph TD
    A["fill_exact_with_head, len bytes"] --> B["base_state: constants,<br/>key, nonce, counter 0"]
    B --> Z0{"x86_64 with avx512f, and 1024 bytes or more?"}
    Z0 -- yes --> Z["16 broadcasts, one word per register,<br/>the sixteen blocks in the lanes"]
    Z --> ZT["10 double rounds over all sixteen,<br/>the diagonal is a register rename"]
    ZT --> ZU["add the base back, then four index stages:<br/>each swaps one bit of the register name<br/>with one bit of the lane"]
    ZU --> ZV["xor a whole block at a time<br/>into the caller's buffer,<br/>sixteen blocks a pass"]
    ZV --> ZW{"another whole pass?"}
    ZW -- yes --> Z
    ZW -- no --> C{"a wide target, and 512 bytes or more?"}
    Z0 -- no --> C
    C -- yes --> S["16 broadcasts, one word per register:<br/>aarch64 keeps two sets of four,<br/>x86_64 one set of eight, the blocks in the lanes"]
    S --> T["10 double rounds over every set,<br/>the diagonal is a register rename"]
    T --> U["add the base back,<br/>transpose one row of eight blocks"]
    U --> V["xor into the caller's buffer,<br/>eight blocks a pass"]
    V --> W{"a whole pass left?"}
    W -- yes --> S
    C -- no --> D["counters: NST states, each holding<br/>CHUNKS consecutive block counters"]
    D --> E["10 double rounds,<br/>quarter round then diagonalise"]
    E --> F["state + base, 16 bytes per chunk"]
    F --> G{"more than a group left?"}
    G -- yes --> D
    W -- no --> H
    G -- no --> H["one group sized to the blocks left,<br/>the last stored partial,<br/>the single-block path for what the clamp cannot cover"]
    H --> I(("buffer, in place, nothing discarded"))
    J["decrypt_in_place, len bytes"] --> K["poly_key: block 0 only,<br/>32 bytes, no body"]
    K --> L["Poly1305 over the ciphertext<br/>pad_to_block per section"]
    L --> M{"tag matches?"}
    M -- no --> N(("caller's buffer,<br/>still ciphertext, no keystream written"))
    M -- yes --> O["fill_exact from block 1,<br/>into the caller's buffer"]
    O --> P(("plaintext, in place,<br/>no staging buffer"))
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-megabyte | UNBLESSED | scripts/count-ops.sh |
| user-space-copies-per-megabyte | UNBLESSED | no copy checker yet |
| seconds-per-megabyte | UNBLESSED | CI bench.yml (gate 3) |
| discarded-keystream-blocks | 0 | ferrox-bench-gate-2 |
| allocations-per-fill | 0 | ferrox-bench-gate-2 |
| zero-filled-bytes-per-fill | 0 | ferrox-bench-gate-2 |
| blocks-per-byte | 1/64 | ferrox-bench-gate-2 |
| blocks-per-iteration | 8 | ferrox-core-chacha::backend |
| blocks-per-iteration-on-avx512 | 16 | ferrox-core-chacha::backend |
| fused-head-blocks | 1 | ferrox-core-record::tests::the_head_is_the_references_own_first_block_and_the_rest_is_unshifted |
| backends-a-differential-test-cannot-lie-to | 6 | ferrox-bench-gate-1 |
| poly1305-stride2-probe-instructions | 307349 | ferrox_core::poly1305::tests::stride_new_probe |
<!-- counts:end -->

3 hot-path quantities gated at exactly 0; 4 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `record-layer` (record, implemented): the rung every AEAD method sits on.

## Security, stability and explainability improvements

- Zero on the measured path: `allocations-per-fill` = 0 (checker: `ferrox-bench-gate-2`).

## Post-quantum (and when RSA is solved)

Crypto in play here: ChaCha20-Poly1305. The handshake is TLS 1.3: X25519 key exchange and any RSA/ECDSA certificates fall to Shor, so recorded handshakes must be treated as forgeable by a future quantum adversary. AEAD session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the TLS layer; this method's wire does not change.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `allocations-per-fill` = 0. CI-priced ratios are recorded in the [benchmark matrix](../benchmarks/matrix.md).

## What we removed



- **Thirteen stack moves a double round, and four operations a quarter round.** `vprold` makes all four of a quarter round's rotations one instruction where `avx2` spends a shift, a shift and an or on each of the two that are not byte moves, and the thirty-two-register file holds sixteen live state words with room for the temporaries that a sixteen-register file has to send to the frame: the AVX2 pass's round loop body moves thirteen `vmovdqa` against the frame for eight blocks, while the AVX-512 pass's body for sixteen blocks has no stack operand at all. The totals are read from emitted assembly, not from a checker, so no instruction-per-byte figure is claimed.
- **Six lane permutations a double round a block on `aarch64`, and ten single-cycle shuffles a double round a state on `x86_64`.** Both lane layouts diagonalise by rotating the lane order of the row registers: `neon::N4` spends six `vext` a double round for its one block, so a block's twenty rounds pay sixty permutations, and `avx2::A8` spends six `vpshufd` and four `vpshufb` a double round for its two blocks, forty shuffles a double round for the eight blocks it holds. The pass diagonalises by *naming*: one state word per register and the blocks in the lanes means the four registers of a diagonal quarter round are the four registers of the column one, so the rotation is free and the only shuffles left are the two byte-level rotations of each quarter round — two a block a double round, against five on `x86_64` and six on `aarch64`. What the pass pays instead is one transpose of four registers per row of blocks at the store. Nothing else moves: the quarter round, the ten double rounds and the keystream bytes are the same, and the pass's equality with the ladder is asserted at every length before gate 3 times either side — `soa::tests::the_eight_block_pass_is_the_ladder_at_every_length` on `aarch64` and `avx2::tests::the_eight_block_pass_is_the_ladder_at_every_length` on `x86_64`, both at every length to two passes and six start counters, with the one-time key compared beside the ciphertext.
- **The remainder of a record stays with the ladder.** The pass was tried on the tail — the blocks a whole pass cannot cover — and the bench's own gate rejects it there: at 256, 257 and 319 bytes the fill reads slower than this tree's own reference. The arithmetic is the pass's setup: a pass broadcasts its sixteen words, runs its ten double rounds and transposes its four rows before it stores anything, and that setup is only amortised over a whole pass — eight blocks, or sixteen where the machine has `avx512f`. A tail is by definition shorter than a pass, so the setup is never amortised there, and the ladder's group — sized to the blocks that are left — asks for exactly the blocks the caller asked for. Worth naming: the pinned crate's bar and this tree's own reference bar *disagree* about the pass below a pass (the pass reads faster than the crate at 319 B and 256 B on the two `x86_64` runners), because the crate is slower than this tree's own reference; the bar that governs is this tree's, so the ladder stands.
- **What the pass did not remove, on purpose.** Below 512 bytes both targets are still their lane ladder: a pass pays its setup for eight blocks whether eight are wanted or one, and a group sized to the blocks that are left asks for exactly the blocks the caller asked for. The single-block path that closes a call — one dependent round chain, which is the whole cost of a short record — is still there for a block or less, and it is the one place the calibration decides: it timed sixty-four *independent* blocks per core, which measures the throughput of a wide register file and not the latency of one block with nothing beside it to issue, and read the lanes as the faster tail on machines where one block does not fill the four-lane core. It counts each call from the word the one before it wrote, so the loop is the dependent chain the tail actually pays for, and the same verdict test still checks that the two cores agree byte for byte before the verdict is trusted. The MAC beside the keystream is untouched by this slice, and the limb extraction from the earlier slice is not a clean win: five `TBL4` lookups a group reads faster than the scalar windows on one runner and slower on the other, and it is named here rather than left as a win.
- **Keystream that was generated and thrown away.** Gate 2 compares the block count the ladder reports against `ceil(len / 64)` at every length in a 0..=65 537 sweep and at six start counters, and fails on any excess. The `chacha20` crate the reference uses fills a keystream buffer *four blocks at a time* on every backend it ships, which is what makes a short call expensive; the ladder here sizes its last group to the blocks that are left and only rounds up to a state's width — two blocks on `x86_64`, one on `aarch64` — so the blocks a length asks for are the blocks a length pays for, and the count it reports is `ceil(len / 64)` at every length. `record::blocks_with_head_match` is the same accounting for the fused head: an empty body plus a 32-byte head is one block, not two. Two things that are *not* zero, named rather than claimed: a two-block state computes its second block whether or not the buffer carries it on `x86_64`, and a pass of eight blocks carries its lanes whether or not a headed buffer stores all of them. Neither is a *discarded* block in the table's sense — the table's row is the count the ladder reports, which gate 2 sweeps against `ceil(len / 64)` — they are lanes of an instruction that was already being issued.
- **The standalone encryption of the tag mask is one `encrypt1v` fewer wherever a four-block remainder reaches the ladder.** AES-GCM seals its tag under `E(K, ctr_be(1))` and every seal paid a full `encrypt1v`/`encrypt1v_256` (10/14 rounds and its own dependent chain) to compute that one block, then immediately began a CTR pass whose first ladder group encrypts counters 2..5. On the portable ladder the mask rides in that first group's batch as a fifth block (`Lanes::encrypt5`/`encrypt5_256`), so a seal pays one five-block encryption for both when the ladder sees at least four message blocks, and the identical standalone encryption below it. The eight-block engines narrow that: on `aarch64` seals of 512 bytes or less (`SHORT_SEAL_BYTES`) take the separate CTR-then-GHASH short path and batch its eight-block groups there, and above it (and on `x86_64`, where whole 128-byte groups run first) only the remainder reaches the ladder, so batching still depends on the remainder holding four blocks — a 128-byte `x86_64` seal leaves no remainder and still encrypts the mask alone. The five-block batch costs no new block count, only a second call where the standalone encryption sat beside the pass, and no AES round count is claimed here without a timing measurement. What it did not remove, and is named rather than claimed: below four ladder blocks the mask is still encrypted alone, and the open path still encrypts it separately at the end, because open authenticates before it decrypts and has no CTR group to ride in yet. The checker is the differential sweep itself — `aesgcm::tests::is_byte_identical_to_the_crate_it_replaces` and the 256-bit twin both seal at every length in `sweep_lengths()` (dense 0..=300 plus the pass-straddling lengths), so a mask encrypted at the wrong counter or dropped before `finish` fails on the empty message first.
- **The crate delegation at 256–512 bytes and the two four-block AES chains inside every eight-block group.** On `aarch64`, `Aes128Gcm` and `Aes256Gcm` routed lengths 256 through 512 bytes through an embedded `aes-gcm` cipher, so the same work ran behind an extra enum dispatch and boxed state while the benchmark compared the crate against that wrapper. Every eight-block group also called `encrypt4` twice in sequence, so the second four blocks waited for the first four's dependencies instead of issuing beside them. `arm.rs` runs all eight blocks of each group through one unrolled round sequence (`encrypt8`/`encrypt8_256`), and `mod.rs` carries no embedded crate cipher or short-band dispatch: the Arm engine owns `seal_in_place`, `seal_from`, `seal_from_uninit` and `open_in_place` at every length. The differential sweeps (`is_byte_identical_to_the_crate_it_replaces` and its 256-bit twin, dense 0..=300 plus the pass-straddling lengths including 511/512/513, 1400, 4096 and 8171) assert the bytes and tags against the crate at every length before Gate 10 times the 256 and 512 byte rows. What this did not remove: the short path at 512 bytes and below still runs CTR before GHASH rather than fusing them, the GHASH grouping and powers are unchanged, and the non-aarch64 backends and crate fallback are unchanged.
- **A per-call allocation and a memset.** Gate 2 runs the fill under a `#[global_allocator]` that separates `alloc` from `alloc_zeroed`, and requires exactly zero of each at every length. A `Vec<u8>` staging buffer per call, or a `vec![0; len]` that the caller then overwrites, both fail that gate — which is the same finding Zray recorded in its own hot-path allocator gate, where `vec![0u8; n]` "zeroes up to 64 KiB that the read then overwrites".
- **The 64-byte staging buffer every open carried.** A ChaCha20-Poly1305 open has to authenticate the *ciphertext*, so it cannot decrypt before the tag is checked and it cannot check the tag after the buffer holds plaintext. The way out is that Poly1305 needs no keystream at all: `aead.rs` derives the one-time key, authenticates the ciphertext in place, compares the tag, and only then calls `fill_exact(key, nonce, 1, buf)`. The old shape generated the first 64 bytes of body keystream into a `[u8; 64]` on the stack, XORed them back into the caller's buffer with a 64-iteration scalar loop, and then called `fill_exact(key, nonce, 2, rest)` for the tail. Three things went with it: the staging buffer and its zero-fill, the scalar loop, and the split. The block count is identical at every length (`1 + ceil(len/64)` before and after) and the panic threshold is identical, because `fill_exact_with_head` on a 64-byte head plus `fill_exact` from block 2 on the tail already cost two passes. This is the order `aesgcm::open_impl` in this same tree has always used — GHASH over the ciphertext, verify, then CTR — so the AEADs agree about when plaintext appears. The 6 000-case sweep `aead::tests::every_decrypt_matches_the_crate_it_replaces` is what proves the reorder is byte-identical: it opens with the `chacha20poly1305` crate and compares, and it also checks that a forged tag leaves the buffer encrypted.
- **A second `update` and a wasted `absorb(&[])` per padded section.** `Poly1305::pad_to_block` zeroes `buffer` up to a block and absorbs it in one call, replacing `update(&[0u8; 16][..slack])`, which cost a call, a `min`, two bounds checks and a *dynamically sized* `memcpy` for 1..15 bytes. Padding
- **The empty `absorb` at both ends of every record.** `Poly1305::update` called `absorb(&data[..whole])` and copied `rest` even when `whole` was zero and `rest` was empty, which is exactly the shape of every padding call: a dispatch, three length compares, eight loads of `r`/`s`/`h`, three stores and a call, for no bytes. `update` guards both, and both 4-lane ladders call `absorb_one_block_chain` directly instead of recursing through `absorb` when the head is zero blocks — which is every 64-byte-aligned record, so every 8 KiB VMess frame on the AVX2 and NEON-4 rungs.
- **The head pass above the length where it pays.** The seal fuses block zero's head into the body only up to 448 bytes, the longest message where the fused pass still saves an invocation. Above that it uses the two-call shape: the fused pass fills whole passes, and the head branch is then a cost rather than a saving. Across the whole-pass rows both sides run the same two-call shape and a ratio there is the harness's own noise. `aead::tests::the_seal_is_the_unfused_seal_on_both_sides_of_the_fused_head_cutoff` compares the in-place, from and uninit seals with the unfused two-call shape at 447, 448 and 449 bytes and at the whole-pass lengths, and `framing::aead_seal_row` still asserts identical bytes and tags at all seven gate lengths. What it did not remove: the MAC still reads the ciphertext, and the large-frame path is the two-call shape, not a fused one; the cut-off's time is the whole-pass row.

- **Cross-word shifts in the scalar Poly1305 limb extraction.** The one-time-key clamp and both scalar absorb loops took the middle limb as `(t0 >> 44) | (t1 << 20)`, which only sometimes contracts to one funnel shift; `u64::funnel_shr` in `Poly1305::new`, `Poly1305::absorb_one_block_chain` and `Poly1305::absorb_stride2` states the extraction directly. On CI's 64 KiB buffer the stride-2 probe costs 307349 instructions against 313388 for the retained shift-or probe, while the single-block chain probe folds onto its twin under thin LTO, so no separate chain win is claimed; `tests::the_funnel_limb_extraction_costs_less_than_shift_or` asserts both pairs produce the same tag before either is priced.

What is **not** removed, and is named rather than claimed:


## Time

`bench.yml` gate 3 times this rung against the pinned `chacha20` 0.9 crate at 235 lengths from 65 to 65 537, reading the median of seven interleaved per-round ratios so one lucky round cannot set a length, re-measuring any length under 0.95x before the job can fail; gate 1 runs the differential identity check first, so a backend that is fast because it is wrong cannot pass. The current ratios are in the [benchmark matrix](../benchmarks/matrix.md).

The 512-byte pass is compared against the ladder it replaced, each side read against its own reference so runner differences cancel; lengths below 512 bytes compile to the same ladder and are that comparison's noise floor. Gate 7b's self-timed halves are printed and not gated, and at these sizes they are the weaker instrument because they have no reference to cancel a drifting runner, so the claim rests on gate 3.

`TAIL_STATES` is per-arch — the group itself on `aarch64`, one fewer elsewhere; on `x86_64` a group of four `A8` states spills and the split groups fit, so it takes one fewer, while the `aarch64` clamp keeps the whole remainder in one group. The claim is gated on the `aarch64` side by `chacha::tail_sizing_tests::the_first_group_carries_the_whole_remainder_a_pass_leaves` — a pass always leaves less than a pass behind, so the tail's first group carries the whole remainder of every record — and on the `x86_64` side by a `const` assertion over its own sixteen-register file. The pass hands that group the state it already holds instead of rebuilding it from the key to feed `xor_ladder`, whose group loop a pass's remainder can never reach; on `aarch64` the ladder is what the tests read the pass against, and it ships with them rather than in the release binary.

Gate 7 measures the seal against the two-call shape it replaced. Below one pass the two shapes are different *shapes of work* (at 64 bytes the split is two dependent single-block runs where the fusion is one wide group); from 1 KiB the message alone fills the passes, so both shapes issue the same invocations and the difference left to time is one function call and one base state — a call boundary, not a crossover. Gate 7 therefore judges only the rows whose ratio a code change can move — the lengths at which the fusion removes an invocation, `framing::ONE_PASS_BYTES` and `framing::gated_seals`, witnessed by `framing::tests::only_the_lengths_that_save_a_pass_are_gated` — and prints the whole-pass rows with `reported, not gated` beside them. What still checks every length, judged or printed, is `framing::aead_seal_row`: identical ciphertext and identical tag asserted at all seven lengths before either side is timed, so a fusion that stopped producing the same bytes fails there rather than in a ratio. The negative result stands too — no dispatch sits in `aead.rs`, because no length was found where the two-call shape does less work.

`framing::timed_row`'s confirmation is one process's steady reading, not the machine's, so rows that move between jobs are the rows with no work behind the ratio.

<!-- scope:begin -->
- paths: crates/ferrox-core/src/record.rs, crates/ferrox-core/src/aead.rs, crates/ferrox-core/src/poly1305.rs, crates/ferrox-core/src/chacha/*, crates/ferrox-core/src/aesgcm/*
- scenarios: vless-raw, vmess-raw, trojan-raw, shadowsocks-raw
- oracle: tls
- go: ./common/crypto/...
<!-- scope:end -->
