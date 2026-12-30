# The finalmask post-TLS TCP chain

Xray's `transport/internet/finalmask` wraps a TCP stream *below* the TLS layer, so the records a handshake emits reach the wire cut at the ends the config names. This tree carries that chain for both roles: the dial side arms it on the socket it opens for an outbound whose `streamSettings` names a `finalmask.tcp` list, the serve side arms it once per accepted stream in `accept_loop`, which is where the reference wraps its listener's conn.

## Data path

```mermaid
graph TD
    C["streamSettings.finalmask.tcp[]"] --> R{"entry type"}
    R -- "unknown" --> U["Carrier::Unknown, refused by name"]
    R -- "header-custom" --> HC["HeaderCustom::new: clients, servers, errors"]
    HC -- "not first" --> U
    R -- "xmc" --> X["xmc::Config::new: profiles, password, hostname, RSA forms"]
    X -- "not first or with header-custom" --> U
    R -- "fragment" --> F["Fragment::new: widths, delays, maxSplit"]
    F -- empty or never-advances --> U
    R -- sudoku --> SD["Sudoku::new: mode, custom layouts, padding"]
    SD -- underivable --> U
    F --> T["Carrier::Raw(chain) — template"]
    SD --> T
    HC --> T
    X --> T
    T --> D{"role"}
    D -- dial --> W1["dial → with_mask_role(Client)"]
    D -- serve --> W2["accepted stream → with_mask_role(Server)"]
    W1 --> M["Connection::Masked{stream, chain, read_chain, header}"]
    W2 --> M
    M --> H0{"first byte and handshake pending?"}
    H0 -- "header-custom" --> HR["HeaderRun::handshake: client writes then reads, server reads then writes"]
    HR -- "through later stages" --> S
    H0 -- "xmc" --> XS["xmc::Session::client/server: login, RSA, CFB8, padding, lazy OnceLock"]
    XS -- "through later stages" --> PS["PacketStream: xmc:data frames, keepalives, resumable reader"]
    PS --> S
    H0 -- no --> S["write(p) → Chain::write"]
    S --> G{"next stage"}
    G -- fragment --> H{"tlshello, one write, p[0] == 22?"}
    H -- no --> B["write_pieces: cut at drawn widths, park on delays"]
    H -- yes --> E["write_hello: one record per drawn width, merged when delays are zero"]
    G -- sudoku --> SE["Sudoku::write: pure on Client, packed on Server"]
    E --> K["socket"]
    B --> K
    SE --> K
    M --> RD["read(buf) → Chain::read"]
    RD --> RR["read chain: same config order, driven from the socket end"]
    RR --> RU["Sudoku::read: packed on Client, pure on Server"]
    RU --> K
    RD --> PK["peek(buf) → Chain::peek via MSG_PEEK"]
    PK --> RU
    K2["relay leg with a masked destination"] -. "splice would skip the mask" .-> MC["copy_all_memcpy"]
    MC --> K
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | 389655 | scripts/count-ops.sh |
| sudoku-ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| sudoku-entropy-getrandoms | 512 | ferrox-core-finalmask-sudoku::tests::the_entropy_supply_serves_a_pure_encode |
| sudoku-encoder-capacity-growth | 0 | ferrox-core-finalmask-sudoku::tests::the_encoder_buffer_holds_its_capacity |
| sudoku-pure-octets-per-plaintext-octet | 4 | ferrox-core-finalmask-sudoku::tests::the_wire_ratio_is_the_reference_shape |
| sudoku-packed-octets-per-three-octets | 4 | ferrox-core-finalmask-sudoku::tests::the_wire_ratio_is_the_reference_shape |
| pieces-restaged-per-hello | 0 | ferrox-core-finalmask::tests::a_delayed_piece_hands_the_body_over_where_it_lies |
| filter-verdicts-from-one-list | 5 | ferrox-app-config::tests::a_finalmask_filter_reads_both_lists |
| merged-pieces-restaged-per-hello | 0 | ferrox-core-finalmask::tests::a_merged_run_gathers_the_callers_body_without_restaging_it |
| getrandoms-for-two-random-widths | 1 | ferrox-core-finalmask::tests::a_random_merged_hello_draws_only_the_random_widths_from_the_supply |
| records-past-max-split | 0 | ferrox-core-finalmask::tests::a_max_split_ends_the_run_on_the_whole_hello |
| socket-writes-for-a-merged-hello | 1 | ferrox-core-finalmask::tests::a_hello_record_is_cut_into_records_of_the_configured_widths |
| hello-records-from-the-config | 9 | ferrox-app-proxy::tests::a_configured_fragment_chain_cuts_the_hello_on_the_wire |
| unarmable-masks-dialled-unmasked | 0 | ferrox-app-proxy::tests::a_tcp_mask_this_tree_cannot_arm_is_refused |
| splices-past-a-masked-writer | 0 | ferrox-app-proxy::tests::a_masked_destination_is_not_fed_by_splice |
| pinned-fragment-interop-rows | 2 | scripts/run-upstream-suite.sh |
| header-custom-handshake-write-calls | 1 | ferrox-core-finalmask::header_custom::tests::a_client_writes_its_sequence_then_checks_the_answer |
| header-custom-error-bytes-on-mismatch | 1 | ferrox-core-finalmask::header_custom::tests::a_mismatch_writes_the_configured_error_and_stops |
| header-custom-captured-vars-per-handshake | 1 | ferrox-core-finalmask::header_custom::tests::a_captured_value_survives_into_the_next_connection |
| header-custom-ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| xmc-ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| xmc-syscalls-per-handshake | UNBLESSED | scripts/count-ops.sh |
| xmc-copies-per-handshake | UNBLESSED | scripts/count-ops.sh |
| xmc-time | UNBLESSED | bench.yml |
| xmc-paired-session-directions | 2 | ferrox-app-proxy::tests::a_configured_xmc_stage_carries_both_directions |
| xmc-unknown-profile-disconnects | 1 | ferrox-core-finalmask-xmc::tests::an_unknown_profile_is_disconnected |
| xmc-keepalives-echoed-by-client | 1 | ferrox-core-finalmask-xmc::tests::a_client_echoes_keepalives_and_skips_other_payloads |
| xmc-payload-copies-in-the-parse | 0 | ferrox-core-finalmask-xmc::packet_stream::tests::a_custom_payload_is_a_slice_of_its_frame |
| xmc-writer-capacity-growth | 0 | ferrox-core-finalmask-xmc::packet_stream::tests::the_frame_buffer_holds_its_capacity |
| header-custom-handshake-time | UNBLESSED | not measured |
| fragment-time | UNBLESSED | CI bench.yml (no cell yet) |
| password-compare-instructions | 3614 | ferrox-core-finalmask-xmc::math_order14_ct_cost::ct_fast |
<!-- counts:end -->

8 hot-path quantities gated at exactly 0; 8 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `finalmask` (obfuscation, implemented): docs/matrix.md row 78: fragment, filter, sudoku, header-custom and xmc under a TLS session, both roles; fragment re-frames a ClientHello or cuts anywhere, filter refuses a blocked source, sudoku runs the bidirectional grid codec, header-custom runs its configured sequence, and xmc runs a Minecraft login and CFB8 session.

## Security, stability and explainability improvements

- Zero on the measured path: `xmc-payload-copies-in-the-parse` = 0 (checker: `ferrox-core-finalmask-xmc::packet_stream::tests::a_custom_payload_is_a_slice_of_its_frame`).
- Bounded: `sudoku-encoder-capacity-growth` = 0 (checker: `ferrox-core-finalmask-sudoku::tests::the_encoder_buffer_holds_its_capacity`).
- Bounded: `records-past-max-split` = 0 (checker: `ferrox-core-finalmask::tests::a_max_split_ends_the_run_on_the_whole_hello`).
- Bounded: `header-custom-captured-vars-per-handshake` = 1 (checker: `ferrox-core-finalmask::header_custom::tests::a_captured_value_survives_into_the_next_connection`).
- Unsupported shapes are refused by name at startup, never silently downgraded.

## Post-quantum (and when RSA is solved)

Crypto in play here: RSA. The handshake is TLS 1.3: X25519 key exchange and any RSA/ECDSA certificates fall to Shor, so recorded handshakes must be treated as forgeable by a future quantum adversary. AEAD session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the TLS layer; this method's wire does not change.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `xmc-payload-copies-in-the-parse` = 0. No duration is claimed here (see Time).

## What each reference gave



- **xray-core** `transport/internet/finalmask/header/custom/{tcp,state,evaluator,config}.go` — the handshake shape (client writes then reads, server reads then writes, `errors[i]` on the failed client sequence), the five-second capture store keyed by the socket pair, the transform set and its overflow rules, and the `PraseByteSlice` packet spellings. The first-position rule is this tree's narrowing, named above.
- **xray-core** `transport/internet/finalmask/xmc/{client,server,stream,deadline}.go` and `infra/conf/transport_finalmask.go` — the login/status exchange, the derived RSA key pair, the token-plus-password field, CFB8, the profile and textures check, the startup padding's first-prefix rule, the custom-payload framing and keepalive, and the 120-second handshake deadline. The validation rules and the first-position narrowing are this tree's, named above.
- **xray-core** `transport/internet/finalmask/fragment/conn.go` — the whole semantics: the per-connection write count, the `tlshello` gate (`count == 1`, `len > 5`, `p[0] == 22`), the merged branch for a single zero delay, one write plus sleep otherwise, widths and delays clamped to their last entry, and the `to > len || maxSplit` clamp that ends a run on the whole.
- **xray-core** `transport/internet/finalmask/sudoku/{table,codec,conn_tcp,conn_tcp_packed}.go` — the grid DFS and clue uniqueness, the Go v1 shuffle seed, the entropy/ascii/custom layouts, pure versus packed direction, padding pools and the 6-bit group stream. `config.proto` and `infra/conf/transport_finalmask.go` supply the two spellings and the new-key-wins fallback.
- **zray-core** `zero-evasion/src/{fragment,rand_between}.rs` — the two `RandBetween` quirks kept as the reference's own behaviour: a span of 0 or 1 answers its low end, and a range never draws its top. Its `TlsSni`, `empty_records` and `lead_lengths` are not taken — no shipped code reaches them.
- **sing-box** `option/tls.go` — nothing: its `fragment`/`record_fragment`/`fragment_fallback_delay` are booleans that pad records *above* TLS, a different surface from cutting the ends a config names.
- **xray-core-rust** (Be90nia) — nothing: the tree carries no TCP fragment mask at all.
- **xray-rust** (aimalygin) — the conformance seam, which is this row's gate (`fragment_finalmask_tls_interop`, `fragment_finalmask_tls_vision_direct_interop`), and its `reject_unknown_fields` parser shape; its single-entry limit is not taken, because stages here compose in config order.


## What we removed



The XMC password compare folds a 64-bit word instead of one byte at a time; `ct_fast` checks the warm 40-byte compare, and `ops.yml` gates the per-method instruction count.

- **The per-`Write` scratch buffer and the two copies per piece it costs.** The reference's `fragment/conn.go:Write` allocates `buff := make([]byte, 2048)` on every call, re-grows it when a piece is wider, and copies each piece into it twice (`copy(buff[:3], p)` for the unchanged head, `copy(buff[5:], data[from:to])` for the body) before writing. The delayed lane here gathers the five-byte header and the caller's own body slice into one `write_vectored` (`ferrox-core::finalmask::write_record`), so the body never lands in a buffer of its own: `a_delayed_piece_hands_the_body_over_where_it_lies` pins each piece's base inside the caller's hello (`pieces-restaged-per-hello` 0). The header is still this stage's own five bytes, because a re-headed record cannot be the caller's bytes.
- **The sudoku decoder's packed-key search and its per-byte group decode.** The old table built a `HashMap` of packed keys and sorted it into a vector, so each hint tuple paid a binary search and each packed wire byte paid an `Option` decode before its six bits joined the bit buffer. This tree ranks the sorted tuple in constant time (`RANK_TERMS`), looks it up through a presence bitmap and a rank-select value array, and reads each packed byte's group from a 256-entry layout table. A clean four-hint group is now one table lookup per hint plus one rank, and its four values are ordered by a fixed five-comparison network instead of a slice sort. The compact arrays are far smaller than the 766,480-byte dense table the rank space would need. What got worse, named: the table build now fills the rank-select arrays, and a 4 KiB probe that constructs a fresh reader for each decode pays more than the old binary search; the 64 KiB stream, where the table is built once per reader, is the case that wins.
- **The sudoku encoder's per-write output buffer.** The reference's `codec.encode` allocates a fresh `out := make([]byte, 0, len(in)*6+8)` on every write, so a long-lived masked stream allocates and re-grows on each record. This tree's `Encoder` keeps its `out` vector across writes and clears it in place; `the_encoder_buffer_holds_its_capacity` writes 4096 octets, then five writes including an empty one, and asserts `capacity()` never moves (`sudoku-encoder-capacity-growth` 0). The decoder also keeps its hint accumulator and bit buffer on the `Reader`, so a short read resumes where it stopped instead of replaying the stream. When padding is off, the pure encoder reserves four octets per input octet and writes a whole four-hint tuple with one slice write instead of four pushes per plaintext octet; the padded path still tests and pushes per octet, and `the_sudoku_wire_costs_the_bytes_and_nothing_else` pins the four-octet pure ratio and the decoded length.
- **The merged hello's own buffer and the body copy it cost.** The reference's merge branch starts from `var hello []byte` and `append`s every piece to it, so each burst copies the whole hello before its one write; this tree kept a `merged` buffer per stage and copied into it too. Each record's five-byte header is now built in a fixed 32-record stack scratch and each body is the caller's own slice gathered into one `writev`, so the stage owns no hello-sized buffer at all: `a_merged_run_gathers_the_callers_body_without_restaging_it` pins every body base to `whole[at..]` (`merged-pieces-restaged-per-hello` 0) and `socket-writes-for-a-merged-hello` stays 1. What got worse, named: a merged run that splits past 32 records pays one gathered write per 32 where the old merge paid one write plus a copy; `a_merged_run_past_the_gather_width_keeps_every_octet` holds 96 one-octet records across three batches and reassembles them whole.
- **A `getrandom` syscall per draw.** The reference asks the OS for entropy on every `RandBetween`, so a masked hello pays one syscall per width, per delay and for the bound. This tree keeps one `Entropy` supply per `Fragment`: `draw` refills a four-slot cache with a single 32-byte `getrandom` and hands out `u64`s until it runs dry, and every `pick_from`/`park` on the write path reads from it. The draws are the same shape either way — a `u64` off the OS reduced `mod span` — so the record ends are as random as before, only asked for four at a time. `a_random_merged_hello_draws_only_the_random_widths_from_the_supply` gates it: two random widths spread over ten records answer in a single refill (`getrandoms-for-two-random-widths` 1), and `a_delayed_piece_hands_the_body_over_where_it_lies` shows a wholly fixed config never touches the supply at all (0 refills). What the lane still pays, named: a refill every fourth draw, so a cut hello's first draw is still a syscall. The reference's process-wide PRNG is not reproduced value-for-value — finalmask widths are per-connection random and were never a fixed byte string, so the invariant held is the record reassembly, not a drawn-value match.
- **Two constructors that were one.** `NewConnClient` and `NewConnServer` have identical bodies upstream; the wrapped conn and its `count` here are a `Fragment` and a `Chain`, and the only thing the `server` flag survives into is `Splice()` (below).
- **A per-connection conn object on the serve side.** The reference wraps each accepted conn; a chain stored on the carrier would count writes across every connection, so `Connection::with_mask` clones the template per stream and shares it behind one `Arc<Mutex<Chain>>` — a cloned handle keeps counting the same writes, which is what lets a relay leg holding its stream by reference mask identically to one moved by value. What the lane still pays, named: one mutex guard per masked write. An unarmed connection pays nothing — `with_mask` leaves it a `Connection::Tcp`.


## Time

**No row measures this lane.** `header-custom-handshake-time` is `UNBLESSED` by `not measured`. `fragment-time` is `UNBLESSED` for the same reason, with no `bench.yml` cell that cuts a hello: its configured delays are sleeps, so a duration would price the config's schedule. `bench.yml` and `parity.yml` carry no masked-connection case — their rows are cipher or record-layer throughput lanes — and [`docs/benchmarks/matrix.md`](../benchmarks/matrix.md) has no masked-lane cell, so there is no duration to quote here. `xmc-time` is `UNBLESSED` for the same reason: the startup padding's sleeps are the config's schedule, so timing the handshake would price the schedule and the tunnel, not the code. A `header-custom` handshake has no duration either: its `delay` and `rand` items are the config's schedule and entropy, so a measurement would price the config, not the code. What the lane is gated on instead is byte-identity — the record reassembly in `a_configured_fragment_chain_cuts_the_hello_on_the_wire` and the two pinned conformance rows. A masked hello's `delays` are sleeps the config asked for, so any timing on that lane measures the schedule, not the code, which is the other reason none is claimed here.

<!-- scope:begin -->
- paths: crates/ferrox-core/src/finalmask.rs, crates/ferrox-core/src/finalmask/, crates/ferrox-core/src/finalmask/sudoku.rs, crates/ferrox-core/src/finalmask/go_rand.rs, scripts/sudoku-oracle/
- symbols: finalmask
- oracle: xray-rust=fragment_finalmask_tls_interop
- go: ./transport/internet/finalmask/...
<!-- scope:end -->
