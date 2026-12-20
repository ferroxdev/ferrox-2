# Shadowsocks

The one method in this tree whose *whole* job is framing, so it is the rung where the copies and the syscalls were easiest to remove.

## Data path

```mermaid
graph TD
    A["one readv over four payload slots<br/>one read syscall"] --> B["four chunks of 16383 B,<br/>each in its own slot"]
    B --> C1["seal each length, 2 B"]
    C1 --> C2["seal each payload, 16383 B"]
    C2 --> E["length and tag sealed beside their payload<br/>copies of payload: 0"]
    E --> F["one writev, four pieces<br/>one write syscall"]
    F --> G(("wire"))
    H["wire, one windowed read of a batch<br/>lengths served from the window"] --> I["open the length chunk in place"]
    I --> J["a chunk still arriving is not waited for"]
    J --> K["open in place, zero copies"]
    K --> L["one writev of the whole batch<br/>to the target"]
    M["wire datagram"] --> N["salt to the subkey, one copy in"]
    N --> O["open in place where the socket put it:<br/>no per-datagram buffer"]
    O --> P["payload is a subslice of the caller's buffer:<br/>memmove 0"]
    P --> Q(("target"))
    R["reply datagram"] --> S["open in place, payload still the caller's bytes"]
    S --> T["SOCKS header into the headroom<br/>right before the payload"]
    T --> U["one send_to to the client"]
```

A stream datagram is `IV` then the header and payload under that datagram's key, and a stream relay read is crypt-then-write of the same buffer:

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| aead-calls-per-chunk | 2 | ferrox-core-shadowsocks::tests::every_method_round_trips_a_chunk_and_refuses_a_forged_tag |
| maximum-payload-per-chunk | 16383 | ferrox-core-shadowsocks::tests::every_method_round_trips_a_chunk_and_refuses_a_forged_tag |
| write-syscalls-per-64KiB-relay-read | 1 | ferrox-app-shadowsocks::tests::one_relay_read_becomes_one_write_and_reads_back_whole |
| mux-write-syscalls-per-64KiB-batch | 4 | ferrox-app-shadowsocks::tests::a_sealed_mux_batch_groups_the_old_chunks_into_four_writes |
| payload-chunks-per-64KiB-relay-read | 4 | ferrox-app-shadowsocks::tests::one_relay_read_becomes_one_write_and_reads_back_whole |
| read-syscalls-per-64KiB-relay-read | 1 | ferrox-app-shadowsocks::tests::one_relay_read_asks_for_every_slot_of_a_batch |
| target-write-syscalls-per-opened-batch | 1 | ferrox-app-shadowsocks::tests::a_bulk_read_serves_every_buffered_chunk |
| reads-spent-waiting-for-an-incomplete-chunk | 0 | ferrox-app-shadowsocks::tests::a_batch_never_waits_for_a_chunk_that_has_not_arrived |
| user-space-copies-per-byte-written | 0 | ferrox-app-shadowsocks::tests::one_relay_read_becomes_one_write_and_reads_back_whole |
| user-space-copies-per-byte-read | 0 | ferrox-app-shadowsocks::tests::chunks_open_that_seal_sealed_and_reject_damage |
| chunk-buffer-allocations-per-connection | 1 | ferrox-app-shadowsocks::tests::a_bulk_read_serves_every_buffered_chunk |
| udp-payload-buffers-per-datagram | 1 | ferrox-app-shadowsocks::tests::an_opened_payload_is_the_callers_own_bytes |
| host-port-strings-per-datagram | 0 | ferrox-app-shadowsocks::tests::a_datagram_target_is_resolved_without_a_host_port_string |
| udp-datagram-reallocations-after-the-first | 0 | ferrox-app-shadowsocks::tests::an_opened_payload_is_the_callers_own_bytes |
| subkey-heap-buffers-per-connection | 1 | ferrox-core-shadowsocks::tests::a_cipher_is_one_heap_buffer |
| udp-datagram-heap-buffers-per-datagram | 0 | ferrox-core-shadowsocks::tests::a_rekeyed_cipher_streams_datagrams_without_heap_traffic |
| stream-iv-bytes-per-handshake | 16 | ferrox-app-shadowsocks::tests::stream_relays_an_echo |
| stream-write-syscalls-per-relay-read | 1 | ferrox-app-shadowsocks::tests::stream_relay_read_becomes_one_write |
| stream-crypt-allocations-per-call | 0 | ferrox-core-shadowsocks::tests::rc4_crypt_is_in_place_and_allocates_nothing |
| stream-crypt-copies-per-byte | 0 | ferrox-core-shadowsocks::tests::rc4_crypt_is_in_place_and_allocates_nothing |
| downlink-stage-bytes-per-connection | 0 | ferrox-app-shadowsocks::tests::the_carrier_and_the_window_ask_the_socket_as_one |
| stream-downlink-stage-bytes-per-connection | 0 | ferrox-app-shadowsocks::tests::the_stream_downlink_asks_its_own_chunk_of_the_socket |
| stream-udp-payload-buffers-per-datagram | 1 | ferrox-app-shadowsocks::tests::an_opened_payload_is_the_callers_own_bytes |
| stream-udp-datagram-reallocations-after-the-first | 0 | ferrox-app-shadowsocks::tests::an_opened_payload_is_the_callers_own_bytes |
| entropy-fills-per-64-datagrams | 1 | ferrox-app-shadowsocks::tests::sixty_four_datagrams_cost_one_entropy_fill |

| master-key-scratch-heap-buffers | 0 | ferrox-core-shadowsocks::tests::a_master_key_is_one_allocation |
| master-key-ns-per-key | 411.5 | .github/workflows/bench.yml |
| datagram-buffer-reallocations | 0 | ferrox-app-proxy::tests::a_shadowsocks_datagram_returns_to_the_relay_pool |
<!-- counts:end -->

13 hot-path quantities gated at exactly 0; 1 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `shadowsocks` (protocol, implemented): AEAD set + rc4-md5 + Xray spellings; MD5 chain only

## Security, stability and explainability improvements

- Zero on the measured path: `user-space-copies-per-byte-written` = 0 (checker: `ferrox-app-shadowsocks::tests::one_relay_read_becomes_one_write_and_reads_back_whole`).
- Zero on the measured path: `user-space-copies-per-byte-read` = 0 (checker: `ferrox-app-shadowsocks::tests::chunks_open_that_seal_sealed_and_reject_damage`).
- Zero on the measured path: `udp-datagram-reallocations-after-the-first` = 0 (checker: `ferrox-app-shadowsocks::tests::an_opened_payload_is_the_callers_own_bytes`).
- Zero on the measured path: `stream-crypt-allocations-per-call` = 0 (checker: `ferrox-core-shadowsocks::tests::rc4_crypt_is_in_place_and_allocates_nothing`).

## Post-quantum (and when RSA is solved)

The handshake is public-key: static/ephemeral X25519 (Noise/REALITY/SSH/WireGuard shapes) falls to Shor, so a recorded handshake can be forged retroactively once a cryptographically relevant quantum computer exists. Symmetric AEAD/HMAC session keys lose only the Grover half. Migration is a hybrid key exchange (ML-KEM-768 + X25519) in the handshake layer — the record layer above it does not change.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `user-space-copies-per-byte-written` = 0, `user-space-copies-per-byte-read` = 0, `udp-datagram-reallocations-after-the-first` = 0, `stream-crypt-allocations-per-call` = 0.

## What we removed

- **A `host:port` string per datagram.** A datagram's target was re-serialised into a `host:port` string and handed to the resolver as one name, so every datagram that named a host paid a string, and the name it built was a name the resolver had to take apart again. The resolver is asked for a host and a port now, which is what this tree already did on the flow's own dial, and the counting allocator is the witness: `a_datagram_target_is_resolved_without_a_host_port_string` holds the datagram lane's own cost at the resolver's own cost and no more. The Shadowsocks-2022 and VMess datagram lanes ask the same way, and the `host:port` spelling is gone from the tree. Read against the three pinned implementations, all of which are in `upstream/` for reading and never copied:

- **Write syscalls, 4 to 1 per relay read.** Xray-core's `common/crypto/auth.go` seals each chunk into its own pooled 8 KiB buffer and hands the batch to `WriteMultiBuffer`, which coalesces with `writev`; but its *stream* path is entered once per `WriteMultiBuffer` call and takes a fresh `temp := buf.New()` scratch each time, so the batch size is the pipe's read granularity rather than a number chosen for syscalls. sing-box delegates the whole cipher to the out-of-tree `sagernet/sing-shadowsocks2` (`protocol/shadowsocks/outbound.go:15`), so what it batches is not readable in this pin and no threshold is claimed here. Zray sets `MAX_WRITE_BATCH = 4 × 16383` and drains once per batch — the same number this tree now uses for the same arithmetic, and one this tree used to pay a syscall per chunk for. Each chunk of a relay read seals inside its own slot: length into that slot's 18 B of headroom, tag into its 16 B of tailroom — and the batch leaves as one `writev` over those slots, which are exactly the four wire buffers a chunk at a time handed over. `one_relay_read_becomes_one_write_and_reads_back_whole` is the gate and it has two halves: the four piece bases all lie inside the caller's buffer, which neither moves nor grows, and the batch's bytes equal the same chunks sealed one at a time by a fresh cipher from the same salt. The wire bytes are the same stream in the same order.
- **A read syscall per chunk.** The uplink used to ask the socket for one chunk at a time; it now issues one `readv` over four payload slots. The gate is `one_relay_read_asks_for_every_slot_of_a_batch`, which counts the calls on an in-memory reader, asserts every offered iovec is `MAX_CHUNK` of its own slot, and asserts each byte of the fill lands where `seal_all` reads it from. The strided slot is what makes a batch read legal at all: `readv` fills iovecs in order, so a short fill only ever lands in the last slot, and a chunk's tag has tailroom of its own instead of standing on the next chunk's plaintext. One contiguous 64 KiB run could do neither without a `memmove`, which is why a batch is four slots rather than a wider buffer. The downlink gets the same shape from the other side: `open_ready` opens every chunk the window already holds, waiting only for the first — a peer that stops to hear back from its own target must never find its answer held for a batch that has not arrived — and `write_all_runs::<CHUNKS_PER_BATCH>` hands the opened plaintexts to the target in one `writev`. `a_batch_never_waits_for_a_chunk_that_has_not_arrived` is the gate for the no-stall rule and for the nonce it protects: a chunk whose length has been drawn is *held*, so the length is never drawn a second time against the next chunk's nonce when the payload arrives in the following batch.
- **A zero-fill before every read.** The chunk reader used to resize and zero its window for every chunk and then overwrite every byte of that range from the socket. The same shape sat under the other read targets in this file. They now zero their room once when the buffer is allocated and reuse it across reads: `wire_buffer`, the batch-sized window in `ChunkReader::new`, the relay's uplink buffer and stream-downlink buffer, and the two datagram buffers in `serve_udp_on`. The handshake's seal buffer is not a read target and stays `unfilled`, because its writer fills every byte before the buffer is observed. `zero-filled-bytes-per-chunk` was a row on this page; no checker in `ferrox-app`'s test binary can observe a fill that does not happen, so it is named here and counted nowhere.
- **The read-side copy.** `Cipher::open_in_place` decrypts inside the caller's buffer and returns a subslice of it, so the read path moves a payload byte zero times in user space. Zray also decrypts in place, inside one reusable `ReadBuffer`; Xray's `readBuffer` path allocates a fresh `buf.Buffer` per chunk (`auth.go:137`) and, above the chunk padding, merges into a whole new `MultiBuffer` with `buf.MergeBytes` (`auth.go:202`), which is a second copy and a whole new `MultiBuffer` per chunk.
- **A branch per chunk length.** `open_length` refuses sizes past `MAX_CHUNK`, the one bound every buffer in this method is sized for, without needing a second constant to stay honest. Both chunk readers share it, so the framing check lives in one place no matter how the bytes arrived.
- **A second vector path for the extended nonce.** HChaCha runs once per chunk as scalar integer math in `chacha::hchacha`; the payload still goes through the same AVX2/NEON/portable `Lanes` ladder as every other ChaCha chunk, so no second transpose and no second store exist. The subkey and the inner nonce live on the stack, and the method dispatch is one `match` on `Aead`, hoisted out of the per-byte loop rather than a string compare per chunk.
- **Two of the three copies every UDP payload made.** The old open path took the sealed datagram with `to_vec` — a `malloc` plus a full `memcpy` — opened the AEAD in place, then `copy_within(used..len, 0)` moved the whole payload down to offset zero so the caller could hand it on, and the old seal path built each datagram in a fresh `Vec` too. The salt and the address header both precede the payload, so one copy in is unavoidable; the `memmove` and the per-datagram allocations were not. `open_datagram` opens the packet where the socket put it and returns a subslice; `seal_datagram` writes the salt or IV and the header into the headroom of the caller's buffer and the tag right after the payload, and returns a subslice too. Nothing in between needed state, so the `Datagrams` struct is gone and the two free functions are the API. `an_opened_payload_is_the_callers_own_bytes` is the gate, over `Aes256Gcm` and `Rc4Md5` both: eight rounds assert that the sealed packet and the opened payload each lie inside the caller's buffer (`udp-payload-buffers-per-datagram 1`, `stream-udp-payload-buffers-per-datagram 1`) and that the buffer neither moves nor grows (`udp-datagram-reallocations-after-the-first 0`, `stream-udp-datagram-reallocations-after-the-first 0`). Same pointer-identity idiom as `frames_reuse_the_callers_buffers`. The 16-byte tag copy and the `memmove` are named rather than counted: no test observes a copy that does not happen, so they are not in the table.
- **The cipher rebuilt for every datagram.** `open_datagram` and `seal_datagram` built a whole `Cipher` per datagram: the HKDF, the key schedule and the GHASH powers must run again because the salt *is* the key, but the build also bought a new engine `Box` per datagram, re-ran the six feature probes and threw away the enum the loop's slot already held. The wire loops now hold one `Cipher` across their stream and rekey it per datagram — the subkey and the counter restart with the rekey, so the nonce is counter zero again and the datagram bytes are unchanged (`a_rekeyed_datagram_seals_like_a_fresh_built_one` seals a rekeyed datagram and a freshly built one sidelong and compares), the engine rekeys in place over its own inline storage (`*self = Self::new(key)`; the box never moves), and the per-datagram allocation is gone (`udp-datagram-heap-buffers-per-datagram 0`, driven over all four methods). `a_cipher_is_one_heap_buffer` keeps its claim for the builds that remain: the cold first datagram in each slot is one buffer. The HKDF, the schedule and the power table are named rather than counted: they depend on the salt, so no test can observe them going away — they do not.
- **The reply's third buffer.** The old `spawn_ss_udp_reader` handed the opened payload to a fresh `Vec` holding the three SOCKS reply bytes, the address and the payload. `spawn_ss_udp_sources` now opens in place, writes `[0, 0, 0]` and the address header into the headroom that lies immediately before the opened payload, and sends `&buf[start..at + len]` in one `send_to`: the reply is the caller's read buffer, with the reply header composed in front and the trailing tag left out. Named, not counted, for the same reason as the tag-copy bullet below.
- **A 16-byte tag copy per chunk.** `Cipher::open_in_place` split the tag off with `split_at_mut` and then built a `[u8; TAG_LEN]` on the stack to pass by reference. It now borrows the sixteen bytes that are already there, which is the shape `vmess.rs` already used. Small next to the AEAD, but it is one `memcpy` per chunk and it is gone.
- **A second 16 KiB buffer alive for the whole connection.** The server's first chunk buffer was shadowed by the slice borrowed out of it, so it stayed live until the function returned while `pump_relay_carried` allocated its own; every Shadowsocks connection held 32 KiB where it needed 16. Both handoff paths now drop the head buffer once the address has been forwarded.
- **The 32 KiB stage in front of the codec on the xhttp downlink.** `dial_ss_xhttp` put a `BufReader` between the carrier and the pump. The window's full-batch asks bypassed it, so it bit where an ask fell below its capacity — which a 65668-byte window and the 16384-byte records this tree's writer frames hit twice per batch — and on the stream rung, whose read is one 16383-byte chunk, on every byte of the downlink: socket → stage → window where the batch path crosses once. The wrap is gone; `relay_downlink` is the downlink the dial runs and the witnesses drive, carrier straight into window. `the_carrier_and_the_window_ask_the_socket_as_one` frames eight sealed chunks into real carrier records and records every width the codec reaches the carrier with: a batch's 132-byte remainder arrives as 132, which a stage would have answered from bytes it had already pulled and never passed down (`downlink-stage-bytes-per-connection 0`). `the_stream_downlink_asks_its_own_chunk_of_the_socket` holds the stream rung to the same shape — one 16383-byte ask, never a 32768 one (`stream-downlink-stage-bytes-per-connection 0`). The named cost is read granularity against a peer that frames a response body wider than a chunk: the stage answered a second ask from bytes it had already pulled, so without it the carrier hears one ask per 16 KiB rather than one per 32. Our own writer frames at `xhttp::CHUNK`, where the two shapes read the same number of times and only the copy differs. No duration is quoted — no CI cell runs Shadowsocks over xhttp.
- **The staging buffer on either path.** An AEAD relay read used to copy every chunk into staging because two seals shared one write; now both seals land beside the payload in the read buffer, which carries 34 B of headroom and tailroom per chunk of the batch, sized once per leg. A stream crypt needs no staging either, and `seal_all` crypts the read buffer where it lies on both paths. `stream_relay_read_becomes_one_write` is the gate for the stream path; the pointer-identity asserts in `one_relay_read_becomes_one_write_and_reads_back_whole` are the gate for the AEAD path: every piece of the batch leaves from the caller's buffer, which never moves or grows.
- **A per-chunk dispatch for the stream.** The AEAD seal matches on the cipher per chunk because the ladder differs per method. The stream matches once per read in `seal_all` — one `match` on `Uplink` outside any per-byte loop — and the per-byte loop itself is three wrapping adds, two swaps and one store with no branches at all.
- **The payload's three byte ops inside the keystream loop.** `crypt` used to read, xor and write one payload byte from the same loop body that walks the state, so the fold's traffic sat on the critical path of a machine that only needs it at the end. Sixteen keystream bytes now fill a block on the frame and the block goes over the payload as two words (`fold_keystream`); a call that ends mid-block fills it short and folds it short, so the state advances by exactly the bytes crypted. `the_keystream_is_the_prga_bytes_at_every_block_edge` is the gate, and it is the only one that fails a tail that over-consumes a block — see Ops.
- **The UDP tag and the third copy on the stream path.** A stream datagram is `IV` plus header plus payload with no tag: sealing writes the IV and header into the caller's headroom and crypts header and payload where they lie, and opening crypts the packet in place and returns a subslice — the same one-copy-in shape as the AEAD path minus the tag bytes.
- **A sealed write per mux part.** The mux server handed a shared carrier one frame at a time, so a 64 KiB batch became sixteen sealed writes: an 8-byte head and an 8 KiB payload each got a length seal, a tag and a write. `SsMuxWriter::write_vectored` now fills the four batch slots with four of those same part-sized chunks and hands the four sealed runs to one `write_all_runs`: a 64 KiB batch is four sealed writes instead of sixteen, and every chunk length, tag and cipher advance is unchanged, so the wire bytes are identical. `a_sealed_mux_batch_groups_the_old_chunks_into_four_writes` settles the bytes against a fresh cipher driven one part at a time — the old `write` path — and `mux-write-syscalls-per-64KiB-batch 4` is the count. What is **not** removed: each part is still copied into its slot and sealed on its own, because the AEAD seals in place and the wire chunk boundaries must not move; only the write count falls.
- **A read syscall per 18 B length.** The relay loop used to read each sealed length with its own `read_exact` before reading the payload it named. It now keeps a batch-sized window over the downlink: lengths open out of buffered bytes while payloads still land straight in the window, so one bulk read serves the length, the payload and usually the next length too. `a_bulk_read_serves_every_buffered_chunk` is the gate, and it drives the downlink's whole path — `open_ready` then `write_all_runs::<CHUNKS_PER_BATCH>` over a source that answers the window in one read and a target that counts vectored writes: two chunks opened, one bulk read plus the read that finds the end, one write to the target, and each opened plaintext's base inside the window's own buffer.

## Time

Read from two CI runs of one `benchmark-matrix.yml` cell, `shadowsocks-raw-down-8` (download, 8 connections, 16 384 × 65 536 B, full tier, 5 paired repeats, ubuntu-24.04, 4 logical CPUs, `xray-core` as the reference): one run carrying the batch and one baseline run without it. Both cells pass their gates.

The two runs are not on the same machine. The harness's own raw-pipe ceiling — its measurement of the pipe with no cipher in it — read a median of 1260 MiB/s in the baseline run and 2703 MiB/s in the batched run, so absolute MiB/s across the two runs says nothing. What does compare is the ratio each repeat measures against the reference on the same machine at the same moment, and those intervals do not touch:

| row, vs `xray-core` in the same repeat | before | after |
| --- | --- | --- |
| throughput (higher better) | 1.162× [1.125, 1.219] | **1.394× [1.360, 1.434]** |
| CPU per GiB (lower better) | 1.125× [1.114, 1.136] | **1.345× [1.333, 1.358]** |
| peak RSS (lower better) | 7.69× [7.580, 7.858] | 6.61× [6.502, 6.719] |

So the batch buys about 20% more throughput and pays about 20% more CPU per GiB relative to the same reference, and the two intervals being disjoint is what makes that a resolved difference rather than a duration that suggests. The price is the one the page names: peak RSS went 8.01 → 9.38 MiB over 8 connections, and the two buffers this change sizes account for +82 121 B per AEAD connection (an rc4-md5 connection pays none of it, since its uplink stays at one slot), which predicts +0.63 MiB over the eight. The remaining 0.74 MiB is unaccounted for: the two runs are not on the same machine and no run here attributes it, so the measured number is what this page carries rather than the predicted one. The thread count did not move at all (36 before, 36 after), and RSS is still 6.6× the reference's (down from 7.69×). That is the point: the batch is a syscall-per-byte win and touches nothing on the thread-per-concurrency axis. That axis has its own answer, landed after this measurement: `pump_relay_carried` submits the sealing leg and the opening leg to the lane pool and returns, `Downlink` steps the salt or stream IV and the window without waiting inside a read, and `a_live_session_costs_no_thread` holds eight live sessions without the task count moving; [`docs/concurrency.md`](../concurrency.md) carries the design and the status.

The relay harness (`parity.yml` gate 5: 1 flow × 65 536 × 65 536 B, 4 engines × 5 paired repeats, `linux x86_64`) agrees, more quietly: before, throughput vs `xray-core` median 0.923× [0.858, 0.978] and CPU per GiB 0.888× [0.787, 0.989] (under the reference on both); after, 1.026× [0.952, 1.083] and 1.082× [1.003, 1.138] (over it on both). Every interval includes 1.0, so this harness resolves direction, not 5% — and the direction matches what the matrix cell proves.

The byte-differential is re-measured, not assumed: the run passes `gate 1: bit-identical at 7200 shapes`, `gate 7: 7 seal rows, ciphertext and tag identical`, and `gate 9: 10 cipher rows, byte-identical and zero allocations per chunk` on all four runners. Gate 9's self-timed seal rows are printed, not gated; the batch moves no byte of the cipher, so any difference there is a machine difference, reported as that.

The master key has its own bench cell, `ferrox-bench`'s `shadowsocks master key (64 bytes)` section: `reference_master_key` is the joined scratch shape this crate used to derive a chained key, and `MasterKey::new` is the context that replaced it, timed alternately over the same password with the two keys compared before either is timed. One `bench.yml` CI run (`ubuntu-latest`, 4 logical CPUs) read **433.0 → 411.5 ns/key**, and the other three runners agreed in direction and size: linux aarch64 **428.9 → 394.6**, macos aarch64 **466.2 → 441.8**, windows x86_64 **670.0 → 558.8**. No runner is slower on the context; the saving is what the three scratch joins of the measured 64-byte key cost (a 32-byte key joins once, a 16-byte key never), and the MD5 rounds themselves are unchanged.

<!-- scope:begin -->
- paths: crates/ferrox-core/src/shadowsocks.rs, crates/ferrox-app/src/shadowsocks.rs
- symbols: shadowsocks, ss
- scenarios: shadowsocks-raw
- go: ./proxy/shadowsocks/...
<!-- scope:end -->
