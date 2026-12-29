# SSH

An SSH outbound is a client-only lane: one `*ssh` transport is dialled and reused, and every flow opens a `direct-tcpip` channel on it.

## Data path

```mermaid
graph TD
    S["SOCKS / routed flow"] --> C{"cached session alive?"}
    C -- yes --> O["CHANNEL_OPEN direct-tcpip"]
    C -- no --> K["TCP dial + banner + curve25519 KEX<br/>host-key verify + userauth"]
    K --> O
    O --> W["channel writer<br/>remote window cap 32 KiB"]
    W --> X["SSH server"]
    X --> R["reader thread<br/>CHANNEL_DATA / WINDOW_ADJUST"]
    R --> Q["channel queue<br/>2 MiB local window"]
    Q --> A["download lane<br/>waits when drained, adopts 16, one writev"]
    A --> S
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | 3818 | .github/workflows/ops.yml (method-ops) |
| syscalls-per-connect | UNBLESSED | scripts/count-ops.sh |
| payload-copies-per-channel-record | 0 | ferrox-app-ssh::session::tests::the_queued_record_adopts_the_reader_allocation |
| nanoseconds-per-channel-record | UNBLESSED | .github/workflows/bench.yml |
| packet-mac-compare-instructions | 3614 | ferrox-app-ssh::math_order14_eq_cost::eq_fast |
| remote-path-expand-instructions | 9301 | ferrox_app::ssh::wire::expand_env_cost::expand_fast |
<!-- counts:end -->

1 hot-path quantities gated at exactly 0; 2 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `ssh` (protocol, implemented): outbound only; curve25519, AES-GCM and encrypt-then-MAC plus AES-CTR, password and OpenSSH/PKCS#1 key auth, pinned host keys, session reuse; ChaCha20-Poly1305, nistp384/521 host keys and encrypted/PKCS#8 keys are open; the +SSH chaining layer is row 200.

## Security, stability and explainability improvements

- Zero on the measured path: `payload-copies-per-channel-record` = 0 (checker: `ferrox-app-ssh::session::tests::the_queued_record_adopts_the_reader_allocation`).

## Post-quantum (and when RSA is solved)

Crypto in play here: ChaCha20-Poly1305. The handshake is X25519-based (Noise/SSH/REALITY shapes): ephemeral and static ECDH fall to Shor, so recorded handshakes become forgeable and static-key authentication spoofable once a cryptographically relevant quantum computer exists. Symmetric AEAD/HMAC session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the handshake; the record layer above it does not change.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `payload-copies-per-channel-record` = 0. CI's `benchmark-matrix.yml` prices the `ssh-raw-*` cells against the reference (see Time).

## What was removed



The packet MAC compare calls the relay's word-folded `constant_time_eq` instead of folding one byte at a time; `ferrox-app-ssh::math_order14_eq_cost::eq_fast` gates the warm 40-byte compare at 3614 retired instructions (`packet-mac-compare-instructions`).

**A second string for an expanded remote path.** `expand_env` implements Go's `os.ExpandEnv` for remote paths: it scans for `$` through `foxy::octet_in`, builds one output `Vec`, and, for valid UTF-8, moves that buffer into the `String` with `String::from_utf8`, keeping the lossy fallback only for invalid bytes instead of copying through `from_utf8_lossy(...).into_owned()`. `ssh::wire::expand_env_cost::the_remote_path_expand_costs_one_buffer` sweeps malformed `${}`, `$-`, `$$`, unset and UTF-8 forms against the old decoder, keeps the input-sized capacity, and prices `expand_fast` at 9301 Ir against 22036 Ir for the previous `$`-walk writer and 26449 Ir for the old lossy copy (`remote-path-expand-instructions`) with one allocation against the old two.

SSH is new here, so there is no earlier SSH path to remove. Against sing-box's `protocol/ssh/` this is a rewrite, not a port: one transport type owns the packet reader, writer, sequence counters and channel map; the channel state machine and the relay's lane traits are the only seam between the session and a flow; and the cache is a single slot with a lazy idle check instead of the reference's `sync.Mutex`-guarded `*ssh.Client` and stream counter. The TLS library, the standard SSH package and its agent forwarding are not carried: this tree speaks the wire directly with `ring`, `aes`, `ctr`, `hmac`, `aes-gcm` and `curve25519-dalek`, and one AES-CTR/HMAC path plus one AES-GCM path serve the negotiated ciphers and MACs. The download lane adopts each queued `CHANNEL_DATA` record — the reader's own allocation, not a copy — and offers a batch of up to sixteen to the client in one vectored write, so the download path has neither a queue-to-relay copy nor a write per record. A drained lane waits on the channel's condition and adopts the next record rather than reading it through a copy. The session cache is one reused client per outbound, not a pool.


## Time

No CI benchmark has scaled an SSH channel record to a per-record duration, so `nanoseconds-per-channel-record` is `UNBLESSED` and no local duration is quoted. `scripts/lib-matrix.sh` carries `ssh-raw-down-1`, `ssh-raw-down-8`, `ssh-raw-up-1` and `ssh-raw-duplex-8`: the server leg is the host's loopback `sshd` (generated host key, public-key auth to the runner user) and the clients are ferrox and sing-box, skipped where no `sshd` exists and on Windows. The cell measures the client against the reference client the matrix pins; a contributor machine may still dial nothing, so the numbers come from `benchmark-matrix.yml` only and current cells are in [`docs/benchmarks/matrix.md`](../benchmarks/matrix.md). The upload cell is the leg that still copies, and the per-record duration stays unmeasured.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/ssh/
- symbols: ssh
- scenarios: ssh-
<!-- scope:end -->
