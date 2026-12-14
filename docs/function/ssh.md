# SSH

An SSH outbound is a client-only lane: one `*ssh` transport is dialled and reused, and every flow opens a `direct-tcpip` channel on it. A `protocol: ssh` (or `type: ssh`) outbound reads `settings` in the xray shape, including `servers[0]` or the flat settings, with the sing-box names `address`/`server`, `port`/`server_port`, `user` (default `root`), `password`, `private_key`, `private_key_path` (after Go-style `$VAR` expansion), `host_key` (a line or a list of whole `authorized_keys` lines), `host_key_algorithms`, `client_version`, `cipher`, `mac` and `kex_algorithm`. The default port is 22, and an explicit `0` also takes 22. An `ssh://` share link parses the same fields: `user:password` in the userinfo, comma lists in `host_key`/`host_key_algorithms`, and `$HOME` in `private_key_path` kept raw.

The transport carries curve25519 `curve25519-sha256`/`@libssh.org` KEX, `aes128-gcm@openssh.com`/`aes256-gcm@openssh.com`/`aes128-ctr`/`aes192-ctr`/`aes256-ctr`, and `hmac-sha2-256-etm@openssh.com`/`hmac-sha2-512-etm@openssh.com`/`hmac-sha1-etm@openssh.com`/`hmac-sha2-256`/`hmac-sha2-512`/`hmac-sha1`, no compression, and host keys in the reference's order `ecdsa-sha2-nistp256`, `rsa-sha2-256`, `rsa-sha2-512`, `ssh-rsa`, `ssh-ed25519`. ChaCha20-Poly1305 and the CBC ciphers are not carried. The server's host-key signature is always verified during KEX; a non-empty `host_key` set additionally pins the decoded key blob. Menu negotiation is the client's preference order intersected with the server's list, the GCM ciphers and the encrypt-then-MAC MACs are named with their `@openssh.com` suffix and an AEAD cipher negotiates no MAC, and `host_key_algorithms` narrows the host-key list: an unsupported name is skipped with one line, and a list or `cipher`/`mac`/`kex_algorithm` value that keeps no carried name is refused; an empty list falls back to the defaults, as the reference's `len == 0` check does. Private keys are unencrypted OpenSSH (`ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-nistp256`) and PKCS#1 RSA; a `private_key` list is tried in order, and a list whose elements do not each parse is retried joined by `\n` as sing-box's `Listable[string]` join does; an encrypted, PKCS#8 or SEC1/DSA key is a clear refusal rather than a silent fallback. A carried host-key name is `ecdsa-sha2-nistp256`, `rsa-sha2-256`, `rsa-sha2-512`, `ssh-rsa` or `ssh-ed25519`: `nistp384`, `nistp521` and the certificate host-key names are not carried, so a server that offers only those does not connect. RSA user authentication presents `rsa-sha2-512` then `rsa-sha2-256`; `ssh-rsa` is accepted only for host-key verification.

Authentication sends a `none` probe, then the configured methods in order: password first and then each key, as sing-box appends them, and a key is offered unsigned first so an unacceptable key costs no signature. The packet layer is the binary protocol with a 16-byte block after NEWKEYS. An encrypt-then-MAC packet leaves the four-byte length clear, MACs the sequence number, that length and the ciphertext, and encrypts only `padding_length||payload||padding`; a GCM packet leaves the same length clear and seals the body with that length as AAD and a 16-byte tag, skipping MAC negotiation and advancing its 12-byte IV (bytes 4..12, big-endian) after every packet; every other cipher MACs the plaintext and then encrypts the whole packet. Padding is at least four bytes, and for GCM and ETM the encrypted body (length excluded) is the multiple of the block while for a stream cipher the length-plus-plaintext is. The service request precedes userauth. A server-initiated rekey (`KEXINIT` after the session is up) is handled inline in the reader thread with the original session id and the current sequence counters; the client never starts one.

A channel asks for `direct-tcpip` to the flow's destination with originator `0.0.0.0:0`, as the reference client does, grants the server a 2 MiB window and 128 KiB maximum packet, and queues received `CHANNEL_DATA` as the reader's whole packet allocation plus the payload range, so the payload is not copied into a fresh `Vec` on the way in; a read drains every queued frame that fits the caller's slice in one lock, so a burst of records costs one lock and one write rather than one per record, the download lane hands the queued records to the client as they are, gathered into one `writev` per batch of up to sixteen records, so the queue-to-relay copy is gone and a batch costs one syscall rather than one per record, and a drained lane waits on the channel's condition for the next record and adopts it, so the download path never copies a payload into the relay buffer; a drained buffer returns to a transport-owned pool that the reader draws from before it allocates, so a steady stream holds its allocation count steady, and the pool keeps sixteen buffers, a whole local window of 128 KiB records; a frame past the advertised packet size or the remaining window ends the session. Window adjustments go back once half the local window is consumed. The writer takes the remote window only for the prefix it is about to send, so a full window parks the relay lane on the reader's window-adjust condition instead of the worker; both legs of a flow ride the codec worker set, so a full-duplex cell keeps every leg in flight rather than queueing the second behind the general relay pool. The read half returns `TimedOut` every relay poll once armed; the write side sends `CHANNEL_EOF` when the flow's other direction ends, and the last handle sends `CHANNEL_CLOSE`. The lane keeps the session alive behind an `Arc`, while each channel state holds only a weak transport reference.

One session is cached per outbound. A closed session is replaced on the next dial, and a session with no active channels is replaced lazily once it has been idle for 60 seconds; there is no sweeper thread. A channel open refused or timed out by the server fails that dial without touching the healthy session; only a session that has died is closed and retried once on a fresh one, the way sing-box drops a client that opened no stream.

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

## Measured

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | 3802 | .github/workflows/ops.yml (method-ops) |
| syscalls-per-connect | UNBLESSED | scripts/count-ops.sh |
| payload-copies-per-channel-record | 0 | ferrox-app-ssh::session::tests::the_queued_record_adopts_the_reader_allocation |
| nanoseconds-per-channel-record | UNBLESSED | .github/workflows/bench.yml |
| packet-mac-compare-instructions | 3614 | ferrox-app-ssh::math_order14_eq_cost::eq_fast |
<!-- counts:end -->

## What was removed

The packet MAC compare folded one byte at a time; it now calls the relay's word-folded `constant_time_eq`, taking the warm 40-byte compare from **5528** to **3614** retired instructions (`ops.yml`, `eq_fast`).

SSH is new here, so there is no earlier SSH path to remove. Against sing-box's `protocol/ssh/` this is a rewrite, not a port: one transport type owns the packet reader, writer, sequence counters and channel map; the channel state machine and the relay's lane traits are the only seam between the session and a flow; and the cache is a single slot with a lazy idle check instead of the reference's `sync.Mutex`-guarded `*ssh.Client` and stream counter. The TLS library, the standard SSH package and its agent forwarding are not carried: this tree speaks the wire directly with `ring`, `aes`, `ctr`, `hmac`, `aes-gcm` and `curve25519-dalek`, and one AES-CTR/HMAC path plus one AES-GCM path serve the negotiated ciphers and MACs. The download lane adopts each queued `CHANNEL_DATA` record — the reader's own allocation, not a copy — and offers a batch of up to sixteen to the client in one vectored write, so the download path has neither a queue-to-relay copy nor a write per record. A drained lane waits on the channel's condition and adopts the next record rather than reading it through a copy. The session cache is one reused client per outbound, not a pool.

What was not removed: the upload leg still copies each client read into the shared relay buffer and then into the packet writer, so the upload path is not copy-free; the handshake still runs X25519 and SHA-256 KDFs per session; a stream or ETM packet still pays one HMAC and one CTR pass, and a GCM packet pays the seal/tag pass; user authentication still constructs an RSA keypair from its components on each attempt (ring does not expose SHA-1 signing, so `ssh-rsa` user authentication is not carried while `ssh-rsa` host-key verification is), RSA keys below 2048 bits are refused on both the host key and the user key, encrypted, PKCS#8, SEC1 and DSA private keys are refused rather than decrypted, the host-key portfolio stops at `nistp256` where the reference also offers `nistp384`, `nistp521` and certificate names, the key exchange is curve25519 only so a server that offers only NIST or group Diffie-Hellman does not connect, ChaCha20-Poly1305 is not carried, the client advertises neither `ext-info-c` nor `kex-strict-c`, so it sees no `server-sig-algs` hint and no strict-KEX sequence reset, and it does not initiate a rekey, so a session is replaced only after it closes or idles. The copy count is blessed by the pointer-identity test above and the operation count by the `ops.yml` method-ops artefact (3802 retired instructions for the adoption test on linux x86_64); the syscall and per-record duration rows stay `UNBLESSED`.

## Time

No CI benchmark has scaled an SSH channel record to a per-record duration, so `nanoseconds-per-channel-record` is `UNBLESSED` and no local duration is quoted. `scripts/lib-matrix.sh` carries `ssh-raw-down-1`, `ssh-raw-down-8`, `ssh-raw-up-1` and `ssh-raw-duplex-8`: the server leg is the host's loopback `sshd` (generated host key, public-key auth to the runner user) and the clients are ferrox and sing-box, skipped where no `sshd` exists and on Windows. The cell measures the client against the reference client the matrix pins; a contributor machine may still dial nothing, so the numbers come from `benchmark-matrix.yml` only. The standard tier on linux x86_64 (run `49124099872`, three repeats) measured ferrox at **0.99x** on `ssh-raw-down-1` (982 vs 987 MiB/s), **1.97x** on `ssh-raw-down-8` (1058 vs 537), **1.31x** on `ssh-raw-duplex-8` (1178 vs 901) and **1.09x** on `ssh-raw-up-1` (1093 vs 1001); the first and last are within the harness's noise band. The upload cell is the leg that still copies, and the per-record duration stays unmeasured.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/ssh/
- symbols: ssh
- scenarios: ssh-
<!-- scope:end -->
