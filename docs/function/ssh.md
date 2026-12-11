# SSH

An SSH outbound is a client-only lane: one `*ssh` transport is dialled and reused, and every flow opens a `direct-tcpip` channel on it. A `protocol: ssh` (or `type: ssh`) outbound reads `settings` in the xray shape, including `servers[0]` or the flat settings, with the sing-box names `address`/`server`, `port`/`server_port`, `user` (default `root`), `password`, `private_key`, `private_key_path` (after Go-style `$VAR` expansion), `host_key` (a line or a list of whole `authorized_keys` lines), `host_key_algorithms`, `client_version`, `cipher`, `mac` and `kex_algorithm`. The default port is 22, and an explicit `0` also takes 22. An `ssh://` share link parses the same fields: `user:password` in the userinfo, comma lists in `host_key`/`host_key_algorithms`, and `$HOME` in `private_key_path` kept raw.

The transport carries curve25519 `curve25519-sha256`/`@libssh.org` KEX, `aes128-ctr`/`aes192-ctr`/`aes256-ctr` with `hmac-sha2-256`/`hmac-sha2-512`/`hmac-sha1`, no compression, and host keys in the reference's order `ecdsa-sha2-nistp256`, `rsa-sha2-256`, `rsa-sha2-512`, `ssh-rsa`, `ssh-ed25519`. The GCM and ChaCha20 ciphers and the encrypt-then-MAC variants are not carried. The server's host-key signature is always verified during KEX; a non-empty `host_key` set additionally pins the decoded key blob. Menu negotiation is the client's preference order intersected with the server's list, and `host_key_algorithms` narrows the host-key list: an unsupported name is skipped with one line, and a list or `cipher`/`mac`/`kex_algorithm` value that keeps no carried name is refused; an empty list falls back to the defaults, as the reference's `len == 0` check does. Private keys are unencrypted OpenSSH (`ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-nistp256`) and PKCS#1 RSA; a `private_key` list is tried in order, and an encrypted, PKCS#8 or SEC1/DSA key is a clear refusal rather than a silent fallback. A carried host-key name is `ecdsa-sha2-nistp256`, `rsa-sha2-256`, `rsa-sha2-512`, `ssh-rsa` or `ssh-ed25519`: `nistp384`, `nistp521` and the certificate host-key names are not carried, so a server that offers only those does not connect. RSA user authentication presents `rsa-sha2-512` then `rsa-sha2-256`; `ssh-rsa` is accepted only for host-key verification.

Authentication sends a `none` probe, then the configured methods in order: password first and then each key, as sing-box appends them, and a key is offered unsigned first so an unacceptable key costs no signature. The packet layer is the binary protocol with a 16-byte block after NEWKEYS, MAC over the sequence number and plaintext packet, one contiguous CTR keystream per direction, and padding of at least four bytes to the block. The service request precedes userauth. A server-initiated rekey (`KEXINIT` after the session is up) is handled inline in the reader thread with the original session id and the current sequence counters; the client never starts one.

A channel asks for `direct-tcpip` to the flow's destination with originator `0.0.0.0:0`, as the reference client does, grants the server a 2 MiB window and 32 KiB maximum packet, and queues received `CHANNEL_DATA` for the relay's read; a frame past the advertised packet size or the remaining window ends the session. Window adjustments go back once half the local window is consumed. The writer takes the remote window only for the prefix it is about to send, so a full window parks the relay lane instead of the worker. The read half returns `TimedOut` every relay poll once armed; the write side sends `CHANNEL_EOF` when the flow's other direction ends, and the last handle sends `CHANNEL_CLOSE`. The lane keeps the session alive behind an `Arc`, while each channel state holds only a weak transport reference.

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
    Q --> S
```

## Measured

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-connect | UNBLESSED | scripts/count-ops.sh |
| payload-copies-per-channel-record | UNBLESSED | scripts/count-ops.sh |
| nanoseconds-per-channel-record | UNBLESSED | .github/workflows/bench.yml |
<!-- counts:end -->

## What was removed

SSH is new here, so there is no earlier SSH path to remove. Against sing-box's `protocol/ssh/` this is a rewrite, not a port: one transport type owns the packet reader, writer, sequence counters and channel map; the channel state machine and the relay's lane traits are the only seam between the session and a flow; and the cache is a single slot with a lazy idle check instead of the reference's `sync.Mutex`-guarded `*ssh.Client` and stream counter. The TLS library, the standard SSH package and its agent forwarding are not carried: this tree speaks the wire directly with `ring`, `aes`, `ctr`, `hmac` and `curve25519-dalek`, and one AES-CTR/HMAC path serves every negotiated cipher and MAC. The session cache is one reused client per outbound, not a pool.

What was not removed: the handshake still runs X25519 and SHA-256 KDFs per session, every packet still pays one HMAC and one CTR pass, user authentication still constructs an RSA keypair from its components on each attempt (ring does not expose SHA-1 signing, so `ssh-rsa` user authentication is not carried while `ssh-rsa` host-key verification is), RSA keys below 2048 bits are refused on both the host key and the user key, encrypted, PKCS#8, SEC1 and DSA private keys are refused rather than decrypted, the host-key portfolio stops at `nistp256` where the reference also offers `nistp384`, `nistp521` and certificate names, the key exchange is curve25519 only so a server that offers only NIST or group Diffie-Hellman does not connect, the client advertises neither `ext-info-c` nor `kex-strict-c`, so it sees no `server-sig-algs` hint and no strict-KEX sequence reset, and it does not initiate a rekey, so a session is replaced only after it closes or idles. No operation, syscall, copy or duration has been blessed yet; the four rows above stay `UNBLESSED` until `scripts/count-ops.sh`, `bench.yml`, or a named test measures them.

## Time

No CI benchmark has measured an SSH channel record, so `nanoseconds-per-channel-record` is `UNBLESSED` and no local duration is quoted. `scripts/lib-matrix.sh` knows no ssh scenario, and a cell would need a live server that no contributor machine may dial, so this page declares no `scenarios:` key and a change here plans unit, doc and leak gates only.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/ssh/
- symbols: ssh
<!-- scope:end -->
