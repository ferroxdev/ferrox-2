# kTLS

`tlsSettings.kernel_tx` and `kernel_rx` move one or both directions of a TLS 1.3 session into the Linux kernel after the handshake. Both roles read them: a dial hands its TX and/or RX traffic secrets to `setsockopt(SOL_TLS)`, and a listener does the same for the connection it accepted. The request is refused, not silently ignored, when the transport is not a direct TCP socket (KCP, a `finalmask` chain, or a Unix socket).

## Data path

```mermaid
graph TD
    H["TLS 1.3 handshake"] --> S["traffic secrets:<br/>CLIENT_TRAFFIC_SECRET_0<br/>SERVER_TRAFFIC_SECRET_0"]
    S --> K["setsockopt(SOL_TLS, TLS_TX/TLS_RX)"]
    K --> TX{"kernel_tx?"}
    K --> RX{"kernel_rx?"}
    TX -->|yes| W["write plaintext:<br/>kernel encrypts"]
    TX -->|no| U["seal13 under the shared epoch"]
    U --> UW["write ciphertext:<br/>userspace record layer"]
    RX -->|yes| R["recvmsg:<br/>kernel decrypts,<br/>TLS_GET_RECORD_TYPE"]
    RX -->|no| OR["recv ciphertext:<br/>userspace record layer"]
    OR --> O["open13 under the shared epoch"]
    R --> KU["KeyUpdate:<br/>rekey RX, queue TX reply"]
    O --> KU
    W --> KU
    UW --> KU
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-offloaded-record | UNBLESSED | scripts/count-ops.sh |
| user-space-copies-per-offloaded-record | UNBLESSED | no copy checker yet |
| seconds-per-offloaded-record | UNBLESSED | CI bench.yml (no cell yet) |
| both-directions-carried-by-the-kernel | 1 | ferrox-core-tls::rustls_backend::tests::a_ktls_loopback_carries_both_directions |
<!-- counts:end -->

4 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `security-ktls` (security, implemented): matrix row 87: tlsSettings.kernel_tx and kernel_rx offload each direction on Linux after a TLS 1.3 handshake, both roles; the userspace side keeps the same epoch and answers key updates; KCP, masked and Unix transports refuse the request; no kernel on this host

## Security, stability and explainability improvements

- Counts above are the stability gate: every bound the wire carries is a checked row, and unmeasured quantities stay `UNBLESSED` instead of being quoted.

## Post-quantum (and when RSA is solved)

The handshake is public-key: static/ephemeral X25519 (Noise/REALITY/SSH/WireGuard shapes) falls to Shor, so a recorded handshake can be forged retroactively once a cryptographically relevant quantum computer exists. Symmetric AEAD/HMAC session keys lose only the Grover half. Migration is a hybrid key exchange (ML-KEM-768 + X25519) in the handshake layer — the record layer above it does not change.

## Are we faster than pinned projects?

Not yet priced against a pinned comparator in CI; the counts above are the gate, and unmeasured cells stay `UNBLESSED`.

## What we removed

- **A second record layer for the userspace half.** The kernel and userspace directions share one `Layer` and one traffic-secret epoch; a KeyUpdate cannot advance one side without the other.
- **A read-ahead buffered handshake.** The kTLS dial and listener drive rustls one TLS record at a time, so no post-handshake record is consumed before `setsockopt`; the stock `complete_io` path would read ciphertext the kernel must then decrypt.
- **A fallback when the kernel refuses.** A config that asks for kTLS and cannot get it fails instead of sending userspace ciphertext, so the bytes on the wire never diverge silently.

Against the references: Xray-core and ZeroNet expose no kTLS setting, so there is no counterpart to remove there — this tree reads the option from sing-box's `kernel_tx`/`kernel_rx` spelling. sing-box reaches the kernel through its `badtls` fork and reimplements the record layer around it; this tree hands rustls's unbuffered connection the same `SOL_TLS` requests, so the kernel driver is shared while the second TLS stack is what was removed.

## Time

No matrix cell isolates a kTLS session: the bench cells time relays whose transport is selected by config, and there is no kTLS cell in `README.md`. No duration is quoted here.

<!-- scope:begin -->
- paths: crates/ferrox-core/src/tls/ktls.rs
- symbols: tls_kernel, settle_ktls, transport_ktls_fd
<!-- scope:end -->
