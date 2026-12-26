# OpenVPN

The OpenVPN client endpoint is carried; the server role is not.

## Data path

```mermaid
graph TD
    S["a lane's raw packet"] --> O{"opcode control?"}
    O -- control --> P{"tls-auth / tls-crypt?"}
    P -- tls-auth --> A["HMAC + long-form id"]
    P -- tls-crypt --> C["HMAC-SHA256 tag + AES-256-CTR body"]
    P -- none --> U["plain control packet"]
    A --> R["replay window"]
    C --> R
    U --> R
    O -- data --> D{"AEAD or CBC?"}
    D -- AEAD --> E["id || tag || ciphertext"]
    D -- CBC --> F["hmac || iv || ciphertext"]
    D -- stream --> G["hmac || id/timestamp iv || ciphertext"]
    E --> R
    F --> R
    G --> R
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-connect | UNBLESSED | scripts/count-ops.sh |
| payload-copies-per-data-record | UNBLESSED | scripts/count-ops.sh |
| nanoseconds-per-data-record | UNBLESSED | .github/workflows/bench.yml |
<!-- counts:end -->

4 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `openvpn` (protocol, partial): TLS client endpoint carried (docs/function/openvpn.md): control-channel TLS, key-method 2, tls_auth/tls_crypt wraps, AEAD/AES-CBC/AES-CFB/OFB data channels, PUSH_REPLY/PUSH_UPDATE application on the userspace stack; open: server role, wrapped-key generation, non-AES legacy ciphers; docs/matrix.md row 27.

## Security, stability and explainability improvements

- Counts above are the stability gate: every bound the wire carries is a checked row, and unmeasured quantities stay `UNBLESSED` instead of being quoted.

## Post-quantum (and when RSA is solved)

Crypto in play here: ChaCha20-Poly1305, HMAC-SHA256. The handshake is TLS 1.3: X25519 key exchange and any RSA/ECDSA certificates fall to Shor, so recorded handshakes must be treated as forgeable by a future quantum adversary. AEAD session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the TLS layer; this method's wire does not change.

## Are we faster than pinned projects?

CI-priced ratios are recorded in the [benchmark matrix](../benchmarks/matrix.md).

## What was removed



OpenVPN is new here, so there is no earlier OpenVPN path to remove. The wire half is a rewrite against `sing-openvpn`, not a port: one packet codec, one replay window and one HMAC family serve both control wrappers and both data channels, one `ControlChannel` owns the reliable send/receive pair, the session ids and either static-key wrapper, one `DataChannel` owns the `P_DATA_V1`/`P_DATA_V2` prefix, the data packet id and the replay window, and one client exchange owns key-method 2 and the pushed reply, and the two static-key slots are derived once and read by slot index rather than through the reference's per-codec key material views. AES-GCM and ChaCha20-Poly1305 ride the tree's own AES-GCM backend and Poly1305 rather than a third cipher library; AES-CBC rides the same `aes` block cipher.

The current slice keeps borrowed option fields in a stack buffer and lowercases only uppercase names, joins common multi-parameter values without a temporary vector, reads and writes the control-channel reliable sequences through the ordered prefix, serializes ready retransmits from the index mask, and reuses the client handshake's stack reads and key-source slice. What was not removed: the option strings and parsed values themselves, the reliable queue, and the TLS/client key material copies the handshake necessarily owns.


## Time

No CI benchmark has measured an OpenVPN data record, so `nanoseconds-per-data-record` is `UNBLESSED` and no local duration is quoted. The [benchmark matrix](../benchmarks/matrix.md) carries `openvpn-tcp-down-8`, `openvpn-tcp-up-1`, `openvpn-tcp-duplex-8` and `openvpn-tcp-latency-1`: the official OpenVPN C server serves them, and ferrox is measured beside the official OpenVPN C and OpenVPN 3 clients. The lane is Linux-only because all comparators need a real TUN device, so other runners report it skipped rather than green.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/openvpn.rs
- paths: crates/ferrox-core/src/openvpn/mod.rs
- paths: crates/ferrox-core/src/openvpn/challenge.rs
- paths: crates/ferrox-core/src/openvpn/key_method.rs
- paths: crates/ferrox-core/src/openvpn/client_handshake.rs
- paths: crates/ferrox-core/src/openvpn/control.rs
- paths: crates/ferrox-core/src/openvpn/control_channel.rs
- paths: crates/ferrox-core/src/openvpn/data_channel.rs
- paths: crates/ferrox-core/src/openvpn/fragments.rs
- paths: crates/ferrox-core/src/openvpn/pushed.rs
- paths: crates/ferrox-core/src/openvpn/reliable.rs
- paths: crates/ferrox-core/src/openvpn/session.rs
<!-- scope:end -->
