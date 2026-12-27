# OpenConnect

The OpenConnect client endpoint accepts all six configuration flavors (`anyconnect`, `gp`, `fortinet`, `f5`, `pulse`, `nc`) and all `totp`, `hotp`, `stoken` and `oidc` token modes without refusing the config at load.

## Data path

```mermaid
graph TD
    C["a config naming `openconnect`"] --> A["AnyConnect XML over TLS"]
    A --> X{"session-token or webvpn cookie?"}
    X -- token --> T["CSTP CONNECT"]
    X -- cookie --> T
    T --> H["X-CSTP address, DNS, MTU, keepalive"]
    H --> S["userspace stack"]
    S --> F["CSTP data frames"]
    F --> W["TLS over TCP"]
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

Ledger row `openconnect` (protocol, partial): AnyConnect client carried (docs/function/openconnect.md): XML auth, OATH/OIDC tokens, CSTP, userspace-stack flows; gp/fortinet/f5/pulse/nc flavours parsed; server role open; docs/matrix.md row 27.

## Security, stability and explainability improvements

- Counts above are the stability gate: every bound the wire carries is a checked row, and unmeasured quantities stay `UNBLESSED` instead of being quoted.

## Post-quantum (and when RSA is solved)

Crypto in play here: RSA. The handshake is TLS 1.3: X25519 key exchange and any RSA/ECDSA certificates fall to Shor, so recorded handshakes must be treated as forgeable by a future quantum adversary. AEAD session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the TLS layer; this method's wire does not change.

## Are we faster than pinned projects?

Not yet priced against a pinned comparator in CI; the counts above are the gate, and unmeasured cells stay `UNBLESSED`.

## What was removed



OpenConnect is new here, so there is no earlier OpenConnect path to remove. The client is a rewrite against `sing-openconnect`, not a port: one HTTP reader serves the head and the body, one `AuthForm` owns the action, fields and opaque blob, one `CstpReader` owns the header and payload cursor, and the tunnel reuses the tree's `wg_stack` rather than adding a second IP stack.

What was not removed, and is open: the GlobalProtect, Fortinet, F5, Pulse and Network Connect wire exchanges, RSA SecurID `stoken` code generation, DTLS, compression, split routes beyond the pushed address, the server role, and post-handshake reauthentication. Those configurations are accepted at load rather than refused. No operation, syscall, copy or duration has been blessed; the four rows above stay `UNBLESSED` until `scripts/count-ops.sh` or `bench.yml` has a matrix cell to measure.


## Time

No CI benchmark has measured an OpenConnect data record, so `nanoseconds-per-data-record` is `UNBLESSED` and no local duration is quoted. There is no `lib-matrix.sh` cell for an OpenConnect lane yet.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/openconnect.rs
<!-- scope:end -->
