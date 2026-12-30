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
| percent-decode-instructions | 13908 | ferrox_app::openconnect::percent_cost::percent_fast |
| http-line-decode-instructions | 1507 | ferrox_app::openconnect::line_cost::line_fast |
<!-- counts:end -->

4 core rows still `UNBLESSED` pending CI pricing; the form-decode path has an instruction row below.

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

**The HTTP heads, lines and auth body move their bytes into the String.** `read_head`, `read_line` and the authentication response built a `Vec<u8>` and then copied it through `String::from_utf8_lossy(...).into_owned()` every time; `text_from_utf8` now moves the received buffer into the `String` for valid UTF-8 and keeps the lossy fallback only for invalid bytes, and the form percent decoder uses the same move. `openconnect::line_cost::the_http_head_line_costs_one_buffer` sweeps valid, non-UTF-8 and truncated lines against the old copy, keeps the input-sized capacity, and prices `line_fast` at 1507 Ir against 5291 Ir (`http-line-decode-instructions`), asserting one allocation against the old two.

**A byte at a time through an AnyConnect form value's escapes.** `percent_decode` keeps an `octet_either_in` scan to hand back an unescaped value unchanged, then writes each decoded or literal octet into the reserved output window through a raw cursor and sets the length once at the end. The decoded bytes are unchanged, and a valid UTF-8 result now moves that buffer into the `String` instead of making a second allocation through `from_utf8_lossy(...).into_owned()`, keeping the lossy conversion only for invalid bytes; `openconnect::percent_cost::the_anyconnect_percent_decode_costs_the_run` prices it at 13908 Ir against 34123 Ir for the old decoder (`percent-decode-instructions`), asserts one allocation against the old two, and its exhaustive sweep holds every malformed escape and `+` shape to the same answer.

What was not removed, and is open: the GlobalProtect, Fortinet, F5, Pulse and Network Connect wire exchanges, RSA SecurID `stoken` code generation, DTLS, compression, split routes beyond the pushed address, the server role, and post-handshake reauthentication. Those configurations are accepted at load rather than refused. No operation, syscall, copy or duration has been blessed; the four core rows above stay `UNBLESSED` until `scripts/count-ops.sh` or `bench.yml` has a matrix cell to measure.


## Time

No CI benchmark has measured an OpenConnect data record, so `nanoseconds-per-data-record` is `UNBLESSED` and no local duration is quoted. There is no `lib-matrix.sh` cell for an OpenConnect lane yet.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/openconnect.rs
<!-- scope:end -->
