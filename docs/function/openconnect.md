# OpenConnect

The OpenConnect client endpoint accepts all six configuration flavors
(`anyconnect`, `gp`, `fortinet`, `f5`, `pulse`, `nc`) and all `totp`, `hotp`,
`stoken` and `oidc` token modes without refusing the config at load.
`crates/ferrox-app/src/openconnect.rs` accepts a bare host, `host:port` or an
`https://` URL, runs the AnyConnect XML authentication exchange over TLS
(initial `config-auth`, `auth-reply` forms, `opaque`, group selection,
`mobile`, `session-token` and `webvpn` cookies), answers `totp`, `hotp` and
`oidc` token challenges, and opens the CSTP tunnel with
`CONNECT /CSCOSSLC/tunnel`. The negotiated address, DNS and MTU are installed on
the userspace stack, and TCP and UDP flows ride the CSTP frame.

Authentication is one fresh TLS session per HTTP request, with a bounded head
and body, chunked transfer decoding and a legacy GET fallback when the server
does not answer the initial XML. A relative form action resolves against the
server path; an action naming another host is still malformed. `form_entries` fills fields the form asks for;
`cookie` skips authentication and goes straight to CSTP, accepting each
flavor's cookie list format (`webvpn`, `DSID`, `SVPNCOOKIE`, `MRHSession` /
`F5_ST`, or the raw Pulse/GlobalProtect value). Flavor-specific user agents,
`mobile` identity fields, `pfs`, `password_authentication_disabled` and the
remaining sing-box OpenConnect config fields are parsed. The TLS settings are
the tree's own outbound TLS: `server_name`, `insecure`,
`system_trust_disabled`, `certificate_authority` and
`certificate_authority_path`, inline or file client certificates, and
`peer_fingerprint` pins.

A CSTP frame is `STF\x01`, a big-endian payload length, a packet-type byte and a
reserved zero byte. Type 0 carries an IP packet, type 3 is a DPD request and is
answered with type 4, types 5 and 9 terminate, and type 7 is a keepalive. No
compression is advertised and DTLS is not attempted, so the lane is CSTP over
TCP only.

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

## Measured

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-connect | UNBLESSED | scripts/count-ops.sh |
| payload-copies-per-data-record | UNBLESSED | scripts/count-ops.sh |
| nanoseconds-per-data-record | UNBLESSED | .github/workflows/bench.yml |
<!-- counts:end -->

## What was removed

OpenConnect is new here, so there is no earlier OpenConnect path to remove. The
client is a rewrite against `sing-openconnect`, not a port: one HTTP reader
serves the head and the body, one `AuthForm` owns the action, fields and opaque
blob, one `CstpReader` owns the header and payload cursor, and the tunnel reuses
the tree's `wg_stack` rather than adding a second IP stack.

What was not removed, and is open: the GlobalProtect, Fortinet, F5, Pulse and
Network Connect wire exchanges, RSA SecurID `stoken` code generation, DTLS,
compression, split routes beyond the pushed address, the server role, and
post-handshake reauthentication. Those configurations are accepted at load
rather than refused. No operation, syscall, copy or duration has been blessed;
the four rows above stay `UNBLESSED` until `scripts/count-ops.sh` or
`bench.yml` has a matrix cell to measure.

## Time

No CI benchmark has measured an OpenConnect data record, so
`nanoseconds-per-data-record` is `UNBLESSED` and no local duration is quoted.
There is no `lib-matrix.sh` cell for an OpenConnect lane yet.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/openconnect.rs
<!-- scope:end -->
