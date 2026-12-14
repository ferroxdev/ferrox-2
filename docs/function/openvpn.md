# OpenVPN

An OpenVPN endpoint is not carried yet. What is carried is the wire half both
roles share, in `crates/ferrox-core/src/openvpn.rs`: the packet framing, the
long-form replay window, the two static-key control wrappers (`tls-auth` and
`tls-crypt`), the AEAD, AES-CBC and AES-CFB/OFB data channels, key-method 2 and
the OpenVPN PRF. A config that names `protocol: openvpn` is recognised and
refused by name with the open half stated; it is no longer an unknown outbound
protocol.

The packet framing keeps the reference's five-bit opcode and three-bit key id,
the eight-byte session ids, the acknowledgement list and the `P_DATA_V2` peer
id. A control packet is `opcode|key id`, the local session id, the
acknowledgement count and ids, the remote session id when there is at least one
acknowledgement, the packet id unless the packet is a bare `P_ACK_V1`, and the
payload. A data packet is the opcode byte, the peer id for `P_DATA_V2`, and the
payload.

`tls-auth` inserts an HMAC of the long-form packet id and the packet between the
header and the body; the receive side tries the direction's key and the
ambiguous fallback key, then the replay window. `tls-crypt` computes an
HMAC-SHA256 tag over the header, the long-form id and the body, encrypts the
body with AES-256-CTR keyed by the first sixteen tag bytes, and writes
`header || id || tag || ciphertext`. The replay window is the reference's:
64 packets by default, 65,536 at most, and a long-form timestamp that may
not go backwards; a newer timestamp resets the bitmap. The wall-clock skew
bound is the endpoint's, because `ferrox-core` reads no clock.

The data channel is `packet id || tag || ciphertext`, with the packet id in the
first four nonce bytes, the slot's HMAC key prefix as the other eight, and the
packet id appended to the associated data. AES-128-GCM, AES-192-GCM,
AES-256-GCM and ChaCha20-Poly1305 are carried. The CBC data channel is
`hmac || iv || ciphertext`: the plaintext is the four-byte packet id followed by
the payload and PKCS#7 padding, the IV is the caller's so a record replays, and
the slot's `auth` HMAC covers the IV and ciphertext (AES-128/192/256-CBC, with
`auth NONE` carrying no tag). The stream data channel is the same
`hmac || iv || ciphertext` frame, with the IV a deterministic packet id and the
caller's session timestamp, AES-128/192/256-CFB or -OFB over the payload, and
the long-form replay window on the id and timestamp. Key-method 2 writes the
reserved word, the method byte, the client's 48-byte pre-master on a client
message, both 32-byte randoms, and four length-prefixed strings (option string,
user, password, peer-info); a reader tolerates a message that ends after the
option string. The PRF is the OpenVPN TLS-1 shape — MD5 over the first secret
half XOR SHA-1 over the second — with the master-secret and key-expansion
labels, and the 256-byte result splits into the two static-key slots the data
channel reads. A `PUSH_REPLY` or a `PUSH_UPDATE` is split into its
comma-separated options and can be read by name. A control frame's trailing
`tls-crypt-v2` client key is measured by its two-byte length and unwrapped
against the 128-byte server key.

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

OpenVPN is new here, so there is no earlier OpenVPN path to remove. The wire
half is a rewrite against `sing-openvpn`, not a port: one packet codec, one
replay window and one HMAC family serve both control wrappers and both data
channels, and the two static-key slots are derived once and read by slot index
rather than through the reference's per-codec key material views. AES-GCM and
ChaCha20-Poly1305 ride the tree's own AES-GCM backend and Poly1305 rather than a
third cipher library; AES-CBC rides the same `aes` block cipher.

What was not removed, and is not carried: the TLS control channel itself
(`control_channel.go`), both endpoints (`protocol/openvpn/`), generating a
`tls-crypt-v2` wrapped client key, the non-AES legacy ciphers (BF/CAST/DES/
ARIA/CAMELLIA/SEED/SM4), the compression settings, and the userspace IP stack
wiring. `PUSH_REPLY` and
`PUSH_UPDATE` are split into their comma-separated options and read by name;
applying those options (routes, `ifconfig`, DNS) is the endpoint's. The
OpenConnect half has no wire code at all: `protocol: openconnect` is recognised
and refused by name, and no AnyConnect, GlobalProtect, Fortinet, F5 or Pulse
exchange is parsed. No
operation, syscall, copy or duration has been blessed; the four rows above stay
`UNBLESSED` until `scripts/count-ops.sh` or `bench.yml` has an endpoint to
measure, which this slice does not add.

## Time

No CI benchmark has measured an OpenVPN data record, so
`nanoseconds-per-data-record` is `UNBLESSED` and no local duration is quoted.
There is no `lib-matrix.sh` cell for an OpenVPN lane yet, because the endpoint
that would dial it is the open half of this row.

<!-- scope:begin -->
- paths: crates/ferrox-core/src/openvpn.rs
<!-- scope:end -->
