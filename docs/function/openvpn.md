# OpenVPN

The OpenVPN client and both server transports, TCP and UDP, are carried.
The wire half both roles share lives in `crates/ferrox-core/src/openvpn/mod.rs`,
and both lanes live in `crates/ferrox-app/src/openvpn.rs`: the packet framing, the
long-form replay window, the two static-key control wrappers (`tls-auth` and
`tls-crypt`) on either the client or the server, the AEAD, AES-CBC and AES-CFB/OFB
data channels, key-method 2, the
OpenVPN PRF, the compression framing, the four-byte fragment header with its
reassembler, the keepalive ping and OCC payloads, the typed options a
`PUSH_REPLY` or `PUSH_UPDATE` carries, the reliable control-layer buffers, the
session manager behind them, and the key-method-2 option string and peer-info a
TLS client advertises. A config that names
`protocol: openvpn` builds a client: it resolves `server` or `servers`, dials UDP
or TCP, runs the control-channel TLS handshake and key-method 2, installs the
pushed address, MTU and DNS on the userspace stack, and carries TCP and UDP
flows. A top-level `openvpn_server` loads `ca.pem`, `server.pem` and
`server.key` from its `pki` directory, reads any `tls.control_wrap` key and
direction for the server role, binds the configured TCP or UDP transport, waits
for the client hard reset, answers with the server hard reset,
completes TLS with client-CA verification and key-method 2, answers
`PUSH_REQUEST`, or pushes immediately when the client advertises the
request-push bit, with a subnet address, route and keepalive push, and runs every
accepted connection through the same control channel, data channel and
userspace stack.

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
packet id, plus the `P_DATA_V2` opcode and peer id, as associated data.
AES-128-GCM, AES-192-GCM, AES-256-GCM and ChaCha20-Poly1305 are carried.
The CBC data channel is `hmac || iv || ciphertext`: the plaintext is the
four-byte packet id followed by the payload and PKCS#7 padding, the IV is the
caller's so a record replays, and the slot's `auth` HMAC covers the IV and
ciphertext (AES-128/192/256-CBC, with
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
channel reads. `crates/ferrox-core/src/openvpn/key_method.rs` writes the option
string (`V4,dev-type tun,link-mtu`, `tun-mtu`, `proto`, `comp-lzo` when the
framing is active, the cipher and auth names, `keysize`, `tls-auth`, and
`key-method 2` with the role) and the client or server `IV_*` peer-info lines;
the client bitmask asks for a push and advertises `IV_SSO` only then, and the
default `data-ciphers` order is AES-256-GCM, AES-128-GCM, ChaCha20-Poly1305.
A `PUSH_REPLY` or a `PUSH_UPDATE` is split into its comma-separated options,
and the typed parser in
`crates/ferrox-core/src/openvpn/pushed.rs` reads them with the reference's
quoting, comment and `positive_atoi` rules: `topology` and `ifconfig` become
address prefixes with their peers, `route` and `route-ipv6` become prefixes,
gateways and metrics, `net_gateway` and `dhcp` become excluded routes, and the
scalars (MTU, ping timers, peer id, cipher, auth token, timeouts) are bounded
the same way; an option that cannot be read is kept as an error for the endpoint
to report rather than dropping the rest. The reliable layer in
`crates/ferrox-core/src/openvpn/reliable.rs` is the reference's control channel
under the TLS stream: six in-flight packets, the 12-packet receive window, up to
four acknowledgments in a control packet and eight held for a dedicated one,
retransmission doubling from two seconds to a sixty-second ceiling, and a fast
retransmission after three higher acknowledgments. A full send buffer takes no
packet id and consumes no acknowledgment, and a callback failure returns the
acknowledgments it took. The session manager in
`crates/ferrox-core/src/openvpn/session.rs` draws no entropy of its own: it is
given the local session id, holds the remote one, validates both session ids on
an incoming packet, rotates the key id one through seven, and spends the
monotonic control and data packet ids, refusing a control id at the maximum and
a data id past it. It builds the packet-id-zero soft reset and server hard
reset, the dedicated acknowledgment packet and the renegotiation session.
`crates/ferrox-core/src/openvpn/control.rs` strips the NUL padding and
whitespace a control record carries, then classifies it as one of the nine
commands, checking `INFO_PRE` before `INFO` and treating any `PUSH_` prefix as
a pushed reply. `crates/ferrox-core/src/openvpn/challenge.rs` parses the
`OPEN_URL`, `WEB_AUTH` and `CR_TEXT` challenges an `INFO_PRE` record carries,
reading `R` as "a secret is required" and `E` as "echo the answer" and
dropping the webview-only `WEB_AUTH` flags. A control frame's trailing
`tls-crypt-v2` client key is
measured by its two-byte length and unwrapped against the 128-byte server key.

The compression framing is the reference's: `0xfa` plain, `0xfb` plain with the
head and tail swapped, `0x66` LZO, `0x69` LZ4, and the `0x50` v2 indicator with
its `0x00` none and `0x01` LZ4 subtypes, resolved and swapped the same way. The
LZO outbound path always writes the no-compress marker because no LZO codec is
carried, and an inbound compressed marker is refused rather than guessed. The
fragment header is big-endian: two type bits, an eight-bit sequence, a five-bit
id and a fifteen-bit size in four-byte words. A payload splits at a four-byte
multiple into at most 32 parts, and reassembly runs inside a 25-entry window
with the 4 MiB and 65,535-byte caps, dropping the oldest sequence and expiring
on the caller's timeout. A keepalive ping is the reference's sixteen bytes, and
an OCC payload is the sixteen-byte magic, an opcode of request, reply or exit
and, for a reply, the options plus a trailing NUL.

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

The `.github/workflows/ci.yml` `openvpn-proof` job builds the base and head
release binaries, and `scripts/openvpn-proof.py` compares six alternating
repeats per scenario. In CI run `49933446134` all **21** rows were
bit-identical, allocated no more and ran faster, with at least one allocation
saved on every row: `packet_parse` 2.06x (4 → 2 allocations, 212 → 164 bytes),
`packet_serialize` 2.16x (2 → 1, 351 → 186), `static_key_parse` 1.08x (1 → 0,
529 → 0), `fragment_payload` 1.08x (36 → 33, 34 336 → 33 664),
`pushed_options_parse` 1.47x (154 → 59, 5 695 → 4 372), `openvpn_prf` 1.26x
(114 → 1, 12 649 → 256), `control_channel_decode_none` 1.41x (2 → 1,
1 038 → 512), `control_auth_encode` 1.75x (2 → 1, 94 → 74),
`control_crypt_encode` 1.37x (2 → 1, 187 → 118), `control_crypt_decode` 1.30x
(2 → 1, 147 → 78), `push_reply_value` 3.81x (3 → 0, 448 → 0),
`push_reply_options` 1.45x (3 → 1, 448 → 288), `tls_options_string` 1.50x
(3 → 1, 249 → 192), `client_peer_info` 3.41x (9 → 1, 552 → 256),
`server_peer_info` 4.44x (7 → 1, 329 → 128), `cbc_encode` 1.47x (4 → 1,
316 → 120), `cbc_decode` 1.54x (3 → 1, 164 → 80), `stream_encode` 1.50x
(4 → 1, 264 → 100), `key_method2_encode` 1.56x (3 → 1, 3 757 → 1 845),
`incoming_reliable` 1.47x (10 → 6, 5 704 → 4 480), and `outgoing_reliable`
1.23x (6 → 5, 1 408 → 1 336). Those figures price the operations in memory,
not a network data record, so the four rows above stay `UNBLESSED`.

## What was removed

OpenVPN is new here, so there is no earlier OpenVPN path to remove. The wire
half is a rewrite against `sing-openvpn`, not a port: one packet codec, one
replay window and one HMAC family serve both control wrappers and both data
channels, one `ControlChannel` owns the reliable send/receive pair, the
session ids and either static-key wrapper, one `DataChannel` owns the
`P_DATA_V1`/`P_DATA_V2` prefix, the data packet id and the replay window, and
one shared key-method-2 reader and one push builder serve the client and server
exchanges, the same tunnel pump carries both sessions, and the two static-key
slots are derived once and read by slot index
rather than through the reference's per-codec key material views. AES-GCM and
ChaCha20-Poly1305 ride the tree's own AES-GCM backend and Poly1305 rather than a
third cipher library; AES-CBC rides the same `aes` block cipher.

What was not removed, and is not carried: generating a
`tls-crypt-v2` wrapped client key, the non-AES legacy ciphers
(BF/CAST/DES/ARIA/CAMELLIA/SEED/SM4), the LZO and LZ4 codecs behind the
compression framing (so an inbound LZO or LZ4 payload is refused), and route
installation beyond the pushed address, MTU and DNS the client applies. The
OpenConnect client has its own page. No operation, syscall, copy or duration
has been blessed; the four rows above stay `UNBLESSED` until
`scripts/count-ops.sh` or `bench.yml` has a matrix cell to measure.

## Time

No CI benchmark has measured an OpenVPN data record, so
`nanoseconds-per-data-record` is `UNBLESSED` and no local duration is quoted.
The matrix carries `openvpn-tcp-down-8`, `openvpn-tcp-up-1`,
`openvpn-tcp-duplex-8`, `openvpn-tcp-latency-1`, `openvpn-udp-down-8`,
`openvpn-udp-up-1`, `openvpn-udp-duplex-8` and `openvpn-udp-latency-1`: the
official OpenVPN C server, ferrox, sing-box and [CoreVPN](https://github.com/quinnjr/corevpn)
serve them, with CoreVPN serving only the UDP cells. The official OpenVPN 3 client, ferrox,
sing-box and CoreVPN act as clients, with CoreVPN skipping the official
OpenVPN server because it requires post-quantum TLS groups OpenSSL does not
offer, OpenVPN 3 skipping the CoreVPN server, and CoreVPN skipping the
sing-box server because its client waits for a push while sing-box waits for a
request. The lane is Linux-only
because all three comparators need a real TUN device, so other runners report
it skipped rather than green.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/openvpn.rs
- paths: crates/ferrox-core/src/openvpn/mod.rs
- paths: crates/ferrox-core/src/openvpn/challenge.rs
- paths: crates/ferrox-core/src/openvpn/key_method.rs
- paths: crates/ferrox-core/src/openvpn/client_handshake.rs
- paths: crates/ferrox-core/src/openvpn/server_handshake.rs
- paths: crates/ferrox-core/src/openvpn/control.rs
- paths: crates/ferrox-core/src/openvpn/control_channel.rs
- paths: crates/ferrox-core/src/openvpn/data_channel.rs
- paths: crates/ferrox-core/src/openvpn/fragments.rs
- paths: crates/ferrox-core/src/openvpn/pushed.rs
- paths: crates/ferrox-core/src/openvpn/reliable.rs
- paths: crates/ferrox-core/src/openvpn/session.rs
<!-- scope:end -->
