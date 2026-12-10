# MASQUE datagram send: removing the second per-datagram copy

Status: decision + plan. Throughput win: none proven. CPU/copy win: targeted. Regression
budget: zero (the wireguard cell and the masque client stay byte-identical), and met: the
same-host A/B of `main` (`0b2893d4`) against this branch (`1e4292bc`) kept every stable ferrox
cell flat-to-better — wireguard-raw-down ferrox→ferrox at −1.9% CPU/GiB and +1.1% throughput,
the masque-h2 stable cell at 0.0% CPU/GiB — with no >10% mover on a stable cell.

## Why this exists

The MASQUE server's download path copies every inner packet twice before quiche sees it:

1. `wg_stack::fragment_ipv4` / `fragment_ipv6` build each fragment as a fresh `Vec`
   (`wg_stack.rs:1356-1370`). This is load-bearing: fragments are separate datagrams and
   must be separate buffers.
2. `masque::send_datagram` then stages a second `Vec` to prepend the CONNECT-IP stream
   prefix: `Vec::with_capacity(overhead + packet.len())`, `datagram_prefix`, then
   `extend_from_slice(packet)` (`masque.rs:3034-3036`), and hands that to
   `dgram_send_buf`.

Copy (1) is required. Copy (2) is not: the prefix is only 2-3 bytes (at most 9), and the
fragment buffer already exists. If the fragment buffer reserved `DATAGRAM_PREFIX_MAX`
bytes of headroom, the prefix can be written into that headroom and the whole buffer
(re-based past the unused leading bytes) handed to quiche with no copy.

`quiche 0.30.1` already supports this: `dgram_send_buf(buf: F::DgramBuf)` pushes an owned
buffer into the send queue without copying, and `DgramBuf` only needs
`AsRef<[u8]> + From<Vec<u8>>` (`quiche/src/buffers.rs:42`). `bytes::Bytes` satisfies both,
and `Bytes::from(Vec)` is a move and `Bytes::slice(..)` is O(1). Today
`BytesBufFactory::DgramBuf = Vec<u8>` (`quic.rs:17`), so a fragment can only be handed over
whole; a prefix has to be prepended by copying.

## Evidence this is CPU-only, not throughput

Large segments were wired through this same path in the previous slice and measured
**neutral** (`warp-masque-down-8` ~41.5 vs 42.3 MiB/s with the feature on vs off), even
though enabling it *added* a fragment copy per datagram. That is direct evidence the cell is
per-datagram bound, not memcpy bound. Removing copy (2) is therefore a CPU/allocation
micro-optimisation: it drops the staging memcpy and replaces the full-size staging allocation with
a fixed 24-byte `Bytes` header (no byte copy), and pointer identity proves the buffer did not move;
it must not be claimed as a throughput win.

## The blocker: `headroom` is overloaded

`headroom` is at once "bytes reserved before the inner IP in the buffer" and the
**fragment-mode sentinel**:

- `ServerStack::new` (`wg_stack.rs:2092`): `fragment = if headroom == 0 { TUNNEL_FRAGMENT } else { config.mtu }`
- `ClientStack::new` (`wg_stack.rs:1772`): same.
- `lane_send` (`wg_stack.rs:2896`): `let limit = if headroom == 0 { TUNNEL_FRAGMENT } else { config.mtu };`

The masque stacks pass `headroom = 0` (`masque.rs:1217`, `3248`, `3330`) precisely so the
fragment limit is `TUNNEL_FRAGMENT = 1344`. Reserving a 9-byte prefix by setting
`headroom = 9` would silently flip `fragment` to `config.mtu` (1280) - changing datagram
sizes on the wire and regressing the tuned cell. So zero-copy requires decoupling fragment
sizing from the `headroom == 0` sentinel.

## Options

### A. Leave it; profile for the real bottleneck (do nothing)

- Cost: none.
- Win: none for this path.
- Verdict: safe, but the user asked to take the CPU win if it costs no regression.

### B. Add `*_carrier`-style constructor variants, no call-site churn

- Add an explicit-fragment constructor used only by masque; leave `ServerStack::new` and its
  33 test callers untouched.
- Cost: a second constructor (duplicate path), which the repo's "no second way" rule dislikes.
- Risk: low, but adds surface without removing any.

### C. Decouple fragment sizing fully; thread `fragment` through the constructors

- Change `ClientStack::new` / `ServerStack::new` / `ServerStack::new_tun` to take an explicit
  `fragment`, update all ~35 call sites (33 tests + 2 wrappers). WG callers pass `config.mtu`,
  preserving behaviour exactly.
- Cost: large mechanical diff I cannot compile locally.
- Risk: medium; a single mistyped test call is silent until CI.

### D. Minimal-alloc only (pool the prefix buffer, keep the copy)

- Keep the per-datagram staging `Vec` but reuse it from a pool.
- Cost: pool plumbing; a benchmark-visible allocation source is moved, not removed; the memcpy
  stays.
- Win: smaller than B/C.

## Chosen: explicit `fragment` on the server wrapper only (B, tightened)

Only the **server** emits the download, so only the server needs prefix headroom. Keep the
client (`masque.rs:1217`) at `headroom = 0`, so `ClientStack::new` and `lane_send` (which are
only ever reached with client headroom `0` or WG header `>0`) are untouched.

Change surface:

1. `quic.rs`: `DgramBuf = bytes::Bytes`, `dgram_buf_from_slice = Bytes::copy_from_slice`.
2. `wg_stack.rs`: the free `server(...)` wrapper gains an explicit `fragment: usize` and builds
   via the existing `ServerStack::with_mtu`. `ServerStack::new` (the sentinel form) is only
   reached by tests now, so it becomes `#[cfg(test)]`; `with_mtu` and `new_tun` are unchanged.
   `wg.rs` passes `config.mtu` (identical to the old sentinel result for a WG header); masque
   passes `TUNNEL_FRAGMENT`.
3. `connectip.rs`: add `datagram_prefix_into(stream, &mut [u8]) -> usize` (the slice twin of
   `datagram_prefix`, mirroring the existing `quic_varint` / `quic_varint_into` pairing) and a
   `DATAGRAM_PREFIX_MAX = 9` const.
4. `masque.rs`: build the two server stacks with `headroom = DATAGRAM_PREFIX_MAX`; `dispatch`
   routes on `&packet[DATAGRAM_PREFIX_MAX..]` and forwards the *whole* headroom-carrying buffer
   to the tunnel worker; the per-tunnel send loop hands that buffer to a new
   `send_owned_datagram(conn, stream, packet: Vec<u8>, headroom)` that writes the prefix into
   the reserved headroom, re-bases a `Bytes` slice, and queues it; `send_datagram` (borrow)
   keeps its behaviour for the client and only changes the type passed to `dgram_send_buf`.

Because the worker's input is now uniformly "9 bytes of headroom, then the inner IP", every
other producer into a worker's queue must use the same layout, and every server-side consumer
that frames a stack output must drop the headroom:

5. `masque.rs` `forward`/`forward_owned` (the cross-tunnel forward, when a packet leaving one
   tunnel is destined for another tunnel's address) build the canonical buffer with a new
   `stack_packet(raw)` (9 zero bytes + the inner packet). `forward_owned` previously drained
   its incoming prefix and moved the buffer; it now stages one canonical buffer instead — see
   "What was not removed".
6. `masque_h2.rs` `gather` and `masque_h1.rs` `Session::run` (the h1/h2 server downlink) strip
   `DATAGRAM_PREFIX_MAX` from stack output before framing the capsule (h1 only for the
   CONNECT-IP `outgoing` lane; its CONNECT-UDP lane reserves no headroom). The h2 *client*
   (`run` 6-arg, raw local-stack output, headroom 0) is untouched.

The client upload path, `lane_send`, `ClientStack`, and the wireguard cell are byte-for-byte
unchanged.

## What was not removed

- The cross-tunnel forward (`forward`/`forward_owned`) now allocates one canonical
  headroom buffer where it previously reused the received buffer with `Vec::drain`. This is a
  cold path (inter-client routing; not on the single-client download cell) and one allocation,
  not the per-datagram hot path.
- The `Owned::Full` retry (QUIC datagram queue momentarily full) hands the un-sliced buffer back
  with `Vec::from(full)`, reclaiming the same allocation rather than a fresh one. The bytes crate's
  reclaim copies the slice to the buffer base; the full buffer already starts there, so that copy is
  a no-op. The old path allocated and copied on *every* attempt; the normal path is now zero-copy.

## The receive side (this PR, beyond the send decision)

`Packet.bytes` and `LanePacket.bytes` are a `wg_stack::Buf`, a two-variant buffer that is either the
carrier's own `Vec` or a `Bytes` slice of it, so the receive path copies for neither carrier:

- WireGuard's reader hands over the `Vec` it read, so `Buf::Vec` reaches a lane and the device pool
  with no conversion, and on release `Buf::into_vec` returns that same `Vec` by move. The version
  this replaces wrapped the reader's `Vec` in `Bytes` and rebuilt a `Vec` with `Vec::from(bytes)` on
  every packet, copying the bytes back to the base — the per-packet memmove the enum removes.
  Pointer identity witnesses the move: `a_reply_datagram_reaches_its_lane_in_the_readers_buffer`
  asserts the lane and the pool see the reader's base pointer, and
  `a_queue_token_returns_the_received_buffer` asserts the returned slot keeps both its base pointer
  and its capacity.
- Masque hands over the QUIC library's `Bytes` slice, so `Buf::Bytes` reaches a lane with no
  `to_vec`. The masque client and server pass no pool (`recycle: None`), so the `Bytes` is dropped
  in place and never becomes a `Vec`; `a_lane_datagram_keeps_its_prefix` asserts the lane reads the
  buffer that arrived, at the prefix offset, with the base pointer unchanged.

The pre-address early buffer (`Stream::packets`, and each h1/h2 `Client.packets`) carries `Bytes`
too: stashing is a `slice` and the handoff to the stack is a move, where `main` fronted the datagram
with `Vec::drain` (h3) and then copied it again in `deliver`.

`Bytes::from(Vec)` with spare tail capacity stores a 24-byte `Box<Shared>` beside the untouched
bytes (no byte copy); an exact-capacity `Vec` is promotable with no extra allocation. The same
headroom layout requires the h1 `Session::run` (CONNECT-IP only; the CONNECT-UDP lane reserves
none) and the h2 `gather` to strip `DATAGRAM_PREFIX_MAX` from stack output before framing.

## Why this cannot regress the wireguard cell

- WG uses `wg_stack::client` / `wg_stack::server` with a header `headroom > 0`; the free
  `client` is untouched and the free `server` now receives `fragment = config.mtu`, which is
  exactly what the `else` arm of the old sentinel produced. Same wire bytes.
- The masque client is untouched (`headroom = 0`, `TUNNEL_FRAGMENT`, borrow send path).
- `lane_send` is only reached from client lanes (`client_udp`, `client_udp_forward`, the masque
  client's lane, tests), never from the server, so its `headroom == 0` sentinel is unchanged.
- Every server->tunnel producer (`QueueTx`, `answer_echo`, `server_udp`, `spawn_lane_reader`)
  already reserves `headroom` bytes at the front; setting it to `DATAGRAM_PREFIX_MAX` keeps
  them consistent and only moves the inner offset from 0 to 9 everywhere at once.

What was not removed: `Bytes::from(Vec)` still wraps a masque fragment's buffer on the send path,
and a received datagram that a carrier routes to another lane still crosses the receive boundary as
the carrier handed it over. WireGuard never enters `Bytes`: its receive and reclaim are a pure
`Vec` move with no memmove, which is the `main`-branch behaviour the `Buf` enum restores.

## Proof required before landing

- Pointer identity: `a_fragment_datagram_is_the_fragment_buffer_rebased` builds a fragment with
  `DATAGRAM_PREFIX_MAX` headroom, captures its base pointer, length and capacity, runs the prefix
  + `Bytes` re-base, and asserts the returned datagram's `as_ptr()` is inside the original
  allocation at the prefix base and that `full.as_ptr()`/length did not move or grow - i.e. no
  copy, no realloc.
- Allocation: the same pointer identity test is the alloc witness - a reallocation or a staging
  copy would move the base or grow the length, both asserted against. No separate `alloc_count`
  test is added: pointer identity observes the removal directly, and a reconnect-free
  `QuicheConnection` for `send_owned_datagram` is the borrow-path test's setup, not worth a
  second copy of it.
- Differential: the loopback echo/datagram tests must still see the same bytes on the wire.

## Rollback

The send decision is isolated to `quic.rs`, the free `server` wrapper, `connectip.rs`, and the
server send path in `masque.rs`; the receive carry adds `wg_stack.rs`, `wg.rs`, `tun_stack.rs`,
`hysteria.rs`, and `tuic.rs`. Reverting those files restores the copied send and the `Vec` stack
with no data migration.
