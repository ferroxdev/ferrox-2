# TUN stacks (system, userspace, hybrid)

An ordinary desktop `tun` inbound with `stack: "smoltcp"` / `"userspace"` / `"gvisor"` opens a TUN device through `tun-rs`'s `DeviceBuilder` and terminates TCP in a userspace `smoltcp` interface; a config that names no `stack` gets the native `hev` handler in `front-tun.md` instead. On Linux the device is multi-queue when `queues` exceeds one and setup succeeds; non-Linux platforms and `queues: 1` use one queue.

## Data path

```mermaid
graph TD
    A["inbound config: protocol tun, stack smoltcp"] --> B["tun_stack::open<br/>DeviceBuilder offload + multi_queue"]
    B --> C["one queue thread set per device queue"]
    C --> R["recv_loop: recv_multiple with a virtio header<br/>Linux: take_slot hands the device slot to the stack<br/>else: packet_bytes into a reused Vec"]
    R --> S["serve_tun_device<br/>QueueDevice receive"]
    S --> T["smoltcp Interface::poll<br/>TcpSocket per flow"]
    T --> U["QueueDevice transmit<br/>one segment per TxToken"]
    U --> W["send_loop: GROTable + send_multiple<br/>bounded aggregate buffers"]
    W --> K["kernel TUN queues"]
    S --> P["per-flow local stream<br/>proxy relay (splice on Linux)"]
    P --> T
    C --> X["one writer and one reader per queue"]
```

The system path replaces the smoltcp TCP hop for a handled flow:

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | 32598 | scripts/count-ops.sh |
| syscalls-per-tun-packet | UNBLESSED | no syscall checker yet |
| user-space-copies-per-tun-packet | UNBLESSED | no copy checker yet |
| time-tcp-down-1 | ferrox=13.767Gbit/s,hev=16.039Gbit/s,ratio=0.86 | tun-bench.yml |
| time-tcp-down-10 | ferrox=20.363Gbit/s,hev=43.298Gbit/s,ratio=0.47 | tun-bench.yml |
| time-tcp-up-1 | ferrox=17.848Gbit/s,hev=23.474Gbit/s,ratio=0.76 | tun-bench.yml |
| time-tcp-up-10 | ferrox=21.132Gbit/s,hev=40.103Gbit/s,ratio=0.53 | tun-bench.yml |
| time-rr | ferrox=8591tps,hev=17785tps,ratio=0.48 | tun-bench.yml |
| time-rr-8x1k | ferrox=61292tps,hev=93763tps,ratio=0.65 | tun-bench.yml |
| time-udp-100k | ferrox=99268pps,hev=99301pps,ratio=1.00 | tun-bench.yml |
| cpu-cores-at-tcp-down-10 | ferrox=2.98cores,hev=2.06cores | tun-bench.yml |
| rss-mb-at-ten-flows | ferrox=75.2MB,hev=2.5MB | tun-bench.yml |
| writes-after-a-refused-packet | 2 | ferrox-app-tun-stack::tests::a_refused_packet_is_dropped_and_the_next_still_goes_out |
<!-- counts:end -->

2 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `front-tun-smoltcp` (front, partial): row 99: the raw TUN front defaults to userspace on tun-rs with GSO/GRO and one smoltcp stack per queue; loopback keeps the native handler; Linux system rewrites TCP onto a kernel NAT loop and hybrid adds a per-flow userspace fallback, both one queue with offload off and needing a second address; non-Linux system is refused and hybrid warns; the row is partial and the stack is not owned here.

## Security, stability and explainability improvements

- Counts above are the stability gate: every bound the wire carries is a checked row, and unmeasured quantities stay `UNBLESSED` instead of being quoted.

## Post-quantum (and when RSA is solved)

No public-key handshake of its own; it inherits the carrier/TLS layer's assumptions. Symmetric ciphers lose only the Grover half when RSA falls; migration is the TLS layer's hybrid key exchange, no wire change here.

## Are we faster than pinned projects?

Not yet priced against a pinned comparator in CI; the counts above are the gate, and unmeasured cells stay `UNBLESSED`.

## What we removed



Against the native handler the userspace path removes the hand-written TCP reassembly and the single-queue limit: `smoltcp` supplies retransmit, receive windows and congestion control, and `tun-rs` supplies multi-queue and GSO/GRO. The writer batches a queue's segments so GRO can coalesce same-flow packets into one aggregate, and the reader asks for a batch instead of one packet per syscall. The `tun` config keeps one stack knob (`smoltcp`, `userspace`, `system`, `hybrid`, `loopback`) instead of growing a second inbound protocol. The system path removes smoltcp's TCP state machine from the handled flow: the kernel owns the handshake and retransmits, and the userspace stack keeps only UDP, ICMP and (under hybrid) the flows the kernel cannot take. That is one packet rewrite and an incremental checksum update over the changed addresses and ports, not a second userspace TCP implementation. The changed words are folded into one delta, so the IPv4 header and TCP checksum each take one `checksum_update` call instead of one per field.

The kernel can refuse a whole packet — `EMSGSIZE` when the MTU moved under the stack, `EINVAL` when the packet no longer matches the device's format — and a refusal must not end the queue's writer and take every uploading flow with it. Both writers classify the error: a refusal drops that packet and the loop keeps reading, while any other error still marks the device failed. The Linux batch path already attempts every buffer inside `send_multiple` and reports the last error, so a refused batch leaves the other packets written and the loop running. `a_refused_packet_is_dropped_and_the_next_still_goes_out` holds the first half (two writes, the second packet delivered) and `a_dead_descriptor_still_stops_the_send_loop` the second (one write, the device marked failed).


## What was not removed



- **The userspace stack itself.** `smoltcp` per-socket receive and send buffers still copy every byte: `smoltcp` copies from the device slot into the socket ring, the pump copies to the local stream, and the writer copies into the aggregate. On Linux the device read no longer copies the slot; elsewhere it still copies into a stack slot. The reference's custom stack does less of that; this is the measured CPU gap, not a device limitation. `system` and `hybrid` still keep that stack alive for UDP and ICMP, so they do not remove it.
- **The system path's copies.** A handled TCP packet is parsed, rewritten in place and written back to the device, and the payload is still copied there; the accepted flow then copies through the relay pair like every other front. The checksum pass over the segment is gone, but no pointer-identity or copy-count checker covers the remaining copies yet, so it stays out of the Counts table.
- **System-mode offload and multi-queue.** The kernel path opens one queue and leaves virtio GSO/GRO off; `queues > 1` warns once and runs one queue. No benchmark says the single-queue kernel path is faster or slower than the userspace multi-queue path.
- **The native handler.** It remains the path for `stack: "loopback"` with an IPv4 or IPv6 address; a failed userspace open returns its error instead of falling back. Its page stays the description of that path.
- **Per-flow buffers and relay threads.** A flow still owns a pair of fixed smoltcp socket buffers and the relay's local pair; the RSS row above carries the post-flow cost. Reducing the buffers is a tuning cell, not a proven win yet.
- **The download scale cell.** The larger download cell does not reach the reference; the gap is open and is not claimed as done.
- **UDP lane scheduling.** The UDP cell has varied across runners; no lane change is claimed until a focused repeat separates variance from a limit.


## Time

Durations and resource ratios are measured by CI's `tun-bench.yml`; the `time-*`, `cpu-*` and `rss-*` rows in Counts above are its gated cells, and the benchmark matrix lives in [`docs/benchmarks/matrix.md`](../benchmarks/matrix.md). A single-engine run is host-sensitive, so only ratios measured in the same run are comparable. The `cpu-*` and `rss-*` rows name the remaining gap: stack CPU, not the device. No duration outside those rows is claimed.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/tun_stack.rs, crates/ferrox-app/src/tun_system.rs
- symbols: tun_stack, tun_system
<!-- scope:end -->
