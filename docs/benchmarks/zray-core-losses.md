# Where zray-core beats ferrox

`zray-core` is an optional comparator that gates its rows when the wildcard or `--engines` selects it. The benchmark matrix runs it against ferrox across the standard grid; this page keeps the shapes where zray-core is faster, so the record is available when choosing a slice. The measurements behind this page come from CI cells on the same runner and server; where a ratio is quoted it is `zray-core / ferrox`, so a value above 1.00 means zray-core moved more bytes.

## Throughput losses

The losses cluster in two places: **TUIC** (raw down, up and duplex) and **VLESS Mux.Cool** (`vless-raw-mux-*`). The rest are single-digit deficits on xray-core-server WebSocket, raw-up and gRPC-bulk cells. In every affected row zray-core is still well under the pinned xray-core client where both run, so the cells are not xray-core's to win either.

## Targeted work on those shapes

The TUIC lane's blocking connection lock in `crates/ferrox-app/src/tuic.rs` targets the TUIC deficit, including the `tuic-raw-up-1--srv-sing-box` cell where sing-box remains the comparator to beat.

The VLESS Mux.Cool relay uses a shared lane pool rather than a reader and writer thread per flow, with workers on a short clock woken by an upload, so the server peak stays below the thread gate (`a_mux_flow_costs_a_shared_lane_not_a_thread` holds the delta). The server leg of the duplex cell is still below the comparator; `scripts/leg-gaps.txt` files it, and the session's per-frame downlink is the remaining cost.

## CPU per GiB

Lower is better. zray-core's CPU per GiB is below ferrox's in a set of cells led by TUIC and Mux.Cool, along with VLESS xHTTP H2 stream-one mux, gRPC bulk, HTTPUpgrade, Trojan TLS xHTTP H2 and TUIC raw download. The TUIC CPU gap is the same effect as its throughput win.

## Peak RSS

zray-core's peak resident set is below ferrox's in many measured cells, notably on TLS download cells. This is memory, not speed, and is recorded here so the gap stays visible; the ferrox RSS gap against aether and xray-core is tracked separately by the RSS gate.

## What this means now

- zray-core gates its rows when the wildcard or `--engines` selects it; the shapes above and the gaps it still owns are what a slice would have to close.
- The `scripts/comparator-gaps.txt` lines that name zray-core track the cells where it still outruns ferrox after the TUIC and Mux.Cool work.
- If these shapes become a priority, the TUIC lane and VLESS Mux.Cool relay are the two levers with the largest, most consistent zray-core margin.
