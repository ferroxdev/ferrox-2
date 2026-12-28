# Benchmark matrix

Every cell measures one client engine against a fixed server engine on loopback. The grid runs `ferrox` and `xray-core` as servers for every scenario they admit, and `sing-box` as a third server in the standalone Hysteria v1 cell, where `xray-core` reads v2 only, in the AnyTLS, TUIC, Snell and IKEv2 cells, which `xray-core` does not carry at its pin, in the VLESS-over-QUIC cells, where `xray-core` has no QUIC transport, in the WireGuard cells, whose pinned endpoint carries both roles, and in the SSTP cells, which `xray-core` does not carry in either role. SlipStream runs only the ferrox server: the pinned raw comparators take a fixed target and cannot bridge the matrix's per-flow sinks, and `scripts/run-slipstream-rust.py` points their fixed target at the server's matrix-ready SOCKS inbound. Its rows measure ferrox and the two pinned raw comparator clients, `slipstream-rust` and `slipstream-anonvector`, which the standard and full tiers include by default. Every client the scenario's protocol and carrier admit is measured: both ferrox relay implementations (`ferrox`, the default copy client, and `ferrox-splice`, the explicit relay handoff), `xray-core`, `xray-core-rust`, `sing-box`, in the standard and full tiers `xray-rust`, `mihomo`, `concord`, `openvpn`, `openvpn3`, `slipstream-rust` and `slipstream-anonvector`, and — when the wildcard or `--all-clients` adds them or `--engines` names them — the optional clients `zray-core`, `xray-rs`, `rxray`, `ours`, `aerion`, `clash-rs`, `corduit` and `shar-core`. A standard or full run adds the top `--wildcard N` (default 1) of that set from `scripts/bench-wildcard.tsv`, a ranking `scripts/update-wildcard.py` regenerates from a real run's `cells/*/cell.json`; `--all-clients` measures the whole set so the ranking can be refreshed, and a smoke run adds none unless it is asked. `zray-core` gates its rows, while `xray-rs`, `rxray`, `ours`, `aerion`, `shar-core`, `slipstream-rust` and `slipstream-anonvector` (with `clash-rs` and `corduit`) publish only, so they cannot fail the gated engine. `scripts/run-ours.py` writes the YAML `ours` reads, `scripts/run-aerion.py` hands Aerion the Xray document with certificate checks relaxed, and `scripts/run-shar-core.py` drives the pinned `sc-ffi` library through its `runXray` invoke. `xray-core` is the reference wherever it participates; the standalone Hysteria v1, AnyTLS, TUIC, Snell, SSTP and IKEv2 cells have no `xray-core` control and are left to their ratio rows, with SlipStream running `ferrox` and the two pinned raw comparator clients. AnyTLS and TUIC run `ferrox`, `sing-box` and `xray-core-rust` as clients against both servers; the Snell and IKEv2 cells run `ferrox` and `sing-box`; the other engines name the missing protocol in the skipped list. `sing-box` is absent as a client from the `xhttp`, `kcp`, `quic`, Mux.Cool and `vless-hysteria` cells, the `vless-encryption-*` arms, and Shadowsocks cells with a transport: its pinned dialect has no such transport, no Mux.Cool carrier, and its VLESS has no `encryption` field. Those cells are skipped, not failed, and the raw Shadowsocks cells keep it. As a server it serves every scenario except the `xhttp` and `kcp` carriers, Mux.Cool, VLESS over `hysteria`, and the `vless-encryption-*` arms; among the QUIC cells the matrix registers it as a server for VLESS, AnyTLS and TUIC only. It serves VLESS, VMess and Trojan over the v2ray HTTP carriers; the full matrix does not generate Shadowsocks HTTP cells because no pinned reference serves Shadowsocks over `v2rayhttp`. Each remaining sing-box cell reads the same client outbound translated by `scripts/xray-to-singbox.py`; the Hysteria v1 and IKEv2 cells translate both the standalone client and the server, which sing-box carries at its pin. At its pin sing-box strips the X25519MLKEM768 key share from a REALITY handshake, which xray-core's REALITY server requires, so `scripts/patch-sing-box.py` restores it before the build and the cell measures the transport rather than a TLS refusal. The nightly standard run also builds and runs sing-box, so the translated client is exercised without a full dispatch. `openvpn`, `openvpn3` and the kernel WireGuard client are Linux-only and skipped elsewhere; `aether` is POSIX-only (`Linux`/`Darwin`), and `xray-core-rust` is built from its pinned release on Linux x86_64, macOS and Windows only, because the pin publishes no Linux aarch64 asset.
Every cell measures one client engine against a fixed server engine on loopback. The grid runs `ferrox` and `xray-core` as servers for every scenario they admit, and `sing-box` as a third server in the standalone Hysteria v1 cell, where `xray-core` reads v2 only, in the AnyTLS, TUIC, Snell and IKEv2 cells, which `xray-core` does not carry at its pin, in the VLESS-over-QUIC cells, where `xray-core` has no QUIC transport, in the WireGuard cells, whose pinned endpoint carries both roles, and in the SSTP cells, which `xray-core` does not carry in either role. SlipStream runs only the ferrox server: the pinned raw comparators take a fixed target and cannot bridge the matrix's per-flow sinks, and `scripts/run-slipstream-rust.py` points their fixed target at the server's matrix-ready SOCKS inbound. Its rows measure ferrox and the two pinned raw comparator clients, `slipstream-rust` and `slipstream-anonvector`, which the standard and full tiers include by default. CONNECT-UDP runs only the ferrox client and server: no pinned reference carries it in either role. Every client the scenario's protocol and carrier admit is measured: both ferrox relay implementations (`ferrox`, the default copy client, and `ferrox-splice`, the explicit relay handoff), `xray-core`, `xray-core-rust`, `sing-box`, in the standard and full tiers `xray-rust`, `mihomo`, `concord`, `openvpn`, `openvpn3`, `slipstream-rust` and `slipstream-anonvector`, and — when the wildcard or `--all-clients` adds them or `--engines` names them — the optional clients `zray-core`, `xray-rs`, `rxray`, `ours`, `aerion`, `clash-rs`, `corduit` and `shar-core`. A standard or full run adds the top `--wildcard N` (default 1) of that set from `scripts/bench-wildcard.tsv`, a ranking `scripts/update-wildcard.py` regenerates from a real run's `cells/*/cell.json`; `--all-clients` measures the whole set so the ranking can be refreshed, and a smoke run adds none unless it is asked. `zray-core` gates its rows, while `xray-rs`, `rxray`, `ours`, `aerion`, `shar-core`, `slipstream-rust` and `slipstream-anonvector` (with `clash-rs` and `corduit`) publish only, so they cannot fail the gated engine. `scripts/run-ours.py` writes the YAML `ours` reads, `scripts/run-aerion.py` hands Aerion the Xray document with certificate checks relaxed, and `scripts/run-shar-core.py` drives the pinned `sc-ffi` library through its `runXray` invoke. `xray-core` is the reference wherever it participates; the standalone Hysteria v1, AnyTLS, TUIC, Snell, SSTP, IKEv2 and SlipStream cells have no `xray-core` control and are left to their ratio rows, with SlipStream running `ferrox` and the two pinned raw comparator clients. AnyTLS and TUIC run `ferrox`, `sing-box` and `xray-core-rust` as clients against both servers; the Snell and IKEv2 cells run `ferrox` and `sing-box`; the other engines name the missing protocol in the skipped list. `sing-box` is absent as a client from the `xhttp`, `kcp`, `quic`, Mux.Cool and `vless-hysteria` cells, the `vless-encryption-*` arms, and Shadowsocks cells with a transport: its pinned dialect has no such transport, no Mux.Cool carrier, and its VLESS has no `encryption` field. Those cells are skipped, not failed, and the raw Shadowsocks cells keep it. As a server it serves every scenario except the `xhttp` and `kcp` carriers, Mux.Cool, VLESS over `hysteria`, and the `vless-encryption-*` arms; among the QUIC cells the matrix registers it as a server for VLESS, AnyTLS and TUIC only. It serves VLESS, VMess and Trojan over the v2ray HTTP carriers; the full matrix does not generate Shadowsocks HTTP cells because no pinned reference serves Shadowsocks over `v2rayhttp`. Each remaining sing-box cell reads the same client outbound translated by `scripts/xray-to-singbox.py`; the Hysteria v1 and IKEv2 cells translate both the standalone client and the server, which sing-box carries at its pin. At its pin sing-box strips the X25519MLKEM768 key share from a REALITY handshake, which xray-core's REALITY server requires, so `scripts/patch-sing-box.py` restores it before the build and the cell measures the transport rather than a TLS refusal. The nightly standard run also builds and runs sing-box, so the translated client is exercised without a full dispatch. `openvpn` and `openvpn3` are built and run on Linux only; macOS and Windows skip them.
>>>>>>> 3c5ddbb7a (feat(bench): add CONNECT-UDP matrix cells)

When a run adds `zray-core` (wildcard or `--engines`), it reads Mux.Cool on VLESS only, so the VMess, Trojan and Shadowsocks mux cells skip it. `xray-rust` joins every standard and full cell its pin admits, except VLESS over Hysteria: its Hysteria outbound speaks Hysteria's own proxy protocol, not a transport that carries VLESS. `matrix_rust_client_config` removes the CA file and verify certificate it rejects while keeping the certificate pin. `clash-rs` and `corduit` are opt-in client comparators, never servers and never in the default engine set; their per-peer rows are published but do not decide a cell, so an opt-in comparator cannot fail the gated engine. `mihomo` is a default client comparator in the standard and full tiers, never a server; unlike the opt-in class its per-peer rows do decide the gated engine. It is driven through the same `scripts/run-clash.py`, joins VLESS over the raw, TLS, WebSocket, TLS-WebSocket, TLS-gRPC and REALITY carriers, VMess over raw, TLS, WebSocket, TLS-WebSocket, TLS-gRPC and REALITY, Trojan over TLS raw, TLS-WebSocket, TLS-gRPC and REALITY, AnyTLS over TLS raw, legacy and 2022 Shadowsocks over raw, and ShadowTLS v1–v3 over raw, and names Mux.Cool, QUIC, Hysteria, KCP, HTTPUpgrade, xhttp, gRPC multi-mode, REALITY-gRPC, VLESS encryption, MASQUE, WARP, Snell, TUIC, SSH, WireGuard, the HTTP and SOCKS outbounds, plaintext Trojan WebSocket, cleartext gRPC, WebSocket early data, Shadowsocks stream layers, and its VLESS and Shadowsocks download and held-open rows, which cannot start because the request or target is written on the first client write and neither row writes, in the skipped list. Windows skips mihomo because the harness cannot execute the shared Python Clash adapter there yet. `concord` is the other default client comparator in the standard and full tiers, driven through the same `scripts/run-clash.py` and the same Clash profile translation, never a server; it joins the rows that adapter wires and names the same adapter limits in the skipped list. Its per-peer rows publish without deciding the gated engine, and Windows skips it with mihomo for the same Python-adapter reason. `clash-rs` joins the rows its pin dials — VLESS, VMess, Trojan, legacy and 2022 Shadowsocks and AnyTLS over the raw, TLS, WebSocket, TLS-WebSocket, TLS-gRPC, H2 and REALITY carriers the protocol admits, on the upload and full-duplex rows — and names Mux.Cool, QUIC, cleartext gRPC, gRPC multi-mode, REALITY-gRPC, KCP, HTTPUpgrade, xhttp, VLESS encryption, Hysteria, TUIC, WireGuard, MASQUE, WARP, plaintext Trojan WebSocket, WebSocket early data, the HTTP and SOCKS outbounds, the uTLS REALITY presets it cannot select, and its VLESS and Shadowsocks download and held-open rows, which it cannot start because each writes its first packet on the first client write and neither row writes, in the skipped list. `corduit` joins VLESS over raw TLS or REALITY, VMess over raw, TLS or WebSocket, Trojan over TLS raw, legacy Shadowsocks, and Snell v4/v5 over raw or the http and tls obfs, and names Mux.Cool, QUIC, AnyTLS, Snell v6, Shadowsocks 2022, gRPC, HTTPUpgrade, xhttp, KCP, Hysteria, TUIC, WireGuard, MASQUE, WARP, the Vision flow, Trojan WebSocket and REALITY, VMess REALITY, WebSocket early data and the HTTP and SOCKS outbounds as the shapes it does not carry. `scripts/run-clash.py` and `scripts/run-corduit.py` translate the Xray client document into each engine's own configuration.

Each scenario that has a ferrox server also runs the reference client against it, and against the xray-core server where one exists, so `scripts/check-matrix-legs.py` can say which leg lost: either ferrox implementation below the best non-ferrox client on the xray-core server is a client hole, and the ferrox server below the xray-core server under the xray-core client is a server hole. The generated leg table keeps the two axes apart and gives copy and splice their own row — the client leg against the best non-ferrox client under the reference and ferrox servers, the server leg under the reference and ferrox clients, and the self-pair — so a server tuned for the reference client cannot hide a ferrox-client regression. The reference server is `xray-core` where it serves the cell, otherwise `sing-box`. The standalone Hysteria v1, AnyTLS, TUIC, Snell, SSTP and IKEv2 cells have no xray-core server control — xray-core reads only v2 Hysteria, and carries none of AnyTLS, TUIC, Snell, SSTP or IKEv2 — so their legs read against `sing-box`. The QUIC cells have no xray-core server control because xray-core has no QUIC transport at its pin; `sing-box` serves the VLESS QUIC cells, while the VMess and Trojan QUIC cells run the ferrox server only, because the pinned `sing-box` server carries neither protocol. SlipStream also runs the ferrox server only, with `ferrox` and the two pinned raw comparator clients as its measured clients. A scenario with no reference server at all, such as a WARP, VMess/Trojan QUIC or SlipStream cell, shows its client leg under the best client on the ferrox server and leaves the missing server control as a dash. The workload moves 128 MiB per flow, scaled down from the bytes a profile needs so a standard run finishes in minutes rather than hours. The smaller flow gives setup a larger share of each cell, so throughput, CPU and syscall ratios are read in their own cell rather than assumed unchanged from a longer run.

The tables are generated from `matrix-results.json` and the charts from the same cell bundles by `scripts/render-benchmark-charts.py`; CI commits the results and the latest charts here and opens a review PR. Do not edit between the markers by hand: a refresh replaces one runner block at a time.

Each bundle carries one image per test, with every server for that test side by side; it never merges two tests. The panel shows throughput, CPU per GiB, peak RSS, peak PSS where the host reports it, peak threads, cold start, kernel asks per MiB, the throughput repeats and their spread, from the same cells, so a reader never matches one test's bar against another test's. The spread panel names a `split` when one repeat separated from the others, which is what a median alone hides. The coverage grid is a markdown table, so a missing cell and its reason survive both text review and the artifact browser. The README block and the bundle's `README.md` are generated from the same `matrix-results.json`; `distribution.csv` carries the repeat spread in tidy form beside `table.csv`. A scheduled refresh compares the new medians with the last published run and leaves the committed markdown and charts alone when no cell moved by more than 10%, the top of the shared runner's noise band.

`ubuntu-latest` is not one machine class: the fleet serves both an Intel Xeon on the `aws` kernel and an AMD EPYC on the `azure` kernel under that one label, and the sub-15 ms classic cells read a different ratio on each. A ratio read inside one cell cancels the host only when both engines scale alike; `splice` against a userspace copy does not. Dispatch these cells with `cpu_class=intel` (or `amd`) so the measuring host is pinned by vendor — the Linux leg fails before it builds when a cell lands on the other class — and compare only runs of the same class. Absolute medians still follow the runner.

## Known holes (standard / ubuntu-latest)

These are the gaps this tree still measures. `scripts/check-matrix-legs.py` reads the same list from `scripts/leg-gaps.txt`: a filed gap warns, while a new leg or one worse than its filed ratio by more than 0.10 fails the matrix. Remove a line only when a run proves the leg fixed, so the fix is a visible gate rather than a quiet baseline. A row may name the CPU class it was measured on (`intel`, `amd`, `apple`): that row governs only that class, while a row without one governs every class, because a ratio below the bound can legitimately differ between Intel and AMD runners. The comparator list `scripts/comparator-gaps.txt` uses the same optional vendor field, and `ferrox-bench` reads it beside `scripts/check-comparator-rows.py`: a filed deficit for this vendor is published without deciding the cell, while a new one or one worse than its record by more than 0.10 still fails. `--gaps` (the workflow's `gaps` input) re-measures exactly the cells this file names, so a bug-fix slice checks whether any filed hole closed without paying for the whole grid; the refresh job never publishes that run. The two gRPC server legs are not filed: the ferrox server matches or beats the xray-core server with the xray-core client. The `vless-reality-xhttp-down-8` cell moves bytes on every engine on both servers, so it has no coverage hole.

| leg | cell | measurement | state |
| --- | ---- | ----------- | ----- |
| both | `vless-hysteria-down-8`, `vless-hysteria-up-1`, `vless-hysteria-duplex-8` | down-8 ferrox-leading; upload/duplex below the gate | open in `scripts/leg-gaps.txt` |

The coverage holes with no number — a client that cannot use a ferrox server at all — are filed beside the leg gaps: `shadowsocks2022-raw-down-8--srv-ferrox` drops xray-core-rust and zray-core, and xray-core-rust reads 0 in hysteria and reality-grpc on both servers. `vless-vision-reality-{edge,ios,random}-down-8` skip the xray-core server because its REALITY server refuses those hellos at this pin (the xray-core client fails against it too); `vless-vision-reality-android-*` has no xray-core client and is skipped on both servers because the reference is skipped. The standalone Hysteria v1, AnyTLS, TUIC, Snell and IKEv2 cells keep sing-box as their reference, and the WARP cells keep Aether, so a skipped xray-core client does not drop them. The remaining gaps — additional UDP cells, flows beyond 64 and carriers without a cell — stay filed alongside them rather than being inferred from these rows. `sing-box` is absent as a client from the `xhttp`, `kcp`, `quic`, Mux.Cool and `vless-hysteria` cells and the three `vless-encryption-*` scenarios because its pinned dialect has no such transport, no Mux.Cool carrier, and no VLESS `encryption` field. It also carries no stream layer on a Shadowsocks outbound, so the Shadowsocks and Shadowsocks 2022 cells with a transport are skipped rather than failed; the raw cells keep it. The MASQUE `h1` and `h2c` cells run the ferrox server only: xray-core's MASQUE inbound serves CONNECT-IP over h3/h2, and Aether dials only h3/h2. The CONNECT-UDP cells run the ferrox client and server only: no pinned reference carries CONNECT-UDP in either role. The `vless-xhttp-h2c` cell runs the ferrox server only, because xray-core's cleartext xhttp is HTTP/1.1, not h2c, on both roles.

The same-key WARP readings live in `.github/workflows/warp-parity.yml`, not in a server row. That workflow registers one device with each engine, runs both engines against the local WARP server and Cloudflare's MASQUE edge with the same identity in both provenance directions, and reports startup, SOCKS setup, transfer rate and RSS. Its nested local leg runs the same fixed key through the matrix for `gool`, `gool-classic` and `mim`. The WARP cells below stay local, ferrox-server rows; the workflow is the cross-engine live check. Cloudflare's MASQUE data plane needs UDP egress; the lane fails when either server moves no bytes.

`--shards N` adds a separate `<id>-shardN` row for every `warp-gool-*` and `warp-gool-classic-*` scenario and keeps the plain unsharded row beside it, so the two paths never share a chart row. The sharded row is ferrox-only: Aether's adapter opens one WARP session, so it runs on the unsharded baseline and is named in the sharded row's skipped list instead of being compared shard-for-shard.

## Every standard configuration

The standard tier measures these 327 configurations on a Linux host with the kernel WireGuard module (324 without the `wireguard-kernel` server rows): one row per scenario and server. The standalone Hysteria v1 rows, the AnyTLS, TUIC, Snell, SSTP and IKEv2 rows, and the VLESS-over-QUIC rows run the ferrox and sing-box servers; the VMess and Trojan QUIC rows run the ferrox server only, because no pinned reference serves their QUIC inbound; the WireGuard rows run all three, and the WARP rows run the ferrox server only because no pinned reference serves a WARP inbound, and the CONNECT-UDP rows run the ferrox server only because no pinned reference carries CONNECT-UDP in either role. SlipStream adds six ferrox-server rows (`slipstream-raw-down-8`, `slipstream-raw-up-1`, `slipstream-raw-duplex-8`, `slipstream-raw-tcp-latency-1`, `slipstream-raw-idle-100`, `slipstream-raw-reconnect-16`). The full tier adds the 16-flow cells (`vless-raw-down-16`, `vless-raw-duplex-16`, `vless-tls-raw-duplex-16`, `vless-ws-down-16`), the missing up/duplex lanes for every method that had only a down lane, plus `vmess-tls-raw`, the v1 up and duplex lanes, and the userspace and kernel WireGuard up and duplex lanes, the 64-flow lanes, the Mux.Cool up/duplex/udp lanes and QUIC up/duplex lanes, the IKEv2 up, duplex, UDP and TCP-latency lanes over UDP, UDP encapsulation and TCP encapsulation, and every protocol by carrier in the full grid: 403 scenarios and 747 configurations with the kernel WireGuard module (738 without its server rows). The full tier is dispatched manually on `ubuntu-latest`, `ubuntu-24.04-arm`, `macos-latest` and `windows-latest`; cells are batched into jobs so the matrix stays under GitHub's job limit. The nightly standard tier runs on `ubuntu-latest` only, because a ratio is read inside one cell and four runners were measuring the same ratio four times. The matrix never runs on a pull request.
>>>>>>> 3c5ddbb7a (feat(bench): add CONNECT-UDP matrix cells)

| scenario | server | measured |
| --- | --- | --- |
| `anytls-tls-raw-down-8` | ferrox | yes |
| `anytls-tls-raw-down-8` | sing-box | yes |
| `anytls-tls-raw-duplex-8` | ferrox | yes |
| `anytls-tls-raw-duplex-8` | sing-box | yes |
| `anytls-tls-raw-mixed-8` | ferrox | yes |
| `anytls-tls-raw-mixed-8` | sing-box | yes |
| `anytls-tls-raw-udp-8` | ferrox | yes |
| `anytls-tls-raw-udp-8` | sing-box | yes |
| `anytls-tls-raw-up-1` | ferrox | yes |
| `anytls-tls-raw-up-1` | sing-box | yes |
| `connect-udp-h1-udp-8` | ferrox | yes |
| `connect-udp-h2-udp-8` | ferrox | yes |
| `connect-udp-h3-udp-8` | ferrox | yes |
| `http-raw-down-8` | ferrox | yes |
| `http-raw-down-8` | xray-core | yes |
| `hysteria-v1-down-8` | ferrox | yes |
| `hysteria-v1-down-8` | sing-box | yes |
| `ikev2-tcp-down-8` | ferrox | yes |
| `ikev2-tcp-down-8` | sing-box | yes |
| `ikev2-udp-down-8` | ferrox | yes |
| `ikev2-udp-down-8` | sing-box | yes |
| `ikev2-udp-encap-down-8` | ferrox | yes |
| `ikev2-udp-encap-down-8` | sing-box | yes |
| `juicity-raw-down-8` | ferrox | yes |
| `juicity-raw-down-8` | juicity | yes |
| `juicity-raw-duplex-8` | ferrox | yes |
| `juicity-raw-duplex-8` | juicity | yes |
| `juicity-raw-udp-8` | ferrox | yes |
| `juicity-raw-udp-8` | juicity | yes |
| `juicity-raw-up-1` | ferrox | yes |
| `juicity-raw-up-1` | juicity | yes |
| `masque-down-8` | ferrox | yes |
| `masque-down-8` | xray-core | yes |
| `masque-h1-down-8` | ferrox | yes |
| `masque-h2-down-8` | ferrox | yes |
| `masque-h2-down-8` | xray-core | yes |
| `masque-h2c-down-8` | ferrox | yes |
| `openvpn-tcp-down-8` | openvpn | yes |
| `openvpn-tcp-duplex-8` | openvpn | yes |
| `openvpn-tcp-latency-1` | openvpn | yes |
| `openvpn-tcp-up-1` | openvpn | yes |
| `shadowsocks-grpc-down-8` | ferrox | yes |
| `shadowsocks-grpc-down-8` | xray-core | yes |
| `shadowsocks-httpupgrade-down-8` | ferrox | yes |
| `shadowsocks-httpupgrade-down-8` | xray-core | yes |
| `shadowsocks-kcp-down-8` | ferrox | yes |
| `shadowsocks-kcp-down-8` | xray-core | yes |
| `shadowsocks-raw-down-8` | ferrox | yes |
| `shadowsocks-raw-down-8` | xray-core | yes |
| `shadowsocks-raw-mux-down-8` | ferrox | yes |
| `shadowsocks-raw-mux-down-8` | xray-core | yes |
| `shadowsocks-tls-raw-down-8` | ferrox | yes |
| `shadowsocks-tls-raw-down-8` | xray-core | yes |
| `shadowsocks-ws-down-8` | ferrox | yes |
| `shadowsocks-ws-down-8` | xray-core | yes |
| `shadowsocks2022-httpupgrade-down-8` | ferrox | yes |
| `shadowsocks2022-httpupgrade-down-8` | xray-core | yes |
| `shadowsocks2022-kcp-down-8` | ferrox | yes |
| `shadowsocks2022-kcp-down-8` | xray-core | yes |
| `shadowsocks2022-raw-down-8` | ferrox | yes |
| `shadowsocks2022-raw-down-8` | xray-core | yes |
| `shadowsocks2022-raw-mux-down-8` | ferrox | yes |
| `shadowsocks2022-raw-mux-down-8` | xray-core | yes |
| `shadowsocks2022-tls-raw-down-8` | ferrox | yes |
| `shadowsocks2022-tls-raw-down-8` | xray-core | yes |
| `shadowsocks2022-ws-down-8` | ferrox | yes |
| `shadowsocks2022-ws-down-8` | xray-core | yes |
| `shadowtls-detour-tls-raw-down-8` | ferrox | yes |
| `shadowtls-detour-tls-raw-down-8` | sing-box | yes |
| `shadowtls-sni-tls-raw-down-8` | ferrox | yes |
| `shadowtls-sni-tls-raw-down-8` | sing-box | yes |
| `shadowtls-strict-tls-raw-down-8` | ferrox | yes |
| `shadowtls-strict-tls-raw-down-8` | sing-box | yes |
| `shadowtls-tls-raw-down-1` | ferrox | yes |
| `shadowtls-tls-raw-down-1` | sing-box | yes |
| `shadowtls-tls-raw-down-64` | ferrox | yes |
| `shadowtls-tls-raw-down-64` | sing-box | yes |
| `shadowtls-tls-raw-down-8` | ferrox | yes |
| `shadowtls-tls-raw-down-8` | sing-box | yes |
| `shadowtls-tls-raw-duplex-8` | ferrox | yes |
| `shadowtls-tls-raw-duplex-8` | sing-box | yes |
| `shadowtls-tls-raw-idle-100` | ferrox | yes |
| `shadowtls-tls-raw-idle-100` | sing-box | yes |
| `shadowtls-tls-raw-tcp-latency-1` | ferrox | yes |
| `shadowtls-tls-raw-tcp-latency-1` | sing-box | yes |
| `shadowtls-tls-raw-up-1` | ferrox | yes |
| `shadowtls-tls-raw-up-1` | sing-box | yes |
| `shadowtls-v1-tls-raw-down-1` | ferrox | yes |
| `shadowtls-v1-tls-raw-down-1` | sing-box | yes |
| `shadowtls-v1-tls-raw-down-8` | ferrox | yes |
| `shadowtls-v1-tls-raw-down-8` | sing-box | yes |
| `shadowtls-v1-tls-raw-duplex-8` | ferrox | yes |
| `shadowtls-v1-tls-raw-duplex-8` | sing-box | yes |
| `shadowtls-v1-tls-raw-up-1` | ferrox | yes |
| `shadowtls-v1-tls-raw-up-1` | sing-box | yes |
| `shadowtls-v2-tls-raw-down-1` | ferrox | yes |
| `shadowtls-v2-tls-raw-down-1` | sing-box | yes |
| `shadowtls-v2-tls-raw-down-8` | ferrox | yes |
| `shadowtls-v2-tls-raw-down-8` | sing-box | yes |
| `shadowtls-v2-tls-raw-duplex-8` | ferrox | yes |
| `shadowtls-v2-tls-raw-duplex-8` | sing-box | yes |
| `shadowtls-v2-tls-raw-up-1` | ferrox | yes |
| `shadowtls-v2-tls-raw-up-1` | sing-box | yes |
| `slipstream-raw-down-8` | ferrox | yes |
| `slipstream-raw-duplex-8` | ferrox | yes |
| `slipstream-raw-idle-100` | ferrox | yes |
| `slipstream-raw-reconnect-16` | ferrox | yes |
| `slipstream-raw-tcp-latency-1` | ferrox | yes |
| `slipstream-raw-up-1` | ferrox | yes |
| `snell-obfs-http-raw-down-8` | ferrox | yes |
| `snell-obfs-http-raw-down-8` | sing-box | yes |
| `snell-raw-down-8` | ferrox | yes |
| `snell-raw-down-8` | sing-box | yes |
| `snell-raw-duplex-8` | ferrox | yes |
| `snell-raw-duplex-8` | sing-box | yes |
| `snell-raw-up-1` | ferrox | yes |
| `snell-raw-up-1` | sing-box | yes |
| `snell-v6-raw-down-8` | ferrox | yes |
| `snell-v6-raw-down-8` | sing-box | yes |
| `socks-raw-down-8` | ferrox | yes |
| `socks-raw-down-8` | xray-core | yes |
| `ssh-raw-down-1` | sshd | yes |
| `ssh-raw-down-8` | sshd | yes |
| `ssh-raw-duplex-8` | sshd | yes |
| `ssh-raw-up-1` | sshd | yes |
| `sstp-tls-raw-down-8` | ferrox | yes |
| `sstp-tls-raw-down-8` | sing-box | yes |
| `sstp-tls-raw-duplex-8` | ferrox | yes |
| `sstp-tls-raw-duplex-8` | sing-box | yes |
| `sstp-tls-raw-tcp-latency-1` | ferrox | yes |
| `sstp-tls-raw-tcp-latency-1` | sing-box | yes |
| `sstp-tls-raw-up-1` | ferrox | yes |
| `sstp-tls-raw-up-1` | sing-box | yes |
| `trojan-grpc-down-8` | ferrox | yes |
| `trojan-grpc-down-8` | xray-core | yes |
| `trojan-httpupgrade-down-8` | ferrox | yes |
| `trojan-httpupgrade-down-8` | xray-core | yes |
| `trojan-hysteria-down-8` | ferrox | yes |
| `trojan-hysteria-down-8` | xray-core | yes |
| `trojan-kcp-down-8` | ferrox | yes |
| `trojan-kcp-down-8` | xray-core | yes |
| `trojan-quic-down-8` | ferrox | yes |
| `trojan-raw-down-8` | ferrox | yes |
| `trojan-raw-down-8` | xray-core | yes |
| `trojan-raw-mux-down-8` | ferrox | yes |
| `trojan-raw-mux-down-8` | xray-core | yes |
| `trojan-reality-raw-down-8` | ferrox | yes |
| `trojan-reality-raw-down-8` | xray-core | yes |
| `trojan-tls-grpc-down-8` | ferrox | yes |
| `trojan-tls-grpc-down-8` | xray-core | yes |
| `trojan-tls-httpupgrade-down-8` | ferrox | yes |
| `trojan-tls-httpupgrade-down-8` | xray-core | yes |
| `trojan-tls-raw-down-8` | ferrox | yes |
| `trojan-tls-raw-down-8` | xray-core | yes |
| `trojan-tls-ws-down-8` | ferrox | yes |
| `trojan-tls-ws-down-8` | xray-core | yes |
| `trojan-tls-xhttp-h2-down-8` | ferrox | yes |
| `trojan-tls-xhttp-h2-down-8` | xray-core | yes |
| `trojan-tls-xhttp-h3-down-8` | ferrox | yes |
| `trojan-tls-xhttp-h3-down-8` | xray-core | yes |
| `tuic-raw-down-8` | ferrox | yes |
| `tuic-raw-down-8` | sing-box | yes |
| `tuic-raw-duplex-8` | ferrox | yes |
| `tuic-raw-duplex-8` | sing-box | yes |
| `tuic-raw-udp-8` | ferrox | yes |
| `tuic-raw-udp-8` | sing-box | yes |
| `tuic-raw-up-1` | ferrox | yes |
| `tuic-raw-up-1` | sing-box | yes |
| `vless-encryption-raw-down-8` | ferrox | yes |
| `vless-encryption-raw-down-8` | xray-core | yes |
| `vless-encryption-reality-raw-down-8` | ferrox | yes |
| `vless-encryption-reality-raw-down-8` | xray-core | yes |
| `vless-encryption-tls-raw-down-8` | ferrox | yes |
| `vless-encryption-tls-raw-down-8` | xray-core | yes |
| `vless-grpc-bulk-down-1` | ferrox | yes |
| `vless-grpc-bulk-down-1` | xray-core | yes |
| `vless-grpc-down-8` | ferrox | yes |
| `vless-grpc-down-8` | xray-core | yes |
| `vless-grpc-multi-down-8` | ferrox | yes |
| `vless-grpc-multi-down-8` | xray-core | yes |
| `vless-http-down-8` | ferrox | yes |
| `vless-http-down-8` | sing-box | yes |
| `vless-httpupgrade-down-8` | ferrox | yes |
| `vless-httpupgrade-down-8` | xray-core | yes |
| `vless-httpupgrade-ed-down-8` | ferrox | yes |
| `vless-httpupgrade-ed-down-8` | xray-core | yes |
| `vless-hysteria-down-8` | ferrox | yes |
| `vless-hysteria-down-8` | xray-core | yes |
| `vless-kcp-down-8` | ferrox | yes |
| `vless-kcp-down-8` | xray-core | yes |
| `vless-quic-down-8` | ferrox | yes |
| `vless-quic-down-8` | sing-box | yes |
| `vless-raw-down-1` | ferrox | yes |
| `vless-raw-down-1` | xray-core | yes |
| `vless-raw-down-8` | ferrox | yes |
| `vless-raw-down-8` | xray-core | yes |
| `vless-raw-duplex-8` | ferrox | yes |
| `vless-raw-duplex-8` | xray-core | yes |
| `vless-raw-idle` | ferrox | yes |
| `vless-raw-idle` | xray-core | yes |
| `vless-raw-idle-100` | ferrox | yes |
| `vless-raw-idle-100` | xray-core | yes |
| `vless-raw-idle-1000` | ferrox | yes |
| `vless-raw-idle-1000` | xray-core | yes |
| `vless-raw-mixed-8` | ferrox | yes |
| `vless-raw-mixed-8` | xray-core | yes |
| `vless-raw-mux-down-8` | ferrox | yes |
| `vless-raw-mux-down-8` | xray-core | yes |
| `vless-raw-mux-duplex-8` | ferrox | yes |
| `vless-raw-mux-duplex-8` | xray-core | yes |
| `vless-raw-mux-mixed-8` | ferrox | yes |
| `vless-raw-mux-mixed-8` | xray-core | yes |
| `vless-raw-mux-udp-8` | ferrox | yes |
| `vless-raw-mux-udp-8` | xray-core | yes |
| `vless-raw-mux-up-1` | ferrox | yes |
| `vless-raw-mux-up-1` | xray-core | yes |
| `vless-raw-reconnect-16` | ferrox | yes |
| `vless-raw-reconnect-16` | xray-core | yes |
| `vless-raw-routed-down-8` | ferrox | yes |
| `vless-raw-routed-down-8` | xray-core | yes |
| `vless-raw-setup-1k` | ferrox | yes |
| `vless-raw-setup-1k` | xray-core | yes |
| `vless-raw-tcp-latency-1` | ferrox | yes |
| `vless-raw-tcp-latency-1` | xray-core | yes |
| `vless-raw-udp-8` | ferrox | yes |
| `vless-raw-udp-8` | xray-core | yes |
| `vless-raw-up-1` | ferrox | yes |
| `vless-raw-up-1` | xray-core | yes |
| `vless-reality-grpc-down-8` | ferrox | yes |
| `vless-reality-grpc-down-8` | xray-core | yes |
| `vless-reality-http-down-8` | ferrox | yes |
| `vless-reality-http-down-8` | sing-box | yes |
| `vless-reality-raw-down-8` | ferrox | yes |
| `vless-reality-raw-down-8` | xray-core | yes |
| `vless-reality-xhttp-down-8` | ferrox | yes |
| `vless-reality-xhttp-down-8` | xray-core | yes |
| `vless-tls-grpc-down-8` | ferrox | yes |
| `vless-tls-grpc-down-8` | xray-core | yes |
| `vless-tls-grpc-multi-down-8` | ferrox | yes |
| `vless-tls-grpc-multi-down-8` | xray-core | yes |
| `vless-tls-http-down-8` | ferrox | yes |
| `vless-tls-http-down-8` | sing-box | yes |
| `vless-tls-http-h3-down-8` | ferrox | yes |
| `vless-tls-httpupgrade-down-8` | ferrox | yes |
| `vless-tls-httpupgrade-down-8` | xray-core | yes |
| `vless-tls-httpupgrade-ed-down-8` | ferrox | yes |
| `vless-tls-httpupgrade-ed-down-8` | xray-core | yes |
| `vless-tls-raw-down-8` | ferrox | yes |
| `vless-tls-raw-down-8` | xray-core | yes |
| `vless-tls-raw-duplex-8` | ferrox | yes |
| `vless-tls-raw-duplex-8` | xray-core | yes |
| `vless-tls-raw-up-1` | ferrox | yes |
| `vless-tls-raw-up-1` | xray-core | yes |
| `vless-tls-ws-down-8` | ferrox | yes |
| `vless-tls-ws-down-8` | xray-core | yes |
| `vless-tls-ws-ed-down-8` | ferrox | yes |
| `vless-tls-ws-ed-down-8` | xray-core | yes |
| `vless-tls-xhttp-h1-down-8` | ferrox | yes |
| `vless-tls-xhttp-h1-down-8` | xray-core | yes |
| `vless-tls-xhttp-h2-down-8` | ferrox | yes |
| `vless-tls-xhttp-h2-down-8` | xray-core | yes |
| `vless-tls-xhttp-h2-streamone-mux-down-8` | ferrox | yes |
| `vless-tls-xhttp-h2-streamone-mux-down-8` | xray-core | yes |
| `vless-tls-xhttp-h3-down-8` | ferrox | yes |
| `vless-tls-xhttp-h3-down-8` | xray-core | yes |
| `vless-vision-reality-android-down-8` | ferrox | yes |
| `vless-vision-reality-android-down-8` | xray-core | yes |
| `vless-vision-reality-bulk-down-1` | ferrox | yes |
| `vless-vision-reality-bulk-down-1` | xray-core | yes |
| `vless-vision-reality-edge-down-8` | ferrox | yes |
| `vless-vision-reality-firefox-down-8` | ferrox | yes |
| `vless-vision-reality-firefox-down-8` | xray-core | yes |
| `vless-vision-reality-ios-down-8` | ferrox | yes |
| `vless-vision-reality-random-down-8` | ferrox | yes |
| `vless-vision-reality-randomized-down-8` | ferrox | yes |
| `vless-vision-reality-raw-down-8` | ferrox | yes |
| `vless-vision-reality-raw-down-8` | xray-core | yes |
| `vless-vision-reality-safari-down-8` | ferrox | yes |
| `vless-vision-reality-safari-down-8` | xray-core | yes |
| `vless-vision-reality-udp-8` | ferrox | yes |
| `vless-vision-reality-udp-8` | xray-core | yes |
| `vless-vision-tls-raw-down-8` | ferrox | yes |
| `vless-vision-tls-raw-down-8` | xray-core | yes |
| `vless-ws-down-8` | ferrox | yes |
| `vless-ws-down-8` | xray-core | yes |
| `vless-ws-ed-down-8` | ferrox | yes |
| `vless-ws-ed-down-8` | xray-core | yes |
| `vless-xhttp-down-8` | ferrox | yes |
| `vless-xhttp-down-8` | xray-core | yes |
| `vless-xhttp-h2c-down-8` | ferrox | yes |
| `vless-xhttp-packets-down-8` | ferrox | yes |
| `vless-xhttp-packets-down-8` | xray-core | yes |
| `vless-xhttp-streamone-down-8` | ferrox | yes |
| `vless-xhttp-streamone-down-8` | xray-core | yes |
| `vless-xhttp-streamup-down-8` | ferrox | yes |
| `vless-xhttp-streamup-down-8` | xray-core | yes |
| `vmess-grpc-down-8` | ferrox | yes |
| `vmess-grpc-down-8` | xray-core | yes |
| `vmess-httpupgrade-down-8` | ferrox | yes |
| `vmess-httpupgrade-down-8` | xray-core | yes |
| `vmess-kcp-down-8` | ferrox | yes |
| `vmess-kcp-down-8` | xray-core | yes |
| `vmess-quic-down-8` | ferrox | yes |
| `vmess-raw-down-8` | ferrox | yes |
| `vmess-raw-down-8` | xray-core | yes |
| `vmess-raw-mux-down-8` | ferrox | yes |
| `vmess-raw-mux-down-8` | xray-core | yes |
| `vmess-reality-raw-down-8` | ferrox | yes |
| `vmess-reality-raw-down-8` | xray-core | yes |
| `vmess-tls-grpc-down-8` | ferrox | yes |
| `vmess-tls-grpc-down-8` | xray-core | yes |
| `vmess-tls-httpupgrade-down-8` | ferrox | yes |
| `vmess-tls-httpupgrade-down-8` | xray-core | yes |
| `vmess-tls-raw-down-8` | ferrox | yes |
| `vmess-tls-raw-down-8` | xray-core | yes |
| `vmess-tls-ws-down-8` | ferrox | yes |
| `vmess-tls-ws-down-8` | xray-core | yes |
| `vmess-tls-xhttp-h2-down-8` | ferrox | yes |
| `vmess-tls-xhttp-h2-down-8` | xray-core | yes |
| `vmess-tls-xhttp-h3-down-8` | ferrox | yes |
| `vmess-tls-xhttp-h3-down-8` | xray-core | yes |
| `vmess-xhttp-down-8` | ferrox | yes |
| `vmess-xhttp-down-8` | xray-core | yes |
| `warp-gool-classic-down-8` | ferrox | yes |
| `warp-gool-down-8` | ferrox | yes |
| `warp-masque-down-8` | ferrox | yes |
| `warp-mim-down-8` | ferrox | yes |
| `wireguard-kernel-raw-down-8` | ferrox | yes |
| `wireguard-kernel-raw-down-8` | sing-box | yes |
| `wireguard-kernel-raw-down-8` | xray-core | yes |
| `wireguard-raw-down-8` | ferrox | yes |
| `wireguard-raw-down-8` | sing-box | yes |
| `wireguard-raw-down-8` | xray-core | yes |

## Not measured yet

These are the ways a config can name a method that no cell measures. A row here is a known gap in the harness, a feature this tree does not implement, or a peer-only protocol, not a claim that the method works.

| method | carrier or security | direction | status |
| --- | --- | --- | --- |
| vless | xhttp `xmux` on H1 or split modes | down, up | no cell; only a stream-one H2 session is pooled, and H1, packet-up and stream-up keep their own connection |
| any | TUN fake DNS, stale-flow eviction | down, request/response | no cell; the TUN device itself is measured by `tun-bench.yml` against hev and sing-tun, but nothing drives fake DNS through it or counts a quiet flow's eviction |
| sing-box | Hysteria2, Naive, ShadowTLS, SSH, OpenVPN, OpenConnect, Tor, Tailscale | down | no cell; these protocols have no comparable cell (P0 coverage issue); Tailscale has a ferrox endpoint client but no control-plane fixture or cell |
| any | UDP DNS through the SOCKS front | request/response | no cell; UDP echo is measured, resolver replies are not |
| any | IPv6 target | down | no cell |
| vless | uTLS fingerprints beyond chrome, firefox, safari, edge, ios, android, random and randomized | down | no cell |
| any | upstream servers, CDN fronts and the Psiphon network | down | no cell; these need the live network, so they run in the CI-only live lane |

<!-- benchmark-matrix:start -->
<!-- benchmark-matrix:end -->
