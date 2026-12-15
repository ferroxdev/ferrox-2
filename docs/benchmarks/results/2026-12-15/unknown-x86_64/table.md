# ferrox benchmark matrix table — 2026-12-15 on unknown-x86_64

Tier `full`, reference `xray-core, sing-box`, 5 repeats, host `MINGW64_NT-10.0-26100 runnervm97w80 3.6.12-d25c02bd.x86_64 2026-11-13 15:51 UTC x86_64 Msys`, CPU `AMD EPYC 7763 64-Core Processor`, memory `16771836 kB`, load `1.33 1.33 1.33`, kernel `MINGW64_NT-10.0-26100 3.6.12-d25c02bd.x86_64`, commit `69565392d750cb518e7c7302a62d68257551b69a` (run `49419546258`). Text-only companion to `README.md`: the same medians, verdicts and coverage, with no images.

`table.csv` is the tidy long form; only the judged engine's `throughput` row carries the gated `verdict`, so it is not repeated across unrelated metrics. `distribution.csv` carries each engine's repeat spread for the same cells.

## Throughput by test

Ferrox leads 335 of 555 priced rows. A row is priced only when it moved bytes; idle, held-open and reconnect cells carry no throughput and are judged on cost below. Bold is the best median in that row across every engine, not only the reference. The `ferrox` column shows copy then splice (MiB/s) where both ran; splice rides only the VLESS relay, so a lone number is copy measuring a cell splice does not apply to, not a missing implementation. `failed` is attempted with no number, `not impl.` is skipped as unsupported at this pin, and `not run` is a client the cell never attempted. `ferrox / best` is the fastest ferrox implementation over the fastest non-ferrox client.

| scenario | server | xray-core | ferrox | xray-core-rust | zeronet | sing-box | leader | ferrox / best | verdict |
| -------- | ------ | -------- | -------- | -------- | -------- | -------- | ------ | ------------ | ------- |
| `anytls-tls-raw-down-8` | ferrox | not impl. | 752 | 854 | failed | **1389** | sing-box | 0.54x | worse |
| `anytls-tls-raw-down-8` | sing-box | not impl. | 851 | 699 | failed | **1481** | sing-box | 0.57x | worse |
| `anytls-tls-raw-duplex-8` | ferrox | not impl. | 606 | 340 | failed | **612** | sing-box | 0.99x | within-noise |
| `anytls-tls-raw-duplex-8` | sing-box | not impl. | 505 | 243 | failed | **644** | sing-box | 0.78x | better |
| `anytls-tls-raw-up-1` | ferrox | not impl. | **1384** | 624 | failed | 801 | **ferrox copy** | **1.73x** | better |
| `anytls-tls-raw-up-1` | sing-box | not impl. | **963** | 376 | failed | 831 | **ferrox copy** | **1.16x** | better |
| `http-raw-down-8` | xray-core | 232 | 2400 | 2726 | 3193 | **3683** | sing-box | 0.65x | worse |
| `http-raw-down-8` | ferrox | 234 | 3415 | 3135 | 3714 | **3954** | sing-box | 0.86x | better |
| `hysteria-v1-down-8` | ferrox | not run | copy failed | not run | not run | failed | — | — | unproven |
| `hysteria-v1-down-8` | sing-box | not run | **23** | not run | not run | 12 | **ferrox copy** | **2.01x** | better |
| `hysteria-v1-duplex-8` | ferrox | not run | **8** | not run | not run | failed | **ferrox copy** | — | unproven |
| `hysteria-v1-duplex-8` | sing-box | not run | **44** | not run | not run | 23 | **ferrox copy** | **1.89x** | better |
| `hysteria-v1-up-1` | ferrox | not run | copy failed | not run | not run | failed | — | — | unproven |
| `hysteria-v1-up-1` | sing-box | not run | 2 | not run | not run | **12** | sing-box | 0.20x | worse |
| `masque-down-8` | xray-core | **69** | 20 | not impl. | not impl. | not impl. | xray-core | 0.29x | worse |
| `masque-down-8` | ferrox | **16** | copy failed | not impl. | not impl. | not impl. | xray-core | — | unproven |
| `masque-h2-down-8` | xray-core | **298** | 212 | not impl. | not impl. | not impl. | xray-core | 0.71x | worse |
| `masque-h2-down-8` | ferrox | **307** | 20 | not impl. | not impl. | not impl. | xray-core | 0.07x | worse |
| `shadowsocks-grpc-down-8` | xray-core | 328 | **613** | 610 | failed | not impl. | **ferrox copy** | **1.00x** | better |
| `shadowsocks-grpc-down-8` | ferrox | 6 | 391 | **540** | failed | not impl. | xray-core-rust | 0.72x | worse |
| `shadowsocks-grpc-duplex-8` | xray-core | **404** | copy failed | failed | failed | not impl. | xray-core | — | unproven |
| `shadowsocks-grpc-duplex-8` | ferrox | **17** | copy failed | failed | failed | not impl. | xray-core | — | unproven |
| `shadowsocks-grpc-multi-down-8` | xray-core | 366 | 142 | **394** | failed | not impl. | xray-core-rust | 0.36x | worse |
| `shadowsocks-grpc-multi-down-8` | ferrox | 4 | copy failed | **341** | failed | not impl. | xray-core-rust | — | unproven |
| `shadowsocks-grpc-up-1` | xray-core | **407** | 18 | failed | failed | not impl. | xray-core | 0.04x | worse |
| `shadowsocks-grpc-up-1` | ferrox | 319 | 17 | **422** | failed | not impl. | xray-core-rust | 0.04x | worse |
| `shadowsocks-httpupgrade-down-8` | xray-core | 376 | **640** | 556 | failed | not impl. | **ferrox copy** | **1.15x** | better |
| `shadowsocks-httpupgrade-down-8` | ferrox | 361 | **1366** | 643 | failed | not impl. | **ferrox copy** | **2.13x** | better |
| `shadowsocks-httpupgrade-ed-down-8` | xray-core | 263 | **392** | failed | failed | not impl. | **ferrox copy** | **1.49x** | better |
| `shadowsocks-httpupgrade-ed-down-8` | ferrox | 345 | **1005** | 413 | failed | not impl. | **ferrox copy** | **2.44x** | better |
| `shadowsocks-hysteria-down-8` | xray-core | **125** | 77 | failed | not impl. | not impl. | xray-core | 0.61x | worse |
| `shadowsocks-hysteria-down-8` | ferrox | **52** | copy failed | failed | not impl. | not impl. | xray-core | — | unproven |
| `shadowsocks-kcp-down-8` | xray-core | 24 | **38** | 28 | not impl. | not impl. | **ferrox copy** | **1.35x** | better |
| `shadowsocks-kcp-down-8` | ferrox | **57** | copy failed | failed | not impl. | not impl. | xray-core | — | unproven |
| `shadowsocks-raw-down-8` | xray-core | 548 | **916** | 568 | 326 | 452 | **ferrox copy** | **1.61x** | better |
| `shadowsocks-raw-down-8` | ferrox | 563 | **1366** | 559 | 385 | 769 | **ferrox copy** | **1.78x** | better |
| `shadowsocks-raw-duplex-8` | xray-core | **1034** | 970 | 641 | 475 | 699 | xray-core | 0.94x | within-noise |
| `shadowsocks-raw-duplex-8` | ferrox | **898** | 880 | 638 | 489 | 800 | xray-core | 0.98x | within-noise |
| `shadowsocks-raw-idle-100` | xray-core | 0 | 0 | 0 | 0 | 0 | — | — | unproven |
| `shadowsocks-raw-idle-100` | ferrox | 0 | 0 | 0 | 0 | 0 | — | — | unproven |
| `shadowsocks-raw-mux-down-8` | xray-core | 242 | **903** | 327 | not impl. | not impl. | **ferrox copy** | **2.76x** | better |
| `shadowsocks-raw-mux-down-8` | ferrox | 288 | **623** | 285 | not impl. | not impl. | **ferrox copy** | **2.17x** | better |
| `shadowsocks-raw-mux-duplex-8` | xray-core | 517 | **1101** | 474 | not impl. | not impl. | **ferrox copy** | **2.13x** | better |
| `shadowsocks-raw-mux-duplex-8` | ferrox | 422 | **543** | 314 | not impl. | not impl. | **ferrox copy** | **1.29x** | better |
| `shadowsocks-raw-mux-udp-8` | xray-core | **51** | 50 | failed | not impl. | not impl. | xray-core | 0.99x | within-noise |
| `shadowsocks-raw-mux-udp-8` | ferrox | **53** | 50 | failed | not impl. | not impl. | xray-core | 0.94x | within-noise |
| `shadowsocks-raw-mux-up-1` | xray-core | **1345** | 1073 | 592 | not impl. | not impl. | xray-core | 0.80x | worse |
| `shadowsocks-raw-mux-up-1` | ferrox | 933 | **951** | 444 | not impl. | not impl. | **ferrox copy** | **1.02x** | within-noise |
| `shadowsocks-raw-tcp-latency-1` | xray-core | 0 | **1** | 0 | 0 | 0 | **ferrox copy** | **1.05x** | unproven |
| `shadowsocks-raw-tcp-latency-1` | ferrox | 1 | 1 | 0 | **1** | 1 | zeronet | 0.99x | unproven |
| `shadowsocks-raw-udp-8` | xray-core | 22 | 11 | 19 | failed | **24** | sing-box | 0.46x | worse |
| `shadowsocks-raw-udp-8` | ferrox | 23 | 11 | **29** | failed | 25 | xray-core-rust | 0.39x | worse |
| `shadowsocks-raw-up-1` | xray-core | 620 | **730** | 285 | 189 | 495 | **ferrox copy** | **1.18x** | within-noise |
| `shadowsocks-raw-up-1` | ferrox | 530 | **761** | 313 | 197 | 579 | **ferrox copy** | **1.32x** | better |
| `shadowsocks-reality-raw-down-8` | xray-core | 296 | 382 | **392** | 225 | not impl. | xray-core-rust | 0.97x | better |
| `shadowsocks-tls-grpc-down-8` | xray-core | 204 | **297** | 283 | failed | not impl. | **ferrox copy** | **1.05x** | better |
| `shadowsocks-tls-grpc-down-8` | ferrox | failed | **359** | 352 | failed | not impl. | **ferrox copy** | **1.02x** | unproven |
| `shadowsocks-tls-grpc-duplex-8` | xray-core | **405** | copy failed | failed | failed | not impl. | xray-core | — | unproven |
| `shadowsocks-tls-grpc-duplex-8` | ferrox | failed | copy failed | failed | failed | not impl. | — | — | unproven |
| `shadowsocks-tls-grpc-multi-down-8` | xray-core | 311 | 136 | **325** | failed | not impl. | xray-core-rust | 0.42x | worse |
| `shadowsocks-tls-grpc-multi-down-8` | ferrox | failed | **362** | 328 | failed | not impl. | **ferrox copy** | **1.11x** | unproven |
| `shadowsocks-tls-grpc-up-1` | xray-core | **389** | 18 | failed | failed | not impl. | xray-core | 0.05x | worse |
| `shadowsocks-tls-grpc-up-1` | ferrox | 300 | **386** | failed | failed | not impl. | **ferrox copy** | **1.29x** | better |
| `shadowsocks-tls-httpupgrade-down-8` | xray-core | 242 | **321** | 273 | failed | not impl. | **ferrox copy** | **1.18x** | better |
| `shadowsocks-tls-httpupgrade-down-8` | ferrox | 288 | **718** | 296 | failed | not impl. | **ferrox copy** | **2.42x** | better |
| `shadowsocks-tls-httpupgrade-ed-down-8` | xray-core | 243 | **320** | 269 | failed | not impl. | **ferrox copy** | **1.19x** | better |
| `shadowsocks-tls-httpupgrade-ed-down-8` | ferrox | 287 | **728** | 289 | failed | not impl. | **ferrox copy** | **2.52x** | better |
| `shadowsocks-tls-raw-down-8` | xray-core | 237 | **323** | 275 | 258 | not impl. | **ferrox copy** | **1.18x** | better |
| `shadowsocks-tls-raw-down-8` | ferrox | 283 | **747** | 290 | 252 | not impl. | **ferrox copy** | **2.58x** | better |
| `shadowsocks-tls-raw-duplex-8` | xray-core | 372 | **515** | 332 | 350 | not impl. | **ferrox copy** | **1.38x** | better |
| `shadowsocks-tls-raw-duplex-8` | ferrox | **435** | 80 | 39 | 369 | not impl. | xray-core | 0.18x | within-noise |
| `shadowsocks-tls-raw-up-1` | xray-core | 299 | **502** | 233 | 168 | not impl. | **ferrox copy** | **1.68x** | better |
| `shadowsocks-tls-raw-up-1` | ferrox | 292 | **446** | 259 | 172 | not impl. | **ferrox copy** | **1.53x** | better |
| `shadowsocks-tls-ws-down-8` | xray-core | 372 | **439** | 439 | failed | not impl. | **ferrox copy** | **1.00x** | better |
| `shadowsocks-tls-ws-down-8` | ferrox | 344 | **1134** | 600 | failed | not impl. | **ferrox copy** | **1.89x** | better |
| `shadowsocks-tls-ws-duplex-8` | xray-core | 422 | **488** | 363 | failed | not impl. | **ferrox copy** | **1.16x** | better |
| `shadowsocks-tls-ws-duplex-8` | ferrox | **424** | copy failed | 2 | failed | not impl. | xray-core | — | unproven |
| `shadowsocks-tls-ws-ed-down-8` | xray-core | 355 | 434 | **457** | failed | not impl. | xray-core-rust | 0.95x | better |
| `shadowsocks-tls-ws-ed-down-8` | ferrox | 468 | **1119** | 556 | failed | not impl. | **ferrox copy** | **2.01x** | better |
| `shadowsocks-tls-ws-up-1` | xray-core | 313 | **548** | 272 | failed | not impl. | **ferrox copy** | **1.75x** | better |
| `shadowsocks-tls-ws-up-1` | ferrox | 311 | **542** | 266 | failed | not impl. | **ferrox copy** | **1.74x** | better |
| `shadowsocks-tls-xhttp-h1-down-8` | xray-core | **329** | 321 | 311 | failed | not impl. | xray-core | 0.98x | within-noise |
| `shadowsocks-tls-xhttp-h1-down-8` | ferrox | failed | copy failed | **631** | failed | not impl. | xray-core-rust | — | unproven |
| `shadowsocks-tls-xhttp-h2-down-8` | xray-core | 329 | 373 | **412** | failed | not impl. | xray-core-rust | 0.91x | worse |
| `shadowsocks-tls-xhttp-h2-down-8` | ferrox | 342 | 539 | **657** | failed | not impl. | xray-core-rust | 0.82x | worse |
| `shadowsocks-tls-xhttp-h3-down-8` | xray-core | 134 | 118 | **143** | failed | not impl. | xray-core-rust | 0.83x | worse |
| `shadowsocks-tls-xhttp-h3-down-8` | ferrox | **175** | copy failed | failed | failed | not impl. | xray-core | — | unproven |
| `shadowsocks-ws-down-8` | xray-core | 400 | **674** | 591 | failed | not impl. | **ferrox copy** | **1.14x** | better |
| `shadowsocks-ws-down-8` | ferrox | 358 | **1317** | 681 | failed | not impl. | **ferrox copy** | **1.94x** | better |
| `shadowsocks-ws-duplex-8` | xray-core | 484 | **750** | 550 | failed | not impl. | **ferrox copy** | **1.36x** | better |
| `shadowsocks-ws-duplex-8` | ferrox | **437** | copy failed | 3 | failed | not impl. | xray-core | — | unproven |
| `shadowsocks-ws-ed-down-8` | xray-core | 424 | **698** | 643 | failed | not impl. | **ferrox copy** | **1.08x** | better |
| `shadowsocks-ws-ed-down-8` | ferrox | 495 | **1288** | 725 | failed | not impl. | **ferrox copy** | **1.78x** | better |
| `shadowsocks-ws-up-1` | xray-core | 357 | **628** | 352 | failed | not impl. | **ferrox copy** | **1.76x** | better |
| `shadowsocks-ws-up-1` | ferrox | 365 | **730** | 359 | failed | not impl. | **ferrox copy** | **2.00x** | better |
| `shadowsocks-xhttp-down-8` | xray-core | **212** | 181 | 165 | failed | not impl. | xray-core | 0.85x | worse |
| `shadowsocks-xhttp-down-8` | ferrox | 297 | **644** | 397 | failed | not impl. | **ferrox copy** | **1.62x** | better |
| `shadowsocks-xhttp-packets-down-8` | xray-core | **267** | 219 | 225 | failed | not impl. | xray-core | 0.82x | worse |
| `shadowsocks-xhttp-packets-down-8` | ferrox | 325 | **739** | 462 | failed | not impl. | **ferrox copy** | **1.60x** | better |
| `shadowsocks-xhttp-streamone-down-8` | xray-core | 353 | **365** | failed | failed | not impl. | **ferrox copy** | **1.03x** | within-noise |
| `shadowsocks-xhttp-streamone-down-8` | ferrox | 512 | **1310** | 802 | failed | not impl. | **ferrox copy** | **1.63x** | better |
| `shadowsocks-xhttp-streamup-down-8` | xray-core | **252** | 225 | failed | failed | not impl. | xray-core | 0.90x | worse |
| `shadowsocks-xhttp-streamup-down-8` | ferrox | failed | **875** | failed | failed | not impl. | **ferrox copy** | — | unproven |
| `shadowsocks2022-grpc-down-8` | xray-core | 561 | **689** | 330 | failed | not impl. | **ferrox copy** | **1.23x** | within-noise |
| `shadowsocks2022-grpc-down-8` | ferrox | failed | **433** | 301 | failed | not impl. | **ferrox copy** | **1.44x** | unproven |
| `shadowsocks2022-grpc-duplex-8` | xray-core | **671** | copy failed | failed | failed | not impl. | xray-core | — | unproven |
| `shadowsocks2022-grpc-duplex-8` | ferrox | failed | copy failed | **807** | failed | not impl. | xray-core-rust | — | unproven |
| `shadowsocks2022-grpc-multi-down-8` | xray-core | 266 | **350** | 224 | failed | not impl. | **ferrox copy** | **1.32x** | better |
| `shadowsocks2022-grpc-multi-down-8` | ferrox | failed | **341** | 235 | failed | not impl. | **ferrox copy** | **1.45x** | unproven |
| `shadowsocks2022-grpc-up-1` | xray-core | **653** | 9 | failed | failed | not impl. | xray-core | 0.01x | worse |
| `shadowsocks2022-grpc-up-1` | ferrox | 405 | **418** | failed | failed | not impl. | **ferrox copy** | **1.03x** | within-noise |
| `shadowsocks2022-httpupgrade-down-8` | xray-core | **799** | 774 | 339 | failed | not impl. | xray-core | 0.97x | within-noise |
| `shadowsocks2022-httpupgrade-down-8` | ferrox | 905 | **1232** | 193 | failed | not impl. | **ferrox copy** | **1.36x** | better |
| `shadowsocks2022-httpupgrade-ed-down-8` | xray-core | failed | **711** | 331 | failed | not impl. | **ferrox copy** | **2.15x** | unproven |
| `shadowsocks2022-httpupgrade-ed-down-8` | ferrox | failed | **1555** | 352 | failed | not impl. | **ferrox copy** | **4.42x** | unproven |
| `shadowsocks2022-hysteria-down-8` | xray-core | **98** | 50 | failed | not impl. | not impl. | xray-core | 0.51x | worse |
| `shadowsocks2022-hysteria-down-8` | ferrox | **29** | copy failed | failed | not impl. | not impl. | xray-core | — | unproven |
| `shadowsocks2022-kcp-down-8` | xray-core | 26 | **34** | 21 | not impl. | not impl. | **ferrox copy** | **1.29x** | better |
| `shadowsocks2022-kcp-down-8` | ferrox | **73** | copy failed | failed | not impl. | not impl. | xray-core | — | unproven |
| `shadowsocks2022-raw-down-8` | xray-core | 400 | 396 | 227 | 274 | **413** | sing-box | 0.96x | worse |
| `shadowsocks2022-raw-down-8` | ferrox | 509 | **780** | 266 | 302 | 534 | **ferrox copy** | **1.46x** | better |
| `shadowsocks2022-raw-duplex-8` | xray-core | 617 | **865** | 515 | 466 | 644 | **ferrox copy** | **1.34x** | better |
| `shadowsocks2022-raw-duplex-8` | ferrox | 652 | **886** | 499 | 483 | 793 | **ferrox copy** | **1.12x** | better |
| `shadowsocks2022-raw-idle-100` | xray-core | 0 | 0 | 0 | 0 | 0 | — | — | unproven |
| `shadowsocks2022-raw-idle-100` | ferrox | 0 | 0 | 0 | 0 | 0 | — | — | unproven |
| `shadowsocks2022-raw-mux-down-8` | xray-core | **199** | 168 | 140 | not impl. | not impl. | xray-core | 0.84x | within-noise |
| `shadowsocks2022-raw-mux-down-8` | ferrox | 178 | **215** | 189 | not impl. | not impl. | **ferrox copy** | **1.13x** | better |
| `shadowsocks2022-raw-mux-duplex-8` | xray-core | **536** | 382 | 406 | not impl. | not impl. | xray-core | 0.71x | worse |
| `shadowsocks2022-raw-mux-duplex-8` | ferrox | 298 | **416** | 349 | not impl. | not impl. | **ferrox copy** | **1.19x** | better |
| `shadowsocks2022-raw-mux-udp-8` | xray-core | **73** | 62 | failed | not impl. | not impl. | xray-core | 0.85x | worse |
| `shadowsocks2022-raw-mux-udp-8` | ferrox | 66 | **69** | failed | not impl. | not impl. | **ferrox copy** | **1.05x** | within-noise |
| `shadowsocks2022-raw-mux-up-1` | xray-core | 415 | **432** | 396 | not impl. | not impl. | **ferrox copy** | **1.04x** | within-noise |
| `shadowsocks2022-raw-mux-up-1` | ferrox | 240 | 273 | **291** | not impl. | not impl. | xray-core-rust | 0.94x | worse |
| `shadowsocks2022-raw-tcp-latency-1` | xray-core | 1 | **1** | 1 | 1 | 1 | **ferrox copy** | **1.03x** | unproven |
| `shadowsocks2022-raw-tcp-latency-1` | ferrox | 1 | **1** | 1 | 1 | 1 | **ferrox copy** | **1.07x** | unproven |
| `shadowsocks2022-raw-udp-8` | xray-core | 47 | 47 | 37 | failed | **49** | sing-box | 0.96x | within-noise |
| `shadowsocks2022-raw-udp-8` | ferrox | 30 | 27 | 27 | failed | **37** | sing-box | 0.73x | worse |
| `shadowsocks2022-raw-up-1` | xray-core | 546 | 686 | 403 | 230 | **812** | sing-box | 0.84x | worse |
| `shadowsocks2022-raw-up-1` | ferrox | 607 | 795 | 391 | 237 | **847** | sing-box | 0.94x | better |
| `shadowsocks2022-reality-raw-down-8` | xray-core | **323** | 303 | 178 | 195 | not impl. | xray-core | 0.94x | within-noise |
| `shadowsocks2022-tls-grpc-down-8` | xray-core | 503 | **586** | 317 | failed | not impl. | **ferrox copy** | **1.16x** | better |
| `shadowsocks2022-tls-grpc-down-8` | ferrox | failed | **404** | 190 | failed | not impl. | **ferrox copy** | **2.12x** | unproven |
| `shadowsocks2022-tls-grpc-duplex-8` | xray-core | **432** | copy failed | failed | failed | not impl. | xray-core | — | unproven |
| `shadowsocks2022-tls-grpc-duplex-8` | ferrox | failed | **262** | failed | failed | not impl. | **ferrox copy** | — | unproven |
| `shadowsocks2022-tls-grpc-multi-down-8` | xray-core | 241 | **297** | 189 | failed | not impl. | **ferrox copy** | **1.23x** | better |
| `shadowsocks2022-tls-grpc-multi-down-8` | ferrox | failed | **353** | 175 | failed | not impl. | **ferrox copy** | **2.01x** | unproven |
| `shadowsocks2022-tls-grpc-up-1` | xray-core | **592** | 7 | failed | failed | not impl. | xray-core | 0.01x | worse |
| `shadowsocks2022-tls-grpc-up-1` | ferrox | 385 | **421** | failed | failed | not impl. | **ferrox copy** | **1.09x** | within-noise |
| `shadowsocks2022-tls-httpupgrade-down-8` | xray-core | **358** | 323 | 206 | failed | not impl. | xray-core | 0.90x | within-noise |
| `shadowsocks2022-tls-httpupgrade-down-8` | ferrox | 428 | **669** | 170 | failed | not impl. | **ferrox copy** | **1.56x** | better |
| `shadowsocks2022-tls-httpupgrade-ed-down-8` | xray-core | failed | **547** | 287 | failed | not impl. | **ferrox copy** | **1.91x** | unproven |
| `shadowsocks2022-tls-httpupgrade-ed-down-8` | ferrox | failed | **1205** | 187 | failed | not impl. | **ferrox copy** | **6.45x** | unproven |
| `shadowsocks2022-tls-raw-down-8` | xray-core | **486** | 413 | 257 | 289 | not impl. | xray-core | 0.85x | within-noise |
| `shadowsocks2022-tls-raw-down-8` | ferrox | 646 | **1081** | 187 | 303 | not impl. | **ferrox copy** | **1.67x** | better |
| `shadowsocks2022-tls-raw-duplex-8` | xray-core | 411 | **614** | 347 | 369 | not impl. | **ferrox copy** | **1.49x** | better |
| `shadowsocks2022-tls-raw-duplex-8` | ferrox | 472 | **791** | 364 | 367 | not impl. | **ferrox copy** | **1.68x** | better |
| `shadowsocks2022-tls-raw-up-1` | xray-core | 311 | **435** | 230 | 183 | not impl. | **ferrox copy** | **1.40x** | better |
| `shadowsocks2022-tls-raw-up-1` | ferrox | 360 | **455** | 284 | 186 | not impl. | **ferrox copy** | **1.26x** | better |
| `shadowsocks2022-tls-ws-down-8` | xray-core | **295** | 219 | 168 | failed | not impl. | xray-core | 0.74x | worse |
| `shadowsocks2022-tls-ws-down-8` | ferrox | 425 | **605** | 164 | failed | not impl. | **ferrox copy** | **1.42x** | better |
| `shadowsocks2022-tls-ws-duplex-8` | xray-core | 610 | **816** | 522 | failed | not impl. | **ferrox copy** | **1.34x** | better |
| `shadowsocks2022-tls-ws-duplex-8` | ferrox | 587 | **850** | 537 | failed | not impl. | **ferrox copy** | **1.45x** | better |
| `shadowsocks2022-tls-ws-ed-down-8` | xray-core | **285** | 225 | 168 | failed | not impl. | xray-core | 0.79x | worse |
| `shadowsocks2022-tls-ws-ed-down-8` | ferrox | 423 | **540** | 204 | failed | not impl. | **ferrox copy** | **1.28x** | better |
| `shadowsocks2022-tls-ws-up-1` | xray-core | 149 | **433** | 142 | failed | not impl. | **ferrox copy** | **2.91x** | better |
| `shadowsocks2022-tls-ws-up-1` | ferrox | 197 | **357** | 198 | failed | not impl. | **ferrox copy** | **1.80x** | better |
| `shadowsocks2022-tls-xhttp-h1-down-8` | xray-core | **299** | 192 | 149 | failed | not impl. | xray-core | 0.64x | worse |
| `shadowsocks2022-tls-xhttp-h1-down-8` | ferrox | failed | copy failed | failed | failed | not impl. | — | — | unproven |
| `shadowsocks2022-tls-xhttp-h2-down-8` | xray-core | **224** | 194 | 134 | failed | not impl. | xray-core | 0.87x | worse |
| `shadowsocks2022-tls-xhttp-h2-down-8` | ferrox | 261 | **391** | 249 | failed | not impl. | **ferrox copy** | **1.50x** | better |
| `shadowsocks2022-tls-xhttp-h3-down-8` | xray-core | **148** | 69 | 73 | failed | not impl. | xray-core | 0.47x | worse |
| `shadowsocks2022-tls-xhttp-h3-down-8` | ferrox | **125** | copy failed | failed | failed | not impl. | xray-core | — | unproven |
| `shadowsocks2022-ws-down-8` | xray-core | **594** | 575 | 292 | failed | not impl. | xray-core | 0.97x | within-noise |
| `shadowsocks2022-ws-down-8` | ferrox | 626 | **1018** | 187 | failed | not impl. | **ferrox copy** | **1.63x** | better |
| `shadowsocks2022-ws-duplex-8` | xray-core | 301 | **589** | 345 | failed | not impl. | **ferrox copy** | **1.71x** | better |
| `shadowsocks2022-ws-duplex-8` | ferrox | 464 | **907** | 441 | failed | not impl. | **ferrox copy** | **1.95x** | better |
| `shadowsocks2022-ws-ed-down-8` | xray-core | **384** | 362 | 221 | failed | not impl. | xray-core | 0.94x | within-noise |
| `shadowsocks2022-ws-ed-down-8` | ferrox | 478 | **833** | 250 | failed | not impl. | **ferrox copy** | **1.74x** | better |
| `shadowsocks2022-ws-up-1` | xray-core | 175 | **558** | 227 | failed | not impl. | **ferrox copy** | **2.46x** | better |
| `shadowsocks2022-ws-up-1` | ferrox | 237 | **506** | 267 | failed | not impl. | **ferrox copy** | **1.90x** | better |
| `shadowsocks2022-xhttp-down-8` | xray-core | **256** | 174 | 128 | failed | not impl. | xray-core | 0.68x | worse |
| `shadowsocks2022-xhttp-down-8` | ferrox | 425 | **716** | 221 | failed | not impl. | **ferrox copy** | **1.69x** | better |
| `shadowsocks2022-xhttp-packets-down-8` | xray-core | **265** | 178 | 131 | failed | not impl. | xray-core | 0.67x | worse |
| `shadowsocks2022-xhttp-packets-down-8` | ferrox | 388 | **694** | 230 | failed | not impl. | **ferrox copy** | **1.79x** | better |
| `shadowsocks2022-xhttp-streamone-down-8` | xray-core | **363** | 228 | failed | failed | not impl. | xray-core | 0.63x | worse |
| `shadowsocks2022-xhttp-streamone-down-8` | ferrox | 453 | **821** | 265 | failed | not impl. | **ferrox copy** | **1.81x** | better |
| `shadowsocks2022-xhttp-streamup-down-8` | xray-core | **252** | 176 | failed | failed | not impl. | xray-core | 0.70x | worse |
| `shadowsocks2022-xhttp-streamup-down-8` | ferrox | 338 | **752** | failed | failed | not impl. | **ferrox copy** | **2.23x** | better |
| `shadowtls-detour-tls-raw-down-8` | ferrox | not impl. | **739** | not impl. | not impl. | 500 | **ferrox copy** | **1.48x** | better |
| `shadowtls-detour-tls-raw-down-8` | sing-box | not impl. | **611** | not impl. | not impl. | 541 | **ferrox copy** | **1.13x** | better |
| `shadowtls-detour-tls-raw-duplex-8` | ferrox | not impl. | **973** | not impl. | not impl. | 762 | **ferrox copy** | **1.28x** | better |
| `shadowtls-detour-tls-raw-duplex-8` | sing-box | not impl. | **768** | not impl. | not impl. | 759 | **ferrox copy** | **1.01x** | within-noise |
| `shadowtls-detour-tls-raw-up-1` | ferrox | not impl. | **515** | not impl. | not impl. | 496 | **ferrox copy** | **1.04x** | within-noise |
| `shadowtls-detour-tls-raw-up-1` | sing-box | not impl. | 450 | not impl. | not impl. | **465** | sing-box | 0.97x | within-noise |
| `shadowtls-sni-tls-raw-down-8` | ferrox | not impl. | **765** | not impl. | not impl. | 500 | **ferrox copy** | **1.53x** | better |
| `shadowtls-sni-tls-raw-down-8` | sing-box | not impl. | **617** | not impl. | not impl. | 520 | **ferrox copy** | **1.19x** | better |
| `shadowtls-sni-tls-raw-duplex-8` | ferrox | not impl. | **937** | not impl. | not impl. | 787 | **ferrox copy** | **1.19x** | better |
| `shadowtls-sni-tls-raw-duplex-8` | sing-box | not impl. | **776** | not impl. | not impl. | 768 | **ferrox copy** | **1.01x** | within-noise |
| `shadowtls-sni-tls-raw-up-1` | ferrox | not impl. | 340 | not impl. | not impl. | **347** | sing-box | 0.98x | within-noise |
| `shadowtls-sni-tls-raw-up-1` | sing-box | not impl. | 303 | not impl. | not impl. | **329** | sing-box | 0.92x | within-noise |
| `shadowtls-strict-tls-raw-down-8` | ferrox | not impl. | **708** | not impl. | not impl. | 490 | **ferrox copy** | **1.45x** | better |
| `shadowtls-strict-tls-raw-down-8` | sing-box | not impl. | **597** | not impl. | not impl. | 541 | **ferrox copy** | **1.10x** | better |
| `shadowtls-strict-tls-raw-duplex-8` | ferrox | not impl. | **855** | not impl. | not impl. | 542 | **ferrox copy** | **1.58x** | unproven |
| `shadowtls-strict-tls-raw-duplex-8` | sing-box | not impl. | 548 | not impl. | not impl. | **549** | sing-box | 1.00x | within-noise |
| `shadowtls-strict-tls-raw-up-1` | ferrox | not impl. | 338 | not impl. | not impl. | **340** | sing-box | 0.99x | within-noise |
| `shadowtls-strict-tls-raw-up-1` | sing-box | not impl. | 299 | not impl. | not impl. | **323** | sing-box | 0.93x | within-noise |
| `shadowtls-tls-raw-down-1` | ferrox | not impl. | **488** | not impl. | not impl. | 441 | **ferrox copy** | **1.11x** | better |
| `shadowtls-tls-raw-down-1` | sing-box | not impl. | **486** | not impl. | not impl. | 461 | **ferrox copy** | **1.05x** | within-noise |
| `shadowtls-tls-raw-down-16` | ferrox | not impl. | **704** | not impl. | not impl. | 488 | **ferrox copy** | **1.44x** | better |
| `shadowtls-tls-raw-down-16` | sing-box | not impl. | **565** | not impl. | not impl. | 505 | **ferrox copy** | **1.12x** | within-noise |
| `shadowtls-tls-raw-down-64` | ferrox | not impl. | **657** | not impl. | not impl. | failed | **ferrox copy** | — | unproven |
| `shadowtls-tls-raw-down-64` | sing-box | not impl. | **374** | not impl. | not impl. | 343 | **ferrox copy** | **1.09x** | better |
| `shadowtls-tls-raw-down-8` | ferrox | not impl. | **951** | not impl. | not impl. | 681 | **ferrox copy** | **1.40x** | better |
| `shadowtls-tls-raw-down-8` | sing-box | not impl. | **859** | not impl. | not impl. | 762 | **ferrox copy** | **1.13x** | better |
| `shadowtls-tls-raw-duplex-8` | ferrox | not impl. | copy failed | not impl. | not impl. | **618** | sing-box | — | unproven |
| `shadowtls-tls-raw-duplex-8` | sing-box | not impl. | 609 | not impl. | not impl. | **617** | sing-box | 0.99x | within-noise |
| `shadowtls-tls-raw-idle-100` | ferrox | not impl. | 0 | not impl. | not impl. | 0 | — | — | unproven |
| `shadowtls-tls-raw-idle-100` | sing-box | not impl. | 0 | not impl. | not impl. | 0 | — | — | unproven |
| `shadowtls-tls-raw-tcp-latency-1` | ferrox | not impl. | **1** | not impl. | not impl. | 1 | **ferrox copy** | **1.02x** | unproven |
| `shadowtls-tls-raw-tcp-latency-1` | sing-box | not impl. | **1** | not impl. | not impl. | 1 | **ferrox copy** | **1.01x** | unproven |
| `shadowtls-tls-raw-up-1` | ferrox | not impl. | 404 | not impl. | not impl. | **432** | sing-box | 0.93x | within-noise |
| `shadowtls-tls-raw-up-1` | sing-box | not impl. | 384 | not impl. | not impl. | **400** | sing-box | 0.96x | within-noise |
| `shadowtls-v1-tls-raw-down-1` | ferrox | not impl. | **1422** | not impl. | not impl. | 1108 | **ferrox copy** | **1.28x** | better |
| `shadowtls-v1-tls-raw-down-1` | sing-box | not impl. | 1475 | not impl. | not impl. | **2485** | sing-box | 0.59x | worse |
| `shadowtls-v1-tls-raw-down-16` | ferrox | not impl. | 720 | not impl. | not impl. | **1120** | sing-box | 0.64x | worse |
| `shadowtls-v1-tls-raw-down-16` | sing-box | not impl. | 1067 | not impl. | not impl. | **1605** | sing-box | 0.67x | worse |
| `shadowtls-v1-tls-raw-down-64` | ferrox | not impl. | 610 | not impl. | not impl. | **713** | sing-box | 0.85x | within-noise |
| `shadowtls-v1-tls-raw-down-64` | sing-box | not impl. | 487 | not impl. | not impl. | **603** | sing-box | 0.81x | worse |
| `shadowtls-v1-tls-raw-down-8` | ferrox | not impl. | 1226 | not impl. | not impl. | **1709** | sing-box | 0.72x | unproven |
| `shadowtls-v1-tls-raw-down-8` | sing-box | not impl. | 1548 | not impl. | not impl. | **2091** | sing-box | 0.74x | unproven |
| `shadowtls-v1-tls-raw-duplex-8` | ferrox | not impl. | 2123 | not impl. | not impl. | **2386** | sing-box | 0.89x | within-noise |
| `shadowtls-v1-tls-raw-duplex-8` | sing-box | not impl. | 2233 | not impl. | not impl. | **2868** | sing-box | 0.78x | unproven |
| `shadowtls-v1-tls-raw-idle-100` | ferrox | not impl. | 0 | not impl. | not impl. | 0 | — | — | unproven |
| `shadowtls-v1-tls-raw-idle-100` | sing-box | not impl. | 0 | not impl. | not impl. | 0 | — | — | unproven |
| `shadowtls-v1-tls-raw-tcp-latency-1` | ferrox | not impl. | 0 | not impl. | not impl. | **0** | sing-box | 0.90x | unproven |
| `shadowtls-v1-tls-raw-tcp-latency-1` | sing-box | not impl. | 0 | not impl. | not impl. | **1** | sing-box | 0.77x | unproven |
| `shadowtls-v1-tls-raw-up-1` | ferrox | not impl. | **1847** | not impl. | not impl. | 1629 | **ferrox copy** | **1.13x** | within-noise |
| `shadowtls-v1-tls-raw-up-1` | sing-box | not impl. | 1280 | not impl. | not impl. | **1463** | sing-box | 0.88x | within-noise |
| `shadowtls-v2-tls-raw-down-1` | ferrox | not impl. | **1050** | not impl. | not impl. | 946 | **ferrox copy** | **1.11x** | better |
| `shadowtls-v2-tls-raw-down-1` | sing-box | not impl. | 1022 | not impl. | not impl. | **1025** | sing-box | 1.00x | within-noise |
| `shadowtls-v2-tls-raw-down-16` | ferrox | not impl. | **1533** | not impl. | not impl. | 1145 | **ferrox copy** | **1.34x** | better |
| `shadowtls-v2-tls-raw-down-16` | sing-box | not impl. | **1568** | not impl. | not impl. | 1334 | **ferrox copy** | **1.18x** | within-noise |
| `shadowtls-v2-tls-raw-down-64` | ferrox | not impl. | **1231** | not impl. | not impl. | 917 | **ferrox copy** | **1.34x** | better |
| `shadowtls-v2-tls-raw-down-64` | sing-box | not impl. | **1169** | not impl. | not impl. | 1047 | **ferrox copy** | **1.12x** | better |
| `shadowtls-v2-tls-raw-down-8` | ferrox | not impl. | **1630** | not impl. | not impl. | 1213 | **ferrox copy** | **1.34x** | better |
| `shadowtls-v2-tls-raw-down-8` | sing-box | not impl. | **1829** | not impl. | not impl. | 1454 | **ferrox copy** | **1.26x** | better |
| `shadowtls-v2-tls-raw-duplex-8` | ferrox | not impl. | **823** | not impl. | not impl. | 681 | **ferrox copy** | **1.21x** | better |
| `shadowtls-v2-tls-raw-duplex-8` | sing-box | not impl. | **793** | not impl. | not impl. | 756 | **ferrox copy** | **1.05x** | within-noise |
| `shadowtls-v2-tls-raw-idle-100` | ferrox | not impl. | 0 | not impl. | not impl. | 0 | — | — | unproven |
| `shadowtls-v2-tls-raw-idle-100` | sing-box | not impl. | 0 | not impl. | not impl. | 0 | — | — | unproven |
| `shadowtls-v2-tls-raw-tcp-latency-1` | ferrox | not impl. | **1** | not impl. | not impl. | 1 | **ferrox copy** | **1.01x** | unproven |
| `shadowtls-v2-tls-raw-tcp-latency-1` | sing-box | not impl. | 1 | not impl. | not impl. | **1** | sing-box | 0.96x | unproven |
| `shadowtls-v2-tls-raw-up-1` | ferrox | not impl. | **1649** | not impl. | not impl. | 1412 | **ferrox copy** | **1.17x** | within-noise |
| `shadowtls-v2-tls-raw-up-1` | sing-box | not impl. | **972** | not impl. | not impl. | 967 | **ferrox copy** | **1.01x** | within-noise |
| `snell-obfs-http-raw-down-8` | ferrox | not impl. | **584** | not impl. | not impl. | 348 | **ferrox copy** | **1.68x** | better |
| `snell-obfs-http-raw-down-8` | sing-box | not impl. | **421** | not impl. | not impl. | 409 | **ferrox copy** | **1.03x** | within-noise |
| `snell-raw-down-8` | ferrox | not impl. | **582** | not impl. | not impl. | 367 | **ferrox copy** | **1.59x** | better |
| `snell-raw-down-8` | sing-box | not impl. | **612** | not impl. | not impl. | 467 | **ferrox copy** | **1.31x** | better |
| `snell-raw-duplex-8` | ferrox | not impl. | **815** | not impl. | not impl. | 425 | **ferrox copy** | **1.92x** | better |
| `snell-raw-duplex-8` | sing-box | not impl. | **541** | not impl. | not impl. | 487 | **ferrox copy** | **1.11x** | better |
| `snell-raw-up-1` | ferrox | not impl. | **441** | not impl. | not impl. | 424 | **ferrox copy** | **1.04x** | within-noise |
| `snell-raw-up-1` | sing-box | not impl. | **378** | not impl. | not impl. | 372 | **ferrox copy** | **1.02x** | within-noise |
| `snell-v6-raw-down-8` | ferrox | not impl. | **461** | not impl. | not impl. | 288 | **ferrox copy** | **1.60x** | better |
| `snell-v6-raw-down-8` | sing-box | not impl. | **348** | not impl. | not impl. | 253 | **ferrox copy** | **1.38x** | better |
| `socks-raw-down-8` | xray-core | **3071** | 2582 | 2409 | 3006 | 2883 | xray-core | 0.84x | worse |
| `socks-raw-down-8` | ferrox | 3109 | 4091 | 2577 | **4142** | 4000 | zeronet | 0.99x | worse |
| `trojan-grpc-down-8` | xray-core | 433 | **841** | 815 | 626 | 266 | **ferrox copy** | **1.03x** | better |
| `trojan-grpc-down-8` | ferrox | 106 | **987** | 632 | 443 | 77 | **ferrox copy** | **1.56x** | better |
| `trojan-grpc-duplex-8` | xray-core | 761 | 1028 | 878 | **1121** | 381 | zeronet | 0.92x | better |
| `trojan-grpc-duplex-8` | ferrox | 774 | copy failed | 967 | **1376** | 249 | zeronet | — | unproven |
| `trojan-grpc-multi-down-8` | xray-core | 582 | 891 | **945** | 648 | 257 | xray-core-rust | 0.94x | better |
| `trojan-grpc-multi-down-8` | ferrox | 436 | **822** | 714 | 515 | 216 | **ferrox copy** | **1.15x** | better |
| `trojan-grpc-up-1` | xray-core | 476 | 627 | **681** | 316 | 300 | xray-core-rust | 0.92x | better |
| `trojan-grpc-up-1` | ferrox | 405 | **789** | 657 | 546 | 342 | **ferrox copy** | **1.20x** | better |
| `trojan-httpupgrade-down-8` | xray-core | 516 | 927 | 751 | 634 | **1632** | sing-box | 0.57x | worse |
| `trojan-httpupgrade-down-8` | ferrox | 281 | **1954** | 1274 | 324 | 1488 | **ferrox copy** | **1.31x** | better |
| `trojan-httpupgrade-ed-down-8` | xray-core | 475 | **723** | failed | 661 | failed | **ferrox copy** | **1.09x** | better |
| `trojan-httpupgrade-ed-down-8` | ferrox | 503 | **1965** | 1350 | 326 | failed | **ferrox copy** | **1.46x** | better |
| `trojan-hysteria-down-8` | xray-core | **125** | 85 | failed | not impl. | not impl. | xray-core | 0.68x | worse |
| `trojan-hysteria-down-8` | ferrox | 21 | **102** | failed | not impl. | not impl. | **ferrox copy** | **4.76x** | better |
| `trojan-kcp-down-8` | xray-core | 24 | **28** | 17 | not impl. | not impl. | **ferrox copy** | **1.17x** | better |
| `trojan-kcp-down-8` | ferrox | **56** | copy failed | failed | not impl. | not impl. | xray-core | — | unproven |
| `trojan-raw-down-64` | xray-core | 707 | **1088** | 1067 | 827 | 951 | **ferrox copy** | **1.02x** | better |
| `trojan-raw-down-64` | ferrox | 729 | **1264** | 1044 | 873 | 1174 | **ferrox copy** | **1.08x** | better |
| `trojan-raw-down-8` | xray-core | 723 | **2277** | 1927 | 776 | 2053 | **ferrox copy** | **1.11x** | better |
| `trojan-raw-down-8` | ferrox | 656 | **2007** | 1716 | 694 | 1882 | **ferrox copy** | **1.07x** | better |
| `trojan-raw-duplex-8` | xray-core | 1038 | **1932** | 1467 | 1505 | 1726 | **ferrox copy** | **1.12x** | better |
| `trojan-raw-duplex-8` | ferrox | 624 | **1688** | 1332 | 1402 | 1356 | **ferrox copy** | **1.20x** | better |
| `trojan-raw-idle-100` | xray-core | 0 | 0 | 0 | 0 | 0 | — | — | unproven |
| `trojan-raw-idle-100` | ferrox | failed | copy failed | failed | failed | failed | — | — | unproven |
| `trojan-raw-mux-down-8` | xray-core | 254 | **1482** | 351 | not impl. | not impl. | **ferrox copy** | **4.22x** | better |
| `trojan-raw-mux-down-8` | ferrox | 230 | **1039** | 341 | not impl. | not impl. | **ferrox copy** | **3.04x** | better |
| `trojan-raw-mux-duplex-8` | xray-core | 811 | **2182** | 1193 | not impl. | not impl. | **ferrox copy** | **1.83x** | better |
| `trojan-raw-mux-duplex-8` | ferrox | 432 | 1106 | **1158** | not impl. | not impl. | xray-core-rust | 0.96x | better |
| `trojan-raw-mux-udp-8` | xray-core | 75 | **83** | failed | not impl. | not impl. | **ferrox copy** | **1.10x** | better |
| `trojan-raw-mux-udp-8` | ferrox | 71 | **74** | failed | not impl. | not impl. | **ferrox copy** | **1.04x** | within-noise |
| `trojan-raw-mux-up-1` | xray-core | 797 | **2155** | 1940 | not impl. | not impl. | **ferrox copy** | **1.11x** | better |
| `trojan-raw-mux-up-1` | ferrox | 369 | **2230** | 1537 | not impl. | not impl. | **ferrox copy** | **1.45x** | better |
| `trojan-raw-tcp-latency-1` | xray-core | 0 | **1** | 0 | 1 | 0 | **ferrox copy** | **1.00x** | unproven |
| `trojan-raw-tcp-latency-1` | ferrox | 1 | 1 | 1 | **1** | 1 | zeronet | 0.95x | unproven |
| `trojan-raw-udp-8` | xray-core | **70** | 69 | failed | 5 | 69 | xray-core | 0.98x | within-noise |
| `trojan-raw-udp-8` | ferrox | 13 | **13** | failed | 5 | 12 | **ferrox copy** | **1.00x** | within-noise |
| `trojan-raw-up-1` | xray-core | 491 | **1592** | 1342 | 789 | 1341 | **ferrox copy** | **1.19x** | better |
| `trojan-raw-up-1` | ferrox | 656 | 1318 | 1394 | 1449 | **1634** | sing-box | 0.81x | worse |
| `trojan-reality-raw-down-8` | xray-core | 273 | **357** | 298 | 221 | 354 | **ferrox copy** | **1.01x** | better |
| `trojan-reality-raw-down-8` | ferrox | 279 | **1149** | 403 | 253 | 495 | **ferrox copy** | **2.32x** | better |
| `trojan-tls-grpc-down-8` | xray-core | 314 | **533** | 479 | 438 | 217 | **ferrox copy** | **1.11x** | better |
| `trojan-tls-grpc-down-8` | ferrox | 54 | **782** | 584 | 384 | 65 | **ferrox copy** | **1.34x** | better |
| `trojan-tls-grpc-duplex-8` | xray-core | 648 | copy failed | 750 | **880** | 316 | zeronet | — | unproven |
| `trojan-tls-grpc-duplex-8` | ferrox | 604 | copy failed | 866 | **983** | 154 | zeronet | — | unproven |
| `trojan-tls-grpc-multi-down-8` | xray-core | 489 | copy failed | **705** | 540 | 242 | xray-core-rust | — | unproven |
| `trojan-tls-grpc-multi-down-8` | ferrox | 429 | **779** | 630 | 472 | 129 | **ferrox copy** | **1.24x** | better |
| `trojan-tls-grpc-up-1` | xray-core | 756 | copy failed | **1450** | 501 | 456 | xray-core-rust | — | unproven |
| `trojan-tls-grpc-up-1` | ferrox | 457 | copy failed | **1079** | 697 | 397 | xray-core-rust | — | unproven |
| `trojan-tls-httpupgrade-down-8` | xray-core | 284 | 360 | 314 | 334 | **368** | sing-box | 0.98x | better |
| `trojan-tls-httpupgrade-down-8` | ferrox | 260 | **1061** | 456 | 360 | 454 | **ferrox copy** | **2.33x** | better |
| `trojan-tls-httpupgrade-ed-down-8` | xray-core | 479 | **733** | 675 | 529 | failed | **ferrox copy** | **1.09x** | better |
| `trojan-tls-httpupgrade-ed-down-8` | ferrox | 423 | **1458** | 967 | 505 | failed | **ferrox copy** | **1.51x** | better |
| `trojan-tls-raw-down-8` | xray-core | 374 | 498 | 492 | 415 | **533** | sing-box | 0.93x | worse |
| `trojan-tls-raw-down-8` | ferrox | 385 | **1304** | 821 | 621 | 737 | **ferrox copy** | **1.59x** | better |
| `trojan-tls-raw-duplex-8` | xray-core | 464 | **626** | 458 | 602 | 507 | **ferrox copy** | **1.04x** | better |
| `trojan-tls-raw-duplex-8` | ferrox | 473 | **1165** | 632 | 991 | 616 | **ferrox copy** | **1.18x** | better |
| `trojan-tls-raw-up-1` | xray-core | 346 | **752** | 484 | 595 | 531 | **ferrox copy** | **1.26x** | better |
| `trojan-tls-raw-up-1` | ferrox | 465 | 691 | 591 | **779** | 530 | zeronet | 0.89x | worse |
| `trojan-tls-ws-down-8` | xray-core | 272 | 334 | 417 | **477** | 356 | zeronet | 0.70x | worse |
| `trojan-tls-ws-down-8` | ferrox | 362 | **1387** | 13 | 881 | 723 | **ferrox copy** | **1.57x** | better |
| `trojan-tls-ws-duplex-8` | xray-core | 277 | 382 | 317 | **402** | 327 | zeronet | 0.95x | better |
| `trojan-tls-ws-duplex-8` | ferrox | 319 | **1206** | 13 | 778 | 557 | **ferrox copy** | **1.55x** | better |
| `trojan-tls-ws-ed-down-8` | xray-core | 342 | 452 | 504 | **607** | 485 | zeronet | 0.74x | worse |
| `trojan-tls-ws-ed-down-8` | ferrox | 450 | **1792** | 13 | 1120 | 903 | **ferrox copy** | **1.60x** | better |
| `trojan-tls-ws-up-1` | xray-core | 198 | **506** | 330 | 402 | 451 | **ferrox copy** | **1.12x** | better |
| `trojan-tls-ws-up-1` | ferrox | 156 | **704** | 434 | 672 | 420 | **ferrox copy** | **1.05x** | better |
| `trojan-tls-xhttp-h1-down-8` | xray-core | **209** | 155 | 132 | 161 | not impl. | xray-core | 0.74x | worse |
| `trojan-tls-xhttp-h1-down-8` | ferrox | 286 | **817** | failed | 452 | not impl. | **ferrox copy** | **1.81x** | better |
| `trojan-tls-xhttp-h2-down-8` | xray-core | 190 | 180 | **201** | 158 | not impl. | xray-core-rust | 0.90x | within-noise |
| `trojan-tls-xhttp-h2-down-8` | ferrox | 151 | **539** | 488 | 380 | not impl. | **ferrox copy** | **1.11x** | better |
| `trojan-tls-xhttp-h3-down-8` | xray-core | **82** | 43 | 40 | failed | not impl. | xray-core | 0.52x | worse |
| `trojan-tls-xhttp-h3-down-8` | ferrox | **84** | 41 | 39 | failed | not impl. | xray-core | 0.49x | worse |
| `trojan-ws-down-8` | xray-core | 404 | 796 | 787 | **1236** | 802 | zeronet | 0.64x | worse |
| `trojan-ws-down-8` | ferrox | 254 | **1256** | 862 | 1170 | 1001 | **ferrox copy** | **1.07x** | better |
| `trojan-ws-duplex-8` | xray-core | 445 | 716 | 606 | **967** | 745 | zeronet | 0.74x | worse |
| `trojan-ws-duplex-8` | ferrox | 442 | **1071** | 574 | 770 | 660 | **ferrox copy** | **1.39x** | better |
| `trojan-ws-ed-down-8` | xray-core | 418 | 788 | 833 | **1378** | 889 | zeronet | 0.57x | worse |
| `trojan-ws-ed-down-8` | ferrox | 395 | **1298** | 977 | 1124 | 958 | **ferrox copy** | **1.15x** | better |
| `trojan-ws-up-1` | xray-core | 393 | 922 | 626 | **1041** | 1037 | zeronet | 0.89x | worse |
| `trojan-ws-up-1` | ferrox | 365 | 733 | 808 | 1207 | **1296** | sing-box | 0.57x | worse |
| `trojan-xhttp-down-8` | xray-core | **391** | 347 | 345 | 328 | not impl. | xray-core | 0.89x | worse |
| `trojan-xhttp-down-8` | ferrox | 499 | **1503** | 1301 | 742 | not impl. | **ferrox copy** | **1.15x** | better |
| `trojan-xhttp-packets-down-8` | xray-core | **424** | 389 | 399 | 354 | not impl. | xray-core | 0.92x | within-noise |
| `trojan-xhttp-packets-down-8` | ferrox | 523 | **1616** | 1221 | 693 | not impl. | **ferrox copy** | **1.32x** | better |
| `trojan-xhttp-streamone-down-8` | xray-core | **233** | 188 | failed | 192 | not impl. | xray-core | 0.81x | worse |
| `trojan-xhttp-streamone-down-8` | ferrox | 296 | **1303** | 481 | 596 | not impl. | **ferrox copy** | **2.19x** | better |
| `trojan-xhttp-streamup-down-8` | xray-core | **225** | 188 | failed | 187 | not impl. | xray-core | 0.83x | worse |
| `trojan-xhttp-streamup-down-8` | ferrox | failed | **1181** | failed | failed | not impl. | **ferrox copy** | — | unproven |
| `tuic-raw-down-8` | ferrox | not impl. | 10 | 30 | 42 | **46** | sing-box | 0.22x | worse |
| `tuic-raw-down-8` | sing-box | not impl. | 17 | 42 | 47 | **82** | sing-box | 0.21x | worse |
| `tuic-raw-duplex-8` | ferrox | not impl. | 19 | 58 | 54 | **69** | sing-box | 0.27x | worse |
| `tuic-raw-duplex-8` | sing-box | not impl. | 57 | 122 | 135 | **200** | sing-box | 0.29x | worse |
| `tuic-raw-udp-8` | ferrox | not impl. | 12 | failed | failed | **29** | sing-box | 0.39x | worse |
| `tuic-raw-udp-8` | sing-box | not impl. | 13 | failed | 10 | **34** | sing-box | 0.38x | worse |
| `tuic-raw-up-1` | ferrox | not impl. | 11 | 15 | 16 | **19** | sing-box | 0.61x | worse |
| `tuic-raw-up-1` | sing-box | not impl. | 55 | 139 | **153** | 114 | zeronet | 0.36x | worse |
| `vless-encryption-raw-down-8` | xray-core | 172 | **527** · 507 | 472 | 289 | not impl. | **ferrox copy** | **1.12x** | better |
| `vless-encryption-raw-down-8` | ferrox | 72 | 544 · **599** | 381 | 176 | not impl. | **ferrox splice** | **1.57x** | better |
| `vless-encryption-reality-raw-down-8` | xray-core | 142 | **268** · 255 | 169 | 156 | not impl. | **ferrox copy** | **1.59x** | better |
| `vless-encryption-reality-raw-down-8` | ferrox | 63 | **292** · 278 | 147 | 102 | not impl. | **ferrox copy** | **1.99x** | better |
| `vless-encryption-tls-raw-down-8` | xray-core | 136 | **270** · 268 | 195 | 184 | not impl. | **ferrox copy** | **1.39x** | better |
| `vless-encryption-tls-raw-down-8` | ferrox | 63 | 265 · **286** | 156 | 120 | not impl. | **ferrox splice** | **1.83x** | better |
| `vless-grpc-bulk-down-1` | xray-core | 106 | 277 · 279 | 307 | **386** | 86 | zeronet | 0.72x | worse |
| `vless-grpc-bulk-down-1` | ferrox | 111 | 411 · 401 | 299 | **482** | 113 | zeronet | 0.85x | worse |
| `vless-grpc-down-8` | xray-core | 123 | 430 · **452** | 411 | 384 | 115 | **ferrox splice** | **1.10x** | better |
| `vless-grpc-down-8` | ferrox | 40 | **702** · 698 | 431 | 385 | 43 | **ferrox copy** | **1.63x** | better |
| `vless-grpc-duplex-8` | xray-core | 416 | 562 · 565 | **682** | 615 | 271 | xray-core-rust | 0.83x | worse |
| `vless-grpc-duplex-8` | ferrox | 494 | copy failed · splice failed | 683 | **755** | 120 | zeronet | — | unproven |
| `vless-grpc-multi-down-8` | xray-core | 159 | 425 · **428** | 374 | 404 | 100 | **ferrox splice** | **1.06x** | better |
| `vless-grpc-multi-down-8` | ferrox | 103 | **710** · 654 | 423 | 411 | 34 | **ferrox copy** | **1.68x** | better |
| `vless-grpc-up-1` | xray-core | 354 | 112 · 93 | **789** | 299 | 394 | xray-core-rust | 0.14x | worse |
| `vless-grpc-up-1` | ferrox | 449 | 1024 · **1027** | 826 | 682 | 383 | **ferrox splice** | **1.24x** | better |
| `vless-httpupgrade-down-8` | xray-core | 185 | 503 · 501 | 548 | 522 | **1174** | sing-box | 0.43x | worse |
| `vless-httpupgrade-down-8` | ferrox | 192 | 2254 · **2338** | 1264 | 789 | 2317 | **ferrox splice** | **1.01x** | better |
| `vless-httpupgrade-duplex-8` | xray-core | 624 | 652 · 625 | 480 | 719 | **850** | sing-box | 0.77x | worse |
| `vless-httpupgrade-duplex-8` | ferrox | 611 | 1773 · 1934 | 1187 | **1967** | 1833 | zeronet | 0.98x | better |
| `vless-httpupgrade-ed-down-8` | xray-core | 178 | **511** · 502 | failed | 501 | failed | **ferrox copy** | **1.02x** | better |
| `vless-httpupgrade-ed-down-8` | ferrox | 192 | **2417** · 2397 | 1100 | 769 | failed | **ferrox copy** | **2.20x** | better |
| `vless-httpupgrade-up-1` | xray-core | 383 | **551** · 512 | 370 | 521 | 534 | **ferrox copy** | **1.03x** | better |
| `vless-httpupgrade-up-1` | ferrox | 541 | 1340 · **1396** | 864 | 1047 | 1339 | **ferrox splice** | **1.04x** | better |
| `vless-hysteria-down-8` | xray-core | 103 | 112 · **114** | failed | not impl. | not impl. | **ferrox splice** | **1.11x** | better |
| `vless-hysteria-down-8` | ferrox | 27 | 131 · **131** | failed | not impl. | not impl. | **ferrox splice** | **4.79x** | better |
| `vless-hysteria-duplex-8` | xray-core | **228** | 89 · 98 | failed | not impl. | not impl. | xray-core | 0.43x | worse |
| `vless-hysteria-duplex-8` | ferrox | 35 | 46 · **48** | failed | not impl. | not impl. | **ferrox splice** | **1.35x** | better |
| `vless-hysteria-up-1` | xray-core | **30** | 3 · 3 | failed | not impl. | not impl. | xray-core | 0.12x | worse |
| `vless-hysteria-up-1` | ferrox | **79** | 46 · 50 | failed | not impl. | not impl. | xray-core | 0.63x | worse |
| `vless-kcp-down-8` | xray-core | 21 | 30 · **30** | 19 | not impl. | not impl. | **ferrox splice** | **1.44x** | better |
| `vless-kcp-down-8` | ferrox | 49 | **100** · splice failed | failed | not impl. | not impl. | **ferrox copy** | **2.03x** | unproven |
| `vless-kcp-duplex-8` | xray-core | **58** | copy failed · splice failed | failed | not impl. | not impl. | xray-core | — | unproven |
| `vless-kcp-duplex-8` | ferrox | failed | copy failed · splice failed | failed | not impl. | not impl. | — | — | unproven |
| `vless-kcp-up-1` | xray-core | 5 | 18 · **18** | failed | not impl. | not impl. | **ferrox splice** | **3.77x** | better |
| `vless-kcp-up-1` | ferrox | **5** | copy failed · splice failed | failed | not impl. | not impl. | xray-core | — | unproven |
| `vless-raw-down-1` | xray-core | 201 | 902 · 919 | 372 | 563 | **1019** | sing-box | 0.90x | worse |
| `vless-raw-down-1` | ferrox | 203 | 1038 · 862 | 415 | 562 | **1682** | sing-box | 0.62x | better |
| `vless-raw-down-16` | xray-core | 208 | 850 · 837 | 618 | 584 | **1345** | sing-box | 0.63x | worse |
| `vless-raw-down-16` | ferrox | 194 | 562 · 521 | 606 | 578 | **1023** | sing-box | 0.55x | worse |
| `vless-raw-down-64` | xray-core | 386 | 445 · 446 | 945 | 998 | **1578** | sing-box | 0.28x | worse |
| `vless-raw-down-64` | ferrox | 388 | 219 · 276 | 1192 | 1020 | **1608** | sing-box | 0.17x | worse |
| `vless-raw-down-8` | xray-core | 215 | 1071 · 988 | 639 | 607 | **1396** | sing-box | 0.77x | worse |
| `vless-raw-down-8` | ferrox | 201 | 963 · **1013** | 720 | 574 | 952 | **ferrox splice** | **1.06x** | better |
| `vless-raw-duplex-16` | xray-core | 1327 | 908 · 974 | 1031 | 1557 | **1737** | sing-box | 0.56x | worse |
| `vless-raw-duplex-16` | ferrox | 996 | copy failed · splice failed | 901 | **1297** | 1035 | zeronet | — | unproven |
| `vless-raw-duplex-64` | xray-core | 1090 | 695 · 699 | 692 | 1051 | **1158** | sing-box | 0.60x | unproven |
| `vless-raw-duplex-64` | ferrox | 1153 | copy failed · splice failed | 827 | **1679** | 1508 | zeronet | — | unproven |
| `vless-raw-duplex-8` | xray-core | 1329 | 1257 · 1280 | 760 | 1183 | **1506** | sing-box | 0.85x | within-noise |
| `vless-raw-duplex-8` | ferrox | 837 | 1103 · splice failed | 643 | **1260** | 1196 | zeronet | 0.88x | unproven |
| `vless-raw-idle` | xray-core | 0 | 0 · 0 | 0 | 0 | 0 | — | — | unproven |
| `vless-raw-idle` | ferrox | 0 | 0 · 0 | 0 | 0 | 0 | — | — | unproven |
| `vless-raw-idle-100` | xray-core | 0 | 0 · 0 | 0 | 0 | 0 | — | — | unproven |
| `vless-raw-idle-100` | ferrox | failed | copy failed · splice failed | failed | failed | failed | — | — | unproven |
| `vless-raw-idle-1000` | xray-core | 0 | 0 · 0 | 0 | 0 | 0 | — | — | unproven |
| `vless-raw-idle-1000` | ferrox | failed | copy failed · splice failed | failed | failed | failed | — | — | unproven |
| `vless-raw-mixed-8` | xray-core | 1 | 20 · 24 | failed | 4 | **29** | sing-box | 0.84x | better |
| `vless-raw-mixed-8` | ferrox | 1 | 7 · 8 | failed | 1 | **8** | sing-box | 0.99x | better |
| `vless-raw-mux-down-8` | xray-core | 162 | 177 · 178 | **204** | failed | not impl. | xray-core-rust | 0.87x | worse |
| `vless-raw-mux-down-8` | ferrox | 154 | **848** · 795 | 223 | failed | not impl. | **ferrox copy** | **3.80x** | better |
| `vless-raw-mux-duplex-8` | xray-core | 346 | 324 · 324 | 344 | **572** | not impl. | zeronet | 0.57x | worse |
| `vless-raw-mux-duplex-8` | ferrox | 269 | **560** · 465 | 341 | failed | not impl. | **ferrox copy** | **1.64x** | better |
| `vless-raw-mux-mixed-8` | xray-core | 4 | **30** · 25 | failed | failed | not impl. | **ferrox copy** | **8.17x** | better |
| `vless-raw-mux-mixed-8` | ferrox | 3 | **18** · 16 | failed | failed | not impl. | **ferrox copy** | **5.08x** | better |
| `vless-raw-mux-udp-8` | xray-core | **33** | 32 · 32 | failed | 4 | not impl. | xray-core | 0.96x | within-noise |
| `vless-raw-mux-udp-8` | ferrox | **35** | 32 · 34 | failed | 3 | not impl. | xray-core | 0.96x | within-noise |
| `vless-raw-mux-up-1` | xray-core | 905 | 986 · **1103** | 307 | 831 | not impl. | **ferrox splice** | **1.22x** | within-noise |
| `vless-raw-mux-up-1` | ferrox | 634 | **889** · 875 | 222 | failed | not impl. | **ferrox copy** | **1.40x** | better |
| `vless-raw-reconnect-16` | xray-core | failed | 0 · splice failed | 0 | 0 | 0 | — | — | unproven |
| `vless-raw-reconnect-16` | ferrox | failed | copy failed · splice failed | failed | failed | failed | — | — | unproven |
| `vless-raw-routed-down-8` | xray-core | 216 | 1043 · 1061 | 648 | 604 | **1483** | sing-box | 0.72x | worse |
| `vless-raw-routed-down-8` | ferrox | 203 | 1082 · 1037 | 629 | 593 | **1371** | sing-box | 0.79x | better |
| `vless-raw-tcp-latency-1` | xray-core | **1** | 1 · 1 | 1 | 1 | 1 | xray-core | 0.95x | unproven |
| `vless-raw-tcp-latency-1` | ferrox | 1 | 1 · 1 | 1 | **1** | 1 | zeronet | 0.94x | unproven |
| `vless-raw-udp-8` | xray-core | 50 | 57 · **57** | failed | 8 | 49 | **ferrox splice** | **1.15x** | better |
| `vless-raw-udp-8` | ferrox | **45** | 22 · 27 | failed | 1 | 43 | xray-core | 0.59x | worse |
| `vless-raw-up-1` | xray-core | 816 | **837** · 804 | 676 | 737 | 751 | **ferrox copy** | **1.03x** | within-noise |
| `vless-raw-up-1` | ferrox | 1127 | 1463 · **1573** | 737 | 1379 | 1420 | **ferrox splice** | **1.11x** | better |
| `vless-reality-grpc-down-8` | xray-core | 118 | 364 · **367** | failed | 257 | 104 | **ferrox splice** | **1.43x** | better |
| `vless-reality-grpc-down-8` | ferrox | 46 | **575** · 498 | failed | 236 | 38 | **ferrox copy** | **2.43x** | better |
| `vless-reality-raw-down-8` | xray-core | 150 | 369 · 345 | 299 | 234 | **380** | sing-box | 0.97x | better |
| `vless-reality-raw-down-8` | ferrox | 157 | **1126** · 1093 | 458 | 268 | 527 | **ferrox copy** | **2.14x** | better |
| `vless-reality-raw-duplex-8` | xray-core | 792 | 847 · 857 | 671 | 555 | **860** | sing-box | 1.00x | within-noise |
| `vless-reality-raw-duplex-8` | ferrox | 774 | 1365 · **1600** | 1191 | 594 | 1133 | **ferrox splice** | **1.34x** | better |
| `vless-reality-raw-up-1` | xray-core | 497 | 695 · 710 | 429 | 312 | **713** | sing-box | 1.00x | worse |
| `vless-reality-raw-up-1` | ferrox | 968 | 1400 · **1483** | 1095 | 300 | 1382 | **ferrox splice** | **1.07x** | better |
| `vless-reality-xhttp-down-8` | xray-core | 124 | 189 · 189 | **193** | 133 | not impl. | xray-core-rust | 0.98x | better |
| `vless-reality-xhttp-down-8` | ferrox | 75 | 151 · 143 | **498** | 109 | not impl. | xray-core-rust | 0.30x | worse |
| `vless-tls-grpc-down-8` | xray-core | 140 | **480** · 472 | 354 | 349 | 159 | **ferrox copy** | **1.36x** | better |
| `vless-tls-grpc-down-8` | ferrox | 40 | **679** · 568 | 403 | 398 | 41 | **ferrox copy** | **1.68x** | better |
| `vless-tls-grpc-duplex-8` | xray-core | 424 | copy failed · splice failed | **618** | 551 | 220 | xray-core-rust | — | unproven |
| `vless-tls-grpc-duplex-8` | ferrox | 284 | copy failed · splice failed | 576 | **802** | 124 | zeronet | — | unproven |
| `vless-tls-grpc-multi-down-8` | xray-core | 147 | 237 · **345** | 312 | 314 | 95 | **ferrox splice** | **1.10x** | better |
| `vless-tls-grpc-multi-down-8` | ferrox | 90 | **514** · 481 | 344 | 341 | 32 | **ferrox copy** | **1.49x** | better |
| `vless-tls-grpc-up-1` | xray-core | 313 | copy failed · splice failed | **931** | 314 | 293 | xray-core-rust | — | unproven |
| `vless-tls-grpc-up-1` | ferrox | 341 | copy failed · splice failed | **644** | 525 | 278 | xray-core-rust | — | unproven |
| `vless-tls-httpupgrade-down-8` | xray-core | 145 | 333 · 323 | 272 | 289 | **348** | sing-box | 0.96x | worse |
| `vless-tls-httpupgrade-down-8` | ferrox | 143 | **850** · 834 | 501 | 437 | 445 | **ferrox copy** | **1.70x** | better |
| `vless-tls-httpupgrade-ed-down-8` | xray-core | 147 | 326 · **328** | 277 | 295 | failed | **ferrox splice** | **1.11x** | better |
| `vless-tls-httpupgrade-ed-down-8` | ferrox | 143 | 875 · **1049** | 442 | 465 | failed | **ferrox splice** | **2.26x** | better |
| `vless-tls-raw-down-64` | xray-core | 257 | 475 · 454 | 469 | 499 | **504** | sing-box | 0.94x | worse |
| `vless-tls-raw-down-64` | ferrox | 205 | 91 · 100 | 505 | 409 | **508** | sing-box | 0.20x | worse |
| `vless-tls-raw-down-8` | xray-core | 144 | 326 · 327 | 284 | 291 | **350** | sing-box | 0.94x | worse |
| `vless-tls-raw-down-8` | ferrox | 150 | **1063** · 1054 | 550 | 524 | 491 | **ferrox copy** | **1.93x** | better |
| `vless-tls-raw-duplex-16` | xray-core | 581 | 521 · 585 | 443 | 631 | **631** | sing-box | 0.93x | worse |
| `vless-tls-raw-duplex-16` | ferrox | 584 | 955 · **1265** | 699 | 1084 | 662 | **ferrox splice** | **1.17x** | worse |
| `vless-tls-raw-duplex-8` | xray-core | 354 | 430 · **443** | 268 | 373 | 379 | **ferrox splice** | **1.17x** | better |
| `vless-tls-raw-duplex-8` | ferrox | 448 | **1318** · 1180 | 662 | 1015 | 633 | **ferrox copy** | **1.30x** | better |
| `vless-tls-raw-up-1` | xray-core | 214 | 285 · 294 | 177 | **296** | 277 | zeronet | 0.99x | worse |
| `vless-tls-raw-up-1` | ferrox | 244 | 656 · 654 | 512 | **740** | 435 | zeronet | 0.89x | better |
| `vless-tls-ws-down-8` | xray-core | 140 | 337 · 336 | 307 | **383** | 312 | zeronet | 0.88x | worse |
| `vless-tls-ws-down-8` | ferrox | 160 | **982** · 947 | 402 | 713 | 558 | **ferrox copy** | **1.38x** | better |
| `vless-tls-ws-duplex-8` | xray-core | 248 | 474 · **487** | 288 | 411 | 406 | **ferrox splice** | **1.18x** | better |
| `vless-tls-ws-duplex-8` | ferrox | 474 | 1045 · 1031 | 571 | **1056** | 807 | zeronet | 0.99x | better |
| `vless-tls-ws-ed-down-8` | xray-core | 138 | 309 · 316 | 316 | **358** | 280 | zeronet | 0.88x | better |
| `vless-tls-ws-ed-down-8` | ferrox | 168 | 1199 · **1247** | 578 | 843 | 686 | **ferrox splice** | **1.48x** | better |
| `vless-tls-ws-up-1` | xray-core | 124 | 319 · 325 | 179 | 381 | **382** | sing-box | 0.85x | worse |
| `vless-tls-ws-up-1` | ferrox | 351 | **1078** · 1000 | 703 | 907 | 794 | **ferrox copy** | **1.19x** | better |
| `vless-tls-xhttp-h1-down-8` | xray-core | 153 | 230 · **238** | 208 | 227 | not impl. | **ferrox splice** | **1.05x** | better |
| `vless-tls-xhttp-h1-down-8` | ferrox | 171 | 708 · **776** | 563 | 533 | not impl. | **ferrox splice** | **1.38x** | better |
| `vless-tls-xhttp-h2-down-8` | xray-core | 147 | 277 · 286 | **315** | 233 | not impl. | xray-core-rust | 0.91x | better |
| `vless-tls-xhttp-h2-down-8` | ferrox | 131 | **850** · 811 | 698 | 467 | not impl. | **ferrox copy** | **1.22x** | better |
| `vless-tls-xhttp-h2-streamone-mux-down-8` | xray-core | 116 | 171 · 173 | **191** | 163 | not impl. | xray-core-rust | 0.91x | worse |
| `vless-tls-xhttp-h2-streamone-mux-down-8` | ferrox | 82 | 159 · 147 | **521** | 124 | not impl. | xray-core-rust | 0.31x | worse |
| `vless-tls-xhttp-h2-streamone-mux-duplex-8` | xray-core | 592 | 606 · 591 | 541 | **608** | not impl. | zeronet | 1.00x | within-noise |
| `vless-tls-xhttp-h2-streamone-mux-duplex-8` | ferrox | 501 | 683 · **959** | 670 | 740 | not impl. | **ferrox splice** | **1.30x** | better |
| `vless-tls-xhttp-h2-streamone-mux-up-1` | xray-core | **525** | 435 · 436 | 375 | 375 | not impl. | xray-core | 0.83x | worse |
| `vless-tls-xhttp-h2-streamone-mux-up-1` | ferrox | 295 | 1332 · **1666** | 283 | 983 | not impl. | **ferrox splice** | **1.69x** | better |
| `vless-tls-xhttp-h3-down-8` | xray-core | **88** | 72 · 67 | 66 | failed | not impl. | xray-core | 0.82x | worse |
| `vless-tls-xhttp-h3-down-8` | ferrox | **99** | 67 · 64 | 70 | failed | not impl. | xray-core | 0.68x | worse |
| `vless-vision-reality-bulk-down-1` | xray-core | 161 | **765** · 746 | 596 | 192 | 477 | **ferrox copy** | **1.28x** | better |
| `vless-vision-reality-bulk-down-1` | ferrox | 179 | 1241 · **1380** | 688 | 234 | 775 | **ferrox splice** | **1.78x** | better |
| `vless-vision-reality-edge-down-8` | ferrox | 189 | **1500** · 1453 | 1053 | 397 | 992 | **ferrox copy** | **1.42x** | better |
| `vless-vision-reality-firefox-down-8` | xray-core | 188 | 575 · 610 | **640** | 368 | failed | xray-core-rust | 0.95x | worse |
| `vless-vision-reality-firefox-down-8` | ferrox | 190 | **1700** · 1594 | 1021 | 388 | 923 | **ferrox copy** | **1.66x** | better |
| `vless-vision-reality-ios-down-8` | ferrox | 152 | 1076 · **1092** | 411 | 260 | 515 | **ferrox splice** | **2.12x** | better |
| `vless-vision-reality-random-down-8` | ferrox | 150 | **971** · 959 | 411 | failed | 510 | **ferrox copy** | **1.90x** | better |
| `vless-vision-reality-randomized-down-8` | xray-core | 142 | 310 · **355** | 269 | failed | 319 | **ferrox splice** | **1.11x** | unproven |
| `vless-vision-reality-randomized-down-8` | ferrox | 153 | **958** · 826 | 424 | failed | 488 | **ferrox copy** | **1.96x** | better |
| `vless-vision-reality-raw-down-8` | xray-core | 148 | 311 · 323 | 274 | 216 | **344** | sing-box | 0.94x | worse |
| `vless-vision-reality-raw-down-8` | ferrox | 150 | 942 · **1040** | 402 | 248 | 492 | **ferrox splice** | **2.11x** | better |
| `vless-vision-reality-safari-down-8` | xray-core | 186 | **786** · 556 | 597 | 369 | failed | **ferrox copy** | **1.32x** | better |
| `vless-vision-reality-safari-down-8` | ferrox | 191 | **1648** · 1598 | 1035 | 379 | 907 | **ferrox copy** | **1.59x** | better |
| `vless-vision-reality-udp-8` | xray-core | 35 | 41 · **42** | failed | failed | 35 | **ferrox splice** | **1.20x** | better |
| `vless-vision-reality-udp-8` | ferrox | 35 | 20 · 21 | failed | failed | **39** | sing-box | 0.52x | worse |
| `vless-vision-tls-raw-down-8` | xray-core | 146 | 318 · 309 | 285 | 301 | **343** | sing-box | 0.93x | worse |
| `vless-vision-tls-raw-down-8` | ferrox | 149 | **1022** · 997 | 411 | 486 | 514 | **ferrox copy** | **1.99x** | better |
| `vless-vision-tls-raw-duplex-8` | xray-core | 538 | 647 · **667** | 208 | 557 | 557 | **ferrox splice** | **1.20x** | better |
| `vless-vision-tls-raw-duplex-8` | ferrox | 647 | 1166 · 1091 | 452 | **1348** | 846 | zeronet | 0.87x | worse |
| `vless-vision-tls-raw-up-1` | xray-core | 573 | **773** · 707 | 136 | 691 | 717 | **ferrox copy** | **1.08x** | better |
| `vless-vision-tls-raw-up-1` | ferrox | 963 | **1558** · 1514 | 94 | 1487 | 1252 | **ferrox copy** | **1.05x** | better |
| `vless-ws-down-16` | xray-core | 155 | 613 · 610 | 503 | **705** | 548 | zeronet | 0.87x | worse |
| `vless-ws-down-16` | ferrox | 155 | 594 · 611 | 435 | **740** | 519 | zeronet | 0.83x | worse |
| `vless-ws-down-8` | xray-core | 134 | 464 · 478 | 364 | **581** | 396 | zeronet | 0.82x | worse |
| `vless-ws-down-8` | ferrox | 146 | 652 · **652** | 456 | 619 | 507 | **ferrox splice** | **1.05x** | better |
| `vless-ws-ed-down-8` | xray-core | 155 | 587 · 611 | 506 | **718** | 560 | zeronet | 0.85x | worse |
| `vless-ws-ed-down-8` | ferrox | 170 | 883 · 885 | 737 | **895** | 760 | zeronet | 0.99x | better |
| `vless-xhttp-down-8` | xray-core | 145 | 202 · 189 | 192 | **209** | not impl. | zeronet | 0.97x | better |
| `vless-xhttp-down-8` | ferrox | 159 | **1196** · 1136 | 679 | 586 | not impl. | **ferrox copy** | **1.76x** | better |
| `vless-xhttp-duplex-8` | xray-core | 571 | **572** · 566 | 376 | 376 | not impl. | **ferrox copy** | **1.00x** | within-noise |
| `vless-xhttp-duplex-8` | ferrox | 381 | 397 · 410 | 392 | **557** | not impl. | zeronet | 0.74x | worse |
| `vless-xhttp-packets-down-8` | xray-core | 137 | 181 · 179 | 168 | **187** | not impl. | zeronet | 0.97x | worse |
| `vless-xhttp-packets-down-8` | ferrox | 159 | 1086 · **1104** | 515 | 572 | not impl. | **ferrox splice** | **1.93x** | better |
| `vless-xhttp-streamone-down-8` | xray-core | 134 | **183** · 179 | failed | 177 | not impl. | **ferrox copy** | **1.03x** | better |
| `vless-xhttp-streamone-down-8` | ferrox | 159 | **1355** · 1310 | 562 | 610 | not impl. | **ferrox copy** | **2.22x** | better |
| `vless-xhttp-streamup-down-8` | xray-core | 136 | 179 · 179 | failed | **186** | not impl. | zeronet | 0.96x | better |
| `vless-xhttp-streamup-down-8` | ferrox | 154 | **1296** · 1225 | failed | 587 | not impl. | **ferrox copy** | **2.21x** | better |
| `vless-xhttp-up-1` | xray-core | **32** | 31 · 31 | 28 | 29 | not impl. | xray-core | 0.98x | within-noise |
| `vless-xhttp-up-1` | ferrox | 32 | 32 · **32** | 28 | 29 | not impl. | **ferrox splice** | **1.01x** | within-noise |
| `vmess-grpc-down-8` | xray-core | 315 | **530** | 506 | 342 | 234 | **ferrox copy** | **1.05x** | better |
| `vmess-grpc-down-8` | ferrox | 52 | 475 | **563** | 255 | 21 | xray-core-rust | 0.84x | better |
| `vmess-grpc-duplex-8` | xray-core | 340 | copy failed | **395** | 355 | 172 | xray-core-rust | — | unproven |
| `vmess-grpc-duplex-8` | ferrox | 70 | copy failed | **412** | 353 | 22 | xray-core-rust | — | unproven |
| `vmess-grpc-multi-down-8` | xray-core | 427 | 136 | **468** | 341 | 206 | xray-core-rust | 0.29x | worse |
| `vmess-grpc-multi-down-8` | ferrox | failed | **490** | 282 | 65 | 18 | **ferrox copy** | **1.74x** | unproven |
| `vmess-grpc-up-1` | xray-core | 232 | 24 | **570** | 193 | 208 | xray-core-rust | 0.04x | worse |
| `vmess-grpc-up-1` | ferrox | 237 | 20 | **428** | 218 | 162 | xray-core-rust | 0.05x | worse |
| `vmess-httpupgrade-down-8` | xray-core | 368 | **640** | 531 | 364 | 566 | **ferrox copy** | **1.13x** | better |
| `vmess-httpupgrade-down-8` | ferrox | 310 | **1243** | 518 | 306 | 531 | **ferrox copy** | **2.34x** | better |
| `vmess-httpupgrade-ed-down-8` | xray-core | 452 | **798** | failed | 418 | failed | **ferrox copy** | **1.76x** | better |
| `vmess-httpupgrade-ed-down-8` | ferrox | 475 | **1713** | 833 | 326 | failed | **ferrox copy** | **2.06x** | better |
| `vmess-hysteria-down-8` | xray-core | **100** | 77 | failed | not impl. | not impl. | xray-core | 0.77x | worse |
| `vmess-hysteria-down-8` | ferrox | 28 | **88** | failed | not impl. | not impl. | **ferrox copy** | **3.18x** | better |
| `vmess-kcp-down-8` | xray-core | 24 | **35** | 20 | not impl. | not impl. | **ferrox copy** | **1.45x** | better |
| `vmess-kcp-down-8` | ferrox | failed | copy failed | failed | not impl. | not impl. | — | — | unproven |
| `vmess-raw-down-64` | xray-core | 567 | **808** | 379 | 378 | 354 | **ferrox copy** | **1.43x** | better |
| `vmess-raw-down-64` | ferrox | 428 | **636** | 339 | 300 | 307 | **ferrox copy** | **1.49x** | better |
| `vmess-raw-down-8` | xray-core | 419 | **1010** | 325 | 276 | 378 | **ferrox copy** | **2.41x** | better |
| `vmess-raw-down-8` | ferrox | 468 | **1189** | 355 | 270 | 284 | **ferrox copy** | **2.54x** | better |
| `vmess-raw-duplex-8` | xray-core | 883 | **1217** | 531 | 501 | 521 | **ferrox copy** | **1.38x** | better |
| `vmess-raw-duplex-8` | ferrox | 888 | **1465** | 578 | 496 | 496 | **ferrox copy** | **1.65x** | better |
| `vmess-raw-idle-100` | xray-core | 0 | 0 | 0 | 0 | 0 | — | — | unproven |
| `vmess-raw-idle-100` | ferrox | 0 | 0 | 0 | 0 | 0 | — | — | unproven |
| `vmess-raw-mux-down-8` | xray-core | 238 | **860** | 320 | not impl. | not impl. | **ferrox copy** | **2.69x** | better |
| `vmess-raw-mux-down-8` | ferrox | 291 | **848** | failed | not impl. | not impl. | **ferrox copy** | **2.91x** | better |
| `vmess-raw-mux-duplex-8` | xray-core | 313 | **748** | 349 | not impl. | not impl. | **ferrox copy** | **2.14x** | better |
| `vmess-raw-mux-duplex-8` | ferrox | 297 | **406** | failed | not impl. | not impl. | **ferrox copy** | **1.37x** | better |
| `vmess-raw-mux-udp-8` | xray-core | **31** | 25 | failed | not impl. | not impl. | xray-core | 0.79x | worse |
| `vmess-raw-mux-udp-8` | ferrox | **27** | 26 | failed | not impl. | not impl. | xray-core | 0.98x | within-noise |
| `vmess-raw-mux-up-1` | xray-core | 642 | **677** | 335 | not impl. | not impl. | **ferrox copy** | **1.06x** | within-noise |
| `vmess-raw-mux-up-1` | ferrox | 430 | **769** | failed | not impl. | not impl. | **ferrox copy** | **1.79x** | better |
| `vmess-raw-tcp-latency-1` | xray-core | **1** | 1 | 0 | 1 | 1 | xray-core | 1.00x | unproven |
| `vmess-raw-tcp-latency-1` | ferrox | 1 | **1** | 1 | 1 | 1 | **ferrox copy** | **1.03x** | unproven |
| `vmess-raw-udp-8` | xray-core | 46 | **53** | failed | 6 | 48 | **ferrox copy** | **1.10x** | better |
| `vmess-raw-udp-8` | ferrox | 11 | **65** | failed | 5 | 53 | **ferrox copy** | **1.23x** | better |
| `vmess-raw-up-1` | xray-core | 588 | **750** | 372 | 227 | 461 | **ferrox copy** | **1.28x** | better |
| `vmess-raw-up-1` | ferrox | 609 | **1010** | 169 | 197 | 313 | **ferrox copy** | **1.66x** | better |
| `vmess-reality-raw-down-8` | xray-core | 424 | **652** | 568 | 316 | 648 | **ferrox copy** | **1.01x** | better |
| `vmess-reality-raw-down-8` | ferrox | 342 | **1455** | 690 | 294 | 702 | **ferrox copy** | **2.07x** | better |
| `vmess-tls-grpc-down-8` | xray-core | 270 | **469** | 406 | 300 | 219 | **ferrox copy** | **1.15x** | better |
| `vmess-tls-grpc-down-8` | ferrox | 54 | **517** | 459 | 279 | 17 | **ferrox copy** | **1.13x** | better |
| `vmess-tls-grpc-duplex-8` | xray-core | 381 | copy failed | **509** | 406 | 240 | xray-core-rust | — | unproven |
| `vmess-tls-grpc-duplex-8` | ferrox | 204 | copy failed | **529** | 375 | 29 | xray-core-rust | — | unproven |
| `vmess-tls-grpc-multi-down-8` | xray-core | 400 | 137 | **433** | 303 | 196 | xray-core-rust | 0.32x | worse |
| `vmess-tls-grpc-multi-down-8` | ferrox | failed | 384 | **485** | 270 | 15 | xray-core-rust | 0.79x | worse |
| `vmess-tls-grpc-up-1` | xray-core | 472 | 14 | **770** | 262 | 283 | xray-core-rust | 0.02x | worse |
| `vmess-tls-grpc-up-1` | ferrox | 295 | 20 | **484** | 277 | 220 | xray-core-rust | 0.04x | worse |
| `vmess-tls-httpupgrade-down-8` | xray-core | 401 | 643 | 565 | 382 | **644** | sing-box | 1.00x | better |
| `vmess-tls-httpupgrade-down-8` | ferrox | 343 | **1241** | 709 | 308 | 667 | **ferrox copy** | **1.75x** | better |
| `vmess-tls-httpupgrade-ed-down-8` | xray-core | 314 | **499** | 383 | 301 | failed | **ferrox copy** | **1.30x** | better |
| `vmess-tls-httpupgrade-ed-down-8` | ferrox | 334 | **1139** | 669 | 315 | failed | **ferrox copy** | **1.70x** | better |
| `vmess-tls-raw-down-8` | xray-core | 232 | **320** | 246 | 271 | 295 | **ferrox copy** | **1.08x** | better |
| `vmess-tls-raw-down-8` | ferrox | 245 | **839** | 304 | 271 | 336 | **ferrox copy** | **2.50x** | better |
| `vmess-tls-raw-duplex-8` | xray-core | 372 | **562** | 343 | 374 | 403 | **ferrox copy** | **1.39x** | better |
| `vmess-tls-raw-duplex-8` | ferrox | 354 | 367 | **448** | 398 | 425 | xray-core-rust | 0.82x | within-noise |
| `vmess-tls-raw-up-1` | xray-core | 421 | **721** | 417 | 249 | 520 | **ferrox copy** | **1.38x** | better |
| `vmess-tls-raw-up-1` | ferrox | 486 | **823** | 368 | 275 | 647 | **ferrox copy** | **1.27x** | better |
| `vmess-tls-ws-down-8` | xray-core | 163 | 181 | 142 | 180 | **208** | sing-box | 0.87x | worse |
| `vmess-tls-ws-down-8` | ferrox | 264 | **791** | 295 | 238 | 380 | **ferrox copy** | **2.08x** | better |
| `vmess-tls-ws-duplex-8` | xray-core | 450 | **578** | 392 | 432 | 547 | **ferrox copy** | **1.06x** | better |
| `vmess-tls-ws-duplex-8` | ferrox | 396 | **1094** | 579 | 428 | 523 | **ferrox copy** | **1.89x** | better |
| `vmess-tls-ws-ed-down-8` | xray-core | 370 | 435 | 406 | 340 | **574** | sing-box | 0.76x | worse |
| `vmess-tls-ws-ed-down-8` | ferrox | 337 | **1312** | 638 | 314 | 650 | **ferrox copy** | **2.02x** | better |
| `vmess-tls-ws-up-1` | xray-core | 286 | **694** | 344 | 245 | 485 | **ferrox copy** | **1.43x** | better |
| `vmess-tls-ws-up-1` | ferrox | 321 | **967** | 323 | 267 | 519 | **ferrox copy** | **1.86x** | better |
| `vmess-tls-xhttp-h1-down-8` | xray-core | 282 | **306** | 250 | 237 | not impl. | **ferrox copy** | **1.08x** | within-noise |
| `vmess-tls-xhttp-h1-down-8` | ferrox | 360 | copy failed | **533** | 356 | not impl. | xray-core-rust | — | unproven |
| `vmess-tls-xhttp-h2-down-8` | xray-core | 336 | 342 | **412** | 260 | not impl. | xray-core-rust | 0.83x | within-noise |
| `vmess-tls-xhttp-h2-down-8` | ferrox | 284 | **857** | 596 | 369 | not impl. | **ferrox copy** | **1.44x** | better |
| `vmess-tls-xhttp-h3-down-8` | xray-core | **166** | 119 | 147 | failed | not impl. | xray-core | 0.72x | worse |
| `vmess-tls-xhttp-h3-down-8` | ferrox | 163 | 95 | **166** | failed | not impl. | xray-core-rust | 0.57x | worse |
| `vmess-ws-down-8` | xray-core | 347 | **558** | 464 | 362 | 462 | **ferrox copy** | **1.20x** | better |
| `vmess-ws-down-8` | ferrox | 322 | **1426** | 570 | 294 | 558 | **ferrox copy** | **2.50x** | better |
| `vmess-ws-duplex-8` | xray-core | 379 | **586** | 373 | 428 | 421 | **ferrox copy** | **1.37x** | better |
| `vmess-ws-duplex-8` | ferrox | 333 | **1018** | 542 | 453 | 456 | **ferrox copy** | **1.88x** | better |
| `vmess-ws-ed-down-8` | xray-core | 411 | **705** | 586 | 387 | 618 | **ferrox copy** | **1.14x** | better |
| `vmess-ws-ed-down-8` | ferrox | 449 | **1656** | 829 | 316 | 688 | **ferrox copy** | **2.00x** | better |
| `vmess-ws-up-1` | xray-core | 231 | **660** | 305 | 247 | 416 | **ferrox copy** | **1.59x** | better |
| `vmess-ws-up-1` | ferrox | 276 | **857** | 222 | 266 | 490 | **ferrox copy** | **1.75x** | better |
| `vmess-xhttp-down-8` | xray-core | 409 | **503** | 477 | 340 | not impl. | **ferrox copy** | **1.05x** | better |
| `vmess-xhttp-down-8` | ferrox | 481 | **1360** | 902 | 414 | not impl. | **ferrox copy** | **1.51x** | better |
| `vmess-xhttp-packets-down-8` | xray-core | 300 | **342** | 290 | 264 | not impl. | **ferrox copy** | **1.14x** | better |
| `vmess-xhttp-packets-down-8` | ferrox | 382 | **1007** | 624 | 366 | not impl. | **ferrox copy** | **1.61x** | better |
| `vmess-xhttp-streamone-down-8` | xray-core | 275 | **330** | failed | 264 | not impl. | **ferrox copy** | **1.20x** | better |
| `vmess-xhttp-streamone-down-8` | ferrox | 387 | **1235** | 619 | 372 | not impl. | **ferrox copy** | **1.99x** | better |
| `vmess-xhttp-streamup-down-8` | xray-core | 299 | **331** | failed | 265 | not impl. | **ferrox copy** | **1.11x** | within-noise |
| `vmess-xhttp-streamup-down-8` | ferrox | failed | **1151** | failed | failed | not impl. | **ferrox copy** | — | unproven |
| `wireguard-raw-down-8` | xray-core | 113 | 134 | not impl. | not impl. | **144** | sing-box | 0.93x | worse |
| `wireguard-raw-down-8` | ferrox | 25 | 29 | not impl. | not impl. | **41** | sing-box | 0.71x | worse |
| `wireguard-raw-down-8` | sing-box | 146 | 148 | not impl. | not impl. | **157** | sing-box | 0.94x | worse |
| `wireguard-raw-duplex-8` | xray-core | 148 | 55 | not impl. | not impl. | **214** | sing-box | 0.26x | worse |
| `wireguard-raw-duplex-8` | ferrox | 50 | **139** | not impl. | not impl. | 51 | **ferrox copy** | **2.71x** | better |
| `wireguard-raw-duplex-8` | sing-box | 208 | 53 | not impl. | not impl. | **227** | sing-box | 0.23x | worse |
| `wireguard-raw-up-1` | xray-core | 157 | 22 | not impl. | not impl. | **215** | sing-box | 0.10x | worse |
| `wireguard-raw-up-1` | ferrox | 146 | 131 | not impl. | not impl. | **156** | sing-box | 0.84x | within-noise |
| `wireguard-raw-up-1` | sing-box | 206 | 68 | not impl. | not impl. | **228** | sing-box | 0.30x | worse |

## Ferrox against the reference, leg by leg

| test | ref | client vs best (ref server) | client vs best (ferrox server) | server (ref client) | server (ferrox client) | self-pair |
| ---- | ---- | ---- | ---- | ---- | ---- | ---- |
| `anytls-tls-raw-down-8` | sing-box | copy 0.57x **gap** | copy 0.54x **gap** | 0.94x | copy 0.88x **gap** | copy 0.51x **gap** |
| `anytls-tls-raw-duplex-8` | sing-box | copy 0.78x **gap** | copy 0.99x | 0.95x | copy 1.20x | copy 0.94x |
| `anytls-tls-raw-up-1` | sing-box | copy 1.16x | copy 1.73x | 0.96x | copy 1.44x | copy 1.66x |
| `http-raw-down-8` | xray-core | copy 0.65x **gap** | copy 0.86x **gap** | 1.01x | copy 1.42x | copy 14.72x |
| `hysteria-v1-down-8` | sing-box | copy 2.01x | copy failed | failed | copy failed | copy failed |
| `hysteria-v1-duplex-8` | sing-box | copy 1.89x | — | failed | copy 0.18x **gap** | copy 0.34x **gap** |
| `hysteria-v1-up-1` | sing-box | copy 0.20x **gap** | copy failed | failed | copy failed | copy failed |
| `masque-down-8` | xray-core | copy 0.29x **gap** | copy failed | 0.23x **gap** | copy failed | copy failed |
| `masque-h2-down-8` | xray-core | copy 0.71x **gap** | copy 0.07x **gap** | 1.03x | copy 0.10x **gap** | copy 0.07x **gap** |
| `shadowsocks-grpc-down-8` | xray-core | copy 1.00x | copy 0.72x **gap** | 0.02x **gap** | copy 0.64x **gap** | copy 1.19x |
| `shadowsocks-grpc-duplex-8` | xray-core | copy failed | copy failed | 0.04x **gap** | copy failed | copy failed |
| `shadowsocks-grpc-multi-down-8` | xray-core | copy 0.36x **gap** | copy failed | 0.01x **gap** | copy failed | copy failed |
| `shadowsocks-grpc-up-1` | xray-core | copy 0.04x **gap** | copy 0.04x **gap** | 0.78x **gap** | copy 0.96x | copy 0.04x **gap** |
| `shadowsocks-httpupgrade-down-8` | xray-core | copy 1.15x | copy 2.13x | 0.96x | copy 2.13x | copy 3.64x |
| `shadowsocks-httpupgrade-ed-down-8` | xray-core | copy 1.49x | copy 2.44x | 1.31x | copy 2.56x | copy 3.82x |
| `shadowsocks-hysteria-down-8` | xray-core | copy 0.61x **gap** | copy failed | 0.42x **gap** | copy failed | copy failed |
| `shadowsocks-kcp-down-8` | xray-core | copy 1.35x | copy failed | 2.40x | copy failed | copy failed |
| `shadowsocks-raw-down-8` | xray-core | copy 1.61x | copy 1.78x | 1.03x | copy 1.49x | copy 2.49x |
| `shadowsocks-raw-duplex-8` | xray-core | copy 0.94x | copy 0.98x | 0.87x **gap** | copy 0.91x | copy 0.85x **gap** |
| `shadowsocks-raw-idle-100` | xray-core | — | — | — | — | — |
| `shadowsocks-raw-mux-down-8` | xray-core | copy 2.76x | copy 2.17x | 1.19x | copy 0.69x **gap** | copy 2.57x |
| `shadowsocks-raw-mux-duplex-8` | xray-core | copy 2.13x | copy 1.29x | 0.82x **gap** | copy 0.49x **gap** | copy 1.05x |
| `shadowsocks-raw-mux-udp-8` | xray-core | copy 0.99x | copy 0.94x | 1.05x | copy 1.00x | copy 0.99x |
| `shadowsocks-raw-mux-up-1` | xray-core | copy 0.80x **gap** | copy 1.02x | 0.69x **gap** | copy 0.89x **gap** | copy 0.71x **gap** |
| `shadowsocks-raw-tcp-latency-1` | xray-core | copy 1.05x | copy 0.99x | 1.37x | copy 1.35x | copy 1.42x |
| `shadowsocks-raw-udp-8` | xray-core | copy 0.46x **gap** | copy 0.39x **gap** | 1.02x | copy 1.03x | copy 0.50x **gap** |
| `shadowsocks-raw-up-1` | xray-core | copy 1.18x | copy 1.32x | 0.86x **gap** | copy 1.04x | copy 1.23x |
| `shadowsocks-reality-raw-down-8` | xray-core | copy 0.97x | — | — | — | — |
| `shadowsocks-tls-grpc-down-8` | xray-core | copy 1.05x | copy 1.02x | failed | copy 1.21x | copy 1.76x |
| `shadowsocks-tls-grpc-duplex-8` | xray-core | copy failed | copy failed | failed | copy failed | copy failed |
| `shadowsocks-tls-grpc-multi-down-8` | xray-core | copy 0.42x **gap** | copy 1.11x | failed | copy 2.67x | copy 1.17x |
| `shadowsocks-tls-grpc-up-1` | xray-core | copy 0.05x **gap** | copy 1.29x | 0.77x **gap** | copy 21.35x | copy 0.99x |
| `shadowsocks-tls-httpupgrade-down-8` | xray-core | copy 1.18x | copy 2.42x | 1.19x | copy 2.24x | copy 2.97x |
| `shadowsocks-tls-httpupgrade-ed-down-8` | xray-core | copy 1.19x | copy 2.52x | 1.18x | copy 2.27x | copy 3.00x |
| `shadowsocks-tls-raw-down-8` | xray-core | copy 1.18x | copy 2.58x | 1.19x | copy 2.31x | copy 3.15x |
| `shadowsocks-tls-raw-duplex-8` | xray-core | copy 1.38x | copy 0.18x **gap** | 1.17x | copy 0.16x **gap** | copy 0.22x **gap** |
| `shadowsocks-tls-raw-up-1` | xray-core | copy 1.68x | copy 1.53x | 0.98x | copy 0.89x **gap** | copy 1.49x |
| `shadowsocks-tls-ws-down-8` | xray-core | copy 1.00x | copy 1.89x | 0.93x | copy 2.58x | copy 3.05x |
| `shadowsocks-tls-ws-duplex-8` | xray-core | copy 1.16x | copy failed | 1.01x | copy failed | copy failed |
| `shadowsocks-tls-ws-ed-down-8` | xray-core | copy 0.95x | copy 2.01x | 1.32x | copy 2.58x | copy 3.16x |
| `shadowsocks-tls-ws-up-1` | xray-core | copy 1.75x | copy 1.74x | 0.99x | copy 0.99x | copy 1.73x |
| `shadowsocks-tls-xhttp-h1-down-8` | xray-core | copy 0.98x | copy failed | failed | copy failed | copy failed |
| `shadowsocks-tls-xhttp-h2-down-8` | xray-core | copy 0.91x | copy 0.82x **gap** | 1.04x | copy 1.44x | copy 1.64x |
| `shadowsocks-tls-xhttp-h3-down-8` | xray-core | copy 0.83x **gap** | copy failed | 1.31x | copy failed | copy failed |
| `shadowsocks-ws-down-8` | xray-core | copy 1.14x | copy 1.94x | 0.90x **gap** | copy 1.95x | copy 3.29x |
| `shadowsocks-ws-duplex-8` | xray-core | copy 1.36x | copy failed | 0.90x | copy failed | copy failed |
| `shadowsocks-ws-ed-down-8` | xray-core | copy 1.08x | copy 1.78x | 1.17x | copy 1.84x | copy 3.04x |
| `shadowsocks-ws-up-1` | xray-core | copy 1.76x | copy 2.00x | 1.02x | copy 1.16x | copy 2.05x |
| `shadowsocks-xhttp-down-8` | xray-core | copy 0.85x **gap** | copy 1.62x | 1.40x | copy 3.57x | copy 3.04x |
| `shadowsocks-xhttp-packets-down-8` | xray-core | copy 0.82x **gap** | copy 1.60x | 1.22x | copy 3.38x | copy 2.77x |
| `shadowsocks-xhttp-streamone-down-8` | xray-core | copy 1.03x | copy 1.63x | 1.45x | copy 3.59x | copy 3.71x |
| `shadowsocks-xhttp-streamup-down-8` | xray-core | copy 0.90x **gap** | — | failed | copy 3.88x | copy 3.47x |
| `shadowsocks2022-grpc-down-8` | xray-core | copy 1.23x | copy 1.44x | failed | copy 0.63x **gap** | copy 0.77x **gap** |
| `shadowsocks2022-grpc-duplex-8` | xray-core | copy failed | copy failed | failed | copy failed | copy failed |
| `shadowsocks2022-grpc-multi-down-8` | xray-core | copy 1.32x | copy 1.45x | failed | copy 0.97x | copy 1.28x |
| `shadowsocks2022-grpc-up-1` | xray-core | copy 0.01x **gap** | copy 1.03x | 0.62x **gap** | copy 47.83x | copy 0.64x **gap** |
| `shadowsocks2022-httpupgrade-down-8` | xray-core | copy 0.97x | copy 1.36x | 1.13x | copy 1.59x | copy 1.54x |
| `shadowsocks2022-httpupgrade-ed-down-8` | xray-core | copy 2.15x | copy 4.42x | failed | copy 2.19x | — |
| `shadowsocks2022-hysteria-down-8` | xray-core | copy 0.51x **gap** | copy failed | 0.30x **gap** | copy failed | copy failed |
| `shadowsocks2022-kcp-down-8` | xray-core | copy 1.29x | copy failed | 2.77x | copy failed | copy failed |
| `shadowsocks2022-raw-down-8` | xray-core | copy 0.96x | copy 1.46x | 1.27x | copy 1.97x | copy 1.95x |
| `shadowsocks2022-raw-duplex-8` | xray-core | copy 1.34x | copy 1.12x | 1.06x | copy 1.03x | copy 1.44x |
| `shadowsocks2022-raw-idle-100` | xray-core | — | — | — | — | — |
| `shadowsocks2022-raw-mux-down-8` | xray-core | copy 0.84x **gap** | copy 1.13x | 0.89x **gap** | copy 1.28x | copy 1.08x |
| `shadowsocks2022-raw-mux-duplex-8` | xray-core | copy 0.71x **gap** | copy 1.19x | 0.56x **gap** | copy 1.09x | copy 0.78x **gap** |
| `shadowsocks2022-raw-mux-udp-8` | xray-core | copy 0.85x **gap** | copy 1.05x | 0.92x | copy 1.12x | copy 0.96x |
| `shadowsocks2022-raw-mux-up-1` | xray-core | copy 1.04x | copy 0.94x | 0.58x **gap** | copy 0.63x **gap** | copy 0.66x **gap** |
| `shadowsocks2022-raw-tcp-latency-1` | xray-core | copy 1.03x | copy 1.07x | 1.33x | copy 1.60x | copy 1.64x |
| `shadowsocks2022-raw-udp-8` | xray-core | copy 0.96x | copy 0.73x **gap** | 0.63x **gap** | copy 0.56x **gap** | copy 0.56x **gap** |
| `shadowsocks2022-raw-up-1` | xray-core | copy 0.84x **gap** | copy 0.94x | 1.11x | copy 1.16x | copy 1.46x |
| `shadowsocks2022-reality-raw-down-8` | xray-core | copy 0.94x | — | — | — | — |
| `shadowsocks2022-tls-grpc-down-8` | xray-core | copy 1.16x | copy 2.12x | failed | copy 0.69x **gap** | copy 0.80x **gap** |
| `shadowsocks2022-tls-grpc-duplex-8` | xray-core | copy failed | — | failed | — | copy 0.61x **gap** |
| `shadowsocks2022-tls-grpc-multi-down-8` | xray-core | copy 1.23x | copy 2.01x | failed | copy 1.19x | copy 1.46x |
| `shadowsocks2022-tls-grpc-up-1` | xray-core | copy 0.01x **gap** | copy 1.09x | 0.65x **gap** | copy 63.23x | copy 0.71x **gap** |
| `shadowsocks2022-tls-httpupgrade-down-8` | xray-core | copy 0.90x | copy 1.56x | 1.20x | copy 2.07x | copy 1.87x |
| `shadowsocks2022-tls-httpupgrade-ed-down-8` | xray-core | copy 1.91x | copy 6.45x | failed | copy 2.20x | — |
| `shadowsocks2022-tls-raw-down-8` | xray-core | copy 0.85x **gap** | copy 1.67x | 1.33x | copy 2.62x | copy 2.22x |
| `shadowsocks2022-tls-raw-duplex-8` | xray-core | copy 1.49x | copy 1.68x | 1.15x | copy 1.29x | copy 1.93x |
| `shadowsocks2022-tls-raw-up-1` | xray-core | copy 1.40x | copy 1.26x | 1.16x | copy 1.05x | copy 1.46x |
| `shadowsocks2022-tls-ws-down-8` | xray-core | copy 0.74x **gap** | copy 1.42x | 1.44x | copy 2.76x | copy 2.05x |
| `shadowsocks2022-tls-ws-duplex-8` | xray-core | copy 1.34x | copy 1.45x | 0.96x | copy 1.04x | copy 1.39x |
| `shadowsocks2022-tls-ws-ed-down-8` | xray-core | copy 0.79x **gap** | copy 1.28x | 1.48x | copy 2.40x | copy 1.89x |
| `shadowsocks2022-tls-ws-up-1` | xray-core | copy 2.91x | copy 1.80x | 1.32x | copy 0.83x **gap** | copy 2.40x |
| `shadowsocks2022-tls-xhttp-h1-down-8` | xray-core | copy 0.64x **gap** | copy failed | failed | copy failed | copy failed |
| `shadowsocks2022-tls-xhttp-h2-down-8` | xray-core | copy 0.87x **gap** | copy 1.50x | 1.16x | copy 2.01x | copy 1.75x |
| `shadowsocks2022-tls-xhttp-h3-down-8` | xray-core | copy 0.47x **gap** | copy failed | 0.85x **gap** | copy failed | copy failed |
| `shadowsocks2022-ws-down-8` | xray-core | copy 0.97x | copy 1.63x | 1.05x | copy 1.77x | copy 1.71x |
| `shadowsocks2022-ws-duplex-8` | xray-core | copy 1.71x | copy 1.95x | 1.54x | copy 1.54x | copy 3.01x |
| `shadowsocks2022-ws-ed-down-8` | xray-core | copy 0.94x | copy 1.74x | 1.24x | copy 2.30x | copy 2.17x |
| `shadowsocks2022-ws-up-1` | xray-core | copy 2.46x | copy 1.90x | 1.36x | copy 0.91x | copy 2.90x |
| `shadowsocks2022-xhttp-down-8` | xray-core | copy 0.68x **gap** | copy 1.69x | 1.66x | copy 4.11x | copy 2.79x |
| `shadowsocks2022-xhttp-packets-down-8` | xray-core | copy 0.67x **gap** | copy 1.79x | 1.47x | copy 3.91x | copy 2.62x |
| `shadowsocks2022-xhttp-streamone-down-8` | xray-core | copy 0.63x **gap** | copy 1.81x | 1.25x | copy 3.61x | copy 2.26x |
| `shadowsocks2022-xhttp-streamup-down-8` | xray-core | copy 0.70x **gap** | copy 2.23x | 1.34x | copy 4.27x | copy 2.98x |
| `shadowtls-detour-tls-raw-down-8` | sing-box | copy 1.13x | copy 1.48x | 0.92x | copy 1.21x | copy 1.37x |
| `shadowtls-detour-tls-raw-duplex-8` | sing-box | copy 1.01x | copy 1.28x | 1.00x | copy 1.27x | copy 1.28x |
| `shadowtls-detour-tls-raw-up-1` | sing-box | copy 0.97x | copy 1.04x | 1.07x | copy 1.15x | copy 1.11x |
| `shadowtls-sni-tls-raw-down-8` | sing-box | copy 1.19x | copy 1.53x | 0.96x | copy 1.24x | copy 1.47x |
| `shadowtls-sni-tls-raw-duplex-8` | sing-box | copy 1.01x | copy 1.19x | 1.02x | copy 1.21x | copy 1.22x |
| `shadowtls-sni-tls-raw-up-1` | sing-box | copy 0.92x | copy 0.98x | 1.05x | copy 1.12x | copy 1.03x |
| `shadowtls-strict-tls-raw-down-8` | sing-box | copy 1.10x | copy 1.45x | 0.90x | copy 1.19x | copy 1.31x |
| `shadowtls-strict-tls-raw-duplex-8` | sing-box | copy 1.00x | copy 1.58x | 0.99x | copy 1.56x | copy 1.56x |
| `shadowtls-strict-tls-raw-up-1` | sing-box | copy 0.93x | copy 0.99x | 1.06x | copy 1.13x | copy 1.05x |
| `shadowtls-tls-raw-down-1` | sing-box | copy 1.05x | copy 1.11x | 0.96x | copy 1.00x | copy 1.06x |
| `shadowtls-tls-raw-down-16` | sing-box | copy 1.12x | copy 1.44x | 0.97x | copy 1.25x | copy 1.39x |
| `shadowtls-tls-raw-down-64` | sing-box | copy 1.09x | — | failed | copy 1.76x | copy 1.92x |
| `shadowtls-tls-raw-down-8` | sing-box | copy 1.13x | copy 1.40x | 0.89x **gap** | copy 1.11x | copy 1.25x |
| `shadowtls-tls-raw-duplex-8` | sing-box | copy 0.99x | copy failed | 1.00x | copy failed | copy failed |
| `shadowtls-tls-raw-idle-100` | sing-box | — | — | — | — | — |
| `shadowtls-tls-raw-tcp-latency-1` | sing-box | copy 1.01x | copy 1.02x | 1.03x | copy 1.04x | copy 1.05x |
| `shadowtls-tls-raw-up-1` | sing-box | copy 0.96x | copy 0.93x | 1.08x | copy 1.05x | copy 1.01x |
| `shadowtls-v1-tls-raw-down-1` | sing-box | copy 0.59x **gap** | copy 1.28x | 0.45x **gap** | copy 0.96x | copy 0.57x **gap** |
| `shadowtls-v1-tls-raw-down-16` | sing-box | copy 0.67x **gap** | copy 0.64x **gap** | 0.70x **gap** | copy 0.67x **gap** | copy 0.45x **gap** |
| `shadowtls-v1-tls-raw-down-64` | sing-box | copy 0.81x **gap** | copy 0.85x **gap** | 1.18x | copy 1.25x | copy 1.01x |
| `shadowtls-v1-tls-raw-down-8` | sing-box | copy 0.74x **gap** | copy 0.72x **gap** | 0.82x **gap** | copy 0.79x **gap** | copy 0.59x **gap** |
| `shadowtls-v1-tls-raw-duplex-8` | sing-box | copy 0.78x **gap** | copy 0.89x **gap** | 0.83x **gap** | copy 0.95x | copy 0.74x **gap** |
| `shadowtls-v1-tls-raw-idle-100` | sing-box | — | — | — | — | — |
| `shadowtls-v1-tls-raw-tcp-latency-1` | sing-box | copy 0.77x **gap** | copy 0.90x | 0.74x **gap** | copy 0.86x **gap** | copy 0.67x **gap** |
| `shadowtls-v1-tls-raw-up-1` | sing-box | copy 0.88x **gap** | copy 1.13x | 1.11x | copy 1.44x | copy 1.26x |
| `shadowtls-v2-tls-raw-down-1` | sing-box | copy 1.00x | copy 1.11x | 0.92x | copy 1.03x | copy 1.02x |
| `shadowtls-v2-tls-raw-down-16` | sing-box | copy 1.18x | copy 1.34x | 0.86x **gap** | copy 0.98x | copy 1.15x |
| `shadowtls-v2-tls-raw-down-64` | sing-box | copy 1.12x | copy 1.34x | 0.88x **gap** | copy 1.05x | copy 1.18x |
| `shadowtls-v2-tls-raw-down-8` | sing-box | copy 1.26x | copy 1.34x | 0.83x **gap** | copy 0.89x **gap** | copy 1.12x |
| `shadowtls-v2-tls-raw-duplex-8` | sing-box | copy 1.05x | copy 1.21x | 0.90x | copy 1.04x | copy 1.09x |
| `shadowtls-v2-tls-raw-idle-100` | sing-box | — | — | — | — | — |
| `shadowtls-v2-tls-raw-tcp-latency-1` | sing-box | copy 0.96x | copy 1.01x | 0.70x **gap** | copy 0.74x **gap** | copy 0.71x **gap** |
| `shadowtls-v2-tls-raw-up-1` | sing-box | copy 1.01x | copy 1.17x | 1.46x | copy 1.70x | copy 1.70x |
| `snell-obfs-http-raw-down-8` | sing-box | copy 1.03x | copy 1.68x | 0.85x **gap** | copy 1.39x | copy 1.43x |
| `snell-raw-down-8` | sing-box | copy 1.31x | copy 1.59x | 0.78x **gap** | copy 0.95x | copy 1.25x |
| `snell-raw-duplex-8` | sing-box | copy 1.11x | copy 1.92x | 0.87x **gap** | copy 1.51x | copy 1.67x |
| `snell-raw-up-1` | sing-box | copy 1.02x | copy 1.04x | 1.14x | copy 1.16x | copy 1.18x |
| `snell-v6-raw-down-8` | sing-box | copy 1.38x | copy 1.60x | 1.14x | copy 1.32x | copy 1.82x |
| `socks-raw-down-8` | xray-core | copy 0.84x **gap** | copy 0.99x | 1.01x | copy 1.58x | copy 1.33x |
| `trojan-grpc-down-8` | xray-core | copy 1.03x | copy 1.56x | 0.24x **gap** | copy 1.17x | copy 2.28x |
| `trojan-grpc-duplex-8` | xray-core | copy 0.92x | copy failed | 1.02x | copy failed | copy failed |
| `trojan-grpc-multi-down-8` | xray-core | copy 0.94x | copy 1.15x | 0.75x **gap** | copy 0.92x | copy 1.41x |
| `trojan-grpc-up-1` | xray-core | copy 0.92x | copy 1.20x | 0.85x **gap** | copy 1.26x | copy 1.66x |
| `trojan-httpupgrade-down-8` | xray-core | copy 0.57x **gap** | copy 1.31x | 0.54x **gap** | copy 2.11x | copy 3.79x |
| `trojan-httpupgrade-ed-down-8` | xray-core | copy 1.09x | copy 1.46x | 1.06x | copy 2.72x | copy 4.14x |
| `trojan-hysteria-down-8` | xray-core | copy 0.68x **gap** | copy 4.76x | 0.17x **gap** | copy 1.19x | copy 0.82x **gap** |
| `trojan-kcp-down-8` | xray-core | copy 1.17x | copy failed | 2.28x | copy failed | copy failed |
| `trojan-raw-down-64` | xray-core | copy 1.02x | copy 1.08x | 1.03x | copy 1.16x | copy 1.79x |
| `trojan-raw-down-8` | xray-core | copy 1.11x | copy 1.07x | 0.91x | copy 0.88x **gap** | copy 2.78x |
| `trojan-raw-duplex-8` | xray-core | copy 1.12x | copy 1.20x | 0.60x **gap** | copy 0.87x **gap** | copy 1.63x |
| `trojan-raw-idle-100` | xray-core | — | copy failed | failed | copy failed | copy failed |
| `trojan-raw-mux-down-8` | xray-core | copy 4.22x | copy 3.04x | 0.90x | copy 0.70x **gap** | copy 4.09x |
| `trojan-raw-mux-duplex-8` | xray-core | copy 1.83x | copy 0.96x | 0.53x **gap** | copy 0.51x **gap** | copy 1.36x |
| `trojan-raw-mux-udp-8` | xray-core | copy 1.10x | copy 1.04x | 0.95x | copy 0.89x **gap** | copy 0.98x |
| `trojan-raw-mux-up-1` | xray-core | copy 1.11x | copy 1.45x | 0.46x **gap** | copy 1.03x | copy 2.80x |
| `trojan-raw-tcp-latency-1` | xray-core | copy 1.00x | copy 0.95x | 1.26x | copy 1.31x | copy 1.34x |
| `trojan-raw-udp-8` | xray-core | copy 0.98x | copy 1.00x | 0.18x **gap** | copy 0.19x **gap** | copy 0.18x **gap** |
| `trojan-raw-up-1` | xray-core | copy 1.19x | copy 0.81x **gap** | 1.34x | copy 0.83x **gap** | copy 2.68x |
| `trojan-reality-raw-down-8` | xray-core | copy 1.01x | copy 2.32x | 1.02x | copy 3.22x | copy 4.21x |
| `trojan-tls-grpc-down-8` | xray-core | copy 1.11x | copy 1.34x | 0.17x **gap** | copy 1.47x | copy 2.49x |
| `trojan-tls-grpc-duplex-8` | xray-core | copy failed | copy failed | 0.93x | copy failed | copy failed |
| `trojan-tls-grpc-multi-down-8` | xray-core | copy failed | copy 1.24x | 0.88x **gap** | — | copy 1.59x |
| `trojan-tls-grpc-up-1` | xray-core | copy failed | copy failed | 0.60x **gap** | copy failed | copy failed |
| `trojan-tls-httpupgrade-down-8` | xray-core | copy 0.98x | copy 2.33x | 0.91x | copy 2.95x | copy 3.73x |
| `trojan-tls-httpupgrade-ed-down-8` | xray-core | copy 1.09x | copy 1.51x | 0.88x **gap** | copy 1.99x | copy 3.04x |
| `trojan-tls-raw-down-8` | xray-core | copy 0.93x | copy 1.59x | 1.03x | copy 2.62x | copy 3.49x |
| `trojan-tls-raw-duplex-8` | xray-core | copy 1.04x | copy 1.18x | 1.02x | copy 1.86x | copy 2.51x |
| `trojan-tls-raw-up-1` | xray-core | copy 1.26x | copy 0.89x **gap** | 1.34x | copy 0.92x | copy 1.99x |
| `trojan-tls-ws-down-8` | xray-core | copy 0.70x **gap** | copy 1.57x | 1.33x | copy 4.16x | copy 5.09x |
| `trojan-tls-ws-duplex-8` | xray-core | copy 0.95x | copy 1.55x | 1.15x | copy 3.15x | copy 4.36x |
| `trojan-tls-ws-ed-down-8` | xray-core | copy 0.74x **gap** | copy 1.60x | 1.31x | copy 3.96x | copy 5.23x |
| `trojan-tls-ws-up-1` | xray-core | copy 1.12x | copy 1.05x | 0.79x **gap** | copy 1.39x | copy 3.56x |
| `trojan-tls-xhttp-h1-down-8` | xray-core | copy 0.74x **gap** | copy 1.81x | 1.37x | copy 5.25x | copy 3.91x |
| `trojan-tls-xhttp-h2-down-8` | xray-core | copy 0.90x **gap** | copy 1.11x | 0.79x **gap** | copy 2.99x | copy 2.84x |
| `trojan-tls-xhttp-h3-down-8` | xray-core | copy 0.52x **gap** | copy 0.49x **gap** | 1.02x | copy 0.96x | copy 0.50x **gap** |
| `trojan-ws-down-8` | xray-core | copy 0.64x **gap** | copy 1.07x | 0.63x **gap** | copy 1.58x | copy 3.11x |
| `trojan-ws-duplex-8` | xray-core | copy 0.74x **gap** | copy 1.39x | 0.99x | copy 1.50x | copy 2.41x |
| `trojan-ws-ed-down-8` | xray-core | copy 0.57x **gap** | copy 1.15x | 0.94x | copy 1.65x | copy 3.11x |
| `trojan-ws-up-1` | xray-core | copy 0.89x **gap** | copy 0.57x **gap** | 0.93x | copy 0.79x **gap** | copy 1.86x |
| `trojan-xhttp-down-8` | xray-core | copy 0.89x **gap** | copy 1.15x | 1.28x | copy 4.33x | copy 3.85x |
| `trojan-xhttp-packets-down-8` | xray-core | copy 0.92x | copy 1.32x | 1.23x | copy 4.15x | copy 3.81x |
| `trojan-xhttp-streamone-down-8` | xray-core | copy 0.81x **gap** | copy 2.19x | 1.27x | copy 6.95x | copy 5.60x |
| `trojan-xhttp-streamup-down-8` | xray-core | copy 0.83x **gap** | — | failed | copy 6.28x | copy 5.24x |
| `tuic-raw-down-8` | sing-box | copy 0.21x **gap** | copy 0.22x **gap** | 0.56x **gap** | copy 0.60x **gap** | copy 0.12x **gap** |
| `tuic-raw-duplex-8` | sing-box | copy 0.29x **gap** | copy 0.27x **gap** | 0.34x **gap** | copy 0.33x **gap** | copy 0.09x **gap** |
| `tuic-raw-udp-8` | sing-box | copy 0.38x **gap** | copy 0.39x **gap** | 0.86x **gap** | copy 0.88x **gap** | copy 0.34x **gap** |
| `tuic-raw-up-1` | sing-box | copy 0.36x **gap** | copy 0.61x **gap** | 0.16x **gap** | copy 0.20x **gap** | copy 0.10x **gap** |
| `vless-encryption-raw-down-8` | xray-core | copy 1.12x · splice 1.07x | copy 1.43x · splice 1.57x | 0.42x **gap** | copy 1.03x · splice 1.18x | copy 3.16x · splice 3.48x |
| `vless-encryption-reality-raw-down-8` | xray-core | copy 1.59x · splice 1.51x | copy 1.99x · splice 1.89x | 0.44x **gap** | copy 1.09x · splice 1.09x | copy 2.06x · splice 1.96x |
| `vless-encryption-tls-raw-down-8` | xray-core | copy 1.39x · splice 1.37x | copy 1.70x · splice 1.83x | 0.47x **gap** | copy 0.98x · splice 1.07x | copy 1.95x · splice 2.10x |
| `vless-grpc-bulk-down-1` | xray-core | copy 0.72x **gap** · splice 0.72x **gap** | copy 0.85x **gap** · splice 0.83x **gap** | 1.04x | copy 1.49x · splice 1.44x | copy 3.87x · splice 3.77x |
| `vless-grpc-down-8` | xray-core | copy 1.05x · splice 1.10x | copy 1.63x · splice 1.62x | 0.32x **gap** | copy 1.63x · splice 1.54x | copy 5.71x · splice 5.67x |
| `vless-grpc-duplex-8` | xray-core | copy 0.82x **gap** · splice 0.83x **gap** | copy failed · splice failed | 1.19x | copy failed · splice failed | copy failed · splice failed |
| `vless-grpc-multi-down-8` | xray-core | copy 1.05x · splice 1.06x | copy 1.68x · splice 1.54x | 0.65x **gap** | copy 1.67x · splice 1.53x | copy 4.45x · splice 4.10x |
| `vless-grpc-up-1` | xray-core | copy 0.14x **gap** · splice 0.12x **gap** | copy 1.24x · splice 1.24x | 1.27x | copy 9.14x · splice 11.00x | copy 2.89x · splice 2.90x |
| `vless-httpupgrade-down-8` | xray-core | copy 0.43x **gap** · splice 0.43x **gap** | copy 0.97x · splice 1.01x | 1.04x | copy 4.48x · splice 4.66x | copy 12.15x · splice 12.60x |
| `vless-httpupgrade-duplex-8` | xray-core | copy 0.77x **gap** · splice 0.74x **gap** | copy 0.90x · splice 0.98x | 0.98x | copy 2.72x · splice 3.09x | copy 2.84x · splice 3.10x |
| `vless-httpupgrade-ed-down-8` | xray-core | copy 1.02x · splice 1.00x | copy 2.20x · splice 2.18x | 1.08x | copy 4.73x · splice 4.77x | copy 13.55x · splice 13.43x |
| `vless-httpupgrade-up-1` | xray-core | copy 1.03x · splice 0.96x | copy 1.00x · splice 1.04x | 1.41x | copy 2.43x · splice 2.73x | copy 3.50x · splice 3.64x |
| `vless-hysteria-down-8` | xray-core | copy 1.09x · splice 1.11x | copy 4.78x · splice 4.79x | 0.27x **gap** | copy 1.17x · splice 1.15x | copy 1.27x · splice 1.27x |
| `vless-hysteria-duplex-8` | xray-core | copy 0.39x **gap** · splice 0.43x **gap** | copy 1.30x · splice 1.35x | 0.16x **gap** | copy 0.52x **gap** · splice 0.49x **gap** | copy 0.20x **gap** · splice 0.21x **gap** |
| `vless-hysteria-up-1` | xray-core | copy 0.11x **gap** · splice 0.12x **gap** | copy 0.59x **gap** · splice 0.63x **gap** | 2.64x | copy 13.97x · splice 14.35x | copy 1.54x · splice 1.66x |
| `vless-kcp-down-8` | xray-core | copy 1.44x · splice 1.44x | copy 2.03x · splice failed | 2.38x | copy 3.36x · splice failed | copy 4.83x · splice failed |
| `vless-kcp-duplex-8` | xray-core | copy failed · splice failed | copy failed · splice failed | failed | copy failed · splice failed | copy failed · splice failed |
| `vless-kcp-up-1` | xray-core | copy 3.74x · splice 3.77x | copy failed · splice failed | 1.03x | copy failed · splice failed | copy failed · splice failed |
| `vless-raw-down-1` | xray-core | copy 0.88x **gap** · splice 0.90x | copy 0.62x **gap** · splice 0.51x **gap** | 1.01x | copy 1.15x · splice 0.94x | copy 5.17x · splice 4.29x |
| `vless-raw-down-16` | xray-core | copy 0.63x **gap** · splice 0.62x **gap** | copy 0.55x **gap** · splice 0.51x **gap** | 0.93x | copy 0.66x **gap** · splice 0.62x **gap** | copy 2.70x · splice 2.51x |
| `vless-raw-down-64` | xray-core | copy 0.28x **gap** · splice 0.28x **gap** | copy 0.14x **gap** · splice 0.17x **gap** | 1.01x | copy 0.49x **gap** · splice 0.62x **gap** | copy 0.57x **gap** · splice 0.72x **gap** |
| `vless-raw-down-8` | xray-core | copy 0.77x **gap** · splice 0.71x **gap** | copy 1.01x · splice 1.06x | 0.94x | copy 0.90x **gap** · splice 1.03x | copy 4.48x · splice 4.72x |
| `vless-raw-duplex-16` | xray-core | copy 0.52x **gap** · splice 0.56x **gap** | copy failed · splice failed | 0.75x **gap** | copy failed · splice failed | copy failed · splice failed |
| `vless-raw-duplex-64` | xray-core | copy 0.60x **gap** · splice 0.60x **gap** | copy failed · splice failed | 1.06x | copy failed · splice failed | copy failed · splice failed |
| `vless-raw-duplex-8` | xray-core | copy 0.83x **gap** · splice 0.85x **gap** | copy 0.88x **gap** · splice failed | 0.63x **gap** | copy 0.88x **gap** · splice failed | copy 0.83x **gap** · splice failed |
| `vless-raw-idle` | xray-core | — | — | — | — | — |
| `vless-raw-idle-100` | xray-core | — | copy failed · splice failed | failed | copy failed · splice failed | copy failed · splice failed |
| `vless-raw-idle-1000` | xray-core | — | copy failed · splice failed | failed | copy failed · splice failed | copy failed · splice failed |
| `vless-raw-mixed-8` | xray-core | copy 0.68x **gap** · splice 0.84x **gap** | copy 0.89x **gap** · splice 0.99x | 0.92x | copy 0.35x **gap** · splice 0.31x **gap** | copy 7.98x · splice 8.79x |
| `vless-raw-mux-down-8` | xray-core | copy 0.87x **gap** · splice 0.87x **gap** | copy 3.80x · splice 3.56x | 0.95x | copy 4.80x · splice 4.47x | copy 5.23x · splice 4.90x |
| `vless-raw-mux-duplex-8` | xray-core | copy 0.57x **gap** · splice 0.57x **gap** | copy 1.64x · splice 1.36x | 0.78x **gap** | copy 1.73x · splice 1.44x | copy 1.62x · splice 1.34x |
| `vless-raw-mux-mixed-8` | xray-core | copy 8.17x · splice 6.85x | copy 5.08x · splice 4.46x | 0.94x | copy 0.58x **gap** · splice 0.61x **gap** | copy 4.77x · splice 4.18x |
| `vless-raw-mux-udp-8` | xray-core | copy 0.95x · splice 0.96x | copy 0.93x · splice 0.96x | 1.05x | copy 1.02x · splice 1.04x | copy 0.97x · splice 1.00x |
| `vless-raw-mux-up-1` | xray-core | copy 1.09x · splice 1.22x | copy 1.40x · splice 1.38x | 0.70x **gap** | copy 0.90x · splice 0.79x **gap** | copy 0.98x · splice 0.97x |
| `vless-raw-reconnect-16` | xray-core | splice failed | copy failed · splice failed | failed | copy failed · splice failed | copy failed · splice failed |
| `vless-raw-routed-down-8` | xray-core | copy 0.70x **gap** · splice 0.72x **gap** | copy 0.79x **gap** · splice 0.76x **gap** | 0.94x | copy 1.04x · splice 0.98x | copy 5.01x · splice 4.80x |
| `vless-raw-tcp-latency-1` | xray-core | copy 0.94x · splice 0.95x | copy 0.94x · splice 0.92x | 1.05x | copy 1.09x · splice 1.05x | copy 1.02x · splice 1.01x |
| `vless-raw-udp-8` | xray-core | copy 1.14x · splice 1.15x | copy 0.49x **gap** · splice 0.59x **gap** | 0.90x **gap** | copy 0.38x **gap** · splice 0.47x **gap** | copy 0.44x **gap** · splice 0.53x **gap** |
| `vless-raw-up-1` | xray-core | copy 1.03x · splice 0.99x | copy 1.03x · splice 1.11x | 1.38x | copy 1.75x · splice 1.96x | copy 1.79x · splice 1.93x |
| `vless-reality-grpc-down-8` | xray-core | copy 1.42x · splice 1.43x | copy 2.43x · splice 2.11x | 0.39x **gap** | copy 1.58x · splice 1.36x | copy 4.87x · splice 4.21x |
| `vless-reality-raw-down-8` | xray-core | copy 0.97x · splice 0.91x | copy 2.14x · splice 2.07x | 1.05x | copy 3.06x · splice 3.17x | copy 7.51x · splice 7.29x |
| `vless-reality-raw-duplex-8` | xray-core | copy 0.99x · splice 1.00x | copy 1.15x · splice 1.34x | 0.98x | copy 1.61x · splice 1.87x | copy 1.72x · splice 2.02x |
| `vless-reality-raw-up-1` | xray-core | copy 0.98x · splice 1.00x | copy 1.01x · splice 1.07x | 1.95x | copy 2.01x · splice 2.09x | copy 2.82x · splice 2.98x |
| `vless-reality-xhttp-down-8` | xray-core | copy 0.98x · splice 0.98x | copy 0.30x **gap** · splice 0.29x **gap** | 0.61x **gap** | copy 0.80x **gap** · splice 0.76x **gap** | copy 1.22x · splice 1.15x |
| `vless-tls-grpc-down-8` | xray-core | copy 1.36x · splice 1.33x | copy 1.68x · splice 1.41x | 0.29x **gap** | copy 1.41x · splice 1.20x | copy 4.85x · splice 4.06x |
| `vless-tls-grpc-duplex-8` | xray-core | copy failed · splice failed | copy failed · splice failed | 0.67x **gap** | copy failed · splice failed | copy failed · splice failed |
| `vless-tls-grpc-multi-down-8` | xray-core | copy 0.75x **gap** · splice 1.10x | copy 1.49x · splice 1.40x | 0.61x **gap** | copy 2.17x · splice 1.39x | copy 3.49x · splice 3.26x |
| `vless-tls-grpc-up-1` | xray-core | copy failed · splice failed | copy failed · splice failed | 1.09x | copy failed · splice failed | copy failed · splice failed |
| `vless-tls-httpupgrade-down-8` | xray-core | copy 0.96x · splice 0.93x | copy 1.70x · splice 1.66x | 0.98x | copy 2.55x · splice 2.58x | copy 5.85x · splice 5.74x |
| `vless-tls-httpupgrade-ed-down-8` | xray-core | copy 1.11x · splice 1.11x | copy 1.88x · splice 2.26x | 0.97x | copy 2.68x · splice 3.20x | copy 5.95x · splice 7.13x |
| `vless-tls-raw-down-64` | xray-core | copy 0.94x · splice 0.90x | copy 0.18x **gap** · splice 0.20x **gap** | 0.80x **gap** | copy 0.19x **gap** · splice 0.22x **gap** | copy 0.35x **gap** · splice 0.39x **gap** |
| `vless-tls-raw-down-8` | xray-core | copy 0.93x · splice 0.94x | copy 1.93x · splice 1.92x | 1.04x | copy 3.26x · splice 3.22x | copy 7.36x · splice 7.30x |
| `vless-tls-raw-duplex-16` | xray-core | copy 0.83x **gap** · splice 0.93x | copy 0.88x **gap** · splice 1.17x | 1.01x | copy 1.83x · splice 2.16x | copy 1.64x · splice 2.18x |
| `vless-tls-raw-duplex-8` | xray-core | copy 1.13x · splice 1.17x | copy 1.30x · splice 1.16x | 1.27x | copy 3.07x · splice 2.67x | copy 3.73x · splice 3.34x |
| `vless-tls-raw-up-1` | xray-core | copy 0.96x · splice 0.99x | copy 0.89x **gap** · splice 0.88x **gap** | 1.14x | copy 2.30x · splice 2.23x | copy 3.07x · splice 3.06x |
| `vless-tls-ws-down-8` | xray-core | copy 0.88x **gap** · splice 0.88x **gap** | copy 1.38x · splice 1.33x | 1.14x | copy 2.91x · splice 2.81x | copy 7.03x · splice 6.77x |
| `vless-tls-ws-duplex-8` | xray-core | copy 1.15x · splice 1.18x | copy 0.99x · splice 0.98x | 1.91x | copy 2.20x · splice 2.12x | copy 4.22x · splice 4.16x |
| `vless-tls-ws-ed-down-8` | xray-core | copy 0.86x **gap** · splice 0.88x **gap** | copy 1.42x · splice 1.48x | 1.21x | copy 3.88x · splice 3.94x | copy 8.68x · splice 9.03x |
| `vless-tls-ws-up-1` | xray-core | copy 0.83x **gap** · splice 0.85x **gap** | copy 1.19x · splice 1.10x | 2.83x | copy 3.38x · splice 3.08x | copy 8.68x · splice 8.06x |
| `vless-tls-xhttp-h1-down-8` | xray-core | copy 1.01x · splice 1.05x | copy 1.26x · splice 1.38x | 1.12x | copy 3.08x · splice 3.26x | copy 4.63x · splice 5.07x |
| `vless-tls-xhttp-h2-down-8` | xray-core | copy 0.88x **gap** · splice 0.91x | copy 1.22x · splice 1.16x | 0.89x **gap** | copy 3.07x · splice 2.84x | copy 5.80x · splice 5.53x |
| `vless-tls-xhttp-h2-streamone-mux-down-8` | xray-core | copy 0.90x **gap** · splice 0.91x | copy 0.31x **gap** · splice 0.28x **gap** | 0.70x **gap** | copy 0.93x · splice 0.85x **gap** | copy 1.37x · splice 1.27x |
| `vless-tls-xhttp-h2-streamone-mux-duplex-8` | xray-core | copy 1.00x · splice 0.97x | copy 0.92x · splice 1.30x | 0.85x **gap** | copy 1.13x · splice 1.62x | copy 1.15x · splice 1.62x |
| `vless-tls-xhttp-h2-streamone-mux-up-1` | xray-core | copy 0.83x **gap** · splice 0.83x **gap** | copy 1.36x · splice 1.69x | 0.56x **gap** | copy 3.06x · splice 3.82x | copy 2.54x · splice 3.17x |
| `vless-tls-xhttp-h3-down-8` | xray-core | copy 0.82x **gap** · splice 0.77x **gap** | copy 0.68x **gap** · splice 0.65x **gap** | 1.13x | copy 0.93x · splice 0.95x | copy 0.76x **gap** · splice 0.73x **gap** |
| `vless-vision-reality-bulk-down-1` | xray-core | copy 1.28x · splice 1.25x | copy 1.60x · splice 1.78x | 1.11x | copy 1.62x · splice 1.85x | copy 7.70x · splice 8.56x |
| `vless-vision-reality-edge-down-8` | — | — | copy 1.42x · splice 1.38x | — | — | — |
| `vless-vision-reality-firefox-down-8` | xray-core | copy 0.90x **gap** · splice 0.95x | copy 1.66x · splice 1.56x | 1.01x | copy 2.96x · splice 2.61x | copy 9.03x · splice 8.47x |
| `vless-vision-reality-ios-down-8` | — | — | copy 2.09x · splice 2.12x | — | — | — |
| `vless-vision-reality-random-down-8` | — | — | copy 1.90x · splice 1.88x | — | — | — |
| `vless-vision-reality-randomized-down-8` | xray-core | copy 0.97x · splice 1.11x | copy 1.96x · splice 1.69x | 1.08x | copy 3.09x · splice 2.33x | copy 6.75x · splice 5.82x |
| `vless-vision-reality-raw-down-8` | xray-core | copy 0.90x · splice 0.94x | copy 1.91x · splice 2.11x | 1.01x | copy 3.03x · splice 3.22x | copy 6.36x · splice 7.02x |
| `vless-vision-reality-safari-down-8` | xray-core | copy 1.32x · splice 0.93x | copy 1.59x · splice 1.54x | 1.03x | copy 2.10x · splice 2.87x | copy 8.87x · splice 8.60x |
| `vless-vision-reality-udp-8` | xray-core | copy 1.15x · splice 1.20x | copy 0.50x **gap** · splice 0.52x **gap** | 0.99x | copy 0.48x **gap** · splice 0.49x **gap** | copy 0.56x **gap** · splice 0.59x **gap** |
| `vless-vision-tls-raw-down-8` | xray-core | copy 0.93x · splice 0.90x | copy 1.99x · splice 1.94x | 1.02x | copy 3.21x · splice 3.22x | copy 7.00x · splice 6.83x |
| `vless-vision-tls-raw-duplex-8` | xray-core | copy 1.16x · splice 1.20x | copy 0.87x **gap** · splice 0.81x **gap** | 1.20x | copy 1.80x · splice 1.64x | copy 2.17x · splice 2.03x |
| `vless-vision-tls-raw-up-1` | xray-core | copy 1.08x · splice 0.99x | copy 1.05x · splice 1.02x | 1.68x | copy 2.01x · splice 2.14x | copy 2.72x · splice 2.64x |
| `vless-ws-down-16` | xray-core | copy 0.87x **gap** · splice 0.86x **gap** | copy 0.80x **gap** · splice 0.83x **gap** | 1.00x | copy 0.97x · splice 1.00x | copy 3.82x · splice 3.93x |
| `vless-ws-down-8` | xray-core | copy 0.80x **gap** · splice 0.82x **gap** | copy 1.05x · splice 1.05x | 1.09x | copy 1.40x · splice 1.36x | copy 4.87x · splice 4.87x |
| `vless-ws-ed-down-8` | xray-core | copy 0.82x **gap** · splice 0.85x **gap** | copy 0.99x · splice 0.99x | 1.10x | copy 1.50x · splice 1.45x | copy 5.71x · splice 5.72x |
| `vless-xhttp-down-8` | xray-core | copy 0.97x · splice 0.91x | copy 1.76x · splice 1.67x | 1.10x | copy 5.92x · splice 6.01x | copy 8.26x · splice 7.85x |
| `vless-xhttp-duplex-8` | xray-core | copy 1.00x · splice 0.99x | copy 0.71x **gap** · splice 0.74x **gap** | 0.67x **gap** | copy 0.69x **gap** · splice 0.72x **gap** | copy 0.70x **gap** · splice 0.72x **gap** |
| `vless-xhttp-packets-down-8` | xray-core | copy 0.97x · splice 0.96x | copy 1.90x · splice 1.93x | 1.16x | copy 6.01x · splice 6.15x | copy 7.93x · splice 8.06x |
| `vless-xhttp-streamone-down-8` | xray-core | copy 1.03x · splice 1.01x | copy 2.22x · splice 2.15x | 1.19x | copy 7.42x · splice 7.31x | copy 10.12x · splice 9.79x |
| `vless-xhttp-streamup-down-8` | xray-core | copy 0.96x · splice 0.96x | copy 2.21x · splice 2.09x | 1.13x | copy 7.23x · splice 6.86x | copy 9.52x · splice 8.99x |
| `vless-xhttp-up-1` | xray-core | copy 0.98x · splice 0.98x | copy 1.01x · splice 1.01x | 1.00x | copy 1.02x · splice 1.02x | copy 1.00x · splice 1.00x |
| `vmess-grpc-down-8` | xray-core | copy 1.05x | copy 0.84x **gap** | 0.17x **gap** | copy 0.90x **gap** | copy 1.51x |
| `vmess-grpc-duplex-8` | xray-core | copy failed | copy failed | 0.21x **gap** | copy failed | copy failed |
| `vmess-grpc-multi-down-8` | xray-core | copy 0.29x **gap** | copy 1.74x | failed | copy 3.60x | copy 1.15x |
| `vmess-grpc-up-1` | xray-core | copy 0.04x **gap** | copy 0.05x **gap** | 1.02x | copy 0.84x **gap** | copy 0.09x **gap** |
| `vmess-httpupgrade-down-8` | xray-core | copy 1.13x | copy 2.34x | 0.84x **gap** | copy 1.94x | copy 3.38x |
| `vmess-httpupgrade-ed-down-8` | xray-core | copy 1.76x | copy 2.06x | 1.05x | copy 2.15x | copy 3.79x |
| `vmess-hysteria-down-8` | xray-core | copy 0.77x **gap** | copy 3.18x | 0.28x **gap** | copy 1.15x | copy 0.88x **gap** |
| `vmess-kcp-down-8` | xray-core | copy 1.45x | copy failed | failed | copy failed | copy failed |
| `vmess-raw-down-64` | xray-core | copy 1.43x | copy 1.49x | 0.76x **gap** | copy 0.79x **gap** | copy 1.12x |
| `vmess-raw-down-8` | xray-core | copy 2.41x | copy 2.54x | 1.12x | copy 1.18x | copy 2.84x |
| `vmess-raw-duplex-8` | xray-core | copy 1.38x | copy 1.65x | 1.01x | copy 1.20x | copy 1.66x |
| `vmess-raw-idle-100` | xray-core | — | — | — | — | — |
| `vmess-raw-mux-down-8` | xray-core | copy 2.69x | copy 2.91x | 1.22x | copy 0.99x | copy 3.56x |
| `vmess-raw-mux-duplex-8` | xray-core | copy 2.14x | copy 1.37x | 0.95x | copy 0.54x **gap** | copy 1.29x |
| `vmess-raw-mux-udp-8` | xray-core | copy 0.79x **gap** | copy 0.98x | 0.86x **gap** | copy 1.07x | copy 0.84x **gap** |
| `vmess-raw-mux-up-1` | xray-core | copy 1.06x | copy 1.79x | 0.67x **gap** | copy 1.14x | copy 1.20x |
| `vmess-raw-tcp-latency-1` | xray-core | copy 1.00x | copy 1.03x | 1.18x | copy 1.21x | copy 1.21x |
| `vmess-raw-udp-8` | xray-core | copy 1.10x | copy 1.23x | 0.24x **gap** | copy 1.24x | copy 1.43x |
| `vmess-raw-up-1` | xray-core | copy 1.28x | copy 1.66x | 1.04x | copy 1.35x | copy 1.72x |
| `vmess-reality-raw-down-8` | xray-core | copy 1.01x | copy 2.07x | 0.81x **gap** | copy 2.23x | copy 3.43x |
| `vmess-tls-grpc-down-8` | xray-core | copy 1.15x | copy 1.13x | 0.20x **gap** | copy 1.10x | copy 1.91x |
| `vmess-tls-grpc-duplex-8` | xray-core | copy failed | copy failed | 0.54x **gap** | copy failed | copy failed |
| `vmess-tls-grpc-multi-down-8` | xray-core | copy 0.32x **gap** | copy 0.79x **gap** | failed | copy 2.80x | copy 0.96x |
| `vmess-tls-grpc-up-1` | xray-core | copy 0.02x **gap** | copy 0.04x **gap** | 0.63x **gap** | copy 1.43x | copy 0.04x **gap** |
| `vmess-tls-httpupgrade-down-8` | xray-core | copy 1.00x | copy 1.75x | 0.85x **gap** | copy 1.93x | copy 3.09x |
| `vmess-tls-httpupgrade-ed-down-8` | xray-core | copy 1.30x | copy 1.70x | 1.06x | copy 2.28x | copy 3.63x |
| `vmess-tls-raw-down-8` | xray-core | copy 1.08x | copy 2.50x | 1.06x | copy 2.62x | copy 3.62x |
| `vmess-tls-raw-duplex-8` | xray-core | copy 1.39x | copy 0.82x **gap** | 0.95x | copy 0.65x **gap** | copy 0.99x |
| `vmess-tls-raw-up-1` | xray-core | copy 1.38x | copy 1.27x | 1.16x | copy 1.14x | copy 1.95x |
| `vmess-tls-ws-down-8` | xray-core | copy 0.87x **gap** | copy 2.08x | 1.61x | copy 4.38x | copy 4.84x |
| `vmess-tls-ws-duplex-8` | xray-core | copy 1.06x | copy 1.89x | 0.88x **gap** | copy 1.89x | copy 2.43x |
| `vmess-tls-ws-ed-down-8` | xray-core | copy 0.76x **gap** | copy 2.02x | 0.91x | copy 3.01x | copy 3.55x |
| `vmess-tls-ws-up-1` | xray-core | copy 1.43x | copy 1.86x | 1.13x | copy 1.39x | copy 3.39x |
| `vmess-tls-xhttp-h1-down-8` | xray-core | copy 1.08x | copy failed | 1.27x | copy failed | copy failed |
| `vmess-tls-xhttp-h2-down-8` | xray-core | copy 0.83x **gap** | copy 1.44x | 0.85x **gap** | copy 2.51x | copy 2.55x |
| `vmess-tls-xhttp-h3-down-8` | xray-core | copy 0.72x **gap** | copy 0.57x **gap** | 0.98x | copy 0.80x **gap** | copy 0.57x **gap** |
| `vmess-ws-down-8` | xray-core | copy 1.20x | copy 2.50x | 0.93x | copy 2.56x | copy 4.11x |
| `vmess-ws-duplex-8` | xray-core | copy 1.37x | copy 1.88x | 0.88x **gap** | copy 1.74x | copy 2.69x |
| `vmess-ws-ed-down-8` | xray-core | copy 1.14x | copy 2.00x | 1.09x | copy 2.35x | copy 4.03x |
| `vmess-ws-up-1` | xray-core | copy 1.59x | copy 1.75x | 1.20x | copy 1.30x | copy 3.72x |
| `vmess-xhttp-down-8` | xray-core | copy 1.05x | copy 1.51x | 1.18x | copy 2.71x | copy 3.32x |
| `vmess-xhttp-packets-down-8` | xray-core | copy 1.14x | copy 1.61x | 1.27x | copy 2.95x | copy 3.36x |
| `vmess-xhttp-streamone-down-8` | xray-core | copy 1.20x | copy 1.99x | 1.41x | copy 3.74x | copy 4.49x |
| `vmess-xhttp-streamup-down-8` | xray-core | copy 1.11x | — | failed | copy 3.48x | copy 3.85x |
| `wireguard-raw-down-8` | xray-core | copy 0.93x | copy 0.71x **gap** | 0.22x **gap** | copy 0.22x **gap** | copy 0.26x **gap** |
| `wireguard-raw-duplex-8` | xray-core | copy 0.26x **gap** | copy 2.71x | 0.34x **gap** | copy 2.53x | copy 0.94x |
| `wireguard-raw-up-1` | xray-core | copy 0.10x **gap** | copy 0.84x **gap** | 0.93x | copy 6.02x | copy 0.83x **gap** |

The reference is xray-core where it serves the cell, otherwise sing-box. Each client leg compares that ferrox implementation with the fastest non-ferrox client on the named server; the server leg (reference client) compares the ferrox server with the reference server under the reference client, once per test; the self-pair is ferrox-on-ferrox over reference-on-reference. Copy is the default ferrox client; splice is the explicit relay handoff and applies only where a VLESS relay carries the cell, so its absence is not listed. A ratio below 0.90 is marked `gap`; an attempted implementation that landed no number is marked `failed`. `—` means the leg cannot be read here (no reference server, or no comparator measured), never a gap.

Leg gaps (below the 0.90 harness bound, or attempted and failed):

- `anytls-tls-raw-down-8` copy client leg (reference server) 0.57x: 851 MiB/s vs 1481 MiB/s (sing-box on sing-box)
- `anytls-tls-raw-down-8` copy client leg (ferrox server) 0.54x: 752 MiB/s vs 1389 MiB/s (sing-box on ferrox)
- `anytls-tls-raw-down-8` copy server leg (ferrox client) 0.88x: 752 MiB/s vs 851 MiB/s (copy on sing-box)
- `anytls-tls-raw-down-8` copy self-pair 0.51x: 752 MiB/s vs 1481 MiB/s (sing-box on sing-box)
- `anytls-tls-raw-duplex-8` copy client leg (reference server) 0.78x: 505 MiB/s vs 644 MiB/s (sing-box on sing-box)
- `http-raw-down-8` copy client leg (reference server) 0.65x: 2400 MiB/s vs 3683 MiB/s (sing-box on xray-core)
- `http-raw-down-8` copy client leg (ferrox server) 0.86x: 3415 MiB/s vs 3954 MiB/s (sing-box on ferrox)
- `hysteria-v1-down-8` server leg (reference client): sing-box landed no number on one of the two servers
- `hysteria-v1-down-8` copy client leg (ferrox server): copy failed on ferrox
- `hysteria-v1-down-8` copy server leg (ferrox client): copy failed on ferrox vs copy on sing-box 23 MiB/s
- `hysteria-v1-down-8` copy self-pair: copy failed on ferrox vs sing-box on sing-box 12 MiB/s
- `hysteria-v1-duplex-8` server leg (reference client): sing-box landed no number on one of the two servers
- `hysteria-v1-duplex-8` copy server leg (ferrox client) 0.18x: 8 MiB/s vs 44 MiB/s (copy on sing-box)
- `hysteria-v1-duplex-8` copy self-pair 0.34x: 8 MiB/s vs 23 MiB/s (sing-box on sing-box)
- `hysteria-v1-up-1` server leg (reference client): sing-box landed no number on one of the two servers
- `hysteria-v1-up-1` copy client leg (reference server) 0.20x: 2 MiB/s vs 12 MiB/s (sing-box on sing-box)
- `hysteria-v1-up-1` copy client leg (ferrox server): copy failed on ferrox
- `hysteria-v1-up-1` copy server leg (ferrox client): copy failed on ferrox vs copy on sing-box 2 MiB/s
- `hysteria-v1-up-1` copy self-pair: copy failed on ferrox vs sing-box on sing-box 12 MiB/s
- `masque-down-8` server leg (reference client) 0.23x: xray-core on ferrox 16 MiB/s vs xray-core on xray-core 69 MiB/s
- `masque-down-8` copy client leg (reference server) 0.29x: 20 MiB/s vs 69 MiB/s (xray-core on xray-core)
- `masque-down-8` copy client leg (ferrox server): copy failed on ferrox vs xray-core on ferrox 16 MiB/s
- `masque-down-8` copy server leg (ferrox client): copy failed on ferrox vs copy on xray-core 20 MiB/s
- `masque-down-8` copy self-pair: copy failed on ferrox vs xray-core on xray-core 69 MiB/s
- `masque-h2-down-8` copy client leg (reference server) 0.71x: 212 MiB/s vs 298 MiB/s (xray-core on xray-core)
- `masque-h2-down-8` copy client leg (ferrox server) 0.07x: 20 MiB/s vs 307 MiB/s (xray-core on ferrox)
- `masque-h2-down-8` copy server leg (ferrox client) 0.10x: 20 MiB/s vs 212 MiB/s (copy on xray-core)
- `masque-h2-down-8` copy self-pair 0.07x: 20 MiB/s vs 298 MiB/s (xray-core on xray-core)
- `shadowsocks-grpc-down-8` server leg (reference client) 0.02x: xray-core on ferrox 6 MiB/s vs xray-core on xray-core 328 MiB/s
- `shadowsocks-grpc-down-8` copy client leg (ferrox server) 0.72x: 391 MiB/s vs 540 MiB/s (xray-core-rust on ferrox)
- `shadowsocks-grpc-down-8` copy server leg (ferrox client) 0.64x: 391 MiB/s vs 613 MiB/s (copy on xray-core)
- `shadowsocks-grpc-duplex-8` server leg (reference client) 0.04x: xray-core on ferrox 17 MiB/s vs xray-core on xray-core 404 MiB/s
- `shadowsocks-grpc-duplex-8` copy client leg (reference server): copy failed on xray-core vs xray-core on xray-core 404 MiB/s
- `shadowsocks-grpc-duplex-8` copy client leg (ferrox server): copy failed on ferrox vs xray-core on ferrox 17 MiB/s
- `shadowsocks-grpc-duplex-8` copy server leg (ferrox client): copy failed on ferrox
- `shadowsocks-grpc-duplex-8` copy self-pair: copy failed on ferrox vs xray-core on xray-core 404 MiB/s
- `shadowsocks-grpc-multi-down-8` server leg (reference client) 0.01x: xray-core on ferrox 4 MiB/s vs xray-core on xray-core 366 MiB/s
- `shadowsocks-grpc-multi-down-8` copy client leg (reference server) 0.36x: 142 MiB/s vs 394 MiB/s (xray-core-rust on xray-core)
- `shadowsocks-grpc-multi-down-8` copy client leg (ferrox server): copy failed on ferrox vs xray-core-rust on ferrox 341 MiB/s
- `shadowsocks-grpc-multi-down-8` copy server leg (ferrox client): copy failed on ferrox vs copy on xray-core 142 MiB/s
- `shadowsocks-grpc-multi-down-8` copy self-pair: copy failed on ferrox vs xray-core on xray-core 366 MiB/s
- `shadowsocks-grpc-up-1` server leg (reference client) 0.78x: xray-core on ferrox 319 MiB/s vs xray-core on xray-core 407 MiB/s
- `shadowsocks-grpc-up-1` copy client leg (reference server) 0.04x: 18 MiB/s vs 407 MiB/s (xray-core on xray-core)
- `shadowsocks-grpc-up-1` copy client leg (ferrox server) 0.04x: 17 MiB/s vs 422 MiB/s (xray-core-rust on ferrox)
- `shadowsocks-grpc-up-1` copy self-pair 0.04x: 17 MiB/s vs 407 MiB/s (xray-core on xray-core)
- `shadowsocks-hysteria-down-8` server leg (reference client) 0.42x: xray-core on ferrox 52 MiB/s vs xray-core on xray-core 125 MiB/s
- `shadowsocks-hysteria-down-8` copy client leg (reference server) 0.61x: 77 MiB/s vs 125 MiB/s (xray-core on xray-core)
- `shadowsocks-hysteria-down-8` copy client leg (ferrox server): copy failed on ferrox vs xray-core on ferrox 52 MiB/s
- `shadowsocks-hysteria-down-8` copy server leg (ferrox client): copy failed on ferrox vs copy on xray-core 77 MiB/s
- `shadowsocks-hysteria-down-8` copy self-pair: copy failed on ferrox vs xray-core on xray-core 125 MiB/s
- `shadowsocks-kcp-down-8` copy client leg (ferrox server): copy failed on ferrox vs xray-core on ferrox 57 MiB/s
- `shadowsocks-kcp-down-8` copy server leg (ferrox client): copy failed on ferrox vs copy on xray-core 38 MiB/s
- `shadowsocks-kcp-down-8` copy self-pair: copy failed on ferrox vs xray-core on xray-core 24 MiB/s
- `shadowsocks-raw-duplex-8` server leg (reference client) 0.87x: xray-core on ferrox 898 MiB/s vs xray-core on xray-core 1034 MiB/s
- `shadowsocks-raw-duplex-8` copy self-pair 0.85x: 880 MiB/s vs 1034 MiB/s (xray-core on xray-core)
- `shadowsocks-raw-mux-down-8` copy server leg (ferrox client) 0.69x: 623 MiB/s vs 903 MiB/s (copy on xray-core)
- `shadowsocks-raw-mux-duplex-8` server leg (reference client) 0.82x: xray-core on ferrox 422 MiB/s vs xray-core on xray-core 517 MiB/s
- `shadowsocks-raw-mux-duplex-8` copy server leg (ferrox client) 0.49x: 543 MiB/s vs 1101 MiB/s (copy on xray-core)
- `shadowsocks-raw-mux-up-1` server leg (reference client) 0.69x: xray-core on ferrox 933 MiB/s vs xray-core on xray-core 1345 MiB/s
- `shadowsocks-raw-mux-up-1` copy client leg (reference server) 0.80x: 1073 MiB/s vs 1345 MiB/s (xray-core on xray-core)
- `shadowsocks-raw-mux-up-1` copy server leg (ferrox client) 0.89x: 951 MiB/s vs 1073 MiB/s (copy on xray-core)
- `shadowsocks-raw-mux-up-1` copy self-pair 0.71x: 951 MiB/s vs 1345 MiB/s (xray-core on xray-core)
- `shadowsocks-raw-udp-8` copy client leg (reference server) 0.46x: 11 MiB/s vs 24 MiB/s (sing-box on xray-core)
- `shadowsocks-raw-udp-8` copy client leg (ferrox server) 0.39x: 11 MiB/s vs 29 MiB/s (xray-core-rust on ferrox)
- `shadowsocks-raw-udp-8` copy self-pair 0.50x: 11 MiB/s vs 22 MiB/s (xray-core on xray-core)
- `shadowsocks-raw-up-1` server leg (reference client) 0.86x: xray-core on ferrox 530 MiB/s vs xray-core on xray-core 620 MiB/s
- `shadowsocks-tls-grpc-down-8` server leg (reference client): xray-core landed no number on one of the two servers
- `shadowsocks-tls-grpc-duplex-8` server leg (reference client): xray-core landed no number on one of the two servers
- `shadowsocks-tls-grpc-duplex-8` copy client leg (reference server): copy failed on xray-core vs xray-core on xray-core 405 MiB/s
- `shadowsocks-tls-grpc-duplex-8` copy client leg (ferrox server): copy failed on ferrox
- `shadowsocks-tls-grpc-duplex-8` copy server leg (ferrox client): copy failed on ferrox
- `shadowsocks-tls-grpc-duplex-8` copy self-pair: copy failed on ferrox vs xray-core on xray-core 405 MiB/s
- `shadowsocks-tls-grpc-multi-down-8` server leg (reference client): xray-core landed no number on one of the two servers
- `shadowsocks-tls-grpc-multi-down-8` copy client leg (reference server) 0.42x: 136 MiB/s vs 325 MiB/s (xray-core-rust on xray-core)
- `shadowsocks-tls-grpc-up-1` server leg (reference client) 0.77x: xray-core on ferrox 300 MiB/s vs xray-core on xray-core 389 MiB/s
- `shadowsocks-tls-grpc-up-1` copy client leg (reference server) 0.05x: 18 MiB/s vs 389 MiB/s (xray-core on xray-core)
- `shadowsocks-tls-raw-duplex-8` copy client leg (ferrox server) 0.18x: 80 MiB/s vs 435 MiB/s (xray-core on ferrox)
- `shadowsocks-tls-raw-duplex-8` copy server leg (ferrox client) 0.16x: 80 MiB/s vs 515 MiB/s (copy on xray-core)
- `shadowsocks-tls-raw-duplex-8` copy self-pair 0.22x: 80 MiB/s vs 372 MiB/s (xray-core on xray-core)
- `shadowsocks-tls-raw-up-1` copy server leg (ferrox client) 0.89x: 446 MiB/s vs 502 MiB/s (copy on xray-core)
- `shadowsocks-tls-ws-duplex-8` copy client leg (ferrox server): copy failed on ferrox vs xray-core on ferrox 424 MiB/s
- `shadowsocks-tls-ws-duplex-8` copy server leg (ferrox client): copy failed on ferrox vs copy on xray-core 488 MiB/s
- `shadowsocks-tls-ws-duplex-8` copy self-pair: copy failed on ferrox vs xray-core on xray-core 422 MiB/s
- `shadowsocks-tls-xhttp-h1-down-8` server leg (reference client): xray-core landed no number on one of the two servers
- `shadowsocks-tls-xhttp-h1-down-8` copy client leg (ferrox server): copy failed on ferrox vs xray-core-rust on ferrox 631 MiB/s
- `shadowsocks-tls-xhttp-h1-down-8` copy server leg (ferrox client): copy failed on ferrox vs copy on xray-core 321 MiB/s
- `shadowsocks-tls-xhttp-h1-down-8` copy self-pair: copy failed on ferrox vs xray-core on xray-core 329 MiB/s
- `shadowsocks-tls-xhttp-h2-down-8` copy client leg (ferrox server) 0.82x: 539 MiB/s vs 657 MiB/s (xray-core-rust on ferrox)
- `shadowsocks-tls-xhttp-h3-down-8` copy client leg (reference server) 0.83x: 118 MiB/s vs 143 MiB/s (xray-core-rust on xray-core)
- `shadowsocks-tls-xhttp-h3-down-8` copy client leg (ferrox server): copy failed on ferrox vs xray-core on ferrox 175 MiB/s
- `shadowsocks-tls-xhttp-h3-down-8` copy server leg (ferrox client): copy failed on ferrox vs copy on xray-core 118 MiB/s
- `shadowsocks-tls-xhttp-h3-down-8` copy self-pair: copy failed on ferrox vs xray-core on xray-core 134 MiB/s
- `shadowsocks-ws-down-8` server leg (reference client) 0.90x: xray-core on ferrox 358 MiB/s vs xray-core on xray-core 400 MiB/s
- `shadowsocks-ws-duplex-8` copy client leg (ferrox server): copy failed on ferrox vs xray-core on ferrox 437 MiB/s
- `shadowsocks-ws-duplex-8` copy server leg (ferrox client): copy failed on ferrox vs copy on xray-core 750 MiB/s
- `shadowsocks-ws-duplex-8` copy self-pair: copy failed on ferrox vs xray-core on xray-core 484 MiB/s
- `shadowsocks-xhttp-down-8` copy client leg (reference server) 0.85x: 181 MiB/s vs 212 MiB/s (xray-core on xray-core)
- `shadowsocks-xhttp-packets-down-8` copy client leg (reference server) 0.82x: 219 MiB/s vs 267 MiB/s (xray-core on xray-core)
- `shadowsocks-xhttp-streamup-down-8` server leg (reference client): xray-core landed no number on one of the two servers
- `shadowsocks-xhttp-streamup-down-8` copy client leg (reference server) 0.90x: 225 MiB/s vs 252 MiB/s (xray-core on xray-core)
- `shadowsocks2022-grpc-down-8` server leg (reference client): xray-core landed no number on one of the two servers
- `shadowsocks2022-grpc-down-8` copy server leg (ferrox client) 0.63x: 433 MiB/s vs 689 MiB/s (copy on xray-core)
- `shadowsocks2022-grpc-down-8` copy self-pair 0.77x: 433 MiB/s vs 561 MiB/s (xray-core on xray-core)
- `shadowsocks2022-grpc-duplex-8` server leg (reference client): xray-core landed no number on one of the two servers
- `shadowsocks2022-grpc-duplex-8` copy client leg (reference server): copy failed on xray-core vs xray-core on xray-core 671 MiB/s
- `shadowsocks2022-grpc-duplex-8` copy client leg (ferrox server): copy failed on ferrox vs xray-core-rust on ferrox 807 MiB/s
- `shadowsocks2022-grpc-duplex-8` copy server leg (ferrox client): copy failed on ferrox
- `shadowsocks2022-grpc-duplex-8` copy self-pair: copy failed on ferrox vs xray-core on xray-core 671 MiB/s
- `shadowsocks2022-grpc-multi-down-8` server leg (reference client): xray-core landed no number on one of the two servers
- `shadowsocks2022-grpc-up-1` server leg (reference client) 0.62x: xray-core on ferrox 405 MiB/s vs xray-core on xray-core 653 MiB/s
- `shadowsocks2022-grpc-up-1` copy client leg (reference server) 0.01x: 9 MiB/s vs 653 MiB/s (xray-core on xray-core)
- `shadowsocks2022-grpc-up-1` copy self-pair 0.64x: 418 MiB/s vs 653 MiB/s (xray-core on xray-core)
- `shadowsocks2022-httpupgrade-ed-down-8` server leg (reference client): xray-core landed no number on one of the two servers
- `shadowsocks2022-hysteria-down-8` server leg (reference client) 0.30x: xray-core on ferrox 29 MiB/s vs xray-core on xray-core 98 MiB/s
- `shadowsocks2022-hysteria-down-8` copy client leg (reference server) 0.51x: 50 MiB/s vs 98 MiB/s (xray-core on xray-core)
- `shadowsocks2022-hysteria-down-8` copy client leg (ferrox server): copy failed on ferrox vs xray-core on ferrox 29 MiB/s
- `shadowsocks2022-hysteria-down-8` copy server leg (ferrox client): copy failed on ferrox vs copy on xray-core 50 MiB/s
- `shadowsocks2022-hysteria-down-8` copy self-pair: copy failed on ferrox vs xray-core on xray-core 98 MiB/s
- `shadowsocks2022-kcp-down-8` copy client leg (ferrox server): copy failed on ferrox vs xray-core on ferrox 73 MiB/s
- `shadowsocks2022-kcp-down-8` copy server leg (ferrox client): copy failed on ferrox vs copy on xray-core 34 MiB/s
- `shadowsocks2022-kcp-down-8` copy self-pair: copy failed on ferrox vs xray-core on xray-core 26 MiB/s
- `shadowsocks2022-raw-mux-down-8` server leg (reference client) 0.89x: xray-core on ferrox 178 MiB/s vs xray-core on xray-core 199 MiB/s
- `shadowsocks2022-raw-mux-down-8` copy client leg (reference server) 0.84x: 168 MiB/s vs 199 MiB/s (xray-core on xray-core)
- `shadowsocks2022-raw-mux-duplex-8` server leg (reference client) 0.56x: xray-core on ferrox 298 MiB/s vs xray-core on xray-core 536 MiB/s
- `shadowsocks2022-raw-mux-duplex-8` copy client leg (reference server) 0.71x: 382 MiB/s vs 536 MiB/s (xray-core on xray-core)
- `shadowsocks2022-raw-mux-duplex-8` copy self-pair 0.78x: 416 MiB/s vs 536 MiB/s (xray-core on xray-core)
- `shadowsocks2022-raw-mux-udp-8` copy client leg (reference server) 0.85x: 62 MiB/s vs 73 MiB/s (xray-core on xray-core)
- `shadowsocks2022-raw-mux-up-1` server leg (reference client) 0.58x: xray-core on ferrox 240 MiB/s vs xray-core on xray-core 415 MiB/s
- `shadowsocks2022-raw-mux-up-1` copy server leg (ferrox client) 0.63x: 273 MiB/s vs 432 MiB/s (copy on xray-core)
- `shadowsocks2022-raw-mux-up-1` copy self-pair 0.66x: 273 MiB/s vs 415 MiB/s (xray-core on xray-core)
- `shadowsocks2022-raw-udp-8` server leg (reference client) 0.63x: xray-core on ferrox 30 MiB/s vs xray-core on xray-core 47 MiB/s
- `shadowsocks2022-raw-udp-8` copy client leg (ferrox server) 0.73x: 27 MiB/s vs 37 MiB/s (sing-box on ferrox)
- `shadowsocks2022-raw-udp-8` copy server leg (ferrox client) 0.56x: 27 MiB/s vs 47 MiB/s (copy on xray-core)
- `shadowsocks2022-raw-udp-8` copy self-pair 0.56x: 27 MiB/s vs 47 MiB/s (xray-core on xray-core)
- `shadowsocks2022-raw-up-1` copy client leg (reference server) 0.84x: 686 MiB/s vs 812 MiB/s (sing-box on xray-core)
- `shadowsocks2022-tls-grpc-down-8` server leg (reference client): xray-core landed no number on one of the two servers
- `shadowsocks2022-tls-grpc-down-8` copy server leg (ferrox client) 0.69x: 404 MiB/s vs 586 MiB/s (copy on xray-core)
- `shadowsocks2022-tls-grpc-down-8` copy self-pair 0.80x: 404 MiB/s vs 503 MiB/s (xray-core on xray-core)
- `shadowsocks2022-tls-grpc-duplex-8` server leg (reference client): xray-core landed no number on one of the two servers
- `shadowsocks2022-tls-grpc-duplex-8` copy client leg (reference server): copy failed on xray-core vs xray-core on xray-core 432 MiB/s
- `shadowsocks2022-tls-grpc-duplex-8` copy self-pair 0.61x: 262 MiB/s vs 432 MiB/s (xray-core on xray-core)
- `shadowsocks2022-tls-grpc-multi-down-8` server leg (reference client): xray-core landed no number on one of the two servers
- `shadowsocks2022-tls-grpc-up-1` server leg (reference client) 0.65x: xray-core on ferrox 385 MiB/s vs xray-core on xray-core 592 MiB/s
- `shadowsocks2022-tls-grpc-up-1` copy client leg (reference server) 0.01x: 7 MiB/s vs 592 MiB/s (xray-core on xray-core)
- `shadowsocks2022-tls-grpc-up-1` copy self-pair 0.71x: 421 MiB/s vs 592 MiB/s (xray-core on xray-core)
- `shadowsocks2022-tls-httpupgrade-ed-down-8` server leg (reference client): xray-core landed no number on one of the two servers
- `shadowsocks2022-tls-raw-down-8` copy client leg (reference server) 0.85x: 413 MiB/s vs 486 MiB/s (xray-core on xray-core)
- `shadowsocks2022-tls-ws-down-8` copy client leg (reference server) 0.74x: 219 MiB/s vs 295 MiB/s (xray-core on xray-core)
- `shadowsocks2022-tls-ws-ed-down-8` copy client leg (reference server) 0.79x: 225 MiB/s vs 285 MiB/s (xray-core on xray-core)
- `shadowsocks2022-tls-ws-up-1` copy server leg (ferrox client) 0.83x: 357 MiB/s vs 433 MiB/s (copy on xray-core)
- `shadowsocks2022-tls-xhttp-h1-down-8` server leg (reference client): xray-core landed no number on one of the two servers
- `shadowsocks2022-tls-xhttp-h1-down-8` copy client leg (reference server) 0.64x: 192 MiB/s vs 299 MiB/s (xray-core on xray-core)
- `shadowsocks2022-tls-xhttp-h1-down-8` copy client leg (ferrox server): copy failed on ferrox
- `shadowsocks2022-tls-xhttp-h1-down-8` copy server leg (ferrox client): copy failed on ferrox vs copy on xray-core 192 MiB/s
- `shadowsocks2022-tls-xhttp-h1-down-8` copy self-pair: copy failed on ferrox vs xray-core on xray-core 299 MiB/s
- `shadowsocks2022-tls-xhttp-h2-down-8` copy client leg (reference server) 0.87x: 194 MiB/s vs 224 MiB/s (xray-core on xray-core)
- `shadowsocks2022-tls-xhttp-h3-down-8` server leg (reference client) 0.85x: xray-core on ferrox 125 MiB/s vs xray-core on xray-core 148 MiB/s
- `shadowsocks2022-tls-xhttp-h3-down-8` copy client leg (reference server) 0.47x: 69 MiB/s vs 148 MiB/s (xray-core on xray-core)
- `shadowsocks2022-tls-xhttp-h3-down-8` copy client leg (ferrox server): copy failed on ferrox vs xray-core on ferrox 125 MiB/s
- `shadowsocks2022-tls-xhttp-h3-down-8` copy server leg (ferrox client): copy failed on ferrox vs copy on xray-core 69 MiB/s
- `shadowsocks2022-tls-xhttp-h3-down-8` copy self-pair: copy failed on ferrox vs xray-core on xray-core 148 MiB/s
- `shadowsocks2022-xhttp-down-8` copy client leg (reference server) 0.68x: 174 MiB/s vs 256 MiB/s (xray-core on xray-core)
- `shadowsocks2022-xhttp-packets-down-8` copy client leg (reference server) 0.67x: 178 MiB/s vs 265 MiB/s (xray-core on xray-core)
- `shadowsocks2022-xhttp-streamone-down-8` copy client leg (reference server) 0.63x: 228 MiB/s vs 363 MiB/s (xray-core on xray-core)
- `shadowsocks2022-xhttp-streamup-down-8` copy client leg (reference server) 0.70x: 176 MiB/s vs 252 MiB/s (xray-core on xray-core)
- `shadowtls-tls-raw-down-64` server leg (reference client): sing-box landed no number on one of the two servers
- `shadowtls-tls-raw-down-8` server leg (reference client) 0.89x: sing-box on ferrox 681 MiB/s vs sing-box on sing-box 762 MiB/s
- `shadowtls-tls-raw-duplex-8` copy client leg (ferrox server): copy failed on ferrox vs sing-box on ferrox 618 MiB/s
- `shadowtls-tls-raw-duplex-8` copy server leg (ferrox client): copy failed on ferrox vs copy on sing-box 609 MiB/s
- `shadowtls-tls-raw-duplex-8` copy self-pair: copy failed on ferrox vs sing-box on sing-box 617 MiB/s
- `shadowtls-v1-tls-raw-down-1` server leg (reference client) 0.45x: sing-box on ferrox 1108 MiB/s vs sing-box on sing-box 2485 MiB/s
- `shadowtls-v1-tls-raw-down-1` copy client leg (reference server) 0.59x: 1475 MiB/s vs 2485 MiB/s (sing-box on sing-box)
- `shadowtls-v1-tls-raw-down-1` copy self-pair 0.57x: 1422 MiB/s vs 2485 MiB/s (sing-box on sing-box)
- `shadowtls-v1-tls-raw-down-16` server leg (reference client) 0.70x: sing-box on ferrox 1120 MiB/s vs sing-box on sing-box 1605 MiB/s
- `shadowtls-v1-tls-raw-down-16` copy client leg (reference server) 0.67x: 1067 MiB/s vs 1605 MiB/s (sing-box on sing-box)
- `shadowtls-v1-tls-raw-down-16` copy client leg (ferrox server) 0.64x: 720 MiB/s vs 1120 MiB/s (sing-box on ferrox)
- `shadowtls-v1-tls-raw-down-16` copy server leg (ferrox client) 0.67x: 720 MiB/s vs 1067 MiB/s (copy on sing-box)
- `shadowtls-v1-tls-raw-down-16` copy self-pair 0.45x: 720 MiB/s vs 1605 MiB/s (sing-box on sing-box)
- `shadowtls-v1-tls-raw-down-64` copy client leg (reference server) 0.81x: 487 MiB/s vs 603 MiB/s (sing-box on sing-box)
- `shadowtls-v1-tls-raw-down-64` copy client leg (ferrox server) 0.85x: 610 MiB/s vs 713 MiB/s (sing-box on ferrox)
- `shadowtls-v1-tls-raw-down-8` server leg (reference client) 0.82x: sing-box on ferrox 1709 MiB/s vs sing-box on sing-box 2091 MiB/s
- `shadowtls-v1-tls-raw-down-8` copy client leg (reference server) 0.74x: 1548 MiB/s vs 2091 MiB/s (sing-box on sing-box)
- `shadowtls-v1-tls-raw-down-8` copy client leg (ferrox server) 0.72x: 1226 MiB/s vs 1709 MiB/s (sing-box on ferrox)
- `shadowtls-v1-tls-raw-down-8` copy server leg (ferrox client) 0.79x: 1226 MiB/s vs 1548 MiB/s (copy on sing-box)
- `shadowtls-v1-tls-raw-down-8` copy self-pair 0.59x: 1226 MiB/s vs 2091 MiB/s (sing-box on sing-box)
- `shadowtls-v1-tls-raw-duplex-8` server leg (reference client) 0.83x: sing-box on ferrox 2386 MiB/s vs sing-box on sing-box 2868 MiB/s
- `shadowtls-v1-tls-raw-duplex-8` copy client leg (reference server) 0.78x: 2233 MiB/s vs 2868 MiB/s (sing-box on sing-box)
- `shadowtls-v1-tls-raw-duplex-8` copy client leg (ferrox server) 0.89x: 2123 MiB/s vs 2386 MiB/s (sing-box on ferrox)
- `shadowtls-v1-tls-raw-duplex-8` copy self-pair 0.74x: 2123 MiB/s vs 2868 MiB/s (sing-box on sing-box)
- `shadowtls-v1-tls-raw-tcp-latency-1` server leg (reference client) 0.74x: sing-box on ferrox 0 MiB/s vs sing-box on sing-box 1 MiB/s
- `shadowtls-v1-tls-raw-tcp-latency-1` copy client leg (reference server) 0.77x: 0 MiB/s vs 1 MiB/s (sing-box on sing-box)
- `shadowtls-v1-tls-raw-tcp-latency-1` copy server leg (ferrox client) 0.86x: 0 MiB/s vs 0 MiB/s (copy on sing-box)
- `shadowtls-v1-tls-raw-tcp-latency-1` copy self-pair 0.67x: 0 MiB/s vs 1 MiB/s (sing-box on sing-box)
- `shadowtls-v1-tls-raw-up-1` copy client leg (reference server) 0.88x: 1280 MiB/s vs 1463 MiB/s (sing-box on sing-box)
- `shadowtls-v2-tls-raw-down-16` server leg (reference client) 0.86x: sing-box on ferrox 1145 MiB/s vs sing-box on sing-box 1334 MiB/s
- `shadowtls-v2-tls-raw-down-64` server leg (reference client) 0.88x: sing-box on ferrox 917 MiB/s vs sing-box on sing-box 1047 MiB/s
- `shadowtls-v2-tls-raw-down-8` server leg (reference client) 0.83x: sing-box on ferrox 1213 MiB/s vs sing-box on sing-box 1454 MiB/s
- `shadowtls-v2-tls-raw-down-8` copy server leg (ferrox client) 0.89x: 1630 MiB/s vs 1829 MiB/s (copy on sing-box)
- `shadowtls-v2-tls-raw-tcp-latency-1` server leg (reference client) 0.70x: sing-box on ferrox 1 MiB/s vs sing-box on sing-box 1 MiB/s
- `shadowtls-v2-tls-raw-tcp-latency-1` copy server leg (ferrox client) 0.74x: 1 MiB/s vs 1 MiB/s (copy on sing-box)
- `shadowtls-v2-tls-raw-tcp-latency-1` copy self-pair 0.71x: 1 MiB/s vs 1 MiB/s (sing-box on sing-box)
- `snell-obfs-http-raw-down-8` server leg (reference client) 0.85x: sing-box on ferrox 348 MiB/s vs sing-box on sing-box 409 MiB/s
- `snell-raw-down-8` server leg (reference client) 0.78x: sing-box on ferrox 367 MiB/s vs sing-box on sing-box 467 MiB/s
- `snell-raw-duplex-8` server leg (reference client) 0.87x: sing-box on ferrox 425 MiB/s vs sing-box on sing-box 487 MiB/s
- `socks-raw-down-8` copy client leg (reference server) 0.84x: 2582 MiB/s vs 3071 MiB/s (xray-core on xray-core)
- `trojan-grpc-down-8` server leg (reference client) 0.24x: xray-core on ferrox 106 MiB/s vs xray-core on xray-core 433 MiB/s
- `trojan-grpc-duplex-8` copy client leg (ferrox server): copy failed on ferrox vs zeronet on ferrox 1376 MiB/s
- `trojan-grpc-duplex-8` copy server leg (ferrox client): copy failed on ferrox vs copy on xray-core 1028 MiB/s
- `trojan-grpc-duplex-8` copy self-pair: copy failed on ferrox vs xray-core on xray-core 761 MiB/s
- `trojan-grpc-multi-down-8` server leg (reference client) 0.75x: xray-core on ferrox 436 MiB/s vs xray-core on xray-core 582 MiB/s
- `trojan-grpc-up-1` server leg (reference client) 0.85x: xray-core on ferrox 405 MiB/s vs xray-core on xray-core 476 MiB/s
- `trojan-httpupgrade-down-8` server leg (reference client) 0.54x: xray-core on ferrox 281 MiB/s vs xray-core on xray-core 516 MiB/s
- `trojan-httpupgrade-down-8` copy client leg (reference server) 0.57x: 927 MiB/s vs 1632 MiB/s (sing-box on xray-core)
- `trojan-hysteria-down-8` server leg (reference client) 0.17x: xray-core on ferrox 21 MiB/s vs xray-core on xray-core 125 MiB/s
- `trojan-hysteria-down-8` copy client leg (reference server) 0.68x: 85 MiB/s vs 125 MiB/s (xray-core on xray-core)
- `trojan-hysteria-down-8` copy self-pair 0.82x: 102 MiB/s vs 125 MiB/s (xray-core on xray-core)
- `trojan-kcp-down-8` copy client leg (ferrox server): copy failed on ferrox vs xray-core on ferrox 56 MiB/s
- `trojan-kcp-down-8` copy server leg (ferrox client): copy failed on ferrox vs copy on xray-core 28 MiB/s
- `trojan-kcp-down-8` copy self-pair: copy failed on ferrox vs xray-core on xray-core 24 MiB/s
- `trojan-raw-down-8` copy server leg (ferrox client) 0.88x: 2007 MiB/s vs 2277 MiB/s (copy on xray-core)
- `trojan-raw-duplex-8` server leg (reference client) 0.60x: xray-core on ferrox 624 MiB/s vs xray-core on xray-core 1038 MiB/s
- `trojan-raw-duplex-8` copy server leg (ferrox client) 0.87x: 1688 MiB/s vs 1932 MiB/s (copy on xray-core)
- `trojan-raw-idle-100` server leg (reference client): xray-core landed no number on one of the two servers
- `trojan-raw-idle-100` copy client leg (ferrox server): copy failed on ferrox
- `trojan-raw-idle-100` copy server leg (ferrox client): copy failed on ferrox vs copy on xray-core 0 MiB/s
- `trojan-raw-idle-100` copy self-pair: copy failed on ferrox vs xray-core on xray-core 0 MiB/s
- `trojan-raw-mux-down-8` copy server leg (ferrox client) 0.70x: 1039 MiB/s vs 1482 MiB/s (copy on xray-core)
- `trojan-raw-mux-duplex-8` server leg (reference client) 0.53x: xray-core on ferrox 432 MiB/s vs xray-core on xray-core 811 MiB/s
- `trojan-raw-mux-duplex-8` copy server leg (ferrox client) 0.51x: 1106 MiB/s vs 2182 MiB/s (copy on xray-core)
- `trojan-raw-mux-udp-8` copy server leg (ferrox client) 0.89x: 74 MiB/s vs 83 MiB/s (copy on xray-core)
- `trojan-raw-mux-up-1` server leg (reference client) 0.46x: xray-core on ferrox 369 MiB/s vs xray-core on xray-core 797 MiB/s
- `trojan-raw-udp-8` server leg (reference client) 0.18x: xray-core on ferrox 13 MiB/s vs xray-core on xray-core 70 MiB/s
- `trojan-raw-udp-8` copy server leg (ferrox client) 0.19x: 13 MiB/s vs 69 MiB/s (copy on xray-core)
- `trojan-raw-udp-8` copy self-pair 0.18x: 13 MiB/s vs 70 MiB/s (xray-core on xray-core)
- `trojan-raw-up-1` copy client leg (ferrox server) 0.81x: 1318 MiB/s vs 1634 MiB/s (sing-box on ferrox)
- `trojan-raw-up-1` copy server leg (ferrox client) 0.83x: 1318 MiB/s vs 1592 MiB/s (copy on xray-core)
- `trojan-tls-grpc-down-8` server leg (reference client) 0.17x: xray-core on ferrox 54 MiB/s vs xray-core on xray-core 314 MiB/s
- `trojan-tls-grpc-duplex-8` copy client leg (reference server): copy failed on xray-core vs zeronet on xray-core 880 MiB/s
- `trojan-tls-grpc-duplex-8` copy client leg (ferrox server): copy failed on ferrox vs zeronet on ferrox 983 MiB/s
- `trojan-tls-grpc-duplex-8` copy server leg (ferrox client): copy failed on ferrox
- `trojan-tls-grpc-duplex-8` copy self-pair: copy failed on ferrox vs xray-core on xray-core 648 MiB/s
- `trojan-tls-grpc-multi-down-8` server leg (reference client) 0.88x: xray-core on ferrox 429 MiB/s vs xray-core on xray-core 489 MiB/s
- `trojan-tls-grpc-multi-down-8` copy client leg (reference server): copy failed on xray-core vs xray-core-rust on xray-core 705 MiB/s
- `trojan-tls-grpc-up-1` server leg (reference client) 0.60x: xray-core on ferrox 457 MiB/s vs xray-core on xray-core 756 MiB/s
- `trojan-tls-grpc-up-1` copy client leg (reference server): copy failed on xray-core vs xray-core-rust on xray-core 1450 MiB/s
- `trojan-tls-grpc-up-1` copy client leg (ferrox server): copy failed on ferrox vs xray-core-rust on ferrox 1079 MiB/s
- `trojan-tls-grpc-up-1` copy server leg (ferrox client): copy failed on ferrox
- `trojan-tls-grpc-up-1` copy self-pair: copy failed on ferrox vs xray-core on xray-core 756 MiB/s
- `trojan-tls-httpupgrade-ed-down-8` server leg (reference client) 0.88x: xray-core on ferrox 423 MiB/s vs xray-core on xray-core 479 MiB/s
- `trojan-tls-raw-up-1` copy client leg (ferrox server) 0.89x: 691 MiB/s vs 779 MiB/s (zeronet on ferrox)
- `trojan-tls-ws-down-8` copy client leg (reference server) 0.70x: 334 MiB/s vs 477 MiB/s (zeronet on xray-core)
- `trojan-tls-ws-ed-down-8` copy client leg (reference server) 0.74x: 452 MiB/s vs 607 MiB/s (zeronet on xray-core)
- `trojan-tls-ws-up-1` server leg (reference client) 0.79x: xray-core on ferrox 156 MiB/s vs xray-core on xray-core 198 MiB/s
- `trojan-tls-xhttp-h1-down-8` copy client leg (reference server) 0.74x: 155 MiB/s vs 209 MiB/s (xray-core on xray-core)
- `trojan-tls-xhttp-h2-down-8` server leg (reference client) 0.79x: xray-core on ferrox 151 MiB/s vs xray-core on xray-core 190 MiB/s
- `trojan-tls-xhttp-h2-down-8` copy client leg (reference server) 0.90x: 180 MiB/s vs 201 MiB/s (xray-core-rust on xray-core)
- `trojan-tls-xhttp-h3-down-8` copy client leg (reference server) 0.52x: 43 MiB/s vs 82 MiB/s (xray-core on xray-core)
- `trojan-tls-xhttp-h3-down-8` copy client leg (ferrox server) 0.49x: 41 MiB/s vs 84 MiB/s (xray-core on ferrox)
- `trojan-tls-xhttp-h3-down-8` copy self-pair 0.50x: 41 MiB/s vs 82 MiB/s (xray-core on xray-core)
- `trojan-ws-down-8` server leg (reference client) 0.63x: xray-core on ferrox 254 MiB/s vs xray-core on xray-core 404 MiB/s
- `trojan-ws-down-8` copy client leg (reference server) 0.64x: 796 MiB/s vs 1236 MiB/s (zeronet on xray-core)
- `trojan-ws-duplex-8` copy client leg (reference server) 0.74x: 716 MiB/s vs 967 MiB/s (zeronet on xray-core)
- `trojan-ws-ed-down-8` copy client leg (reference server) 0.57x: 788 MiB/s vs 1378 MiB/s (zeronet on xray-core)
- `trojan-ws-up-1` copy client leg (reference server) 0.89x: 922 MiB/s vs 1041 MiB/s (zeronet on xray-core)
- `trojan-ws-up-1` copy client leg (ferrox server) 0.57x: 733 MiB/s vs 1296 MiB/s (sing-box on ferrox)
- `trojan-ws-up-1` copy server leg (ferrox client) 0.79x: 733 MiB/s vs 922 MiB/s (copy on xray-core)
- `trojan-xhttp-down-8` copy client leg (reference server) 0.89x: 347 MiB/s vs 391 MiB/s (xray-core on xray-core)
- `trojan-xhttp-streamone-down-8` copy client leg (reference server) 0.81x: 188 MiB/s vs 233 MiB/s (xray-core on xray-core)
- `trojan-xhttp-streamup-down-8` server leg (reference client): xray-core landed no number on one of the two servers
- `trojan-xhttp-streamup-down-8` copy client leg (reference server) 0.83x: 188 MiB/s vs 225 MiB/s (xray-core on xray-core)
- `tuic-raw-down-8` server leg (reference client) 0.56x: sing-box on ferrox 46 MiB/s vs sing-box on sing-box 82 MiB/s
- `tuic-raw-down-8` copy client leg (reference server) 0.21x: 17 MiB/s vs 82 MiB/s (sing-box on sing-box)
- `tuic-raw-down-8` copy client leg (ferrox server) 0.22x: 10 MiB/s vs 46 MiB/s (sing-box on ferrox)
- `tuic-raw-down-8` copy server leg (ferrox client) 0.60x: 10 MiB/s vs 17 MiB/s (copy on sing-box)
- `tuic-raw-down-8` copy self-pair 0.12x: 10 MiB/s vs 82 MiB/s (sing-box on sing-box)
- `tuic-raw-duplex-8` server leg (reference client) 0.34x: sing-box on ferrox 69 MiB/s vs sing-box on sing-box 200 MiB/s
- `tuic-raw-duplex-8` copy client leg (reference server) 0.29x: 57 MiB/s vs 200 MiB/s (sing-box on sing-box)
- `tuic-raw-duplex-8` copy client leg (ferrox server) 0.27x: 19 MiB/s vs 69 MiB/s (sing-box on ferrox)
- `tuic-raw-duplex-8` copy server leg (ferrox client) 0.33x: 19 MiB/s vs 57 MiB/s (copy on sing-box)
- `tuic-raw-duplex-8` copy self-pair 0.09x: 19 MiB/s vs 200 MiB/s (sing-box on sing-box)
- `tuic-raw-udp-8` server leg (reference client) 0.86x: sing-box on ferrox 29 MiB/s vs sing-box on sing-box 34 MiB/s
- `tuic-raw-udp-8` copy client leg (reference server) 0.38x: 13 MiB/s vs 34 MiB/s (sing-box on sing-box)
- `tuic-raw-udp-8` copy client leg (ferrox server) 0.39x: 12 MiB/s vs 29 MiB/s (sing-box on ferrox)
- `tuic-raw-udp-8` copy server leg (ferrox client) 0.88x: 12 MiB/s vs 13 MiB/s (copy on sing-box)
- `tuic-raw-udp-8` copy self-pair 0.34x: 12 MiB/s vs 34 MiB/s (sing-box on sing-box)
- `tuic-raw-up-1` server leg (reference client) 0.16x: sing-box on ferrox 19 MiB/s vs sing-box on sing-box 114 MiB/s
- `tuic-raw-up-1` copy client leg (reference server) 0.36x: 55 MiB/s vs 153 MiB/s (zeronet on sing-box)
- `tuic-raw-up-1` copy client leg (ferrox server) 0.61x: 11 MiB/s vs 19 MiB/s (sing-box on ferrox)
- `tuic-raw-up-1` copy server leg (ferrox client) 0.20x: 11 MiB/s vs 55 MiB/s (copy on sing-box)
- `tuic-raw-up-1` copy self-pair 0.10x: 11 MiB/s vs 114 MiB/s (sing-box on sing-box)
- `vless-encryption-raw-down-8` server leg (reference client) 0.42x: xray-core on ferrox 72 MiB/s vs xray-core on xray-core 172 MiB/s
- `vless-encryption-reality-raw-down-8` server leg (reference client) 0.44x: xray-core on ferrox 63 MiB/s vs xray-core on xray-core 142 MiB/s
- `vless-encryption-tls-raw-down-8` server leg (reference client) 0.47x: xray-core on ferrox 63 MiB/s vs xray-core on xray-core 136 MiB/s
- `vless-grpc-bulk-down-1` copy client leg (reference server) 0.72x: 277 MiB/s vs 386 MiB/s (zeronet on xray-core)
- `vless-grpc-bulk-down-1` copy client leg (ferrox server) 0.85x: 411 MiB/s vs 482 MiB/s (zeronet on ferrox)
- `vless-grpc-bulk-down-1` splice client leg (reference server) 0.72x: 279 MiB/s vs 386 MiB/s (zeronet on xray-core)
- `vless-grpc-bulk-down-1` splice client leg (ferrox server) 0.83x: 401 MiB/s vs 482 MiB/s (zeronet on ferrox)
- `vless-grpc-down-8` server leg (reference client) 0.32x: xray-core on ferrox 40 MiB/s vs xray-core on xray-core 123 MiB/s
- `vless-grpc-duplex-8` copy client leg (reference server) 0.82x: 562 MiB/s vs 682 MiB/s (xray-core-rust on xray-core)
- `vless-grpc-duplex-8` copy client leg (ferrox server): copy failed on ferrox vs zeronet on ferrox 755 MiB/s
- `vless-grpc-duplex-8` copy server leg (ferrox client): copy failed on ferrox vs copy on xray-core 562 MiB/s
- `vless-grpc-duplex-8` copy self-pair: copy failed on ferrox vs xray-core on xray-core 416 MiB/s
- `vless-grpc-duplex-8` splice client leg (reference server) 0.83x: 565 MiB/s vs 682 MiB/s (xray-core-rust on xray-core)
- `vless-grpc-duplex-8` splice client leg (ferrox server): splice failed on ferrox vs zeronet on ferrox 755 MiB/s
- `vless-grpc-duplex-8` splice server leg (ferrox client): splice failed on ferrox vs splice on xray-core 565 MiB/s
- `vless-grpc-duplex-8` splice self-pair: splice failed on ferrox vs xray-core on xray-core 416 MiB/s
- `vless-grpc-multi-down-8` server leg (reference client) 0.65x: xray-core on ferrox 103 MiB/s vs xray-core on xray-core 159 MiB/s
- `vless-grpc-up-1` copy client leg (reference server) 0.14x: 112 MiB/s vs 789 MiB/s (xray-core-rust on xray-core)
- `vless-grpc-up-1` splice client leg (reference server) 0.12x: 93 MiB/s vs 789 MiB/s (xray-core-rust on xray-core)
- `vless-httpupgrade-down-8` copy client leg (reference server) 0.43x: 503 MiB/s vs 1174 MiB/s (sing-box on xray-core)
- `vless-httpupgrade-down-8` splice client leg (reference server) 0.43x: 501 MiB/s vs 1174 MiB/s (sing-box on xray-core)
- `vless-httpupgrade-duplex-8` copy client leg (reference server) 0.77x: 652 MiB/s vs 850 MiB/s (sing-box on xray-core)
- `vless-httpupgrade-duplex-8` splice client leg (reference server) 0.74x: 625 MiB/s vs 850 MiB/s (sing-box on xray-core)
- `vless-hysteria-down-8` server leg (reference client) 0.27x: xray-core on ferrox 27 MiB/s vs xray-core on xray-core 103 MiB/s
- `vless-hysteria-duplex-8` server leg (reference client) 0.16x: xray-core on ferrox 35 MiB/s vs xray-core on xray-core 228 MiB/s
- `vless-hysteria-duplex-8` copy client leg (reference server) 0.39x: 89 MiB/s vs 228 MiB/s (xray-core on xray-core)
- `vless-hysteria-duplex-8` copy server leg (ferrox client) 0.52x: 46 MiB/s vs 89 MiB/s (copy on xray-core)
- `vless-hysteria-duplex-8` copy self-pair 0.20x: 46 MiB/s vs 228 MiB/s (xray-core on xray-core)
- `vless-hysteria-duplex-8` splice client leg (reference server) 0.43x: 98 MiB/s vs 228 MiB/s (xray-core on xray-core)
- `vless-hysteria-duplex-8` splice server leg (ferrox client) 0.49x: 48 MiB/s vs 98 MiB/s (splice on xray-core)
- `vless-hysteria-duplex-8` splice self-pair 0.21x: 48 MiB/s vs 228 MiB/s (xray-core on xray-core)
- `vless-hysteria-up-1` copy client leg (reference server) 0.11x: 3 MiB/s vs 30 MiB/s (xray-core on xray-core)
- `vless-hysteria-up-1` copy client leg (ferrox server) 0.59x: 46 MiB/s vs 79 MiB/s (xray-core on ferrox)
- `vless-hysteria-up-1` splice client leg (reference server) 0.12x: 3 MiB/s vs 30 MiB/s (xray-core on xray-core)
- `vless-hysteria-up-1` splice client leg (ferrox server) 0.63x: 50 MiB/s vs 79 MiB/s (xray-core on ferrox)
- `vless-kcp-down-8` splice client leg (ferrox server): splice failed on ferrox vs xray-core on ferrox 49 MiB/s
- `vless-kcp-down-8` splice server leg (ferrox client): splice failed on ferrox vs splice on xray-core 30 MiB/s
- `vless-kcp-down-8` splice self-pair: splice failed on ferrox vs xray-core on xray-core 21 MiB/s
- `vless-kcp-duplex-8` server leg (reference client): xray-core landed no number on one of the two servers
- `vless-kcp-duplex-8` copy client leg (reference server): copy failed on xray-core vs xray-core on xray-core 58 MiB/s
- `vless-kcp-duplex-8` copy client leg (ferrox server): copy failed on ferrox
- `vless-kcp-duplex-8` copy server leg (ferrox client): copy failed on ferrox
- `vless-kcp-duplex-8` copy self-pair: copy failed on ferrox vs xray-core on xray-core 58 MiB/s
- `vless-kcp-duplex-8` splice client leg (reference server): splice failed on xray-core vs xray-core on xray-core 58 MiB/s
- `vless-kcp-duplex-8` splice client leg (ferrox server): splice failed on ferrox
- `vless-kcp-duplex-8` splice server leg (ferrox client): splice failed on ferrox
- `vless-kcp-duplex-8` splice self-pair: splice failed on ferrox vs xray-core on xray-core 58 MiB/s
- `vless-kcp-up-1` copy client leg (ferrox server): copy failed on ferrox vs xray-core on ferrox 5 MiB/s
- `vless-kcp-up-1` copy server leg (ferrox client): copy failed on ferrox vs copy on xray-core 18 MiB/s
- `vless-kcp-up-1` copy self-pair: copy failed on ferrox vs xray-core on xray-core 5 MiB/s
- `vless-kcp-up-1` splice client leg (ferrox server): splice failed on ferrox vs xray-core on ferrox 5 MiB/s
- `vless-kcp-up-1` splice server leg (ferrox client): splice failed on ferrox vs splice on xray-core 18 MiB/s
- `vless-kcp-up-1` splice self-pair: splice failed on ferrox vs xray-core on xray-core 5 MiB/s
- `vless-raw-down-1` copy client leg (reference server) 0.88x: 902 MiB/s vs 1019 MiB/s (sing-box on xray-core)
- `vless-raw-down-1` copy client leg (ferrox server) 0.62x: 1038 MiB/s vs 1682 MiB/s (sing-box on ferrox)
- `vless-raw-down-1` splice client leg (ferrox server) 0.51x: 862 MiB/s vs 1682 MiB/s (sing-box on ferrox)
- `vless-raw-down-16` copy client leg (reference server) 0.63x: 850 MiB/s vs 1345 MiB/s (sing-box on xray-core)
- `vless-raw-down-16` copy client leg (ferrox server) 0.55x: 562 MiB/s vs 1023 MiB/s (sing-box on ferrox)
- `vless-raw-down-16` copy server leg (ferrox client) 0.66x: 562 MiB/s vs 850 MiB/s (copy on xray-core)
- `vless-raw-down-16` splice client leg (reference server) 0.62x: 837 MiB/s vs 1345 MiB/s (sing-box on xray-core)
- `vless-raw-down-16` splice client leg (ferrox server) 0.51x: 521 MiB/s vs 1023 MiB/s (sing-box on ferrox)
- `vless-raw-down-16` splice server leg (ferrox client) 0.62x: 521 MiB/s vs 837 MiB/s (splice on xray-core)
- `vless-raw-down-64` copy client leg (reference server) 0.28x: 445 MiB/s vs 1578 MiB/s (sing-box on xray-core)
- `vless-raw-down-64` copy client leg (ferrox server) 0.14x: 219 MiB/s vs 1608 MiB/s (sing-box on ferrox)
- `vless-raw-down-64` copy server leg (ferrox client) 0.49x: 219 MiB/s vs 445 MiB/s (copy on xray-core)
- `vless-raw-down-64` copy self-pair 0.57x: 219 MiB/s vs 386 MiB/s (xray-core on xray-core)
- `vless-raw-down-64` splice client leg (reference server) 0.28x: 446 MiB/s vs 1578 MiB/s (sing-box on xray-core)
- `vless-raw-down-64` splice client leg (ferrox server) 0.17x: 276 MiB/s vs 1608 MiB/s (sing-box on ferrox)
- `vless-raw-down-64` splice server leg (ferrox client) 0.62x: 276 MiB/s vs 446 MiB/s (splice on xray-core)
- `vless-raw-down-64` splice self-pair 0.72x: 276 MiB/s vs 386 MiB/s (xray-core on xray-core)
- `vless-raw-down-8` copy client leg (reference server) 0.77x: 1071 MiB/s vs 1396 MiB/s (sing-box on xray-core)
- `vless-raw-down-8` copy server leg (ferrox client) 0.90x: 963 MiB/s vs 1071 MiB/s (copy on xray-core)
- `vless-raw-down-8` splice client leg (reference server) 0.71x: 988 MiB/s vs 1396 MiB/s (sing-box on xray-core)
- `vless-raw-duplex-16` server leg (reference client) 0.75x: xray-core on ferrox 996 MiB/s vs xray-core on xray-core 1327 MiB/s
- `vless-raw-duplex-16` copy client leg (reference server) 0.52x: 908 MiB/s vs 1737 MiB/s (sing-box on xray-core)
- `vless-raw-duplex-16` copy client leg (ferrox server): copy failed on ferrox vs zeronet on ferrox 1297 MiB/s
- `vless-raw-duplex-16` copy server leg (ferrox client): copy failed on ferrox vs copy on xray-core 908 MiB/s
- `vless-raw-duplex-16` copy self-pair: copy failed on ferrox vs xray-core on xray-core 1327 MiB/s
- `vless-raw-duplex-16` splice client leg (reference server) 0.56x: 974 MiB/s vs 1737 MiB/s (sing-box on xray-core)
- `vless-raw-duplex-16` splice client leg (ferrox server): splice failed on ferrox vs zeronet on ferrox 1297 MiB/s
- `vless-raw-duplex-16` splice server leg (ferrox client): splice failed on ferrox vs splice on xray-core 974 MiB/s
- `vless-raw-duplex-16` splice self-pair: splice failed on ferrox vs xray-core on xray-core 1327 MiB/s
- `vless-raw-duplex-64` copy client leg (reference server) 0.60x: 695 MiB/s vs 1158 MiB/s (sing-box on xray-core)
- `vless-raw-duplex-64` copy client leg (ferrox server): copy failed on ferrox vs zeronet on ferrox 1679 MiB/s
- `vless-raw-duplex-64` copy server leg (ferrox client): copy failed on ferrox vs copy on xray-core 695 MiB/s
- `vless-raw-duplex-64` copy self-pair: copy failed on ferrox vs xray-core on xray-core 1090 MiB/s
- `vless-raw-duplex-64` splice client leg (reference server) 0.60x: 699 MiB/s vs 1158 MiB/s (sing-box on xray-core)
- `vless-raw-duplex-64` splice client leg (ferrox server): splice failed on ferrox vs zeronet on ferrox 1679 MiB/s
- `vless-raw-duplex-64` splice server leg (ferrox client): splice failed on ferrox vs splice on xray-core 699 MiB/s
- `vless-raw-duplex-64` splice self-pair: splice failed on ferrox vs xray-core on xray-core 1090 MiB/s
- `vless-raw-duplex-8` server leg (reference client) 0.63x: xray-core on ferrox 837 MiB/s vs xray-core on xray-core 1329 MiB/s
- `vless-raw-duplex-8` copy client leg (reference server) 0.83x: 1257 MiB/s vs 1506 MiB/s (sing-box on xray-core)
- `vless-raw-duplex-8` copy client leg (ferrox server) 0.88x: 1103 MiB/s vs 1260 MiB/s (zeronet on ferrox)
- `vless-raw-duplex-8` copy server leg (ferrox client) 0.88x: 1103 MiB/s vs 1257 MiB/s (copy on xray-core)
- `vless-raw-duplex-8` copy self-pair 0.83x: 1103 MiB/s vs 1329 MiB/s (xray-core on xray-core)
- `vless-raw-duplex-8` splice client leg (reference server) 0.85x: 1280 MiB/s vs 1506 MiB/s (sing-box on xray-core)
- `vless-raw-duplex-8` splice client leg (ferrox server): splice failed on ferrox vs zeronet on ferrox 1260 MiB/s
- `vless-raw-duplex-8` splice server leg (ferrox client): splice failed on ferrox vs splice on xray-core 1280 MiB/s
- `vless-raw-duplex-8` splice self-pair: splice failed on ferrox vs xray-core on xray-core 1329 MiB/s
- `vless-raw-idle-100` server leg (reference client): xray-core landed no number on one of the two servers
- `vless-raw-idle-100` copy client leg (ferrox server): copy failed on ferrox
- `vless-raw-idle-100` copy server leg (ferrox client): copy failed on ferrox vs copy on xray-core 0 MiB/s
- `vless-raw-idle-100` copy self-pair: copy failed on ferrox vs xray-core on xray-core 0 MiB/s
- `vless-raw-idle-100` splice client leg (ferrox server): splice failed on ferrox
- `vless-raw-idle-100` splice server leg (ferrox client): splice failed on ferrox vs splice on xray-core 0 MiB/s
- `vless-raw-idle-100` splice self-pair: splice failed on ferrox vs xray-core on xray-core 0 MiB/s
- `vless-raw-idle-1000` server leg (reference client): xray-core landed no number on one of the two servers
- `vless-raw-idle-1000` copy client leg (ferrox server): copy failed on ferrox
- `vless-raw-idle-1000` copy server leg (ferrox client): copy failed on ferrox vs copy on xray-core 0 MiB/s
- `vless-raw-idle-1000` copy self-pair: copy failed on ferrox vs xray-core on xray-core 0 MiB/s
- `vless-raw-idle-1000` splice client leg (ferrox server): splice failed on ferrox
- `vless-raw-idle-1000` splice server leg (ferrox client): splice failed on ferrox vs splice on xray-core 0 MiB/s
- `vless-raw-idle-1000` splice self-pair: splice failed on ferrox vs xray-core on xray-core 0 MiB/s
- `vless-raw-mixed-8` copy client leg (reference server) 0.68x: 20 MiB/s vs 29 MiB/s (sing-box on xray-core)
- `vless-raw-mixed-8` copy client leg (ferrox server) 0.89x: 7 MiB/s vs 8 MiB/s (sing-box on ferrox)
- `vless-raw-mixed-8` copy server leg (ferrox client) 0.35x: 7 MiB/s vs 20 MiB/s (copy on xray-core)
- `vless-raw-mixed-8` splice client leg (reference server) 0.84x: 24 MiB/s vs 29 MiB/s (sing-box on xray-core)
- `vless-raw-mixed-8` splice server leg (ferrox client) 0.31x: 8 MiB/s vs 24 MiB/s (splice on xray-core)
- `vless-raw-mux-down-8` copy client leg (reference server) 0.87x: 177 MiB/s vs 204 MiB/s (xray-core-rust on xray-core)
- `vless-raw-mux-down-8` splice client leg (reference server) 0.87x: 178 MiB/s vs 204 MiB/s (xray-core-rust on xray-core)
- `vless-raw-mux-duplex-8` server leg (reference client) 0.78x: xray-core on ferrox 269 MiB/s vs xray-core on xray-core 346 MiB/s
- `vless-raw-mux-duplex-8` copy client leg (reference server) 0.57x: 324 MiB/s vs 572 MiB/s (zeronet on xray-core)
- `vless-raw-mux-duplex-8` splice client leg (reference server) 0.57x: 324 MiB/s vs 572 MiB/s (zeronet on xray-core)
- `vless-raw-mux-mixed-8` copy server leg (ferrox client) 0.58x: 18 MiB/s vs 30 MiB/s (copy on xray-core)
- `vless-raw-mux-mixed-8` splice server leg (ferrox client) 0.61x: 16 MiB/s vs 25 MiB/s (splice on xray-core)
- `vless-raw-mux-up-1` server leg (reference client) 0.70x: xray-core on ferrox 634 MiB/s vs xray-core on xray-core 905 MiB/s
- `vless-raw-mux-up-1` splice server leg (ferrox client) 0.79x: 875 MiB/s vs 1103 MiB/s (splice on xray-core)
- `vless-raw-reconnect-16` server leg (reference client): xray-core landed no number on one of the two servers
- `vless-raw-reconnect-16` copy client leg (ferrox server): copy failed on ferrox
- `vless-raw-reconnect-16` copy server leg (ferrox client): copy failed on ferrox vs copy on xray-core 0 MiB/s
- `vless-raw-reconnect-16` copy self-pair: copy failed on ferrox
- `vless-raw-reconnect-16` splice client leg (reference server): splice failed on xray-core vs zeronet on xray-core 0 MiB/s
- `vless-raw-reconnect-16` splice client leg (ferrox server): splice failed on ferrox
- `vless-raw-reconnect-16` splice server leg (ferrox client): splice failed on ferrox
- `vless-raw-reconnect-16` splice self-pair: splice failed on ferrox
- `vless-raw-routed-down-8` copy client leg (reference server) 0.70x: 1043 MiB/s vs 1483 MiB/s (sing-box on xray-core)
- `vless-raw-routed-down-8` copy client leg (ferrox server) 0.79x: 1082 MiB/s vs 1371 MiB/s (sing-box on ferrox)
- `vless-raw-routed-down-8` splice client leg (reference server) 0.72x: 1061 MiB/s vs 1483 MiB/s (sing-box on xray-core)
- `vless-raw-routed-down-8` splice client leg (ferrox server) 0.76x: 1037 MiB/s vs 1371 MiB/s (sing-box on ferrox)
- `vless-raw-udp-8` server leg (reference client) 0.90x: xray-core on ferrox 45 MiB/s vs xray-core on xray-core 50 MiB/s
- `vless-raw-udp-8` copy client leg (ferrox server) 0.49x: 22 MiB/s vs 45 MiB/s (xray-core on ferrox)
- `vless-raw-udp-8` copy server leg (ferrox client) 0.38x: 22 MiB/s vs 57 MiB/s (copy on xray-core)
- `vless-raw-udp-8` copy self-pair 0.44x: 22 MiB/s vs 50 MiB/s (xray-core on xray-core)
- `vless-raw-udp-8` splice client leg (ferrox server) 0.59x: 27 MiB/s vs 45 MiB/s (xray-core on ferrox)
- `vless-raw-udp-8` splice server leg (ferrox client) 0.47x: 27 MiB/s vs 57 MiB/s (splice on xray-core)
- `vless-raw-udp-8` splice self-pair 0.53x: 27 MiB/s vs 50 MiB/s (xray-core on xray-core)
- `vless-reality-grpc-down-8` server leg (reference client) 0.39x: xray-core on ferrox 46 MiB/s vs xray-core on xray-core 118 MiB/s
- `vless-reality-xhttp-down-8` server leg (reference client) 0.61x: xray-core on ferrox 75 MiB/s vs xray-core on xray-core 124 MiB/s
- `vless-reality-xhttp-down-8` copy client leg (ferrox server) 0.30x: 151 MiB/s vs 498 MiB/s (xray-core-rust on ferrox)
- `vless-reality-xhttp-down-8` copy server leg (ferrox client) 0.80x: 151 MiB/s vs 189 MiB/s (copy on xray-core)
- `vless-reality-xhttp-down-8` splice client leg (ferrox server) 0.29x: 143 MiB/s vs 498 MiB/s (xray-core-rust on ferrox)
- `vless-reality-xhttp-down-8` splice server leg (ferrox client) 0.76x: 143 MiB/s vs 189 MiB/s (splice on xray-core)
- `vless-tls-grpc-down-8` server leg (reference client) 0.29x: xray-core on ferrox 40 MiB/s vs xray-core on xray-core 140 MiB/s
- `vless-tls-grpc-duplex-8` server leg (reference client) 0.67x: xray-core on ferrox 284 MiB/s vs xray-core on xray-core 424 MiB/s
- `vless-tls-grpc-duplex-8` copy client leg (reference server): copy failed on xray-core vs xray-core-rust on xray-core 618 MiB/s
- `vless-tls-grpc-duplex-8` copy client leg (ferrox server): copy failed on ferrox vs zeronet on ferrox 802 MiB/s
- `vless-tls-grpc-duplex-8` copy server leg (ferrox client): copy failed on ferrox
- `vless-tls-grpc-duplex-8` copy self-pair: copy failed on ferrox vs xray-core on xray-core 424 MiB/s
- `vless-tls-grpc-duplex-8` splice client leg (reference server): splice failed on xray-core vs xray-core-rust on xray-core 618 MiB/s
- `vless-tls-grpc-duplex-8` splice client leg (ferrox server): splice failed on ferrox vs zeronet on ferrox 802 MiB/s
- `vless-tls-grpc-duplex-8` splice server leg (ferrox client): splice failed on ferrox
- `vless-tls-grpc-duplex-8` splice self-pair: splice failed on ferrox vs xray-core on xray-core 424 MiB/s
- `vless-tls-grpc-multi-down-8` server leg (reference client) 0.61x: xray-core on ferrox 90 MiB/s vs xray-core on xray-core 147 MiB/s
- `vless-tls-grpc-multi-down-8` copy client leg (reference server) 0.75x: 237 MiB/s vs 314 MiB/s (zeronet on xray-core)
- `vless-tls-grpc-up-1` copy client leg (reference server): copy failed on xray-core vs xray-core-rust on xray-core 931 MiB/s
- `vless-tls-grpc-up-1` copy client leg (ferrox server): copy failed on ferrox vs xray-core-rust on ferrox 644 MiB/s
- `vless-tls-grpc-up-1` copy server leg (ferrox client): copy failed on ferrox
- `vless-tls-grpc-up-1` copy self-pair: copy failed on ferrox vs xray-core on xray-core 313 MiB/s
- `vless-tls-grpc-up-1` splice client leg (reference server): splice failed on xray-core vs xray-core-rust on xray-core 931 MiB/s
- `vless-tls-grpc-up-1` splice client leg (ferrox server): splice failed on ferrox vs xray-core-rust on ferrox 644 MiB/s
- `vless-tls-grpc-up-1` splice server leg (ferrox client): splice failed on ferrox
- `vless-tls-grpc-up-1` splice self-pair: splice failed on ferrox vs xray-core on xray-core 313 MiB/s
- `vless-tls-raw-down-64` server leg (reference client) 0.80x: xray-core on ferrox 205 MiB/s vs xray-core on xray-core 257 MiB/s
- `vless-tls-raw-down-64` copy client leg (ferrox server) 0.18x: 91 MiB/s vs 508 MiB/s (sing-box on ferrox)
- `vless-tls-raw-down-64` copy server leg (ferrox client) 0.19x: 91 MiB/s vs 475 MiB/s (copy on xray-core)
- `vless-tls-raw-down-64` copy self-pair 0.35x: 91 MiB/s vs 257 MiB/s (xray-core on xray-core)
- `vless-tls-raw-down-64` splice client leg (ferrox server) 0.20x: 100 MiB/s vs 508 MiB/s (sing-box on ferrox)
- `vless-tls-raw-down-64` splice server leg (ferrox client) 0.22x: 100 MiB/s vs 454 MiB/s (splice on xray-core)
- `vless-tls-raw-down-64` splice self-pair 0.39x: 100 MiB/s vs 257 MiB/s (xray-core on xray-core)
- `vless-tls-raw-duplex-16` copy client leg (reference server) 0.83x: 521 MiB/s vs 631 MiB/s (sing-box on xray-core)
- `vless-tls-raw-duplex-16` copy client leg (ferrox server) 0.88x: 955 MiB/s vs 1084 MiB/s (zeronet on ferrox)
- `vless-tls-raw-up-1` copy client leg (ferrox server) 0.89x: 656 MiB/s vs 740 MiB/s (zeronet on ferrox)
- `vless-tls-raw-up-1` splice client leg (ferrox server) 0.88x: 654 MiB/s vs 740 MiB/s (zeronet on ferrox)
- `vless-tls-ws-down-8` copy client leg (reference server) 0.88x: 337 MiB/s vs 383 MiB/s (zeronet on xray-core)
- `vless-tls-ws-down-8` splice client leg (reference server) 0.88x: 336 MiB/s vs 383 MiB/s (zeronet on xray-core)
- `vless-tls-ws-ed-down-8` copy client leg (reference server) 0.86x: 309 MiB/s vs 358 MiB/s (zeronet on xray-core)
- `vless-tls-ws-ed-down-8` splice client leg (reference server) 0.88x: 316 MiB/s vs 358 MiB/s (zeronet on xray-core)
- `vless-tls-ws-up-1` copy client leg (reference server) 0.83x: 319 MiB/s vs 382 MiB/s (sing-box on xray-core)
- `vless-tls-ws-up-1` splice client leg (reference server) 0.85x: 325 MiB/s vs 382 MiB/s (sing-box on xray-core)
- `vless-tls-xhttp-h2-down-8` server leg (reference client) 0.89x: xray-core on ferrox 131 MiB/s vs xray-core on xray-core 147 MiB/s
- `vless-tls-xhttp-h2-down-8` copy client leg (reference server) 0.88x: 277 MiB/s vs 315 MiB/s (xray-core-rust on xray-core)
- `vless-tls-xhttp-h2-streamone-mux-down-8` server leg (reference client) 0.70x: xray-core on ferrox 82 MiB/s vs xray-core on xray-core 116 MiB/s
- `vless-tls-xhttp-h2-streamone-mux-down-8` copy client leg (reference server) 0.90x: 171 MiB/s vs 191 MiB/s (xray-core-rust on xray-core)
- `vless-tls-xhttp-h2-streamone-mux-down-8` copy client leg (ferrox server) 0.31x: 159 MiB/s vs 521 MiB/s (xray-core-rust on ferrox)
- `vless-tls-xhttp-h2-streamone-mux-down-8` splice client leg (ferrox server) 0.28x: 147 MiB/s vs 521 MiB/s (xray-core-rust on ferrox)
- `vless-tls-xhttp-h2-streamone-mux-down-8` splice server leg (ferrox client) 0.85x: 147 MiB/s vs 173 MiB/s (splice on xray-core)
- `vless-tls-xhttp-h2-streamone-mux-duplex-8` server leg (reference client) 0.85x: xray-core on ferrox 501 MiB/s vs xray-core on xray-core 592 MiB/s
- `vless-tls-xhttp-h2-streamone-mux-up-1` server leg (reference client) 0.56x: xray-core on ferrox 295 MiB/s vs xray-core on xray-core 525 MiB/s
- `vless-tls-xhttp-h2-streamone-mux-up-1` copy client leg (reference server) 0.83x: 435 MiB/s vs 525 MiB/s (xray-core on xray-core)
- `vless-tls-xhttp-h2-streamone-mux-up-1` splice client leg (reference server) 0.83x: 436 MiB/s vs 525 MiB/s (xray-core on xray-core)
- `vless-tls-xhttp-h3-down-8` copy client leg (reference server) 0.82x: 72 MiB/s vs 88 MiB/s (xray-core on xray-core)
- `vless-tls-xhttp-h3-down-8` copy client leg (ferrox server) 0.68x: 67 MiB/s vs 99 MiB/s (xray-core on ferrox)
- `vless-tls-xhttp-h3-down-8` copy self-pair 0.76x: 67 MiB/s vs 88 MiB/s (xray-core on xray-core)
- `vless-tls-xhttp-h3-down-8` splice client leg (reference server) 0.77x: 67 MiB/s vs 88 MiB/s (xray-core on xray-core)
- `vless-tls-xhttp-h3-down-8` splice client leg (ferrox server) 0.65x: 64 MiB/s vs 99 MiB/s (xray-core on ferrox)
- `vless-tls-xhttp-h3-down-8` splice self-pair 0.73x: 64 MiB/s vs 88 MiB/s (xray-core on xray-core)
- `vless-vision-reality-firefox-down-8` copy client leg (reference server) 0.90x: 575 MiB/s vs 640 MiB/s (xray-core-rust on xray-core)
- `vless-vision-reality-udp-8` copy client leg (ferrox server) 0.50x: 20 MiB/s vs 39 MiB/s (sing-box on ferrox)
- `vless-vision-reality-udp-8` copy server leg (ferrox client) 0.48x: 20 MiB/s vs 41 MiB/s (copy on xray-core)
- `vless-vision-reality-udp-8` copy self-pair 0.56x: 20 MiB/s vs 35 MiB/s (xray-core on xray-core)
- `vless-vision-reality-udp-8` splice client leg (ferrox server) 0.52x: 21 MiB/s vs 39 MiB/s (sing-box on ferrox)
- `vless-vision-reality-udp-8` splice server leg (ferrox client) 0.49x: 21 MiB/s vs 42 MiB/s (splice on xray-core)
- `vless-vision-reality-udp-8` splice self-pair 0.59x: 21 MiB/s vs 35 MiB/s (xray-core on xray-core)
- `vless-vision-tls-raw-duplex-8` copy client leg (ferrox server) 0.87x: 1166 MiB/s vs 1348 MiB/s (zeronet on ferrox)
- `vless-vision-tls-raw-duplex-8` splice client leg (ferrox server) 0.81x: 1091 MiB/s vs 1348 MiB/s (zeronet on ferrox)
- `vless-ws-down-16` copy client leg (reference server) 0.87x: 613 MiB/s vs 705 MiB/s (zeronet on xray-core)
- `vless-ws-down-16` copy client leg (ferrox server) 0.80x: 594 MiB/s vs 740 MiB/s (zeronet on ferrox)
- `vless-ws-down-16` splice client leg (reference server) 0.86x: 610 MiB/s vs 705 MiB/s (zeronet on xray-core)
- `vless-ws-down-16` splice client leg (ferrox server) 0.83x: 611 MiB/s vs 740 MiB/s (zeronet on ferrox)
- `vless-ws-down-8` copy client leg (reference server) 0.80x: 464 MiB/s vs 581 MiB/s (zeronet on xray-core)
- `vless-ws-down-8` splice client leg (reference server) 0.82x: 478 MiB/s vs 581 MiB/s (zeronet on xray-core)
- `vless-ws-ed-down-8` copy client leg (reference server) 0.82x: 587 MiB/s vs 718 MiB/s (zeronet on xray-core)
- `vless-ws-ed-down-8` splice client leg (reference server) 0.85x: 611 MiB/s vs 718 MiB/s (zeronet on xray-core)
- `vless-xhttp-duplex-8` server leg (reference client) 0.67x: xray-core on ferrox 381 MiB/s vs xray-core on xray-core 571 MiB/s
- `vless-xhttp-duplex-8` copy client leg (ferrox server) 0.71x: 397 MiB/s vs 557 MiB/s (zeronet on ferrox)
- `vless-xhttp-duplex-8` copy server leg (ferrox client) 0.69x: 397 MiB/s vs 572 MiB/s (copy on xray-core)
- `vless-xhttp-duplex-8` copy self-pair 0.70x: 397 MiB/s vs 571 MiB/s (xray-core on xray-core)
- `vless-xhttp-duplex-8` splice client leg (ferrox server) 0.74x: 410 MiB/s vs 557 MiB/s (zeronet on ferrox)
- `vless-xhttp-duplex-8` splice server leg (ferrox client) 0.72x: 410 MiB/s vs 566 MiB/s (splice on xray-core)
- `vless-xhttp-duplex-8` splice self-pair 0.72x: 410 MiB/s vs 571 MiB/s (xray-core on xray-core)
- `vmess-grpc-down-8` server leg (reference client) 0.17x: xray-core on ferrox 52 MiB/s vs xray-core on xray-core 315 MiB/s
- `vmess-grpc-down-8` copy client leg (ferrox server) 0.84x: 475 MiB/s vs 563 MiB/s (xray-core-rust on ferrox)
- `vmess-grpc-down-8` copy server leg (ferrox client) 0.90x: 475 MiB/s vs 530 MiB/s (copy on xray-core)
- `vmess-grpc-duplex-8` server leg (reference client) 0.21x: xray-core on ferrox 70 MiB/s vs xray-core on xray-core 340 MiB/s
- `vmess-grpc-duplex-8` copy client leg (reference server): copy failed on xray-core vs xray-core-rust on xray-core 395 MiB/s
- `vmess-grpc-duplex-8` copy client leg (ferrox server): copy failed on ferrox vs xray-core-rust on ferrox 412 MiB/s
- `vmess-grpc-duplex-8` copy server leg (ferrox client): copy failed on ferrox
- `vmess-grpc-duplex-8` copy self-pair: copy failed on ferrox vs xray-core on xray-core 340 MiB/s
- `vmess-grpc-multi-down-8` server leg (reference client): xray-core landed no number on one of the two servers
- `vmess-grpc-multi-down-8` copy client leg (reference server) 0.29x: 136 MiB/s vs 468 MiB/s (xray-core-rust on xray-core)
- `vmess-grpc-up-1` copy client leg (reference server) 0.04x: 24 MiB/s vs 570 MiB/s (xray-core-rust on xray-core)
- `vmess-grpc-up-1` copy client leg (ferrox server) 0.05x: 20 MiB/s vs 428 MiB/s (xray-core-rust on ferrox)
- `vmess-grpc-up-1` copy server leg (ferrox client) 0.84x: 20 MiB/s vs 24 MiB/s (copy on xray-core)
- `vmess-grpc-up-1` copy self-pair 0.09x: 20 MiB/s vs 232 MiB/s (xray-core on xray-core)
- `vmess-httpupgrade-down-8` server leg (reference client) 0.84x: xray-core on ferrox 310 MiB/s vs xray-core on xray-core 368 MiB/s
- `vmess-hysteria-down-8` server leg (reference client) 0.28x: xray-core on ferrox 28 MiB/s vs xray-core on xray-core 100 MiB/s
- `vmess-hysteria-down-8` copy client leg (reference server) 0.77x: 77 MiB/s vs 100 MiB/s (xray-core on xray-core)
- `vmess-hysteria-down-8` copy self-pair 0.88x: 88 MiB/s vs 100 MiB/s (xray-core on xray-core)
- `vmess-kcp-down-8` server leg (reference client): xray-core landed no number on one of the two servers
- `vmess-kcp-down-8` copy client leg (ferrox server): copy failed on ferrox
- `vmess-kcp-down-8` copy server leg (ferrox client): copy failed on ferrox vs copy on xray-core 35 MiB/s
- `vmess-kcp-down-8` copy self-pair: copy failed on ferrox vs xray-core on xray-core 24 MiB/s
- `vmess-raw-down-64` server leg (reference client) 0.76x: xray-core on ferrox 428 MiB/s vs xray-core on xray-core 567 MiB/s
- `vmess-raw-down-64` copy server leg (ferrox client) 0.79x: 636 MiB/s vs 808 MiB/s (copy on xray-core)
- `vmess-raw-mux-duplex-8` copy server leg (ferrox client) 0.54x: 406 MiB/s vs 748 MiB/s (copy on xray-core)
- `vmess-raw-mux-udp-8` server leg (reference client) 0.86x: xray-core on ferrox 27 MiB/s vs xray-core on xray-core 31 MiB/s
- `vmess-raw-mux-udp-8` copy client leg (reference server) 0.79x: 25 MiB/s vs 31 MiB/s (xray-core on xray-core)
- `vmess-raw-mux-udp-8` copy self-pair 0.84x: 26 MiB/s vs 31 MiB/s (xray-core on xray-core)
- `vmess-raw-mux-up-1` server leg (reference client) 0.67x: xray-core on ferrox 430 MiB/s vs xray-core on xray-core 642 MiB/s
- `vmess-raw-udp-8` server leg (reference client) 0.24x: xray-core on ferrox 11 MiB/s vs xray-core on xray-core 46 MiB/s
- `vmess-reality-raw-down-8` server leg (reference client) 0.81x: xray-core on ferrox 342 MiB/s vs xray-core on xray-core 424 MiB/s
- `vmess-tls-grpc-down-8` server leg (reference client) 0.20x: xray-core on ferrox 54 MiB/s vs xray-core on xray-core 270 MiB/s
- `vmess-tls-grpc-duplex-8` server leg (reference client) 0.54x: xray-core on ferrox 204 MiB/s vs xray-core on xray-core 381 MiB/s
- `vmess-tls-grpc-duplex-8` copy client leg (reference server): copy failed on xray-core vs xray-core-rust on xray-core 509 MiB/s
- `vmess-tls-grpc-duplex-8` copy client leg (ferrox server): copy failed on ferrox vs xray-core-rust on ferrox 529 MiB/s
- `vmess-tls-grpc-duplex-8` copy server leg (ferrox client): copy failed on ferrox
- `vmess-tls-grpc-duplex-8` copy self-pair: copy failed on ferrox vs xray-core on xray-core 381 MiB/s
- `vmess-tls-grpc-multi-down-8` server leg (reference client): xray-core landed no number on one of the two servers
- `vmess-tls-grpc-multi-down-8` copy client leg (reference server) 0.32x: 137 MiB/s vs 433 MiB/s (xray-core-rust on xray-core)
- `vmess-tls-grpc-multi-down-8` copy client leg (ferrox server) 0.79x: 384 MiB/s vs 485 MiB/s (xray-core-rust on ferrox)
- `vmess-tls-grpc-up-1` server leg (reference client) 0.63x: xray-core on ferrox 295 MiB/s vs xray-core on xray-core 472 MiB/s
- `vmess-tls-grpc-up-1` copy client leg (reference server) 0.02x: 14 MiB/s vs 770 MiB/s (xray-core-rust on xray-core)
- `vmess-tls-grpc-up-1` copy client leg (ferrox server) 0.04x: 20 MiB/s vs 484 MiB/s (xray-core-rust on ferrox)
- `vmess-tls-grpc-up-1` copy self-pair 0.04x: 20 MiB/s vs 472 MiB/s (xray-core on xray-core)
- `vmess-tls-httpupgrade-down-8` server leg (reference client) 0.85x: xray-core on ferrox 343 MiB/s vs xray-core on xray-core 401 MiB/s
- `vmess-tls-raw-duplex-8` copy client leg (ferrox server) 0.82x: 367 MiB/s vs 448 MiB/s (xray-core-rust on ferrox)
- `vmess-tls-raw-duplex-8` copy server leg (ferrox client) 0.65x: 367 MiB/s vs 562 MiB/s (copy on xray-core)
- `vmess-tls-ws-down-8` copy client leg (reference server) 0.87x: 181 MiB/s vs 208 MiB/s (sing-box on xray-core)
- `vmess-tls-ws-duplex-8` server leg (reference client) 0.88x: xray-core on ferrox 396 MiB/s vs xray-core on xray-core 450 MiB/s
- `vmess-tls-ws-ed-down-8` copy client leg (reference server) 0.76x: 435 MiB/s vs 574 MiB/s (sing-box on xray-core)
- `vmess-tls-xhttp-h1-down-8` copy client leg (ferrox server): copy failed on ferrox vs xray-core-rust on ferrox 533 MiB/s
- `vmess-tls-xhttp-h1-down-8` copy server leg (ferrox client): copy failed on ferrox vs copy on xray-core 306 MiB/s
- `vmess-tls-xhttp-h1-down-8` copy self-pair: copy failed on ferrox vs xray-core on xray-core 282 MiB/s
- `vmess-tls-xhttp-h2-down-8` server leg (reference client) 0.85x: xray-core on ferrox 284 MiB/s vs xray-core on xray-core 336 MiB/s
- `vmess-tls-xhttp-h2-down-8` copy client leg (reference server) 0.83x: 342 MiB/s vs 412 MiB/s (xray-core-rust on xray-core)
- `vmess-tls-xhttp-h3-down-8` copy client leg (reference server) 0.72x: 119 MiB/s vs 166 MiB/s (xray-core on xray-core)
- `vmess-tls-xhttp-h3-down-8` copy client leg (ferrox server) 0.57x: 95 MiB/s vs 166 MiB/s (xray-core-rust on ferrox)
- `vmess-tls-xhttp-h3-down-8` copy server leg (ferrox client) 0.80x: 95 MiB/s vs 119 MiB/s (copy on xray-core)
- `vmess-tls-xhttp-h3-down-8` copy self-pair 0.57x: 95 MiB/s vs 166 MiB/s (xray-core on xray-core)
- `vmess-ws-duplex-8` server leg (reference client) 0.88x: xray-core on ferrox 333 MiB/s vs xray-core on xray-core 379 MiB/s
- `vmess-xhttp-streamup-down-8` server leg (reference client): xray-core landed no number on one of the two servers
- `wireguard-raw-down-8` server leg (reference client) 0.22x: xray-core on ferrox 25 MiB/s vs xray-core on xray-core 113 MiB/s
- `wireguard-raw-down-8` copy client leg (ferrox server) 0.71x: 29 MiB/s vs 41 MiB/s (sing-box on ferrox)
- `wireguard-raw-down-8` copy server leg (ferrox client) 0.22x: 29 MiB/s vs 134 MiB/s (copy on xray-core)
- `wireguard-raw-down-8` copy self-pair 0.26x: 29 MiB/s vs 113 MiB/s (xray-core on xray-core)
- `wireguard-raw-duplex-8` server leg (reference client) 0.34x: xray-core on ferrox 50 MiB/s vs xray-core on xray-core 148 MiB/s
- `wireguard-raw-duplex-8` copy client leg (reference server) 0.26x: 55 MiB/s vs 214 MiB/s (sing-box on xray-core)
- `wireguard-raw-up-1` copy client leg (reference server) 0.10x: 22 MiB/s vs 215 MiB/s (sing-box on xray-core)
- `wireguard-raw-up-1` copy client leg (ferrox server) 0.84x: 131 MiB/s vs 156 MiB/s (sing-box on ferrox)
- `wireguard-raw-up-1` copy self-pair 0.83x: 131 MiB/s vs 157 MiB/s (xray-core on xray-core)

## Cost

One row per engine per test; the bold value in a row's metric group is the cheapest engine for that test and server. `table.csv` carries the same numbers in tidy form.

| scenario | server | engine | cpu | rss | threads | start | latency |
| -------- | -------- | ------ | ------ | ------ | ------ | ------ | ------ |
| `anytls-tls-raw-down-8` | ferrox | ferrox copy | **1000.0** | **18.1** | 25.0 | 0.2 | — |
| `anytls-tls-raw-down-8` | ferrox | xray-core-rust | 2496.0 | 23.7 | **9.0** | 0.2 | — |
| `anytls-tls-raw-down-8` | ferrox | sing-box | 1368.0 | 28.2 | 12.0 | **0.2** | — |
| `anytls-tls-raw-down-8` | sing-box | ferrox copy | 1120.0 | **16.4** | 25.0 | **0.2** | — |
| `anytls-tls-raw-down-8` | sing-box | xray-core-rust | 3376.0 | 24.2 | **9.0** | 0.2 | — |
| `anytls-tls-raw-down-8` | sing-box | sing-box | **992.0** | 29.7 | 12.0 | 0.2 | — |
| `anytls-tls-raw-duplex-8` | ferrox | ferrox copy | **1496.0** | **19.1** | 25.0 | **0.2** | — |
| `anytls-tls-raw-duplex-8` | ferrox | xray-core-rust | 5376.0 | 64.5 | **9.0** | 0.2 | — |
| `anytls-tls-raw-duplex-8` | ferrox | sing-box | 2752.0 | 28.8 | 12.0 | 0.2 | — |
| `anytls-tls-raw-duplex-8` | sing-box | ferrox copy | **1744.0** | **17.0** | 25.0 | 0.2 | — |
| `anytls-tls-raw-duplex-8` | sing-box | xray-core-rust | 6752.0 | 63.6 | **9.0** | **0.2** | — |
| `anytls-tls-raw-duplex-8` | sing-box | sing-box | 1880.0 | 30.2 | 12.0 | 0.2 | — |
| `anytls-tls-raw-up-1` | ferrox | ferrox copy | **496.0** | **12.5** | 11.0 | **0.2** | — |
| `anytls-tls-raw-up-1` | ferrox | xray-core-rust | 1504.0 | 20.9 | **9.0** | 0.2 | — |
| `anytls-tls-raw-up-1` | ferrox | sing-box | 1128.0 | 26.0 | 12.0 | 0.2 | — |
| `anytls-tls-raw-up-1` | sing-box | ferrox copy | **496.0** | **10.8** | 11.0 | **0.2** | — |
| `anytls-tls-raw-up-1` | sing-box | xray-core-rust | 2000.0 | 20.6 | **9.0** | 0.2 | — |
| `anytls-tls-raw-up-1` | sing-box | sing-box | 872.0 | 26.8 | 12.0 | 0.2 | — |
| `http-raw-down-8` | xray-core | xray-core | 624.0 | 24.1 | 10.0 | 0.2 | — |
| `http-raw-down-8` | xray-core | ferrox copy | 496.0 | 20.1 | 15.0 | 0.2 | — |
| `http-raw-down-8` | xray-core | xray-core-rust | 744.0 | 14.6 | **9.0** | 0.2 | — |
| `http-raw-down-8` | xray-core | zeronet | 368.0 | **9.2** | **9.0** | **0.2** | — |
| `http-raw-down-8` | xray-core | sing-box | **248.0** | 29.9 | 12.0 | 0.2 | — |
| `http-raw-down-8` | ferrox | xray-core | 744.0 | 23.6 | 10.0 | 0.2 | — |
| `http-raw-down-8` | ferrox | ferrox copy | **248.0** | 19.4 | 15.0 | 0.2 | — |
| `http-raw-down-8` | ferrox | xray-core-rust | 376.0 | 31.6 | **9.0** | 0.2 | — |
| `http-raw-down-8` | ferrox | zeronet | 376.0 | **9.0** | **9.0** | 0.2 | — |
| `http-raw-down-8` | ferrox | sing-box | **248.0** | 29.8 | 12.0 | **0.2** | — |
| `hysteria-v1-down-8` | sing-box | ferrox copy | **14872.0** | 70.5 | 28.0 | **0.2** | — |
| `hysteria-v1-down-8` | sing-box | sing-box | 22880.0 | **31.5** | **13.0** | 0.2 | — |
| `hysteria-v1-duplex-8` | ferrox | ferrox copy | **32632.0** | **71.7** | **27.0** | **0.2** | — |
| `hysteria-v1-duplex-8` | sing-box | ferrox copy | **18872.0** | 72.2 | 28.0 | **0.2** | — |
| `hysteria-v1-duplex-8` | sing-box | sing-box | 24632.0 | **32.9** | **12.0** | 0.2 | — |
| `hysteria-v1-up-1` | sing-box | ferrox copy | **9376.0** | **20.4** | 14.0 | 0.2 | — |
| `hysteria-v1-up-1` | sing-box | sing-box | 14496.0 | 31.3 | **12.0** | **0.2** | — |
| `masque-down-8` | xray-core | xray-core | 16248.0 | 41.0 | **10.0** | **0.2** | — |
| `masque-down-8` | xray-core | ferrox copy | **12752.0** | **30.8** | 19.0 | 0.2 | — |
| `masque-down-8` | ferrox | xray-core | **31376.0** | **38.8** | **11.0** | **0.2** | — |
| `masque-h2-down-8` | xray-core | xray-core | **4376.0** | 47.6 | 10.0 | 0.2 | — |
| `masque-h2-down-8` | xray-core | ferrox copy | 5128.0 | **23.2** | **9.0** | **0.2** | — |
| `masque-h2-down-8` | ferrox | xray-core | 4880.0 | 75.5 | 10.0 | 0.2 | — |
| `masque-h2-down-8` | ferrox | ferrox copy | **3120.0** | **27.5** | **9.0** | **0.2** | — |
| `shadowsocks-grpc-down-8` | xray-core | xray-core | 4504.0 | 62.7 | 11.0 | 0.2 | — |
| `shadowsocks-grpc-down-8` | xray-core | ferrox copy | **1752.0** | **11.1** | 16.0 | 0.2 | — |
| `shadowsocks-grpc-down-8` | xray-core | xray-core-rust | 2752.0 | 40.4 | **9.0** | **0.2** | — |
| `shadowsocks-grpc-down-8` | ferrox | xray-core | 7248.0 | 28.7 | 10.0 | 0.2 | — |
| `shadowsocks-grpc-down-8` | ferrox | ferrox copy | **1616.0** | **11.9** | 16.0 | **0.2** | — |
| `shadowsocks-grpc-down-8` | ferrox | xray-core-rust | 3624.0 | 61.4 | **9.0** | 0.2 | — |
| `shadowsocks-grpc-duplex-8` | xray-core | xray-core | **4368.0** | **66.5** | **11.0** | **0.2** | — |
| `shadowsocks-grpc-duplex-8` | ferrox | xray-core | **5744.0** | **35.4** | **11.0** | **0.2** | — |
| `shadowsocks-grpc-multi-down-8` | xray-core | xray-core | **3248.0** | 112.1 | **9.0** | 0.2 | — |
| `shadowsocks-grpc-multi-down-8` | xray-core | ferrox copy | 4376.0 | **17.2** | 16.0 | **0.2** | — |
| `shadowsocks-grpc-multi-down-8` | xray-core | xray-core-rust | 4880.0 | 46.5 | **9.0** | 0.2 | — |
| `shadowsocks-grpc-multi-down-8` | ferrox | xray-core | 15496.0 | **28.8** | 10.0 | **0.2** | — |
| `shadowsocks-grpc-multi-down-8` | ferrox | xray-core-rust | **6000.0** | 46.6 | **9.0** | 0.2 | — |
| `shadowsocks-grpc-up-1` | xray-core | xray-core | 3120.0 | 26.9 | 10.0 | 0.2 | — |
| `shadowsocks-grpc-up-1` | xray-core | ferrox copy | **2000.0** | **9.6** | **9.0** | **0.2** | — |
| `shadowsocks-grpc-up-1` | ferrox | xray-core | 4256.0 | 26.3 | 10.0 | **0.2** | — |
| `shadowsocks-grpc-up-1` | ferrox | ferrox copy | **1504.0** | **10.5** | 10.0 | 0.2 | — |
| `shadowsocks-grpc-up-1` | ferrox | xray-core-rust | 4436.0 | 32.9 | **9.0** | 0.2 | — |
| `shadowsocks-httpupgrade-down-8` | xray-core | xray-core | 3752.0 | 25.6 | 10.0 | 0.2 | — |
| `shadowsocks-httpupgrade-down-8` | xray-core | ferrox copy | **1752.0** | **10.9** | 16.0 | 0.2 | — |
| `shadowsocks-httpupgrade-down-8` | xray-core | xray-core-rust | 2632.0 | 17.2 | **9.0** | **0.2** | — |
| `shadowsocks-httpupgrade-down-8` | ferrox | xray-core | 2496.0 | 24.8 | 10.0 | 0.2 | — |
| `shadowsocks-httpupgrade-down-8` | ferrox | ferrox copy | **632.0** | **11.4** | 16.0 | **0.2** | — |
| `shadowsocks-httpupgrade-down-8` | ferrox | xray-core-rust | 2624.0 | 17.3 | **9.0** | 0.2 | — |
| `shadowsocks-httpupgrade-ed-down-8` | xray-core | xray-core | 5752.0 | 25.6 | **10.0** | **0.2** | — |
| `shadowsocks-httpupgrade-ed-down-8` | xray-core | ferrox copy | **2872.0** | **10.8** | 16.0 | 0.2 | — |
| `shadowsocks-httpupgrade-ed-down-8` | ferrox | xray-core | 4376.0 | 25.2 | 11.0 | **0.2** | — |
| `shadowsocks-httpupgrade-ed-down-8` | ferrox | ferrox copy | **1008.0** | **11.4** | 16.0 | 0.2 | — |
| `shadowsocks-httpupgrade-ed-down-8` | ferrox | xray-core-rust | 5000.0 | 17.2 | **9.0** | 0.2 | — |
| `shadowsocks-hysteria-down-8` | xray-core | xray-core | **12632.0** | **32.2** | **11.0** | 0.2 | — |
| `shadowsocks-hysteria-down-8` | xray-core | ferrox copy | 16248.0 | 61.8 | 28.0 | **0.2** | — |
| `shadowsocks-hysteria-down-8` | ferrox | xray-core | **17624.0** | **32.7** | **11.0** | **0.2** | — |
| `shadowsocks-kcp-down-8` | xray-core | xray-core | 13248.0 | 40.9 | **10.0** | 0.2 | — |
| `shadowsocks-kcp-down-8` | xray-core | ferrox copy | **11000.0** | **13.7** | 17.0 | 0.2 | — |
| `shadowsocks-kcp-down-8` | xray-core | xray-core-rust | 22504.0 | 20.6 | 16.0 | **0.2** | — |
| `shadowsocks-kcp-down-8` | ferrox | xray-core | **10744.0** | **59.4** | **9.0** | **0.2** | — |
| `shadowsocks-raw-down-8` | xray-core | xray-core | 1368.0 | 24.8 | 10.0 | 0.2 | — |
| `shadowsocks-raw-down-8` | xray-core | ferrox copy | **1248.0** | 10.9 | 16.0 | 0.2 | — |
| `shadowsocks-raw-down-8` | xray-core | xray-core-rust | 2624.0 | 16.9 | **9.0** | **0.2** | — |
| `shadowsocks-raw-down-8` | xray-core | zeronet | 4376.0 | **9.7** | **9.0** | 0.2 | — |
| `shadowsocks-raw-down-8` | xray-core | sing-box | 3744.0 | 27.6 | 12.0 | 0.2 | — |
| `shadowsocks-raw-down-8` | ferrox | xray-core | 1368.0 | 24.7 | **9.0** | **0.2** | — |
| `shadowsocks-raw-down-8` | ferrox | ferrox copy | **496.0** | 11.3 | 16.0 | 0.2 | — |
| `shadowsocks-raw-down-8` | ferrox | xray-core-rust | 3000.0 | 17.2 | **9.0** | 0.2 | — |
| `shadowsocks-raw-down-8` | ferrox | zeronet | 5000.0 | **9.8** | **9.0** | 0.2 | — |
| `shadowsocks-raw-down-8` | ferrox | sing-box | 2632.0 | 26.4 | 12.0 | 0.2 | — |
| `shadowsocks-raw-duplex-8` | xray-core | xray-core | 2128.0 | 25.6 | 10.0 | 0.2 | — |
| `shadowsocks-raw-duplex-8` | xray-core | ferrox copy | **1248.0** | 10.8 | 16.0 | 0.2 | — |
| `shadowsocks-raw-duplex-8` | xray-core | xray-core-rust | 3368.0 | 51.0 | **9.0** | 0.2 | — |
| `shadowsocks-raw-duplex-8` | xray-core | zeronet | 5752.0 | **10.7** | **9.0** | 0.2 | — |
| `shadowsocks-raw-duplex-8` | xray-core | sing-box | 2504.0 | 26.9 | 13.0 | **0.2** | — |
| `shadowsocks-raw-duplex-8` | ferrox | xray-core | 2248.0 | 25.8 | 10.0 | 0.2 | — |
| `shadowsocks-raw-duplex-8` | ferrox | ferrox copy | **1256.0** | 11.2 | 16.0 | 0.2 | — |
| `shadowsocks-raw-duplex-8` | ferrox | xray-core-rust | 4632.0 | 51.7 | **9.0** | 0.2 | — |
| `shadowsocks-raw-duplex-8` | ferrox | zeronet | 6128.0 | **10.7** | **9.0** | **0.2** | — |
| `shadowsocks-raw-duplex-8` | ferrox | sing-box | 2872.0 | 26.4 | 12.0 | 0.2 | — |
| `shadowsocks-raw-idle-100` | xray-core | xray-core | **0.0** | 29.3 | 11.0 | 0.2 | — |
| `shadowsocks-raw-idle-100` | xray-core | ferrox copy | **0.0** | **18.0** | 16.0 | **0.2** | — |
| `shadowsocks-raw-idle-100` | xray-core | xray-core-rust | **0.0** | 18.5 | **9.0** | 0.2 | — |
| `shadowsocks-raw-idle-100` | xray-core | zeronet | **0.0** | 18.3 | **9.0** | 0.2 | — |
| `shadowsocks-raw-idle-100` | xray-core | sing-box | **0.0** | 29.7 | 13.0 | 0.2 | — |
| `shadowsocks-raw-idle-100` | ferrox | xray-core | **0.0** | 29.2 | 10.0 | **0.2** | — |
| `shadowsocks-raw-idle-100` | ferrox | ferrox copy | **0.0** | 24.0 | 16.0 | 0.2 | — |
| `shadowsocks-raw-idle-100` | ferrox | xray-core-rust | **0.0** | **18.3** | **9.0** | 0.2 | — |
| `shadowsocks-raw-idle-100` | ferrox | zeronet | **0.0** | 18.5 | **9.0** | 0.2 | — |
| `shadowsocks-raw-idle-100` | ferrox | sing-box | **0.0** | 30.3 | 12.0 | 0.2 | — |
| `shadowsocks-raw-mux-down-8` | xray-core | xray-core | 4368.0 | 26.0 | 10.0 | **0.2** | — |
| `shadowsocks-raw-mux-down-8` | xray-core | ferrox copy | **1120.0** | **12.1** | 23.0 | 0.2 | — |
| `shadowsocks-raw-mux-down-8` | xray-core | xray-core-rust | 3256.0 | 17.2 | **9.0** | 0.2 | — |
| `shadowsocks-raw-mux-down-8` | ferrox | xray-core | 3760.0 | 25.8 | 10.0 | 0.2 | — |
| `shadowsocks-raw-mux-down-8` | ferrox | ferrox copy | **1872.0** | **12.8** | 25.0 | 0.2 | — |
| `shadowsocks-raw-mux-down-8` | ferrox | xray-core-rust | 4000.0 | 17.3 | **9.0** | **0.2** | — |
| `shadowsocks-raw-mux-duplex-8` | xray-core | xray-core | 2872.0 | 26.9 | 10.0 | 0.2 | — |
| `shadowsocks-raw-mux-duplex-8` | xray-core | ferrox copy | **1368.0** | **13.2** | 32.0 | **0.2** | — |
| `shadowsocks-raw-mux-duplex-8` | xray-core | xray-core-rust | 3752.0 | 25.2 | **9.0** | 0.2 | — |
| `shadowsocks-raw-mux-duplex-8` | ferrox | xray-core | 2744.0 | 26.7 | 10.0 | 0.2 | — |
| `shadowsocks-raw-mux-duplex-8` | ferrox | ferrox copy | **1368.0** | **13.1** | 26.0 | 0.2 | — |
| `shadowsocks-raw-mux-duplex-8` | ferrox | xray-core-rust | 4624.0 | 25.3 | **9.0** | **0.2** | — |
| `shadowsocks-raw-mux-udp-8` | xray-core | xray-core | 41069.2 | 23.6 | **10.0** | 0.2 | 321.0 |
| `shadowsocks-raw-mux-udp-8` | xray-core | ferrox copy | **13981.0** | **11.7** | 22.0 | **0.2** | **286.0** |
| `shadowsocks-raw-mux-udp-8` | ferrox | xray-core | 27088.2 | 23.0 | **9.0** | 0.2 | **290.0** |
| `shadowsocks-raw-mux-udp-8` | ferrox | ferrox copy | **13981.0** | **12.6** | 21.0 | **0.2** | 302.0 |
| `shadowsocks-raw-mux-up-1` | xray-core | xray-core | 1128.0 | 25.0 | 10.0 | 0.2 | — |
| `shadowsocks-raw-mux-up-1` | xray-core | ferrox copy | **632.0** | **9.9** | 11.0 | **0.2** | — |
| `shadowsocks-raw-mux-up-1` | xray-core | xray-core-rust | 2000.0 | 22.7 | **9.0** | 0.2 | — |
| `shadowsocks-raw-mux-up-1` | ferrox | xray-core | 1376.0 | 25.0 | 10.0 | **0.2** | — |
| `shadowsocks-raw-mux-up-1` | ferrox | ferrox copy | **1000.0** | **10.7** | 11.0 | 0.2 | — |
| `shadowsocks-raw-mux-up-1` | ferrox | xray-core-rust | 2872.0 | 22.7 | **9.0** | 0.2 | — |
| `shadowsocks-raw-tcp-latency-1` | xray-core | xray-core | 788529.2 | 22.1 | **9.0** | 0.2 | 229.0 |
| `shadowsocks-raw-tcp-latency-1` | xray-core | ferrox copy | **520093.7** | 9.6 | 10.0 | 0.2 | **213.0** |
| `shadowsocks-raw-tcp-latency-1` | xray-core | xray-core-rust | 1568669.7 | 13.0 | **9.0** | **0.2** | 302.0 |
| `shadowsocks-raw-tcp-latency-1` | xray-core | zeronet | 922746.9 | **8.2** | **9.0** | 0.2 | 232.0 |
| `shadowsocks-raw-tcp-latency-1` | xray-core | sing-box | 780140.5 | 24.8 | 12.0 | 0.2 | 242.0 |
| `shadowsocks-raw-tcp-latency-1` | ferrox | xray-core | 780140.5 | 21.6 | **9.0** | **0.2** | 158.0 |
| `shadowsocks-raw-tcp-latency-1` | ferrox | ferrox copy | **520093.7** | 10.0 | 10.0 | 0.2 | **142.0** |
| `shadowsocks-raw-tcp-latency-1` | ferrox | xray-core-rust | 1048576.0 | 13.0 | **9.0** | 0.2 | 218.0 |
| `shadowsocks-raw-tcp-latency-1` | ferrox | zeronet | 914358.3 | **8.2** | **9.0** | 0.2 | 147.0 |
| `shadowsocks-raw-tcp-latency-1` | ferrox | sing-box | 654311.4 | 24.8 | 12.0 | 0.2 | 171.0 |
| `shadowsocks-raw-udp-8` | xray-core | xray-core | **54176.4** | 25.8 | 10.0 | 0.2 | 630.0 |
| `shadowsocks-raw-udp-8` | xray-core | ferrox copy | 109226.7 | **11.0** | 22.0 | **0.2** | 1598.0 |
| `shadowsocks-raw-udp-8` | xray-core | xray-core-rust | 82138.5 | 15.6 | **8.0** | 0.2 | 767.0 |
| `shadowsocks-raw-udp-8` | xray-core | sing-box | 96119.5 | 28.0 | 12.0 | 0.2 | **614.0** |
| `shadowsocks-raw-udp-8` | ferrox | xray-core | 96119.5 | 25.4 | 9.0 | **0.2** | 659.0 |
| `shadowsocks-raw-udp-8` | ferrox | ferrox copy | 68157.4 | **11.5** | 22.0 | 0.2 | 1584.0 |
| `shadowsocks-raw-udp-8` | ferrox | xray-core-rust | **54176.4** | 15.6 | **8.0** | 0.2 | **549.0** |
| `shadowsocks-raw-udp-8` | ferrox | sing-box | 89129.0 | 28.1 | 12.0 | 0.2 | 641.5 |
| `shadowsocks-raw-up-1` | xray-core | xray-core | 1496.0 | 23.8 | **9.0** | 0.2 | — |
| `shadowsocks-raw-up-1` | xray-core | ferrox copy | **1000.0** | 9.5 | 10.0 | 0.2 | — |
| `shadowsocks-raw-up-1` | xray-core | xray-core-rust | 4128.0 | 17.9 | **9.0** | 0.2 | — |
| `shadowsocks-raw-up-1` | xray-core | zeronet | 5376.0 | **8.3** | **9.0** | 0.2 | — |
| `shadowsocks-raw-up-1` | xray-core | sing-box | 2120.0 | 25.2 | 12.0 | **0.2** | — |
| `shadowsocks-raw-up-1` | ferrox | xray-core | 1496.0 | 23.6 | **9.0** | 0.2 | — |
| `shadowsocks-raw-up-1` | ferrox | ferrox copy | **744.0** | 10.0 | 10.0 | 0.2 | — |
| `shadowsocks-raw-up-1` | ferrox | xray-core-rust | 3624.0 | 17.9 | **9.0** | 0.2 | — |
| `shadowsocks-raw-up-1` | ferrox | zeronet | 5128.0 | **8.3** | **9.0** | 0.2 | — |
| `shadowsocks-raw-up-1` | ferrox | sing-box | 1616.0 | 25.2 | 12.0 | **0.2** | — |
| `shadowsocks-reality-raw-down-8` | xray-core | xray-core | 4624.0 | 28.8 | 11.0 | 0.2 | — |
| `shadowsocks-reality-raw-down-8` | xray-core | ferrox copy | **2872.0** | 13.9 | 16.0 | 0.2 | — |
| `shadowsocks-reality-raw-down-8` | xray-core | xray-core-rust | 5000.0 | 18.7 | **9.0** | **0.2** | — |
| `shadowsocks-reality-raw-down-8` | xray-core | zeronet | 10000.0 | **10.7** | **9.0** | 0.2 | — |
| `shadowsocks-tls-grpc-down-8` | xray-core | xray-core | 8752.0 | 87.0 | 10.0 | 0.2 | — |
| `shadowsocks-tls-grpc-down-8` | xray-core | ferrox copy | **4744.0** | **14.6** | 16.0 | 0.2 | — |
| `shadowsocks-tls-grpc-down-8` | xray-core | xray-core-rust | 6872.0 | 39.8 | **9.0** | **0.2** | — |
| `shadowsocks-tls-grpc-down-8` | ferrox | ferrox copy | **2376.0** | **16.6** | 16.0 | **0.2** | — |
| `shadowsocks-tls-grpc-down-8` | ferrox | xray-core-rust | 6376.0 | 47.9 | **9.0** | 0.2 | — |
| `shadowsocks-tls-grpc-duplex-8` | xray-core | xray-core | **4880.0** | **75.3** | **10.0** | **0.2** | — |
| `shadowsocks-tls-grpc-multi-down-8` | xray-core | xray-core | **3872.0** | 113.9 | 10.0 | 0.2 | — |
| `shadowsocks-tls-grpc-multi-down-8` | xray-core | ferrox copy | 5128.0 | **19.8** | 16.0 | **0.2** | — |
| `shadowsocks-tls-grpc-multi-down-8` | xray-core | xray-core-rust | 5624.0 | 46.9 | **9.0** | 0.2 | — |
| `shadowsocks-tls-grpc-multi-down-8` | ferrox | ferrox copy | **3128.0** | **16.6** | 16.0 | **0.2** | — |
| `shadowsocks-tls-grpc-multi-down-8` | ferrox | xray-core-rust | 6504.0 | 42.7 | **9.0** | 0.2 | — |
| `shadowsocks-tls-grpc-up-1` | xray-core | xray-core | 3248.0 | 29.9 | **9.0** | 0.2 | — |
| `shadowsocks-tls-grpc-up-1` | xray-core | ferrox copy | **1744.0** | **10.8** | **9.0** | **0.2** | — |
| `shadowsocks-tls-grpc-up-1` | ferrox | xray-core | 3624.0 | 28.9 | **10.0** | **0.2** | — |
| `shadowsocks-tls-grpc-up-1` | ferrox | ferrox copy | **1376.0** | **13.0** | **10.0** | 0.2 | — |
| `shadowsocks-tls-httpupgrade-down-8` | xray-core | xray-core | 6624.0 | 30.3 | 10.0 | 0.2 | — |
| `shadowsocks-tls-httpupgrade-down-8` | xray-core | ferrox copy | **4000.0** | **14.3** | 16.0 | **0.2** | — |
| `shadowsocks-tls-httpupgrade-down-8` | xray-core | xray-core-rust | 7880.0 | 19.5 | **9.0** | 0.2 | — |
| `shadowsocks-tls-httpupgrade-down-8` | ferrox | xray-core | 4624.0 | 28.9 | 10.0 | **0.2** | — |
| `shadowsocks-tls-httpupgrade-down-8` | ferrox | ferrox copy | **1872.0** | **15.6** | 16.0 | 0.2 | — |
| `shadowsocks-tls-httpupgrade-down-8` | ferrox | xray-core-rust | 7624.0 | 19.4 | **9.0** | 0.2 | — |
| `shadowsocks-tls-httpupgrade-ed-down-8` | xray-core | xray-core | 6872.0 | 30.1 | 10.0 | 0.2 | — |
| `shadowsocks-tls-httpupgrade-ed-down-8` | xray-core | ferrox copy | **4248.0** | **14.2** | 16.0 | **0.2** | — |
| `shadowsocks-tls-httpupgrade-ed-down-8` | xray-core | xray-core-rust | 8000.0 | 19.4 | **9.0** | 0.2 | — |
| `shadowsocks-tls-httpupgrade-ed-down-8` | ferrox | xray-core | 4872.0 | 28.7 | 10.0 | 0.2 | — |
| `shadowsocks-tls-httpupgrade-ed-down-8` | ferrox | ferrox copy | **1752.0** | **15.7** | 16.0 | **0.2** | — |
| `shadowsocks-tls-httpupgrade-ed-down-8` | ferrox | xray-core-rust | 7248.0 | 19.2 | **9.0** | 0.2 | — |
| `shadowsocks-tls-raw-down-8` | xray-core | xray-core | 6376.0 | 29.7 | 10.0 | 0.2 | — |
| `shadowsocks-tls-raw-down-8` | xray-core | ferrox copy | **4240.0** | 14.1 | 16.0 | 0.2 | — |
| `shadowsocks-tls-raw-down-8` | xray-core | xray-core-rust | 6624.0 | 17.9 | **9.0** | **0.2** | — |
| `shadowsocks-tls-raw-down-8` | xray-core | zeronet | 7376.0 | **11.8** | **9.0** | 0.2 | — |
| `shadowsocks-tls-raw-down-8` | ferrox | xray-core | 4624.0 | 28.4 | 10.0 | 0.2 | — |
| `shadowsocks-tls-raw-down-8` | ferrox | ferrox copy | **1752.0** | 15.6 | 16.0 | 0.2 | — |
| `shadowsocks-tls-raw-down-8` | ferrox | xray-core-rust | 6872.0 | 18.1 | **9.0** | 0.2 | — |
| `shadowsocks-tls-raw-down-8` | ferrox | zeronet | 8120.0 | **11.5** | **9.0** | **0.2** | — |
| `shadowsocks-tls-raw-duplex-8` | xray-core | xray-core | 5384.0 | 30.4 | 10.0 | 0.2 | — |
| `shadowsocks-tls-raw-duplex-8` | xray-core | ferrox copy | **2616.0** | 14.4 | 16.0 | **0.2** | — |
| `shadowsocks-tls-raw-duplex-8` | xray-core | xray-core-rust | 5872.0 | 51.8 | **9.0** | 0.2 | — |
| `shadowsocks-tls-raw-duplex-8` | xray-core | zeronet | 7632.0 | **13.2** | **9.0** | 0.2 | — |
| `shadowsocks-tls-raw-duplex-8` | ferrox | xray-core | 5496.0 | 29.5 | 10.0 | 0.2 | — |
| `shadowsocks-tls-raw-duplex-8` | ferrox | ferrox copy | **1744.0** | 15.7 | 16.0 | **0.2** | — |
| `shadowsocks-tls-raw-duplex-8` | ferrox | xray-core-rust | 5872.0 | 53.3 | **9.0** | 0.2 | — |
| `shadowsocks-tls-raw-duplex-8` | ferrox | zeronet | 7752.0 | **13.2** | **9.0** | 0.2 | — |
| `shadowsocks-tls-raw-up-1` | xray-core | xray-core | 3624.0 | 26.8 | **9.0** | 0.2 | — |
| `shadowsocks-tls-raw-up-1` | xray-core | ferrox copy | **1368.0** | 10.5 | 10.0 | 0.2 | — |
| `shadowsocks-tls-raw-up-1` | xray-core | xray-core-rust | 5120.0 | 19.0 | **9.0** | 0.2 | — |
| `shadowsocks-tls-raw-up-1` | xray-core | zeronet | 6376.0 | **9.6** | **9.0** | **0.2** | — |
| `shadowsocks-tls-raw-up-1` | ferrox | xray-core | 3256.0 | 26.1 | **9.0** | 0.2 | — |
| `shadowsocks-tls-raw-up-1` | ferrox | ferrox copy | **1376.0** | 12.4 | 10.0 | 0.2 | — |
| `shadowsocks-tls-raw-up-1` | ferrox | xray-core-rust | 4376.0 | 19.0 | **9.0** | 0.2 | — |
| `shadowsocks-tls-raw-up-1` | ferrox | zeronet | 6376.0 | **9.5** | **9.0** | **0.2** | — |
| `shadowsocks-tls-ws-down-8` | xray-core | xray-core | 3376.0 | 31.2 | 10.0 | 0.2 | — |
| `shadowsocks-tls-ws-down-8` | xray-core | ferrox copy | **2752.0** | **14.5** | 16.0 | 0.2 | — |
| `shadowsocks-tls-ws-down-8` | xray-core | xray-core-rust | 4624.0 | 21.4 | **9.0** | **0.2** | — |
| `shadowsocks-tls-ws-down-8` | ferrox | xray-core | 2256.0 | 28.9 | 10.0 | **0.2** | — |
| `shadowsocks-tls-ws-down-8` | ferrox | ferrox copy | **1000.0** | **16.3** | 16.0 | 0.2 | — |
| `shadowsocks-tls-ws-down-8` | ferrox | xray-core-rust | 3616.0 | 21.7 | **9.0** | 0.2 | — |
| `shadowsocks-tls-ws-duplex-8` | xray-core | xray-core | 4624.0 | 31.6 | 10.0 | 0.2 | — |
| `shadowsocks-tls-ws-duplex-8` | xray-core | ferrox copy | **1992.0** | **14.8** | 16.0 | **0.2** | — |
| `shadowsocks-tls-ws-duplex-8` | xray-core | xray-core-rust | 6000.0 | 55.8 | **9.0** | 0.2 | — |
| `shadowsocks-tls-ws-duplex-8` | ferrox | xray-core | **4880.0** | **30.5** | 10.0 | 0.2 | — |
| `shadowsocks-tls-ws-duplex-8` | ferrox | xray-core-rust | 6000.0 | 56.2 | **9.0** | **0.2** | — |
| `shadowsocks-tls-ws-ed-down-8` | xray-core | xray-core | 3624.0 | 31.2 | **9.0** | 0.2 | — |
| `shadowsocks-tls-ws-ed-down-8` | xray-core | ferrox copy | **3000.0** | **14.4** | 16.0 | **0.2** | — |
| `shadowsocks-tls-ws-ed-down-8` | xray-core | xray-core-rust | 4376.0 | 20.6 | **9.0** | 0.2 | — |
| `shadowsocks-tls-ws-ed-down-8` | ferrox | xray-core | 2504.0 | 30.1 | 10.0 | 0.2 | — |
| `shadowsocks-tls-ws-ed-down-8` | ferrox | ferrox copy | **1120.0** | **16.2** | 16.0 | **0.2** | — |
| `shadowsocks-tls-ws-ed-down-8` | ferrox | xray-core-rust | 3376.0 | 20.8 | **9.0** | 0.2 | — |
| `shadowsocks-tls-ws-up-1` | xray-core | xray-core | 3000.0 | 27.6 | **9.0** | 0.2 | — |
| `shadowsocks-tls-ws-up-1` | xray-core | ferrox copy | **1128.0** | **10.7** | 10.0 | **0.2** | — |
| `shadowsocks-tls-ws-up-1` | xray-core | xray-core-rust | 4752.0 | 21.1 | **9.0** | 0.2 | — |
| `shadowsocks-tls-ws-up-1` | ferrox | xray-core | 3256.0 | 26.8 | 10.0 | 0.2 | — |
| `shadowsocks-tls-ws-up-1` | ferrox | ferrox copy | **1496.0** | **12.6** | 10.0 | **0.2** | — |
| `shadowsocks-tls-ws-up-1` | ferrox | xray-core-rust | 4744.0 | 21.1 | **9.0** | 0.2 | — |
| `shadowsocks-tls-xhttp-h1-down-8` | xray-core | xray-core | **3368.0** | 31.8 | **9.0** | **0.2** | — |
| `shadowsocks-tls-xhttp-h1-down-8` | xray-core | ferrox copy | 3624.0 | **15.6** | 24.0 | 0.2 | — |
| `shadowsocks-tls-xhttp-h1-down-8` | xray-core | xray-core-rust | 6496.0 | 18.4 | **9.0** | 0.2 | — |
| `shadowsocks-tls-xhttp-h1-down-8` | ferrox | xray-core-rust | **3500.0** | **21.8** | **9.0** | **0.2** | — |
| `shadowsocks-tls-xhttp-h2-down-8` | xray-core | xray-core | 3992.0 | 32.4 | **9.0** | 0.2 | — |
| `shadowsocks-tls-xhttp-h2-down-8` | xray-core | ferrox copy | **3376.0** | **15.6** | 32.0 | **0.2** | — |
| `shadowsocks-tls-xhttp-h2-down-8` | xray-core | xray-core-rust | 4504.0 | 32.6 | **9.0** | 0.2 | — |
| `shadowsocks-tls-xhttp-h2-down-8` | ferrox | xray-core | 4752.0 | 65.9 | 10.0 | 0.2 | — |
| `shadowsocks-tls-xhttp-h2-down-8` | ferrox | ferrox copy | **1496.0** | **18.0** | 32.0 | **0.2** | — |
| `shadowsocks-tls-xhttp-h2-down-8` | ferrox | xray-core-rust | 2760.0 | 58.8 | **9.0** | 0.2 | — |
| `shadowsocks-tls-xhttp-h3-down-8` | xray-core | xray-core | **7376.0** | 33.8 | 10.0 | 0.2 | — |
| `shadowsocks-tls-xhttp-h3-down-8` | xray-core | ferrox copy | 17248.0 | 60.4 | 36.0 | 0.2 | — |
| `shadowsocks-tls-xhttp-h3-down-8` | xray-core | xray-core-rust | 11496.0 | **25.8** | **8.0** | **0.2** | — |
| `shadowsocks-tls-xhttp-h3-down-8` | ferrox | xray-core | **5376.0** | **34.8** | **11.0** | **0.2** | — |
| `shadowsocks-ws-down-8` | xray-core | xray-core | 3504.0 | 26.3 | 10.0 | 0.2 | — |
| `shadowsocks-ws-down-8` | xray-core | ferrox copy | **1624.0** | **11.4** | 16.0 | 0.2 | — |
| `shadowsocks-ws-down-8` | xray-core | xray-core-rust | 3128.0 | 18.8 | **9.0** | **0.2** | — |
| `shadowsocks-ws-down-8` | ferrox | xray-core | 2376.0 | 25.3 | 11.0 | 0.2 | — |
| `shadowsocks-ws-down-8` | ferrox | ferrox copy | **1000.0** | **12.0** | 16.0 | **0.2** | — |
| `shadowsocks-ws-down-8` | ferrox | xray-core-rust | 2496.0 | 19.3 | **9.0** | 0.2 | — |
| `shadowsocks-ws-duplex-8` | xray-core | xray-core | 3624.0 | 27.1 | 10.0 | 0.2 | — |
| `shadowsocks-ws-duplex-8` | xray-core | ferrox copy | **1496.0** | **11.6** | 16.0 | **0.2** | — |
| `shadowsocks-ws-duplex-8` | xray-core | xray-core-rust | 3504.0 | 52.7 | **9.0** | 0.2 | — |
| `shadowsocks-ws-duplex-8` | ferrox | xray-core | 4504.0 | **26.8** | 11.0 | **0.2** | — |
| `shadowsocks-ws-duplex-8` | ferrox | xray-core-rust | **4120.0** | 53.6 | **9.0** | 0.2 | — |
| `shadowsocks-ws-ed-down-8` | xray-core | xray-core | 2992.0 | 26.6 | 10.0 | **0.2** | — |
| `shadowsocks-ws-ed-down-8` | xray-core | ferrox copy | **1496.0** | **11.4** | 16.0 | 0.2 | — |
| `shadowsocks-ws-ed-down-8` | xray-core | xray-core-rust | 2504.0 | 18.2 | **9.0** | 0.2 | — |
| `shadowsocks-ws-ed-down-8` | ferrox | xray-core | 2488.0 | 25.8 | 11.0 | 0.2 | — |
| `shadowsocks-ws-ed-down-8` | ferrox | ferrox copy | **624.0** | **12.0** | 16.0 | **0.2** | — |
| `shadowsocks-ws-ed-down-8` | ferrox | xray-core-rust | 2368.0 | 18.6 | **9.0** | 0.2 | — |
| `shadowsocks-ws-up-1` | xray-core | xray-core | 2632.0 | 24.6 | 10.0 | 0.2 | — |
| `shadowsocks-ws-up-1` | xray-core | ferrox copy | **1000.0** | **9.7** | 10.0 | **0.2** | — |
| `shadowsocks-ws-up-1` | xray-core | xray-core-rust | 3624.0 | 19.0 | **9.0** | 0.2 | — |
| `shadowsocks-ws-up-1` | ferrox | xray-core | 2872.0 | 24.1 | 10.0 | **0.2** | — |
| `shadowsocks-ws-up-1` | ferrox | ferrox copy | **1248.0** | **10.3** | 10.0 | 0.2 | — |
| `shadowsocks-ws-up-1` | ferrox | xray-core-rust | 3376.0 | 19.0 | **9.0** | 0.2 | — |
| `shadowsocks-xhttp-down-8` | xray-core | xray-core | **6376.0** | 27.2 | 10.0 | 0.2 | — |
| `shadowsocks-xhttp-down-8` | xray-core | ferrox copy | **6376.0** | **12.2** | 24.0 | **0.2** | — |
| `shadowsocks-xhttp-down-8` | xray-core | xray-core-rust | 11376.0 | 21.9 | **9.0** | 0.2 | — |
| `shadowsocks-xhttp-down-8` | ferrox | xray-core | 5256.0 | 26.7 | 10.0 | **0.2** | — |
| `shadowsocks-xhttp-down-8` | ferrox | ferrox copy | **1752.0** | **12.8** | 24.0 | 0.2 | — |
| `shadowsocks-xhttp-down-8` | ferrox | xray-core-rust | 5376.0 | 35.4 | **9.0** | 0.2 | — |
| `shadowsocks-xhttp-packets-down-8` | xray-core | xray-core | 5128.0 | 27.5 | 10.0 | 0.2 | — |
| `shadowsocks-xhttp-packets-down-8` | xray-core | ferrox copy | **4000.0** | **12.2** | 24.0 | 0.2 | — |
| `shadowsocks-xhttp-packets-down-8` | xray-core | xray-core-rust | 7496.0 | 26.3 | **9.0** | **0.2** | — |
| `shadowsocks-xhttp-packets-down-8` | ferrox | xray-core | 3744.0 | 26.7 | **9.0** | 0.2 | — |
| `shadowsocks-xhttp-packets-down-8` | ferrox | ferrox copy | **1248.0** | **12.8** | 24.0 | **0.2** | — |
| `shadowsocks-xhttp-packets-down-8` | ferrox | xray-core-rust | 4124.0 | 38.5 | **9.0** | 0.2 | — |
| `shadowsocks-xhttp-streamone-down-8` | xray-core | xray-core | 3624.0 | 27.3 | **9.0** | 0.2 | — |
| `shadowsocks-xhttp-streamone-down-8` | xray-core | ferrox copy | **3120.0** | **11.8** | 16.0 | **0.2** | — |
| `shadowsocks-xhttp-streamone-down-8` | ferrox | xray-core | 2496.0 | 26.7 | 10.0 | **0.2** | — |
| `shadowsocks-xhttp-streamone-down-8` | ferrox | ferrox copy | **624.0** | **12.3** | 16.0 | 0.2 | — |
| `shadowsocks-xhttp-streamone-down-8` | ferrox | xray-core-rust | 2496.0 | 32.1 | **9.0** | 0.2 | — |
| `shadowsocks-xhttp-streamup-down-8` | xray-core | xray-core | 4872.0 | 28.2 | **10.0** | 0.2 | — |
| `shadowsocks-xhttp-streamup-down-8` | xray-core | ferrox copy | **4120.0** | **12.0** | 16.0 | **0.2** | — |
| `shadowsocks-xhttp-streamup-down-8` | ferrox | ferrox copy | **1504.0** | **12.3** | **16.0** | **0.2** | — |
| `shadowsocks2022-grpc-down-8` | xray-core | xray-core | 3376.0 | 68.7 | 10.0 | 0.2 | — |
| `shadowsocks2022-grpc-down-8` | xray-core | ferrox copy | **2120.0** | **10.8** | 16.0 | 0.2 | — |
| `shadowsocks2022-grpc-down-8` | xray-core | xray-core-rust | 2376.0 | 48.1 | **9.0** | **0.2** | — |
| `shadowsocks2022-grpc-down-8` | ferrox | ferrox copy | **1248.0** | **11.3** | 16.0 | **0.2** | — |
| `shadowsocks2022-grpc-down-8` | ferrox | xray-core-rust | 2248.0 | 35.5 | **9.0** | 0.2 | — |
| `shadowsocks2022-grpc-duplex-8` | xray-core | xray-core | **2880.0** | **59.7** | **10.0** | **0.2** | — |
| `shadowsocks2022-grpc-duplex-8` | ferrox | xray-core-rust | **2688.0** | **121.2** | **9.0** | **0.2** | — |
| `shadowsocks2022-grpc-multi-down-8` | xray-core | xray-core | 8008.0 | 82.8 | 10.0 | 0.2 | — |
| `shadowsocks2022-grpc-multi-down-8` | xray-core | ferrox copy | **3880.0** | **10.7** | 16.0 | **0.2** | — |
| `shadowsocks2022-grpc-multi-down-8` | xray-core | xray-core-rust | 5872.0 | 40.8 | **9.0** | 0.2 | — |
| `shadowsocks2022-grpc-multi-down-8` | ferrox | ferrox copy | **2624.0** | **11.4** | 16.0 | **0.2** | — |
| `shadowsocks2022-grpc-multi-down-8` | ferrox | xray-core-rust | 5368.0 | 34.5 | **9.0** | 0.2 | — |
| `shadowsocks2022-grpc-up-1` | xray-core | xray-core | **2000.0** | 26.7 | **10.0** | 0.2 | — |
| `shadowsocks2022-grpc-up-1` | xray-core | ferrox copy | 2376.0 | **9.7** | **10.0** | **0.2** | — |
| `shadowsocks2022-grpc-up-1` | ferrox | xray-core | 1880.0 | 26.2 | **10.0** | 0.2 | — |
| `shadowsocks2022-grpc-up-1` | ferrox | ferrox copy | **688.0** | **10.2** | **10.0** | **0.2** | — |
| `shadowsocks2022-httpupgrade-down-8` | xray-core | xray-core | 2256.0 | 24.4 | **9.0** | **0.2** | — |
| `shadowsocks2022-httpupgrade-down-8` | xray-core | ferrox copy | **1008.0** | **10.5** | 16.0 | 0.2 | — |
| `shadowsocks2022-httpupgrade-down-8` | xray-core | xray-core-rust | 2248.0 | 16.7 | **9.0** | 0.2 | — |
| `shadowsocks2022-httpupgrade-down-8` | ferrox | xray-core | 1872.0 | 24.3 | 10.0 | 0.2 | — |
| `shadowsocks2022-httpupgrade-down-8` | ferrox | ferrox copy | **504.0** | **11.0** | 16.0 | **0.2** | — |
| `shadowsocks2022-httpupgrade-down-8` | ferrox | xray-core-rust | 2368.0 | 16.5 | **9.0** | 0.2 | — |
| `shadowsocks2022-httpupgrade-ed-down-8` | xray-core | ferrox copy | **1248.0** | **10.5** | 16.0 | 0.2 | — |
| `shadowsocks2022-httpupgrade-ed-down-8` | xray-core | xray-core-rust | 3120.0 | 16.9 | **9.0** | **0.2** | — |
| `shadowsocks2022-httpupgrade-ed-down-8` | ferrox | ferrox copy | **872.0** | **11.0** | 16.0 | **0.2** | — |
| `shadowsocks2022-httpupgrade-ed-down-8` | ferrox | xray-core-rust | 2000.0 | 17.5 | **9.0** | 0.2 | — |
| `shadowsocks2022-hysteria-down-8` | xray-core | xray-core | **16376.0** | **32.7** | **9.0** | 0.2 | — |
| `shadowsocks2022-hysteria-down-8` | xray-core | ferrox copy | 21880.0 | 59.1 | 28.0 | **0.2** | — |
| `shadowsocks2022-hysteria-down-8` | ferrox | xray-core | **32120.0** | **31.4** | **9.0** | **0.2** | — |
| `shadowsocks2022-kcp-down-8` | xray-core | xray-core | 9376.0 | 42.3 | **10.0** | **0.2** | — |
| `shadowsocks2022-kcp-down-8` | xray-core | ferrox copy | **8872.0** | **13.4** | 17.0 | 0.2 | — |
| `shadowsocks2022-kcp-down-8` | xray-core | xray-core-rust | 19488.0 | 19.9 | 16.0 | 0.2 | — |
| `shadowsocks2022-kcp-down-8` | ferrox | xray-core | **3128.0** | **63.9** | **10.0** | **0.2** | — |
| `shadowsocks2022-raw-down-8` | xray-core | xray-core | 4504.0 | 24.0 | 10.0 | 0.2 | — |
| `shadowsocks2022-raw-down-8` | xray-core | ferrox copy | **3000.0** | 10.5 | 16.0 | 0.2 | — |
| `shadowsocks2022-raw-down-8` | xray-core | xray-core-rust | 4872.0 | 16.7 | **9.0** | 0.2 | — |
| `shadowsocks2022-raw-down-8` | xray-core | zeronet | 6248.0 | **9.8** | **9.0** | **0.2** | — |
| `shadowsocks2022-raw-down-8` | xray-core | sing-box | 4496.0 | 27.9 | 12.0 | 0.2 | — |
| `shadowsocks2022-raw-down-8` | ferrox | xray-core | 3752.0 | 23.9 | 10.0 | 0.2 | — |
| `shadowsocks2022-raw-down-8` | ferrox | ferrox copy | **1000.0** | 10.9 | 16.0 | 0.2 | — |
| `shadowsocks2022-raw-down-8` | ferrox | xray-core-rust | 5000.0 | 16.9 | **9.0** | 0.2 | — |
| `shadowsocks2022-raw-down-8` | ferrox | zeronet | 6616.0 | **9.8** | **9.0** | 0.2 | — |
| `shadowsocks2022-raw-down-8` | ferrox | sing-box | 3744.0 | 27.0 | 13.0 | **0.2** | — |
| `shadowsocks2022-raw-duplex-8` | xray-core | xray-core | 3256.0 | 24.5 | 10.0 | 0.2 | — |
| `shadowsocks2022-raw-duplex-8` | xray-core | ferrox copy | **1496.0** | **10.5** | 16.0 | 0.2 | — |
| `shadowsocks2022-raw-duplex-8` | xray-core | xray-core-rust | 3376.0 | 51.1 | **9.0** | 0.2 | — |
| `shadowsocks2022-raw-duplex-8` | xray-core | zeronet | 5504.0 | 10.9 | **9.0** | **0.2** | — |
| `shadowsocks2022-raw-duplex-8` | xray-core | sing-box | 3000.0 | 28.1 | 13.0 | 0.2 | — |
| `shadowsocks2022-raw-duplex-8` | ferrox | xray-core | 3128.0 | 24.2 | 10.0 | 0.2 | — |
| `shadowsocks2022-raw-duplex-8` | ferrox | ferrox copy | **1128.0** | 10.9 | 16.0 | 0.2 | — |
| `shadowsocks2022-raw-duplex-8` | ferrox | xray-core-rust | 4376.0 | 50.7 | **9.0** | 0.2 | — |
| `shadowsocks2022-raw-duplex-8` | ferrox | zeronet | 5376.0 | **10.8** | **9.0** | **0.2** | — |
| `shadowsocks2022-raw-duplex-8` | ferrox | sing-box | 2376.0 | 27.3 | 13.0 | 0.2 | — |
| `shadowsocks2022-raw-idle-100` | xray-core | xray-core | **0.0** | 34.5 | 10.0 | 0.2 | — |
| `shadowsocks2022-raw-idle-100` | xray-core | ferrox copy | **0.0** | **17.4** | 16.0 | 0.2 | — |
| `shadowsocks2022-raw-idle-100` | xray-core | xray-core-rust | **0.0** | 18.5 | **9.0** | 0.2 | — |
| `shadowsocks2022-raw-idle-100` | xray-core | zeronet | **0.0** | 18.7 | **9.0** | **0.2** | — |
| `shadowsocks2022-raw-idle-100` | xray-core | sing-box | **0.0** | 29.3 | 12.0 | 0.2 | — |
| `shadowsocks2022-raw-idle-100` | ferrox | xray-core | **0.0** | 33.9 | 11.0 | 0.2 | — |
| `shadowsocks2022-raw-idle-100` | ferrox | ferrox copy | **0.0** | **17.8** | 16.0 | 0.2 | — |
| `shadowsocks2022-raw-idle-100` | ferrox | xray-core-rust | **0.0** | 18.5 | **9.0** | 0.2 | — |
| `shadowsocks2022-raw-idle-100` | ferrox | zeronet | **0.0** | 18.8 | **9.0** | **0.2** | — |
| `shadowsocks2022-raw-idle-100` | ferrox | sing-box | **0.0** | 29.2 | 12.0 | 0.2 | — |
| `shadowsocks2022-raw-mux-down-8` | xray-core | xray-core | 6496.0 | 25.5 | 10.0 | 0.2 | — |
| `shadowsocks2022-raw-mux-down-8` | xray-core | ferrox copy | **6376.0** | **12.0** | 25.0 | **0.2** | — |
| `shadowsocks2022-raw-mux-down-8` | xray-core | xray-core-rust | 9624.0 | 16.6 | **9.0** | 0.2 | — |
| `shadowsocks2022-raw-mux-down-8` | ferrox | xray-core | 7376.0 | 25.3 | 10.0 | **0.2** | — |
| `shadowsocks2022-raw-mux-down-8` | ferrox | ferrox copy | **5128.0** | **12.7** | 25.0 | 0.2 | — |
| `shadowsocks2022-raw-mux-down-8` | ferrox | xray-core-rust | 5624.0 | 17.6 | **9.0** | 0.2 | — |
| `shadowsocks2022-raw-mux-duplex-8` | xray-core | xray-core | 3504.0 | 26.7 | 10.0 | 0.2 | — |
| `shadowsocks2022-raw-mux-duplex-8` | xray-core | ferrox copy | **2880.0** | **12.4** | 29.0 | 0.2 | — |
| `shadowsocks2022-raw-mux-duplex-8` | xray-core | xray-core-rust | 3752.0 | 24.5 | **9.0** | **0.2** | — |
| `shadowsocks2022-raw-mux-duplex-8` | ferrox | xray-core | 5120.0 | 26.2 | 10.0 | 0.2 | — |
| `shadowsocks2022-raw-mux-duplex-8` | ferrox | ferrox copy | **3496.0** | **13.3** | 25.0 | 0.2 | — |
| `shadowsocks2022-raw-mux-duplex-8` | ferrox | xray-core-rust | 4000.0 | 25.2 | **9.0** | **0.2** | — |
| `shadowsocks2022-raw-mux-udp-8` | xray-core | xray-core | 41069.2 | 23.3 | **9.0** | 0.2 | **215.0** |
| `shadowsocks2022-raw-mux-udp-8` | xray-core | ferrox copy | **13107.2** | **11.9** | 23.0 | **0.2** | 237.0 |
| `shadowsocks2022-raw-mux-udp-8` | ferrox | xray-core | **13981.0** | 23.0 | **9.0** | 0.2 | 237.0 |
| `shadowsocks2022-raw-mux-udp-8` | ferrox | ferrox copy | **13981.0** | **12.6** | 22.0 | **0.2** | **216.0** |
| `shadowsocks2022-raw-mux-up-1` | xray-core | xray-core | 2880.0 | 24.4 | **9.0** | 0.2 | — |
| `shadowsocks2022-raw-mux-up-1` | xray-core | ferrox copy | **2248.0** | **9.9** | 11.0 | 0.2 | — |
| `shadowsocks2022-raw-mux-up-1` | xray-core | xray-core-rust | 3128.0 | 22.7 | **9.0** | **0.2** | — |
| `shadowsocks2022-raw-mux-up-1` | ferrox | xray-core | 4384.0 | 24.0 | **9.0** | 0.2 | — |
| `shadowsocks2022-raw-mux-up-1` | ferrox | ferrox copy | **3368.0** | **10.6** | 11.0 | **0.2** | — |
| `shadowsocks2022-raw-mux-up-1` | ferrox | xray-core-rust | 4000.0 | 22.7 | **9.0** | 0.2 | — |
| `shadowsocks2022-raw-tcp-latency-1` | xray-core | xray-core | 528482.3 | 21.7 | **9.0** | 0.2 | **127.0** |
| `shadowsocks2022-raw-tcp-latency-1` | xray-core | ferrox copy | **260046.8** | 9.6 | 10.0 | **0.2** | **127.0** |
| `shadowsocks2022-raw-tcp-latency-1` | xray-core | xray-core-rust | 922746.9 | 13.0 | **9.0** | 0.2 | 173.0 |
| `shadowsocks2022-raw-tcp-latency-1` | xray-core | zeronet | **260046.8** | **8.2** | **9.0** | 0.2 | **127.0** |
| `shadowsocks2022-raw-tcp-latency-1` | xray-core | sing-box | 268435.5 | 24.9 | 12.0 | 0.2 | 138.0 |
| `shadowsocks2022-raw-tcp-latency-1` | ferrox | xray-core | 268435.5 | 21.2 | **9.0** | 0.2 | 89.0 |
| `shadowsocks2022-raw-tcp-latency-1` | ferrox | ferrox copy | **134217.7** | 10.0 | 10.0 | 0.2 | **83.0** |
| `shadowsocks2022-raw-tcp-latency-1` | ferrox | xray-core-rust | 654311.4 | 13.0 | **9.0** | 0.2 | 130.0 |
| `shadowsocks2022-raw-tcp-latency-1` | ferrox | zeronet | 528482.3 | **8.2** | **9.0** | 0.2 | 87.0 |
| `shadowsocks2022-raw-tcp-latency-1` | ferrox | sing-box | 268435.5 | 24.9 | 12.0 | **0.2** | 97.0 |
| `shadowsocks2022-raw-udp-8` | xray-core | xray-core | 27088.2 | 24.1 | 10.0 | 0.2 | 305.0 |
| `shadowsocks2022-raw-udp-8` | xray-core | ferrox copy | **13981.0** | **11.1** | 22.0 | **0.2** | **294.0** |
| `shadowsocks2022-raw-udp-8` | xray-core | xray-core-rust | 54176.4 | 15.6 | **8.0** | 0.2 | 400.0 |
| `shadowsocks2022-raw-udp-8` | xray-core | sing-box | 27088.2 | 26.1 | 12.0 | 0.2 | 301.0 |
| `shadowsocks2022-raw-udp-8` | ferrox | xray-core | 55050.2 | 23.6 | 9.0 | **0.2** | 537.0 |
| `shadowsocks2022-raw-udp-8` | ferrox | ferrox copy | **0.0** | **11.5** | 22.0 | 0.2 | 441.0 |
| `shadowsocks2022-raw-udp-8` | ferrox | xray-core-rust | 54613.3 | 15.7 | **8.0** | 0.2 | 554.0 |
| `shadowsocks2022-raw-udp-8` | ferrox | sing-box | 13544.1 | 26.0 | 12.5 | 0.2 | **428.5** |
| `shadowsocks2022-raw-up-1` | xray-core | xray-core | 1624.0 | 23.0 | **9.0** | 0.2 | — |
| `shadowsocks2022-raw-up-1` | xray-core | ferrox copy | 1504.0 | 9.5 | 10.0 | **0.2** | — |
| `shadowsocks2022-raw-up-1` | xray-core | xray-core-rust | 3248.0 | 17.8 | **9.0** | 0.2 | — |
| `shadowsocks2022-raw-up-1` | xray-core | zeronet | 4256.0 | **8.4** | **9.0** | 0.2 | — |
| `shadowsocks2022-raw-up-1` | xray-core | sing-box | **1120.0** | 25.3 | 13.0 | 0.2 | — |
| `shadowsocks2022-raw-up-1` | ferrox | xray-core | 1624.0 | 22.5 | 10.0 | **0.2** | — |
| `shadowsocks2022-raw-up-1` | ferrox | ferrox copy | 1248.0 | 10.0 | 10.0 | 0.2 | — |
| `shadowsocks2022-raw-up-1` | ferrox | xray-core-rust | 3368.0 | 17.8 | **9.0** | 0.2 | — |
| `shadowsocks2022-raw-up-1` | ferrox | zeronet | 4368.0 | **8.4** | **9.0** | 0.2 | — |
| `shadowsocks2022-raw-up-1` | ferrox | sing-box | **1136.0** | 25.4 | 13.0 | 0.2 | — |
| `shadowsocks2022-reality-raw-down-8` | xray-core | xray-core | 5872.0 | 28.2 | 10.0 | 0.2 | — |
| `shadowsocks2022-reality-raw-down-8` | xray-core | ferrox copy | **4000.0** | 13.2 | 16.0 | 0.2 | — |
| `shadowsocks2022-reality-raw-down-8` | xray-core | xray-core-rust | 8872.0 | 18.5 | **9.0** | 0.2 | — |
| `shadowsocks2022-reality-raw-down-8` | xray-core | zeronet | 11504.0 | **10.8** | **9.0** | **0.2** | — |
| `shadowsocks2022-tls-grpc-down-8` | xray-core | xray-core | 4128.0 | 83.0 | 10.0 | 0.2 | — |
| `shadowsocks2022-tls-grpc-down-8` | xray-core | ferrox copy | **2000.0** | **14.5** | 16.0 | **0.2** | — |
| `shadowsocks2022-tls-grpc-down-8` | xray-core | xray-core-rust | 2752.0 | 42.3 | **9.0** | 0.2 | — |
| `shadowsocks2022-tls-grpc-down-8` | ferrox | ferrox copy | **1000.0** | **16.3** | 16.0 | 0.2 | — |
| `shadowsocks2022-tls-grpc-down-8` | ferrox | xray-core-rust | 3008.0 | 72.5 | **9.0** | **0.2** | — |
| `shadowsocks2022-tls-grpc-duplex-8` | xray-core | xray-core | **4376.0** | **70.4** | **9.0** | **0.2** | — |
| `shadowsocks2022-tls-grpc-duplex-8` | ferrox | ferrox copy | **1992.0** | **17.3** | **16.0** | **0.2** | — |
| `shadowsocks2022-tls-grpc-multi-down-8` | xray-core | xray-core | 9744.0 | 91.9 | 10.0 | 0.2 | — |
| `shadowsocks2022-tls-grpc-multi-down-8` | xray-core | ferrox copy | **4624.0** | **14.3** | 16.0 | **0.2** | — |
| `shadowsocks2022-tls-grpc-multi-down-8` | xray-core | xray-core-rust | 7128.0 | 37.8 | **9.0** | 0.2 | — |
| `shadowsocks2022-tls-grpc-multi-down-8` | ferrox | ferrox copy | **2128.0** | **16.5** | 16.0 | **0.2** | — |
| `shadowsocks2022-tls-grpc-multi-down-8` | ferrox | xray-core-rust | 6128.0 | 69.8 | **9.0** | 0.2 | — |
| `shadowsocks2022-tls-grpc-up-1` | xray-core | xray-core | **2248.0** | 30.0 | **10.0** | 0.2 | — |
| `shadowsocks2022-tls-grpc-up-1` | xray-core | ferrox copy | 2880.0 | **10.7** | **10.0** | **0.2** | — |
| `shadowsocks2022-tls-grpc-up-1` | ferrox | xray-core | 2000.0 | 28.7 | **10.0** | **0.2** | — |
| `shadowsocks2022-tls-grpc-up-1` | ferrox | ferrox copy | **1128.0** | **12.6** | **10.0** | 0.2 | — |
| `shadowsocks2022-tls-httpupgrade-down-8` | xray-core | xray-core | 4752.0 | 28.4 | **9.0** | 0.2 | — |
| `shadowsocks2022-tls-httpupgrade-down-8` | xray-core | ferrox copy | **3752.0** | **13.5** | 16.0 | **0.2** | — |
| `shadowsocks2022-tls-httpupgrade-down-8` | xray-core | xray-core-rust | 5872.0 | 19.1 | **9.0** | 0.2 | — |
| `shadowsocks2022-tls-httpupgrade-down-8` | ferrox | xray-core | 4496.0 | 27.9 | 11.0 | 0.2 | — |
| `shadowsocks2022-tls-httpupgrade-down-8` | ferrox | ferrox copy | **1992.0** | **15.7** | 16.0 | 0.2 | — |
| `shadowsocks2022-tls-httpupgrade-down-8` | ferrox | xray-core-rust | 6504.0 | 18.6 | **9.0** | **0.2** | — |
| `shadowsocks2022-tls-httpupgrade-ed-down-8` | xray-core | ferrox copy | **2128.0** | **13.7** | 16.0 | **0.2** | — |
| `shadowsocks2022-tls-httpupgrade-ed-down-8` | xray-core | xray-core-rust | 3752.0 | 19.1 | **9.0** | 0.2 | — |
| `shadowsocks2022-tls-httpupgrade-ed-down-8` | ferrox | ferrox copy | **752.0** | **15.7** | 16.0 | **0.2** | — |
| `shadowsocks2022-tls-httpupgrade-ed-down-8` | ferrox | xray-core-rust | 3504.0 | 18.6 | **9.0** | 0.2 | — |
| `shadowsocks2022-tls-raw-down-8` | xray-core | xray-core | 3248.0 | 27.9 | **9.0** | 0.2 | — |
| `shadowsocks2022-tls-raw-down-8` | xray-core | ferrox copy | **2000.0** | 13.6 | 16.0 | **0.2** | — |
| `shadowsocks2022-tls-raw-down-8` | xray-core | xray-core-rust | 3504.0 | 17.6 | **9.0** | 0.2 | — |
| `shadowsocks2022-tls-raw-down-8` | xray-core | zeronet | 5128.0 | **11.7** | **9.0** | 0.2 | — |
| `shadowsocks2022-tls-raw-down-8` | ferrox | xray-core | 2744.0 | 27.5 | 10.0 | 0.2 | — |
| `shadowsocks2022-tls-raw-down-8` | ferrox | ferrox copy | **1248.0** | 15.8 | 16.0 | 0.2 | — |
| `shadowsocks2022-tls-raw-down-8` | ferrox | xray-core-rust | 3864.0 | 17.6 | **9.0** | 0.2 | — |
| `shadowsocks2022-tls-raw-down-8` | ferrox | zeronet | 5248.0 | **11.5** | **9.0** | **0.2** | — |
| `shadowsocks2022-tls-raw-duplex-8` | xray-core | xray-core | 4512.0 | 29.1 | **9.0** | 0.2 | — |
| `shadowsocks2022-tls-raw-duplex-8` | xray-core | ferrox copy | **2248.0** | 13.9 | 16.0 | **0.2** | — |
| `shadowsocks2022-tls-raw-duplex-8` | xray-core | xray-core-rust | 5632.0 | 51.2 | **9.0** | 0.2 | — |
| `shadowsocks2022-tls-raw-duplex-8` | xray-core | zeronet | 7504.0 | **13.1** | **9.0** | 0.2 | — |
| `shadowsocks2022-tls-raw-duplex-8` | ferrox | xray-core | 3752.0 | 28.2 | 10.0 | 0.2 | — |
| `shadowsocks2022-tls-raw-duplex-8` | ferrox | ferrox copy | **2000.0** | 15.6 | 16.0 | **0.2** | — |
| `shadowsocks2022-tls-raw-duplex-8` | ferrox | xray-core-rust | 5752.0 | 53.1 | **9.0** | 0.2 | — |
| `shadowsocks2022-tls-raw-duplex-8` | ferrox | zeronet | 7624.0 | **13.2** | **9.0** | 0.2 | — |
| `shadowsocks2022-tls-raw-up-1` | xray-core | xray-core | 3376.0 | 25.7 | **9.0** | 0.2 | — |
| `shadowsocks2022-tls-raw-up-1` | xray-core | ferrox copy | **1872.0** | 10.6 | 10.0 | **0.2** | — |
| `shadowsocks2022-tls-raw-up-1` | xray-core | xray-core-rust | 5248.0 | 19.0 | **9.0** | 0.2 | — |
| `shadowsocks2022-tls-raw-up-1` | xray-core | zeronet | 5872.0 | **9.6** | **9.0** | 0.2 | — |
| `shadowsocks2022-tls-raw-up-1` | ferrox | xray-core | 2624.0 | 24.8 | **9.0** | **0.2** | — |
| `shadowsocks2022-tls-raw-up-1` | ferrox | ferrox copy | **1496.0** | 12.4 | 10.0 | 0.2 | — |
| `shadowsocks2022-tls-raw-up-1` | ferrox | xray-core-rust | 4248.0 | 18.9 | **9.0** | 0.2 | — |
| `shadowsocks2022-tls-raw-up-1` | ferrox | zeronet | 5752.0 | **9.6** | **9.0** | 0.2 | — |
| `shadowsocks2022-tls-ws-down-8` | xray-core | xray-core | 5504.0 | 28.8 | **9.0** | 0.2 | — |
| `shadowsocks2022-tls-ws-down-8` | xray-core | ferrox copy | **4624.0** | **13.9** | 16.0 | 0.2 | — |
| `shadowsocks2022-tls-ws-down-8` | xray-core | xray-core-rust | 8256.0 | 21.2 | **9.0** | **0.2** | — |
| `shadowsocks2022-tls-ws-down-8` | ferrox | xray-core | 5248.0 | 28.0 | 10.0 | 0.2 | — |
| `shadowsocks2022-tls-ws-down-8` | ferrox | ferrox copy | **2624.0** | **15.7** | 16.0 | 0.2 | — |
| `shadowsocks2022-tls-ws-down-8` | ferrox | xray-core-rust | 7880.0 | 20.9 | **9.0** | **0.2** | — |
| `shadowsocks2022-tls-ws-duplex-8` | xray-core | xray-core | 3624.0 | 30.3 | **9.0** | 0.2 | — |
| `shadowsocks2022-tls-ws-duplex-8` | xray-core | ferrox copy | **1368.0** | **14.3** | 16.0 | 0.2 | — |
| `shadowsocks2022-tls-ws-duplex-8` | xray-core | xray-core-rust | 4120.0 | 56.2 | **9.0** | **0.2** | — |
| `shadowsocks2022-tls-ws-duplex-8` | ferrox | xray-core | 3128.0 | 29.5 | **9.0** | **0.2** | — |
| `shadowsocks2022-tls-ws-duplex-8` | ferrox | ferrox copy | **1000.0** | **16.2** | 16.0 | 0.2 | — |
| `shadowsocks2022-tls-ws-duplex-8` | ferrox | xray-core-rust | 3624.0 | 56.7 | **9.0** | 0.2 | — |
| `shadowsocks2022-tls-ws-ed-down-8` | xray-core | xray-core | 5504.0 | 29.2 | 10.0 | 0.2 | — |
| `shadowsocks2022-tls-ws-ed-down-8` | xray-core | ferrox copy | **4248.0** | **14.2** | 16.0 | **0.2** | — |
| `shadowsocks2022-tls-ws-ed-down-8` | xray-core | xray-core-rust | 8256.0 | 20.6 | **9.0** | 0.2 | — |
| `shadowsocks2022-tls-ws-ed-down-8` | ferrox | xray-core | 4872.0 | 28.3 | 11.0 | 0.2 | — |
| `shadowsocks2022-tls-ws-ed-down-8` | ferrox | ferrox copy | **2624.0** | **15.7** | 16.0 | **0.2** | — |
| `shadowsocks2022-tls-ws-ed-down-8` | ferrox | xray-core-rust | 7248.0 | 20.6 | **9.0** | 0.2 | — |
| `shadowsocks2022-tls-ws-up-1` | xray-core | xray-core | 7128.0 | 27.0 | **9.0** | 0.2 | — |
| `shadowsocks2022-tls-ws-up-1` | xray-core | ferrox copy | **2000.0** | **10.7** | 10.0 | 0.2 | — |
| `shadowsocks2022-tls-ws-up-1` | xray-core | xray-core-rust | 8376.0 | 21.1 | **9.0** | **0.2** | — |
| `shadowsocks2022-tls-ws-up-1` | ferrox | xray-core | 5376.0 | 26.1 | **9.0** | **0.2** | — |
| `shadowsocks2022-tls-ws-up-1` | ferrox | ferrox copy | **1248.0** | **12.6** | 10.0 | 0.2 | — |
| `shadowsocks2022-tls-ws-up-1` | ferrox | xray-core-rust | 6120.0 | 21.0 | **9.0** | 0.2 | — |
| `shadowsocks2022-tls-xhttp-h1-down-8` | xray-core | xray-core | **4872.0** | 30.1 | 10.0 | 0.2 | — |
| `shadowsocks2022-tls-xhttp-h1-down-8` | xray-core | ferrox copy | 5120.0 | **15.5** | 24.0 | 0.2 | — |
| `shadowsocks2022-tls-xhttp-h1-down-8` | xray-core | xray-core-rust | 9752.0 | 19.0 | **9.0** | **0.2** | — |
| `shadowsocks2022-tls-xhttp-h2-down-8` | xray-core | xray-core | 6248.0 | 31.6 | **9.0** | 0.2 | — |
| `shadowsocks2022-tls-xhttp-h2-down-8` | xray-core | ferrox copy | **4248.0** | **15.3** | 32.0 | 0.2 | — |
| `shadowsocks2022-tls-xhttp-h2-down-8` | xray-core | xray-core-rust | 8128.0 | 46.0 | **9.0** | **0.2** | — |
| `shadowsocks2022-tls-xhttp-h2-down-8` | ferrox | xray-core | 6624.0 | 54.9 | 10.0 | 0.2 | — |
| `shadowsocks2022-tls-xhttp-h2-down-8` | ferrox | ferrox copy | **2248.0** | **17.4** | 32.0 | **0.2** | — |
| `shadowsocks2022-tls-xhttp-h2-down-8` | ferrox | xray-core-rust | 5120.0 | 68.3 | **9.0** | 0.2 | — |
| `shadowsocks2022-tls-xhttp-h3-down-8` | xray-core | xray-core | **11504.0** | 35.4 | 10.0 | 0.2 | — |
| `shadowsocks2022-tls-xhttp-h3-down-8` | xray-core | ferrox copy | 27504.0 | 58.7 | 36.0 | **0.2** | — |
| `shadowsocks2022-tls-xhttp-h3-down-8` | xray-core | xray-core-rust | 19752.0 | **23.3** | **8.0** | 0.2 | — |
| `shadowsocks2022-tls-xhttp-h3-down-8` | ferrox | xray-core | **12376.0** | **35.2** | **10.0** | **0.2** | — |
| `shadowsocks2022-ws-down-8` | xray-core | xray-core | 3248.0 | 24.8 | **9.0** | 0.2 | — |
| `shadowsocks2022-ws-down-8` | xray-core | ferrox copy | **1880.0** | **11.2** | 16.0 | **0.2** | — |
| `shadowsocks2022-ws-down-8` | xray-core | xray-core-rust | 3624.0 | 18.6 | **9.0** | 0.2 | — |
| `shadowsocks2022-ws-down-8` | ferrox | xray-core | 2376.0 | 24.6 | **9.0** | **0.2** | — |
| `shadowsocks2022-ws-down-8` | ferrox | ferrox copy | **872.0** | **11.6** | 16.0 | 0.2 | — |
| `shadowsocks2022-ws-down-8` | ferrox | xray-core-rust | 2624.0 | 18.6 | **9.0** | 0.2 | — |
| `shadowsocks2022-ws-duplex-8` | xray-core | xray-core | 5376.0 | 25.6 | **9.0** | **0.2** | — |
| `shadowsocks2022-ws-duplex-8` | xray-core | ferrox copy | **1744.0** | **11.3** | 16.0 | 0.2 | — |
| `shadowsocks2022-ws-duplex-8` | xray-core | xray-core-rust | 6248.0 | 52.2 | **9.0** | 0.2 | — |
| `shadowsocks2022-ws-duplex-8` | ferrox | xray-core | 5248.0 | 25.3 | 10.0 | **0.2** | — |
| `shadowsocks2022-ws-duplex-8` | ferrox | ferrox copy | **1496.0** | **11.7** | 16.0 | 0.2 | — |
| `shadowsocks2022-ws-duplex-8` | ferrox | xray-core-rust | 5248.0 | 54.0 | **9.0** | 0.2 | — |
| `shadowsocks2022-ws-ed-down-8` | xray-core | xray-core | 5504.0 | 25.1 | **9.0** | 0.2 | — |
| `shadowsocks2022-ws-ed-down-8` | xray-core | ferrox copy | **3248.0** | **11.0** | 16.0 | 0.2 | — |
| `shadowsocks2022-ws-ed-down-8` | xray-core | xray-core-rust | 5256.0 | 18.3 | **9.0** | **0.2** | — |
| `shadowsocks2022-ws-ed-down-8` | ferrox | xray-core | 4120.0 | 24.8 | 11.0 | 0.2 | — |
| `shadowsocks2022-ws-ed-down-8` | ferrox | ferrox copy | **1248.0** | **11.6** | 16.0 | **0.2** | — |
| `shadowsocks2022-ws-ed-down-8` | ferrox | xray-core-rust | 4624.0 | 18.5 | **9.0** | 0.2 | — |
| `shadowsocks2022-ws-up-1` | xray-core | xray-core | 5872.0 | 24.2 | **9.0** | 0.2 | — |
| `shadowsocks2022-ws-up-1` | xray-core | ferrox copy | **1632.0** | **9.7** | 10.0 | **0.2** | — |
| `shadowsocks2022-ws-up-1` | xray-core | xray-core-rust | 5000.0 | 19.0 | **9.0** | 0.2 | — |
| `shadowsocks2022-ws-up-1` | ferrox | xray-core | 4128.0 | 23.8 | 10.0 | **0.2** | — |
| `shadowsocks2022-ws-up-1` | ferrox | ferrox copy | **1000.0** | **10.2** | 10.0 | 0.2 | — |
| `shadowsocks2022-ws-up-1` | ferrox | xray-core-rust | 4504.0 | 19.0 | **9.0** | 0.2 | — |
| `shadowsocks2022-xhttp-down-8` | xray-core | xray-core | 5992.0 | 25.8 | **9.0** | 0.2 | — |
| `shadowsocks2022-xhttp-down-8` | xray-core | ferrox copy | **5752.0** | **11.9** | 24.0 | 0.2 | — |
| `shadowsocks2022-xhttp-down-8` | xray-core | xray-core-rust | 11000.0 | 21.2 | **9.0** | **0.2** | — |
| `shadowsocks2022-xhttp-down-8` | ferrox | xray-core | 4616.0 | 25.5 | **9.0** | 0.2 | — |
| `shadowsocks2022-xhttp-down-8` | ferrox | ferrox copy | **1248.0** | **12.7** | 24.0 | **0.2** | — |
| `shadowsocks2022-xhttp-down-8` | ferrox | xray-core-rust | 5376.0 | 31.4 | **9.0** | 0.2 | — |
| `shadowsocks2022-xhttp-packets-down-8` | xray-core | xray-core | **5624.0** | 25.9 | **9.0** | 0.2 | — |
| `shadowsocks2022-xhttp-packets-down-8` | xray-core | ferrox copy | 5992.0 | **12.0** | 24.0 | **0.2** | — |
| `shadowsocks2022-xhttp-packets-down-8` | xray-core | xray-core-rust | 10624.0 | 22.0 | **9.0** | 0.2 | — |
| `shadowsocks2022-xhttp-packets-down-8` | ferrox | xray-core | 4000.0 | 25.7 | 10.0 | 0.2 | — |
| `shadowsocks2022-xhttp-packets-down-8` | ferrox | ferrox copy | **1248.0** | **12.6** | 24.0 | **0.2** | — |
| `shadowsocks2022-xhttp-packets-down-8` | ferrox | xray-core-rust | 6000.0 | 34.4 | **9.0** | 0.2 | — |
| `shadowsocks2022-xhttp-streamone-down-8` | xray-core | xray-core | **4128.0** | 25.9 | **10.0** | 0.2 | — |
| `shadowsocks2022-xhttp-streamone-down-8` | xray-core | ferrox copy | **4128.0** | **11.6** | 16.0 | **0.2** | — |
| `shadowsocks2022-xhttp-streamone-down-8` | ferrox | xray-core | 4128.0 | 25.5 | 11.0 | **0.2** | — |
| `shadowsocks2022-xhttp-streamone-down-8` | ferrox | ferrox copy | **1368.0** | **12.2** | 16.0 | 0.2 | — |
| `shadowsocks2022-xhttp-streamone-down-8` | ferrox | xray-core-rust | 4248.0 | 31.7 | **9.0** | 0.2 | — |
| `shadowsocks2022-xhttp-streamup-down-8` | xray-core | xray-core | **5744.0** | 26.1 | **9.0** | 0.2 | — |
| `shadowsocks2022-xhttp-streamup-down-8` | xray-core | ferrox copy | 6248.0 | **11.7** | 16.0 | **0.2** | — |
| `shadowsocks2022-xhttp-streamup-down-8` | ferrox | xray-core | 4496.0 | 25.9 | **11.0** | 0.2 | — |
| `shadowsocks2022-xhttp-streamup-down-8` | ferrox | ferrox copy | **1880.0** | **12.1** | 16.0 | **0.2** | — |
| `shadowtls-detour-tls-raw-down-8` | ferrox | ferrox copy | **2496.0** | **13.8** | 25.0 | **0.2** | — |
| `shadowtls-detour-tls-raw-down-8` | ferrox | sing-box | 4752.0 | 28.4 | **13.0** | 0.2 | — |
| `shadowtls-detour-tls-raw-down-8` | sing-box | ferrox copy | **2864.0** | **12.1** | 25.0 | **0.2** | — |
| `shadowtls-detour-tls-raw-down-8` | sing-box | sing-box | 3624.0 | 29.5 | **12.0** | 0.2 | — |
| `shadowtls-detour-tls-raw-duplex-8` | ferrox | ferrox copy | **1436.0** | **13.6** | 25.0 | 0.2 | — |
| `shadowtls-detour-tls-raw-duplex-8` | ferrox | sing-box | 2496.0 | 30.3 | **12.0** | **0.2** | — |
| `shadowtls-detour-tls-raw-duplex-8` | sing-box | ferrox copy | **1744.0** | **12.2** | 25.0 | **0.2** | — |
| `shadowtls-detour-tls-raw-duplex-8` | sing-box | sing-box | 2000.0 | 31.4 | **12.0** | 0.2 | — |
| `shadowtls-detour-tls-raw-up-1` | ferrox | ferrox copy | 1256.0 | **12.4** | **10.0** | 0.2 | — |
| `shadowtls-detour-tls-raw-up-1` | ferrox | sing-box | **1248.0** | 28.0 | 12.0 | **0.2** | — |
| `shadowtls-detour-tls-raw-up-1` | sing-box | ferrox copy | **1240.0** | **10.7** | **10.0** | 0.2 | — |
| `shadowtls-detour-tls-raw-up-1` | sing-box | sing-box | 1504.0 | 29.0 | 12.0 | **0.2** | — |
| `shadowtls-sni-tls-raw-down-8` | ferrox | ferrox copy | **2368.0** | **13.8** | 24.0 | 0.2 | — |
| `shadowtls-sni-tls-raw-down-8` | ferrox | sing-box | 4880.0 | 28.3 | **13.0** | **0.2** | — |
| `shadowtls-sni-tls-raw-down-8` | sing-box | ferrox copy | **2248.0** | **12.1** | 25.0 | **0.2** | — |
| `shadowtls-sni-tls-raw-down-8` | sing-box | sing-box | 3368.0 | 29.5 | **12.0** | 0.2 | — |
| `shadowtls-sni-tls-raw-duplex-8` | ferrox | ferrox copy | **1872.0** | **13.7** | 25.0 | 0.2 | — |
| `shadowtls-sni-tls-raw-duplex-8` | ferrox | sing-box | 2624.0 | 30.2 | **12.0** | **0.2** | — |
| `shadowtls-sni-tls-raw-duplex-8` | sing-box | ferrox copy | **1872.0** | **12.0** | 25.0 | **0.2** | — |
| `shadowtls-sni-tls-raw-duplex-8` | sing-box | sing-box | 2256.0 | 31.4 | **12.0** | 0.2 | — |
| `shadowtls-sni-tls-raw-up-1` | ferrox | ferrox copy | **1368.0** | **12.3** | **10.0** | **0.2** | — |
| `shadowtls-sni-tls-raw-up-1` | ferrox | sing-box | 1632.0 | 28.1 | 12.0 | 0.2 | — |
| `shadowtls-sni-tls-raw-up-1` | sing-box | ferrox copy | **1128.0** | **10.7** | **10.0** | **0.2** | — |
| `shadowtls-sni-tls-raw-up-1` | sing-box | sing-box | 1504.0 | 29.3 | 12.0 | 0.2 | — |
| `shadowtls-strict-tls-raw-down-8` | ferrox | ferrox copy | **2496.0** | **13.6** | 25.0 | **0.2** | — |
| `shadowtls-strict-tls-raw-down-8` | ferrox | sing-box | 4632.0 | 28.3 | **13.0** | 0.2 | — |
| `shadowtls-strict-tls-raw-down-8` | sing-box | ferrox copy | **2744.0** | **12.2** | 25.0 | 0.2 | — |
| `shadowtls-strict-tls-raw-down-8` | sing-box | sing-box | 4128.0 | 29.4 | **12.0** | **0.2** | — |
| `shadowtls-strict-tls-raw-duplex-8` | ferrox | ferrox copy | **1880.0** | **13.5** | 25.0 | 0.2 | — |
| `shadowtls-strict-tls-raw-duplex-8` | ferrox | sing-box | 3000.0 | 30.2 | **13.0** | **0.2** | — |
| `shadowtls-strict-tls-raw-duplex-8` | sing-box | ferrox copy | **2624.0** | **12.2** | 25.0 | **0.2** | — |
| `shadowtls-strict-tls-raw-duplex-8` | sing-box | sing-box | 2752.0 | 31.5 | **12.0** | 0.2 | — |
| `shadowtls-strict-tls-raw-up-1` | ferrox | ferrox copy | **1504.0** | **12.3** | **10.0** | **0.2** | — |
| `shadowtls-strict-tls-raw-up-1` | ferrox | sing-box | 2136.0 | 28.4 | 12.0 | 0.2 | — |
| `shadowtls-strict-tls-raw-up-1` | sing-box | ferrox copy | **1744.0** | **10.6** | **10.0** | 0.2 | — |
| `shadowtls-strict-tls-raw-up-1` | sing-box | sing-box | 1752.0 | 29.2 | 12.0 | **0.2** | — |
| `shadowtls-tls-raw-down-1` | ferrox | ferrox copy | **2000.0** | **12.3** | **11.0** | 0.2 | — |
| `shadowtls-tls-raw-down-1` | ferrox | sing-box | 2120.0 | 26.7 | 12.0 | **0.2** | — |
| `shadowtls-tls-raw-down-1` | sing-box | ferrox copy | 2000.0 | **10.7** | **11.0** | **0.2** | — |
| `shadowtls-tls-raw-down-1` | sing-box | sing-box | **1992.0** | 28.0 | 12.0 | 0.2 | — |
| `shadowtls-tls-raw-down-16` | ferrox | ferrox copy | **2872.0** | **15.1** | 40.0 | 0.2 | — |
| `shadowtls-tls-raw-down-16` | ferrox | sing-box | 5128.0 | 29.1 | **13.0** | **0.2** | — |
| `shadowtls-tls-raw-down-16` | sing-box | ferrox copy | **2752.0** | **13.5** | 40.0 | 0.2 | — |
| `shadowtls-tls-raw-down-16` | sing-box | sing-box | 4000.0 | 30.5 | **12.0** | **0.2** | — |
| `shadowtls-tls-raw-down-64` | ferrox | ferrox copy | **2876.0** | **21.4** | **87.0** | **0.2** | — |
| `shadowtls-tls-raw-down-64` | sing-box | ferrox copy | **2872.0** | **19.5** | 82.0 | **0.2** | — |
| `shadowtls-tls-raw-down-64` | sing-box | sing-box | 3248.0 | 35.2 | **20.0** | 0.2 | — |
| `shadowtls-tls-raw-down-8` | ferrox | ferrox copy | **1744.0** | **13.7** | 24.0 | 0.2 | — |
| `shadowtls-tls-raw-down-8` | ferrox | sing-box | 3120.0 | 28.4 | **12.0** | **0.2** | — |
| `shadowtls-tls-raw-down-8` | sing-box | ferrox copy | **1624.0** | **12.0** | 25.0 | **0.2** | — |
| `shadowtls-tls-raw-down-8` | sing-box | sing-box | 2376.0 | 29.6 | **12.0** | 0.2 | — |
| `shadowtls-tls-raw-duplex-8` | ferrox | sing-box | **3504.0** | **30.3** | **13.0** | **0.2** | — |
| `shadowtls-tls-raw-duplex-8` | sing-box | ferrox copy | **2000.0** | **12.0** | 24.0 | **0.2** | — |
| `shadowtls-tls-raw-duplex-8` | sing-box | sing-box | 2880.0 | 31.6 | **13.0** | 0.2 | — |
| `shadowtls-tls-raw-idle-100` | ferrox | ferrox copy | **0.0** | **26.3** | 63.0 | 0.2 | — |
| `shadowtls-tls-raw-idle-100` | ferrox | sing-box | **0.0** | 36.8 | **12.0** | **0.2** | — |
| `shadowtls-tls-raw-idle-100` | sing-box | ferrox copy | **0.0** | **24.6** | 68.0 | **0.2** | — |
| `shadowtls-tls-raw-idle-100` | sing-box | sing-box | **0.0** | 36.9 | **13.0** | 0.2 | — |
| `shadowtls-tls-raw-tcp-latency-1` | ferrox | ferrox copy | **394264.6** | **12.3** | **10.0** | **0.2** | **118.0** |
| `shadowtls-tls-raw-tcp-latency-1` | ferrox | sing-box | 654311.4 | 25.8 | 12.0 | 0.2 | 135.0 |
| `shadowtls-tls-raw-tcp-latency-1` | sing-box | ferrox copy | 528482.3 | **10.6** | **10.0** | **0.2** | **133.0** |
| `shadowtls-tls-raw-tcp-latency-1` | sing-box | sing-box | **394264.6** | 26.7 | 12.0 | 0.2 | 135.0 |
| `shadowtls-tls-raw-up-1` | ferrox | ferrox copy | **1376.0** | **12.3** | **10.0** | **0.2** | — |
| `shadowtls-tls-raw-up-1` | ferrox | sing-box | 1752.0 | 28.3 | 12.0 | 0.2 | — |
| `shadowtls-tls-raw-up-1` | sing-box | ferrox copy | **1624.0** | **10.6** | **10.0** | 0.2 | — |
| `shadowtls-tls-raw-up-1` | sing-box | sing-box | 1744.0 | 29.6 | 12.0 | **0.2** | — |
| `shadowtls-v1-tls-raw-down-1` | ferrox | ferrox copy | 752.0 | **14.8** | **9.0** | 0.2 | — |
| `shadowtls-v1-tls-raw-down-1` | ferrox | sing-box | **504.0** | 26.0 | 11.0 | **0.2** | — |
| `shadowtls-v1-tls-raw-down-1` | sing-box | ferrox copy | 752.0 | **13.1** | **9.0** | **0.2** | — |
| `shadowtls-v1-tls-raw-down-1` | sing-box | sing-box | **376.0** | 26.8 | 12.0 | 0.2 | — |
| `shadowtls-v1-tls-raw-down-16` | ferrox | ferrox copy | **1128.0** | 45.2 | 53.0 | **0.2** | — |
| `shadowtls-v1-tls-raw-down-16` | ferrox | sing-box | 1248.0 | **34.9** | **12.0** | 0.2 | — |
| `shadowtls-v1-tls-raw-down-16` | sing-box | ferrox copy | 2000.0 | 52.2 | 51.0 | **0.2** | — |
| `shadowtls-v1-tls-raw-down-16` | sing-box | sing-box | **760.0** | **34.7** | **12.0** | 0.2 | — |
| `shadowtls-v1-tls-raw-down-64` | ferrox | ferrox copy | 1996.0 | 51.6 | 182.0 | **0.2** | — |
| `shadowtls-v1-tls-raw-down-64` | ferrox | sing-box | **1312.0** | **40.2** | **13.0** | 0.2 | — |
| `shadowtls-v1-tls-raw-down-64` | sing-box | ferrox copy | 1812.0 | 51.9 | 150.0 | 0.2 | — |
| `shadowtls-v1-tls-raw-down-64` | sing-box | sing-box | **1248.0** | **38.1** | **16.0** | **0.2** | — |
| `shadowtls-v1-tls-raw-down-8` | ferrox | ferrox copy | 1368.0 | **26.1** | 23.0 | 0.2 | — |
| `shadowtls-v1-tls-raw-down-8` | ferrox | sing-box | **632.0** | 30.3 | **12.0** | **0.2** | — |
| `shadowtls-v1-tls-raw-down-8` | sing-box | ferrox copy | 1120.0 | **30.7** | 23.0 | **0.2** | — |
| `shadowtls-v1-tls-raw-down-8` | sing-box | sing-box | **1000.0** | 31.4 | **12.0** | 0.2 | — |
| `shadowtls-v1-tls-raw-duplex-8` | ferrox | ferrox copy | 872.0 | 38.0 | 23.0 | **0.2** | — |
| `shadowtls-v1-tls-raw-duplex-8` | ferrox | sing-box | **504.0** | **34.1** | **12.0** | 0.2 | — |
| `shadowtls-v1-tls-raw-duplex-8` | sing-box | ferrox copy | 744.0 | 44.5 | 23.0 | **0.2** | — |
| `shadowtls-v1-tls-raw-duplex-8` | sing-box | sing-box | **624.0** | **35.6** | **12.0** | 0.2 | — |
| `shadowtls-v1-tls-raw-idle-100` | ferrox | ferrox copy | **0.0** | 85.0 | 407.0 | 0.2 | — |
| `shadowtls-v1-tls-raw-idle-100` | ferrox | sing-box | **0.0** | **30.9** | **12.0** | **0.2** | — |
| `shadowtls-v1-tls-raw-idle-100` | sing-box | ferrox copy | **0.0** | 83.3 | 407.0 | **0.2** | — |
| `shadowtls-v1-tls-raw-idle-100` | sing-box | sing-box | **0.0** | **31.7** | **12.0** | 0.2 | — |
| `shadowtls-v1-tls-raw-tcp-latency-1` | ferrox | ferrox copy | 1174405.1 | **12.8** | **11.0** | **0.2** | 252.0 |
| `shadowtls-v1-tls-raw-tcp-latency-1` | ferrox | sing-box | **788529.2** | 25.1 | 12.0 | 0.2 | **243.0** |
| `shadowtls-v1-tls-raw-tcp-latency-1` | sing-box | ferrox copy | 1317011.5 | **11.1** | **11.0** | **0.2** | 235.0 |
| `shadowtls-v1-tls-raw-tcp-latency-1` | sing-box | sing-box | **796917.8** | 26.0 | 12.0 | 0.2 | **182.0** |
| `shadowtls-v1-tls-raw-up-1` | ferrox | ferrox copy | 880.0 | **14.9** | **9.0** | **0.2** | — |
| `shadowtls-v1-tls-raw-up-1` | ferrox | sing-box | **504.0** | 25.9 | 12.0 | 0.2 | — |
| `shadowtls-v1-tls-raw-up-1` | sing-box | ferrox copy | 752.0 | **13.1** | **11.0** | **0.2** | — |
| `shadowtls-v1-tls-raw-up-1` | sing-box | sing-box | **512.0** | 26.5 | 12.0 | 0.2 | — |
| `shadowtls-v2-tls-raw-down-1` | ferrox | ferrox copy | 880.0 | **12.2** | **9.0** | **0.2** | — |
| `shadowtls-v2-tls-raw-down-1` | ferrox | sing-box | **872.0** | 26.2 | 12.0 | 0.2 | — |
| `shadowtls-v2-tls-raw-down-1` | sing-box | ferrox copy | **624.0** | **10.6** | **9.0** | **0.2** | — |
| `shadowtls-v2-tls-raw-down-1` | sing-box | sing-box | 880.0 | 27.3 | 12.0 | 0.2 | — |
| `shadowtls-v2-tls-raw-down-16` | ferrox | ferrox copy | **624.0** | **15.0** | 23.0 | **0.2** | — |
| `shadowtls-v2-tls-raw-down-16` | ferrox | sing-box | 2128.0 | 28.8 | **14.0** | 0.2 | — |
| `shadowtls-v2-tls-raw-down-16` | sing-box | ferrox copy | **752.0** | **13.5** | 23.0 | **0.2** | — |
| `shadowtls-v2-tls-raw-down-16` | sing-box | sing-box | 1624.0 | 30.0 | **13.0** | 0.2 | — |
| `shadowtls-v2-tls-raw-down-64` | ferrox | ferrox copy | **808.0** | **21.3** | 62.0 | **0.2** | — |
| `shadowtls-v2-tls-raw-down-64` | ferrox | sing-box | 2064.0 | 33.1 | **13.0** | 0.2 | — |
| `shadowtls-v2-tls-raw-down-64` | sing-box | ferrox copy | **1124.0** | **19.9** | 71.0 | **0.2** | — |
| `shadowtls-v2-tls-raw-down-64` | sing-box | sing-box | 1876.0 | 34.6 | **20.0** | 0.2 | — |
| `shadowtls-v2-tls-raw-down-8` | ferrox | ferrox copy | **624.0** | **13.6** | 15.0 | **0.2** | — |
| `shadowtls-v2-tls-raw-down-8` | ferrox | sing-box | 1744.0 | 27.9 | **13.0** | 0.2 | — |
| `shadowtls-v2-tls-raw-down-8` | sing-box | ferrox copy | **744.0** | **12.1** | 15.0 | 0.2 | — |
| `shadowtls-v2-tls-raw-down-8` | sing-box | sing-box | 1384.0 | 29.2 | **12.0** | **0.2** | — |
| `shadowtls-v2-tls-raw-duplex-8` | ferrox | ferrox copy | **1752.0** | **13.6** | 17.0 | 0.2 | — |
| `shadowtls-v2-tls-raw-duplex-8` | ferrox | sing-box | 2376.0 | 29.5 | **12.0** | **0.2** | — |
| `shadowtls-v2-tls-raw-duplex-8` | sing-box | ferrox copy | **1368.0** | **11.9** | 23.0 | 0.2 | — |
| `shadowtls-v2-tls-raw-duplex-8` | sing-box | sing-box | 1880.0 | 30.3 | **12.0** | **0.2** | — |
| `shadowtls-v2-tls-raw-idle-100` | ferrox | ferrox copy | **0.0** | **29.2** | 207.0 | **0.2** | — |
| `shadowtls-v2-tls-raw-idle-100` | ferrox | sing-box | **0.0** | 35.7 | **13.0** | 0.2 | — |
| `shadowtls-v2-tls-raw-idle-100` | sing-box | ferrox copy | **0.0** | **27.8** | 207.0 | **0.2** | — |
| `shadowtls-v2-tls-raw-idle-100` | sing-box | sing-box | **0.0** | 37.0 | **13.0** | 0.2 | — |
| `shadowtls-v2-tls-raw-tcp-latency-1` | ferrox | ferrox copy | **260046.8** | **12.2** | **9.0** | 0.2 | **97.0** |
| `shadowtls-v2-tls-raw-tcp-latency-1` | ferrox | sing-box | 385876.0 | 26.1 | 12.0 | **0.2** | 103.0 |
| `shadowtls-v2-tls-raw-tcp-latency-1` | sing-box | ferrox copy | **134217.7** | **10.5** | **8.0** | **0.2** | 72.0 |
| `shadowtls-v2-tls-raw-tcp-latency-1` | sing-box | sing-box | 394264.6 | 27.0 | 12.0 | 0.2 | **71.0** |
| `shadowtls-v2-tls-raw-up-1` | ferrox | ferrox copy | 504.0 | **12.2** | **8.0** | 0.2 | — |
| `shadowtls-v2-tls-raw-up-1` | ferrox | sing-box | **368.0** | 28.2 | 12.0 | **0.2** | — |
| `shadowtls-v2-tls-raw-up-1` | sing-box | ferrox copy | **248.0** | **10.6** | **9.0** | **0.2** | — |
| `shadowtls-v2-tls-raw-up-1` | sing-box | sing-box | 504.0 | 29.2 | 12.0 | 0.2 | — |
| `snell-obfs-http-raw-down-8` | ferrox | ferrox copy | **3624.0** | **10.9** | 17.0 | **0.2** | — |
| `snell-obfs-http-raw-down-8` | ferrox | sing-box | 7752.0 | 27.9 | **13.0** | 0.2 | — |
| `snell-obfs-http-raw-down-8` | sing-box | ferrox copy | **2880.0** | **10.7** | 23.0 | **0.2** | — |
| `snell-obfs-http-raw-down-8` | sing-box | sing-box | 4632.0 | 28.0 | **12.0** | 0.2 | — |
| `snell-raw-down-8` | ferrox | ferrox copy | **3752.0** | **10.9** | 18.0 | **0.2** | — |
| `snell-raw-down-8` | ferrox | sing-box | 7376.0 | 28.0 | **14.0** | 0.2 | — |
| `snell-raw-down-8` | sing-box | ferrox copy | **2632.0** | **10.5** | 22.0 | 0.2 | — |
| `snell-raw-down-8` | sing-box | sing-box | 4376.0 | 28.0 | **12.0** | **0.2** | — |
| `snell-raw-duplex-8` | ferrox | ferrox copy | **2000.0** | **11.0** | 14.0 | **0.2** | — |
| `snell-raw-duplex-8` | ferrox | sing-box | 5128.0 | 29.3 | **13.0** | 0.2 | — |
| `snell-raw-duplex-8` | sing-box | ferrox copy | **2248.0** | **10.8** | 23.0 | **0.2** | — |
| `snell-raw-duplex-8` | sing-box | sing-box | 3256.0 | 29.4 | **12.0** | 0.2 | — |
| `snell-raw-up-1` | ferrox | ferrox copy | **872.0** | **9.7** | **9.0** | 0.2 | — |
| `snell-raw-up-1` | ferrox | sing-box | 1000.0 | 26.0 | 12.0 | **0.2** | — |
| `snell-raw-up-1` | sing-box | ferrox copy | 1248.0 | **9.3** | **9.0** | 0.2 | — |
| `snell-raw-up-1` | sing-box | sing-box | **1000.0** | 26.5 | 12.0 | **0.2** | — |
| `snell-v6-raw-down-8` | ferrox | ferrox copy | **4248.0** | **11.2** | 21.0 | 0.2 | — |
| `snell-v6-raw-down-8` | ferrox | sing-box | 8256.0 | 27.9 | **13.0** | **0.2** | — |
| `snell-v6-raw-down-8` | sing-box | ferrox copy | **5008.0** | **11.0** | 23.0 | 0.2 | — |
| `snell-v6-raw-down-8` | sing-box | sing-box | 8496.0 | 28.6 | **13.0** | **0.2** | — |
| `socks-raw-down-8` | xray-core | xray-core | 496.0 | 23.6 | **9.0** | 0.2 | — |
| `socks-raw-down-8` | xray-core | ferrox copy | 752.0 | 19.8 | 15.0 | 0.2 | — |
| `socks-raw-down-8` | xray-core | xray-core-rust | 496.0 | 16.4 | **9.0** | 0.2 | — |
| `socks-raw-down-8` | xray-core | zeronet | **376.0** | **9.3** | **9.0** | 0.2 | — |
| `socks-raw-down-8` | xray-core | sing-box | **376.0** | 29.6 | 12.0 | **0.2** | — |
| `socks-raw-down-8` | ferrox | xray-core | 632.0 | 23.0 | **9.0** | 0.2 | — |
| `socks-raw-down-8` | ferrox | ferrox copy | **248.0** | 17.4 | 15.0 | 0.2 | — |
| `socks-raw-down-8` | ferrox | xray-core-rust | 744.0 | 44.9 | **9.0** | **0.2** | — |
| `socks-raw-down-8` | ferrox | zeronet | 376.0 | **9.2** | **9.0** | 0.2 | — |
| `socks-raw-down-8` | ferrox | sing-box | 496.0 | 29.5 | 13.0 | 0.2 | — |
| `trojan-grpc-down-8` | xray-core | xray-core | 3504.0 | 76.7 | 10.0 | 0.2 | — |
| `trojan-grpc-down-8` | xray-core | ferrox copy | 1368.0 | **10.1** | 16.0 | **0.2** | — |
| `trojan-grpc-down-8` | xray-core | xray-core-rust | 1752.0 | 29.7 | **9.0** | 0.2 | — |
| `trojan-grpc-down-8` | xray-core | zeronet | **1248.0** | 14.6 | **9.0** | 0.2 | — |
| `trojan-grpc-down-8` | xray-core | sing-box | 7248.0 | 94.8 | 13.0 | 0.2 | — |
| `trojan-grpc-down-8` | ferrox | xray-core | 2744.0 | 31.7 | 10.0 | 0.2 | — |
| `trojan-grpc-down-8` | ferrox | ferrox copy | **624.0** | **10.9** | 16.0 | **0.2** | — |
| `trojan-grpc-down-8` | ferrox | xray-core-rust | 2376.0 | 63.2 | **9.0** | 0.2 | — |
| `trojan-grpc-down-8` | ferrox | zeronet | 1128.0 | 20.7 | **9.0** | 0.2 | — |
| `trojan-grpc-down-8` | ferrox | sing-box | 6248.0 | 60.6 | 12.0 | 0.2 | — |
| `trojan-grpc-duplex-8` | xray-core | xray-core | 2496.0 | 67.0 | **9.0** | 0.2 | — |
| `trojan-grpc-duplex-8` | xray-core | ferrox copy | **1616.0** | **10.6** | 15.0 | **0.2** | — |
| `trojan-grpc-duplex-8` | xray-core | xray-core-rust | 1872.0 | 115.2 | **9.0** | 0.2 | — |
| `trojan-grpc-duplex-8` | xray-core | zeronet | 1624.0 | 18.9 | **9.0** | 0.2 | — |
| `trojan-grpc-duplex-8` | xray-core | sing-box | 5252.0 | 83.4 | 12.5 | 0.2 | — |
| `trojan-grpc-duplex-8` | ferrox | xray-core | 2496.0 | 48.0 | 11.0 | 0.2 | — |
| `trojan-grpc-duplex-8` | ferrox | xray-core-rust | 1876.0 | 112.1 | **9.0** | 0.2 | — |
| `trojan-grpc-duplex-8` | ferrox | zeronet | **1128.0** | **19.2** | **9.0** | 0.2 | — |
| `trojan-grpc-duplex-8` | ferrox | sing-box | 4000.0 | 60.8 | 13.0 | **0.2** | — |
| `trojan-grpc-multi-down-8` | xray-core | xray-core | 1248.0 | 109.8 | 10.0 | 0.2 | — |
| `trojan-grpc-multi-down-8` | xray-core | ferrox copy | 1376.0 | **15.5** | 16.0 | 0.2 | — |
| `trojan-grpc-multi-down-8` | xray-core | xray-core-rust | 1992.0 | 45.1 | **9.0** | 0.2 | — |
| `trojan-grpc-multi-down-8` | xray-core | zeronet | **1000.0** | 23.8 | **9.0** | 0.2 | — |
| `trojan-grpc-multi-down-8` | xray-core | sing-box | 7248.0 | 94.8 | 13.0 | **0.2** | — |
| `trojan-grpc-multi-down-8` | ferrox | xray-core | 1880.0 | 47.6 | 10.0 | **0.2** | — |
| `trojan-grpc-multi-down-8` | ferrox | ferrox copy | **1120.0** | **11.3** | 16.0 | 0.2 | — |
| `trojan-grpc-multi-down-8` | ferrox | xray-core-rust | 2120.0 | 59.6 | **9.0** | 0.2 | — |
| `trojan-grpc-multi-down-8` | ferrox | zeronet | 1248.0 | 21.3 | **9.0** | 0.2 | — |
| `trojan-grpc-multi-down-8` | ferrox | sing-box | 6752.0 | 60.6 | 12.0 | 0.2 | — |
| `trojan-grpc-up-1` | xray-core | xray-core | 2248.0 | 26.6 | 10.0 | 0.2 | — |
| `trojan-grpc-up-1` | xray-core | ferrox copy | **752.0** | 9.6 | **9.0** | 0.2 | — |
| `trojan-grpc-up-1` | xray-core | xray-core-rust | 3120.0 | 114.8 | **9.0** | **0.2** | — |
| `trojan-grpc-up-1` | xray-core | zeronet | 3000.0 | **9.2** | **9.0** | 0.2 | — |
| `trojan-grpc-up-1` | xray-core | sing-box | 2564.0 | 25.4 | 12.5 | 0.2 | — |
| `trojan-grpc-up-1` | ferrox | xray-core | 3880.0 | 25.8 | 10.0 | 0.2 | — |
| `trojan-grpc-up-1` | ferrox | ferrox copy | **1128.0** | 10.3 | **9.0** | **0.2** | — |
| `trojan-grpc-up-1` | ferrox | xray-core-rust | 2496.0 | 37.8 | **9.0** | 0.2 | — |
| `trojan-grpc-up-1` | ferrox | zeronet | 2624.0 | **9.4** | **9.0** | 0.2 | — |
| `trojan-grpc-up-1` | ferrox | sing-box | 4128.0 | 25.7 | 12.0 | 0.2 | — |
| `trojan-httpupgrade-down-8` | xray-core | xray-core | 1744.0 | 23.8 | 10.0 | 0.2 | — |
| `trojan-httpupgrade-down-8` | xray-core | ferrox copy | 1744.0 | 20.3 | 23.0 | 0.2 | — |
| `trojan-httpupgrade-down-8` | xray-core | xray-core-rust | 2120.0 | 14.8 | **9.0** | 0.2 | — |
| `trojan-httpupgrade-down-8` | xray-core | zeronet | 752.0 | **9.4** | **9.0** | 0.2 | — |
| `trojan-httpupgrade-down-8` | xray-core | sing-box | **504.0** | 30.0 | 13.0 | **0.2** | — |
| `trojan-httpupgrade-down-8` | ferrox | xray-core | 2368.0 | 23.2 | 10.0 | 0.2 | — |
| `trojan-httpupgrade-down-8` | ferrox | ferrox copy | **248.0** | 14.8 | 11.0 | **0.2** | — |
| `trojan-httpupgrade-down-8` | ferrox | xray-core-rust | 1128.0 | 16.2 | **9.0** | 0.2 | — |
| `trojan-httpupgrade-down-8` | ferrox | zeronet | 624.0 | **9.1** | **9.0** | 0.2 | — |
| `trojan-httpupgrade-down-8` | ferrox | sing-box | 504.0 | 29.8 | 14.0 | 0.2 | — |
| `trojan-httpupgrade-ed-down-8` | xray-core | xray-core | 1872.0 | 23.8 | **9.0** | 0.2 | — |
| `trojan-httpupgrade-ed-down-8` | xray-core | ferrox copy | 1752.0 | 20.3 | 21.0 | 0.2 | — |
| `trojan-httpupgrade-ed-down-8` | xray-core | zeronet | **504.0** | **9.4** | **9.0** | **0.2** | — |
| `trojan-httpupgrade-ed-down-8` | ferrox | xray-core | 2120.0 | 23.3 | **9.0** | 0.2 | — |
| `trojan-httpupgrade-ed-down-8` | ferrox | ferrox copy | **256.0** | 15.5 | 11.0 | 0.2 | — |
| `trojan-httpupgrade-ed-down-8` | ferrox | xray-core-rust | 1368.0 | 16.2 | **9.0** | 0.2 | — |
| `trojan-httpupgrade-ed-down-8` | ferrox | zeronet | 504.0 | **9.1** | **9.0** | **0.2** | — |
| `trojan-hysteria-down-8` | xray-core | xray-core | **13624.0** | **31.8** | **10.0** | **0.2** | — |
| `trojan-hysteria-down-8` | xray-core | ferrox copy | 14376.0 | 59.0 | 28.0 | 0.2 | — |
| `trojan-hysteria-down-8` | ferrox | xray-core | 46744.0 | **30.1** | **10.0** | **0.2** | — |
| `trojan-hysteria-down-8` | ferrox | ferrox copy | **13880.0** | 75.9 | 28.0 | 0.2 | — |
| `trojan-kcp-down-8` | xray-core | xray-core | **19000.0** | 43.6 | **10.0** | 0.2 | — |
| `trojan-kcp-down-8` | xray-core | ferrox copy | 24752.0 | **15.0** | 17.0 | **0.2** | — |
| `trojan-kcp-down-8` | xray-core | xray-core-rust | 52128.0 | 18.5 | 16.0 | 0.2 | — |
| `trojan-kcp-down-8` | ferrox | xray-core | **10376.0** | **55.2** | **10.0** | **0.2** | — |
| `trojan-raw-down-64` | xray-core | xray-core | 1684.0 | 30.1 | **9.0** | 0.2 | — |
| `trojan-raw-down-64` | xray-core | ferrox copy | **752.0** | 52.4 | 112.0 | **0.2** | — |
| `trojan-raw-down-64` | xray-core | xray-core-rust | 1312.0 | 17.6 | **9.0** | 0.2 | — |
| `trojan-raw-down-64` | xray-core | zeronet | 1128.0 | **15.8** | **9.0** | 0.2 | — |
| `trojan-raw-down-64` | xray-core | sing-box | 1060.0 | 44.4 | 22.0 | 0.2 | — |
| `trojan-raw-down-64` | ferrox | xray-core | 1752.0 | 28.9 | 10.0 | 0.2 | — |
| `trojan-raw-down-64` | ferrox | ferrox copy | **876.0** | 31.2 | 83.0 | 0.2 | — |
| `trojan-raw-down-64` | ferrox | xray-core-rust | 1372.0 | 27.8 | **9.0** | **0.2** | — |
| `trojan-raw-down-64` | ferrox | zeronet | 1000.0 | **13.3** | **9.0** | 0.2 | — |
| `trojan-raw-down-64` | ferrox | sing-box | 1440.0 | 37.6 | 13.0 | 0.2 | — |
| `trojan-raw-down-8` | xray-core | xray-core | 1000.0 | 24.1 | 10.0 | 0.2 | — |
| `trojan-raw-down-8` | xray-core | ferrox copy | 624.0 | 19.1 | 15.0 | 0.2 | — |
| `trojan-raw-down-8` | xray-core | xray-core-rust | 624.0 | 16.2 | **9.0** | 0.2 | — |
| `trojan-raw-down-8` | xray-core | zeronet | **496.0** | **9.4** | **9.0** | 0.2 | — |
| `trojan-raw-down-8` | xray-core | sing-box | 752.0 | 29.6 | 12.0 | **0.2** | — |
| `trojan-raw-down-8` | ferrox | xray-core | 752.0 | 23.3 | **9.0** | 0.2 | — |
| `trojan-raw-down-8` | ferrox | ferrox copy | 752.0 | 15.6 | 15.0 | 0.2 | — |
| `trojan-raw-down-8` | ferrox | xray-core-rust | **504.0** | 21.9 | **9.0** | **0.2** | — |
| `trojan-raw-down-8` | ferrox | zeronet | **504.0** | **9.0** | **9.0** | 0.2 | — |
| `trojan-raw-down-8` | ferrox | sing-box | 872.0 | 29.4 | 13.0 | 0.2 | — |
| `trojan-raw-duplex-8` | xray-core | xray-core | 1880.0 | 24.0 | **9.0** | 0.2 | — |
| `trojan-raw-duplex-8` | xray-core | ferrox copy | 504.0 | 25.8 | 16.0 | 0.2 | — |
| `trojan-raw-duplex-8` | xray-core | xray-core-rust | 1120.0 | 47.3 | **9.0** | 0.2 | — |
| `trojan-raw-duplex-8` | xray-core | zeronet | 992.0 | **9.6** | **9.0** | **0.2** | — |
| `trojan-raw-duplex-8` | xray-core | sing-box | **376.0** | 33.8 | 12.0 | 0.2 | — |
| `trojan-raw-duplex-8` | ferrox | xray-core | 2128.0 | 23.5 | 10.0 | 0.2 | — |
| `trojan-raw-duplex-8` | ferrox | ferrox copy | **376.0** | 19.5 | 15.0 | 0.2 | — |
| `trojan-raw-duplex-8` | ferrox | xray-core-rust | 1248.0 | 47.3 | **9.0** | **0.2** | — |
| `trojan-raw-duplex-8` | ferrox | zeronet | 752.0 | **9.3** | **9.0** | 0.2 | — |
| `trojan-raw-duplex-8` | ferrox | sing-box | 1000.0 | 31.4 | 13.0 | 0.2 | — |
| `trojan-raw-idle-100` | xray-core | xray-core | **0.0** | 29.4 | 10.0 | 0.2 | — |
| `trojan-raw-idle-100` | xray-core | ferrox copy | **0.0** | 44.1 | 207.0 | 0.2 | — |
| `trojan-raw-idle-100` | xray-core | xray-core-rust | **0.0** | 15.8 | **9.0** | 0.2 | — |
| `trojan-raw-idle-100` | xray-core | zeronet | **0.0** | **15.0** | **9.0** | 0.2 | — |
| `trojan-raw-idle-100` | xray-core | sing-box | **0.0** | 28.1 | 12.0 | **0.2** | — |
| `trojan-raw-mux-down-8` | xray-core | xray-core | 3496.0 | 25.5 | 10.0 | **0.2** | — |
| `trojan-raw-mux-down-8` | xray-core | ferrox copy | **624.0** | **12.3** | 17.0 | 0.2 | — |
| `trojan-raw-mux-down-8` | xray-core | xray-core-rust | 2248.0 | 19.1 | **9.0** | 0.2 | — |
| `trojan-raw-mux-down-8` | ferrox | xray-core | 3752.0 | 25.1 | 10.0 | 0.2 | — |
| `trojan-raw-mux-down-8` | ferrox | ferrox copy | **880.0** | **12.6** | 25.0 | **0.2** | — |
| `trojan-raw-mux-down-8` | ferrox | xray-core-rust | 2376.0 | 19.0 | **9.0** | 0.2 | — |
| `trojan-raw-mux-duplex-8` | xray-core | xray-core | 2880.0 | 26.0 | 10.0 | 0.2 | — |
| `trojan-raw-mux-duplex-8` | xray-core | ferrox copy | **624.0** | **13.4** | 21.0 | 0.2 | — |
| `trojan-raw-mux-duplex-8` | xray-core | xray-core-rust | 1376.0 | 24.4 | **9.0** | **0.2** | — |
| `trojan-raw-mux-duplex-8` | ferrox | xray-core | 2880.0 | 26.2 | 10.0 | **0.2** | — |
| `trojan-raw-mux-duplex-8` | ferrox | ferrox copy | **376.0** | **14.2** | 25.0 | 0.2 | — |
| `trojan-raw-mux-duplex-8` | ferrox | xray-core-rust | 992.0 | 23.3 | **9.0** | 0.2 | — |
| `trojan-raw-mux-udp-8` | xray-core | xray-core | **13981.0** | 23.3 | **9.0** | 0.2 | 205.0 |
| `trojan-raw-mux-udp-8` | xray-core | ferrox copy | **13981.0** | **11.0** | 22.5 | **0.2** | **172.5** |
| `trojan-raw-mux-udp-8` | ferrox | xray-core | **26214.4** | 22.8 | **9.0** | **0.2** | 219.0 |
| `trojan-raw-mux-udp-8` | ferrox | ferrox copy | 27088.2 | **11.6** | 22.0 | 0.2 | **201.0** |
| `trojan-raw-mux-up-1` | xray-core | xray-core | 1752.0 | 24.4 | **9.0** | 0.2 | — |
| `trojan-raw-mux-up-1` | xray-core | ferrox copy | **248.0** | **9.6** | 10.0 | **0.2** | — |
| `trojan-raw-mux-up-1` | xray-core | xray-core-rust | 624.0 | 20.5 | **9.0** | 0.2 | — |
| `trojan-raw-mux-up-1` | ferrox | xray-core | 3240.0 | 23.9 | **9.0** | 0.2 | — |
| `trojan-raw-mux-up-1` | ferrox | ferrox copy | **496.0** | **10.2** | 10.0 | **0.2** | — |
| `trojan-raw-mux-up-1` | ferrox | xray-core-rust | 632.0 | 20.2 | **9.0** | 0.2 | — |
| `trojan-raw-tcp-latency-1` | xray-core | xray-core | **528482.3** | 21.4 | **9.0** | 0.2 | 220.0 |
| `trojan-raw-tcp-latency-1` | xray-core | ferrox copy | **528482.3** | 9.5 | **9.0** | 0.2 | **219.0** |
| `trojan-raw-tcp-latency-1` | xray-core | xray-core-rust | 1317011.5 | 12.9 | **9.0** | 0.2 | 298.0 |
| `trojan-raw-tcp-latency-1` | xray-core | zeronet | 654311.4 | **8.0** | **9.0** | **0.2** | 226.0 |
| `trojan-raw-tcp-latency-1` | xray-core | sing-box | 922746.9 | 24.7 | 12.0 | 0.2 | 244.0 |
| `trojan-raw-tcp-latency-1` | ferrox | xray-core | 914358.3 | 21.0 | **9.0** | **0.2** | 169.0 |
| `trojan-raw-tcp-latency-1` | ferrox | ferrox copy | **528482.3** | 9.9 | **9.0** | 0.2 | 150.0 |
| `trojan-raw-tcp-latency-1` | ferrox | xray-core-rust | 1451229.2 | 12.8 | **9.0** | 0.2 | 212.0 |
| `trojan-raw-tcp-latency-1` | ferrox | zeronet | 914358.3 | **8.0** | **9.0** | 0.2 | **145.0** |
| `trojan-raw-tcp-latency-1` | ferrox | sing-box | 788529.2 | 24.6 | 12.0 | 0.2 | 174.0 |
| `trojan-raw-udp-8` | xray-core | xray-core | **13981.0** | 22.9 | **9.0** | 0.2 | 207.0 |
| `trojan-raw-udp-8` | xray-core | ferrox copy | 41069.2 | 11.0 | 23.0 | **0.2** | **193.0** |
| `trojan-raw-udp-8` | xray-core | zeronet | 81264.6 | **9.6** | **9.0** | 0.2 | 1340.0 |
| `trojan-raw-udp-8` | xray-core | sing-box | 20534.6 | 25.8 | 12.0 | 0.2 | 203.0 |
| `trojan-raw-udp-8` | ferrox | xray-core | 40195.4 | 22.6 | **9.0** | 0.2 | **1503.0** |
| `trojan-raw-udp-8` | ferrox | ferrox copy | **13107.2** | 11.6 | 23.0 | 0.2 | 1538.0 |
| `trojan-raw-udp-8` | ferrox | zeronet | 68157.4 | **9.6** | **9.0** | **0.2** | 2436.0 |
| `trojan-raw-udp-8` | ferrox | sing-box | 27088.2 | 25.9 | 13.0 | 0.2 | 1540.0 |
| `trojan-raw-up-1` | xray-core | xray-core | 2248.0 | 22.6 | 9.0 | 0.2 | — |
| `trojan-raw-up-1` | xray-core | ferrox copy | **248.0** | 10.5 | **8.0** | 0.2 | — |
| `trojan-raw-up-1` | xray-core | xray-core-rust | 624.0 | 17.3 | 9.0 | 0.2 | — |
| `trojan-raw-up-1` | xray-core | zeronet | 752.0 | **8.1** | 9.0 | 0.2 | — |
| `trojan-raw-up-1` | xray-core | sing-box | 504.0 | 25.4 | 12.0 | **0.2** | — |
| `trojan-raw-up-1` | ferrox | xray-core | 1496.0 | 22.1 | 9.0 | 0.2 | — |
| `trojan-raw-up-1` | ferrox | ferrox copy | 376.0 | 11.0 | **8.0** | 0.2 | — |
| `trojan-raw-up-1` | ferrox | xray-core-rust | 752.0 | 17.3 | 9.0 | 0.2 | — |
| `trojan-raw-up-1` | ferrox | zeronet | **248.0** | **8.1** | 9.0 | 0.2 | — |
| `trojan-raw-up-1` | ferrox | sing-box | 496.0 | 25.3 | 12.0 | **0.2** | — |
| `trojan-reality-raw-down-8` | xray-core | xray-core | 5496.0 | 27.3 | **9.0** | 0.2 | — |
| `trojan-reality-raw-down-8` | xray-core | ferrox copy | **3120.0** | 13.4 | 16.0 | 0.2 | — |
| `trojan-reality-raw-down-8` | xray-core | xray-core-rust | 6368.0 | 17.6 | **9.0** | 0.2 | — |
| `trojan-reality-raw-down-8` | xray-core | zeronet | 8000.0 | **9.9** | **9.0** | 0.2 | — |
| `trojan-reality-raw-down-8` | xray-core | sing-box | 5872.0 | 28.3 | 12.0 | **0.2** | — |
| `trojan-reality-raw-down-8` | ferrox | xray-core | 5744.0 | 25.2 | 11.0 | **0.2** | — |
| `trojan-reality-raw-down-8` | ferrox | ferrox copy | **1000.0** | 14.4 | 16.0 | 0.2 | — |
| `trojan-reality-raw-down-8` | ferrox | xray-core-rust | 4880.0 | 19.6 | **9.0** | 0.2 | — |
| `trojan-reality-raw-down-8` | ferrox | zeronet | 8872.0 | **10.0** | **9.0** | 0.2 | — |
| `trojan-reality-raw-down-8` | ferrox | sing-box | 2880.0 | 28.2 | 13.0 | 0.2 | — |
| `trojan-tls-grpc-down-8` | xray-core | xray-core | 3376.0 | 89.4 | 11.0 | 0.2 | — |
| `trojan-tls-grpc-down-8` | xray-core | ferrox copy | **1376.0** | **13.5** | 16.0 | 0.2 | — |
| `trojan-tls-grpc-down-8` | xray-core | xray-core-rust | 3128.0 | 26.4 | **9.0** | 0.2 | — |
| `trojan-tls-grpc-down-8` | xray-core | zeronet | 1752.0 | 16.1 | **9.0** | 0.2 | — |
| `trojan-tls-grpc-down-8` | xray-core | sing-box | 7504.0 | 93.9 | 13.0 | **0.2** | — |
| `trojan-tls-grpc-down-8` | ferrox | xray-core | 3864.0 | 33.7 | 11.0 | 0.2 | — |
| `trojan-tls-grpc-down-8` | ferrox | ferrox copy | **1128.0** | **15.5** | 16.0 | **0.2** | — |
| `trojan-tls-grpc-down-8` | ferrox | xray-core-rust | 2752.0 | 55.5 | **9.0** | 0.2 | — |
| `trojan-tls-grpc-down-8` | ferrox | zeronet | 2000.0 | 33.2 | **9.0** | 0.2 | — |
| `trojan-tls-grpc-down-8` | ferrox | sing-box | 7248.0 | 61.6 | 13.0 | 0.2 | — |
| `trojan-tls-grpc-duplex-8` | xray-core | xray-core | 3000.0 | 73.8 | 11.0 | 0.2 | — |
| `trojan-tls-grpc-duplex-8` | xray-core | xray-core-rust | 3120.0 | 108.0 | **9.0** | 0.2 | — |
| `trojan-tls-grpc-duplex-8` | xray-core | zeronet | **2248.0** | **21.5** | **9.0** | **0.2** | — |
| `trojan-tls-grpc-duplex-8` | xray-core | sing-box | 5376.0 | 88.6 | 13.0 | 0.2 | — |
| `trojan-tls-grpc-duplex-8` | ferrox | xray-core | 3256.0 | 43.9 | 11.0 | 0.2 | — |
| `trojan-tls-grpc-duplex-8` | ferrox | xray-core-rust | 2256.0 | 97.1 | **9.0** | 0.2 | — |
| `trojan-tls-grpc-duplex-8` | ferrox | zeronet | **2128.0** | **23.6** | **9.0** | **0.2** | — |
| `trojan-tls-grpc-duplex-8` | ferrox | sing-box | 5504.0 | 62.0 | 13.0 | 0.2 | — |
| `trojan-tls-grpc-multi-down-8` | xray-core | xray-core | 1752.0 | 117.0 | **9.0** | 0.2 | — |
| `trojan-tls-grpc-multi-down-8` | xray-core | xray-core-rust | 2504.0 | 52.8 | **9.0** | 0.2 | — |
| `trojan-tls-grpc-multi-down-8` | xray-core | zeronet | **1744.0** | **25.2** | **9.0** | 0.2 | — |
| `trojan-tls-grpc-multi-down-8` | xray-core | sing-box | 8240.0 | 95.9 | 13.0 | **0.2** | — |
| `trojan-tls-grpc-multi-down-8` | ferrox | xray-core | 2368.0 | 47.3 | 11.0 | 0.2 | — |
| `trojan-tls-grpc-multi-down-8` | ferrox | ferrox copy | **1120.0** | **16.2** | 16.0 | 0.2 | — |
| `trojan-tls-grpc-multi-down-8` | ferrox | xray-core-rust | 3008.0 | 60.5 | **9.0** | **0.2** | — |
| `trojan-tls-grpc-multi-down-8` | ferrox | zeronet | 2376.0 | 25.9 | **9.0** | 0.2 | — |
| `trojan-tls-grpc-multi-down-8` | ferrox | sing-box | 7248.0 | 61.4 | 13.0 | 0.2 | — |
| `trojan-tls-grpc-up-1` | xray-core | xray-core | **1872.0** | 29.8 | **9.0** | **0.2** | — |
| `trojan-tls-grpc-up-1` | xray-core | xray-core-rust | 2504.0 | 123.5 | **9.0** | 0.2 | — |
| `trojan-tls-grpc-up-1` | xray-core | zeronet | 2256.0 | **10.3** | **9.0** | 0.2 | — |
| `trojan-tls-grpc-up-1` | xray-core | sing-box | 2312.0 | 26.7 | 12.0 | 0.2 | — |
| `trojan-tls-grpc-up-1` | ferrox | xray-core | 2880.0 | 28.2 | **9.0** | 0.2 | — |
| `trojan-tls-grpc-up-1` | ferrox | xray-core-rust | 2624.0 | 87.4 | **9.0** | **0.2** | — |
| `trojan-tls-grpc-up-1` | ferrox | zeronet | **2504.0** | **10.7** | **9.0** | 0.2 | — |
| `trojan-tls-grpc-up-1` | ferrox | sing-box | 3000.0 | 26.8 | 12.0 | 0.2 | — |
| `trojan-tls-httpupgrade-down-8` | xray-core | xray-core | 5376.0 | 27.7 | **9.0** | 0.2 | — |
| `trojan-tls-httpupgrade-down-8` | xray-core | ferrox copy | **3624.0** | 13.6 | 16.0 | 0.2 | — |
| `trojan-tls-httpupgrade-down-8` | xray-core | xray-core-rust | 6248.0 | 17.8 | **9.0** | **0.2** | — |
| `trojan-tls-httpupgrade-down-8` | xray-core | zeronet | 3752.0 | **11.6** | **9.0** | 0.2 | — |
| `trojan-tls-httpupgrade-down-8` | xray-core | sing-box | 5128.0 | 28.1 | 12.0 | 0.2 | — |
| `trojan-tls-httpupgrade-down-8` | ferrox | xray-core | 6384.0 | 26.8 | **9.0** | 0.2 | — |
| `trojan-tls-httpupgrade-down-8` | ferrox | ferrox copy | **1128.0** | 14.7 | 16.0 | 0.2 | — |
| `trojan-tls-httpupgrade-down-8` | ferrox | xray-core-rust | 3496.0 | 19.9 | **9.0** | 0.2 | — |
| `trojan-tls-httpupgrade-down-8` | ferrox | zeronet | 1872.0 | **11.7** | **9.0** | **0.2** | — |
| `trojan-tls-httpupgrade-down-8` | ferrox | sing-box | 3120.0 | 28.0 | 12.0 | 0.2 | — |
| `trojan-tls-httpupgrade-ed-down-8` | xray-core | xray-core | 2248.0 | 27.8 | 10.0 | 0.2 | — |
| `trojan-tls-httpupgrade-ed-down-8` | xray-core | ferrox copy | **1504.0** | 13.5 | 16.0 | 0.2 | — |
| `trojan-tls-httpupgrade-ed-down-8` | xray-core | xray-core-rust | 2496.0 | 17.6 | **9.0** | **0.2** | — |
| `trojan-tls-httpupgrade-ed-down-8` | xray-core | zeronet | 1872.0 | **11.6** | **9.0** | 0.2 | — |
| `trojan-tls-httpupgrade-ed-down-8` | ferrox | xray-core | 2992.0 | 27.0 | **9.0** | 0.2 | — |
| `trojan-tls-httpupgrade-ed-down-8` | ferrox | ferrox copy | **496.0** | 14.9 | 16.0 | 0.2 | — |
| `trojan-tls-httpupgrade-ed-down-8` | ferrox | xray-core-rust | 1872.0 | 19.9 | **9.0** | **0.2** | — |
| `trojan-tls-httpupgrade-ed-down-8` | ferrox | zeronet | 1008.0 | **11.7** | **9.0** | 0.2 | — |
| `trojan-tls-raw-down-8` | xray-core | xray-core | 3752.0 | 27.7 | 10.0 | 0.2 | — |
| `trojan-tls-raw-down-8` | xray-core | ferrox copy | **2496.0** | 13.5 | 16.0 | 0.2 | — |
| `trojan-tls-raw-down-8` | xray-core | xray-core-rust | 3992.0 | 16.2 | **9.0** | **0.2** | — |
| `trojan-tls-raw-down-8` | xray-core | zeronet | 3248.0 | **11.4** | **9.0** | 0.2 | — |
| `trojan-tls-raw-down-8` | xray-core | sing-box | 3504.0 | 28.1 | 12.0 | 0.2 | — |
| `trojan-tls-raw-down-8` | ferrox | xray-core | 3752.0 | 26.8 | 10.0 | 0.2 | — |
| `trojan-tls-raw-down-8` | ferrox | ferrox copy | **880.0** | 14.6 | 16.0 | 0.2 | — |
| `trojan-tls-raw-down-8` | ferrox | xray-core-rust | 2256.0 | 24.3 | **9.0** | 0.2 | — |
| `trojan-tls-raw-down-8` | ferrox | zeronet | 1504.0 | **11.3** | **9.0** | **0.2** | — |
| `trojan-tls-raw-down-8` | ferrox | sing-box | 2744.0 | 27.8 | 12.0 | 0.2 | — |
| `trojan-tls-raw-duplex-8` | xray-core | xray-core | 4000.0 | 28.1 | 10.0 | 0.2 | — |
| `trojan-tls-raw-duplex-8` | xray-core | ferrox copy | **2128.0** | 14.5 | 16.0 | 0.2 | — |
| `trojan-tls-raw-duplex-8` | xray-core | xray-core-rust | 4000.0 | 51.2 | **9.0** | **0.2** | — |
| `trojan-tls-raw-duplex-8` | xray-core | zeronet | 3256.0 | **11.9** | **9.0** | 0.2 | — |
| `trojan-tls-raw-duplex-8` | xray-core | sing-box | 4384.0 | 28.6 | 12.0 | 0.2 | — |
| `trojan-tls-raw-duplex-8` | ferrox | xray-core | 4864.0 | 27.3 | 10.0 | 0.2 | — |
| `trojan-tls-raw-duplex-8` | ferrox | ferrox copy | **1376.0** | 15.3 | 16.0 | 0.2 | — |
| `trojan-tls-raw-duplex-8` | ferrox | xray-core-rust | 2872.0 | 53.6 | **9.0** | 0.2 | — |
| `trojan-tls-raw-duplex-8` | ferrox | zeronet | 2248.0 | **12.1** | **9.0** | **0.2** | — |
| `trojan-tls-raw-duplex-8` | ferrox | sing-box | 3240.0 | 28.8 | 12.0 | 0.2 | — |
| `trojan-tls-raw-up-1` | xray-core | xray-core | 3000.0 | 25.7 | **9.0** | 0.2 | — |
| `trojan-tls-raw-up-1` | xray-core | ferrox copy | **992.0** | 10.6 | 10.0 | 0.2 | — |
| `trojan-tls-raw-up-1` | xray-core | xray-core-rust | 2000.0 | 19.1 | **9.0** | 0.2 | — |
| `trojan-tls-raw-up-1` | xray-core | zeronet | 1752.0 | **9.4** | **9.0** | 0.2 | — |
| `trojan-tls-raw-up-1` | xray-core | sing-box | 1872.0 | 25.8 | 12.0 | **0.2** | — |
| `trojan-tls-raw-up-1` | ferrox | xray-core | 2256.0 | 24.7 | **9.0** | 0.2 | — |
| `trojan-tls-raw-up-1` | ferrox | ferrox copy | **872.0** | 12.3 | 10.0 | **0.2** | — |
| `trojan-tls-raw-up-1` | ferrox | xray-core-rust | 1752.0 | 19.1 | **9.0** | 0.2 | — |
| `trojan-tls-raw-up-1` | ferrox | zeronet | 1504.0 | **9.4** | **9.0** | 0.2 | — |
| `trojan-tls-raw-up-1` | ferrox | sing-box | 1752.0 | 25.6 | 12.0 | 0.2 | — |
| `trojan-tls-ws-down-8` | xray-core | xray-core | 6128.0 | 28.8 | 10.0 | 0.2 | — |
| `trojan-tls-ws-down-8` | xray-core | ferrox copy | **3248.0** | 14.1 | 16.0 | **0.2** | — |
| `trojan-tls-ws-down-8` | xray-core | xray-core-rust | 5256.0 | 20.6 | **9.0** | 0.2 | — |
| `trojan-tls-ws-down-8` | xray-core | zeronet | 4128.0 | **12.7** | **9.0** | 0.2 | — |
| `trojan-tls-ws-down-8` | xray-core | sing-box | 5624.0 | 29.5 | 12.0 | 0.2 | — |
| `trojan-tls-ws-down-8` | ferrox | xray-core | 4248.0 | 27.5 | 10.0 | 0.2 | — |
| `trojan-tls-ws-down-8` | ferrox | ferrox copy | **880.0** | 16.0 | 16.0 | 0.2 | — |
| `trojan-tls-ws-down-8` | ferrox | xray-core-rust | 3368.0 | 23.9 | **9.0** | 0.2 | — |
| `trojan-tls-ws-down-8` | ferrox | zeronet | 2744.0 | **13.6** | **9.0** | **0.2** | — |
| `trojan-tls-ws-down-8` | ferrox | sing-box | 2752.0 | 28.3 | 13.0 | 0.2 | — |
| `trojan-tls-ws-duplex-8` | xray-core | xray-core | 7752.0 | 29.4 | 10.0 | 0.2 | — |
| `trojan-tls-ws-duplex-8` | xray-core | ferrox copy | **3008.0** | **15.9** | 16.0 | 0.2 | — |
| `trojan-tls-ws-duplex-8` | xray-core | xray-core-rust | 6496.0 | 53.2 | **9.0** | 0.2 | — |
| `trojan-tls-ws-duplex-8` | xray-core | zeronet | 4624.0 | 33.2 | **9.0** | 0.2 | — |
| `trojan-tls-ws-duplex-8` | xray-core | sing-box | 6256.0 | 29.3 | 12.0 | **0.2** | — |
| `trojan-tls-ws-duplex-8` | ferrox | xray-core | 7128.0 | 28.5 | 10.0 | 0.2 | — |
| `trojan-tls-ws-duplex-8` | ferrox | ferrox copy | **1000.0** | **16.9** | 16.0 | 0.2 | — |
| `trojan-tls-ws-duplex-8` | ferrox | xray-core-rust | 4864.0 | 56.1 | **9.0** | **0.2** | — |
| `trojan-tls-ws-duplex-8` | ferrox | zeronet | 3000.0 | 34.0 | **9.0** | 0.2 | — |
| `trojan-tls-ws-duplex-8` | ferrox | sing-box | 3624.0 | 29.2 | 12.0 | 0.2 | — |
| `trojan-tls-ws-ed-down-8` | xray-core | xray-core | 4000.0 | 29.1 | 10.0 | 0.2 | — |
| `trojan-tls-ws-ed-down-8` | xray-core | ferrox copy | **1752.0** | 14.2 | 16.0 | 0.2 | — |
| `trojan-tls-ws-ed-down-8` | xray-core | xray-core-rust | 4256.0 | 19.6 | **9.0** | 0.2 | — |
| `trojan-tls-ws-ed-down-8` | xray-core | zeronet | 2872.0 | **12.6** | **9.0** | **0.2** | — |
| `trojan-tls-ws-ed-down-8` | xray-core | sing-box | 3880.0 | 29.9 | 12.0 | 0.2 | — |
| `trojan-tls-ws-ed-down-8` | ferrox | xray-core | 3120.0 | 27.7 | 10.0 | **0.2** | — |
| `trojan-tls-ws-ed-down-8` | ferrox | ferrox copy | **624.0** | 16.0 | 16.0 | 0.2 | — |
| `trojan-tls-ws-ed-down-8` | ferrox | xray-core-rust | 2256.0 | 24.2 | **9.0** | 0.2 | — |
| `trojan-tls-ws-ed-down-8` | ferrox | zeronet | 1376.0 | **13.6** | **9.0** | 0.2 | — |
| `trojan-tls-ws-ed-down-8` | ferrox | sing-box | 2120.0 | 28.2 | 12.0 | 0.2 | — |
| `trojan-tls-ws-up-1` | xray-core | xray-core | 4752.0 | 26.6 | **9.0** | **0.2** | — |
| `trojan-tls-ws-up-1` | xray-core | ferrox copy | **872.0** | **10.9** | 10.0 | 0.2 | — |
| `trojan-tls-ws-up-1` | xray-core | xray-core-rust | 3000.0 | 20.6 | **9.0** | 0.2 | — |
| `trojan-tls-ws-up-1` | xray-core | zeronet | 2496.0 | 12.2 | **9.0** | 0.2 | — |
| `trojan-tls-ws-up-1` | xray-core | sing-box | 2120.0 | 26.0 | 11.0 | 0.2 | — |
| `trojan-tls-ws-up-1` | ferrox | xray-core | 6376.0 | 25.5 | **9.0** | 0.2 | — |
| `trojan-tls-ws-up-1` | ferrox | ferrox copy | **1120.0** | 12.6 | 10.0 | 0.2 | — |
| `trojan-tls-ws-up-1` | ferrox | xray-core-rust | 2624.0 | 20.5 | **9.0** | **0.2** | — |
| `trojan-tls-ws-up-1` | ferrox | zeronet | 1624.0 | **12.2** | **9.0** | 0.2 | — |
| `trojan-tls-ws-up-1` | ferrox | sing-box | 1872.0 | 26.0 | 12.0 | 0.2 | — |
| `trojan-tls-xhttp-h1-down-8` | xray-core | xray-core | **5872.0** | 29.6 | **9.0** | 0.2 | — |
| `trojan-tls-xhttp-h1-down-8` | xray-core | ferrox copy | 8008.0 | 14.4 | 24.0 | 0.2 | — |
| `trojan-tls-xhttp-h1-down-8` | xray-core | xray-core-rust | 16384.0 | 17.4 | **9.0** | 0.2 | — |
| `trojan-tls-xhttp-h1-down-8` | xray-core | zeronet | 9376.0 | **13.8** | **9.0** | **0.2** | — |
| `trojan-tls-xhttp-h1-down-8` | ferrox | xray-core | 6000.0 | 28.5 | 10.0 | 0.2 | — |
| `trojan-tls-xhttp-h1-down-8` | ferrox | ferrox copy | **1008.0** | 16.0 | 19.0 | **0.2** | — |
| `trojan-tls-xhttp-h1-down-8` | ferrox | zeronet | 2624.0 | **14.1** | **9.0** | 0.2 | — |
| `trojan-tls-xhttp-h2-down-8` | xray-core | xray-core | 8872.0 | 30.8 | 10.0 | 0.2 | — |
| `trojan-tls-xhttp-h2-down-8` | xray-core | ferrox copy | 8752.0 | 14.6 | 32.0 | 0.2 | — |
| `trojan-tls-xhttp-h2-down-8` | xray-core | xray-core-rust | 8632.0 | 18.5 | **9.0** | 0.2 | — |
| `trojan-tls-xhttp-h2-down-8` | xray-core | zeronet | **8496.0** | **14.1** | **9.0** | **0.2** | — |
| `trojan-tls-xhttp-h2-down-8` | ferrox | xray-core | 11872.0 | 77.3 | 11.0 | 0.2 | — |
| `trojan-tls-xhttp-h2-down-8` | ferrox | ferrox copy | 4000.0 | **16.5** | 32.0 | 0.2 | — |
| `trojan-tls-xhttp-h2-down-8` | ferrox | xray-core-rust | 3752.0 | 40.5 | **9.0** | 0.2 | — |
| `trojan-tls-xhttp-h2-down-8` | ferrox | zeronet | **3120.0** | 18.3 | **9.0** | **0.2** | — |
| `trojan-tls-xhttp-h3-down-8` | xray-core | xray-core | **20496.0** | 33.0 | 10.0 | 0.2 | — |
| `trojan-tls-xhttp-h3-down-8` | xray-core | ferrox copy | 47376.0 | 58.5 | 36.0 | **0.2** | — |
| `trojan-tls-xhttp-h3-down-8` | xray-core | xray-core-rust | 48248.0 | **24.9** | **8.0** | 0.2 | — |
| `trojan-tls-xhttp-h3-down-8` | ferrox | xray-core | **17496.0** | 35.4 | 10.0 | **0.2** | — |
| `trojan-tls-xhttp-h3-down-8` | ferrox | ferrox copy | 35504.0 | 59.7 | 36.0 | 0.2 | — |
| `trojan-tls-xhttp-h3-down-8` | ferrox | xray-core-rust | 46008.0 | **25.4** | **8.0** | 0.2 | — |
| `trojan-ws-down-8` | xray-core | xray-core | 3504.0 | 25.0 | 10.0 | 0.2 | — |
| `trojan-ws-down-8` | xray-core | ferrox copy | **376.0** | 11.2 | 16.0 | 0.2 | — |
| `trojan-ws-down-8` | xray-core | xray-core-rust | 1992.0 | 16.9 | **9.0** | 0.2 | — |
| `trojan-ws-down-8` | xray-core | zeronet | 1000.0 | **10.4** | **9.0** | **0.2** | — |
| `trojan-ws-down-8` | xray-core | sing-box | 2248.0 | 27.3 | 12.0 | 0.2 | — |
| `trojan-ws-down-8` | ferrox | xray-core | 1752.0 | 23.6 | **9.0** | 0.2 | — |
| `trojan-ws-down-8` | ferrox | ferrox copy | **368.0** | **11.6** | 16.0 | **0.2** | — |
| `trojan-ws-down-8` | ferrox | xray-core-rust | 1128.0 | 19.0 | **9.0** | 0.2 | — |
| `trojan-ws-down-8` | ferrox | zeronet | 1376.0 | 11.6 | **9.0** | 0.2 | — |
| `trojan-ws-down-8` | ferrox | sing-box | 624.0 | 26.4 | 12.0 | 0.2 | — |
| `trojan-ws-duplex-8` | xray-core | xray-core | 4752.0 | 25.0 | 10.0 | 0.2 | — |
| `trojan-ws-duplex-8` | xray-core | ferrox copy | **1000.0** | **12.3** | 16.0 | **0.2** | — |
| `trojan-ws-duplex-8` | xray-core | xray-core-rust | 2880.0 | 49.8 | **9.0** | 0.2 | — |
| `trojan-ws-duplex-8` | xray-core | zeronet | 1616.0 | 20.7 | **9.0** | 0.2 | — |
| `trojan-ws-duplex-8` | xray-core | sing-box | 2488.0 | 27.2 | 13.0 | 0.2 | — |
| `trojan-ws-duplex-8` | ferrox | xray-core | 5000.0 | 24.2 | 11.0 | **0.2** | — |
| `trojan-ws-duplex-8` | ferrox | ferrox copy | **744.0** | **12.6** | 16.0 | 0.2 | — |
| `trojan-ws-duplex-8` | ferrox | xray-core-rust | 3120.0 | 50.7 | **9.0** | 0.2 | — |
| `trojan-ws-duplex-8` | ferrox | zeronet | 1624.0 | 21.6 | **9.0** | 0.2 | — |
| `trojan-ws-duplex-8` | ferrox | sing-box | 1248.0 | 26.7 | 13.0 | 0.2 | — |
| `trojan-ws-ed-down-8` | xray-core | xray-core | 3496.0 | 25.3 | 10.0 | 0.2 | — |
| `trojan-ws-ed-down-8` | xray-core | ferrox copy | **744.0** | 11.3 | 16.0 | **0.2** | — |
| `trojan-ws-ed-down-8` | xray-core | xray-core-rust | 1880.0 | 16.2 | **9.0** | 0.2 | — |
| `trojan-ws-ed-down-8` | xray-core | zeronet | 1248.0 | **10.4** | **9.0** | 0.2 | — |
| `trojan-ws-ed-down-8` | xray-core | sing-box | 2248.0 | 27.2 | 12.0 | 0.2 | — |
| `trojan-ws-ed-down-8` | ferrox | xray-core | 2368.0 | 24.0 | 10.0 | 0.2 | — |
| `trojan-ws-ed-down-8` | ferrox | ferrox copy | **376.0** | 11.7 | 16.0 | 0.2 | — |
| `trojan-ws-ed-down-8` | ferrox | xray-core-rust | 1256.0 | 17.8 | **9.0** | **0.2** | — |
| `trojan-ws-ed-down-8` | ferrox | zeronet | 992.0 | **11.2** | **9.0** | 0.2 | — |
| `trojan-ws-ed-down-8` | ferrox | sing-box | 872.0 | 26.5 | 12.0 | 0.2 | — |
| `trojan-ws-up-1` | xray-core | xray-core | 2496.0 | 24.0 | 10.0 | 0.2 | — |
| `trojan-ws-up-1` | xray-core | ferrox copy | **624.0** | **9.8** | 10.0 | 0.2 | — |
| `trojan-ws-up-1` | xray-core | xray-core-rust | 1624.0 | 18.5 | **9.0** | 0.2 | — |
| `trojan-ws-up-1` | xray-core | zeronet | **624.0** | 10.8 | **9.0** | **0.2** | — |
| `trojan-ws-up-1` | xray-core | sing-box | 864.0 | 24.9 | 13.0 | 0.2 | — |
| `trojan-ws-up-1` | ferrox | xray-core | 2872.0 | 23.5 | 10.0 | 0.2 | — |
| `trojan-ws-up-1` | ferrox | ferrox copy | 752.0 | **10.2** | 10.0 | 0.2 | — |
| `trojan-ws-up-1` | ferrox | xray-core-rust | 1496.0 | 18.5 | **9.0** | **0.2** | — |
| `trojan-ws-up-1` | ferrox | zeronet | **624.0** | 10.7 | **9.0** | 0.2 | — |
| `trojan-ws-up-1` | ferrox | sing-box | 760.0 | 25.1 | 13.0 | 0.2 | — |
| `trojan-xhttp-down-8` | xray-core | xray-core | **2496.0** | 25.0 | 10.0 | 0.2 | — |
| `trojan-xhttp-down-8` | xray-core | ferrox copy | 2760.0 | **11.3** | 24.0 | 0.2 | — |
| `trojan-xhttp-down-8` | xray-core | xray-core-rust | 5248.0 | 18.1 | **9.0** | **0.2** | — |
| `trojan-xhttp-down-8` | xray-core | zeronet | 3248.0 | 11.9 | **9.0** | 0.2 | — |
| `trojan-xhttp-down-8` | ferrox | xray-core | 2752.0 | 24.6 | 10.0 | **0.2** | — |
| `trojan-xhttp-down-8` | ferrox | ferrox copy | 504.0 | **12.0** | 16.0 | 0.2 | — |
| `trojan-xhttp-down-8` | ferrox | xray-core-rust | 1692.0 | 47.1 | **9.0** | 0.2 | — |
| `trojan-xhttp-down-8` | ferrox | zeronet | **496.0** | 12.1 | **9.0** | 0.2 | — |
| `trojan-xhttp-packets-down-8` | xray-core | xray-core | **2368.0** | 25.0 | 10.0 | 0.2 | — |
| `trojan-xhttp-packets-down-8` | xray-core | ferrox copy | 3000.0 | **11.4** | 24.0 | 0.2 | — |
| `trojan-xhttp-packets-down-8` | xray-core | xray-core-rust | 4632.0 | 18.5 | **9.0** | **0.2** | — |
| `trojan-xhttp-packets-down-8` | xray-core | zeronet | 3368.0 | 11.6 | **9.0** | 0.2 | — |
| `trojan-xhttp-packets-down-8` | ferrox | xray-core | 2880.0 | 24.6 | 10.0 | **0.2** | — |
| `trojan-xhttp-packets-down-8` | ferrox | ferrox copy | **248.0** | **12.0** | 16.0 | 0.2 | — |
| `trojan-xhttp-packets-down-8` | ferrox | xray-core-rust | 1312.0 | 41.0 | **9.0** | 0.2 | — |
| `trojan-xhttp-packets-down-8` | ferrox | zeronet | 504.0 | 12.1 | **9.0** | 0.2 | — |
| `trojan-xhttp-streamone-down-8` | xray-core | xray-core | **4744.0** | 25.1 | **9.0** | 0.2 | — |
| `trojan-xhttp-streamone-down-8` | xray-core | ferrox copy | 6000.0 | **11.0** | 16.0 | 0.2 | — |
| `trojan-xhttp-streamone-down-8` | xray-core | zeronet | 7376.0 | 11.2 | **9.0** | **0.2** | — |
| `trojan-xhttp-streamone-down-8` | ferrox | xray-core | 5496.0 | 24.4 | 11.0 | 0.2 | — |
| `trojan-xhttp-streamone-down-8` | ferrox | ferrox copy | **752.0** | **11.6** | 16.0 | 0.2 | — |
| `trojan-xhttp-streamone-down-8` | ferrox | xray-core-rust | 3624.0 | 33.3 | **9.0** | **0.2** | — |
| `trojan-xhttp-streamone-down-8` | ferrox | zeronet | 1120.0 | 11.7 | **9.0** | 0.2 | — |
| `trojan-xhttp-streamup-down-8` | xray-core | xray-core | **4992.0** | 25.2 | **9.0** | 0.2 | — |
| `trojan-xhttp-streamup-down-8` | xray-core | ferrox copy | 7000.0 | **11.0** | 16.0 | **0.2** | — |
| `trojan-xhttp-streamup-down-8` | xray-core | zeronet | 6872.0 | 11.3 | **9.0** | 0.2 | — |
| `trojan-xhttp-streamup-down-8` | ferrox | ferrox copy | **632.0** | **11.8** | **16.0** | **0.2** | — |
| `tuic-raw-down-8` | ferrox | ferrox copy | 166008.0 | 16.3 | 21.0 | 0.2 | — |
| `tuic-raw-down-8` | ferrox | xray-core-rust | 40632.0 | 17.9 | **8.0** | 0.2 | — |
| `tuic-raw-down-8` | ferrox | zeronet | **24632.0** | **13.0** | **8.0** | **0.2** | — |
| `tuic-raw-down-8` | ferrox | sing-box | 28504.0 | 31.9 | 12.0 | 0.2 | — |
| `tuic-raw-down-8` | sing-box | ferrox copy | 152000.0 | 14.1 | 21.0 | 0.2 | — |
| `tuic-raw-down-8` | sing-box | xray-core-rust | 44880.0 | 16.8 | **8.0** | 0.2 | — |
| `tuic-raw-down-8` | sing-box | zeronet | 38752.0 | **11.1** | **8.0** | **0.2** | — |
| `tuic-raw-down-8` | sing-box | sing-box | **23496.0** | 32.4 | 12.0 | 0.2 | — |
| `tuic-raw-duplex-8` | ferrox | ferrox copy | 82880.0 | **17.8** | 21.0 | 0.2 | — |
| `tuic-raw-duplex-8` | ferrox | xray-core-rust | 19624.0 | 67.7 | **8.0** | 0.2 | — |
| `tuic-raw-duplex-8` | ferrox | zeronet | **12872.0** | 30.4 | **8.0** | 0.2 | — |
| `tuic-raw-duplex-8` | ferrox | sing-box | 15504.0 | 35.2 | 12.0 | **0.2** | — |
| `tuic-raw-duplex-8` | sing-box | ferrox copy | 42000.0 | **17.1** | 21.0 | **0.2** | — |
| `tuic-raw-duplex-8` | sing-box | xray-core-rust | 14128.0 | 56.8 | **8.0** | 0.2 | — |
| `tuic-raw-duplex-8` | sing-box | zeronet | 13000.0 | 17.6 | **8.0** | 0.2 | — |
| `tuic-raw-duplex-8` | sing-box | sing-box | **8504.0** | 36.3 | 13.0 | 0.2 | — |
| `tuic-raw-udp-8` | ferrox | ferrox copy | **41069.2** | **13.6** | 17.5 | **0.2** | **359.0** |
| `tuic-raw-udp-8` | ferrox | sing-box | 55050.2 | 29.6 | **12.0** | 0.2 | 479.0 |
| `tuic-raw-udp-8` | sing-box | ferrox copy | 68157.4 | 13.0 | 17.0 | 0.2 | 548.0 |
| `tuic-raw-udp-8` | sing-box | zeronet | 136314.9 | **11.3** | **8.0** | 0.2 | 1232.0 |
| `tuic-raw-udp-8` | sing-box | sing-box | **41943.0** | 31.6 | 13.0 | **0.2** | **429.0** |
| `tuic-raw-up-1` | ferrox | ferrox copy | 102128.0 | **16.0** | 12.0 | **0.2** | — |
| `tuic-raw-up-1` | ferrox | xray-core-rust | **43624.0** | 25.3 | **8.0** | 0.2 | — |
| `tuic-raw-up-1` | ferrox | zeronet | 46752.0 | 18.1 | **8.0** | 0.2 | — |
| `tuic-raw-up-1` | ferrox | sing-box | 48504.0 | 30.6 | 12.0 | 0.2 | — |
| `tuic-raw-up-1` | sing-box | ferrox copy | 23624.0 | 16.8 | 12.0 | **0.2** | — |
| `tuic-raw-up-1` | sing-box | xray-core-rust | **8752.0** | 24.4 | **8.0** | 0.2 | — |
| `tuic-raw-up-1` | sing-box | zeronet | 10376.0 | **12.5** | **8.0** | 0.2 | — |
| `tuic-raw-up-1` | sing-box | sing-box | 13256.0 | 32.7 | 12.0 | 0.2 | — |
| `vless-encryption-raw-down-8` | xray-core | xray-core | 3120.0 | 24.6 | **9.0** | 0.2 | — |
| `vless-encryption-raw-down-8` | xray-core | ferrox copy | 2120.0 | 11.4 | 17.0 | 0.2 | — |
| `vless-encryption-raw-down-8` | xray-core | ferrox splice | **1880.0** | 11.4 | 17.0 | 0.2 | — |
| `vless-encryption-raw-down-8` | xray-core | xray-core-rust | 3504.0 | 26.1 | **9.0** | **0.2** | — |
| `vless-encryption-raw-down-8` | xray-core | zeronet | 6000.0 | **9.9** | **9.0** | 0.2 | — |
| `vless-encryption-raw-down-8` | ferrox | xray-core | 3000.0 | 23.8 | **9.0** | 0.2 | — |
| `vless-encryption-raw-down-8` | ferrox | ferrox copy | **624.0** | 11.5 | 16.0 | **0.2** | — |
| `vless-encryption-raw-down-8` | ferrox | ferrox splice | 744.0 | 11.4 | 15.0 | 0.2 | — |
| `vless-encryption-raw-down-8` | ferrox | xray-core-rust | 2872.0 | 113.1 | **9.0** | 0.2 | — |
| `vless-encryption-raw-down-8` | ferrox | zeronet | 5744.0 | **9.7** | **9.0** | 0.2 | — |
| `vless-encryption-reality-raw-down-8` | xray-core | xray-core | 5872.0 | 27.9 | **9.0** | 0.2 | — |
| `vless-encryption-reality-raw-down-8` | xray-core | ferrox copy | 4624.0 | 12.8 | 18.0 | 0.2 | — |
| `vless-encryption-reality-raw-down-8` | xray-core | ferrox splice | **4504.0** | 12.8 | 19.0 | 0.2 | — |
| `vless-encryption-reality-raw-down-8` | xray-core | xray-core-rust | 10872.0 | 18.8 | **9.0** | 0.2 | — |
| `vless-encryption-reality-raw-down-8` | xray-core | zeronet | 13368.0 | **10.6** | **9.0** | **0.2** | — |
| `vless-encryption-reality-raw-down-8` | ferrox | xray-core | 5744.0 | 25.4 | **9.0** | 0.2 | — |
| `vless-encryption-reality-raw-down-8` | ferrox | ferrox copy | 3376.0 | 14.0 | 18.0 | 0.2 | — |
| `vless-encryption-reality-raw-down-8` | ferrox | ferrox splice | **3248.0** | 14.0 | 17.0 | 0.2 | — |
| `vless-encryption-reality-raw-down-8` | ferrox | xray-core-rust | 10624.0 | 19.8 | **9.0** | **0.2** | — |
| `vless-encryption-reality-raw-down-8` | ferrox | zeronet | 14248.0 | **10.0** | **9.0** | 0.2 | — |
| `vless-encryption-tls-raw-down-8` | xray-core | xray-core | 6136.0 | 28.2 | **9.0** | **0.2** | — |
| `vless-encryption-tls-raw-down-8` | xray-core | ferrox copy | 4632.0 | 13.1 | 18.0 | 0.2 | — |
| `vless-encryption-tls-raw-down-8` | xray-core | ferrox splice | **4496.0** | 12.9 | 19.0 | 0.2 | — |
| `vless-encryption-tls-raw-down-8` | xray-core | xray-core-rust | 11752.0 | 18.2 | **9.0** | 0.2 | — |
| `vless-encryption-tls-raw-down-8` | xray-core | zeronet | 10120.0 | **11.6** | **9.0** | 0.2 | — |
| `vless-encryption-tls-raw-down-8` | ferrox | xray-core | 6120.0 | 27.0 | 10.0 | **0.2** | — |
| `vless-encryption-tls-raw-down-8` | ferrox | ferrox copy | 2624.0 | 14.1 | 18.0 | 0.2 | — |
| `vless-encryption-tls-raw-down-8` | ferrox | ferrox splice | **2504.0** | 14.1 | 17.0 | 0.2 | — |
| `vless-encryption-tls-raw-down-8` | ferrox | xray-core-rust | 10248.0 | 19.5 | **9.0** | 0.2 | — |
| `vless-encryption-tls-raw-down-8` | ferrox | zeronet | 10376.0 | **11.3** | **9.0** | 0.2 | — |
| `vless-grpc-bulk-down-1` | xray-core | xray-core | 8496.0 | 60.1 | 10.0 | 0.2 | — |
| `vless-grpc-bulk-down-1` | xray-core | ferrox copy | 3632.0 | 9.7 | 10.0 | **0.2** | — |
| `vless-grpc-bulk-down-1` | xray-core | ferrox splice | 3752.0 | **9.7** | 10.0 | 0.2 | — |
| `vless-grpc-bulk-down-1` | xray-core | xray-core-rust | 4872.0 | 48.5 | **9.0** | 0.2 | — |
| `vless-grpc-bulk-down-1` | xray-core | zeronet | **2000.0** | 11.6 | **9.0** | 0.2 | — |
| `vless-grpc-bulk-down-1` | xray-core | sing-box | 14624.0 | 37.4 | 12.0 | 0.2 | — |
| `vless-grpc-bulk-down-1` | ferrox | xray-core | 8872.0 | 26.9 | 10.0 | 0.2 | — |
| `vless-grpc-bulk-down-1` | ferrox | ferrox copy | 2496.0 | **10.4** | 10.0 | 0.2 | — |
| `vless-grpc-bulk-down-1` | ferrox | ferrox splice | 2496.0 | 10.4 | 10.0 | 0.2 | — |
| `vless-grpc-bulk-down-1` | ferrox | xray-core-rust | 5376.0 | 49.2 | **9.0** | **0.2** | — |
| `vless-grpc-bulk-down-1` | ferrox | zeronet | **2128.0** | 13.6 | **9.0** | 0.2 | — |
| `vless-grpc-bulk-down-1` | ferrox | sing-box | 9872.0 | 31.5 | 12.0 | 0.2 | — |
| `vless-grpc-down-8` | xray-core | xray-core | 7752.0 | 74.6 | 10.0 | 0.2 | — |
| `vless-grpc-down-8` | xray-core | ferrox copy | 3128.0 | 10.4 | 16.0 | 0.2 | — |
| `vless-grpc-down-8` | xray-core | ferrox splice | 2744.0 | **10.3** | 16.0 | 0.2 | — |
| `vless-grpc-down-8` | xray-core | xray-core-rust | 4128.0 | 20.7 | **9.0** | **0.2** | — |
| `vless-grpc-down-8` | xray-core | zeronet | **2248.0** | 14.1 | **9.0** | 0.2 | — |
| `vless-grpc-down-8` | xray-core | sing-box | 16376.0 | 94.2 | 12.0 | 0.2 | — |
| `vless-grpc-down-8` | ferrox | xray-core | 8376.0 | 28.4 | 10.0 | 0.2 | — |
| `vless-grpc-down-8` | ferrox | ferrox copy | **1368.0** | 11.2 | 18.0 | **0.2** | — |
| `vless-grpc-down-8` | ferrox | ferrox splice | 1616.0 | **11.1** | 16.0 | 0.2 | — |
| `vless-grpc-down-8` | ferrox | xray-core-rust | 4496.0 | 42.5 | **9.0** | 0.2 | — |
| `vless-grpc-down-8` | ferrox | zeronet | 2504.0 | 20.2 | **9.0** | 0.2 | — |
| `vless-grpc-down-8` | ferrox | sing-box | 12752.0 | 60.6 | 12.0 | 0.2 | — |
| `vless-grpc-duplex-8` | xray-core | xray-core | 3624.0 | 65.5 | 10.0 | 0.2 | — |
| `vless-grpc-duplex-8` | xray-core | ferrox copy | 2128.0 | 10.8 | 15.0 | **0.2** | — |
| `vless-grpc-duplex-8` | xray-core | ferrox splice | **1624.0** | **10.8** | 15.0 | 0.2 | — |
| `vless-grpc-duplex-8` | xray-core | xray-core-rust | 3376.0 | 119.6 | **9.0** | 0.2 | — |
| `vless-grpc-duplex-8` | xray-core | zeronet | 2248.0 | 18.1 | **9.0** | 0.2 | — |
| `vless-grpc-duplex-8` | xray-core | sing-box | 6872.0 | 77.3 | 13.0 | 0.2 | — |
| `vless-grpc-duplex-8` | ferrox | xray-core | 3880.0 | 46.3 | 11.0 | 0.2 | — |
| `vless-grpc-duplex-8` | ferrox | xray-core-rust | 3000.0 | 105.9 | **9.0** | 0.2 | — |
| `vless-grpc-duplex-8` | ferrox | zeronet | **2376.0** | **22.2** | **9.0** | **0.2** | — |
| `vless-grpc-duplex-8` | ferrox | sing-box | 6872.0 | 60.6 | 13.0 | 0.2 | — |
| `vless-grpc-multi-down-8` | xray-core | xray-core | 3872.0 | 100.8 | 10.0 | 0.2 | — |
| `vless-grpc-multi-down-8` | xray-core | ferrox copy | 2744.0 | 11.0 | 16.0 | **0.2** | — |
| `vless-grpc-multi-down-8` | xray-core | ferrox splice | 2872.0 | **11.0** | 16.0 | 0.2 | — |
| `vless-grpc-multi-down-8` | xray-core | xray-core-rust | 4504.0 | 30.4 | **9.0** | 0.2 | — |
| `vless-grpc-multi-down-8` | xray-core | zeronet | **2496.0** | 13.1 | **9.0** | 0.2 | — |
| `vless-grpc-multi-down-8` | xray-core | sing-box | 18000.0 | 94.8 | 12.0 | 0.2 | — |
| `vless-grpc-multi-down-8` | ferrox | xray-core | 9128.0 | 38.4 | 11.0 | 0.2 | — |
| `vless-grpc-multi-down-8` | ferrox | ferrox copy | **1504.0** | 11.6 | 16.0 | 0.2 | — |
| `vless-grpc-multi-down-8` | ferrox | ferrox splice | 1624.0 | **11.6** | 16.0 | 0.2 | — |
| `vless-grpc-multi-down-8` | ferrox | xray-core-rust | 4616.0 | 63.7 | **9.0** | 0.2 | — |
| `vless-grpc-multi-down-8` | ferrox | zeronet | 2504.0 | 22.2 | **9.0** | **0.2** | — |
| `vless-grpc-multi-down-8` | ferrox | sing-box | 13752.0 | 60.6 | 12.0 | 0.2 | — |
| `vless-grpc-up-1` | xray-core | xray-core | 3000.0 | 26.5 | 10.0 | 0.2 | — |
| `vless-grpc-up-1` | xray-core | ferrox copy | **2248.0** | 9.7 | **9.0** | 0.2 | — |
| `vless-grpc-up-1` | xray-core | ferrox splice | **2248.0** | 9.7 | **9.0** | 0.2 | — |
| `vless-grpc-up-1` | xray-core | xray-core-rust | 3376.0 | 133.5 | **9.0** | 0.2 | — |
| `vless-grpc-up-1` | xray-core | zeronet | 3120.0 | **9.2** | **9.0** | **0.2** | — |
| `vless-grpc-up-1` | xray-core | sing-box | 2376.0 | 25.7 | 13.0 | 0.2 | — |
| `vless-grpc-up-1` | ferrox | xray-core | 2992.0 | 25.8 | 10.0 | 0.2 | — |
| `vless-grpc-up-1` | ferrox | ferrox copy | **744.0** | 10.5 | **9.0** | 0.2 | — |
| `vless-grpc-up-1` | ferrox | ferrox splice | 872.0 | 10.5 | **9.0** | 0.2 | — |
| `vless-grpc-up-1` | ferrox | xray-core-rust | 2504.0 | 48.9 | **9.0** | 0.2 | — |
| `vless-grpc-up-1` | ferrox | zeronet | 2256.0 | **9.4** | **9.0** | 0.2 | — |
| `vless-grpc-up-1` | ferrox | sing-box | 3628.0 | 25.6 | 12.5 | **0.2** | — |
| `vless-httpupgrade-down-8` | xray-core | xray-core | 2864.0 | 24.0 | **9.0** | 0.2 | — |
| `vless-httpupgrade-down-8` | xray-core | ferrox copy | 2872.0 | 19.7 | 23.0 | 0.2 | — |
| `vless-httpupgrade-down-8` | xray-core | ferrox splice | 2504.0 | 19.6 | 23.0 | **0.2** | — |
| `vless-httpupgrade-down-8` | xray-core | xray-core-rust | 2752.0 | 14.9 | **9.0** | 0.2 | — |
| `vless-httpupgrade-down-8` | xray-core | zeronet | 1496.0 | **9.5** | **9.0** | 0.2 | — |
| `vless-httpupgrade-down-8` | xray-core | sing-box | **1120.0** | 30.2 | 12.0 | 0.2 | — |
| `vless-httpupgrade-down-8` | ferrox | xray-core | 3504.0 | 23.3 | 10.0 | 0.2 | — |
| `vless-httpupgrade-down-8` | ferrox | ferrox copy | **248.0** | 18.9 | 15.0 | 0.2 | — |
| `vless-httpupgrade-down-8` | ferrox | ferrox splice | 504.0 | 17.8 | 15.0 | 0.2 | — |
| `vless-httpupgrade-down-8` | ferrox | xray-core-rust | 1504.0 | 16.9 | **9.0** | 0.2 | — |
| `vless-httpupgrade-down-8` | ferrox | zeronet | 624.0 | **9.4** | **9.0** | 0.2 | — |
| `vless-httpupgrade-down-8` | ferrox | sing-box | 752.0 | 29.8 | 12.0 | **0.2** | — |
| `vless-httpupgrade-duplex-8` | xray-core | xray-core | 2000.0 | 24.3 | 11.0 | 0.2 | — |
| `vless-httpupgrade-duplex-8` | xray-core | ferrox copy | 1624.0 | 20.4 | 23.0 | 0.2 | — |
| `vless-httpupgrade-duplex-8` | xray-core | ferrox splice | 1624.0 | 22.7 | 23.0 | **0.2** | — |
| `vless-httpupgrade-duplex-8` | xray-core | xray-core-rust | 3128.0 | 47.6 | **9.0** | 0.2 | — |
| `vless-httpupgrade-duplex-8` | xray-core | zeronet | **1000.0** | **9.8** | **9.0** | 0.2 | — |
| `vless-httpupgrade-duplex-8` | xray-core | sing-box | **1000.0** | 34.2 | 13.0 | 0.2 | — |
| `vless-httpupgrade-duplex-8` | ferrox | xray-core | 3000.0 | 23.7 | 11.0 | 0.2 | — |
| `vless-httpupgrade-duplex-8` | ferrox | ferrox copy | **624.0** | 23.5 | 15.0 | 0.2 | — |
| `vless-httpupgrade-duplex-8` | ferrox | ferrox splice | 752.0 | 23.1 | 15.0 | **0.2** | — |
| `vless-httpupgrade-duplex-8` | ferrox | xray-core-rust | 1624.0 | 44.2 | **9.0** | 0.2 | — |
| `vless-httpupgrade-duplex-8` | ferrox | zeronet | 752.0 | **9.7** | **9.0** | 0.2 | — |
| `vless-httpupgrade-duplex-8` | ferrox | sing-box | 1128.0 | 34.3 | 14.0 | 0.2 | — |
| `vless-httpupgrade-ed-down-8` | xray-core | xray-core | 2504.0 | 23.7 | **9.0** | 0.2 | — |
| `vless-httpupgrade-ed-down-8` | xray-core | ferrox copy | 2624.0 | 20.0 | 23.0 | 0.2 | — |
| `vless-httpupgrade-ed-down-8` | xray-core | ferrox splice | 2744.0 | 19.8 | 23.0 | **0.2** | — |
| `vless-httpupgrade-ed-down-8` | xray-core | zeronet | **1376.0** | **9.7** | **9.0** | 0.2 | — |
| `vless-httpupgrade-ed-down-8` | ferrox | xray-core | 3744.0 | 23.4 | 11.0 | **0.2** | — |
| `vless-httpupgrade-ed-down-8` | ferrox | ferrox copy | **368.0** | 18.8 | 15.0 | 0.2 | — |
| `vless-httpupgrade-ed-down-8` | ferrox | ferrox splice | 376.0 | 18.8 | 15.0 | 0.2 | — |
| `vless-httpupgrade-ed-down-8` | ferrox | xray-core-rust | 1880.0 | 17.5 | **9.0** | 0.2 | — |
| `vless-httpupgrade-ed-down-8` | ferrox | zeronet | 752.0 | **9.4** | **9.0** | 0.2 | — |
| `vless-httpupgrade-up-1` | xray-core | xray-core | 1624.0 | 23.1 | 10.0 | 0.2 | — |
| `vless-httpupgrade-up-1` | xray-core | ferrox copy | 880.0 | 9.8 | **9.0** | 0.2 | — |
| `vless-httpupgrade-up-1` | xray-core | ferrox splice | 872.0 | 9.8 | **9.0** | **0.2** | — |
| `vless-httpupgrade-up-1` | xray-core | xray-core-rust | 2376.0 | 17.5 | **9.0** | 0.2 | — |
| `vless-httpupgrade-up-1` | xray-core | zeronet | 752.0 | **8.2** | **9.0** | 0.2 | — |
| `vless-httpupgrade-up-1` | xray-core | sing-box | **744.0** | 25.6 | 12.0 | 0.2 | — |
| `vless-httpupgrade-up-1` | ferrox | xray-core | 1504.0 | 22.6 | 10.0 | 0.2 | — |
| `vless-httpupgrade-up-1` | ferrox | ferrox copy | 632.0 | 11.2 | **8.0** | **0.2** | — |
| `vless-httpupgrade-up-1` | ferrox | ferrox splice | **624.0** | 11.2 | **8.0** | 0.2 | — |
| `vless-httpupgrade-up-1` | ferrox | xray-core-rust | 1136.0 | 17.6 | 9.0 | 0.2 | — |
| `vless-httpupgrade-up-1` | ferrox | zeronet | 872.0 | **8.2** | 9.0 | 0.2 | — |
| `vless-httpupgrade-up-1` | ferrox | sing-box | **624.0** | 25.7 | 12.0 | 0.2 | — |
| `vless-hysteria-down-8` | xray-core | xray-core | 11496.0 | **31.4** | **10.0** | 0.2 | — |
| `vless-hysteria-down-8` | xray-core | ferrox copy | 10376.0 | 60.3 | 28.0 | **0.2** | — |
| `vless-hysteria-down-8` | xray-core | ferrox splice | **10000.0** | 61.4 | 28.0 | 0.2 | — |
| `vless-hysteria-down-8` | ferrox | xray-core | 24128.0 | **29.9** | **10.0** | 0.2 | — |
| `vless-hysteria-down-8` | ferrox | ferrox copy | **9120.0** | 81.0 | 28.0 | **0.2** | — |
| `vless-hysteria-down-8` | ferrox | ferrox splice | 9248.0 | 79.8 | 28.0 | 0.2 | — |
| `vless-hysteria-duplex-8` | xray-core | xray-core | **7752.0** | **34.1** | **10.0** | 0.2 | — |
| `vless-hysteria-duplex-8` | xray-core | ferrox copy | 9624.0 | 92.3 | 27.0 | **0.2** | — |
| `vless-hysteria-duplex-8` | xray-core | ferrox splice | 11624.0 | 91.0 | 27.0 | 0.2 | — |
| `vless-hysteria-duplex-8` | ferrox | xray-core | 27384.0 | **31.2** | **10.0** | 0.2 | — |
| `vless-hysteria-duplex-8` | ferrox | ferrox copy | 16880.0 | 97.2 | 27.0 | 0.2 | — |
| `vless-hysteria-duplex-8` | ferrox | ferrox splice | **16376.0** | 98.8 | 27.0 | **0.2** | — |
| `vless-hysteria-up-1` | xray-core | xray-core | 8008.0 | 30.5 | **10.0** | **0.2** | — |
| `vless-hysteria-up-1` | xray-core | ferrox copy | 7624.0 | **19.3** | 14.0 | 0.2 | — |
| `vless-hysteria-up-1` | xray-core | ferrox splice | **6880.0** | 19.3 | 14.0 | 0.2 | — |
| `vless-hysteria-up-1` | ferrox | xray-core | 16376.0 | 30.5 | **10.0** | 0.2 | — |
| `vless-hysteria-up-1` | ferrox | ferrox copy | 9504.0 | 20.1 | 14.0 | **0.2** | — |
| `vless-hysteria-up-1` | ferrox | ferrox splice | **9376.0** | **20.0** | 14.0 | 0.2 | — |
| `vless-kcp-down-8` | xray-core | xray-core | **19872.0** | 44.3 | **10.0** | 0.2 | — |
| `vless-kcp-down-8` | xray-core | ferrox copy | 24000.0 | **15.3** | 17.0 | 0.2 | — |
| `vless-kcp-down-8` | xray-core | ferrox splice | 22872.0 | 15.5 | 17.0 | **0.2** | — |
| `vless-kcp-down-8` | xray-core | xray-core-rust | 48120.0 | 19.9 | 16.0 | 0.2 | — |
| `vless-kcp-down-8` | ferrox | xray-core | **8504.0** | 38.0 | **9.0** | **0.2** | — |
| `vless-kcp-down-8` | ferrox | ferrox copy | 11256.0 | **18.6** | 17.0 | 0.2 | — |
| `vless-kcp-duplex-8` | xray-core | xray-core | **7752.0** | **168.8** | **10.0** | **0.2** | — |
| `vless-kcp-up-1` | xray-core | xray-core | 6744.0 | 47.4 | **9.0** | 0.2 | — |
| `vless-kcp-up-1` | xray-core | ferrox copy | **3752.0** | **16.1** | 10.0 | 0.2 | — |
| `vless-kcp-up-1` | xray-core | ferrox splice | **3752.0** | 16.2 | 10.0 | **0.2** | — |
| `vless-kcp-up-1` | ferrox | xray-core | **15248.0** | **47.1** | **9.0** | **0.2** | — |
| `vless-raw-down-1` | xray-core | xray-core | 872.0 | 22.9 | **9.0** | 0.2 | — |
| `vless-raw-down-1` | xray-core | ferrox copy | 752.0 | 9.5 | 11.0 | **0.2** | — |
| `vless-raw-down-1` | xray-core | ferrox splice | 752.0 | 9.5 | 11.0 | 0.2 | — |
| `vless-raw-down-1` | xray-core | xray-core-rust | 2752.0 | 13.4 | **9.0** | 0.2 | — |
| `vless-raw-down-1` | xray-core | zeronet | 872.0 | **8.1** | **9.0** | 0.2 | — |
| `vless-raw-down-1` | xray-core | sing-box | **624.0** | 25.5 | 12.0 | 0.2 | — |
| `vless-raw-down-1` | ferrox | xray-core | 880.0 | 22.4 | **9.0** | **0.2** | — |
| `vless-raw-down-1` | ferrox | ferrox copy | 872.0 | 9.9 | 11.0 | 0.2 | — |
| `vless-raw-down-1` | ferrox | ferrox splice | 880.0 | 10.0 | 11.0 | 0.2 | — |
| `vless-raw-down-1` | ferrox | xray-core-rust | 2376.0 | 13.5 | **9.0** | 0.2 | — |
| `vless-raw-down-1` | ferrox | zeronet | 752.0 | **8.1** | **9.0** | 0.2 | — |
| `vless-raw-down-1` | ferrox | sing-box | **384.0** | 25.5 | 12.0 | 0.2 | — |
| `vless-raw-down-16` | xray-core | xray-core | 872.0 | 24.6 | 10.0 | 0.2 | — |
| `vless-raw-down-16` | xray-core | ferrox copy | **624.0** | 11.8 | 16.0 | **0.2** | — |
| `vless-raw-down-16` | xray-core | ferrox splice | 752.0 | 11.8 | 16.0 | 0.2 | — |
| `vless-raw-down-16` | xray-core | xray-core-rust | 3128.0 | 14.7 | **9.0** | 0.2 | — |
| `vless-raw-down-16` | xray-core | zeronet | 1248.0 | **10.4** | **9.0** | 0.2 | — |
| `vless-raw-down-16` | xray-core | sing-box | 1008.0 | 34.4 | 12.0 | 0.2 | — |
| `vless-raw-down-16` | ferrox | xray-core | 1256.0 | 23.8 | **9.0** | 0.2 | — |
| `vless-raw-down-16` | ferrox | ferrox copy | 1000.0 | 12.5 | 16.0 | 0.2 | — |
| `vless-raw-down-16` | ferrox | ferrox splice | 1128.0 | 12.3 | 16.0 | 0.2 | — |
| `vless-raw-down-16` | ferrox | xray-core-rust | 2624.0 | 16.2 | **9.0** | **0.2** | — |
| `vless-raw-down-16` | ferrox | zeronet | 1128.0 | **9.9** | **9.0** | 0.2 | — |
| `vless-raw-down-16` | ferrox | sing-box | **864.0** | 31.4 | 12.0 | 0.2 | — |
| `vless-raw-down-64` | xray-core | xray-core | **628.0** | 30.6 | 10.0 | 0.2 | — |
| `vless-raw-down-64` | xray-core | ferrox copy | 1252.0 | 18.4 | 16.0 | 0.2 | — |
| `vless-raw-down-64` | xray-core | ferrox splice | 1248.0 | 18.5 | 16.0 | 0.2 | — |
| `vless-raw-down-64` | xray-core | xray-core-rust | 2060.0 | 16.2 | **9.0** | 0.2 | — |
| `vless-raw-down-64` | xray-core | zeronet | 940.0 | **16.1** | **9.0** | **0.2** | — |
| `vless-raw-down-64` | xray-core | sing-box | 688.0 | 55.4 | 13.0 | 0.2 | — |
| `vless-raw-down-64` | ferrox | xray-core | 936.0 | 28.7 | 10.0 | 0.2 | — |
| `vless-raw-down-64` | ferrox | ferrox copy | 812.0 | 18.8 | 16.0 | 0.2 | — |
| `vless-raw-down-64` | ferrox | ferrox splice | 684.0 | 18.9 | 16.0 | 0.2 | — |
| `vless-raw-down-64` | ferrox | xray-core-rust | 1376.0 | 17.4 | **9.0** | 0.2 | — |
| `vless-raw-down-64` | ferrox | zeronet | **624.0** | **13.2** | **9.0** | 0.2 | — |
| `vless-raw-down-64` | ferrox | sing-box | 936.0 | 37.9 | 13.0 | **0.2** | — |
| `vless-raw-down-8` | xray-core | xray-core | 872.0 | 24.0 | **9.0** | 0.2 | — |
| `vless-raw-down-8` | xray-core | ferrox copy | 880.0 | 10.7 | 16.0 | 0.2 | — |
| `vless-raw-down-8` | xray-core | ferrox splice | **624.0** | 10.7 | 16.0 | 0.2 | — |
| `vless-raw-down-8` | xray-core | xray-core-rust | 3248.0 | 14.5 | **9.0** | **0.2** | — |
| `vless-raw-down-8` | xray-core | zeronet | 752.0 | **9.3** | **9.0** | 0.2 | — |
| `vless-raw-down-8` | xray-core | sing-box | 872.0 | 29.9 | 12.0 | 0.2 | — |
| `vless-raw-down-8` | ferrox | xray-core | 1120.0 | 23.4 | **9.0** | 0.2 | — |
| `vless-raw-down-8` | ferrox | ferrox copy | 1248.0 | 11.1 | 16.0 | **0.2** | — |
| `vless-raw-down-8` | ferrox | ferrox splice | 872.0 | 11.1 | 16.0 | 0.2 | — |
| `vless-raw-down-8` | ferrox | xray-core-rust | 2256.0 | 15.9 | **9.0** | 0.2 | — |
| `vless-raw-down-8` | ferrox | zeronet | 1000.0 | **9.2** | **9.0** | 0.2 | — |
| `vless-raw-down-8` | ferrox | sing-box | **744.0** | 29.6 | 13.0 | 0.2 | — |
| `vless-raw-duplex-16` | xray-core | xray-core | 744.0 | 25.4 | **9.0** | 0.2 | — |
| `vless-raw-duplex-16` | xray-core | ferrox copy | 872.0 | 11.8 | 16.0 | 0.2 | — |
| `vless-raw-duplex-16` | xray-core | ferrox splice | **504.0** | 11.8 | 16.0 | 0.2 | — |
| `vless-raw-duplex-16` | xray-core | xray-core-rust | 1880.0 | 74.8 | **9.0** | **0.2** | — |
| `vless-raw-duplex-16` | xray-core | zeronet | 752.0 | **10.9** | **9.0** | 0.2 | — |
| `vless-raw-duplex-16` | xray-core | sing-box | 624.0 | 42.5 | 12.0 | 0.2 | — |
| `vless-raw-duplex-16` | ferrox | xray-core | 992.0 | 24.4 | 10.0 | 0.2 | — |
| `vless-raw-duplex-16` | ferrox | xray-core-rust | 1632.0 | 72.6 | **9.0** | 0.2 | — |
| `vless-raw-duplex-16` | ferrox | zeronet | **624.0** | **10.5** | **9.0** | **0.2** | — |
| `vless-raw-duplex-16` | ferrox | sing-box | 880.0 | 38.7 | 13.0 | 0.2 | — |
| `vless-raw-duplex-64` | xray-core | xray-core | 1312.0 | 33.5 | 10.0 | 0.2 | — |
| `vless-raw-duplex-64` | xray-core | ferrox copy | 1780.0 | **18.2** | 16.0 | 0.2 | — |
| `vless-raw-duplex-64` | xray-core | ferrox splice | 1452.0 | 18.3 | 16.0 | 0.2 | — |
| `vless-raw-duplex-64` | xray-core | xray-core-rust | 2720.0 | 165.7 | **9.0** | **0.2** | — |
| `vless-raw-duplex-64` | xray-core | zeronet | 1158.0 | 18.9 | **9.0** | 0.2 | — |
| `vless-raw-duplex-64` | xray-core | sing-box | **874.0** | 84.6 | 13.0 | 0.2 | — |
| `vless-raw-duplex-64` | ferrox | xray-core | 1562.0 | 32.8 | 10.0 | 0.2 | — |
| `vless-raw-duplex-64` | ferrox | xray-core-rust | 2436.0 | 221.4 | **9.0** | **0.2** | — |
| `vless-raw-duplex-64` | ferrox | zeronet | **842.0** | **15.9** | **9.0** | 0.2 | — |
| `vless-raw-duplex-64` | ferrox | sing-box | 1188.0 | 51.9 | 13.0 | 0.2 | — |
| `vless-raw-duplex-8` | xray-core | xray-core | 1120.0 | 24.2 | 10.0 | 0.2 | — |
| `vless-raw-duplex-8` | xray-core | ferrox copy | 692.0 | 10.7 | 15.5 | 0.2 | — |
| `vless-raw-duplex-8` | xray-core | ferrox splice | **624.0** | 10.7 | 16.0 | 0.2 | — |
| `vless-raw-duplex-8` | xray-core | xray-core-rust | 2872.0 | 47.3 | **9.0** | 0.2 | — |
| `vless-raw-duplex-8` | xray-core | zeronet | 1248.0 | **9.7** | **9.0** | 0.2 | — |
| `vless-raw-duplex-8` | xray-core | sing-box | 1128.0 | 34.0 | 12.0 | **0.2** | — |
| `vless-raw-duplex-8` | ferrox | xray-core | 1624.0 | 23.8 | **9.0** | 0.2 | — |
| `vless-raw-duplex-8` | ferrox | ferrox copy | 872.0 | 11.1 | 16.0 | **0.2** | — |
| `vless-raw-duplex-8` | ferrox | xray-core-rust | 2376.0 | 46.9 | **9.0** | 0.2 | — |
| `vless-raw-duplex-8` | ferrox | zeronet | **752.0** | **9.3** | **9.0** | 0.2 | — |
| `vless-raw-duplex-8` | ferrox | sing-box | 1000.0 | 31.3 | 12.0 | 0.2 | — |
| `vless-raw-idle` | xray-core | xray-core | **0.0** | 21.0 | 9.0 | 0.2 | — |
| `vless-raw-idle` | xray-core | ferrox copy | **0.0** | 8.8 | **6.0** | 0.2 | — |
| `vless-raw-idle` | xray-core | ferrox splice | **0.0** | 8.8 | **6.0** | **0.2** | — |
| `vless-raw-idle` | xray-core | xray-core-rust | **0.0** | 12.1 | 8.0 | 0.2 | — |
| `vless-raw-idle` | xray-core | zeronet | **0.0** | **7.5** | 8.0 | 0.2 | — |
| `vless-raw-idle` | xray-core | sing-box | **0.0** | 24.5 | 12.0 | 0.2 | — |
| `vless-raw-idle` | ferrox | xray-core | **0.0** | 20.6 | 9.0 | 0.2 | — |
| `vless-raw-idle` | ferrox | ferrox copy | **0.0** | 9.1 | **6.0** | 0.2 | — |
| `vless-raw-idle` | ferrox | ferrox splice | **0.0** | 9.1 | **6.0** | 0.2 | — |
| `vless-raw-idle` | ferrox | xray-core-rust | **0.0** | 12.1 | 8.0 | **0.2** | — |
| `vless-raw-idle` | ferrox | zeronet | **0.0** | **7.5** | 8.0 | 0.2 | — |
| `vless-raw-idle` | ferrox | sing-box | **0.0** | 24.6 | 12.0 | 0.2 | — |
| `vless-raw-idle-100` | xray-core | xray-core | **0.0** | 29.4 | **9.0** | 0.2 | — |
| `vless-raw-idle-100` | xray-core | ferrox copy | **0.0** | 23.3 | 16.0 | 0.2 | — |
| `vless-raw-idle-100` | xray-core | ferrox splice | **0.0** | 23.2 | 16.0 | **0.2** | — |
| `vless-raw-idle-100` | xray-core | xray-core-rust | **0.0** | 15.7 | **9.0** | 0.2 | — |
| `vless-raw-idle-100` | xray-core | zeronet | **0.0** | **15.2** | **9.0** | 0.2 | — |
| `vless-raw-idle-100` | xray-core | sing-box | **0.0** | 31.2 | 12.0 | 0.2 | — |
| `vless-raw-idle-1000` | xray-core | xray-core | **0.0** | 88.8 | 12.0 | 0.2 | — |
| `vless-raw-idle-1000` | xray-core | ferrox copy | **0.0** | 141.6 | 464.5 | 0.2 | — |
| `vless-raw-idle-1000` | xray-core | ferrox splice | **0.0** | 141.0 | 393.5 | 0.2 | — |
| `vless-raw-idle-1000` | xray-core | xray-core-rust | **0.0** | **37.9** | **8.0** | 0.2 | — |
| `vless-raw-idle-1000` | xray-core | zeronet | **0.0** | 83.2 | **8.0** | **0.2** | — |
| `vless-raw-idle-1000` | xray-core | sing-box | **0.0** | 89.9 | 104.0 | 0.2 | — |
| `vless-raw-mixed-8` | xray-core | xray-core | 107187.8 | 23.5 | **9.0** | 0.2 | 323.0 |
| `vless-raw-mixed-8` | xray-core | ferrox copy | **37282.7** | 12.7 | 31.0 | 0.2 | **189.0** |
| `vless-raw-mixed-8` | xray-core | ferrox splice | 90876.6 | 12.6 | 31.0 | 0.2 | 215.5 |
| `vless-raw-mixed-8` | xray-core | zeronet | 144470.5 | **10.2** | **9.0** | **0.2** | 1574.0 |
| `vless-raw-mixed-8` | xray-core | sing-box | **37282.7** | 26.2 | 12.0 | 0.2 | 326.0 |
| `vless-raw-mixed-8` | ferrox | xray-core | 37282.7 | 22.9 | **9.0** | 0.2 | 177.0 |
| `vless-raw-mixed-8` | ferrox | ferrox copy | **0.0** | 13.0 | 32.0 | **0.2** | 100.0 |
| `vless-raw-mixed-8` | ferrox | ferrox splice | 37282.7 | 13.0 | 32.0 | 0.2 | **98.0** |
| `vless-raw-mixed-8` | ferrox | zeronet | 291271.1 | **10.3** | **9.0** | 0.2 | 31250.0 |
| `vless-raw-mixed-8` | ferrox | sing-box | 72235.2 | 26.2 | 11.0 | 0.2 | 163.0 |
| `vless-raw-mux-down-8` | xray-core | xray-core | 6128.0 | 25.2 | **9.0** | 0.2 | — |
| `vless-raw-mux-down-8` | xray-core | ferrox copy | **5496.0** | 12.1 | 25.0 | 0.2 | — |
| `vless-raw-mux-down-8` | xray-core | ferrox splice | 5872.0 | **11.9** | 25.0 | 0.2 | — |
| `vless-raw-mux-down-8` | xray-core | xray-core-rust | 5632.0 | 16.6 | **9.0** | **0.2** | — |
| `vless-raw-mux-down-8` | ferrox | xray-core | 6376.0 | 25.1 | 10.0 | 0.2 | — |
| `vless-raw-mux-down-8` | ferrox | ferrox copy | 1504.0 | **12.7** | 25.0 | **0.2** | — |
| `vless-raw-mux-down-8` | ferrox | ferrox splice | **1376.0** | 12.8 | 25.0 | 0.2 | — |
| `vless-raw-mux-down-8` | ferrox | xray-core-rust | 4256.0 | 17.1 | **9.0** | 0.2 | — |
| `vless-raw-mux-duplex-8` | xray-core | xray-core | 3872.0 | 26.1 | 10.0 | 0.2 | — |
| `vless-raw-mux-duplex-8` | xray-core | ferrox copy | 3624.0 | **11.9** | 25.0 | 0.2 | — |
| `vless-raw-mux-duplex-8` | xray-core | ferrox splice | 3496.0 | 11.9 | 26.0 | 0.2 | — |
| `vless-raw-mux-duplex-8` | xray-core | xray-core-rust | 4128.0 | 19.1 | **9.0** | **0.2** | — |
| `vless-raw-mux-duplex-8` | xray-core | zeronet | **2624.0** | 17.9 | **9.0** | 0.2 | — |
| `vless-raw-mux-duplex-8` | ferrox | xray-core | 5256.0 | 26.3 | 10.0 | 0.2 | — |
| `vless-raw-mux-duplex-8` | ferrox | ferrox copy | **1000.0** | **13.4** | 27.0 | **0.2** | — |
| `vless-raw-mux-duplex-8` | ferrox | ferrox splice | 1368.0 | 13.9 | 25.0 | 0.2 | — |
| `vless-raw-mux-duplex-8` | ferrox | xray-core-rust | 4496.0 | 21.0 | **9.0** | 0.2 | — |
| `vless-raw-mux-mixed-8` | xray-core | xray-core | **34952.5** | 23.2 | **9.0** | 0.2 | 306.0 |
| `vless-raw-mux-mixed-8` | xray-core | ferrox copy | 109517.9 | 12.8 | 34.0 | 0.2 | 308.0 |
| `vless-raw-mux-mixed-8` | xray-core | ferrox splice | 37282.7 | **12.6** | 27.0 | **0.2** | **292.0** |
| `vless-raw-mux-mixed-8` | ferrox | xray-core | **36117.6** | 22.6 | **9.0** | 0.2 | **285.0** |
| `vless-raw-mux-mixed-8` | ferrox | ferrox copy | 37282.7 | **13.2** | 27.0 | 0.2 | 300.0 |
| `vless-raw-mux-mixed-8` | ferrox | ferrox splice | 37282.7 | 13.5 | 33.0 | **0.2** | 290.0 |
| `vless-raw-mux-udp-8` | xray-core | xray-core | 40195.4 | 23.3 | **9.0** | 0.2 | 481.0 |
| `vless-raw-mux-udp-8` | xray-core | ferrox copy | **27088.2** | 10.4 | 18.0 | **0.2** | **471.0** |
| `vless-raw-mux-udp-8` | xray-core | ferrox splice | **27088.2** | 10.6 | 19.0 | 0.2 | 479.0 |
| `vless-raw-mux-udp-8` | xray-core | zeronet | 259522.6 | **9.3** | **9.0** | 0.2 | 2526.0 |
| `vless-raw-mux-udp-8` | ferrox | xray-core | 68157.4 | 22.8 | **9.0** | **0.2** | **445.0** |
| `vless-raw-mux-udp-8` | ferrox | ferrox copy | **13981.0** | 11.6 | 20.0 | 0.2 | 465.0 |
| `vless-raw-mux-udp-8` | ferrox | ferrox splice | 27088.2 | 11.4 | 20.0 | 0.2 | 456.0 |
| `vless-raw-mux-udp-8` | ferrox | zeronet | 136314.9 | **9.3** | **9.0** | 0.2 | 3249.0 |
| `vless-raw-mux-up-1` | xray-core | xray-core | 1376.0 | 24.5 | **9.0** | 0.2 | — |
| `vless-raw-mux-up-1` | xray-core | ferrox copy | **624.0** | **9.6** | 11.0 | **0.2** | — |
| `vless-raw-mux-up-1` | xray-core | ferrox splice | **624.0** | 9.6 | 11.0 | 0.2 | — |
| `vless-raw-mux-up-1` | xray-core | xray-core-rust | 3624.0 | 20.2 | **9.0** | 0.2 | — |
| `vless-raw-mux-up-1` | xray-core | zeronet | 1624.0 | 12.4 | **9.0** | 0.2 | — |
| `vless-raw-mux-up-1` | ferrox | xray-core | 2120.0 | 24.1 | **9.0** | 0.2 | — |
| `vless-raw-mux-up-1` | ferrox | ferrox copy | 504.0 | **10.2** | 11.0 | 0.2 | — |
| `vless-raw-mux-up-1` | ferrox | ferrox splice | **496.0** | 10.2 | 11.0 | 0.2 | — |
| `vless-raw-mux-up-1` | ferrox | xray-core-rust | 4744.0 | 21.0 | **9.0** | **0.2** | — |
| `vless-raw-reconnect-16` | xray-core | ferrox copy | **0.0** | 24.9 | 41.0 | **0.2** | — |
| `vless-raw-reconnect-16` | xray-core | xray-core-rust | **0.0** | **16.5** | **9.0** | 0.2 | — |
| `vless-raw-reconnect-16` | xray-core | zeronet | **0.0** | 19.3 | **9.0** | 0.2 | — |
| `vless-raw-reconnect-16` | xray-core | sing-box | **0.0** | 31.7 | 20.0 | 0.2 | — |
| `vless-raw-routed-down-8` | xray-core | xray-core | 1248.0 | 24.5 | **9.0** | 0.2 | — |
| `vless-raw-routed-down-8` | xray-core | ferrox copy | 1000.0 | 10.7 | 16.0 | 0.2 | — |
| `vless-raw-routed-down-8` | xray-core | ferrox splice | 1128.0 | 10.7 | 16.0 | **0.2** | — |
| `vless-raw-routed-down-8` | xray-core | xray-core-rust | 2872.0 | 14.5 | **9.0** | 0.2 | — |
| `vless-raw-routed-down-8` | xray-core | zeronet | 1000.0 | **9.4** | **9.0** | 0.2 | — |
| `vless-raw-routed-down-8` | xray-core | sing-box | **872.0** | 29.9 | 12.0 | 0.2 | — |
| `vless-raw-routed-down-8` | ferrox | xray-core | 1368.0 | 23.4 | **9.0** | 0.2 | — |
| `vless-raw-routed-down-8` | ferrox | ferrox copy | 1128.0 | 11.4 | 16.0 | **0.2** | — |
| `vless-raw-routed-down-8` | ferrox | ferrox splice | **752.0** | 11.3 | 16.0 | 0.2 | — |
| `vless-raw-routed-down-8` | ferrox | xray-core-rust | 2376.0 | 16.0 | **9.0** | 0.2 | — |
| `vless-raw-routed-down-8` | ferrox | zeronet | 1376.0 | **9.1** | **9.0** | 0.2 | — |
| `vless-raw-routed-down-8` | ferrox | sing-box | **752.0** | 29.8 | 13.0 | 0.2 | — |
| `vless-raw-tcp-latency-1` | xray-core | xray-core | 260046.8 | 21.4 | **9.0** | 0.2 | 80.0 |
| `vless-raw-tcp-latency-1` | xray-core | ferrox copy | **125829.1** | 9.5 | 11.0 | **0.2** | 80.0 |
| `vless-raw-tcp-latency-1` | xray-core | ferrox splice | 134217.7 | 9.5 | 11.0 | 0.2 | 81.0 |
| `vless-raw-tcp-latency-1` | xray-core | xray-core-rust | 662700.0 | 12.9 | **9.0** | 0.2 | 116.0 |
| `vless-raw-tcp-latency-1` | xray-core | zeronet | 394264.6 | **8.1** | **9.0** | 0.2 | **78.0** |
| `vless-raw-tcp-latency-1` | xray-core | sing-box | 394264.6 | 24.7 | 12.0 | 0.2 | 83.0 |
| `vless-raw-tcp-latency-1` | ferrox | xray-core | 394264.6 | 21.0 | **9.0** | 0.2 | 83.0 |
| `vless-raw-tcp-latency-1` | ferrox | ferrox copy | 260046.8 | 9.9 | 10.0 | **0.2** | **81.0** |
| `vless-raw-tcp-latency-1` | ferrox | ferrox splice | 260046.8 | 9.9 | 10.0 | 0.2 | **81.0** |
| `vless-raw-tcp-latency-1` | ferrox | xray-core-rust | 914358.3 | 12.9 | **9.0** | 0.2 | 116.0 |
| `vless-raw-tcp-latency-1` | ferrox | zeronet | 394264.6 | **8.1** | **9.0** | 0.2 | 82.0 |
| `vless-raw-tcp-latency-1` | ferrox | sing-box | **134217.7** | 24.7 | 12.0 | 0.2 | 84.0 |
| `vless-raw-udp-8` | xray-core | xray-core | 54176.4 | 23.2 | **9.0** | 0.2 | 304.0 |
| `vless-raw-udp-8` | xray-core | ferrox copy | 13981.0 | 11.1 | 23.0 | 0.2 | **241.0** |
| `vless-raw-udp-8` | xray-core | ferrox splice | **13107.2** | 11.1 | 23.0 | 0.2 | 246.0 |
| `vless-raw-udp-8` | xray-core | zeronet | 122770.8 | **9.5** | **9.0** | **0.2** | 1584.5 |
| `vless-raw-udp-8` | xray-core | sing-box | 54176.4 | 25.6 | 12.0 | 0.2 | 314.0 |
| `vless-raw-udp-8` | ferrox | xray-core | 41069.2 | 22.7 | **9.0** | 0.2 | 285.0 |
| `vless-raw-udp-8` | ferrox | ferrox copy | 13981.0 | 11.9 | 23.0 | **0.2** | **83.0** |
| `vless-raw-udp-8` | ferrox | ferrox splice | **13107.2** | 11.8 | 23.0 | 0.2 | **83.0** |
| `vless-raw-udp-8` | ferrox | zeronet | 409818.5 | **9.5** | **9.0** | 0.2 | 31716.0 |
| `vless-raw-udp-8` | ferrox | sing-box | 13981.0 | 25.7 | 12.0 | 0.2 | 263.0 |
| `vless-raw-up-1` | xray-core | xray-core | **496.0** | 22.9 | **9.0** | 0.2 | — |
| `vless-raw-up-1` | xray-core | ferrox copy | 624.0 | 9.5 | 11.0 | **0.2** | — |
| `vless-raw-up-1` | xray-core | ferrox splice | 744.0 | 9.5 | 11.0 | 0.2 | — |
| `vless-raw-up-1` | xray-core | xray-core-rust | 1624.0 | 17.3 | **9.0** | 0.2 | — |
| `vless-raw-up-1` | xray-core | zeronet | 752.0 | **8.1** | **9.0** | 0.2 | — |
| `vless-raw-up-1` | xray-core | sing-box | 624.0 | 25.4 | 12.0 | 0.2 | — |
| `vless-raw-up-1` | ferrox | xray-core | 752.0 | 22.5 | **9.0** | 0.2 | — |
| `vless-raw-up-1` | ferrox | ferrox copy | 624.0 | 10.0 | 11.0 | 0.2 | — |
| `vless-raw-up-1` | ferrox | ferrox splice | 504.0 | 10.0 | 11.0 | 0.2 | — |
| `vless-raw-up-1` | ferrox | xray-core-rust | 1376.0 | 17.4 | **9.0** | 0.2 | — |
| `vless-raw-up-1` | ferrox | zeronet | **496.0** | **8.1** | **9.0** | 0.2 | — |
| `vless-raw-up-1` | ferrox | sing-box | 504.0 | 25.5 | 12.0 | **0.2** | — |
| `vless-reality-grpc-down-8` | xray-core | xray-core | 7744.0 | 70.4 | 10.0 | 0.2 | — |
| `vless-reality-grpc-down-8` | xray-core | ferrox copy | **3248.0** | 14.0 | 16.0 | 0.2 | — |
| `vless-reality-grpc-down-8` | xray-core | ferrox splice | 3624.0 | **13.9** | 16.0 | 0.2 | — |
| `vless-reality-grpc-down-8` | xray-core | zeronet | 7128.0 | 21.1 | **9.0** | **0.2** | — |
| `vless-reality-grpc-down-8` | xray-core | sing-box | 16880.0 | 95.9 | 13.0 | 0.2 | — |
| `vless-reality-grpc-down-8` | ferrox | xray-core | 11368.0 | 28.8 | 10.0 | 0.2 | — |
| `vless-reality-grpc-down-8` | ferrox | ferrox copy | **1496.0** | 16.4 | 16.0 | 0.2 | — |
| `vless-reality-grpc-down-8` | ferrox | ferrox splice | 2000.0 | **16.3** | 16.0 | 0.2 | — |
| `vless-reality-grpc-down-8` | ferrox | zeronet | 7248.0 | 22.5 | **9.0** | 0.2 | — |
| `vless-reality-grpc-down-8` | ferrox | sing-box | 14248.0 | 61.9 | 12.0 | **0.2** | — |
| `vless-reality-raw-down-8` | xray-core | xray-core | 5000.0 | 27.5 | 10.0 | 0.2 | — |
| `vless-reality-raw-down-8` | xray-core | ferrox copy | 3496.0 | 13.5 | 16.0 | 0.2 | — |
| `vless-reality-raw-down-8` | xray-core | ferrox splice | **3000.0** | 13.5 | 16.0 | 0.2 | — |
| `vless-reality-raw-down-8` | xray-core | xray-core-rust | 6128.0 | 17.0 | **9.0** | 0.2 | — |
| `vless-reality-raw-down-8` | xray-core | zeronet | 8120.0 | **9.9** | **9.0** | **0.2** | — |
| `vless-reality-raw-down-8` | xray-core | sing-box | 5248.0 | 28.6 | 12.0 | 0.2 | — |
| `vless-reality-raw-down-8` | ferrox | xray-core | 4752.0 | 25.1 | 11.0 | 0.2 | — |
| `vless-reality-raw-down-8` | ferrox | ferrox copy | **1000.0** | 14.5 | 16.0 | 0.2 | — |
| `vless-reality-raw-down-8` | ferrox | ferrox splice | **1000.0** | 14.6 | 16.0 | 0.2 | — |
| `vless-reality-raw-down-8` | ferrox | xray-core-rust | 4744.0 | 19.5 | **9.0** | 0.2 | — |
| `vless-reality-raw-down-8` | ferrox | zeronet | 7496.0 | **10.5** | **9.0** | **0.2** | — |
| `vless-reality-raw-down-8` | ferrox | sing-box | 3872.0 | 28.1 | 13.0 | 0.2 | — |
| `vless-reality-raw-duplex-8` | xray-core | xray-core | 2128.0 | 27.9 | **9.0** | 0.2 | — |
| `vless-reality-raw-duplex-8` | xray-core | ferrox copy | **624.0** | 14.4 | 16.0 | 0.2 | — |
| `vless-reality-raw-duplex-8` | xray-core | ferrox splice | 880.0 | 14.4 | 16.0 | 0.2 | — |
| `vless-reality-raw-duplex-8` | xray-core | xray-core-rust | 2120.0 | 49.5 | **9.0** | **0.2** | — |
| `vless-reality-raw-duplex-8` | xray-core | zeronet | 4128.0 | **11.5** | **9.0** | 0.2 | — |
| `vless-reality-raw-duplex-8` | xray-core | sing-box | 1368.0 | 29.5 | 12.0 | 0.2 | — |
| `vless-reality-raw-duplex-8` | ferrox | xray-core | 2248.0 | 25.7 | **9.0** | 0.2 | — |
| `vless-reality-raw-duplex-8` | ferrox | ferrox copy | 752.0 | 15.2 | 16.0 | 0.2 | — |
| `vless-reality-raw-duplex-8` | ferrox | ferrox splice | **496.0** | 15.4 | 16.0 | 0.2 | — |
| `vless-reality-raw-duplex-8` | ferrox | xray-core-rust | 1504.0 | 49.7 | **9.0** | 0.2 | — |
| `vless-reality-raw-duplex-8` | ferrox | zeronet | 4376.0 | **12.0** | **9.0** | **0.2** | — |
| `vless-reality-raw-duplex-8` | ferrox | sing-box | 1496.0 | 29.4 | 12.0 | 0.2 | — |
| `vless-reality-raw-up-1` | xray-core | xray-core | 1128.0 | 25.9 | **9.0** | 0.2 | — |
| `vless-reality-raw-up-1` | xray-core | ferrox copy | 752.0 | 10.4 | 10.0 | 0.2 | — |
| `vless-reality-raw-up-1` | xray-core | ferrox splice | **624.0** | 10.4 | 10.0 | 0.2 | — |
| `vless-reality-raw-up-1` | xray-core | xray-core-rust | 1624.0 | 18.8 | **9.0** | 0.2 | — |
| `vless-reality-raw-up-1` | xray-core | zeronet | 3376.0 | **8.7** | **9.0** | 0.2 | — |
| `vless-reality-raw-up-1` | xray-core | sing-box | 744.0 | 26.0 | 12.0 | **0.2** | — |
| `vless-reality-raw-up-1` | ferrox | xray-core | 1000.0 | 23.8 | **9.0** | 0.2 | — |
| `vless-reality-raw-up-1` | ferrox | ferrox copy | **256.0** | 12.2 | 10.0 | 0.2 | — |
| `vless-reality-raw-up-1` | ferrox | ferrox splice | 496.0 | 12.2 | 10.0 | **0.2** | — |
| `vless-reality-raw-up-1` | ferrox | xray-core-rust | 872.0 | 18.9 | **9.0** | 0.2 | — |
| `vless-reality-raw-up-1` | ferrox | zeronet | 3376.0 | **8.7** | **9.0** | 0.2 | — |
| `vless-reality-raw-up-1` | ferrox | sing-box | 752.0 | 25.9 | 12.0 | 0.2 | — |
| `vless-reality-xhttp-down-8` | xray-core | xray-core | 7376.0 | 30.1 | 10.0 | 0.2 | — |
| `vless-reality-xhttp-down-8` | xray-core | ferrox copy | **7248.0** | **13.9** | 24.0 | 0.2 | — |
| `vless-reality-xhttp-down-8` | xray-core | ferrox splice | 8000.0 | 14.0 | 24.0 | 0.2 | — |
| `vless-reality-xhttp-down-8` | xray-core | xray-core-rust | 10128.0 | 19.5 | **9.0** | 0.2 | — |
| `vless-reality-xhttp-down-8` | xray-core | zeronet | 12880.0 | 21.8 | **9.0** | **0.2** | — |
| `vless-reality-xhttp-down-8` | ferrox | xray-core | 12128.0 | 32.1 | 10.0 | 0.2 | — |
| `vless-reality-xhttp-down-8` | ferrox | ferrox copy | **2368.0** | 15.9 | 24.0 | **0.2** | — |
| `vless-reality-xhttp-down-8` | ferrox | ferrox splice | 5120.0 | 15.9 | 24.0 | 0.2 | — |
| `vless-reality-xhttp-down-8` | ferrox | xray-core-rust | 4248.0 | 32.0 | **9.0** | 0.2 | — |
| `vless-reality-xhttp-down-8` | ferrox | zeronet | 8872.0 | **14.9** | **9.0** | 0.2 | — |
| `vless-tls-grpc-down-8` | xray-core | xray-core | 5496.0 | 82.2 | 10.0 | 0.2 | — |
| `vless-tls-grpc-down-8` | xray-core | ferrox copy | **2504.0** | 14.4 | 16.0 | 0.2 | — |
| `vless-tls-grpc-down-8` | xray-core | ferrox splice | 2744.0 | **14.3** | 16.0 | 0.2 | — |
| `vless-tls-grpc-down-8` | xray-core | xray-core-rust | 4000.0 | 20.5 | **9.0** | **0.2** | — |
| `vless-tls-grpc-down-8` | xray-core | zeronet | 3000.0 | 16.4 | **9.0** | 0.2 | — |
| `vless-tls-grpc-down-8` | xray-core | sing-box | 10752.0 | 94.5 | 12.0 | 0.2 | — |
| `vless-tls-grpc-down-8` | ferrox | xray-core | 8120.0 | 30.6 | 11.0 | 0.2 | — |
| `vless-tls-grpc-down-8` | ferrox | ferrox copy | 1496.0 | 16.4 | 16.0 | 0.2 | — |
| `vless-tls-grpc-down-8` | ferrox | ferrox splice | **1256.0** | **16.2** | 16.0 | 0.2 | — |
| `vless-tls-grpc-down-8` | ferrox | xray-core-rust | 3120.0 | 59.8 | **9.0** | 0.2 | — |
| `vless-tls-grpc-down-8` | ferrox | zeronet | 2624.0 | 20.1 | **9.0** | **0.2** | — |
| `vless-tls-grpc-down-8` | ferrox | sing-box | 8368.0 | 61.4 | 12.0 | 0.2 | — |
| `vless-tls-grpc-duplex-8` | xray-core | xray-core | 5120.0 | 69.1 | 10.0 | 0.2 | — |
| `vless-tls-grpc-duplex-8` | xray-core | xray-core-rust | 3752.0 | 114.2 | **9.0** | 0.2 | — |
| `vless-tls-grpc-duplex-8` | xray-core | zeronet | **3120.0** | **19.7** | **9.0** | 0.2 | — |
| `vless-tls-grpc-duplex-8` | xray-core | sing-box | 7880.0 | 89.0 | 12.5 | **0.2** | — |
| `vless-tls-grpc-duplex-8` | ferrox | xray-core | 4000.0 | 40.5 | 11.0 | 0.2 | — |
| `vless-tls-grpc-duplex-8` | ferrox | xray-core-rust | 3872.0 | 109.2 | **9.0** | 0.2 | — |
| `vless-tls-grpc-duplex-8` | ferrox | zeronet | **2376.0** | **22.3** | **9.0** | **0.2** | — |
| `vless-tls-grpc-duplex-8` | ferrox | sing-box | 7752.0 | 61.7 | 12.0 | 0.2 | — |
| `vless-tls-grpc-multi-down-8` | xray-core | xray-core | 4872.0 | 94.4 | **9.0** | 0.2 | — |
| `vless-tls-grpc-multi-down-8` | xray-core | ferrox copy | 3872.0 | 14.7 | 16.0 | 0.2 | — |
| `vless-tls-grpc-multi-down-8` | xray-core | ferrox splice | 3624.0 | **14.6** | 16.0 | **0.2** | — |
| `vless-tls-grpc-multi-down-8` | xray-core | xray-core-rust | 5624.0 | 22.1 | **9.0** | 0.2 | — |
| `vless-tls-grpc-multi-down-8` | xray-core | zeronet | **3496.0** | 15.2 | **9.0** | 0.2 | — |
| `vless-tls-grpc-multi-down-8` | xray-core | sing-box | 18624.0 | 95.3 | 12.0 | 0.2 | — |
| `vless-tls-grpc-multi-down-8` | ferrox | xray-core | 9368.0 | 41.5 | 10.0 | 0.2 | — |
| `vless-tls-grpc-multi-down-8` | ferrox | ferrox copy | **1872.0** | **16.6** | 16.0 | **0.2** | — |
| `vless-tls-grpc-multi-down-8` | ferrox | ferrox splice | 2496.0 | 16.8 | 16.0 | 0.2 | — |
| `vless-tls-grpc-multi-down-8` | ferrox | xray-core-rust | 4624.0 | 55.2 | **9.0** | 0.2 | — |
| `vless-tls-grpc-multi-down-8` | ferrox | zeronet | 3752.0 | 20.2 | **9.0** | 0.2 | — |
| `vless-tls-grpc-multi-down-8` | ferrox | sing-box | 15376.0 | 61.7 | 13.0 | 0.2 | — |
| `vless-tls-grpc-up-1` | xray-core | xray-core | 3504.0 | 29.5 | 10.0 | 0.2 | — |
| `vless-tls-grpc-up-1` | xray-core | xray-core-rust | **3248.0** | 123.8 | **9.0** | 0.2 | — |
| `vless-tls-grpc-up-1` | xray-core | zeronet | 4120.0 | **10.5** | **9.0** | 0.2 | — |
| `vless-tls-grpc-up-1` | xray-core | sing-box | 3504.0 | 26.9 | 12.0 | **0.2** | — |
| `vless-tls-grpc-up-1` | ferrox | xray-core | 4120.0 | 28.4 | **9.0** | 0.2 | — |
| `vless-tls-grpc-up-1` | ferrox | xray-core-rust | 3128.0 | 71.0 | **9.0** | 0.2 | — |
| `vless-tls-grpc-up-1` | ferrox | zeronet | **3120.0** | **10.6** | **9.0** | **0.2** | — |
| `vless-tls-grpc-up-1` | ferrox | sing-box | 4684.0 | 26.7 | 12.0 | 0.2 | — |
| `vless-tls-httpupgrade-down-8` | xray-core | xray-core | 4872.0 | 28.2 | 10.0 | 0.2 | — |
| `vless-tls-httpupgrade-down-8` | xray-core | ferrox copy | 3376.0 | 13.6 | 16.0 | 0.2 | — |
| `vless-tls-httpupgrade-down-8` | xray-core | ferrox splice | **3368.0** | 13.6 | 16.0 | **0.2** | — |
| `vless-tls-httpupgrade-down-8` | xray-core | xray-core-rust | 7120.0 | 17.5 | **9.0** | 0.2 | — |
| `vless-tls-httpupgrade-down-8` | xray-core | zeronet | 4880.0 | **11.6** | **9.0** | 0.2 | — |
| `vless-tls-httpupgrade-down-8` | xray-core | sing-box | 5752.0 | 28.3 | 12.0 | 0.2 | — |
| `vless-tls-httpupgrade-down-8` | ferrox | xray-core | 5624.0 | 27.0 | 10.0 | 0.2 | — |
| `vless-tls-httpupgrade-down-8` | ferrox | ferrox copy | 1248.0 | 14.8 | 16.0 | 0.2 | — |
| `vless-tls-httpupgrade-down-8` | ferrox | ferrox splice | **1120.0** | 14.9 | 16.0 | 0.2 | — |
| `vless-tls-httpupgrade-down-8` | ferrox | xray-core-rust | 4248.0 | 19.2 | **9.0** | **0.2** | — |
| `vless-tls-httpupgrade-down-8` | ferrox | zeronet | 2624.0 | **11.6** | **9.0** | 0.2 | — |
| `vless-tls-httpupgrade-down-8` | ferrox | sing-box | 3624.0 | 28.1 | 12.0 | 0.2 | — |
| `vless-tls-httpupgrade-ed-down-8` | xray-core | xray-core | 5248.0 | 28.0 | **9.0** | 0.2 | — |
| `vless-tls-httpupgrade-ed-down-8` | xray-core | ferrox copy | **3624.0** | 13.8 | 16.0 | 0.2 | — |
| `vless-tls-httpupgrade-ed-down-8` | xray-core | ferrox splice | 4000.0 | 13.9 | 16.0 | 0.2 | — |
| `vless-tls-httpupgrade-ed-down-8` | xray-core | xray-core-rust | 7376.0 | 17.5 | **9.0** | **0.2** | — |
| `vless-tls-httpupgrade-ed-down-8` | xray-core | zeronet | 5000.0 | **11.6** | **9.0** | 0.2 | — |
| `vless-tls-httpupgrade-ed-down-8` | ferrox | xray-core | 5128.0 | 27.2 | 10.0 | 0.2 | — |
| `vless-tls-httpupgrade-ed-down-8` | ferrox | ferrox copy | 1120.0 | 14.8 | 16.0 | **0.2** | — |
| `vless-tls-httpupgrade-ed-down-8` | ferrox | ferrox splice | **872.0** | 14.8 | 16.0 | 0.2 | — |
| `vless-tls-httpupgrade-ed-down-8` | ferrox | xray-core-rust | 4504.0 | 19.8 | **9.0** | 0.2 | — |
| `vless-tls-httpupgrade-ed-down-8` | ferrox | zeronet | 2256.0 | **11.7** | **9.0** | 0.2 | — |
| `vless-tls-raw-down-64` | xray-core | xray-core | 3312.0 | 40.7 | 10.0 | 0.2 | — |
| `vless-tls-raw-down-64` | xray-core | ferrox copy | 1816.0 | 32.9 | 16.0 | 0.2 | — |
| `vless-tls-raw-down-64` | xray-core | ferrox splice | **1688.0** | 33.0 | 16.0 | 0.2 | — |
| `vless-tls-raw-down-64` | xray-core | xray-core-rust | 4188.0 | **19.0** | **9.0** | **0.2** | — |
| `vless-tls-raw-down-64` | xray-core | zeronet | 3308.0 | 20.8 | **9.0** | 0.2 | — |
| `vless-tls-raw-down-64` | xray-core | sing-box | 3812.0 | 35.2 | 12.0 | 0.2 | — |
| `vless-tls-raw-down-64` | ferrox | xray-core | 4124.0 | 40.5 | 10.0 | 0.2 | — |
| `vless-tls-raw-down-64` | ferrox | ferrox copy | **1124.0** | 31.6 | 17.0 | 0.2 | — |
| `vless-tls-raw-down-64` | ferrox | ferrox splice | 1312.0 | 31.2 | 17.0 | 0.2 | — |
| `vless-tls-raw-down-64` | ferrox | xray-core-rust | 2252.0 | 27.6 | **9.0** | **0.2** | — |
| `vless-tls-raw-down-64` | ferrox | zeronet | 2252.0 | **21.5** | **9.0** | 0.2 | — |
| `vless-tls-raw-down-64` | ferrox | sing-box | 2500.0 | 36.1 | 12.0 | 0.2 | — |
| `vless-tls-raw-down-8` | xray-core | xray-core | 5504.0 | 27.8 | **9.0** | 0.2 | — |
| `vless-tls-raw-down-8` | xray-core | ferrox copy | 3624.0 | 13.9 | 16.0 | 0.2 | — |
| `vless-tls-raw-down-8` | xray-core | ferrox splice | **3376.0** | 13.8 | 16.0 | **0.2** | — |
| `vless-tls-raw-down-8` | xray-core | xray-core-rust | 7248.0 | 16.0 | **9.0** | 0.2 | — |
| `vless-tls-raw-down-8` | xray-core | zeronet | 4376.0 | **11.4** | **9.0** | 0.2 | — |
| `vless-tls-raw-down-8` | xray-core | sing-box | 5128.0 | 27.9 | 12.0 | 0.2 | — |
| `vless-tls-raw-down-8` | ferrox | xray-core | 6128.0 | 26.8 | 11.0 | 0.2 | — |
| `vless-tls-raw-down-8` | ferrox | ferrox copy | **992.0** | 14.7 | 16.0 | 0.2 | — |
| `vless-tls-raw-down-8` | ferrox | ferrox splice | 1128.0 | 14.8 | 16.0 | 0.2 | — |
| `vless-tls-raw-down-8` | ferrox | xray-core-rust | 3752.0 | 25.0 | **9.0** | 0.2 | — |
| `vless-tls-raw-down-8` | ferrox | zeronet | 2128.0 | **11.5** | **9.0** | 0.2 | — |
| `vless-tls-raw-down-8` | ferrox | sing-box | 3880.0 | 27.9 | 13.0 | **0.2** | — |
| `vless-tls-raw-duplex-16` | xray-core | xray-core | 2744.0 | 30.5 | 10.0 | 0.2 | — |
| `vless-tls-raw-duplex-16` | xray-core | ferrox copy | **1256.0** | 18.4 | 16.0 | 0.2 | — |
| `vless-tls-raw-duplex-16` | xray-core | ferrox splice | 1624.0 | 18.5 | 16.0 | 0.2 | — |
| `vless-tls-raw-duplex-16` | xray-core | xray-core-rust | 3744.0 | 78.5 | **9.0** | **0.2** | — |
| `vless-tls-raw-duplex-16` | xray-core | zeronet | 2504.0 | **13.4** | **9.0** | 0.2 | — |
| `vless-tls-raw-duplex-16` | xray-core | sing-box | 2752.0 | 30.9 | 12.0 | 0.2 | — |
| `vless-tls-raw-duplex-16` | ferrox | xray-core | 2752.0 | 29.9 | 10.0 | **0.2** | — |
| `vless-tls-raw-duplex-16` | ferrox | ferrox copy | **624.0** | 18.7 | 16.0 | 0.2 | — |
| `vless-tls-raw-duplex-16` | ferrox | ferrox splice | 880.0 | 18.6 | 16.0 | 0.2 | — |
| `vless-tls-raw-duplex-16` | ferrox | xray-core-rust | 2376.0 | 80.3 | **9.0** | 0.2 | — |
| `vless-tls-raw-duplex-16` | ferrox | zeronet | 1496.0 | **14.3** | **9.0** | 0.2 | — |
| `vless-tls-raw-duplex-16` | ferrox | sing-box | 2376.0 | 31.0 | 12.0 | 0.2 | — |
| `vless-tls-raw-duplex-8` | xray-core | xray-core | 4496.0 | 28.4 | 10.0 | 0.2 | — |
| `vless-tls-raw-duplex-8` | xray-core | ferrox copy | **1752.0** | 14.5 | 16.0 | **0.2** | — |
| `vless-tls-raw-duplex-8` | xray-core | ferrox splice | 2120.0 | 14.7 | 16.0 | 0.2 | — |
| `vless-tls-raw-duplex-8` | xray-core | xray-core-rust | 6248.0 | 51.3 | **9.0** | 0.2 | — |
| `vless-tls-raw-duplex-8` | xray-core | zeronet | 3624.0 | **11.9** | **9.0** | 0.2 | — |
| `vless-tls-raw-duplex-8` | xray-core | sing-box | 3504.0 | 28.9 | 12.0 | 0.2 | — |
| `vless-tls-raw-duplex-8` | ferrox | xray-core | 4752.0 | 27.4 | 10.0 | **0.2** | — |
| `vless-tls-raw-duplex-8` | ferrox | ferrox copy | **880.0** | 15.7 | 16.0 | 0.2 | — |
| `vless-tls-raw-duplex-8` | ferrox | ferrox splice | 1128.0 | 15.5 | 16.0 | 0.2 | — |
| `vless-tls-raw-duplex-8` | ferrox | xray-core-rust | 2752.0 | 54.0 | **9.0** | 0.2 | — |
| `vless-tls-raw-duplex-8` | ferrox | zeronet | 2376.0 | **12.1** | **9.0** | 0.2 | — |
| `vless-tls-raw-duplex-8` | ferrox | sing-box | 3624.0 | 28.7 | 12.0 | 0.2 | — |
| `vless-tls-raw-up-1` | xray-core | xray-core | 3240.0 | 25.9 | **9.0** | 0.2 | — |
| `vless-tls-raw-up-1` | xray-core | ferrox copy | **880.0** | 10.6 | 10.0 | 0.2 | — |
| `vless-tls-raw-up-1` | xray-core | ferrox splice | **880.0** | 10.6 | 10.0 | **0.2** | — |
| `vless-tls-raw-up-1` | xray-core | xray-core-rust | 3504.0 | 19.1 | **9.0** | 0.2 | — |
| `vless-tls-raw-up-1` | xray-core | zeronet | 1624.0 | **9.4** | **9.0** | 0.2 | — |
| `vless-tls-raw-up-1` | xray-core | sing-box | 2248.0 | 25.8 | 12.0 | 0.2 | — |
| `vless-tls-raw-up-1` | ferrox | xray-core | 3248.0 | 24.8 | **9.0** | 0.2 | — |
| `vless-tls-raw-up-1` | ferrox | ferrox copy | 1248.0 | 12.4 | 10.0 | 0.2 | — |
| `vless-tls-raw-up-1` | ferrox | ferrox splice | **744.0** | 12.4 | 10.0 | 0.2 | — |
| `vless-tls-raw-up-1` | ferrox | xray-core-rust | 1752.0 | 19.0 | **9.0** | **0.2** | — |
| `vless-tls-raw-up-1` | ferrox | zeronet | 1504.0 | **9.4** | **9.0** | 0.2 | — |
| `vless-tls-raw-up-1` | ferrox | sing-box | 1872.0 | 25.8 | 11.0 | 0.2 | — |
| `vless-tls-ws-down-8` | xray-core | xray-core | 6120.0 | 29.4 | **9.0** | 0.2 | — |
| `vless-tls-ws-down-8` | xray-core | ferrox copy | **3248.0** | 14.1 | 16.0 | **0.2** | — |
| `vless-tls-ws-down-8` | xray-core | ferrox splice | 3376.0 | 14.2 | 16.0 | 0.2 | — |
| `vless-tls-ws-down-8` | xray-core | xray-core-rust | 6752.0 | 19.8 | **9.0** | 0.2 | — |
| `vless-tls-ws-down-8` | xray-core | zeronet | 5000.0 | **12.7** | **9.0** | 0.2 | — |
| `vless-tls-ws-down-8` | xray-core | sing-box | 6496.0 | 29.6 | 12.0 | 0.2 | — |
| `vless-tls-ws-down-8` | ferrox | xray-core | 4376.0 | 28.0 | 11.0 | 0.2 | — |
| `vless-tls-ws-down-8` | ferrox | ferrox copy | **1000.0** | 16.5 | 16.0 | 0.2 | — |
| `vless-tls-ws-down-8` | ferrox | ferrox splice | 1120.0 | 16.6 | 16.0 | 0.2 | — |
| `vless-tls-ws-down-8` | ferrox | xray-core-rust | 3752.0 | 25.8 | **9.0** | 0.2 | — |
| `vless-tls-ws-down-8` | ferrox | zeronet | 2752.0 | **13.7** | **9.0** | 0.2 | — |
| `vless-tls-ws-down-8` | ferrox | sing-box | 2496.0 | 28.2 | 12.0 | **0.2** | — |
| `vless-tls-ws-duplex-8` | xray-core | xray-core | 5880.0 | 29.8 | **9.0** | 0.2 | — |
| `vless-tls-ws-duplex-8` | xray-core | ferrox copy | 1744.0 | **15.9** | 16.0 | 0.2 | — |
| `vless-tls-ws-duplex-8` | xray-core | ferrox splice | **1496.0** | 16.0 | 16.0 | 0.2 | — |
| `vless-tls-ws-duplex-8` | xray-core | xray-core-rust | 6120.0 | 53.4 | **9.0** | 0.2 | — |
| `vless-tls-ws-duplex-8` | xray-core | zeronet | 3496.0 | 33.1 | **9.0** | **0.2** | — |
| `vless-tls-ws-duplex-8` | xray-core | sing-box | 4256.0 | 29.6 | 12.0 | 0.2 | — |
| `vless-tls-ws-duplex-8` | ferrox | xray-core | 4624.0 | 28.5 | 10.0 | 0.2 | — |
| `vless-tls-ws-duplex-8` | ferrox | ferrox copy | 1120.0 | 18.1 | 16.0 | **0.2** | — |
| `vless-tls-ws-duplex-8` | ferrox | ferrox splice | **1000.0** | **17.9** | 16.0 | 0.2 | — |
| `vless-tls-ws-duplex-8` | ferrox | xray-core-rust | 3880.0 | 56.8 | **9.0** | 0.2 | — |
| `vless-tls-ws-duplex-8` | ferrox | zeronet | 2496.0 | 34.3 | **9.0** | 0.2 | — |
| `vless-tls-ws-duplex-8` | ferrox | sing-box | 2752.0 | 29.4 | 12.0 | 0.2 | — |
| `vless-tls-ws-ed-down-8` | xray-core | xray-core | 6872.0 | 29.5 | 10.0 | 0.2 | — |
| `vless-tls-ws-ed-down-8` | xray-core | ferrox copy | 3368.0 | 14.1 | 16.0 | 0.2 | — |
| `vless-tls-ws-ed-down-8` | xray-core | ferrox splice | **3000.0** | 14.1 | 16.0 | 0.2 | — |
| `vless-tls-ws-ed-down-8` | xray-core | xray-core-rust | 6624.0 | 18.7 | **9.0** | **0.2** | — |
| `vless-tls-ws-ed-down-8` | xray-core | zeronet | 4752.0 | **12.7** | **9.0** | 0.2 | — |
| `vless-tls-ws-ed-down-8` | xray-core | sing-box | 6128.0 | 29.8 | 12.0 | 0.2 | — |
| `vless-tls-ws-ed-down-8` | ferrox | xray-core | 4624.0 | 27.8 | 11.0 | **0.2** | — |
| `vless-tls-ws-ed-down-8` | ferrox | ferrox copy | **880.0** | 16.7 | 16.0 | 0.2 | — |
| `vless-tls-ws-ed-down-8` | ferrox | ferrox splice | 1000.0 | 16.5 | 16.0 | 0.2 | — |
| `vless-tls-ws-ed-down-8` | ferrox | xray-core-rust | 3760.0 | 24.2 | **9.0** | 0.2 | — |
| `vless-tls-ws-ed-down-8` | ferrox | zeronet | 2872.0 | **13.7** | **9.0** | 0.2 | — |
| `vless-tls-ws-ed-down-8` | ferrox | sing-box | 2752.0 | 28.1 | 12.0 | 0.2 | — |
| `vless-tls-ws-up-1` | xray-core | xray-core | 3616.0 | 26.6 | **9.0** | 0.2 | — |
| `vless-tls-ws-up-1` | xray-core | ferrox copy | **872.0** | **10.8** | **9.0** | 0.2 | — |
| `vless-tls-ws-up-1` | xray-core | ferrox splice | 1128.0 | 10.9 | **9.0** | 0.2 | — |
| `vless-tls-ws-up-1` | xray-core | xray-core-rust | 4000.0 | 20.5 | **9.0** | **0.2** | — |
| `vless-tls-ws-up-1` | xray-core | zeronet | 2000.0 | 12.2 | **9.0** | 0.2 | — |
| `vless-tls-ws-up-1` | xray-core | sing-box | 1504.0 | 25.9 | 11.0 | 0.2 | — |
| `vless-tls-ws-up-1` | ferrox | xray-core | 3000.0 | 25.7 | **9.0** | **0.2** | — |
| `vless-tls-ws-up-1` | ferrox | ferrox copy | **632.0** | 12.7 | **9.0** | 0.2 | — |
| `vless-tls-ws-up-1` | ferrox | ferrox splice | **632.0** | 12.7 | **9.0** | 0.2 | — |
| `vless-tls-ws-up-1` | ferrox | xray-core-rust | 1752.0 | 20.5 | **9.0** | 0.2 | — |
| `vless-tls-ws-up-1` | ferrox | zeronet | 1248.0 | **12.2** | **9.0** | 0.2 | — |
| `vless-tls-ws-up-1` | ferrox | sing-box | 1128.0 | 25.9 | 12.0 | 0.2 | — |
| `vless-tls-xhttp-h1-down-8` | xray-core | xray-core | **3992.0** | 29.8 | **9.0** | 0.2 | — |
| `vless-tls-xhttp-h1-down-8` | xray-core | ferrox copy | 5128.0 | 14.2 | 24.0 | 0.2 | — |
| `vless-tls-xhttp-h1-down-8` | xray-core | ferrox splice | 5248.0 | 14.0 | 24.0 | 0.2 | — |
| `vless-tls-xhttp-h1-down-8` | xray-core | xray-core-rust | 9128.0 | 17.5 | **9.0** | **0.2** | — |
| `vless-tls-xhttp-h1-down-8` | xray-core | zeronet | 7376.0 | **13.7** | **9.0** | 0.2 | — |
| `vless-tls-xhttp-h1-down-8` | ferrox | xray-core | 4128.0 | 28.8 | **9.0** | 0.2 | — |
| `vless-tls-xhttp-h1-down-8` | ferrox | ferrox copy | 1000.0 | 16.1 | 24.0 | 0.2 | — |
| `vless-tls-xhttp-h1-down-8` | ferrox | ferrox splice | **752.0** | 15.9 | 24.0 | **0.2** | — |
| `vless-tls-xhttp-h1-down-8` | ferrox | xray-core-rust | 2504.0 | 20.7 | **9.0** | 0.2 | — |
| `vless-tls-xhttp-h1-down-8` | ferrox | zeronet | 1872.0 | **14.1** | **9.0** | 0.2 | — |
| `vless-tls-xhttp-h2-down-8` | xray-core | xray-core | 5256.0 | 30.8 | **9.0** | 0.2 | — |
| `vless-tls-xhttp-h2-down-8` | xray-core | ferrox copy | 6000.0 | 14.6 | 32.0 | 0.2 | — |
| `vless-tls-xhttp-h2-down-8` | xray-core | ferrox splice | **4624.0** | 14.8 | 32.0 | 0.2 | — |
| `vless-tls-xhttp-h2-down-8` | xray-core | xray-core-rust | 5752.0 | 18.2 | **9.0** | **0.2** | — |
| `vless-tls-xhttp-h2-down-8` | xray-core | zeronet | 5872.0 | **13.7** | **9.0** | 0.2 | — |
| `vless-tls-xhttp-h2-down-8` | ferrox | xray-core | 7872.0 | 73.0 | 10.0 | **0.2** | — |
| `vless-tls-xhttp-h2-down-8` | ferrox | ferrox copy | **1376.0** | 16.7 | 32.0 | 0.2 | — |
| `vless-tls-xhttp-h2-down-8` | ferrox | ferrox splice | 1624.0 | **16.7** | 32.0 | 0.2 | — |
| `vless-tls-xhttp-h2-down-8` | ferrox | xray-core-rust | 2376.0 | 42.0 | **9.0** | 0.2 | — |
| `vless-tls-xhttp-h2-down-8` | ferrox | zeronet | 2368.0 | 18.4 | **9.0** | 0.2 | — |
| `vless-tls-xhttp-h2-streamone-mux-down-8` | xray-core | xray-core | 8368.0 | 30.6 | **9.0** | 0.2 | — |
| `vless-tls-xhttp-h2-streamone-mux-down-8` | xray-core | ferrox copy | 8376.0 | 14.4 | 24.0 | **0.2** | — |
| `vless-tls-xhttp-h2-streamone-mux-down-8` | xray-core | ferrox splice | 9248.0 | 14.2 | 24.0 | 0.2 | — |
| `vless-tls-xhttp-h2-streamone-mux-down-8` | xray-core | xray-core-rust | 10376.0 | 18.6 | **9.0** | 0.2 | — |
| `vless-tls-xhttp-h2-streamone-mux-down-8` | xray-core | zeronet | **8000.0** | **13.5** | **9.0** | 0.2 | — |
| `vless-tls-xhttp-h2-streamone-mux-down-8` | ferrox | xray-core | 9616.0 | 36.3 | 10.0 | 0.2 | — |
| `vless-tls-xhttp-h2-streamone-mux-down-8` | ferrox | ferrox copy | 2744.0 | 16.4 | 24.0 | **0.2** | — |
| `vless-tls-xhttp-h2-streamone-mux-down-8` | ferrox | ferrox splice | 3872.0 | **16.3** | 24.0 | 0.2 | — |
| `vless-tls-xhttp-h2-streamone-mux-down-8` | ferrox | xray-core-rust | 4000.0 | 43.8 | **9.0** | 0.2 | — |
| `vless-tls-xhttp-h2-streamone-mux-down-8` | ferrox | zeronet | **2248.0** | 16.4 | **9.0** | 0.2 | — |
| `vless-tls-xhttp-h2-streamone-mux-duplex-8` | xray-core | xray-core | 2624.0 | 39.4 | **9.0** | 0.2 | — |
| `vless-tls-xhttp-h2-streamone-mux-duplex-8` | xray-core | ferrox copy | **1624.0** | **15.4** | 23.0 | 0.2 | — |
| `vless-tls-xhttp-h2-streamone-mux-duplex-8` | xray-core | ferrox splice | 1872.0 | 15.7 | 23.0 | **0.2** | — |
| `vless-tls-xhttp-h2-streamone-mux-duplex-8` | xray-core | xray-core-rust | 3744.0 | 62.0 | **9.0** | 0.2 | — |
| `vless-tls-xhttp-h2-streamone-mux-duplex-8` | xray-core | zeronet | 2504.0 | 19.7 | **9.0** | 0.2 | — |
| `vless-tls-xhttp-h2-streamone-mux-duplex-8` | ferrox | xray-core | 4128.0 | 57.8 | 10.0 | 0.2 | — |
| `vless-tls-xhttp-h2-streamone-mux-duplex-8` | ferrox | ferrox copy | 872.0 | 17.7 | 23.0 | 0.2 | — |
| `vless-tls-xhttp-h2-streamone-mux-duplex-8` | ferrox | ferrox splice | **624.0** | **17.6** | 23.0 | 0.2 | — |
| `vless-tls-xhttp-h2-streamone-mux-duplex-8` | ferrox | xray-core-rust | 3248.0 | 83.5 | **9.0** | 0.2 | — |
| `vless-tls-xhttp-h2-streamone-mux-duplex-8` | ferrox | zeronet | 1376.0 | 23.6 | **9.0** | **0.2** | — |
| `vless-tls-xhttp-h2-streamone-mux-up-1` | xray-core | xray-core | 2248.0 | 27.7 | **9.0** | 0.2 | — |
| `vless-tls-xhttp-h2-streamone-mux-up-1` | xray-core | ferrox copy | **1872.0** | 11.1 | 10.0 | 0.2 | — |
| `vless-tls-xhttp-h2-streamone-mux-up-1` | xray-core | ferrox splice | 2128.0 | 11.1 | 10.0 | 0.2 | — |
| `vless-tls-xhttp-h2-streamone-mux-up-1` | xray-core | xray-core-rust | 3376.0 | 22.9 | **9.0** | **0.2** | — |
| `vless-tls-xhttp-h2-streamone-mux-up-1` | xray-core | zeronet | 3376.0 | **11.0** | **9.0** | 0.2 | — |
| `vless-tls-xhttp-h2-streamone-mux-up-1` | ferrox | xray-core | 4248.0 | 26.2 | **9.0** | 0.2 | — |
| `vless-tls-xhttp-h2-streamone-mux-up-1` | ferrox | ferrox copy | **752.0** | 13.0 | 10.0 | 0.2 | — |
| `vless-tls-xhttp-h2-streamone-mux-up-1` | ferrox | ferrox splice | **752.0** | 13.0 | 10.0 | **0.2** | — |
| `vless-tls-xhttp-h2-streamone-mux-up-1` | ferrox | xray-core-rust | 4624.0 | 27.6 | **9.0** | 0.2 | — |
| `vless-tls-xhttp-h2-streamone-mux-up-1` | ferrox | zeronet | 1496.0 | **11.4** | **9.0** | 0.2 | — |
| `vless-tls-xhttp-h3-down-8` | xray-core | xray-core | **12504.0** | 33.9 | 10.0 | **0.2** | — |
| `vless-tls-xhttp-h3-down-8` | xray-core | ferrox copy | 27000.0 | 58.4 | 36.0 | 0.2 | — |
| `vless-tls-xhttp-h3-down-8` | xray-core | ferrox splice | 26496.0 | 58.7 | 36.0 | 0.2 | — |
| `vless-tls-xhttp-h3-down-8` | xray-core | xray-core-rust | 27248.0 | **25.2** | **8.0** | 0.2 | — |
| `vless-tls-xhttp-h3-down-8` | ferrox | xray-core | **10128.0** | 34.8 | 10.0 | 0.2 | — |
| `vless-tls-xhttp-h3-down-8` | ferrox | ferrox copy | 24256.0 | 59.7 | 36.0 | **0.2** | — |
| `vless-tls-xhttp-h3-down-8` | ferrox | ferrox splice | 20872.0 | 59.1 | 36.0 | 0.2 | — |
| `vless-tls-xhttp-h3-down-8` | ferrox | xray-core-rust | 26120.0 | **24.9** | **8.0** | 0.2 | — |
| `vless-vision-reality-bulk-down-1` | xray-core | xray-core | 2128.0 | 25.4 | **9.0** | 0.2 | — |
| `vless-vision-reality-bulk-down-1` | xray-core | ferrox copy | 1120.0 | 10.7 | 10.0 | 0.2 | — |
| `vless-vision-reality-bulk-down-1` | xray-core | ferrox splice | **1000.0** | 10.7 | 10.0 | **0.2** | — |
| `vless-vision-reality-bulk-down-1` | xray-core | xray-core-rust | 1872.0 | 16.2 | **9.0** | 0.2 | — |
| `vless-vision-reality-bulk-down-1` | xray-core | zeronet | 4504.0 | **8.5** | **9.0** | 0.2 | — |
| `vless-vision-reality-bulk-down-1` | xray-core | sing-box | 1880.0 | 27.0 | 12.0 | 0.2 | — |
| `vless-vision-reality-bulk-down-1` | ferrox | xray-core | 1632.0 | 23.4 | **9.0** | 0.2 | — |
| `vless-vision-reality-bulk-down-1` | ferrox | ferrox copy | **504.0** | 12.4 | 10.0 | **0.2** | — |
| `vless-vision-reality-bulk-down-1` | ferrox | ferrox splice | **504.0** | 12.4 | 10.0 | 0.2 | — |
| `vless-vision-reality-bulk-down-1` | ferrox | xray-core-rust | 1496.0 | 15.6 | **9.0** | 0.2 | — |
| `vless-vision-reality-bulk-down-1` | ferrox | zeronet | 3376.0 | **8.7** | **9.0** | 0.2 | — |
| `vless-vision-reality-bulk-down-1` | ferrox | sing-box | 1240.0 | 26.5 | 12.0 | 0.2 | — |
| `vless-vision-reality-edge-down-8` | ferrox | xray-core | 2496.0 | 25.0 | 10.0 | 0.2 | — |
| `vless-vision-reality-edge-down-8` | ferrox | ferrox copy | 872.0 | 15.0 | 16.0 | 0.2 | — |
| `vless-vision-reality-edge-down-8` | ferrox | ferrox splice | **624.0** | 15.0 | 16.0 | **0.2** | — |
| `vless-vision-reality-edge-down-8` | ferrox | xray-core-rust | 1872.0 | 20.0 | **9.0** | 0.2 | — |
| `vless-vision-reality-edge-down-8` | ferrox | zeronet | 4128.0 | **10.7** | **9.0** | 0.2 | — |
| `vless-vision-reality-edge-down-8` | ferrox | sing-box | 2000.0 | 28.4 | 12.0 | 0.2 | — |
| `vless-vision-reality-firefox-down-8` | xray-core | xray-core | 2624.0 | 27.4 | **9.0** | 0.2 | — |
| `vless-vision-reality-firefox-down-8` | xray-core | ferrox copy | 1744.0 | 14.2 | 16.0 | 0.2 | — |
| `vless-vision-reality-firefox-down-8` | xray-core | ferrox splice | **1624.0** | 14.5 | 16.0 | 0.2 | — |
| `vless-vision-reality-firefox-down-8` | xray-core | xray-core-rust | 3120.0 | 17.4 | **9.0** | **0.2** | — |
| `vless-vision-reality-firefox-down-8` | xray-core | zeronet | 4248.0 | **10.3** | **9.0** | 0.2 | — |
| `vless-vision-reality-firefox-down-8` | ferrox | xray-core | 2496.0 | 25.4 | 10.0 | 0.2 | — |
| `vless-vision-reality-firefox-down-8` | ferrox | ferrox copy | **504.0** | 15.6 | 16.0 | **0.2** | — |
| `vless-vision-reality-firefox-down-8` | ferrox | ferrox splice | **504.0** | 15.5 | 16.0 | 0.2 | — |
| `vless-vision-reality-firefox-down-8` | ferrox | xray-core-rust | 1752.0 | 20.8 | **9.0** | 0.2 | — |
| `vless-vision-reality-firefox-down-8` | ferrox | zeronet | 4624.0 | **10.8** | **9.0** | 0.2 | — |
| `vless-vision-reality-firefox-down-8` | ferrox | sing-box | 2000.0 | 28.3 | 12.0 | 0.2 | — |
| `vless-vision-reality-ios-down-8` | ferrox | xray-core | 5872.0 | 25.0 | 11.0 | 0.2 | — |
| `vless-vision-reality-ios-down-8` | ferrox | ferrox copy | 1128.0 | 15.0 | 16.0 | **0.2** | — |
| `vless-vision-reality-ios-down-8` | ferrox | ferrox splice | **1000.0** | 15.2 | 16.0 | 0.2 | — |
| `vless-vision-reality-ios-down-8` | ferrox | xray-core-rust | 4632.0 | 20.0 | **9.0** | 0.2 | — |
| `vless-vision-reality-ios-down-8` | ferrox | zeronet | 8120.0 | **10.8** | **9.0** | 0.2 | — |
| `vless-vision-reality-ios-down-8` | ferrox | sing-box | 3880.0 | 28.2 | 12.0 | 0.2 | — |
| `vless-vision-reality-random-down-8` | ferrox | xray-core | 5624.0 | 25.3 | 11.0 | 0.2 | — |
| `vless-vision-reality-random-down-8` | ferrox | ferrox copy | **1128.0** | 15.2 | 16.0 | 0.2 | — |
| `vless-vision-reality-random-down-8` | ferrox | ferrox splice | 1504.0 | **14.9** | 16.0 | **0.2** | — |
| `vless-vision-reality-random-down-8` | ferrox | xray-core-rust | 5000.0 | 20.3 | **9.0** | 0.2 | — |
| `vless-vision-reality-random-down-8` | ferrox | sing-box | 4248.0 | 28.6 | 13.0 | 0.2 | — |
| `vless-vision-reality-randomized-down-8` | xray-core | xray-core | 5000.0 | 27.3 | 10.0 | 0.2 | — |
| `vless-vision-reality-randomized-down-8` | xray-core | ferrox copy | 4188.0 | 14.2 | 16.0 | 0.2 | — |
| `vless-vision-reality-randomized-down-8` | xray-core | ferrox splice | **3812.0** | **14.2** | 16.0 | **0.2** | — |
| `vless-vision-reality-randomized-down-8` | xray-core | xray-core-rust | 7376.0 | 17.3 | **9.0** | 0.2 | — |
| `vless-vision-reality-randomized-down-8` | xray-core | sing-box | 6624.0 | 28.7 | 12.0 | 0.2 | — |
| `vless-vision-reality-randomized-down-8` | ferrox | xray-core | 6000.0 | 25.4 | 11.0 | 0.2 | — |
| `vless-vision-reality-randomized-down-8` | ferrox | ferrox copy | 1248.0 | 15.4 | 16.0 | 0.2 | — |
| `vless-vision-reality-randomized-down-8` | ferrox | ferrox splice | **1128.0** | **15.3** | 16.0 | **0.2** | — |
| `vless-vision-reality-randomized-down-8` | ferrox | xray-core-rust | 5000.0 | 20.4 | **9.0** | 0.2 | — |
| `vless-vision-reality-randomized-down-8` | ferrox | sing-box | 4504.0 | 28.2 | 13.0 | 0.2 | — |
| `vless-vision-reality-raw-down-8` | xray-core | xray-core | 5120.0 | 27.5 | 10.0 | 0.2 | — |
| `vless-vision-reality-raw-down-8` | xray-core | ferrox copy | 4120.0 | 13.9 | 16.0 | **0.2** | — |
| `vless-vision-reality-raw-down-8` | xray-core | ferrox splice | **3368.0** | 14.0 | 16.0 | 0.2 | — |
| `vless-vision-reality-raw-down-8` | xray-core | xray-core-rust | 7496.0 | 17.1 | **9.0** | 0.2 | — |
| `vless-vision-reality-raw-down-8` | xray-core | zeronet | 8752.0 | **10.1** | **9.0** | 0.2 | — |
| `vless-vision-reality-raw-down-8` | xray-core | sing-box | 5112.0 | 28.7 | 12.0 | 0.2 | — |
| `vless-vision-reality-raw-down-8` | ferrox | xray-core | 5752.0 | 25.5 | 11.0 | 0.2 | — |
| `vless-vision-reality-raw-down-8` | ferrox | ferrox copy | **1128.0** | 15.0 | 16.0 | 0.2 | — |
| `vless-vision-reality-raw-down-8` | ferrox | ferrox splice | 1248.0 | 15.1 | 16.0 | 0.2 | — |
| `vless-vision-reality-raw-down-8` | ferrox | xray-core-rust | 5128.0 | 20.4 | **9.0** | 0.2 | — |
| `vless-vision-reality-raw-down-8` | ferrox | zeronet | 8128.0 | **10.8** | **9.0** | 0.2 | — |
| `vless-vision-reality-raw-down-8` | ferrox | sing-box | 4000.0 | 28.4 | 13.0 | **0.2** | — |
| `vless-vision-reality-safari-down-8` | xray-core | xray-core | 2376.0 | 27.4 | **9.0** | 0.2 | — |
| `vless-vision-reality-safari-down-8` | xray-core | ferrox copy | **1872.0** | 14.0 | 16.0 | **0.2** | — |
| `vless-vision-reality-safari-down-8` | xray-core | ferrox splice | 2000.0 | 14.0 | 16.0 | 0.2 | — |
| `vless-vision-reality-safari-down-8` | xray-core | xray-core-rust | 3624.0 | 17.0 | **9.0** | 0.2 | — |
| `vless-vision-reality-safari-down-8` | xray-core | zeronet | 4496.0 | **10.3** | **9.0** | 0.2 | — |
| `vless-vision-reality-safari-down-8` | ferrox | xray-core | 2624.0 | 25.3 | 10.0 | **0.2** | — |
| `vless-vision-reality-safari-down-8` | ferrox | ferrox copy | **504.0** | 15.0 | 16.0 | 0.2 | — |
| `vless-vision-reality-safari-down-8` | ferrox | ferrox splice | 624.0 | 15.1 | 16.0 | 0.2 | — |
| `vless-vision-reality-safari-down-8` | ferrox | xray-core-rust | 1752.0 | 20.7 | **9.0** | 0.2 | — |
| `vless-vision-reality-safari-down-8` | ferrox | zeronet | 4248.0 | **10.8** | **9.0** | 0.2 | — |
| `vless-vision-reality-safari-down-8` | ferrox | sing-box | 1880.0 | 28.2 | 12.0 | 0.2 | — |
| `vless-vision-reality-udp-8` | xray-core | xray-core | 55050.2 | 26.8 | **10.0** | 0.2 | 344.0 |
| `vless-vision-reality-udp-8` | xray-core | ferrox copy | **6553.6** | **12.9** | 23.0 | **0.2** | **265.5** |
| `vless-vision-reality-udp-8` | xray-core | ferrox splice | 54176.4 | 13.0 | 23.0 | 0.2 | 266.0 |
| `vless-vision-reality-udp-8` | xray-core | sing-box | 54176.4 | 27.8 | 12.0 | 0.2 | 358.0 |
| `vless-vision-reality-udp-8` | ferrox | xray-core | **27088.2** | 25.4 | **9.0** | 0.2 | 308.0 |
| `vless-vision-reality-udp-8` | ferrox | ferrox copy | 55050.2 | **15.1** | 23.0 | 0.2 | 107.0 |
| `vless-vision-reality-udp-8` | ferrox | ferrox splice | 34078.7 | 15.1 | 23.0 | 0.2 | **105.5** |
| `vless-vision-reality-udp-8` | ferrox | sing-box | 55050.2 | 27.7 | 12.0 | **0.2** | 288.0 |
| `vless-vision-tls-raw-down-8` | xray-core | xray-core | 5248.0 | 27.8 | 10.0 | 0.2 | — |
| `vless-vision-tls-raw-down-8` | xray-core | ferrox copy | 3624.0 | 14.0 | 16.0 | **0.2** | — |
| `vless-vision-tls-raw-down-8` | xray-core | ferrox splice | **3504.0** | 14.0 | 16.0 | 0.2 | — |
| `vless-vision-tls-raw-down-8` | xray-core | xray-core-rust | 6880.0 | 16.3 | **9.0** | 0.2 | — |
| `vless-vision-tls-raw-down-8` | xray-core | zeronet | 4880.0 | **11.4** | **9.0** | 0.2 | — |
| `vless-vision-tls-raw-down-8` | xray-core | sing-box | 4872.0 | 28.2 | 12.0 | 0.2 | — |
| `vless-vision-tls-raw-down-8` | ferrox | xray-core | 5624.0 | 26.9 | 11.0 | 0.2 | — |
| `vless-vision-tls-raw-down-8` | ferrox | ferrox copy | 1248.0 | 14.9 | 16.0 | **0.2** | — |
| `vless-vision-tls-raw-down-8` | ferrox | ferrox splice | **1000.0** | 15.0 | 16.0 | 0.2 | — |
| `vless-vision-tls-raw-down-8` | ferrox | xray-core-rust | 4624.0 | 20.5 | **9.0** | 0.2 | — |
| `vless-vision-tls-raw-down-8` | ferrox | zeronet | 2376.0 | **11.7** | **9.0** | 0.2 | — |
| `vless-vision-tls-raw-down-8` | ferrox | sing-box | 4128.0 | 28.3 | 13.0 | 0.2 | — |
| `vless-vision-tls-raw-duplex-8` | xray-core | xray-core | 3000.0 | 28.5 | **9.0** | 0.2 | — |
| `vless-vision-tls-raw-duplex-8` | xray-core | ferrox copy | **1248.0** | 14.7 | 16.0 | **0.2** | — |
| `vless-vision-tls-raw-duplex-8` | xray-core | ferrox splice | 1256.0 | 14.7 | 16.0 | 0.2 | — |
| `vless-vision-tls-raw-duplex-8` | xray-core | xray-core-rust | 6880.0 | 52.5 | **9.0** | 0.2 | — |
| `vless-vision-tls-raw-duplex-8` | xray-core | zeronet | 2872.0 | **13.0** | **9.0** | 0.2 | — |
| `vless-vision-tls-raw-duplex-8` | xray-core | sing-box | 2872.0 | 29.3 | 12.0 | 0.2 | — |
| `vless-vision-tls-raw-duplex-8` | ferrox | xray-core | 3000.0 | 27.8 | 10.0 | 0.2 | — |
| `vless-vision-tls-raw-duplex-8` | ferrox | ferrox copy | **752.0** | 16.5 | 16.0 | 0.2 | — |
| `vless-vision-tls-raw-duplex-8` | ferrox | ferrox splice | 872.0 | 16.3 | 16.0 | 0.2 | — |
| `vless-vision-tls-raw-duplex-8` | ferrox | xray-core-rust | 4376.0 | 53.8 | **9.0** | 0.2 | — |
| `vless-vision-tls-raw-duplex-8` | ferrox | zeronet | 1632.0 | **13.0** | **9.0** | 0.2 | — |
| `vless-vision-tls-raw-duplex-8` | ferrox | sing-box | 2128.0 | 29.4 | 12.0 | **0.2** | — |
| `vless-vision-tls-raw-up-1` | xray-core | xray-core | 1120.0 | 25.8 | **9.0** | 0.2 | — |
| `vless-vision-tls-raw-up-1` | xray-core | ferrox copy | **376.0** | 10.6 | 10.0 | **0.2** | — |
| `vless-vision-tls-raw-up-1` | xray-core | ferrox splice | **376.0** | 10.6 | 10.0 | 0.2 | — |
| `vless-vision-tls-raw-up-1` | xray-core | xray-core-rust | 5008.0 | 19.6 | **9.0** | 0.2 | — |
| `vless-vision-tls-raw-up-1` | xray-core | zeronet | 880.0 | **9.5** | **9.0** | 0.2 | — |
| `vless-vision-tls-raw-up-1` | xray-core | sing-box | 752.0 | 25.9 | 12.0 | 0.2 | — |
| `vless-vision-tls-raw-up-1` | ferrox | xray-core | 872.0 | 24.9 | **9.0** | 0.2 | — |
| `vless-vision-tls-raw-up-1` | ferrox | ferrox copy | **376.0** | 12.4 | 10.0 | 0.2 | — |
| `vless-vision-tls-raw-up-1` | ferrox | ferrox splice | **376.0** | 12.5 | 10.0 | **0.2** | — |
| `vless-vision-tls-raw-up-1` | ferrox | xray-core-rust | 5008.0 | 20.8 | **9.0** | 0.2 | — |
| `vless-vision-tls-raw-up-1` | ferrox | zeronet | 752.0 | **9.5** | **9.0** | 0.2 | — |
| `vless-vision-tls-raw-up-1` | ferrox | sing-box | 752.0 | 25.8 | 12.0 | 0.2 | — |
| `vless-ws-down-16` | xray-core | xray-core | 5128.0 | 25.8 | **9.0** | 0.2 | — |
| `vless-ws-down-16` | xray-core | ferrox copy | 1248.0 | 12.9 | 16.0 | 0.2 | — |
| `vless-ws-down-16` | xray-core | ferrox splice | **1128.0** | 12.9 | 16.0 | **0.2** | — |
| `vless-ws-down-16` | xray-core | xray-core-rust | 3752.0 | 18.3 | **9.0** | 0.2 | — |
| `vless-ws-down-16` | xray-core | zeronet | 1872.0 | **11.7** | **9.0** | 0.2 | — |
| `vless-ws-down-16` | xray-core | sing-box | 3624.0 | 27.3 | 12.0 | 0.2 | — |
| `vless-ws-down-16` | ferrox | xray-core | 3632.0 | 24.5 | 10.0 | 0.2 | — |
| `vless-ws-down-16` | ferrox | ferrox copy | 504.0 | **13.5** | 16.0 | 0.2 | — |
| `vless-ws-down-16` | ferrox | ferrox splice | **376.0** | 13.5 | 18.0 | 0.2 | — |
| `vless-ws-down-16` | ferrox | xray-core-rust | 2512.0 | 21.5 | **9.0** | **0.2** | — |
| `vless-ws-down-16` | ferrox | zeronet | 872.0 | 13.8 | **9.0** | 0.2 | — |
| `vless-ws-down-16` | ferrox | sing-box | 1376.0 | 27.4 | 12.0 | 0.2 | — |
| `vless-ws-down-8` | xray-core | xray-core | 7496.0 | 25.0 | 10.0 | 0.2 | — |
| `vless-ws-down-8` | xray-core | ferrox copy | 1624.0 | 11.5 | 16.0 | 0.2 | — |
| `vless-ws-down-8` | xray-core | ferrox splice | **1256.0** | 11.5 | 16.0 | **0.2** | — |
| `vless-ws-down-8` | xray-core | xray-core-rust | 4752.0 | 17.0 | **9.0** | 0.2 | — |
| `vless-ws-down-8` | xray-core | zeronet | 2504.0 | **10.5** | **9.0** | 0.2 | — |
| `vless-ws-down-8` | xray-core | sing-box | 4872.0 | 27.3 | 12.0 | 0.2 | — |
| `vless-ws-down-8` | ferrox | xray-core | 4624.0 | 23.8 | 10.0 | 0.2 | — |
| `vless-ws-down-8` | ferrox | ferrox copy | **752.0** | 11.9 | 16.0 | 0.2 | — |
| `vless-ws-down-8` | ferrox | ferrox splice | **752.0** | 11.9 | 16.0 | 0.2 | — |
| `vless-ws-down-8` | ferrox | xray-core-rust | 2744.0 | 18.7 | **9.0** | 0.2 | — |
| `vless-ws-down-8` | ferrox | zeronet | 1880.0 | **11.6** | **9.0** | **0.2** | — |
| `vless-ws-down-8` | ferrox | sing-box | 1872.0 | 26.3 | 12.0 | 0.2 | — |
| `vless-ws-ed-down-8` | xray-core | xray-core | 5880.0 | 25.2 | 10.0 | 0.2 | — |
| `vless-ws-ed-down-8` | xray-core | ferrox copy | **872.0** | 11.5 | 16.0 | 0.2 | — |
| `vless-ws-ed-down-8` | xray-core | ferrox splice | **872.0** | 11.3 | 16.0 | 0.2 | — |
| `vless-ws-ed-down-8` | xray-core | xray-core-rust | 3624.0 | 16.5 | **9.0** | **0.2** | — |
| `vless-ws-ed-down-8` | xray-core | zeronet | 2120.0 | **10.4** | **9.0** | 0.2 | — |
| `vless-ws-ed-down-8` | xray-core | sing-box | 3872.0 | 27.2 | 12.0 | 0.2 | — |
| `vless-ws-ed-down-8` | ferrox | xray-core | 4248.0 | 23.9 | 10.0 | 0.2 | — |
| `vless-ws-ed-down-8` | ferrox | ferrox copy | **624.0** | 12.0 | 16.0 | 0.2 | — |
| `vless-ws-ed-down-8` | ferrox | ferrox splice | **624.0** | 12.1 | 16.0 | 0.2 | — |
| `vless-ws-ed-down-8` | ferrox | xray-core-rust | 1744.0 | 18.0 | **9.0** | 0.2 | — |
| `vless-ws-ed-down-8` | ferrox | zeronet | 1624.0 | **11.3** | **9.0** | 0.2 | — |
| `vless-ws-ed-down-8` | ferrox | sing-box | 1120.0 | 26.4 | 12.0 | **0.2** | — |
| `vless-xhttp-down-8` | xray-core | xray-core | **5000.0** | 25.0 | 10.0 | **0.2** | — |
| `vless-xhttp-down-8` | xray-core | ferrox copy | 5624.0 | **11.5** | 24.0 | 0.2 | — |
| `vless-xhttp-down-8` | xray-core | ferrox splice | 5872.0 | 11.8 | 24.0 | 0.2 | — |
| `vless-xhttp-down-8` | xray-core | xray-core-rust | 8880.0 | 19.5 | **9.0** | 0.2 | — |
| `vless-xhttp-down-8` | xray-core | zeronet | 5744.0 | 11.7 | **9.0** | 0.2 | — |
| `vless-xhttp-down-8` | ferrox | xray-core | 4744.0 | 24.4 | 10.0 | **0.2** | — |
| `vless-xhttp-down-8` | ferrox | ferrox copy | **504.0** | 12.0 | 16.0 | 0.2 | — |
| `vless-xhttp-down-8` | ferrox | ferrox splice | 992.0 | 12.1 | 17.0 | 0.2 | — |
| `vless-xhttp-down-8` | ferrox | xray-core-rust | 2496.0 | 46.6 | **9.0** | 0.2 | — |
| `vless-xhttp-down-8` | ferrox | zeronet | 1000.0 | **11.9** | **9.0** | 0.2 | — |
| `vless-xhttp-duplex-8` | xray-core | xray-core | 3000.0 | 73.8 | 10.0 | 0.2 | — |
| `vless-xhttp-duplex-8` | xray-core | ferrox copy | **1000.0** | 28.6 | 24.0 | 0.2 | — |
| `vless-xhttp-duplex-8` | xray-core | ferrox splice | 1376.0 | 29.0 | 24.0 | 0.2 | — |
| `vless-xhttp-duplex-8` | xray-core | xray-core-rust | 3872.0 | 115.3 | **9.0** | 0.2 | — |
| `vless-xhttp-duplex-8` | xray-core | zeronet | 3128.0 | **20.6** | **9.0** | **0.2** | — |
| `vless-xhttp-duplex-8` | ferrox | xray-core | 1692.0 | 72.3 | 10.0 | 0.2 | — |
| `vless-xhttp-duplex-8` | ferrox | ferrox copy | 752.0 | 28.4 | 23.0 | **0.2** | — |
| `vless-xhttp-duplex-8` | ferrox | ferrox splice | 752.0 | 28.4 | 23.0 | 0.2 | — |
| `vless-xhttp-duplex-8` | ferrox | xray-core-rust | 3504.0 | 131.8 | **9.0** | 0.2 | — |
| `vless-xhttp-duplex-8` | ferrox | zeronet | **496.0** | **20.8** | **9.0** | 0.2 | — |
| `vless-xhttp-packets-down-8` | xray-core | xray-core | **4992.0** | 25.1 | 10.0 | 0.2 | — |
| `vless-xhttp-packets-down-8` | xray-core | ferrox copy | 6248.0 | 11.8 | 24.0 | 0.2 | — |
| `vless-xhttp-packets-down-8` | xray-core | ferrox splice | 6632.0 | **11.6** | 24.0 | **0.2** | — |
| `vless-xhttp-packets-down-8` | xray-core | xray-core-rust | 10376.0 | 19.6 | **9.0** | 0.2 | — |
| `vless-xhttp-packets-down-8` | xray-core | zeronet | 7376.0 | 11.7 | **9.0** | 0.2 | — |
| `vless-xhttp-packets-down-8` | ferrox | xray-core | 5248.0 | 24.5 | 10.0 | 0.2 | — |
| `vless-xhttp-packets-down-8` | ferrox | ferrox copy | 872.0 | 11.9 | 21.0 | 0.2 | — |
| `vless-xhttp-packets-down-8` | ferrox | ferrox splice | **632.0** | 12.0 | 18.0 | **0.2** | — |
| `vless-xhttp-packets-down-8` | ferrox | xray-core-rust | 3120.0 | 43.4 | **9.0** | 0.2 | — |
| `vless-xhttp-packets-down-8` | ferrox | zeronet | 1872.0 | **11.8** | **9.0** | 0.2 | — |
| `vless-xhttp-streamone-down-8` | xray-core | xray-core | **5376.0** | 25.0 | 10.0 | 0.2 | — |
| `vless-xhttp-streamone-down-8` | xray-core | ferrox copy | 6624.0 | 11.2 | 16.0 | **0.2** | — |
| `vless-xhttp-streamone-down-8` | xray-core | ferrox splice | 7240.0 | 11.2 | 16.0 | 0.2 | — |
| `vless-xhttp-streamone-down-8` | xray-core | zeronet | 7120.0 | **11.0** | **9.0** | 0.2 | — |
| `vless-xhttp-streamone-down-8` | ferrox | xray-core | 5000.0 | 24.4 | 11.0 | 0.2 | — |
| `vless-xhttp-streamone-down-8` | ferrox | ferrox copy | **752.0** | 11.8 | 16.0 | 0.2 | — |
| `vless-xhttp-streamone-down-8` | ferrox | ferrox splice | **752.0** | 11.6 | 16.0 | **0.2** | — |
| `vless-xhttp-streamone-down-8` | ferrox | xray-core-rust | 3248.0 | 34.3 | **9.0** | 0.2 | — |
| `vless-xhttp-streamone-down-8` | ferrox | zeronet | 1368.0 | **11.5** | **9.0** | 0.2 | — |
| `vless-xhttp-streamup-down-8` | xray-core | xray-core | **5496.0** | 25.3 | 10.0 | 0.2 | — |
| `vless-xhttp-streamup-down-8` | xray-core | ferrox copy | 6872.0 | **11.1** | 16.0 | 0.2 | — |
| `vless-xhttp-streamup-down-8` | xray-core | ferrox splice | 6624.0 | 11.1 | 16.0 | 0.2 | — |
| `vless-xhttp-streamup-down-8` | xray-core | zeronet | 7752.0 | 11.2 | **9.0** | **0.2** | — |
| `vless-xhttp-streamup-down-8` | ferrox | xray-core | 5008.0 | 24.8 | 11.0 | 0.2 | — |
| `vless-xhttp-streamup-down-8` | ferrox | ferrox copy | **752.0** | 11.6 | 16.0 | 0.2 | — |
| `vless-xhttp-streamup-down-8` | ferrox | ferrox splice | 1248.0 | 11.7 | 16.0 | 0.2 | — |
| `vless-xhttp-streamup-down-8` | ferrox | zeronet | 1376.0 | **11.6** | **9.0** | **0.2** | — |
| `vless-xhttp-up-1` | xray-core | xray-core | 2880.0 | 33.8 | 11.0 | 0.2 | — |
| `vless-xhttp-up-1` | xray-core | ferrox copy | **880.0** | 12.4 | 10.0 | 0.2 | — |
| `vless-xhttp-up-1` | xray-core | ferrox splice | 1120.0 | 12.3 | 10.0 | 0.2 | — |
| `vless-xhttp-up-1` | xray-core | xray-core-rust | 1128.0 | 27.5 | **9.0** | **0.2** | — |
| `vless-xhttp-up-1` | xray-core | zeronet | 3376.0 | **10.5** | **9.0** | 0.2 | — |
| `vless-xhttp-up-1` | ferrox | xray-core | 3120.0 | 33.1 | 11.0 | 0.2 | — |
| `vless-xhttp-up-1` | ferrox | ferrox copy | **1128.0** | 13.9 | 11.0 | **0.2** | — |
| `vless-xhttp-up-1` | ferrox | ferrox splice | 1872.0 | 13.8 | 11.0 | 0.2 | — |
| `vless-xhttp-up-1` | ferrox | xray-core-rust | **1128.0** | 28.4 | **9.0** | 0.2 | — |
| `vless-xhttp-up-1` | ferrox | zeronet | 3632.0 | **10.0** | **9.0** | 0.2 | — |
| `vmess-grpc-down-8` | xray-core | xray-core | 4880.0 | 80.5 | 10.0 | 0.2 | — |
| `vmess-grpc-down-8` | xray-core | ferrox copy | **2248.0** | **13.4** | 16.0 | 0.2 | — |
| `vmess-grpc-down-8` | xray-core | xray-core-rust | 3000.0 | 33.6 | **9.0** | **0.2** | — |
| `vmess-grpc-down-8` | xray-core | zeronet | 5000.0 | 16.3 | **9.0** | 0.2 | — |
| `vmess-grpc-down-8` | xray-core | sing-box | 7248.0 | 95.1 | 12.0 | 0.2 | — |
| `vmess-grpc-down-8` | ferrox | xray-core | 4128.0 | 53.3 | 11.0 | 0.2 | — |
| `vmess-grpc-down-8` | ferrox | ferrox copy | **1376.0** | **14.2** | 16.0 | 0.2 | — |
| `vmess-grpc-down-8` | ferrox | xray-core-rust | 3864.0 | 46.1 | **9.0** | 0.2 | — |
| `vmess-grpc-down-8` | ferrox | zeronet | 6504.0 | 20.6 | **9.0** | 0.2 | — |
| `vmess-grpc-down-8` | ferrox | sing-box | 8632.0 | 61.2 | 12.0 | **0.2** | — |
| `vmess-grpc-duplex-8` | xray-core | xray-core | 5624.0 | 62.6 | 10.0 | 0.2 | — |
| `vmess-grpc-duplex-8` | xray-core | xray-core-rust | **5248.0** | 127.1 | **9.0** | 0.2 | — |
| `vmess-grpc-duplex-8` | xray-core | zeronet | 6256.0 | **19.8** | **9.0** | **0.2** | — |
| `vmess-grpc-duplex-8` | xray-core | sing-box | 9752.0 | 83.8 | 12.0 | 0.2 | — |
| `vmess-grpc-duplex-8` | ferrox | xray-core | 5872.0 | 52.8 | 11.0 | 0.2 | — |
| `vmess-grpc-duplex-8` | ferrox | xray-core-rust | **4380.0** | 113.3 | **9.0** | 0.2 | — |
| `vmess-grpc-duplex-8` | ferrox | zeronet | 6752.0 | **27.4** | **9.0** | **0.2** | — |
| `vmess-grpc-duplex-8` | ferrox | sing-box | 11744.0 | 62.3 | 12.0 | 0.2 | — |
| `vmess-grpc-multi-down-8` | xray-core | xray-core | 2368.0 | 108.8 | **9.0** | 0.2 | — |
| `vmess-grpc-multi-down-8` | xray-core | ferrox copy | **376.0** | **19.8** | 16.0 | 0.2 | — |
| `vmess-grpc-multi-down-8` | xray-core | xray-core-rust | 3496.0 | 47.6 | **9.0** | 0.2 | — |
| `vmess-grpc-multi-down-8` | xray-core | zeronet | 4752.0 | 23.9 | **9.0** | 0.2 | — |
| `vmess-grpc-multi-down-8` | xray-core | sing-box | 8376.0 | 94.5 | 12.0 | **0.2** | — |
| `vmess-grpc-multi-down-8` | ferrox | ferrox copy | **2000.0** | **14.7** | 16.0 | **0.2** | — |
| `vmess-grpc-multi-down-8` | ferrox | xray-core-rust | 4624.0 | 38.8 | 8.5 | 0.2 | — |
| `vmess-grpc-multi-down-8` | ferrox | zeronet | 5496.0 | 15.4 | **8.0** | 0.2 | — |
| `vmess-grpc-multi-down-8` | ferrox | sing-box | 9376.0 | 61.5 | 12.5 | 0.2 | — |
| `vmess-grpc-up-1` | xray-core | xray-core | 2872.0 | 26.9 | 10.0 | 0.2 | — |
| `vmess-grpc-up-1` | xray-core | ferrox copy | **1120.0** | 10.1 | **9.0** | 0.2 | — |
| `vmess-grpc-up-1` | xray-core | xray-core-rust | 4120.0 | 139.8 | **9.0** | 0.2 | — |
| `vmess-grpc-up-1` | xray-core | zeronet | 7248.0 | **9.5** | **9.0** | 0.2 | — |
| `vmess-grpc-up-1` | xray-core | sing-box | 4376.0 | 27.4 | 11.0 | **0.2** | — |
| `vmess-grpc-up-1` | ferrox | xray-core | 4992.0 | 26.7 | **9.0** | **0.2** | — |
| `vmess-grpc-up-1` | ferrox | ferrox copy | **1252.0** | 11.1 | **9.0** | 0.2 | — |
| `vmess-grpc-up-1` | ferrox | xray-core-rust | 4624.0 | 46.9 | **9.0** | 0.2 | — |
| `vmess-grpc-up-1` | ferrox | zeronet | 7376.0 | **9.6** | **9.0** | 0.2 | — |
| `vmess-grpc-up-1` | ferrox | sing-box | 7312.0 | 27.3 | 12.0 | 0.2 | — |
| `vmess-httpupgrade-down-8` | xray-core | xray-core | 3752.0 | 26.0 | **9.0** | 0.2 | — |
| `vmess-httpupgrade-down-8` | xray-core | ferrox copy | **1616.0** | 13.2 | 16.0 | 0.2 | — |
| `vmess-httpupgrade-down-8` | xray-core | xray-core-rust | 3368.0 | 15.4 | **9.0** | 0.2 | — |
| `vmess-httpupgrade-down-8` | xray-core | zeronet | 3752.0 | **10.1** | **9.0** | 0.2 | — |
| `vmess-httpupgrade-down-8` | xray-core | sing-box | 3368.0 | 27.6 | 12.0 | **0.2** | — |
| `vmess-httpupgrade-down-8` | ferrox | xray-core | 3752.0 | 25.4 | 10.0 | 0.2 | — |
| `vmess-httpupgrade-down-8` | ferrox | ferrox copy | **752.0** | 13.7 | 16.0 | 0.2 | — |
| `vmess-httpupgrade-down-8` | ferrox | xray-core-rust | 3256.0 | 14.9 | **9.0** | 0.2 | — |
| `vmess-httpupgrade-down-8` | ferrox | zeronet | 3880.0 | **9.6** | **9.0** | **0.2** | — |
| `vmess-httpupgrade-down-8` | ferrox | sing-box | 3744.0 | 27.7 | 12.0 | 0.2 | — |
| `vmess-httpupgrade-ed-down-8` | xray-core | xray-core | 2752.0 | 26.0 | 10.0 | 0.2 | — |
| `vmess-httpupgrade-ed-down-8` | xray-core | ferrox copy | **1496.0** | 13.2 | 16.0 | 0.2 | — |
| `vmess-httpupgrade-ed-down-8` | xray-core | zeronet | 3376.0 | **9.9** | **9.0** | **0.2** | — |
| `vmess-httpupgrade-ed-down-8` | ferrox | xray-core | 3120.0 | 25.8 | 10.0 | 0.2 | — |
| `vmess-httpupgrade-ed-down-8` | ferrox | ferrox copy | **504.0** | 13.7 | 16.0 | **0.2** | — |
| `vmess-httpupgrade-ed-down-8` | ferrox | xray-core-rust | 2496.0 | 14.9 | **9.0** | 0.2 | — |
| `vmess-httpupgrade-ed-down-8` | ferrox | zeronet | 3496.0 | **9.8** | **9.0** | 0.2 | — |
| `vmess-hysteria-down-8` | xray-core | xray-core | **10624.0** | **32.8** | **10.0** | 0.2 | — |
| `vmess-hysteria-down-8` | xray-core | ferrox copy | 15256.0 | 61.6 | 28.0 | **0.2** | — |
| `vmess-hysteria-down-8` | ferrox | xray-core | 34124.0 | **30.9** | **10.5** | 0.2 | — |
| `vmess-hysteria-down-8` | ferrox | ferrox copy | **12128.0** | 66.7 | 28.0 | **0.2** | — |
| `vmess-kcp-down-8` | xray-core | xray-core | 19128.0 | 42.8 | **10.0** | 0.2 | — |
| `vmess-kcp-down-8` | xray-core | ferrox copy | **18248.0** | **16.3** | 17.0 | **0.2** | — |
| `vmess-kcp-down-8` | xray-core | xray-core-rust | 40248.0 | 19.9 | 16.0 | 0.2 | — |
| `vmess-raw-down-64` | xray-core | xray-core | 2500.0 | 33.6 | 10.0 | 0.2 | — |
| `vmess-raw-down-64` | xray-core | ferrox copy | **1436.0** | 36.5 | 125.0 | 0.2 | — |
| `vmess-raw-down-64` | xray-core | xray-core-rust | 4816.0 | 19.4 | **9.0** | **0.2** | — |
| `vmess-raw-down-64` | xray-core | zeronet | 5500.0 | **18.7** | **9.0** | 0.2 | — |
| `vmess-raw-down-64` | xray-core | sing-box | 6188.0 | 32.0 | 19.0 | 0.2 | — |
| `vmess-raw-down-64` | ferrox | xray-core | 2372.0 | 33.1 | 10.0 | 0.2 | — |
| `vmess-raw-down-64` | ferrox | ferrox copy | **1248.0** | 41.1 | 135.0 | 0.2 | — |
| `vmess-raw-down-64` | ferrox | xray-core-rust | 5876.0 | **19.0** | **9.0** | **0.2** | — |
| `vmess-raw-down-64` | ferrox | zeronet | 5560.0 | 19.1 | **9.0** | 0.2 | — |
| `vmess-raw-down-64` | ferrox | sing-box | 6688.0 | 32.7 | 12.0 | 0.2 | — |
| `vmess-raw-down-8` | xray-core | xray-core | 1496.0 | 25.0 | **9.0** | 0.2 | — |
| `vmess-raw-down-8` | xray-core | ferrox copy | **872.0** | 13.3 | 11.0 | 0.2 | — |
| `vmess-raw-down-8` | xray-core | xray-core-rust | 4624.0 | 15.0 | **9.0** | 0.2 | — |
| `vmess-raw-down-8` | xray-core | zeronet | 5000.0 | **9.8** | **9.0** | 0.2 | — |
| `vmess-raw-down-8` | xray-core | sing-box | 5248.0 | 27.7 | 13.0 | **0.2** | — |
| `vmess-raw-down-8` | ferrox | xray-core | 2248.0 | 25.2 | 10.0 | 0.2 | — |
| `vmess-raw-down-8` | ferrox | ferrox copy | **624.0** | 13.9 | **9.0** | 0.2 | — |
| `vmess-raw-down-8` | ferrox | xray-core-rust | 4752.0 | 14.5 | **9.0** | 0.2 | — |
| `vmess-raw-down-8` | ferrox | zeronet | 5496.0 | **9.8** | **9.0** | **0.2** | — |
| `vmess-raw-down-8` | ferrox | sing-box | 6248.0 | 27.5 | 13.0 | 0.2 | — |
| `vmess-raw-duplex-8` | xray-core | xray-core | 1752.0 | 26.2 | 10.0 | 0.2 | — |
| `vmess-raw-duplex-8` | xray-core | ferrox copy | **992.0** | 14.2 | **9.0** | 0.2 | — |
| `vmess-raw-duplex-8` | xray-core | xray-core-rust | 4000.0 | 48.3 | **9.0** | 0.2 | — |
| `vmess-raw-duplex-8` | xray-core | zeronet | 5000.0 | **11.3** | **9.0** | 0.2 | — |
| `vmess-raw-duplex-8` | xray-core | sing-box | 4744.0 | 28.3 | 12.0 | **0.2** | — |
| `vmess-raw-duplex-8` | ferrox | xray-core | 2248.0 | 26.1 | 10.0 | 0.2 | — |
| `vmess-raw-duplex-8` | ferrox | ferrox copy | **760.0** | 14.8 | **7.0** | 0.2 | — |
| `vmess-raw-duplex-8` | ferrox | xray-core-rust | 4248.0 | 48.9 | 9.0 | **0.2** | — |
| `vmess-raw-duplex-8` | ferrox | zeronet | 5128.0 | **11.1** | 9.0 | 0.2 | — |
| `vmess-raw-duplex-8` | ferrox | sing-box | 5000.0 | 28.6 | 12.0 | 0.2 | — |
| `vmess-raw-idle-100` | xray-core | xray-core | **0.0** | 31.2 | 10.0 | 0.2 | — |
| `vmess-raw-idle-100` | xray-core | ferrox copy | **0.0** | 58.2 | 207.0 | 0.2 | — |
| `vmess-raw-idle-100` | xray-core | xray-core-rust | **0.0** | **17.8** | **9.0** | 0.2 | — |
| `vmess-raw-idle-100` | xray-core | zeronet | **0.0** | 18.6 | **9.0** | **0.2** | — |
| `vmess-raw-idle-100` | xray-core | sing-box | **0.0** | 33.1 | 13.0 | 0.2 | — |
| `vmess-raw-idle-100` | ferrox | xray-core | **0.0** | 30.9 | 10.0 | 0.2 | — |
| `vmess-raw-idle-100` | ferrox | ferrox copy | **0.0** | 58.9 | 207.0 | 0.2 | — |
| `vmess-raw-idle-100` | ferrox | xray-core-rust | **0.0** | **18.2** | **9.0** | 0.2 | — |
| `vmess-raw-idle-100` | ferrox | zeronet | **0.0** | 18.7 | **9.0** | 0.2 | — |
| `vmess-raw-idle-100` | ferrox | sing-box | **0.0** | 33.6 | 12.0 | **0.2** | — |
| `vmess-raw-mux-down-8` | xray-core | xray-core | 4624.0 | 25.7 | **9.0** | 0.2 | — |
| `vmess-raw-mux-down-8` | xray-core | ferrox copy | **1256.0** | **15.0** | 26.0 | 0.2 | — |
| `vmess-raw-mux-down-8` | xray-core | xray-core-rust | 3880.0 | 17.0 | **9.0** | **0.2** | — |
| `vmess-raw-mux-down-8` | ferrox | xray-core | 3504.0 | 26.3 | **9.0** | 0.2 | — |
| `vmess-raw-mux-down-8` | ferrox | ferrox copy | **2000.0** | **15.8** | 27.0 | **0.2** | — |
| `vmess-raw-mux-duplex-8` | xray-core | xray-core | 4880.0 | 27.4 | 10.0 | **0.2** | — |
| `vmess-raw-mux-duplex-8` | xray-core | ferrox copy | **2248.0** | **14.4** | 27.0 | 0.2 | — |
| `vmess-raw-mux-duplex-8` | xray-core | xray-core-rust | 5632.0 | 25.2 | **9.0** | 0.2 | — |
| `vmess-raw-mux-duplex-8` | ferrox | xray-core | 4872.0 | 27.1 | **10.0** | 0.2 | — |
| `vmess-raw-mux-duplex-8` | ferrox | ferrox copy | **2624.0** | **15.6** | 27.0 | **0.2** | — |
| `vmess-raw-mux-udp-8` | xray-core | xray-core | **41069.2** | 23.3 | **9.0** | 0.2 | **515.0** |
| `vmess-raw-mux-udp-8` | xray-core | ferrox copy | 54176.4 | **13.3** | 19.0 | **0.2** | 585.5 |
| `vmess-raw-mux-udp-8` | ferrox | xray-core | 54176.4 | 23.3 | **9.0** | **0.2** | 569.0 |
| `vmess-raw-mux-udp-8` | ferrox | ferrox copy | **41069.2** | **13.9** | 19.0 | 0.2 | **277.0** |
| `vmess-raw-mux-up-1` | xray-core | xray-core | 1880.0 | 24.9 | **9.0** | **0.2** | — |
| `vmess-raw-mux-up-1` | xray-core | ferrox copy | **1120.0** | **10.5** | 13.0 | 0.2 | — |
| `vmess-raw-mux-up-1` | xray-core | xray-core-rust | 4496.0 | 22.6 | **9.0** | 0.2 | — |
| `vmess-raw-mux-up-1` | ferrox | xray-core | 2872.0 | 25.0 | **9.0** | 0.2 | — |
| `vmess-raw-mux-up-1` | ferrox | ferrox copy | **1248.0** | **11.2** | 13.0 | **0.2** | — |
| `vmess-raw-tcp-latency-1` | xray-core | xray-core | 788529.2 | 22.2 | 10.0 | 0.2 | **182.0** |
| `vmess-raw-tcp-latency-1` | xray-core | ferrox copy | 528482.3 | 9.8 | **9.0** | 0.2 | 183.0 |
| `vmess-raw-tcp-latency-1` | xray-core | xray-core-rust | 1174405.1 | 13.1 | **9.0** | 0.2 | 226.0 |
| `vmess-raw-tcp-latency-1` | xray-core | zeronet | 654311.4 | **8.3** | **9.0** | **0.2** | 183.0 |
| `vmess-raw-tcp-latency-1` | xray-core | sing-box | **394264.6** | 25.0 | 13.0 | 0.2 | 184.0 |
| `vmess-raw-tcp-latency-1` | ferrox | xray-core | 788529.2 | 21.8 | 10.0 | 0.2 | 156.0 |
| `vmess-raw-tcp-latency-1` | ferrox | ferrox copy | **394264.6** | 10.4 | **9.0** | 0.2 | **151.0** |
| `vmess-raw-tcp-latency-1` | ferrox | xray-core-rust | 788529.2 | 13.1 | **9.0** | 0.2 | 183.0 |
| `vmess-raw-tcp-latency-1` | ferrox | zeronet | 788529.2 | **8.3** | **9.0** | **0.2** | 153.0 |
| `vmess-raw-tcp-latency-1` | ferrox | sing-box | 528482.3 | 25.1 | 13.0 | 0.2 | 156.0 |
| `vmess-raw-udp-8` | xray-core | xray-core | 40195.4 | 24.1 | **9.0** | 0.2 | 324.0 |
| `vmess-raw-udp-8` | xray-core | ferrox copy | **13981.0** | 11.3 | 23.0 | 0.2 | **255.0** |
| `vmess-raw-udp-8` | xray-core | zeronet | 177384.1 | **10.3** | **9.0** | 0.2 | 1985.0 |
| `vmess-raw-udp-8` | xray-core | sing-box | 27088.2 | 26.3 | 12.0 | **0.2** | 317.0 |
| `vmess-raw-udp-8` | ferrox | xray-core | 20534.6 | 23.6 | 9.5 | **0.2** | 184.5 |
| `vmess-raw-udp-8` | ferrox | ferrox copy | **13981.0** | 12.1 | 23.0 | 0.2 | **82.0** |
| `vmess-raw-udp-8` | ferrox | zeronet | 177821.0 | **10.3** | **9.0** | 0.2 | 2240.5 |
| `vmess-raw-udp-8` | ferrox | sing-box | 27088.2 | 26.2 | 12.0 | 0.2 | 254.0 |
| `vmess-raw-up-1` | xray-core | xray-core | 1504.0 | 24.3 | **9.0** | **0.2** | — |
| `vmess-raw-up-1` | xray-core | ferrox copy | **752.0** | 9.9 | **9.0** | 0.2 | — |
| `vmess-raw-up-1` | xray-core | xray-core-rust | 3872.0 | 17.7 | **9.0** | 0.2 | — |
| `vmess-raw-up-1` | xray-core | zeronet | 4128.0 | **8.6** | **9.0** | 0.2 | — |
| `vmess-raw-up-1` | xray-core | sing-box | 2128.0 | 26.6 | 12.0 | 0.2 | — |
| `vmess-raw-up-1` | ferrox | xray-core | 1744.0 | 23.9 | **9.0** | 0.2 | — |
| `vmess-raw-up-1` | ferrox | ferrox copy | **872.0** | 10.5 | **9.0** | 0.2 | — |
| `vmess-raw-up-1` | ferrox | xray-core-rust | 6248.0 | 17.8 | **9.0** | **0.2** | — |
| `vmess-raw-up-1` | ferrox | zeronet | 4488.0 | **8.6** | **9.0** | 0.2 | — |
| `vmess-raw-up-1` | ferrox | sing-box | 2752.0 | 26.5 | 12.0 | 0.2 | — |
| `vmess-reality-raw-down-8` | xray-core | xray-core | 2872.0 | 29.1 | 10.0 | 0.2 | — |
| `vmess-reality-raw-down-8` | xray-core | ferrox copy | **1624.0** | 15.6 | 16.0 | 0.2 | — |
| `vmess-reality-raw-down-8` | xray-core | xray-core-rust | 3744.0 | 17.6 | **9.0** | 0.2 | — |
| `vmess-reality-raw-down-8` | xray-core | zeronet | 6128.0 | **11.1** | **9.0** | **0.2** | — |
| `vmess-reality-raw-down-8` | xray-core | sing-box | 2872.0 | 29.6 | 12.0 | 0.2 | — |
| `vmess-reality-raw-down-8` | ferrox | xray-core | 2504.0 | 26.9 | 10.0 | 0.2 | — |
| `vmess-reality-raw-down-8` | ferrox | ferrox copy | **624.0** | 17.6 | 16.0 | 0.2 | — |
| `vmess-reality-raw-down-8` | ferrox | xray-core-rust | 3000.0 | 17.3 | **9.0** | 0.2 | — |
| `vmess-reality-raw-down-8` | ferrox | zeronet | 6496.0 | **10.6** | **9.0** | **0.2** | — |
| `vmess-reality-raw-down-8` | ferrox | sing-box | 3000.0 | 29.5 | 12.0 | 0.2 | — |
| `vmess-tls-grpc-down-8` | xray-core | xray-core | 5744.0 | 85.6 | **9.0** | 0.2 | — |
| `vmess-tls-grpc-down-8` | xray-core | ferrox copy | **2752.0** | 17.1 | 16.0 | 0.2 | — |
| `vmess-tls-grpc-down-8` | xray-core | xray-core-rust | 4120.0 | 34.9 | **9.0** | 0.2 | — |
| `vmess-tls-grpc-down-8` | xray-core | zeronet | 6624.0 | **16.7** | **9.0** | **0.2** | — |
| `vmess-tls-grpc-down-8` | xray-core | sing-box | 8128.0 | 95.4 | 12.0 | 0.2 | — |
| `vmess-tls-grpc-down-8` | ferrox | xray-core | 5504.0 | 38.0 | 11.0 | 0.2 | — |
| `vmess-tls-grpc-down-8` | ferrox | ferrox copy | **1624.0** | 18.6 | 16.0 | 0.2 | — |
| `vmess-tls-grpc-down-8` | ferrox | xray-core-rust | 4000.0 | 46.7 | **9.0** | **0.2** | — |
| `vmess-tls-grpc-down-8` | ferrox | zeronet | 5880.0 | **18.4** | **9.0** | 0.2 | — |
| `vmess-tls-grpc-down-8` | ferrox | sing-box | 10744.0 | 62.0 | 13.0 | 0.2 | — |
| `vmess-tls-grpc-duplex-8` | xray-core | xray-core | 4752.0 | 76.2 | 10.0 | 0.2 | — |
| `vmess-tls-grpc-duplex-8` | xray-core | xray-core-rust | **4248.0** | 126.4 | **9.0** | 0.2 | — |
| `vmess-tls-grpc-duplex-8` | xray-core | zeronet | 6256.0 | **21.9** | **9.0** | 0.2 | — |
| `vmess-tls-grpc-duplex-8` | xray-core | sing-box | 6804.0 | 88.1 | 12.0 | **0.2** | — |
| `vmess-tls-grpc-duplex-8` | ferrox | xray-core | 4436.0 | 52.8 | 10.5 | 0.2 | — |
| `vmess-tls-grpc-duplex-8` | ferrox | xray-core-rust | **4008.0** | 111.1 | **9.0** | **0.2** | — |
| `vmess-tls-grpc-duplex-8` | ferrox | zeronet | 5188.0 | **21.5** | **9.0** | 0.2 | — |
| `vmess-tls-grpc-duplex-8` | ferrox | sing-box | 7560.0 | 63.0 | 12.0 | 0.2 | — |
| `vmess-tls-grpc-multi-down-8` | xray-core | xray-core | **3008.0** | 114.9 | 10.0 | 0.2 | — |
| `vmess-tls-grpc-multi-down-8` | xray-core | ferrox copy | 3752.0 | **23.5** | 16.0 | 0.2 | — |
| `vmess-tls-grpc-multi-down-8` | xray-core | xray-core-rust | 4376.0 | 48.4 | **9.0** | 0.2 | — |
| `vmess-tls-grpc-multi-down-8` | xray-core | zeronet | 5872.0 | 25.8 | **9.0** | 0.2 | — |
| `vmess-tls-grpc-multi-down-8` | xray-core | sing-box | 8872.0 | 95.3 | 12.0 | **0.2** | — |
| `vmess-tls-grpc-multi-down-8` | ferrox | ferrox copy | **1376.0** | 19.2 | 16.0 | 0.2 | — |
| `vmess-tls-grpc-multi-down-8` | ferrox | xray-core-rust | 3744.0 | 38.4 | **9.0** | **0.2** | — |
| `vmess-tls-grpc-multi-down-8` | ferrox | zeronet | 5376.0 | **18.3** | **9.0** | 0.2 | — |
| `vmess-tls-grpc-multi-down-8` | ferrox | sing-box | 9504.0 | 62.1 | 12.0 | 0.2 | — |
| `vmess-tls-grpc-up-1` | xray-core | xray-core | 2752.0 | 30.1 | 10.0 | 0.2 | — |
| `vmess-tls-grpc-up-1` | xray-core | ferrox copy | **2248.0** | 11.5 | **9.0** | **0.2** | — |
| `vmess-tls-grpc-up-1` | xray-core | xray-core-rust | 4504.0 | 138.6 | **9.0** | 0.2 | — |
| `vmess-tls-grpc-up-1` | xray-core | zeronet | 6624.0 | **10.7** | **9.0** | 0.2 | — |
| `vmess-tls-grpc-up-1` | xray-core | sing-box | 4684.0 | 28.3 | 11.5 | 0.2 | — |
| `vmess-tls-grpc-up-1` | ferrox | xray-core | 4992.0 | 28.7 | 10.0 | 0.2 | — |
| `vmess-tls-grpc-up-1` | ferrox | ferrox copy | **2124.0** | 13.7 | **9.0** | 0.2 | — |
| `vmess-tls-grpc-up-1` | ferrox | xray-core-rust | 4128.0 | 61.0 | **9.0** | 0.2 | — |
| `vmess-tls-grpc-up-1` | ferrox | zeronet | 7000.0 | **10.6** | **9.0** | 0.2 | — |
| `vmess-tls-grpc-up-1` | ferrox | sing-box | 5124.0 | 28.5 | 12.0 | **0.2** | — |
| `vmess-tls-httpupgrade-down-8` | xray-core | xray-core | 3248.0 | 30.3 | **9.0** | 0.2 | — |
| `vmess-tls-httpupgrade-down-8` | xray-core | ferrox copy | **1880.0** | 16.0 | 16.0 | 0.2 | — |
| `vmess-tls-httpupgrade-down-8` | xray-core | xray-core-rust | 2880.0 | 18.1 | **9.0** | 0.2 | — |
| `vmess-tls-httpupgrade-down-8` | xray-core | zeronet | 4496.0 | **12.1** | **9.0** | 0.2 | — |
| `vmess-tls-httpupgrade-down-8` | xray-core | sing-box | 3008.0 | 29.4 | 12.0 | **0.2** | — |
| `vmess-tls-httpupgrade-down-8` | ferrox | xray-core | 2624.0 | 28.6 | 10.0 | 0.2 | — |
| `vmess-tls-httpupgrade-down-8` | ferrox | ferrox copy | **752.0** | 17.9 | 16.0 | **0.2** | — |
| `vmess-tls-httpupgrade-down-8` | ferrox | xray-core-rust | 2872.0 | 17.6 | **9.0** | 0.2 | — |
| `vmess-tls-httpupgrade-down-8` | ferrox | zeronet | 4376.0 | **11.6** | **9.0** | 0.2 | — |
| `vmess-tls-httpupgrade-down-8` | ferrox | sing-box | 3120.0 | 29.3 | 12.0 | 0.2 | — |
| `vmess-tls-httpupgrade-ed-down-8` | xray-core | xray-core | 3256.0 | 30.6 | **9.0** | 0.2 | — |
| `vmess-tls-httpupgrade-ed-down-8` | xray-core | ferrox copy | **1624.0** | 15.8 | 16.0 | 0.2 | — |
| `vmess-tls-httpupgrade-ed-down-8` | xray-core | xray-core-rust | 3744.0 | 18.2 | **9.0** | **0.2** | — |
| `vmess-tls-httpupgrade-ed-down-8` | xray-core | zeronet | 4752.0 | **11.9** | **9.0** | 0.2 | — |
| `vmess-tls-httpupgrade-ed-down-8` | ferrox | xray-core | 3248.0 | 28.9 | 10.0 | **0.2** | — |
| `vmess-tls-httpupgrade-ed-down-8` | ferrox | ferrox copy | **624.0** | 17.8 | 16.0 | 0.2 | — |
| `vmess-tls-httpupgrade-ed-down-8` | ferrox | xray-core-rust | 3120.0 | 17.2 | **9.0** | 0.2 | — |
| `vmess-tls-httpupgrade-ed-down-8` | ferrox | zeronet | 3872.0 | **11.5** | **9.0** | 0.2 | — |
| `vmess-tls-raw-down-8` | xray-core | xray-core | 5880.0 | 30.3 | 10.0 | 0.2 | — |
| `vmess-tls-raw-down-8` | xray-core | ferrox copy | **4000.0** | 15.7 | 16.0 | 0.2 | — |
| `vmess-tls-raw-down-8` | xray-core | xray-core-rust | 7624.0 | 16.7 | **9.0** | 0.2 | — |
| `vmess-tls-raw-down-8` | xray-core | zeronet | 6376.0 | **11.9** | **9.0** | **0.2** | — |
| `vmess-tls-raw-down-8` | xray-core | sing-box | 6632.0 | 29.1 | 12.0 | 0.2 | — |
| `vmess-tls-raw-down-8` | ferrox | xray-core | 7376.0 | 28.6 | 11.0 | 0.2 | — |
| `vmess-tls-raw-down-8` | ferrox | ferrox copy | **1504.0** | 17.8 | 16.0 | 0.2 | — |
| `vmess-tls-raw-down-8` | ferrox | xray-core-rust | 7000.0 | 16.5 | **9.0** | **0.2** | — |
| `vmess-tls-raw-down-8` | ferrox | zeronet | 6744.0 | **11.6** | **9.0** | 0.2 | — |
| `vmess-tls-raw-down-8` | ferrox | sing-box | 6872.0 | 29.2 | 13.0 | 0.2 | — |
| `vmess-tls-raw-duplex-8` | xray-core | xray-core | 5880.0 | 30.6 | **9.0** | 0.2 | — |
| `vmess-tls-raw-duplex-8` | xray-core | ferrox copy | **2248.0** | 17.8 | 16.0 | 0.2 | — |
| `vmess-tls-raw-duplex-8` | xray-core | xray-core-rust | 5496.0 | 50.9 | **9.0** | 0.2 | — |
| `vmess-tls-raw-duplex-8` | xray-core | zeronet | 6248.0 | **13.5** | **9.0** | **0.2** | — |
| `vmess-tls-raw-duplex-8` | xray-core | sing-box | 4752.0 | 29.9 | 12.0 | 0.2 | — |
| `vmess-tls-raw-duplex-8` | ferrox | xray-core | 5880.0 | 30.0 | 10.0 | 0.2 | — |
| `vmess-tls-raw-duplex-8` | ferrox | ferrox copy | **1184.0** | 20.2 | 16.0 | **0.2** | — |
| `vmess-tls-raw-duplex-8` | ferrox | xray-core-rust | 5872.0 | 51.9 | **9.0** | 0.2 | — |
| `vmess-tls-raw-duplex-8` | ferrox | zeronet | 6496.0 | **13.6** | **9.0** | 0.2 | — |
| `vmess-tls-raw-duplex-8` | ferrox | sing-box | 5384.0 | 30.1 | 12.0 | 0.2 | — |
| `vmess-tls-raw-up-1` | xray-core | xray-core | 2376.0 | 27.0 | **9.0** | 0.2 | — |
| `vmess-tls-raw-up-1` | xray-core | ferrox copy | **752.0** | 11.4 | 10.0 | **0.2** | — |
| `vmess-tls-raw-up-1` | xray-core | xray-core-rust | 3256.0 | 19.6 | **9.0** | 0.2 | — |
| `vmess-tls-raw-up-1` | xray-core | zeronet | 4376.0 | **9.7** | **9.0** | 0.2 | — |
| `vmess-tls-raw-up-1` | xray-core | sing-box | 1880.0 | 27.3 | 12.0 | 0.2 | — |
| `vmess-tls-raw-up-1` | ferrox | xray-core | 2000.0 | 26.2 | **9.0** | 0.2 | — |
| `vmess-tls-raw-up-1` | ferrox | ferrox copy | **1120.0** | 13.3 | 10.0 | 0.2 | — |
| `vmess-tls-raw-up-1` | ferrox | xray-core-rust | 3744.0 | 18.9 | **9.0** | 0.2 | — |
| `vmess-tls-raw-up-1` | ferrox | zeronet | 3992.0 | **9.7** | **9.0** | **0.2** | — |
| `vmess-tls-raw-up-1` | ferrox | sing-box | 1504.0 | 27.3 | 12.0 | 0.2 | — |
| `vmess-tls-ws-down-8` | xray-core | xray-core | 7000.0 | 31.2 | 10.0 | 0.2 | — |
| `vmess-tls-ws-down-8` | xray-core | ferrox copy | **3752.0** | 16.5 | 16.0 | 0.2 | — |
| `vmess-tls-ws-down-8` | xray-core | xray-core-rust | 10000.0 | 20.1 | **9.0** | 0.2 | — |
| `vmess-tls-ws-down-8` | xray-core | zeronet | 6752.0 | **13.1** | **9.0** | 0.2 | — |
| `vmess-tls-ws-down-8` | xray-core | sing-box | 5248.0 | 29.4 | 12.0 | **0.2** | — |
| `vmess-tls-ws-down-8` | ferrox | xray-core | 5992.0 | 29.4 | 11.0 | 0.2 | — |
| `vmess-tls-ws-down-8` | ferrox | ferrox copy | **1496.0** | 19.8 | 16.0 | **0.2** | — |
| `vmess-tls-ws-down-8` | ferrox | xray-core-rust | 6752.0 | 28.1 | **9.0** | 0.2 | — |
| `vmess-tls-ws-down-8` | ferrox | zeronet | 7624.0 | **14.3** | **9.0** | 0.2 | — |
| `vmess-tls-ws-down-8` | ferrox | sing-box | 5872.0 | 29.3 | 13.0 | 0.2 | — |
| `vmess-tls-ws-duplex-8` | xray-core | xray-core | 4504.0 | 31.2 | 10.0 | 0.2 | — |
| `vmess-tls-ws-duplex-8` | xray-core | ferrox copy | **2000.0** | **20.6** | 16.0 | 0.2 | — |
| `vmess-tls-ws-duplex-8` | xray-core | xray-core-rust | 5616.0 | 53.9 | **9.0** | 0.2 | — |
| `vmess-tls-ws-duplex-8` | xray-core | zeronet | 5624.0 | 30.2 | **9.0** | 0.2 | — |
| `vmess-tls-ws-duplex-8` | xray-core | sing-box | 3504.0 | 29.9 | 12.0 | **0.2** | — |
| `vmess-tls-ws-duplex-8` | ferrox | xray-core | 5632.0 | 30.7 | 10.0 | 0.2 | — |
| `vmess-tls-ws-duplex-8` | ferrox | ferrox copy | **1376.0** | **23.8** | 16.0 | 0.2 | — |
| `vmess-tls-ws-duplex-8` | ferrox | xray-core-rust | 4880.0 | 61.9 | **9.0** | 0.2 | — |
| `vmess-tls-ws-duplex-8` | ferrox | zeronet | 5504.0 | 33.1 | **9.0** | 0.2 | — |
| `vmess-tls-ws-duplex-8` | ferrox | sing-box | 4128.0 | 30.3 | 12.0 | **0.2** | — |
| `vmess-tls-ws-ed-down-8` | xray-core | xray-core | 3248.0 | 31.7 | 10.0 | 0.2 | — |
| `vmess-tls-ws-ed-down-8` | xray-core | ferrox copy | **2496.0** | 16.6 | 16.0 | **0.2** | — |
| `vmess-tls-ws-ed-down-8` | xray-core | xray-core-rust | 5624.0 | 20.4 | **9.0** | 0.2 | — |
| `vmess-tls-ws-ed-down-8` | xray-core | zeronet | 4256.0 | **13.2** | **9.0** | 0.2 | — |
| `vmess-tls-ws-ed-down-8` | xray-core | sing-box | 3120.0 | 29.7 | 12.0 | 0.2 | — |
| `vmess-tls-ws-ed-down-8` | ferrox | xray-core | 3248.0 | 28.9 | 11.0 | 0.2 | — |
| `vmess-tls-ws-ed-down-8` | ferrox | ferrox copy | **1248.0** | 20.0 | 16.0 | **0.2** | — |
| `vmess-tls-ws-ed-down-8` | ferrox | xray-core-rust | 3376.0 | 28.0 | **9.0** | 0.2 | — |
| `vmess-tls-ws-ed-down-8` | ferrox | zeronet | 5008.0 | **14.0** | **9.0** | 0.2 | — |
| `vmess-tls-ws-ed-down-8` | ferrox | sing-box | 3872.0 | 29.3 | 13.0 | 0.2 | — |
| `vmess-tls-ws-up-1` | xray-core | xray-core | 3496.0 | 27.7 | **9.0** | 0.2 | — |
| `vmess-tls-ws-up-1` | xray-core | ferrox copy | **1000.0** | 12.0 | 10.0 | 0.2 | — |
| `vmess-tls-ws-up-1` | xray-core | xray-core-rust | 4504.0 | 20.9 | **9.0** | 0.2 | — |
| `vmess-tls-ws-up-1` | xray-core | zeronet | 4376.0 | **11.7** | **9.0** | **0.2** | — |
| `vmess-tls-ws-up-1` | xray-core | sing-box | 2000.0 | 27.4 | 12.0 | 0.2 | — |
| `vmess-tls-ws-up-1` | ferrox | xray-core | 3000.0 | 26.8 | **9.0** | **0.2** | — |
| `vmess-tls-ws-up-1` | ferrox | ferrox copy | **744.0** | 13.6 | 10.0 | 0.2 | — |
| `vmess-tls-ws-up-1` | ferrox | xray-core-rust | 4368.0 | 20.9 | **9.0** | 0.2 | — |
| `vmess-tls-ws-up-1` | ferrox | zeronet | 3872.0 | **12.7** | **9.0** | 0.2 | — |
| `vmess-tls-ws-up-1` | ferrox | sing-box | 1872.0 | 27.4 | 12.0 | 0.2 | — |
| `vmess-tls-xhttp-h1-down-8` | xray-core | xray-core | 5256.0 | 32.1 | **9.0** | 0.2 | — |
| `vmess-tls-xhttp-h1-down-8` | xray-core | ferrox copy | **4000.0** | 18.2 | 24.0 | 0.2 | — |
| `vmess-tls-xhttp-h1-down-8` | xray-core | xray-core-rust | 7872.0 | 18.2 | **9.0** | 0.2 | — |
| `vmess-tls-xhttp-h1-down-8` | xray-core | zeronet | 7376.0 | **14.7** | **9.0** | **0.2** | — |
| `vmess-tls-xhttp-h1-down-8` | ferrox | xray-core | 4872.0 | 30.9 | 10.0 | 0.2 | — |
| `vmess-tls-xhttp-h1-down-8` | ferrox | xray-core-rust | **4000.0** | 19.9 | **9.0** | **0.2** | — |
| `vmess-tls-xhttp-h1-down-8` | ferrox | zeronet | 5000.0 | **14.7** | **9.0** | 0.2 | — |
| `vmess-tls-xhttp-h2-down-8` | xray-core | xray-core | **4128.0** | 32.6 | 10.0 | 0.2 | — |
| `vmess-tls-xhttp-h2-down-8` | xray-core | ferrox copy | 4496.0 | 17.9 | 32.0 | **0.2** | — |
| `vmess-tls-xhttp-h2-down-8` | xray-core | xray-core-rust | 4872.0 | 22.0 | **9.0** | 0.2 | — |
| `vmess-tls-xhttp-h2-down-8` | xray-core | zeronet | 6992.0 | **15.3** | **9.0** | 0.2 | — |
| `vmess-tls-xhttp-h2-down-8` | ferrox | xray-core | 6368.0 | 71.6 | 10.0 | 0.2 | — |
| `vmess-tls-xhttp-h2-down-8` | ferrox | ferrox copy | **1128.0** | **20.3** | 32.0 | 0.2 | — |
| `vmess-tls-xhttp-h2-down-8` | ferrox | xray-core-rust | 2752.0 | 39.4 | **9.0** | 0.2 | — |
| `vmess-tls-xhttp-h2-down-8` | ferrox | zeronet | 4880.0 | 21.8 | **9.0** | **0.2** | — |
| `vmess-tls-xhttp-h3-down-8` | xray-core | xray-core | **6376.0** | 35.3 | 10.0 | 0.2 | — |
| `vmess-tls-xhttp-h3-down-8` | xray-core | ferrox copy | 17496.0 | 61.4 | 36.0 | **0.2** | — |
| `vmess-tls-xhttp-h3-down-8` | xray-core | xray-core-rust | 11616.0 | **24.1** | **8.0** | 0.2 | — |
| `vmess-tls-xhttp-h3-down-8` | ferrox | xray-core | **7248.0** | 36.7 | 9.0 | 0.2 | — |
| `vmess-tls-xhttp-h3-down-8` | ferrox | ferrox copy | 14376.0 | 64.1 | 36.0 | **0.2** | — |
| `vmess-tls-xhttp-h3-down-8` | ferrox | xray-core-rust | 9000.0 | **24.7** | **8.0** | 0.2 | — |
| `vmess-ws-down-8` | xray-core | xray-core | 3880.0 | 26.7 | **9.0** | 0.2 | — |
| `vmess-ws-down-8` | xray-core | ferrox copy | **2008.0** | 13.9 | 16.0 | **0.2** | — |
| `vmess-ws-down-8` | xray-core | xray-core-rust | 3752.0 | 17.7 | **9.0** | 0.2 | — |
| `vmess-ws-down-8` | xray-core | zeronet | 3880.0 | **11.1** | **9.0** | 0.2 | — |
| `vmess-ws-down-8` | xray-core | sing-box | 3880.0 | 27.6 | 12.0 | 0.2 | — |
| `vmess-ws-down-8` | ferrox | xray-core | 3872.0 | 25.7 | 10.0 | 0.2 | — |
| `vmess-ws-down-8` | ferrox | ferrox copy | **1256.0** | 15.8 | 16.0 | **0.2** | — |
| `vmess-ws-down-8` | ferrox | xray-core-rust | 3256.0 | 26.2 | **9.0** | 0.2 | — |
| `vmess-ws-down-8` | ferrox | zeronet | 5000.0 | **11.6** | **9.0** | 0.2 | — |
| `vmess-ws-down-8` | ferrox | sing-box | 4128.0 | 27.8 | 13.0 | 0.2 | — |
| `vmess-ws-duplex-8` | xray-core | xray-core | 5504.0 | 27.7 | 10.0 | 0.2 | — |
| `vmess-ws-duplex-8` | xray-core | ferrox copy | **2248.0** | **16.4** | 16.0 | 0.2 | — |
| `vmess-ws-duplex-8` | xray-core | xray-core-rust | 4504.0 | 50.7 | **9.0** | 0.2 | — |
| `vmess-ws-duplex-8` | xray-core | zeronet | 5496.0 | 27.8 | **9.0** | **0.2** | — |
| `vmess-ws-duplex-8` | xray-core | sing-box | 4496.0 | 28.6 | 12.0 | 0.2 | — |
| `vmess-ws-duplex-8` | ferrox | xray-core | 6376.0 | 26.9 | 11.0 | 0.2 | — |
| `vmess-ws-duplex-8` | ferrox | ferrox copy | **872.0** | **17.7** | 16.0 | 0.2 | — |
| `vmess-ws-duplex-8` | ferrox | xray-core-rust | 4880.0 | 60.5 | **9.0** | 0.2 | — |
| `vmess-ws-duplex-8` | ferrox | zeronet | 5504.0 | 30.1 | **9.0** | **0.2** | — |
| `vmess-ws-duplex-8` | ferrox | sing-box | 5000.0 | 29.0 | 12.0 | 0.2 | — |
| `vmess-ws-ed-down-8` | xray-core | xray-core | 3120.0 | 26.8 | 10.0 | 0.2 | — |
| `vmess-ws-ed-down-8` | xray-core | ferrox copy | **1248.0** | 13.8 | 16.0 | 0.2 | — |
| `vmess-ws-ed-down-8` | xray-core | xray-core-rust | 2872.0 | 16.9 | **9.0** | 0.2 | — |
| `vmess-ws-ed-down-8` | xray-core | zeronet | 3752.0 | **11.1** | **9.0** | 0.2 | — |
| `vmess-ws-ed-down-8` | xray-core | sing-box | 3128.0 | 27.9 | 12.0 | **0.2** | — |
| `vmess-ws-ed-down-8` | ferrox | xray-core | 3240.0 | 26.4 | 10.0 | 0.2 | — |
| `vmess-ws-ed-down-8` | ferrox | ferrox copy | **504.0** | 15.6 | 16.0 | 0.2 | — |
| `vmess-ws-ed-down-8` | ferrox | xray-core-rust | 2128.0 | 25.7 | **9.0** | 0.2 | — |
| `vmess-ws-ed-down-8` | ferrox | zeronet | 3880.0 | **11.7** | **9.0** | **0.2** | — |
| `vmess-ws-ed-down-8` | ferrox | sing-box | 3248.0 | 27.7 | 14.0 | 0.2 | — |
| `vmess-ws-up-1` | xray-core | xray-core | 4496.0 | 24.9 | **9.0** | 0.2 | — |
| `vmess-ws-up-1` | xray-core | ferrox copy | **752.0** | **10.7** | 10.0 | 0.2 | — |
| `vmess-ws-up-1` | xray-core | xray-core-rust | 4000.0 | 18.8 | **9.0** | 0.2 | — |
| `vmess-ws-up-1` | xray-core | zeronet | 4000.0 | 11.6 | **9.0** | **0.2** | — |
| `vmess-ws-up-1` | xray-core | sing-box | 2496.0 | 26.6 | 12.0 | 0.2 | — |
| `vmess-ws-up-1` | ferrox | xray-core | 3752.0 | 24.2 | **9.0** | **0.2** | — |
| `vmess-ws-up-1` | ferrox | ferrox copy | **872.0** | **11.1** | 10.0 | 0.2 | — |
| `vmess-ws-up-1` | ferrox | xray-core-rust | 5872.0 | 18.8 | **9.0** | 0.2 | — |
| `vmess-ws-up-1` | ferrox | zeronet | 3872.0 | 11.7 | **9.0** | 0.2 | — |
| `vmess-ws-up-1` | ferrox | sing-box | 1872.0 | 26.7 | 12.0 | 0.2 | — |
| `vmess-xhttp-down-8` | xray-core | xray-core | 2992.0 | 28.0 | 10.0 | 0.2 | — |
| `vmess-xhttp-down-8` | xray-core | ferrox copy | **2376.0** | 14.6 | 24.0 | 0.2 | — |
| `vmess-xhttp-down-8` | xray-core | xray-core-rust | 3248.0 | 21.2 | **9.0** | 0.2 | — |
| `vmess-xhttp-down-8` | xray-core | zeronet | 4376.0 | **12.6** | **9.0** | **0.2** | — |
| `vmess-xhttp-down-8` | ferrox | xray-core | 2496.0 | 27.7 | **9.0** | 0.2 | — |
| `vmess-xhttp-down-8` | ferrox | ferrox copy | **376.0** | 15.0 | 16.0 | 0.2 | — |
| `vmess-xhttp-down-8` | ferrox | xray-core-rust | 2308.0 | 44.2 | **9.0** | **0.2** | — |
| `vmess-xhttp-down-8` | ferrox | zeronet | 4256.0 | **12.5** | **9.0** | 0.2 | — |
| `vmess-xhttp-packets-down-8` | xray-core | xray-core | 3624.0 | 27.9 | **9.0** | **0.2** | — |
| `vmess-xhttp-packets-down-8` | xray-core | ferrox copy | **2624.0** | 14.3 | 24.0 | 0.2 | — |
| `vmess-xhttp-packets-down-8` | xray-core | xray-core-rust | 6872.0 | 20.2 | **9.0** | 0.2 | — |
| `vmess-xhttp-packets-down-8` | xray-core | zeronet | 6000.0 | **12.6** | **9.0** | 0.2 | — |
| `vmess-xhttp-packets-down-8` | ferrox | xray-core | 4248.0 | 27.9 | 10.0 | 0.2 | — |
| `vmess-xhttp-packets-down-8` | ferrox | ferrox copy | **880.0** | 15.0 | 20.0 | 0.2 | — |
| `vmess-xhttp-packets-down-8` | ferrox | xray-core-rust | 3496.0 | 41.5 | **9.0** | 0.2 | — |
| `vmess-xhttp-packets-down-8` | ferrox | zeronet | 4752.0 | **12.5** | **9.0** | **0.2** | — |
| `vmess-xhttp-streamone-down-8` | xray-core | xray-core | 4624.0 | 27.8 | **9.0** | 0.2 | — |
| `vmess-xhttp-streamone-down-8` | xray-core | ferrox copy | **3624.0** | 14.2 | 16.0 | **0.2** | — |
| `vmess-xhttp-streamone-down-8` | xray-core | zeronet | 5496.0 | **12.0** | **9.0** | 0.2 | — |
| `vmess-xhttp-streamone-down-8` | ferrox | xray-core | 3992.0 | 27.2 | 10.0 | 0.2 | — |
| `vmess-xhttp-streamone-down-8` | ferrox | ferrox copy | **872.0** | 14.5 | 16.0 | 0.2 | — |
| `vmess-xhttp-streamone-down-8` | ferrox | xray-core-rust | 3256.0 | 30.7 | **9.0** | **0.2** | — |
| `vmess-xhttp-streamone-down-8` | ferrox | zeronet | 4632.0 | **12.1** | **9.0** | 0.2 | — |
| `vmess-xhttp-streamup-down-8` | xray-core | xray-core | 4504.0 | 28.4 | **9.0** | 0.2 | — |
| `vmess-xhttp-streamup-down-8` | xray-core | ferrox copy | **2616.0** | 14.0 | 16.0 | 0.2 | — |
| `vmess-xhttp-streamup-down-8` | xray-core | zeronet | 6128.0 | **12.0** | **9.0** | **0.2** | — |
| `vmess-xhttp-streamup-down-8` | ferrox | ferrox copy | **1120.0** | **14.5** | **16.0** | **0.2** | — |
| `wireguard-raw-down-8` | xray-core | xray-core | **12248.0** | 38.2 | **9.0** | 0.2 | — |
| `wireguard-raw-down-8` | xray-core | ferrox copy | 12872.0 | **23.4** | 12.0 | **0.2** | — |
| `wireguard-raw-down-8` | xray-core | sing-box | 12256.0 | 43.7 | 12.0 | 0.2 | — |
| `wireguard-raw-down-8` | ferrox | xray-core | 17880.0 | 29.5 | **10.0** | 0.2 | — |
| `wireguard-raw-down-8` | ferrox | ferrox copy | **14376.0** | **23.7** | 12.0 | 0.2 | — |
| `wireguard-raw-down-8` | ferrox | sing-box | 18000.0 | 40.5 | 12.0 | **0.2** | — |
| `wireguard-raw-down-8` | sing-box | xray-core | 12000.0 | 31.0 | **10.0** | **0.2** | — |
| `wireguard-raw-down-8` | sing-box | ferrox copy | **11744.0** | **23.3** | 12.0 | 0.2 | — |
| `wireguard-raw-down-8` | sing-box | sing-box | 12376.0 | 40.1 | 12.0 | 0.2 | — |
| `wireguard-raw-duplex-8` | xray-core | xray-core | 8504.0 | 49.6 | **10.0** | 0.2 | — |
| `wireguard-raw-duplex-8` | xray-core | ferrox copy | **7872.0** | **23.5** | 12.0 | **0.2** | — |
| `wireguard-raw-duplex-8` | xray-core | sing-box | 8376.0 | 48.1 | 13.0 | 0.2 | — |
| `wireguard-raw-duplex-8` | ferrox | xray-core | 9624.0 | 51.3 | **11.0** | **0.2** | — |
| `wireguard-raw-duplex-8` | ferrox | ferrox copy | **7376.0** | **33.0** | 12.0 | 0.2 | — |
| `wireguard-raw-duplex-8` | ferrox | sing-box | 12256.0 | 46.6 | 12.0 | 0.2 | — |
| `wireguard-raw-duplex-8` | sing-box | xray-core | 7368.0 | 43.4 | **11.0** | **0.2** | — |
| `wireguard-raw-duplex-8` | sing-box | ferrox copy | 7744.0 | **24.0** | 12.0 | 0.2 | — |
| `wireguard-raw-duplex-8` | sing-box | sing-box | **6624.0** | 52.9 | 12.0 | 0.2 | — |
| `wireguard-raw-up-1` | xray-core | xray-core | 8000.0 | 29.8 | **10.0** | 0.2 | — |
| `wireguard-raw-up-1` | xray-core | ferrox copy | **5496.0** | **12.4** | 12.0 | 0.2 | — |
| `wireguard-raw-up-1` | xray-core | sing-box | 7000.0 | 36.1 | 13.0 | **0.2** | — |
| `wireguard-raw-up-1` | ferrox | xray-core | 10872.0 | 33.9 | **10.0** | 0.2 | — |
| `wireguard-raw-up-1` | ferrox | ferrox copy | **5752.0** | **14.0** | 12.0 | 0.2 | — |
| `wireguard-raw-up-1` | ferrox | sing-box | 11624.0 | 39.2 | 13.0 | **0.2** | — |
| `wireguard-raw-up-1` | sing-box | xray-core | 6872.0 | 32.4 | **10.0** | 0.2 | — |
| `wireguard-raw-up-1` | sing-box | ferrox copy | **6000.0** | **13.2** | 12.0 | 0.2 | — |
| `wireguard-raw-up-1` | sing-box | sing-box | 6128.0 | 38.3 | 13.0 | **0.2** | — |

## Repeat spread

`split` means the repeats separate by at least 1.25x with a gap over half the range; `wide` is a coefficient of variation above 10%. Medians alone hide both.

| scenario | server | engine | repeats | median | min | max | CV | state |
| -------- | ------ | ------ | ------: | -----: | --: | --: | -: | ----- |
| `anytls-tls-raw-down-8` | ferrox | ferrox | 5 | 752 | 665 | 922 | 14% | split |
| `anytls-tls-raw-down-8` | ferrox | sing-box | 5 | 1389 | 980 | 1449 | 15% | split |
| `anytls-tls-raw-down-8` | ferrox | xray-core-rust | 5 | 854 | 648 | 892 | 15% | split |
| `anytls-tls-raw-down-8` | sing-box | sing-box | 5 | 1481 | 1325 | 1744 | 10% | split |
| `anytls-tls-raw-duplex-8` | ferrox | ferrox | 5 | 606 | 90 | 763 | 48% | split |
| `anytls-tls-raw-duplex-8` | sing-box | ferrox | 5 | 505 | 390 | 617 | 18% | split |
| `anytls-tls-raw-duplex-8` | sing-box | sing-box | 5 | 644 | 586 | 763 | 12% | split |
| `anytls-tls-raw-up-1` | ferrox | ferrox | 5 | 1384 | 1062 | 1761 | 19% | wide |
| `anytls-tls-raw-up-1` | ferrox | sing-box | 5 | 801 | 591 | 884 | 15% | split |
| `http-raw-down-8` | ferrox | ferrox | 5 | 3415 | 2572 | 4361 | 24% | wide |
| `http-raw-down-8` | ferrox | sing-box | 5 | 3954 | 2848 | 4162 | 14% | split |
| `http-raw-down-8` | ferrox | xray-core-rust | 5 | 3135 | 2222 | 3561 | 18% | wide |
| `http-raw-down-8` | ferrox | zeronet | 5 | 3714 | 3201 | 4333 | 12% | wide |
| `http-raw-down-8` | xray-core | ferrox | 5 | 2400 | 1940 | 2453 | 9% | split |
| `http-raw-down-8` | xray-core | sing-box | 5 | 3683 | 2655 | 4004 | 15% | split |
| `http-raw-down-8` | xray-core | xray-core-rust | 5 | 2726 | 1915 | 2755 | 18% | split |
| `hysteria-v1-duplex-8` | sing-box | ferrox | 5 | 44 | 38 | 62 | 21% | split |
| `masque-down-8` | ferrox | xray-core | 5 | 16 | 13 | 19 | 16% | wide |
| `masque-down-8` | xray-core | ferrox | 5 | 20 | 4 | 77 | 109% | split |
| `masque-h2-down-8` | ferrox | ferrox | 5 | 20 | 16 | 26 | 19% | wide |
| `masque-h2-down-8` | ferrox | xray-core | 5 | 307 | 236 | 316 | 12% | wide |
| `masque-h2-down-8` | xray-core | xray-core | 5 | 298 | 196 | 326 | 20% | wide |
| `shadowsocks-grpc-down-8` | ferrox | ferrox | 3 | 391 | 357 | 455 | 12% | split |
| `shadowsocks-grpc-down-8` | ferrox | xray-core | 5 | 6 | 4 | 50 | 111% | split |
| `shadowsocks-grpc-duplex-8` | ferrox | xray-core | 5 | 17 | 5 | 195 | 167% | split |
| `shadowsocks-grpc-duplex-8` | xray-core | xray-core | 5 | 404 | 257 | 436 | 21% | wide |
| `shadowsocks-grpc-multi-down-8` | ferrox | xray-core | 5 | 4 | 4 | 23 | 116% | split |
| `shadowsocks-grpc-up-1` | ferrox | ferrox | 5 | 17 | 17 | 30 | 29% | split |
| `shadowsocks-grpc-up-1` | ferrox | xray-core | 5 | 319 | 264 | 332 | 9% | split |
| `shadowsocks-grpc-up-1` | xray-core | ferrox | 5 | 18 | 9 | 26 | 36% | wide |
| `shadowsocks-grpc-up-1` | xray-core | xray-core | 5 | 407 | 355 | 511 | 16% | split |
| `shadowsocks-httpupgrade-down-8` | ferrox | ferrox | 5 | 1366 | 1154 | 1497 | 10% | wide |
| `shadowsocks-kcp-down-8` | xray-core | xray-core-rust | 5 | 28 | 24 | 34 | 14% | wide |
| `shadowsocks-raw-down-8` | ferrox | xray-core-rust | 5 | 559 | 503 | 650 | 11% | split |
| `shadowsocks-raw-down-8` | xray-core | ferrox | 5 | 916 | 647 | 1061 | 18% | wide |
| `shadowsocks-raw-down-8` | xray-core | sing-box | 5 | 452 | 442 | 603 | 16% | split |
| `shadowsocks-raw-down-8` | xray-core | xray-core-rust | 5 | 568 | 485 | 722 | 15% | wide |
| `shadowsocks-raw-down-8` | xray-core | zeronet | 5 | 326 | 268 | 371 | 12% | wide |
| `shadowsocks-raw-duplex-8` | ferrox | xray-core-rust | 5 | 638 | 88 | 662 | 48% | split |
| `shadowsocks-raw-mux-duplex-8` | ferrox | ferrox | 5 | 543 | 378 | 687 | 24% | wide |
| `shadowsocks-raw-mux-duplex-8` | ferrox | xray-core | 5 | 422 | 337 | 440 | 11% | split |
| `shadowsocks-raw-mux-duplex-8` | ferrox | xray-core-rust | 5 | 314 | 252 | 327 | 10% | split |
| `shadowsocks-raw-mux-up-1` | xray-core | ferrox | 5 | 1073 | 921 | 1277 | 13% | wide |
| `shadowsocks-raw-mux-up-1` | xray-core | xray-core | 5 | 1345 | 1239 | 1560 | 11% | split |
| `shadowsocks-raw-udp-8` | ferrox | sing-box | 4 | 25 | 12 | 27 | 31% | split |
| `shadowsocks-raw-udp-8` | ferrox | xray-core | 5 | 23 | 17 | 25 | 15% | wide |
| `shadowsocks-raw-udp-8` | ferrox | xray-core-rust | 5 | 29 | 21 | 32 | 19% | split |
| `shadowsocks-raw-udp-8` | xray-core | ferrox | 4 | 11 | 9 | 11 | 11% | split |
| `shadowsocks-raw-udp-8` | xray-core | sing-box | 3 | 24 | 12 | 24 | 33% | split |
| `shadowsocks-raw-udp-8` | xray-core | xray-core | 5 | 22 | 17 | 24 | 12% | wide |
| `shadowsocks-raw-udp-8` | xray-core | xray-core-rust | 5 | 19 | 8 | 20 | 31% | split |
| `shadowsocks-raw-up-1` | xray-core | ferrox | 5 | 730 | 555 | 782 | 13% | split |
| `shadowsocks-tls-grpc-down-8` | ferrox | xray-core-rust | 5 | 352 | 91 | 357 | 39% | split |
| `shadowsocks-tls-grpc-multi-down-8` | ferrox | xray-core-rust | 5 | 328 | 91 | 336 | 38% | split |
| `shadowsocks-tls-grpc-up-1` | xray-core | ferrox | 5 | 18 | 12 | 24 | 25% | wide |
| `shadowsocks-tls-httpupgrade-down-8` | ferrox | ferrox | 5 | 718 | 619 | 791 | 10% | wide |
| `shadowsocks-tls-raw-duplex-8` | ferrox | ferrox | 4 | 80 | 69 | 638 | 129% | split |
| `shadowsocks-tls-raw-duplex-8` | ferrox | xray-core-rust | 5 | 39 | 31 | 89 | 49% | split |
| `shadowsocks-tls-raw-up-1` | ferrox | zeronet | 5 | 172 | 124 | 177 | 14% | split |
| `shadowsocks-tls-xhttp-h2-down-8` | ferrox | ferrox | 5 | 539 | 432 | 684 | 18% | split |
| `shadowsocks-tls-xhttp-h3-down-8` | xray-core | xray-core | 5 | 134 | 88 | 156 | 24% | split |
| `shadowsocks-ws-duplex-8` | ferrox | xray-core | 5 | 437 | 375 | 537 | 15% | wide |
| `shadowsocks-ws-duplex-8` | ferrox | xray-core-rust | 5 | 3 | 2 | 16 | 94% | split |
| `shadowsocks-ws-up-1` | xray-core | xray-core-rust | 5 | 352 | 233 | 369 | 17% | split |
| `shadowsocks-xhttp-down-8` | ferrox | ferrox | 5 | 644 | 582 | 774 | 12% | split |
| `shadowsocks-xhttp-packets-down-8` | ferrox | ferrox | 5 | 739 | 611 | 790 | 9% | split |
| `shadowsocks-xhttp-packets-down-8` | xray-core | ferrox | 5 | 219 | 164 | 242 | 15% | wide |
| `shadowsocks-xhttp-packets-down-8` | xray-core | xray-core-rust | 5 | 225 | 150 | 254 | 19% | wide |
| `shadowsocks-xhttp-streamone-down-8` | ferrox | ferrox | 5 | 1310 | 1122 | 1498 | 10% | wide |
| `shadowsocks2022-grpc-down-8` | ferrox | ferrox | 5 | 433 | 347 | 444 | 10% | split |
| `shadowsocks2022-grpc-down-8` | xray-core | ferrox | 5 | 689 | 524 | 697 | 11% | split |
| `shadowsocks2022-grpc-down-8` | xray-core | xray-core | 5 | 561 | 463 | 672 | 15% | split |
| `shadowsocks2022-grpc-multi-down-8` | xray-core | xray-core | 5 | 266 | 201 | 273 | 12% | split |
| `shadowsocks2022-grpc-up-1` | xray-core | ferrox | 5 | 9 | 7 | 9 | 10% | split |
| `shadowsocks2022-httpupgrade-down-8` | ferrox | ferrox | 5 | 1232 | 948 | 1697 | 23% | wide |
| `shadowsocks2022-httpupgrade-down-8` | ferrox | xray-core | 5 | 905 | 767 | 1158 | 17% | wide |
| `shadowsocks2022-httpupgrade-down-8` | xray-core | xray-core | 5 | 799 | 731 | 912 | 10% | wide |
| `shadowsocks2022-httpupgrade-ed-down-8` | ferrox | ferrox | 5 | 1555 | 1125 | 1715 | 16% | wide |
| `shadowsocks2022-kcp-down-8` | xray-core | xray-core | 5 | 26 | 21 | 29 | 12% | split |
| `shadowsocks2022-kcp-down-8` | xray-core | xray-core-rust | 5 | 21 | 19 | 25 | 11% | split |
| `shadowsocks2022-raw-down-8` | ferrox | ferrox | 5 | 780 | 691 | 1182 | 23% | wide |
| `shadowsocks2022-raw-down-8` | ferrox | xray-core | 5 | 509 | 401 | 574 | 14% | wide |
| `shadowsocks2022-raw-duplex-8` | ferrox | sing-box | 5 | 793 | 649 | 911 | 13% | wide |
| `shadowsocks2022-raw-duplex-8` | ferrox | xray-core | 5 | 652 | 539 | 743 | 14% | split |
| `shadowsocks2022-raw-duplex-8` | ferrox | xray-core-rust | 5 | 499 | 373 | 556 | 19% | split |
| `shadowsocks2022-raw-duplex-8` | xray-core | ferrox | 5 | 865 | 532 | 906 | 19% | split |
| `shadowsocks2022-raw-duplex-8` | xray-core | xray-core-rust | 5 | 515 | 339 | 558 | 19% | wide |
| `shadowsocks2022-raw-duplex-8` | xray-core | zeronet | 5 | 466 | 302 | 480 | 17% | split |
| `shadowsocks2022-raw-mux-down-8` | xray-core | xray-core | 5 | 199 | 102 | 206 | 25% | split |
| `shadowsocks2022-raw-mux-duplex-8` | xray-core | xray-core | 5 | 536 | 418 | 541 | 10% | split |
| `shadowsocks2022-raw-tcp-latency-1` | ferrox | sing-box | 5 | 1 | 1 | 1 | 13% | wide |
| `shadowsocks2022-raw-tcp-latency-1` | ferrox | xray-core-rust | 5 | 1 | 1 | 1 | 9% | split |
| `shadowsocks2022-raw-udp-8` | ferrox | ferrox | 5 | 27 | 19 | 38 | 28% | wide |
| `shadowsocks2022-raw-udp-8` | ferrox | sing-box | 4 | 37 | 30 | 45 | 17% | split |
| `shadowsocks2022-raw-udp-8` | ferrox | xray-core | 5 | 30 | 25 | 36 | 14% | wide |
| `shadowsocks2022-raw-udp-8` | ferrox | xray-core-rust | 4 | 27 | 19 | 33 | 22% | wide |
| `shadowsocks2022-tls-grpc-down-8` | ferrox | ferrox | 5 | 404 | 335 | 441 | 11% | wide |
| `shadowsocks2022-tls-grpc-duplex-8` | ferrox | ferrox | 5 | 262 | 108 | 606 | 59% | split |
| `shadowsocks2022-tls-grpc-multi-down-8` | xray-core | xray-core | 5 | 241 | 185 | 251 | 15% | split |
| `shadowsocks2022-tls-grpc-up-1` | xray-core | ferrox | 5 | 7 | 6 | 12 | 32% | split |
| `shadowsocks2022-tls-grpc-up-1` | xray-core | xray-core | 5 | 592 | 506 | 664 | 11% | wide |
| `shadowsocks2022-tls-httpupgrade-ed-down-8` | xray-core | ferrox | 5 | 547 | 406 | 649 | 18% | wide |
| `shadowsocks2022-tls-raw-down-8` | ferrox | ferrox | 5 | 1081 | 774 | 1167 | 16% | split |
| `shadowsocks2022-tls-raw-down-8` | xray-core | ferrox | 5 | 413 | 362 | 522 | 17% | split |
| `shadowsocks2022-tls-raw-down-8` | xray-core | xray-core | 5 | 486 | 408 | 589 | 14% | wide |
| `shadowsocks2022-tls-raw-down-8` | xray-core | xray-core-rust | 5 | 257 | 218 | 273 | 10% | wide |
| `shadowsocks2022-tls-raw-down-8` | xray-core | zeronet | 5 | 289 | 273 | 368 | 15% | split |
| `shadowsocks2022-tls-ws-duplex-8` | ferrox | xray-core | 5 | 587 | 448 | 686 | 16% | wide |
| `shadowsocks2022-tls-ws-duplex-8` | ferrox | xray-core-rust | 5 | 537 | 429 | 647 | 16% | wide |
| `shadowsocks2022-tls-ws-duplex-8` | xray-core | xray-core | 5 | 610 | 413 | 630 | 16% | split |
| `shadowsocks2022-tls-ws-ed-down-8` | ferrox | ferrox | 5 | 540 | 495 | 684 | 16% | split |
| `shadowsocks2022-tls-ws-up-1` | ferrox | xray-core | 5 | 197 | 149 | 203 | 12% | split |
| `shadowsocks2022-tls-xhttp-h1-down-8` | xray-core | ferrox | 5 | 192 | 143 | 202 | 13% | wide |
| `shadowsocks2022-tls-xhttp-h2-down-8` | xray-core | ferrox | 5 | 194 | 179 | 246 | 13% | split |
| `shadowsocks2022-tls-xhttp-h2-down-8` | xray-core | xray-core | 5 | 224 | 195 | 296 | 20% | split |
| `shadowsocks2022-tls-xhttp-h2-down-8` | xray-core | xray-core-rust | 5 | 134 | 125 | 188 | 17% | split |
| `shadowsocks2022-ws-down-8` | ferrox | ferrox | 5 | 1018 | 857 | 1130 | 13% | wide |
| `shadowsocks2022-ws-down-8` | ferrox | xray-core | 5 | 626 | 523 | 667 | 10% | wide |
| `shadowsocks2022-ws-duplex-8` | xray-core | ferrox | 5 | 589 | 375 | 693 | 21% | split |
| `shadowsocks2022-ws-duplex-8` | xray-core | xray-core | 5 | 301 | 236 | 362 | 17% | wide |
| `shadowsocks2022-ws-duplex-8` | xray-core | xray-core-rust | 5 | 345 | 276 | 375 | 11% | wide |
| `shadowsocks2022-xhttp-down-8` | ferrox | ferrox | 5 | 716 | 597 | 833 | 13% | wide |
| `shadowsocks2022-xhttp-down-8` | ferrox | xray-core | 5 | 425 | 299 | 477 | 18% | wide |
| `shadowsocks2022-xhttp-down-8` | xray-core | ferrox | 5 | 174 | 124 | 176 | 14% | split |
| `shadowsocks2022-xhttp-down-8` | xray-core | xray-core | 5 | 256 | 160 | 265 | 19% | split |
| `shadowsocks2022-xhttp-packets-down-8` | ferrox | xray-core | 5 | 388 | 357 | 449 | 10% | split |
| `shadowsocks2022-xhttp-streamone-down-8` | ferrox | ferrox | 5 | 821 | 607 | 953 | 20% | split |
| `shadowsocks2022-xhttp-streamup-down-8` | ferrox | ferrox | 5 | 752 | 655 | 956 | 16% | wide |
| `shadowsocks2022-xhttp-streamup-down-8` | xray-core | xray-core | 5 | 252 | 149 | 262 | 21% | split |
| `shadowtls-detour-tls-raw-down-8` | ferrox | sing-box | 5 | 500 | 118 | 522 | 41% | split |
| `shadowtls-detour-tls-raw-duplex-8` | ferrox | sing-box | 5 | 762 | 121 | 790 | 45% | split |
| `shadowtls-sni-tls-raw-down-8` | ferrox | ferrox | 5 | 765 | 639 | 861 | 13% | wide |
| `shadowtls-sni-tls-raw-up-1` | sing-box | sing-box | 5 | 329 | 245 | 332 | 12% | split |
| `shadowtls-tls-raw-up-1` | ferrox | ferrox | 5 | 404 | 335 | 426 | 10% | split |
| `shadowtls-v1-tls-raw-down-1` | ferrox | ferrox | 5 | 1422 | 1089 | 1665 | 16% | split |
| `shadowtls-v1-tls-raw-down-1` | ferrox | sing-box | 5 | 1108 | 618 | 1807 | 40% | wide |
| `shadowtls-v1-tls-raw-down-1` | sing-box | ferrox | 5 | 1475 | 1373 | 1837 | 13% | split |
| `shadowtls-v1-tls-raw-down-1` | sing-box | sing-box | 5 | 2485 | 2010 | 2628 | 10% | split |
| `shadowtls-v1-tls-raw-down-16` | ferrox | ferrox | 5 | 720 | 712 | 910 | 11% | split |
| `shadowtls-v1-tls-raw-down-16` | ferrox | sing-box | 5 | 1120 | 814 | 1234 | 16% | wide |
| `shadowtls-v1-tls-raw-down-64` | ferrox | ferrox | 5 | 610 | 407 | 721 | 20% | wide |
| `shadowtls-v1-tls-raw-down-64` | ferrox | sing-box | 5 | 713 | 537 | 837 | 19% | wide |
| `shadowtls-v1-tls-raw-down-8` | ferrox | ferrox | 5 | 1226 | 1056 | 1431 | 12% | wide |
| `shadowtls-v1-tls-raw-down-8` | ferrox | sing-box | 5 | 1709 | 1272 | 1767 | 14% | split |
| `shadowtls-v1-tls-raw-down-8` | sing-box | sing-box | 5 | 2091 | 1854 | 2424 | 11% | wide |
| `shadowtls-v1-tls-raw-duplex-8` | ferrox | ferrox | 5 | 2123 | 1746 | 2431 | 12% | wide |
| `shadowtls-v1-tls-raw-duplex-8` | ferrox | sing-box | 5 | 2386 | 1786 | 2692 | 19% | split |
| `shadowtls-v1-tls-raw-duplex-8` | sing-box | ferrox | 5 | 2233 | 1773 | 2363 | 11% | split |
| `shadowtls-v1-tls-raw-duplex-8` | sing-box | sing-box | 5 | 2868 | 2485 | 3277 | 13% | wide |
| `shadowtls-v1-tls-raw-up-1` | ferrox | ferrox | 5 | 1847 | 1479 | 1894 | 10% | split |
| `shadowtls-v1-tls-raw-up-1` | ferrox | sing-box | 5 | 1629 | 1548 | 2019 | 11% | split |
| `shadowtls-v1-tls-raw-up-1` | sing-box | ferrox | 5 | 1280 | 725 | 1461 | 24% | split |
| `shadowtls-v1-tls-raw-up-1` | sing-box | sing-box | 5 | 1463 | 1063 | 1938 | 22% | wide |
| `shadowtls-v2-tls-raw-down-1` | sing-box | ferrox | 5 | 1022 | 867 | 1172 | 11% | wide |
| `shadowtls-v2-tls-raw-down-1` | sing-box | sing-box | 5 | 1025 | 887 | 1179 | 10% | wide |
| `shadowtls-v2-tls-raw-down-16` | sing-box | ferrox | 5 | 1568 | 1199 | 1800 | 15% | wide |
| `shadowtls-v2-tls-raw-down-64` | sing-box | ferrox | 5 | 1169 | 979 | 1276 | 10% | split |
| `shadowtls-v2-tls-raw-tcp-latency-1` | ferrox | ferrox | 5 | 1 | 1 | 1 | 22% | split |
| `shadowtls-v2-tls-raw-tcp-latency-1` | sing-box | ferrox | 5 | 1 | 1 | 2 | 11% | wide |
| `shadowtls-v2-tls-raw-up-1` | ferrox | sing-box | 5 | 1412 | 1276 | 1661 | 10% | wide |
| `snell-obfs-http-raw-down-8` | ferrox | ferrox | 5 | 584 | 533 | 676 | 10% | split |
| `socks-raw-down-8` | ferrox | ferrox | 5 | 4091 | 2856 | 4277 | 16% | wide |
| `socks-raw-down-8` | ferrox | sing-box | 5 | 4000 | 2055 | 4204 | 25% | split |
| `socks-raw-down-8` | ferrox | xray-core | 5 | 3109 | 2290 | 3256 | 14% | wide |
| `socks-raw-down-8` | ferrox | xray-core-rust | 5 | 2577 | 2063 | 2658 | 11% | split |
| `socks-raw-down-8` | xray-core | ferrox | 5 | 2582 | 1916 | 2645 | 15% | split |
| `socks-raw-down-8` | xray-core | sing-box | 5 | 2883 | 2549 | 3823 | 18% | split |
| `socks-raw-down-8` | xray-core | xray-core-rust | 5 | 2409 | 1898 | 2631 | 12% | split |
| `socks-raw-down-8` | xray-core | zeronet | 5 | 3006 | 2222 | 3254 | 18% | split |
| `trojan-grpc-down-8` | ferrox | ferrox | 5 | 987 | 736 | 1038 | 13% | wide |
| `trojan-grpc-down-8` | ferrox | sing-box | 5 | 77 | 60 | 103 | 20% | split |
| `trojan-grpc-down-8` | ferrox | xray-core | 5 | 106 | 78 | 243 | 50% | split |
| `trojan-grpc-down-8` | ferrox | xray-core-rust | 5 | 632 | 531 | 754 | 12% | wide |
| `trojan-grpc-duplex-8` | ferrox | sing-box | 5 | 249 | 105 | 371 | 51% | split |
| `trojan-grpc-duplex-8` | ferrox | xray-core | 5 | 774 | 260 | 837 | 35% | split |
| `trojan-grpc-duplex-8` | ferrox | zeronet | 5 | 1376 | 986 | 1529 | 16% | split |
| `trojan-grpc-duplex-8` | xray-core | ferrox | 5 | 1028 | 982 | 1290 | 12% | split |
| `trojan-grpc-duplex-8` | xray-core | xray-core-rust | 5 | 878 | 823 | 1053 | 11% | split |
| `trojan-grpc-multi-down-8` | ferrox | ferrox | 5 | 822 | 637 | 871 | 14% | split |
| `trojan-grpc-multi-down-8` | ferrox | sing-box | 5 | 216 | 99 | 266 | 34% | wide |
| `trojan-grpc-multi-down-8` | ferrox | zeronet | 5 | 515 | 426 | 564 | 11% | wide |
| `trojan-grpc-multi-down-8` | xray-core | xray-core-rust | 5 | 945 | 834 | 1101 | 12% | wide |
| `trojan-grpc-up-1` | ferrox | zeronet | 5 | 546 | 508 | 711 | 14% | wide |
| `trojan-grpc-up-1` | xray-core | ferrox | 5 | 627 | 587 | 788 | 12% | split |
| `trojan-grpc-up-1` | xray-core | xray-core | 5 | 476 | 336 | 667 | 26% | wide |
| `trojan-grpc-up-1` | xray-core | xray-core-rust | 5 | 681 | 484 | 717 | 15% | split |
| `trojan-grpc-up-1` | xray-core | zeronet | 5 | 316 | 268 | 365 | 12% | wide |
| `trojan-httpupgrade-ed-down-8` | ferrox | ferrox | 5 | 1965 | 1933 | 2566 | 14% | split |
| `trojan-httpupgrade-ed-down-8` | ferrox | xray-core-rust | 5 | 1350 | 1172 | 1610 | 12% | split |
| `trojan-httpupgrade-ed-down-8` | xray-core | ferrox | 5 | 723 | 637 | 1070 | 23% | split |
| `trojan-httpupgrade-ed-down-8` | xray-core | xray-core | 5 | 475 | 432 | 559 | 12% | split |
| `trojan-hysteria-down-8` | ferrox | xray-core | 5 | 21 | 15 | 48 | 53% | split |
| `trojan-raw-down-64` | xray-core | ferrox | 5 | 1088 | 849 | 1340 | 18% | wide |
| `trojan-raw-down-64` | xray-core | sing-box | 5 | 951 | 775 | 1114 | 14% | wide |
| `trojan-raw-down-64` | xray-core | xray-core | 5 | 707 | 541 | 758 | 13% | wide |
| `trojan-raw-down-64` | xray-core | xray-core-rust | 5 | 1067 | 801 | 1234 | 16% | wide |
| `trojan-raw-down-64` | xray-core | zeronet | 5 | 827 | 664 | 851 | 10% | split |
| `trojan-raw-down-8` | ferrox | ferrox | 5 | 2007 | 1815 | 2551 | 16% | split |
| `trojan-raw-down-8` | xray-core | ferrox | 5 | 2277 | 2161 | 3172 | 17% | split |
| `trojan-raw-down-8` | xray-core | sing-box | 5 | 2053 | 1873 | 2409 | 9% | split |
| `trojan-raw-down-8` | xray-core | xray-core-rust | 5 | 1927 | 1869 | 2393 | 11% | split |
| `trojan-raw-duplex-8` | xray-core | sing-box | 5 | 1726 | 1303 | 1828 | 13% | wide |
| `trojan-raw-duplex-8` | xray-core | xray-core | 5 | 1038 | 710 | 1250 | 22% | wide |
| `trojan-raw-mux-down-8` | ferrox | ferrox | 5 | 1039 | 798 | 1360 | 21% | wide |
| `trojan-raw-mux-down-8` | xray-core | ferrox | 5 | 1482 | 912 | 1708 | 21% | split |
| `trojan-raw-mux-duplex-8` | ferrox | ferrox | 5 | 1106 | 800 | 1557 | 27% | wide |
| `trojan-raw-mux-duplex-8` | ferrox | xray-core-rust | 5 | 1158 | 1106 | 1440 | 11% | split |
| `trojan-raw-mux-duplex-8` | xray-core | ferrox | 5 | 2182 | 1892 | 2531 | 14% | wide |
| `trojan-raw-mux-udp-8` | ferrox | xray-core | 5 | 71 | 57 | 72 | 9% | split |
| `trojan-raw-mux-udp-8` | xray-core | ferrox | 4 | 83 | 65 | 85 | 12% | split |
| `trojan-raw-mux-udp-8` | xray-core | xray-core | 5 | 75 | 59 | 80 | 11% | split |
| `trojan-raw-mux-up-1` | ferrox | ferrox | 5 | 2230 | 1731 | 2636 | 17% | wide |
| `trojan-raw-mux-up-1` | ferrox | xray-core-rust | 5 | 1537 | 1379 | 1938 | 15% | wide |
| `trojan-raw-mux-up-1` | xray-core | ferrox | 5 | 2155 | 1744 | 2971 | 22% | split |
| `trojan-raw-udp-8` | ferrox | zeronet | 5 | 5 | 4 | 5 | 14% | split |
| `trojan-raw-udp-8` | xray-core | zeronet | 5 | 5 | 5 | 7 | 18% | split |
| `trojan-raw-up-1` | ferrox | ferrox | 5 | 1318 | 707 | 1383 | 23% | split |
| `trojan-raw-up-1` | ferrox | sing-box | 5 | 1634 | 1370 | 1978 | 14% | wide |
| `trojan-raw-up-1` | xray-core | ferrox | 5 | 1592 | 1309 | 1842 | 14% | wide |
| `trojan-raw-up-1` | xray-core | sing-box | 5 | 1341 | 654 | 1493 | 29% | wide |
| `trojan-raw-up-1` | xray-core | xray-core-rust | 5 | 1342 | 1293 | 1824 | 15% | split |
| `trojan-raw-up-1` | xray-core | zeronet | 5 | 789 | 622 | 982 | 19% | wide |
| `trojan-reality-raw-down-8` | xray-core | sing-box | 5 | 354 | 268 | 360 | 12% | split |
| `trojan-tls-grpc-down-8` | ferrox | ferrox | 5 | 782 | 594 | 798 | 12% | split |
| `trojan-tls-grpc-down-8` | ferrox | sing-box | 5 | 65 | 49 | 91 | 23% | split |
| `trojan-tls-grpc-down-8` | ferrox | xray-core | 5 | 54 | 44 | 364 | 96% | split |
| `trojan-tls-grpc-down-8` | xray-core | ferrox | 5 | 533 | 499 | 657 | 11% | split |
| `trojan-tls-grpc-down-8` | xray-core | xray-core-rust | 5 | 479 | 426 | 626 | 16% | wide |
| `trojan-tls-grpc-duplex-8` | ferrox | sing-box | 5 | 154 | 145 | 279 | 32% | split |
| `trojan-tls-grpc-duplex-8` | ferrox | xray-core | 5 | 604 | 70 | 653 | 49% | split |
| `trojan-tls-grpc-duplex-8` | ferrox | zeronet | 5 | 983 | 720 | 1095 | 17% | wide |
| `trojan-tls-grpc-duplex-8` | xray-core | xray-core | 5 | 648 | 524 | 680 | 11% | split |
| `trojan-tls-grpc-multi-down-8` | ferrox | sing-box | 5 | 129 | 84 | 137 | 24% | split |
| `trojan-tls-grpc-multi-down-8` | xray-core | xray-core | 5 | 489 | 390 | 498 | 10% | split |
| `trojan-tls-grpc-up-1` | ferrox | xray-core-rust | 5 | 1079 | 573 | 1192 | 31% | split |
| `trojan-tls-grpc-up-1` | xray-core | zeronet | 5 | 501 | 444 | 626 | 13% | split |
| `trojan-tls-httpupgrade-down-8` | ferrox | ferrox | 5 | 1061 | 668 | 1138 | 23% | split |
| `trojan-tls-httpupgrade-ed-down-8` | ferrox | ferrox | 5 | 1458 | 1119 | 1852 | 19% | wide |
| `trojan-tls-raw-duplex-8` | ferrox | ferrox | 5 | 1165 | 953 | 1455 | 16% | wide |
| `trojan-tls-raw-up-1` | ferrox | sing-box | 5 | 530 | 443 | 681 | 17% | wide |
| `trojan-tls-raw-up-1` | ferrox | xray-core | 5 | 465 | 294 | 508 | 23% | split |
| `trojan-tls-raw-up-1` | ferrox | xray-core-rust | 5 | 591 | 483 | 613 | 9% | split |
| `trojan-tls-raw-up-1` | xray-core | zeronet | 5 | 595 | 542 | 693 | 11% | wide |
| `trojan-tls-ws-down-8` | ferrox | sing-box | 5 | 723 | 448 | 764 | 19% | split |
| `trojan-tls-ws-duplex-8` | ferrox | ferrox | 5 | 1206 | 828 | 1323 | 18% | wide |
| `trojan-tls-ws-duplex-8` | ferrox | xray-core | 5 | 319 | 257 | 324 | 9% | split |
| `trojan-tls-ws-duplex-8` | ferrox | zeronet | 5 | 778 | 653 | 874 | 10% | split |
| `trojan-tls-ws-ed-down-8` | ferrox | ferrox | 5 | 1792 | 1435 | 1872 | 11% | wide |
| `trojan-tls-ws-up-1` | ferrox | sing-box | 5 | 420 | 401 | 637 | 23% | split |
| `trojan-tls-ws-up-1` | ferrox | xray-core | 5 | 156 | 138 | 219 | 18% | split |
| `trojan-tls-ws-up-1` | ferrox | zeronet | 5 | 672 | 444 | 701 | 17% | split |
| `trojan-tls-ws-up-1` | xray-core | ferrox | 5 | 506 | 365 | 713 | 25% | wide |
| `trojan-tls-ws-up-1` | xray-core | zeronet | 5 | 402 | 255 | 480 | 25% | wide |
| `trojan-tls-xhttp-h1-down-8` | xray-core | zeronet | 5 | 161 | 91 | 164 | 21% | split |
| `trojan-tls-xhttp-h2-down-8` | ferrox | ferrox | 5 | 539 | 444 | 586 | 10% | wide |
| `trojan-tls-xhttp-h3-down-8` | xray-core | xray-core-rust | 5 | 40 | 27 | 40 | 16% | split |
| `trojan-ws-down-8` | ferrox | sing-box | 5 | 1001 | 833 | 1046 | 9% | split |
| `trojan-ws-down-8` | ferrox | xray-core-rust | 5 | 862 | 683 | 955 | 12% | wide |
| `trojan-ws-down-8` | xray-core | zeronet | 5 | 1236 | 1148 | 1489 | 11% | wide |
| `trojan-ws-duplex-8` | ferrox | ferrox | 5 | 1071 | 976 | 1275 | 10% | wide |
| `trojan-ws-duplex-8` | ferrox | sing-box | 5 | 660 | 631 | 788 | 11% | wide |
| `trojan-ws-duplex-8` | ferrox | xray-core-rust | 5 | 574 | 16 | 664 | 88% | split |
| `trojan-ws-duplex-8` | ferrox | zeronet | 5 | 770 | 720 | 1100 | 19% | split |
| `trojan-ws-ed-down-8` | ferrox | ferrox | 5 | 1298 | 1124 | 1502 | 12% | wide |
| `trojan-ws-ed-down-8` | ferrox | sing-box | 5 | 958 | 801 | 1152 | 13% | wide |
| `trojan-ws-ed-down-8` | ferrox | xray-core-rust | 5 | 977 | 919 | 1204 | 11% | split |
| `trojan-ws-ed-down-8` | ferrox | zeronet | 5 | 1124 | 951 | 1434 | 16% | split |
| `trojan-ws-up-1` | ferrox | ferrox | 5 | 733 | 702 | 1375 | 32% | split |
| `trojan-ws-up-1` | ferrox | zeronet | 5 | 1207 | 963 | 1254 | 11% | wide |
| `trojan-ws-up-1` | xray-core | sing-box | 5 | 1037 | 829 | 1234 | 14% | wide |
| `trojan-xhttp-down-8` | ferrox | ferrox | 5 | 1503 | 1172 | 2118 | 25% | wide |
| `trojan-xhttp-down-8` | ferrox | xray-core | 5 | 499 | 414 | 529 | 9% | split |
| `trojan-xhttp-down-8` | ferrox | xray-core-rust | 4 | 1301 | 1016 | 1430 | 15% | wide |
| `trojan-xhttp-down-8` | xray-core | xray-core-rust | 5 | 345 | 225 | 354 | 17% | split |
| `trojan-xhttp-down-8` | xray-core | zeronet | 5 | 328 | 251 | 347 | 12% | split |
| `trojan-xhttp-packets-down-8` | ferrox | ferrox | 5 | 1616 | 1337 | 1974 | 17% | wide |
| `trojan-xhttp-packets-down-8` | ferrox | xray-core | 5 | 523 | 435 | 569 | 13% | split |
| `trojan-xhttp-packets-down-8` | ferrox | xray-core-rust | 4 | 1221 | 1103 | 1685 | 20% | split |
| `trojan-xhttp-streamone-down-8` | ferrox | xray-core | 5 | 296 | 210 | 321 | 15% | split |
| `trojan-xhttp-streamone-down-8` | ferrox | xray-core-rust | 5 | 481 | 431 | 582 | 11% | split |
| `trojan-xhttp-streamup-down-8` | ferrox | ferrox | 5 | 1181 | 937 | 1521 | 18% | wide |
| `tuic-raw-duplex-8` | ferrox | ferrox | 5 | 19 | 12 | 21 | 20% | split |
| `tuic-raw-duplex-8` | ferrox | sing-box | 5 | 69 | 51 | 72 | 13% | split |
| `tuic-raw-duplex-8` | ferrox | xray-core-rust | 5 | 58 | 41 | 102 | 39% | wide |
| `tuic-raw-duplex-8` | ferrox | zeronet | 5 | 54 | 53 | 76 | 17% | split |
| `tuic-raw-udp-8` | ferrox | ferrox | 4 | 12 | 10 | 14 | 20% | split |
| `tuic-raw-udp-8` | ferrox | sing-box | 5 | 29 | 19 | 33 | 18% | split |
| `tuic-raw-udp-8` | sing-box | ferrox | 5 | 13 | 11 | 15 | 12% | wide |
| `tuic-raw-udp-8` | sing-box | zeronet | 5 | 10 | 7 | 11 | 14% | split |
| `tuic-raw-up-1` | ferrox | ferrox | 5 | 11 | 6 | 18 | 44% | wide |
| `tuic-raw-up-1` | ferrox | xray-core-rust | 5 | 15 | 11 | 17 | 14% | split |
| `tuic-raw-up-1` | ferrox | zeronet | 5 | 16 | 12 | 17 | 14% | split |
| `vless-encryption-raw-down-8` | ferrox | ferrox | 5 | 544 | 502 | 712 | 15% | wide |
| `vless-encryption-raw-down-8` | ferrox | ferrox-splice | 5 | 599 | 443 | 810 | 25% | wide |
| `vless-encryption-raw-down-8` | ferrox | xray-core-rust | 5 | 381 | 295 | 500 | 20% | wide |
| `vless-encryption-reality-raw-down-8` | ferrox | ferrox-splice | 5 | 278 | 238 | 332 | 15% | split |
| `vless-encryption-reality-raw-down-8` | xray-core | ferrox | 5 | 268 | 155 | 274 | 24% | split |
| `vless-encryption-reality-raw-down-8` | xray-core | ferrox-splice | 5 | 255 | 189 | 280 | 17% | wide |
| `vless-encryption-reality-raw-down-8` | xray-core | xray-core | 5 | 142 | 112 | 143 | 10% | split |
| `vless-encryption-reality-raw-down-8` | xray-core | xray-core-rust | 5 | 169 | 152 | 225 | 18% | split |
| `vless-encryption-reality-raw-down-8` | xray-core | zeronet | 5 | 156 | 115 | 162 | 16% | split |
| `vless-encryption-tls-raw-down-8` | ferrox | ferrox | 5 | 265 | 258 | 399 | 21% | split |
| `vless-encryption-tls-raw-down-8` | ferrox | ferrox-splice | 5 | 286 | 268 | 399 | 18% | split |
| `vless-encryption-tls-raw-down-8` | xray-core | ferrox | 5 | 270 | 224 | 283 | 9% | split |
| `vless-encryption-tls-raw-down-8` | xray-core | ferrox-splice | 5 | 268 | 202 | 281 | 15% | split |
| `vless-encryption-tls-raw-down-8` | xray-core | xray-core-rust | 5 | 195 | 152 | 207 | 12% | wide |
| `vless-encryption-tls-raw-down-8` | xray-core | zeronet | 5 | 184 | 151 | 190 | 11% | split |
| `vless-grpc-down-8` | ferrox | ferrox | 5 | 702 | 599 | 752 | 9% | split |
| `vless-grpc-down-8` | ferrox | ferrox-splice | 5 | 698 | 668 | 849 | 10% | split |
| `vless-grpc-down-8` | ferrox | sing-box | 5 | 43 | 28 | 48 | 23% | split |
| `vless-grpc-down-8` | ferrox | xray-core | 5 | 40 | 33 | 109 | 61% | split |
| `vless-grpc-down-8` | ferrox | zeronet | 5 | 385 | 287 | 395 | 12% | split |
| `vless-grpc-down-8` | xray-core | xray-core | 5 | 123 | 109 | 140 | 10% | wide |
| `vless-grpc-down-8` | xray-core | xray-core-rust | 5 | 411 | 337 | 434 | 10% | split |
| `vless-grpc-down-8` | xray-core | zeronet | 5 | 384 | 257 | 420 | 17% | split |
| `vless-grpc-duplex-8` | ferrox | sing-box | 5 | 120 | 108 | 159 | 17% | wide |
| `vless-grpc-duplex-8` | ferrox | xray-core | 5 | 494 | 64 | 541 | 48% | split |
| `vless-grpc-duplex-8` | ferrox | zeronet | 4 | 755 | 681 | 906 | 14% | split |
| `vless-grpc-duplex-8` | xray-core | ferrox | 5 | 562 | 345 | 597 | 26% | split |
| `vless-grpc-duplex-8` | xray-core | xray-core-rust | 5 | 682 | 578 | 775 | 12% | wide |
| `vless-grpc-multi-down-8` | ferrox | ferrox | 5 | 710 | 590 | 763 | 10% | wide |
| `vless-grpc-multi-down-8` | ferrox | sing-box | 5 | 34 | 28 | 41 | 15% | split |
| `vless-grpc-multi-down-8` | xray-core | ferrox | 5 | 425 | 279 | 481 | 19% | split |
| `vless-grpc-multi-down-8` | xray-core | xray-core-rust | 5 | 374 | 213 | 397 | 22% | split |
| `vless-grpc-up-1` | ferrox | ferrox-splice | 5 | 1027 | 729 | 1067 | 14% | split |
| `vless-grpc-up-1` | ferrox | zeronet | 5 | 682 | 537 | 729 | 11% | split |
| `vless-grpc-up-1` | xray-core | ferrox | 5 | 112 | 89 | 216 | 42% | split |
| `vless-grpc-up-1` | xray-core | ferrox-splice | 5 | 93 | 88 | 127 | 16% | wide |
| `vless-grpc-up-1` | xray-core | xray-core-rust | 5 | 789 | 613 | 804 | 11% | split |
| `vless-httpupgrade-down-8` | ferrox | ferrox-splice | 5 | 2338 | 2200 | 2768 | 9% | split |
| `vless-httpupgrade-down-8` | ferrox | sing-box | 5 | 2317 | 1817 | 2784 | 17% | wide |
| `vless-httpupgrade-down-8` | ferrox | xray-core-rust | 5 | 1264 | 916 | 1331 | 14% | split |
| `vless-httpupgrade-down-8` | xray-core | ferrox-splice | 5 | 501 | 288 | 542 | 22% | split |
| `vless-httpupgrade-down-8` | xray-core | sing-box | 5 | 1174 | 1028 | 1359 | 10% | wide |
| `vless-httpupgrade-duplex-8` | ferrox | xray-core-rust | 5 | 1187 | 1049 | 1381 | 10% | wide |
| `vless-httpupgrade-ed-down-8` | ferrox | xray-core-rust | 5 | 1100 | 598 | 1437 | 30% | wide |
| `vless-httpupgrade-ed-down-8` | xray-core | ferrox-splice | 5 | 502 | 331 | 521 | 23% | split |
| `vless-httpupgrade-up-1` | ferrox | ferrox | 5 | 1340 | 1219 | 1578 | 10% | split |
| `vless-httpupgrade-up-1` | ferrox | ferrox-splice | 5 | 1396 | 1211 | 1706 | 14% | split |
| `vless-httpupgrade-up-1` | ferrox | xray-core | 5 | 541 | 462 | 762 | 23% | split |
| `vless-httpupgrade-up-1` | ferrox | xray-core-rust | 5 | 864 | 782 | 1006 | 10% | split |
| `vless-httpupgrade-up-1` | ferrox | zeronet | 5 | 1047 | 792 | 1229 | 19% | split |
| `vless-hysteria-down-8` | ferrox | xray-core | 5 | 27 | 25 | 44 | 26% | split |
| `vless-hysteria-duplex-8` | ferrox | ferrox | 5 | 46 | 39 | 58 | 18% | split |
| `vless-hysteria-duplex-8` | ferrox | ferrox-splice | 5 | 48 | 40 | 57 | 13% | wide |
| `vless-hysteria-duplex-8` | ferrox | xray-core | 5 | 35 | 32 | 55 | 25% | split |
| `vless-hysteria-duplex-8` | xray-core | ferrox | 5 | 89 | 83 | 111 | 12% | split |
| `vless-hysteria-duplex-8` | xray-core | ferrox-splice | 5 | 98 | 58 | 110 | 23% | split |
| `vless-hysteria-up-1` | ferrox | ferrox-splice | 5 | 50 | 42 | 55 | 11% | wide |
| `vless-hysteria-up-1` | xray-core | ferrox-splice | 5 | 3 | 3 | 4 | 13% | split |
| `vless-hysteria-up-1` | xray-core | xray-core | 5 | 30 | 24 | 85 | 61% | split |
| `vless-kcp-down-8` | xray-core | xray-core-rust | 5 | 19 | 17 | 23 | 12% | split |
| `vless-kcp-duplex-8` | xray-core | xray-core | 5 | 58 | 48 | 61 | 11% | split |
| `vless-raw-down-1` | ferrox | ferrox | 5 | 1038 | 871 | 1196 | 14% | wide |
| `vless-raw-down-1` | ferrox | ferrox-splice | 5 | 862 | 853 | 1079 | 10% | split |
| `vless-raw-down-1` | ferrox | sing-box | 5 | 1682 | 1309 | 2033 | 18% | wide |
| `vless-raw-down-1` | xray-core | sing-box | 5 | 1019 | 916 | 1491 | 21% | split |
| `vless-raw-down-16` | ferrox | sing-box | 5 | 1023 | 865 | 1160 | 12% | wide |
| `vless-raw-down-64` | ferrox | ferrox-splice | 5 | 276 | 168 | 435 | 41% | wide |
| `vless-raw-down-8` | ferrox | ferrox | 5 | 963 | 778 | 1069 | 13% | wide |
| `vless-raw-down-8` | ferrox | sing-box | 5 | 952 | 767 | 1342 | 21% | wide |
| `vless-raw-down-8` | ferrox | xray-core-rust | 5 | 720 | 554 | 749 | 12% | split |
| `vless-raw-duplex-16` | ferrox | sing-box | 5 | 1035 | 879 | 1389 | 18% | wide |
| `vless-raw-duplex-16` | ferrox | xray-core-rust | 5 | 901 | 866 | 1149 | 12% | split |
| `vless-raw-duplex-16` | xray-core | ferrox | 5 | 908 | 681 | 1836 | 42% | split |
| `vless-raw-duplex-16` | xray-core | ferrox-splice | 5 | 974 | 728 | 1692 | 34% | split |
| `vless-raw-duplex-16` | xray-core | sing-box | 5 | 1737 | 1486 | 1864 | 9% | split |
| `vless-raw-duplex-16` | xray-core | xray-core | 5 | 1327 | 996 | 1600 | 17% | wide |
| `vless-raw-duplex-16` | xray-core | xray-core-rust | 5 | 1031 | 665 | 1196 | 22% | wide |
| `vless-raw-duplex-8` | ferrox | sing-box | 5 | 1196 | 939 | 1296 | 12% | split |
| `vless-raw-duplex-8` | ferrox | xray-core | 5 | 837 | 738 | 1119 | 17% | wide |
| `vless-raw-duplex-8` | ferrox | zeronet | 5 | 1260 | 1132 | 1527 | 12% | split |
| `vless-raw-mixed-8` | ferrox | ferrox | 5 | 7 | 5 | 12 | 36% | wide |
| `vless-raw-mixed-8` | ferrox | ferrox-splice | 3 | 8 | 7 | 9 | 13% | split |
| `vless-raw-mixed-8` | ferrox | sing-box | 5 | 8 | 7 | 11 | 20% | split |
| `vless-raw-mixed-8` | xray-core | ferrox | 5 | 20 | 18 | 33 | 26% | split |
| `vless-raw-mixed-8` | xray-core | ferrox-splice | 4 | 24 | 17 | 33 | 28% | wide |
| `vless-raw-mixed-8` | xray-core | sing-box | 5 | 29 | 18 | 35 | 24% | wide |
| `vless-raw-mux-down-8` | xray-core | ferrox | 5 | 177 | 143 | 182 | 9% | split |
| `vless-raw-mux-down-8` | xray-core | ferrox-splice | 5 | 178 | 142 | 185 | 10% | split |
| `vless-raw-mux-down-8` | xray-core | xray-core | 5 | 162 | 123 | 167 | 12% | split |
| `vless-raw-mux-down-8` | xray-core | xray-core-rust | 5 | 204 | 139 | 215 | 16% | split |
| `vless-raw-mux-duplex-8` | ferrox | ferrox | 5 | 560 | 401 | 1077 | 42% | split |
| `vless-raw-mux-duplex-8` | ferrox | ferrox-splice | 5 | 465 | 320 | 530 | 20% | wide |
| `vless-raw-mux-mixed-8` | ferrox | ferrox | 5 | 18 | 15 | 35 | 40% | split |
| `vless-raw-mux-mixed-8` | ferrox | ferrox-splice | 5 | 16 | 14 | 34 | 44% | split |
| `vless-raw-mux-mixed-8` | xray-core | ferrox | 5 | 30 | 19 | 34 | 19% | split |
| `vless-raw-mux-mixed-8` | xray-core | ferrox-splice | 5 | 25 | 19 | 32 | 24% | wide |
| `vless-raw-mux-udp-8` | ferrox | ferrox | 5 | 32 | 20 | 33 | 18% | split |
| `vless-raw-mux-udp-8` | xray-core | zeronet | 5 | 4 | 2 | 4 | 25% | split |
| `vless-raw-mux-up-1` | ferrox | ferrox | 5 | 889 | 809 | 1058 | 11% | split |
| `vless-raw-mux-up-1` | ferrox | ferrox-splice | 5 | 875 | 778 | 1063 | 13% | wide |
| `vless-raw-mux-up-1` | ferrox | xray-core-rust | 5 | 222 | 174 | 225 | 11% | split |
| `vless-raw-mux-up-1` | xray-core | ferrox | 5 | 986 | 908 | 1143 | 11% | split |
| `vless-raw-mux-up-1` | xray-core | ferrox-splice | 5 | 1103 | 789 | 1180 | 16% | wide |
| `vless-raw-mux-up-1` | xray-core | xray-core | 5 | 905 | 830 | 1054 | 10% | split |
| `vless-raw-routed-down-8` | ferrox | ferrox | 5 | 1082 | 836 | 1108 | 11% | wide |
| `vless-raw-routed-down-8` | ferrox | ferrox-splice | 5 | 1037 | 839 | 1183 | 14% | wide |
| `vless-raw-routed-down-8` | ferrox | xray-core-rust | 5 | 629 | 603 | 776 | 11% | split |
| `vless-raw-routed-down-8` | xray-core | ferrox | 5 | 1043 | 857 | 1124 | 10% | split |
| `vless-raw-setup-1k` | ferrox | ferrox | 5 | 0 | 0 | 1 | 51% | split |
| `vless-raw-setup-1k` | ferrox | ferrox-splice | 5 | 0 | 0 | 2 | 95% | split |
| `vless-raw-setup-1k` | ferrox | sing-box | 5 | 0 | 0 | 2 | 81% | split |
| `vless-raw-setup-1k` | ferrox | xray-core-rust | 5 | 1 | 0 | 1 | 52% | split |
| `vless-raw-setup-1k` | xray-core | ferrox | 5 | 0 | 0 | 3 | 125% | split |
| `vless-raw-setup-1k` | xray-core | ferrox-splice | 5 | 0 | 0 | 3 | 104% | split |
| `vless-raw-setup-1k` | xray-core | sing-box | 5 | 1 | 0 | 1 | 45% | split |
| `vless-raw-setup-1k` | xray-core | xray-core-rust | 5 | 0 | 0 | 1 | 21% | split |
| `vless-raw-tcp-latency-1` | xray-core | ferrox | 5 | 1 | 1 | 1 | 14% | split |
| `vless-raw-tcp-latency-1` | xray-core | xray-core | 5 | 1 | 1 | 1 | 11% | split |
| `vless-raw-udp-8` | ferrox | ferrox | 5 | 22 | 20 | 26 | 11% | split |
| `vless-raw-udp-8` | ferrox | ferrox-splice | 5 | 27 | 16 | 27 | 27% | split |
| `vless-raw-udp-8` | ferrox | xray-core | 5 | 45 | 37 | 46 | 9% | split |
| `vless-raw-udp-8` | xray-core | ferrox-splice | 5 | 57 | 45 | 57 | 9% | split |
| `vless-raw-udp-8` | xray-core | zeronet | 4 | 8 | 7 | 10 | 13% | split |
| `vless-raw-up-1` | ferrox | ferrox | 5 | 1463 | 1319 | 1789 | 12% | split |
| `vless-raw-up-1` | ferrox | ferrox-splice | 5 | 1573 | 1213 | 1597 | 12% | split |
| `vless-raw-up-1` | ferrox | sing-box | 5 | 1420 | 1007 | 1692 | 23% | wide |
| `vless-raw-up-1` | ferrox | xray-core | 5 | 1127 | 603 | 1416 | 31% | wide |
| `vless-raw-up-1` | xray-core | ferrox | 5 | 837 | 673 | 886 | 10% | split |
| `vless-raw-up-1` | xray-core | sing-box | 5 | 751 | 561 | 1007 | 23% | split |
| `vless-raw-up-1` | xray-core | xray-core | 5 | 816 | 625 | 915 | 14% | wide |
| `vless-reality-grpc-down-8` | ferrox | ferrox | 5 | 575 | 451 | 642 | 13% | split |
| `vless-reality-grpc-down-8` | ferrox | ferrox-splice | 5 | 498 | 429 | 597 | 12% | split |
| `vless-reality-grpc-down-8` | ferrox | sing-box | 5 | 38 | 30 | 43 | 13% | split |
| `vless-reality-grpc-down-8` | ferrox | xray-core | 5 | 46 | 29 | 90 | 52% | split |
| `vless-reality-raw-duplex-8` | ferrox | ferrox | 5 | 1365 | 1234 | 2162 | 24% | split |
| `vless-reality-raw-duplex-8` | ferrox | ferrox-splice | 5 | 1600 | 1244 | 1737 | 13% | wide |
| `vless-reality-raw-duplex-8` | ferrox | sing-box | 5 | 1133 | 995 | 1338 | 11% | wide |
| `vless-reality-raw-duplex-8` | ferrox | xray-core | 5 | 774 | 659 | 1028 | 21% | split |
| `vless-reality-raw-duplex-8` | ferrox | xray-core-rust | 5 | 1191 | 915 | 1413 | 17% | wide |
| `vless-reality-raw-duplex-8` | ferrox | zeronet | 5 | 594 | 486 | 709 | 15% | wide |
| `vless-reality-raw-up-1` | ferrox | ferrox-splice | 5 | 1483 | 1439 | 1844 | 12% | split |
| `vless-reality-raw-up-1` | ferrox | sing-box | 5 | 1382 | 1247 | 1567 | 8% | split |
| `vless-reality-raw-up-1` | ferrox | xray-core | 5 | 968 | 887 | 1236 | 15% | split |
| `vless-reality-raw-up-1` | xray-core | ferrox | 5 | 695 | 539 | 766 | 15% | split |
| `vless-reality-raw-up-1` | xray-core | sing-box | 5 | 713 | 620 | 788 | 9% | split |
| `vless-reality-raw-up-1` | xray-core | xray-core | 5 | 497 | 475 | 629 | 12% | split |
| `vless-reality-raw-up-1` | xray-core | xray-core-rust | 5 | 429 | 411 | 518 | 10% | split |
| `vless-reality-xhttp-down-8` | ferrox | ferrox | 5 | 151 | 119 | 179 | 19% | wide |
| `vless-reality-xhttp-down-8` | ferrox | ferrox-splice | 5 | 143 | 135 | 173 | 10% | split |
| `vless-reality-xhttp-down-8` | ferrox | xray-core | 5 | 75 | 48 | 83 | 21% | wide |
| `vless-reality-xhttp-down-8` | ferrox | zeronet | 5 | 109 | 86 | 136 | 20% | wide |
| `vless-tls-grpc-down-8` | ferrox | ferrox | 5 | 679 | 499 | 713 | 15% | split |
| `vless-tls-grpc-down-8` | ferrox | ferrox-splice | 5 | 568 | 531 | 813 | 19% | split |
| `vless-tls-grpc-down-8` | ferrox | sing-box | 5 | 41 | 36 | 58 | 20% | split |
| `vless-tls-grpc-down-8` | ferrox | xray-core | 5 | 40 | 13 | 120 | 79% | split |
| `vless-tls-grpc-down-8` | ferrox | xray-core-rust | 5 | 403 | 323 | 532 | 21% | wide |
| `vless-tls-grpc-down-8` | ferrox | zeronet | 5 | 398 | 352 | 467 | 10% | wide |
| `vless-tls-grpc-down-8` | xray-core | ferrox | 5 | 480 | 395 | 512 | 10% | wide |
| `vless-tls-grpc-down-8` | xray-core | ferrox-splice | 5 | 472 | 372 | 504 | 11% | split |
| `vless-tls-grpc-down-8` | xray-core | xray-core-rust | 5 | 354 | 340 | 458 | 13% | split |
| `vless-tls-grpc-down-8` | xray-core | zeronet | 5 | 349 | 328 | 430 | 12% | split |
| `vless-tls-grpc-duplex-8` | ferrox | sing-box | 5 | 124 | 74 | 160 | 28% | wide |
| `vless-tls-grpc-duplex-8` | ferrox | xray-core | 5 | 284 | 23 | 419 | 76% | split |
| `vless-tls-grpc-duplex-8` | ferrox | xray-core-rust | 2 | 576 | 535 | 617 | 10% | wide |
| `vless-tls-grpc-duplex-8` | xray-core | xray-core | 5 | 424 | 340 | 457 | 11% | split |
| `vless-tls-grpc-duplex-8` | xray-core | xray-core-rust | 5 | 618 | 570 | 715 | 9% | split |
| `vless-tls-grpc-multi-down-8` | ferrox | ferrox | 5 | 514 | 438 | 573 | 10% | wide |
| `vless-tls-grpc-multi-down-8` | ferrox | ferrox-splice | 5 | 481 | 400 | 582 | 13% | wide |
| `vless-tls-grpc-multi-down-8` | ferrox | sing-box | 5 | 32 | 24 | 40 | 19% | wide |
| `vless-tls-grpc-multi-down-8` | ferrox | xray-core | 5 | 90 | 71 | 139 | 30% | split |
| `vless-tls-grpc-multi-down-8` | ferrox | xray-core-rust | 5 | 344 | 282 | 384 | 12% | wide |
| `vless-tls-grpc-multi-down-8` | xray-core | ferrox | 5 | 237 | 218 | 344 | 22% | split |
| `vless-tls-grpc-multi-down-8` | xray-core | ferrox-splice | 5 | 345 | 234 | 349 | 15% | split |
| `vless-tls-grpc-multi-down-8` | xray-core | xray-core | 5 | 147 | 112 | 153 | 12% | split |
| `vless-tls-grpc-multi-down-8` | xray-core | xray-core-rust | 5 | 312 | 215 | 331 | 19% | split |
| `vless-tls-grpc-multi-down-8` | xray-core | zeronet | 5 | 314 | 232 | 333 | 16% | split |
| `vless-tls-grpc-up-1` | xray-core | zeronet | 5 | 314 | 291 | 371 | 11% | wide |
| `vless-tls-httpupgrade-down-8` | ferrox | ferrox | 5 | 850 | 635 | 1110 | 24% | wide |
| `vless-tls-httpupgrade-down-8` | ferrox | ferrox-splice | 5 | 834 | 660 | 981 | 14% | split |
| `vless-tls-httpupgrade-down-8` | ferrox | xray-core-rust | 5 | 501 | 428 | 637 | 17% | wide |
| `vless-tls-httpupgrade-ed-down-8` | ferrox | ferrox | 5 | 875 | 620 | 1092 | 20% | wide |
| `vless-tls-httpupgrade-ed-down-8` | ferrox | ferrox-splice | 5 | 1049 | 639 | 1134 | 25% | split |
| `vless-tls-httpupgrade-ed-down-8` | ferrox | xray-core-rust | 5 | 442 | 401 | 562 | 15% | split |
| `vless-tls-raw-down-64` | ferrox | sing-box | 5 | 508 | 380 | 517 | 12% | split |
| `vless-tls-raw-down-64` | ferrox | zeronet | 5 | 409 | 322 | 499 | 19% | wide |
| `vless-tls-raw-down-64` | xray-core | ferrox | 5 | 475 | 383 | 479 | 9% | split |
| `vless-tls-raw-down-64` | xray-core | ferrox-splice | 5 | 454 | 363 | 477 | 12% | split |
| `vless-tls-raw-duplex-16` | ferrox | ferrox | 5 | 955 | 736 | 1060 | 14% | wide |
| `vless-tls-raw-duplex-16` | ferrox | ferrox-splice | 5 | 1265 | 845 | 1471 | 24% | split |
| `vless-tls-raw-duplex-16` | ferrox | sing-box | 5 | 662 | 521 | 817 | 19% | split |
| `vless-tls-raw-duplex-16` | ferrox | xray-core-rust | 5 | 699 | 622 | 833 | 11% | wide |
| `vless-tls-raw-duplex-16` | ferrox | zeronet | 5 | 1084 | 896 | 1264 | 14% | wide |
| `vless-tls-raw-duplex-8` | ferrox | ferrox | 5 | 1318 | 1088 | 1361 | 9% | split |
| `vless-tls-raw-duplex-8` | ferrox | ferrox-splice | 5 | 1180 | 984 | 1283 | 12% | split |
| `vless-tls-raw-up-1` | ferrox | ferrox | 5 | 656 | 539 | 742 | 11% | wide |
| `vless-tls-raw-up-1` | ferrox | ferrox-splice | 5 | 654 | 598 | 800 | 11% | split |
| `vless-tls-raw-up-1` | ferrox | sing-box | 5 | 435 | 417 | 566 | 16% | split |
| `vless-tls-raw-up-1` | ferrox | xray-core | 5 | 244 | 239 | 493 | 38% | split |
| `vless-tls-ws-down-8` | ferrox | xray-core-rust | 5 | 402 | 343 | 462 | 12% | wide |
| `vless-tls-ws-duplex-8` | ferrox | ferrox-splice | 5 | 1031 | 766 | 1142 | 14% | wide |
| `vless-tls-ws-ed-down-8` | xray-core | sing-box | 5 | 280 | 162 | 311 | 23% | split |
| `vless-tls-ws-ed-down-8` | xray-core | zeronet | 5 | 358 | 259 | 385 | 18% | split |
| `vless-tls-ws-up-1` | ferrox | ferrox | 5 | 1078 | 893 | 1209 | 11% | wide |
| `vless-tls-ws-up-1` | ferrox | xray-core | 5 | 351 | 243 | 357 | 15% | split |
| `vless-tls-ws-up-1` | xray-core | ferrox | 5 | 319 | 272 | 407 | 18% | wide |
| `vless-tls-ws-up-1` | xray-core | ferrox-splice | 5 | 325 | 250 | 402 | 21% | wide |
| `vless-tls-ws-up-1` | xray-core | sing-box | 5 | 382 | 296 | 431 | 13% | split |
| `vless-tls-ws-up-1` | xray-core | xray-core | 5 | 124 | 110 | 146 | 12% | wide |
| `vless-tls-ws-up-1` | xray-core | xray-core-rust | 5 | 179 | 150 | 200 | 12% | wide |
| `vless-tls-ws-up-1` | xray-core | zeronet | 5 | 381 | 291 | 416 | 15% | wide |
| `vless-tls-xhttp-h1-down-8` | ferrox | xray-core-rust | 5 | 563 | 464 | 746 | 21% | split |
| `vless-tls-xhttp-h2-down-8` | ferrox | xray-core-rust | 5 | 698 | 559 | 816 | 16% | wide |
| `vless-tls-xhttp-h2-streamone-mux-down-8` | ferrox | ferrox | 5 | 159 | 120 | 405 | 58% | split |
| `vless-tls-xhttp-h2-streamone-mux-down-8` | ferrox | ferrox-splice | 5 | 147 | 127 | 346 | 47% | split |
| `vless-tls-xhttp-h2-streamone-mux-down-8` | ferrox | xray-core | 5 | 82 | 70 | 110 | 18% | split |
| `vless-tls-xhttp-h2-streamone-mux-down-8` | ferrox | xray-core-rust | 5 | 521 | 361 | 595 | 19% | wide |
| `vless-tls-xhttp-h2-streamone-mux-down-8` | ferrox | zeronet | 5 | 124 | 110 | 203 | 27% | wide |
| `vless-tls-xhttp-h2-streamone-mux-down-8` | xray-core | ferrox | 5 | 171 | 38 | 174 | 41% | split |
| `vless-tls-xhttp-h2-streamone-mux-duplex-8` | ferrox | ferrox | 5 | 683 | 517 | 1301 | 38% | split |
| `vless-tls-xhttp-h2-streamone-mux-duplex-8` | ferrox | ferrox-splice | 5 | 959 | 665 | 1231 | 21% | wide |
| `vless-tls-xhttp-h2-streamone-mux-duplex-8` | ferrox | xray-core | 5 | 501 | 430 | 673 | 18% | split |
| `vless-tls-xhttp-h2-streamone-mux-duplex-8` | ferrox | zeronet | 5 | 740 | 707 | 1250 | 27% | split |
| `vless-tls-xhttp-h2-streamone-mux-duplex-8` | xray-core | ferrox | 5 | 606 | 141 | 635 | 41% | split |
| `vless-tls-xhttp-h2-streamone-mux-up-1` | ferrox | ferrox | 5 | 1332 | 1201 | 1686 | 14% | wide |
| `vless-tls-xhttp-h3-down-8` | ferrox | ferrox | 5 | 67 | 53 | 72 | 11% | split |
| `vless-tls-xhttp-h3-down-8` | ferrox | xray-core | 5 | 99 | 77 | 106 | 13% | wide |
| `vless-tls-xhttp-h3-down-8` | xray-core | ferrox-splice | 5 | 67 | 53 | 72 | 14% | split |
| `vless-vision-reality-bulk-down-1` | ferrox | ferrox | 5 | 1241 | 1005 | 1359 | 11% | wide |
| `vless-vision-reality-bulk-down-1` | ferrox | ferrox-splice | 5 | 1380 | 1242 | 1793 | 16% | split |
| `vless-vision-reality-bulk-down-1` | xray-core | ferrox-splice | 5 | 746 | 632 | 794 | 8% | split |
| `vless-vision-reality-edge-down-8` | ferrox | ferrox | 5 | 1500 | 1401 | 1840 | 12% | split |
| `vless-vision-reality-edge-down-8` | ferrox | sing-box | 5 | 992 | 800 | 998 | 10% | wide |
| `vless-vision-reality-edge-down-8` | ferrox | xray-core-rust | 5 | 1053 | 829 | 1152 | 12% | split |
| `vless-vision-reality-firefox-down-8` | ferrox | xray-core-rust | 5 | 1021 | 799 | 1212 | 17% | wide |
| `vless-vision-reality-random-down-8` | ferrox | ferrox | 5 | 971 | 901 | 1176 | 10% | split |
| `vless-vision-reality-randomized-down-8` | ferrox | ferrox | 5 | 958 | 727 | 1056 | 13% | split |
| `vless-vision-reality-randomized-down-8` | ferrox | ferrox-splice | 5 | 826 | 759 | 1048 | 14% | split |
| `vless-vision-reality-randomized-down-8` | xray-core | ferrox-splice | 2 | 355 | 323 | 386 | 13% | wide |
| `vless-vision-reality-safari-down-8` | xray-core | ferrox | 5 | 786 | 555 | 843 | 20% | split |
| `vless-vision-reality-safari-down-8` | xray-core | ferrox-splice | 5 | 556 | 520 | 824 | 20% | split |
| `vless-vision-reality-udp-8` | ferrox | ferrox | 4 | 20 | 14 | 22 | 19% | split |
| `vless-vision-reality-udp-8` | ferrox | ferrox-splice | 4 | 21 | 13 | 25 | 26% | split |
| `vless-vision-tls-raw-down-8` | ferrox | ferrox-splice | 5 | 997 | 848 | 1063 | 8% | split |
| `vless-vision-tls-raw-duplex-8` | ferrox | ferrox | 5 | 1166 | 719 | 1228 | 19% | split |
| `vless-vision-tls-raw-duplex-8` | ferrox | ferrox-splice | 5 | 1091 | 931 | 1207 | 10% | wide |
| `vless-vision-tls-raw-duplex-8` | ferrox | xray-core-rust | 5 | 452 | 308 | 486 | 21% | split |
| `vless-vision-tls-raw-duplex-8` | xray-core | xray-core-rust | 5 | 208 | 195 | 284 | 17% | split |
| `vless-vision-tls-raw-up-1` | ferrox | ferrox | 5 | 1558 | 1236 | 1664 | 12% | wide |
| `vless-vision-tls-raw-up-1` | ferrox | ferrox-splice | 5 | 1514 | 1237 | 1725 | 14% | wide |
| `vless-vision-tls-raw-up-1` | ferrox | sing-box | 5 | 1252 | 1196 | 1648 | 14% | split |
| `vless-ws-down-16` | ferrox | xray-core-rust | 5 | 435 | 355 | 487 | 11% | split |
| `vless-ws-down-8` | ferrox | ferrox | 5 | 652 | 594 | 812 | 12% | wide |
| `vless-ws-down-8` | ferrox | xray-core-rust | 5 | 456 | 367 | 489 | 12% | wide |
| `vless-ws-ed-down-8` | ferrox | sing-box | 5 | 760 | 713 | 982 | 16% | split |
| `vless-xhttp-down-8` | ferrox | ferrox | 5 | 1196 | 777 | 1258 | 17% | split |
| `vless-xhttp-down-8` | xray-core | ferrox-splice | 5 | 189 | 153 | 200 | 10% | split |
| `vless-xhttp-duplex-8` | ferrox | zeronet | 5 | 557 | 512 | 645 | 9% | split |
| `vless-xhttp-packets-down-8` | ferrox | ferrox-splice | 5 | 1104 | 851 | 1136 | 11% | split |
| `vless-xhttp-streamup-down-8` | ferrox | ferrox-splice | 5 | 1225 | 919 | 1363 | 14% | wide |
| `vmess-grpc-down-8` | ferrox | sing-box | 5 | 21 | 18 | 26 | 16% | wide |
| `vmess-grpc-down-8` | ferrox | xray-core | 5 | 52 | 26 | 113 | 55% | split |
| `vmess-grpc-duplex-8` | ferrox | xray-core | 5 | 70 | 9 | 102 | 54% | split |
| `vmess-grpc-duplex-8` | xray-core | xray-core-rust | 5 | 395 | 323 | 445 | 11% | split |
| `vmess-grpc-multi-down-8` | ferrox | ferrox | 3 | 490 | 19 | 517 | 82% | split |
| `vmess-grpc-multi-down-8` | ferrox | sing-box | 2 | 18 | 15 | 21 | 25% | wide |
| `vmess-grpc-multi-down-8` | ferrox | xray-core-rust | 2 | 282 | 95 | 468 | 94% | wide |
| `vmess-grpc-multi-down-8` | ferrox | zeronet | 3 | 65 | 21 | 66 | 51% | split |
| `vmess-grpc-multi-down-8` | xray-core | xray-core-rust | 5 | 468 | 406 | 531 | 10% | wide |
| `vmess-grpc-multi-down-8` | xray-core | zeronet | 5 | 341 | 262 | 353 | 12% | split |
| `vmess-grpc-up-1` | ferrox | xray-core-rust | 5 | 428 | 343 | 463 | 11% | split |
| `vmess-grpc-up-1` | xray-core | ferrox | 5 | 24 | 19 | 38 | 27% | split |
| `vmess-grpc-up-1` | xray-core | sing-box | 2 | 208 | 186 | 230 | 15% | wide |
| `vmess-grpc-up-1` | xray-core | xray-core | 5 | 232 | 225 | 399 | 29% | split |
| `vmess-httpupgrade-down-8` | ferrox | sing-box | 5 | 531 | 397 | 624 | 18% | wide |
| `vmess-httpupgrade-down-8` | ferrox | xray-core-rust | 5 | 518 | 468 | 683 | 17% | split |
| `vmess-httpupgrade-down-8` | xray-core | ferrox | 5 | 640 | 508 | 713 | 12% | split |
| `vmess-httpupgrade-down-8` | xray-core | xray-core | 5 | 368 | 273 | 385 | 13% | split |
| `vmess-httpupgrade-down-8` | xray-core | xray-core-rust | 5 | 531 | 379 | 569 | 15% | split |
| `vmess-httpupgrade-down-8` | xray-core | zeronet | 5 | 364 | 286 | 385 | 11% | split |
| `vmess-hysteria-down-8` | ferrox | xray-core | 2 | 28 | 16 | 40 | 61% | wide |
| `vmess-raw-down-64` | ferrox | ferrox | 5 | 636 | 410 | 665 | 20% | split |
| `vmess-raw-down-64` | ferrox | sing-box | 5 | 307 | 257 | 322 | 9% | split |
| `vmess-raw-down-64` | ferrox | xray-core | 5 | 428 | 393 | 509 | 10% | split |
| `vmess-raw-down-8` | ferrox | sing-box | 5 | 284 | 276 | 399 | 19% | split |
| `vmess-raw-down-8` | ferrox | xray-core | 5 | 468 | 404 | 524 | 11% | wide |
| `vmess-raw-down-8` | ferrox | xray-core-rust | 5 | 355 | 278 | 441 | 19% | wide |
| `vmess-raw-down-8` | ferrox | zeronet | 5 | 270 | 245 | 329 | 13% | split |
| `vmess-raw-down-8` | xray-core | ferrox | 5 | 1010 | 694 | 1303 | 22% | wide |
| `vmess-raw-down-8` | xray-core | sing-box | 5 | 378 | 251 | 414 | 23% | split |
| `vmess-raw-down-8` | xray-core | xray-core | 5 | 419 | 391 | 522 | 15% | split |
| `vmess-raw-down-8` | xray-core | xray-core-rust | 5 | 325 | 304 | 474 | 22% | split |
| `vmess-raw-down-8` | xray-core | zeronet | 5 | 276 | 255 | 335 | 11% | split |
| `vmess-raw-mux-duplex-8` | ferrox | ferrox | 5 | 406 | 290 | 672 | 36% | wide |
| `vmess-raw-mux-udp-8` | ferrox | ferrox | 5 | 26 | 23 | 36 | 20% | wide |
| `vmess-raw-mux-udp-8` | ferrox | xray-core | 5 | 27 | 22 | 31 | 13% | wide |
| `vmess-raw-up-1` | ferrox | ferrox | 5 | 1010 | 844 | 1127 | 11% | wide |
| `vmess-raw-up-1` | ferrox | sing-box | 5 | 313 | 276 | 575 | 34% | split |
| `vmess-raw-up-1` | ferrox | xray-core | 5 | 609 | 427 | 813 | 25% | wide |
| `vmess-raw-up-1` | ferrox | xray-core-rust | 5 | 169 | 144 | 229 | 20% | split |
| `vmess-raw-up-1` | ferrox | zeronet | 5 | 197 | 190 | 247 | 11% | split |
| `vmess-raw-up-1` | xray-core | ferrox | 5 | 750 | 658 | 869 | 12% | split |
| `vmess-raw-up-1` | xray-core | xray-core-rust | 5 | 372 | 222 | 381 | 20% | split |
| `vmess-tls-grpc-down-8` | ferrox | ferrox | 5 | 517 | 444 | 776 | 25% | split |
| `vmess-tls-grpc-down-8` | ferrox | xray-core | 5 | 54 | 18 | 263 | 94% | split |
| `vmess-tls-grpc-down-8` | xray-core | ferrox | 5 | 469 | 392 | 496 | 9% | split |
| `vmess-tls-grpc-down-8` | xray-core | xray-core | 5 | 270 | 222 | 289 | 11% | wide |
| `vmess-tls-grpc-down-8` | xray-core | xray-core-rust | 5 | 406 | 345 | 481 | 13% | wide |
| `vmess-tls-grpc-down-8` | xray-core | zeronet | 5 | 300 | 211 | 306 | 15% | split |
| `vmess-tls-grpc-duplex-8` | ferrox | xray-core | 4 | 204 | 150 | 267 | 27% | split |
| `vmess-tls-grpc-multi-down-8` | ferrox | sing-box | 5 | 15 | 13 | 22 | 22% | wide |
| `vmess-tls-grpc-multi-down-8` | ferrox | xray-core-rust | 5 | 485 | 362 | 501 | 14% | split |
| `vmess-tls-grpc-multi-down-8` | ferrox | zeronet | 5 | 270 | 151 | 285 | 26% | split |
| `vmess-tls-grpc-up-1` | xray-core | ferrox | 5 | 14 | 13 | 20 | 19% | split |
| `vmess-tls-grpc-up-1` | xray-core | sing-box | 2 | 283 | 259 | 308 | 12% | wide |
| `vmess-tls-grpc-up-1` | xray-core | xray-core | 5 | 472 | 392 | 500 | 9% | split |
| `vmess-tls-httpupgrade-down-8` | ferrox | ferrox | 5 | 1241 | 1122 | 1522 | 12% | split |
| `vmess-tls-httpupgrade-ed-down-8` | ferrox | ferrox | 5 | 1139 | 951 | 1224 | 10% | split |
| `vmess-tls-httpupgrade-ed-down-8` | ferrox | xray-core-rust | 5 | 669 | 526 | 770 | 16% | split |
| `vmess-tls-httpupgrade-ed-down-8` | xray-core | ferrox | 5 | 499 | 434 | 656 | 18% | split |
| `vmess-tls-httpupgrade-ed-down-8` | xray-core | xray-core | 5 | 314 | 295 | 412 | 17% | split |
| `vmess-tls-httpupgrade-ed-down-8` | xray-core | xray-core-rust | 5 | 383 | 369 | 558 | 21% | split |
| `vmess-tls-httpupgrade-ed-down-8` | xray-core | zeronet | 5 | 301 | 296 | 377 | 11% | split |
| `vmess-tls-raw-duplex-8` | ferrox | ferrox | 2 | 367 | 63 | 672 | 117% | wide |
| `vmess-tls-raw-duplex-8` | ferrox | xray-core-rust | 5 | 448 | 376 | 500 | 11% | wide |
| `vmess-tls-raw-up-1` | xray-core | xray-core-rust | 5 | 417 | 336 | 432 | 10% | split |
| `vmess-tls-raw-up-1` | xray-core | zeronet | 5 | 249 | 192 | 259 | 11% | split |
| `vmess-tls-ws-down-8` | ferrox | sing-box | 5 | 380 | 287 | 385 | 12% | split |
| `vmess-tls-ws-down-8` | ferrox | xray-core | 5 | 264 | 209 | 285 | 12% | split |
| `vmess-tls-ws-down-8` | ferrox | xray-core-rust | 5 | 295 | 254 | 339 | 11% | wide |
| `vmess-tls-ws-down-8` | ferrox | zeronet | 5 | 238 | 188 | 268 | 14% | wide |
| `vmess-tls-ws-down-8` | xray-core | ferrox | 5 | 181 | 162 | 239 | 18% | split |
| `vmess-tls-ws-down-8` | xray-core | sing-box | 5 | 208 | 197 | 302 | 19% | split |
| `vmess-tls-ws-down-8` | xray-core | xray-core | 5 | 163 | 152 | 232 | 22% | split |
| `vmess-tls-ws-down-8` | xray-core | xray-core-rust | 5 | 142 | 131 | 213 | 22% | split |
| `vmess-tls-ws-down-8` | xray-core | zeronet | 5 | 180 | 165 | 243 | 16% | split |
| `vmess-tls-ws-duplex-8` | ferrox | ferrox | 5 | 1094 | 1032 | 1320 | 10% | split |
| `vmess-tls-ws-duplex-8` | ferrox | sing-box | 5 | 523 | 411 | 597 | 16% | wide |
| `vmess-tls-ws-duplex-8` | ferrox | xray-core | 5 | 396 | 376 | 496 | 13% | split |
| `vmess-tls-ws-duplex-8` | ferrox | xray-core-rust | 5 | 579 | 376 | 615 | 18% | split |
| `vmess-tls-ws-duplex-8` | ferrox | zeronet | 5 | 428 | 382 | 487 | 10% | split |
| `vmess-tls-ws-ed-down-8` | ferrox | ferrox | 5 | 1312 | 932 | 1545 | 18% | wide |
| `vmess-tls-ws-ed-down-8` | ferrox | xray-core-rust | 5 | 638 | 407 | 676 | 20% | wide |
| `vmess-tls-ws-up-1` | ferrox | ferrox | 5 | 967 | 856 | 1148 | 11% | split |
| `vmess-tls-xhttp-h2-down-8` | ferrox | xray-core-rust | 5 | 596 | 503 | 740 | 15% | wide |
| `vmess-tls-xhttp-h3-down-8` | ferrox | xray-core | 5 | 163 | 151 | 218 | 16% | split |
| `vmess-tls-xhttp-h3-down-8` | xray-core | xray-core | 5 | 166 | 107 | 183 | 23% | split |
| `vmess-ws-down-8` | ferrox | xray-core-rust | 5 | 570 | 16 | 634 | 55% | split |
| `vmess-ws-down-8` | ferrox | zeronet | 5 | 294 | 238 | 302 | 9% | split |
| `vmess-ws-duplex-8` | ferrox | ferrox | 5 | 1018 | 948 | 1565 | 22% | split |
| `vmess-ws-up-1` | ferrox | xray-core | 5 | 276 | 234 | 298 | 11% | split |
| `vmess-xhttp-down-8` | ferrox | xray-core-rust | 4 | 902 | 770 | 979 | 11% | split |
| `vmess-xhttp-packets-down-8` | ferrox | ferrox | 5 | 1007 | 898 | 1138 | 10% | wide |
| `vmess-xhttp-streamone-down-8` | ferrox | ferrox | 5 | 1235 | 1119 | 1450 | 11% | wide |
| `vmess-xhttp-streamone-down-8` | xray-core | ferrox | 5 | 330 | 272 | 347 | 11% | split |
| `vmess-xhttp-streamup-down-8` | ferrox | ferrox | 5 | 1151 | 883 | 1243 | 13% | wide |
| `vmess-xhttp-streamup-down-8` | xray-core | ferrox | 5 | 331 | 241 | 336 | 13% | split |
| `vmess-xhttp-streamup-down-8` | xray-core | zeronet | 5 | 265 | 209 | 270 | 11% | split |
| `wireguard-raw-down-8` | ferrox | ferrox | 5 | 29 | 18 | 45 | 37% | wide |
| `wireguard-raw-down-8` | ferrox | sing-box | 5 | 41 | 39 | 55 | 15% | split |
| `wireguard-raw-down-8` | ferrox | xray-core | 5 | 25 | 22 | 33 | 16% | split |
| `wireguard-raw-down-8` | sing-box | xray-core | 5 | 146 | 111 | 149 | 11% | split |
| `wireguard-raw-down-8` | xray-core | ferrox | 5 | 134 | 108 | 138 | 10% | split |
| `wireguard-raw-down-8` | xray-core | xray-core | 5 | 113 | 84 | 136 | 20% | wide |
| `wireguard-raw-duplex-8` | ferrox | ferrox | 5 | 139 | 64 | 151 | 28% | split |
| `wireguard-raw-duplex-8` | ferrox | sing-box | 5 | 51 | 47 | 87 | 29% | split |
| `wireguard-raw-duplex-8` | ferrox | xray-core | 5 | 50 | 28 | 51 | 22% | split |
| `wireguard-raw-duplex-8` | sing-box | ferrox | 5 | 53 | 50 | 91 | 32% | split |
| `wireguard-raw-duplex-8` | xray-core | ferrox | 5 | 55 | 38 | 82 | 28% | split |
| `wireguard-raw-duplex-8` | xray-core | sing-box | 5 | 214 | 66 | 236 | 37% | split |
| `wireguard-raw-duplex-8` | xray-core | xray-core | 5 | 148 | 95 | 190 | 25% | wide |
| `wireguard-raw-up-1` | ferrox | sing-box | 5 | 156 | 94 | 162 | 20% | split |
| `wireguard-raw-up-1` | ferrox | xray-core | 5 | 146 | 102 | 155 | 16% | split |
| `wireguard-raw-up-1` | sing-box | ferrox | 5 | 68 | 43 | 70 | 19% | split |
| `wireguard-raw-up-1` | xray-core | ferrox | 5 | 22 | 18 | 34 | 25% | split |
| `wireguard-raw-up-1` | xray-core | sing-box | 5 | 215 | 153 | 221 | 17% | split |
| `wireguard-raw-up-1` | xray-core | xray-core | 5 | 157 | 109 | 210 | 27% | split |

## Coverage

✓ measured · ✗ failed · · not supported (skipped) · ? not attempted (no entry in the cell). Only ✗ rows are gaps. `ferrox` merges copy and splice; splice applies only to VLESS relay rows.

| scenario | server | xray-core | ferrox | xray-core-rust | zeronet | sing-box |
| -------- | ------ | --- | --- | --- | --- | --- |
| `anytls-tls-raw-down-8` | ferrox | · | ✓ | ✓ | ✗ | ✓ |
| `anytls-tls-raw-down-8` | sing-box | · | ✓ | ✓ | ✗ | ✓ |
| `anytls-tls-raw-duplex-8` | ferrox | · | ✓ | ✓ | ✗ | ✓ |
| `anytls-tls-raw-duplex-8` | sing-box | · | ✓ | ✓ | ✗ | ✓ |
| `anytls-tls-raw-up-1` | ferrox | · | ✓ | ✓ | ✗ | ✓ |
| `anytls-tls-raw-up-1` | sing-box | · | ✓ | ✓ | ✗ | ✓ |
| `http-raw-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `http-raw-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `hysteria-v1-down-8` | ferrox | ? | ✗ | ? | ? | ✗ |
| `hysteria-v1-down-8` | sing-box | ? | ✓ | ? | ? | ✓ |
| `hysteria-v1-duplex-8` | ferrox | ? | ✓ | ? | ? | ✗ |
| `hysteria-v1-duplex-8` | sing-box | ? | ✓ | ? | ? | ✓ |
| `hysteria-v1-up-1` | ferrox | ? | ✗ | ? | ? | ✗ |
| `hysteria-v1-up-1` | sing-box | ? | ✓ | ? | ? | ✓ |
| `masque-down-8` | xray-core | ✓ | ✓ | · | · | · |
| `masque-down-8` | ferrox | ✓ | ✗ | · | · | · |
| `masque-h2-down-8` | xray-core | ✓ | ✓ | · | · | · |
| `masque-h2-down-8` | ferrox | ✓ | ✓ | · | · | · |
| `shadowsocks-grpc-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-grpc-down-8` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-grpc-duplex-8` | xray-core | ✓ | ✗ | ✗ | ✗ | · |
| `shadowsocks-grpc-duplex-8` | ferrox | ✓ | ✗ | ✗ | ✗ | · |
| `shadowsocks-grpc-multi-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-grpc-multi-down-8` | ferrox | ✓ | ✗ | ✓ | ✗ | · |
| `shadowsocks-grpc-up-1` | xray-core | ✓ | ✓ | ✗ | ✗ | · |
| `shadowsocks-grpc-up-1` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-httpupgrade-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-httpupgrade-down-8` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-httpupgrade-ed-down-8` | xray-core | ✓ | ✓ | ✗ | ✗ | · |
| `shadowsocks-httpupgrade-ed-down-8` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-hysteria-down-8` | xray-core | ✓ | ✓ | ✗ | · | · |
| `shadowsocks-hysteria-down-8` | ferrox | ✓ | ✗ | ✗ | · | · |
| `shadowsocks-kcp-down-8` | xray-core | ✓ | ✓ | ✓ | · | · |
| `shadowsocks-kcp-down-8` | ferrox | ✓ | ✗ | ✗ | · | · |
| `shadowsocks-raw-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `shadowsocks-raw-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `shadowsocks-raw-duplex-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `shadowsocks-raw-duplex-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `shadowsocks-raw-idle-100` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `shadowsocks-raw-idle-100` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `shadowsocks-raw-mux-down-8` | xray-core | ✓ | ✓ | ✓ | · | · |
| `shadowsocks-raw-mux-down-8` | ferrox | ✓ | ✓ | ✓ | · | · |
| `shadowsocks-raw-mux-duplex-8` | xray-core | ✓ | ✓ | ✓ | · | · |
| `shadowsocks-raw-mux-duplex-8` | ferrox | ✓ | ✓ | ✓ | · | · |
| `shadowsocks-raw-mux-udp-8` | xray-core | ✓ | ✓ | ✗ | · | · |
| `shadowsocks-raw-mux-udp-8` | ferrox | ✓ | ✓ | ✗ | · | · |
| `shadowsocks-raw-mux-up-1` | xray-core | ✓ | ✓ | ✓ | · | · |
| `shadowsocks-raw-mux-up-1` | ferrox | ✓ | ✓ | ✓ | · | · |
| `shadowsocks-raw-tcp-latency-1` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `shadowsocks-raw-tcp-latency-1` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `shadowsocks-raw-udp-8` | xray-core | ✓ | ✓ | ✓ | ✗ | ✓ |
| `shadowsocks-raw-udp-8` | ferrox | ✓ | ✓ | ✓ | ✗ | ✓ |
| `shadowsocks-raw-up-1` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `shadowsocks-raw-up-1` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `shadowsocks-reality-raw-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | · |
| `shadowsocks-tls-grpc-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-tls-grpc-down-8` | ferrox | ✗ | ✓ | ✓ | ✗ | · |
| `shadowsocks-tls-grpc-duplex-8` | xray-core | ✓ | ✗ | ✗ | ✗ | · |
| `shadowsocks-tls-grpc-duplex-8` | ferrox | ✗ | ✗ | ✗ | ✗ | · |
| `shadowsocks-tls-grpc-multi-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-tls-grpc-multi-down-8` | ferrox | ✗ | ✓ | ✓ | ✗ | · |
| `shadowsocks-tls-grpc-up-1` | xray-core | ✓ | ✓ | ✗ | ✗ | · |
| `shadowsocks-tls-grpc-up-1` | ferrox | ✓ | ✓ | ✗ | ✗ | · |
| `shadowsocks-tls-httpupgrade-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-tls-httpupgrade-down-8` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-tls-httpupgrade-ed-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-tls-httpupgrade-ed-down-8` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-tls-raw-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | · |
| `shadowsocks-tls-raw-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | · |
| `shadowsocks-tls-raw-duplex-8` | xray-core | ✓ | ✓ | ✓ | ✓ | · |
| `shadowsocks-tls-raw-duplex-8` | ferrox | ✓ | ✓ | ✓ | ✓ | · |
| `shadowsocks-tls-raw-up-1` | xray-core | ✓ | ✓ | ✓ | ✓ | · |
| `shadowsocks-tls-raw-up-1` | ferrox | ✓ | ✓ | ✓ | ✓ | · |
| `shadowsocks-tls-ws-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-tls-ws-down-8` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-tls-ws-duplex-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-tls-ws-duplex-8` | ferrox | ✓ | ✗ | ✓ | ✗ | · |
| `shadowsocks-tls-ws-ed-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-tls-ws-ed-down-8` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-tls-ws-up-1` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-tls-ws-up-1` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-tls-xhttp-h1-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-tls-xhttp-h1-down-8` | ferrox | ✗ | ✗ | ✓ | ✗ | · |
| `shadowsocks-tls-xhttp-h2-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-tls-xhttp-h2-down-8` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-tls-xhttp-h3-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-tls-xhttp-h3-down-8` | ferrox | ✓ | ✗ | ✗ | ✗ | · |
| `shadowsocks-ws-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-ws-down-8` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-ws-duplex-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-ws-duplex-8` | ferrox | ✓ | ✗ | ✓ | ✗ | · |
| `shadowsocks-ws-ed-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-ws-ed-down-8` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-ws-up-1` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-ws-up-1` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-xhttp-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-xhttp-down-8` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-xhttp-packets-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-xhttp-packets-down-8` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-xhttp-streamone-down-8` | xray-core | ✓ | ✓ | ✗ | ✗ | · |
| `shadowsocks-xhttp-streamone-down-8` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks-xhttp-streamup-down-8` | xray-core | ✓ | ✓ | ✗ | ✗ | · |
| `shadowsocks-xhttp-streamup-down-8` | ferrox | ✗ | ✓ | ✗ | ✗ | · |
| `shadowsocks2022-grpc-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-grpc-down-8` | ferrox | ✗ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-grpc-duplex-8` | xray-core | ✓ | ✗ | ✗ | ✗ | · |
| `shadowsocks2022-grpc-duplex-8` | ferrox | ✗ | ✗ | ✓ | ✗ | · |
| `shadowsocks2022-grpc-multi-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-grpc-multi-down-8` | ferrox | ✗ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-grpc-up-1` | xray-core | ✓ | ✓ | ✗ | ✗ | · |
| `shadowsocks2022-grpc-up-1` | ferrox | ✓ | ✓ | ✗ | ✗ | · |
| `shadowsocks2022-httpupgrade-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-httpupgrade-down-8` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-httpupgrade-ed-down-8` | xray-core | ✗ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-httpupgrade-ed-down-8` | ferrox | ✗ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-hysteria-down-8` | xray-core | ✓ | ✓ | ✗ | · | · |
| `shadowsocks2022-hysteria-down-8` | ferrox | ✓ | ✗ | ✗ | · | · |
| `shadowsocks2022-kcp-down-8` | xray-core | ✓ | ✓ | ✓ | · | · |
| `shadowsocks2022-kcp-down-8` | ferrox | ✓ | ✗ | ✗ | · | · |
| `shadowsocks2022-raw-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `shadowsocks2022-raw-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `shadowsocks2022-raw-duplex-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `shadowsocks2022-raw-duplex-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `shadowsocks2022-raw-idle-100` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `shadowsocks2022-raw-idle-100` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `shadowsocks2022-raw-mux-down-8` | xray-core | ✓ | ✓ | ✓ | · | · |
| `shadowsocks2022-raw-mux-down-8` | ferrox | ✓ | ✓ | ✓ | · | · |
| `shadowsocks2022-raw-mux-duplex-8` | xray-core | ✓ | ✓ | ✓ | · | · |
| `shadowsocks2022-raw-mux-duplex-8` | ferrox | ✓ | ✓ | ✓ | · | · |
| `shadowsocks2022-raw-mux-udp-8` | xray-core | ✓ | ✓ | ✗ | · | · |
| `shadowsocks2022-raw-mux-udp-8` | ferrox | ✓ | ✓ | ✗ | · | · |
| `shadowsocks2022-raw-mux-up-1` | xray-core | ✓ | ✓ | ✓ | · | · |
| `shadowsocks2022-raw-mux-up-1` | ferrox | ✓ | ✓ | ✓ | · | · |
| `shadowsocks2022-raw-tcp-latency-1` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `shadowsocks2022-raw-tcp-latency-1` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `shadowsocks2022-raw-udp-8` | xray-core | ✓ | ✓ | ✓ | ✗ | ✓ |
| `shadowsocks2022-raw-udp-8` | ferrox | ✓ | ✓ | ✓ | ✗ | ✓ |
| `shadowsocks2022-raw-up-1` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `shadowsocks2022-raw-up-1` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `shadowsocks2022-reality-raw-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | · |
| `shadowsocks2022-tls-grpc-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-tls-grpc-down-8` | ferrox | ✗ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-tls-grpc-duplex-8` | xray-core | ✓ | ✗ | ✗ | ✗ | · |
| `shadowsocks2022-tls-grpc-duplex-8` | ferrox | ✗ | ✓ | ✗ | ✗ | · |
| `shadowsocks2022-tls-grpc-multi-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-tls-grpc-multi-down-8` | ferrox | ✗ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-tls-grpc-up-1` | xray-core | ✓ | ✓ | ✗ | ✗ | · |
| `shadowsocks2022-tls-grpc-up-1` | ferrox | ✓ | ✓ | ✗ | ✗ | · |
| `shadowsocks2022-tls-httpupgrade-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-tls-httpupgrade-down-8` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-tls-httpupgrade-ed-down-8` | xray-core | ✗ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-tls-httpupgrade-ed-down-8` | ferrox | ✗ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-tls-raw-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | · |
| `shadowsocks2022-tls-raw-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | · |
| `shadowsocks2022-tls-raw-duplex-8` | xray-core | ✓ | ✓ | ✓ | ✓ | · |
| `shadowsocks2022-tls-raw-duplex-8` | ferrox | ✓ | ✓ | ✓ | ✓ | · |
| `shadowsocks2022-tls-raw-up-1` | xray-core | ✓ | ✓ | ✓ | ✓ | · |
| `shadowsocks2022-tls-raw-up-1` | ferrox | ✓ | ✓ | ✓ | ✓ | · |
| `shadowsocks2022-tls-ws-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-tls-ws-down-8` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-tls-ws-duplex-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-tls-ws-duplex-8` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-tls-ws-ed-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-tls-ws-ed-down-8` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-tls-ws-up-1` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-tls-ws-up-1` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-tls-xhttp-h1-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-tls-xhttp-h1-down-8` | ferrox | ✗ | ✗ | ✗ | ✗ | · |
| `shadowsocks2022-tls-xhttp-h2-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-tls-xhttp-h2-down-8` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-tls-xhttp-h3-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-tls-xhttp-h3-down-8` | ferrox | ✓ | ✗ | ✗ | ✗ | · |
| `shadowsocks2022-ws-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-ws-down-8` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-ws-duplex-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-ws-duplex-8` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-ws-ed-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-ws-ed-down-8` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-ws-up-1` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-ws-up-1` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-xhttp-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-xhttp-down-8` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-xhttp-packets-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-xhttp-packets-down-8` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-xhttp-streamone-down-8` | xray-core | ✓ | ✓ | ✗ | ✗ | · |
| `shadowsocks2022-xhttp-streamone-down-8` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `shadowsocks2022-xhttp-streamup-down-8` | xray-core | ✓ | ✓ | ✗ | ✗ | · |
| `shadowsocks2022-xhttp-streamup-down-8` | ferrox | ✓ | ✓ | ✗ | ✗ | · |
| `shadowtls-detour-tls-raw-down-8` | ferrox | · | ✓ | · | · | ✓ |
| `shadowtls-detour-tls-raw-down-8` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-detour-tls-raw-duplex-8` | ferrox | · | ✓ | · | · | ✓ |
| `shadowtls-detour-tls-raw-duplex-8` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-detour-tls-raw-up-1` | ferrox | · | ✓ | · | · | ✓ |
| `shadowtls-detour-tls-raw-up-1` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-sni-tls-raw-down-8` | ferrox | · | ✓ | · | · | ✓ |
| `shadowtls-sni-tls-raw-down-8` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-sni-tls-raw-duplex-8` | ferrox | · | ✓ | · | · | ✓ |
| `shadowtls-sni-tls-raw-duplex-8` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-sni-tls-raw-up-1` | ferrox | · | ✓ | · | · | ✓ |
| `shadowtls-sni-tls-raw-up-1` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-strict-tls-raw-down-8` | ferrox | · | ✓ | · | · | ✓ |
| `shadowtls-strict-tls-raw-down-8` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-strict-tls-raw-duplex-8` | ferrox | · | ✓ | · | · | ✓ |
| `shadowtls-strict-tls-raw-duplex-8` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-strict-tls-raw-up-1` | ferrox | · | ✓ | · | · | ✓ |
| `shadowtls-strict-tls-raw-up-1` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-tls-raw-down-1` | ferrox | · | ✓ | · | · | ✓ |
| `shadowtls-tls-raw-down-1` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-tls-raw-down-16` | ferrox | · | ✓ | · | · | ✓ |
| `shadowtls-tls-raw-down-16` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-tls-raw-down-64` | ferrox | · | ✓ | · | · | ✗ |
| `shadowtls-tls-raw-down-64` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-tls-raw-down-8` | ferrox | · | ✓ | · | · | ✓ |
| `shadowtls-tls-raw-down-8` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-tls-raw-duplex-8` | ferrox | · | ✗ | · | · | ✓ |
| `shadowtls-tls-raw-duplex-8` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-tls-raw-idle-100` | ferrox | · | ✓ | · | · | ✓ |
| `shadowtls-tls-raw-idle-100` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-tls-raw-tcp-latency-1` | ferrox | · | ✓ | · | · | ✓ |
| `shadowtls-tls-raw-tcp-latency-1` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-tls-raw-up-1` | ferrox | · | ✓ | · | · | ✓ |
| `shadowtls-tls-raw-up-1` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-v1-tls-raw-down-1` | ferrox | · | ✓ | · | · | ✓ |
| `shadowtls-v1-tls-raw-down-1` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-v1-tls-raw-down-16` | ferrox | · | ✓ | · | · | ✓ |
| `shadowtls-v1-tls-raw-down-16` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-v1-tls-raw-down-64` | ferrox | · | ✓ | · | · | ✓ |
| `shadowtls-v1-tls-raw-down-64` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-v1-tls-raw-down-8` | ferrox | · | ✓ | · | · | ✓ |
| `shadowtls-v1-tls-raw-down-8` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-v1-tls-raw-duplex-8` | ferrox | · | ✓ | · | · | ✓ |
| `shadowtls-v1-tls-raw-duplex-8` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-v1-tls-raw-idle-100` | ferrox | · | ✓ | · | · | ✓ |
| `shadowtls-v1-tls-raw-idle-100` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-v1-tls-raw-tcp-latency-1` | ferrox | · | ✓ | · | · | ✓ |
| `shadowtls-v1-tls-raw-tcp-latency-1` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-v1-tls-raw-up-1` | ferrox | · | ✓ | · | · | ✓ |
| `shadowtls-v1-tls-raw-up-1` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-v2-tls-raw-down-1` | ferrox | · | ✓ | · | · | ✓ |
| `shadowtls-v2-tls-raw-down-1` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-v2-tls-raw-down-16` | ferrox | · | ✓ | · | · | ✓ |
| `shadowtls-v2-tls-raw-down-16` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-v2-tls-raw-down-64` | ferrox | · | ✓ | · | · | ✓ |
| `shadowtls-v2-tls-raw-down-64` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-v2-tls-raw-down-8` | ferrox | · | ✓ | · | · | ✓ |
| `shadowtls-v2-tls-raw-down-8` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-v2-tls-raw-duplex-8` | ferrox | · | ✓ | · | · | ✓ |
| `shadowtls-v2-tls-raw-duplex-8` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-v2-tls-raw-idle-100` | ferrox | · | ✓ | · | · | ✓ |
| `shadowtls-v2-tls-raw-idle-100` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-v2-tls-raw-tcp-latency-1` | ferrox | · | ✓ | · | · | ✓ |
| `shadowtls-v2-tls-raw-tcp-latency-1` | sing-box | · | ✓ | · | · | ✓ |
| `shadowtls-v2-tls-raw-up-1` | ferrox | · | ✓ | · | · | ✓ |
| `shadowtls-v2-tls-raw-up-1` | sing-box | · | ✓ | · | · | ✓ |
| `snell-obfs-http-raw-down-8` | ferrox | · | ✓ | · | · | ✓ |
| `snell-obfs-http-raw-down-8` | sing-box | · | ✓ | · | · | ✓ |
| `snell-raw-down-8` | ferrox | · | ✓ | · | · | ✓ |
| `snell-raw-down-8` | sing-box | · | ✓ | · | · | ✓ |
| `snell-raw-duplex-8` | ferrox | · | ✓ | · | · | ✓ |
| `snell-raw-duplex-8` | sing-box | · | ✓ | · | · | ✓ |
| `snell-raw-up-1` | ferrox | · | ✓ | · | · | ✓ |
| `snell-raw-up-1` | sing-box | · | ✓ | · | · | ✓ |
| `snell-v6-raw-down-8` | ferrox | · | ✓ | · | · | ✓ |
| `snell-v6-raw-down-8` | sing-box | · | ✓ | · | · | ✓ |
| `socks-raw-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `socks-raw-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-grpc-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-grpc-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-grpc-duplex-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-grpc-duplex-8` | ferrox | ✓ | ✗ | ✓ | ✓ | ✓ |
| `trojan-grpc-multi-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-grpc-multi-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-grpc-up-1` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-grpc-up-1` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-httpupgrade-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-httpupgrade-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-httpupgrade-ed-down-8` | xray-core | ✓ | ✓ | ✗ | ✓ | ✗ |
| `trojan-httpupgrade-ed-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✗ |
| `trojan-hysteria-down-8` | xray-core | ✓ | ✓ | ✗ | · | · |
| `trojan-hysteria-down-8` | ferrox | ✓ | ✓ | ✗ | · | · |
| `trojan-kcp-down-8` | xray-core | ✓ | ✓ | ✓ | · | · |
| `trojan-kcp-down-8` | ferrox | ✓ | ✗ | ✗ | · | · |
| `trojan-raw-down-64` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-raw-down-64` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-raw-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-raw-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-raw-duplex-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-raw-duplex-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-raw-idle-100` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-raw-idle-100` | ferrox | ✗ | ✗ | ✗ | ✗ | ✗ |
| `trojan-raw-mux-down-8` | xray-core | ✓ | ✓ | ✓ | · | · |
| `trojan-raw-mux-down-8` | ferrox | ✓ | ✓ | ✓ | · | · |
| `trojan-raw-mux-duplex-8` | xray-core | ✓ | ✓ | ✓ | · | · |
| `trojan-raw-mux-duplex-8` | ferrox | ✓ | ✓ | ✓ | · | · |
| `trojan-raw-mux-udp-8` | xray-core | ✓ | ✓ | ✗ | · | · |
| `trojan-raw-mux-udp-8` | ferrox | ✓ | ✓ | ✗ | · | · |
| `trojan-raw-mux-up-1` | xray-core | ✓ | ✓ | ✓ | · | · |
| `trojan-raw-mux-up-1` | ferrox | ✓ | ✓ | ✓ | · | · |
| `trojan-raw-tcp-latency-1` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-raw-tcp-latency-1` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-raw-udp-8` | xray-core | ✓ | ✓ | ✗ | ✓ | ✓ |
| `trojan-raw-udp-8` | ferrox | ✓ | ✓ | ✗ | ✓ | ✓ |
| `trojan-raw-up-1` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-raw-up-1` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-reality-raw-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-reality-raw-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-tls-grpc-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-tls-grpc-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-tls-grpc-duplex-8` | xray-core | ✓ | ✗ | ✓ | ✓ | ✓ |
| `trojan-tls-grpc-duplex-8` | ferrox | ✓ | ✗ | ✓ | ✓ | ✓ |
| `trojan-tls-grpc-multi-down-8` | xray-core | ✓ | ✗ | ✓ | ✓ | ✓ |
| `trojan-tls-grpc-multi-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-tls-grpc-up-1` | xray-core | ✓ | ✗ | ✓ | ✓ | ✓ |
| `trojan-tls-grpc-up-1` | ferrox | ✓ | ✗ | ✓ | ✓ | ✓ |
| `trojan-tls-httpupgrade-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-tls-httpupgrade-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-tls-httpupgrade-ed-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✗ |
| `trojan-tls-httpupgrade-ed-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✗ |
| `trojan-tls-raw-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-tls-raw-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-tls-raw-duplex-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-tls-raw-duplex-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-tls-raw-up-1` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-tls-raw-up-1` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-tls-ws-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-tls-ws-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-tls-ws-duplex-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-tls-ws-duplex-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-tls-ws-ed-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-tls-ws-ed-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-tls-ws-up-1` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-tls-ws-up-1` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-tls-xhttp-h1-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | · |
| `trojan-tls-xhttp-h1-down-8` | ferrox | ✓ | ✓ | ✗ | ✓ | · |
| `trojan-tls-xhttp-h2-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | · |
| `trojan-tls-xhttp-h2-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | · |
| `trojan-tls-xhttp-h3-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `trojan-tls-xhttp-h3-down-8` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `trojan-ws-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-ws-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-ws-duplex-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-ws-duplex-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-ws-ed-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-ws-ed-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-ws-up-1` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-ws-up-1` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `trojan-xhttp-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | · |
| `trojan-xhttp-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | · |
| `trojan-xhttp-packets-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | · |
| `trojan-xhttp-packets-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | · |
| `trojan-xhttp-streamone-down-8` | xray-core | ✓ | ✓ | ✗ | ✓ | · |
| `trojan-xhttp-streamone-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | · |
| `trojan-xhttp-streamup-down-8` | xray-core | ✓ | ✓ | ✗ | ✓ | · |
| `trojan-xhttp-streamup-down-8` | ferrox | ✗ | ✓ | ✗ | ✗ | · |
| `tuic-raw-down-8` | ferrox | · | ✓ | ✓ | ✓ | ✓ |
| `tuic-raw-down-8` | sing-box | · | ✓ | ✓ | ✓ | ✓ |
| `tuic-raw-duplex-8` | ferrox | · | ✓ | ✓ | ✓ | ✓ |
| `tuic-raw-duplex-8` | sing-box | · | ✓ | ✓ | ✓ | ✓ |
| `tuic-raw-udp-8` | ferrox | · | ✓ | ✗ | ✗ | ✓ |
| `tuic-raw-udp-8` | sing-box | · | ✓ | ✗ | ✓ | ✓ |
| `tuic-raw-up-1` | ferrox | · | ✓ | ✓ | ✓ | ✓ |
| `tuic-raw-up-1` | sing-box | · | ✓ | ✓ | ✓ | ✓ |
| `vless-encryption-raw-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | · |
| `vless-encryption-raw-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | · |
| `vless-encryption-reality-raw-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | · |
| `vless-encryption-reality-raw-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | · |
| `vless-encryption-tls-raw-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | · |
| `vless-encryption-tls-raw-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | · |
| `vless-grpc-bulk-down-1` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-grpc-bulk-down-1` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-grpc-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-grpc-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-grpc-duplex-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-grpc-duplex-8` | ferrox | ✓ | ✗ | ✓ | ✓ | ✓ |
| `vless-grpc-multi-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-grpc-multi-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-grpc-up-1` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-grpc-up-1` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-httpupgrade-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-httpupgrade-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-httpupgrade-duplex-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-httpupgrade-duplex-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-httpupgrade-ed-down-8` | xray-core | ✓ | ✓ | ✗ | ✓ | ✗ |
| `vless-httpupgrade-ed-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✗ |
| `vless-httpupgrade-up-1` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-httpupgrade-up-1` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-hysteria-down-8` | xray-core | ✓ | ✓ | ✗ | · | · |
| `vless-hysteria-down-8` | ferrox | ✓ | ✓ | ✗ | · | · |
| `vless-hysteria-duplex-8` | xray-core | ✓ | ✓ | ✗ | · | · |
| `vless-hysteria-duplex-8` | ferrox | ✓ | ✓ | ✗ | · | · |
| `vless-hysteria-up-1` | xray-core | ✓ | ✓ | ✗ | · | · |
| `vless-hysteria-up-1` | ferrox | ✓ | ✓ | ✗ | · | · |
| `vless-kcp-down-8` | xray-core | ✓ | ✓ | ✓ | · | · |
| `vless-kcp-down-8` | ferrox | ✓ | ✓ (splice failed) | ✗ | · | · |
| `vless-kcp-duplex-8` | xray-core | ✓ | ✗ | ✗ | · | · |
| `vless-kcp-duplex-8` | ferrox | ✗ | ✗ | ✗ | · | · |
| `vless-kcp-up-1` | xray-core | ✓ | ✓ | ✗ | · | · |
| `vless-kcp-up-1` | ferrox | ✓ | ✗ | ✗ | · | · |
| `vless-raw-down-1` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-raw-down-1` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-raw-down-16` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-raw-down-16` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-raw-down-64` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-raw-down-64` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-raw-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-raw-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-raw-duplex-16` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-raw-duplex-16` | ferrox | ✓ | ✗ | ✓ | ✓ | ✓ |
| `vless-raw-duplex-64` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-raw-duplex-64` | ferrox | ✓ | ✗ | ✓ | ✓ | ✓ |
| `vless-raw-duplex-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-raw-duplex-8` | ferrox | ✓ | ✓ (splice failed) | ✓ | ✓ | ✓ |
| `vless-raw-idle` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-raw-idle` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-raw-idle-100` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-raw-idle-100` | ferrox | ✗ | ✗ | ✗ | ✗ | ✗ |
| `vless-raw-idle-1000` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-raw-idle-1000` | ferrox | ✗ | ✗ | ✗ | ✗ | ✗ |
| `vless-raw-mixed-8` | xray-core | ✓ | ✓ | ✗ | ✓ | ✓ |
| `vless-raw-mixed-8` | ferrox | ✓ | ✓ | ✗ | ✓ | ✓ |
| `vless-raw-mux-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `vless-raw-mux-down-8` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `vless-raw-mux-duplex-8` | xray-core | ✓ | ✓ | ✓ | ✓ | · |
| `vless-raw-mux-duplex-8` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `vless-raw-mux-mixed-8` | xray-core | ✓ | ✓ | ✗ | ✗ | · |
| `vless-raw-mux-mixed-8` | ferrox | ✓ | ✓ | ✗ | ✗ | · |
| `vless-raw-mux-udp-8` | xray-core | ✓ | ✓ | ✗ | ✓ | · |
| `vless-raw-mux-udp-8` | ferrox | ✓ | ✓ | ✗ | ✓ | · |
| `vless-raw-mux-up-1` | xray-core | ✓ | ✓ | ✓ | ✓ | · |
| `vless-raw-mux-up-1` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `vless-raw-reconnect-16` | xray-core | ✗ | ✓ (splice failed) | ✓ | ✓ | ✓ |
| `vless-raw-reconnect-16` | ferrox | ✗ | ✗ | ✗ | ✗ | ✗ |
| `vless-raw-routed-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-raw-routed-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-raw-setup-1k` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-raw-setup-1k` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-raw-tcp-latency-1` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-raw-tcp-latency-1` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-raw-udp-8` | xray-core | ✓ | ✓ | ✗ | ✓ | ✓ |
| `vless-raw-udp-8` | ferrox | ✓ | ✓ | ✗ | ✓ | ✓ |
| `vless-raw-up-1` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-raw-up-1` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-reality-grpc-down-8` | xray-core | ✓ | ✓ | ✗ | ✓ | ✓ |
| `vless-reality-grpc-down-8` | ferrox | ✓ | ✓ | ✗ | ✓ | ✓ |
| `vless-reality-raw-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-reality-raw-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-reality-raw-duplex-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-reality-raw-duplex-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-reality-raw-up-1` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-reality-raw-up-1` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-reality-xhttp-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | · |
| `vless-reality-xhttp-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | · |
| `vless-tls-grpc-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-tls-grpc-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-tls-grpc-duplex-8` | xray-core | ✓ | ✗ | ✓ | ✓ | ✓ |
| `vless-tls-grpc-duplex-8` | ferrox | ✓ | ✗ | ✓ | ✓ | ✓ |
| `vless-tls-grpc-multi-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-tls-grpc-multi-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-tls-grpc-up-1` | xray-core | ✓ | ✗ | ✓ | ✓ | ✓ |
| `vless-tls-grpc-up-1` | ferrox | ✓ | ✗ | ✓ | ✓ | ✓ |
| `vless-tls-httpupgrade-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-tls-httpupgrade-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-tls-httpupgrade-ed-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✗ |
| `vless-tls-httpupgrade-ed-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✗ |
| `vless-tls-raw-down-64` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-tls-raw-down-64` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-tls-raw-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-tls-raw-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-tls-raw-duplex-16` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-tls-raw-duplex-16` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-tls-raw-duplex-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-tls-raw-duplex-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-tls-raw-up-1` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-tls-raw-up-1` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-tls-ws-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-tls-ws-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-tls-ws-duplex-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-tls-ws-duplex-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-tls-ws-ed-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-tls-ws-ed-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-tls-ws-up-1` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-tls-ws-up-1` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-tls-xhttp-h1-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | · |
| `vless-tls-xhttp-h1-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | · |
| `vless-tls-xhttp-h2-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | · |
| `vless-tls-xhttp-h2-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | · |
| `vless-tls-xhttp-h2-streamone-mux-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | · |
| `vless-tls-xhttp-h2-streamone-mux-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | · |
| `vless-tls-xhttp-h2-streamone-mux-duplex-8` | xray-core | ✓ | ✓ | ✓ | ✓ | · |
| `vless-tls-xhttp-h2-streamone-mux-duplex-8` | ferrox | ✓ | ✓ | ✓ | ✓ | · |
| `vless-tls-xhttp-h2-streamone-mux-up-1` | xray-core | ✓ | ✓ | ✓ | ✓ | · |
| `vless-tls-xhttp-h2-streamone-mux-up-1` | ferrox | ✓ | ✓ | ✓ | ✓ | · |
| `vless-tls-xhttp-h3-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `vless-tls-xhttp-h3-down-8` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `vless-vision-reality-bulk-down-1` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-vision-reality-bulk-down-1` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-vision-reality-edge-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-vision-reality-firefox-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✗ |
| `vless-vision-reality-firefox-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-vision-reality-ios-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-vision-reality-random-down-8` | ferrox | ✓ | ✓ | ✓ | ✗ | ✓ |
| `vless-vision-reality-randomized-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | ✓ |
| `vless-vision-reality-randomized-down-8` | ferrox | ✓ | ✓ | ✓ | ✗ | ✓ |
| `vless-vision-reality-raw-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-vision-reality-raw-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-vision-reality-safari-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✗ |
| `vless-vision-reality-safari-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-vision-reality-udp-8` | xray-core | ✓ | ✓ | ✗ | ✗ | ✓ |
| `vless-vision-reality-udp-8` | ferrox | ✓ | ✓ | ✗ | ✗ | ✓ |
| `vless-vision-tls-raw-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-vision-tls-raw-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-vision-tls-raw-duplex-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-vision-tls-raw-duplex-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-vision-tls-raw-up-1` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-vision-tls-raw-up-1` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-ws-down-16` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-ws-down-16` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-ws-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-ws-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-ws-ed-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-ws-ed-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vless-xhttp-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | · |
| `vless-xhttp-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | · |
| `vless-xhttp-duplex-8` | xray-core | ✓ | ✓ | ✓ | ✓ | · |
| `vless-xhttp-duplex-8` | ferrox | ✓ | ✓ | ✓ | ✓ | · |
| `vless-xhttp-packets-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | · |
| `vless-xhttp-packets-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | · |
| `vless-xhttp-streamone-down-8` | xray-core | ✓ | ✓ | ✗ | ✓ | · |
| `vless-xhttp-streamone-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | · |
| `vless-xhttp-streamup-down-8` | xray-core | ✓ | ✓ | ✗ | ✓ | · |
| `vless-xhttp-streamup-down-8` | ferrox | ✓ | ✓ | ✗ | ✓ | · |
| `vless-xhttp-up-1` | xray-core | ✓ | ✓ | ✓ | ✓ | · |
| `vless-xhttp-up-1` | ferrox | ✓ | ✓ | ✓ | ✓ | · |
| `vmess-grpc-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-grpc-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-grpc-duplex-8` | xray-core | ✓ | ✗ | ✓ | ✓ | ✓ |
| `vmess-grpc-duplex-8` | ferrox | ✓ | ✗ | ✓ | ✓ | ✓ |
| `vmess-grpc-multi-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-grpc-multi-down-8` | ferrox | ✗ | ✓ | ✓ | ✓ | ✓ |
| `vmess-grpc-up-1` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-grpc-up-1` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-httpupgrade-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-httpupgrade-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-httpupgrade-ed-down-8` | xray-core | ✓ | ✓ | ✗ | ✓ | ✗ |
| `vmess-httpupgrade-ed-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✗ |
| `vmess-hysteria-down-8` | xray-core | ✓ | ✓ | ✗ | · | · |
| `vmess-hysteria-down-8` | ferrox | ✓ | ✓ | ✗ | · | · |
| `vmess-kcp-down-8` | xray-core | ✓ | ✓ | ✓ | · | · |
| `vmess-kcp-down-8` | ferrox | ✗ | ✗ | ✗ | · | · |
| `vmess-raw-down-64` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-raw-down-64` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-raw-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-raw-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-raw-duplex-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-raw-duplex-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-raw-idle-100` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-raw-idle-100` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-raw-mux-down-8` | xray-core | ✓ | ✓ | ✓ | · | · |
| `vmess-raw-mux-down-8` | ferrox | ✓ | ✓ | ✗ | · | · |
| `vmess-raw-mux-duplex-8` | xray-core | ✓ | ✓ | ✓ | · | · |
| `vmess-raw-mux-duplex-8` | ferrox | ✓ | ✓ | ✗ | · | · |
| `vmess-raw-mux-udp-8` | xray-core | ✓ | ✓ | ✗ | · | · |
| `vmess-raw-mux-udp-8` | ferrox | ✓ | ✓ | ✗ | · | · |
| `vmess-raw-mux-up-1` | xray-core | ✓ | ✓ | ✓ | · | · |
| `vmess-raw-mux-up-1` | ferrox | ✓ | ✓ | ✗ | · | · |
| `vmess-raw-tcp-latency-1` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-raw-tcp-latency-1` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-raw-udp-8` | xray-core | ✓ | ✓ | ✗ | ✓ | ✓ |
| `vmess-raw-udp-8` | ferrox | ✓ | ✓ | ✗ | ✓ | ✓ |
| `vmess-raw-up-1` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-raw-up-1` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-reality-raw-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-reality-raw-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-tls-grpc-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-tls-grpc-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-tls-grpc-duplex-8` | xray-core | ✓ | ✗ | ✓ | ✓ | ✓ |
| `vmess-tls-grpc-duplex-8` | ferrox | ✓ | ✗ | ✓ | ✓ | ✓ |
| `vmess-tls-grpc-multi-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-tls-grpc-multi-down-8` | ferrox | ✗ | ✓ | ✓ | ✓ | ✓ |
| `vmess-tls-grpc-up-1` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-tls-grpc-up-1` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-tls-httpupgrade-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-tls-httpupgrade-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-tls-httpupgrade-ed-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✗ |
| `vmess-tls-httpupgrade-ed-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✗ |
| `vmess-tls-raw-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-tls-raw-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-tls-raw-duplex-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-tls-raw-duplex-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-tls-raw-up-1` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-tls-raw-up-1` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-tls-ws-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-tls-ws-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-tls-ws-duplex-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-tls-ws-duplex-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-tls-ws-ed-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-tls-ws-ed-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-tls-ws-up-1` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-tls-ws-up-1` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-tls-xhttp-h1-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | · |
| `vmess-tls-xhttp-h1-down-8` | ferrox | ✓ | ✗ | ✓ | ✓ | · |
| `vmess-tls-xhttp-h2-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | · |
| `vmess-tls-xhttp-h2-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | · |
| `vmess-tls-xhttp-h3-down-8` | xray-core | ✓ | ✓ | ✓ | ✗ | · |
| `vmess-tls-xhttp-h3-down-8` | ferrox | ✓ | ✓ | ✓ | ✗ | · |
| `vmess-ws-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-ws-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-ws-duplex-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-ws-duplex-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-ws-ed-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-ws-ed-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-ws-up-1` | xray-core | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-ws-up-1` | ferrox | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vmess-xhttp-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | · |
| `vmess-xhttp-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | · |
| `vmess-xhttp-packets-down-8` | xray-core | ✓ | ✓ | ✓ | ✓ | · |
| `vmess-xhttp-packets-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | · |
| `vmess-xhttp-streamone-down-8` | xray-core | ✓ | ✓ | ✗ | ✓ | · |
| `vmess-xhttp-streamone-down-8` | ferrox | ✓ | ✓ | ✓ | ✓ | · |
| `vmess-xhttp-streamup-down-8` | xray-core | ✓ | ✓ | ✗ | ✓ | · |
| `vmess-xhttp-streamup-down-8` | ferrox | ✗ | ✓ | ✗ | ✗ | · |
| `wireguard-raw-down-8` | xray-core | ✓ | ✓ | · | · | ✓ |
| `wireguard-raw-down-8` | ferrox | ✓ | ✓ | · | · | ✓ |
| `wireguard-raw-down-8` | sing-box | ✓ | ✓ | · | · | ✓ |
| `wireguard-raw-duplex-8` | xray-core | ✓ | ✓ | · | · | ✓ |
| `wireguard-raw-duplex-8` | ferrox | ✓ | ✓ | · | · | ✓ |
| `wireguard-raw-duplex-8` | sing-box | ✓ | ✓ | · | · | ✓ |
| `wireguard-raw-up-1` | xray-core | ✓ | ✓ | · | · | ✓ |
| `wireguard-raw-up-1` | ferrox | ✓ | ✓ | · | · | ✓ |
| `wireguard-raw-up-1` | sing-box | ✓ | ✓ | · | · | ✓ |

Failures (the only gaps):

- `anytls-tls-raw-down-8--srv-ferrox` / zeronet: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `anytls-tls-raw-down-8--srv-sing-box` / zeronet: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `anytls-tls-raw-duplex-8--srv-ferrox` / zeronet: workload: moved 8388608 of 134217728 bytes; sink 163839 of 67108864: flow 0 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 1 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 2 download stopped early: download read failed after 0 of 8388608 bytes: An established connection was aborted by the software in your host machine. (os error 10053); upload write failed after 1048576 of 8388608 bytes: An established connection was aborted by the software in your host machine. (os error 10053); flow 3 download stopped early: download read failed after 0 of 8388608 bytes: An established connection was aborted by the software in your host machine. (os error 10053); upload write failed after 1048576 of 8388608 bytes: An established connection was aborted by the software in your host machine. (os error 10053); flow 4 download stopped early: download read failed after 0 of 8388608 bytes: An established connection was aborted by the software in your host machine. (os error 10053); upload write failed after 1048576 of 8388608 bytes: An established connection was aborted by the software in your host machine. (os error 10053); flow 5 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 6 download stopped early: download read failed after 0 of 8388608 bytes: An established connection was aborted by the software in your host machine. (os error 10053); upload write failed after 1048576 of 8388608 bytes: An established connection was aborted by the software in your host machine. (os error 10053); flow 7 download stopped early: download read failed after 0 of 8388608 bytes: An established connection was aborted by the software in your host machine. (os error 10053); upload write failed after 1048576 of 8388608 bytes: An established connection was aborted by the software in your host machine. (os error 10053); the upload read failed after 81919 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the engine closed the upload after 0 of 8388608 bytes; the upload read failed after 81920 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the engine closed the upload after 0 of 8388608 bytes; the engine closed the upload after 0 of 8388608 bytes; the engine closed the upload after 0 of 8388608 bytes; the engine closed the upload after 0 of 8388608 bytes; the engine closed the upload after 0 of 8388608 bytes; the sink read 163839 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `anytls-tls-raw-duplex-8--srv-sing-box` / zeronet: workload: moved 8388608 of 134217728 bytes; sink 573440 of 67108864: flow 0 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 1 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 2 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 3 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 4 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 5 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 6 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 7 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the engine closed the upload after 81920 of 8388608 bytes; the engine closed the upload after 81920 of 8388608 bytes; the engine closed the upload after 81920 of 8388608 bytes; the engine closed the upload after 81920 of 8388608 bytes; the engine closed the upload after 81920 of 8388608 bytes; the engine closed the upload after 81920 of 8388608 bytes; the engine closed the upload after 0 of 8388608 bytes; the engine closed the upload after 81920 of 8388608 bytes; the sink read 573440 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `anytls-tls-raw-up-1--srv-ferrox` / zeronet: workload: moved 1048576 of 134217728 bytes; sink 0 of 134217728: upload write failed after 1048576 of 134217728 bytes: An established connection was aborted by the software in your host machine. (os error 10053); the engine closed the upload after 0 of 134217728 bytes; the sink read 0 of 134217728 bytes: a short transfer is a fault in the workload, not a number to report
- `anytls-tls-raw-up-1--srv-sing-box` / zeronet: workload: moved 1048576 of 134217728 bytes; sink 0 of 134217728: upload write failed after 1048576 of 134217728 bytes: An established connection was aborted by the software in your host machine. (os error 10053); the engine closed the upload after 0 of 134217728 bytes; the sink read 0 of 134217728 bytes: a short transfer is a fault in the workload, not a number to report
- `hysteria-v1-down-8--srv-ferrox` / ferrox: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `hysteria-v1-down-8--srv-ferrox` / sing-box: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `hysteria-v1-duplex-8--srv-ferrox` / sing-box: workload: moved 8388608 of 134217728 bytes; sink 0 of 67108864: flow 0 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 0 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `hysteria-v1-up-1--srv-ferrox` / ferrox: workload: moved 1048576 of 134217728 bytes; sink 0 of 134217728: upload write failed after 1048576 of 134217728 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink read 0 of 134217728 bytes: a short transfer is a fault in the workload, not a number to report
- `hysteria-v1-up-1--srv-ferrox` / sing-box: workload: moved 1048576 of 134217728 bytes; sink 0 of 134217728: upload write failed after 1048576 of 134217728 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 0 of 134217728 bytes: a short transfer is a fault in the workload, not a number to report
- `masque-down-8--srv-ferrox` / ferrox: workload: moved 16777216 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 7667712 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 7733248 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 7733248 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 7667712 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 1572864 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 7667712 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 1835008 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink could not write after 9568256 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink could not write after 9568256 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink could not write after 9633792 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink could not write after 9633792 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink could not write after 9437184 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink could not write after 3407872 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink could not write after 3670016 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `shadowsocks-grpc-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-grpc-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-grpc-duplex-8--srv-xray-core` / ferrox: workload: moved 8388608 of 134217728 bytes; sink 1261491 of 67108864: flow 0 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 180213 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 180213 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 147447 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 180213 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 180213 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 163830 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 49149 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 180213 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 1261491 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks-grpc-duplex-8--srv-xray-core` / xray-core-rust: workload: moved 134217728 of 134217728 bytes; sink 62480384 of 67108864: the engine closed the upload after 5259264 of 8388608 bytes; the engine closed the upload after 6889472 of 8388608 bytes; the sink read 62480384 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks-grpc-duplex-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-grpc-duplex-8--srv-ferrox` / ferrox: workload: moved 36700160 of 134217728 bytes; sink 11975973 of 67108864: upload write failed after 5242880 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 196608 of 8388608 bytes: failed to fill whole buffer; upload write failed after 3145728 of 8388608 bytes: the download leg ended the flow; flow 2 download stopped early: download read failed after 131072 of 8388608 bytes: failed to fill whole buffer; upload write failed after 2097152 of 8388608 bytes: the download leg ended the flow; flow 3 download stopped early: download read failed after 131072 of 8388608 bytes: failed to fill whole buffer; upload write failed after 2097152 of 8388608 bytes: the download leg ended the flow; flow 4 download stopped early: download read failed after 131072 of 8388608 bytes: failed to fill whole buffer; upload write failed after 2097152 of 8388608 bytes: the download leg ended the flow; flow 5 download stopped early: download read failed after 196608 of 8388608 bytes: failed to fill whole buffer; upload write failed after 3145728 of 8388608 bytes: the download leg ended the flow; flow 6 download stopped early: download read failed after 131072 of 8388608 bytes: failed to fill whole buffer; upload write failed after 2097152 of 8388608 bytes: the download leg ended the flow; flow 7 download stopped early: download read failed after 7929856 of 8388608 bytes: failed to fill whole buffer; the upload read failed after 229362 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the engine closed the upload after 327660 of 8388608 bytes; the upload read failed after 229362 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the engine closed the upload after 262128 of 8388608 bytes; the engine closed the upload after 262128 of 8388608 bytes; the engine closed the upload after 327660 of 8388608 bytes; the engine closed the upload after 2031492 of 8388608 bytes; the upload read failed after 8306181 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 11975973 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks-grpc-duplex-8--srv-ferrox` / xray-core-rust: workload: moved 134217728 of 134217728 bytes; sink 59809792 of 67108864: the engine closed the upload after 5685248 of 8388608 bytes; the engine closed the upload after 6144000 of 8388608 bytes; the engine closed the upload after 7372800 of 8388608 bytes; the engine closed the upload after 7053312 of 8388608 bytes; the sink read 59809792 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks-grpc-duplex-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-grpc-multi-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-grpc-multi-down-8--srv-ferrox` / ferrox: workload: moved 100663296 of 134217728 bytes; sink 0 of 0: flow 2 download stopped early: download read failed after 196608 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 196608 of 16777216 bytes: failed to fill whole buffer; the sink could not write after 917504 of 16777216 bytes: An established connection was aborted by the software in your host machine. (os error 10053); the sink could not write after 851968 of 16777216 bytes: An established connection was aborted by the software in your host machine. (os error 10053): a short transfer is a fault in the workload, not a number to report
- `shadowsocks-grpc-multi-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-grpc-up-1--srv-xray-core` / xray-core-rust: workload: moved 134217728 of 134217728 bytes; sink 84516864 of 134217728: the engine closed the upload after 84516864 of 134217728 bytes; the sink read 84516864 of 134217728 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks-grpc-up-1--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-grpc-up-1--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-httpupgrade-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-httpupgrade-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-httpupgrade-ed-down-8--srv-xray-core` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `shadowsocks-httpupgrade-ed-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-httpupgrade-ed-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-hysteria-down-8--srv-xray-core` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `shadowsocks-hysteria-down-8--srv-ferrox` / ferrox: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `shadowsocks-hysteria-down-8--srv-ferrox` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `shadowsocks-kcp-down-8--srv-ferrox` / ferrox: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `shadowsocks-kcp-down-8--srv-ferrox` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `shadowsocks-raw-mux-udp-8--srv-xray-core` / xray-core-rust: workload: moved 1228800 of 1228800 bytes; sink 622656 of 614400: no flow reported why it stopped; the sink read 622656 of 614400 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks-raw-mux-udp-8--srv-ferrox` / xray-core-rust: workload: moved 1228800 of 1228800 bytes; sink 622656 of 614400: no flow reported why it stopped; the sink read 622656 of 614400 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks-raw-udp-8--srv-xray-core` / zeronet: workload: moved 0 of 1228800 bytes; sink 0 of 614400: flow 0 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 0 of 614400 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks-raw-udp-8--srv-ferrox` / zeronet: workload: moved 0 of 1228800 bytes; sink 0 of 614400: flow 0 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 0 of 614400 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks-tls-grpc-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-tls-grpc-down-8--srv-ferrox` / xray-core: workload: moved 16777216 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `shadowsocks-tls-grpc-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-tls-grpc-duplex-8--srv-xray-core` / ferrox: workload: moved 8388608 of 134217728 bytes; sink 1195959 of 67108864: flow 0 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 49149 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 180213 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 163830 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 98298 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 196596 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 147447 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 180213 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 180213 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 1195959 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks-tls-grpc-duplex-8--srv-xray-core` / xray-core-rust: workload: moved 134217728 of 134217728 bytes; sink 56573952 of 67108864: the engine closed the upload after 6692864 of 8388608 bytes; the engine closed the upload after 7987200 of 8388608 bytes; the engine closed the upload after 3825664 of 8388608 bytes; the engine closed the upload after 7864320 of 8388608 bytes; the engine closed the upload after 5038080 of 8388608 bytes; the sink read 56573952 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks-tls-grpc-duplex-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-tls-grpc-duplex-8--srv-ferrox` / xray-core: workload: moved 39845888 of 134217728 bytes; sink 16777216 of 67108864: flow 0 download stopped early: download read failed after 0 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 1 download stopped early: download read failed after 0 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 2 download stopped early: download read failed after 0 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 3 download stopped early: download read failed after 0 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 5 download stopped early: download read failed after 0 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 6 download stopped early: download read failed after 0 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink read 16777216 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks-tls-grpc-duplex-8--srv-ferrox` / ferrox: workload: moved 16777216 of 134217728 bytes; sink 3981069 of 67108864: flow 0 download stopped early: download read failed after 524288 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 2097152 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 524288 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 2097152 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 524288 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 2097152 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 458752 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 2097152 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 458752 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 2097152 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 393216 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 2097152 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 524288 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 2097152 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 458752 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 2097152 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 475107 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 475107 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 475107 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 524256 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 557022 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 524256 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 524256 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 425958 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 3981069 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks-tls-grpc-duplex-8--srv-ferrox` / xray-core-rust: workload: moved 134217728 of 134217728 bytes; sink 40493056 of 67108864: the engine closed the upload after 3104768 of 8388608 bytes; the engine closed the upload after 3473408 of 8388608 bytes; the engine closed the upload after 3563520 of 8388608 bytes; the engine closed the upload after 3563520 of 8388608 bytes; the engine closed the upload after 4874240 of 8388608 bytes; the engine closed the upload after 5136384 of 8388608 bytes; the sink read 40493056 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks-tls-grpc-duplex-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-tls-grpc-multi-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-tls-grpc-multi-down-8--srv-ferrox` / xray-core: workload: moved 16777216 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `shadowsocks-tls-grpc-multi-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-tls-grpc-up-1--srv-xray-core` / xray-core-rust: workload: moved 134217728 of 134217728 bytes; sink 56467456 of 134217728: the engine closed the upload after 56467456 of 134217728 bytes; the sink read 56467456 of 134217728 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks-tls-grpc-up-1--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-tls-grpc-up-1--srv-ferrox` / xray-core-rust: workload: moved 134217728 of 134217728 bytes; sink 119193600 of 134217728: the engine closed the upload after 119193600 of 134217728 bytes; the sink read 119193600 of 134217728 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks-tls-grpc-up-1--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-tls-httpupgrade-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-tls-httpupgrade-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-tls-httpupgrade-ed-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-tls-httpupgrade-ed-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-tls-ws-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-tls-ws-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-tls-ws-duplex-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-tls-ws-duplex-8--srv-ferrox` / ferrox: workload: moved 16777216 of 134217728 bytes; sink 8273415 of 67108864: flow 0 download stopped early: download read failed after 786432 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 2097152 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 458752 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 2097152 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 786432 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 2097152 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 720896 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 2097152 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 589824 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 2097152 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 720896 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 2097152 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 786432 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 2097152 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 720896 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 2097152 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 1015746 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 1048512 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 1048512 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 966597 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 1048512 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 1048512 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 1048512 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 1048512 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 8273415 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks-tls-ws-duplex-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-tls-ws-ed-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-tls-ws-ed-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-tls-ws-up-1--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-tls-ws-up-1--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-tls-xhttp-h1-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-tls-xhttp-h1-down-8--srv-ferrox` / xray-core: workload: moved 67108864 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `shadowsocks-tls-xhttp-h1-down-8--srv-ferrox` / ferrox: workload: moved 33554432 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `shadowsocks-tls-xhttp-h1-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-tls-xhttp-h2-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-tls-xhttp-h2-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-tls-xhttp-h3-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-tls-xhttp-h3-down-8--srv-ferrox` / ferrox: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `shadowsocks-tls-xhttp-h3-down-8--srv-ferrox` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `shadowsocks-tls-xhttp-h3-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-ws-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-ws-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-ws-duplex-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-ws-duplex-8--srv-ferrox` / ferrox: workload: moved 56623104 of 134217728 bytes; sink 44430696 of 67108864: flow 0 download stopped early: download read failed after 5570560 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 5111808 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 4718592 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 6291456 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 5111808 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 6291456 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 4587520 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 7340032 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 4587520 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 4849664 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 6291456 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 4718592 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 5242880 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 4521708 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 4701921 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 6520434 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 6389370 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 6700647 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 4456176 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 4521708 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 6618732 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 44430696 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks-ws-duplex-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-ws-ed-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-ws-ed-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-ws-up-1--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-ws-up-1--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-xhttp-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-xhttp-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-xhttp-packets-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-xhttp-packets-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-xhttp-streamone-down-8--srv-xray-core` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `shadowsocks-xhttp-streamone-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-xhttp-streamone-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-xhttp-streamup-down-8--srv-xray-core` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `shadowsocks-xhttp-streamup-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks-xhttp-streamup-down-8--srv-ferrox` / xray-core: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `shadowsocks-xhttp-streamup-down-8--srv-ferrox` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `shadowsocks-xhttp-streamup-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-grpc-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-grpc-down-8--srv-ferrox` / xray-core: workload: moved 16777216 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-grpc-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-grpc-duplex-8--srv-xray-core` / ferrox: workload: moved 8388608 of 134217728 bytes; sink 1245184 of 67108864: flow 0 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 180224 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 180224 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 180224 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 114688 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 114688 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 180224 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 180224 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 114688 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 1245184 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-grpc-duplex-8--srv-xray-core` / xray-core-rust: workload: moved 134217728 of 134217728 bytes; sink 35848192 of 67108864: the engine closed the upload after 1859584 of 8388608 bytes; the engine closed the upload after 2088960 of 8388608 bytes; the engine closed the upload after 1302528 of 8388608 bytes; the engine closed the upload after 2818048 of 8388608 bytes; the engine closed the upload after 2613248 of 8388608 bytes; the sink read 35848192 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-grpc-duplex-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-grpc-duplex-8--srv-ferrox` / xray-core: workload: moved 39845888 of 134217728 bytes; sink 16777216 of 67108864: flow 0 download stopped early: download read failed after 0 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 2 download stopped early: download read failed after 0 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 3 download stopped early: download read failed after 0 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 4 download stopped early: download read failed after 0 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 5 download stopped early: download read failed after 0 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 7 download stopped early: download read failed after 0 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink read 16777216 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-grpc-duplex-8--srv-ferrox` / ferrox: workload: moved 56623104 of 134217728 bytes; sink 46153728 of 67108864: flow 0 download stopped early: download read failed after 5177344 of 8388608 bytes: failed to fill whole buffer; upload write failed after 7340032 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 5505024 of 8388608 bytes: failed to fill whole buffer; upload write failed after 6291456 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 4456448 of 8388608 bytes: failed to fill whole buffer; upload write failed after 7340032 of 8388608 bytes: the download leg ended the flow; flow 3 download stopped early: download read failed after 5308416 of 8388608 bytes: failed to fill whole buffer; upload write failed after 7340032 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 4521984 of 8388608 bytes: failed to fill whole buffer; upload write failed after 6291456 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 5177344 of 8388608 bytes: failed to fill whole buffer; upload write failed after 7340032 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 4063232 of 8388608 bytes: failed to fill whole buffer; upload write failed after 7340032 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 5308416 of 8388608 bytes: failed to fill whole buffer; upload write failed after 7340032 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the engine closed the upload after 4603904 of 8388608 bytes; the engine closed the upload after 6111232 of 8388608 bytes; the engine closed the upload after 6160384 of 8388608 bytes; the engine closed the upload after 6012928 of 8388608 bytes; the engine closed the upload after 6258688 of 8388608 bytes; the engine closed the upload after 6258688 of 8388608 bytes; the engine closed the upload after 4587520 of 8388608 bytes; the engine closed the upload after 6160384 of 8388608 bytes; the sink read 46153728 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-grpc-duplex-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-grpc-multi-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-grpc-multi-down-8--srv-ferrox` / xray-core: workload: moved 16777216 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-grpc-multi-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-grpc-up-1--srv-xray-core` / xray-core-rust: workload: moved 134217728 of 134217728 bytes; sink 60211200 of 134217728: the engine closed the upload after 60211200 of 134217728 bytes; the sink read 60211200 of 134217728 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-grpc-up-1--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-grpc-up-1--srv-ferrox` / xray-core-rust: workload: moved 134217728 of 134217728 bytes; sink 100409344 of 134217728: the engine closed the upload after 100409344 of 134217728 bytes; the sink read 100409344 of 134217728 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-grpc-up-1--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-httpupgrade-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-httpupgrade-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-httpupgrade-ed-down-8--srv-xray-core` / xray-core: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-httpupgrade-ed-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-httpupgrade-ed-down-8--srv-ferrox` / xray-core: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-httpupgrade-ed-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-hysteria-down-8--srv-xray-core` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-hysteria-down-8--srv-ferrox` / ferrox: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-hysteria-down-8--srv-ferrox` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-kcp-down-8--srv-ferrox` / ferrox: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-kcp-down-8--srv-ferrox` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-raw-mux-udp-8--srv-xray-core` / xray-core-rust: workload: moved 1228800 of 1228800 bytes; sink 622656 of 614400: no flow reported why it stopped; the sink read 622656 of 614400 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-raw-mux-udp-8--srv-ferrox` / xray-core-rust: workload: moved 1228800 of 1228800 bytes; sink 622656 of 614400: no flow reported why it stopped; the sink read 622656 of 614400 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-raw-udp-8--srv-xray-core` / zeronet: workload: moved 0 of 1228800 bytes; sink 0 of 614400: flow 0 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 0 of 614400 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-raw-udp-8--srv-ferrox` / zeronet: workload: moved 0 of 1228800 bytes; sink 0 of 614400: flow 0 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 0 of 614400 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-tls-grpc-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-tls-grpc-down-8--srv-ferrox` / xray-core: workload: moved 16777216 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-tls-grpc-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-tls-grpc-duplex-8--srv-xray-core` / ferrox: workload: moved 8388608 of 134217728 bytes; sink 1490944 of 67108864: flow 0 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 180224 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 180224 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 196608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 196608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 180224 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 196608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 180224 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 180224 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 1490944 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-tls-grpc-duplex-8--srv-xray-core` / xray-core-rust: workload: moved 134217728 of 134217728 bytes; sink 52101120 of 67108864: the engine closed the upload after 7700480 of 8388608 bytes; the engine closed the upload after 5357568 of 8388608 bytes; the engine closed the upload after 6602752 of 8388608 bytes; the engine closed the upload after 6078464 of 8388608 bytes; the engine closed the upload after 4546560 of 8388608 bytes; the engine closed the upload after 5718016 of 8388608 bytes; the engine closed the upload after 7708672 of 8388608 bytes; the sink read 52101120 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-tls-grpc-duplex-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-tls-grpc-duplex-8--srv-ferrox` / xray-core: workload: moved 39845888 of 134217728 bytes; sink 16777216 of 67108864: flow 0 download stopped early: download read failed after 0 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 3 download stopped early: download read failed after 0 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 4 download stopped early: download read failed after 0 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 5 download stopped early: download read failed after 0 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 6 download stopped early: download read failed after 0 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 7 download stopped early: download read failed after 0 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink read 16777216 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-tls-grpc-duplex-8--srv-ferrox` / xray-core-rust: workload: moved 134217728 of 134217728 bytes; sink 52666368 of 67108864: the engine closed the upload after 5136384 of 8388608 bytes; the engine closed the upload after 5324800 of 8388608 bytes; the engine closed the upload after 5488640 of 8388608 bytes; the engine closed the upload after 6266880 of 8388608 bytes; the engine closed the upload after 5718016 of 8388608 bytes; the engine closed the upload after 7995392 of 8388608 bytes; the engine closed the upload after 8347648 of 8388608 bytes; the sink read 52666368 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-tls-grpc-duplex-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-tls-grpc-multi-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-tls-grpc-multi-down-8--srv-ferrox` / xray-core: workload: moved 16777216 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-tls-grpc-multi-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-tls-grpc-up-1--srv-xray-core` / xray-core-rust: workload: moved 134217728 of 134217728 bytes; sink 52092928 of 134217728: the engine closed the upload after 52092928 of 134217728 bytes; the sink read 52092928 of 134217728 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-tls-grpc-up-1--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-tls-grpc-up-1--srv-ferrox` / xray-core-rust: workload: moved 134217728 of 134217728 bytes; sink 80543744 of 134217728: the engine closed the upload after 80543744 of 134217728 bytes; the sink read 80543744 of 134217728 bytes: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-tls-grpc-up-1--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-tls-httpupgrade-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-tls-httpupgrade-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-tls-httpupgrade-ed-down-8--srv-xray-core` / xray-core: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-tls-httpupgrade-ed-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-tls-httpupgrade-ed-down-8--srv-ferrox` / xray-core: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-tls-httpupgrade-ed-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-tls-ws-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-tls-ws-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-tls-ws-duplex-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-tls-ws-duplex-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-tls-ws-ed-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-tls-ws-ed-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-tls-ws-up-1--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-tls-ws-up-1--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-tls-xhttp-h1-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-tls-xhttp-h1-down-8--srv-ferrox` / xray-core: workload: moved 33554432 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-tls-xhttp-h1-down-8--srv-ferrox` / ferrox: workload: moved 16777216 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-tls-xhttp-h1-down-8--srv-ferrox` / xray-core-rust: workload: moved 67108864 of 134217728 bytes; sink 0 of 0: flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-tls-xhttp-h1-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-tls-xhttp-h2-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-tls-xhttp-h2-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-tls-xhttp-h3-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-tls-xhttp-h3-down-8--srv-ferrox` / ferrox: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-tls-xhttp-h3-down-8--srv-ferrox` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-tls-xhttp-h3-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-ws-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-ws-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-ws-duplex-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-ws-duplex-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-ws-ed-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-ws-ed-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-ws-up-1--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-ws-up-1--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-xhttp-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-xhttp-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-xhttp-packets-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-xhttp-packets-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-xhttp-streamone-down-8--srv-xray-core` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-xhttp-streamone-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-xhttp-streamone-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-xhttp-streamup-down-8--srv-xray-core` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-xhttp-streamup-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowsocks2022-xhttp-streamup-down-8--srv-ferrox` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `shadowsocks2022-xhttp-streamup-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `shadowtls-tls-raw-down-64--srv-ferrox` / sing-box: workload: moved 117440512 of 268435456 bytes; sink 0 of 0: flow 1 download stopped early: download read failed after 1507328 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 1507328 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 458752 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 8 download stopped early: download read failed after 0 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 10 download stopped early: download read failed after 983040 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 11 download stopped early: download read failed after 1507328 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 12 download stopped early: download read failed after 0 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 13 download stopped early: download read failed after 1507328 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 16 download stopped early: download read failed after 458752 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 17 download stopped early: download read failed after 0 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 19 download stopped early: download read failed after 458752 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 20 download stopped early: download read failed after 458752 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 21 download stopped early: download read failed after 458752 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 22 download stopped early: download read failed after 458752 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 23 download stopped early: download read failed after 458752 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 25 download stopped early: download read failed after 458752 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 29 download stopped early: download read failed after 458752 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 30 download stopped early: download read failed after 0 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 31 download stopped early: download read failed after 458752 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 32 download stopped early: download read failed after 0 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 33 download stopped early: download read failed after 458752 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 36 download stopped early: download read failed after 0 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 37 download stopped early: download read failed after 0 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 38 download stopped early: download read failed after 983040 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 39 download stopped early: download read failed after 0 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 40 download stopped early: download read failed after 0 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 44 download stopped early: download read failed after 0 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 45 download stopped early: download read failed after 0 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 47 download stopped early: download read failed after 0 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 48 download stopped early: download read failed after 0 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 49 download stopped early: download read failed after 0 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 54 download stopped early: download read failed after 0 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 58 download stopped early: download read failed after 0 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 59 download stopped early: download read failed after 0 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 62 download stopped early: download read failed after 0 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 63 download stopped early: download read failed after 0 of 4194304 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink could not write after 1048576 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 524288 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 1048576 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 917504 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 1048576 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 1572864 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 1048576 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 917504 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 524288 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 1441792 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 524288 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 524288 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 524288 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 524288 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 917504 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 1441792 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 524288 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 2490368 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 655360 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 917504 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 1966080 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 1048576 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 2490368 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 2490368 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 1441792 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 1114112 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 917504 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 524288 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 524288 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 524288 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 1114112 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 524288 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 1048576 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 1048576 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 2097152 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 917504 of 4194304 bytes: An existing connection was forcibly closed by the remote host. (os error 10054): a short transfer is a fault in the workload, not a number to report
- `shadowtls-tls-raw-duplex-8--srv-ferrox` / ferrox: workload: workload: flow 1 relayed a byte that is not the validated pattern at byte 147456 on the upload: expected 0xbf, saw 0x37; read 65536, local 16384; pattern [bf, b7, f0, 40, 53, d1, 60, c1, b2, 82, b0, 6a, 4a, 9f, cf, 38] stream [37, 9d, 24, 85, 1b, 65, 84, ca, 19, 41, 8d, e3, 74, c7, 52, fd]; A forged byte that survives every retry is not the runner's, and a workload fault is reported as one, never as a number; 4 attempts is what stopped the re-measuring
- `trojan-grpc-duplex-8--srv-ferrox` / ferrox: workload: moved 125829120 of 134217728 bytes; sink 67223489 of 67108864: flow 5 download stopped early: download read failed after 8257536 of 8388608 bytes: failed to fill whole buffer; the sink read 67223489 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `trojan-httpupgrade-ed-down-8--srv-xray-core` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `trojan-httpupgrade-ed-down-8--srv-xray-core` / sing-box: workload: moved 0 of 134217728 bytes; sink 0 of 0: the engine refused the socks connect with reply code 1; the sink is at 10.1.0.9:55164; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.9:55165; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.9:55166; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.9:55167; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.9:55168; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.9:55169; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.9:55170; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.9:55171: a short transfer is a fault in the workload, not a number to report
- `trojan-httpupgrade-ed-down-8--srv-ferrox` / sing-box: workload: moved 0 of 134217728 bytes; sink 0 of 0: the engine refused the socks connect with reply code 1; the sink is at 10.1.0.9:54223; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.9:54224; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.9:54225; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.9:54226; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.9:54227; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.9:54228; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.9:54229; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.9:54230: a short transfer is a fault in the workload, not a number to report
- `trojan-hysteria-down-8--srv-xray-core` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `trojan-hysteria-down-8--srv-ferrox` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `trojan-kcp-down-8--srv-ferrox` / ferrox: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `trojan-kcp-down-8--srv-ferrox` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `trojan-raw-idle-100--srv-ferrox` / xray-core: workload: the sink accepted 12 of 100 required flows; the engine did not dial every target
- `trojan-raw-idle-100--srv-ferrox` / ferrox: workload: the sink accepted 12 of 100 required flows; the engine did not dial every target
- `trojan-raw-idle-100--srv-ferrox` / xray-core-rust: workload: the sink accepted 12 of 100 required flows; the engine did not dial every target
- `trojan-raw-idle-100--srv-ferrox` / zeronet: workload: the sink accepted 12 of 100 required flows; the engine did not dial every target
- `trojan-raw-idle-100--srv-ferrox` / sing-box: workload: the sink accepted 12 of 100 required flows; the engine did not dial every target
- `trojan-raw-mux-udp-8--srv-xray-core` / xray-core-rust: workload: moved 1228800 of 1228800 bytes; sink 622656 of 614400: no flow reported why it stopped; the sink read 622656 of 614400 bytes: a short transfer is a fault in the workload, not a number to report
- `trojan-raw-mux-udp-8--srv-ferrox` / xray-core-rust: workload: moved 1228800 of 1228800 bytes; sink 622656 of 614400: no flow reported why it stopped; the sink read 622656 of 614400 bytes: a short transfer is a fault in the workload, not a number to report
- `trojan-raw-udp-8--srv-xray-core` / xray-core-rust: workload: moved 1228800 of 1228800 bytes; sink 622656 of 614400: no flow reported why it stopped; the sink read 622656 of 614400 bytes: a short transfer is a fault in the workload, not a number to report
- `trojan-raw-udp-8--srv-ferrox` / xray-core-rust: workload: moved 1228800 of 1228800 bytes; sink 622656 of 614400: no flow reported why it stopped; the sink read 622656 of 614400 bytes: a short transfer is a fault in the workload, not a number to report
- `trojan-tls-grpc-duplex-8--srv-xray-core` / ferrox: workload: moved 66060288 of 134217728 bytes; sink 16334767 of 67108864: upload write failed after 2097152 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 3145728 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 6291456 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 6291456 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 3145728 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 5 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 6 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 7 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the upload read failed after 131045 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the upload read failed after 131045 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the upload read failed after 147456 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the engine closed the upload after 1064960 of 8388608 bytes; the engine closed the upload after 4997120 of 8388608 bytes; the engine closed the upload after 2293733 of 8388608 bytes; the engine closed the upload after 1851392 of 8388608 bytes; the engine closed the upload after 5718016 of 8388608 bytes; the sink read 16334767 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `trojan-tls-grpc-duplex-8--srv-ferrox` / ferrox: workload: moved 57671680 of 134217728 bytes; sink 32833392 of 67108864: flow 0 download stopped early: download read failed after 4653056 of 8388608 bytes: failed to fill whole buffer; upload write failed after 5242880 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 1 download stopped early: download read failed after 4718592 of 8388608 bytes: failed to fill whole buffer; upload write failed after 5242880 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 2 download stopped early: download read failed after 7602176 of 8388608 bytes: failed to fill whole buffer; upload write failed after 6291456 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 3 download stopped early: download read failed after 2555904 of 8388608 bytes: failed to fill whole buffer; upload write failed after 5242880 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 4 download stopped early: download read failed after 4718592 of 8388608 bytes: failed to fill whole buffer; upload write failed after 5242880 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 5 download stopped early: download read failed after 1114112 of 8388608 bytes: An established connection was aborted by the software in your host machine. (os error 10053); upload write failed after 3145728 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 5242880 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 5242880 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the engine closed the upload after 2113536 of 8388608 bytes; the engine closed the upload after 4177902 of 8388608 bytes; the upload read failed after 4145116 bytes: An established connection was aborted by the software in your host machine. (os error 10053); the engine closed the upload after 4177902 of 8388608 bytes; the upload read failed after 4079580 bytes: An established connection was aborted by the software in your host machine. (os error 10053); the engine closed the upload after 4603904 of 8388608 bytes; the engine closed the upload after 4505582 of 8388608 bytes; the engine closed the upload after 5029870 of 8388608 bytes; the sink read 32833392 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `trojan-tls-grpc-multi-down-8--srv-xray-core` / ferrox: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; the sink could not write after 1572864 of 16777216 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 1703936 of 16777216 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 1900544 of 16777216 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 1966080 of 16777216 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 2162688 of 16777216 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 1900544 of 16777216 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 1638400 of 16777216 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 1441792 of 16777216 bytes: An existing connection was forcibly closed by the remote host. (os error 10054): a short transfer is a fault in the workload, not a number to report
- `trojan-tls-grpc-up-1--srv-xray-core` / ferrox: workload: moved 1048576 of 134217728 bytes; sink 147456 of 134217728: upload write failed after 1048576 of 134217728 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the engine closed the upload after 147456 of 134217728 bytes; the sink read 147456 of 134217728 bytes: a short transfer is a fault in the workload, not a number to report
- `trojan-tls-grpc-up-1--srv-ferrox` / ferrox: workload: moved 5242880 of 134217728 bytes; sink 4538368 of 134217728: upload write failed after 5242880 of 134217728 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the engine closed the upload after 4538368 of 134217728 bytes; the sink read 4538368 of 134217728 bytes: a short transfer is a fault in the workload, not a number to report
- `trojan-tls-httpupgrade-ed-down-8--srv-xray-core` / sing-box: workload: moved 0 of 134217728 bytes; sink 0 of 0: the engine refused the socks connect with reply code 1; the sink is at 10.1.0.17:56159; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.17:56160; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.17:56161; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.17:56162; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.17:56163; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.17:56164; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.17:56165; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.17:56166: a short transfer is a fault in the workload, not a number to report
- `trojan-tls-httpupgrade-ed-down-8--srv-ferrox` / sing-box: workload: moved 0 of 134217728 bytes; sink 0 of 0: the engine refused the socks connect with reply code 1; the sink is at 10.1.0.17:55207; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.17:55208; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.17:55209; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.17:55210; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.17:55211; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.17:55212; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.17:55213; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.17:55214: a short transfer is a fault in the workload, not a number to report
- `trojan-tls-xhttp-h1-down-8--srv-ferrox` / xray-core-rust: workload: moved 100663296 of 134217728 bytes; sink 0 of 0: flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `trojan-tls-xhttp-h3-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `trojan-tls-xhttp-h3-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `trojan-xhttp-streamone-down-8--srv-xray-core` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `trojan-xhttp-streamup-down-8--srv-xray-core` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `trojan-xhttp-streamup-down-8--srv-ferrox` / xray-core: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `trojan-xhttp-streamup-down-8--srv-ferrox` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `trojan-xhttp-streamup-down-8--srv-ferrox` / zeronet: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `tuic-raw-udp-8--srv-ferrox` / xray-core-rust: workload: moved 0 of 1228800 bytes; sink 0 of 614400: flow 0 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 0 of 614400 bytes: a short transfer is a fault in the workload, not a number to report
- `tuic-raw-udp-8--srv-ferrox` / zeronet: workload: moved 616800 of 1228800 bytes; sink 308400 of 614400: flow 0 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 308400 of 614400 bytes: a short transfer is a fault in the workload, not a number to report
- `tuic-raw-udp-8--srv-sing-box` / xray-core-rust: workload: moved 0 of 1228800 bytes; sink 0 of 614400: flow 0 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 0 of 614400 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-grpc-duplex-8--srv-ferrox` / ferrox: workload: moved 134217728 of 134217728 bytes; sink 67174256 of 67108864: no flow reported why it stopped; the sink read 67174256 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-grpc-duplex-8--srv-ferrox` / ferrox-splice: workload: moved 134217728 of 134217728 bytes; sink 67256149 of 67108864: no flow reported why it stopped; the sink read 67256149 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-httpupgrade-ed-down-8--srv-xray-core` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `vless-httpupgrade-ed-down-8--srv-xray-core` / sing-box: workload: moved 0 of 134217728 bytes; sink 0 of 0: the engine refused the socks connect with reply code 1; the sink is at 10.1.0.5:58873; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.5:58874; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.5:58875; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.5:58876; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.5:58877; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.5:58878; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.5:58879; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.5:58880: a short transfer is a fault in the workload, not a number to report
- `vless-httpupgrade-ed-down-8--srv-ferrox` / sing-box: workload: moved 0 of 134217728 bytes; sink 0 of 0: the engine refused the socks connect with reply code 1; the sink is at 10.1.0.5:57747; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.5:57748; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.5:57749; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.5:57750; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.5:57751; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.5:57752; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.5:57753; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.5:57754: a short transfer is a fault in the workload, not a number to report
- `vless-hysteria-down-8--srv-xray-core` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `vless-hysteria-down-8--srv-ferrox` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `vless-hysteria-duplex-8--srv-xray-core` / xray-core-rust: workload: moved 16777216 of 134217728 bytes; sink 0 of 67108864: flow 0 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 2097152 of 8388608 bytes: the download leg ended the flow; flow 1 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 2097152 of 8388608 bytes: the download leg ended the flow; flow 2 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 2097152 of 8388608 bytes: the download leg ended the flow; flow 3 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 2097152 of 8388608 bytes: the download leg ended the flow; flow 4 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 2097152 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 5 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 2097152 of 8388608 bytes: the download leg ended the flow; flow 6 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 2097152 of 8388608 bytes: the download leg ended the flow; flow 7 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 2097152 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink read 0 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-hysteria-duplex-8--srv-ferrox` / xray-core-rust: workload: moved 16777216 of 134217728 bytes; sink 0 of 67108864: flow 0 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 2097152 of 8388608 bytes: the download leg ended the flow; flow 1 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 2097152 of 8388608 bytes: the download leg ended the flow; flow 2 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 2097152 of 8388608 bytes: the download leg ended the flow; flow 3 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 2097152 of 8388608 bytes: the download leg ended the flow; flow 4 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 2097152 of 8388608 bytes: the download leg ended the flow; flow 5 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 2097152 of 8388608 bytes: the download leg ended the flow; flow 6 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 2097152 of 8388608 bytes: the download leg ended the flow; flow 7 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 2097152 of 8388608 bytes: the download leg ended the flow; the sink read 0 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-hysteria-up-1--srv-xray-core` / xray-core-rust: workload: moved 2097152 of 134217728 bytes; sink 0 of 134217728: upload write failed after 2097152 of 134217728 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink read 0 of 134217728 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-hysteria-up-1--srv-ferrox` / xray-core-rust: workload: moved 2097152 of 134217728 bytes; sink 0 of 134217728: upload write failed after 2097152 of 134217728 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink read 0 of 134217728 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-kcp-down-8--srv-ferrox` / ferrox-splice: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `vless-kcp-down-8--srv-ferrox` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `vless-kcp-duplex-8--srv-xray-core` / ferrox: workload: moved 134217728 of 134217728 bytes; sink 61542032 of 67108864: the upload read failed after 6575312 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 6984512 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 6048360 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 8379416 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 61542032 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-kcp-duplex-8--srv-xray-core` / ferrox-splice: workload: moved 134217728 of 134217728 bytes; sink 58136156 of 67108864: the upload read failed after 7802912 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 6983180 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 5741992 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 7947572 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 7789592 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 6176768 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 7305532 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 58136156 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-kcp-duplex-8--srv-xray-core` / xray-core-rust: workload: moved 134217728 of 134217728 bytes; sink 53438480 of 67108864: the upload read failed after 7456052 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 6759732 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 6461956 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 6437380 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 6636852 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 6490728 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 6239440 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 6956340 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 53438480 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-kcp-duplex-8--srv-ferrox` / xray-core: workload: moved 133169152 of 134217728 bytes; sink 54585020 of 67108864: upload write failed after 7340032 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 8039148 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 4957624 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 4676832 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 4696812 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 8104684 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 7619292 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 8102020 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 54585020 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-kcp-duplex-8--srv-ferrox` / ferrox: workload: moved 25165824 of 134217728 bytes; sink 0 of 67108864: flow 0 download stopped early: download read failed after 0 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 3145728 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 1 download stopped early: download read failed after 0 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 3145728 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 2 download stopped early: download read failed after 0 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 3145728 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 3 download stopped early: download read failed after 0 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 3145728 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 4 download stopped early: download read failed after 0 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 3145728 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 5 download stopped early: download read failed after 0 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 3145728 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 6 download stopped early: download read failed after 0 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 3145728 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 7 download stopped early: download read failed after 0 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 3145728 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink read 0 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-kcp-duplex-8--srv-ferrox` / ferrox-splice: workload: moved 25165824 of 134217728 bytes; sink 0 of 67108864: flow 0 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 3145728 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 1 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 3145728 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 2 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 3145728 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 3 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 3145728 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 4 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 3145728 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 5 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 3145728 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 6 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 3145728 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 7 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 3145728 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink read 0 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-kcp-duplex-8--srv-ferrox` / xray-core-rust: workload: moved 67108864 of 134217728 bytes; sink 0 of 67108864: flow 0 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; the sink read 0 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-kcp-up-1--srv-xray-core` / xray-core-rust: workload: moved 134217728 of 134217728 bytes; sink 132565608 of 134217728: the upload read failed after 132565608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 132565608 of 134217728 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-kcp-up-1--srv-ferrox` / ferrox: workload: moved 3145728 of 134217728 bytes; sink 0 of 134217728: upload write failed after 3145728 of 134217728 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink read 0 of 134217728 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-kcp-up-1--srv-ferrox` / ferrox-splice: workload: moved 3145728 of 134217728 bytes; sink 0 of 134217728: upload write failed after 3145728 of 134217728 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink read 0 of 134217728 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-kcp-up-1--srv-ferrox` / xray-core-rust: workload: moved 15728640 of 134217728 bytes; sink 0 of 134217728: upload write failed after 15728640 of 134217728 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink read 0 of 134217728 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-raw-duplex-16--srv-ferrox` / ferrox: workload: moved 113246208 of 134217728 bytes; sink 67108864 of 67108864: flow 6 download stopped early: download read failed after 4128768 of 4194304 bytes: failed to fill whole buffer; flow 8 download stopped early: download read failed after 4128768 of 4194304 bytes: failed to fill whole buffer; flow 9 download stopped early: download read failed after 4128768 of 4194304 bytes: failed to fill whole buffer; flow 11 download stopped early: download read failed after 4063232 of 4194304 bytes: failed to fill whole buffer; flow 13 download stopped early: download read failed after 4128768 of 4194304 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `vless-raw-duplex-16--srv-ferrox` / ferrox-splice: workload: moved 121634816 of 134217728 bytes; sink 67108864 of 67108864: flow 7 download stopped early: download read failed after 4128768 of 4194304 bytes: failed to fill whole buffer; flow 8 download stopped early: download read failed after 4063232 of 4194304 bytes: failed to fill whole buffer; flow 9 download stopped early: download read failed after 4128768 of 4194304 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `vless-raw-duplex-64--srv-ferrox` / ferrox: workload: moved 360710144 of 536870912 bytes; sink 268500951 of 268435456: flow 4 download stopped early: download read failed after 4128768 of 4194304 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 8 download stopped early: download read failed after 3342336 of 4194304 bytes: failed to fill whole buffer; flow 9 download stopped early: download read failed after 3473408 of 4194304 bytes: failed to fill whole buffer; flow 10 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 11 download stopped early: download read failed after 3604480 of 4194304 bytes: failed to fill whole buffer; flow 15 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 20 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 21 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 22 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 23 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 25 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 26 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 27 download stopped early: download read failed after 3342336 of 4194304 bytes: failed to fill whole buffer; flow 28 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 30 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 31 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 32 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 33 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 34 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 35 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 37 download stopped early: download read failed after 3276800 of 4194304 bytes: failed to fill whole buffer; flow 38 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 39 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 41 download stopped early: download read failed after 3407872 of 4194304 bytes: failed to fill whole buffer; flow 42 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 43 download stopped early: download read failed after 3538944 of 4194304 bytes: failed to fill whole buffer; flow 44 download stopped early: download read failed after 3407872 of 4194304 bytes: failed to fill whole buffer; flow 45 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 46 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 48 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 49 download stopped early: download read failed after 3407872 of 4194304 bytes: failed to fill whole buffer; flow 50 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 52 download stopped early: download read failed after 3670016 of 4194304 bytes: An established connection was aborted by the software in your host machine. (os error 10053); flow 55 download stopped early: download read failed after 4128768 of 4194304 bytes: failed to fill whole buffer; flow 56 download stopped early: download read failed after 3604480 of 4194304 bytes: failed to fill whole buffer; flow 57 download stopped early: download read failed after 3538944 of 4194304 bytes: failed to fill whole buffer; flow 58 download stopped early: download read failed after 2818048 of 4194304 bytes: failed to fill whole buffer; flow 60 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 63 download stopped early: download read failed after 3997696 of 4194304 bytes: failed to fill whole buffer; the sink read 268500951 of 268435456 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-raw-duplex-64--srv-ferrox` / ferrox-splice: workload: moved 352321536 of 536870912 bytes; sink 268500951 of 268435456: flow 4 download stopped early: download read failed after 3866624 of 4194304 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 8 download stopped early: download read failed after 3145728 of 4194304 bytes: failed to fill whole buffer; flow 9 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 12 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 13 download stopped early: download read failed after 3145728 of 4194304 bytes: failed to fill whole buffer; flow 19 download stopped early: download read failed after 4128768 of 4194304 bytes: failed to fill whole buffer; flow 20 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 21 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 26 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 27 download stopped early: download read failed after 3604480 of 4194304 bytes: failed to fill whole buffer; flow 28 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 29 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 30 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 31 download stopped early: download read failed after 3407872 of 4194304 bytes: failed to fill whole buffer; flow 32 download stopped early: download read failed after 3145728 of 4194304 bytes: failed to fill whole buffer; flow 33 download stopped early: download read failed after 3407872 of 4194304 bytes: failed to fill whole buffer; flow 34 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 35 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 37 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 38 download stopped early: download read failed after 3866624 of 4194304 bytes: failed to fill whole buffer; flow 39 download stopped early: download read failed after 3604480 of 4194304 bytes: failed to fill whole buffer; flow 40 download stopped early: download read failed after 3538944 of 4194304 bytes: failed to fill whole buffer; flow 41 download stopped early: download read failed after 3473408 of 4194304 bytes: failed to fill whole buffer; flow 42 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 43 download stopped early: download read failed after 3538944 of 4194304 bytes: failed to fill whole buffer; flow 44 download stopped early: download read failed after 3211264 of 4194304 bytes: An established connection was aborted by the software in your host machine. (os error 10053); flow 45 download stopped early: download read failed after 3473408 of 4194304 bytes: failed to fill whole buffer; flow 46 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 48 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 49 download stopped early: download read failed after 2883584 of 4194304 bytes: failed to fill whole buffer; flow 50 download stopped early: download read failed after 3407872 of 4194304 bytes: failed to fill whole buffer; flow 51 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 52 download stopped early: download read failed after 3866624 of 4194304 bytes: failed to fill whole buffer; flow 53 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 54 download stopped early: download read failed after 2621440 of 4194304 bytes: failed to fill whole buffer; flow 55 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 57 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 58 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 59 download stopped early: download read failed after 3670016 of 4194304 bytes: failed to fill whole buffer; flow 60 download stopped early: download read failed after 4063232 of 4194304 bytes: failed to fill whole buffer; flow 63 download stopped early: download read failed after 2883584 of 4194304 bytes: failed to fill whole buffer; the sink read 268500951 of 268435456 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-raw-duplex-8--srv-ferrox` / ferrox-splice: workload: moved 109051904 of 134217728 bytes; sink 67168417 of 67108864: flow 4 download stopped early: download read failed after 8323072 of 8388608 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 8323072 of 8388608 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 8257536 of 8388608 bytes: failed to fill whole buffer; the sink read 67168417 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-raw-idle-100--srv-ferrox` / xray-core: workload: the sink accepted 12 of 100 required flows; the engine did not dial every target
- `vless-raw-idle-100--srv-ferrox` / ferrox: workload: the sink accepted 12 of 100 required flows; the engine did not dial every target
- `vless-raw-idle-100--srv-ferrox` / ferrox-splice: workload: the sink accepted 12 of 100 required flows; the engine did not dial every target
- `vless-raw-idle-100--srv-ferrox` / xray-core-rust: workload: the sink accepted 12 of 100 required flows; the engine did not dial every target
- `vless-raw-idle-100--srv-ferrox` / zeronet: workload: the sink accepted 12 of 100 required flows; the engine did not dial every target
- `vless-raw-idle-100--srv-ferrox` / sing-box: workload: the sink accepted 12 of 100 required flows; the engine did not dial every target
- `vless-raw-idle-1000--srv-ferrox` / xray-core: workload: the sink accepted 12 of 1000 required flows; the engine did not dial every target
- `vless-raw-idle-1000--srv-ferrox` / ferrox: workload: the sink accepted 12 of 1000 required flows; the engine did not dial every target
- `vless-raw-idle-1000--srv-ferrox` / ferrox-splice: workload: the sink accepted 12 of 1000 required flows; the engine did not dial every target
- `vless-raw-idle-1000--srv-ferrox` / xray-core-rust: workload: the sink accepted 12 of 1000 required flows; the engine did not dial every target
- `vless-raw-idle-1000--srv-ferrox` / zeronet: workload: the sink accepted 12 of 1000 required flows; the engine did not dial every target
- `vless-raw-idle-1000--srv-ferrox` / sing-box: workload: the sink accepted 12 of 1000 required flows; the engine did not dial every target
- `vless-raw-mixed-8--srv-xray-core` / xray-core-rust: workload: moved 460800 of 460800 bytes; sink 155712 of 153600: no flow reported why it stopped; the sink read 155712 of 153600 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-raw-mixed-8--srv-ferrox` / xray-core-rust: workload: moved 460800 of 460800 bytes; sink 155712 of 153600: no flow reported why it stopped; the sink read 155712 of 153600 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-raw-mux-down-8--srv-xray-core` / zeronet: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `vless-raw-mux-down-8--srv-ferrox` / zeronet: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `vless-raw-mux-duplex-8--srv-ferrox` / zeronet: workload: moved 14680064 of 134217728 bytes; sink 0 of 67108864: flow 0 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 3145728 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 1 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 3145728 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 2 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 3145728 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 3 download stopped early: download read failed after 0 of 8388608 bytes: An established connection was aborted by the software in your host machine. (os error 10053); upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 4 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 5 download stopped early: download read failed after 0 of 8388608 bytes: An established connection was aborted by the software in your host machine. (os error 10053); upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 6 download stopped early: download read failed after 0 of 8388608 bytes: An established connection was aborted by the software in your host machine. (os error 10053); upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 7 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink read 0 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-raw-mux-mixed-8--srv-xray-core` / xray-core-rust: workload: moved 460800 of 460800 bytes; sink 155712 of 153600: no flow reported why it stopped; the sink read 155712 of 153600 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-raw-mux-mixed-8--srv-xray-core` / zeronet: workload: moved 307200 of 460800 bytes; sink 153600 of 153600: flow 0 download stopped early: download read failed after 0 of 19200 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 19200 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 19200 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 19200 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 19200 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 19200 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 19200 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 19200 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `vless-raw-mux-mixed-8--srv-ferrox` / xray-core-rust: workload: moved 460800 of 460800 bytes; sink 155712 of 153600: no flow reported why it stopped; the sink read 155712 of 153600 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-raw-mux-mixed-8--srv-ferrox` / zeronet: workload: moved 307200 of 460800 bytes; sink 153600 of 153600: flow 0 download stopped early: download read failed after 0 of 19200 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 19200 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 19200 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 19200 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 19200 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 19200 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 19200 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 19200 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `vless-raw-mux-udp-8--srv-xray-core` / xray-core-rust: workload: moved 1228800 of 1228800 bytes; sink 622656 of 614400: no flow reported why it stopped; the sink read 622656 of 614400 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-raw-mux-udp-8--srv-ferrox` / xray-core-rust: workload: moved 1228800 of 1228800 bytes; sink 622656 of 614400: no flow reported why it stopped; the sink read 622656 of 614400 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-raw-mux-up-1--srv-ferrox` / zeronet: workload: moved 2097152 of 134217728 bytes; sink 0 of 134217728: upload write failed after 2097152 of 134217728 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink read 0 of 134217728 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-raw-reconnect-16--srv-xray-core` / xray-core: workload: the sink accepted 0 of 512 required flows; the engine did not dial every target
- `vless-raw-reconnect-16--srv-xray-core` / ferrox-splice: workload: the sink accepted 511 of 512 required flows; the engine did not dial every target
- `vless-raw-reconnect-16--srv-ferrox` / xray-core: workload: the sink accepted 0 of 512 required flows; the engine did not dial every target
- `vless-raw-reconnect-16--srv-ferrox` / ferrox: workload: the sink accepted 505 of 512 required flows; the engine did not dial every target
- `vless-raw-reconnect-16--srv-ferrox` / ferrox-splice: workload: the sink accepted 286 of 512 required flows; the engine did not dial every target
- `vless-raw-reconnect-16--srv-ferrox` / xray-core-rust: workload: the sink accepted 28 of 512 required flows; the engine did not dial every target
- `vless-raw-reconnect-16--srv-ferrox` / zeronet: workload: the sink accepted 37 of 512 required flows; the engine did not dial every target
- `vless-raw-reconnect-16--srv-ferrox` / sing-box: workload: the sink accepted 55 of 512 required flows; the engine did not dial every target
- `vless-raw-udp-8--srv-xray-core` / xray-core-rust: workload: moved 1075200 of 1228800 bytes; sink 544824 of 614400: flow 1 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 544824 of 614400 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-raw-udp-8--srv-ferrox` / xray-core-rust: workload: moved 1075200 of 1228800 bytes; sink 544824 of 614400: flow 3 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 544824 of 614400 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-reality-grpc-down-8--srv-xray-core` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `vless-reality-grpc-down-8--srv-ferrox` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `vless-tls-grpc-duplex-8--srv-xray-core` / ferrox: workload: moved 50331648 of 134217728 bytes; sink 16318356 of 67108864: flow 0 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 1 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 5242880 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 6291456 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 4 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 6 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 7 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the upload read failed after 98295 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the upload read failed after 131045 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the upload read failed after 98295 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the upload read failed after 131045 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the upload read failed after 147456 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the engine closed the upload after 3883008 of 8388608 bytes; the engine closed the upload after 6897664 of 8388608 bytes; the engine closed the upload after 4931548 of 8388608 bytes; the sink read 16318356 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-tls-grpc-duplex-8--srv-xray-core` / ferrox-splice: workload: moved 52428800 of 134217728 bytes; sink 19791764 of 67108864: flow 0 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 1 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 2 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 3 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 4 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 1048576 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 5242880 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the upload read failed after 131045 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the upload read failed after 147456 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the upload read failed after 98295 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the upload read failed after 147456 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the upload read failed after 147456 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the engine closed the upload after 7225308 of 8388608 bytes; the engine closed the upload after 7946204 of 8388608 bytes; the engine closed the upload after 3948544 of 8388608 bytes; the sink read 19791764 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-tls-grpc-duplex-8--srv-ferrox` / ferrox: workload: moved 62914560 of 134217728 bytes; sink 30326721 of 67108864: flow 0 download stopped early: download read failed after 2883584 of 8388608 bytes: failed to fill whole buffer; upload write failed after 5242880 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 5242880 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 2 download stopped early: download read failed after 3473408 of 8388608 bytes: failed to fill whole buffer; upload write failed after 5242880 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 3 download stopped early: download read failed after 786432 of 8388608 bytes: failed to fill whole buffer; upload write failed after 3145728 of 8388608 bytes: the download leg ended the flow; flow 4 download stopped early: download read failed after 1310720 of 8388608 bytes: failed to fill whole buffer; upload write failed after 3145728 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 5242880 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 5242880 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 7 download stopped early: download read failed after 458752 of 8388608 bytes: failed to fill whole buffer; upload write failed after 5242880 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the engine closed the upload after 2375680 of 8388608 bytes; the engine closed the upload after 3932133 of 8388608 bytes; the engine closed the upload after 4407296 of 8388608 bytes; the engine closed the upload after 1654784 of 8388608 bytes; the engine closed the upload after 4407296 of 8388608 bytes; the engine closed the upload after 4734976 of 8388608 bytes; the engine closed the upload after 4440046 of 8388608 bytes; the engine closed the upload after 4374510 of 8388608 bytes; the sink read 30326721 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-tls-grpc-duplex-8--srv-ferrox` / ferrox-splice: workload: moved 39845888 of 134217728 bytes; sink 30392221 of 67108864: flow 0 download stopped early: download read failed after 4063232 of 8388608 bytes: failed to fill whole buffer; upload write failed after 5242880 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 1 download stopped early: download read failed after 3604480 of 8388608 bytes: failed to fill whole buffer; upload write failed after 5242880 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 2 download stopped early: download read failed after 4128768 of 8388608 bytes: failed to fill whole buffer; upload write failed after 5242880 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 3 download stopped early: download read failed after 3080192 of 8388608 bytes: failed to fill whole buffer; upload write failed after 5242880 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 4 download stopped early: download read failed after 3735552 of 8388608 bytes: failed to fill whole buffer; upload write failed after 5242880 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 5 download stopped early: download read failed after 983040 of 8388608 bytes: failed to fill whole buffer; upload write failed after 3145728 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 6 download stopped early: download read failed after 3276800 of 8388608 bytes: failed to fill whole buffer; upload write failed after 5242880 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 7 download stopped early: download read failed after 3932160 of 8388608 bytes: failed to fill whole buffer; upload write failed after 5242880 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the engine closed the upload after 1949678 of 8388608 bytes; the engine closed the upload after 4145152 of 8388608 bytes; the upload read failed after 3866597 bytes: An established connection was aborted by the software in your host machine. (os error 10053); the engine closed the upload after 4177902 of 8388608 bytes; the engine closed the upload after 3883008 of 8388608 bytes; the engine closed the upload after 4177902 of 8388608 bytes; the engine closed the upload after 4177902 of 8388608 bytes; the engine closed the upload after 4014080 of 8388608 bytes; the sink read 30392221 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-tls-grpc-up-1--srv-xray-core` / ferrox: workload: moved 1048576 of 134217728 bytes; sink 147456 of 134217728: upload write failed after 1048576 of 134217728 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the engine closed the upload after 147456 of 134217728 bytes; the sink read 147456 of 134217728 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-tls-grpc-up-1--srv-xray-core` / ferrox-splice: workload: moved 1048576 of 134217728 bytes; sink 147456 of 134217728: upload write failed after 1048576 of 134217728 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the engine closed the upload after 147456 of 134217728 bytes; the sink read 147456 of 134217728 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-tls-grpc-up-1--srv-ferrox` / ferrox: workload: moved 5242880 of 134217728 bytes; sink 4669440 of 134217728: upload write failed after 5242880 of 134217728 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the engine closed the upload after 4669440 of 134217728 bytes; the sink read 4669440 of 134217728 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-tls-grpc-up-1--srv-ferrox` / ferrox-splice: workload: moved 5242880 of 134217728 bytes; sink 4669440 of 134217728: upload write failed after 5242880 of 134217728 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the engine closed the upload after 4669440 of 134217728 bytes; the sink read 4669440 of 134217728 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-tls-httpupgrade-ed-down-8--srv-xray-core` / sing-box: workload: moved 0 of 134217728 bytes; sink 0 of 0: the engine refused the socks connect with reply code 1; the sink is at 10.1.0.11:64692; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.11:64693; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.11:64694; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.11:64695; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.11:64696; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.11:64697; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.11:64698; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.11:64699: a short transfer is a fault in the workload, not a number to report
- `vless-tls-httpupgrade-ed-down-8--srv-ferrox` / sing-box: workload: moved 0 of 134217728 bytes; sink 0 of 0: the engine refused the socks connect with reply code 1; the sink is at 10.1.0.11:63569; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.11:63570; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.11:63571; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.11:63572; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.11:63573; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.11:63574; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.11:63575; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.11:63576: a short transfer is a fault in the workload, not a number to report
- `vless-tls-xhttp-h3-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `vless-tls-xhttp-h3-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `vless-vision-reality-firefox-down-8--srv-xray-core` / sing-box: workload: moved 0 of 134217728 bytes; sink 0 of 0: the engine refused the socks connect with reply code 1; the sink is at 10.1.0.117:62038; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.117:62039; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.117:62040; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.117:62041; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.117:62042; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.117:62043; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.117:62044; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.117:62045: a short transfer is a fault in the workload, not a number to report
- `vless-vision-reality-random-down-8--srv-ferrox` / zeronet: workload: moved 0 of 134217728 bytes; sink 0 of 0: the engine refused the socks connect with reply code 4; the sink is at 10.1.0.142:61686; the engine refused the socks connect with reply code 4; the sink is at 10.1.0.142:61687; the engine refused the socks connect with reply code 4; the sink is at 10.1.0.142:61688; the engine refused the socks connect with reply code 4; the sink is at 10.1.0.142:61689; the engine refused the socks connect with reply code 4; the sink is at 10.1.0.142:61690; the engine refused the socks connect with reply code 4; the sink is at 10.1.0.142:61691; the engine refused the socks connect with reply code 4; the sink is at 10.1.0.142:61692; the engine refused the socks connect with reply code 4; the sink is at 10.1.0.142:61693: a short transfer is a fault in the workload, not a number to report
- `vless-vision-reality-randomized-down-8--srv-xray-core` / zeronet: workload: moved 0 of 134217728 bytes; sink 0 of 0: the engine refused the socks connect with reply code 4; the sink is at 10.1.0.142:64015; the engine refused the socks connect with reply code 4; the sink is at 10.1.0.142:64016; the engine refused the socks connect with reply code 4; the sink is at 10.1.0.142:64017; the engine refused the socks connect with reply code 4; the sink is at 10.1.0.142:64018; the engine refused the socks connect with reply code 4; the sink is at 10.1.0.142:64019; the engine refused the socks connect with reply code 4; the sink is at 10.1.0.142:64020; the engine refused the socks connect with reply code 4; the sink is at 10.1.0.142:64021; the engine refused the socks connect with reply code 4; the sink is at 10.1.0.142:64022: a short transfer is a fault in the workload, not a number to report
- `vless-vision-reality-randomized-down-8--srv-ferrox` / zeronet: workload: moved 0 of 134217728 bytes; sink 0 of 0: the engine refused the socks connect with reply code 4; the sink is at 10.1.0.142:62805; the engine refused the socks connect with reply code 4; the sink is at 10.1.0.142:62806; the engine refused the socks connect with reply code 4; the sink is at 10.1.0.142:62807; the engine refused the socks connect with reply code 4; the sink is at 10.1.0.142:62808; the engine refused the socks connect with reply code 4; the sink is at 10.1.0.142:62809; the engine refused the socks connect with reply code 4; the sink is at 10.1.0.142:62810; the engine refused the socks connect with reply code 4; the sink is at 10.1.0.142:62811; the engine refused the socks connect with reply code 4; the sink is at 10.1.0.142:62812: a short transfer is a fault in the workload, not a number to report
- `vless-vision-reality-safari-down-8--srv-xray-core` / sing-box: workload: moved 0 of 134217728 bytes; sink 0 of 0: the engine refused the socks connect with reply code 1; the sink is at 10.1.0.117:64562; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.117:64563; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.117:64564; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.117:64565; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.117:64566; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.117:64567; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.117:64568; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.117:64569: a short transfer is a fault in the workload, not a number to report
- `vless-vision-reality-udp-8--srv-xray-core` / xray-core-rust: workload: moved 0 of 1228800 bytes; sink 0 of 614400: flow 0 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 0 of 614400 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-vision-reality-udp-8--srv-xray-core` / zeronet: workload: moved 0 of 1228800 bytes; sink 0 of 614400: flow 0 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 0 of 614400 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-vision-reality-udp-8--srv-ferrox` / xray-core-rust: workload: moved 0 of 1228800 bytes; sink 0 of 614400: flow 0 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 0 of 614400 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-vision-reality-udp-8--srv-ferrox` / zeronet: workload: moved 0 of 1228800 bytes; sink 0 of 614400: flow 0 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 0 of 614400 bytes: a short transfer is a fault in the workload, not a number to report
- `vless-xhttp-streamone-down-8--srv-xray-core` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `vless-xhttp-streamup-down-8--srv-xray-core` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `vless-xhttp-streamup-down-8--srv-ferrox` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `vmess-grpc-duplex-8--srv-xray-core` / ferrox: workload: moved 8388608 of 134217728 bytes; sink 1056768 of 67108864: flow 0 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 65536 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 155648 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 131072 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 40960 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 155648 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 155648 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 106496 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 155648 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 155648 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 1056768 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `vmess-grpc-duplex-8--srv-ferrox` / ferrox: workload: moved 39845888 of 134217728 bytes; sink 21848064 of 67108864: flow 0 download stopped early: download read failed after 6094848 of 8388608 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 196608 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 2097152 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 2 download stopped early: download read failed after 196608 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 2097152 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 3 download stopped early: download read failed after 4128768 of 8388608 bytes: failed to fill whole buffer; upload write failed after 5242880 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 327680 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 3145728 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 5 download stopped early: download read failed after 5898240 of 8388608 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 196608 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 5242880 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); flow 7 download stopped early: download read failed after 2490368 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); upload write failed after 5242880 of 8388608 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the upload read failed after 172032 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the upload read failed after 90112 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the upload read failed after 286720 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the upload read failed after 385024 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the upload read failed after 253952 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the upload read failed after 8298496 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the upload read failed after 8298496 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 4063232 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 21848064 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `vmess-grpc-multi-down-8--srv-ferrox` / xray-core: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink could not write after 589824 of 16777216 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 655360 of 16777216 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 655360 of 16777216 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 655360 of 16777216 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 589824 of 16777216 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 655360 of 16777216 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 589824 of 16777216 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 589824 of 16777216 bytes: An existing connection was forcibly closed by the remote host. (os error 10054): a short transfer is a fault in the workload, not a number to report
- `vmess-httpupgrade-ed-down-8--srv-xray-core` / xray-core-rust: workload: moved 16777216 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `vmess-httpupgrade-ed-down-8--srv-xray-core` / sing-box: workload: moved 0 of 134217728 bytes; sink 0 of 0: the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:55382; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:55383; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:55384; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:55385; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:55386; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:55387; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:55388; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:55389: a short transfer is a fault in the workload, not a number to report
- `vmess-httpupgrade-ed-down-8--srv-ferrox` / sing-box: workload: moved 0 of 134217728 bytes; sink 0 of 0: the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:54442; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:54443; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:54444; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:54445; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:54446; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:54447; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:54448; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:54449: a short transfer is a fault in the workload, not a number to report
- `vmess-hysteria-down-8--srv-xray-core` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `vmess-hysteria-down-8--srv-ferrox` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `vmess-kcp-down-8--srv-ferrox` / xray-core: workload: moved 16777216 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 13893632 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 14876672 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 12713984 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 11534336 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 13697024 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 7929856 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 8847360 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink could not write after 15335424 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink could not write after 10551296 of 16777216 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 11730944 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink could not write after 16318464 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink could not write after 13893632 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `vmess-kcp-down-8--srv-ferrox` / ferrox: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `vmess-kcp-down-8--srv-ferrox` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `vmess-raw-mux-down-8--srv-ferrox` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `vmess-raw-mux-duplex-8--srv-ferrox` / xray-core-rust: workload: moved 16777216 of 134217728 bytes; sink 0 of 67108864: flow 0 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 2097152 of 8388608 bytes: the download leg ended the flow; flow 1 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 2097152 of 8388608 bytes: the download leg ended the flow; flow 2 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 2097152 of 8388608 bytes: the download leg ended the flow; flow 3 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 2097152 of 8388608 bytes: the download leg ended the flow; flow 4 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 2097152 of 8388608 bytes: the download leg ended the flow; flow 5 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 2097152 of 8388608 bytes: the download leg ended the flow; flow 6 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 2097152 of 8388608 bytes: the download leg ended the flow; flow 7 download stopped early: download read failed after 0 of 8388608 bytes: failed to fill whole buffer; upload write failed after 2097152 of 8388608 bytes: the download leg ended the flow; the sink read 0 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `vmess-raw-mux-udp-8--srv-xray-core` / xray-core-rust: workload: moved 1228800 of 1228800 bytes; sink 622656 of 614400: no flow reported why it stopped; the sink read 622656 of 614400 bytes: a short transfer is a fault in the workload, not a number to report
- `vmess-raw-mux-udp-8--srv-ferrox` / xray-core-rust: workload: moved 0 of 1228800 bytes; sink 0 of 614400: flow 0 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 udp echo: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 0 of 614400 bytes: a short transfer is a fault in the workload, not a number to report
- `vmess-raw-mux-up-1--srv-ferrox` / xray-core-rust: workload: moved 6291456 of 134217728 bytes; sink 0 of 134217728: upload write failed after 6291456 of 134217728 bytes: An established connection was aborted by the software in your host machine. (os error 10053); the sink read 0 of 134217728 bytes: a short transfer is a fault in the workload, not a number to report
- `vmess-raw-udp-8--srv-xray-core` / xray-core-rust: workload: moved 1228800 of 1228800 bytes; sink 622656 of 614400: no flow reported why it stopped; the sink read 622656 of 614400 bytes: a short transfer is a fault in the workload, not a number to report
- `vmess-raw-udp-8--srv-ferrox` / xray-core-rust: workload: moved 1228800 of 1228800 bytes; sink 622656 of 614400: no flow reported why it stopped; the sink read 622656 of 614400 bytes: a short transfer is a fault in the workload, not a number to report
- `vmess-tls-grpc-duplex-8--srv-xray-core` / ferrox: workload: moved 8388608 of 134217728 bytes; sink 1081344 of 67108864: flow 0 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 1048576 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 131072 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 131072 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 172032 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 40960 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 172032 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 106496 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 155648 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 172032 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 1081344 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `vmess-tls-grpc-duplex-8--srv-ferrox` / ferrox: workload: moved 46137344 of 134217728 bytes; sink 15097856 of 67108864: flow 0 download stopped early: download read failed after 2031616 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 6291456 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 2031616 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 6291456 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 2031616 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 5242880 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 1769472 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 6291456 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 1835008 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 5242880 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 1900544 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 5242880 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 1835008 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 5242880 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 2097152 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); upload write failed after 6291456 of 8388608 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 1974272 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 1744896 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 1835008 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 1957888 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 1859584 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 1974272 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 1794048 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the upload read failed after 1957888 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink read 15097856 of 67108864 bytes: a short transfer is a fault in the workload, not a number to report
- `vmess-tls-grpc-multi-down-8--srv-ferrox` / xray-core: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); the sink could not write after 589824 of 16777216 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 589824 of 16777216 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 655360 of 16777216 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 655360 of 16777216 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 655360 of 16777216 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 655360 of 16777216 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 589824 of 16777216 bytes: An existing connection was forcibly closed by the remote host. (os error 10054); the sink could not write after 589824 of 16777216 bytes: An existing connection was forcibly closed by the remote host. (os error 10054): a short transfer is a fault in the workload, not a number to report
- `vmess-tls-httpupgrade-ed-down-8--srv-xray-core` / sing-box: workload: moved 0 of 134217728 bytes; sink 0 of 0: the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:57285; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:57286; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:57287; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:57288; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:57289; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:57290; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:57291; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:57292: a short transfer is a fault in the workload, not a number to report
- `vmess-tls-httpupgrade-ed-down-8--srv-ferrox` / sing-box: workload: moved 0 of 134217728 bytes; sink 0 of 0: the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:56346; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:56347; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:56348; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:56349; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:56350; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:56351; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:56352; the engine refused the socks connect with reply code 1; the sink is at 10.1.0.101:56353: a short transfer is a fault in the workload, not a number to report
- `vmess-tls-xhttp-h1-down-8--srv-ferrox` / ferrox: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `vmess-tls-xhttp-h3-down-8--srv-xray-core` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `vmess-tls-xhttp-h3-down-8--srv-ferrox` / zeronet: engine: engine: exited during startup with exit code: 1; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart; stderr tail:    7: <unknown> |    8: aws_lc_0_45_0_jent_entropy_switch_notime_impl |    9: BaseThreadInitThunk |   10: RtlUserThreadStart
- `vmess-xhttp-streamone-down-8--srv-xray-core` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `vmess-xhttp-streamup-down-8--srv-xray-core` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `vmess-xhttp-streamup-down-8--srv-ferrox` / xray-core: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report
- `vmess-xhttp-streamup-down-8--srv-ferrox` / xray-core-rust: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 1 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 2 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 3 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 4 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 5 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 6 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060); flow 7 download stopped early: download read failed after 0 of 16777216 bytes: A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond. (os error 10060): a short transfer is a fault in the workload, not a number to report
- `vmess-xhttp-streamup-down-8--srv-ferrox` / zeronet: workload: moved 0 of 134217728 bytes; sink 0 of 0: flow 0 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 1 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 2 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 3 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 4 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 5 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 6 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer; flow 7 download stopped early: download read failed after 0 of 16777216 bytes: failed to fill whole buffer: a short transfer is a fault in the workload, not a number to report

Not supported at this pin (skipped, grouped by reason; per-cell reasons in `table.csv`):

- ferrox-splice: ferrox-splice names the VLESS relay handoff; this scenario has no VLESS outbound — 226 test(s): `anytls-tls-raw-down-8`, `anytls-tls-raw-duplex-8`, `anytls-tls-raw-up-1`, `http-raw-down-8`, `masque-down-8`, `masque-h2-down-8`, `shadowsocks-grpc-down-8`, `shadowsocks-grpc-duplex-8`, `shadowsocks-grpc-multi-down-8`, `shadowsocks-grpc-up-1`, `shadowsocks-httpupgrade-down-8`, `shadowsocks-httpupgrade-ed-down-8`, `shadowsocks-hysteria-down-8`, `shadowsocks-kcp-down-8`, `shadowsocks-raw-down-8`, `shadowsocks-raw-duplex-8`, `shadowsocks-raw-idle-100`, `shadowsocks-raw-mux-down-8`, `shadowsocks-raw-mux-duplex-8`, `shadowsocks-raw-mux-udp-8`, `shadowsocks-raw-mux-up-1`, `shadowsocks-raw-tcp-latency-1`, `shadowsocks-raw-udp-8`, `shadowsocks-raw-up-1`, `shadowsocks-reality-raw-down-8`, `shadowsocks-tls-grpc-down-8`, `shadowsocks-tls-grpc-duplex-8`, `shadowsocks-tls-grpc-multi-down-8`, `shadowsocks-tls-grpc-up-1`, `shadowsocks-tls-httpupgrade-down-8`, `shadowsocks-tls-httpupgrade-ed-down-8`, `shadowsocks-tls-raw-down-8`, `shadowsocks-tls-raw-duplex-8`, `shadowsocks-tls-raw-up-1`, `shadowsocks-tls-ws-down-8`, `shadowsocks-tls-ws-duplex-8`, `shadowsocks-tls-ws-ed-down-8`, `shadowsocks-tls-ws-up-1`, `shadowsocks-tls-xhttp-h1-down-8`, `shadowsocks-tls-xhttp-h2-down-8`, `shadowsocks-tls-xhttp-h3-down-8`, `shadowsocks-ws-down-8`, `shadowsocks-ws-duplex-8`, `shadowsocks-ws-ed-down-8`, `shadowsocks-ws-up-1`, `shadowsocks-xhttp-down-8`, `shadowsocks-xhttp-packets-down-8`, `shadowsocks-xhttp-streamone-down-8`, `shadowsocks-xhttp-streamup-down-8`, `shadowsocks2022-grpc-down-8`, `shadowsocks2022-grpc-duplex-8`, `shadowsocks2022-grpc-multi-down-8`, `shadowsocks2022-grpc-up-1`, `shadowsocks2022-httpupgrade-down-8`, `shadowsocks2022-httpupgrade-ed-down-8`, `shadowsocks2022-hysteria-down-8`, `shadowsocks2022-kcp-down-8`, `shadowsocks2022-raw-down-8`, `shadowsocks2022-raw-duplex-8`, `shadowsocks2022-raw-idle-100`, `shadowsocks2022-raw-mux-down-8`, `shadowsocks2022-raw-mux-duplex-8`, `shadowsocks2022-raw-mux-udp-8`, `shadowsocks2022-raw-mux-up-1`, `shadowsocks2022-raw-tcp-latency-1`, `shadowsocks2022-raw-udp-8`, `shadowsocks2022-raw-up-1`, `shadowsocks2022-reality-raw-down-8`, `shadowsocks2022-tls-grpc-down-8`, `shadowsocks2022-tls-grpc-duplex-8`, `shadowsocks2022-tls-grpc-multi-down-8`, `shadowsocks2022-tls-grpc-up-1`, `shadowsocks2022-tls-httpupgrade-down-8`, `shadowsocks2022-tls-httpupgrade-ed-down-8`, `shadowsocks2022-tls-raw-down-8`, `shadowsocks2022-tls-raw-duplex-8`, `shadowsocks2022-tls-raw-up-1`, `shadowsocks2022-tls-ws-down-8`, `shadowsocks2022-tls-ws-duplex-8`, `shadowsocks2022-tls-ws-ed-down-8`, `shadowsocks2022-tls-ws-up-1`, `shadowsocks2022-tls-xhttp-h1-down-8`, `shadowsocks2022-tls-xhttp-h2-down-8`, `shadowsocks2022-tls-xhttp-h3-down-8`, `shadowsocks2022-ws-down-8`, `shadowsocks2022-ws-duplex-8`, `shadowsocks2022-ws-ed-down-8`, `shadowsocks2022-ws-up-1`, `shadowsocks2022-xhttp-down-8`, `shadowsocks2022-xhttp-packets-down-8`, `shadowsocks2022-xhttp-streamone-down-8`, `shadowsocks2022-xhttp-streamup-down-8`, `shadowtls-detour-tls-raw-down-8`, `shadowtls-detour-tls-raw-duplex-8`, `shadowtls-detour-tls-raw-up-1`, `shadowtls-sni-tls-raw-down-8`, `shadowtls-sni-tls-raw-duplex-8`, `shadowtls-sni-tls-raw-up-1`, `shadowtls-strict-tls-raw-down-8`, `shadowtls-strict-tls-raw-duplex-8`, `shadowtls-strict-tls-raw-up-1`, `shadowtls-tls-raw-down-1`, `shadowtls-tls-raw-down-16`, `shadowtls-tls-raw-down-64`, `shadowtls-tls-raw-down-8`, `shadowtls-tls-raw-duplex-8`, `shadowtls-tls-raw-idle-100`, `shadowtls-tls-raw-tcp-latency-1`, `shadowtls-tls-raw-up-1`, `shadowtls-v1-tls-raw-down-1`, `shadowtls-v1-tls-raw-down-16`, `shadowtls-v1-tls-raw-down-64`, `shadowtls-v1-tls-raw-down-8`, `shadowtls-v1-tls-raw-duplex-8`, `shadowtls-v1-tls-raw-idle-100`, `shadowtls-v1-tls-raw-tcp-latency-1`, `shadowtls-v1-tls-raw-up-1`, `shadowtls-v2-tls-raw-down-1`, `shadowtls-v2-tls-raw-down-16`, `shadowtls-v2-tls-raw-down-64`, `shadowtls-v2-tls-raw-down-8`, `shadowtls-v2-tls-raw-duplex-8`, `shadowtls-v2-tls-raw-idle-100`, `shadowtls-v2-tls-raw-tcp-latency-1`, `shadowtls-v2-tls-raw-up-1`, `snell-obfs-http-raw-down-8`, `snell-raw-down-8`, `snell-raw-duplex-8`, `snell-raw-up-1`, `snell-v6-raw-down-8`, `socks-raw-down-8`, `trojan-grpc-down-8`, `trojan-grpc-duplex-8`, `trojan-grpc-multi-down-8`, `trojan-grpc-up-1`, `trojan-httpupgrade-down-8`, `trojan-httpupgrade-ed-down-8`, `trojan-hysteria-down-8`, `trojan-kcp-down-8`, `trojan-raw-down-64`, `trojan-raw-down-8`, `trojan-raw-duplex-8`, `trojan-raw-idle-100`, `trojan-raw-mux-down-8`, `trojan-raw-mux-duplex-8`, `trojan-raw-mux-udp-8`, `trojan-raw-mux-up-1`, `trojan-raw-tcp-latency-1`, `trojan-raw-udp-8`, `trojan-raw-up-1`, `trojan-reality-raw-down-8`, `trojan-tls-grpc-down-8`, `trojan-tls-grpc-duplex-8`, `trojan-tls-grpc-multi-down-8`, `trojan-tls-grpc-up-1`, `trojan-tls-httpupgrade-down-8`, `trojan-tls-httpupgrade-ed-down-8`, `trojan-tls-raw-down-8`, `trojan-tls-raw-duplex-8`, `trojan-tls-raw-up-1`, `trojan-tls-ws-down-8`, `trojan-tls-ws-duplex-8`, `trojan-tls-ws-ed-down-8`, `trojan-tls-ws-up-1`, `trojan-tls-xhttp-h1-down-8`, `trojan-tls-xhttp-h2-down-8`, `trojan-tls-xhttp-h3-down-8`, `trojan-ws-down-8`, `trojan-ws-duplex-8`, `trojan-ws-ed-down-8`, `trojan-ws-up-1`, `trojan-xhttp-down-8`, `trojan-xhttp-packets-down-8`, `trojan-xhttp-streamone-down-8`, `trojan-xhttp-streamup-down-8`, `tuic-raw-down-8`, `tuic-raw-duplex-8`, `tuic-raw-udp-8`, `tuic-raw-up-1`, `vmess-grpc-down-8`, `vmess-grpc-duplex-8`, `vmess-grpc-multi-down-8`, `vmess-grpc-up-1`, `vmess-httpupgrade-down-8`, `vmess-httpupgrade-ed-down-8`, `vmess-hysteria-down-8`, `vmess-kcp-down-8`, `vmess-raw-down-64`, `vmess-raw-down-8`, `vmess-raw-duplex-8`, `vmess-raw-idle-100`, `vmess-raw-mux-down-8`, `vmess-raw-mux-duplex-8`, `vmess-raw-mux-udp-8`, `vmess-raw-mux-up-1`, `vmess-raw-tcp-latency-1`, `vmess-raw-udp-8`, `vmess-raw-up-1`, `vmess-reality-raw-down-8`, `vmess-tls-grpc-down-8`, `vmess-tls-grpc-duplex-8`, `vmess-tls-grpc-multi-down-8`, `vmess-tls-grpc-up-1`, `vmess-tls-httpupgrade-down-8`, `vmess-tls-httpupgrade-ed-down-8`, `vmess-tls-raw-down-8`, `vmess-tls-raw-duplex-8`, `vmess-tls-raw-up-1`, `vmess-tls-ws-down-8`, `vmess-tls-ws-duplex-8`, `vmess-tls-ws-ed-down-8`, `vmess-tls-ws-up-1`, `vmess-tls-xhttp-h1-down-8`, `vmess-tls-xhttp-h2-down-8`, `vmess-tls-xhttp-h3-down-8`, `vmess-ws-down-8`, `vmess-ws-duplex-8`, `vmess-ws-ed-down-8`, `vmess-ws-up-1`, `vmess-xhttp-down-8`, `vmess-xhttp-packets-down-8`, `vmess-xhttp-streamone-down-8`, `vmess-xhttp-streamup-down-8`, `wireguard-raw-down-8`, `wireguard-raw-duplex-8`, `wireguard-raw-up-1`
- sing-box: sing-box at this pin has no MASQUE CONNECT-IP outbound — 2 test(s): `masque-down-8`, `masque-h2-down-8`
- sing-box: sing-box at this pin has no Mux.Cool carrier — 24 test(s): `shadowsocks-raw-mux-down-8`, `shadowsocks-raw-mux-duplex-8`, `shadowsocks-raw-mux-udp-8`, `shadowsocks-raw-mux-up-1`, `shadowsocks2022-raw-mux-down-8`, `shadowsocks2022-raw-mux-duplex-8`, `shadowsocks2022-raw-mux-udp-8`, `shadowsocks2022-raw-mux-up-1`, `trojan-raw-mux-down-8`, `trojan-raw-mux-duplex-8`, `trojan-raw-mux-udp-8`, `trojan-raw-mux-up-1`, `vless-raw-mux-down-8`, `vless-raw-mux-duplex-8`, `vless-raw-mux-mixed-8`, `vless-raw-mux-udp-8`, `vless-raw-mux-up-1`, `vless-tls-xhttp-h2-streamone-mux-down-8`, `vless-tls-xhttp-h2-streamone-mux-duplex-8`, `vless-tls-xhttp-h2-streamone-mux-up-1`, `vmess-raw-mux-down-8`, `vmess-raw-mux-duplex-8`, `vmess-raw-mux-udp-8`, `vmess-raw-mux-up-1`
- sing-box: sing-box at this pin has no VLESS encryption field — 3 test(s): `vless-encryption-raw-down-8`, `vless-encryption-reality-raw-down-8`, `vless-encryption-tls-raw-down-8`
- sing-box: sing-box at this pin has no VLESS over Hysteria transport — 5 test(s): `trojan-hysteria-down-8`, `vless-hysteria-down-8`, `vless-hysteria-duplex-8`, `vless-hysteria-up-1`, `vmess-hysteria-down-8`
- sing-box: sing-box at this pin has no stream layer on a Shadowsocks outbound — 66 test(s): `shadowsocks-grpc-down-8`, `shadowsocks-grpc-duplex-8`, `shadowsocks-grpc-multi-down-8`, `shadowsocks-grpc-up-1`, `shadowsocks-httpupgrade-down-8`, `shadowsocks-httpupgrade-ed-down-8`, `shadowsocks-hysteria-down-8`, `shadowsocks-kcp-down-8`, `shadowsocks-reality-raw-down-8`, `shadowsocks-tls-grpc-down-8`, `shadowsocks-tls-grpc-duplex-8`, `shadowsocks-tls-grpc-multi-down-8`, `shadowsocks-tls-grpc-up-1`, `shadowsocks-tls-httpupgrade-down-8`, `shadowsocks-tls-httpupgrade-ed-down-8`, `shadowsocks-tls-raw-down-8`, `shadowsocks-tls-raw-duplex-8`, `shadowsocks-tls-raw-up-1`, `shadowsocks-tls-ws-down-8`, `shadowsocks-tls-ws-duplex-8`, `shadowsocks-tls-ws-ed-down-8`, `shadowsocks-tls-ws-up-1`, `shadowsocks-tls-xhttp-h1-down-8`, `shadowsocks-tls-xhttp-h2-down-8`, `shadowsocks-tls-xhttp-h3-down-8`, `shadowsocks-ws-down-8`, `shadowsocks-ws-duplex-8`, `shadowsocks-ws-ed-down-8`, `shadowsocks-ws-up-1`, `shadowsocks-xhttp-down-8`, `shadowsocks-xhttp-packets-down-8`, `shadowsocks-xhttp-streamone-down-8`, `shadowsocks-xhttp-streamup-down-8`, `shadowsocks2022-grpc-down-8`, `shadowsocks2022-grpc-duplex-8`, `shadowsocks2022-grpc-multi-down-8`, `shadowsocks2022-grpc-up-1`, `shadowsocks2022-httpupgrade-down-8`, `shadowsocks2022-httpupgrade-ed-down-8`, `shadowsocks2022-hysteria-down-8`, `shadowsocks2022-kcp-down-8`, `shadowsocks2022-reality-raw-down-8`, `shadowsocks2022-tls-grpc-down-8`, `shadowsocks2022-tls-grpc-duplex-8`, `shadowsocks2022-tls-grpc-multi-down-8`, `shadowsocks2022-tls-grpc-up-1`, `shadowsocks2022-tls-httpupgrade-down-8`, `shadowsocks2022-tls-httpupgrade-ed-down-8`, `shadowsocks2022-tls-raw-down-8`, `shadowsocks2022-tls-raw-duplex-8`, `shadowsocks2022-tls-raw-up-1`, `shadowsocks2022-tls-ws-down-8`, `shadowsocks2022-tls-ws-duplex-8`, `shadowsocks2022-tls-ws-ed-down-8`, `shadowsocks2022-tls-ws-up-1`, `shadowsocks2022-tls-xhttp-h1-down-8`, `shadowsocks2022-tls-xhttp-h2-down-8`, `shadowsocks2022-tls-xhttp-h3-down-8`, `shadowsocks2022-ws-down-8`, `shadowsocks2022-ws-duplex-8`, `shadowsocks2022-ws-ed-down-8`, `shadowsocks2022-ws-up-1`, `shadowsocks2022-xhttp-down-8`, `shadowsocks2022-xhttp-packets-down-8`, `shadowsocks2022-xhttp-streamone-down-8`, `shadowsocks2022-xhttp-streamup-down-8`
- sing-box: sing-box at this pin has no xhttp or KCP transport — 29 test(s): `trojan-kcp-down-8`, `trojan-tls-xhttp-h1-down-8`, `trojan-tls-xhttp-h2-down-8`, `trojan-tls-xhttp-h3-down-8`, `trojan-xhttp-down-8`, `trojan-xhttp-packets-down-8`, `trojan-xhttp-streamone-down-8`, `trojan-xhttp-streamup-down-8`, `vless-kcp-down-8`, `vless-kcp-duplex-8`, `vless-kcp-up-1`, `vless-reality-xhttp-down-8`, `vless-tls-xhttp-h1-down-8`, `vless-tls-xhttp-h2-down-8`, `vless-tls-xhttp-h3-down-8`, `vless-xhttp-down-8`, `vless-xhttp-duplex-8`, `vless-xhttp-packets-down-8`, `vless-xhttp-streamone-down-8`, `vless-xhttp-streamup-down-8`, `vless-xhttp-up-1`, `vmess-kcp-down-8`, `vmess-tls-xhttp-h1-down-8`, `vmess-tls-xhttp-h2-down-8`, `vmess-tls-xhttp-h3-down-8`, `vmess-xhttp-down-8`, `vmess-xhttp-packets-down-8`, `vmess-xhttp-streamone-down-8`, `vmess-xhttp-streamup-down-8`
- xray-core: xray-core at this pin has no AnyTLS client — 3 test(s): `anytls-tls-raw-down-8`, `anytls-tls-raw-duplex-8`, `anytls-tls-raw-up-1`
- xray-core: xray-core at this pin has no Snell client — 5 test(s): `snell-obfs-http-raw-down-8`, `snell-raw-down-8`, `snell-raw-duplex-8`, `snell-raw-up-1`, `snell-v6-raw-down-8`
- xray-core: xray-core at this pin has no TUIC client — 4 test(s): `tuic-raw-down-8`, `tuic-raw-duplex-8`, `tuic-raw-udp-8`, `tuic-raw-up-1`
- xray-core: xray-core has no ShadowTLS client at this pin — 33 test(s): `shadowtls-detour-tls-raw-down-8`, `shadowtls-detour-tls-raw-duplex-8`, `shadowtls-detour-tls-raw-up-1`, `shadowtls-sni-tls-raw-down-8`, `shadowtls-sni-tls-raw-duplex-8`, `shadowtls-sni-tls-raw-up-1`, `shadowtls-strict-tls-raw-down-8`, `shadowtls-strict-tls-raw-duplex-8`, `shadowtls-strict-tls-raw-up-1`, `shadowtls-tls-raw-down-1`, `shadowtls-tls-raw-down-16`, `shadowtls-tls-raw-down-64`, `shadowtls-tls-raw-down-8`, `shadowtls-tls-raw-duplex-8`, `shadowtls-tls-raw-idle-100`, `shadowtls-tls-raw-tcp-latency-1`, `shadowtls-tls-raw-up-1`, `shadowtls-v1-tls-raw-down-1`, `shadowtls-v1-tls-raw-down-16`, `shadowtls-v1-tls-raw-down-64`, `shadowtls-v1-tls-raw-down-8`, `shadowtls-v1-tls-raw-duplex-8`, `shadowtls-v1-tls-raw-idle-100`, `shadowtls-v1-tls-raw-tcp-latency-1`, `shadowtls-v1-tls-raw-up-1`, `shadowtls-v2-tls-raw-down-1`, `shadowtls-v2-tls-raw-down-16`, `shadowtls-v2-tls-raw-down-64`, `shadowtls-v2-tls-raw-down-8`, `shadowtls-v2-tls-raw-duplex-8`, `shadowtls-v2-tls-raw-idle-100`, `shadowtls-v2-tls-raw-tcp-latency-1`, `shadowtls-v2-tls-raw-up-1`
- xray-core-rust: xray-core-rust at this pin has no MASQUE CONNECT-IP outbound — 2 test(s): `masque-down-8`, `masque-h2-down-8`
- xray-core-rust: xray-core-rust at this pin has no Snell client — 5 test(s): `snell-obfs-http-raw-down-8`, `snell-raw-down-8`, `snell-raw-duplex-8`, `snell-raw-up-1`, `snell-v6-raw-down-8`
- xray-core-rust: xray-core-rust at this pin has no WireGuard handler — 3 test(s): `wireguard-raw-down-8`, `wireguard-raw-duplex-8`, `wireguard-raw-up-1`
- xray-core-rust: xray-core-rust has no ShadowTLS client at this pin — 33 test(s): `shadowtls-detour-tls-raw-down-8`, `shadowtls-detour-tls-raw-duplex-8`, `shadowtls-detour-tls-raw-up-1`, `shadowtls-sni-tls-raw-down-8`, `shadowtls-sni-tls-raw-duplex-8`, `shadowtls-sni-tls-raw-up-1`, `shadowtls-strict-tls-raw-down-8`, `shadowtls-strict-tls-raw-duplex-8`, `shadowtls-strict-tls-raw-up-1`, `shadowtls-tls-raw-down-1`, `shadowtls-tls-raw-down-16`, `shadowtls-tls-raw-down-64`, `shadowtls-tls-raw-down-8`, `shadowtls-tls-raw-duplex-8`, `shadowtls-tls-raw-idle-100`, `shadowtls-tls-raw-tcp-latency-1`, `shadowtls-tls-raw-up-1`, `shadowtls-v1-tls-raw-down-1`, `shadowtls-v1-tls-raw-down-16`, `shadowtls-v1-tls-raw-down-64`, `shadowtls-v1-tls-raw-down-8`, `shadowtls-v1-tls-raw-duplex-8`, `shadowtls-v1-tls-raw-idle-100`, `shadowtls-v1-tls-raw-tcp-latency-1`, `shadowtls-v1-tls-raw-up-1`, `shadowtls-v2-tls-raw-down-1`, `shadowtls-v2-tls-raw-down-16`, `shadowtls-v2-tls-raw-down-64`, `shadowtls-v2-tls-raw-down-8`, `shadowtls-v2-tls-raw-duplex-8`, `shadowtls-v2-tls-raw-idle-100`, `shadowtls-v2-tls-raw-tcp-latency-1`, `shadowtls-v2-tls-raw-up-1`
- zeronet: hysteria is not a carrier zeronet has at its pin — 7 test(s): `shadowsocks-hysteria-down-8`, `shadowsocks2022-hysteria-down-8`, `trojan-hysteria-down-8`, `vless-hysteria-down-8`, `vless-hysteria-duplex-8`, `vless-hysteria-up-1`, `vmess-hysteria-down-8`
- zeronet: kcp is not a carrier zeronet has at its pin — 7 test(s): `shadowsocks-kcp-down-8`, `shadowsocks2022-kcp-down-8`, `trojan-kcp-down-8`, `vless-kcp-down-8`, `vless-kcp-duplex-8`, `vless-kcp-up-1`, `vmess-kcp-down-8`
- zeronet: zeronet at this pin has no MASQUE CONNECT-IP outbound — 2 test(s): `masque-down-8`, `masque-h2-down-8`
- zeronet: zeronet at this pin has no Snell client — 5 test(s): `snell-obfs-http-raw-down-8`, `snell-raw-down-8`, `snell-raw-duplex-8`, `snell-raw-up-1`, `snell-v6-raw-down-8`
- zeronet: zeronet at this pin has no WireGuard handler — 3 test(s): `wireguard-raw-down-8`, `wireguard-raw-duplex-8`, `wireguard-raw-up-1`
- zeronet: zeronet at this pin supports Mux.Cool for VLESS only — 16 test(s): `shadowsocks-raw-mux-down-8`, `shadowsocks-raw-mux-duplex-8`, `shadowsocks-raw-mux-udp-8`, `shadowsocks-raw-mux-up-1`, `shadowsocks2022-raw-mux-down-8`, `shadowsocks2022-raw-mux-duplex-8`, `shadowsocks2022-raw-mux-udp-8`, `shadowsocks2022-raw-mux-up-1`, `trojan-raw-mux-down-8`, `trojan-raw-mux-duplex-8`, `trojan-raw-mux-udp-8`, `trojan-raw-mux-up-1`, `vmess-raw-mux-down-8`, `vmess-raw-mux-duplex-8`, `vmess-raw-mux-udp-8`, `vmess-raw-mux-up-1`
- zeronet: zeronet has no ShadowTLS client at this pin — 33 test(s): `shadowtls-detour-tls-raw-down-8`, `shadowtls-detour-tls-raw-duplex-8`, `shadowtls-detour-tls-raw-up-1`, `shadowtls-sni-tls-raw-down-8`, `shadowtls-sni-tls-raw-duplex-8`, `shadowtls-sni-tls-raw-up-1`, `shadowtls-strict-tls-raw-down-8`, `shadowtls-strict-tls-raw-duplex-8`, `shadowtls-strict-tls-raw-up-1`, `shadowtls-tls-raw-down-1`, `shadowtls-tls-raw-down-16`, `shadowtls-tls-raw-down-64`, `shadowtls-tls-raw-down-8`, `shadowtls-tls-raw-duplex-8`, `shadowtls-tls-raw-idle-100`, `shadowtls-tls-raw-tcp-latency-1`, `shadowtls-tls-raw-up-1`, `shadowtls-v1-tls-raw-down-1`, `shadowtls-v1-tls-raw-down-16`, `shadowtls-v1-tls-raw-down-64`, `shadowtls-v1-tls-raw-down-8`, `shadowtls-v1-tls-raw-duplex-8`, `shadowtls-v1-tls-raw-idle-100`, `shadowtls-v1-tls-raw-tcp-latency-1`, `shadowtls-v1-tls-raw-up-1`, `shadowtls-v2-tls-raw-down-1`, `shadowtls-v2-tls-raw-down-16`, `shadowtls-v2-tls-raw-down-64`, `shadowtls-v2-tls-raw-down-8`, `shadowtls-v2-tls-raw-duplex-8`, `shadowtls-v2-tls-raw-idle-100`, `shadowtls-v2-tls-raw-tcp-latency-1`, `shadowtls-v2-tls-raw-up-1`

Not attempted (no entry in the cell; the harness omitted this client here, not a ferrox gap):

- xray-core: 3 test(s): `hysteria-v1-down-8`, `hysteria-v1-duplex-8`, `hysteria-v1-up-1`
- xray-core-rust: 3 test(s): `hysteria-v1-down-8`, `hysteria-v1-duplex-8`, `hysteria-v1-up-1`
- zeronet: 3 test(s): `hysteria-v1-down-8`, `hysteria-v1-duplex-8`, `hysteria-v1-up-1`

