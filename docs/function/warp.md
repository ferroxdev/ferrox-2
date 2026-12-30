# WARP outbound

`protocol: warp` is Cloudflare WARP as one outbound: a device identity, the WireGuard half (row 101) and the MASQUE CONNECT-IP half (row 58), with `mode: auto` racing the two and the first real DNS answer deciding which carries the flows. `mode: wireguard` and `mode: masque` pin one half and never probe; an auto with only one built half takes it without a race.

## Data path

```mermaid
graph TD
    A["warp-register --register kind"] --> T{"team named?"}
    T -- yes --> T1["normalize team<br/>base = &lt;base&gt;-team-&lt;team&gt;~<br/>unless a path was given"]
    T -- no --> B["KeyKind -> slots"]
    T1 --> B
    B --> C["derive each slot path<br/>base / -masque / -secondary / -gool"]
    C --> PF["preflight: check every existing<br/>slot's team before any POST /reg"]
    PF -- mismatch --> XF
    PF --> D{"file exists?"}
    D -- no --> U{"team named?"}
    U -- no --> E0["personal: POST /reg<br/>curve25519 key"]
    U -- yes --> E["team: sign in: token / service / email<br/>POST /reg<br/>curve25519 key"]
    D -- yes --> V{"saved team matches?"}
    V -- no --> XF["fail, choose another path"]
    V -- yes --> F["GET /reg/id<br/>refresh peer, endpoint, addresses"]
    F -- "2xx" --> K["plan in memory"]
    F -- "401/404/410" --> G{"AETHER_REPROVISION=0?"}
    G -- no --> U
    G -- yes --> H["keep saved identity"]
    F -- other failure --> H
    E0 & E --> EN{"slot enrolls MASQUE?"}
    EN -- yes --> I["PATCH /reg/id<br/>P-256 SPKI"]
    EN -- "no (WireGuard)" --> J["PATCH /reg/id<br/>warp_enabled"]
    I --> J
    J -- "not 2xx" --> X["fail, save nothing"]
    J -- 2xx --> K
    H --> K
    K --> L["temp file + rename<br/>owner-only ACL, old keys until here"]
    L --> M["WarpOut::new"]
    M --> GG{"mode gool?"}
    GG -- yes --> G1["GoolOut: MASQUE outer +<br/>WireGuard inner → 127.0.0.1:0"]
    G1 --> G2["UdpForwarder: one fixed<br/>inner port, MTU ≤ 1200"]
    G2 --> S
    GG -- no --> GC{"mode gool-classic?"}
    GC -- yes --> C1["GoolClassicOut: WireGuard outer +<br/>WireGuard inner → 127.0.0.1:0"]
    C1 --> C2["UdpForwarder: inner peer,<br/>WG header headroom, MTU ≤ 1200"]
    C2 --> S
    GC -- no --> MM{"mode mim?"}
    MM -- yes --> M1["MimOut: MASQUE outer +<br/>MASQUE inner → 127.0.0.1:0"]
    M1 --> M2["inner datagram = (mtu - 28/48)<br/>refuse <1200, cap 1350; MTU = -70"]
    M2 --> S
    MM -- no --> D0{"scan / quickReconnect / forced peer?"}
    D0 -- "off" --> N["WireGuard half<br/>row 101 carrier"]
    D0 -- "forced" --> D1["use endpoint<br/>skip sweep"]
    D0 -- "quick" --> D2["last edge DNS check"]
    D0 -- "scan" --> D3["hunt seeds + CIDRs<br/>handshake + DNS"]
    D3 -- "ironclad" --> D4["GET /generate_204<br/>require 204"]
    D1 & D2 & D4 --> N
    D0 -- "off" --> O["MASQUE half<br/>row 58 WARP dialect"]
    D1 & D2 & D4 --> O
    N --> G{"gateway active,<br/>TCP port 80/443,<br/>valid authority?"}
    O --> G
    G -- yes --> G1["loopback -> serve_on(MASQUE, proxy)<br/>CONNECT authority"]
    G1 -- "2xx" --> G2["forward prefix, relay"]
    G1 -- "refused / timeout" --> P{"mode auto?"}
    G -- "no / ineligible" --> P
    P -- yes --> Q["race: DNS probe<br/>through each tunnel"]
    Q -- "first true" --> R["chosen lane (once)"]
    P -- "fixed" --> R
    R --> S["serve_tcp / serve_udp<br/>on the winning half"]
    S --> DE["direct tunnel egress"]
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| registration-api-calls | 3 | ferrox-app-warp::tests::a_registration_is_register_enroll_enable |
| registration-api-calls-wg | 2 | ferrox-app-warp::tests::a_wireguard_slot_registers_without_enrolling_masque |
| gool-second-run-enrollments | 0 | ferrox-app-warp::tests::a_second_gool_registration_finds_the_file_the_first_one_wrote |
| gool-identities-read-without-an-outer-file | 1 | ferrox-app-warp::tests::a_gool_identity_file_stands_without_an_outer_identity_file |
| register-kinds | 6 | ferrox-app-warp::tests::six_register_kinds_parse |
| identity-files-all | 5 | ferrox-app-warp::tests::every_slot_derives_beside_its_own_first_hop |
| tunnel-halves-built | 2 | ferrox-app-warp::tests::a_registered_identity_builds_both_tunnels |
| identity-file-mode | 600 | ferrox-app-warp::tests::an_identity_survives_a_save_and_load |
| api-address-dial-port | 8443 | ferrox-app-warp::tests::an_api_address_moves_the_dial_not_the_name |
| chrome-fragment-size-min | 8 | warp_tls::tests::the_fragment_default_size_and_delay_match_aether |
| chrome-fragment-size-max | 16 | warp_tls::tests::the_fragment_default_size_and_delay_match_aether |
| chrome-fragment-delay-min | 2 | warp_tls::tests::the_fragment_default_size_and_delay_match_aether |
| chrome-fragment-delay-max | 10 | warp_tls::tests::the_fragment_default_size_and_delay_match_aether |
| chrome-tls12-suites | 12 | warp_tls::tests::the_default_profile_carries_chromes_tls12_suites |
| chrome-grease-sentinels | 0 | warp_tls::tests::disabling_grease_removes_every_sentinel |
| refused-statuses | 3 | ferrox-app-warp::tests::a_refused_read_back_is_told_apart_from_an_outage |
| reprovision-off-spellings | 3 | ferrox-app-warp::tests::three_spellings_turn_reprovisioning_off |
| race-first-winner | wireguard | ferrox-app-warp::tests::the_first_answering_half_wins_the_race |
| race-surviving-lane | masque | ferrox-app-warp::tests::a_failed_probe_does_not_end_the_race |
| race-fallback-lane | wireguard | ferrox-app-warp::tests::two_failed_probes_fall_back_to_wireguard |
| scan-mode-spellings | 14 | warp_scan::tests::every_reference_alias_names_its_mode |
| wg-sweep-seeds | 5 | warp_scan::tests::the_reference_sweep_counts_are_the_documented_ones |
| wg-sweep-ports | 54 | warp_scan::tests::the_reference_sweep_counts_are_the_documented_ones |
| masque-sweep-seeds | 10 | warp_scan::tests::the_reference_sweep_counts_are_the_documented_ones |
| masque-sweep-ports | 7 | warp_scan::tests::the_reference_sweep_counts_are_the_documented_ones |
| last-edge-cap | 8 | warp_scan::tests::the_last_edge_keeps_one_entry_per_carrier_and_is_bounded |
| ironclad-status | 204 | warp::tests::an_http_status_line_is_read_not_guessed |
| mim-inner-datagram-v4 | 1252 | ferrox-app-warp::tests::the_mim_inner_budget_subtracts_the_headers_and_the_masque_overhead |
| mim-inner-mtu-v4 | 1182 | ferrox-app-warp::tests::the_mim_inner_budget_subtracts_the_headers_and_the_masque_overhead |
| noize-wireguard-profiles | 6 | noize::tests::six_wireguard_profiles_keep_six_shapes |
| noize-masque-profiles | 4 | noize::tests::four_masque_profiles_keep_four_shapes |
| noize-retry-candidates | 4 | noize::tests::a_scan_retries_the_fallback_profiles_once_each |
| quic-v2-bait-bytes | 1200 | ferrox-app-masque::tests::the_bait_is_a_v2_versioned_long_header_of_the_minimum_size |
| quic-v2-bait-answer | consumed | ferrox-app-masque::tests::the_bait_triggers_a_version_negotiation_from_a_v1_only_server |
| team-code-attempts | 3 | zerotrust::tests::a_rejected_code_is_tried_three_times |
| team-install-id-length | 22 | zerotrust::tests::an_install_id_is_twenty_two_alphanumerics |
| query-decode-instructions | 4334 | ferrox_app::zerotrust::decode_cost::decode_fast |
| team-registration-fields | 8 | warp::tests::a_team_registration_posts_the_managed_shape |
| gateway-ports | 2 | warp::tests::only_http_and_https_use_the_gateway |
| gateway-connect-status | 200 | warp::tests::a_connect_status_line_is_read_not_guessed |
| gateway-proxy-key | gatewayProxy | warp::tests::a_team_identity_keeps_the_gateway_across_a_save |
| syscalls-per-registration-record | UNBLESSED | no syscall checker |
| copies-per-registration-record | UNBLESSED | no copy checker yet |
| seconds-per-registration | UNBLESSED | CI bench.yml (no WARP registration cell) |
<!-- counts:end -->

2 hot-path quantities gated at exactly 0; 4 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `warp` (protocol, partial): protocol: warp outbound and warp-register with per-kind identities; read-back refresh, re-provisioning, --api-address; WireGuard and MASQUE halves on rows 60/58; mode: auto races a DNS probe; gool/gool-classic/mim compose rows 113/108/109; edge discovery row 166 carried; Aether's h2 inner form is not carried; no tunnel or handshake check runs before a saved identity is written.

## Security, stability and explainability improvements

- Bounded: `chrome-fragment-size-max` = 16 (checker: `warp_tls::tests::the_fragment_default_size_and_delay_match_aether`).
- Bounded: `chrome-fragment-delay-max` = 10 (checker: `warp_tls::tests::the_fragment_default_size_and_delay_match_aether`).
- Bounded: `last-edge-cap` = 8 (checker: `warp_scan::tests::the_last_edge_keeps_one_entry_per_carrier_and_is_bounded`).

## Post-quantum (and when RSA is solved)

Crypto in play here: X25519. The handshake is X25519-based (Noise/SSH/REALITY shapes): ephemeral and static ECDH fall to Shor, so recorded handshakes become forgeable and static-key authentication spoofable once a cryptographically relevant quantum computer exists. Symmetric AEAD/HMAC session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the handshake; the record layer above it does not change.

## Are we faster than pinned projects?

Not yet priced against a pinned comparator in CI; the counts above are the gate, and unmeasured cells stay `UNBLESSED`.

## WARP TLS shaping



`--fragment` cuts the WARP API `ClientHello` and the MASQUE HTTP/2 hello into the reference's 8–16-byte pieces, 2–10 ms apart, for a network that resets a whole hello whose SNI ends in `cloudflareclient.com`; `--fragment-size` and `--fragment-delay` take one value or an inclusive `min-max`. The cut rides the same `finalmask::Fragment` the outbound's `tlsSettings.fragment` builds, applied under the stream before `ferrox_core::tls::connect`, so the API origin and the h2 carrier cut once each and the MASQUE QUIC carrier is untouched. `tlsSettings.fingerprint: chrome_plain` is the base hello: Chrome's TLS 1.2 list and P-256/X25519/P-384 order. `--tls-ciphers` keeps the GREASE slot and Chrome's TLS 1.3 trio and appends the BoringSSL list's TLS 1.2 suites; `--tls-groups` replaces the group order, and a numeric `tlsGroups` entry is accepted only when the shaped key generator has an arm for it, so P-521 is refused by value; `--disable-grease` drops every `0x0a0a` from the suites, extension kinds, groups, key shares and versions. The h2 handshake passes its clock to the fragment stage, so a configured delay cannot outlive the connection deadline. `--ech auto` resolves `cloudflare-ech.com` through Cloudflare's UDP resolver, with `--ech-domain`/`--ech-dns` overriding the name and the resolver, into the hello's ECH config list; an explicit base64 list is decoded directly. `--masque-sni` moves the MASQUE SNI from `consumer-masque.cloudflareclient.com`; the existing default name is kept so row 58's SNI does not move, while the hello's base table becomes `chrome_plain`, Aether's Chrome (nine signature algorithms, a P-256 key share) in place of the tree's `chrome` default (eight, plus the older TLS 1.2 extension shape). A generated `warp` outbound carries the flags as `fragment`, `fragmentSize`, `fragmentDelay`, `tlsCiphers`, `tlsGroups`, `disableGrease`, `ech`, and its MASQUE half carries the parsed ids and stage as `masqueSettings.warpTls`.

Against the references: Aether's `fragment.rs` draws the same inclusive bounds, `tls.rs` builds Chrome's TLS 1.2 list with `SSL_CTX_set_strict_cipher_list` and groups `P-256:X25519:P-384`, and `dns.rs` resolves the `--ech auto` name; this reuses the tree's shaped hello and `finalmask` instead of a second BoringSSL client. Removed: a per-dial BoringSSL `SslContext`, the QUIC carrier's fragment (the row names h2), and the second cipher/group parser. Not removed: `--tls-ciphers` and `--tls-groups` still validate through a BoringSSL builder, and an unknown group name is refused rather than silently dropped; a custom profile is leaked once per outbound, not per handshake.


## Edge discovery



`scan` (or `AETHER_SCAN`) is off by default; `turbo`, `balanced`, `thorough`, `verified` and `ironclad` set the sweep's pace, and the reference's older spellings are accepted (`fast`, `deep`/`pro`, `proven`/`stealth`/`quiet`, `real`/`verify`/`guaranteed`). An unknown value becomes `balanced`; `scan: false`, `off` or `none` turns the sweep off. The scan is IPv4-only: row 223 owns `-4`/`-6`/`--dual`.

`noize` shapes the handshake: `off`, `light`, `firewall`, `balanced`, `gfw` and `aggressive`, with `firewall` the MASQUE default and `balanced` the WireGuard/gool default. A WireGuard sweep tries the primary profile, then `balanced`, `aggressive`, `light` and `off` when `noProfileRetry` is absent, and the profile whose handshake and DNS answer pass is the one the tunnel keeps. A forced `wgPeer` or `wiwOuter`/`wiwInner` skips the sweep. `masqueSettings.noize` carries the profile into the HTTP/3 half; HTTP/2 and HTTP/1.1 take none. `quicV2` sends one 1200-byte QUIC v2 long-header before each HTTP/3 handshake, waits up to 600 ms (twice on a real dial, 500 ms once on a scan probe) for Version Negotiation, then runs the ordinary v1 handshake on the same socket. It is on by default; `--no-quic-v2` turns it off, and HTTP/2, HTTP/1.1 and the MIM inner hop never send it. `firewall` is Aether's default because it survives a middlebox that drops a bare WireGuard initiation; `balanced` is the reference's default for its own WireGuard profile. `largeSegments` on the outbound opts its MASQUE half into the 65 KiB inner segments `wireguard.md` prices: the client advertises 65,495/65,475, and an inbound that names `largeSegments` keeps that MSS and writes them over its 65,535-byte inner MTU; either side absent leaves the tunnel MSS.


## What we removed



The gateway status code is assembled from its three checked digits instead of validating the slice as UTF-8 and parsing it again. `a_connect_status_line_is_read_not_guessed` holds the status bytes; the instruction count the rewrite should move stays `UNBLESSED`. What is **not** removed: the reason phrase and header walk that guard the same status line are unchanged.

The CONNECT reply head is found by one octet scan for the blank line instead of two overlapping `windows` passes, and the HTTP status line is parsed as bytes rather than a lossy `String`; `a_connect_head_end_matches_the_window_scan` sweeps the scan against the old window search, and `an_http_status_line_is_read_not_guessed` holds the status bytes. The instruction count the rewrite should move stays `UNBLESSED`. What is **not** removed: the head is still copied into the read buffer, and the status parse still walks the line once.

The Zero Trust query decoder now scans eight octets a step for `%` or `+` through the shared `foxy::octet_either_in` and copies each run between them in one slice, where it walked and pushed every octet; a valid UTF-8 result also moves that decoded buffer into the `String` instead of copying it through `from_utf8_lossy(...).into_owned()`, with the lossy conversion kept only for invalid bytes. `zerotrust::decode_cost::the_query_decode_costs_the_plain_copy` prices `decode_fast` at 4334 Ir against 7958 Ir for the old decoder (`query-decode-instructions`), asserts one allocation against the old two, and the exhaustive sweep beside it holds every malformed escape and `+` shape to the same bytes, including the `%+F` numeric fallback. The decoder did not remove the `contains` fast path for a value with neither escape.

The Zero Trust form encoder `percent_encode` now scans for the first byte outside the unreserved set with a lookup table, reserves the worst-case output window, and writes kept octets, `+` spaces and `%XX` escapes through a raw cursor before setting the string length once, where it pushed one `char` per input byte; `zerotrust::percent_cost::the_form_value_costs_the_copy` prices it against the per-byte writer and the sweep beside it holds every ASCII byte, non-ASCII scalar and mixed string to the same output. It keeps the direct `push_str` fast path for a fully unreserved value and writes only ASCII octets, so the string stays valid UTF-8.


## Time

No local duration is quoted: every contributor dials through a VPN, so a local race measures the tunnel. The scan's bounds are nominal per-mode deadlines (turbo 45 s, balanced 120 s, thorough 300 s, verified 60 s, ironclad 180 s) with a per-candidate verify timeout of 6/6/10/5/15 s (or a shorter `stale`) and a 6 s ironclad HTTP wait; a worker already in a probe can run one timeout past the deadline. These are bounds, not measured durations. The race's bound is the 8 s `RACE_DEADLINE`; `a_silent_pair_falls_back_at_the_deadline` exercises the same fallback at a 50 ms deadline. Throughput of the two halves is the carriers' own CI cells (rows 101 and 58), and every WARP data plane is compared in the matrix's WARP rows against Aether in the same cell: `warp-masque-down-8`, `warp-gool-down-8`, `warp-gool-classic-down-8` and `warp-mim-down-8` in standard, with `-down-16`, `-down-64` and `-duplex-64` lanes in full. Each nested scenario composes a ferrox server from the outer inbound and an inner listener, and the Aether adapter derives the second identity beside the first, so a gool cell needs no second WARP device. Zray-Core is skipped with a reason: its WARP client drops `ADDRESS_ASSIGN` and dials from its configured address, which a shared server's pool has already assigned to another tunnel. A host where the external leg did not build skips the WARP cell with that reason. The registration time row is `UNBLESSED`: no bench cell covers a WARP registration.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/warp.rs, crates/ferrox-app/src/zerotrust.rs, crates/ferrox-app/src/warp_scan.rs, crates/ferrox-app/src/noize.rs
- symbols: find_warp_outbound
- scenarios: warp-masque, warp-gool, warp-gool-classic, warp-mim
- engines: xray-core, aether
<!-- scope:end -->
