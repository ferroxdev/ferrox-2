# SOCKS5, both roles

Row 33: the `socks` protocol is served by the tree's front and dialled by it. The client writes the three stages a SOCKS5 client writes — greeting, RFC 1929 credential exchange when configured, and request — as a lane in the front layer, not a second dialer: the device inbound hands its flows to `serve_device_flow`, which asks the routing rules for the lane and calls `serve_connect`, the same entry the `socks` and `http` fronts reach.

## Data path

```mermaid
graph TD
    D["device packet"] --> DF["serve_device_flow"]
    F["front client"] --> FB{"first byte: 5 or 4?"}
    FB -- "yes" --> FS["socks_request, then serve_socks_connected"]
    FB -- "no" --> FH["serve_http: a CONNECT or a plain head,<br/>the socks accounts check the credential"]
    DF --> SC["serve_connect: the rules pick the lane;<br/>the socks client lane below is that lane when chosen"]
    FS --> SC
    FH --> SC
    SC --> C["dial_socks_client: the destination keeps its shape<br/>— a name stays a name on the wire"]
    C --> G0["greeting: [5, 1, method] on the stack,<br/>one method, the one the client will use"]
    G0 --> E{"a credential configured?"}
    E -- "yes" --> F1["RFC 1929 block: [1, ulen, user, plen, pass]"]
    E -- "no" --> G["request: [5, cmd, 0, atyp, addr, port]<br/>written into the vector's spare capacity"]
    F1 --> G
    G --> T["the tunnel: the relay's own copy per byte"]
    SC --> I["UDP ASSOCIATE: the same request with cmd 3,<br/>the all-zero IPv4 address RFC 1928 names"]
    I --> J["one association, every destination<br/>framed RSV|FRAG|address|payload"]
    J --> T
    SC --> K["SOCKS4 request: [4, cmd, port, addr, user\0,<br/>name\0 for 4a] — no greeting, no method"]
    K --> L["reply: [0, 90, 0, 0, 0, 0, 0, 0] granted,<br/>[0, 91, ...] refused"]
    L --> T
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | 895 | scripts/count-ops.sh |
| udp-frame-build-probe-ops | 525465 | scripts/count-ops.sh |
| udp-parts-build-probe-ops | 512027 | scripts/count-ops.sh |
| socks-raw-down-8-client-mib-per-second | 2658 | CI benchmark-matrix.yml |
| socks-raw-down-8-server-mib-per-second | 2808 | CI benchmark-matrix.yml |
| oracle-lines-matching-the-pinned-go | 10 | ferrox-core-socks::tests::the_client_writes_the_bytes_the_pinned_go_writes |
| methods-offered-in-the-greeting | 1 | ferrox-core-socks::tests::the_greeting_is_the_bytes_the_pinned_writer_writes |
| request-bytes-per-tcp-dial | 10 | ferrox-core-socks::tests::the_request_is_the_bytes_the_pinned_writer_writes |
| credential-bytes-per-authenticated-dial | 5 | ferrox-core-socks::tests::the_user_pass_block_is_rfc_1929 |
| datagram-frame-bytes-overhead | 10 | ferrox-core-socks::tests::the_datagram_frame_is_rfc_1928 |
| servers-answering-another-method-refused | 1 | ferrox-app-socks::tests::a_credentialed_session_refuses_a_server_that_answers_no_auth |
| device-flows-leaving-through-the-client-lane | 1 | ferrox-app-tun::tests::a_device_flow_leaves_through_the_socks_client_lane |
| tcp-tunnels-through-the-front | 1 | ferrox-app-proxy::tests::a_socks_client_dials_the_front_and_carries_an_echo |
| datagrams-through-the-front | 1 | ferrox-app-proxy::tests::a_socks_client_carries_a_datagram_through_the_front |
| datagram-payload-copies-per-forwarded-datagram | 0 | ferrox-app-proxy::tests::a_forwarded_datagram_is_the_frame_the_client_framed |
| datagram-frame-allocations-per-frame | 0 | ferrox-app-proxy::tests::a_forwarded_datagram_is_the_frame_the_client_framed |
| front-name-zero-filled-bytes | 12 | ferrox-app-proxy::tests::a_socks_front_zeroes_the_name_once |
| datagram-rebuild-copies-per-reframed-datagram | 1 | ferrox-app-proxy::tests::a_datagram_naming_a_host_is_reframed_around_its_payload |
| client-datagram-payload-copies | 0 | ferrox-app-proxy::tests::a_client_datagram_hands_its_payload_over_by_pointer |
| device-datagram-payload-copies | 0 | ferrox-app-tun::tests::a_device_datagram_hands_the_payload_over_by_pointer |
| device-datagram-head-reallocations-after-the-first | 0 | ferrox-app-tun::tests::a_device_datagram_hands_the_payload_over_by_pointer |
| device-datagram-head-bytes | 22 | ferrox-app-tun::tests::a_device_datagram_hands_the_payload_over_by_pointer |
| datagram-frames-the-client-framed | 1 | ferrox-app-proxy::tests::a_forwarded_datagram_is_the_frame_the_client_framed |
| datagram-ipv6-literal-destinations-answered | 1 | ferrox-app-proxy::tests::a_destination_naming_an_ipv6_literal_is_the_address_it_named |
| credentialed-tunnels-through-the-front | 1 | ferrox-app-proxy::tests::a_socks_client_offers_the_credential_the_front_asks_for |
| credentials-the-front-refuses | 1 | ferrox-app-proxy::tests::a_front_refuses_a_credential_it_does_not_know |
| config-lanes-named | 1 | ferrox-app-proxy::tests::a_socks_outbound_names_its_server_and_credential |
| pb-scenario-sides-decoded | 2 | ferrox-app-xray_pb::tests::a_socks_scenario_decodes_both_sides |
| socks4-handshake-allocations | 0 | ferrox-app-proxy::tests::a_socks4_handshake_costs_no_heap_buffer |
| socks4a-handshake-allocations | 1 | ferrox-app-proxy::tests::a_socks4a_handshake_costs_one_heap_buffer |
| credentialed-literal-handshake-allocations | 0 | ferrox-app-proxy::tests::a_credentialed_literal_handshake_costs_no_heap_buffer |
| socks4-reply-bytes | 8 | ferrox-core-socks::tests::the_socks4_reply_is_the_bytes_the_pinned_server_writes |
| socks4-client-request-buffers | 0 | ferrox-app-socks::tests::a_socks4_connect_takes_no_heap_buffer |
| socks4-request-zero-filled-bytes | 0 | ferrox-core-socks::tests::the_socks4_request_is_one_unzeroed_buffer |
| socks4a-client-request-buffers | 0 | ferrox-app-socks::tests::a_socks4a_connect_takes_no_heap_buffer |
| socks5-connect-write-calls | 2 | ferrox-app-socks::tests::a_no_auth_connect_writes_the_greeting_then_the_request |
| socks5-connect-read-calls | 3 | ferrox-app-socks::tests::a_no_auth_connect_writes_the_greeting_then_the_request |
| socks5-connect-allocations | 0 | ferrox-app-socks::tests::a_no_auth_connect_writes_the_greeting_then_the_request |
| socks5-credentialed-connect-write-calls | 3 | ferrox-app-socks::tests::a_credentialed_connect_writes_the_greeting_credential_and_request |
| socks5-credentialed-connect-read-calls | 4 | ferrox-app-socks::tests::a_credentialed_connect_writes_the_greeting_credential_and_request |
| socks5-credentialed-connect-allocations | 0 | ferrox-app-socks::tests::a_credentialed_connect_writes_the_greeting_credential_and_request |
| socks5-long-connect-allocations | 0 | ferrox-app-socks::tests::a_long_destination_and_a_long_bound_name_take_no_heap_buffer |
| socks5-long-connect-read-calls | 4 | ferrox-app-socks::tests::a_long_destination_and_a_long_bound_name_take_no_heap_buffer |
| socks5-association-bound-name-allocations | 0 | ferrox-app-socks::tests::an_association_bound_name_is_read_without_a_heap_buffer |
| socks4-requests-a-credential-front-refuses | 1 | ferrox-app-proxy::tests::a_front_that_asks_for_a_credential_refuses_a_socks4_request |
| socks4-xray-scenario-tests-passing | 1 | scripts/run-upstream-suite.sh |
| http-fallback-requests-served | 1 | ferrox-app-proxy::tests::a_socks_front_serves_an_http_outbound_that_offers_its_account |
| http-fallback-scenario-tests-passing | 1 | scripts/run-upstream-suite.sh |
| reply-head-allocations-per-reply-datagram | 0 | ferrox-app-proxy::tests::a_reply_head_is_written_without_a_buffer |
| reply-ns-per-reply | 2.3 | .github/workflows/bench.yml |
<!-- counts:end -->

15 hot-path quantities gated at exactly 0.

## Why we're a superset

Ledger row `socks` (protocol, implemented): both roles: front serves NO_AUTH or RFC 1929; client dials CONNECT and UDP ASSOCIATE; the tun front drives the client lane (row 110); SOCKS4/4a both roles; HTTP sniff named open.

## Security, stability and explainability improvements

- Zero on the measured path: `datagram-payload-copies-per-forwarded-datagram` = 0 (checker: `ferrox-app-proxy::tests::a_forwarded_datagram_is_the_frame_the_client_framed`).
- Zero on the measured path: `datagram-frame-allocations-per-frame` = 0 (checker: `ferrox-app-proxy::tests::a_forwarded_datagram_is_the_frame_the_client_framed`).
- Zero on the measured path: `client-datagram-payload-copies` = 0 (checker: `ferrox-app-proxy::tests::a_client_datagram_hands_its_payload_over_by_pointer`).
- Bounded: `socks5-association-bound-name-allocations` = 0 (checker: `ferrox-app-socks::tests::an_association_bound_name_is_read_without_a_heap_buffer`).
- Unsupported shapes are refused by name at startup, never silently downgraded.

## Post-quantum (and when RSA is solved)

No public-key handshake and no certificates: authentication and confidentiality are symmetric, so Shor changes nothing here; Grover only halves the effective strength of the AEAD/HMAC keys. When RSA falls, nothing here needs replacement — the carrier/TLS layer migrates underneath it.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `datagram-payload-copies-per-forwarded-datagram` = 0, `datagram-frame-allocations-per-frame` = 0, `client-datagram-payload-copies` = 0, `device-datagram-payload-copies` = 0. CI-priced ratios on record: 1.39, 1.47 (see Time).

## Byte-identity



The client's bytes are the pinned references' bytes, checked by a differential. `scripts/socks5-oracle` drives pinned `xray-core`'s `ClientHandshake` and `EncodeUDPPacket` over an in-memory pipe and prints every octet; the Rust side replays the same `script.txt` and the runs are compared octet for octet: six handshakes (no-auth and credentialed, over IPv4, domain, IPv6 and a name spelling an IPv4 address) and four datagram frames. The oracle is a Go program over the pinned module, so it is a reference and not a copy.

The one place the tree diverges is the method list. The pinned writers offer exactly the one method they will use — `[5, 1, 0]` without a credential, `[5, 1, 2]` with one — and so does this client. `zray-core`'s `connect_socks5` offers two (`[5, 2, 0, 2]`), which reaches one more server; this tree's front answers `[5, 2]` when configured with accounts and `[5, 0]` when not. One method is what the references write.


## HTTP fallback



A front configured for socks answers HTTP too. `serve_socks` peeks the first byte: `5` or `4` takes the SOCKS path, anything else goes unread to `serve_http`, which parses a `CONNECT` or a plain forwarded head and, when the inbound names accounts, checks `Proxy-Authorization: Basic` against the same list. A missing or unknown credential gets xray's 407; an accepted one is dropped before the origin sees it. `a_socks_front_serves_an_http_outbound_that_offers_its_account` drives the whole shape through a real socket, and `TestSocksWithHttpRequest` is the same shape in the pinned suite. The reference's `xray.proxy.http.ClientConfig` protobuf decodes to the JSON `http` outbound: one `ServerEndpoint` and the repeated `Header` list as the hop's fields (`a_socks_http_fallback_scenario_decodes_both_sides`).


## SOCKS4



The older protocol, in both roles. A request is one block: version, command, port, address, user id and NUL — and, for SOCKS4a, the name and its NUL; there is no greeting or method. The front answers with the pinned server's eight bytes: `[0, 90, 0, 0, 0, 0, 0, 0]` granted and `[0, 91, ...]` refused, with port and address written as `net.AnyIP` and port 0. A front that asks for a credential refuses a SOCKS4 request, because the protocol carries a user id and no password.

The client speaks SOCKS4 when the config names `version: "4"`; a name rides SOCKS4a with the `0.0.0.1` marker, so the server resolves it, and an IPv6 address is refused. The request is one stack block — nine bytes with no user id, the 520-byte form only when a user id or name needs it — so a SOCKS4 or SOCKS4a dial allocates none (`a_socks4_connect_takes_no_heap_buffer`, `a_socks4a_connect_takes_no_heap_buffer`).


## What we removed



- **Two matches per address write and a per-byte initialization loop.** `Target::encode_into` and `Bound::encode_into` matched the variant three times; one match now writes the type byte, the address and the port, and one `copy_nonoverlapping` per field replaces the `MaybeUninit::write` loop. The request fell from **929** on main to **758**, and the datagram's three frames from **762** to **701** (a CI run); main's name-length guards then add six, so the current row is 895. The copy is one block per field, not removed; every byte is still initialized before the length is raised. The bytes are the oracle's.

- **The datagram writer's staging scratch and zero pass.** `datagram` built the address into a zeroed 260-byte stack buffer and copied it into the caller's vector. It writes into the vector's own room now, so the scratch and the copy are gone; the header room is initialized by that write, so the zero pass went too. The write goes through spare capacity as `MaybeUninit` bytes, so no reference is formed over uninitialized memory; a CI run reports **701** against **1006** on main. The frame is the oracle's.


## What was not removed



- **The greeting and the request are separate writes.** The reference waits for the method reply before writing the request; Psiphon's Go SOCKS server rejects a pipelined request, so the pipelined form this lane tried was given back. A no-auth dial pays two writes and three reads; a credentialed dial three writes and four reads, in the reference's order. The Psiphon lane is the exception: its loopback listener is exempt from RFC 1929 and answers over SOCKS4a, so a loopback IPv4 or named destination pays one request and one reply; an IPv6 destination and a non-loopback listener keep the SOCKS5 shape.

- **The client offers exactly one method.** `[5, 1, 0]` without a credential and `[5, 1, 2]` with one, because that is what the pinned writers write. Offering both would reach one more server at the cost of one greeting byte; the reference's one-method rule is the one this tree keeps.


## Conformance



`conformance.yml`'s scenario-map job runs every test in pinned `xray-core`'s `testing/scenarios` against `ferrox-app`, and the pin's gate names the ones that must be green. `TestSocksBridgeTCP` — a credentialed socks inbound, a socks outbound offering one, and a `dokodemo` front rewriting every flow to an echo server — runs unmodified through `scripts/xray-scenarios.sh`; the bridge carries `xray.proxy.socks.ServerConfig` (auth type, account map, address and datagram flag read and dropped) and `ClientConfig` (one endpoint, credential when named). A user level is refused by name. `TestSocksBridageUDP` and `TestSocksBridageUDPWithRouting` pass with the `dokodemo-door` datagram and the router's tag and port selectors; `TestSocksConformanceMod` dials the front with `socks4.Dial`; `TestSocksWithHttpRequest` exercises the CONNECT fallback and the `xray.proxy.http.ClientConfig` outbound. The map at this pin is 44 of 73 green and the socks family 5 of 5; the run is informational.


## Time

The matrix's `socks-raw-down-8` cell is 8 concurrent 256 MiB downloads through one SOCKS server with 64 KiB reads; it prices bulk throughput, not a single dial. On a `benchmark-matrix.yml` CI run (tier `standard`, 3 repeats, commit `8a714d3`, AMD EPYC 7763, load 2.08) this tree moved **2658 MiB/s** through the pinned `xray-core` server and **2808 MiB/s** as the server under the pinned client, against **1913** and **1913**: **1.39x** client and **1.47x** server. `sing-box` led the cell at **2933** and **3321**. This tree's CPU cost is **160 ms/GiB** against `xray-core`'s **880**. Absolute medians follow the runner (4442/4446 MiB/s on a CI run's Xeon 6973P), so the ratio is the gated number; the handshake is amortised, so these bound a relay regression, not per-dial latency.

The reply head's bench cell times the removed one-buffer shape against the shipped head-in-a-22-byte-room shape, with the two heads compared byte for byte first. A `bench.yml` CI run read linux x86_64 **28.1 → 2.3 ns/reply**, linux aarch64 **51.9 → 4.3**, macos aarch64 **43.2 → 2.9**, windows x86_64 **60.8 → 4.3** (12x to 15x). The old shape paid the 1200-byte payload copy and the buffer's allocation and free; the cell does not separate the two, so the ratio is attributed to both.

<!-- scope:begin -->
- paths: crates/ferrox-core/src/socks.rs, crates/ferrox-app/src/socks.rs
- symbols: socks
- oracle: socks
- go: ./proxy/socks/...
<!-- scope:end -->
