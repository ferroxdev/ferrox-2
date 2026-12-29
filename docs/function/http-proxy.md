# HTTP proxy, both roles

Row 29: the `http`/`mixed` inbound answers a client (front), and the `http` outbound tunnels through an upstream proxy (hop).

## Data path

```mermaid
graph TD
    C["client: CONNECT, absolute-URI GET,<br/>or origin-form GET"] --> S["serve_http: read the head, split the request line once"]
    S --> W["every walk: line ends, field-name colons<br/>and the request line found eight octets a step"]
    W --> A["front names accounts: Basic credential checked,<br/>refused in xray's 407 bytes"]
    A --> G["grant: one static byte string per front"]
    A --> O["forward: origin-form head moves untouched,<br/>absolute-form rewrites the line only"]
    S --> X["dial_http_outbound: CONNECT built in the caller's buffer,<br/>authority pushed once, Host duplicated in place"]
    X --> Z["0 staging buffers per hop<br/>Linux, unmasked and unmetered: 2 pipes, no copy per byte"]
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-forwarded-request | UNBLESSED | scripts/count-ops.sh |
| seconds-per-forwarded-request | UNBLESSED | CI bench.yml (no cell yet) |
| connect-grant-allocations | 0 | ferrox-app-proxy::tests::a_connect_grant_costs_no_heap_buffer |
| connect-request-allocations | 0 | ferrox-app-proxy::tests::the_connect_request_builds_in_one_buffer |
| forwarded-head-allocations | 0 | ferrox-app-proxy::tests::an_origin_form_head_reaches_the_uplink_where_it_landed |
| forwarded-head-copies | 0 | ferrox-app-proxy::tests::a_forwarded_head_is_the_head_that_was_read |
| pb-client-endpoints-decoded | 1 | ferrox-app-xray_pb::tests::a_socks_http_fallback_scenario_decodes_both_sides |
| hop-relay-splice-pipes | 2 | ferrox-app-proxy::tests::a_plain_http_hop_relays_without_a_user_space_copy |
| front-path-decode-instructions | 18416 | ferrox_app::proxy::scan_cost::path_fast |
<!-- counts:end -->

4 hot-path quantities gated at exactly 0; 3 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `http-proxy` (protocol, implemented): both roles: the http/mixed front serves CONNECT and forwards both GET forms, the http outbound tunnels CONNECT with TLS, headers and basic auth; docs/matrix.md row 32.

## Security, stability and explainability improvements

- Zero on the measured path: `connect-grant-allocations` = 0 (checker: `ferrox-app-proxy::tests::a_connect_grant_costs_no_heap_buffer`).
- Zero on the measured path: `connect-request-allocations` = 0 (checker: `ferrox-app-proxy::tests::the_connect_request_builds_in_one_buffer`).
- Zero on the measured path: `forwarded-head-allocations` = 0 (checker: `ferrox-app-proxy::tests::an_origin_form_head_reaches_the_uplink_where_it_landed`).

## Post-quantum (and when RSA is solved)

No public-key handshake and no certificates: authentication and confidentiality are symmetric, so Shor changes nothing here; Grover only halves the effective strength of the AEAD/HMAC keys. When RSA falls, nothing here needs replacement — the carrier/TLS layer migrates underneath it.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `connect-grant-allocations` = 0, `connect-request-allocations` = 0, `forwarded-head-allocations` = 0, `forwarded-head-copies` = 0.

## What we removed



- **An octet compare per octet, five walks deep.** A forwarded head is walked for every line end it has — `drop_header` to take the credential line out, `connection_named` to read the `Connection` value, `forward_headers` to offer every field to the rules — and each of those walks found the next line end with `head[at..].iter().position(|byte| *byte == b'\n')` and the field-name colon with a second one, while `drop_header` matched its two-octet `\r\n` with `windows(2).position`. That is one compare, one branch and one increment per octet, four times over, on every request a browser sends through the front. The scan is now an equation on eight octets: fold the needle out of the block, `miss = block ^ (needle × 0x0101_0101_0101_0101)`, and `miss - 0x0101_…_0101` underflows at every octet that equals it; `& !miss & 0x8080_…_8080` keeps those underflows and nothing else, because an octet below `0x80` that is not a hit borrows nowhere and an octet at or above it loses its high bit to `!miss`. Reading the mask low to high is exact rather than approximate: every octet below the first hit is nonzero, so no borrow reaches it from below, and the lowest set high bit is therefore the first hit's own — `trailing_zeros / 8` names it in one instruction and the loop never looks back at what it passed. One `ferrox_core::foxy::octet_in` call is now the whole of `drop_header`'s `\r\n` (the first `\n` a `\r` precedes, which is the same two octets the window matched), the whole of every line-end scan in the three walks, every field-name colon, and the request line's own scans in `request_line_attributes`, `http_proxy_request` and `connect_authority`. The same call is the sniffer's HTTP walk, so a flow the sniffer reads pays one scan per line too. What is **not** removed, stated rather than listed: the last partial word, because a scan ends byte-wise at the seven octets that do not fill one (the head's last line is the shortest it has); `octet_in`'s eight-octet walk stays scalar on every target — deliberately, because a field line is twenty to sixty octets and a vector window's broadcast and mask extract cost more than the line has octets to weigh, while the wider kernel pays only on a scan that crosses lines and no walk here does, each one stopping at a line end; the second walk `connection_named` and `forward_headers` each make over the head, because fusing them means holding every line's offsets in a buffer whose stores and loads cost about what the second scan's one or two words per line cost; `hop_by_hop`'s eight `eq_ignore_ascii_case` attempts per field, because the length compare already settles seven of them — all eight names have distinct lengths — and a length-first fingerprint was analysed and buys nothing; and `header_value_in`'s `str::split("\r\n")`, which is std's two-way search over a head already decoded as UTF-8 and is only reached when the front names accounts. The checkers: `the_octet_scan_is_the_byte_walk_at_every_start` sweeps the primitive against `iter().position` at every start of every length across four whole blocks, over a dense body and over the three bodies whose borrows a naive mask would misreport (a hit followed by an `0x01`, four hits in one word, a hit in the last octet); `the_head_walk_costs_the_head_and_nothing_else` and `the_byte_walk_header_costs_the_same_answer` are the pinned frame pair; and `the_forwarded_head_is_what_the_removal_left` drives a real http front and pins both halves at once — the head the origin receives byte for byte (the credential line gone, `Connection` kept) and which of those fields reach a rule, so a walk that dropped a line it should have kept, kept one it should have dropped, or lost a field on the way to the rules reads as bytes and as a blocked flow.

- **A terminator walk one octet at a time across a whole head.** `foxy::head_end` walks a window at a time instead of comparing four octets at every offset: on x86-64 a 32-octet AVX2 window for heads of at least 32 octets turns two compares into `\r` and `\n` lane masks and settles twenty-nine starts in one `pair & (pair >> 2)`, a 16-octet baseline SSE2 window handles shorter heads of at least 16 octets or hosts without AVX2 and settles thirteen starts the same way, and on aarch64 a 32-octet NEON window stitches two 16-octet pair equations with byte-lane shifts and settles twenty-nine starts before a 16-octet NEON window covers shorter heads and the stride remainder; the portable SWAR word walk remains below a block and on other targets, and the last window covers the stride's remainder. What did not move: the offset returned and the answer the byte walk gives. The checkers: `the_swar_terminator_scan_is_the_windows_four_scan` sweeps every start of lengths through 16 KiB against `windows(4).position`; `the_vector_kernel_answers_the_word_walk_at_every_start` holds each vector kernel, the dispatch, the portable walk and `head_end_serial` to the same answer at every start, damaged near miss and no-terminator case; `bench.yml` gate 12 times `head_end` against `head_end_serial` on Linux x86-64, Linux aarch64, macOS aarch64 and Windows x86-64 at five head shapes with parity 1.0; on aarch64 the reference is the previous shipped scan, and on x86-64 it is the word fallback beneath the SSE2/AVX2 windows.

- **A copy of every forwarded head.** The absolute-form rewrite built a second buffer and copied the whole head into it, so a forwarded request paid an allocation and a copy of its own head — every header byte — before the uplink saw it. The rewrite now happens inside the head's own buffer: the headers shift left to where the shorter origin-form line ends, and the line's pieces are moved from where they were. The witness is pointer identity: `a_forwarded_head_is_the_head_that_was_read` holds the head the caller gets to the head it read, which a second head buffer could not do, and pins the bytes beside it. What did not move: the bytes on the wire — the same origin-form line and the same headers — and the destination's own name, which is a `String` the routing rules read. The `String` the CONNECT was dialled through. The hop formatted its authority into a `String` and copied it twice into the request — into the request line and again into `Host:` — so one heap buffer and three walks of the authority bytes per tunnel. Now `authority_len` counts the octets without producing them (exact for a name and a v4 literal, the uncompressed bound `42 + digits(port)` for v6), `push_authority` writes them straight into the caller's buffer, and `extend_from_within` repeats them for `Host:` from where they already are. `the_connect_request_is_the_golden_bytes` pins the bytes unchanged — v4, v6 bracketed, basic-auth and custom-header shapes — and `the_connect_request_builds_in_one_buffer` holds the caller's pointer and capacity steady across the sweep, which is the allocation proof; the duplication it removes is visible only through the capacity gate, so that is what the row claims and no more.


- **A byte at a time between a URL userinfo's escapes.** `decode_userinfo_component` writes each decoded or literal octet into the reserved output window through a raw cursor and sets the length once at the end instead of pushing every octet and testing capacity each time. The errors and bytes are unchanged; `conn::userinfo_cost::the_userinfo_percent_decode_costs_the_run` prices it against the per-octet walk and its exhaustive sweep holds every short and malformed escape to the same error. It does not remove the `contains` scan it keeps for unescaped userinfo.

- **A second string for the front path's decoded bytes.** `decoded_path` borrows an unescaped path and otherwise decodes into a `Vec`; for valid UTF-8 it now moves that buffer into the owned `Cow::Owned(String)` with `String::from_utf8`, keeping the lossy conversion only for invalid bytes instead of copying every escaped path through `from_utf8_lossy(...).into_owned()`. `proxy::scan_cost::the_percent_decode_copies_the_run_between_escapes` holds malformed escapes to the old decoder, keeps the input-sized capacity, and prices `path_fast` at 18416 Ir against 22401 Ir (`front-path-decode-instructions`), asserting one allocation against the old two.

## What was not removed



The absolute-form rewrite still moves the header block: a `http://`-form head's request line changes length, so every header byte shifts left inside the caller's buffer once. That is a `memmove`, not an allocation, and the buffer keeps its base and capacity. The front's head read still costs `peek` plus re-read: `read_http_head` is what `serve_http` calls, because a CONNECT head that keeps the bytes behind `\r\n\r\n` has nowhere to put them — only the `Freedom` and Foxy-direct legs can accept a pipelined prefix, so the kept-head reader swap is left out here and this page only prices the calls it carries. `Destination::authority()` still returns a `String` for the Foxy cache key beside it (`proxy.rs:5856`); the CONNECT builder no longer calls it, and no other hot rung does, so it stays. The base64 credential still walks `user:pass` through `EncoderWriter` into the same request buffer — one pass, the encoder's own tail cache unchanged. The relay copy per byte is gone only where a descriptor pump exists and both ends are eligible descriptors — Linux, unmasked, unmetered: a hop whose upstream is TLS or a carrier, a masked leg, a metered leg, and every non-Linux host still copies.


## Time

The matrix cell `http-raw-down-8` in `scripts/lib-matrix.sh` is the duration gate for the raw HTTP front; `bench.yml` and `compare.yml` compare it against the reference. Per-request handler time remains unmeasured, so no duration for the handler itself is claimed here.

<!-- scope:begin -->
- paths: -
- symbols: serve_http, http_proxy, http_proxy_request, http_request_parses, http_connect, connect_request, connect_grant, connect_authority, origin_head, origin_form, grant_line, direct_grant, SOCKS_GRANTED, authority_len, push_authority, authority_target, http_outbound, http_accounts, http_credential_account, drop_header, forward_headers, connection_named, crlf_in, hop_by_hop, request_line_attributes, HTTP_AUTH_REQUIRED, http_outbound_settings, credential_endpoint, credential_user, credential_account, http_header, client_servers
- go: ./proxy/http/...
<!-- scope:end -->
