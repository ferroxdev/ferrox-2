# The xdrive cloud-drive carrier

A cloud drive is the slowest link in this tree and the only one a provider can revoke: `PUT` a segment, `GET` it back, and a session's bytes cross a folder of objects instead of a socket. Xray names four stores for it — `local`, `template`, `google-drive` and `s3` (`storage.go:43-57`) — and this row carries all four in both roles, because the carrier is a `Carrier` arm on every dialled outbound and an inbound `streamSettings` whose accept loop is a poll rather than a `bind`.

## Data path

```mermaid
graph TD
    A["writer: bytes land in the segment buffer"] --> B["coalesce: a buffer that grew is held,<br/>8 ticks at most"]
    B --> C["cut at 512 KiB: one object,<br/>the rest starts the next buffer"]
    C --> D["upload pool: concurrency 8,<br/>a refusal latches and marks .err"]
    D --> E["store.put: the caller's bytes by slice,<br/>no second staging buffer"]
    E --> F["local: temp + rename<br/>template: one HTTP/1.1 lane<br/>drive: metadata or multipart,<br/>or a slot ring on google-drive<br/>s3: signed object PUT"]
    G["reader: list the peer prefix"] --> H["follow the sequence; a gap is<br/>waited out for 30 s"]
    H --> I[".err names the segment the peer<br/>could not store; .end is EOF"]
    I --> J["poll quantum 50 ms doubling to 500 ms,<br/>half of it rolled"]
    F --> K["peer's reader"]
    J --> K
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| connections-per-five-templated-asks | 1 | ferrox-app-xdrive::tests::the_templated_store_sends_the_reference_bytes |
| connections-per-five-drive-asks | 1 | ferrox-app-xdrive::tests::the_drive_service_asks_in_the_reference_shape |
| token-asks-per-two-oauth2-uploads | 1 | ferrox-app-xdrive::tests::an_oauth2_template_fetches_its_token_once_and_again_after_a_401 |
| asks-per-waited-out-refusal | 2 | ferrox-app-xdrive::tests::a_configured_answer_is_asked_again |
| store-instances-per-two-identical-configs | 1 | ferrox-app-xdrive::tests::a_store_is_shared_by_the_settings_that_name_it |
| held-ticks-per-growing-segment | 8 | ferrox-app-xdrive::tests::coalescing_holds_a_growing_buffer_for_a_bounded_run_of_ticks |
| segment-buffer-reallocations-per-upload-cycle | 0 | ferrox-app-xdrive::tests::a_finished_upload_hands_its_buffer_back_empty_and_whole |
| socket-reads-per-pipelined-answer | 0 | ferrox-app-xdrive::tests::a_lane_keeps_what_arrives_past_the_answer_it_read |
| lane-buffer-reallocations-per-answer | 0 | ferrox-app-xdrive::tests::a_lane_keeps_what_arrives_past_the_answer_it_read |
| head-header-allocations-per-reply | 0 | ferrox-app-xdrive::tests::a_reply_head_costs_no_buffer_for_its_headers |
| form-component-instructions | 14032 | ferrox-app-xdrive::tests::form_fast |
| quoted-plain-instructions | 2120 | ferrox-app-xdrive::tests::quoted_fast |
| quoted-escaped-instructions | 195863 | ferrox-app-xdrive::tests::escaped_fast |
| status-instructions | 8401 | ferrox-app-xdrive::tests::status_fast |
| chunk-length-instructions | 10705 | ferrox-app-xdrive::tests::chunk_fast |
| header-word-instructions | 35543 | ferrox-app-xdrive::tests::contains_fast |
| endpoint-percent-decode-instructions | 9904 | ferrox_app::xdrive::percent_cost::percent_fast |
| s3-escape-instructions | 45272 | ferrox_app::xdrive::s3_escape_cost::escape_fast |
| slot-body-crc-instructions | 968281 | ferrox-app-xdrive::tests::crc32fast |
| slot-body-crc-slice-walk-instructions | 6063806 | ferrox-app-xdrive::tests::crc_slicing |
<!-- counts:end -->

4 hot-path quantities gated at exactly 0; 1 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `carrier-xdrive` (carrier, partial): local, template, google-drive and s3, both roles; template hrefPath/hrefMethod; REALITY and TLS/ECH/h3 store lanes; one HTTP/1.1 lane per store otherwise; Drive slotStore ring; XMUX limits; h3 quicParams; the protobuf `xdrive` transport and h3 keepalive/stateless-reset/ChromeParrot and QUIC fingerprint shaping remain unexposed by pinned quiche.

## Security, stability and explainability improvements

- Zero on the measured path: `segment-buffer-reallocations-per-upload-cycle` = 0 (checker: `ferrox-app-xdrive::tests::a_finished_upload_hands_its_buffer_back_empty_and_whole`).
- Zero on the measured path: `lane-buffer-reallocations-per-answer` = 0 (checker: `ferrox-app-xdrive::tests::a_lane_keeps_what_arrives_past_the_answer_it_read`).
- Zero on the measured path: `head-header-allocations-per-reply` = 0 (checker: `ferrox-app-xdrive::tests::a_reply_head_costs_no_buffer_for_its_headers`).
- Bounded: `quoted-escaped-instructions` = 195863 (checker: `ferrox-app-xdrive::tests::escaped_fast`).
- Bounded: `s3-escape-instructions` = 45272 (checker: `ferrox_app::xdrive::s3_escape_cost::escape_fast`).
- Unsupported shapes are refused by name at startup, never silently downgraded.

## Post-quantum (and when RSA is solved)

The handshake is TLS 1.3: X25519 key exchange and any RSA/ECDSA certificates fall to Shor, so recorded handshakes must be treated as forgeable by a future quantum adversary. AEAD session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the TLS layer; this method's wire does not change.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `segment-buffer-reallocations-per-upload-cycle` = 0, `lane-buffer-reallocations-per-answer` = 0, `head-header-allocations-per-reply` = 0. No CI timing cell prices this carrier yet (see Time); the pinned comparisons and any cells the matrix carries live in [`docs/benchmarks/matrix.md`](../benchmarks/matrix.md).

## What we removed



- **The two buffers a header line cost.** `Lane::reply` made a lowercased `String` for each header name and a trimmed `String` for each value, so an ask paid two allocations a header line for three names it reads and every name it does not. The name and the value are read where they lie now — the name is compared in place and the value is borrowed — so a head costs no buffer for its headers at all. `a_reply_head_costs_no_buffer_for_its_headers` is the witness: it drives a reply with six header lines and holds the counting allocator at zero allocations, where the old shape paid eleven. The bytes on the wire do not move: the same three names are read, the same three values are parsed, and a value that is not ASCII is still read through the same lossy conversion. **A store, a client, an id cache and a token per dial.** `xdrive.go:86` calls `newStorage` inside `Dial`, so every connection the outbound opens builds its own `Storage` — and `client.go:29-132` gives that store its own `http.Client` with its own `http.Transport` or `http2.Transport` and its own connection pool sized by `maxConns`, and `drive.go` gives it an empty id cache and no token. A proxy that serves ten flows to one drive therefore pays ten lane sets, ten Drive `refresh_token` exchanges and ten cold TLS handshakes to the same origin. Here two configs that name one store — same service, folder, secrets, transport security or REALITY identity, fronting address and template text — resolve to one `Arc<dyn Storage>` keyed by a sha256 of exactly those parts, so a session rides a lane the last session left open (`a_store_is_shared_by_the_settings_that_name_it`, `store-instances-per-two-identical-configs 1`; `connections-per-*`). A lane also keeps whatever arrived after the answer it was reading, which is `a_lane_keeps_what_arrives_past_the_answer_it_read`: three status lines walked out of one buffer with `socket-reads-per-pipelined-answer 0` between them. `local` is left out of that table on purpose: two configs naming one folder path in two processes are not one store, and pooling a per-process path would share state that is not shared. The pool itself is bounded, not a fan-out: lanes are borrowed under a `Gate` of the store's inflight cap (64 by default, 256 at most, a `template` may name its own) and uploads run on a pool of `Params::concurrency` (8 by default, 256 at most) — the same bound the reference puts on its client pool through `maxConns`, held where the writer can wait on it instead.

**A reflected `map[string]interface{}` per Drive metadata body.** `drive.go:377` (`putInline`) and `drive.go:411` (`putMedia`) each call `json.Marshal(map[string]interface{}{...})`: a map allocation, reflection over three or four fields, a key sort and an escape pass, and then `putMedia` writes the whole object again through a `bytes.Buffer` that grows geometrically. Here the metadata is written into one buffer in the order that marshaller emits — `description,name,parents` inline, `name,parents` for the media part — through `crate::json::write`, and the multipart body is reserved to `metadata + payload + 128` in one allocation instead of growing into it. Pinned byte-for-byte at 82 bytes by `the_drive_service_asks_in_the_reference_shape`, and the shape of a 12 001-byte object's body — metadata part, payload part, closing boundary — by `a_large_drive_object_rides_the_multipart_body`.


- **A byte at a time between an endpoint path's escapes.** `percent_decode` pushed each decoded or literal octet through `Vec::push`, paying its capacity test and length update on every byte. It now writes each octet into the reserved output window through a raw cursor and sets the length once at the end; the bytes are unchanged and `ferrox_app::xdrive::percent_cost::the_endpoint_percent_decode_costs_the_run` prices `percent_fast` at 9904 Ir against 19824 Ir for the per-octet walk with the malformed and lossy shapes swept beside it.
- **An escape table and exact window for S3 object names.** `s3_escape_bytes` tested the unreserved class with per-byte range and match branches and grew one `Vec` from the input length while pushing; it now selects a 256-entry const table for the slash mode, sums the exact output length into one allocation, writes unreserved bytes or `%XX` directly through a raw cursor, and sets the length once. `xdrive::s3_escape_cost::the_s3_name_costs_one_escape_table_lookup` sweeps all 256 byte values in both slash modes against the old formatter, keeps `capacity() == len()`, and prices `escape_fast` at 45272 Ir against 104535 Ir for the previous writer (`s3-escape-instructions`).

## What was not removed



Being honest about the row, and about what a `planned` cell cannot claim:

- **The `.err` marker, the hole timeout and the sweep are the reference's design, not additions.** `wal.go:20,174` marks a segment the peer could not store, `params.go:11` and `wal.go:315` bound a hole, `xdrive.go:199` drops a stale announcement and `session_ttl_seconds` ages out an idle session. This row's claim is that they are carried, that the hold is bounded the way `wal.go` bounds it, and that each one is a test: `a_refused_put_marks_the_segment_and_the_peer_names_it` holds the message the reference writes — `"the peer could not store segment 0"` — and that the mark is read once and then cleared out of the store, `a_segment_that_never_arrives_while_later_ones_did_times_out` holds the hole, `an_old_announcement_and_an_idle_session_are_swept_out_of_the_folder` the sweep. The eight-tick bound limits only how long a running writer holds a growing segment before it flushes; the flush still has to reach the store and the peer's poll before the bytes are visible, so an interrupted writer may never upload it. That hold is `held-ticks-per-growing-segment 8`, and it is not an end-to-end visibility bound.
- **An object's payload is staged once before it goes out.** `putMedia` here reserves one `Vec` and `extend_from_slice`s the payload into it, so a large upload copies its bytes once — the same trip Go's `bytes.Buffer` makes, and no less. The metadata's three key strings and the flattened name are allocated per object too. Removing both means writing the multipart body as three segments beside the caller's payload, which `Connection` can do (`write_slices`) but no test here counts, so it is prose and not a row.
- **HTTP/1.1, not HTTP/2, unless the config asks for h3.** Go's Drive client reaches `www.googleapis.com` over HTTP/2 with HPACK, so its head is smaller than ours on a repeat ask. This lane writes `HTTP/1.1` with the header lines in the order the config spells them; `alpn: ["h3"]` takes the QUIC path instead, and every other ALPN is narrowed to `http/1.1` because the H1 lane cannot read an h2 connection. Header *order* is therefore ours, not the reference's, and no claim here is made about it. On the H3 lane, `quicParams` windows/idle/streams and BBR are applied; `keepAlivePeriod`, `disableStatelessReset` and `disableChromeParrot` have no setter in pinned quiche, and a QUIC `fingerprint` is not replayable through its ClientHello, so those four are named gaps rather than silent no-ops.
- **A body still crosses one copy into the caller.** `Answer.body` is a `Vec<u8>`, so the payload that landed in the lane's buffer is copied out once more. Handing the caller a slice of the lane buffer instead is the same trick the `?ed` reader plays on httpupgrade, and it would need the lane to hold the buffer while the caller reads; not done here, and not claimed.
- **The poll loop is a poll.** A real cloud drive is metered per request; nothing removes the round trip, only the *redundant* ones (`token-asks-*`, `connections-per-*`). The listing is asked page by page with the reference's `pageSize` and `fields`, and a Drive delete resolves an id by listing when the cache missed (`a_drive_listing_is_the_reference_query`), which is the reference's own shape.
- **`Yandex` is a template, not a service.** The pinned `yandex_live_test.go` is direct WebDAV (`PUT`, `GET`, `DELETE`, `PROPFIND`) and sets neither `hrefPath` nor `hrefMethod`; the two-step leg is `template.go`'s REST contract, and Ferrox calls the URL the first answer names, with the payload and without the service's auth. An unknown `service` is still refused by name, not served as something else.
- **Fronting, and no `carrier` inside a carrier.** `config.proto` has fourteen fields and none of them is a host: the reference dials whatever the url says. The `front` this carrier takes is the outbound's own `server`/`port`, held into the store's identity so a store lane can be spoken to a masquerade address the way every other carrier's dial is; that is an addition, and the address is part of the share key because a lane to a front speaks for the origin. An xdrive outbound nested under kcp/quic/hysteria is refused by `refused_carriers!()` like every other carrier arm.
- **The token cache is the reference's shape, not a removal.** `template.go:189-194` holds one token per store and re-asks when its expiry passes; `drive.go` invalidates on a `401`. `token-asks-per-two-oauth2-uploads 1` is the same rule read back as bytes — the refused try still carried the old token and the retry the new one — and it is a bound on the asks, not a saving against the reference.
- **Two bugs the gates caught in this rewrite, and only because they were written first.** A recycled segment buffer kept the previous segment's tail (`Sink::reclaim` clears it before pooling), `Writer::close` reported the store's latched failure *after* it had written `.end` — so a peer read a clean end over a truncated session — and `Vars::sub` could not substitute a placeholder inside a JSON body template, because a nested `}` in `{"raw":"{data}"}` ended the scan at the wrong brace. The third is pinned directly (`a template name substitutes only what it holds` asserts `{"at":"{folder}"}` → `{"at":"inbox"}`) and by the exact 18-byte body in `a_templated_body_carries_the_data_and_the_credential`.


## Time

**Not measured, and no cell measures it yet.** `scripts/lib-matrix.sh`'s `scenario_config` knows no xdrive id, `run-parity.sh` walks that same list, and a cell cannot simply be added: a `Google Drive` or `template` scenario needs a live token and a real remote, which is exactly what no contributor machine can produce (everyone sits behind a VPN and a proxy, so a local cell would measure a tunnel). A `local` cell needs no network — two processes and one directory — but the references' `local` store keeps its objects under a path one machine owns, so a cross-engine comparison over it is a harness of its own, and it is the shared-folder interop add-on in `prompts.md`, not this page's number. The scope block therefore declares no `scenarios:` key, and `scripts/ci-scope.py`'s plan for a change here prints `matrix=false`: the run that follows is unit, doc and leak gates only.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/xdrive.rs
- symbols: xdrive_dial_session, xdrive_relay, xdrive_close, serve_xdrive_loop
- go: ./transport/internet/xdrive/...
<!-- scope:end -->
