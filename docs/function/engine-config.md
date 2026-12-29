# Config formats and lint

Row 161: the same configuration file xray-core reads is read here, whatever its spelling. A file is JSON, JSONC, YAML or TOML by extension, by `-format`, or by the source's own name when it is a URL or socket; `.json5` selects the same permissive reader as JSONC.

## Data path

```mermaid
graph TD
    S["-c / -confdir / URL / socket"] --> F{"-format or extension"}
    F -- json/jsonc/json5 --> R["strip_jsonc:<br/>quotes, escapes,<br/>//, /* */, #,<br/>trailing commas"]
    F -- yaml/toml --> C["config_text:<br/>one JSON tree"]
    F -- pb --> P["serve_protobuf<br/>no lint"]
    R --> M["json::merge<br/>repeated files"]
    C --> M
    M --> O["order_by_priority"]
    O --> D["-dump"]
    O --> J["serve_json"]
    J --> L["lint::run<br/>FakeDNS stage"]
    L --> B["serve_root<br/>handler build"]
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| clean-text-strip-allocations | 0 | ferrox-app-json::tests::a_clean_text_is_never_copied |
| strategy-spelling-allocations | 0 | ferrox-app-lint::tests::a_strategy_spelling_costs_no_allocation |
| clean-strip-instructions | 3959901 | ferrox-app-json::tests::clean_strip_probe |
| comment-strip-instructions | 4096733 | ferrox-app-json::tests::comment_strip_probe |
| abstract-path-decode-instructions | 2372 | ferrox_app::config::abstract_cost::path_fast |
| syscalls-per-megabyte | UNBLESSED | scripts/count-ops.sh |
| user-space-copies-per-megabyte | UNBLESSED | no copy checker yet |
| seconds-per-megabyte | UNBLESSED | CI bench.yml (gate 3) |
<!-- counts:end -->

2 hot-path quantities gated at exactly 0; 4 still `UNBLESSED` pending CI pricing, and the strip and abstract-path probes carry measured instruction rows.

## Why we're a superset

Ledger row `engine-config` (engine, implemented): a strict parser with a compile step; repeated -c, -confdir and xray.location.confdir merge JSON/YAML/TOML by Config.Override — block replaces, inbounds/outbounds merge by tag with a new outbound prepended unless tail, env by key; JSON/JSONC/JSON5/YAML/TOML by extension, -format or remote/socket source; //, /* */, # and trailing commas are stripped unless xray.json.strict; _priority orders an array smallest-first and drops the marker; the FakeDNS post-processing stage injects the reference pools and warns without a sniffer; -dump prints the ordered merge.

## Security, stability and explainability improvements

- Zero on the measured path: `clean-text-strip-allocations` = 0 (checker: `ferrox-app-json::tests::a_clean_text_is_never_copied`).
- Zero on the measured path: `strategy-spelling-allocations` = 0 (checker: `ferrox-app-lint::tests::a_strategy_spelling_costs_no_allocation`).

## Post-quantum (and when RSA is solved)

No public-key handshake of its own; it inherits the carrier/TLS layer's assumptions. Symmetric ciphers lose only the Grover half when RSA falls; migration is the TLS layer's hybrid key exchange, no wire change here.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `clean-text-strip-allocations` = 0, `strategy-spelling-allocations` = 0.

## The reader



`source_format` resolves an explicit `-format` first (`pb`/`protobuf`, `json`, `jsonc`, `json5`, `yaml`/`yml`, `toml`, `auto`), then the extension of the local path, URL path or socket target. JSON, JSONC and `.json5` all reach `strip_jsonc`, the reference's `infra/conf/json/reader.go` state machine: a double- or single-quoted string protects everything inside it from comment stripping (only double-quoted strings survive to the strict parser), a backslash copies the next byte outside a string, `#` and `//` run to the next LF or CR, and `/* ... */` runs to its close while keeping its LF bytes. Trailing commas are removed in a second pass; that is a superset, since the reference's reader rejects them. `.json5` is an alias for this reader, not full JSON5: unquoted keys, single-quoted values and extended numbers are refused by the strict parser, matching the references, none of which ships a JSON5 parser. `xray.json.strict` (or `XRAY_JSON_STRICT`) equal to `"true"` bypasses the reader and hands the bytes to the strict parser. One read-only walk classifies the text for both a comment and a trailing comma; a backslash outside a string is the one byte where the strip's and the compaction's quote rules can disagree, and that text is handed to both exact scans instead. A text with neither a comment nor a trailing comma is returned borrowed without a copy; a text that has one is copied once into a buffer the compaction then rewrites in place.

YAML and TOML never reach that reader. `config_text` converts either to the same JSON tree with the one writer `json::write` uses, including YAML's `<<` merge keys and duplicate-key refusal, so every later stage sees one dialect. A protobuf source is not a JSON tree and keeps its own loader.


## Merging and priority



`serve_files` decodes every file, then `json::merge` lays each over the one before: `inbounds`/`outbounds` merge by tag (a new outbound goes to the front unless the file's name contains `tail`), `env` merges by key, and every other top-level key replaces the earlier value, arrays included. Null values are skipped. After the last file, `order_by_priority` sorts each array whose items carry `_priority` smallest-first with ties in file order and drops the marker, so a rule in a late file can still be tried first. `dump_config` performs the same merge and ordering without building or serving, and exits before lint.


## The lint registry



`lint::run` walks the registry in the reference's shape. `STAGES` currently holds the one built-in stage the reference registers, `FakeDNS`, and a failure is reported as `Rejected by Postprocessing Stage <name>: <error>`. `serve_json` calls the registry before `serve_root`, so JSON, JSONC, `.json5`, YAML and TOML configs see it; `serve_protobuf` does not, matching the reference's loader.

The FakeDNS stage looks for a `fakedns` DNS server, reads `dns.queryStrategy` for the address families it permits, and injects the reference's pools only when `fakeDns` is absent or null: both families get `198.18.0.0/15` and `2001:2::/48` at 32768 entries, one family gets its own pool at 65535. An explicit pool is left alone; an explicit empty object is treated as no pool, so the resolver uses the same strategy defaults. If no inbound enables sniffing with `fakedns` or `fakedns+others` in `destOverride` (or its `destinationOverride` alias), it prints the reference's one-line warning.


## What was removed



- **A copied abstract unix path.** `config::pad_abstract` reserves one 108-byte kernel `sun_path` buffer, fills the zero tail, and moves that buffer into the `String` for valid UTF-8, keeping the lossy fallback only for a path truncated inside a codepoint; `fallback_network` hands the owned path straight into its `FallbackNetwork::Unix` row instead of copying it again through `fallback_named_network`. `config::abstract_cost::the_abstract_path_costs_one_buffer` sweeps short, long, non-UTF-8-truncated and non-abstract paths against the old double copy, keeps the 108-byte capacity, asserts one allocation for the path and one for the fallback row against two and three, and prices `path_fast` at 2372 Ir against 5800 Ir (`abstract-path-decode-instructions`).
- **A second config dialect for YAML and TOML.** Xray-core already converts both into its JSON tree in `infra/conf/serial/loader.go`; keeping that shape means the merge, priority ordering and lint stages are written once and see the same keys. Sing-box and Zray-Core read JSON only, so no reference gains a second dialect here.
- **A byte at a time through comment runs and needle tables.** `strip_comments` finds line-comment ends with `ferrox_core::foxy::octet_either_in` and scans block comments with `next_in` over `*` and `\n` instead of one byte per iteration, while `next_in` takes the needle table as a const-generic array so each vector broadcast and SWAR word is built once before the block loop, the compare chain unrolls to the exact needle count, an eight-byte SWAR tail covers the remainder before the scalar path, and slices shorter than eight bytes go straight to the scalar scan. The probes above fall from 5,052,966 Ir to 3,959,901 Ir on the clean strip and from 4,922,598 Ir to 4,096,733 Ir on the comment strip; `a_block_comment_scan_keeps_its_newlines_and_finds_the_close` holds the newlines and close marker on every comment shape, and the differential sweep `the_span_strip_is_the_byte_walk_on_every_shape` keeps bytes equal to the old walk. What is not removed: the comment pass still copies every kept byte once into the output buffer, the classification walk still runs on every text, and the scalar path stays for slices shorter than a vector or eight-byte word.
- **A comment reader that stopped at `//` and `/* */`.** The reader follows Xray-core's `infra/conf/json/reader.go` state machine: `#`, `//`, `/* */`, single-quoted strings, a backslash outside a string, and newlines inside a block comment. Trailing commas are ferrox's superset; the reference's reader rejects them.
- **A late-file rule that could not run first.** `_priority` is read after the merge and removed from the tree, so a rule appended by a later file can be ordered ahead of an earlier one. Xray-core, sing-box and Zray-Core have no `_priority`; this is ferrox's addition.
- **A `fakedns` nameserver with no pool.** The FakeDNS stage supplies Xray-core's defaults from `infra/conf/fakedns.go` by query strategy and warns when no inbound sniffs it, instead of starting with a nameserver that cannot answer. Sing-box has no equivalent lint stage, and Zray-Core's pool is its own range with settings that are not read here.

What is **not** removed: a clean text is classified by one walk that answers both questions, and its borrow is returned unchanged (`clean-text-strip-allocations` 0); the 64-call probes price the clean strip at 3,959,901 Ir (`clean-strip-instructions`) and the comment strip at 4,096,733 Ir (`comment-strip-instructions`). A text carrying a comment stops that walk at the comment, is copied through the comment pass, and needs no comma answer because the compaction runs either way — the copied buffer is then compacted in place and re-read by the UTF-8 validation; a text carrying only a trailing comma is classified by the same walk, copied, compacted and validated; a text with a backslash outside a string is re-scanned by both exact walks. The dirty paths' separate walk and copy counts have no checker, so they stay `UNBLESSED` rather than quoted here, and the classification walk does not double as either the copy or the compaction: every file is parsed into an owned tree and the merged tree is serialized again for `serve_json`; `_priority` is found by a name scan rather than carried beside the value; the FakeDNS stage reads the tree by key after the merge rather than during it; and `.json5` is the permissive JSONC reader, not a full JSON5 parser — unquoted keys, single-quoted values and extended numbers are refused by the strict parser. No syscall or copy count for this path is measured yet.


## Time

Nothing here is timed by a local run — a contributor's tunnel would measure the file read, not this code. `bench.yml` and `parity.yml` have no config-format cell, so this page carries no duration and quotes none. `conformance.yml` has no reference suite that runs this binary's config loader; the format and lint behaviour is held by the unit tests named below. The instruction counts are the two `ops.yml` probe rows above; the syscall and copy counts stay `UNBLESSED` until an `ops.yml` artefact measures them, and `scripts/count-ops.sh` does not exist on macOS/aarch64, so that gate is CI-only here.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/sockopt.rs
- symbols: strip_jsonc, order_by_priority, source_format, config_text, strict_json, fakedns
<!-- scope:end -->
