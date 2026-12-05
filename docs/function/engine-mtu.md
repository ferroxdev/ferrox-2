# Custom tunnel MTU (576–9000)

<!-- scope:begin -->
- paths: -
- symbols: tun_spec
<!-- scope:end -->

Row 180: a tunnel MTU knob from 576 to 9000, with zero meaning the reference's automatic value. The native TUN reads `settings.mtu`; the desktop client emits the knob into the TUN inbound it generates instead of hardcoding 1500; and a named value is clamped into the reference window so a config that names 500 or 65535 still runs at the nearest edge. This page is the knob and its bounds. The TUN data path itself is row 32 (`front-tun`) and the Foxy carrier is `carrier-foxy`.

## The knob

`tun_spec` reads `mtu` from the `tun` inbound with `tun_u32`, so the xray, sing-box and mixed spellings all reach one field. `Spec::with` treats an absent or zero value as automatic and keeps `DEFAULT_MTU` (1500); any positive value is clamped to `MIN_MTU..=MAX_MTU` (576..=9000). `Spec::validate` no longer carries a second upper bound: the clamp makes the old 65535 refusal unreachable, so it was removed rather than left as a guard no caller can trip.

The clamp is the reference's own choice, not a refusal. FoxyVPN's `SettingsStore` setter clamps `custom_mtu` into 576..=9000 with a 1280 default; mqvpn treats `tun_mtu` as zero for automatic and caps a positive value with a 1280 floor; arman-vpn-client validates zero or 1280..=9000 on `Tun.MTU` and hands the host interface's MTU to the proxy. A refusal where the reference clamps would break the drop-in rule, so this tree clamps.

The desktop client carries the same window. `Settings::tun_mtu` is serialized with the rest of the app settings; zero keeps the automatic 1500, and `normalize_tun_mtu` clamps a positive value into 576..=9000. Both frontends expose it — the Slint settings panel's TUN MTU spin box and the native macOS TUN MTU field — and save through the one normalizer, so a typed 500 is stored as 576 and zero stays automatic. Both TUN builders (the xray-shaped `tun_inbound` and the sing-box-shaped inline object in `singbox_document`) read the one helper, so the two dialects cannot drift. The TUN still names both address families; an IPv6 tunnel below the 1280 floor stays the config owner's choice, exactly as sing-box's `uint32` field allows.

The CLI keeps its own parser guard: `--vpn-mtu` accepts 576..=9000 and refuses anything else before the config is built, so a shell typo fails at the flag rather than after the device opens.

## Data path

```mermaid
graph TD
    A["config mtu<br/>(absent / 0)"] --> D["Spec::with<br/>DEFAULT_MTU = 1500"]
    B["config mtu<br/>(named)"] --> C["clamp 576..=9000"]
    C --> S["Spec.mtu"]
    D --> S
    S --> V["Spec::validate<br/>prefixes, queues"]
    V --> O["Device::open_all<br/>one device per queue"]
    P["vpn-client<br/>Settings::tun_mtu"] --> Q["tun_mtu()<br/>0 = 1500, else clamp"]
    Q --> R["tun_inbound / singbox_document"]
```

## What was removed

- **A second upper bound in `validate`.** The 65535 refusal existed because any `u32` from config could reach the field. The clamp now guarantees 9000, so the duplicate check and its branch were deleted.
- **A hardcoded 1500 in both client builders.** The xray and sing-box TUN objects read one `tun_mtu` helper; the value is decoded once per document instead of being restated in each builder.
- **A refusal where the reference clamps.** `--vpn-mtu` still refuses an out-of-range flag at parse time, but a hand-written config naming 500 or 65535 is clamped by the engine, so a hand-written and a generated config land on the same value.

What is **not** removed: the Foxy CONNECT-IP lane still has no path-MTU discovery of its own — it sends the packets the local TUN hands it and relies on the TUN's ICMP Packet Too Big path (row 32) to narrow the segment; the reference's host-interface MTU detection is not ported, so `tun_mtu = 0` means 1500 rather than the current link's MTU; and the Android `VpnService` builder is a separate surface under row 184. The named-MTU clamp is checked by the unit test below; the automatic-link value has no checker and stays prose.

## Time

Nothing here is timed by a local run: the knob is parsed and clamped once per config, and a contributor's tunnel would measure the file read rather than this code. `bench.yml` and `parity.yml` have no MTU cell, so this page carries no duration and quotes none. `conformance.yml` runs no reference suite that asserts this knob. The instruction, syscall and copy counts stay `UNBLESSED` until an `ops.yml` artefact measures the config path; `scripts/count-ops.sh` does not exist on macOS/aarch64, so that gate is CI-only here.

## Gated counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| mtu-clamp-cases | 7 | ferrox-app-proxy::tests::the_tun_spec_clamps_a_named_mtu_to_the_reference_range |
| syscalls-per-megabyte | UNBLESSED | scripts/count-ops.sh |
| user-space-copies-per-megabyte | UNBLESSED | no copy checker yet |
| seconds-per-megabyte | UNBLESSED | CI bench.yml (gate 3) |
<!-- counts:end -->

The desktop client's half is checked by `ferrox-client::config::tests::the_tun_mtu_is_clamped_to_the_reference_range`, `the_singbox_tun_inbound_carries_the_named_mtu` and `an_old_settings_document_keeps_the_automatic_tun_mtu` in the separate `vpn-client` workspace; `client.yml` builds and lints both frontends. It is prose here because `scripts/count-ops.sh` counts the root workspace only.
