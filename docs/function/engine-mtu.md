# Custom tunnel MTU (576–9000)

Row 114: a tunnel MTU knob from 576 to 9000, with zero meaning the reference's automatic value. The native TUN reads `settings.mtu`; the desktop client emits the knob into the TUN inbound it generates instead of hardcoding 1500; and a named value is clamped into the reference window so a config that names 500 or 65535 still runs at the nearest edge. This page is the knob and its bounds.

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

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| mtu-clamp-cases | 7 | ferrox-app-proxy::tests::the_tun_spec_clamps_a_named_mtu_to_the_reference_range |
| syscalls-per-megabyte | UNBLESSED | scripts/count-ops.sh |
| user-space-copies-per-megabyte | UNBLESSED | no copy checker yet |
| seconds-per-megabyte | UNBLESSED | CI bench.yml (gate 3) |
<!-- counts:end -->

4 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `engine-mtu` (engine, partial): row 114: a TUN MTU knob from 576 to 9000; tun_spec reads settings.mtu and Spec::with clamps a named value into 576..=9000 while absent or zero keeps the automatic 1500; the desktop client's Settings::tun_mtu is exposed in both frontends, normalized on save, and feeds both its xray- and sing-box-shaped TUN builders instead of a hardcoded 1500; FoxyVPN's setter clamps 576–9000 with a 1280 default, mqvpn's tun_mtu is 0 for automatic with a 1280 floor, arman-vpn-client validates 0 or 1280..=9000 and hands the host MTU to the proxy, and MASQUE already reads settings.mtu; PMTUD on the Foxy CONNECT-IP lane and host-interface auto-detection are still open.

## Security, stability and explainability improvements

- Counts above are the stability gate: every bound the wire carries is a checked row, and unmeasured quantities stay `UNBLESSED` instead of being quoted.

## Post-quantum (and when RSA is solved)

No public-key handshake of its own; it inherits the carrier/TLS layer's assumptions. Symmetric ciphers lose only the Grover half when RSA falls; migration is the TLS layer's hybrid key exchange, no wire change here.

## Are we faster than pinned projects?

Not yet priced against a pinned comparator in CI; the counts above are the gate, and unmeasured cells stay `UNBLESSED`.

## The knob



`tun_spec` reads `mtu` from the `tun` inbound with `tun_u32`, so the xray, sing-box and mixed spellings all reach one field. `Spec::with` treats an absent or zero value as automatic and keeps `DEFAULT_MTU` (1500); any positive value is clamped to `MIN_MTU..=MAX_MTU` (576..=9000). `Spec::validate` carries no second upper bound: the clamp guarantees 9000, so the old 65535 refusal would be unreachable and is absent rather than left as a guard no caller can trip.

The clamp is the reference's own choice, not a refusal. FoxyVPN's `SettingsStore` setter clamps `custom_mtu` into 576..=9000 with a 1280 default; mqvpn treats `tun_mtu` as zero for automatic and caps a positive value with a 1280 floor; arman-vpn-client validates zero or 1280..=9000 on `Tun.MTU` and hands the host interface's MTU to the proxy. A refusal where the reference clamps would break the drop-in rule, so this tree clamps.


## What was removed



- **A second upper bound in `validate`.** The 65535 refusal would exist only because any `u32` from config could reach the field; the clamp guarantees 9000, so the duplicate check and its branch are gone.
- **A hardcoded 1500 in both client builders.** The xray and sing-box TUN objects read one `tun_mtu` helper; the value is decoded once per document instead of being restated in each builder.
- **A refusal where the reference clamps.** `--vpn-mtu` still refuses an out-of-range flag at parse time, but a hand-written config naming 500 or 65535 is clamped by the engine, so a hand-written and a generated config land on the same value.

What is **not** removed: the Foxy CONNECT-IP lane still has no path-MTU discovery of its own — it sends the packets the local TUN hands it and relies on the TUN's ICMP Packet Too Big path (row 98) to narrow the segment; the reference's host-interface MTU detection is not ported, so `tun_mtu = 0` means 1500 rather than the current link's MTU; and the Android `VpnService` builder is a separate surface under row 115. The named-MTU clamp is checked by the unit test below; the automatic-link value has no checker and stays prose.


## Time

Nothing here is timed by a local run: the knob is parsed and clamped once per config, and a contributor's tunnel would measure the file read rather than this code. `bench.yml` and `parity.yml` have no MTU cell, so this page carries no duration and quotes none. `conformance.yml` runs no reference suite that asserts this knob. The instruction, syscall and copy counts stay `UNBLESSED` until an `ops.yml` artefact measures the config path; `scripts/count-ops.sh` does not exist on macOS/aarch64, so that gate is CI-only here.

<!-- scope:begin -->
- paths: -
- symbols: tun_spec
<!-- scope:end -->
