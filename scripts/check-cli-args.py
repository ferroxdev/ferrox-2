#!/usr/bin/env python3
"""Refuse what the CLI cannot start, and refuse it without waiting.

A value flag parsed with `shift 2` used to leave the flag in place when its
value was missing, so the parse loop spun forever. Each case below must exit
non-zero inside the watchdog and name the thing it is missing.
"""

from __future__ import annotations

import atexit
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
CLI = ROOT / "dist" / "ferrox-cli.sh"
# The CLI reconciles every service's proxy before it parses, which can outlast 15 s.
WATCH = 60

CASES = [
    ("up --psiphon-ready with a non-number", ["up", "--psiphon", "--psiphon-ready", "soon"], "--psiphon-ready wants seconds"),
    ("up --psiphon-mode with a bad mode", ["up", "--psiphon", "--psiphon-mode", "turbo"], "--psiphon-mode wants auto, cdn, conduit or direct"),
    ("up --psiphon-pool with a non-number", ["up", "--psiphon", "--psiphon-pool", "many"], "--psiphon-pool wants a number"),
    ("up --psiphon-workers with a non-number", ["up", "--psiphon", "--psiphon-workers", "many"], "--psiphon-workers wants a number"),
    ("up --psiphon-establish-timeout with a non-number", ["up", "--psiphon", "--psiphon-establish-timeout", "soon"], "--psiphon-establish-timeout wants seconds"),
    ("up --psiphon-establish-timeout with zero", ["up", "--psiphon", "--psiphon-establish-timeout", "0"], "--psiphon-establish-timeout wants seconds"),
    ("up --psiphon-cdn-profile with a bad profile", ["up", "--psiphon", "--psiphon-cdn-profile", "turbo"], "--psiphon-cdn-profile wants fronted"),
    ("up --psiphon-conduit-mode with a bad mode", ["up", "--psiphon", "--psiphon-conduit-mode", "turbo"], "--psiphon-conduit-mode wants auto"),
    ("up --psiphon-conduit-timeout with a non-number", ["up", "--psiphon", "--psiphon-conduit-timeout", "soon"], "--psiphon-conduit-timeout wants seconds"),
    ("up --psiphon-conduit-timeout with zero", ["up", "--psiphon", "--psiphon-conduit-timeout", "0"], "--psiphon-conduit-timeout wants seconds"),
    ("up --psiphon-location-precision with a non-number", ["up", "--psiphon", "--psiphon-location-precision", "soon"], "--psiphon-location-precision wants a number above zero"),
    ("up --psiphon-share-port with zero", ["up", "--psiphon", "--psiphon-share-port", "0"], "--psiphon-share-port wants a port"),
    ("up --psiphon-share-http with a non-number", ["up", "--psiphon", "--psiphon-share-http", "http"], "--psiphon-share-http wants a port"),
    ("up --vless with no link", ["up", "--vless"], "vless://"),
    ("up --vless with a non-link", ["up", "--vless", "notalink"], "vless://"),
    ("up --vmess without --uuid", ["up", "--vmess", "host:443"], "--uuid"),
    ("up --trojan without --password", ["up", "--trojan", "host:443"], "--password"),
    ("up --ss without --password", ["up", "--ss", "host:8388"], "--password"),
    ("up --ikev2 without authentication", ["up", "--ikev2", "vpn.example"], "exactly one authentication method"),
    ("up --ikev2 with mixed authentication", ["up", "--ikev2", "vpn.example", "--ikev2-psk", "k", "--username", "u"], "exactly one authentication method"),
    ("up --ikev2 with half of EAP", ["up", "--ikev2", "vpn.example", "--username", "u"], "needs both --username and --password"),
    ("up --ikev2 with a bad transport", ["up", "--ikev2", "vpn.example", "--ikev2-psk", "k", "--ikev2-transport", "turbo"], "udp, udp_encapsulation or tcp"),
    ("IKEv2 options outside ikev2", ["up", "--foxy", "--ikev2-psk", "k"], "IKEv2 options belong to the ikev2 outbound"),
    ("up --config without a path", ["up", "--config"], "JSON config path"),
    ("up with an unknown carrier", ["up", "--carrier", "banana"], "h1, h2 or h3"),
    ("an fxa user agent that is not printable ASCII", ["up", "--foxy", "--fxa-user-agent", "Firefox\nInjected: x"], "printable ASCII"),
    ("up with no lane", ["up"], "no outbound chosen"),
    ("ping outside locations", ["up", "--ping"], "--ping"),
    ("exclusions outside foxy", ["up", "--exclude-ports", "22"], "--exclude-ports"),
    ("--bind-interface outside foxy", ["up", "--veepn", "--bind-interface", "en0"], "--bind-interface belongs to the foxy lane"),
    ("--bind-interface with a bad name", ["up", "--foxy", "--bind-interface", "en0/1"], "--bind-interface wants an interface name"),
    ("--bind-interface with a name too long", ["up", "--foxy", "--bind-interface", "abcdefghijklmnop"], "--bind-interface wants an interface name"),
    ("--bind-interface with no value", ["up", "--foxy", "--bind-interface"], "network interface name"),
    ("--udp-via outside foxy", ["up", "--veepn", "--udp-via", "warp"], "--udp-via splits the foxy lane"),
    ("--udp-via with a bad lane", ["up", "--foxy", "--udp-via", "turbo"], "--udp-via wants"),
    ("--udp-via with no value", ["up", "--foxy", "--udp-via"], "foxy, warp, psiphon"),
    ("a port outside 1-65535", ["up", "--foxy", "--socks", "70000"], "1 and 65535"),
    ("a port that is not a number", ["up", "--foxy", "--http", "http"], "port number"),
    ("two fronts on one port", ["up", "--foxy", "--socks", "1080", "--http", "1080"], "two fronts"),
    ("an instance named like a path", ["up", "--foxy", "--instance", "a/b"], "--instance"),
    ("--vpn on a named instance", ["up", "--foxy", "--instance", "work", "--vpn"], "system proxy"),
    ("--all outside down", ["status", "--all"], "--all"),
]


def check_binary_resolution(root: pathlib.Path) -> int:
    def binary(path: pathlib.Path, label: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"#!/bin/sh\necho ferrox-app {label}\n")
        path.chmod(0o755)

    def resolves(
        tree: pathlib.Path,
        extra: dict[str, str],
        want: str,
        cargo_metadata: str | None = None,
    ) -> int:
        dist = tree / "dist"
        dist.mkdir(parents=True)
        shutil.copy2(CLI, dist / "ferrox-cli.sh")
        fakebin = tree / "bin"
        fakebin.mkdir()
        marker = tree / "cargo-called"
        cargo = fakebin / "cargo"
        if cargo_metadata is None:
            cargo.write_text('#!/bin/sh\n: > "$CARGO_MARKER"\nexit 1\n')
        else:
            cargo.write_text('#!/bin/sh\n: > "$CARGO_MARKER"\nprintf \'%s\\n\' "$CARGO_METADATA"\n')
        cargo.chmod(0o755)
        env = dict(os.environ)
        for name in ("FERROX_BIN", "CARGO_TARGET_DIR", "FERROX_PROFILE", "FERROX_RELEASE"):
            env.pop(name, None)
        env["PATH"] = f"{fakebin}:{env.get('PATH', '')}"
        env["FERROX_CONF_DIR"] = str(tree / "conf")
        env["FERROX_STATE_DIR"] = str(tree / "state")
        env["CARGO_MARKER"] = str(marker)
        env["CARGO_METADATA"] = cargo_metadata or ""
        env.update(extra)
        try:
            run = subprocess.run(
                [dist / "ferrox-cli.sh", "version"],
                capture_output=True,
                text=True,
                timeout=5,
                stdin=subprocess.DEVNULL,
                env=env,
            )
        except subprocess.TimeoutExpired:
            print(
                "check-cli-args: binary resolution waited for cargo despite a warm target",
                file=sys.stderr,
            )
            return 1
        output = run.stdout + run.stderr
        if run.returncode != 0 or want not in output:
            print(f"check-cli-args: binary resolution did not pick {want!r}", file=sys.stderr)
            print(output, file=sys.stderr)
            return 1
        if marker.exists() != (cargo_metadata is not None):
            print("check-cli-args: binary resolution cargo invocation mismatch", file=sys.stderr)
            return 1
        return 0

    warm = root / "binary-resolution-warm"
    binary(warm / "target" / "debug" / "ferrox-app", "debug")
    if resolves(warm, {}, "ferrox-app debug") != 0:
        return 1

    custom = root / "binary-resolution-custom"
    binary(custom / "target" / "release" / "ferrox-app", "stale release")
    binary(custom / "alt" / "debug" / "ferrox-app", "custom debug")
    if resolves(custom, {"CARGO_TARGET_DIR": "alt"}, "ferrox-app custom debug") != 0:
        return 1

    configured = root / "binary-resolution-configured"
    (configured / ".cargo").mkdir(parents=True)
    (configured / ".cargo" / "config.toml").write_text('[build]\ntarget-dir = "alt"\n')
    binary(configured / "target" / "release" / "ferrox-app", "stale release")
    binary(configured / "alt" / "debug" / "ferrox-app", "configured debug")
    metadata = f'{{"target_directory":"{configured / "alt"}"}}'
    if resolves(configured, {}, "ferrox-app configured debug", metadata) != 0:
        return 1

    print("check-cli-args: binary resolution honored warm and configured targets")
    return 0


def main() -> int:
    root = pathlib.Path(tempfile.mkdtemp(prefix="ferrox-cli-args-"))
    atexit.register(shutil.rmtree, root, True)
    conf = root / "conf"
    state = root / "state"
    conf.mkdir()
    state.mkdir()
    env = dict(os.environ)
    env["FERROX_CONF_DIR"] = str(conf)
    env["FERROX_STATE_DIR"] = str(state)
    env["FERROX_BIN"] = shutil.which("true") or "/bin/true"
    stubs = root / "bin"
    stubs.mkdir()
    (stubs / "networksetup").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    (stubs / "networksetup").chmod(0o755)
    env["PATH"] = f"{stubs}{os.pathsep}{env.get('PATH', '')}"
    for label, args, want in CASES:
        try:
            run = subprocess.run(
                [CLI, *args],
                capture_output=True,
                text=True,
                timeout=WATCH,
                stdin=subprocess.DEVNULL,
                env=env,
            )
        except subprocess.TimeoutExpired:
            print(
                f"check-cli-args: {label}: still running after {WATCH} s",
                file=sys.stderr,
            )
            return 1
        output = run.stdout + run.stderr
        if run.returncode == 0:
            print(
                f"check-cli-args: {label}: expected a refusal, got exit 0",
                file=sys.stderr,
            )
            print(output, file=sys.stderr)
            return 1
        if want not in output:
            print(
                f"check-cli-args: {label}: refusal does not name {want!r}",
                file=sys.stderr,
            )
            print(output, file=sys.stderr)
            return 1
        left = sorted(
            f"{path.name}/{item.name}"
            for path in (conf, state)
            for item in path.iterdir()
            if item.name != "system-proxy.lock.d"
        )
        if left:
            print(
                f"check-cli-args: {label}: a refusal left state behind: {left}",
                file=sys.stderr,
            )
            return 1
        print(f"check-cli-args: {label} refused")
    accepted = [
        ("a printable fxa user agent", ["version", "--foxy", "--fxa-user-agent", "Firefox/1.0"]),
        ("a blank fxa user agent passes option parsing", ["version", "--foxy", "--fxa-user-agent", "   "]),
        ("a valid ikev2 command line passes option parsing", ["version", "--ikev2", "vpn.example", "--ikev2-psk", "secret"]),
        ("a valid opera command line passes option parsing", ["version", "--opera"]),
    ]
    for label, args in accepted:
        run = subprocess.run(
            [CLI, *args],
            capture_output=True,
            text=True,
            timeout=WATCH,
            stdin=subprocess.DEVNULL,
            env=env,
        )
        if run.returncode != 0 or "printable ASCII" in run.stdout + run.stderr:
            print(f"check-cli-args: {label} must be accepted", file=sys.stderr)
            print(run.stdout + run.stderr, file=sys.stderr)
            return 1
    if check_binary_resolution(root) != 0:
        return 1
    print(
        f"check-cli-args: {len(CASES)} refusal(s),"
        f" {len(accepted)} accepted, no hang"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
