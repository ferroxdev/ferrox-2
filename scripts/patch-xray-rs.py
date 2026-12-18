#!/usr/bin/env python3
"""Make the pinned xray-rs compile on Linux.

The pin declares socket2 0.5 while calling the 0.6 socket API, keeps
socket2's old nodelay method name, and keeps a platform-gated import that
its own deny(warnings) rejects on Linux.
"""

import pathlib
import sys

SOCKET_BLOCK = '''[[package]]
name = "socket2"
version = "0.5.10"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "e22376abed350d73dd1cd119b57ffccad95b4e585a7cda43e286245ce23c0678"
dependencies = [
 "libc",
 "windows-sys 0.52.0",
]

'''


def replace_once(path: pathlib.Path, text: str, old: str, new: str) -> str:
    if old not in text:
        raise SystemExit(f"{path}: expected text moved; update the patch")
    return text.replace(old, new, 1)


def replace_all(path: pathlib.Path, text: str, old: str, new: str) -> str:
    if old not in text:
        if new in text:
            return text
        raise SystemExit(f"{path}: expected text moved; update the patch")
    return text.replace(old, new)


def patch(root: pathlib.Path) -> None:
    manifest = root / "Cargo.toml"
    text = manifest.read_text()
    if 'socket2 = "0.5"' in text:
        text = replace_once(manifest, text, 'socket2 = "0.5"', 'socket2 = "0.6"')
        manifest.write_text(text)

    lock = root / "Cargo.lock"
    text = lock.read_text()
    changed = False
    if '"socket2 0.5.10"' in text:
        text = replace_once(lock, text, '"socket2 0.5.10"', '"socket2 0.6.5"')
        changed = True
    if SOCKET_BLOCK in text:
        text = text.replace(SOCKET_BLOCK, "", 1)
        changed = True
    if changed:
        lock.write_text(text)

    fakeudp = root / "proxy/dokodemo/fakeudp_linux.rs"
    text = fakeudp.read_text()
    old = "use crate::common::errors::{Error, Result};"
    if old in text:
        text = replace_once(fakeudp, text, old, "use crate::common::errors::Result;")
        fakeudp.write_text(text)

    sockopt = root / "transport/internet/sockopt_linux.rs"
    text = sockopt.read_text()
    patched = replace_all(
        sockopt,
        text,
        "let _ = socket.set_nodelay(true);",
        "let _ = socket.set_tcp_nodelay(true);",
    )
    if patched != text:
        sockopt.write_text(patched)

    helpers = root / "proxy/tun/socket_helpers.rs"
    text = helpers.read_text()
    patched = replace_all(
        helpers,
        text,
        "socket.set_nodelay(true)?;",
        "socket.set_tcp_nodelay(true)?;",
    )
    if patched != text:
        helpers.write_text(patched)


def selftest() -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        (root / "proxy/dokodemo").mkdir(parents=True)
        (root / "transport/internet").mkdir(parents=True)
        (root / "proxy/tun").mkdir(parents=True)
        (root / "Cargo.toml").write_text('[dependencies]\nsocket2 = "0.5"\n')
        (root / "Cargo.lock").write_text(
            '[[package]]\nname = "xray-rs"\ndependencies = [\n "socket2 0.5.10",\n]\n\n'
            + SOCKET_BLOCK
            + '[[package]]\nname = "socket2"\nversion = "0.6.5"\n'
        )
        (root / "proxy/dokodemo/fakeudp_linux.rs").write_text(
            "use crate::common::errors::{Error, Result};\n"
        )
        (root / "transport/internet/sockopt_linux.rs").write_text(
            "let _ = socket.set_nodelay(true);\nlet _ = socket.set_nodelay(true);\n"
        )
        (root / "proxy/tun/socket_helpers.rs").write_text(
            "s.set_nodelay(true)\nsocket.set_nodelay(true)?;\n"
        )
        patch(root)
        assert 'socket2 = "0.6"' in (root / "Cargo.toml").read_text()
        lock = (root / "Cargo.lock").read_text()
        assert '"socket2 0.6.5"' in lock
        assert 'version = "0.5.10"' not in lock
        assert 'use crate::common::errors::Result;' in (
            root / "proxy/dokodemo/fakeudp_linux.rs"
        ).read_text()
        sockopt = (root / "transport/internet/sockopt_linux.rs").read_text()
        assert "socket.set_nodelay" not in sockopt
        assert sockopt.count("socket.set_tcp_nodelay(true);") == 2
        helpers = (root / "proxy/tun/socket_helpers.rs").read_text()
        assert "s.set_nodelay(true)" in helpers
        assert "socket.set_tcp_nodelay(true)?;" in helpers
        patch(root)
    print("patch-xray-rs: selftest ok")


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        selftest()
    else:
        patch(pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "upstream/xray-rs"))
