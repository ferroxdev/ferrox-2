#!/usr/bin/env python3
"""Make the pinned xray-rust compile on Windows without the TUN feature.

gotatun's device module references wintun_bindings in its fatal-error check even when
only the ring and device features are enabled, so the Windows block downcasts to a
type that does not exist in that build. Gate that downcast behind the tun feature and
keep the raw ERROR_HANDLE_EOF check. Also gate the Unix-only packet-size constant so
`-D dead-code` does not fail the Windows build.
"""

import pathlib
import sys

OLD = '''        // TODO: Propagate the underlying error from tun/wintun-bindings and remove this
        if let Some(ERROR_HANDLE_EOF) = err
            .get_ref()
            .and_then(|e| e.downcast_ref::<wintun_bindings::Error>())
            .and_then(|e| match e {
                wintun_bindings::Error::Io(io_err) => io_err.raw_os_error(),
                _ => None,
            })
        {
            return true;
        }
'''

NEW = '''        // TODO: Propagate the underlying error from tun/wintun-bindings and remove this
        #[cfg(feature = "tun")]
        if let Some(ERROR_HANDLE_EOF) = err
            .get_ref()
            .and_then(|e| e.downcast_ref::<wintun_bindings::Error>())
            .and_then(|e| match e {
                wintun_bindings::Error::Io(io_err) => io_err.raw_os_error(),
                _ => None,
            })
        {
            return true;
        }
'''

PACKET_OLD = '''use libc::c_int;

const MAX_IP_PACKET_SIZE: usize = 65_535;
'''

PACKET_NEW = '''use libc::c_int;

#[cfg(unix)]
const MAX_IP_PACKET_SIZE: usize = 65_535;
'''


def replace_once(path: pathlib.Path, old: str, new: str, marker: str) -> None:
    text = path.read_text()
    if new in text:
        return
    if old not in text:
        if marker in text:
            raise SystemExit(f"{path}: patch target moved; update the patch")
        return
    path.write_text(text.replace(old, new, 1))


def patch(root: pathlib.Path) -> None:
    replace_once(
        root / "vendor/gotatun/src/tun/buffer.rs",
        OLD,
        NEW,
        "wintun_bindings::Error",
    )
    replace_once(
        root / "crates/xray-core-rs/src/tun_fd.rs",
        PACKET_OLD,
        PACKET_NEW,
        "MAX_IP_PACKET_SIZE",
    )


def selftest() -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        buffer = root / "vendor/gotatun/src/tun/buffer.rs"
        buffer.parent.mkdir(parents=True)
        raw = """        if err.raw_os_error() == Some(ERROR_HANDLE_EOF) {
            return true;
        }

"""
        buffer.write_text("fn f() {\n" + raw + OLD + "}\n")
        tun_fd = root / "crates/xray-core-rs/src/tun_fd.rs"
        tun_fd.parent.mkdir(parents=True)
        tun_fd.write_text(PACKET_OLD + "\nfn g() {}\n")
        patch(root)
        patched = buffer.read_text()
        assert raw in patched
        assert '#[cfg(feature = "tun")]' in patched
        assert patched.count('wintun_bindings::Error') == 2
        assert tun_fd.read_text() == PACKET_NEW + "\nfn g() {}\n"
        before = (patched, tun_fd.read_text())
        patch(root)
        assert (buffer.read_text(), tun_fd.read_text()) == before
    print("patch-xray-rust: selftest ok")


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        selftest()
    else:
        patch(pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "upstream/xray-rust"))
