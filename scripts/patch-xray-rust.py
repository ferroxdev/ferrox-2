#!/usr/bin/env python3
"""Make the pinned xray-rust compile on Windows without the TUN feature.

gotatun's device module references wintun_bindings in its fatal-error check even when
only the ring and device features are enabled, so the Windows block downcasts to a
type that does not exist in that build. Gate that downcast behind the tun feature and
keep the raw ERROR_HANDLE_EOF check.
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


def patch(root: pathlib.Path) -> None:
    path = root / "vendor/gotatun/src/tun/buffer.rs"
    text = path.read_text()
    if NEW in text:
        return
    if OLD not in text:
        if "wintun_bindings::Error" in text:
            raise SystemExit(f"{path}: gotatun Windows error block moved; update the patch")
        return
    path.write_text(text.replace(OLD, NEW, 1))


def selftest() -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        path = root / "vendor/gotatun/src/tun/buffer.rs"
        path.parent.mkdir(parents=True)
        raw = """        if err.raw_os_error() == Some(ERROR_HANDLE_EOF) {
            return true;
        }

"""
        path.write_text("fn f() {\n" + raw + OLD + "}\n")
        patch(root)
        patched = path.read_text()
        assert raw in patched
        assert '#[cfg(feature = "tun")]' in patched
        assert patched.count('wintun_bindings::Error') == 2
        patch(root)
        assert path.read_text() == patched
    print("patch-xray-rust: selftest ok")


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        selftest()
    else:
        patch(pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "upstream/xray-rust"))
