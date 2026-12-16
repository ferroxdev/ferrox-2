#!/usr/bin/env python3
"""Translate the matrix's Xray-dialect client config for the pinned Zray-Core binary."""

import json
import os
import pathlib
import sys


def fail(message):
    """Report an adapter error and exit 2."""
    print(f"zeronet adapter: {message}", file=sys.stderr)
    raise SystemExit(2)


def normalize_xhttp(doc):
    """Resolve Xray's xhttp `auto` mode where Zray requires an explicit HTTP/3 mode."""
    for item in (doc.get("inbounds") or []) + (doc.get("outbounds") or []):
        stream = item.get("streamSettings") or {}
        if stream.get("network") not in ("xhttp", "splithttp"):
            continue
        xhttp = (
            stream.get("xhttpSettings")
            or stream.get("splithttpSettings")
            or stream.get("splitHTTPSettings")
        )
        if not isinstance(xhttp, dict) or xhttp.get("mode") != "auto":
            continue
        tls = stream.get("tlsSettings") or {}
        alpn = tls.get("alpn") or []
        version = xhttp.get("httpVersion")
        is_h3 = alpn == ["h3"] or version in ("3", "h3", "http/3")
        if is_h3:
            xhttp["mode"] = "packet-up"


def main():
    args = sys.argv[1:]
    if len(args) != 2 or args[0] != "run":
        fail("expected `run <path>`")
    cfg_path = pathlib.Path(args[1])
    try:
        doc = json.loads(cfg_path.read_text())
    except (OSError, json.JSONDecodeError) as error:
        fail(f"cannot read {cfg_path}: {error}")
    normalize_xhttp(doc)
    out = cfg_path.with_suffix(".zeronet.json").resolve()
    out.write_text(json.dumps(doc))
    real = pathlib.Path(
        os.environ.get("ZERONET_BIN")
        or pathlib.Path(__file__).resolve().with_name("zeronet-bin")
    )
    if not real.exists():
        exe = real.with_name(real.name + ".exe")
        if not exe.exists():
            fail(f"the pinned Zray-Core runner is missing at {real}")
        real = exe
    os.execve(str(real), [str(real), "run", str(out)], os.environ.copy())


if __name__ == "__main__":
    main()
