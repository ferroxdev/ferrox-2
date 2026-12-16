#!/usr/bin/env python3
"""Normalize the Xray-dialect client config before handing it to the pinned Zray-Core binary."""

import json
import pathlib
import sys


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
        if alpn == ["h3"] or version in ("3", "h3", "http/3"):
            xhttp["mode"] = "packet-up"


def main():
    if len(sys.argv) != 3:
        print("usage: zeronet-config.py <in.json> <out.json>", file=sys.stderr)
        raise SystemExit(2)
    source, target = map(pathlib.Path, sys.argv[1:])
    doc = json.loads(source.read_text())
    normalize_xhttp(doc)
    target.write_text(json.dumps(doc, separators=(",", ":")))


if __name__ == "__main__":
    main()
