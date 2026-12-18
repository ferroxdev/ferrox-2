#!/usr/bin/env python3
"""Hand the matrix's Xray-dialect client config to the pinned Aerion, which reads that dialect itself."""

import json
import os
import pathlib
import sys

SKIP = ("freedom", "blackhole", "direct")


def fail(message):
    """Report an adapter error and exit 2."""
    print(f"aerion adapter: {message}", file=sys.stderr)
    raise SystemExit(2)


def main():
    """Rewrite the config only to relax certificate checks, then exec the pinned Aerion."""
    args = sys.argv[1:]
    if len(args) != 3 or args[0] != "run" or args[1] not in ("-config", "--config"):
        fail("expected `run -config <path>`")
    cfg_path = pathlib.Path(args[2])
    try:
        doc = json.loads(cfg_path.read_text())
    except (OSError, json.JSONDecodeError) as error:
        fail(f"cannot read {cfg_path}: {error}")
    outbounds = doc.get("outbounds") or []
    proxies = [item for item in outbounds if item.get("protocol") not in SKIP]
    if not proxies:
        fail("the config has no proxy outbound")
    proxy = proxies[0]
    # The matrix serves a self-signed certificate through `caCertFile`, a field Aerion
    # does not accept; drop it and keep the certificate pin when present.
    for inbound in doc.get("inbounds") or []:
        if inbound.get("protocol") == "socks":
            settings = inbound.get("settings")
            if isinstance(settings, dict):
                settings.pop("udp", None)
    for item in outbounds:
        stream = item.get("streamSettings") or {}
        if (stream.get("security") or "none") == "tls":
            tls = stream.setdefault("tlsSettings", {})
            tls.pop("caCertFile", None)
            if tls.get("pinnedPeerCertSha256"):
                tls.pop("allowInsecure", None)
            else:
                tls["allowInsecure"] = True
        mux = item.get("mux")
        if isinstance(mux, dict):
            for key in list(mux):
                if key != "enabled":
                    mux.pop(key)
    profile = proxy.get("tag") or proxy.get("protocol")
    if len(outbounds) > 1 and not profile:
        fail("the config has several outbounds and the proxy one has no tag")
    out = cfg_path.with_suffix(".aerion.json").resolve()
    out.write_text(json.dumps(doc))
    real = pathlib.Path(
        os.environ.get("AERION_BIN")
        or pathlib.Path(__file__).resolve().with_name("aerion-bin")
    )
    if not real.exists():
        fail(f"the pinned Aerion runner is missing at {real}")
    argv = [str(real), "run", "--config", str(out)]
    if len(outbounds) > 1:
        argv += ["--profile", profile]
    os.execve(str(real), argv, os.environ.copy())


if __name__ == "__main__":
    main()
