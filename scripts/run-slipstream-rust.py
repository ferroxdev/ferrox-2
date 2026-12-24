#!/usr/bin/env python3
"""Launch a pinned Mygod or anonvector slipstream-client for the matrix client config."""

import json
import os
import pathlib
import sys


def fail(message):
    """Report an adapter error and exit 2."""
    print(f"slipstream-rust adapter: {message}", file=sys.stderr)
    raise SystemExit(2)


def host_port(value):
    """Turn a resolver entry into the `host:port` form the upstream CLI takes."""
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        address = value.get("address") or value.get("host") or value.get("server")
        port = value.get("port") or value.get("server_port") or 53
        if not address:
            fail(f"resolver has no address: {value}")
        return f"{address}:{port}"
    fail(f"unsupported resolver entry: {value!r}")


def main():
    """Read the matrix config, translate the SlipStream outbound, and exec the pinned binary."""
    args = sys.argv[1:]
    if len(args) != 3 or args[0] != "run" or args[1] not in ("-config", "--config"):
        fail("expected `run -config <path>`")
    cfg_path = pathlib.Path(args[2])
    try:
        doc = json.loads(cfg_path.read_text())
    except (OSError, json.JSONDecodeError) as error:
        fail(f"cannot read {cfg_path}: {error}")
    inbounds = doc.get("inbounds") or []
    socks = next(
        (
            item
            for item in inbounds
            if item.get("protocol") == "socks"
            and item.get("tag", "harness-socks") == "harness-socks"
        ),
        None,
    )
    if socks is None:
        socks = next((item for item in inbounds if item.get("protocol") == "socks"), None)
    if socks is None:
        fail("the config has no SOCKS inbound for the upstream client to listen on")
    outbounds = doc.get("outbounds") or []
    proxy = next((item for item in outbounds if item.get("protocol") == "slipstream"), None)
    if proxy is None:
        fail("the config has no slipstream outbound")
    settings = proxy.get("settings") or {}
    domain = settings.get("domain")
    if not domain:
        fail("the slipstream outbound has no domain")
    resolvers = settings.get("resolvers") or []
    if not resolvers:
        address = settings.get("address")
        if not address:
            fail("the slipstream outbound has neither resolvers nor an address")
        port = settings.get("port")
        resolvers = [f"{address}:{port}" if port else address]
    listen_host = socks.get("listen") or "127.0.0.1"
    listen_port = socks.get("port")
    if not isinstance(listen_port, int):
        fail("the SOCKS inbound has no integer port")
    cert = settings.get("caCert") or settings.get("cert")
    real = pathlib.Path(
        os.environ.get("SLIPSTREAM_RUST_BIN")
        or pathlib.Path(__file__).resolve().with_name(pathlib.Path(__file__).name + "-bin")
    )
    if not real.exists():
        fail(f"the pinned slipstream-client is missing at {real}")
    argv = [
        str(real),
        "--tcp-listen-host",
        str(listen_host),
        "--tcp-listen-port",
        str(listen_port),
        "--domain",
        str(domain),
    ]
    for resolver in resolvers:
        argv += ["--resolver", host_port(resolver)]
    if cert:
        argv += ["--cert", str(cert)]
    os.execve(str(real), argv, os.environ.copy())


if __name__ == "__main__":
    main()
