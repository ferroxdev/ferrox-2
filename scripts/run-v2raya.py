#!/usr/bin/env python3
"""Translate the matrix's Xray-dialect Juicity config into the pinned v2rayA core."""

import json
import os
import pathlib
import sys


def fail(message):
    """Report an adapter error and exit 2."""
    print(f"v2raya adapter: {message}", file=sys.stderr)
    raise SystemExit(2)


def binary(name):
    """Locate the sibling v2rayA core binary."""
    path = pathlib.Path(__file__).resolve().with_name(name)
    for candidate in (path, path.with_suffix(".exe"), pathlib.Path(f"{path}.exe")):
        if candidate.is_file():
            return str(candidate)
    fail(f"missing {name} beside {path.name}")


def config_path(argv):
    """Return the matrix config path named on the core command line."""
    args = [arg for arg in argv[1:] if arg not in ("run", "-config", "-c", "--config")]
    if not args:
        fail("no config path argument")
    return pathlib.Path(args[-1])


def first(values, *keys):
    """Return the first present value among keys."""
    for key in keys:
        value = values.get(key)
        if value not in (None, "", []):
            return value
    return None


def host_port(listen, port):
    """Format an address and port as host:port."""
    if not port:
        fail("config has no port")
    host = listen or "127.0.0.1"
    text = str(host)
    if ":" in text and not text.startswith("["):
        text = f"[{text}]"
    return f"{text}:{port}"


def write_config(path, document):
    """Write a reference config with owner-only permissions."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(descriptor, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        json.dump(document, handle, separators=(",", ":"))
        handle.write("\n")
    return path


def translate_outbound(outbound):
    """Flatten the matrix Juicity outbound into v2rayA's settings shape."""
    settings = outbound.get("settings") or {}
    servers = settings.get("servers") or []
    server = servers[0] if servers and isinstance(servers[0], dict) else settings
    address = first(server, "address", "server")
    port = first(server, "port", "server_port")
    if not address or not port:
        fail("client outbound has no server address and port")
    uuid = first(server, "uuid", "id")
    password = first(server, "password", "pass")
    if not uuid or not password:
        fail("client outbound has no uuid and password")
    tls = (outbound.get("streamSettings") or {}).get("tlsSettings") or {}
    pin = (
        first(server, "pinned_certchain_sha256", "pinnedCertChainSha256")
        or first(settings, "pinned_certchain_sha256", "pinnedCertChainSha256")
        or first(outbound, "pinned_certchain_sha256", "pinnedCertChainSha256")
        or first(tls, "pinnedPeerCertSha256", "pinned_certchain_sha256")
    )
    sni = (
        first(server, "sni", "server_name", "serverName")
        or first(tls, "serverName", "sni")
        or str(address)
    )
    translated = {
        "address": host_port(address, port),
        "uuid": str(uuid),
        "password": str(password),
        "sni": str(sni),
        "congestion_control": first(
            server, "congestion_control", "congestionControl"
        )
        or first(settings, "congestion_control", "congestionControl")
        or "bbr",
    }
    if pin:
        translated["pinned_certchain_sha256"] = str(pin)
    updated = dict(outbound)
    updated["settings"] = translated
    updated.pop("streamSettings", None)
    return updated


def main():
    """Translate the outbound and exec the v2rayA core."""
    path = config_path(sys.argv)
    try:
        doc = json.loads(path.read_text())
    except (OSError, ValueError) as error:
        fail(f"cannot read {path}: {error}")
    outbounds = doc.get("outbounds") or []
    translated = [
        translate_outbound(item)
        if item.get("protocol") == "juicity"
        else item
        for item in outbounds
    ]
    if not any(item.get("protocol") == "juicity" for item in outbounds):
        fail("client config has no Juicity outbound")
    doc["outbounds"] = translated
    config = write_config(path.with_name("v2raya-client.json"), doc)
    core = binary("v2raya-bin")
    os.execv(core, [core, "run", "-c", str(config)])


if __name__ == "__main__":
    main()
