#!/usr/bin/env python3
"""Translate the matrix's Xray-dialect client config into the FFI document the pinned Corduit example replays."""

import base64
import binascii
import json
import os
import pathlib
import sys


def fail(message):
    """Report an adapter error and exit 2."""
    print(f"corduit adapter: {message}", file=sys.stderr)
    raise SystemExit(2)


def first(values):
    """Return the first entry of a non-empty list, or fail."""
    if not values:
        fail("the client config names no server")
    return values[0]


def server_of(protocol, settings):
    """Return the server object and the user/credential object for a protocol."""
    if protocol in ("vless", "vmess"):
        vnext = first(settings.get("vnext"))
        return vnext, first(vnext.get("users"))
    server = first(settings.get("servers"))
    return server, server


def main():
    """Read the matrix client config, write the FFI document, and exec the pinned Corduit example."""
    args = sys.argv[1:]
    if len(args) != 3 or args[0] != "run" or args[1] not in ("-config", "--config"):
        fail("expected `run -config <path>`")
    cfg_path = pathlib.Path(args[2])
    try:
        doc = json.loads(cfg_path.read_text())
    except (OSError, json.JSONDecodeError) as error:
        fail(f"cannot read {cfg_path}: {error}")
    inbound = next(
        (item for item in doc.get("inbounds") or [] if item.get("protocol") == "socks"),
        None,
    )
    if inbound is None:
        fail("the config has no SOCKS inbound")
    port = inbound.get("port")
    if not isinstance(port, int) or isinstance(port, bool):
        fail("the SOCKS inbound has no port")
    outbound = next(
        (item for item in doc.get("outbounds") or []
         if item.get("protocol") in ("vless", "vmess", "trojan", "shadowsocks", "snell")),
        None,
    )
    if outbound is None:
        fail("the config has no outbound corduit speaks")
    protocol = outbound["protocol"]
    settings = outbound.get("settings") or {}
    stream = outbound.get("streamSettings") or {}
    server, user = server_of(protocol, settings)
    address = server.get("address")
    peer_port = server.get("port")
    if not address or not peer_port:
        fail("the outbound names no server address and port")
    security = stream.get("security") or "none"
    tls = stream.get("tlsSettings") or {}
    reality = stream.get("realitySettings") or {}
    network = stream.get("network") or "tcp"
    options = {}
    if protocol == "vless":
        options["uuid"] = user.get("id")
        if user.get("flow"):
            options["flow"] = user["flow"]
        options["udp"] = True
        if tls.get("serverName"):
            options["sni"] = tls["serverName"]
        options["skip-cert-verify"] = True
        if security == "reality":
            public = reality.get("publicKey")
            if not public:
                fail("the REALITY outbound names no public key")
            options["security"] = "reality"
            trimmed = public.strip()
            if len(trimmed) == 64 and all(c in "0123456789abcdefABCDEF" for c in trimmed):
                options["public-key"] = trimmed
            else:
                padded = trimmed.replace("-", "+").replace("_", "/")
                padded += "=" * (-len(padded) % 4)
                try:
                    options["public-key"] = base64.b64encode(
                        base64.b64decode(padded, validate=True)
                    ).decode()
                except (ValueError, binascii.Error):
                    fail("the REALITY outbound names an invalid public key")
            options["short-id"] = reality.get("shortId") or ""
            options["server-name"] = reality.get("serverName") or options.get("sni") or address
            if reality.get("fingerprint"):
                options["fingerprint"] = reality["fingerprint"]
        if network not in ("tcp", ""):
            fail(f"corduit's VLESS carries no {network} transport")
    elif protocol == "vmess":
        options["uuid"] = user.get("id")
        options["alterId"] = user.get("alterId") or 0
        options["cipher"] = "auto"
        options["udp"] = True
        options["tls"] = security in ("tls", "reality")
        if tls.get("serverName"):
            options["sni"] = tls["serverName"]
        options["skip-cert-verify"] = True
        if network == "ws":
            ws = stream.get("wsSettings") or {}
            opts = {}
            if ws.get("path"):
                opts["path"] = ws["path"]
            if ws.get("headers"):
                opts["headers"] = ws["headers"]
            options["network"] = "ws"
            if opts:
                options["ws-opts"] = opts
        elif network not in ("tcp", ""):
            fail(f"corduit's VMess carries no {network} transport")
    elif protocol == "trojan":
        options["password"] = user.get("password")
        options["udp"] = True
        if tls.get("serverName"):
            options["sni"] = tls["serverName"]
        options["skip-cert-verify"] = True
        if network not in ("tcp", ""):
            fail(f"corduit's Trojan carries no {network} transport")
    elif protocol == "shadowsocks":
        options["password"] = server.get("password")
        options["cipher"] = server.get("method")
        options["udp"] = True
    elif protocol == "snell":
        psk = settings.get("psk")
        if not psk:
            fail("the Snell outbound names no pre-shared key")
        options["psk"] = psk
        options["version"] = settings.get("version") or 4
        obfs = settings.get("obfs_mode") or settings.get("obfs")
        if obfs in ("http", "tls"):
            options["obfs"] = obfs
            if settings.get("obfs_host"):
                options["obfs-host"] = settings["obfs_host"]
            if settings.get("obfs_uri"):
                options["obfs-uri"] = settings["obfs_uri"]
        elif obfs not in (None, "", "none"):
            fail(f"corduit's Snell has no {obfs} obfs")
    config = {
        "general": {
            "socks_port": port,
            "mixed_port": None,
            "authentication": None,
            "allow_lan": False,
            "bind_address": "127.0.0.1",
            "mode": "rule",
            "log_level": "warning",
            "ipv6": False,
            "tcp_concurrent": False,
            "external_controller": None,
            "external_ui": None,
            "secret": None,
        },
        "dns": {
            "enable": False,
            "listen": "",
            "nameservers": [],
            "fallback": [],
            "enhanced_mode": "normal",
            "nameserver_policy": {},
            "default_nameserver": [],
            "fallback_filter": None,
            "fake_ip_range": None,
            "fake_ip_filter": [],
            "fake_ip_ttl": None,
            "hosts": {},
            "use_hosts": None,
            "cache_size": None,
        },
        "inbounds": [
            {
                "inbound_type": "mixed",
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": port,
                "options": "",
            }
        ],
        "outbounds": [
            {
                "outbound_type": protocol,
                "tag": "proxy",
                "server": address,
                "port": peer_port,
                "options": json.dumps(options),
            },
            {
                "outbound_type": "direct",
                "tag": "direct",
                "server": None,
                "port": None,
                "options": "",
            },
        ],
        "rules": [
            {
                "rule_type": "match",
                "payload": "",
                "outbound": "proxy",
                "process_name": None,
                "no_resolve": False,
                "rules": [],
            }
        ],
    }
    out = cfg_path.with_suffix(".corduit.json").resolve()
    out.write_text(json.dumps(config))
    real = pathlib.Path(
        os.environ.get("CORDUIT_BIN")
        or pathlib.Path(__file__).resolve().with_name("corduit-bin")
    )
    if not real.exists():
        fail(f"the pinned Corduit runner is missing at {real}")
    os.execve(str(real), [str(real), str(out)], os.environ.copy())


if __name__ == "__main__":
    main()
