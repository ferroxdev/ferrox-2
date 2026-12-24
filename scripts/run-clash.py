#!/usr/bin/env python3
"""Translate the matrix's Xray-dialect client config into the Clash document the pinned Clash client runs."""

import json
import os
import pathlib
import sys


def fail(message):
    """Report an adapter error and exit 2."""
    print(f"clash adapter: {message}", file=sys.stderr)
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


def carrier(stream):
    """Map xray's streamSettings to Clash's network and carrier options."""
    network = stream.get("network") or "tcp"
    security = stream.get("security") or "none"
    proxy = {}
    if security in ("tls", "reality"):
        tls = stream.get("tlsSettings") or {}
        proxy["tls"] = True
        if tls.get("serverName"):
            proxy["servername"] = tls["serverName"]
        if tls.get("alpn"):
            proxy["alpn"] = tls["alpn"]
        proxy["skip-cert-verify"] = True
    if security == "reality":
        reality = stream.get("realitySettings") or {}
        public = reality.get("publicKey")
        short = reality.get("shortId")
        if not public or short is None:
            fail("the REALITY outbound names no public key or short id")
        proxy["servername"] = reality.get("serverName") or proxy.get("servername") or ""
        proxy["reality-opts"] = {"public-key": public, "short-id": short}
        if reality.get("fingerprint"):
            proxy["client-fingerprint"] = reality["fingerprint"]
    if network in ("tcp", ""):
        return proxy
    if network == "ws":
        ws = stream.get("wsSettings") or {}
        proxy["network"] = "ws"
        opts = {}
        if ws.get("path"):
            opts["path"] = ws["path"]
        headers = dict(ws.get("headers") or {})
        if not any(key.lower() == "host" for key in headers):
            host = ws.get("host")
            if isinstance(host, list):
                host = host[0] if host else None
            host = host or proxy.get("servername")
            if host:
                headers["Host"] = host
        if headers:
            opts["headers"] = headers
        if opts:
            proxy["ws-opts"] = opts
    elif network == "grpc":
        grpc = stream.get("grpcSettings") or {}
        proxy["network"] = "grpc"
        if grpc.get("serviceName"):
            proxy["grpc-opts"] = {"grpc-service-name": grpc["serviceName"]}
    elif network in ("h2", "http"):
        h2 = stream.get("httpSettings") or stream.get("h2Settings") or {}
        proxy["network"] = "h2"
        opts = {}
        if h2.get("host"):
            host = h2["host"]
            opts["host"] = host if isinstance(host, list) else [host]
        if h2.get("path"):
            opts["path"] = h2["path"]
        if opts:
            proxy["h2-opts"] = opts
    else:
        fail(f"the Clash adapter has no {network} transport for this row")
    return proxy


def main():
    """Read the matrix client config, write a Clash document, and exec the pinned Clash client."""
    engine = pathlib.Path(sys.argv[0]).name
    if engine.endswith(".exe"):
        engine = engine[: -len(".exe")]
    mihomo = engine.startswith("mihomo")
    concord = engine.startswith("concord")
    meta = mihomo or concord
    args = sys.argv[1:]
    if len(args) != 3 or args[0] != "run" or args[1] not in ("-config", "--config", "-c"):
        fail("expected `run -config <path>` or `run -c <path>`")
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
         if item.get("protocol") in ("vless", "vmess", "trojan", "shadowsocks", "anytls")),
        None,
    )
    if outbound is None:
        fail("the config has no outbound the Clash adapter speaks")
    protocol = outbound["protocol"]
    settings = outbound.get("settings") or {}
    stream = outbound.get("streamSettings") or {}
    server, user = server_of(protocol, settings)
    if not server.get("address") or not server.get("port"):
        fail("the outbound names no server address and port")
    proxy = {"name": "proxy", "server": server["address"], "port": server["port"]}
    if protocol == "vless":
        proxy.update({"type": "vless", "uuid": user.get("id"), "udp": True})
        if user.get("flow"):
            proxy["flow"] = user["flow"]
        proxy.update(carrier(stream))
        proxy.pop("alpn", None)
    elif protocol == "vmess":
        proxy.update({
            "type": "vmess",
            "uuid": user.get("id"),
            "cipher": "auto",
            "udp": True,
        })
        proxy["alterId" if meta else "alter-id"] = user.get("alterId") or 0
        proxy.update(carrier(stream))
        proxy.pop("alpn", None)
    elif protocol == "trojan":
        proxy.update({"type": "trojan", "password": user.get("password"), "udp": True})
        proxy.update(carrier(stream))
        proxy.pop("tls", None)
        if proxy.get("servername"):
            proxy["sni"] = proxy.pop("servername")
        shadow_tag = (stream.get("sockopt") or {}).get("dialerProxy")
        if shadow_tag:
            shadow = next(
                (item for item in doc.get("outbounds") or []
                 if item.get("tag") == shadow_tag and item.get("protocol") == "shadowtls"),
                None,
            )
            if shadow is None:
                fail(f"the dialerProxy `{shadow_tag}` names no ShadowTLS outbound")
            shadow_settings = shadow.get("settings") or {}
            shadow_servers = shadow_settings.get("servers")
            if not isinstance(shadow_servers, list) or not shadow_servers:
                fail("the ShadowTLS outbound names no server")
            cover = shadow_servers[0]
            if not cover.get("address") or not cover.get("port"):
                fail("the ShadowTLS outbound names no server address and port")
            proxy["server"] = cover["address"]
            proxy["port"] = cover["port"]
            proxy["skip-cert-verify"] = True
            shadow_tls = {"version": int(cover.get("version") or 1)}
            if cover.get("password"):
                shadow_tls["password"] = cover["password"]
            proxy["shadow-tls-opts"] = shadow_tls
            shadow_stream = shadow.get("streamSettings") or {}
            tls = shadow_stream.get("tlsSettings") or {}
            if tls.get("serverName"):
                proxy["sni"] = tls["serverName"]
            if tls.get("alpn"):
                proxy["alpn"] = tls["alpn"]
    elif protocol == "shadowsocks":
        proxy.update({
            "type": "ss",
            "cipher": server.get("method"),
            "password": server.get("password"),
            "udp": True,
        })
    elif protocol == "anytls":
        tls = stream.get("tlsSettings") or {}
        proxy.update({"type": "anytls", "password": user.get("password"), "udp": True})
        if tls.get("serverName"):
            proxy["sni"] = tls["serverName"]
        proxy["skip-cert-verify"] = True
    clash = {
        "mixed-port": port,
        "allow-lan": False,
        "bind-address": "127.0.0.1",
        "mode": "rule",
        "log-level": "warning",
        "ipv6": False,
        "proxies": [proxy],
        "rules": ["MATCH,proxy"],
    }
    if mihomo:
        clash["dns"] = {"enable": False}
        clash["find-process-mode"] = "off"
    out = cfg_path.with_suffix(".clash.json").resolve()
    out.write_text(json.dumps(clash))
    env = os.environ.copy()
    if mihomo:
        real = pathlib.Path(
            env.get("MIHOMO_BIN")
            or pathlib.Path(__file__).resolve().with_name("mihomo-bin")
        )
        if not real.exists():
            exe = real.with_name(real.name + ".exe")
            if not exe.exists():
                fail(f"the pinned Mihomo binary is missing at {real}")
            real = exe
        os.execve(str(real), [str(real), "-d", str(out.parent), "-f", str(out)], env)
    if concord:
        real = pathlib.Path(
            env.get("CONCORD_BIN")
            or pathlib.Path(__file__).resolve().with_name("concord-bin")
        )
        if not real.exists():
            exe = real.with_name(real.name + ".exe")
            if not exe.exists():
                fail(f"the pinned Concord binary is missing at {real}")
            real = exe
        os.execve(str(real), [str(real), "run", "-c", str(out)], env)
    real = pathlib.Path(
        env.get("CLASH_RS_BIN")
        or pathlib.Path(__file__).resolve().with_name("clash-rs-bin")
    )
    if not real.exists():
        fail(f"the pinned clash-rs binary is missing at {real}")
    os.execve(str(real), [str(real), "-f", str(out)], env)


if __name__ == "__main__":
    main()
