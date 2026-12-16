#!/usr/bin/env python3
"""Translate the matrix's Xray-dialect client config into the YAML `ours` reads, then exec the pinned binary."""

import json
import os
import pathlib
import sys

SKIP = ("freedom", "blackhole", "direct")


def fail(message):
    """Report an adapter error and exit 2."""
    print(f"ours adapter: {message}", file=sys.stderr)
    raise SystemExit(2)


def first(values, what):
    """Return the first entry of a non-empty list, or fail naming what was missing."""
    if not values:
        fail(f"the outbound names no {what}")
    return values[0]


def scalar(value):
    """Render one YAML scalar; strings are quoted so a `:` or `#` never changes meaning."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{text}"'


def emit(value, indent=0):
    """Yield a YAML mapping/sequence with block style for the shapes this adapter writes."""
    pad = "  " * indent
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(item, dict):
                if item:
                    yield f"{pad}{key}:"
                    yield from emit(item, indent + 1)
                else:
                    yield f"{pad}{key}: {{}}"
            elif isinstance(item, list):
                if item:
                    yield f"{pad}{key}:"
                    yield from emit(item, indent + 1)
                else:
                    yield f"{pad}{key}: []"
            else:
                yield f"{pad}{key}: {scalar(item)}"
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, (dict, list)):
                fail("the adapter only writes flat lists")
            yield f"{pad}- {scalar(item)}"
    else:
        fail("the adapter only writes a mapping at the root")


def tls_block(stream, address):
    """Translate `tls`/`reality` stream settings into the `ours` tls block."""
    security = stream.get("security") or "none"
    if security not in ("tls", "reality"):
        return None
    plain = stream.get("tlsSettings") or {}
    reality = stream.get("realitySettings") or {}
    tls = {"sni": plain.get("serverName") or reality.get("serverName") or address}
    ca_file = plain.get("caCertFile")
    certificates = plain.get("certificates") or []
    inline = certificates[0].get("certificate") if certificates else None
    cert_file = certificates[0].get("certificateFile") if certificates else None
    if ca_file:
        tls["certificate_path"] = ca_file
    elif cert_file:
        tls["certificate_path"] = cert_file
    elif isinstance(inline, list) and inline:
        tls["certificate"] = "\n".join(inline).rstrip() + "\n"
    elif isinstance(inline, str) and inline:
        tls["certificate"] = inline
    else:
        tls["insecure"] = True
    alpn = plain.get("alpn")
    if alpn:
        tls["alpn"] = alpn
    fingerprint = plain.get("fingerprint") or reality.get("fingerprint")
    if fingerprint:
        tls["utls"] = {"fingerprint": fingerprint}
    if security == "reality":
        public = reality.get("publicKey")
        if not public:
            fail("the REALITY outbound names no public key")
        tls["reality"] = {
            "public_key": public,
            "short_id": reality.get("shortId") or "",
        }
    return tls


def transport_block(stream):
    """Translate the Xray network into the `ours` transport block, refusing one it has no carrier for."""
    network = stream.get("network") or "tcp"
    if network in ("tcp", ""):
        return None
    if network == "ws":
        ws = stream.get("wsSettings") or {}
        block = {}
        if ws.get("path"):
            block["path"] = ws["path"]
        if ws.get("headers"):
            block["headers"] = ws["headers"]
        return {"ws": block}
    if network == "grpc":
        grpc = stream.get("grpcSettings") or {}
        return {"grpc": {"service_name": grpc.get("serviceName") or ""}}
    if network == "httpupgrade":
        upgrade = stream.get("httpupgradeSettings") or {}
        block = {}
        if upgrade.get("path"):
            block["path"] = upgrade["path"]
        if upgrade.get("host"):
            block["host"] = upgrade["host"]
        return {"httpupgrade": block}
    if network == "xhttp":
        xhttp = stream.get("xhttpSettings") or {}
        block = {}
        if xhttp.get("path"):
            block["path"] = xhttp["path"]
        if xhttp.get("host"):
            block["host"] = xhttp["host"]
        if xhttp.get("mode"):
            block["mode"] = xhttp["mode"]
        xmux = xhttp.get("xmux")
        if isinstance(xmux, dict):
            mapped = {}
            names = {
                "maxConnections": "max_connections",
                "maxConcurrency": "max_concurrency",
                "cMaxReuseTimes": "max_reuse_times",
                "hMaxRequestTimes": "max_request_times",
            }
            for source, target in names.items():
                if source in xmux:
                    mapped[target] = xmux[source]
            if "hMaxReusableSecs" in xmux:
                mapped["max_reusable"] = f"{xmux['hMaxReusableSecs']}s"
            if mapped:
                block["xmux"] = mapped
        return {"xhttp": block}
    if network == "h2":
        http = stream.get("httpSettings") or {}
        block = {}
        if http.get("path"):
            block["path"] = http["path"]
        if http.get("host"):
            block["host"] = http["host"]
        return {"http": block}
    fail(f"ours has no {network} transport at this pin")


def outbound_for(protocol, settings, stream, mux=None):
    """Build the `ours` outbound body for one Xray protocol."""
    if protocol == "vless":
        vnext = first(settings.get("vnext"), "vnext server")
        user = first(vnext.get("users"), "vless user")
        body = {
            "server": f"{vnext.get('address')}:{vnext.get('port')}",
            "uuid": user.get("id"),
        }
        if user.get("flow"):
            body["flow"] = user["flow"]
        encryption = user.get("encryption")
        if encryption and encryption != "none":
            body["encryption"] = encryption
        if isinstance(mux, dict) and mux.get("enabled"):
            block = {}
            for source, target in (
                ("concurrency", "concurrency"),
                ("xudpConcurrency", "xudp_concurrency"),
                ("xudpProxyUDP443", "xudp_proxy_udp_443"),
            ):
                if source in mux:
                    block[target] = mux[source]
            body["mux"] = {"xray": block}
    elif protocol == "trojan":
        server = first(settings.get("servers"), "trojan server")
        body = {
            "server": f"{server.get('address')}:{server.get('port')}",
            "password": server.get("password"),
        }
    elif protocol == "shadowsocks":
        server = first(settings.get("servers"), "shadowsocks server")
        body = {
            "server": f"{server.get('address')}:{server.get('port')}",
            "method": server.get("method"),
            "password": server.get("password"),
        }
    elif protocol == "anytls":
        server = first(settings.get("servers"), "anytls server")
        body = {
            "server": f"{server.get('address')}:{server.get('port')}",
            "password": server.get("password"),
        }
    elif protocol == "tuic":
        server = first(settings.get("servers"), "tuic server")
        body = {
            "server": f"{server.get('address')}:{server.get('port')}",
            "uuid": server.get("uuid"),
        }
        if server.get("password"):
            body["password"] = server["password"]
        block = tls_block(stream, server.get("address") or "")
        if block:
            body["tls"] = block
        return body
    else:
        fail(f"ours has no {protocol} outbound at this pin")
    tls = tls_block(stream, body["server"].rsplit(":", 1)[0])
    if tls:
        body["tls"] = tls
    transport = transport_block(stream)
    if transport:
        body["transport"] = transport
    return body


def main():
    """Read the matrix client config, write the YAML, and exec the pinned ours."""
    args = sys.argv[1:]
    if len(args) != 3 or args[0] != "run" or args[1] not in ("-c", "--config"):
        fail("expected `run -c <path>`")
    cfg_path = pathlib.Path(args[2])
    try:
        doc = json.loads(cfg_path.read_text())
    except (OSError, json.JSONDecodeError) as error:
        fail(f"cannot read {cfg_path}: {error}")
    inbound = next(
        (item for item in doc.get("inbounds") or []
         if item.get("protocol") in ("socks", "mixed")),
        None,
    )
    if inbound is None:
        fail("the config has no SOCKS inbound")
    port = inbound.get("port")
    if not isinstance(port, int) or isinstance(port, bool):
        fail("the SOCKS inbound has no port")
    outbound = next(
        (item for item in doc.get("outbounds") or []
         if item.get("protocol") not in SKIP),
        None,
    )
    if outbound is None:
        fail("the config has no proxy outbound")
    protocol = outbound["protocol"]
    settings = outbound.get("settings") or {}
    stream = outbound.get("streamSettings") or {}
    config = {
        "inbounds": {"matrix": {"mixed": {"listen": f"127.0.0.1:{port}"}}},
        "outbounds": {"proxy": {protocol: outbound_for(
            protocol, settings, stream, outbound.get("mux")
        )}},
        "route": {"final": {"outbound": "proxy"}},
    }
    out = cfg_path.with_suffix(".ours.yaml").resolve()
    out.write_text("\n".join(emit(config)) + "\n")
    real = pathlib.Path(
        os.environ.get("OURS_BIN")
        or pathlib.Path(__file__).resolve().with_name("ours-bin")
    )
    if not real.exists():
        fail(f"the pinned ours runner is missing at {real}")
    os.execve(str(real), [str(real), "run", "-c", str(out)], os.environ.copy())


if __name__ == "__main__":
    main()
