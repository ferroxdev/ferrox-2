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
    insecure = plain.get("allowInsecure") is True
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
        insecure = True
    if insecure:
        tls["insecure"] = True
    pin_text = plain.get("pinnedPeerCertSha256")
    if isinstance(pin_text, str):
        pins = [pin.strip() for pin in pin_text.split(",") if pin.strip()]
        if pins:
            tls["certificate_sha256"] = pins
    name_text = plain.get("verifyPeerCertByName")
    if isinstance(name_text, str):
        names = [name.strip() for name in name_text.split(",") if name.strip()]
        if names:
            tls["verify_names"] = names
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


def split_early_data(path):
    """Split Xray's `?ed=N` path suffix into the bare path and the budget."""
    base, query_sep, query = path.partition("?")
    if not query_sep:
        return path, 0
    length = None
    kept = []
    for pair in query.split("&"):
        raw = pair[3:] if pair.startswith("ed=") else ""
        if length is None and raw.isascii() and raw.isdigit():
            value = int(raw, 10)
            if value <= 0xFFFFFFFF:
                length = value
                continue
        kept.append(pair)
    if length is None:
        return path, 0
    if not kept:
        return base, length
    return f"{base}?{'&'.join(kept)}", length


def transport_block(stream):
    """Translate the Xray network into the `ours` transport block, refusing one it has no carrier for."""
    network = stream.get("network") or "tcp"
    if network in ("tcp", ""):
        return None
    if network == "ws":
        ws = stream.get("wsSettings") or {}
        path, early = split_early_data(ws.get("path") or "")
        block = {}
        if path:
            block["path"] = path
        headers = dict(ws.get("headers") or {})
        if ws.get("host") and not any(key.lower() == "host" for key in headers):
            headers["Host"] = ws["host"]
        if headers:
            block["headers"] = headers
        if early:
            block["max_early_data"] = early
            block["early_data_header_name"] = "Sec-WebSocket-Protocol"
        return {"ws": block}
    if network == "grpc":
        grpc = stream.get("grpcSettings") or {}
        return {"grpc": {"service_name": grpc.get("serviceName") or ""}}
    if network == "httpupgrade":
        upgrade = stream.get("httpupgradeSettings") or {}
        path, _ = split_early_data(upgrade.get("path") or "")
        block = {}
        if path:
            block["path"] = path
        if upgrade.get("host"):
            block["host"] = upgrade["host"]
        if upgrade.get("headers"):
            block["headers"] = upgrade["headers"]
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
                "hKeepAlivePeriod": "keep_alive_period",
                "hMaxRequestTimes": "max_request_times",
                "hMaxReusableSecs": "max_reusable",
            }
            for source, target in names.items():
                if source not in xmux:
                    continue
                value = xmux[source]
                if target in ("keep_alive_period", "max_reusable") and isinstance(value, int) and not isinstance(value, bool):
                    if value == 0:
                        continue
                    value = f"{value}s"
                mapped[target] = value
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


def selftest():
    """Check transport translation and early-data splitting without touching the runner."""
    ws = transport_block({
        "network": "ws",
        "wsSettings": {
            "path": "/tunnel?a=1&ed=2048&b=2",
            "host": "carrier.test",
        },
    })
    assert ws == {
        "ws": {
            "path": "/tunnel?a=1&b=2",
            "headers": {"Host": "carrier.test"},
            "max_early_data": 2048,
            "early_data_header_name": "Sec-WebSocket-Protocol",
        }
    }, ws
    plain = transport_block({"network": "ws", "wsSettings": {"path": "/tunnel"}})
    assert plain == {"ws": {"path": "/tunnel"}}, plain
    duplicate = transport_block({
        "network": "ws",
        "wsSettings": {"path": "/tunnel?ed=&ed=4"},
    })
    assert duplicate == {
        "ws": {
            "path": "/tunnel?ed=",
            "max_early_data": 4,
            "early_data_header_name": "Sec-WebSocket-Protocol",
        }
    }, duplicate
    upgrade = transport_block({
        "network": "httpupgrade",
        "httpupgradeSettings": {"path": "/tunnel?ed=2048", "host": "carrier.test"},
    })
    assert upgrade == {"httpupgrade": {"path": "/tunnel", "host": "carrier.test"}}, upgrade
    xhttp = transport_block({
        "network": "xhttp",
        "xhttpSettings": {
            "path": "/tunnel",
            "mode": "stream-one",
            "xmux": {
                "maxConnections": 2,
                "maxConcurrency": 4,
                "cMaxReuseTimes": 5,
                "hKeepAlivePeriod": 6,
                "hMaxRequestTimes": 7,
                "hMaxReusableSecs": 8,
            },
        },
    })
    assert xhttp == {
        "xhttp": {
            "path": "/tunnel",
            "mode": "stream-one",
            "xmux": {
                "max_connections": 2,
                "max_concurrency": 4,
                "max_reuse_times": 5,
                "keep_alive_period": "6s",
                "max_request_times": 7,
                "max_reusable": "8s",
            },
        }
    }, xhttp
    xhttp_zero = transport_block({
        "network": "xhttp",
        "xhttpSettings": {
            "path": "/tunnel",
            "xmux": {"maxConnections": 2, "hKeepAlivePeriod": 0, "hMaxReusableSecs": 0},
        },
    })
    assert xhttp_zero == {
        "xhttp": {"path": "/tunnel", "xmux": {"max_connections": 2}},
    }, xhttp_zero
    assert split_early_data("/p?ed=-1") == ("/p?ed=-1", 0)
    assert split_early_data("/interop-ws?ed=") == ("/interop-ws?ed=", 0)
    pinned = tls_block({
        "security": "tls",
        "tlsSettings": {
            "serverName": "carrier.test",
            "caCertFile": "/tmp/cert.pem",
            "pinnedPeerCertSha256": "aa, bb",
        },
    }, "127.0.0.1")
    assert pinned == {
        "sni": "carrier.test",
        "certificate_path": "/tmp/cert.pem",
        "certificate_sha256": ["aa", "bb"],
    }, pinned
    named = tls_block({
        "security": "tls",
        "tlsSettings": {
            "serverName": "carrier.test",
            "caCertFile": "/tmp/cert.pem",
            "allowInsecure": True,
            "verifyPeerCertByName": "one.test, two.test",
        },
    }, "127.0.0.1")
    assert named == {
        "sni": "carrier.test",
        "certificate_path": "/tmp/cert.pem",
        "insecure": True,
        "verify_names": ["one.test", "two.test"],
    }, named
    unpinned = tls_block({
        "security": "tls",
        "tlsSettings": {"serverName": "carrier.test", "caCertFile": "/tmp/cert.pem"},
    }, "127.0.0.1")
    assert unpinned == {
        "sni": "carrier.test",
        "certificate_path": "/tmp/cert.pem",
    }, unpinned
    print("run-ours: selftest ok")


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        selftest()
    else:
        main()
