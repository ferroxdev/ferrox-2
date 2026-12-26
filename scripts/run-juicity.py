#!/usr/bin/env python3
"""Translate the matrix's Xray-dialect Juicity config into the pinned Go reference."""

import base64
import json
import os
import pathlib
import signal
import socket
import subprocess
import sys
import threading
import time


def fail(message):
    """Report an adapter error and exit 2."""
    print(f"juicity adapter: {message}", file=sys.stderr)
    raise SystemExit(2)


def binary(name):
    """Locate the sibling reference binary."""
    path = pathlib.Path(__file__).resolve().with_name(name)
    for candidate in (path, path.with_suffix(".exe"), pathlib.Path(f"{path}.exe")):
        if candidate.is_file():
            return str(candidate)
    fail(f"missing {name} beside {path.name}")


def config_path(argv):
    """Return the matrix config path named on the reference command line."""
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
    """Format a listen host and port."""
    if not port:
        fail("config has no listen port")
    host = listen or "127.0.0.1"
    if ":" in str(host) and not str(host).startswith("["):
        host = f"[{host}]"
    return f"{host}:{port}"


def server_users(settings):
    """Read the user map from a Juicity inbound."""
    raw = first(settings, "users", "clients")
    if isinstance(raw, dict):
        return {str(key): str(value) for key, value in raw.items()}
    if isinstance(raw, list):
        users = {}
        for user in raw:
            uuid = first(user, "uuid", "id")
            password = first(user, "password", "pass")
            if uuid and password:
                users[str(uuid)] = str(password)
        if users:
            return users
    uuid = first(settings, "uuid", "id")
    password = first(settings, "password", "pass")
    if uuid and password:
        return {str(uuid): str(password)}
    fail("server has no users")


def client_pin(pin):
    """Translate a hex certificate-chain pin into the base64url form the Go client decodes."""
    text = str(pin)
    if len(text) == 64 and all(char in "0123456789abcdefABCDEF" for char in text):
        return base64.urlsafe_b64encode(bytes.fromhex(text)).decode("ascii")
    return text


def write_config(path, document):
    """Write a reference config with owner-only permissions."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(descriptor, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        json.dump(document, handle, separators=(",", ":"))
        handle.write("\n")
    return path


def wait_udp_bound(host, port, child):
    """Wait until the Go server owns its UDP listen address."""
    host = str(host).strip("[]")
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and child.poll() is None:
        probe = socket.socket(family, socket.SOCK_DGRAM)
        try:
            probe.bind((host, int(port)))
        except OSError:
            return True
        finally:
            probe.close()
        time.sleep(0.05)
    return False


def ready_listener(port):
    """Bind the harness readiness port and accept-and-close connections."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", int(port)))
    listener.listen(16)

    def serve():
        while True:
            try:
                connection, _ = listener.accept()
            except OSError:
                return
            connection.close()

    threading.Thread(target=serve, daemon=True).start()
    return listener


def run_server(doc, path):
    """Translate a Juicity inbound and supervise the Go server."""
    inbound = next(
        (item for item in doc.get("inbounds", []) if item.get("protocol") == "juicity"),
        None,
    )
    if inbound is None:
        fail("server config has no Juicity inbound")
    settings = inbound.get("settings") or {}
    stream = inbound.get("streamSettings") or {}
    tls = stream.get("tlsSettings") or {}
    certificates = tls.get("certificates") or []
    certificate = first(settings, "certificate")
    private_key = first(settings, "private_key")
    if (not certificate or not private_key) and certificates:
        certificate = first(certificates[0], "certificateFile", "certificate")
        private_key = first(certificates[0], "keyFile", "key")
    if not certificate or not private_key:
        fail("server config has no certificate or private key")
    listen_host = first(inbound, "listen", "host") or "127.0.0.1"
    listen_port = first(inbound, "port", "listen_port")
    translated = {
        "listen": host_port(listen_host, listen_port),
        "users": server_users(settings),
        "certificate": certificate,
        "private_key": private_key,
        "congestion_control": first(settings, "congestion_control", "congestionControl")
        or "bbr",
        "log_level": "error",
    }
    config = write_config(path.with_name("juicity-server.json"), translated)
    ready = next(
        (
            item
            for item in doc.get("inbounds", [])
            if item is not inbound
            and (item.get("tag") == "matrix-ready" or item.get("protocol") == "socks")
        ),
        None,
    )
    child = subprocess.Popen([binary("juicity-server-bin"), "run", "-c", str(config)])

    def stop(_signum, _frame):
        if child.poll() is None:
            child.terminate()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    if not wait_udp_bound(listen_host, listen_port, child) and child.poll() is None:
        child.terminate()
        fail("server did not bind its UDP listener")
    listener = None
    if ready is not None and child.poll() is None:
        try:
            listener = ready_listener(first(ready, "port", "listen_port"))
        except OSError as error:
            child.terminate()
            fail(f"cannot bind the ready listener: {error}")
    status = child.wait()
    if listener is not None:
        listener.close()
    return status if status >= 0 else 128 - status


def run_client(doc, path):
    """Translate the outbound and exec the Go client."""
    outbound = next(
        (item for item in doc.get("outbounds", []) if item.get("protocol") == "juicity"),
        None,
    )
    if outbound is None:
        fail("client config has no Juicity outbound")
    settings = outbound.get("settings") or {}
    servers = settings.get("servers") or []
    server = servers[0] if servers else settings
    address = first(server, "address", "server")
    port = first(server, "port", "server_port")
    if not address or not port:
        fail("client outbound has no server address and port")
    uuid = first(server, "uuid", "id")
    password = first(server, "password", "pass")
    if not uuid or not password:
        fail("client outbound has no uuid and password")
    tls = (outbound.get("streamSettings") or {}).get("tlsSettings") or {}
    pin = first(
        server,
        "pinned_certchain_sha256",
        "pinnedCertChainSha256",
    ) or first(
        settings,
        "pinned_certchain_sha256",
        "pinnedCertChainSha256",
    ) or first(
        outbound,
        "pinned_certchain_sha256",
        "pinnedCertChainSha256",
    )
    sni = first(server, "sni", "server_name", "serverName") or first(
        tls, "serverName", "sni"
    ) or str(address)
    listen = next(
        (
            item
            for item in doc.get("inbounds", [])
            if item.get("protocol") in ("socks", "mixed")
            or item.get("type") in ("socks", "mixed")
        ),
        None,
    )
    if listen is None:
        fail("client config has no socks inbound")
    translated = {
        "listen": host_port(
            first(listen, "listen", "host"), first(listen, "port", "listen_port")
        ),
        "server": host_port(address, port),
        "uuid": uuid,
        "password": password,
        "sni": sni,
        "allow_insecure": bool(
            first(server, "allow_insecure", "insecure", "allowInsecure")
            or first(tls, "allowInsecure", "allow_insecure", "insecure")
        ),
        "congestion_control": first(server, "congestion_control", "congestionControl")
        or "bbr",
        "log_level": "error",
    }
    if pin:
        translated["pinned_certchain_sha256"] = client_pin(pin)
    config = write_config(path.with_name("juicity-client.json"), translated)
    os.execv(
        binary("juicity-client-bin"),
        [binary("juicity-client-bin"), "run", "-c", str(config)],
    )


def main():
    """Dispatch the reference as a matrix client or server."""
    path = config_path(sys.argv)
    try:
        doc = json.loads(path.read_text())
    except (OSError, ValueError) as error:
        fail(f"cannot read {path}: {error}")
    if any(item.get("protocol") == "juicity" for item in doc.get("inbounds", [])):
        raise SystemExit(run_server(doc, path))
    run_client(doc, path)


if __name__ == "__main__":
    main()
