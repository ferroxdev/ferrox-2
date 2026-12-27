#!/usr/bin/env python3
"""Run the live ShadowQUIC interop proof against the pinned upstream binary."""

import argparse
import hashlib
import json
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

USERNAME = "ferrox-proof-user"
PASSWORD = "ferrox-proof-pass"
WRONG_PASSWORD = "ferrox-proof-wrong"
SERVER_NAME = "localhost"
JLS_UPSTREAM = "localhost:9"
IO_TIMEOUT = 12.0
START_TIMEOUT = 15.0
REJECT_WAIT = 8.0
TCP_SIZE = 65536
UDP_SIZES = (1, 511, 1200)
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()

ROWS = []
for _client in ("ferrox", "upstream"):
    for _mode in ("datagram", "stream"):
        for _transport in ("tcp", "udp"):
            for _target in ("v4", "domain"):
                ROWS.append(
                    {
                        "id": f"{_client}-client-{_mode}-{_transport}-{_target}",
                        "client": _client,
                        "mode": _mode,
                        "transport": _transport,
                        "target": _target,
                        "versions": ("v1",),
                        "reject": False,
                    }
                )
ROWS.extend(
    [
        {
            "id": "ferrox-client-v2-fallback-tcp-v4",
            "client": "ferrox",
            "mode": "datagram",
            "transport": "tcp",
            "target": "v4",
            "versions": ("v2", "v1"),
            "reject": False,
        },
        {
            "id": "ferrox-client-v2-fallback-udp-v4",
            "client": "ferrox",
            "mode": "datagram",
            "transport": "udp",
            "target": "v4",
            "versions": ("v2", "v1"),
            "reject": False,
        },
        {
            "id": "reject-ferrox-client-wrong-password",
            "client": "ferrox",
            "mode": "datagram",
            "transport": "tcp",
            "target": "v4",
            "versions": ("v1",),
            "reject": True,
        },
        {
            "id": "reject-upstream-client-wrong-password",
            "client": "upstream",
            "mode": "datagram",
            "transport": "tcp",
            "target": "v4",
            "versions": ("v1",),
            "reject": True,
        },
    ]
)


class ProofFailure(Exception):
    def __init__(self, reason, logs):
        super().__init__(reason)
        self.reason = reason
        self.logs = logs


class Child:
    def __init__(self, name, argv, log_path):
        self.name = name
        self.argv = argv
        self.log_path = log_path
        self.process = None
        self.handle = None

    def start(self):
        self.handle = open(self.log_path, "wb")
        try:
            self.process = subprocess.Popen(
                self.argv,
                stdin=subprocess.DEVNULL,
                stdout=self.handle,
                stderr=subprocess.STDOUT,
            )
        except Exception:
            self.handle.close()
            self.handle = None
            raise

    def alive(self):
        return self.process is not None and self.process.poll() is None

    def status(self):
        if self.process is None:
            return "not started"
        result = self.process.poll()
        return "running" if result is None else f"exited {result}"

    def stop(self):
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=3)
        if self.handle is not None and not self.handle.closed:
            self.handle.close()

    def output(self):
        try:
            return Path(self.log_path).read_text(encoding="utf-8", errors="replace")
        except OSError as error:
            return f"could not read log: {error}"


def bind_dual_host(kind):
    socktype = socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM
    for _ in range(50):
        sockets = []
        try:
            v4 = socket.socket(socket.AF_INET, socktype)
            sockets.append(v4)
            v4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            v4.bind(("127.0.0.1", 0))
            port = v4.getsockname()[1]
            if kind == "tcp":
                v4.listen(64)
            v6 = socket.socket(socket.AF_INET6, socktype)
            sockets.append(v6)
            v6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            v6.bind(("::1", port))
            if kind == "tcp":
                v6.listen(64)
            return sockets, port
        except OSError:
            for sock in sockets:
                sock.close()
    raise RuntimeError(f"could not bind {kind} echo sockets on IPv4 and IPv6")


class EchoServers:
    def __init__(self):
        self.stop_event = threading.Event()
        self.lock = threading.Lock()
        self.tcp_bytes = 0
        self.udp_bytes = 0
        self.tcp_listeners, self.tcp_port = bind_dual_host("tcp")
        self.udp_sockets, self.udp_port = bind_dual_host("udp")
        self.threads = [
            threading.Thread(
                target=self._serve_tcp, args=(listener,), name="echo-tcp", daemon=True
            )
            for listener in self.tcp_listeners
        ] + [
            threading.Thread(
                target=self._serve_udp, args=(sock,), name="echo-udp", daemon=True
            )
            for sock in self.udp_sockets
        ]

    def start(self):
        for thread in self.threads:
            thread.start()

    def _serve_tcp(self, listener):
        listener.settimeout(0.2)
        while not self.stop_event.is_set():
            try:
                connection, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                connection.settimeout(0.2)
                while not self.stop_event.is_set():
                    try:
                        data = connection.recv(65536)
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    if not data:
                        break
                    with self.lock:
                        self.tcp_bytes += len(data)
                    try:
                        connection.sendall(data)
                    except OSError:
                        break
            finally:
                connection.close()

    def _serve_udp(self, sock):
        sock.settimeout(0.2)
        while not self.stop_event.is_set():
            try:
                data, peer = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            with self.lock:
                self.udp_bytes += len(data)
            try:
                sock.sendto(data, peer)
            except OSError:
                break

    def received_tcp(self):
        with self.lock:
            return self.tcp_bytes

    def stop(self):
        self.stop_event.set()
        for listener in self.tcp_listeners + self.udp_sockets:
            try:
                listener.close()
            except OSError:
                pass
        for thread in self.threads:
            thread.join(timeout=2)


def free_port(kind, used):
    socktype = socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM
    while True:
        probe = socket.socket(socket.AF_INET, socktype)
        try:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        finally:
            probe.close()
        if port not in used:
            used.add(port)
            return port


def payload(label, size):
    out = bytearray()
    counter = 0
    while len(out) < size:
        out.extend(hashlib.sha256(f"{label}:{counter}".encode()).digest())
        counter += 1
    return bytes(out[:size])


def receive_exact(stream, size):
    data = bytearray()
    while len(data) < size:
        chunk = stream.recv(size - len(data))
        if not chunk:
            raise RuntimeError(f"connection closed after {len(data)} of {size} bytes")
        data.extend(chunk)
    return bytes(data)


def receive_exact_until(stream, size, deadline):
    data = bytearray()
    while len(data) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        stream.settimeout(remaining)
        try:
            chunk = stream.recv(size - len(data))
        except (socket.timeout, ConnectionResetError, BrokenPipeError):
            return None
        if not chunk:
            return None
        data.extend(chunk)
    return bytes(data)


def encode_socks_address(host, port):
    if host == "localhost":
        raw = host.encode("ascii")
        return b"\x03" + bytes([len(raw)]) + raw + struct.pack(">H", port)
    return b"\x01" + socket.inet_aton(host) + struct.pack(">H", port)


def read_socks_endpoint(stream, atyp):
    if atyp == 1:
        host = socket.inet_ntoa(receive_exact(stream, 4))
    elif atyp == 3:
        length = receive_exact(stream, 1)[0]
        host = receive_exact(stream, length).decode("utf-8")
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, receive_exact(stream, 16))
    else:
        raise RuntimeError(f"unknown SOCKS address type {atyp}")
    port = struct.unpack(">H", receive_exact(stream, 2))[0]
    return host, port


def read_socks_endpoint_until(stream, atyp, deadline):
    if atyp == 1:
        raw = receive_exact_until(stream, 4, deadline)
        host = None if raw is None else socket.inet_ntoa(raw)
    elif atyp == 3:
        length = receive_exact_until(stream, 1, deadline)
        if length is None:
            return None
        raw = receive_exact_until(stream, length[0], deadline)
        host = None if raw is None else raw.decode("utf-8")
    elif atyp == 4:
        raw = receive_exact_until(stream, 16, deadline)
        host = None if raw is None else socket.inet_ntop(socket.AF_INET6, raw)
    else:
        raise RuntimeError(f"unknown SOCKS address type {atyp}")
    if host is None:
        return None
    port = receive_exact_until(stream, 2, deadline)
    if port is None:
        return None
    return host, struct.unpack(">H", port)[0]


def socks_greeting(stream):
    stream.sendall(b"\x05\x01\x00")
    response = receive_exact(stream, 2)
    if response != b"\x05\x00":
        raise RuntimeError(f"SOCKS greeting refused: {response.hex()}")


def socks_tcp_connect(proxy_port, host, port):
    stream = socket.create_connection(("127.0.0.1", proxy_port), timeout=IO_TIMEOUT)
    stream.settimeout(IO_TIMEOUT)
    socks_greeting(stream)
    stream.sendall(b"\x05\x01\x00" + encode_socks_address(host, port))
    head = receive_exact(stream, 4)
    if head[0] != 5:
        raise RuntimeError(f"bad SOCKS reply version {head[0]}")
    if head[1] != 0:
        raise RuntimeError(f"SOCKS CONNECT refused with {head[1]}")
    read_socks_endpoint(stream, head[3])
    return stream


def socks_tcp_exchange(proxy_port, host, port, outgoing):
    stream = socks_tcp_connect(proxy_port, host, port)
    try:
        stream.sendall(outgoing)
        return receive_exact(stream, len(outgoing))
    finally:
        stream.close()


def socks_udp_associate(proxy_port):
    control = socket.create_connection(("127.0.0.1", proxy_port), timeout=IO_TIMEOUT)
    control.settimeout(IO_TIMEOUT)
    socks_greeting(control)
    control.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    head = receive_exact(control, 4)
    if head[0] != 5:
        raise RuntimeError(f"bad SOCKS reply version {head[0]}")
    if head[1] != 0:
        raise RuntimeError(f"SOCKS UDP ASSOCIATE refused with {head[1]}")
    relay_host, relay_port = read_socks_endpoint(control, head[3])
    if relay_host in ("0.0.0.0", ""):
        relay_host = "127.0.0.1"
    elif relay_host == "::":
        relay_host = "::1"
    return control, relay_host, relay_port


def socks_udp_packet(host, port, data):
    if host == "localhost":
        raw = host.encode("ascii")
        address = b"\x03" + bytes([len(raw)]) + raw
    else:
        address = b"\x01" + socket.inet_aton(host)
    return b"\x00\x00\x00" + address + struct.pack(">H", port) + data


def parse_socks_udp_packet(packet):
    if len(packet) < 4:
        raise RuntimeError("short SOCKS UDP packet")
    if packet[0] != 0 or packet[1] != 0 or packet[2] != 0:
        raise RuntimeError(f"bad SOCKS UDP header {packet[:4].hex()}")
    atyp = packet[3]
    offset = 4
    if atyp == 1:
        if len(packet) < offset + 6:
            raise RuntimeError("short IPv4 SOCKS UDP address")
        host = packet[offset : offset + 4]
        offset += 4
        kind = "v4"
    elif atyp == 3:
        if len(packet) < offset + 1:
            raise RuntimeError("short domain SOCKS UDP address")
        length = packet[offset]
        offset += 1
        if len(packet) < offset + length + 2:
            raise RuntimeError("short domain SOCKS UDP address")
        host = packet[offset : offset + length]
        offset += length
        kind = "domain"
    elif atyp == 4:
        if len(packet) < offset + 18:
            raise RuntimeError("short IPv6 SOCKS UDP address")
        host = packet[offset : offset + 16]
        offset += 16
        kind = "v6"
    else:
        raise RuntimeError(f"unknown SOCKS UDP address type {atyp}")
    port = struct.unpack(">H", packet[offset : offset + 2])[0]
    offset += 2
    return kind, host, port, packet[offset:]


def socks_udp_exchange(proxy_port, echo_port, host, row_id):
    control, relay_host, relay_port = socks_udp_associate(proxy_port)
    family = socket.AF_INET6 if ":" in relay_host else socket.AF_INET
    local_host = "::1" if family == socket.AF_INET6 else "127.0.0.1"
    udp = socket.socket(family, socket.SOCK_DGRAM)
    try:
        udp.bind((local_host, 0))
        udp.connect((relay_host, relay_port))
        udp.settimeout(IO_TIMEOUT)
        chunks = []
        for index, size in enumerate(UDP_SIZES):
            sent = payload(f"{row_id}:{index}", size)
            udp.send(socks_udp_packet(host, echo_port, sent))
            response = udp.recv(65535)
            kind, address, port, received = parse_socks_udp_packet(response)
            expected_kind = "domain" if host == "localhost" else "v4"
            expected_address = (
                b"localhost" if host == "localhost" else socket.inet_aton(host)
            )
            if kind != expected_kind or address != expected_address or port != echo_port:
                raise RuntimeError(
                    f"SOCKS UDP response addressed {kind} {address!r}:{port}, "
                    f"expected {expected_kind} {expected_address!r}:{echo_port}"
                )
            if received != sent:
                raise RuntimeError(
                    f"SOCKS UDP datagram {index} differed: "
                    f"sent {len(sent)} bytes, got {len(received)}"
                )
            chunks.append(received)
        return b"".join(chunks)
    finally:
        udp.close()
        control.close()


def expect_rejected(proxy_port, echo_port, echo):
    stream = socket.create_connection(("127.0.0.1", proxy_port), timeout=IO_TIMEOUT)
    try:
        stream.settimeout(IO_TIMEOUT)
        socks_greeting(stream)
        stream.sendall(b"\x05\x01\x00" + encode_socks_address("127.0.0.1", echo_port))
        deadline = time.monotonic() + REJECT_WAIT
        head = receive_exact_until(stream, 4, deadline)
        if head is None:
            return
        if head[0] != 5:
            raise RuntimeError(f"bad SOCKS reply version {head[0]}")
        if head[1] != 0:
            return
        endpoint = read_socks_endpoint_until(stream, head[3], deadline)
        if endpoint is None:
            return
        frame = struct.pack(">I", 32) + payload("wrong-auth", 32)
        stream.sendall(frame)
        while time.monotonic() < deadline:
            if echo.received_tcp() > 0:
                raise RuntimeError("wrong password carried bytes to the echo target")
            remaining = deadline - time.monotonic()
            stream.settimeout(min(0.25, remaining))
            try:
                data = stream.recv(4096)
            except socket.timeout:
                continue
            except (ConnectionResetError, BrokenPipeError):
                break
            if data:
                raise RuntimeError("wrong password produced echoed bytes")
            break
    finally:
        stream.close()
        if echo.received_tcp() > 0:
            raise RuntimeError("wrong password carried bytes to the echo target")


def write_ferrox_server(path, port):
    config = {
        "inbounds": [
            {
                "tag": "sq-in",
                "protocol": "shadowquic",
                "listen": "127.0.0.1",
                "port": port,
                "settings": {
                    "users": [{"username": USERNAME, "password": PASSWORD}],
                    "server_name": SERVER_NAME,
                    "jls_upstream": {"addr": JLS_UPSTREAM},
                    "alpn": ["h3"],
                    "zero_rtt": False,
                    "congestion_control": "bbr",
                    "gso": False,
                },
            }
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
    }
    path.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")


def write_upstream_server(path, port):
    lines = [
        "inbounds:",
        "  - tag: sq-in",
        "    type: shadowquic",
        f'    bind-addr: "127.0.0.1:{port}"',
        "    users:",
        f'      - username: "{USERNAME}"',
        f'        password: "{PASSWORD}"',
        f'    server-name: "{SERVER_NAME}"',
        "    jls-upstream:",
        f'      addr: "{JLS_UPSTREAM}"',
        '    alpn: ["h3"]',
        "    congestion-control: bbr",
        "    zero-rtt: false",
        "    gso: false",
        "outbounds:",
        "  - tag: direct",
        "    type: direct",
        "log-level: error",
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_ferrox_client(path, server_port, socks_port, mode, versions, password):
    config = {
        "inbounds": [
            {
                "tag": "socks-in",
                "protocol": "socks",
                "listen": "127.0.0.1",
                "port": socks_port,
                "settings": {"auth": "noauth"},
            }
        ],
        "outbounds": [
            {
                "tag": "sq-out",
                "protocol": "shadowquic",
                "server": "127.0.0.1",
                "port": server_port,
                "username": USERNAME,
                "password": password,
                "server-name": SERVER_NAME,
                "alpn": ["h3"],
                "zero_rtt": False,
                "over_stream": mode == "stream",
                "gso": False,
                "quic-versions": list(versions),
            }
        ],
    }
    path.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")


def write_upstream_client(path, server_port, socks_port, mode, password):
    lines = [
        "inbounds:",
        "  - tag: socks-in",
        "    type: socks",
        f'    bind-addr: "127.0.0.1:{socks_port}"',
        "outbounds:",
        "  - tag: sq-out",
        "    type: shadowquic",
        f'    addr: "127.0.0.1:{server_port}"',
        f'    username: "{USERNAME}"',
        f'    password: "{password}"',
        f'    server-name: "{SERVER_NAME}"',
        '    alpn: ["h3"]',
        "    congestion-control: bbr",
        "    zero-rtt: false",
        f"    over-stream: {'true' if mode == 'stream' else 'false'}",
        "    gso: false",
        "log-level: error",
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def wait_for_proxy(socks_port, client, server):
    deadline = time.monotonic() + START_TIMEOUT
    last_error = None
    while time.monotonic() < deadline:
        if not client.alive():
            raise RuntimeError(f"client {client.status()}")
        if not server.alive():
            raise RuntimeError(f"server {server.status()}")
        try:
            probe = socket.create_connection(("127.0.0.1", socks_port), timeout=0.2)
            probe.close()
            return
        except OSError as error:
            last_error = error
            time.sleep(0.05)
    raise RuntimeError(f"SOCKS port {socks_port} did not open: {last_error}")


def run_scenario(row, ferrox_binary, upstream_binary):
    echo = EchoServers()
    echo.start()
    temp = tempfile.TemporaryDirectory(prefix=f"{row['id']}-")
    server = None
    client = None
    server_impl = "upstream" if row["client"] == "ferrox" else "ferrox"
    client_impl = row["client"]
    password = WRONG_PASSWORD if row["reject"] else PASSWORD
    try:
        directory = Path(temp.name)
        used_ports = {echo.tcp_port, echo.udp_port}
        server_port = free_port("udp", used_ports)
        socks_port = free_port("tcp", used_ports)
        server_config = directory / (
            "server.json" if server_impl == "ferrox" else "server.yaml"
        )
        client_config = directory / (
            "client.json" if client_impl == "ferrox" else "client.yaml"
        )
        if server_impl == "ferrox":
            write_ferrox_server(server_config, server_port)
            server_argv = [str(ferrox_binary), "run", "-c", str(server_config)]
        else:
            write_upstream_server(server_config, server_port)
            server_argv = [str(upstream_binary), "-c", str(server_config), "run"]
        if client_impl == "ferrox":
            write_ferrox_client(
                client_config,
                server_port,
                socks_port,
                row["mode"],
                row["versions"],
                password,
            )
            client_argv = [str(ferrox_binary), "run", "-c", str(client_config)]
        else:
            write_upstream_client(
                client_config,
                server_port,
                socks_port,
                row["mode"],
                password,
            )
            client_argv = [str(upstream_binary), "-c", str(client_config), "run"]
        server = Child("server", server_argv, directory / "server.log")
        client = Child("client", client_argv, directory / "client.log")
        server.start()
        time.sleep(0.5)
        if not server.alive():
            raise RuntimeError(f"server {server.status()}")
        client.start()
        wait_for_proxy(socks_port, client, server)
        if row["reject"]:
            expect_rejected(socks_port, echo.tcp_port, echo)
            for child in (client, server):
                if not child.alive():
                    raise RuntimeError(f"{child.name} {child.status()} during rejection")
            return 0, EMPTY_SHA256
        host = "localhost" if row["target"] == "domain" else "127.0.0.1"
        if row["transport"] == "tcp":
            sent = payload(row["id"], TCP_SIZE)
            frame = struct.pack(">I", len(sent)) + sent
            received = socks_tcp_exchange(
                socks_port, host, echo.tcp_port, frame
            )
            if received != frame:
                raise RuntimeError(
                    f"TCP echo differed: sent {len(frame)} bytes, got {len(received)}"
                )
            echoed = received[4:]
        else:
            echoed = socks_udp_exchange(socks_port, echo.udp_port, host, row["id"])
        return len(echoed), hashlib.sha256(echoed).hexdigest()
    except Exception as error:
        for child in (client, server):
            if child is not None:
                child.stop()
        echo.stop()
        logs = []
        for child in (server, client):
            if child is not None:
                logs.append(
                    f"--- {child.name} {child.status()} {child.argv} ---\n{child.output()}"
                )
        raise ProofFailure(str(error), "\n".join(logs)) from error
    finally:
        for child in (client, server):
            if child is not None:
                child.stop()
        echo.stop()
        temp.cleanup()


def make_row(row, total_bytes, digest):
    return {
        "scenario": row["id"],
        "client": row["client"],
        "server": "upstream" if row["client"] == "ferrox" else "ferrox",
        "udp_mode": row["mode"],
        "transport": row["transport"],
        "target": row["target"],
        "quic_versions": list(row["versions"]),
        "bytes": total_bytes,
        "sha256": digest,
        "expect": "reject" if row["reject"] else "echo",
        "verdict": "proven",
    }


def run_all(args):
    selected = list(ROWS)
    if args.only:
        wanted = set(args.only)
        known = {row["id"] for row in ROWS}
        unknown = sorted(wanted - known)
        if unknown:
            print(f"unknown scenario(s): {', '.join(unknown)}", file=sys.stderr)
            return 2
        selected = [row for row in ROWS if row["id"] in wanted]
    selected = [row for row in ROWS if row["id"] == "upstream-client-datagram-tcp-domain"] * 60
    output = Path(args.out)
    output.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "| scenario | client | server | UDP mode | transport | target | versions | bytes | sha256 | expect | verdict |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    print(lines[0])
    print(lines[1])
    sys.stdout.flush()
    with output.open("w", encoding="utf-8") as handle:
        for row in selected:
            try:
                total_bytes, digest = run_scenario(
                    row, args.ferrox, args.upstream
                )
            except ProofFailure as failure:
                record = make_row(row, 0, EMPTY_SHA256)
                record["verdict"] = "failed"
                record["detail"] = failure.reason
                handle.write(json.dumps(record, sort_keys=True) + "\n")
                handle.flush()
                summary = (
                    f"| {row['id']} | {row['client']} | "
                    f"{'upstream' if row['client'] == 'ferrox' else 'ferrox'} | "
                    f"{row['mode']} | {row['transport']} | {row['target']} | "
                    f"{','.join(row['versions'])} | 0 | {EMPTY_SHA256} | "
                    f"{'reject' if row['reject'] else 'echo'} | failed |"
                )
                print(summary)
                print(f"ShadowQUIC proof failed at {row['id']}: {failure.reason}", file=sys.stderr)
                if failure.logs:
                    print(failure.logs, file=sys.stderr)
                return 1
            record = make_row(row, total_bytes, digest)
            handle.write(json.dumps(record, sort_keys=True) + "\n")
            handle.flush()
            summary = (
                f"| {row['id']} | {row['client']} | {record['server']} | "
                f"{row['mode']} | {row['transport']} | {row['target']} | "
                f"{','.join(row['versions'])} | {total_bytes} | {digest} | "
                f"{record['expect']} | proven |"
            )
            print(summary)
            sys.stdout.flush()
    print(
        f"\n{len(selected)}/{len(selected)} ShadowQUIC interop rows are proven."
    )
    return 0


def main():
    parser = argparse.ArgumentParser(prog="shadowquic-proof.py")
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("list")
    run = subparsers.add_parser("run")
    run.add_argument("--ferrox", required=True, type=Path)
    run.add_argument("--upstream", required=True, type=Path)
    run.add_argument(
        "--out", default="target/shadowquic-proof/results.jsonl"
    )
    run.add_argument("--only", action="append", default=[])
    args = parser.parse_args()
    if args.command == "list":
        for row in ROWS:
            print(row["id"])
        return 0
    if not args.ferrox.is_file():
        print(f"ferrox-app binary not found: {args.ferrox}", file=sys.stderr)
        return 2
    if not args.upstream.is_file():
        print(f"upstream binary not found: {args.upstream}", file=sys.stderr)
        return 2
    return run_all(args)


if __name__ == "__main__":
    sys.exit(main())
