#!/usr/bin/env python3
import ipaddress
import json
import os
import select
import shutil
import signal
import socket
import socketserver
import subprocess
import sys
import threading
import time

SINK = "10.8.0.1"
CLIENT = "10.8.0.2"
NETMASK = str(ipaddress.ip_network("10.8.0.0/24").netmask)


def fail(message):
    print(f"openvpn-matrix: {message}", file=sys.stderr, flush=True)
    raise SystemExit(1)


def run(args, **kwargs):
    subprocess.run(args, check=True, **kwargs)


def pki(directory):
    os.makedirs(directory, exist_ok=True)
    ca = os.path.join(directory, "ca.pem")
    server = os.path.join(directory, "server.pem")
    client = os.path.join(directory, "client.pem")
    if all(os.path.exists(path) for path in (ca, server, client)):
        return
    cnf = os.path.join(directory, "openssl.cnf")
    with open(cnf, "w") as file:
        file.write(
            """[req]
distinguished_name = dn
prompt = no
x509_extensions = v3_ca
[dn]
CN = ferrox openvpn matrix
[v3_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
[server]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:server.test
[client]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth
"""
        )
    ca_key = os.path.join(directory, "ca.key")
    server_key = os.path.join(directory, "server.key")
    client_key = os.path.join(directory, "client.key")
    for key in (ca_key, server_key, client_key):
        run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key])
    run(
        [
            "openssl", "req", "-new", "-x509", "-key", ca_key, "-out", ca,
            "-days", "2", "-sha256", "-config", cnf, "-extensions", "v3_ca",
        ]
    )
    for name, key, cert, ext in (
        ("server", server_key, server, "server"),
        ("client", client_key, client, "client"),
    ):
        csr = os.path.join(directory, f"{name}.csr")
        run(["openssl", "req", "-new", "-key", key, "-out", csr, "-subj", f"/CN={name}.test"])
        run(
            [
                "openssl", "x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key,
                "-CAcreateserial", "-days", "2", "-sha256", "-extfile", cnf,
                "-extensions", ext, "-out", cert,
            ]
        )
        os.unlink(csr)


def server_profile(config, profile):
    settings = config.get("openvpn_server") or {}
    directory = settings.get("pki") or os.environ.get("MATRIX_OPENVPN_PKI")
    port = settings.get("port") or os.environ.get("MATRIX_OPENVPN_PORT")
    if not directory or not port:
        fail("the server cell has no pki or port")
    pki(directory)
    with open(profile, "w") as file:
        file.write(
            f"""port {port}
proto tcp-server
dev tun
topology subnet
server 10.8.0.0 {NETMASK}
ifconfig-pool 10.8.0.2 10.8.0.10
push "route {SINK} 255.255.255.255"
keepalive 10 60
ca {directory}/ca.pem
cert {directory}/server.pem
key {directory}/server.key
dh none
tls-server
tls-version-min 1.2
cipher AES-256-GCM
data-ciphers AES-256-GCM
auth SHA256
remote-cert-tls client
verb 3
"""
        )


def client_profile(profile, port, directory):
    with open(profile, "w") as file:
        file.write(
            f"""client
dev tun
proto tcp-client
remote 127.0.0.1 {port}
nobind
persist-key
persist-tun
remote-cert-tls server
ca {directory}/ca.pem
cert {directory}/client.pem
key {directory}/client.key
cipher AES-256-GCM
data-ciphers AES-256-GCM
auth SHA256
verb 3
route-nopull
"""
        )


def binary(name):
    adapter = os.path.abspath(sys.argv[0])
    candidate = f"{adapter}-bin"
    if os.path.exists(candidate):
        return candidate
    env = os.environ.get(f"{name.upper()}_BIN")
    if env:
        return env
    found = shutil.which(name)
    if found:
        return found
    fail(f"cannot find the {name} binary beside {adapter}")


def privileged(command):
    if os.geteuid() == 0:
        return command
    if shutil.which("sudo"):
        return ["sudo", "-n", *command]
    return command


def server(config):
    profile = os.path.join(os.path.dirname(os.path.abspath(sys.argv[-1])), "server.ovpn")
    server_profile(config, profile)
    command = privileged([binary("openvpn"), "--config", profile])
    os.execvp(command[0], command)


def ipv4_addresses():
    try:
        out = subprocess.run(["ip", "-o", "-4", "addr", "show"], capture_output=True, text=True).stdout
    except FileNotFoundError:
        fail("iproute2 is missing")
    for line in out.splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        if fields[2] != "inet":
            continue
        address = fields[3].split("/")[0]
        if address == CLIENT and fields[1].startswith(("tun", "utun")):
            return fields[1]
    return None


def wait_tunnel(process):
    deadline = time.time() + 60
    while time.time() < deadline:
        if process.poll() is not None:
            fail(f"openvpn3 exited before the tunnel came up ({process.returncode})")
        route = subprocess.run(
            ["ip", "route", "get", SINK], capture_output=True, text=True
        )
        if route.returncode == 0 and "dev" in route.stdout:
            fields = route.stdout.split()
            if "via" not in fields:
                return
        device = ipv4_addresses()
        if device:
            subprocess.run(
                privileged(["ip", "route", "replace", f"{SINK}/32", "dev", device]),
                capture_output=True,
            )
            route = subprocess.run(
                ["ip", "route", "get", SINK], capture_output=True, text=True
            )
            if route.returncode == 0 and "dev" in route.stdout:
                return
        time.sleep(0.25)
    fail("openvpn3 did not install a route to the sink")


def read_exact(sock, length):
    data = b""
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise OSError("short read")
        data += chunk
    return data


def reply(sock, code, address=("0.0.0.0", 0)):
    host = socket.inet_aton(address[0])
    sock.sendall(b"\x05" + bytes([code]) + b"\x00\x01" + host + address[1].to_bytes(2, "big"))


class Socks(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            version, count = read_exact(self.request, 2)
            if version != 5:
                return
            methods = read_exact(self.request, count)
            if 0 not in methods:
                self.request.sendall(b"\x05\xff")
                return
            self.request.sendall(b"\x05\x00")
            version, command, _, atyp = read_exact(self.request, 4)
            if version != 5 or command != 1:
                reply(self.request, 7)
                return
            if atyp == 1:
                host = socket.inet_ntoa(read_exact(self.request, 4))
            elif atyp == 3:
                length = read_exact(self.request, 1)[0]
                host = read_exact(self.request, length).decode()
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, read_exact(self.request, 16))
            else:
                reply(self.request, 8)
                return
            port = int.from_bytes(read_exact(self.request, 2), "big")
            remote = socket.create_connection((host, port), timeout=30)
            remote.settimeout(None)
            reply(self.request, 0, remote.getsockname()[:2])
            self.relay(remote)
        except (OSError, ValueError):
            pass

    def relay(self, remote):
        sockets = (self.request, remote)
        try:
            while True:
                readable, _, _ = select.select(sockets, (), (), 60)
                if not readable:
                    return
                for source in readable:
                    data = source.recv(65536)
                    if not data:
                        return
                    (remote if source is self.request else self.request).sendall(data)
        finally:
            remote.close()


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def client(config, config_path):
    directory = os.environ.get("MATRIX_OPENVPN_PKI")
    port = os.environ.get("MATRIX_OPENVPN_PORT")
    if not directory or not port:
        fail("the client cell has no pki or server port")
    socks_port = None
    for inbound in config.get("inbounds", []):
        if inbound.get("protocol") == "socks" or inbound.get("type") == "socks":
            socks_port = inbound.get("port") or inbound.get("listen_port")
    if not socks_port:
        fail("the client config carries no injected SOCKS port")
    pki(directory)
    profile = os.path.join(os.path.dirname(os.path.abspath(config_path)), "client.ovpn")
    client_profile(profile, port, directory)
    process = subprocess.Popen(privileged([binary("openvpn3"), "-d", profile]))
    stopping = threading.Event()

    def stop(*_):
        stopping.set()
        if process.poll() is None:
            process.terminate()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        wait_tunnel(process)
        server = Server(("127.0.0.1", int(socks_port)), Socks)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        while process.poll() is None and not stopping.is_set():
            time.sleep(0.25)
        server.shutdown()
        server.server_close()
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def main():
    if len(sys.argv) < 3:
        fail("usage: run-openvpn.py run -config <json> | pki <dir>")
    command = sys.argv[1]
    if command == "pki":
        pki(sys.argv[2])
        return
    config_path = sys.argv[-1]
    with open(config_path) as file:
        config = json.load(file)
    if "openvpn_server" in config:
        server(config)
    else:
        client(config, config_path)


if __name__ == "__main__":
    main()
