#!/usr/bin/env python3
import array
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
import tempfile
import threading
import time

SINK = os.environ.get("MATRIX_OPENVPN_SINK", "10.8.0.3")
CLIENT = "10.8.0.2"
NETMASK = str(ipaddress.ip_network("10.8.0.0/24").netmask)


def fail(message):
    print(f"openvpn-matrix: {message}", file=sys.stderr, flush=True)
    raise SystemExit(1)


def run(args, **kwargs):
    subprocess.run(args, check=True, **kwargs)


def corevpn():
    return os.path.basename(os.path.abspath(sys.argv[0])) == "corevpn"


def engine_name():
    if corevpn():
        return "corevpn"
    if os.path.basename(os.path.abspath(sys.argv[0])) == "openvpn3":
        return "openvpn3"
    return "openvpn"


def pki(directory):
    os.makedirs(directory, exist_ok=True)
    scheme = os.path.join(directory, "pki.scheme")
    ca = os.path.join(directory, "ca.pem")
    server = os.path.join(directory, "server.pem")
    client = os.path.join(directory, "client.pem")
    ca_key = os.path.join(directory, "ca.key")
    server_key = os.path.join(directory, "server.key")
    client_key = os.path.join(directory, "client.key")
    serial = os.path.join(directory, "ca.srl")
    if all(os.path.exists(path) for path in (ca, server, client, ca_key, server_key, client_key)) \
        and os.path.exists(scheme):
        with open(scheme) as file:
            if file.read().strip() == "ed25519":
                return
    cnf = os.path.join(directory, "openssl.cnf")
    for path in (scheme, ca, server, client, ca_key, server_key, client_key, serial, cnf):
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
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
    for key in (ca_key, server_key, client_key):
        run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", key])
    run(
        [
            "openssl", "req", "-new", "-x509", "-key", ca_key, "-out", ca,
            "-days", "2", "-config", cnf, "-extensions", "v3_ca",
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
                "-CAcreateserial", "-CAserial", serial, "-days", "2", "-extfile", cnf,
                "-extensions", ext, "-out", cert,
            ]
        )
        os.unlink(csr)
    with open(scheme, "w") as file:
        file.write("ed25519\n")


def control_wrap(settings):
    tls = settings.get("tls")
    if not isinstance(tls, dict):
        return None
    wrap = tls.get("control_wrap", tls.get("controlWrap"))
    if not isinstance(wrap, dict):
        return None
    if not (
        wrap.get("type")
        or wrap.get("key")
        or wrap.get("key_path")
        or wrap.get("keyPath")
    ):
        return None
    return wrap


def control_wrap_key(wrap, directory):
    inline = wrap.get("key")
    if isinstance(inline, str):
        inline = [inline]
    if isinstance(inline, list) and inline:
        if len(inline) == 1 and len(str(inline[0])) == 256:
            hex_key = str(inline[0]).encode().hex()
            lines = [hex_key[index:index + 32] for index in range(0, len(hex_key), 32)]
            content = (
                "-----BEGIN OpenVPN Static key V1-----\n"
                + "\n".join(lines)
                + "\n-----END OpenVPN Static key V1-----"
            )
        else:
            content = "\n".join(str(part) for part in inline)
        path = os.path.join(directory, "ta.key")
        with open(path, "w") as file:
            file.write(content)
        return path, content
    path = wrap.get("key_path", wrap.get("keyPath"))
    if not isinstance(path, str) or not path:
        fail("control_wrap needs `key` or `key_path`")
    with open(path) as file:
        return path, file.read()


def control_wrap_direction(wrap, role=None):
    direction = wrap.get("direction", "")
    if direction not in ("", "server", "client"):
        fail(f"unsupported control_wrap direction `{direction}`")
    if role is not None and direction not in ("", role):
        fail(f"CoreVPN {role} control_wrap cannot use direction `{direction}`")
    return direction


def openvpn_wrap_lines(wrap, directory):
    if not wrap:
        return ""
    path, _ = control_wrap_key(wrap, directory)
    kind = wrap.get("type", "")
    direction = control_wrap_direction(wrap)
    if kind == "tls_auth":
        number = {"server": "0", "client": "1"}.get(direction)
        suffix = f" {number}" if number else ""
        return f"tls-auth {path}{suffix}\n"
    if kind == "tls_crypt":
        if direction:
            fail("control_wrap.direction is only supported by tls_auth")
        return f"tls-crypt {path}\n"
    fail(f"unsupported control_wrap type `{kind}`")


def corevpn_tls_auth(wrap, directory, role, auth):
    if not wrap:
        return None
    if wrap.get("type", "") != "tls_auth":
        fail(f"CoreVPN {role} carries only tls-auth control wrapping")
    control_wrap_direction(wrap, role)
    if auth.upper() != "SHA256":
        fail(f"CoreVPN {role} tls-auth requires SHA256, not `{auth}`")
    return control_wrap_key(wrap, directory)


def server_profile(config, profile):
    settings = config.get("openvpn_server") or {}
    directory = settings.get("pki") or os.environ.get("MATRIX_OPENVPN_PKI")
    port = settings.get("port") or os.environ.get("MATRIX_OPENVPN_PORT")
    sink = settings.get("sink") or SINK
    network = settings.get("network") or "tcp"
    if not directory or not port:
        fail("the server cell has no pki or port")
    proto = "udp" if network.startswith("udp") else "tcp-server"
    auth = settings.get("auth") or "SHA256"
    wrap = control_wrap(settings)
    pki(directory)
    if corevpn():
        if not network.startswith("udp"):
            fail("CoreVPN serves only the OpenVPN UDP cells")
        data_dir = os.path.join(os.path.dirname(os.path.abspath(profile)), "corevpn-data")
        os.makedirs(data_dir, exist_ok=True)
        for source, target in (
            ("ca.pem", "ca.crt"),
            ("server.pem", "server.crt"),
            ("server.key", "server.key"),
        ):
            shutil.copyfile(os.path.join(directory, source), os.path.join(data_dir, target))
        os.chmod(os.path.join(data_dir, "server.key"), 0o600)
        tls_auth = "false"
        ta = corevpn_tls_auth(wrap, directory, "server", auth)
        if ta is not None:
            source, _ = ta
            target = os.path.join(data_dir, "ta.key")
            if os.path.abspath(source) != os.path.abspath(target):
                shutil.copyfile(source, target)
            os.chmod(target, 0o600)
            tls_auth = "true"
        with open(profile, "w") as file:
            file.write(
                f"""[server]
listen_addr = "0.0.0.0:{port}"
public_host = "127.0.0.1"
protocol = "udp"
max_clients = 1000
data_dir = {json.dumps(data_dir)}
idle_timeout_sec = 0

[network]
subnet = "10.9.0.0/24"
dns = []
push_routes = [{json.dumps(f"{sink}/32")}]
redirect_gateway = false
mtu = 1500

[security]
cipher = "aes-256-gcm"
tls_auth = {tls_auth}
tls_crypt = false
pfs = true

[logging]
connection_mode = "none"
"""
            )
        return
    wrap_lines = openvpn_wrap_lines(wrap, directory)
    with open(profile, "w") as file:
        file.write(
            f"""port {port}
local 0.0.0.0
proto {proto}
dev tun
duplicate-cn
topology subnet
server 10.8.0.0 {NETMASK}
push "route {sink} 255.255.255.255"
keepalive 10 60
ca {directory}/ca.pem
cert {directory}/server.pem
key {directory}/server.key
dh none
tls-server
tls-version-min 1.2
cipher AES-256-GCM
data-ciphers AES-256-GCM
auth {auth}
remote-cert-tls client
{wrap_lines}verb 3
"""
        )


def client_profile(profile, port, directory, remote_host, settings):
    auth = settings.get("auth") or "SHA256"
    wrap = control_wrap(settings)
    if corevpn():
        def pem(name):
            with open(os.path.join(directory, name)) as file:
                return file.read().strip()
        wrap_block = ""
        ta = corevpn_tls_auth(wrap, directory, "client", auth)
        if ta is not None:
            _, content = ta
            wrap_block = (
                f"key-direction 1\n<tls-auth>\n{content.strip()}\n</tls-auth>\n"
            )
        with open(profile, "w") as file:
            file.write(
                f"""client
dev tun
proto udp
remote {remote_host} {port}
nobind
remote-cert-tls server
remote-cert-ku 80 a0 88
cipher AES-256-GCM
data-ciphers AES-256-GCM:CHACHA20-POLY1305
auth {auth}
verb 3
tls-client
tls-version-min 1.3
<ca>
{pem("ca.pem")}
</ca>
<cert>
{pem("client.pem")}
</cert>
<key>
{pem("client.key")}
</key>
{wrap_block}"""
            )
        return
    network = os.environ.get("MATRIX_OPENVPN_NETWORK", "tcp")
    proto = "udp" if network.startswith("udp") else "tcp-client"
    wrap_lines = openvpn_wrap_lines(wrap, directory)
    with open(profile, "w") as file:
        file.write(
            f"""client
dev tun
proto {proto}
remote {remote_host} {port}
nobind
persist-key
persist-tun
remote-cert-tls server
ca {directory}/ca.pem
cert {directory}/client.pem
key {directory}/client.key
cipher AES-256-GCM
data-ciphers AES-256-GCM
auth {auth}
{wrap_lines}verb 3
route-nopull
"""
        )


def binary(name):
    adapter = os.path.abspath(sys.argv[0])
    if os.path.basename(adapter) == name:
        candidate = f"{adapter}-bin"
    else:
        candidate = os.path.join(os.path.dirname(adapter), f"{name}-bin")
    if os.path.exists(candidate):
        return candidate
    env = os.environ.get(f"{name.upper().replace('-', '_')}_BIN")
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
    filename = "server.toml" if corevpn() else "server.ovpn"
    profile = os.path.join(os.path.dirname(os.path.abspath(sys.argv[-1])), filename)
    server_profile(config, profile)
    if corevpn():
        command = privileged([binary("corevpn-server"), "run", "--config", profile])
    else:
        command = privileged([binary("openvpn"), "--config", profile])
    os.execvp(command[0], command)


def netns_names():
    tag = os.urandom(3).hex()
    return f"fo{tag}", f"fh{tag}", f"fc{tag}"


def netns_addresses():
    raw = os.urandom(2)
    network = (1 + raw[0] % 250, 4 * (raw[1] % 64))
    host = f"169.254.{network[0]}.{network[1] + 1}"
    client = f"169.254.{network[0]}.{network[1] + 2}"
    return host, client


def setup_netns(namespace, host_link, client_link, host_ip, client_ip):
    commands = [
        ["ip", "netns", "add", namespace],
        ["ip", "link", "add", host_link, "type", "veth", "peer", "name", client_link],
        ["ip", "link", "set", client_link, "netns", namespace],
        ["ip", "addr", "add", f"{host_ip}/30", "dev", host_link],
        ["ip", "link", "set", host_link, "up"],
        ["ip", "netns", "exec", namespace, "ip", "addr", "add", f"{client_ip}/30", "dev", client_link],
        ["ip", "netns", "exec", namespace, "ip", "link", "set", client_link, "up"],
        ["ip", "netns", "exec", namespace, "ip", "link", "set", "lo", "up"],
    ]
    for command in commands:
        run(privileged(command))


def teardown_netns(namespace, host_link):
    for command in (["ip", "netns", "del", namespace], ["ip", "link", "del", host_link]):
        subprocess.run(privileged(command), capture_output=True)


def ipv4_addresses(namespace):
    try:
        out = subprocess.run(
            privileged(["ip", "netns", "exec", namespace, "ip", "-o", "-4", "addr", "show"]),
            capture_output=True,
            text=True,
        ).stdout
    except FileNotFoundError:
        fail("iproute2 is missing")
    for line in out.splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        if fields[2] != "inet":
            continue
        address = fields[3].split("/")[0]
        if fields[1].startswith(("tun", "utun")) and address != SINK:
            try:
                ipaddress.ip_address(address)
                return fields[1]
            except ValueError:
                pass
    return None


def route_via_tunnel(namespace):
    route = subprocess.run(
        privileged(["ip", "netns", "exec", namespace, "ip", "route", "get", SINK]),
        capture_output=True,
        text=True,
    )
    fields = route.stdout.split()
    if route.returncode != 0 or "dev" not in fields:
        return False
    index = fields.index("dev") + 1
    return index < len(fields) and fields[index].startswith(("tun", "utun"))


def wait_tunnel(process, namespace):
    engine = engine_name()
    deadline = time.time() + 60
    while time.time() < deadline:
        if process.poll() is not None:
            fail(f"{engine} exited before the tunnel came up ({process.returncode})")
        device = ipv4_addresses(namespace)
        if device:
            subprocess.run(
                privileged(
                    [
                        "ip", "netns", "exec", namespace, "ip", "route", "replace",
                        f"{SINK}/32", "dev", device,
                    ]
                ),
                capture_output=True,
            )
            if route_via_tunnel(namespace):
                return
        time.sleep(0.25)
    fail(f"{engine} did not install a route to the sink")


def send_with_fd(sock, data, fd):
    sock.sendmsg([data], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [fd]))])


def receive_with_fd(sock, size):
    fds = array.array("i")
    data, ancillary, _, _ = sock.recvmsg(size, socket.CMSG_SPACE(fds.itemsize))
    if not data:
        raise OSError(f"{engine_name()} netns helper closed the control socket")
    for level, kind, payload in ancillary:
        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
            usable = len(payload) - (len(payload) % fds.itemsize)
            fds.frombytes(payload[:usable])
    return data, list(fds)


class NetnsConnector:
    def __init__(self, control):
        self.control = control
        self.lock = threading.Lock()

    def register(self, pid):
        with self.lock:
            self.control.sendall(b"p" + pid.to_bytes(4, "big"))

    def connect(self, host, port):
        encoded = host.encode()
        if len(encoded) > 65535:
            raise OSError("host name is too long")
        request = b"c" + len(encoded).to_bytes(2, "big") + encoded + port.to_bytes(2, "big")
        with self.lock:
            self.control.sendall(request)
            status, fds = receive_with_fd(self.control, 1)
        if status != b"\x00" or not fds:
            for fd in fds:
                os.close(fd)
            raise OSError(f"{engine_name()} netns helper could not connect")
        for extra in fds[1:]:
            os.close(extra)
        fd = fds[0]
        try:
            os.set_inheritable(fd, False)
            remote = socket.socket(fileno=fd)
            remote.settimeout(None)
            return remote
        except OSError:
            os.close(fd)
            raise


def netns_helper(control_path):
    control = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    deadline = time.time() + 30
    while True:
        try:
            control.connect(control_path)
            break
        except OSError:
            if time.time() >= deadline:
                raise
            time.sleep(0.05)
    control.sendall(b"ok")
    child = None
    try:
        while True:
            try:
                kind = read_exact(control, 1)
                if kind == b"p":
                    child = int.from_bytes(read_exact(control, 4), "big")
                    continue
                if kind != b"c":
                    return
                length = int.from_bytes(read_exact(control, 2), "big")
                host = read_exact(control, length).decode()
                port = int.from_bytes(read_exact(control, 2), "big")
            except (OSError, UnicodeDecodeError):
                return
            try:
                remote = socket.create_connection((host, port), timeout=30)
                remote.settimeout(None)
            except OSError:
                try:
                    control.sendall(b"\x01")
                except OSError:
                    return
                continue
            try:
                send_with_fd(control, b"\x00", remote.fileno())
            except OSError:
                remote.close()
                return
            remote.close()
    finally:
        if child is not None:
            try:
                os.killpg(child, signal.SIGKILL)
            except OSError:
                try:
                    os.kill(child, signal.SIGKILL)
                except OSError:
                    pass
        control.close()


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
            remote = self.server.connector.connect(host, port)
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

    def __init__(self, address, connector):
        self.connector = connector
        super().__init__(address, Socks)


def terminate_group(process, sig=signal.SIGKILL):
    if process is None or process.poll() is not None:
        return
    try:
        os.killpg(process.pid, sig)
    except ProcessLookupError:
        pass
    except OSError:
        try:
            process.send_signal(sig)
        except OSError:
            pass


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
    settings = {}
    for outbound in config.get("outbounds", []):
        if outbound.get("protocol") == "openvpn":
            settings = outbound.get("settings") or {}
            break
    profile = os.path.join(os.path.dirname(os.path.abspath(config_path)), "client.ovpn")
    namespace, host_link, client_link = netns_names()
    host_ip, client_ip = netns_addresses()
    client_profile(profile, port, directory, host_ip, settings)
    helper = None
    process = None
    listener = None
    control = None
    server = None
    scratch = tempfile.mkdtemp(prefix=f"ferrox-openvpn-{os.getpid()}-")
    control_path = os.path.join(scratch, "control")
    stopping = threading.Event()

    def stop(*_):
        stopping.set()
        terminate_group(process)
        terminate_group(helper)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        setup_netns(namespace, host_link, client_link, host_ip, client_ip)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(control_path)
        listener.listen(1)
        listener.settimeout(30)
        helper = subprocess.Popen(
            privileged(
                [
                    "ip", "netns", "exec", namespace, sys.executable,
                    os.path.abspath(sys.argv[0]), "netns-helper", control_path,
                ]
            ),
            start_new_session=True,
        )
        try:
            control, _ = listener.accept()
        except OSError as error:
            fail(f"the {engine_name()} netns helper did not connect: {error}")
        control.settimeout(None)
        if read_exact(control, 2) != b"ok":
            fail(f"the {engine_name()} netns helper did not start")
        engine = engine_name()
        launch = ["ip", "netns", "exec", namespace]
        if engine == "corevpn":
            launch += [binary("corevpn"), "connect", profile]
        elif engine == "openvpn3":
            launch += [binary("openvpn3"), "-d", profile]
        else:
            launch += [binary("openvpn"), "--config", profile]
        process = subprocess.Popen(
            privileged(launch),
            start_new_session=True,
        )
        connector = NetnsConnector(control)
        try:
            connector.register(process.pid)
        except OSError:
            fail(f"the {engine_name()} netns helper could not track the client")
        wait_tunnel(process, namespace)
        server = Server(("127.0.0.1", int(socks_port)), connector)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        while process.poll() is None and not stopping.is_set():
            time.sleep(0.25)
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
        if control is not None:
            control.close()
        if listener is not None:
            listener.close()
        for child in (process, helper):
            terminate_group(child)
        for child in (process, helper):
            if child is None:
                continue
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                terminate_group(child, signal.SIGKILL)
                child.wait()
        teardown_netns(namespace, host_link)
        shutil.rmtree(scratch, ignore_errors=True)


def main():
    if len(sys.argv) < 3:
        fail("usage: run-openvpn.py run -config <json> | pki <dir>")
    command = sys.argv[1]
    if command == "pki":
        pki(sys.argv[2])
        return
    if command == "netns-helper":
        netns_helper(sys.argv[2])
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
