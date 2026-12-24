#!/usr/bin/env python3
"""Live end-to-end test through a real SOCKS5 proxy.

Checks TCP/HTTPS, synthetic remote DNS, DNS-over-TCP --resolve and UDP
(connected/unconnected, literal address and remote hostname, plus forced
DNS-over-TCP for port 53) through the configured proxy.  The offline
localnet/localname/DNAT checks run separately via `task e2e-local`, which
`task e2e` invokes first.
"""

import ipaddress
import json
import os
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
from pathlib import Path


SYNTHETIC_NETWORK = ipaddress.IPv4Network("198.18.0.0/15")


def is_synthetic(address):
    return ipaddress.IPv4Address(address) in SYNTHETIC_NETWORK


DNS_LOOKUP_CLIENT = """
import socket, sys
infos = socket.getaddrinfo(sys.argv[1], 443, socket.AF_INET, socket.SOCK_STREAM)
addrs = sorted({info[4][0] for info in infos})
if not addrs:
    raise RuntimeError("no IPv4 addresses")
print(",".join(addrs))
"""


UDP_DNS_CLIENT = """
import json, os, socket, struct, sys


def skip_name(packet, offset):
    while True:
        if offset >= len(packet):
            raise ValueError("truncated DNS name")
        length = packet[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                raise ValueError("truncated DNS compression pointer")
            return offset + 2
        if length & 0xC0:
            raise ValueError("invalid DNS label")
        if length == 0:
            return offset + 1
        offset += 1 + length
        if offset > len(packet):
            raise ValueError("truncated DNS label")


def parse_response(packet, txid):
    if len(packet) < 12:
        raise ValueError("short DNS response")
    rid, flags, questions, answers, _ns, _ar = struct.unpack_from("!HHHHHH", packet, 0)
    if rid != txid:
        raise ValueError("DNS transaction id mismatch")
    if not flags & 0x8000:
        raise ValueError("DNS packet is not a response")
    if flags & 0x000F:
        raise ValueError("DNS response code %d" % (flags & 0x000F))
    offset = 12
    for _ in range(questions):
        offset = skip_name(packet, offset)
        if offset + 4 > len(packet):
            raise ValueError("truncated DNS question")
        offset += 4
    addresses = []
    for _ in range(answers):
        offset = skip_name(packet, offset)
        if offset + 10 > len(packet):
            raise ValueError("truncated DNS answer")
        rtype, rclass, _ttl, rdlength = struct.unpack_from("!HHIH", packet, offset)
        offset += 10
        if offset + rdlength > len(packet):
            raise ValueError("truncated DNS rdata")
        if rtype == 1 and rclass == 1 and rdlength == 4:
            addresses.append(socket.inet_ntoa(packet[offset:offset + 4]))
        offset += rdlength
    if not addresses:
        raise ValueError("DNS response has no A records")
    return addresses


def main():
    mode, host, port, query_name = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
    infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)
    resolved = sorted({info[4][0] for info in infos})
    if not resolved:
        raise RuntimeError("no IPv4 address for %s" % host)
    dest = (resolved[0], port)
    txid = 0x4000 | (os.urandom(1)[0] & 0x0FFF)
    labels = b"".join(bytes([len(part)]) + part.encode("ascii") for part in query_name.split(".")) + b"\\x00"
    query = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + labels + struct.pack("!HH", 1, 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    # Must exceed the proxy's configured read timeout (15s) with margin.
    sock.settimeout(30.0)
    if mode == "connected":
        sock.connect(dest)
        sock.send(query)
        packet, source = sock.recvfrom(4096)
        peer = sock.getpeername()
    elif mode == "unconnected":
        sock.sendto(query, dest)
        packet, source = sock.recvfrom(4096)
        peer = None
    else:
        raise RuntimeError("unknown UDP mode %s" % mode)
    answers = parse_response(packet, txid)
    print(json.dumps({
        "resolved": resolved,
        "source": [source[0], source[1]],
        "peer": [peer[0], peer[1]] if peer else None,
        "answers": answers,
    }))
    sock.close()


try:
    main()
except Exception as exc:
    print("UDP DNS client error: %s" % exc, file=sys.stderr)
    sys.exit(1)
"""


UDP_ECHO_CLIENT = """
import json, socket, sys


def main():
    mode = sys.argv[1]
    timeout = float(sys.argv[2])
    host = sys.argv[3]
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    if mode == "connected":
        port = int(sys.argv[4])
        payloads = [bytes.fromhex(value) for value in sys.argv[5:]]
        if not payloads:
            raise RuntimeError("no payloads supplied")
        dest = (host, port)
        sock.connect(dest)
        peer = sock.getpeername()
        if peer != dest:
            raise RuntimeError("getpeername %r, want %r" % (peer, dest))
        for payload in payloads:
            if sock.send(payload) != len(payload):
                raise RuntimeError("short send")
            data = sock.recv(65535)
            if data != payload:
                raise RuntimeError("connected reply mismatch")
        print(json.dumps({
            "mode": mode,
            "peer": [peer[0], peer[1]],
            "count": len(payloads),
        }))
    elif mode == "unconnected":
        port = int(sys.argv[4])
        payloads = [bytes.fromhex(value) for value in sys.argv[5:]]
        if not payloads:
            raise RuntimeError("no payloads supplied")
        dest = (host, port)
        for payload in payloads:
            if sock.sendto(payload, dest) != len(payload):
                raise RuntimeError("short sendto")
            data, source = sock.recvfrom(65535)
            if data != payload:
                raise RuntimeError("unconnected reply mismatch")
            if source[0] != host or source[1] != port:
                raise RuntimeError(
                    "unconnected reply source %r, want %r" % (source, dest))
        print(json.dumps({
            "mode": mode,
            "source": [host, port],
            "count": len(payloads),
        }))
    elif mode == "two-dest":
        entries = []
        index = 4
        while index < len(sys.argv):
            port = int(sys.argv[index])
            payload = bytes.fromhex(sys.argv[index + 1])
            entries.append(((host, port), payload))
            index += 2
        if len(entries) < 2:
            raise RuntimeError("two destinations are required")
        expected = {}
        for dest, payload in entries:
            if payload in expected:
                raise RuntimeError("duplicate destination payload")
            expected[payload] = dest
            if sock.sendto(payload, dest) != len(payload):
                raise RuntimeError("short sendto")
        seen = set()
        for _ in entries:
            data, source = sock.recvfrom(65535)
            if data not in expected:
                raise RuntimeError("unexpected reply payload %r" % data)
            if data in seen:
                raise RuntimeError("duplicate reply payload %r" % data)
            want = expected[data]
            if source[0] != want[0] or source[1] != want[1]:
                raise RuntimeError(
                    "reply source %r, want %r for %r" % (source, want, data))
            seen.add(data)
        print(json.dumps({
            "mode": mode,
            "replies": len(seen),
            "ports": sorted({dest[1] for dest, _ in entries}),
        }))
    else:
        raise RuntimeError("unknown UDP echo mode %s" % mode)
    sock.close()


try:
    main()
except socket.timeout:
    print("UDP echo client timed out", file=sys.stderr)
    sys.exit(71)
except Exception as exc:
    print("UDP echo client error: %s" % exc, file=sys.stderr)
    sys.exit(1)
"""


UDP_API_CLIENT = """
import errno, json, os, select, socket, sys

TIMEOUT = 30.0


def exchange(sock, host, port, payload):
    dest = (host, port)
    if sock.sendto(payload, dest) != len(payload):
        raise RuntimeError("short sendto")
    data, source = sock.recvfrom(65535)
    if data != payload:
        raise RuntimeError("reply payload mismatch")
    if source[0] != host or source[1] != port:
        raise RuntimeError("reply source %r, want %r" % (source, dest))
    return source


def expect_blocking_io(sock, what):
    try:
        sock.recvfrom(65535, socket.MSG_DONTWAIT)
    except BlockingIOError as exc:
        if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK):
            raise RuntimeError("%s: unexpected errno %s" % (what, exc.errno))
    else:
        raise RuntimeError("%s: recvfrom unexpectedly succeeded" % what)


def main():
    mode = sys.argv[1]
    host = sys.argv[2]
    port = int(sys.argv[3])
    payloads = [bytes.fromhex(value) for value in sys.argv[4:]]
    if not payloads:
        raise RuntimeError("no payloads supplied")
    dest = (host, port)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(TIMEOUT)
    if mode == "bind":
        sock.bind(("127.0.0.1", 0))
        name = sock.getsockname()
        if sock.family != socket.AF_INET:
            raise RuntimeError("family %r, want AF_INET" % (sock.family,))
        if not isinstance(name, tuple) or len(name) < 2:
            raise RuntimeError("getsockname returned %r" % (name,))
        address, bound_port = name[0], name[1]
        if address != "127.0.0.1":
            raise RuntimeError("getsockname address %r, want 127.0.0.1" % address)
        if not isinstance(bound_port, int) or not 1 <= bound_port <= 65535:
            raise RuntimeError("getsockname port %r is not valid" % (bound_port,))
        exchange(sock, host, port, payloads[0])
        if sock.getsockname() != name:
            raise RuntimeError("getsockname changed after exchange")
        print(json.dumps({
            "mode": mode,
            "family": sock.family,
            "address": address,
            "port": bound_port,
            "stable": True,
        }))
    elif mode == "poll":
        poller = select.poll()
        poller.register(sock, select.POLLIN)
        if poller.poll(150):
            raise RuntimeError("empty socket was reported readable")
        poller.modify(sock, select.POLLIN | select.POLLOUT)
        events = poller.poll(1000)
        if not any(event & select.POLLOUT for _, event in events):
            raise RuntimeError("empty socket was not writable: %r" % (events,))
        if any(event & select.POLLIN for _, event in events):
            raise RuntimeError("empty socket was reported readable: %r" % (events,))
        if sock.sendto(payloads[0], dest) != len(payloads[0]):
            raise RuntimeError("short sendto")
        poller.modify(sock, select.POLLIN)
        events = poller.poll(30000)
        if not events or not any(event & select.POLLIN for _, event in events):
            raise RuntimeError("poll did not report reply readiness: %r" % (events,))
        data, source = sock.recvfrom(65535)
        if data != payloads[0]:
            raise RuntimeError("reply payload mismatch")
        if source[0] != host or source[1] != port:
            raise RuntimeError("reply source %r, want %r" % (source, dest))
        print(json.dumps({"mode": mode, "ready": True}))
    elif mode == "nonblock":
        sock.setblocking(False)
        expect_blocking_io(sock, "empty nonblocking socket")
        if sock.sendto(payloads[0], dest) != len(payloads[0]):
            raise RuntimeError("short sendto")
        poller = select.poll()
        poller.register(sock, select.POLLIN)
        events = poller.poll(30000)
        if not events or not any(event & select.POLLIN for _, event in events):
            raise RuntimeError("reply readiness not reported: %r" % (events,))
        data, source = sock.recvfrom(65535)
        if data != payloads[0]:
            raise RuntimeError("reply payload mismatch")
        if source[0] != host or source[1] != port:
            raise RuntimeError("reply source %r, want %r" % (source, dest))
        expect_blocking_io(sock, "drained nonblocking socket")
        print(json.dumps({"mode": mode, "ready": True}))
    elif mode == "msg":
        split = len(payloads[0]) // 2
        buffers = [payloads[0][:split], payloads[0][split:]]
        if sock.sendmsg(buffers, [], 0, dest) != len(payloads[0]):
            raise RuntimeError("short sendmsg")
        data, ancdata, flags, source = sock.recvmsg(65535)
        if data != payloads[0]:
            raise RuntimeError("recvmsg payload mismatch")
        if source[0] != host or source[1] != port:
            raise RuntimeError("recvmsg source %r, want %r" % (source, dest))
        if ancdata:
            raise RuntimeError("unexpected ancillary data %r" % (ancdata,))
        if flags & socket.MSG_TRUNC:
            raise RuntimeError("recvmsg unexpectedly truncated")
        print(json.dumps({
            "mode": mode,
            "source": [source[0], source[1]],
            "flags": flags,
        }))
    elif mode == "peek":
        sock.connect(dest)
        sock.send(payloads[0])
        if sock.recv(65535, socket.MSG_PEEK) != payloads[0]:
            raise RuntimeError("first MSG_PEEK payload mismatch")
        peeked, source = sock.recvfrom(65535, socket.MSG_PEEK)
        if peeked != payloads[0]:
            raise RuntimeError("second MSG_PEEK payload mismatch")
        if source[0] != host or source[1] != port:
            raise RuntimeError("MSG_PEEK source %r, want %r" % (source, dest))
        if sock.recv(65535) != payloads[0]:
            raise RuntimeError("recv after MSG_PEEK payload mismatch")
        sock.setblocking(False)
        expect_blocking_io(sock, "after consuming peeked datagram")
        print(json.dumps({"mode": mode, "peeks": 2}))
    elif mode == "shutdown":
        sock.connect(dest)
        sock.send(payloads[0])
        if sock.recv(65535) != payloads[0]:
            raise RuntimeError("echo before shutdown mismatch")
        for name, how in (
            ("SHUT_RD", socket.SHUT_RD),
            ("SHUT_WR", socket.SHUT_WR),
            ("SHUT_RDWR", socket.SHUT_RDWR),
        ):
            try:
                sock.shutdown(how)
            except OSError as exc:
                if exc.errno != errno.EOPNOTSUPP:
                    raise RuntimeError(
                        "shutdown(%s) errno %s, want EOPNOTSUPP"
                        % (name, exc.errno))
            else:
                raise RuntimeError("shutdown(%s) unexpectedly succeeded" % name)
        if sock.getpeername() != dest:
            raise RuntimeError("getpeername changed after shutdown: %r"
                               % (sock.getpeername(),))
        sock.send(payloads[1])
        if sock.recv(65535) != payloads[1]:
            raise RuntimeError("echo after shutdown mismatch")
        print(json.dumps({
            "mode": mode,
            "peer": [dest[0], dest[1]],
            "steps": 3,
        }))
    elif mode == "dup":
        if len(payloads) < 6:
            raise RuntimeError("dup mode needs six payloads")
        sock.connect(dest)
        sock.send(payloads[0])
        if sock.recv(65535) != payloads[0]:
            raise RuntimeError("original echo mismatch")
        dup_fd = os.dup(sock.fileno())
        dup_sock = socket.socket(
            socket.AF_INET, socket.SOCK_DGRAM, 0, fileno=dup_fd)
        dup_sock.settimeout(TIMEOUT)
        sock.send(payloads[1])
        if dup_sock.recv(65535) != payloads[1]:
            raise RuntimeError("dup receive mismatch")
        dup_sock.send(payloads[2])
        if sock.recv(65535) != payloads[2]:
            raise RuntimeError("dup send mismatch")
        dup2_fd = os.open(os.devnull, os.O_RDONLY)
        os.dup2(sock.fileno(), dup2_fd)
        dup2_sock = socket.socket(
            socket.AF_INET, socket.SOCK_DGRAM, 0, fileno=dup2_fd)
        dup2_sock.settimeout(TIMEOUT)
        dup2_sock.send(payloads[3])
        if sock.recv(65535) != payloads[3]:
            raise RuntimeError("dup2 send mismatch")
        sock.close()
        dup_sock.send(payloads[4])
        if dup2_sock.recv(65535) != payloads[4]:
            raise RuntimeError("survivor dup/dup2 exchange mismatch")
        dup_sock.close()
        dup2_sock.send(payloads[5])
        if dup2_sock.recv(65535) != payloads[5]:
            raise RuntimeError("last dup2 copy exchange mismatch")
        dup2_sock.close()
        print(json.dumps({"mode": mode, "exchanges": 6}))
    else:
        raise RuntimeError("unknown UDP API mode %s" % mode)
    if sock.fileno() != -1:
        sock.close()


try:
    main()
except Exception as exc:
    print("UDP API client error: %s" % exc, file=sys.stderr)
    sys.exit(1)
"""


class UDPEchoServer:
    """Loopback UDP echo server owned by the test script."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.1)
        self.port = self.sock.getsockname()[1]
        self.hits = []
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop.is_set():
            try:
                data, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            with self.lock:
                self.hits.append(data)
            try:
                self.sock.sendto(data, addr)
            except OSError:
                pass

    def hit_count(self):
        with self.lock:
            return len(self.hits)

    def close(self):
        self.stop.set()
        self.thread.join(timeout=5)
        self.sock.close()


class LocalSOCKS5UDPProxy:
    """Minimal no-auth SOCKS5 UDP ASSOCIATE proxy for loopback checks."""

    def __init__(self):
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(32)
        self.listener.settimeout(0.1)
        self.port = self.listener.getsockname()[1]
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.sockets = []
        self.handlers = []
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.thread.start()

    @staticmethod
    def _recv_exact(conn, count):
        data = b""
        while len(data) < count:
            chunk = conn.recv(count - len(data))
            if not chunk:
                raise EOFError("truncated SOCKS5 handshake")
            data += chunk
        return data

    def _accept_loop(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            handler = threading.Thread(target=self._serve, args=(conn,), daemon=True)
            with self.lock:
                self.sockets.append(conn)
                self.handlers.append(handler)
            handler.start()

    def _serve(self, conn):
        relay = None
        try:
            conn.settimeout(5.0)
            greeting = self._recv_exact(conn, 2)
            if greeting[0] != 5:
                return
            methods = self._recv_exact(conn, greeting[1])
            if 0 not in methods:
                conn.sendall(b"\x05\xff")
                return
            conn.sendall(b"\x05\x00")
            request = self._recv_exact(conn, 4)
            if request[0] != 5 or request[1] != 3:
                return
            atyp = request[3]
            if atyp == 1:
                address = socket.inet_ntoa(self._recv_exact(conn, 4))
                port = struct.unpack("!H", self._recv_exact(conn, 2))[0]
            elif atyp == 3:
                length = self._recv_exact(conn, 1)[0]
                address = self._recv_exact(conn, length).decode("ascii", "replace")
                port = struct.unpack("!H", self._recv_exact(conn, 2))[0]
            elif atyp == 4:
                address = socket.inet_ntop(socket.AF_INET6, self._recv_exact(conn, 16))
                port = struct.unpack("!H", self._recv_exact(conn, 2))[0]
            else:
                return
            client_addr = None
            if port != 0 and address not in ("0.0.0.0", "::"):
                client_addr = (address, port)
            relay = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            relay.bind(("127.0.0.1", 0))
            relay.settimeout(0.1)
            relay_port = relay.getsockname()[1]
            with self.lock:
                self.sockets.append(relay)
            conn.sendall(
                b"\x05\x00\x00\x01"
                + socket.inet_aton("127.0.0.1")
                + struct.pack("!H", relay_port)
            )
            conn.settimeout(0.1)
            while not self.stop.is_set():
                try:
                    readable, _, _ = select.select([conn, relay], [], [], 0.1)
                except (OSError, ValueError):
                    break
                if conn in readable:
                    try:
                        if conn.recv(1024) == b"":
                            break
                    except socket.timeout:
                        pass
                    except OSError:
                        break
                if relay not in readable:
                    continue
                try:
                    data, source = relay.recvfrom(65535)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if client_addr is None:
                    client_addr = source
                if source == client_addr:
                    if len(data) < 10 or data[:3] != b"\x00\x00\x00":
                        continue
                    if data[3] != 1:
                        continue
                    dest = (
                        socket.inet_ntoa(data[4:8]),
                        struct.unpack("!H", data[8:10])[0],
                    )
                    try:
                        relay.sendto(data[10:], dest)
                    except OSError:
                        pass
                else:
                    packet = (
                        b"\x00\x00\x00\x01"
                        + socket.inet_aton(source[0])
                        + struct.pack("!H", source[1])
                        + data
                    )
                    try:
                        relay.sendto(packet, client_addr)
                    except OSError:
                        pass
        except (EOFError, OSError, ValueError):
            pass
        finally:
            for sock in (relay, conn):
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass

    def close(self):
        self.stop.set()
        try:
            self.listener.close()
        except OSError:
            pass
        self.thread.join(timeout=5)
        with self.lock:
            sockets = list(self.sockets)
            handlers = list(self.handlers)
        for sock in sockets:
            try:
                sock.close()
            except OSError:
                pass
        for handler in handlers:
            handler.join(timeout=5)


def clean_env(library=None):
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("PXY_") and key != "LD_PRELOAD"
    }
    if library is not None:
        env["PXY_LIB"] = library
    return env


def checked(args, env, timeout, label):
    result = subprocess.run(args, env=env, capture_output=True, timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError(
            f"{label}: exit {result.returncode}\nstdout:\n"
            + result.stdout.decode(errors="replace")
            + "\nstderr:\n"
            + result.stderr.decode(errors="replace")
        )
    return result.stdout.decode(errors="replace")


def yaml_string(value):
    return json.dumps(value, ensure_ascii=True)


def live_config(host, port, user, password, dns_tcp=None):
    dns = "dns: {proxy: true, remote_subnet: 198.18.0.0/15"
    if dns_tcp is False:
        dns += ", tcp: false"
    elif dns_tcp is True:
        dns += ", tcp: true"
    dns += "}"
    lines = [
        "chain: {mode: strict}",
        dns,
        "timeouts: {connect: 10s, read: 15s}",
        "proxies:",
        "  - type: socks5",
        f"    host: {yaml_string(host)}",
        f"    port: {int(port)}",
    ]
    if password and not user:
        raise RuntimeError("SMOKE_PROXY_PASSWORD requires SMOKE_PROXY_USER")
    if user:
        lines.append(f"    username: {yaml_string(user)}")
    if password:
        lines.append(f"    password: {yaml_string(password)}")
    return "\n".join(lines) + "\n"


def dead_config(host, port):
    return (
        "\n".join(
            [
                "chain: {mode: strict}",
                "dns: {proxy: true, remote_subnet: 198.18.0.0/15}",
                "timeouts: {connect: 1s, read: 2s}",
                "proxies:",
                "  - type: socks5",
                f"    host: {yaml_string(host)}",
                f"    port: {int(port)}",
            ]
        )
        + "\n"
    )


def unused_local_tcp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def main():
    launcher = os.environ["PXY_SMOKE_LAUNCHER"]
    library = os.environ["PXY_SMOKE_LIB"]
    proxy_host = os.environ["PXY_SMOKE_PROXY_HOST"]
    proxy_port = int(os.environ["PXY_SMOKE_PROXY_PORT"])
    proxy_user = os.environ.get("PXY_SMOKE_PROXY_USER", "")
    proxy_password = os.environ.get("PXY_SMOKE_PROXY_PASSWORD", "")
    curl = shutil.which("curl")
    if not curl:
        raise RuntimeError("curl is required")

    direct_env = clean_env()
    proxy_env = clean_env(library)
    proxy_prefix = [launcher, "--quiet", "--file"]

    with tempfile.TemporaryDirectory(prefix="pxy-smoke-e2e-") as temp:
        config = Path(temp) / "pxy.yaml"
        config.write_text(
            live_config(
                proxy_host, proxy_port, proxy_user, proxy_password, dns_tcp=False
            ),
            encoding="utf-8",
        )

        dns_tcp_config = Path(temp) / "dns-tcp.yaml"
        dns_tcp_config.write_text(
            live_config(proxy_host, proxy_port, proxy_user, proxy_password),
            encoding="utf-8",
        )

        def through_pxy(args, timeout, label):
            return checked(
                proxy_prefix + [str(config)] + args,
                proxy_env,
                timeout,
                label,
            )

        def through_dns_tcp(args, timeout, label):
            return checked(
                proxy_prefix + [str(dns_tcp_config)] + args,
                proxy_env,
                timeout,
                label,
            )

        # Remote DNS through the live proxy: getaddrinfo under pxy must return
        # a synthetic remote_subnet address, while direct resolution returns a
        # real one.  curl below then uses this hostname path end to end.
        direct_addrs = (
            checked(
                [sys.executable, "-c", DNS_LOOKUP_CLIENT, "ident.me"],
                direct_env,
                15,
                "direct DNS lookup",
            )
            .strip()
            .split(",")
        )
        proxied_addrs = (
            through_pxy(
                [sys.executable, "-c", DNS_LOOKUP_CLIENT, "ident.me"],
                15,
                "proxied DNS lookup",
            )
            .strip()
            .split(",")
        )
        for address in direct_addrs + proxied_addrs:
            ipaddress.IPv4Address(address)
        if any(is_synthetic(address) for address in direct_addrs):
            raise RuntimeError(f"direct DNS returned synthetic address: {direct_addrs}")
        if not proxied_addrs or not all(
            is_synthetic(address) for address in proxied_addrs
        ):
            raise RuntimeError(
                f"proxied DNS did not return synthetic addresses: {proxied_addrs}"
            )
        print(
            "PASS: remote DNS returns synthetic addresses through the proxy", flush=True
        )

        # Reserve a dead local SOCKS5 endpoint for negative controls.  It is
        # created before the TCP/HTTPS check so curl can prove it uses the
        # configured chain instead of silently bypassing the proxy.
        dead_port = unused_local_tcp_port()
        dead_config_path = Path(temp) / "dead.yaml"
        dead_config_path.write_text(
            dead_config("127.0.0.1", dead_port), encoding="utf-8"
        )

        # Live TCP/HTTPS: direct and proxied egress must both work and return
        # valid external IPv4 addresses.  They may be equal when the proxy
        # exits through the same NAT as the host.
        curl_args = [
            curl,
            "--disable",
            "--noproxy",
            "*",
            "-4",
            "--fail",
            "--silent",
            "--show-error",
            "--connect-timeout",
            "10",
            "--max-time",
            "30",
            "https://ident.me",
        ]
        direct_ip = checked(curl_args, direct_env, 35, "direct curl").strip()
        proxied_ip = through_pxy(curl_args, 35, "proxied curl").strip()
        ipaddress.IPv4Address(direct_ip)
        ipaddress.IPv4Address(proxied_ip)
        same_egress = (
            " (same egress behind shared NAT)" if direct_ip == proxied_ip else ""
        )
        print(
            "PASS: TCP/HTTPS through the proxy (direct "
            f"{direct_ip}, proxied {proxied_ip}{same_egress})",
            flush=True,
        )

        # Negative control: with the dead SOCKS5 proxy, the same curl request
        # must fail instead of bypassing the configured chain directly.
        dead_curl = subprocess.run(
            proxy_prefix + [str(dead_config_path)] + curl_args,
            env=proxy_env,
            capture_output=True,
            timeout=15,
        )
        if dead_curl.returncode == 0:
            raise RuntimeError(
                "curl succeeded with dead proxy on 127.0.0.1:"
                f"{dead_port} (proxy bypass?)\nstdout:\n"
                + dead_curl.stdout.decode(errors="replace")
                + "\nstderr:\n"
                + dead_curl.stderr.decode(errors="replace")
            )
        print(
            "PASS: curl fails through dead proxy on 127.0.0.1:"
            f"{dead_port} (exit {dead_curl.returncode})",
            flush=True,
        )

        # The launcher's --resolve helper uses DNS-over-TCP through the chain
        # and must return real A records, never synthetic broker addresses.
        resolved_output = through_pxy(
            ["--resolve", "example.com"], 60, "pxy --resolve example.com"
        )
        resolved_ips = [
            line.strip() for line in resolved_output.splitlines() if line.strip()
        ]
        if not resolved_ips:
            raise RuntimeError("pxy --resolve returned no IPv4 addresses")
        for address in resolved_ips:
            ipaddress.IPv4Address(address)
            if is_synthetic(address):
                raise RuntimeError(
                    f"pxy --resolve returned synthetic address {address}"
                )
        print(
            "PASS: pxy --resolve returned real IPv4 through the proxy: "
            + ", ".join(resolved_ips),
            flush=True,
        )

        # Negative control: with the same dead SOCKS5 proxy, --resolve must
        # fail instead of falling back to direct/local DNS resolution.
        dead = subprocess.run(
            proxy_prefix + [str(dead_config_path), "--resolve", "example.com"],
            env=proxy_env,
            capture_output=True,
            timeout=15,
        )
        dead_stdout = dead.stdout.decode(errors="replace")
        dead_answers = [
            line.strip() for line in dead_stdout.splitlines() if line.strip()
        ]
        if dead.returncode == 0:
            raise RuntimeError(
                "pxy --resolve succeeded with dead proxy on 127.0.0.1:"
                f"{dead_port} (local/direct DNS fallback?): {dead_answers}"
            )
        print(
            "PASS: pxy --resolve fails through dead proxy on 127.0.0.1:"
            f"{dead_port} (exit {dead.returncode})",
            flush=True,
        )

        # Real UDP through SOCKS5 UDP ASSOCIATE (dns.tcp: false), covering
        # connected and unconnected sockets, literal destinations and remote
        # hostnames.
        # ns1.cloudflare.com is IPv4-only and serves DNS for cloudflare.com.
        udp_cases = [
            (
                "UDP unconnected literal IP",
                "unconnected",
                "1.1.1.1",
                "53",
                "example.com",
                True,
            ),
            (
                "UDP connected literal IP",
                "connected",
                "1.1.1.1",
                "53",
                "example.com",
                True,
            ),
            (
                "UDP unconnected hostname via synthetic DNS",
                "unconnected",
                "ns1.cloudflare.com",
                "53",
                "cloudflare.com",
                False,
            ),
            (
                "UDP connected hostname via synthetic DNS",
                "connected",
                "ns1.cloudflare.com",
                "53",
                "cloudflare.com",
                False,
            ),
        ]
        for label, mode, host, port, query_name, literal in udp_cases:
            output = through_pxy(
                [
                    sys.executable,
                    "-c",
                    UDP_DNS_CLIENT,
                    mode,
                    host,
                    port,
                    query_name,
                ],
                40,
                label,
            )
            try:
                result = json.loads(output)
            except json.JSONDecodeError as exc:
                raise RuntimeError(f"{label}: invalid client JSON {output!r}: {exc}")
            resolved = result["resolved"]
            source_ip, source_port = result["source"]
            peer = result["peer"]
            answers = result["answers"]
            if literal:
                if resolved != [host]:
                    raise RuntimeError(f"{label}: resolved {resolved}, want [{host}]")
                if source_ip != host or source_port != int(port):
                    raise RuntimeError(
                        f"{label}: reply source {source_ip}:{source_port}, want {host}:{port}"
                    )
            else:
                if not resolved or not all(
                    is_synthetic(address) for address in resolved
                ):
                    raise RuntimeError(
                        f"{label}: resolved {resolved}, want synthetic 198.18.0.0/15"
                    )
                ipaddress.IPv4Address(source_ip)
                if is_synthetic(source_ip):
                    raise RuntimeError(
                        f"{label}: reply source is still synthetic: {source_ip}"
                    )
                if source_port != int(port):
                    raise RuntimeError(
                        f"{label}: reply source port {source_port}, want {port}"
                    )
            if mode == "connected":
                if peer is None or peer != [resolved[0], int(port)]:
                    raise RuntimeError(
                        f"{label}: getpeername {peer}, want [{resolved[0]}, {port}]"
                    )
            elif peer is not None:
                raise RuntimeError(
                    f"{label}: unconnected socket unexpectedly has peer {peer}"
                )
            if not answers:
                raise RuntimeError(f"{label}: DNS response had no A records")
            for address in answers:
                ipaddress.IPv4Address(address)
            print(
                f"PASS: {label} ({source_ip}:{source_port}, "
                f"{len(answers)} A record(s))",
                flush=True,
            )

        # Arbitrary non-53 UDP echo through the live SOCKS5 UDP ASSOCIATE path.
        # Two loopback echo servers owned by this script exercise connected and
        # unconnected sockets, binary payloads, multiple datagrams and replies
        # matched to two distinct destination ports.  The live config has no
        # localnet rule, so loopback traffic still crosses the configured proxy.
        echo_one = UDPEchoServer()
        echo_two = UDPEchoServer()
        local_proxy = None
        try:
            # Preflight the configured proxy with a loopback echo.  The live
            # endpoint may be a remote UDP exit (for example a chisel client),
            # whose 127.0.0.1 is not this host; if so, fall back to a minimal
            # test-owned SOCKS5 UDP relay so the full UDP ASSOCIATE path is
            # still exercised without a localnet bypass.
            probe_payload = b"loopback-probe"
            probe = subprocess.run(
                proxy_prefix
                + [
                    str(config),
                    sys.executable,
                    "-c",
                    UDP_ECHO_CLIENT,
                    "unconnected",
                    "3.0",
                    "127.0.0.1",
                    str(echo_one.port),
                    probe_payload.hex(),
                ],
                env=proxy_env,
                capture_output=True,
                timeout=12,
            )
            if probe.returncode == 0 and echo_one.hit_count() == 1:

                def through_echo(args, timeout, label):
                    return through_pxy(args, timeout, label)
            else:
                local_proxy = LocalSOCKS5UDPProxy()
                echo_config = Path(temp) / "udp-echo.yaml"
                echo_config.write_text(
                    live_config("127.0.0.1", local_proxy.port, "", "", dns_tcp=False),
                    encoding="utf-8",
                )

                def through_echo(args, timeout, label):
                    return checked(
                        proxy_prefix + [str(echo_config)] + args,
                        proxy_env,
                        timeout,
                        label,
                    )

                print(
                    "NOTE: configured SOCKS5 proxy on "
                    f"{proxy_host}:{proxy_port} did not relay to a 127.0.0.1 "
                    f"echo (probe exit {probe.returncode}); using test-owned "
                    "local SOCKS5 UDP relay for loopback echo/API checks",
                    flush=True,
                )

            udp_payloads = [
                b"\x00non-53 udp echo\xff",
                bytes(range(256)),
                b"third datagram\nwith arbitrary bytes\x00\x80",
            ]
            hex_payloads = [payload.hex() for payload in udp_payloads]
            for mode in ("connected", "unconnected"):
                label = f"UDP echo {mode} non-53 arbitrary payloads through proxy"
                before = echo_one.hit_count()
                output = through_echo(
                    [
                        sys.executable,
                        "-c",
                        UDP_ECHO_CLIENT,
                        mode,
                        "30.0",
                        "127.0.0.1",
                        str(echo_one.port),
                        *hex_payloads,
                    ],
                    40,
                    label,
                )
                try:
                    result = json.loads(output)
                except json.JSONDecodeError as exc:
                    raise RuntimeError(
                        f"{label}: invalid client JSON {output!r}: {exc}"
                    )
                if result.get("mode") != mode:
                    raise RuntimeError(
                        f"{label}: client mode {result.get('mode')}, want {mode}"
                    )
                if result.get("count") != len(udp_payloads):
                    raise RuntimeError(
                        f"{label}: count {result.get('count')}, "
                        f"want {len(udp_payloads)}"
                    )
                if mode == "connected":
                    want_peer = ["127.0.0.1", echo_one.port]
                    if result.get("peer") != want_peer:
                        raise RuntimeError(
                            f"{label}: peer {result.get('peer')}, want {want_peer}"
                        )
                hits = echo_one.hit_count() - before
                if hits != len(udp_payloads):
                    raise RuntimeError(
                        f"{label}: echo server got {hits} datagram(s), "
                        f"want {len(udp_payloads)}"
                    )
                print(
                    f"PASS: {label} ({len(udp_payloads)} datagrams, "
                    f"{hits} echo hit(s))",
                    flush=True,
                )

            multi_label = "UDP unconnected two echo destinations through proxy"
            dest_one_payloads = [
                b"dest-one-a\x00\xff",
                b"dest-one-b" + bytes(range(64)),
            ]
            dest_two_payloads = [
                b"dest-two-a\xfe\x01",
                b"dest-two-b" + bytes(range(64, 128)),
            ]
            one_before = echo_one.hit_count()
            two_before = echo_two.hit_count()
            multi_args = [
                sys.executable,
                "-c",
                UDP_ECHO_CLIENT,
                "two-dest",
                "30.0",
                "127.0.0.1",
            ]
            for payload in dest_one_payloads:
                multi_args += [str(echo_one.port), payload.hex()]
            for payload in dest_two_payloads:
                multi_args += [str(echo_two.port), payload.hex()]
            output = through_echo(multi_args, 40, multi_label)
            try:
                result = json.loads(output)
            except json.JSONDecodeError as exc:
                raise RuntimeError(
                    f"{multi_label}: invalid client JSON {output!r}: {exc}"
                )
            want_replies = len(dest_one_payloads) + len(dest_two_payloads)
            if result.get("mode") != "two-dest":
                raise RuntimeError(
                    f"{multi_label}: client mode {result.get('mode')}, want two-dest"
                )
            if result.get("replies") != want_replies:
                raise RuntimeError(
                    f"{multi_label}: replies {result.get('replies')}, "
                    f"want {want_replies}"
                )
            want_ports = sorted([echo_one.port, echo_two.port])
            if result.get("ports") != want_ports:
                raise RuntimeError(
                    f"{multi_label}: ports {result.get('ports')}, want {want_ports}"
                )
            one_hits = echo_one.hit_count() - one_before
            two_hits = echo_two.hit_count() - two_before
            if one_hits != len(dest_one_payloads) or two_hits != len(dest_two_payloads):
                raise RuntimeError(
                    f"{multi_label}: echo hits {one_hits}/{two_hits}, "
                    f"want {len(dest_one_payloads)}/{len(dest_two_payloads)}"
                )
            print(
                f"PASS: {multi_label} ({want_replies} replies matched by "
                f"source port {echo_one.port}/{echo_two.port})",
                flush=True,
            )

            # Negative control: a dead SOCKS5 proxy must block the same non-53
            # UDP echo traffic instead of falling back to direct loopback
            # delivery.  The client exits 71 only on its bounded recv timeout.
            before = echo_one.hit_count()
            dead_udp = subprocess.run(
                proxy_prefix
                + [
                    str(dead_config_path),
                    sys.executable,
                    "-c",
                    UDP_ECHO_CLIENT,
                    "unconnected",
                    "5.0",
                    "127.0.0.1",
                    str(echo_one.port),
                    b"\x00dead-proxy-udp".hex(),
                ],
                env=proxy_env,
                capture_output=True,
                timeout=15,
            )
            hits = echo_one.hit_count() - before
            if dead_udp.returncode != 71 or hits != 0:
                raise RuntimeError(
                    "non-53 UDP through dead proxy on 127.0.0.1:"
                    f"{dead_port}: want timeout exit 71 with no echo hit, got "
                    f"exit {dead_udp.returncode}, hits={hits}\nstdout:\n"
                    + dead_udp.stdout.decode(errors="replace")
                    + "\nstderr:\n"
                    + dead_udp.stderr.decode(errors="replace")
                )
            print(
                "PASS: non-53 UDP fails through dead proxy on 127.0.0.1:"
                f"{dead_port} (exit {dead_udp.returncode})",
                flush=True,
            )

            # Socket API behavior through the live proxy, one bounded client
            # process per check so each failure has a clear diagnostic label.
            api_payloads = [
                b"api\x00payload\xff-"
                + bytes([index])
                + bytes(range(index, index + 24))
                for index in range(8)
            ]
            api_hex = [payload.hex() for payload in api_payloads]

            def run_api(label, mode):
                output = through_echo(
                    [
                        sys.executable,
                        "-c",
                        UDP_API_CLIENT,
                        mode,
                        "127.0.0.1",
                        str(echo_one.port),
                        *api_hex,
                    ],
                    40,
                    label,
                )
                try:
                    result = json.loads(output)
                except json.JSONDecodeError as exc:
                    raise RuntimeError(
                        f"{label}: invalid client JSON {output!r}: {exc}"
                    )
                if result.get("mode") != mode:
                    raise RuntimeError(
                        f"{label}: client mode {result.get('mode')}, want {mode}"
                    )
                return result

            label = "UDP bind(127.0.0.1, 0) + getsockname through proxy"
            result = run_api(label, "bind")
            if (
                result.get("family") != socket.AF_INET
                or result.get("address") != "127.0.0.1"
                or not isinstance(result.get("port"), int)
                or not 1 <= result["port"] <= 65535
                or result.get("stable") is not True
            ):
                raise RuntimeError(f"{label}: unexpected result {result}")
            print(f"PASS: {label} (127.0.0.1:{result['port']})", flush=True)

            label = "UDP poll readiness through proxy"
            result = run_api(label, "poll")
            if result.get("ready") is not True:
                raise RuntimeError(f"{label}: unexpected result {result}")
            print(f"PASS: {label}", flush=True)

            label = "UDP nonblocking EAGAIN/readiness through proxy"
            result = run_api(label, "nonblock")
            if result.get("ready") is not True:
                raise RuntimeError(f"{label}: unexpected result {result}")
            print(f"PASS: {label}", flush=True)

            label = "UDP sendmsg/recvmsg through proxy"
            result = run_api(label, "msg")
            want_source = ["127.0.0.1", echo_one.port]
            if result.get("source") != want_source:
                raise RuntimeError(f"{label}: source {result}, want {want_source}")
            print(f"PASS: {label} (source 127.0.0.1:{echo_one.port})", flush=True)

            label = "UDP MSG_PEEK through proxy"
            result = run_api(label, "peek")
            if result.get("peeks") != 2:
                raise RuntimeError(f"{label}: unexpected result {result}")
            print(f"PASS: {label} (peek preserved datagram)", flush=True)

            label = "UDP connected shutdown EOPNOTSUPP through proxy"
            result = run_api(label, "shutdown")
            if result.get("peer") != want_source or result.get("steps") != 3:
                raise RuntimeError(f"{label}: unexpected result {result}")
            print(
                f"PASS: {label} (association intact after all how values)", flush=True
            )

            label = "UDP dup/dup2 through proxy"
            result = run_api(label, "dup")
            if result.get("exchanges") != 6:
                raise RuntimeError(f"{label}: unexpected result {result}")
            print(f"PASS: {label} (shared association across copies)", flush=True)
        finally:
            echo_one.close()
            echo_two.close()
            if local_proxy is not None:
                local_proxy.close()

        # Default DNS-over-TCP through the single SOCKS5 proxy: with dns.tcp
        # omitted (standard true), port 53 datagrams use ordinary TCP CONNECT
        # tunnels with 2-byte length framing rather than UDP ASSOCIATE.
        dns_tcp_cases = [
            (
                "DNS-over-TCP connected hostname via synthetic DNS",
                "connected",
                "ns1.cloudflare.com",
                "53",
                "cloudflare.com",
                False,
            ),
            (
                "DNS-over-TCP unconnected literal IP",
                "unconnected",
                "1.1.1.1",
                "53",
                "example.com",
                True,
            ),
        ]
        for label, mode, host, port, query_name, literal in dns_tcp_cases:
            output = through_dns_tcp(
                [
                    sys.executable,
                    "-c",
                    UDP_DNS_CLIENT,
                    mode,
                    host,
                    port,
                    query_name,
                ],
                40,
                label,
            )
            try:
                result = json.loads(output)
            except json.JSONDecodeError as exc:
                raise RuntimeError(f"{label}: invalid client JSON {output!r}: {exc}")
            resolved = result["resolved"]
            source_ip, source_port = result["source"]
            peer = result["peer"]
            answers = result["answers"]
            if literal:
                if resolved != [host]:
                    raise RuntimeError(f"{label}: resolved {resolved}, want [{host}]")
                if source_ip != host or source_port != int(port):
                    raise RuntimeError(
                        f"{label}: reply source {source_ip}:{source_port}, want {host}:{port}"
                    )
            else:
                if not resolved or not all(
                    is_synthetic(address) for address in resolved
                ):
                    raise RuntimeError(
                        f"{label}: resolved {resolved}, want synthetic 198.18.0.0/15"
                    )
                if source_ip != resolved[0] or source_port != int(port):
                    raise RuntimeError(
                        f"{label}: reply source {source_ip}:{source_port}, "
                        f"want synthetic {resolved[0]}:{port}"
                    )
            if mode == "connected":
                if peer is None or peer != [resolved[0], int(port)]:
                    raise RuntimeError(
                        f"{label}: getpeername {peer}, want [{resolved[0]}, {port}]"
                    )
            elif peer is not None:
                raise RuntimeError(
                    f"{label}: unconnected socket unexpectedly has peer {peer}"
                )
            if not answers:
                raise RuntimeError(f"{label}: DNS response had no A records")
            for address in answers:
                ipaddress.IPv4Address(address)
            print(
                f"PASS: {label} ({source_ip}:{source_port}, "
                f"{len(answers)} A record(s))",
                flush=True,
            )

    print(
        "PASS: live e2e test completed "
        "(TCP/HTTPS, remote DNS, --resolve, UDP, UDP echo/API and DNS-over-TCP)."
    )


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        sys.exit(1)
