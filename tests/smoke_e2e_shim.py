#!/usr/bin/env python3
"""Live e2e shim scenarios through a real pxy launcher.

Exercises the minimal DNS-only UDP shim against the configured proxy:
- concurrent port-53 DNS-over-TCP queries using connected send/recv,
  unconnected sendto/recvfrom and sendmsg/recvmsg across worker threads;
- non-53 UDP staying a native libc socket even when the configured proxy is
  unreachable (no eager socket activation or proxy dependency).
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path


DNS_CLIENT = r"""
import json, os, socket, struct, sys, threading

mode = sys.argv[1]
host = sys.argv[2]
port = int(sys.argv[3])
query_name = sys.argv[4]
workers = int(sys.argv[5])
per_worker = int(sys.argv[6])

infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)
resolved = sorted({info[4][0] for info in infos})
if not resolved:
    raise RuntimeError("no IPv4 address for %s" % host)
dest = (resolved[0], port)

lock = threading.Lock()
results = []
errors = []

def build_query(txid):
    labels = b"".join(
        bytes([len(part)]) + part.encode("ascii")
        for part in query_name.split(".")
    ) + b"\x00"
    return (
        struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
        + labels
        + struct.pack("!HH", 1, 1)
    )

def exchange(sock, query, how):
    if how == 0:
        if sock.send(query) != len(query):
            raise RuntimeError("short send")
        data, source = sock.recvfrom(65535)
    elif how == 1:
        if sock.sendto(query, dest) != len(query):
            raise RuntimeError("short sendto")
        data, source = sock.recvfrom(65535)
    else:
        if sock.sendmsg([query], [], 0, dest) != len(query):
            raise RuntimeError("short sendmsg")
        data, _anc, flags, source = sock.recvmsg(65535)
        if flags & socket.MSG_TRUNC:
            raise RuntimeError("recvmsg truncated")
    if len(data) < 12:
        raise RuntimeError("short DNS response")
    rid, flags = struct.unpack("!HH", data[:4])
    if rid != struct.unpack("!H", query[:2])[0]:
        raise RuntimeError("DNS transaction id mismatch")
    if not flags & 0x8000 or flags & 0x000F:
        raise RuntimeError("invalid DNS response flags %#x" % flags)
    if source[0] != dest[0] or source[1] != dest[1]:
        raise RuntimeError("reply source %r, want %r" % (source, dest))
    return source

def worker(index):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(30.0)
        how = index % 3
        if how == 0:
            sock.connect(dest)
        for iteration in range(per_worker):
            txid = 0x4000 | ((index * 256 + iteration) & 0x0FFF)
            source = exchange(sock, build_query(txid), how)
            with lock:
                results.append({
                    "worker": index,
                    "iteration": iteration,
                    "how": how,
                    "source": [source[0], source[1]],
                })
        sock.close()
    except BaseException as exc:
        with lock:
            errors.append("worker %d: %s: %s" % (index, type(exc).__name__, exc))

threads = [
    threading.Thread(target=worker, args=(index,))
    for index in range(workers)
]
for thread in threads:
    thread.start()
for thread in threads:
    thread.join(timeout=60.0)
    if thread.is_alive():
        errors.append("worker thread hung")
if errors:
    raise RuntimeError("; ".join(errors[:8]))
if len(results) != workers * per_worker:
    raise RuntimeError(
        "completed %d queries, want %d" % (len(results), workers * per_worker)
    )
print(json.dumps({
    "mode": mode,
    "resolved": resolved,
    "queries": len(results),
}))
"""


NATIVE_CLIENT = r"""
import json, socket, sys

port = int(sys.argv[1])
token = sys.argv[2].encode("ascii")

unconnected = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
unconnected.settimeout(5.0)
dest = ("127.0.0.1", port)
if unconnected.sendto(token, dest) != len(token):
    raise RuntimeError("short sendto")
data, source = unconnected.recvfrom(2048)
if data != token or source != dest:
    raise RuntimeError("unconnected native UDP mismatch: %r from %r" % (data, source))
unconnected.close()

connected = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
connected.settimeout(5.0)
connected.connect(dest)
if connected.send(token) != len(token):
    raise RuntimeError("short send")
data = connected.recv(2048)
if data != token:
    raise RuntimeError("connected native UDP mismatch")
connected.close()

print(json.dumps({"native": True, "port": port}))
"""


class UDPEcho:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.1)
        self.port = self.sock.getsockname()[1]
        self.stop = threading.Event()
        self.hits = []
        self.errors = []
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
            self.hits.append(data)
            try:
                self.sock.sendto(data, addr)
            except OSError as exc:
                self.errors.append(str(exc))

    def close(self):
        self.stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=5.0)


def clean_env(library=None):
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("PXY_") and key != "LD_PRELOAD"
    }
    if library is not None:
        env["PXY_LIB"] = library
    return env


def yaml_string(value):
    return json.dumps(value, ensure_ascii=True)


def live_config(host, port, user, password):
    lines = [
        "chain: {mode: strict}",
        "dns: {proxy: true, remote_subnet: 198.18.0.0/15}",
        "timeouts: {connect: 15s, read: 30s}",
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


def parse_json(output, label):
    try:
        return json.loads(output)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"{label}: invalid client JSON {output!r}: {exc}")


def main():
    launcher = os.environ["PXY_SMOKE_LAUNCHER"]
    library = os.environ["PXY_SMOKE_LIB"]
    proxy_host = os.environ["PXY_SMOKE_PROXY_HOST"]
    proxy_port = int(os.environ["PXY_SMOKE_PROXY_PORT"])
    proxy_user = os.environ.get("PXY_SMOKE_PROXY_USER", "")
    proxy_password = os.environ.get("PXY_SMOKE_PROXY_PASSWORD", "")
    proxy_env = clean_env(library)
    proxy_prefix = [launcher, "--quiet", "--file"]

    with tempfile.TemporaryDirectory(prefix="pxy-smoke-e2e-shim-") as temp:
        config = Path(temp) / "pxy.yaml"
        config.write_text(
            live_config(proxy_host, proxy_port, proxy_user, proxy_password),
            encoding="utf-8",
        )
        dead_port = unused_local_tcp_port()
        dead_config_path = Path(temp) / "dead.yaml"
        dead_config_path.write_text(
            dead_config("127.0.0.1", dead_port), encoding="utf-8"
        )

        def run_client(config_path, code, args, timeout, label):
            return checked(
                proxy_prefix
                + [str(config_path), sys.executable, "-c", code]
                + [str(arg) for arg in args],
                proxy_env,
                timeout,
                label,
            )

        cases = [
            ("literal", "1.1.1.1", "example.com", True),
            ("hostname", "ns1.cloudflare.com", "cloudflare.com", False),
        ]
        for name, host, query_name, literal in cases:
            label = f"concurrent DNS-over-TCP {name}"
            result = parse_json(
                run_client(
                    config,
                    DNS_CLIENT,
                    [name, host, 53, query_name, 4, 3],
                    120,
                    label,
                ),
                label,
            )
            if result.get("mode") != name:
                raise RuntimeError(f"{label}: mode {result.get('mode')}, want {name}")
            if result.get("queries") != 12:
                raise RuntimeError(f"{label}: queries {result.get('queries')}, want 12")
            resolved = result.get("resolved", [])
            if literal:
                if resolved != [host]:
                    raise RuntimeError(f"{label}: resolved {resolved}, want [{host}]")
            elif not resolved:
                raise RuntimeError(f"{label}: no synthetic address")
            print(
                f"PASS: {label} (12 concurrent queries, connected/sendto/sendmsg)",
                flush=True,
            )

        echo = UDPEcho()
        try:
            token = f"native-{os.getpid()}"
            result = parse_json(
                run_client(
                    dead_config_path,
                    NATIVE_CLIENT,
                    [echo.port, token],
                    15,
                    "native non-53 UDP with dead proxy",
                ),
                "native non-53 UDP with dead proxy",
            )
            if result.get("native") is not True:
                raise RuntimeError(f"native non-53 UDP unexpected result: {result}")
            if len(echo.hits) != 2:
                raise RuntimeError(f"UDP echo got {len(echo.hits)} hits, want 2")
            if echo.errors:
                raise RuntimeError(f"UDP echo errors: {echo.errors}")
            print(
                "PASS: non-53 UDP stays native and works through dead proxy "
                f"(connected + unconnected, port {echo.port})",
                flush=True,
            )
        finally:
            echo.close()

    print(
        "PASS: shim live e2e completed (concurrent DNS-over-TCP and native non-53 UDP)."
    )


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        sys.exit(1)
