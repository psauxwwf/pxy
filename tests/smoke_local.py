#!/usr/bin/env python3
"""Offline e2e: local HTTP/UDP requests must bypass a dead proxy only by rule."""

import contextlib
import http.server
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading


# curl resolves localhost internally and --resolve also bypasses getaddrinfo.
# CPython's HTTP client exercises the actual libc hostname interception path.
HTTP_CLIENT = """
import errno, http.client, sys
try:
    conn = http.client.HTTPConnection("localhost", int(sys.argv[1]), timeout=3)
    conn.request("GET", sys.argv[2])
    response = conn.getresponse()
    body = response.read()
    conn.close()
except OSError as exc:
    if exc.errno == errno.ECONNREFUSED:
        sys.exit(70)
    raise
if response.status != 200:
    raise RuntimeError("unexpected HTTP status: %s" % response.status)
sys.stdout.buffer.write(body)
"""


UDP_CLIENT = """
import socket, sys
mode, host, port, token = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4].encode("ascii")
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
# The config connect/read budget is 500ms; 2s leaves margin for the broker
# handshake and scheduling while keeping blocked-path tests bounded.
sock.settimeout(2.0)
try:
    infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)
    if not infos:
        raise OSError("no IPv4 address")
    addr = (infos[0][4][0], port)
    if mode == "connected":
        sock.connect(addr)
        sock.send(token)
        data = sock.recv(2048)
    else:
        sock.sendto(token, addr)
        data, _ = sock.recvfrom(2048)
except socket.timeout:
    # A proxied datagram dropped by the dead proxy leaves the local receive
    # waiting until this timeout. Only this condition proves fail-closed UDP.
    sys.exit(71)
except OSError as exc:
    # getaddrinfo, shim, or other infrastructure failures must not look like
    # a blocked datagram.
    print("UDP client infrastructure error: %s" % exc, file=sys.stderr)
    sys.exit(73)
if data != token:
    sys.exit(72)
sys.stdout.buffer.write(data)
"""


def alternate_port(port, *excluded):
    """Return a valid 1..65535 port distinct from port and excluded ports."""
    avoid = {port, *excluded}
    for offset in range(1, 65536):
        candidate = (port + offset - 1) % 65535 + 1
        if candidate not in avoid:
            return candidate
    raise RuntimeError("could not choose an alternate port")


def main():
    launcher = os.environ["PXY_SMOKE_LAUNCHER"]
    library = os.environ["PXY_SMOKE_LIB"]
    curl = shutil.which("curl")
    if not curl:
        raise RuntimeError("curl is required")
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("PXY_") and key != "LD_PRELOAD"
    }
    env["PXY_LIB"] = library
    token = secrets.token_hex(24).encode("ascii")
    path = "/" + token.decode("ascii")
    hits = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            if self.path != path:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(token)))
            self.end_headers()
            self.wfile.write(token)

        def log_message(self, *_args):
            pass

    # Reserve a non-listening port for the entire run. It cannot be taken by a
    # real proxy between tests; local connects to it get ECONNREFUSED.
    with contextlib.ExitStack() as stack:
        temp = Path(
            stack.enter_context(tempfile.TemporaryDirectory(prefix="pxy-smoke-"))
        )
        dead_proxy = stack.enter_context(
            socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        )
        dead_proxy.bind(("127.0.0.1", 0))
        dead_port = dead_proxy.getsockname()[1]
        server = stack.enter_context(
            http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        )
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        stack.callback(thread.join)
        stack.callback(server.shutdown)
        udp_socket = stack.enter_context(
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        )
        udp_socket.bind(("127.0.0.1", 0))
        udp_socket.settimeout(0.1)
        udp_port = udp_socket.getsockname()[1]
        wrong_http_port = alternate_port(port, dead_port, udp_port)
        wrong_udp_port = alternate_port(udp_port, port, dead_port)
        udp_hits = []
        udp_stop = threading.Event()

        def serve_udp():
            while not udp_stop.is_set():
                try:
                    data, addr = udp_socket.recvfrom(2048)
                except socket.timeout:
                    continue
                except OSError:
                    break
                udp_hits.append(data)
                try:
                    udp_socket.sendto(data, addr)
                except OSError:
                    pass

        udp_thread = threading.Thread(target=serve_udp, daemon=True)
        udp_thread.start()
        stack.callback(udp_thread.join)
        stack.callback(udp_stop.set)
        config = temp / "pxy.yaml"
        base = (
            "chain: {mode: strict}\n"
            "dns: {proxy: true}\n"
            "timeouts: {connect: 500ms, read: 500ms}\n"
            "proxies:\n"
            f"  - {{type: socks5, host: 127.0.0.1, port: {dead_port}}}\n"
        )

        def curl_args_for(resolved_ip):
            return [
                curl,
                "--disable",
                "--noproxy",
                "*",
                "-4",
                "--fail",
                "--silent",
                "--show-error",
                "--connect-timeout",
                "2",
                "--max-time",
                "5",
                "--resolve",
                f"smoke.invalid:{port}:{resolved_ip}",
                f"http://smoke.invalid:{port}{path}",
            ]

        curl_args = curl_args_for("127.0.0.1")
        hostname_args = [sys.executable, "-c", HTTP_CLIENT, str(port), path]

        def request(label, args, rules=None, blocked_code=None):
            before = len(hits)
            if rules is not None:
                config.write_text(base + rules, encoding="utf-8")
                args = [launcher, "--quiet", "--file", str(config)] + args
            result = subprocess.run(args, env=env, capture_output=True, timeout=10)
            if blocked_code is not None:
                # A config/launcher error is not evidence of fail-closed network
                # behavior. Require the client's connection-refused exit code.
                if result.returncode != blocked_code or len(hits) != before:
                    raise RuntimeError(
                        f"{label}: expected blocked request (exit {blocked_code}, no HTTP hit), "
                        f"got exit {result.returncode}, hits={len(hits) - before}\n"
                        + result.stderr.decode(errors="replace")
                    )
            elif (
                result.returncode != 0
                or result.stdout != token
                or len(hits) != before + 1
            ):
                raise RuntimeError(
                    f"{label}: expected the local server's exact response, "
                    f"got exit {result.returncode}, body={result.stdout!r}, hits={len(hits) - before}\n"
                    + result.stderr.decode(errors="replace")
                )
            print(f"PASS: {label}", flush=True)

        def udp_request(label, mode, host, token, rules=None, blocked_code=None):
            before = len(udp_hits)
            args = [
                sys.executable,
                "-c",
                UDP_CLIENT,
                mode,
                host,
                str(udp_port),
                token.decode("ascii"),
            ]
            if rules is not None:
                config.write_text(base + rules, encoding="utf-8")
                args = [launcher, "--quiet", "--file", str(config)] + args
            result = subprocess.run(args, env=env, capture_output=True, timeout=10)
            if blocked_code is not None:
                if result.returncode != blocked_code or len(udp_hits) != before:
                    raise RuntimeError(
                        f"{label}: expected blocked datagram (exit {blocked_code}, no UDP hit), "
                        f"got exit {result.returncode}, hits={len(udp_hits) - before}\n"
                        + result.stderr.decode(errors="replace")
                    )
            elif (
                result.returncode != 0
                or result.stdout != token
                or len(udp_hits) != before + 1
            ):
                raise RuntimeError(
                    f"{label}: expected the local UDP echo's exact response, "
                    f"got exit {result.returncode}, body={result.stdout!r}, "
                    f"hits={len(udp_hits) - before}\n"
                    + result.stderr.decode(errors="replace")
                )
            print(f"PASS: {label}", flush=True)

        request("local HTTP server reachable (curl --resolve)", curl_args)
        request("no localnet: dead proxy blocks request", curl_args, "", blocked_code=7)
        request(
            "localnet: matching network and port bypass proxy",
            curl_args,
            f"localnet: [{{network: 127.0.0.0/8, port: {port}}}]\n",
        )
        request(
            "localnet: omitted port matches every port",
            curl_args,
            "localnet: [{network: 127.0.0.0/255.0.0.0}]\n",
        )
        request(
            "localnet: wrong port does not bypass proxy",
            curl_args,
            f"localnet: [{{network: 127.0.0.0/8, port: {wrong_http_port}}}]\n",
            blocked_code=7,
        )
        request(
            "localnet: unrelated network does not bypass proxy",
            curl_args,
            "localnet: [{network: 192.0.2.0/24}]\n",
            blocked_code=7,
        )
        request("local HTTP server reachable through libc DNS", hostname_args)
        request(
            "no localname: dead proxy blocks request",
            hostname_args,
            "",
            blocked_code=70,
        )
        request(
            "localname: exact hostname bypasses proxy",
            hostname_args,
            "localname: [localhost]\n",
        )
        request(
            "localname: case and trailing dot normalized",
            hostname_args,
            "localname: ['LOCALHOST.']\n",
        )
        request(
            "localname: wildcard does not match bare parent",
            hostname_args,
            "localname: ['*.localhost']\n",
            blocked_code=70,
        )
        request(
            "localname: unrelated hostname does not bypass proxy",
            hostname_args,
            "localname: [other.invalid]\n",
            blocked_code=70,
        )
        dnat_ip = "203.0.113.10"
        dnat_rule = f"dnat: [{{from: '{dnat_ip}:{port}', to: '127.0.0.1:{port}'}}]\n"
        request(
            "DNAT + localnet: rewritten local server bypasses proxy",
            curl_args_for(dnat_ip),
            dnat_rule + "localnet: [{network: 127.0.0.0/8}]\n",
        )
        request(
            "DNAT without localnet: dead proxy still blocks",
            curl_args_for(dnat_ip),
            dnat_rule,
            blocked_code=7,
        )
        request(
            "DNAT wrong from port keeps destination proxied",
            curl_args_for(dnat_ip),
            f"dnat: [{{from: '{dnat_ip}:{wrong_http_port}', to: '127.0.0.1:{port}'}}]\n"
            "localnet: [{network: 127.0.0.0/8}]\n",
            blocked_code=7,
        )
        udp_token = secrets.token_hex(24).encode("ascii")
        udp_request(
            "local UDP echo server reachable",
            "unconnected",
            "127.0.0.1",
            udp_token,
        )
        udp_request(
            "UDP no localnet: dead proxy drops datagram",
            "unconnected",
            "127.0.0.1",
            udp_token,
            rules="",
            blocked_code=71,
        )
        udp_request(
            "UDP localnet: matching network and port bypass proxy",
            "unconnected",
            "127.0.0.1",
            udp_token,
            rules=f"localnet: [{{network: 127.0.0.0/8, port: {udp_port}}}]\n",
        )
        udp_request(
            "UDP localnet: dotted-mask network bypasses proxy",
            "unconnected",
            "127.0.0.1",
            udp_token,
            rules=f"localnet: [{{network: 127.0.0.0/255.0.0.0, port: {udp_port}}}]\n",
        )
        udp_request(
            "UDP localnet: omitted port matches every port",
            "unconnected",
            "127.0.0.1",
            udp_token,
            rules="localnet: [{network: 127.0.0.0/8}]\n",
        )
        udp_request(
            "UDP localnet: wrong port does not bypass proxy",
            "unconnected",
            "127.0.0.1",
            udp_token,
            rules=f"localnet: [{{network: 127.0.0.0/8, port: {wrong_udp_port}}}]\n",
            blocked_code=71,
        )
        udp_request(
            "UDP localnet: unrelated network does not bypass proxy",
            "unconnected",
            "127.0.0.1",
            udp_token,
            rules="localnet: [{network: 192.0.2.0/24}]\n",
            blocked_code=71,
        )
        udp_request(
            "UDP localname: exact hostname bypasses proxy",
            "unconnected",
            "localhost",
            udp_token,
            rules="localname: [localhost]\n",
        )
        udp_request(
            "UDP localname: wildcard does not match bare parent",
            "unconnected",
            "localhost",
            udp_token,
            rules="localname: ['*.localhost']\n",
            blocked_code=71,
        )
        udp_request(
            "UDP no localname: dead proxy drops hostname datagram",
            "unconnected",
            "localhost",
            udp_token,
            rules="",
            blocked_code=71,
        )
    print(
        "PASS: localnet/localname/DNAT/UDP e2e completed; local servers and temporary YAML removed."
    )


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        sys.exit(1)
