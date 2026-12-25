#!/usr/bin/env python3
"""Offline e2e: local HTTP/UDP requests and port-53 DNS rules against a dead proxy."""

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
host, port, path = sys.argv[1], int(sys.argv[2]), sys.argv[3]
try:
    conn = http.client.HTTPConnection(host, port, timeout=3)
    conn.request("GET", path)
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
        data, source = sock.recvfrom(2048)
        # Reply source must match the original peer (including reverse DNAT)
        # so a connected socket accepts the datagram.
        if source[0] != addr[0] or source[1] != addr[1]:
            print("connected UDP source mismatch: got %r, want %r" % (source, addr), file=sys.stderr)
            sys.exit(75)
    else:
        sock.sendto(token, addr)
        data, _ = sock.recvfrom(2048)
except socket.timeout:
    # A proxied DNS-over-TCP datagram dropped by the dead proxy leaves the
    # local receive waiting until this timeout (fail-closed).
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


def http_client_args(host, port, path):
    return [sys.executable, "-c", HTTP_CLIENT, host, str(port), path]


def discover_wildcard_hostname():
    """Pick a dotted loopback hostname from /etc/hosts for a wildcard match.

    The broker resolves localname rules through the system resolver, so a
    name listed as 127.0.0.1 in /etc/hosts resolves locally without network
    access or system changes. Deriving the pattern from that name keeps the
    positive wildcard test portable across distro /etc/hosts spellings.
    """
    try:
        lines = (
            Path("/etc/hosts")
            .read_text(encoding="utf-8", errors="replace")
            .splitlines()
        )
    except OSError as exc:
        raise RuntimeError(f"cannot read /etc/hosts for localname wildcard test: {exc}")
    for line in lines:
        fields = line.split("#", 1)[0].split()
        if len(fields) < 2 or fields[0] != "127.0.0.1":
            continue
        for raw_name in fields[1:]:
            name = raw_name.lower().rstrip(".")
            if (
                not name
                or name.startswith(".")
                or name.endswith(".")
                or "." not in name
            ):
                continue
            return name, "*" + name[name.index(".") :]
    raise RuntimeError(
        "no dotted 127.0.0.1 hostname in /etc/hosts for positive localname wildcard test"
    )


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
        hostname_args = http_client_args("localhost", port, path)
        wildcard_host, wildcard_pattern = discover_wildcard_hostname()
        wildcard_http_args = http_client_args(wildcard_host, port, path)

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

        def udp_request(label, mode, host, token, port=udp_port, rules=None, blocked_code=None):
            before = len(udp_hits)
            args = [
                sys.executable,
                "-c",
                UDP_CLIENT,
                mode,
                host,
                str(port),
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
        # localnet is matched as an OR over all entries; no first-match
        # shadowing exists, so a later matching rule still bypasses.
        request(
            "localnet: nonmatching rules followed by matching rule bypass proxy",
            curl_args,
            "localnet: [\n"
            "  {network: 192.0.2.0/24},\n"
            f"  {{network: 127.0.0.0/8, port: {wrong_http_port}}},\n"
            f"  {{network: 127.0.0.0/8, port: {port}}},\n"
            "]\n",
        )
        request(
            "localnet: multiple nonmatching rules stay proxied",
            curl_args,
            "localnet: [\n"
            "  {network: 192.0.2.0/24},\n"
            f"  {{network: 127.0.0.0/8, port: {wrong_http_port}}},\n"
            "]\n",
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
        request(
            f"localname: nonmatching entry then wildcard {wildcard_pattern} bypasses proxy",
            wildcard_http_args,
            f"localname: [other.invalid, '{wildcard_pattern}']\n",
        )
        request(
            "localname: nonmatching wildcard then matching exact host bypasses proxy",
            hostname_args,
            "localname: ['*.invalid', localhost]\n",
        )
        request(
            "localname: multiple nonmatching rules stay proxied",
            wildcard_http_args,
            "localname: [other.invalid, '*.invalid', localhost]\n",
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
        request(
            "DNAT: port-specific rule wins over earlier address-only rule",
            curl_args_for(dnat_ip),
            "dnat: [\n"
            f"  {{from: '{dnat_ip}', to: '127.0.0.1:{wrong_http_port}'}},\n"
            f"  {{from: '{dnat_ip}:{port}', to: '127.0.0.1:{port}'}},\n"
            "]\n"
            "localnet: [{network: 127.0.0.0/8}]\n",
        )
        request(
            "DNAT: first matching port-specific rule wins",
            curl_args_for(dnat_ip),
            "dnat: [\n"
            f"  {{from: '{dnat_ip}:{port}', to: '127.0.0.1:{port}'}},\n"
            f"  {{from: '{dnat_ip}:{port}', to: '127.0.0.1:{wrong_http_port}'}},\n"
            "]\n"
            "localnet: [{network: 127.0.0.0/8}]\n",
        )
        request(
            "DNAT: omitted destination port preserves original port",
            curl_args_for(dnat_ip),
            "dnat: [\n"
            f"  {{from: '{dnat_ip}', to: '127.0.0.1'}},\n"
            "]\n"
            "localnet: [{network: 127.0.0.0/8}]\n",
        )
        request(
            "DNAT: nonmatching address rule keeps destination proxied",
            curl_args_for(dnat_ip),
            "dnat: [\n"
            f"  {{from: '203.0.113.99:{port}', to: '127.0.0.1:{port}'}},\n"
            "]\n"
            "localnet: [{network: 127.0.0.0/8}]\n",
            blocked_code=7,
        )
        udp_token = secrets.token_hex(24).encode("ascii")
        # Ports other than 53 are not intercepted before lazy activation: the
        # socket stays native and works even while the configured proxy is dead,
        # regardless of localnet/localname rules.
        udp_request(
            "non-53 UDP stays native with dead proxy",
            "unconnected",
            "127.0.0.1",
            udp_token,
            port=udp_port,
            rules="",
        )
        udp_request(
            "non-53 connected UDP stays native with dead proxy",
            "connected",
            "127.0.0.1",
            udp_token,
            port=udp_port,
            rules="",
        )
        udp_request(
            "non-53 UDP localname resolves local echo through native socket",
            "unconnected",
            "localhost",
            udp_token,
            port=udp_port,
            rules="localname: [localhost]\n",
        )
        # Port-53 datagrams activate the lazy DNS association. Direct rules
        # (DNAT + localnet) bypass the dead proxy and restore the reply source.
        udp_dnat_rule = (
            f"dnat: [{{from: '{dnat_ip}:53', to: '127.0.0.1:{udp_port}'}}]\n"
        )
        direct_rules = udp_dnat_rule + "localnet: [{network: 127.0.0.0/8}]\n"
        udp_request(
            "UDP port-53 DNAT + localnet uses direct route",
            "unconnected",
            dnat_ip,
            udp_token,
            port=53,
            rules=direct_rules,
        )
        udp_request(
            "UDP port-53 connected DNAT + localnet restores source",
            "connected",
            dnat_ip,
            udp_token,
            port=53,
            rules=direct_rules,
        )
        # Without a direct rule, proxied port-53 UDP travels as DNS-over-TCP
        # through the dead proxy and must fail closed instead of falling back.
        udp_request(
            "UDP port-53 without localnet fails through dead proxy",
            "unconnected",
            dnat_ip,
            udp_token,
            port=53,
            rules="",
            blocked_code=71,
        )

    print(
        "PASS: localnet/localname/DNAT and port-53 UDP e2e completed; local servers and temporary YAML removed."
    )


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        sys.exit(1)
