#!/usr/bin/env python3
"""Offline smoke: real HTTP requests must bypass a dead proxy only by rule."""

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


def main():
    launcher = os.environ["PROXYCHAINS_SMOKE_LAUNCHER"]
    library = os.environ["PROXYCHAINS_SMOKE_LIB"]
    curl = shutil.which("curl")
    if not curl:
        raise RuntimeError("curl is required")
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("PROXYCHAINS_") and key != "LD_PRELOAD"
    }
    env["PROXYCHAINS_LIB"] = library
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
            stack.enter_context(
                tempfile.TemporaryDirectory(prefix="proxychains-smoke-")
            )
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
        config = temp / "proxychains.yaml"
        base = (
            "chain: {mode: strict}\n"
            "dns: {proxy: true}\n"
            "timeouts: {connect: 500ms, read: 500ms}\n"
            "proxies:\n"
            f"  - {{type: socks5, host: 127.0.0.1, port: {dead_port}}}\n"
        )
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
            "2",
            "--max-time",
            "5",
            "--resolve",
            f"smoke.invalid:{port}:127.0.0.1",
            f"http://smoke.invalid:{port}{path}",
        ]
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
            f"localnet: [{{network: 127.0.0.0/8, port: {dead_port}}}]\n",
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
    print(
        "PASS: localnet/localname smoke completed; local server and temporary YAML removed."
    )


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        sys.exit(1)
