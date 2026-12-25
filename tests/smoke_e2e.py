#!/usr/bin/env python3
"""Live end-to-end test through a real SOCKS5 proxy.

Checks TCP/HTTPS, synthetic remote DNS and --resolve through the configured
proxy.  The offline localnet/localname/DNAT checks run separately via
`task e2e-local`, which `task e2e` invokes first.
"""

import ipaddress
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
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


def live_config(host, port, user, password):
    dns = "dns: {proxy: true, remote_subnet: 198.18.0.0/15}"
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

    print(
        "PASS: live e2e test completed "
        "(TCP/HTTPS, remote DNS and --resolve)."
    )


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        sys.exit(1)
