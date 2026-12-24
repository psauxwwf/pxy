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
        "(TCP/HTTPS, remote DNS, --resolve, UDP and DNS-over-TCP)."
    )


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        sys.exit(1)
