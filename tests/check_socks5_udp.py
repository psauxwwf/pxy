#!/usr/bin/env python3
"""Check whether a SOCKS5 server supports UDP ASSOCIATE.

The script performs SOCKS5 method negotiation (no-auth and optional
username/password authentication), requests UDP ASSOCIATE, and by default
sends a DNS query through the returned UDP relay to verify that datagrams are
actually forwarded.

Usage examples:
  check_socks5_udp.py socks5://user:pass@127.0.0.1:1080
  check_socks5_udp.py socks5://127.0.0.1:1080 --no-probe
  check_socks5_udp.py 127.0.0.1 1080 --no-probe

Exit codes:
  0 - UDP ASSOCIATE supported (and probe succeeded unless --no-probe)
  1 - connection, authentication or UDP ASSOCIATE failed
  2 - UDP ASSOCIATE succeeded, but the UDP relay probe failed
"""

import argparse
import ipaddress
import os
import socket
import struct
import sys
from urllib.parse import unquote, urlsplit

SOCKS_VERSION = 5
CMD_UDP_ASSOCIATE = 3
ATYP_IPV4 = 1
ATYP_DOMAIN = 3
ATYP_IPV6 = 4

REPLY_NAMES = {
    0x00: "succeeded",
    0x01: "general SOCKS server failure",
    0x02: "connection not allowed by ruleset",
    0x03: "network unreachable",
    0x04: "host unreachable",
    0x05: "connection refused",
    0x06: "TTL expired",
    0x07: "command not supported",
    0x08: "address type not supported",
}


class SocksError(Exception):
    pass


def recv_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise SocksError("unexpected EOF from SOCKS5 server")
        data.extend(chunk)
    return bytes(data)


def encode_addr(host, port):
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raw = host.encode("idna")
        if not raw or len(raw) > 255:
            raise SocksError(f"invalid domain name: {host!r}")
        return bytes([ATYP_DOMAIN, len(raw)]) + raw + struct.pack("!H", port)
    if ip.version == 4:
        return bytes([ATYP_IPV4]) + ip.packed + struct.pack("!H", port)
    if ip.version == 6:
        return bytes([ATYP_IPV6]) + ip.packed + struct.pack("!H", port)
    raise SocksError(f"unsupported address: {host!r}")


def read_addr_with_atyp(sock, atyp):
    if atyp == ATYP_IPV4:
        addr = socket.inet_ntop(socket.AF_INET, recv_exact(sock, 4))
    elif atyp == ATYP_DOMAIN:
        length = recv_exact(sock, 1)[0]
        if length == 0:
            raise SocksError("empty domain name in SOCKS5 reply")
        addr = recv_exact(sock, length).decode("ascii", errors="replace")
    elif atyp == ATYP_IPV6:
        addr = socket.inet_ntop(socket.AF_INET6, recv_exact(sock, 16))
    else:
        raise SocksError(f"unsupported ATYP in SOCKS5 reply: {atyp:#x}")
    port = struct.unpack("!H", recv_exact(sock, 2))[0]
    return addr, port


def authenticate(sock, username, password):
    methods = [0x00] if username is None else [0x00, 0x02]
    sock.sendall(bytes([SOCKS_VERSION, len(methods), *methods]))
    version, method = recv_exact(sock, 2)
    if version != SOCKS_VERSION:
        raise SocksError(f"not a SOCKS5 server: reply version {version}")
    if method == 0xFF:
        raise SocksError("SOCKS5 server accepted none of the offered auth methods")
    if method == 0x00:
        return "no-auth"
    if method == 0x02:
        if username is None:
            raise SocksError("server requires username/password authentication")
        user = username.encode("utf-8")
        secret = password.encode("utf-8")
        if len(user) > 255 or len(secret) > 255:
            raise SocksError("username/password must be at most 255 bytes")
        sock.sendall(bytes([0x01, len(user)]) + user + bytes([len(secret)]) + secret)
        auth_version, status = recv_exact(sock, 2)
        if auth_version != 0x01:
            raise SocksError(f"invalid username/password auth version: {auth_version}")
        if status != 0x00:
            raise SocksError("username/password authentication failed")
        return "username/password"
    raise SocksError(f"unsupported SOCKS5 authentication method: {method:#x}")


def udp_associate(sock):
    # 0.0.0.0:0 tells the server that the client address is not known yet.
    request = bytes([SOCKS_VERSION, CMD_UDP_ASSOCIATE, 0x00]) + encode_addr(
        "0.0.0.0", 0
    )
    sock.sendall(request)
    version, reply, reserved, atyp = recv_exact(sock, 4)
    if version != SOCKS_VERSION:
        raise SocksError(f"invalid UDP ASSOCIATE reply version: {version}")
    if reply != 0x00:
        name = REPLY_NAMES.get(reply, "unknown error")
        raise SocksError(f"UDP ASSOCIATE failed: 0x{reply:02x} ({name})")
    if reserved != 0x00:
        raise SocksError(f"invalid reserved byte in reply: {reserved:#x}")
    relay_host, relay_port = read_addr_with_atyp(sock, atyp)
    if relay_host in ("0.0.0.0", "::"):
        relay_host = sock.getpeername()[0]
    if relay_port == 0:
        raise SocksError("server returned UDP relay port 0")
    return relay_host, relay_port


def build_dns_query(name, txid):
    try:
        raw_txid = txid.to_bytes(2, "big")
    except OverflowError:
        raise SocksError("DNS transaction id must fit in 16 bits")
    labels = []
    for label in name.rstrip(".").split("."):
        raw = label.encode("ascii")
        if not raw or len(raw) > 63:
            raise SocksError(f"invalid DNS label: {label!r}")
        labels.append(bytes([len(raw)]) + raw)
    qname = b"".join(labels) + b"\x00"
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    question = qname + struct.pack("!HH", 1, 1)
    return header + question


def parse_socks5_udp(packet):
    if len(packet) < 4:
        raise SocksError("short SOCKS5 UDP datagram")
    reserved = struct.unpack("!H", packet[:2])[0]
    fragment, atyp = packet[2], packet[3]
    if reserved != 0:
        raise SocksError(f"non-zero SOCKS5 UDP reserved bytes: {reserved:#x}")
    if fragment != 0:
        raise SocksError(f"fragmented SOCKS5 UDP reply (FRAG={fragment:#x})")
    offset = 4
    if atyp == ATYP_IPV4:
        if len(packet) < offset + 4 + 2:
            raise SocksError("short IPv4 SOCKS5 UDP reply")
        addr = socket.inet_ntop(socket.AF_INET, packet[offset : offset + 4])
        offset += 4
    elif atyp == ATYP_DOMAIN:
        if len(packet) < offset + 1:
            raise SocksError("short domain SOCKS5 UDP reply")
        length = packet[offset]
        offset += 1
        if len(packet) < offset + length + 2:
            raise SocksError("short domain SOCKS5 UDP reply")
        addr = packet[offset : offset + length].decode("ascii", errors="replace")
        offset += length
    elif atyp == ATYP_IPV6:
        if len(packet) < offset + 16 + 2:
            raise SocksError("short IPv6 SOCKS5 UDP reply")
        addr = socket.inet_ntop(socket.AF_INET6, packet[offset : offset + 16])
        offset += 16
    else:
        raise SocksError(f"unsupported ATYP in SOCKS5 UDP reply: {atyp:#x}")
    port = struct.unpack("!H", packet[offset : offset + 2])[0]
    payload = packet[offset + 2 :]
    return addr, port, payload


def probe_udp(relay_host, relay_port, probe_host, probe_port, probe_name, timeout):
    infos = socket.getaddrinfo(relay_host, relay_port, 0, socket.SOCK_DGRAM)
    if not infos:
        raise SocksError(f"cannot resolve UDP relay {relay_host}:{relay_port}")
    family, socktype, proto, _canonname, relay_sockaddr = infos[0]
    udp = socket.socket(family, socktype, proto)
    try:
        udp.settimeout(timeout)
        txid = int.from_bytes(os.urandom(2), "big")
        query = build_dns_query(probe_name, txid)
        datagram = b"\x00\x00\x00" + encode_addr(probe_host, probe_port) + query
        udp.sendto(datagram, relay_sockaddr)
        while True:
            packet, source = udp.recvfrom(65535)
            try:
                addr, port, payload = parse_socks5_udp(packet)
            except SocksError:
                continue
            if len(payload) < 12:
                continue
            rid, flags = struct.unpack("!HH", payload[:4])
            if rid != txid or not (flags & 0x8000):
                continue
            rcode = flags & 0x000F
            return addr, port, rcode, source
    finally:
        udp.close()


def parse_target(target, port_arg, user_arg, password_arg):
    if "://" not in target:
        if port_arg is None:
            raise SocksError("port is required when target is not a socks5:// URL")
        return target, port_arg, user_arg, password_arg

    parsed = urlsplit(target)
    if parsed.scheme not in ("socks5", "socks5h"):
        raise SocksError(f"unsupported proxy scheme: {parsed.scheme!r}")
    if not parsed.hostname:
        raise SocksError("missing host in SOCKS5 URL")
    try:
        port = parsed.port
    except ValueError as exc:
        raise SocksError(f"invalid port in SOCKS5 URL: {exc}") from exc
    if port is None:
        raise SocksError("missing port in SOCKS5 URL")
    if not 1 <= port <= 65535:
        raise SocksError(f"port out of range: {port}")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise SocksError("unexpected path, query or fragment in SOCKS5 URL")
    if port_arg is not None:
        raise SocksError("do not pass a separate port with a socks5:// URL")
    if parsed.username is not None:
        user = unquote(parsed.username)
        password = unquote(parsed.password or "")
    else:
        user, password = user_arg, password_arg
    return parsed.hostname, port, user, password


def main():
    parser = argparse.ArgumentParser(
        description="Check SOCKS5 UDP ASSOCIATE support and optionally probe the UDP relay"
    )
    parser.add_argument(
        "target",
        help="SOCKS5 server as host or socks5://[user:pass@]host:port",
    )
    parser.add_argument(
        "port",
        nargs="?",
        type=int,
        help="SOCKS5 server port when target is a plain host",
    )
    parser.add_argument("--user", help="username for SOCKS5 username/password auth")
    parser.add_argument(
        "--password", default="", help="password for SOCKS5 username/password auth"
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="operation timeout in seconds (default: 5)",
    )
    parser.add_argument(
        "--no-probe",
        action="store_true",
        help="only check UDP ASSOCIATE reply, do not send a UDP probe",
    )
    parser.add_argument(
        "--probe-host",
        default="1.1.1.1",
        help="UDP destination host (default: 1.1.1.1)",
    )
    parser.add_argument(
        "--probe-port", type=int, default=53, help="UDP destination port (default: 53)"
    )
    parser.add_argument(
        "--probe-name",
        default="example.com",
        help="DNS name queried by the UDP probe (default: example.com)",
    )
    args = parser.parse_args()

    try:
        host, port, username, password = parse_target(
            args.target, args.port, args.user, args.password
        )
    except SocksError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    tcp = None
    try:
        tcp = socket.create_connection((host, port), timeout=args.timeout)
        tcp.settimeout(args.timeout)
        print(f"[1/3] TCP connected to {host}:{port}")

        method = authenticate(tcp, username, password)
        print(f"[2/3] SOCKS5 authentication OK ({method})")

        relay_host, relay_port = udp_associate(tcp)
        print(f"[3/3] UDP ASSOCIATE OK, relay {relay_host}:{relay_port}")
    except (OSError, SocksError) as exc:
        if tcp is not None:
            tcp.close()
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    if args.no_probe:
        if tcp is not None:
            tcp.close()
        print("RESULT: UDP ASSOCIATE supported (probe skipped)")
        return 0

    try:
        addr, port, rcode, source = probe_udp(
            relay_host,
            relay_port,
            args.probe_host,
            args.probe_port,
            args.probe_name,
            args.timeout,
        )
        print(
            f"[4/4] UDP relay probe OK: DNS reply via {addr}:{port} "
            f"(RCODE={rcode}, UDP source {source[0]}:{source[1]})"
        )
        print("RESULT: UDP ASSOCIATE supported and UDP relay works")
        return 0
    except (OSError, SocksError) as exc:
        print(
            f"FAIL: UDP ASSOCIATE succeeded, but UDP probe failed: {exc}",
            file=sys.stderr,
        )
        return 2
    finally:
        if tcp is not None:
            tcp.close()


if __name__ == "__main__":
    sys.exit(main())
