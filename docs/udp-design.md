# UDP over SOCKS5 design

This document records the agreed scope and configuration decisions for UDP
support. Stage 1 covers boundaries and configuration only; observable socket
semantics, the shim/broker contract and implementation details are defined in
later stages.

## Pre-existing scaffolding

The working tree already contained uncommitted UDP scaffolding before Stage 1.
It is preserved as-is:

- `internal/broker/broker.go`
  - Adds the `ConnectUDP` (`4`) request opcode.
  - Extends `Server` with `token`, `nextID`, `associations` and `assocWG`, and
    initializes them in `New()`.
  - Adds `randomToken()` for unique abstract Unix socket names.
  - Adds UDP association shutdown defers in `Serve()`.
  - Handles `ConnectUDP` in `handle()` and closes the association if sending
    the reply with the passed descriptor fails.
- `internal/chain/chain.go`
  - Extracts `socks5Negotiate()`, `socks5Address()` and
    `readSOCKS5Address()` from the existing SOCKS5 `CONNECT` path.
  - Adds `UDPRelay` and `UDPAssociate()`, which requires a single `socks5`
    proxy and opens a `UDP ASSOCIATE` control connection.
- `internal/broker/udp.go` (new file)
  - Defines the `SOCK_SEQPACKET` socketpair framing (`udpHeaderSize = 8`,
    `udpFlagDest`, `udpMaxDatagram = 65536`) and `udpAssociation`.
  - Adds `newUDPAssociation()`, `removeUDP()`, `closeUDPAssociations()`,
    `close()`, `ensureRelay()`, `readApp()`, `sendDirect()`, `sendProxied()`,
    `readRelay()`, `readDirect()`, `writeResponse()`, `responseIP()`,
    `socks5UDPDatagram()` and `parseSOCKS5UDP()`.
  - Uses the existing `Server.destination()` routing and supports direct
    destinations alongside the single SOCKS5 relay.

## MVP scope

- Outgoing IPv4 UDP (`AF_INET`/`SOCK_DGRAM`) from dynamically linked Linux
  applications running with the `LD_PRELOAD` shim.
- One SOCKS5 proxy with `UDP ASSOCIATE`; the TCP control connection stays open
  for the lifetime of the association.
- Client scenarios: connected UDP (`connect` followed by `send`/`recv` or
  `read`/`write`) and unconnected UDP (`sendto`/`recvfrom`,
  `sendmsg`/`recvmsg`) to one or more destinations, including request/response
  exchanges.
- Server scenarios: applications that bind an IPv4 UDP socket and exchange
  datagrams with peers, including receiving requests on a bound port and
  replying to them. Exact `bind()` and local-port semantics, including sockets
  that only bind and wait without an outgoing datagram, are fixed in Stage 2.
- Existing routing rules (`localnet`, `localname`, `/etc/hosts`, `DNAT` and
  remote DNS mappings) remain part of the design. Direct destinations are
  normal rule-based exceptions, not a fallback for proxied traffic.

## Configuration

No new YAML field is added for UDP. The existing single SOCKS5 entry works for
both TCP and UDP:

```yaml
proxies:
  - type: socks5
    host: 127.0.0.1
    port: 1080
```

`internal/config/config.go` already accepts this format: `Proxy.Type` allows
`socks5`, `Host` must be numeric IPv4, and `Port` must be 1–65535. The same
entry (including optional `username`/`password`) is used for the TCP control
connection and the UDP relay. The `PXY_SOCKS5_HOST`/`PXY_SOCKS5_PORT` shortcut
also produces the same single SOCKS5 proxy. A `socks5://...` URL is not a
configuration format and is not accepted.

## Unsupported proxy types and chains

For covered UDP operations, proxied UDP requires exactly one proxy and its
type must be `socks5`. Any other configuration is unsupported and produces an
explicit error with no direct fallback:

- `http`, `socks4` or `raw` as the single proxy;
- more than one proxy, even if one of them is `socks5`;
- a chain mode that cannot be served by the single SOCKS5 hop.

All three chain modes (`strict`, `dynamic`, `random`) are accepted when the
configuration has exactly one `socks5` proxy. With one proxy they resolve to
the same single hop; `random` requires `chain.length: 1` (the config parser
already rejects a larger length). The TCP chain-selection algorithm is
unchanged.

Error visibility depends on the covered UDP scenario:

- A connected socket with a default destination can establish and validate its
  association during activation (for example at `connect()` or first send), so
  the shim can report a configuration, broker or `UDP ASSOCIATE` error there.
- An unconnected socket without a default destination may only discover an
  unsupported configuration or relay failure when the first proxied datagram
  is sent. The error is then asynchronous (datagram loss and diagnostics)
  until the Stage 5 error-signaling contract is defined; synchronous delivery
  is not promised.

## Security and coverage limitations

`LD_PRELOAD` interception is not a sandbox or firewall and does not guarantee
that all traffic is proxied. In particular, the following remain outside the
MVP unless separately evaluated:

- IPv6 sockets and IPv6 traffic;
- statically linked binaries or programs bypassing libc networking;
- `io_uring` and direct system calls;
- sockets inherited already open or passed between processes;
- libc calls, socket options or event-loop registrations not explicitly covered
  by the agreed API matrix in Stage 2.
