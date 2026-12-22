# UDP over SOCKS5 design

This document records the agreed scope, configuration and application-visible
semantics for UDP support. Stage 1 covers boundaries and configuration; Stage 2
covers observable socket semantics and the API matrix. The shim/broker contract
and implementation details are defined in later stages.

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

## Stage 2: UDP socket state model

This section fixes the state model for a covered IPv4 `SOCK_DGRAM` socket. It
is a contract for the shim and does not choose the activation moment: early
activation (at socket creation) and lazy activation (at `connect()`, `bind()`
or first send) are both valid, decided in Stage 3.

The requested states are two layers:

- **Logical endpoint state:** `created`, `bound`, `connected`, `disconnected`.
  These follow the application's calls and exist before any broker traffic.
- **Transport state:** `activated` (backed by a broker association and a Unix
  `SOCK_SEQPACKET` endpoint) and `closed` (terminal).

`bound`, `connected` and `disconnected` are attributes that can coexist with
`activated`; the tables below list them as named states for clarity and show
the combined transitions explicitly. Activation never clears a recorded local
bind or default peer. A failed activation returns an error and leaves the
previous logical state unchanged; it never causes a direct send fallback.

### Data ownership

| Owner | Holds | Sharing / lifetime |
| --- | --- | --- |
| Shim state (process memory) | Per-fd entry pointing to a shared socket object: logical state, shadow `bind` address (IP/port), default peer, `O_NONBLOCK`/`FD_CLOEXEC` flags, activation lock, reference count, original-vs-Unix fd identity. | `dup`/`dup2`/`dup3`/`F_DUPFD*` share the object; the entry and object are per-process and are not automatically shared across `fork`. Reused fd numbers get a fresh entry (never match a stale entry). |
| Kernel fd | Original `AF_INET` `SOCK_DGRAM` fd before activation; after activation the application fd is the Unix `SOCK_SEQPACKET` endpoint obtained from the broker. | Descriptor table and open-file description semantics are kernel-owned and shared across `dup` and `fork`; closing one duplicate does not destroy the object while another reference lives. |
| Broker association | Broker-side `SOCK_SEQPACKET` peer, association id, optional default destination, SOCKS5 control connection and relay UDP socket, optional direct UDP socket. | Created only on activation. Its lifetime ends on EOF/close of the last application-side endpoint fd (including kernel copies inherited by `fork`) or on broker shutdown; shim memory is never authoritative for broker resources. |

### State table

| State | Typical entry | Allowed calls (covered API) | Data owner | Error / invariant |
| --- | --- | --- | --- | --- |
| `created` | `socket(AF_INET, SOCK_DGRAM, 0)` | `setsockopt`/`getsockopt`, `fcntl`, `getsockname` (`0.0.0.0:0`), `bind`, `connect`, `sendto`, `sendmsg`, `recvfrom`, `recvmsg`, `dup*`, `close`. `send`/`write` without a destination fails. | Shim entry with no bind/peer and no association; original IPv4 kernel fd. | Calls are native/libc or shim-handled. `send`/`write` on unconnected socket returns `EDESTADDRREQ`. No broker error is possible before activation. |
| `bound` | Successful `bind()` (support and exact semantics fixed in 2.4). | All `created` calls; `getsockname()` returns the recorded local address; send/receive as unconnected. | Shim records shadow local IP/port; kernel fd still owns the real descriptor (or the association if already activated). | `bind` failure (e.g. `EADDRINUSE`, `EADDRNOTAVAIL`, `EINVAL`, or explicit unsupported error) leaves state `created`. Cannot report a fake successful bind if it cannot be honored. |
| `connected` | Successful `connect()` with IPv4 peer (details in 2.2). | `send`, `recv`, `read`, `write`, `sendmsg`/`recvmsg`, plus `sendto`/`recvfrom` according to 2.7; `getpeername()` returns the default peer; `connect(AF_UNSPEC)` disconnects. | Shim records default peer; association if activated stores the default destination; kernel fd is original or Unix endpoint. | Activation or proxy failure at this transition returns the agreed error (broker/RPC failure currently `ECONNREFUSED`; final mapping in Stage 5) and leaves `created`/`bound`. Re-connect to another peer follows 2.2. |
| `disconnected` | `connect(AF_UNSPEC)` from `connected` (details in 2.3). | Same as `bound`/unconnected: `sendto`, `recvfrom`, `sendmsg`/`recvmsg`, `bind` if allowed, reconnect. `send`/`write` returns `EDESTADDRREQ`; `getpeername` returns `ENOTCONN`. | Shim default peer cleared; existing association may be retained or recreated per 2.3, but its owner remains the broker. | `connect(AF_UNSPEC)` succeeds even when a previous peer existed; no direct fallback. Failed calls do not invent a peer. |
| `activated` | Successful broker association from any non-closed state (timing per Stage 3). Logical bind/peer attributes are preserved. | All operations covered by the Stage 2 API matrix route through the shim and Unix `SOCK_SEQPACKET` frames; `poll`/`select`/`epoll`, `dup`, `close` according to 2.9/Stage 13. Unsupported options/calls fail explicitly rather than silently claiming success. | Shim owns routing state and frame format; broker association owns relay/direct sockets and lifecycle; kernel owns the replaced Unix fd and its flags. | Activation failure leaves prior state unchanged and returns an error (no direct bypass). After successful activation, datagram delivery errors may be asynchronous (Stage 5); unknown/unsupported configuration returns an explicit error where observable. |
| `closed` | Successful `close()` of the last reference to the socket object (or process exit). | None on this descriptor: subsequent calls return `EBADF`. A new socket reusing the fd number starts at `created`. | Shim entry removed; kernel fd closed; if this was the last inherited/duplicated endpoint, broker association closes and releases relay/direct fds and goroutines. | `close` itself returns 0; double close on a reused fd must not touch the old object. Broker teardown is asynchronous and not reported as a data error. |

### Transition rules

| Transition | Trigger | Side effects | On failure |
| --- | --- | --- | --- |
| `created` → `bound` | `bind()` | Validate/record local address per 2.4; no association required. | Stay `created`, return libc/errno. |
| `created`/`bound` → `connected` | `connect(IPv4)` | Store default peer; activate if the chosen strategy does so. | Stay in previous state, return activation/argument error. |
| `connected` → `disconnected` | `connect(AF_UNSPEC)` | Clear default peer; retain association only per 2.3. | Stay `connected` if call fails. |
| `disconnected` → `connected` | `connect(IPv4)` | Store new default peer. | Stay `disconnected`, return error. |
| any non-closed state → `activated` | Activation hook (early or first covered send/connect per Stage 3) | Request `ConnectUDP`, receive broker fd, replace application fd preserving flags; logical state preserved. | Previous state unchanged; covered call returns error; original fd remains owned by shim. |
| `bound`/`activated` → `activated` with new bind | `bind()` if supported after activation | Update shadow bind/local address; broker association may need update per 2.4. | Previous bind retained, return error. |
| any non-closed state → `closed` | Last `close()`/process exit | Remove shim entry; close kernel fd; broker sees EOF on last copy and tears down association. | Closed descriptor yields `EBADF` on later ops; no direct fallback. |

Unsupported calls in any state use the explicit error chosen in the Stage 2 API
matrix (2.8), and event-loop/fd-sharing restrictions are fixed in 2.9.
