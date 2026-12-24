# UDP over SOCKS5 design

This document records the agreed scope, configuration and application-visible
semantics for UDP support. Stage 1 covers boundaries and configuration; Stage 2
covers observable socket semantics and the API matrix. The shim/broker contract
and implementation details are defined in later stages. The final section
records the DNS-over-TCP exception for proxied UDP port 53.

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
- DNS-only exception: proxied application UDP datagrams whose effective
  destination port is 53 may travel as DNS-over-TCP over ordinary TCP
  `CONNECT` chains (2-byte big-endian length framing) by default; `dns.tcp:
  false` keeps `UDP ASSOCIATE` for a single SOCKS5 proxy, while chains that
  cannot use `UDP ASSOCIATE` still use DNS-over-TCP. This is not general
  UDP-over-TCP.
- Client scenarios: connected UDP (`connect` followed by `send`/`recv` or
  `read`/`write`) and unconnected UDP (`sendto`/`recvfrom`,
  `sendmsg`/`recvmsg`) to one or more destinations, including request/response
  exchanges.
- Server-like scenarios: applications that bind an IPv4 UDP socket and then
  later connect or send (bind + later-send), and receive replies to those
  datagrams on the same association. Sockets that only call `bind()` and wait
  for unsolicited incoming packets without any outgoing datagram are excluded
  from the MVP (2.6). Exact `bind()` and local-port semantics are fixed in
  Stage 2.
- Existing routing rules (`localnet`, `localname`, `/etc/hosts`, `DNAT` and
  remote DNS mappings) remain part of the design. Direct destinations are
  normal rule-based exceptions, not a fallback for proxied traffic.

## Configuration

The existing single SOCKS5 entry works for both TCP and UDP without extra
configuration:

```yaml
proxies:
  - type: socks5
    host: 127.0.0.1
    port: 1080
```

The DNS-over-TCP exception adds one optional field, `dns.tcp` (default
`true`). Proxied port-53 UDP datagrams use DNS-over-TCP through the chain by
default; setting `dns.tcp: false` keeps `UDP ASSOCIATE` for a single SOCKS5
proxy. Chains without a single SOCKS5 proxy still use DNS-over-TCP for port 53
automatically. `dns.remote_subnet` remains configurable (default
`198.18.0.0/15`; legacy integers `0`–`255` still mean `N.0.0.0/8`).

`internal/config/config.go` accepts this format: `Proxy.Type` allows `socks5`,
`Host` may be a numeric IPv4 address or DNS hostname, and `Port` must be
1–65535. The same entry (including optional `username`/`password`) is used for
the TCP control connection and the UDP relay. The
`PXY_SOCKS5_HOST`/`PXY_SOCKS5_PORT` shortcut also produces the same single
SOCKS5 proxy. A `socks5://...` URL is also accepted by the YAML parser.

## Unsupported proxy types and chains

For covered UDP operations, non-DNS proxied UDP requires exactly one proxy and
its type must be `socks5`. Any other configuration is unsupported for those
destinations and produces an explicit error with no direct fallback:

- `http`, `socks4` or `raw` as the single proxy;
- more than one proxy, even if one of them is `socks5`;
- a chain mode that cannot be served by the single SOCKS5 hop.

The exception is proxied UDP to port 53: it uses DNS-over-TCP over ordinary
`CONNECT` on all of these chains by default, including a single SOCKS5 proxy
unless `dns.tcp: false` opts it back into `UDP ASSOCIATE`. Direct port-53
destinations remain direct UDP.

All three chain modes (`strict`, `dynamic`, `random`) are accepted when the
configuration has exactly one `socks5` proxy. With one proxy and
`chain.length: 1` they resolve to the same single hop; `chain.length: 0`
automatically uses all configured proxies, and the config parser rejects any
`chain.length` larger than the proxy count.

Error visibility depends on the covered UDP scenario:

- Stage 3.4 chooses early activation at socket creation. A covered
  `socket(AF_INET, SOCK_DGRAM, ...)` therefore contacts the broker, so broker
  reachability or socketpair allocation failure is reported synchronously by
  `socket()` (currently `ECONNREFUSED` for broker/RPC failure; final mapping in
  Stage 5) with no direct fallback. There is no covered socket on which
  `socket()` succeeds while the broker is unavailable.
- Once the socket exists, `bind()` is local and does not need the broker
  (2.4). A connected socket validates its default destination and, when
  proxied, ensures a live relay at IPv4 `connect()`, so a configuration or
  `UDP ASSOCIATE` error is reported there. When the initial default destination
  will use DNS-over-TCP (effective port 53 on a CONNECT-only chain or with
  the default `dns.tcp`), eager relay validation and setup are skipped; the
  query itself dials the chain and reports failures as datagram loss.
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
is a contract for the shim. Stage 3.4 chooses early activation: a covered
`socket(...)` returns a socket that is already in the combined
`created`+`activated` state, with a broker association but no default
destination or relay yet (Stage 3.4 fixes the activation moment, rollback and
the wording adjustments that follow from this choice). `bind()` is a local
operation and never triggers or requires broker work (2.4). An IPv4
`connect()` always exposes validation at the `connect()` call as fixed in 2.2,
even though the association was created earlier by `socket()`.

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
| Shim state (process memory) | Per-fd entry pointing to a shared socket object: logical state, shadow `bind` address (IP/port), default peer, socket options, `O_NONBLOCK`, activation lock, reference count, original-vs-Unix fd identity and activation state. Each descriptor has its own fd number, entry generation and `FD_CLOEXEC` flag. | `dup`/`dup2`/`dup3`/`F_DUPFD*` share the object; the entry and object are per-process and are not automatically shared across `fork`. A `fork` copies the table and objects as a snapshot; `exec` discards all shim state (2.9). Reused fd numbers get a fresh entry with a new generation (never match a stale entry). |
| Kernel fd | Under early activation (Stage 3.4) the initial native `AF_INET` fd exists only inside `socket()` before its fd number is replaced by the Unix `SOCK_SEQPACKET` endpoint obtained from the broker; all application descriptors sharing the object refer to that endpoint. While a local or automatic bind is recorded, a hidden `AF_INET` reservation socket bound to that address/port keeps the port reserved per 2.4. | Descriptor table and open-file description semantics are kernel-owned and shared across `dup` and `fork`; closing one duplicate does not destroy the object while another reference lives. `exec` keeps only descriptors without `FD_CLOEXEC`, without their shim state. The hidden reservation fd is shim-owned, not application-visible, inherited by `fork`, and always `FD_CLOEXEC` (2.9). |
| Broker association | Broker-side `SOCK_SEQPACKET` peer, association id, mutable optional default destination, SOCKS5 control connection and relay UDP socket, optional direct UDP socket. | Created only on activation. Its lifetime ends on EOF/close of the last application-side endpoint fd (including kernel copies inherited by `fork` or surviving `exec`) or on broker shutdown; shim memory is never authoritative for broker resources. |

### State table

| State | Typical entry | Allowed calls (covered API) | Data owner | Error / invariant |
| --- | --- | --- | --- | --- |
| `created` | `socket(AF_INET, SOCK_DGRAM, 0)` | `setsockopt`/`getsockopt`, `fcntl`, `getsockname` (`0.0.0.0:0`), `bind`, `connect`, `sendto`, `sendmsg`, `recvfrom`, `recvmsg`, `dup*`, `close`. `send`/`write` without a destination fails. | Logical entry state; under early activation (Stage 3.4) `socket()` also immediately activates it: shim entry with no bind/peer, broker association with no default destination or relay, and application fd referring to the Unix `SOCK_SEQPACKET` endpoint. No reservation fd exists until bind or automatic bind. | `send`/`write` on unconnected socket returns `EDESTADDRREQ`. Broker failure is reported by `socket()` itself; after `socket()` returns, the created+activated socket has no association-level error pending until a broker operation is requested. |
| `bound` | Successful `bind()` (semantics in 2.4). | All `created` calls; `getsockname()` returns the recorded local address; send/receive as unconnected. | Shim records shadow local IP/port; a hidden reservation `AF_INET` fd holds the address/port in the kernel. | `bind` failure (e.g. `EADDRINUSE`, `EADDRNOTAVAIL`, `EINVAL`, `EAFNOSUPPORT` or reservation-fd failure) leaves the previous state unchanged. Cannot report a fake successful bind if it cannot be honored. |
| `connected` | Successful `connect()` with IPv4 peer (details in 2.2). | `send`, `recv`, `read`, `write`, `sendmsg`/`recvmsg`, plus `sendto`/`recvfrom` according to 2.7; `getpeername()` returns the default peer; `connect(AF_UNSPEC)` disconnects. | Shim records default peer; the existing broker association stores the default destination; kernel fd is the Unix endpoint. | Argument, validation or proxy failure at this transition returns the agreed error (broker/RPC failure currently `ECONNREFUSED`; final mapping in Stage 5) and leaves the previous state and peer unchanged. Re-connect validates the candidate before committing a new peer and reuses the live association (2.2). |
| `disconnected` | `connect(AF_UNSPEC)` from `connected` (details in 2.3). | Same as `bound`/unconnected: `sendto`, `recvfrom`, `sendmsg`/`recvmsg`, reconnect; `bind` returns `EINVAL` once a local bind is recorded per 2.4. `send`/`write` returns `EDESTADDRREQ`; `getpeername` returns `ENOTCONN`. | Shim default peer and connected filter cleared; a live association is preserved (not recreated or closed) per 2.3, but its owner remains the broker. | `connect(AF_UNSPEC)` succeeds even when a previous peer existed; no direct fallback. Failed calls do not invent a peer. |
| `activated` | Broker association created inside covered `socket()` (early activation, Stage 3.4). Logical bind/peer attributes are empty at creation and preserved across later transitions. | All operations covered by the Stage 2 API matrix route through the shim and Unix `SOCK_SEQPACKET` frames; `poll`/`select`/`epoll`, `dup`, `close` according to 2.9/Stage 13. Unsupported options/calls fail explicitly rather than silently claiming success. | Shim owns routing state and frame format; broker association owns relay/direct sockets and lifecycle; kernel owns the Unix endpoint, shared by all descriptors of the object, and its flags. | Activation failure makes `socket()` fail with no socket/fd returned (no direct bypass). After successful activation, datagram delivery errors may be asynchronous (Stage 5); unknown/unsupported configuration returns an explicit error where observable. |
| `closed` | Successful `close()` of a descriptor; the socket object closes when its last descriptor is released in this process (or on process exit). | None on this descriptor: subsequent calls return `EBADF`. A new socket reusing the fd number starts at `created`. | Shim entry removed; kernel fd closed; if this was the last inherited/duplicated endpoint copy across processes, broker association closes and releases relay/direct fds and goroutines. | `close` itself returns 0; double close on a reused fd must not touch the old object. Broker teardown is asynchronous and not reported as a data error. |

### Transition rules

| Transition | Trigger | Side effects | On failure |
| --- | --- | --- | --- |
| `created` → `bound` | `bind()` | Validate/record local address per 2.4; no association required. | Stay `created`, return libc/errno. |
| `created`/`bound` → `connected` | `connect(IPv4)` | Validate candidate, commit default peer and ensure the association/relay is ready per 2.2. | Stay in previous state with no peer, return argument/validation/activation error. |
| `connected` → `connected` | `connect(IPv4)` (same or another peer) | Validate candidate first; same peer is idempotent, another peer atomically replaces the default peer; reuse the live association per 2.2. | Stay `connected` with the previous peer and association. |
| `connected` → `disconnected` | `connect(AF_UNSPEC)` | Clear default peer and connected filter; preserve shadow bind and a live association without recreating it per 2.3. | Stay `connected` with the previous peer and association; only invalid arguments fail. |
| no-peer state → same state | `connect(AF_UNSPEC)` from `created`, `bound` or `disconnected` | Idempotent success; no peer, filter or association change. | Stay in the same no-peer state; only invalid arguments fail. |
| `disconnected` → `connected` | `connect(IPv4)` | Validate candidate, commit new default peer and ensure/reuse association and relay per 2.2. | Stay `disconnected` with no peer, return error. |
| any non-closed state → `activated` | Early activation inside covered `socket(AF_INET, SOCK_DGRAM, ...)` before returning the fd (Stage 3.4; no later lazy activation transaction) | Request `ConnectUDP` with zero IP/port (no default destination), receive broker fd and replace the not-yet-returned native fd number with the Unix `SOCK_SEQPACKET` endpoint, preserving `O_NONBLOCK` (`SOCK_NONBLOCK`) and `FD_CLOEXEC` (`SOCK_CLOEXEC`). No application-visible descriptors exist yet; logical state preserved. | `socket()` fails with error, returns no fd, closes the native fd and any received fd; no shim entry remains; no direct fallback. |
| unbound `activated` → `activated` with bind | First `bind()` on an early-activated socket still logically `created` with no recorded bind (normal path under Stage 3.4) | Create a hidden reservation socket, apply shadow bind options, validate/record shadow bind per 2.4; existing association unchanged and no broker RPC. | Stay unbound and activated with the previous association, return error; any new reservation fd is closed. A socket that already has a recorded bind returns `EINVAL`. |
| any non-closed state → `closed` | Last `close()`/process exit | Remove shim entry; close kernel fd; broker sees EOF on last copy and tears down association. | Closed descriptor yields `EBADF` on later ops; no direct fallback. |

### `connect()` with an IPv4 destination (2.2)

This applies to `connect(fd, addr, len)` on a covered `AF_INET`/`SOCK_DGRAM`
socket when `addr->sa_family == AF_INET`, from `created`, `bound`,
`disconnected` or `connected`. `AF_UNSPEC` disconnect is defined in 2.3;
non-IPv4 families and non-datagram sockets keep the existing libc path
unchanged.

**Arguments and edge cases**

- The shim requires `addr != NULL` and `len >= sizeof(struct sockaddr_in)`;
  trailing bytes beyond the structure are ignored. Null or short addresses are
  delegated to libc so the native error is preserved and no state changes.
- `sin_port == 0` is rejected with `EINVAL` before validation or peer update.
  Zero port is the Stage 4 "no destination" sentinel in the broker request;
  rejecting it explicitly avoids recording a peer that cannot be relayed. This
  is a documented deviation from Linux's permissive/odd zero-port behavior.
- `sin_addr == 0.0.0.0` is passed to the broker as an ordinary IPv4 address
  under the normal `destination()` rules; it is not implicitly rewritten to
  loopback. Multicast, broadcast and other special addresses follow 2.8.
- IPv6 (`AF_INET6`) is not covered and is not translated into IPv4.

**When the peer is committed and validation happens**

`connect(IPv4)` uses a candidate peer and commits it only after broker
validation succeeds:

1. Check the arguments above.
2. Under early activation (Stage 3.4) the socket already has an association
   created by `socket()` with no default destination; ask the broker through
   the Stage 4 control exchange to validate the candidate and prepare the
   association for it without changing the old default yet. No new
   `ConnectUDP` association or fd is created and no application fd is replaced
   by this call.
3. The broker validates `destination()` for the candidate (including unknown
   synthetic DNS addresses, a zero port produced by `DNAT`, and routing) and,
   when the candidate is proxied, validates that the configuration is a single
   SOCKS5 proxy and ensures a live relay, performing `UDP ASSOCIATE` if the
   association has no live relay yet. A direct candidate needs broker routing
   validation only, not a proxy handshake.
4. Only after the whole check succeeds does the shim commit the default peer
   in the socket object and the broker association, with no fd adoption or
   replacement, and return `0`. The validation and commit form one atomic
   association update as seen by other operations on the socket; on failure
   the old default, filter and any live relay remain unchanged and no
   candidate-only relay/direct socket is left behind.

Broker reachability is checked earlier, synchronously at covered `socket()`
creation (Stage 3.4). Configuration of a proxied destination, routing and the
initial proxy `UDP ASSOCIATE` are checked synchronously at a covered IPv4
`connect()`, even though the association was created without a peer. A live
relay is not re-probed or recreated on every subsequent send. For an
unconnected socket with no default destination, configuration/routing and
relay checks still wait for the first send as described in Stage 1.

Validation is limited to the pxy layer: broker reachability, supported
configuration for a proxied candidate, route resolution and relay setup. No
probe datagram is sent to the remote destination, so a successful `connect()`
is still a "lucky connect": it does not prove that the remote host or service
is reachable. ICMP/relay loss and remote failures remain asynchronous
(Stage 5), though a later send/receive may observe them.

On any failure, the previous logical state, committed peer and existing
association are left unchanged; any candidate-only relay/direct setup is
rolled back, the association and Unix endpoint created by `socket()` remain
usable, and there is no direct fallback. The current error for broker/RPC/proxy
failure is `ECONNREFUSED`, with the final mapping fixed in Stage 5; invalid
arguments use the libc `errno` above. From `created`/`bound`/`disconnected`
the socket stays in that state; from `connected` the old peer remains in use.

**Repeated `connect()` and association reuse**

A healthy live association is reused for all repeated IPv4 connects on the
same socket. Changing the peer does not create a new `SOCK_SEQPACKET`
socketpair and does not force a new `UDP ASSOCIATE`: one SOCKS5 UDP relay can
serve multiple destinations through the per-datagram destination header, and
the direct route can reuse its association sockets. The broker updates or
represents the candidate default through the control exchange chosen in
Stage 4 without recreating the association.

- **Same peer:** idempotent success. The peer is not changed, no new relay or
  `UDP ASSOCIATE` is performed, and queued datagrams/descriptor flags are
  untouched. If the association is dead, the call fails instead of pretending
  it is a fresh healthy association (Stage 6.8: never recreated).
- **Different peer:** the candidate is validated first under the old peer;
  on success the new peer is committed atomically and is what `getpeername()`
  reports afterwards, while the live association/relay is retained. Switching
  between direct and proxied candidates is allowed when the configuration
  supports it and lazily ensures the needed relay/direct socket. On validation
  failure the old peer and association remain usable and the call returns an
  error.
- **Dead association:** if the previous association has failed, a repeated
  `connect()` fails: Stage 6.8 chose the error over recreation, and a dead
  association is never revived on an existing socket. It never silently falls
  back to direct networking; failure leaves the last committed peer unchanged.

**Nonblocking sockets and concurrency**

On Linux, a UDP `connect()` usually returns immediately and does not use
`EINPROGRESS`. The shim preserves that observable result: on a covered socket
with `O_NONBLOCK` set, `connect(IPv4)` still performs the synchronous broker
validation/activation above and returns `0` or an error, not `EINPROGRESS`.
It may therefore block up to the configured broker/proxy timeouts like the
existing proxied TCP `connect()`. `O_NONBLOCK` and `FD_CLOEXEC` are preserved
across fd replacement, and all later I/O remains nonblocking. Concurrent
`connect()`/send/close calls are serialized per socket so fd replacement and
peer commit are observed atomically, as detailed in 2.9.

### `connect(AF_UNSPEC)` disconnect (2.3)

This applies to `connect(fd, addr, len)` on a covered `AF_INET`/`SOCK_DGRAM`
socket when `addr != NULL`, `len >= sizeof(sa_family_t)` and
`addr->sa_family == AF_UNSPEC`, from any non-closed logical state. Other
families and non-datagram sockets keep the existing libc path unchanged (2.2).

**Address length and argument checks**

- Unlike IPv4 `connect()`, which requires `len >= sizeof(struct sockaddr_in)`,
  `AF_UNSPEC` requires only the family field: `addr != NULL` and
  `len >= sizeof(sa_family_t)` (2 bytes on Linux). Lengths from 2 through 15
  and larger lengths are all accepted; bytes after `sa_family` are ignored.
  Conventional callers pass `sizeof(struct sockaddr)` or
  `sizeof(struct sockaddr_storage)`, and both are valid.
- Null `addr` (`EFAULT`) and `len < sizeof(sa_family_t)` (`EINVAL`) are
  delegated to libc so the native error is preserved. No peer, filter or
  association state changes on failure.
- `AF_UNSPEC` carries no address or port; any bytes after `sa_family` are
  ignored. On a covered IPv4 socket this is a disconnect operation, not a
  transition to IPv6; IPv6 remains uncovered (2.2).
- On a `closed` fd, normal `EBADF` applies. No other failure is defined: the
  transition is local and does not depend on the broker or proxy.

**Reset of the default peer and association lifetime**

- From `connected`, disconnect clears the shim's default peer and transitions
  to `disconnected`. The recorded local bind (shadow `bind`) is not cleared by
  disconnect; its exact semantics are fixed in 2.4/2.5.
- From `created`, `bound` or an already `disconnected` socket (no peer), the
  call is an idempotent success and leaves the socket without a peer; no peer
  is invented and the logical state is unchanged.
- Disconnect never triggers activation or any broker work: every covered
  socket is already activated at `socket()` creation (Stage 3.4), and
  disconnect performs no `ConnectUDP` RPC, no `UDP ASSOCIATE` and no
  relay/direct socket setup. It succeeds synchronously even when the broker has
  since become unavailable or UDP configuration for a future destination is
  unsupported; those failures surface at the next IPv4 `connect()` or send per
  Stage 1 and 2.2, not at disconnect.
- The association, its `SOCK_SEQPACKET` endpoint, any live SOCKS5 control
  connection/relay and any direct socket are preserved, not recreated or
  closed. No new `UDP ASSOCIATE` is performed. The broker's optional default
  destination is cleared through the Stage 4 control exchange or is never
  consulted again because every post-disconnect send carries an explicit
  destination (`udpFlagDest`). Queued datagrams are not flushed or discarded.
- Disconnect leaves a healthy association available for a later
  `connect(IPv4)` per 2.2. If the association is dead, disconnect itself still
  succeeds; the next send or `connect()` then fails (Stage 6.8). Association
  teardown remains tied to the last fd `close()` or broker shutdown (2.9,
  Stage 7).

**Effect on connected filtering and sending**

- Disconnect removes the connected-peer filter. While connected, receives
  accept only datagrams from the default peer per 2.7; after disconnect,
  `recvfrom`/`recvmsg` accept datagrams from any source and report the actual
  source address (subject to the 9.7 address mapping). Datagrams already
  queued from the old peer remain readable and keep that peer as their source.
- Outgoing datagrams must carry an explicit IPv4 destination:
  `sendto`/`sendmsg` with a destination succeed and route each datagram under
  the normal rules. `send`/`write`, `sendto` with a null destination and
  `sendmsg` without `msg_name` fail with `EDESTADDRREQ`, matching Linux. They
  do not fall back to the old peer or to direct networking.
- Reconnecting with `connect(IPv4)` follows 2.2: it validates the candidate,
  commits the new default peer and reuses the preserved live association.

**`getpeername()` and observable results**

- After disconnect, `getpeername()` fails with `ENOTCONN` and leaves the
  caller's address buffer and length unchanged, matching Linux; the previous
  peer is never reported. A covered socket that was never connected reports
  the same `ENOTCONN` error.
- `getpeername()` is answered from shim logical state (Stage 12.1), never from
  the replaced Unix `SOCK_SEQPACKET` fd. After a later IPv4 reconnect it
  reports the new `struct sockaddr_in` with length
  `sizeof(struct sockaddr_in)`.
- `getsockname()` continues to report the local IPv4 socket from 2.4/2.5 and
  is not changed to `AF_UNSPEC` by disconnect.
- `connect(AF_UNSPEC)` returns `0` synchronously even with `O_NONBLOCK` set;
  it never returns `EINPROGRESS` and does not wait for broker/proxy I/O. It is
  serialized with concurrent `connect()`, send and `close()` per 2.9 so the
  peer and filter reset are observed atomically. `O_NONBLOCK` and
  `FD_CLOEXEC` are unchanged.

### `bind()` local reservation (2.4)

This applies to `bind(fd, addr, len)` on a covered `AF_INET`/`SOCK_DGRAM`
socket. Non-datagram sockets and other address families keep the existing libc
path unchanged.

**Local operation and argument checks**

- `bind()` is a local operation and never triggers or requires activation.
  Under early activation (Stage 3.4) the association and Unix endpoint already
  exist from `socket()`, but `bind()` still sends no broker RPC, runs no
  `UDP ASSOCIATE` and creates no relay/direct sockets. Once `socket()` has
  succeeded, `bind()` therefore succeeds even if the broker has since become
  unavailable or the UDP proxy configuration is unsupported; those errors
  appear at the first IPv4 `connect()` or send (Stage 1, 2.2). A broker
  failure at `socket()` itself is reported by `socket()`, so no covered socket
  exists on which that failure could be observed at `bind()`.
- Arguments follow Linux `AF_INET` UDP bind:
  - `addr == NULL` fails with `EFAULT`;
  - `len < sizeof(struct sockaddr_in)` or
    `len > sizeof(struct sockaddr_storage)` fails with `EINVAL`;
  - lengths from `sizeof(struct sockaddr_in)` through
    `sizeof(struct sockaddr_storage)` are accepted and bytes beyond
    `struct sockaddr_in` are ignored;
  - `addr->sa_family != AF_INET` fails with `EAFNOSUPPORT` (in particular
    `AF_UNSPEC` is not a valid bind family, unlike `connect(AF_UNSPEC)`).
  Because every covered socket is early-activated, the shim validates these
  arguments itself and uses a real hidden `AF_INET` reservation socket chosen
  from the shadow option state (below) so kernel errors such as
  `EADDRNOTAVAIL` and `EADDRINUSE` are still produced by the kernel. There is
  no application-visible pre-activation native bind path. Argument failure
  never changes state and never records a partial bind.

**Local IPv4 and port cases**

- `sin_addr = 0.0.0.0` (`INADDR_ANY`) is accepted. The shadow bind keeps the
  wildcard address `0.0.0.0` plus the chosen port; `getsockname()` reports
  `0.0.0.0:port` rather than selecting a concrete interface (2.5).
- A specific local IPv4, including `127.0.0.1` or another address assigned to a
  local interface, is accepted when the kernel bind on the local kernel socket
  succeeds. The shadow bind records that exact address. An address not assigned
  locally fails with `EADDRNOTAVAIL`, never rewritten to loopback or to the
  proxy address.
- A non-zero port is validated and reserved by the kernel. A port already in
  use fails with `EADDRINUSE`, including a port held by another process or by
  the hidden reservation of another shim-managed bound socket. `SO_REUSEADDR`/
  `SO_REUSEPORT` behavior follows the kernel on the reservation socket as
  supported by the Stage 2 socket-option matrix (2.8).
- With `sin_port == 0`, the kernel chooses the ephemeral port on a real
  `AF_INET` `SOCK_DGRAM` socket. Only after that bind succeeds does the shim
  call `getsockname()` on the bound kernel socket to obtain the assigned
  address/port, and record the resulting non-zero port in its shadow bind. The
  shim never invents or guesses a port. Before any bind `getsockname()` reports
  `0.0.0.0:0`; after a successful explicit bind it reports the recorded address
  and the kernel-chosen port (2.5).

**Repeat `bind()` and `bind()` after activation**

- A successful bind marks the socket bound. A second `bind()` on a socket that
  already has a recorded local bind returns `EINVAL`, even with the same
  address/port, and leaves the original shadow bind and kernel reservation
  untouched. A failed bind does not mark the socket bound, so a later bind may
  still succeed.
- Because 2.3 preserves the shadow bind across `connect()` and
  `connect(AF_UNSPEC)`, `bind()` after an explicit bind and a later
  connect/disconnect also returns `EINVAL`. This is a documented deviation from
  Linux, where `AF_UNSPEC` disconnect can permit a later `bind()` to replace the
  local port.
- Because every covered socket is early-activated (Stage 3.4), the first
  `bind()` on a socket that is still logically `created` with no recorded local
  bind always takes the activated path: the shim creates a new hidden `AF_INET`
  reservation socket, applies the recorded shadow options (`SO_REUSEADDR`,
  `SO_REUSEPORT`, ...), validates and binds it (including kernel-chosen port
  retrieval), records the shadow bind and keeps the reservation. The existing
  association is unchanged and no broker RPC or new `UDP ASSOCIATE` is needed.
  If this bind fails, the new reservation socket is closed and the socket stays
  activated and unbound with its association intact.
- Once the socket already has a recorded bind (including automatic bind on the
  first successful connect/send), or is `connected`/`disconnected` with its
  shadow bind preserved, a later `bind()` returns `EINVAL` for the repeat-bind
  reason above. Bind never triggers a new association.

**Kernel port reservation, association independence and rollback**

- The application fd is the Unix `SOCK_SEQPACKET` endpoint from the moment
  `socket()` returns (Stage 3.4); it never holds a bound `AF_INET` socket. The
  shim creates a hidden `AF_INET` reservation socket when a local bind or
  automatic bind is recorded and binds it to the requested address/port (or to
  `0.0.0.0:0` for kernel-chosen ephemeral port). The reservation fd is owned by
  the shim socket object, is not exposed to the application and is not used for
  sending or receiving. It keeps the port occupied in the kernel until the last
  descriptor/socket object is cleaned up, so other binds still observe
  `EADDRINUSE` and normal reuse semantics. Its `dup`/`fork`/`exec` lifetime is
  fixed in 2.9; it should not leak as an application-visible descriptor.
- The broker does not need the application's local bind to route datagrams: the
  existing `ConnectUDP` port field remains the default-destination slot, and
  `UDP ASSOCIATE` advertises the broker's own relay endpoint. A local bind does
  not update or recreate an association and is not reported to the remote peer
  as the source address (2.5).
- Rollback is explicit:
  - If a bind fails (argument error, `EADDRNOTAVAIL`, `EADDRINUSE`, or inability
    to create/bind the reservation socket), the shadow bind is unchanged, any
    newly created reservation socket is closed, and the already activated
    association is untouched.
  - If an automatic bind during `connect()` or send fails, the new reservation
    socket is closed, the shadow bind stays `0.0.0.0:0`, and the logical
    peer/association changes follow that operation's own rollback; no direct
    fallback occurs.
  - Broker activation failure happens earlier, in `socket()`, before any
    explicit or automatic bind exists: the native fd is closed and no socket is
    returned (Stage 3.4); there is no partial bind or association to roll back.
  - Closing the last reference closes the reservation fd and releases the port;
    broker association teardown remains asynchronous via endpoint EOF (2.9).

**What cannot be preserved**

- After activation the application fd is a Unix socket, not an `AF_INET` UDP
  socket. The bound port lives on the hidden reservation socket; `getsockname()`
  and other local-parameter hooks must answer from shim state rather than from
  the Unix fd (Stage 12).
- The local bind is a logical reservation and `getsockname()` value, not the
  actual network receive endpoint. Datagrams sent by remote peers to the
  original bound IP/port arrive at the hidden reservation socket and are not
  delivered to the application. Proxied replies arrive at the SOCKS5 relay
  endpoint chosen by the broker and are returned over the association; direct
  replies arrive at the broker's direct socket. The remote peer sees the relay/
  broker source address and port, which need not match the local bind.
- A socket that only calls `bind()` and waits for incoming packets has a
  successful local bind and, under early activation, the idle association
  created by `socket()`, but no relay/`UDP ASSOCIATE`; such pure bind-and-wait
  sockets are excluded from the MVP (2.6). Bind itself guarantees only local
  validation and port reservation, never a relay or a remotely reachable
  listening endpoint.
- Each bound activated socket keeps one additional hidden kernel descriptor
  for port reservation. Failure to allocate it is reported as the bind or
  automatic-bind error (`EMFILE`/`ENFILE`/`ENOMEM`) rather than silently
  dropping the reservation.

### Local address vs relay-visible address (2.5)

The local address reported by `getsockname()` and the source address/port seen
by a remote peer are independent values. They are not required to match, and
the shim never promises that a local bind address or port is preserved on the
remote side.

**What the remote peer sees**

- For proxied traffic, the broker sends SOCKS5 UDP datagrams from a broker-side
  UDP socket to the relay endpoint returned by `UDP ASSOCIATE`. The SOCKS5
  relay decapsulates them and forwards them to the destination from its own
  outbound address/port (possibly rewritten by the proxy or NAT). That relay
  choice is outside pxy's control and can differ per proxy, association or
  destination; it need not equal the app's local bind, the broker's socket
  address, or the relay endpoint from the `UDP ASSOCIATE` reply.
- The `UDP ASSOCIATE` request advertises a broker-side client endpoint (the
  broker's client-side UDP socket address/port, with a local IP selected toward
  the proxy). It is a proxy-facing hint/registration, not the application
  socket's `getsockname()` value, and not necessarily the address the remote
  peer observes. A local `bind()` does not change this advertised endpoint or
  recreate the association (2.4); the SOCKS5 UDP header carries the remote
  destination, not the application's source address.
- For a direct route, the broker's own direct UDP socket sends to the
  destination, so the remote peer sees the broker's direct source address/port
  selected by the host kernel, not the application's local bind either.
- Replies arrive at the relay/broker socket that sent the datagram and are
  returned over the association; they are not delivered to the application's
  hidden reservation socket. A locally bound IP/port is therefore a logical
  local reservation and `getsockname()` value, not a remotely reachable or
  reply-compatible endpoint.

**What `getsockname()` reports**

`getsockname()` is answered from shim logical state for a covered socket
(Stage 12.1), never from the Unix `SOCK_SEQPACKET` fd after activation. It
reports an `AF_INET` `struct sockaddr_in` (network byte order for port/address,
zero padding) and never invents an address or port.

- **Before any bind or automatic bind:** `created`, an activated-but-unbound
  socket before its first connect/send, and a never-bound disconnected socket
  all report `0.0.0.0:0`. Activation alone does not create a local bind.
- **After an explicit `bind()`:** the result is exactly the recorded shadow
  bind from 2.4. A specific local IPv4 (for example `127.0.0.1`) is returned
  unchanged; `INADDR_ANY` remains `0.0.0.0` with the bound or kernel-chosen
  non-zero port. `sin_port == 0` reports the real port obtained from the
  kernel-bound socket, never port zero or a guessed value. The value is stable
  across activation, `connect()`, and `connect(AF_UNSPEC)`; in particular an
  `INADDR_ANY` bind stays `0.0.0.0:port` even while connected rather than
  selecting a concrete interface address.
- **After an automatic bind on connect/send:** when no local bind is recorded,
  the first successful IPv4 `connect()` or first send with a destination
  creates a hidden `AF_INET` reservation socket (Stage 3.4), binds it to
  `0.0.0.0:0` with the recorded shadow options, and reads the assigned
  ephemeral port from the kernel. This is recorded as the shadow local
  endpoint and reported as `0.0.0.0:ephemeral-port`; like a wildcard explicit
  bind it does not choose a concrete interface IP even when connected. This is
  a deliberate deviation from Linux, where connected UDP reports the
  route-selected source IP. Automatic bind is local only (no broker RPC or
  association change; the association already exists from `socket()`), occurs
  only for connect/send (not `recv*`, `getsockname()` or
  `connect(AF_UNSPEC)`), and is committed only when that operation succeeds,
  including its broker validation; a failed `connect()` or send closes the new
  reservation and leaves `0.0.0.0:0` and no reservation behind. Activation
  alone at `socket()` does not automatically bind. Once recorded, an automatic
  bind follows the same shadow-bind rules as an explicit bind: a later `bind()`
  returns `EINVAL` (2.4), including after disconnect.
- **After `connect(AF_UNSPEC)`:** the shadow local endpoint is preserved
  (2.3/2.4), so an explicit or automatic bind still reports the same
  non-zero-port IPv4 address after disconnect; it is not reset to
  `0.0.0.0:0` (another documented deviation from Linux, where UDP disconnect
  clears the local port). A socket that was never bound or auto-bound
  continues to report `0.0.0.0:0`. A later reconnect reuses the same recorded
  endpoint and does not auto-bind again.
- **Length and truncation conventions:** `addrlen` is a value-result
  argument. On success the shim copies at most the caller's input capacity
  from the IPv4 `struct sockaddr_in` and stores `sizeof(struct sockaddr_in)`
  in `*addrlen`; with a smaller buffer the leading bytes are copied/truncated
  in Linux order (family first) while `*addrlen` still reports the full
  16-byte size, and a larger buffer receives the full structure with
  `*addrlen == sizeof(struct sockaddr_in)`. Null `addr` or null `addrlen`
  fails with `EFAULT`, and a closed fd fails with `EBADF`, without returning
  Unix-socket data.

### Bind-only sockets (2.6)

Pure bind-and-wait receive-only UDP sockets are **excluded from the MVP**.
The distinction is:

- **Supported — bind + later-send:** the application calls `bind()` (a local
  reservation per 2.4) and later calls `connect()` or sends a datagram
  (`send`/`sendto`/`sendmsg`) on the same socket. That operation establishes
  the destination/relay on the association already created by `socket()`;
  replies to the outgoing datagram return over the association and are
  delivered to the application (with the source mapping of 9.7). The local
  bind remains a shadow/reservation and `getsockname()` value, not the network
  receive endpoint (2.4, 2.5).
- **Unsupported — bind and wait only:** the application calls `bind()` and then
  waits in `recvfrom`/`recvmsg` for packets from a remote peer without ever
  calling `connect()` or sending an outgoing datagram. There is no guarantee
  that the peer's datagrams are delivered.

**Why a transparent bind-only inbound socket is not reliable over a single
SOCKS5 UDP association:**

- `bind()` is a local operation and never requires broker work (2.4). Under
  early activation (Stage 3.4) the socket already has an idle association from
  `socket()`, but no destination has been supplied, no relay or `UDP ASSOCIATE`
  has been contacted, and further activation on `bind()` is unnecessary.
- `UDP ASSOCIATE` establishes a client-to-relay association. The relay forwards
  inbound datagrams to the client endpoint known to or registered with that
  association; SOCKS5 has no operation by which a client publishes an arbitrary
  local `bind()` IP/port as a listening endpoint for unsolicited inbound
  traffic. The application's bound port is only a local shadow reservation and
  the relay's remote address/port is chosen by the proxy and unknown to the
  remote peer as the app's port (2.5). pxy cannot force the proxy relay to bind
  the application's local port.
- Activating on `bind()` alone would still not make the bound address reachable
  through the proxy (and the association already exists under early
  activation), and the hidden reservation socket would receive any locally
  delivered packet without exposing it as a relay reply.

Consequently a bind-only socket has an idle broker association created by
`socket()` under early activation, but no `UDP ASSOCIATE` and no relay traffic
from `bind()` itself; `recvfrom`/`recvmsg` may block, return `EAGAIN` or time
out without a proxied datagram.

**Required negative test (Stage 15/16):** add an integration test where a
client socket calls `bind()` only (no `connect()`, `send`, `sendto` or
`sendmsg`), a peer sends a datagram toward the bound endpoint, and the client
calls `recvfrom`/`recvmsg` with a timeout or nonblocking mode. Expected
behavior: `bind()` creates no new association, no `UDP ASSOCIATE`/relay traffic
and no proxied or relay-forwarded datagram is delivered (the call blocks until
the timeout or returns `EAGAIN`), the idle association allowed by early
activation does not count as relay activity, and `getsockname()` still reports
the recorded local bind from 2.4/2.5. A purely same-host sender is not
sufficient to prove relay delivery because the hidden kernel reservation can
receive it; the test must also verify the absence of relay association/traffic.
The companion positive test covers bind + later-send: after `bind()`, the
client sends or connects, then receives and verifies the reply through the mock
proxy. Tests are added in the integration stage; no failing test is added in
Stage 2.

### Connected UDP filtering, explicit destinations and re-connect (2.7)

This section fixes the application-visible behavior of a connected covered
`AF_INET`/`SOCK_DGRAM` socket and its relation to peer filtering, explicit
`sendto()` destinations and source addresses. It applies while logical state is
`connected` (2.2) and is cleared by `connect(AF_UNSPEC)` (2.3).

**Peer filtering**

- A connected socket has one committed default peer (`struct sockaddr_in`,
  IPv4 address and port). While `connected`, only datagrams whose logical source
  matches that peer are delivered to the application. Matching is by both IPv4
  address and port, not only by IP address.
- Non-matching datagrams are discarded at admission, like Linux connected UDP:
  they are not queued and produce no error for the application. A subsequent
  `recv`/`recvfrom`/`recvmsg`/`read`/`readv` therefore blocks, times out,
  returns `EAGAIN`/`EWOULDBLOCK` when nonblocking, or sees no `POLLIN` readiness
  as if no datagram had arrived. This applies equally to `MSG_PEEK` and
  `MSG_TRUNC` reads.
- Datagrams already admitted to the application receive queue before a filter
  change (disconnect or re-connect) remain readable and keep their captured
  source address, consistent with the queued-datagram rule in 2.3. Filtering is
  applied to newly arriving datagrams; it does not retroactively remove queued
  ones.
- Route-specific matching:
  - **Direct route:** the actual sender address/port of the datagram received
    on the broker's direct UDP socket must match the committed peer.
  - **Proxied IPv4 peer:** the SOCKS5 UDP reply header supplies the remote
    source IPv4 and port; this mapped source (`struct sockaddr_in`, see 9.7)
    must match the committed peer. The relay's own transport source is checked
    separately per 9.6.
  - **Proxied synthetic DNS peer:** when `connect()` used a synthetic IPv4
    produced by pxy DNS, the committed peer is that synthetic address, but
    SOCKS5 UDP has no request/response correlation and the relay normally
    reports the remote host's real IPv4 in the reply header, which need not
    equal the synthetic address. Requiring equality with the synthetic peer
    would drop all legitimate replies. The chosen contract is therefore: a
    proxied reply is accepted for a synthetic-DNS connected peer when its
    mapped source port equals the committed peer port (and, when the header
    carries a hostname, that hostname/port identity matches the association's
    destination); otherwise a reply from the association's relay is accepted
    as the peer's reply. `recvfrom` reports the real mapped source IPv4/port
    (never rewritten to the synthetic address, as fixed in 9.7), while
    `getpeername()` continues to report the committed synthetic peer.
  - **Documented limitation:** for a synthetic-DNS connected peer, a reply from
    a different real IPv4 with the same port cannot be distinguished from a
    legitimate peer reply without SOCKS5 request correlation. Non-matching
    ports are still filtered. For literal IPv4 peers (direct or proxied) the
    filter is exact on both address and port.

**`sendto()` with an explicit destination and re-connect**

- On a connected socket, `sendto()`/`sendmsg()` with an explicit IPv4
  destination is a **temporary per-datagram override**, not an error: it
  succeeds (no `EISCONN`), sends only that datagram to the explicit destination
  using normal routing, and returns the user payload length. It does not
  change the committed peer, `getpeername()`, the connected filter, the live
  association, queued datagrams or subsequent sends. The next `send`/`write`,
  `sendto` with a null destination or `sendmsg` without `msg_name` uses the
  default peer again. `sendto(fd, buf, len, flags, NULL, 0)` on a connected
  socket is accepted and uses the default peer (as on Linux); on a
  no-peer/disconnected socket it returns `EDESTADDRREQ` (2.3).
- Because the filter remains tied to the committed peer, a reply from the
  temporary explicit destination is delivered only if it matches the
  committed peer (or the synthetic-DNS rule above); otherwise it is filtered
  out. A connected application that wants replies from another destination
  must re-connect that socket (or use an unconnected socket).
- Repeated `connect(IPv4)` to the same or a different peer follows 2.2:
  `connect()` succeeds (no `EISCONN`/`EALREADY`), validates the candidate first,
  atomically replaces the committed peer and filter, and reuses the live
  association/relay. After a successful re-connect, sends go to the new peer,
  `getpeername()` reports the new peer, and datagrams from the old peer are
  filtered out. On validation failure the old peer and filter remain in effect.
- After `connect(AF_UNSPEC)` (2.3), the peer and filter are cleared:
  `getpeername()` fails with `ENOTCONN`, `send`/`write` and null-destination
  `sendto` fail with `EDESTADDRREQ`, explicit-destination `sendto` succeeds, and
  `recvfrom` accepts datagrams from any source and reports the actual mapped
  source. This matches Linux, except that the shadow local bind/port is
  preserved by 2.3/2.4/2.5 instead of being cleared as on Linux. Invalid
  address arguments keep their libc errors and do not change the peer or
  filter; broker/proxy failures during connect retain the Stage 5 error
  mapping (`ECONNREFUSED` currently) and leave the old peer intact.

**`recvfrom()` source reporting**

- On a successful connected receive, the source address returned through
  `recvfrom`/`recvmsg`/`msg_name` is the accepted datagram's mapped source
  (`struct sockaddr_in`, length `sizeof(struct sockaddr_in)`): normally equal to
  the committed IPv4 peer; for a synthetic-DNS peer it is the actual real
  source IPv4 returned by the relay per 9.7. `recv`/`read` ignore the source.
  For an unconnected/disconnected socket the actual source is reported without
  filtering, using the same 9.7 mapping rules. Short-buffer, `MSG_PEEK`,
  `MSG_TRUNC`, `MSG_DONTWAIT` and zero-length behavior are fixed in 11.7; the
  filter and source rules above apply unchanged to them.

**Linux experiment evidence**

A temporary C program at `/tmp/opencode/udp_connected_exp.c` (not added to the
repository) was compiled and run on Linux 7.3.9-200.fc44.x86_64 over loopback
UDP with three peers A, B and C (distinct ports) and nonblocking `poll()` checks.
Observed results:

1. Connected to A, `sendto(s, "to-B", 4, 0, B, sizeof B)` returned `4`
   (`errno=0`); B received `"to-B"` from the socket's local port, A received
   nothing within a 100 ms poll, and `getpeername()` still returned A. A
   subsequent `send()` went to A and `sendto(s, "nullto", 6, 0, NULL, 0)`
   returned `6` and was delivered to A.
2. With the socket connected to A, a datagram sent to its local port from C
   (same loopback IP, different port) produced a 150 ms poll timeout and
   nonblocking `recvfrom()` returned `-1` with `errno=11` (`EAGAIN`). A datagram
   from A was then received (`6` bytes) with source A confirmed by `recvfrom()`.
3. `connect()` to B on the same socket returned `0`; `getpeername()` became B,
   the next `send()` arrived at B, and A saw nothing within 100 ms.
4. `connect(AF_UNSPEC)` returned `0`. `getpeername()` returned `-1` with
   `errno=107` (`ENOTCONN`); `send()` returned `-1` with `errno=89`
   (`EDESTADDRREQ`); `sendto(A)` returned `8` successfully. Linux cleared the
   local port (`getsockname()` showed `0.0.0.0:0` before the send and a fresh
   ephemeral port after it); afterwards datagrams from both A and B were
   accepted with their respective sources. This confirms the disconnect
   contract of 2.3 and makes the preserved shadow port a documented pxy
   deviation.
5. On a connected socket, a 10-byte datagram read with a full buffer and
   `MSG_PEEK` returned `10` without consuming it; `recvfrom()` with a 4-byte
   buffer and `MSG_TRUNC` returned `10` (full datagram length); a 4-byte
   receive without flags returned `4` and discarded the remainder (the next
   `MSG_DONTWAIT` receive returned `-1`/`errno=11`).

Unsupported calls in any state use the explicit error chosen in the Stage 2 API
matrix (2.8), and event-loop/fd-sharing restrictions are fixed in 2.9.

## Stage 2 API, flag and socket-option matrix (2.8)

This matrix covers `AF_INET` `SOCK_DGRAM` sockets created through the shim.
Non-datagram sockets, non-IPv4 families and non-socket descriptors keep the
existing libc/native path unchanged. Status meanings: **Supported** (implemented
by the shim/broker contract), **Emulated** (answered/routed from shim or broker
state rather than the replaced Unix fd), **Error** (explicit errno, never a
silent direct path), **Deferred** (outside MVP, intercepted where possible).
No covered operation may silently bypass the association. Planned test numbers
refer to the detailed checklist in `TODO.md`.

### Functions

| Function | Status | Expected result | Planned test | Limitation |
| --- | --- | --- | --- | --- |
| `socket(AF_INET, SOCK_DGRAM, ...)` | Supported | Covered socket created and early-activated in one call (Stage 3.4): logical `created`+`activated`, broker association with no default destination/relay, application fd is Unix `SOCK_SEQPACKET` endpoint; protocol `0` or `IPPROTO_UDP`. Broker failure makes `socket()` fail closed. Other families/types/protocols native. | 15.5–15.7, 16.7 | Requires broker at socket creation (one RPC/association even for unused sockets); IPv6 and non-UDP sockets uncovered. |
| `connect(IPv4)` / `connect(AF_UNSPEC)` | Supported | IPv4 commits default peer after synchronous validation on the existing association (2.2), with no fd replacement; `AF_UNSPEC` disconnects locally without broker RPC (2.3). Errors leave prior state/peer unchanged. Non-IPv4/non-UDP native. | 15.5, 15.6, 16.1–16.4 | Lucky connect; no probe packet; zero port `EINVAL` deviation; IPv6 native. |
| `sendto` / `recvfrom` | Supported | Explicit destination routes per datagram; null destination uses default peer (`EDESTADDRREQ` if none). Connected explicit `sendto` is temporary override (2.7). `recvfrom` reports mapped source and source length per 9.7. | 15.6, 15.7, 16.2, 16.3 | Source mapping/connected filter limitations from 2.7 and 9.7; remote errors may be asynchronous. |
| `send` / `recv` | Supported | On connected socket use default peer/filter; on no-peer socket `send`/`write` fails `EDESTADDRREQ`, `recv` waits for any accepted datagram. Datagram boundaries preserved. | 15.5, 16.7 | No destination/source argument; no peer means no implicit target. |
| `sendmsg` / `recvmsg` | Supported | Scatter/gather over `msg_iov`, `msg_name`/`msg_namelen` and `msg_flags` as in `sendto`/`recvfrom`; zero-length datagrams and empty iovecs supported. | 15.7, 11.5 | Ancillary data limited (below); invalid/oversized `msg_iov` returns native errors; `msg_control` rules below. |
| `read` / `write` | Emulated | On covered connected UDP fds behave as `recv`/`send` without addresses; other fds (files, pipes, Unix RPC) untouched. Unconnected/no-peer `write` -> `EDESTADDRREQ`. | 15.5, 16.6 | Only shim-covered connected UDP fds; no source/destination reporting. |
| `readv` / `writev` | Emulated | Gathered/scattered equivalent of `recvmsg`/`sendmsg` on covered UDP fds; datagram boundaries preserved; other fds untouched. | 15.7 | No `msg_name`/flags/ancillary; zero-iovec rules follow Linux. |
| `getsockname` | Emulated | Returns shadow local `AF_INET` address: `0.0.0.0:0` before bind, recorded/auto-bound value afterwards, preserved across connect/disconnect (2.4/2.5); copies/truncates per Linux and reports 16 bytes. | 12.1, 16.6 | Never reports the Unix fd; wildcard `0.0.0.0` rather than route-selected IP; not remotely reachable endpoint. |
| `getpeername` | Emulated | Returns committed `sockaddr_in` while connected; `ENOTCONN` with buffer unchanged when no peer, including after `AF_UNSPEC`. | 12.1, 16.6 | Never reads Unix peer; synthetic DNS peer reports committed synthetic address, not reply's real IP. |
| `getsockopt` / `setsockopt` | Emulated | Listed options below supported/emulated; unsupported `SOL_SOCKET`/`IPPROTO_IP` option names return `ENOPROTOOPT` without state change. | 12.2, 12.3, 16.7 | Only explicit matrix supported; no fake success for ignored options; ancillary options unsupported. |
| `bind` | Emulated | Local-only validation + shadow bind + hidden `AF_INET` reservation socket; port 0 obtains real ephemeral port; `EADDRINUSE`/`EADDRNOTAVAIL`/argument errors per 2.4; no broker RPC. | 12.3, 16.6 | Repeat or post-disconnect `bind` returns `EINVAL` deviation; local bind not sender address; bind-only sockets excluded (2.6). |
| `close` | Supported | Closes kernel fd and removes shim entry; last reference closes reservation and broker association asynchronously via EOF; single `close` returns 0. | 12.5, 16.6 | Double close on reused fd is new object; broker teardown not reported as data error. |
| `dup` / `dup2` / `dup3` / `fcntl(F_DUPFD*)` | Emulated | Descriptors share one socket object/state and refcount; fd replacement and `FD_CLOEXEC` follow Linux; closing one copy keeps object/association alive. | 12.4, 16.6 | Shared state is per-process shim memory; fork/exec and kernel epoll identity details fixed in 2.9. |
| `poll` / `select` / `epoll` | Supported | Readiness reflects application-side datagrams queued on the Unix endpoint; nonblocking and timeouts honored. Because activation is early at `socket()`, `epoll_ctl` registrations always target the final endpoint and need no re-add; `dup` registrations follow 3.3. | 13.1–13.4, 16.7 | A dead association fails its socket and never replaces the fd (Stage 6.8), so the 3.3 stale-registration limitation does not apply. Direct `io_uring` uncovered. |
| `sendmmsg` / `recvmmsg` | Deferred | Intercepted on covered UDP fds and fail explicitly with `ENOSYS` so there is no direct bypass; multiple datagrams not supported in MVP. | 13.5, 13.6, 15.9 | Vector batching/partial success not implemented; 13.5 confirmed the explicit-reject decision with native pass-through on non-covered fds, positive batching support stays out of MVP. |
| `splice` | Error | Intercepted on covered UDP fds and fails explicitly with `ENOSYS` whichever descriptor argument is covered, for any length (including 0), offsets and flags: through the Unix endpoint a splice from a pipe would inject raw unframed bytes into the association and a splice to a pipe can block forever. Non-covered descriptors keep native splice. | 13.6 | Kernel splice between a pipe and a connected UDP socket can succeed natively, so endpoint rejection (13.5 convention) is required rather than reliance on kernel errors; direct syscalls uncovered. |
| `sendfile` / `sendfile64` | Error | Intercepted on covered UDP fds and fail explicitly with `ENOSYS` for either descriptor argument and any count (including 0): with a rewound regular file the endpoint otherwise reports a success while accepting raw unframed bytes. Non-covered descriptors keep native sendfile. | 13.6 | Same 13.5 explicit-reject convention; regular files are unaffected. |
| `shutdown` | Error | On covered UDP fd returns `EOPNOTSUPP`; does not forward `shutdown` to the Unix endpoint, peer/filter/association stay unchanged. Every `how` value is rejected before validation. | 13.6, 16.7 | Linux connected-UDP shutdown semantics emulated only as explicit error; apps relying on it unsupported. Without interception `SHUT_WR`/`SHUT_RDWR` would deliver EOF to the broker and silently tear the association down. |
| `ioctl` | Deferred | Not intercepted on covered fds: the request observes the Unix endpoint. `FIONREAD` reports the total bytes queued on the endpoint across frames, each including its 8-byte header (13.6 pins `(8+3)+(8+5) = 24`), never the next datagram's payload length; `SIOCATMARK`/`sockatmark` fail with `EOPNOTSUPP`; other requests act on the Unix endpoint. | 13.6 | Documented endpoint deviation: a real IPv4 UDP socket reports the next datagram's payload length in `FIONREAD`. No shim translation is promised in the MVP. |
| `socket` | Supported | See `socket(AF_INET, SOCK_DGRAM, ...)` above; created sockets are covered and early-activated immediately in `socket()` per Stage 3.4. | 15.5–15.7 | Same as above. |

### Flags and ancillary data

| Feature | Status | Expected result | Planned test | Limitation |
| --- | --- | --- | --- | --- |
| `MSG_PEEK` | Supported | `recv*` returns next datagram without consuming it; subsequent receive returns same data/source; short buffer/`MSG_TRUNC` combinations follow Linux. | 11.7, 15.7 | Queued frame remains in shim/endpoint queue; connected filter still applies on admission (2.7). |
| `MSG_TRUNC` | Supported | Receive with short buffer returns full datagram length while copying prefix; `recvmsg` sets `MSG_TRUNC` in `msg_flags` when truncated. Send-side ignored as Linux. | 11.7, 15.7, 16.7 | Data beyond user buffer discarded as in Linux; no partial-datagram reassembly. |
| `MSG_DONTWAIT` | Supported | Per-call nonblocking receive/send returning `EAGAIN`/`EWOULDBLOCK` when no datagram/not ready, independent of `O_NONBLOCK`. | 11.7, 13.1, 15.7 | Only waits on application-side queue; broker/relay errors remain asynchronous. |
| `MSG_WAITALL` | Supported | Accepted on receive; ignored for datagram sockets, returning one datagram without coalescing or waiting for full buffer. | 11.7, 15.7 | No stream-style fill; other flags may still reject. |
| `MSG_NOSIGNAL` | Supported | Accepted on send; suppresses `SIGPIPE` for closed peer/endpoint failure as Linux; no effect on datagram framing. | 11.7, 15.7 | Does not make relay delivery synchronous or error-reported. |
| Other flags | Error | Any flag outside the above supported set on a covered call returns `EOPNOTSUPP` rather than being silently dropped; `MSG_CMSG_CLOEXEC` accepted/ignored because no cmsgs are produced. | 11.8, 13.6 | `MSG_OOB`/`MSG_DONTROUTE`/`MSG_EOR` and vendor flags unsupported; no silent stripping. |
| Ancillary data (`msg_control`, cmsgs) | Error/Limited | `sendmsg` with non-empty `msg_control` returns `EOPNOTSUPP`; `recvmsg` always returns `msg_controllen = 0` and no cmsgs; `IP_PKTINFO`/`IP_RECVORIGDSTADDR`/`SO_TIMESTAMP` etc. unsupported. | 11.8, 15.7 | No per-datagram TTL/TOS/pktinfo/credentials/timestamps; empty control buffer accepted; no `MSG_CTRUNC`. |

### Socket options

| Option | Status | Expected result | Planned test | Limitation |
| --- | --- | --- | --- | --- |
| `SO_RCVTIMEO` | Emulated | Stored in socket object and applied to application endpoint across activation; receive timeout returns `EAGAIN`/`EWOULDBLOCK`; `getsockopt` returns configured value. | 12.2, 15.7, 16.7 | Does not bound broker/relay network delay, `connect()` validation (uses configured timeouts) or absent relay beyond local queue. |
| `SO_SNDTIMEO` | Emulated | Stored/applied to application endpoint send across activation; bounds local send, `getsockopt` returns value. | 12.2, 16.7 | Successful local frame write does not acknowledge SOCKS5 relay delivery; remote errors asynchronous (Stage 5). |
| `SO_ERROR` | Emulated | Returns and clears shim-recorded pending socket error; `0` when none; no Unix-endpoint error leakage. | 12.2, 16.7 | Broker/relay/RPC failures may be logged/lost asynchronously until Stage 5; no guaranteed ICMP/remote error mapping. |
| `SO_TYPE` | Emulated | Returns `SOCK_DGRAM` even after fd is replaced by Unix `SOCK_SEQPACKET`. | 12.2, 16.6 | Answered from shim logical state; underlying kernel endpoint type differs. |
| `SO_DOMAIN` | Emulated | Returns `AF_INET` on covered UDP socket before and after activation. | 12.2, 16.6 | Same as `SO_TYPE`; never exposes `AF_UNIX`. |
| `SO_PROTOCOL` | Emulated | Returns `IPPROTO_UDP` (`17`) before and after activation. | 12.2, 16.6 | Same as `SO_TYPE`; never exposes Unix protocol. |
| `SO_REUSEADDR` / `SO_REUSEPORT` | Supported | Applied to the AF_INET socket that holds the local bind/reservation so kernel port reuse semantics are preserved per 2.4; readable back via `getsockopt`. 12.3: `setsockopt` records only `0`/`1` int values in shadow state (never applied to the Unix endpoint) until bind/automatic bind applies them to the created reservation socket (2.4); malformed arguments (`EFAULT`/`EINVAL`) and non-boolean values (`EINVAL`) are rejected without state change. | 12.3, 16.6 | Affects local port reservation only; never changes broker relay/direct source port or `UDP ASSOCIATE` endpoint. |
| `SO_BROADCAST` | Emulated | Tracked on socket; required to send to broadcast address (`EACCES` without it); broker enables broadcast on its direct UDP socket. 12.3: `setsockopt` records only `0`/`1` int values in shadow state (never applied to the Unix endpoint) and `getsockopt` reports the stored value; malformed arguments (`EFAULT`/`EINVAL`) and non-boolean values (`EINVAL`) are rejected without state change. | 12.3, 16.3 | Proxied broadcast delivery depends on SOCKS5 relay; not guaranteed. |
| `SO_RCVBUF` / `SO_SNDBUF` | Emulated/Limited | `setsockopt`/`getsockopt` delegated to current application endpoint kernel socket; values reflect kernel adjustment for local queue. | 12.2, 12.3 | Does not size broker queues or relay/network buffering; max payload still bounded by frame/MTU limits (Stage 3/9). |
| `IP_*` options (`IP_TTL`, `IP_TOS`, `IP_PKTINFO`, `IP_MTU_DISCOVER`, ...) | Error | `getsockopt`/`setsockopt(IPPROTO_IP, ...)` on covered UDP fd return `ENOPROTOOPT`; no silent acceptance or fake value. | 12.3, 16.7 | Per-datagram/end-to-end IP controls not implemented in MVP frame; cannot be honored through relay. |
| Multicast options (`IP_ADD_MEMBERSHIP`, `IP_DROP_MEMBERSHIP`, `IP_MULTICAST_IF`, `IP_MULTICAST_TTL`, `IP_MULTICAST_LOOP`) | Error | Same `ENOPROTOOPT` explicit error; multicast destination IPv4 address may still be sent as an ordinary per-datagram destination via normal route rules. | 12.3, 16.3 | No group membership, multicast receive, interface selection or multicast TTL/loop control in MVP. |
| Other options (`SOL_SOCKET`, `IPPROTO_IP`, others) | Error | Unlisted option names return `ENOPROTOOPT` (or native `EINVAL` for malformed optlen) without changing state. | 12.3, 16.7 | No silent no-op; options added later must be documented and tested before claiming support. |

Limitations inherited from earlier decisions remain: `LD_PRELOAD` interception,
`fork`/`exec` behavior (2.9), event-loop registration identity (2.9), synthetic
DNS reply source mapping (9.7), asynchronous broker/relay error signaling
(Stage 5) and IPv6/direct-syscall/`io_uring` non-coverage.

### Descriptor, process and event-loop semantics (2.9)

This section fixes descriptor sharing, `close`/reuse, `fork`, `exec` and
event-loop behavior for covered UDP sockets.

**`dup`/`dup2`/`dup3`/`fcntl(F_DUPFD*)`**

- `dup`, `dup2`, `dup3` and `fcntl(F_DUPFD)`/`F_DUPFD_CLOEXEC` create a new
  per-fd entry pointing to the same shared socket object and increment its
  per-process reference count. Shared fields are the logical state, shadow
  bind, default peer, socket options, `O_NONBLOCK`, activation state/lock and
  the descriptor set. Only the fd number, entry generation and `FD_CLOEXEC`
  flag are per descriptor: `dup`/`F_DUPFD` clear `FD_CLOEXEC`, `dup3` sets it,
  and `F_DUPFD_CLOEXEC` sets it, matching Linux.
- Activation happens inside `socket()` before the fd is returned to the
  application (Stage 3.4), so every application-visible duplicate shares the
  same broker-issued Unix `SOCK_SEQPACKET` endpoint open file description from
  the start; there is no later lazy activation replacing descriptors. Initial
  `O_NONBLOCK` (`SOCK_NONBLOCK`) and `FD_CLOEXEC` (`SOCK_CLOEXEC`) are
  preserved during the initial `socket()` fd swap. The hidden reservation fd
  (if any) is created on bind/automatic bind, stays shim-owned, not
  application-visible and `FD_CLOEXEC`.
- `dup2` onto an occupied descriptor closes the target entry first (releasing
  its reference to its own object, possibly closing that object's endpoint and
  reservation), then points the target fd number at the source object with a
  fresh generation. `dup2(fd, fd)` succeeds without changing the object or
  `FD_CLOEXEC`; `dup3` with equal fds fails `EINVAL`. Replacing one descriptor
  never changes other descriptors of either object. Queries through any
  duplicate reflect the shared logical state; closing one copy keeps the object,
  endpoint and broker association alive while any reference remains.

**`close` and fd-number reuse**

- `close` removes only that fd's entry, closes its kernel fd and decrements the
  object's reference count. When the last reference in the process is released
  (or at process exit), the shim closes the hidden reservation fd and discards
  the object; the kernel closes its endpoint copy, and the broker association
  ends only after EOF on the last endpoint copy across all processes. A
  descriptor closed twice returns `EBADF`; if its number was reused, the stale
  close must not touch the new file.
- Every reused fd number receives a fresh entry and generation; object lookup
  verifies the generation, so delayed work or hooks for an old object cannot
  apply to a new socket or non-socket file at the same number. `close`/`dup2`
  and in-flight covered calls on the object are serialized so a call observes
  either the old or new descriptor, never a mixed state. Closing an unrelated
  (non-covered) fd is delegated unchanged.

**`fork`**

- The shim registers `pthread_atfork` handlers. `prepare` takes the shim table
  lock and every per-object lock in a fixed order so no thread holds them at
  the instant of `fork`; `parent` releases them and `child` reinitializes all
  shim mutexes/condition variables. Thus a multi-threaded parent cannot leave
  a child with a permanently locked mutex, and activation/peer/fd replacement
  is quiescent across the fork. Handler order across libraries is an
  implementation detail (another library's child handler may run before
  `pxy_fork_child`), so the state is also self-recovering: every intercepted
  hook enters through `pxy_enter()`, which compares the recorded owner PID
  with `getpid()` and lazily runs the same idempotent child rebuild before
  touching any lock (covering third-party early child handlers and raw forks
  that bypass `pthread_atfork`). `pxy_fork_child` remains the eager fast path.
- Each process gets an independent copy of the shim table and socket objects
  with reference counts reflecting its own inherited descriptors; state changes
  after `fork` (connect/disconnect, shadow bind, options, refcounts) are not
  shared between processes. The kernel descriptor table is copied, and because
  every covered socket is activated by `socket()` before fork (Stage 3.4),
  inherited application descriptors always share the same Unix endpoint open
  file description and broker association; neither process independently
  activates a separate endpoint. Reads consume queued datagrams for whichever
  process reads first, sends interleave as whole frames, and each process
  applies its own copied connected filter/peer state. The hidden reservation
  fd is inherited and keeps the port reserved in the child; its `FD_CLOEXEC`
  flag is set.
- The broker association lives until the last endpoint fd in every process
  (including a child that kept a non-`FD_CLOEXEC` descriptor across `exec`) is
  closed; the shim's per-process copy is never authoritative for broker
  lifetime (7.7).

**`exec` and explicit limitation**

- `exec` keeps only descriptors without `FD_CLOEXEC` and closes the hidden
  reservation fd (always `FD_CLOEXEC`). All shim state is process memory and is
  lost; the new program's shim starts with an empty table.
- **Explicit limitation:** every covered UDP socket created through the shim
  is already activated by `socket()` (Stage 3.4), so an inherited descriptor
  without `FD_CLOEXEC` that is kept across `exec` always remains the Unix
  `SOCK_SEQPACKET` endpoint to the old association, even if the application
  never sent a datagram, and the new program has no shim state for it. It is
  not recognized as a covered `AF_INET` UDP socket: `getsockname`/`getsockopt`
  see the Unix endpoint (`AF_UNIX`, `SOCK_SEQPACKET`), raw frames include the
  8-byte header, and later UDP hooks treat it as an ordinary non-covered fd (no
  peer tracking, filter or translation, and no transparent proxy behavior). A
  raw IPv4 UDP fd created outside the shim (or inherited from a process whose
  shim table was lost) is likewise unknown to the new shim and behaves as a
  normal native UDP socket, so it is not proxied. Programs expecting UDP
  semantics across `exec` must recreate the socket in the new image.
- **Required negative test (Stage 12.7/16.6):** exec a child that keeps a
  non-`FD_CLOEXEC` inherited covered UDP fd (including one that never sent)
  and assert the documented loss of shim state (Unix
  `AF_UNIX`/`SOCK_SEQPACKET` identity or header-bearing raw read, no IPv4
  `getsockname()`), plus the `FD_CLOEXEC` companion where the child sees
  `EBADF` and the parent's association remains usable.

**`poll`/`select`/`epoll` readiness**

- Readiness is the kernel readiness of the current application endpoint. Under
  early activation (Stage 3.4) that is always the Unix `SOCK_SEQPACKET`
  endpoint from the moment `socket()` returns, so there is no pre-activation
  original `AF_INET` readiness state to observe. It is readable when at least
  one complete admitted datagram frame is queued (connected-peer filtering per
  2.7 is applied at admission, so filtered datagrams do not signal readiness),
  writable when a frame can be queued without blocking. Nonblocking `EAGAIN`,
  `SO_RCVTIMEO`/`SO_SNDTIMEO` and `poll`/`select` timeouts follow the
  endpoint/queue rules; broker/relay errors remain asynchronous (Stage 5),
  while endpoint EOF/broker teardown surfaces as readable/HUP with no direct
  fallback.
- `poll` and `select` take fd numbers and work normally on the endpoint.
  `epoll` registers interest against the fd's open file description, not the
  fd number. Because activation completes inside `socket()` before the fd is
  returned, every `epoll_ctl` registration made by the application targets the
  final Unix endpoint; there is no pre-activation `AF_INET` registration to
  become stale and no mandatory re-add after activation (2.8, 3.3, Stage 3.4).
  Duplicated descriptors share the endpoint open file description; Linux keys
  epoll registrations by `(open file description, fd number)`, so adding a
  *different duplicate fd number* of the same endpoint succeeds and is tracked
  separately (`EEXIST` applies only when the same fd number is added again;
  3.3). Each registered duplicate receives its own event notification, and
  readiness refers to the shared object. Association recovery never replaces
  the endpoint fd (Stage 6.8 chose the explicit error), so the 3.3
  stale-registration limitation does not arise for recovery; initial
  activation never replaces an application-visible fd.
- **Level-triggered** readiness is reported on every wait while a complete
  datagram remains unread (`MSG_PEEK` keeps it readable), and write readiness
  repeats while the endpoint can accept frames. **Edge-triggered** (`EPOLLET`)
  follows normal kernel endpoint semantics: one notification per readiness
  transition, so the application must drain all datagrams (until `EAGAIN`) or
  write until blocked, using nonblocking I/O; frames already queued when an
  edge is consumed do not generate a new edge. `EPOLLEXCLUSIVE` and other
  advanced epoll features are outside the MVP API matrix (2.8).

## Stage 3: IPC feasibility — `AF_UNIX` `SOCK_SEQPACKET` framing (3.1)

A temporary C program at `/tmp/opencode/seqpacket_exp.c` (not committed) was
compiled and run on Linux 7.3.9-200.fc44.x86_64 against a plain
`socketpair(AF_UNIX, SOCK_SEQPACKET, 0)` with default buffers (`SO_SNDBUF` and
`SO_RCVBUF` reported as `212992`). Observed results:

1. **Boundaries and ordering:** payloads of 0, 1, 5 and 100 bytes were sent and
   received with exact lengths; three queued frames `"one"`, empty, `"three!!"`
   were received in order as 3, 0 and 7 bytes. A zero-length send returned `0`
   and the next `recv` returned a real zero-length frame (`0`), followed by
   `-1`/`errno=11` (`EAGAIN`) when the queue was empty. Short buffers did not
   merge or split frames.
2. **Large frames:** payloads of 65 507 (frame 65 515), 65 528 (frame 65 536),
   65 536 (frame 65 544) and 70 000 bytes all sent and received intact on the
   default buffers, as did 131 072 bytes. The practical ceiling is the send
   buffer, not the framing: a single send of 212 992 bytes with default
   `SO_SNDBUF=212992` failed with `-1`/`errno=90` (`EMSGSIZE`), while 200 008
   bytes succeeded. Raising `SO_SNDBUF` allowed frames up to 1 000 000 bytes.
3. **Queue backpressure:** with a nonblocking sender and no reader, 93
   back-to-back 1 000-byte frames were queued, then the next send failed with
   `-1`/`errno=11` (`EAGAIN`); draining received all 93. Capacity is bounded by
   buffer bytes, not a fixed frame count.
4. **Short-buffer receive:** sending 100 bytes and receiving into a 10-byte
   buffer returned `10`, discarded the remaining 90 bytes, and the next receive
   saw `-1`/`errno=11` (`EAGAIN`). With `MSG_TRUNC` the same call returned the
   full frame length `100` (remainder still discarded). `MSG_PEEK` returned
   `10`; `MSG_PEEK|MSG_TRUNC` returned `100` and left the complete frame for
   the following receive (`100`). `recvmsg()` with a 10-byte iovec returned
   `10` and set `msg_flags` `MSG_TRUNC` (`0x20`).

Implications for the contract:

- `SOCK_SEQPACKET` preserves message boundaries, order and content for the
   proposed 8-byte header + payload frames (including empty payload, which is an
   actual 8-byte frame rather than a zero-byte record). Since a framed read is
  never zero bytes, `recv(...) == 0` on the endpoint can be treated as peer
  EOF, while a 0-byte user payload still occupies one 8-byte frame.
- The framing layer does not justify a universal 65 507- or 65 536-byte payload
  limit by itself: 8 + max payload (e.g. 65 544) is well within the default
  buffer on this kernel, but the exact maximum must be fixed explicitly in the
  shim ↔ broker contract and bounded against `SO_SNDBUF`/queue pressure
  (Stage 3.2/4.5); sends may fail with `EMSGSIZE` (`90`) or block/`EAGAIN` (`11`)
  when the local queue fills.
- A receiver must read frames into a buffer sized for the agreed maximum
  (8+payload) or use `MSG_TRUNC`/`recvmsg()` and inspect the reported length and
  `MSG_TRUNC` flag. A short receive without `MSG_TRUNC` silently drops the frame
  tail, so the endpoint reader must use a full-size buffer (or explicitly
  detect truncation) before applying application-level short-buffer rules
  (Stage 11.7).

## Stage 3.2: write limits and SOCKS5 UDP header overhead

A temporary C program at `/tmp/opencode/udp_payload_limits_exp.c` (not
committed) was compiled and run on Linux 7.3.9-200.fc44.x86_64 to measure the
loopback IPv4 UDP datagram limit and the default-buffer Unix `SOCK_SEQPACKET`
frame limit. Observed results:

1. **IPv4 UDP total datagram limit:** a loopback `sendto()` of 65 507 bytes
   succeeded and was received with length 65 507; 65 508 bytes failed with
   `-1`/`errno=90` (`EMSGSIZE`). A zero-length datagram succeeded and was
   received with length 0.
2. **SOCKS5 header consumes network UDP payload:** with a 10-byte SOCKS5 IPv4
   header, total 10 + 65 497 = 65 507 succeeded, while 10 + 65 498 = 65 508
   failed with `EMSGSIZE`. With a domain header, `nameLen=1` gives an 8-byte
   header: 8 + 65 499 = 65 507 succeeded, 8 + 65 500 = 65 508 failed; with
   `nameLen=255` the header is 262 bytes: 262 + 65 245 = 65 507 succeeded,
   262 + 65 246 = 65 508 failed. Thus 65 507 bytes is the limit of the *wire
   datagram* (SOCKS5 header + application payload), not a universal application
   payload limit.
3. **Unix `SOCK_SEQPACKET` is not the limiting side:** on a fresh default
   socketpair (`SO_SNDBUF=SO_RCVBUF=212992`), frames of 8 (empty payload),
   65 508, 65 515 (`8+65507`), 65 536, 65 544, 70 000, 131 072 and 200 008
   bytes all sent and were received intact; a single 212 992-byte frame failed
   with `EMSGSIZE`, and binary search with fresh pairs and `MSG_DONTWAIT`
   found a practical maximum of 212 960 bytes. The largest frame required by
   the proposed 8-byte header (65 515 bytes for a direct 65 507-byte payload)
   has ample headroom under default buffers; the practical constraint is the
   network UDP limit minus the SOCKS5 header.

The SOCKS5 UDP request header is `RSV (2) + FRAG (1) + ATYP (1) + address +
port (2)`: 10 bytes for IPv4 (`4+4+2`) and `7+nameLen` bytes for a domain
(`4+1+nameLen+2`), where the one-byte length field bounds `nameLen` to 255
(header max 262). The 8-byte IPC frame header `[flags, reserved, port BE,
IPv4]` is additional on the socketpair and does not consume the network UDP
budget.

| Route / address type | SOCKS5 header | Max application payload | Max IPC frame (`8 + payload`) |
| --- | --- | --- | --- |
| Direct IPv4 (no SOCKS5 header) | 0 | 65 507 | 65 515 |
| SOCKS5 IPv4 | 10 (`4+4+2`) | 65 497 (`65507-10`) | 65 505 |
| SOCKS5 domain, `nameLen = N` (`1..255`) | `7+N` (`4+1+N+2`) | `65500-N` (65 499 down to 65 245) | `65508-N` (65 507 down to 65 253) |

The same UDP limit bounds the reply direction: a relay datagram carries its own
SOCKS5 response header (normally 10 bytes for IPv4), so an accepted relay reply
can carry at most 65 497 payload bytes after an IPv4 header, while a direct
route reply can carry up to 65 507; either fits in a 65 515-byte IPC frame.

Recommended policy for the shim ↔ broker contract (Stage 4; no source changes
in 3.2):

- Keep `udpMaxDatagram = 65536` as the read/allocation ceiling (IPC frame buffer
  `8+65536 = 65544` and relay packet buffer 65 536), not as a promised payload
  maximum: it covers the worst-case 65 515-byte frame and 65 507-byte wire
  datagram with headroom.
- Enforce limits per actual route/address type: direct IPv4 <= 65 507, SOCKS5
  IPv4 <= 65 497, SOCKS5 domain `N` <= `65500-N` for `1 <= N <= 255`. Reject
  hostnames longer than 255 bytes when encoding instead of wrapping the
  one-byte length field. The broker can apply the exact limit after mapping a
  synthetic address through `destination()`; the shim can reject payloads above
  65 507 (frame above 65 515) early.
- Do not advertise a universal 65 507-byte payload for proxied destinations and
  do not silently truncate: an oversized datagram should fail with `EMSGSIZE`
  (or the asynchronous error mechanism chosen in Stage 5 when only the broker
  can detect the domain-length case). These constants and enforcement points
  may be adjusted in later implementation stages (e.g. 4.5).

## Stage 3.3: `dup2()` and epoll behavior across fd replacement

A temporary C program at `/tmp/opencode/dup2_epoll_exp.c` (not committed) was
compiled and run on Linux 7.3.9-200.fc44.x86_64 using `AF_UNIX`/`SOCK_DGRAM`
socketpairs. Observed results:

1. **`dup2()` over a socket after `dup()` leaves the old duplicate on the old
   object.** After `d = dup(s)`, `dup2(new_socket, s)` and closing the source
   `new_socket` fd, sending `"OLD"` on the old peer and `"NEW"` on the new peer
   gave: recv on the replaced fd `s` returned `"NEW"`; recv on the old duplicate
   `d` returned `"OLD"`. `dup2` changes only the target descriptor's reference;
   it does not retarget existing duplicates of the replaced open file
   description.
2. **A `dup()` of an already epoll-registered fd is a separate registration
   key.** With `s` registered in epoll (`EPOLLIN`), `d = dup(s)` and
   `epoll_ctl(ep, EPOLL_CTL_ADD, d, ...)` succeeded (`rc=0`), while adding `s`
   again failed with `EEXIST` (`errno=17`). After data arrived on the peer,
   `epoll_wait` returned two events, one for each registered fd number (`s` and
   `d`), both watching the shared open file description. Removing `d` with
   `EPOLL_CTL_DEL` succeeded and left only the `s` registration, which still
   notified for the same peer. Thus Linux matches epoll registrations by
   `(open file description, fd number)`, not by open file description alone.
3. **An existing epoll registration is not moved to the new object by `dup2()`
   onto its fd.** After registering `s` (`EPOLLIN`), keeping `d = dup(s)`, and
   then `dup2(new_socket, s)`:
   - sending on the new object's peer produced no event (`epoll_wait` returned
     0 within 200 ms);
   - sending on the old object's peer produced an event whose numeric fd was
     `s` even though `s` now referred to the new socket; the old registration
     still watched the old open file description;
   - recv on `s` returned the new object's data, while recv on `d` returned the
     old object's data;
   - `epoll_ctl(ep, EPOLL_CTL_DEL, s, NULL)` failed with `ENOENT` (`errno=2`),
     because lookup through `s` found the new file, not the stale
     registration; the stale registration continued to fire for old-peer data;
   - `EPOLL_CTL_ADD` on the same numeric fd `s` for the new object succeeded,
     after which both old and new readiness could produce two events with the
     same numeric fd `s` (distinguishable only by user `data`, if set);
   - closing the old duplicate `d` released the last reference to the old open
     file description, after which the stale old-object registration no longer
     fired, while the new `s` registration remained active.

Implications for activation timing and descriptor replacement:

- **Replacing an fd after `epoll_ctl()` does not migrate pre-existing epoll
  registrations.** Lazy activation that replaces the original `AF_INET` fd with
  a Unix endpoint via `dup2`/`dup3` leaves registrations pointing at the old
  open file description. Applications must re-add the replacement fd after
  activation; the shim must not assume old registrations follow the number.
  Closing all remaining old-description duplicates removes stale entries, but
  until then they can report events under a numeric fd that now designates
  another object, and `DEL` through that fd can fail with `ENOENT` while the
  stale entry lives.
- **`dup` keeps the old object.** Replacing the original fd does not switch
  existing duplicates; if activation requires all application descriptors to
  refer to the Unix endpoint, the shim must replace every descriptor sharing
  the logical socket object, and each old duplicate that was epoll-registered
  can retain a stale registration just like the original fd. With early
  activation, the endpoint open file description is established before
  application `epoll_ctl` registrations, so they target the endpoint that
  remains valid afterwards; early activation therefore avoids both the stale
  registration and the post-activation re-add requirement. Stage 3.4 chooses
  this early activation at `socket()` creation for the initial association.

## Stage 3.4: early vs lazy activation

**Decision: early activation.** A covered
`socket(AF_INET, SOCK_DGRAM, ...)` contacts the broker and returns an fd that
already refers to the broker-issued Unix `SOCK_SEQPACKET` endpoint. There is no
lazy activation transaction later in `connect()`, send, `poll`/`select` or
`epoll_ctl`.

### Comparison

| Criterion | Early at `socket()` | Lazy at `connect()`/first send |
| --- | --- | --- |
| Broker RPC cost | One Unix RPC + socketpair/association per covered socket, even if unused. No TCP control or `UDP ASSOCIATE` until a proxied destination is validated/sent. `connect()` needs a second validation/update RPC. | Zero cost for unused sockets; one RPC at activation. `connect()` can combine activation, validation and relay setup in one RPC. |
| Fail-closed `socket()` | Broker unavailable/socketpair failure fails `socket()` itself (`ECONNREFUSED` currently); no direct fallback. Applications that create UDP sockets without using the broker can fail earlier. | `socket()` is local and never fails for broker reasons; error appears at `connect()` or first send per Stage 1. |
| `bind()` and fd replacement | `bind()` is after activation: create/bind a hidden `AF_INET` reservation socket, apply shadow options, keep it `FD_CLOEXEC`. No app fd replacement; rollback only closes the new reservation. | Pre-activation `bind()` uses the original IPv4 fd; activation must duplicate it as a reservation before replacing app fds. Every duplicate and the reservation must be coordinated. |
| Filtering / peer updates | Association exists with no default. `connect()` validates/commits the peer atomically in the broker without replacing fds; disconnect and repeated connects reuse it. Filtering state is independent of transport setup. | Same filtering contract, but initial validation and fd swap are coupled; failure must leave the original fd and old peer untouched. |
| `dup` | All application-visible duplicates already share the final Unix endpoint open file description; no later replacement of each descriptor. | Activation must replace every duplicate sharing the object; concurrent use/poll during replacement is harder to make transparent. |
| `fork` | Sockets created before `fork` are already activated, so parent and child share the Unix endpoint and broker association. | A socket forked before activation leaves two independent shim copies; each process could activate a different endpoint/association, breaking shared-descriptor behavior. |
| `epoll` before/after activation | No pre-activation registration is possible: `epoll_ctl` made after `socket()` targets the final Unix endpoint and is never stale; no re-add is needed (3.3). Duplicates still follow per-`(fd, open file description)` registration rules. | A registration on the original IPv4 fd becomes stale after `dup2`; old entries can keep firing under the same numeric fd, `DEL` can fail with `ENOENT`, and the app must re-add after an activation it cannot observe (3.3). |
| Nonblocking | Initial `socket()` RPC can block up to the bounded broker timeout even with `SOCK_NONBLOCK`; `O_NONBLOCK` and `FD_CLOEXEC` are preserved across the internal fd swap. Later I/O is nonblocking. `connect()` stays synchronous per 2.2. | `socket()` never blocks; activation at `connect()` or first send may block/RPC later. `O_NONBLOCK` preservation is still required. |
| Unused / bind-only sockets | Costs one idle association+goroutine+fd pair per covered socket, but no `UDP ASSOCIATE`/relay traffic without a destination. Bind-only sockets may have an idle association. | Unused sockets cost nothing and bind-only sockets have no association, as originally described in 2.6. |

**Why early wins:** it removes every application-visible fd replacement from the
normal lifecycle. That is the robust C-shim choice for `epoll` (3.3), `dup`,
`fork`, concurrent callers and `bind` rollback, even though idle sockets pay a
lightweight broker association and `socket()` becomes fail-closed. Unused
associations are documented and remain subject to Stage 7.8 resource limits.

### Exact activation moment and rollback

1. Shim intercepts covered `socket(AF_INET, SOCK_DGRAM, protocol)` (protocol 0
   or `IPPROTO_UDP`), validates/creates the native IPv4 socket and preserves
   requested `SOCK_NONBLOCK`/`SOCK_CLOEXEC` state.
2. Before returning the fd, it sends `ConnectUDP` with zero IP/port (no default
   destination). The broker creates and registers the association/socketpair
   and returns the app-side fd via `SCM_RIGHTS`; with no destination it performs
   no proxy validation, `UDP ASSOCIATE` or relay setup.
3. Shim swaps the not-yet-visible fd number to the received Unix endpoint (or
   returns the received fd at the same number), restoring `O_NONBLOCK` and
   `FD_CLOEXEC` flags, then installs the shim socket object.
4. Rollback: if the RPC fails, status is not OK, fd receipt/flags fail or the
   swap fails, close the received fd (if any) and the native fd, install no shim
   state, and return `-1` with the agreed errno. There are no duplicates,
   epoll registrations or app threads using this fd yet, so no partial state is
   visible. Failure never falls back to the native IPv4 fd.
5. `socket()` creation creates no local bind/reservation. First `bind()` or
   automatic bind on successful connect/send creates the hidden reservation
   socket; failure of that operation closes only the new reservation and leaves
   the association intact.

### Adjustments to earlier wording

Earlier sections have been updated consistently:

- Stage 1: broker reachability failure is synchronous at `socket()`; config,
  routing and `UDP ASSOCIATE` errors remain at `connect()` or first proxied
  send.
- Stage 2 state model: `created` is immediately combined with `activated` at
  `socket()`; there is no long-lived unactivated covered socket or lazy
  activation transition. Broker failure is possible at `socket()`.
- 2.2/2.3: `connect()` validates/commits against the existing association
  without fd replacement; disconnect performs no broker RPC. `bind()` remains
  local and broker-free, but covered sockets are already activated.
- 2.4/2.5: every first bind/automatic bind uses a hidden `AF_INET` reservation
  socket with shadow options; bind rollback no longer involves undoing a later
  activation.
- 2.6: bind-only sockets may have an idle association from `socket()`, but bind
  creates no new association, `UDP ASSOCIATE` or relay traffic.
- 2.8/2.9: `epoll` registrations always target the final endpoint and need no
  re-add for initial activation; `dup`/`fork` always share that endpoint;
  the `exec` limitation applies to every inherited covered fd, even one that
  never sent. Stage 6.8 does not recreate an association with a new fd, so the
  3.3 stale-registration caveat is avoided.

## Stage 3.5: C shim state representation

**Decision:** the shim keeps a per-process table indexed by fd number whose
entries carry a generation and point to a reference-counted, lock-protected
heap socket object. The table and objects are ordinary process memory, never
`MAP_SHARED` memory. This representation is consistent with the shared-object
semantics already fixed for `dup`/`dup2`, `fork`, `close`, `epoll` and early
activation (2.9, 3.3, 3.4).

### Data structures

Conceptual C layout (names are illustrative; exact fields and locking helpers
are implementation details of Stage 10):

```c
struct pxy_socket {              /* one logical covered UDP socket */
    pthread_mutex_t lock;
    unsigned refs;               /* number of fd entries in THIS process */
    unsigned long long id;       /* process-local unique object id */
    uint32_t endpoint_generation;/* bumped if endpoint is ever replaced */

    /* kernel/shim-owned resources shared by all duplicates */
    int reservation_fd;          /* -1 until bind/automatic bind; FD_CLOEXEC */
    int reservation_bound;
    struct sockaddr_in shadow_local;   /* logical bind for getsockname */
    struct sockaddr_in peer;           /* default destination, if connected */
    int connected;
    /* shadow socket options, association identity/token, async error state */
};

struct pxy_fd_entry {            /* one slot per fd number */
    unsigned char state;         /* EMPTY, COVERED */
    uint32_t generation;         /* never 0; fresh on every install */
    struct pxy_socket *obj;      /* valid only when state == COVERED */
};

struct pxy_table {
    pthread_mutex_t lock;
    struct pxy_fd_entry *fds;    /* sized from RLIMIT_NOFILE, growable */
    size_t nfds;
    struct pxy_socket **objects; /* registry for atfork and teardown */
    size_t nobjects, cap_objects;
};
```

- A table slot exists for every possible fd number (not only covered ones).
  Non-covered fds are `EMPTY`, so hooks can distinguish "not ours" from
  "ours" without intercepting every libc file operation. Slots are created on
  demand or resized when `RLIMIT_NOFILE`/`open`-related growth is observed.
- `refs` counts only `struct pxy_fd_entry` references in the current process;
  it is **not** a cross-process or kernel open-file-description count. The
  kernel owns reference counts on the Unix `SOCK_SEQPACKET` endpoint: every
  application duplicate in every process points at one open file description,
  and the broker sees EOF only when the last endpoint copy (including an
  inherited fd retained across `exec`) is closed.
- An object owns the hidden `AF_INET` reservation fd (if any), the logical
  `connected`/`peer` and shadow bind/option state, and the broker association
  identity. All application descriptors sharing the object share those logical
  attributes and the same Unix endpoint. Kernel `O_NONBLOCK`/`FD_CLOEXEC`
  flags are per-fd/open-file-description state managed by the kernel, not
  shadowed in the entry (the shim restores them only during the internal
  `socket()` swap).
- `id` and `generation` exist to detect stale references: a pointer captured
  for an old object or slot must be validated against the current entry and
  object identity before it is used. The fd number alone is never sufficient
  identification.

### Thread synchronization and lock ordering

- All table lookups, slot installs/removals and object refcount updates happen
  under `table.lock`. Hooks perform a lookup under that lock, increment the
  object's refcount (pinning it), release `table.lock`, then operate on the
  pinned object under `obj->lock`. Unpinning decrements the refcount and frees
  the object when it reaches zero.
- `obj->lock` protects logical state (`connected`, `peer`, shadow bind/options,
  reservation fd lifecycle, endpoint state). No broker RPC, blocking I/O or
  user-callback/allocator operation (other than the explicitly allowed malloc)
  is performed while holding `table.lock` or `obj->lock`, except that covered
  `close()` holds `table.lock` across the kernel `close` syscall and slot
  removal so hooks, `dup*` and `fork` prepare observe either the live slot or
  the fully closed one. An operation that
  must block or talk to the broker snapshots the needed state under the lock,
  releases it, performs the RPC/syscall, then reacquires the lock to validate
  the generation/id and commit. If the slot or object was closed/replaced
  meanwhile, the booking is discarded without touching the new object.
- Lock order is fixed: **`table.lock` → object locks in ascending address
  (or `id`) order**. Operations touching two objects (`dup2`/`dup3` replacing a
  covered target with another covered source) acquire both object locks in
  sorted order, never by argument order, so concurrent opposite-direction
  `dup2` calls cannot deadlock. Nesting `table.lock` inside an object lock is
  forbidden, except that an object lock may be dropped before taking the table
  lock; the atfork code also takes the table lock first and then all object
  locks in the same sorted order. Per-object operations need only the object
  lock after the lookup pin is taken. A thread-local re-entrancy flag makes
  shim hooks recognize their own internal calls (including the broker RPC over
  its hidden Unix socket and `close`/`dup*` used internally), so they bypass
  lookup and do not recurse into covered-socket handling.

### `dup`, `dup2`, `dup3` and `close` bookkeeping

- `dup`/`F_DUPFD*`: after the kernel duplicates the descriptor, install a new
  slot at the returned fd with a fresh generation pointing to the same object
  and increment `refs`. If installing the entry fails, close the newly created
  kernel fd and return the error; no stale slot remains.
- `dup2(old, new)`/`dup3(old, new, flags)`:
  - The kernel's `dup2`/`dup3` atomically closes `new` (if different) and makes
    it refer to `old`'s open file description. The shim updates the table under
    the lock: removes the target's old entry (decrementing the old object's
    `refs`, freeing it and closing the object's reservation if that was the
    last reference), installs a fresh generation entry for `new` pointing to
    `old`'s object, and increments that object's `refs` by one. The source
    entry and its generation are unchanged.
  - `old == new` succeeds without changing object, refcount or generation
    (`dup3` with equal fds still fails `EINVAL`, delegated unchanged).
  - If the source fd is not covered, any covered state at `new` is removed and
    `new` becomes `EMPTY` (it now refers to a non-covered file). If only the
    target was covered, `new` becomes covered and points to the source object.
  - If the target's old object is freed because it was the last reference, its
    reservation fd is closed and the kernel endpoint copy is released only
    after the kernel has already moved `new` off it; no other duplicate is
    affected.
  - Ordering around the kernel call is serialized with table/object locks so
    concurrent hooks observe either the old or the new descriptor state, never
    a mixed one. If the kernel `dup2` fails (`EBADF`, `EINVAL`, etc.), no table
    state changes.
- `close(fd)`: under `table.lock`, look up the slot; if `EMPTY`, delegate
  unchanged. If `COVERED`, keep `table.lock` held across the real `close` on
  that fd number and the slot removal (fresh generation on future reuse),
  releasing exactly one object reference; the object drops its reservation fd
  when `refs` reaches zero. Holding `table.lock` across both steps serializes
  the close with every concurrent hook, duplicate `close`, `dup*` target
  replacement and `fork` prepare, so they observe either the live covered slot
  or the fully closed one, never a half-finished close, and a duplicate
  `close` cannot close the same fd twice. If `close` reports an error (e.g.
  `EIO`), the slot is still removed and the reference released; closed fds are
  not restored and the error `errno` is preserved.
- The hidden reservation fd is owned by the object, not an application slot;
  it is closed when the object is freed or replaced during a failed bind
  rollback, and it never participates in application fd-number refcounts.

### Guard against fd-number reuse

- Every slot install gets a new nonzero `generation` (32-bit counter that
  skips 0; on the practically unreachable wrap it skips values still present
  in delayed waiter records, or uses a 64-bit counter if simpler). An fd number
  closed and later reused by another covered socket, a non-covered file or the
  broker's own internal fd therefore has a different generation/entry state.
- Hooks that block or perform asynchronous work (RPC validation, queue waiter,
  pending `connect`/error completion, delayed endpoint replacement) capture a
  reference to the object plus its `id` and the slot generation, then revalidate
  under `table.lock` before applying a result. If the fd was closed, `dup2`'d
  over, or the object freed, the result is dropped or applied to the pinned old
  object only as appropriate; it never modifies an unrelated new socket or
  non-socket file that inherited the same number.
- Operations check slot state, not merely the fd number: `EMPTY` means delegate
  to the real syscall (even if the fd is a covered endpoint that lost its shim
  state across `exec`), `COVERED` means use `obj`, and a covered `close` holds
  `table.lock` so it is serialized with every other hook. Closing an unrelated
  fd never clears another slot's state.
- A `dup2`/`dup3` target replacement and a concurrent covered operation use the
  same table/object lock protocol so the operation sees a consistent
  `(fd, generation, obj)` tuple. The old object survives while any duplicate
  still pins/references it, matching kernel open file description lifetime.

### `fork` and process boundaries

- The shim registers `pthread_atfork` handlers. `prepare` acquires
  `table.lock` (waiting for any covered `close()` to finish its kernel close
  and slot removal, which both happen under that lock), then every live object
  lock in sorted `id`/address order, so at the instant of `fork` no other
  thread holds a shim lock and no activation, `connect`, option update, `dup2`
  or `close` bookkeeping is in progress.
  `parent` releases the object locks in reverse order and then `table.lock`.
  `child` does not merely unlock inherited mutexes (which may be inconsistent
  after `fork` in a multithreaded process): it reinitializes `table.lock` and
  each object's `pthread_mutex_t`, rebuilds/keeps the registry, resets any
  thread-local recursion flag for the sole child thread, and resumes only with
  locks in the unlocked state. The same rebuild is exposed as an idempotent
  `pxy_after_fork()` guarded by the recorded owner PID; `pxy_fork_child` calls
  it eagerly, and `pxy_enter()` invokes it lazily on the first intercepted hook
  in a child whose owner PID still names the parent (for example when another
  library's atfork child handler runs first or a raw `fork` bypasses
  `pthread_atfork`).
- After `fork`, each process has an independent COW copy of the table, entries,
  objects and refcounts. The child's `refs` counts the descriptors inherited in
  that child (equal to the parent's at fork time), not a shared count. Logical
  changes made in one process afterward — `connect`/`AF_UNSPEC` disconnect,
  shadow bind/options, async error state, refcounts, reservation ownership —
  are not visible to the other process. The parent and child must not assume
  shared logical state; only kernel objects are shared.
- The kernel descriptor table is copied, so every inherited covered fd shares
  the same Unix endpoint open file description and broker association. The
  hidden reservation fd (always `FD_CLOEXEC`) is inherited too and keeps the
  bound port reserved in the child until closed in that process (it is closed
  automatically at `exec` in the child).
- Broker lifetime is governed by kernel endpoint references, never by either
  process's `refs`: all processes may close a duplicate, but the association
  remains until the last endpoint copy across all processes is closed. When a
  process exits, its kernel fds close and release endpoint copies in the
  kernel; the child's shim table memory disappears without needing (and
  without being able) to notify other processes. An inherited non-`FD_CLOEXEC`
  application fd kept across `exec` still holds its endpoint copy and thus
  keeps the association alive, even though the new image has no shim state for
  it (2.9, Stage 3.4).
- If a fork occurs while an object has a reservation fd, both processes own a
  copy of that kernel fd number in their private tables; each closes its own
  copy when its copied object is freed, and `FD_CLOEXEC` prevents accidental
  survival across `exec`. No process closes a reservation fd owned only by
  another process.

## Stage 3.6: alternatives to replacing the application fd

This section records why replacing the covered `AF_INET` UDP descriptor with a
Unix `SOCK_SEQPACKET` endpoint is kept, and what fallback architectures would
cost. It does not change the chosen contract.

### Architectural alternatives

**(a) Keep the original `AF_INET` descriptor and relay separately.** The
application keeps an `AF_INET`/`SOCK_DGRAM` fd and the shim uses a separate
Unix socketpair or control channel to broker frames. The socketpair alone is
only a transport: it carries frames but does not make the application's
`AF_INET` fd readable/writable. Traffic on the application fd can be proxied
only if every covered I/O call (`sendto`, `recvfrom`, `sendmsg`, `recvmsg`,
`read`/`write`, etc.) is intercepted and translated to frames, while replies
must still become visible on the fd that the application watches. There are
three ways to obtain that visibility:

- Intercept `poll`/`select`/`epoll` as well and synthesize readiness from the
  socketpair/queue. This moves the interception problem to the event loop,
  including third-party loops, `dup`/`fork` identity, edge-triggered state and
  direct syscalls, and is less reliable than letting the kernel watch the final
  endpoint.
- Have the broker inject replies as real local UDP datagrams into the original
  `AF_INET` socket. This gives genuine kernel readiness and a native bind
  port, but requires the bound/ephemeral port to be reachable in the app's
  network context, adds local UDP traffic and port collisions, mixes with
  kernel connected-peer filtering, and still needs intercepted receives to
  rewrite the source and restore proxy semantics. Pure bind-and-wait sockets
  are not made relay-reachable by this either.
- Use kernel packet interception (for example BPF/cgroup/socket-layer hooks) to
  redirect or annotate traffic between the `AF_INET` socket and the broker.
  That requires privileges and kernel/container support, still has to map
  unconnected per-datagram destinations and replies to an association, and
  cannot replace the need for shim state and option emulation.

Keeping the native fd therefore preserves useful kernel identity (`SO_DOMAIN`,
`SO_TYPE`, `/proc/net/udp`, native `bind`), but either leaves readiness and
filtering wrong or requires intercepting the whole event-loop path, with
higher complexity than the frame translation it was meant to avoid.

**(b) Early replacement at `socket()` (chosen).** Covered
`socket(AF_INET, SOCK_DGRAM, ...)` creates the native socket and, before
returning, replaces its fd number with the broker-issued Unix `SOCK_SEQPACKET`
endpoint (Stage 3.4). The application never sees the original `AF_INET` fd;
all its descriptors, duplicates and event-loop registrations refer to the
final Unix endpoint from the start. This is feasible because no duplicate,
`epoll` registration, user thread or cross-process copy can exist yet, and the
initial `O_NONBLOCK`/`FD_CLOEXEC` flags can be preserved across the internal
swap; failure rolls back cleanly by closing the native and received fds and
returning no socket. It also makes `fork` before use share one endpoint and
removes the lazy-activation race. The cost is state emulation and documented
kernel-identity differences (below).

**(c) Lazy replacement with epoll re-registration interception.** Keep the
native `AF_INET` fd until `connect()` or the first send, then swap it via
`dup2`/`dup3` and make the shim track and migrate `epoll` registrations (or
require the application to re-add, which is not transparent). As shown in 3.3,
Linux keys an epoll registration by `(open file description, fd number)`:
after the swap the old registration still watches the old `AF_INET` object,
can keep firing under the reused fd number, and `EPOLL_CTL_DEL` through that
number can fail with `ENOENT`. Intercepting `epoll_ctl`/`epoll_wait` and
remembering every epoll instance can mask some of this, but cannot reliably
cover registrations created through direct syscalls, `dup`/`fork` combinations,
concurrent pollers or edge-triggered state while the swap happens, and every
duplicate of the socket object would also need replacement. Lazy activation
also makes pre-activation `bind()` require preserving the original fd as a
reservation and complicates rollback. It is workable for simple applications,
but it is not robustly transparent.

### Residual limitations of the chosen early replacement

Even with early replacement, the application fd is a Unix `SOCK_SEQPACKET`
socket, and transparency is limited by the covered shim contract:

- **Socket identity and parameter emulation:** `SO_TYPE` (`SOCK_DGRAM`),
  `SO_DOMAIN` (`AF_INET`) and `SO_PROTOCOL` (`IPPROTO_UDP`), `getsockname`,
  `getpeername`, socket options and `ioctl`-style queries must be answered from
  shim state (Stage 2.8/12), never exposed as Unix values. Unlisted options and
  unsupported calls fail explicitly (`ENOPROTOOPT`, `EOPNOTSUPP`, `ENOSYS`)
  instead of leaking the endpoint's values; ancillary data and IP/multicast
  options are outside the MVP.
- **Kernel introspection and `/proc`:** `/proc/net/udp`, socket diagnostics and
  tools such as `ss`/`lsof` do not see the application fd as an IPv4 UDP socket
  (they see a Unix socket); the hidden reservation fd is only a shim-owned port
  holder, not the application endpoint.
- **`exec` inheritance:** a non-`FD_CLOEXEC` fd kept across `exec` remains the
  Unix endpoint while all shim state is lost; the new image sees raw frames
  with the 8-byte header and Unix address/type/options, not a proxied IPv4 UDP
  socket (2.9). The reservation fd is always `FD_CLOEXEC`.
- **Direct syscalls and uncaptured APIs:** calls made without passing through
  the intercepted libc API (raw syscalls, `io_uring`, or sockets created outside
  the shim) act on the Unix endpoint or bypass proxying entirely. `splice` and
  `sendfile` are intercepted on covered fds and fail with `ENOSYS` (2.8, 13.6),
  because through the Unix endpoint they would inject raw unframed bytes or
  block instead of observing an IPv4 datagram endpoint; `mmap`-based and other
  direct fd paths are not translated, observe the Unix object, and are excluded
  from the covered path.
- **Event-loop semantics:** initial `epoll`/`poll`/`select` readiness refers to
  the Unix endpoint queue and is valid without re-add because activation
  happened before registration. Duplicates still follow Linux's
  `(open file description, fd number)` registration rules; `EPOLLET` drains
  the endpoint queue, not a network socket. Association recovery never replaces
  the endpoint fd (Stage 6.8 chose the explicit error), so the
  stale-registration limitation of 3.3 does not arise.
- **`bind()` reservation:** because the application fd is no longer `AF_INET`,
  bind is emulated with a hidden bound `AF_INET` reservation socket and shadow
  address/port; the port is locally reserved and reported by `getsockname`, but
  it is not the network receive endpoint and bind-only sockets are excluded
  (2.4/2.6). This adds one hidden fd per bound socket, keeps the documented
  repeat-bind/disconnect deviations, and does not make the local port visible
  to the SOCKS5 relay or remote peer.

**Architecture gate conclusion:** the early-replacement design is feasible and
is chosen because the swap happens before the fd is observable, while the
alternatives either add event-loop/kernel interception (a, c) or a privileged
packet path. Its residual differences are explicit and handled by the state
model/API matrix rather than hidden. The Stage 3.6 architecture gate is
therefore passed; implementation may proceed on the covered-socket contract,
not on a claim of path-independent transparency.

## Stage 3.7: Stage 3 decision record

Stage 3 (3.1–3.6) is complete and the architecture gate has passed. The
experiments were temporary programs under `/tmp/opencode` (not committed);
no experimental binaries or source files were added to `bin/` or the
repository.

**Chosen IPC contract:**

- **Endpoint and framing:** a covered IPv4 `SOCK_DGRAM` application fd is
  replaced by a broker-issued Unix `SOCK_SEQPACKET` endpoint over an abstract
  Unix socketpair (`SCM_RIGHTS` transfer via `ConnectUDP`). Each frame is an
  8-byte header `[flags:1, reserved:1, port:2 BE, IPv4:4]` followed by the
  payload. Message boundaries are preserved; an empty user payload is an
  8-byte frame, while a 0-byte read is peer EOF (3.1).
- **Activation:** **early activation at `socket()`**. The shim sends
  `ConnectUDP` with zero IP/port and returns an fd already pointing at the
  Unix endpoint; no lazy fd replacement occurs later. `bind()` is a local
  hidden `AF_INET` reservation, and `connect()`/send validate against the
  existing association. Failure fails `socket()` closed with no direct
  fallback (3.4).
- **Descriptor/epoll consequences:** `dup2()` does not retarget existing
  duplicates or migrate epoll registrations, and epoll keys registrations by
  `(open file description, fd number)`. Early activation establishes the
  endpoint before any duplicate or `epoll_ctl()`, avoiding stale
  registrations and post-activation re-adds (3.3).
- **Shared state:** a per-process fd table (slot state, nonzero generation,
  `pxy_socket*`) points to reference-counted heap `pxy_socket` objects shared
  by `dup`/`dup2`/`dup3` and protected by ordered locks
  (`table.lock` → object locks in sorted order). State is ordinary process
  memory, copied on `fork` (with `pthread_atfork` handling); only the kernel
  Unix endpoint and broker association are shared across processes. fd reuse
  is guarded by slot generation and object id (3.5).
- **Payload limits:** max wire UDP datagram is 65 507 bytes. Application
  payload limits are per route/address type: direct IPv4 ≤ 65 507, SOCKS5
  IPv4 ≤ 65 497 (`65507 - 10`), SOCKS5 domain `N` (`1..255`) ≤
  `65500 - N`. `udpMaxDatagram = 65536` is the read/allocation ceiling
  (IPC frame buffer 65 544), not a promised payload maximum; oversized or
  overlong-name datagrams fail explicitly (`EMSGSIZE`, no silent truncation).
  The Unix `SOCK_SEQPACKET` side has ample headroom under default buffers
  (3.2).
- **Alternatives gate:** keeping the native `AF_INET` fd or lazy replacement
  was rejected as less transparent (event-loop interception, stale epoll
  registrations, duplicate/fork races); the residual differences of early
  replacement (socket-identity emulation, `/proc` visibility, `exec`
  inheritance, hidden bind reservation) are documented and covered by the
  Stage 2 contract (3.6).

## Stage 4.1: shim ↔ broker protocol v1 wire contract

This section records the verified baseline shared by `internal/broker/broker.go`
and `src/libpxy.c` before the UDP hooks are added. The protocol version is `1`,
every request and reply is a fixed `264`-byte message, and the request opcodes
are `Connect = 1`, `Resolve = 2`, `Reverse = 3`, `ConnectUDP = 4`. All fixed
integer fields and status values use network byte order (big-endian). The C shim
now declares `PROTOCOL_VERSION = 1` and `OP_CONNECT_UDP = 4` alongside the
existing constants; no UDP hook is implemented yet.

### Request layout (shim → broker, 264 bytes)

| Offset | Size | Field | Encoding / meaning |
| --- | --- | --- | --- |
| 0 | 1 | version | Must be `1` (`PROTOCOL_VERSION`/`Version`). Any other value gets status `Failed` with no descriptor. |
| 1 | 1 | opcode | `1` Connect, `2` Resolve, `3` Reverse, `4` ConnectUDP. Unknown opcodes get status `Failed`. |
| 2 | 2 | port | Unsigned 16-bit network byte order (`sin_port` copied directly); port `0` means no default destination for `ConnectUDP`. |
| 4 | 4 | IPv4 | 4 address bytes in network byte order (`sin_addr` copied directly); zero for `Resolve`. |
| 8 | 256 | name | Zero-padded, NUL-terminated hostname for `Resolve` (shim permits up to 253 characters; broker stops at the first NUL); zero/unused for other opcodes. |

`request()` zero-fills the whole message, copies `sin_port`/`sin_addr` bytes
directly (the `sockaddr_in` fields are already network byte order) and writes
version `1` and the opcode. The broker reads the port with
`binary.BigEndian.Uint16(req[2:4])` and the address from `req[4:8]`.

### Reply layout (broker → shim, 264 bytes)

| Offset | Size | Field | Encoding / meaning |
| --- | --- | --- | --- |
| 0 | 4 | status | Unsigned 32-bit network byte order: `OK = 0`, `Direct = 1`, `Failed = 2`. The broker zero-initializes the reply and writes the value into byte `3` for `Connect`/`Reverse`/unknown opcodes (or as a full big-endian `uint32` for `Resolve`), which is identical for values `0..2`. The shim reads it with `ntohl()` in `status()`. |
| 4 | 4 | IPv4 | Network byte order: resolved address for `Resolve`, rewritten direct destination address for `Connect` with status `Direct`, zero otherwise. |
| 8 | 2 | port | Network byte order: rewritten direct destination port for `Connect` with status `Direct` (bytes `8..9`); zero otherwise. |
| 8 | 256 | name | For `Reverse`, NUL-terminated reverse hostname (up to 255 bytes; the shim copies 256 bytes and forces the last byte to zero). Zero for other opcodes. |

The shim copies the `Direct` reply IPv4 and port bytes directly into the target
`sockaddr_in` (`sin_addr` at reply offset 4, `sin_port` at offset 8), matching
the broker's `copy(reply[4:8], ...)` and `binary.BigEndian.PutUint16(reply[8:10], ...)`.

### Opcode compatibility

| Opcode | Request fields | Reply on `OK` | Reply on `Direct` | Reply on `Failed` | Descriptor |
| --- | --- | --- | --- | --- | --- |
| `Connect` (`1`) | `port` + `IPv4` target | status `0` + connected socket fd | status `1` + rewritten IPv4/port, no fd | status `2`, no fd | `SCM_RIGHTS` only on `OK` |
| `Resolve` (`2`) | `name` at offset 8 | status `0` + IPv4 | status `1` + zero IPv4 | status `2`, no fd | none |
| `Reverse` (`3`) | `IPv4` at offset 4 | status `0` + name at offset 8 | status `1` + name at offset 8 | status `2`, no fd | none |
| `ConnectUDP` (`4`) | Same envelope; current scaffold treats non-zero `port` as an optional default destination and zero `port` as none | status `0` + association endpoint fd | not produced | status `2`, no fd | `SCM_RIGHTS` only on `OK` |

`ConnectUDP` is additive: it reuses the same version, size, field offsets and
endianness, and its response carries only the status plus the broker-created
Unix `SOCK_SEQPACKET` endpoint fd. The 8-byte frame header on that socketpair
(`[flags:1, reserved:1, port:2 BE, IPv4:4] + payload`, `udpFlagDest`) is a
separate contract finalized in 4.4–4.5.

### `SCM_RIGHTS` and control-connection behavior

- The shim uses one Unix `SOCK_STREAM` control connection per RPC (`rpc()`):
  no shared connection state or locks across calls, so `fork` is safe. It sends
  the full 264-byte request and loops until all 264 reply bytes are received.
- The broker sends `reply[0:264]` with `WriteMsgUnix` and
  `syscall.UnixRights(fd)` only when `file != nil`, i.e. a successful proxied
  `Connect` (`OK`) or successful `ConnectUDP` (`OK`). The broker closes its
  duplicate after sending; if sending fails for `ConnectUDP`, it closes the new
  association. `Direct` connects, `Resolve`, `Reverse` and all failures carry no
  descriptor.
- The shim receives with `recvmsg()` and `MSG_CMSG_CLOEXEC`, accepting up to
  `CMSG_SPACE(sizeof(int) * 8)`. It keeps the first received `SCM_RIGHTS` fd,
  closes any extras, sets `FD_CLOEXEC` with `fcntl()`, and closes the kept fd on
  any later error. `MSG_CTRUNC`/`MSG_TRUNC` produce `EPROTO`. A missing fd on
  `Connect` failure or unwritable reply makes the call fail (currently
  `ECONNREFUSED`), never falling back to direct networking.
- No reply carries a version byte: version mismatch is detected only by the
  broker (`req[0] != 1`), which returns the all-zero 264-byte reply with status
  `Failed` and no fd. An old broker receiving `ConnectUDP` (opcode `4`) also
  leaves the default `Failed` status and sends no fd.

### Verification result and discrepancies

TCP `Connect`, DNS `Resolve` and reverse `Reverse` request/reply layouts,
endianness, status values and `SCM_RIGHTS` behavior are mutually compatible and
unchanged; `ConnectUDP = 4` only extends the opcode space. Two documentation /
constant discrepancies were found and corrected without behavior changes:

1. The package comment in `internal/broker/broker.go` said only successful
   `Connect` replies carry an `SCM_RIGHTS` descriptor; successful `ConnectUDP`
   replies do as well. The comment now states `Connect` and `ConnectUDP`.
2. `src/libpxy.c` lacked an explicit protocol-version constant and
   `OP_CONNECT_UDP`; it now declares `PROTOCOL_VERSION = 1` and
   `OP_CONNECT_UDP = 4`, with `request()` using `PROTOCOL_VERSION` instead of a
   literal. These are non-behavioral and must stay in sync with
   `internal/broker/broker.go`.

No byte-order, size, opcode or status mismatch was found. Verified with
`go test ./...` and the C11 syntax check on `src/libpxy.c`.

## Stage 4.2: `ConnectUDP` request fields and semantics

`ConnectUDP` (`4`) creates one new broker UDP association and returns its Unix
`SOCK_SEQPACKET` endpoint fd (`OK` + `SCM_RIGHTS`; reply details are in 4.3).
It reuses the protocol v1 envelope from 4.1 and does not add any request bytes.
The request is a creation operation only: it never updates an existing
association, never carries a hostname in the `ConnectUDP` message itself and
never fixes the association to a single peer permanently.

### Exact request layout (shim → broker, 264 bytes)

| Offset | Size | Field | `ConnectUDP` value / meaning |
| --- | --- | --- | --- |
| 0 | 1 | version | `1` (`PROTOCOL_VERSION`/`Version`). Any other value gets `Failed` with no fd. |
| 1 | 1 | opcode | `4` (`OP_CONNECT_UDP`/`ConnectUDP`). |
| 2 | 2 | port | Unsigned 16-bit network byte order (the two `sin_port` bytes copied directly). `0` is the sentinel for "no initial default destination". Non-zero is the initial default destination port. |
| 4 | 4 | IPv4 | 4 IPv4 address bytes in network byte order (the `sin_addr` bytes copied directly). For a default destination it is a literal IPv4 address, including `0.0.0.0` as an ordinary address (2.2), not a "none" marker. Canonically `0.0.0.0` when `port` is `0`. |
| 8 | 256 | unused / name | Zero-filled by the shim (`request()` zeroes the whole message). Reserved and ignored by the broker for `ConnectUDP`; it is not a hostname (the name area is used only by `Resolve`). A literal or simultaneous name cannot be supplied here. |

The full 264 bytes are always read; trailing unused/name bytes are zero in
canonical requests. The shim builds the request with the same `request()`
helper, so `sin_port`/`sin_addr` byte order and zero padding match 4.1.

### Semantics of zero vs non-zero fields

- **`port == 0` — no initial default destination.** This is the normal early
  activation request sent by covered `socket(AF_INET, SOCK_DGRAM, ...)` before
  returning the fd (Stage 3.4): `port = 0` and `IPv4 = 0.0.0.0`. The broker
  creates the socketpair, association id and broker endpoint and returns the fd
  with `defaultValid = false`. It performs **no** `destination()` validation,
  no proxy-configuration check, no `UDP ASSOCIATE`, and creates no relay or
  direct socket. Therefore zero-default `ConnectUDP` succeeds even when the
  configured proxy is unsupported for UDP or later `UDP ASSOCIATE` would fail;
  those errors surface at `connect()` or first proxied send as fixed in Stage 1
  and 2.2. Frames from the shim must then carry an explicit destination
  (`udpFlagDest`) because the broker has no fallback default.
- **`port != 0` — optional initial default destination.** The pair
  `(IPv4, port)` is validated synchronously during `ConnectUDP` through the
  normal `destination()` rules before returning `OK`:
  - unknown synthetic DNS addresses (when `ProxyDNS` is enabled and the address
    is in `RemoteSubnet` but unmapped) fail with `Failed`;
  - after `DNAT`/rewrite, the target port must be non-zero, otherwise `Failed`;
  - a proxied destination requires exactly one `socks5` proxy; the broker
    ensures a live relay and performs `UDP ASSOCIATE` before replying `OK`;
  - a direct destination needs routing validation only, with no proxy
    handshake or relay setup during creation;
  - any validation, configuration or retries/associate error returns `Failed`
    with no fd and closes/does not register the association.
  The shim does not use the non-zero form in the chosen early-activation flow
  (it sends `0/0` at `socket()`), but the form is part of the contract for an
  initial default if a later caller or compatibility path supplies one.

### Validation rules and invalid combinations

- `version != 1` or `opcode != 4`: `Failed`, no fd (handled by the common
  envelope before `newUDPAssociation`).
- `port == 0` and `IPv4 == 0.0.0.0`: valid, no initial default destination
  (early-activation form). No routing/proxy validation and no relay lifecycle.
- `port == 0` and `IPv4 != 0.0.0.0`: non-canonical/reserved combination. The
  current broker treats `port == 0` as the sole sentinel and ignores `IPv4`;
  the shim must always send zero IPv4 in this form and clients must not rely
  on the nonzero address having any effect. A future stricter broker may
  reject it as `Failed`, so it must not be used to mean "destination without
  port" (a zero port is never a valid UDP destination in this protocol).
- `port != 0` with any IPv4, including `0.0.0.0`: valid initial default
  destination, subject to the `destination()`/proxy validation above.
- `port != 0` but the rewritten/mapped destination port is `0`: invalid,
  `Failed`, no fd.
- `port != 0` proxied when the configuration is not exactly one `socks5`
  proxy (`http`, `socks4`, `raw`, multiple proxies): `Failed`, no fd. With
  `port == 0` the same configuration is valid because no proxying is attempted
  until send/connect.
- Unused/name bytes non-zero in a `ConnectUDP` request: currently ignored as
  reserved; canonical shim requests always zero-fill them, and they cannot
  encode a hostname for UDP. Any non-zero content must not change the request
  meaning.

### Can the application change the peer later?

Yes. The association is not bound to the initial default and the application is
not limited to one destination. `ConnectUDP` only creates the association (and
may seed one optional fallback); it is not called again when the peer changes.

- The shim owns the application-visible logical state (`connected`, committed
  default peer and connected filter, 2.2/2.3/2.7). A later `connect(IPv4)`
  validates the candidate through the Stage 4 control exchange on the existing
  association and commits the new peer atomically **without** a new
  `ConnectUDP`, new socketpair or new application fd (2.2). Under early
  activation the broker association has no default, so subsequent frames carry
  the destination explicitly.
- Every application → broker frame carries the 8-byte header
  `[flags, reserved, port BE, IPv4]`. When `flags & udpFlagDest != 0`, the
  broker uses the header's IPv4/port as that datagram's destination, overriding
  or replacing any association default. This is how `sendto`/`sendmsg` to an
  explicit destination works on both unconnected and connected sockets
  (temporary override, 2.7), and how repeated connects/disconnects can reuse
  the same association.
- Only a frame with `udpFlagDest` clear falls back to the association default;
  if the association has no default (`defaultValid == false`, the early
  activation case) such a frame has no destination and is discarded by the
  broker. After `connect(AF_UNSPEC)` the shim clears its peer/filter, and every
  subsequent send carries an explicit destination (2.3); the broker default is
  not mutated by disconnect and, if an initial default was seeded, is simply
  overridden by the flag on every new datagram.
- If a later protocol revision adds a broker default-update control exchange,
  it must preserve this rule: the shim always sets `udpFlagDest` whenever the
  datagram destination differs from any association fallback. `ConnectUDP`
  itself remains create-only and cannot modify an existing association.

## Stage 4.3: broker replies, statuses and `SCM_RIGHTS` handoff

Every reply is still the fixed 264-byte protocol v1 frame from 4.1 and has no
version byte. The first four bytes are an unsigned 32-bit status in network byte
order: `OK = 0`, `Direct = 1`, `Failed = 2`. The broker zero-fills the reply and
writes `Failed` (and, for `Connect`/`Reverse`, `OK`/`Direct`) into byte 3, which
is the low byte of the big-endian value because the value is in `0..2`;
`Resolve` writes a full big-endian `uint32` with `binary.BigEndian.PutUint32`.
The shim reads the field with `ntohl()` in `status()`. An unknown status value
is not a new reply kind: callers treat anything other than the expected `OK` or
`Direct` as failure.

### Reply meaning per opcode

| Opcode | Reply on `OK` | Reply on `Direct` | Reply on `Failed` | Descriptor via `SCM_RIGHTS` |
| --- | --- | --- | --- | --- |
| `Connect` (`1`) | status `0` + connected socket fd | status `1` + rewritten IPv4 at 4 and port at 8 | status `2`, zero fields | Present only on `OK` |
| `Resolve` (`2`) | status `0` + IPv4 at 4 | status `1` + zero IPv4 (caller uses libc) | status `2` + zero IPv4 | Never |
| `Reverse` (`3`) | status `0` + NUL-terminated name at 8 | status `1` + zero name bytes (caller uses libc) | status `2` + zero fields | Never |
| `ConnectUDP` (`4`) | status `0` + association endpoint fd | Not produced | status `2`, zero fields | Present only on `OK` |
| Unknown opcode | — | — | status `2`, zero fields | Never |

`ConnectUDP` carries no address or port back in the reply; the only successful
reply is `OK` plus the broker-created Unix `SOCK_SEQPACKET` endpoint, which the
shim uses as the application fd after early activation. Failure during
association creation, validation, proxy configuration or `UDP ASSOCIATE` gives
`Failed` with no descriptor and does not leave a registered association.

The broker creates the `os.File` passed to `WriteMsgUnix` only for a successful
proxied `Connect` (`target.(*net.TCPConn).File()`) or successful `ConnectUDP`
(the peer end of the association's socketpair). It sends exactly one descriptor
with `syscall.UnixRights(int(file.Fd()))` and closes its own copy after the
send. A direct `Connect` (`Direct` status with rewritten IPv4/port), resolver
replies and all failures use a plain `conn.Write(reply[:])` with no ancillary
data. If `WriteMsgUnix` fails for `ConnectUDP`, the broker closes the new
association's broker endpoint and its own copy of the application endpoint.
An independently received copy, if any, remains the receiver's responsibility
but cannot keep the broker association alive.

### Reply framing, partial reads and descriptor ownership

The broker sends the first part with `WriteMsgUnix(reply[:], ...)`. If that
call succeeds with `0 < n < 264`, it sends the remaining `reply[n:]` with a plain
`Write` (no descriptor on the remainder) and then returns. If the first write
reports zero bytes, either write fails, or the remainder is short, the
broker closes the UDP association. Any descriptor already delivered remains
the receiver's responsibility. The descriptor is
therefore attached to the first segment of a possibly split stream reply; the
shim does not assume one `recvmsg()` returns the whole reply.

The shim uses a fresh control connection per RPC and requires the complete
264-byte reply:

- It loops `recvmsg()` with `MSG_CMSG_CLOEXEC` and a control buffer of
  `CMSG_SPACE(sizeof(int) * 8)` until 264 reply bytes have arrived. A short
  read is accumulated; `EOF` before 264 bytes becomes `ECONNRESET` and any
  other receive error is returned. Any descriptor already received is closed
  before the RPC fails, so a partial reply never leaks an fd.
- `SCM_RIGHTS` is processed on every `recvmsg()` segment, not only the first.
  The first descriptor found across all valid cmsgs is kept; every subsequent
  descriptor in the same cmsg or later cmsgs is closed immediately with
  `close()`. A descriptor without a complete 264-byte reply is not accepted:
  on any later RPC error it is closed and the call fails.
- A valid `SCM_RIGHTS` cmsg is one with `cmsg_len >= CMSG_LEN(0)`; its descriptor
  count is `floor((cmsg_len - CMSG_LEN(0)) / sizeof(int))`. A cmsg shorter than
  the header/`CMSG_LEN(0)` contributes zero descriptors, and a trailing partial
  `int` in a malformed cmsg is ignored. Non-`SCM_RIGHTS` cmsgs are ignored.
  With the broker's normal one-fd reply the count is exactly one.
- An oversized ancillary payload (more descriptors than fit in the 8-`int`
  control buffer, or otherwise truncated ancillary data) sets `MSG_CTRUNC`;
  data truncation sets `MSG_TRUNC`. The shim still closes any extra descriptors
  it managed to extract, then treats either flag as `EPROTO`, aborts the RPC,
  closes the kept descriptor and fails the call. No descriptor is trusted from
  a truncated cmsg/reply.
- After all 264 bytes are received the shim forces `reply[263] = 0` for
  `Reverse` safety and sets `FD_CLOEXEC` on the kept descriptor (both via
  `MSG_CMSG_CLOEXEC` and an explicit `fcntl(F_SETFD, FD_CLOEXEC)`). Failure of
  that `fcntl()` closes the descriptor and fails the RPC.

Descriptor presence is checked by the operation layer, not by `rpc()` alone:

- On `Connect`, `OK` requires a descriptor. A missing descriptor (`received <
  0`) or any status other than `OK`/`Direct` fails the call with
  `ECONNREFUSED` (current mapping; final errno contract is Stage 5). If a
  descriptor is present on `Direct` or non-`OK`, the caller closes it before
  proceeding (`Direct` then calls libc `connect()` with the rewritten target,
  failing connects return the error). `Resolve` and `Reverse` always close any
  unexpected descriptor.
- The future `ConnectUDP` shim path has the same handoff rule: `OK` without a
  descriptor is a protocol/operation failure and must fail activation rather
  than leave a native or direct UDP socket in use; any descriptor on a
  `Failed` reply must be closed. This is a mandatory part of the contract even
  though the UDP socket hooks are not implemented yet.
- For non-fd operations an unexpected descriptor is harmless to the reply
  contents: the shim closes it and uses only the status/fields. For all
  operations, an extra descriptor is always closed by the shim, never passed to
  the application.

### Corrupted/partial messages, version mismatch and no direct fallback

- A reply shorter than 264 bytes, a connection closed before completion, a
  `recvmsg()` error, `MSG_CTRUNC`/`MSG_TRUNC` (`EPROTO`), or a malformed cmsg
  that yields no/too few descriptors for an fd-bearing `OK` reply fails the RPC
  or the operation check and closes any associated descriptor. The caller fails
  the covered operation; it never reinterprets the partial bytes as a valid
  reply. On the broker side an incomplete 264-byte request also produces no
  reply (`handle()` returns after `io.ReadFull` fails), which the shim observes
  as a control-connection EOF/error.
- The reply has no version byte. Version checking is one-way, on the request
  byte 0: if `req[0] != 1`, `handle()` immediately writes a zero-filled 264-byte
  reply with status `Failed` in byte 3 and no descriptor, without parsing the
  opcode or payload. `ConnectUDP` (`4`) sent to an older broker that does not
  know the opcode likewise reaches the default `Failed` reply with no fd.
  Because no version is echoed, the shim cannot distinguish version mismatch
  from another `Failed`; it treats `Failed` as an operation failure.
- On any covered UDP failure — broker unavailable/RPC error, `Failed` reply,
  missing expected descriptor, truncated/malformed reply or ancillary-data
  error — the shim must not fall back to the original native `AF_INET` UDP
  socket or to direct UDP networking. `Connect` `Direct` is a deliberate broker
  routing result (the shim uses the rewritten target, not a failure fallback),
  and DNS `Direct` deliberately delegates to libc per the resolver contract.
  For `ConnectUDP`, activation failure returns no application socket and closes
  any received endpoint fd; for an existing association, a control failure is
  reported by the covered call rather than silently bypassing the broker.

## Stage 4.4: UDP association frame header and directional field meaning

Frames crossing the per-association Unix `SOCK_SEQPACKET` socketpair share one
fixed 8-byte header followed immediately by the payload, which may be empty:

| Offset | Size | Field | Encoding |
| --- | --- | --- | --- |
| 0 | 1 | flags | Bit 0 (`udpFlagDest` / `UDP_FLAG_DEST = 1`) is the only defined bit. |
| 1 | 1 | reserved | Must be zero in both directions. |
| 2 | 2 | port | Unsigned 16-bit big-endian (`binary.BigEndian` / network byte order). |
| 4 | 4 | IPv4 | Four IPv4 address bytes in network byte order. |
| 8 | n | payload | Datagram payload; `n >= 0` (an empty payload is an 8-byte frame). |

The Go constants in `internal/broker/udp.go` and C constants in `src/libpxy.c`
are deliberately parallel:

| Meaning | Go | C | Value |
| --- | --- | --- | --- |
| Header size | `udpHeaderSize` | `UDP_FRAME_HEADER_SIZE` | `8` |
| Explicit-destination flag | `udpFlagDest` | `UDP_FLAG_DEST` | `1` |
| Read/allocation ceiling | `udpMaxDatagram` | `UDP_MAX_DATAGRAM` | `65536` |

The C side only declares the constants and contract comment; no UDP hook uses
them yet. The matching maximum frame read by the broker is
`udpHeaderSize + udpMaxDatagram = 65544` bytes. As fixed in Stage 3.2, `65536`
is a read/allocation ceiling rather than a promised payload maximum for every
route: direct IPv4 payloads are at most 65 507 bytes (frame 65 515), SOCKS5 IPv4
payloads at most 65 497 bytes, and SOCKS5 domain payloads at most `65500-N` for
a name of length `N` (1..255). Exact per-route enforcement remains Stage 4.5.

### Direction A: application → broker

- `flags == 0`: the header `port` and `IPv4` bytes are ignored and the broker
  uses the association's default destination (the initial default from
  `ConnectUDP` if one was seeded). If the association has no valid default
  (the normal early-activation case), the frame has no destination and the
  broker drops it.
- `flags == udpFlagDest` (`1`): the header `port` and `IPv4` are the explicit
  per-datagram destination. They override any association default for this
  frame and do not mutate the association. `port` must be non-zero; an explicit
  destination with `port == 0` is invalid and the broker drops the frame. Any
  IPv4 address, including `0.0.0.0`, is passed to the normal `destination()`
  routing/rewrite rules.
- `flags` with any bit other than bit 0 set (including `udpFlagDest` combined
  with unknown bits) is malformed and the broker drops the frame. `reserved`
  must be `0`; non-zero reserved is also malformed and dropped.
- Frames shorter than the 8-byte header are dropped. Payload begins at byte 8
  and may be empty.

`readApp()` in `internal/broker/udp.go` now enforces the reserved-byte,
unknown-flag and explicit-zero-port checks before routing. Previously it tested
only `buf[0] & udpFlagDest`, so non-zero reserved bytes and unknown flags were
silently accepted (unknown flags fell back to the default), and an explicit
destination with port 0 reached `destination()` and was logged as an error;
none of those changes the format or valid-frame behavior. Destination errors
such as port zero after rewrite are still logged asynchronously and the frame
is dropped.

### Direction B: broker → application

There is no destination flag in this direction: `flags` and `reserved` are
always `0`, and `port`/`IPv4` are always present and mean the datagram's
**source** address and port, never a destination or an association-default
fallback. For a SOCKS5 relay reply, they come from the SOCKS5 UDP response
header through `responseIP()` (a literal IPv4 is returned unchanged, a known
hostname maps to its stable synthetic IPv4, and a reply with an unknown
hostname or unmapped IPv6 is dropped; Stage 9.7); for a direct reply, they come from the peer
address of the direct UDP socket. A source port of `0` is passed through as
reported rather than rejected. `writeResponse()` fills the header and writes
one frame under `writeMu`, so concurrent relay/direct readers cannot interleave
frames. Payload starts at byte 8 and may be empty; a failed write closes the
association.

## Stage 4.5: frame validation, length and payload limits, zero ports and version handling

This section closes the remaining validation side of the frame and control
contract from Stage 4.4. It fixes the accepted header bit patterns, exact frame
length rules, per-route payload limits, zero-port cases, and handling of unknown
protocol versions and malformed control messages. No UDP shim hooks are added
here; `src/libpxy.c` and `internal/broker/udp.go` carry matching constants and
comments, and the broker send paths now enforce the documented payload limits.

### Allowed flags and reserved byte

- The only defined `flags` bit is bit 0 (`udpFlagDest` / `UDP_FLAG_DEST = 1`).
- **Application → broker:** accepted `flags` values are exactly `0` and
  `udpFlagDest` (`1`). Any other value, including `udpFlagDest` combined with
  unknown bits, makes the frame malformed. The broker drops the frame before
  routing; it does not reply, does not mutate the association default, and does
  not close the association. A malformed frame is a datagram-level loss, not a
  control failure.
- **Broker → application:** `flags` is always `0`; no flag has a defined
  meaning in this direction. A future shim parser must reject a frame with
  non-zero `flags` (or non-zero `reserved`) as malformed and must not expose its
  payload to the application (the app-visible error mapping is Stage 11.9).
- **Both directions:** `reserved` (byte 1) must be `0`. A non-zero reserved byte
  is malformed: the broker drops application → broker frames as above; the shim
  rejects broker → application frames. The receiver does not attempt to
  reinterpret reserved bits as future flags.
- A valid frame is never rejected for an address value alone: `0.0.0.0` is an
  ordinary IPv4 destination when `udpFlagDest` is set and the port is non-zero.

### Exact frame lengths

For a `SOCK_SEQPACKET` record of length `n` bytes, payload is `buf[8:n]` and has
length `n - 8`:

| Record length `n` | Meaning | Behavior |
| --- | --- | --- |
| `n < 8` | Truncated header | Dropped by the receiver; no partial header is interpreted. |
| `n == 8` | Valid empty payload (zero-length datagram) | Accepted and routed like any other datagram; frame still occupies one record. |
| `9 <= n <= 65515` | Valid frame with payload `1..65507` | Accepted; per-route payload limit still applies (below). |
| `65516 <= n <= 65544` | Header valid, payload `65508..65536` | Exceeds every valid route payload limit; rejected with `EMSGSIZE` on send / dropped asynchronously (no truncation). |
| `n > 65544` | Exceeds the receiver's documented read ceiling | Outside the contract; a plain `SOCK_SEQPACKET` read truncates to the buffer size (payload `65536`) and the route limit rejects it. Senders must not emit such frames. |

The receiver buffer must therefore be at least `8 + 65536 = 65544` bytes, which
covers the largest valid frame (`65515`) with 29 bytes of headroom. The broker's
`readApp()` uses `udpHeaderSize + udpMaxDatagram = 65544`; relay and direct
packet buffers use `udpMaxDatagram = 65536`; future shim receive paths use an
equivalent full-size buffer (or `MSG_TRUNC` detection) so a valid frame is never
silently shortened. `65536` remains a read/allocation ceiling, not a promised
payload maximum.

### Payload limits per route and `EMSGSIZE`

The IPv4 UDP wire datagram limit is `65507` bytes; the SOCKS5 UDP request header
consumes part of that budget (`RSV 2 + FRAG 1 + ATYP 1 + address + port 2`) and
the 8-byte IPC header does not:

| Route / address type | SOCKS5 header | Max application payload | Max IPC frame (`8 + payload`) |
| --- | --- | --- | --- |
| Direct IPv4 | `0` | `65507` | `65515` |
| SOCKS5 IPv4 | `10` (`4+4+2`) | `65497` (`65507-10`) | `65505` |
| SOCKS5 domain, `nameLen = N` (`1..255`) | `7+N` (`4+1+N+2`) | `65500-N` (`65499` down to `65245`) | `65508-N` (`65507` down to `65253`) |

- `udp.go` defines `udpMaxPayload = 65507`; `src/libpxy.c` defines
  `UDP_MAX_PAYLOAD = 65507` and `UDP_MAX_FRAME = 65515`.
- The shim rejects payloads above `65507` (frame above `65515`) before writing
  to the socketpair; the covered send call fails with `EMSGSIZE`. Enough
  socketpair queuing is handled separately: even a valid `65515`-byte frame is
  well below the default `SOCK_SEQPACKET` buffer, but local queue exhaustion can
  still produce `EAGAIN` or `EMSGSIZE` (Stage 3.1/3.3).
- The broker applies the exact route limit after `destination()` maps a
  synthetic address or hostname: `sendDirect()` rejects payloads above `65507`,
  and `sendProxied()` rejects `payload + headerLen > 65507` (so `65497` for
  IPv4 and `65500-N` for a domain). A domain name longer than `255` bytes (or
  empty) is rejected before encoding the one-byte length field instead of
  wrapping. `sendProxied()` checks the limit before creating or using the relay.
- Oversized proxied sends return `syscall.EMSGSIZE`; in the current asynchronous
  `readApp()` loop the error is logged and the datagram is dropped (no
  truncation, no synchronous error until the Stage 5 error mechanism). This is
  the defined "oversized on send" behavior even when only the broker can detect
  the domain-length case.
- The reply direction follows the same wire limit: a relay reply after its
  SOCKS5 header (normally IPv4, 10 bytes) carries at most `65497` payload bytes;
  a direct reply carries at most `65507`; both fit in a `65515`-byte IPC frame.

### Zero-port behavior

- **Explicit destination (`udpFlagDest`) with `port == 0`:** invalid. The broker
  drops the frame in `readApp()` before routing (`port` is parsed only when the
  flag is set). It is not passed to `destination()` and not logged as a routing
  error.
- **Association default (`flags == 0`):** the header port/IPv4 are ignored and
  the broker uses the association default. `ConnectUDP` with `port == 0` means
  *no default destination* (Stage 4.2), not a valid default with port zero: a
  `flags == 0` frame on such an association is dropped (no destination). Since
  there is no valid default port zero, a destination port that becomes zero
  after `DNAT`/rewrite is rejected (`ConnectUDP` fails during creation; later
  per-frame routing is logged and dropped). A zero port is never a valid UDP
  destination in this protocol.
- **Response source port (`broker → application`) with `port == 0`:** accepted
  and passed through unchanged in the frame header as reported by the relay or
  direct peer; it is not treated as malformed or as a default fallback.

### Unknown protocol version and malformed control messages

- **Request version:** byte 0 must be `1` (`PROTOCOL_VERSION` / `Version`). If
  `req[0] != 1`, the broker immediately writes a zero-filled 264-byte reply with
  status `Failed` (`2`) in byte 3 and no descriptor, without parsing the opcode
  or payload. An unknown opcode (including `ConnectUDP = 4` sent to an older
  broker) also produces `Failed` with no fd.
- **No reply version field:** the 264-byte reply layout has no version byte, so
  the shim cannot distinguish a version mismatch, an unknown opcode or another
  `Failed`; all become an operation failure (`ConnectUDP` without expected fd is
  a failure, never a direct UDP fallback). If the protocol version is ever
  incremented, `Version`/`PROTOCOL_VERSION`, request byte 0 handling and the
  shim/reply compatibility contract must change together; a broker must reject
  unknown versions rather than guess their layout. Compatibility with an old
  installed `libpxy.so.4` is detailed in Stage 4.7.
- **Malformed/partial control messages:** a request shorter than 264 bytes
  (connection EOF before completion) yields no reply from the broker and the
  shim observes EOF/`ECONNRESET` (`rpc()` maps short reply/EOF to a failed RPC).
  A reply with `MSG_CTRUNC`/`MSG_TRUNC`, a malformed `SCM_RIGHTS` cmsg, a
  missing descriptor on a `ConnectUDP` `OK` reply, or any truncated reply fails
  the RPC/operation and closes any received descriptor; extra descriptors are
  closed. The shim never reinterprets partial bytes as a valid reply and never
  falls back to a native/direct UDP socket on failure (see Stage 4.3/5).

Verification: `go test ./...` and the C11 syntax check on `src/libpxy.c`
(`cc -std=c11 -Wall -Wextra -Werror -pthread -fPIC -fsyntax-only src/libpxy.c`).

## Stage 4.6: error-signaling contract for datagram sends

**Decision: documented asynchronous datagram model, with no per-send
acknowledgment and no error frame in protocol v1.** A successful write to the
Unix `SOCK_SEQPACKET` socketpair only means that the frame was queued to the
broker; it does not confirm routing, `UDP ASSOCIATE`, relay acceptance or
network delivery. UDP itself is lossy even after a successful network-socket
send. Requiring an error reply per send would add a second frame direction,
timeouts and request correlation without creating a delivery guarantee.

Synchronous validation stays in the existing protocol v1 control RPC replies:

- `socket()` performs `ConnectUDP` and fails closed with no socket/fd on
  broker/RPC failure (`SCM_RIGHTS` missing or malformed, `Failed` status,
  truncated reply). This is the synchronous broker-reachability check.
- `connect(IPv4)` validates/commits the candidate through the Stage 4 control
  exchange on the existing association, including a proxied candidate's
  configuration and initial relay `UDP ASSOCIATE`, and receives the synchronous
  reply before returning. Invalid arguments and pxy-layer failures are visible
  at that call; the remote peer's reachability is still "lucky connect".
- After those calls, per-datagram errors are asynchronous: unknown/default
  routing errors, relay failure, oversized payloads detected only by the broker
  (`EMSGSIZE` for a proxied domain), local queue `EAGAIN`/`EMSGSIZE`, broker
  shutdown/EOF and network loss may be logged and the datagram dropped. The shim
  does not wait for or expect a broker reply per send, and never falls back to a
  native/direct socket after a broker error. Stage 5.2 must align its error
  matrix and errno mapping with this asynchronous model (including
  `getsockopt(SO_ERROR)` semantics: a future asynchronous association error may
  set pending `SO_ERROR`, but per-send delivery is not promised).

### Data frame unchanged in v1

The only frame emitted in v1 remains the Stage 4.4/4.5 data frame:

```text
[flags:1, reserved:1, port:2 big-endian, IPv4:4] + payload
```

- Application → broker: `flags` is `0` (association default) or
  `udpFlagDest` (`1`, explicit destination with non-zero port). `reserved` is
  `0`; any other flag is malformed and dropped.
- Broker → application: `flags = 0`, `reserved = 0`, `port`/`IPv4` are the
  datagram **source** address/port (relay-reported or direct peer), and the
  payload is application data. **Every broker → application frame in v1 is
  data/source, never an error message.** An empty payload is a valid empty
  datagram (8-byte frame). Unknown flags or non-zero reserved are malformed and
  rejected by the shim; they must not be delivered as payload.
- There is no request-id field in the 8-byte header and no separate ack frame.
  `SOCK_SEQPACKET` preserves record boundaries and FIFO order on the single
  association endpoint shared by the socket object and its descriptors, so
  concurrent threads' writes are whole, non-interleaved frames; the broker's
  relay/direct readers serialize reply frames with `writeMu`. An application
  thread correlates only its own request/response data if it chooses to, and the
  shim does not need to correlate broker acks to sends because none are awaited.

### Reserved future error frame (not used in v1)

Bit 1, `udpFlagError = 2` in `internal/broker/udp.go` and
`UDP_FLAG_ERROR = 2` in `src/libpxy.c`, is reserved for an optional future
broker → application error frame. It is not emitted or accepted in protocol v1:
both broker and shim must be changed together before it becomes valid, because
v1 accepts only `flags` `0`/`1` application → broker and `flags` `0`
broker → application.

Reserved layout for that future frame:

| Field | Value |
| --- | --- |
| `flags` | `0x02` (`udpFlagError` / `UDP_FLAG_ERROR`), separate from data frames. |
| `reserved` | `0`. |
| `port` | Big-endian 16-bit destination port of the datagram that failed, or `0` with zero `IPv4` for an association-level error. |
| `IPv4` | Destination IPv4 of the failed datagram, or `0.0.0.0` with `port == 0` for an association-level error. |
| payload | Exactly 4 bytes: unsigned 32-bit big-endian positive POSIX `errno` (e.g. `EMSGSIZE`, `ENETUNREACH`, `ECONNREFUSED`). No application data. |

The shim would parse a frame with `flags == 0x02` as an error event (never
returning it as user payload), record/clear it according to the Stage 5
`SO_ERROR`/diagnostic contract, and wake waiters as chosen there; broker logs
remain the place for human-readable diagnostics. This format is reserved now so
a later implementation does not collide with data frames.

**Why no multithreaded request-id correlation is needed in the chosen async
model:** sends are one-way, fire-and-forget records on the association endpoint.
Multiple threads and duplicated descriptors write complete `SOCK_SEQPACKET`
frames (kernel-atomic records, no byte interleaving) and the broker processes
them in FIFO order under the association's single `readApp()` goroutine; no
thread waits for a per-send reply, so there is nothing to match by request id.
A future error frame is an asynchronous socket-level event like a datagram loss
notification, not a reply to a specific caller: its
destination/source header (or zero/zero for association-level errors) identifies
what failed, and any single pending `SO_ERROR`-style state is per socket object,
not per thread. If a true synchronous per-send ack were ever introduced instead,
it would need a new frame kind with `flags = 0x02`, a request id and explicit
multithread/correlation rules; that is outside v1.

The C and Go constants/comments were updated identically (no behavior change:
`readApp()` still accepts only `0` and `udpFlagDest`, and no shim UDP parser
exists yet). Verification: `go test ./...` and the C11 syntax check on
`src/libpxy.c` (`cc -std=c11 -Wall -Wextra -Werror -pthread -fPIC -fsyntax-only
src/libpxy.c`).

## Stage 4.7: compatibility with installed `libpxy.so.4` and older brokers

**Decision: `ConnectUDP` is additive within protocol v1, so no version bump is
needed now.** The protocol version remains `1`, `MessageSize` remains `264`, and
the existing `Connect` (`1`), `Resolve` (`2`) and `Reverse` (`3`) request/reply
layouts, status values and `SCM_RIGHTS` rules are unchanged. `ConnectUDP` (`4`)
only extends the opcode space, and the 8-byte association frame header exists
only on the socketpair returned by `ConnectUDP`, so an older shim never sees it.
The shared-library name `libpxy.so.4` is the ABI soname, not the wire-protocol
version; the wire contract version is `Version`/`PROTOCOL_VERSION = 1`.

### Compatibility matrix

| Pairing | Wire behavior | Result |
| --- | --- | --- |
| New broker + old installed `libpxy.so.4` | Old shim sends only version `1` `Connect`/`Resolve`/`Reverse` (`1..3`), all 264 bytes. New broker handles those cases exactly as before: same replies, same statuses, same `SCM_RIGHTS` only on proxied `Connect` `OK`. | Fully compatible for existing TCP/DNS/control behavior. The old shim never sends `ConnectUDP`, so UDP interception remains whatever the old library provided (none before UDP hooks). |
| New shim + old broker | New shim uses the same v1 envelope for ordinary operations. For UDP it sends `ConnectUDP` (opcode `4`). An old v1 broker accepts version `1`, reaches its unknown-opcode path and returns the zero-filled 264-byte reply with status `Failed` (`2`) in byte 3 and no descriptor. | Ordinary operations remain compatible. `ConnectUDP` activation fails explicitly on the shim side; no direct/native UDP fallback. UDP requires updating the broker, not silently degrading. |
| New shim + new broker | Both use v1, including `ConnectUDP` and the Stage 4.4–4.6 frame contract. | Full Stage 4 contract. |

### Old installed `libpxy.so.4` with a new broker

The old shim's `request()` writes version `1`, its existing opcodes and the
same network-byte-order fields. The new broker's version check
(`req[0] == Version`) and `Connect`/`Resolve`/`Reverse` branches were not
changed by the UDP work. Reply layout, status byte ordering, descriptor handoff
(`WriteMsgUnix` + `SCM_RIGHTS` for proxied `Connect` `OK` only) and error
handling are unchanged, and `ConnectUDP` state is never touched by those calls.
Therefore an already installed old shim continues to work against a new broker
without reinstall or version negotiation.

### New shim with an old broker: explicit detection and failure

An older broker from the v1 baseline knows only opcodes `1..3`. It has no
`ConnectUDP` branch; after the version check it leaves the default `Failed`
status in byte 3, sends no descriptor, and closes the control connection. The
new shim observes a complete 264-byte `Failed` reply with no fd.

- `socket(AF_INET, SOCK_DGRAM, ...)` activation fails closed: it returns `-1`
  (no application socket/fd is left using a native UDP socket).
- `connect(IPv4)` activation/validation fails at that call (`-1`) and does not
  silently replace or bypass the association.
- The existing errno mapping applies: a `Failed` status or an `OK` reply missing
  its required fd is `ECONNREFUSED`; a malformed/truncated reply or
  `MSG_TRUNC`/`MSG_CTRUNC` ancillary-data error is `EPROTO`; a control EOF is
  currently `ECONNRESET` (final errno matrix is Stage 5). Any unexpected fd on a
  non-`OK` reply is closed.
- There is **no** fallback to the original native/direct UDP socket, no second
  probe with a different opcode, and no reinterpretation of `Failed` as success.

Because the v1 reply has no version or reason field, the shim cannot know
whether `Failed` came from an unknown opcode, a version mismatch or a genuine
broker-side failure; it only knows the `ConnectUDP` operation failed. That
ambiguity is why the error is surfaced at the covered call with no silent
fallback. An old broker cannot emit new diagnostics; a new broker provides them
(see below). Any future human-readable shim diagnostic must describe the
failure as a failed `ConnectUDP`/broker reply, not invent a more specific cause.

### Explicit broker diagnostics and unchanged behavior

New broker handling detects both mismatch causes before interpreting payload:

- **Unknown request version:** `req[0] != Version` is checked first, before the
  opcode or fields. The broker writes the zero-filled `Failed` reply (byte 3)
  with no fd and does not parse the rest.
- **Unknown opcode:** a version-`1` request whose opcode is not `1..4` falls
  through to `Failed` (now via an explicit `default` branch instead of an
  implicit zero-valued status) with no fd.

Behavior on the wire is unchanged (`Failed` + no fd in both cases). For
diagnostics, `handle()` now logs these two cases through `s.log()` in normal
(non-`quiet`) mode: `unsupported protocol version N (want 1)` and
`unknown opcode N`. `quiet` still suppresses broker warnings, and an old
installed broker without these log lines remains valid. Normal old-shim
requests produce no new warning. The C shim comment records the same
compatibility rule; no UDP hook behavior is added here.

### Future incompatible changes and compatibility window

Additive changes remain safe only when old shims never use them:
new opcodes, or frame flags/fields used exclusively between a new shim and a
new broker after a successful `ConnectUDP`, do not affect an old shim talking to
a new broker. However, the following require an explicit protocol change rather
than silent reuse:

- changing the layout, byte order, status meanings or `SCM_RIGHTS` rules of
  existing `Connect`/`Resolve`/`Reverse` requests/replies;
- changing the fixed request/reply envelope size (`MessageSize` != `264`);
- changing how unknown versions/opcodes are answered, or making `ConnectUDP`
  mandatory for old operations;
- changing the meaning of an existing opcode or a broker-to-shim frame in a way
  an old peer could receive without negotiating it.

For such a change, bump `Version`/`PROTOCOL_VERSION` (and `MessageSize` together
if the envelope size changes), or add explicit capability detection. Detection
rules today are one-way on request byte 0:

- A new broker rejects any unrecognized request version at `req[0] != Version`
  before parsing the opcode/payload, returning `Failed` with no fd and logging
  the unsupported version unless `quiet`. It must not guess the layout of an
  unknown version.
- An old v1 broker receiving a future version `N != 1` takes the same
  `req[0] != 1` path and returns `Failed` with no fd; a new shim must treat that
  as an explicit operation failure, not fallback. If only `MessageSize` were
  changed without a version bump, an old broker would parse a 264-byte prefix
  or time out and the shim would observe a short/EOF reply; that is not clean
  negotiation, so size changes must accompany a version bump.
- `ConnectUDP` with zero port/IP is itself an additive capability probe: a v1
  broker with UDP support succeeds with `OK` + fd even before proxy validation
  (Stage 4.2), while an old broker returns `Failed` + no fd. Capability
  detection added later must still treat `Failed` as failure and must not
  redefine it as an alternative success.

The compatibility window is therefore explicit and testable:

- The current broker accepts request version `1` and opcodes `1..4`; version-`1`
  old shims remain compatible with `Connect`/`Resolve`/`Reverse` for as long as
  protocol v1 is accepted, and old brokers remain compatible with new shims for
  those same operations.
- New-shim UDP against an old broker intentionally fails closed until the
  broker is updated; it never degrades to direct UDP.
- When `Version` is eventually incremented, the release making the bump must
  either make the new broker accept and dispatch the supported old request
  versions (in addition to the new version) for a documented window, or
  explicitly declare the old shim unsupported. Because the reply carries no
  version byte, the shim cannot negotiate from the reply; any multi-version
  support or new reply field must be part of the bumped protocol contract.

Verification: `go test ./...` and the C11 syntax check on `src/libpxy.c`
(`cc -std=c11 -Wall -Wextra -Werror -pthread -fPIC -fsyntax-only src/libpxy.c`).

## Stage 5.1: error discovery points

This section inventories **where** UDP errors are discovered; choosing the
final errno mapping, acknowledgment model and `SO_ERROR` behavior is Stage
5.2–5.6. The current Go broker/chain code is the source for the broker-side
rows; the C shim has only the protocol constants and comments so far (no UDP
hooks), so shim-side rows describe the fixed Stage 3/4/10–11 contract.

The controlling boundary is write success on the Unix `SOCK_SEQPACKET`
socketpair. Before and at that boundary a covered call can fail synchronously
(config/launcher, `ConnectUDP`, validation/`UDP ASSOCIATE`, local frame write).
After a successful frame write there is no v1 per-send reply or error frame
(Stage 4.6): broker routing, relay/direct send and delivery failures are
asynchronous datagram losses with diagnostics only. There is never a silent
direct fallback.

### Before association creation

| Point | Errors detected | Visibility / notes |
| --- | --- | --- |
| Launcher configuration load (`config.Load`/`Parse`), before broker startup and child exec | Missing explicit `PXY_CONF_FILE`/`--file` path; read/YAML/schema errors (including nulls, unknown fields, >1 MiB, trailing docs); no proxies; invalid `proxies[i].type` (`http`/`socks4`/`socks5`/`raw` only), invalid `host` (neither IPv4 nor hostname), port outside 1–65535, invalid credentials; invalid `chain.mode`, negative `chain.length`, `chain.length` > proxy count (zero means all configured proxies); invalid timeouts (≤0 or >1h); invalid `dns.remote_subnet`; invalid `localnet`/`localname`/`dnat`; invalid `PXY_SOCKS5_PORT`/`PXY_SOCKS5_HOST`. | Fatal launcher error before the broker is started or the application is exec'd. |
| UDP configuration compatibility (single SOCKS5 proxy) | `http`, `socks4`, `raw`, or multiple proxies are accepted by generic config validation; the UDP-only requirement is **not** rejected here. | Detected only when a proxied destination is validated/sent: non-zero-default `ConnectUDP`, synchronous `connect(IPv4)` validation, or broker-side first proxied datagram (current `ensureRelay` alone). |
| Launcher broker startup / `PXY_SOCKET` | Broker child fails to start or never reports ready (`broker failed to start` / timeout); listener decode/setup errors. In the shim, `PXY_SOCKET` missing or path too long for `sun_path` makes `rpc()` return `ECONNREFUSED`; Unix control `socket()`/`fcntl()`/`connect()` errors keep their system errno (for example missing socket `ENOENT`, refused `ECONNREFUSED`). | Launcher failure is synchronous before exec. Shim RPC failure is synchronous in the covered `socket()`/validation call that performs the RPC; no native UDP fd is returned or used. |
| Shim local `socket(AF_INET, SOCK_DGRAM, ...)` before activation | Native socket creation fails (`EMFILE`, `ENFILE`, `ENOMEM`, `EAFNOSUPPORT`, `EPROTONOSUPPORT`, ...); later fd-swap/flag restoration failure rolls back by closing native/received fds. | Returned synchronously by covered `socket()` with no socket installed (Stage 3.4). |
| `ConnectUDP` request validity | Fixed 264-byte envelope: short request/EOF gives no reply (shim sees EOF/`ECONNRESET`); `version != 1` or unknown opcode gives status `Failed` with no fd and a broker log unless `quiet`. `ConnectUDP` has no hostname/length field; `port == 0` with non-zero IPv4 is ignored by contract (non-canonical, not an error). | Rejected by broker `handle()` before `newUDPAssociation`; shim treats any non-`OK` as failed activation, never direct fallback. |

### During activation / `ConnectUDP` and initial `UDP ASSOCIATE`

Zero-default early activation (`ConnectUDP` with `port = 0`, `IPv4 = 0`) can
fail only on control RPC/association-setup errors; it performs no routing,
proxy-configuration or `UDP ASSOCIATE` check (Stage 4.2). The validation and
relay rows below are synchronous at `ConnectUDP` only for the optional non-zero
initial default; in the chosen early-activation flow they move to synchronous
`connect(IPv4)` validation or to the broker's first proxied datagram.

| Point | Errors detected | Visibility / notes |
| --- | --- | --- |
| Control RPC and reply handoff (`rpc()`, broker `handle()`) | Broker socket connect refusal/missing socket; request write/read failure, EOF before reply (`ECONNRESET`); truncated reply, `MSG_TRUNC`/`MSG_CTRUNC` (`EPROTO`); malformed cmsg or missing `OK` descriptor (`ECONNREFUSED` currently); extra descriptors closed. Broker request-read deadline (5 s) or request-context timeout; broker shutdown cancels/closes the control connection. | RPC failure fails the covered activation/validation call synchronously. Broker processing errors normally return status `Failed` with no fd (logged unless `quiet`); if the reply cannot be written the shim sees RPC EOF/timeout instead. |
| Association setup in `newUDPAssociation()` / `handle()` | `syscall.Socketpair(AF_UNIX, SOCK_SEQPACKET)` failure; abstract socket name `bind()` failure; `os.NewFile`/`net.FileConn`/`*net.UnixConn` type failure; `WriteMsgUnix` reply failure closes the newly created association; server shutdown while handling. | Setup errors return `Failed` with no fd and clean up both endpoints. A reply write error instead closes the registered association and the sender's file; see Stage 7.1 for ownership of any independently received copy. |
| Default-destination validation (non-zero `ConnectUDP` port) | `Server.destination()` failure: unknown synthetic DNS address when `ProxyDNS` is enabled and address is in `RemoteSubnet`; rewritten target port equals 0; proxied destination with anything other than exactly one `socks5` proxy. | Checked before/around association creation; result is `Failed` with no fd and no registered association. Direct destinations need routing validation only, no proxy handshake. |
| Initial relay setup (`ensureRelay()` for a proxied non-zero default) | `net.ListenUDP("udp4", ...)` failure; unsupported proxy configuration re-check; `chain.UDPAssociate()` failure (below). | Failure cleans up the new association/relay socket, returns `Failed` with no fd. Once `relay` and `relayUDP` exist, `readRelay` starts and the relay is stored on the association. |

`chain.UDPAssociate()` performs the SOCKS5 TCP control connection and
`UDP ASSOCIATE` handshake. All of the following are detected synchronously by
this call and therefore become a `Failed` `ConnectUDP` reply (non-zero initial
default) or a logged/dropped first proxied send in the early-activation path:

- Proxy configuration is not exactly one `socks5` proxy.
- TCP dial to `proxy.host:proxy.port` fails: refused/unreachable, no route,
  `ConnectTimeout`, canceled request context, or server shutdown (dial context).
- Socket deadline setup fails (`SetDeadline`); all handshake reads/writes then
  run under `ReadTimeout` and are also interrupted when the context is canceled
  (`AfterFunc` closes the control connection).
- SOCKS5 method negotiation errors: write/read EOF or timeout, wrong version,
  rejected/unsupported method, unexpected username/password method when no
  credentials are configured, authentication reply version/status failure,
  write failure, truncated reply.
- `UDP ASSOCIATE` request write failure; reply read EOF/timeout/short read;
  reply `VER != 5`, non-zero `REP` (denied), non-zero `RSV`
  (`SOCKS5 UDP ASSOCIATE denied`).
- Bad relay address response: invalid `ATYP`, truncated IPv4/IPv6/domain
  address or port, empty/`0.0.0.0`/`::` address (substituted with the IPv4
  address of the connected proxy, including a resolved hostname), relay port
  `0`, or a relay host that is not IPv4 (hostname or IPv6 is rejected
  explicitly; no DNS lookup is performed).
- Clearing the temporary deadline fails; on any failure the control TCP
  connection is closed and the temporary context hook is stopped. On success
  the TCP control connection stays open and is returned with `UDPRelay`.

### First proxied datagram / direct routing and frame write

After zero-default `socket()` activation the association already exists, so
these errors occur after association creation. They are synchronous only if a
shim-side check or the Stage 2.2 `connect(IPv4)` validation RPC catches them;
in the broker's asynchronous `readApp()` path they are logged (`Server.log`,
suppressed by `quiet`) and the datagram is dropped.

| Point | Errors detected | Visibility / notes |
| --- | --- | --- |
| Shim payload/frame size before write | Application payload > 65 507 bytes (IPC frame > 65 515) is rejected before writing the socketpair. | Synchronous `EMSGSIZE` from the covered send call (Stage 4.5/11.1). Per-route SOCKS5 limits (65 497 for IPv4, `65500-N` for domain length `N`) depend on broker destination mapping. |
| Local socketpair frame write | `EMSGSIZE` (record exceeds local `SOCK_SEQPACKET` buffer), `EAGAIN`/`EWOULDBLOCK` (nonblocking/send-buffer full), `EPIPE`/`ECONNRESET` (broker endpoint closed/association dead), `ENOBUFS`/`ENOMEM`; other write errno. | Returned synchronously by the covered send call (`MSG_NOSIGNAL` prevents `SIGPIPE`). Success means only that the complete frame was queued, not that the broker routed or sent it. |
| Application → broker frame validation in `readApp()` | Record shorter than 8 bytes; non-zero reserved byte; unknown flag bits; explicit `udpFlagDest` with port `0`; `flags == 0` when the association has no valid default. | Dropped silently (no broker log, no reply, association stays open); caller already saw local write success. |
| Destination/routing in `readApp()` | `destination()` error (unknown synthetic DNS address), or target port becomes `0` after rewrite. | Logged unless `quiet`, frame dropped. No synchronous errno to the application. |
| Direct route (`sendDirect()`) | Direct host is not IPv4; payload > 65 507 (`EMSGSIZE`); lazy `net.ListenUDP("udp4", ...)` failure on first direct datagram; `WriteToUDP` error (`ENETUNREACH`, `EHOSTUNREACH`, `EACCES`, `EMSGSIZE`, ...). | Logged unless `quiet`, datagram dropped. Direct socket is created only on the first direct datagram after socket activation; a failed creation leaves `directUDP == nil` and retries on a later direct datagram. |
| Proxied encode and relay setup (`sendProxied()`) | Empty hostname or length > 255; payload + SOCKS5 header > 65 507 (`EMSGSIZE`); `ensureRelay()` after socket creation fails with unsupported proxy config, relay `ListenUDP` failure, or any `chain.UDPAssociate()` error listed above; final `WriteToUDP` to the relay fails. | Logged unless `quiet`, datagram dropped. If `ensureRelay` fails, `relay` stays nil and a later proxied datagram retries; if a relay already exists it is reused without re-probing, even if its control/relay is dead. |

In the Stage 2.2 synchronous `connect(IPv4)` validation flow, destination,
unsupported-configuration and initial `ensureRelay`/`UDP ASSOCIATE` failures
for the candidate are instead observed synchronously at `connect()` (with the
old peer/relay left unchanged and no direct fallback). The current scaffold has
no separate connect-update RPC; its broker-side `readApp()` path is the
asynchronous behavior above.

### After asynchronous send

Once the socketpair write returns success, there is no v1 acknowledgment or
error frame (Stage 4.6 reserves `udpFlagError = 2` for a future format only).
The following are discoverable only asynchronously, normally as broker stderr
diagnostics unless `quiet`, or not at all:

| Error source | Discovery / current behavior |
| --- | --- |
| SOCKS5 relay acceptance/delivery | The broker's `WriteToUDP` success only queues a datagram to the relay. Relay drops, proxy-side routing/filtering failures, timeouts, ICMP errors and remote/application loss are not reported back to broker or shim (UDP is lossy). No delivery confirmation is promised. |
| SOCKS5 relay local send errors | `sendProxied()` returns `WriteToUDP` errno; `readApp()` logs it and drops the datagram. No error frame or synchronous errno reaches the sender. |
| Direct UDP send errors | `sendDirect()` returns encode/size/socket/`WriteToUDP` errno; `readApp()` logs and drops. Later datagrams continue to use the same direct socket unless association closes. |
| `readApp()` loop errors | `a.app.Read` error/EOF ends `readApp()`; deferred `a.close()` cancels the association context, closes relay control/UDP and direct UDP, removes the association, and causes application-side EOF/`EPIPE` on subsequent I/O. Malformed frames and silent validation drops do not close the association. No error is logged for a plain read-loop exit. |
| Relay response loop (`readRelay()`) | `ReadFromUDP` error currently returns silently (no log, no close), so replies simply stop while the stored relay remains non-nil. Malformed SOCKS5 reply (`parseSOCKS5UDP` fails) is dropped silently. A relay reply source that `responseIP()` cannot map to IPv4 (unknown hostname or IPv6) is also dropped silently as a datagram-level loss instead of being reported as `0.0.0.0`; the association stays open (Stage 9.7). |
| Direct response loop (`readDirect()`) | `ReadFromUDP` error returns silently; non-IPv4 source is dropped; otherwise response is framed to the app. |
| Response delivery to application | `writeResponse()` `a.app.Write` failure closes the association. The application sees socketpair EOF/HUP (read) or `EPIPE`/`ECONNRESET` (later write), not an errno for the original send. Frames rejected by the shim parser are Stage 11.9 scope. |
| Relay TCP control failure | A per-relay control watcher (Stage 6.7) reads the TCP control connection; unexpected EOF/error tears down the whole association (app endpoint, relay UDP/control and direct UDP), so later I/O observes association closure. Stage 6.8 makes this fatal: no automatic re-associate/recreate, zero retries; no direct fallback. |
| Final errno/`SO_ERROR` | Currently logs only and datagram loss; any future `SO_ERROR`/error-frame behavior is Stage 5.2/5.5, per-socket-object and not per-send, and never a direct fallback. |

### Broker down / association death

| Situation | Detection and behavior |
| --- | --- |
| Broker unavailable at covered `socket()` activation | `ConnectUDP` RPC fails synchronously; `socket()` returns `-1`, no fd/association, no native UDP fallback (missing/too-long `PXY_SOCKET` currently yields `ECONNREFUSED`). |
| Broker process dies or `Serve()` shuts down after `socket()` succeeded | `Serve()` closes active associations (`closeUDPAssociations`), closing the broker-side endpoint, relay control/UDP and direct sockets; process death closes the kernel socketpair peer. The application endpoint becomes readable with EOF/HUP (`recv` returns 0); later sends get `EPIPE`/`ECONNRESET` with `MSG_NOSIGNAL`. No automatic association recreation (Stage 6.8: fatal, zero retries). |
| Broker unavailable at a later control RPC | A covered `connect(IPv4)` validation RPC fails synchronously at that call and leaves the previous peer/association unchanged. Local-only `bind()` and `connect(AF_UNSPEC)` do not need the broker and still succeed (2.3/2.4); the failure then surfaces on the next proxied `connect()`/send. |
| Last application endpoint closed | Broker `readApp()` sees EOF and calls `close()` (`closeOnce`), cancels context, closes relay control/relayUDP/directUDP, and removes the association. Application `close()` returns 0; broker teardown is asynchronous and not reported as a data error. |
| `ConnectUDP` reply `WriteMsgUnix` failure | Broker closes the just-created association (`handle()`), so no registered association or leaked relay remains; shim treats the RPC as failed with no direct fallback. |
| Association partial failure / relay or direct loop exit | No fallback to a fresh native socket or alternate route; the association remains until `close()`/broker shutdown. There is no recovery (Stage 6.8); cleanup of loop exits is Stage 7 scope. |

## Stage 5.2: datagram acknowledgment model decision

**Decision: the documented asynchronous datagram model is chosen. Protocol v1
has no per-send broker acknowledgment and no broker-to-application error frame
for datagram sends.** This formally confirms and carries forward the Stage 4.6
contract; it does not change the protocol, frame format or code.

A successful send from the application means that the complete frame was
accepted locally and queued toward the broker on the association's Unix
`SOCK_SEQPACKET` endpoint. It does **not** confirm broker-side routing,
configuration support, relay setup or `UDP ASSOCIATE`, relay acceptance, network
transmission or delivery to the remote peer. Per Stage 4.6 and Stage 5.1, the
only synchronous broker-to-shim replies remain the protocol v1 control RPC
replies (`ConnectUDP` and the Stage 4 validation exchange); every v1
broker-to-application frame is data/source, never an ack.

### Rationale

- **UDP does not guarantee delivery even after a successful network-socket
  write.** A successful `sendto`/`sendmsg` on a UDP socket only queues the
  datagram to the local network stack; it can still be dropped by the host, the
  network, the SOCKS5 relay or the remote peer, and ICMP/remote errors are
  asynchronous. An acknowledgment from the broker after its own send would
  still not guarantee delivery: it would prove only that the broker processed
  the frame up to local relay/direct send, not that the datagram reached the
  destination.
- **An ack would add complexity without a delivery guarantee.** It would need a
  second frame direction or a request-id/error mechanism, timeout handling and
  per-send correlation. On the shared `SOCK_SEQPACKET` endpoint, concurrent
  threads and `dup`ed descriptors can send simultaneously, so matching replies
  to callers would require request ids or serialization, with extra latency and
  head-of-line/failure handling. A synchronous per-send reply is not needed for
  UDP request/response applications: they correlate their own payloads or rely
  on timeouts, as with native UDP. Protocol v1 data frames have no request-id
  field; `udpFlagError = 2` is reserved for a future optional asynchronous error
  event (Stage 4.6), not a v1 ack.
- **The socketpair already provides local ordering and atomic records.**
  `SOCK_SEQPACKET` preserves datagram boundaries and FIFO order; each write is a
  whole record (no byte interleaving), the broker's single `readApp()` goroutine
  processes frames in order, and `writeMu` serializes reply frames. The kernel
  queue provides ordinary local backpressure (blocking or `EAGAIN`/`EMSGSIZE`
  on a full/nonblocking endpoint) before write success. No shim-side request-id
  correlation is required when no per-send reply is awaited.
- **Lower latency and native-like send semantics.** A send returns immediately
  after local frame acceptance, without a broker round trip, matching the
  observable behavior of native UDP where `sendto` does not wait for network
  delivery. This matters for high-rate and nonblocking UDP applications.
- **Consistent with earlier stages.** Stage 1, 2.2, 4.5, 4.6 and 5.1 already
  describe post-write routing/relay errors as asynchronous datagram losses with
  diagnostics only. Choosing acks now would contradict those contracts and
  require protocol changes plus a new shim/broker error path.

### What success of `sendto`/`sendmsg`/`send`/`write` means

- The covered send call builds one Stage 4.4/4.5 frame for the datagram and
  writes it to the association socketpair. On success it returns the **user
  payload length**, never the frame length (including an 8-byte header) and
  never an internal header byte count; a valid empty datagram returns `0`
  while still sending an 8-byte frame. This is the Stage 11.3/11.4 contract.
- Success means only that the complete frame was accepted by the local kernel
  socketpair queue toward the broker. It does not wait for the broker to read
  it and does not confirm destination validation, unsupported-configuration
  detection, relay creation/`UDP ASSOCIATE`, SOCKS5 datagram encoding, relay
  `WriteToUDP` success or end-to-end delivery.
- Local frame errors and errors detected by the shim before the write are
  synchronous (below). Errors detected only after the broker reads the frame
  are asynchronous datagram losses, logged by the broker unless `quiet`, and
  dropped without an error frame or per-send errno (Stage 5.1). A future
  association-level error may surface through shim diagnostics or per-socket
  `SO_ERROR` as fixed in Stage 5.3–5.6, but it is still not a per-send
  delivery acknowledgment.

### When synchronous errors can be returned

Synchronous errors are limited to local/shim work and protocol v1 control RPCs
that complete before the covered call returns; no send waits for a broker ack.

- **`socket()` activation (local socket setup and `ConnectUDP` control RPC):**
  native socket creation, fd swap/flag restoration, local `SOCK_SEQPACKET`
  setup, broker unreachable/control RPC failure, `Failed` reply, missing or
  malformed `SCM_RIGHTS` descriptor, truncated/`MSG_CTRUNC`/`MSG_TRUNC` reply
  and similar failures are reported synchronously by the covered `socket()`
  call, which fails closed with no fd and no direct fallback (Stages 3.4, 4.3,
  4.5, 5.1).
- **Synchronous validation/control calls (principally `connect(IPv4)`):**
  invalid arguments, unsupported UDP configuration, `destination()`/routing
  errors and a proxied candidate's initial relay setup/`UDP ASSOCIATE` failure
  are returned by the Stage 2.2/4 validation exchange before `connect()`
  returns; the previous peer/association remains on failure. A later control
  RPC to an unavailable broker fails at that call. `connect()` is still only a
  "lucky connect" and proves no remote reachability. Local-only `bind()` and
  `connect(AF_UNSPEC)` perform no broker RPC and do not discover broker/relay
  failures (Stages 2.3, 2.4, 2.2).
- **Local send-path checks and frame write:** descriptor/state/argument errors
  (`EBADF`, `EDESTADDRREQ`, invalid address/family/length, unsupported flags),
  local payload/frame size above `65507`/`65515` (`EMSGSIZE`), and socketpair
  write errors (`EMSGSIZE` for a local record, `EAGAIN`/`EWOULDBLOCK` on a
  nonblocking/full queue, `EPIPE`/`ECONNRESET` when the broker endpoint is
  closed/association is dead, `ENOBUFS`/`ENOMEM`, other local write errno) are
  returned synchronously by the covered send call (Stages 4.5, 5.1, 11).
  These confirm only local framing/queue acceptance, not routing or relay
  handling. An error that the broker discovers in `readApp()` after the write
  succeeded (malformed frame drop, routing failure, per-route SOCKS5 payload
  limit, lazy direct/relay setup or `UDP ASSOCIATE` failure on an unconnected
  socket without a synchronous validation RPC, `WriteToUDP` error) is
  asynchronous unless a future covered call performs an explicit synchronous
  control check before returning; Stage 5.4 fixes its visibility for connected
  versus unconnected sockets.
- **Broker/relay failure after accepted sends:** the shim never waits for an
  error reply. Subsequent local endpoint observations may show EOF/HUP on
  receive or `EPIPE`/`ECONNRESET` on a later write; that is an association-level
  condition, not a negative ack for a previous datagram.

### No implicit direct fallback

Every covered path stays fail-closed or loss-asynchronous; no failure causes a
silent switch to the original native `AF_INET` UDP socket or unrestricted direct
networking:

- `socket()` activation failure returns `-1` with no fd (no native/direct
  socket is returned).
- Synchronous validation failure on `connect(IPv4)` leaves the old peer and
  association unchanged and returns an error.
- A local send error returns that error without sending directly; an
  asynchronous broker/relay/routing error drops the datagram (optionally logged)
  and does not route it outside the broker. Broker death makes later writes
  fail locally (`EPIPE`/`ECONNRESET`) rather than bypassing the association;
  there is no association recreation/recovery (Stage 6.8).
- A direct route occurs only when the normal `destination()` rules deliberately
  select one (for example `localnet`, `localname` or `DNAT`, Stage 1/8), never
  as a fallback from a failed proxy, relay or broker operation.

This Stage 5.2 decision is a documentation/contract record only; no code or
protocol bytes change. Stages 5.3–5.6 align broker-unavailable errors,
configuration/association failures, queue/frame limits and diagnostics with
this asynchronous model and the Stage 4.6 reserved error-frame format.

## Stage 5.3: broker-unavailable errors and no direct fallback

**Decision: broker-unavailable failures are fail-closed and preserve the
existing `rpc()` errno rules. No covered UDP call falls back to the original
native `AF_INET` UDP socket or to direct networking.** This finalizes the
broker-unavailable part of the errno matrix deferred by Stages 1, 4.3, 5.1 and
5.2. It is a documentation/contract record only: UDP hooks are still Stage
10/11 work, and no protocol or current TCP/DNS behavior changes.

### Control RPC / broker-unavailable errno matrix

The same rules apply to `ConnectUDP` activation and to later synchronous
validation RPCs (for example the Stage 2.2 `connect(IPv4)` exchange):

| Condition | Resulting `errno` |
| --- | --- |
| `PXY_SOCKET` unset (`NULL`) or its length is `>= sizeof(addr.sun_path)` | `ECONNREFUSED` (set directly by `rpc()` before any control socket is opened) |
| Local control `socket(AF_UNIX, SOCK_STREAM)` or `fcntl()` fails | The kernel errno, unchanged (`EMFILE`, `ENFILE`, `ENOMEM`, ...) |
| Control `connect()` fails | The kernel errno, unchanged: missing socket path is `ENOENT`; a dead/removed listener or stale-path refusal is `ECONNREFUSED`; permission/backlog errors remain theirs |
| Request write fails because the broker closed or reset the control connection | The `send()` errno (`EPIPE`/`ECONNRESET`, ...); `MSG_NOSIGNAL` prevents `SIGPIPE`. It is not rewritten to `ECONNREFUSED` |
| EOF/reset before a complete 264-byte reply (`recvmsg()` returns 0 or a receive error) | 0-byte EOF is mapped to `ECONNRESET`; other receive errors keep their errno |
| Truncated reply data or ancillary data (`MSG_TRUNC`/`MSG_CTRUNC`) | `EPROTO` |
| Complete reply with status `Failed`, or a `ConnectUDP`/`Connect` `OK` reply missing its required descriptor | `ECONNREFUSED` (operation-layer mapping). Any descriptor unexpectedly present is closed first |
| Corrupt/missing-descriptor cmsg on an fd-bearing `OK` reply | `ECONNREFUSED` (missing descriptor); a truncated cmsg is `EPROTO` |
| Broker-side timeout (5 s request-read deadline, request context deadline, or shutdown) | Observed as the broker closing the control connection (`ECONNRESET` on read/EOF, `EPIPE`/`ECONNRESET` on a failed write) or as a `Failed` reply (`ECONNREFUSED`). No shim-side deadline exists in current `rpc()`, so a live broker that never replies blocks the covered call, as TCP does today; `ETIMEDOUT` is not promised unless a shim deadline is added later, in which case it must also fail closed |

There is no separate "broker unavailable" retry, second `ConnectUDP` probe,
different opcode, or reinterpretation of `Failed` as success. A successful
reply with `Failed` is an explicit operation error (`ECONNREFUSED`), not a
signal to use a local socket.

### Behavior of each covered UDP call while the broker is unavailable

- **`socket(AF_INET, SOCK_DGRAM, ...)` early activation:** native socket
  creation errors keep their libc errno. Once the native fd exists, activation
  performs the `ConnectUDP` RPC; any failure above closes the not-yet-returned
  native fd and any received descriptor, removes any shim entry, and returns
  `-1` with the matrix errno. Thus missing/too-long `PXY_SOCKET` or refused
  control connect is `ECONNREFUSED`, a missing control socket path is `ENOENT`,
  broker death/EOF is `ECONNRESET`, truncated replies are `EPROTO`, and a
  `Failed` reply is `ECONNREFUSED`. No fd and no association remain, and the
  native UDP socket is never returned to the application.
- **`connect(IPv4)` on an already activated socket:** the validation exchange
  is a synchronous control RPC and uses the same matrix. On failure it returns
  `-1` with that errno and leaves the previous logical state, committed peer,
  association and any live relay unchanged. It never calls libc `connect()` on
  a native UDP socket as a fallback, and it does not reconnect/create an
  association. A success still does not prove remote reachability.
- **Local-only calls (`bind`, `connect(AF_UNSPEC)`, `getsockname`,
  `getpeername`, `close`):** they require no broker RPC and still succeed if
  the broker has died (Stages 2.3/2.4). The next proxied `connect(IPv4)` or
  send observes the failure per this matrix; local success is not a fallback.
- **Send calls (`send`, `sendto`, `sendmsg`, `write`, `writev`) on an activated
  socket:** no control RPC is made; the covered send writes one framed record
  to the association socketpair with `MSG_NOSIGNAL`. If the broker endpoint is
  already closed, the local write returns the kernel errno (`EPIPE`, or
  `ECONNRESET` if reset) and the shim returns that errno unchanged. It is not
  remapped to `ECONNREFUSED` or `ENETDOWN`, and no native/direct send is
  attempted. Other local errors keep their Stage 5.1/5.2 errno (`EMSGSIZE`,
  `EAGAIN`/`EWOULDBLOCK`, `ENOBUFS`, `ENOMEM`, ...). If the write succeeds
  before broker death is visible, success means only local frame acceptance;
  the datagram may be lost asynchronously (Stage 5.2) and there is no retry
  over direct networking.
- **Receive calls (`recv`, `recvfrom`, `recvmsg`, `read`, `readv`) on an
  activated socket:** after broker death/association close, already queued
  complete response frames may still be read; once the endpoint reaches
  EOF/HUP, the shim maps that association death to `ECONNRESET` (a raw
  `SOCK_SEQPACKET` read returns 0 at EOF, but a covered empty datagram is an
  8-byte frame returning payload length 0, so the two must remain
  distinguishable). A receive error such as `ECONNRESET` is returned
  unchanged. The shim never reads from the hidden native reservation socket or
  any fallback UDP socket.

`ENETDOWN` is not used for local broker-death errors because no network
interface failure is implied; `ECONNREFUSED` remains reserved for control
connection refusal/missing/too-long `PXY_SOCKET`, `Failed` replies and missing
required descriptors.

### No direct fallback in the planned C hooks

Current `src/libpxy.c` has no UDP hooks yet, and its existing `rpc()`/TCP
`connect()` behavior already matches the control-side matrix. The Stage 10/11
hooks must preserve these invariants:

- The initial native `AF_INET` socket is temporary state for `socket()`
  activation only. It is closed on every activation error and never returned
  as a covered socket; the application-visible fd is only the broker-provided
  `SOCK_SEQPACKET` endpoint after a complete `OK` handshake + `dup2()`.
- Covered UDP paths never invoke libc `connect()`/`sendto()`/`send()`/`recv()`
  on an `AF_INET` socket. All payload traffic uses the association socketpair.
  A broker `direct` route is a deliberate `destination()` decision inside the
  broker (Stage 1/8), never a shim fallback after proxy/relay/broker failure.
- On a failed `connect(IPv4)` validation the old peer/association remains and
  no native `connect()` is attempted. On a failed send or receive the error is
  returned (or the association stays dead) without switching fds.
- Hidden `bind()` reservation sockets hold ports only; they are never used to
  send or receive as a fallback.

### Planned verification

Stage 15.9 adds the negative direct-bypass control (proxy off and no bypass
rule: the destination must receive nothing). Stage 16.4 covers the
broker-unavailable cases: unset `PXY_SOCKET`, overlong `PXY_SOCKET`, missing
socket path (`ENOENT`), refused/stale control socket (`ECONNREFUSED`), broker
death after successful `socket()` activation (send fails locally with
`EPIPE`/`ECONNRESET`; receive drains queued frames then fails `ECONNRESET`),
and broker timeout behavior. Each case asserts no native UDP fallback and no
datagram reaching the destination directly. The existing TCP
`TestMissingBrokerFailsClosed` is the model for the fail-closed negative
control; no failing UDP integration test is added in Stage 5.3 because the UDP
hooks do not exist yet.

## Stage 5.4: SOCKS5 refusal and unsupported configuration visibility

**Decision: SOCKS5 refusals and unsupported proxy configurations are reported
synchronously by `connect(IPv4)` only when the connected candidate requires a
proxied route; for an unconnected socket's first proxied datagram the error is
asynchronous (datagram loss and broker diagnostics), with no promise of a
synchronous errno.** A direct route is a deliberate routing decision that works
without a UDP-capable SOCKS5 proxy. There is never a direct fallback after a
proxy/configuration failure.

### What "unsupported configuration" applies to

UDP proxying requires exactly one `socks5` proxy (`http`, `socks4`, `raw` or
multiple proxies are unsupported for proxied UDP; Stage 1). The check applies
only when a datagram's destination is actually proxied:

- A destination that `Server.destination()` routes **direct** (`localnet`,
  `localname`, a literal address routed by `LocalIP`, or `DNAT` to a direct
  address) uses the broker's direct UDP socket and needs no SOCKS5 config,
  handshake or relay. It succeeds even when the configured proxy type/chain
  would be unsupported for a proxied destination. This is a normal direct
  route, not a fallback.
- A destination that `destination()` routes through the proxy requires exactly
  one `socks5` proxy. Unsupported config, TCP dial failure/timeout, rejected
  method, authentication failure, `UDP ASSOCIATE` denial (`REP != 0`), invalid
  relay address/port, relay `ListenUDP` failure or context cancellation are all
  detected inside `ensureRelay()` / `chain.UDPAssociate()`.
- A synthetic-DNS address returned by pxy is proxied even if the real host is
  local; direct bypass requires a matching routing rule, not the synthetic
  address alone (Stage 8).

### Detection points by socket scenario

| Scenario | Where unsupported config / SOCKS5 refusal is detected | Visible to the application |
| --- | --- | --- |
| Covered `socket(AF_INET, SOCK_DGRAM, ...)` early activation (`ConnectUDP` with zero port/IPv4) | Not checked. `newUDPAssociation()` performs no `destination()`, no proxy-configuration check and no `ensureRelay()`/`UDP ASSOCIATE` when `hasDefault == false`. Association creation succeeds even with `http`/`socks4`/`raw`/multiple proxies or a dead/denying proxy. | `socket()` succeeds once the broker association exists; unsupported config is not a socket-creation error. |
| Optional non-zero-default `ConnectUDP` form (not used by early activation) | Checked during `newUDPAssociation()`: a proxied initial default rejects unsupported config and runs `ensureRelay()` before returning `OK`; a direct initial default needs routing validation only. | Synchronous `Failed` reply (no fd, no association) for a proxied candidate; not used in the chosen early-activation `socket()` flow. |
| Connected UDP: `connect(IPv4)` to a proxied candidate | Stage 2.2 synchronous validation exchange validates routing and the single-`socks5` requirement, then calls `ensureRelay()`/`UDP ASSOCIATE` before committing the peer. | Synchronous `connect()` error before returning: a `Failed` reply maps to `ECONNREFUSED` per Stage 5.3, while RPC/transport failures use the Stage 5.3 matrix. The old peer, state and any live relay remain unchanged; no direct fallback. |
| Connected UDP: `connect(IPv4)` to a direct candidate | Routing validation only; no proxy configuration check and no `UDP ASSOCIATE`. | `connect()` succeeds even with an unsupported proxy configuration; the direct route works normally. |
| Connected UDP: later `send`/`write`/`sendto` to the committed proxied peer after a successful `connect(IPv4)` | No per-send re-probe; the live relay is reused. A relay/control failure after connect is not rediscovered synchronously per send (Stage 6.7/6.8 policy applies). | Usually asynchronous loss/diagnostics or association EOF/reset; no new config/associate check is promised per send. |
| Connected UDP: temporary `sendto`/`sendmsg` override to another destination (2.7) | If the override is proxied and no live relay exists yet (for example the connected peer was direct under unsupported config), the broker detects it in `readApp()` -> `sendProxied()` -> `ensureRelay()` after the frame write. If a live relay already exists it is reused. | Asynchronous for the override datagram: local frame write returns the payload length, then the broker logs and drops the datagram; no synchronous error for that datagram. |
| Unconnected UDP: first `sendto`/`sendmsg` to a proxied destination | The shim writes the frame with `udpFlagDest`; the broker's `readApp()` routes it, and `sendProxied()`/`ensureRelay()` detects unsupported config, dial/auth failure or `UDP ASSOCIATE` refusal **after** the frame write. If `ensureRelay()` fails, `relay` stays nil and a later proxied datagram retries it. | No synchronous error is promised. The send returns the user payload length after local frame acceptance; broker then logs a warning unless `quiet` and drops the datagram (no v1 error frame or per-send errno). `recv*` blocks, times out, returns `EAGAIN`/`EWOULDBLOCK`, or shows no readiness as for an ordinary lost datagram. No direct fallback. |
| Unconnected UDP: send to a direct destination under unsupported config | `sendDirect()` creates/uses the broker's direct UDP socket; no proxy config or `UDP ASSOCIATE` is consulted. | Datagram is sent directly according to routing; no proxy error occurs even with `http`/`socks4`/`raw`/multiple proxies. |

The broker's current `newUDPAssociation()` matches this split: it checks the
proxy configuration only in the `hasDefault` branch (`port != 0`) and in
`ensureRelay()`, which is invoked from `readApp()`/`sendProxied()` for the
first proxied datagram of a zero-default association. The chosen early
activation always uses the zero-default form, so `socket()` cannot reject an
unsupported proxy configuration.

### Current scaffold and connect validation exchange

The Stage 2.2/5.2/5.3 contract requires connected `connect(IPv4)` validation
to be synchronous through the control exchange. The current scaffold has no
separate connect-update RPC, so its broker-side `readApp()` path alone ensures
the relay on the first frame (Stage 5.1). Until that validation exchange is
wired (protocol/Stage 10–11 work), an actual connected socket behaves like
the asynchronous first-send row for relay setup; `connect()` is not allowed to
promise a synchronous config/SOCKS5 error that the broker can only discover
after the frame is queued. Once the validation exchange exists, proxied connected
`connect(IPv4)` reports config/`UDP ASSOCIATE` failures synchronously per the
table above, while unconnected sends and later relay failures remain
asynchronous.

### No synchronous promise for broker-discovered errors

After a successful local frame write there is no v1 broker acknowledgment or
error frame (Stage 4.6/5.2). Therefore unsupported-configuration, auth,
associate-denial or relay failures that the broker detects only when processing
an unconnected send (or a temporary explicit destination) are datagram losses
with optional diagnostics, never a synchronous `sendto` errno and never a
direct fallback. Conversely, if a direct routing rule applies, lack of SOCKS5
UDP support is irrelevant for that destination and the direct path may succeed.

Planned verification is Stage 16.4 (unsupported chain, dead proxy, auth and
`UDP ASSOCIATE` denial, no direct bypass on covered proxied paths) and Stage
15.9 (proxy off with no bypass rule: destination receives nothing). No failing
UDP integration test is added in Stage 5.4 because the UDP hooks do not exist
yet.

## Stage 5.5: queue overflow, `EAGAIN`, size limits, IPC breakage and resource exhaustion

**Decision: every association is bounded by kernel socket buffers and fixed
per-association frame buffers; there is no unbounded user-space queue in the
shim or broker. Queue pressure is reported as backpressure or `EAGAIN`, oversized
datagrams fail with `EMSGSIZE` or are dropped asynchronously without truncation,
and a broken IPC endpoint tears the association down and maps to `EPIPE`,
`ECONNRESET` or `ECONNREFUSED` as appropriate. No case falls back to direct
networking or silently truncates a datagram.** This section extends the
asynchronous model of Stages 4.5, 4.6 and 5.2–5.4; the shim UDP hooks are still
Stage 10/11 work.

### Bounded queues and backpressure

- **Kernel socketpair queue only.** Application → broker and broker →
  application frames share one `AF_UNIX`/`SOCK_SEQPACKET` socketpair per
  association. Neither side adds a user-space send queue: a covered send writes
  one frame directly to the application endpoint, and the broker has one
  `readApp()` goroutine that reads and processes one frame at a time. Queue
  capacity is bounded by the kernel's Unix socket send-buffer accounting
  (`SO_SNDBUF` on the sending endpoint, subject to Unix socket defaults), not
  by a fixed frame count. On Linux `SO_RCVBUF` has no effect on AF_UNIX
  sockets; see Stage 7.8. Queue full is normal backpressure, not memory growth.
- **Application → broker when the queue is full.** A blocking application
  endpoint waits for `readApp()` to drain records, subject to
  `O_NONBLOCK` and `SO_SNDTIMEO` (Stage 2.8). A socket with `O_NONBLOCK`, or a
  single call with `MSG_DONTWAIT`, returns `EAGAIN`/`EWOULDBLOCK` synchronously
  when no frame can be queued; `SO_SNDTIMEO` expiry also returns
  `EAGAIN`/`EWOULDBLOCK`. The shim does not retry, buffer in user space or
  silently drop the frame, and does not send directly. `EAGAIN` is a clean
  "nothing queued" result: the association stays open and the caller may retry
  or wait for writability. A send that succeeds only confirms local frame
  acceptance and can still be lost asynchronously afterwards (Stage 5.2).
- **`SOCK_SEQPACKET` sends are atomic.** A write either queues one complete
  frame or fails with an error such as `EAGAIN`, `EMSGSIZE`, `EPIPE`,
  `ECONNRESET`, `ENOBUFS` or `ENOMEM`; a partial frame cannot be queued or
  interleaved. The covered call reports the user payload length on success
  (never the frame length) and does not treat a short record write as success.
  `MSG_NOSIGNAL` suppresses `SIGPIPE` so a dead peer produces an errno instead
  of a signal; `MSG_NOSIGNAL` in the covered call is accepted per Stage 2.8.
  A record larger than the endpoint's own send capacity can fail `EMSGSIZE`
  even when it is a valid Stage 4.5 frame; that error is returned synchronously
  and never triggers truncation or a direct send.
- **Broker → application when the application queue is full.** The broker has
  no outbound reply queue. `writeResponse()` builds one frame and writes it to
  the broker-side endpoint under `writeMu`; with the application receive queue
  full, the write blocks (Go `net.UnixConn` waits in the netpoller) until the
  application drains frames or the endpoint is closed. While it waits, the
  corresponding `readRelay()`/`readDirect()` reader stops draining its UDP
  socket, so further replies are dropped by the kernel UDP receive queue
  (ordinary UDP loss). This is bounded backpressure, not an unbounded broker
  queue. A failed `writeResponse()` write (for example `EPIPE`/`ECONNRESET`,
  or a closed endpoint) calls `a.close()` and tears the association down.
  Current scaffold note: `writeResponse()` has no write deadline, so an
  application that never drains can hold the relay/direct reader goroutine
  until the application closes the endpoint or the broker shuts down; closing
  the endpoint unblocks and cleans it up via the Stage 7 lifecycle.
- **Buffer sizes and locking.** `readApp()` allocates one
  `udpHeaderSize + udpMaxDatagram = 8 + 65536 = 65544`-byte buffer and uses it
  frame by frame; relay/direct readers use one 65536-byte buffer per socket;
  each `writeResponse()` call allocates one current reply frame (at most
  8 + 65507 bytes); a relay and direct reader can each hold one concurrently,
  including a frame waiting for `writeMu`. The mutex serializes writes so
  frames cannot interleave. A reply write failure closes the
  association; `readApp()` exits on any read error/EOF (including broker-side
  close) with deferred `a.close()`, and `readRelay()`/`readDirect()` return on
  `ReadFromUDP` error or closed socket. No per-datagram goroutine or growing
  buffer is created. Lock ordering and association cleanup are finalized in
  Stage 7.5/7.4; this stage adds no new lock or queue.

### `EAGAIN` semantics on send and receive

- **Send:** `O_NONBLOCK` makes every send on the socket nonblocking;
  `MSG_DONTWAIT` makes only that call nonblocking regardless of `O_NONBLOCK`.
  A full application-side socketpair queue returns `EAGAIN`/`EWOULDBLOCK`
  unchanged (Linux uses the same value for both names). No user-space queue,
  busy wait or automatic retry is inserted. `EINTR` and other local errors are
  returned unchanged (Stage 11.9). `EAGAIN` does not close the association or
  change its peer/relay state.
- **Receive:** the shim reads one complete frame from the application endpoint.
  With no response frame queued, a blocking receive waits (subject to
  `SO_RCVTIMEO`), while `O_NONBLOCK` or `MSG_DONTWAIT` returns
  `EAGAIN`/`EWOULDBLOCK`. `SO_RCVTIMEO` expiry maps to
  `EAGAIN`/`EWOULDBLOCK` per Stage 2.8. An empty user datagram is an 8-byte
  frame and returns payload length `0`, so it is never confused with
  `EAGAIN` or with peer EOF (`raw read == 0`, mapped to `ECONNRESET` after
  queued frames drain, Stage 5.3). A queued response is never dropped just
  because the caller used a nonblocking receive; `MSG_PEEK`/`MSG_TRUNC`/short
  buffer behavior remains Stage 2.8/11.7.
- **No silent-drop promise.** `EAGAIN` means the frame was not queued (send) or
  no response frame was available (receive), and the shim neither hides the
  condition nor drops an already queued frame. Conversely, successful local
  acceptance never promises broker/relay/network delivery; asynchronous losses
  from Stage 5.1/5.2 remain diagnostics only and never turn into a direct
  fallback.

### Oversized datagrams and short receive buffers

- **Send limits are enforced before transmission, without truncation.** The
  shim rejects a user payload above 65507 bytes (frame above 65515 bytes)
  before writing to the socketpair and returns `EMSGSIZE` synchronously; it
  never splits, truncates or sends directly. The broker enforces the exact
  route limit before encoding/sending: direct IPv4 payload > 65507,
  SOCKS5 IPv4 payload > 65497, SOCKS5 domain length `N` payload > `65500-N`
  for `1 <= N <= 255`, and an empty or >255-byte domain name is rejected before
  the one-byte length field could wrap. `sendProxied()` checks the limit before
  creating/using the relay, and `sendDirect()` before creating/using the direct
  socket. The limit is the IPv4 wire datagram minus the SOCKS5 header, not a
  universal 65507-byte promise for proxied routes (Stage 3.2/4.5).
- **Where `EMSGSIZE` is visible.** For the generic limit the shim returns
  `EMSGSIZE` synchronously. A route-specific limit that only the broker can
  determine after `destination()` (for example a synthetic address mapped to a
  hostname) is discovered in `readApp()` after a successful local frame write:
  the broker logs `EMSGSIZE` (unless `quiet`) and drops that datagram; v1 has no
  error frame or per-send errno (Stage 4.6/5.2), and the send call still returns
  the payload length. This is a datagram-level loss, not association closure,
  and no direct fallback or retry occurs. A frame in the 65516–65544 range is
  rejected by the route limit; a frame above 65544 is outside the Stage 4.5
  contract (the 65544 read ceiling would truncate the read, not the user
  datagram accepted for a valid route).
- **Receive short buffers.** The shim reads a full frame into a max-size buffer
  (or detects truncation) before applying application-buffer rules, so IPC
  frame truncation is never exposed as data loss. A receive buffer shorter
  than the user datagram copies the prefix, discards the rest (no reassembly)
  and returns the copied byte count; `MSG_TRUNC` returns the full datagram
  length and `recvmsg()` sets `MSG_TRUNC` in `msg_flags`, while `MSG_PEEK`
  leaves the complete frame queued. This is normal Linux UDP truncation of the
  datagram for the caller and does not change the association or broker state
  (Stage 2.8/11.7).

### IPC break, EOF and association teardown

| Event | Application-visible result | Broker/association cleanup |
| --- | --- | --- |
| Broker process dies or `Serve()` shuts down after activation | The kernel closes the broker endpoint; already queued complete frames remain readable. After they drain, a covered receive maps raw EOF (`0`) to `ECONNRESET` (Stage 5.3). Sends return `EPIPE` or `ECONNRESET` unchanged with `MSG_NOSIGNAL`. `ECONNREFUSED` is not used for an established association. No automatic recreation (Stage 6.8), no direct fallback. | `Serve()` calls `closeUDPAssociations()`; each association closes its endpoint, relay control/UDP and direct UDP and is removed. All broker sockets and goroutines exit on close. |
| Application closes the last endpoint fd (including `dup`/`fork`/`exec` copies) | `close()` returns 0; teardown is asynchronous and is not reported as a data error. If another duplicate or inherited copy lives, the endpoint and association stay alive (Stage 2.9/7.7). | `readApp()` reads EOF (or error), deferred `a.close()` runs once via `closeOnce`: cancels the association context, closes the app endpoint, relay control/UDP and direct UDP, and removes the association from `Server.associations`. |
| `writeResponse()` write fails | Already queued frames may be drained; subsequent receive/send observe EOF/`EPIPE`/`ECONNRESET` as above. The reply that failed is lost asynchronously. | `writeResponse()` calls `a.close()` immediately; `close()` closes all association fds once and unblocks/terminates the relay/direct reader loops. |
| Application endpoint is closed/reset while `readApp()` is idle or sending | No further replies are delivered; subsequent application operations fail as above. | `readApp()`'s `Read` returns EOF/error; each datagram send error (`destination`, route, relay, `WriteToUDP`) is logged and the loop continues; only endpoint EOF/error exits the loop and triggers `close()`. |
| Control RPC (`ConnectUDP` / connect validation) is broken before an association exists | Stage 5.3 matrix: missing path `ENOENT`, refused/stale listener or `Failed`/missing descriptor `ECONNREFUSED`, control EOF mapped `ECONNRESET`, truncated/cmsg-broken reply `EPROTO`, write failure keeps `EPIPE`/`ECONNRESET`. `socket()` fails closed with no fd. | Control connection is closed per request; if the broker created an association but `WriteMsgUnix` reply delivery fails, `handle()` closes that association, so no registered/leaked relay remains. Any extra received descriptors are closed by the shim. |
| Malformed frame or per-datagram broker error while IPC is healthy | Dropped datagram, no reply/error frame; later traffic continues on the same association. | `readApp()` continues without closing the association (Stage 4.5/5.1). `readRelay()`/`readDirect()` currently return silently on `ReadFromUDP` error; Stage 6.7/7.4 decides any association-level failure policy, with no fallback. |

`readApp()` exits on any endpoint read error; `readRelay()` and `readDirect()`
exit on their UDP socket's read error or closure. `writeResponse()` error is the
only broker reply-path event that calls `close()` directly. `closeOnce` makes
repeated closes safe; ordering with concurrent send/close and relay/direct
readers is Stage 7.5/7.9 scope.

### System resource exhaustion and rollback

Recoverable socket/fd resource failures fail closed with no partial association
or direct fallback:
shim-side kernel syscall failures keep their Linux errno; broker-side setup
failures produce a `Failed` reply (v1 has no errno field, so the shim maps it
to `ECONNREFUSED` per Stage 5.3) and are logged unless `quiet`.

| Point | Typical errors | Rollback / handling |
| --- | --- | --- |
| Shim local `socket(AF_INET, SOCK_DGRAM)` / activation setup | `EMFILE`, `ENFILE`, `ENOMEM`, `EAFNOSUPPORT`, `EPROTONOSUPPORT`; allocation/fd-swap/flag restoration failure (`ENOMEM`, `EMFILE`, ...). | Return the kernel/activation errno from covered `socket()`; close the native fd and any received descriptor, install no shim entry or association, return no socket. Local control `socket()`/`fcntl()` failures keep their errno (Stage 5.3). |
| Broker `newUDPAssociation()` socketpair/name/file setup | `syscall.Socketpair` failure (`EMFILE`, `ENFILE`, `ENOMEM`, `ENOBUFS`, `EAFNOSUPPORT`, ...), abstract `Bind` failure (`EADDRINUSE` on an unexpected name collision, `ENAMETOOLONG`, ...), `os.NewFile`/`net.FileConn`/type-assertion failure. | Each branch closes both socketpair fds (or whichever `os.File`/conn owns them), including on partial setup. The association is not registered and `handle()` replies `Failed` with no fd; shim sees `ECONNREFUSED`. Names use the random server token plus monotonic `id` under `s.mu` (Stage 7.3), so collisions are not expected; `EADDRINUSE` still rolls back cleanly. |
| Broker initial default / relay setup inside `ConnectUDP` | `net.ListenUDP` (`EMFILE`, `ENFILE`, `ENOMEM`, `EADDRINUSE`, ...) or `chain.UDPAssociate()` errors; proxy config/routing errors. | `a.close()` plus `appFile.Close()` closes the association endpoint/relay and removes any partial state before returning `Failed`. If the reply cannot be sent, `handle()` closes the association. |
| Broker lazy direct/relay setup after activation | `sendDirect()` first `net.ListenUDP` failure or `sendProxied()` `ensureRelay()` `net.ListenUDP`/`UDPAssociate` failure; per-send `ENOBUFS`/`ENOMEM`/`EMSGSIZE` from `WriteToUDP`. | Logged unless `quiet`; the datagram is dropped. `directUDP`/`relay` stays `nil` on failed creation so a later datagram retries; an existing association remains open. No direct fallback. |
| Association/goroutine/memory limits | One `readApp()` goroutine per association; one `readRelay()` and one control watcher per live relay; one `readDirect()` per direct socket; fixed frame buffers as above. No explicit maximum association count is enforced in the current scaffold. | Effective capacity is bounded by kernel fds/memory/system limits; recoverable exhaustion of `socketpair`/fds returns `Failed`/`ECONNREFUSED` as above. Stage 7.8 documents the system-dependent limits and tests reachable failures. Process-wide OOM need not be recoverable. Shim table/object allocation failure must fail the covered call without leaking an fd; details are Stage 3.5/10. |

Verification for this documentation-only stage: `go test ./...` and the C11
syntax check on `src/libpxy.c`
(`cc -std=c11 -Wall -Wextra -Werror -pthread -fPIC -fsyntax-only src/libpxy.c`).
No code behavior changes in Stage 5.5; queue/error frames, shim hooks and
resource-limit tests are Stage 11/14/15/16 and Stage 7.8 work.

## Stage 5.6: diagnostics in `quiet` and normal modes

**Decision: `quiet: true` (also `-q`/`--quiet` or `PXY_QUIET_MODE=1`)
suppresses all broker diagnostics. In normal mode (`quiet` false) the broker
logs one `WARN` line through `Server.log`/`logDatagram` for each failed control
request and each dropped datagram, one through `logControlLost` for each
association lost with its control connection, and one plain `[pxy]` line through
`printProxyResult` for every proxy-chain hop as it is established, reporting that
proxy address and whether it succeeded (`[pxy] proxy: <addr> connected` or
`[pxy] proxy: <addr> failed: <error>`). Log lines contain the error category/message and the
destination and proxy address where applicable, and never contain usernames,
passwords, payload bytes or raw packet contents.** This is a diagnostics
contract and a small logging adjustment; it does not change the protocol, frame
format or error-signaling behavior of Stages 4.6 and 5.1–5.5.

### What is logged in each mode

The broker logger is the daemon's `slog` text handler on stderr. All logging
helpers check `config.Quiet`, so `quiet` suppresses every broker warning/error
regardless of category. The launcher's `[pxy] config: ...` startup line is also
suppressed by `quiet`; it is not a broker diagnostic. Shim-local failures are
not logged by the broker at all: the shim returns the local `errno` to the
covered call, and whether the application prints it is outside pxy's control
(Stage 5.1–5.3/11.9). The opt-in `--debug` strace log is a separate target/child
syscall trace, not the broker logger; its wording and scope are reviewed in
Stage 17.6.

| Event | Normal mode (`quiet: false`) | `quiet: true` |
| --- | --- | --- |
| Proxy-chain hop (TCP/SOCKS CONNECT through `chain.DialWithObserver`, DNS-over-TCP, or UDP ASSOCIATE) | One plain `[pxy] proxy: <host:port> connected` line as each hop is established, or one `[pxy] proxy: <host:port> failed: <message>` line when that hop fails. Dynamic/random retries print each attempted hop separately. | No line. |
| Control request error in `handle()` (unsupported protocol version, unknown opcode, `Lookup`/`Reverse` error, `Connect` destination/dial error, `ConnectUDP` destination/association/relay-setup error) | One `WARN` `[pxy] request failed` with `error=<message>`. Emitted before the reply and only for errors reported as a non-nil `error`; a partial/EOF request read, a destination rewritten to port 0 in `Connect`, and a reply-write failure are silent in the current scaffold. | No line. |
| Datagram routing or send failure in `readApp()` (`destination()` error such as unknown synthetic DNS, target port 0 after rewrite, `sendDirect()`/`sendProxied()` encode, size, lazy relay/direct setup, `ensureRelay`/`UDP ASSOCIATE` or `WriteToUDP` error) | One `WARN` `[pxy] datagram failed` with `error`, `destination`, `route` and, for proxied routes, `proxy`. The datagram is dropped and the association stays open. | No line. |
| Malformed application frame (`readApp()` validation: short record, non-zero reserved byte, unknown flags, explicit zero port, flags 0 without a default) | Dropped silently with no warning, as fixed in Stage 4.5/5.1. | Silent. |
| Association lifecycle (`readApp()` EOF/read error, `readRelay()`/`readDirect()` UDP read error/closure, `writeResponse()` failure closing the association, broker shutdown) | Silent; normal teardown and loop exit are not logged. An unexpected control loss that closes the association (Stage 6.7) logs one `WARN` `[pxy] udp association closed` with `error` and `proxy` (Stage 6.8). Any further association-error logging policy belongs to Stages 7.4/7.5. | Silent. |
| Shim-local error (`socket`/`connect`/`send*`/`recv*`/control RPC `errno`) | Returned synchronously to the application; no broker log. | Same (unsuppressed, because it is not a broker log). |
| `--debug` syscall trace | Separate `/tmp/pxy-debug-*.log` plus its `[pxy] diagnostic log:` line; not part of the broker logger and not changed here (Stage 17.6). | Separate diagnostic mechanism; not a broker warning. |

### Log content

- **Categories.** The message text is the error category: `[pxy] request failed`
  for control requests and `[pxy] datagram failed` for asynchronous datagram
  failures. The `error` field carries the Go/syscall error message (for example
  `unknown synthetic DNS address 198.18.0.1`, `message too large`, `connection
  refused`, or `proxy <addr>: SOCKS5 authentication failed`). UDP relay setup
  errors from `ensureRelay()` include the proxy `host:port`; chain dial errors
  already report the proxy address in their error text.
- **Datagram destination and route.** `logDatagram()` adds
  `destination=<host:port>` and `route=<routing|direct|proxy>`. For a routing
  failure before `destination()` succeeds, `destination` is the requested
  `IP:port`; for direct/proxied send failures it is the effective post-`DNAT`
  destination host/IP and port. `route=proxy` also adds `proxy=<host:port>`
  (comma-separated configured proxy addresses if there are several; only the
  addresses, never credentials). `route=direct` and routing errors have no proxy
  field.
- **What may appear.** Error messages, opcodes/protocol versions, destination
  hostname or IP and port, proxy address and the underlying errno/message text.
  A destination hostname is a normal identifier even when it came from DNS; no
  raw DNS query/response packet bytes are logged.
- **What must not appear.** No username, password or encoded credential
  (SOCKS5 username/password bytes, HTTP `Proxy-Authorization` value), no payload
  bytes, no SOCKS5 datagram header bytes, and no received/pending application
  frame contents. `Proxy.Address()` contains only `host:port`, `socks5Negotiate`
  errors never format `Proxy.User`/`Proxy.Password`, and `logDatagram()` is not
  given the payload. The diagnostics test configures a username/password and a
  secret payload, fails SOCKS5 authentication, and checks that neither appears
  in the log.

### Log policy and rate

Normal mode logs **one warning per failed request, failed datagram processing
attempt or lost association, plus one proxy result line per chain hop**:
each `readApp()` error branch logs once and continues, `handle()` logs once for
a failed request and the control watcher once for a lost control connection
(Stage 6.8). Successful direct routing is not logged, but every successful or
failed proxied hop prints its proxy address and result. Malformed
frames produce no line by design. There is no deduplication, rate limiting or
summarization: a failing application (or repeated retries of `ensureRelay()` on
each proxied datagram) can produce one warning per datagram, so normal mode is
deterministic but does not guarantee flood control. A future rate limit would
need to preserve this contract or update this section explicitly.

### Code alignment and verification

`Server.log()`, `Server.logDatagram()`, `Server.logControlLost()` and
`Server.printProxyResult()` all honor `config.Quiet`;
`readApp()` now attributes routing/direct/proxy datagram failures with
destination, route and proxy fields instead of using the generic request
logger, and `destination()`/`ensureRelay()` include the synthetic IP or proxy
address in their error text. `internal/broker/diagnostics_test.go` verifies
normal versus quiet request and datagram logging, destination/proxy content and
the absence of username, password and payload. No C shim or protocol behavior
changes; `--debug` wording remains Stage 17.6 scope.

## Stage 6.5: UDP relay `BND.ADDR` policy without hidden DNS

**Decision: relay address parsing itself never performs DNS. `0.0.0.0` and the
unspecified IPv6 address `::` fall back to the IPv4 address resolved for the
configured proxy host when the TCP control connection was established; a
domain-name relay is an explicit error, and any other IPv6 relay literal is an
explicit error until IPv6 support exists.** The exact rule lives in
`udpRelayAddress()` in `internal/chain/chain.go` and is applied after the
existing `UDP ASSOCIATE` reply validation (`ATYP`/bounds/port handled by Stage
6.4). `BND.PORT` is always the non-zero relay port from the reply; fallback
changes only the address, never the port.

| Reply `ATYP` and `BND.ADDR` | Result |
| --- | --- |
| `ATYP=1` (IPv4), ordinary literal (for example `127.0.0.1`) | Use that IPv4 address. |
| `ATYP=1` (IPv4), `0.0.0.0` (unspecified) | Fall back to the IPv4 address of the connected proxy (from `conn.RemoteAddr()` after the TCP dial, which may have resolved a configured hostname). If the fallback is not numeric IPv4, fail with an explicit “not a numeric IPv4 address” error. |
| `ATYP=4` (IPv6), `::` (unspecified) | Fall back to the resolved IPv4 proxy host in the same way as `0.0.0.0`. |
| `ATYP=4` (IPv6), any other address (`::1`, `2001:db8::1`, IPv4-mapped `::ffff:127.0.0.1`, ...) | Explicit “IPv6 address is not supported” error; the relay is not silently rewritten to IPv4 or resolved. |
| `ATYP=3` (domain name), any name including textual `localhost`, `relay.example`, `0.0.0.0` or `::` | Explicit “hostname is not supported (no DNS lookup)” error. `ATYP=3` is always treated as a hostname, never reclassified as an IPv4/IPv6 literal or wildcard, and no resolver query is issued. |
| Unsupported `ATYP`, truncated address or invalid literal | Explicit validation error; no DNS lookup and no direct fallback. |

The domain-name policy deliberately rejects rather than resolving locally,
because resolving a relay hostname in `UDPAssociate()` would introduce an
unexpected resolver query outside pxy's DNS handling. Supporting hostnames later
must be a deliberate policy change (for example preserving remote resolution or
using pxy's resolver), not an incidental `net.LookupHost` side effect. IPv6
support remains a separate stage; accepting `::` only as an unspecified
placeholder matches RFC 1928 relay behavior while keeping the configured proxy
address IPv4.

`internal/chain/chain_test.go` covers this contract offline with a mock SOCKS5
server: `0.0.0.0` and `::` wildcard fallback to a distinct configured proxy host
(`127.0.0.2`), domain replies (including `localhost`) fail without resolution,
non-unspecified IPv6 literals fail explicitly, and invalid literals/fallback
hosts fail with explicit errors. Verification: `go test ./...`.

## Stage 6.7: TCP control watcher and association teardown

**Decision: every live relay has a tracked control watcher goroutine. An
unexpected EOF or read error on the SOCKS5 TCP control connection tears down the
whole association through the same idempotent `close()` path used by `readApp()`
and broker shutdown; an intentional `close()` unblocks the watcher without a
second teardown.** `watchControl()` reads the control connection with a small
buffer (discarding unexpected data) until EOF/error. RFC 1928 sends no further
data on this connection after the `UDP ASSOCIATE` reply, so a read failure means
the association is gone. The watcher always calls `closeWithControlError`;
if `a.ctx` is already canceled, it does not attribute the teardown to control
loss or emit a control-loss warning.

### Ownership and ordering

| Goroutine | Launched by | Tracked by | Exits on |
| --- | --- | --- | --- |
| `readApp` | `newUDPAssociation` after registering in `Server.associations` | `Server.assocWG` | application endpoint EOF/error or local `close()` |
| `readRelay` | `ensureRelay` while holding `relayMu` | `Server.assocWG` | relay UDP `ReadFromUDP` error (including local `close()`) |
| `watchControl` | `ensureRelay` while holding `relayMu` | `Server.assocWG` | control `Read` EOF/error (remote close or local `close()`) |
| `readDirect` | `sendDirect` while holding `directMu` | `Server.assocWG` | direct UDP `ReadFromUDP` error (including local `close()`) |

All four are registered with `assocWG.Go` before launch. Initial setup runs in
a handler, which `Serve` joins before its final `assocWG.Wait()`. Lazy setup
normally runs in the already-counted `readApp`, so the group is nonempty while
it registers readers; resource locks also synchronize teardown with setup.
See Stage 7.4 for the cancellation and shutdown ordering.
`close()` itself never waits for goroutines, so it is safe to call from
`readApp`, `writeResponse`, the control watcher, or another association goroutine.

`close()` remains guarded by `closeOnce`: cancel the association context, close
the app endpoint, close relay control/UDP under `relayMu`, close direct UDP under
`directMu`, then remove the association from `Server.associations`. The context
is canceled before acquiring either lock, and the watcher does not hold a lock
while blocked in `Read`, so local control close unblocks it and concurrent
`close()`/watcher-triggered `close()` cannot deadlock. `ensureRelay` rechecks
`a.ctx.Err()` under `relayMu` after the handshake before installing sockets or
launching goroutines; `sendDirect` checks it under `directMu` before lazily
creating a direct socket; and `newUDPAssociation` checks it under `s.mu` before
registering the association, preventing a watcher teardown that wins the race
during relay setup from leaving a stale registered association. Association
teardown is silent, except that an unexpected control loss logs one warning
(Stage 6.8); a closed association is never re-associated.

`internal/broker/udp_test.go` covers this offline with a mock SOCKS5 handshake:
server closing control tears down relay UDP/association and all goroutines exit,
`association.close()` closes control and lets the watcher exit, repeated and
concurrent close remain safe under `-race`. Verification:
`go test -race ./internal/broker ./internal/chain` and `go test -race ./...`.

## Stage 6.8: post-break policy — fatal association, no re-association

**Decision: a broken SOCKS5 TCP control connection is a fatal association
error. The association is torn down once and is never revived: the broker
performs no automatic re-association, retry or backoff (the automatic retry
bound is zero), the application endpoint stays dead until the application
closes the socket, and no datagram is sent directly because of the break. A new
association is created only by a new `ConnectUDP` request, which the shim sends
only when activating a newly created `socket()`; recovery therefore means the
application creating a new socket.** This settles the recovery question of the
control-connection stage, which Stages 2.2, 2.3, 3.4, 3.6, 5.1, 5.2, 5.5 and
6.7 had left open; Stage 6.9 remains for resource closure on the other
branches. The broker side is implemented and tested here; the shim-side rules
below are requirements for Stages 10–13.

### Why fatal instead of bounded re-association

- **One teardown path, one application-visible state.** Application EOF, a
  lost control connection, a failed reply write and broker shutdown already
  end in the same `close()`. A fatal policy keeps that uniform: every
  association-level failure looks the same to the application and the teardown
  is tested once.
- **The asynchronous model cannot report a re-association.** A covered send
  only queues a frame (Stage 5.2). A transparent re-association would turn the
  next send into a guess — queued, then sent through a new relay or dropped
  with a log line — and would hide from the application that its socket lost
  the association it was using. Once the break is detected and teardown
  completes, the endpoint exposes the failure.
- **No new path to a direct fallback.** `destination()` stays the only place
  that decides between direct and proxied delivery, and it consults
  configuration alone. Every re-association state machine would add a branch
  that handles a proxy failure, which is exactly where a fallback bug could
  hide.
- **Bounded by construction.** Any retry count above zero lets one application
  socket produce several control connections and `UDP ASSOCIATE` handshakes
  against a proxy that is restarting or down. With zero post-break retries a
  restarting proxy sees no recovery retry storm from pxy. Before any relay is
  established, separate application datagrams can still trigger lazy attempts.
- **The relay endpoint is part of the association.** A new association gets a
  new relay UDP socket, so the remote peer would see a new source address and
  port without the application having asked for a new socket.
- **Recovery is explicit.** A new `socket()` is one `ConnectUDP` request;
  with early activation, proxy setup is deferred until a proxied destination
  requires it.

A bounded re-association (for example one automatic `UDP ASSOCIATE` on the
next proxied datagram after a break) was considered and rejected. It would
either revive an association whose endpoint `close()` already closed, or keep a
half-dead association open (relay gone, endpoint alive) with a per-socket retry
counter and state shared across `dup`/`fork` copies, and its outcome would
still be invisible to the application.

### What the broker does on a control break

`watchControl()` (Stage 6.7) reads the control connection until it fails and
enters the same idempotent teardown as local close. If the watcher wins
teardown while the association context is alive, it:

1. cancels the association context (the dead marker),
   closes the application endpoint, the relay control connection and UDP
   socket and the direct socket, and removes the association from
   `Server.associations`;
2. logs one warning unless `quiet` (see Diagnostics);
3. exits. `readApp()`, `readRelay()` and `readDirect()` exit on their closed
   sockets, so every goroutine of the association ends.

If local teardown wins, its control-socket close is not logged as a proxy
failure. After teardown completes:

- `readApp()` has exited, so no further application frame is read. Frames the
  application queued before the teardown are discarded by the kernel together
  with the broker endpoint.
- `ensureRelay()` and `sendDirect()` refuse a canceled association before
  using or creating their sockets. A frame already being processed can race
  teardown: it may fail with the usual `[pxy] datagram failed` line, or already
  have reached the network.
- A frame already handed to the network before the teardown is in flight: a
  proxied datagram went to the relay, a direct one to a destination that
  `destination()` selects as direct by configuration. Neither is rerouted.

### Retry bound

| Situation | Automatic `UDP ASSOCIATE` attempts |
| --- | --- |
| After a control break (this stage) | None: zero retries, no timer, no backoff, no background goroutine. |
| `ConnectUDP` with a proxied non-zero initial default | Exactly one, synchronously inside the request. Failure replies `Failed`, and the shim does not retry (Stage 5.3). |
| Association alive but without a relay yet (first proxied datagram) | Unchanged from Stage 5.1/5.5: at most one attempt per proxied datagram, serialized by `readApp()`. This is lazy setup driven by the application, not recovery: no attempt happens without an application datagram, and it ends with the association. |
| Application creates a new `socket()` | One new `ConnectUDP` request and, for a proxied destination, the usual association setup. This is the only way a new association is created. |

### What the application observes

The application endpoint is the untouched end of a `SOCK_SEQPACKET` pair whose
broker end is closed. The endpoint errors below are kernel results verified by
the Stage 6.8 test; shim-side mapping is a Stage 5.3/5.5 requirement for future
Stages 10–13, not verified by this broker test:

| Covered call on the dead socket | Result |
| --- | --- |
| `sendto`, `sendmsg`, `send`, `write`, `writev` | `EPIPE`, or `ECONNRESET` once when frames the broker had not read were pending at the teardown. Returned unchanged; `MSG_NOSIGNAL` suppresses `SIGPIPE`. Nothing is queued or sent. |
| `recvfrom`, `recvmsg`, `recv`, `read`, `readv` | Frames the broker queued before the teardown are still delivered. After they drain, raw EOF maps to `ECONNRESET` (Stage 5.3). If the kernel reported `ECONNRESET` because unread frames were discarded, that error is delivered first. |
| `poll`, `select`, `epoll` | The endpoint reports hangup: remaining frames stay readable, and reads then fail as above. Exact readiness flags are Stage 13 scope. |
| `connect(IPv4)` | Fails; the shim neither creates nor requests a new association. The errno follows the Stage 5.3 mapping of whichever check reports the dead association first: the endpoint's `ECONNRESET`/`EPIPE`, or `ECONNREFUSED` for a `Failed` validation reply. `getpeername()` keeps the last committed peer. |
| `connect(AF_UNSPEC)`, `getsockname`, `getpeername`, `getsockopt`, `close` | Unchanged (2.3, 2.9): local state only, `close()` returns 0. |
| A new `socket(AF_INET, SOCK_DGRAM)` | Normal activation through a new `ConnectUDP`; proxied traffic requires successful subsequent relay setup. |

Requirements for the shim (Stages 10–13):

- Never send `ConnectUDP` again for an existing socket object, on any path
  (send, receive, `connect`, socket options, event-loop readiness), and never
  replace the fd of an existing socket after activation. The 3.3
  stale-registration caveat therefore never arises for recovery.
- Return the endpoint errors as in Stage 5.3/5.5 without retrying or buffering;
  `SO_ERROR` reporting is Stage 2.8/12.2 scope.
- A dead socket is per socket object: its `dup`/`fork` copies share the endpoint
  and die with it (2.9).

### Diagnostics

In normal mode (`quiet: false`) the broker writes exactly one `WARN`
`[pxy] udp association closed` line per lost association, with
`error=SOCKS5 control connection lost: <control read error>` and
`proxy=<host:port>`. The read error is `EOF` for a closed connection and
contains `read: connection reset by peer` for a reset. Credentials and payload
bytes never appear. A datagram that was being processed during the teardown may
add its usual `[pxy] datagram failed` line with `UDP association is closed`.
Intentional teardown (application close, broker shutdown, failed reply write)
stays silent as in Stage 5.6. In `quiet: true` nothing is logged.

### Limits of break detection

- The policy relies on TCP reporting the break. FIN, RST and local stack errors
  reach the blocked `Read` promptly. The control connection is opened with
  keepalive disabled (`net.Dialer{KeepAlive: -1}`, unchanged), so a proxy that
  disappears without FIN or RST — proxy host crash, network partition, silent
  drop — is not detected: the association stays open and datagrams sent to the
  dead relay are lost like any UDP loss, with no error and no log, until TCP
  reports an error or the application or broker closes the socket. Stage 6.9/7
  may revisit detection; this stage adds no keepalive or probe traffic.
- Teardown is asynchronous to the application. A datagram written just before
  the break can still be accepted locally and then dropped; that is the
  documented asynchronous loss (Stage 5.2), not a negative acknowledgment.
- `readRelay()`/`readDirect()` loop exits that are not caused by a teardown,
  and cleanup of half-created associations, remain Stage 6.9/7 scope.

### No direct fallback

The break changes no routing decision. `destination()` decides per datagram
from configuration (Stage 8), so a proxied destination is never delivered
directly after a break. The direct socket, if the association had one, is
closed together with the association: a socket that legally used a direct route
for some destinations stops serving them too, and the application gets the same
dead endpoint whichever destination it names. The Stage 6.8 test covers a
proxied and a direct destination on the same association.

### Adjustments to earlier wording

- 2.2 and 2.3: a repeated `connect(IPv4)` on a dead association is the error
  variant; an association is never recreated on an existing socket.
- 2.8, 2.9, 3.4 and 3.6: there is no association-recovery fd replacement, so
  the 3.3 stale-registration caveat never applies to recovery.
- 5.1, 5.2 and 5.5: "no automatic recreation yet" is now final — never.
- 5.6: an unexpected control loss logs one warning; other teardown stays
  silent.
- 6.7: the recovery policy deferred to this stage is defined here.

### Code alignment and verification

`internal/broker/udp.go`: `watchControl()` closes the association and logs
through `logControlLost()` if control loss wins teardown;
`ensureRelay()`, `sendDirect()` and `newUDPAssociation()` fail with
`UDP association is closed` once the association is dead, so no relay or direct
socket is created for it. `internal/broker/broker.go`: `proxyAddresses()`
supplies the `proxy` field for `logDatagram()` and `logControlLost()`.
`internal/broker/udp_test.go` (`TestControlBreakIsFatalWithoutRecovery`) uses
an offline mock SOCKS5 server with its own UDP relay socket and a dial
counter and lazy relay creation. For a closed (FIN) and a reset (RST) control connection, each in
normal and quiet mode, it checks that the healthy association reaches a
proxied destination only through the relay, receives the relay's reply and
serves a direct destination; then, after the break, that the association is
dead and removed, holds no relay or direct socket, that `ensureRelay()` refuses
without dialing the proxy, that application sends fail with
`EPIPE`/`ECONNRESET` and reads with `EOF`/`ECONNRESET`, that nothing reaches
the relay, the proxied or the direct destination, that the proxy was dialed
exactly once, that every goroutine exits under `-race`, and that exactly one
log line appears unless `quiet`. Separate tests verify that cancellation cannot
reuse live sockets, local close is not misreported as control loss, and a new
association can establish a fresh relay while the old endpoint remains dead.
Verification: `env -u LD_PRELOAD task test` and ten repeated targeted broker
test runs with `-race`. The environment's proxychains preload must be excluded
because it interferes with unrelated local DNS tests.

## Stage 6.9: control and relay socket cleanup

`UDPAssociate` owns TCP until successful handoff: every error after dialing
uses the same deferred close. `ensureRelay` owns the UDP socket until the
handshake succeeds, closes it on handshake failure, and closes both sockets if
the association has already ended before installation. A live association's
idempotent `close` owns both sockets thereafter. Its handshake context now ends
when either the request or association ends; otherwise `close` could wait for
the handshake timeout while blocked on `relayMu`. `Serve` also cancels active
requests on *any* return, including an independently closed listener, before
waiting for handlers and tearing down associations.

`internal/broker/udp_lifecycle_test.go` uses loopback-only SOCKS5 mocks and
checks TCP EOF and the actual relay UDP socket's Linux `/proc/self/fd` inode:
method and authentication rejection, rejected or invalid replies, truncated
address, zero port, unsupported domain, handshake timeout, request
cancellation and association close during handshake. It also checks early
setup failures, broker cancellation and listener closure both during handshake
and with a live relay; live shutdown closes the direct UDP socket as well,
terminates the application endpoint and waits for the association goroutines.
The existing control EOF/RST tests cover remote loss after handoff.

The common cleanup paths were reviewed for the remaining errors, including
socket allocation, write and deadline failures; individual kernel resource
exhaustion and `SetDeadline` failures were not fault-injected. Broader
association ownership, partial IPC replies and shutdown races remain Stage 7.
Verification: `env -u LD_PRELOAD task test` and ten repetitions of the targeted
`TestUDPRelay...` tests with `-race`.

## Stage 7.1: socketpair endpoint ownership

`newUDPAssociation()` creates a Unix `SOCK_SEQPACKET` pair. The `-a`
(`fds[0]`) end is for the application; `-b` (`fds[1]`) is the broker's end.
The association field named `app` is the **broker** `-b` connection, not the
application descriptor.

| Point | Application `-a` end | Broker `-b` end |
| --- | --- | --- |
| After `Socketpair`, before wrapping | `newUDPAssociation` owns `fds[0]` and closes it on setup failure. | The same function owns `fds[1]` and closes it on setup failure. |
| After wrapping / successful return | `appFile` owns `fds[0]`; successful return transfers its close responsibility to the caller, `handle`. | `brokerFile` initially owns `fds[1]`. `net.FileConn` creates an independent connection copy; `brokerFile` is closed immediately. Once installed, `udpAssociation.app` owns that copy and `a.close()` closes it. |
| `WriteMsgUnix` succeeds | `SCM_RIGHTS` passes a reference to the same socket, not ownership of the sender's fd. The kernel holds an in-flight reference until delivery or disposal; after `recvmsg`, the receiver owns its new fd. `handle` closes `appFile` on return. | The association retains its connection, registered with the server; `readApp` uses it and `a.close()` closes it. |
| `WriteMsgUnix` returns an error | `handle` still owns `appFile` and closes it on return. Any independently delivered reference is not the sender's to close; a receiver must close its own fd on failed RPC. | `handle` calls `association.close()` before returning; this closes the broker connection and removes the association. Even if a receiver holds `-a`, it no longer keeps that association alive. |

Before successful return, validation or initial relay setup failures close the
owned file/connection(s); no ownership is handed to `handle`. These are separate
from failure of the reply write after registration. A successful first write
does not itself prove that the entire stream reply was received or accepted:
the later plain write and partial-reply handling are covered in Stage 7.2.
Application duplicates and inherited descriptors are Stage 7.7. The shim's
generic RPC receive path closes a received descriptor on RPC
failure; the current C shim does not yet invoke it for `ConnectUDP`, so the UDP
receiver/installation is a planned integration rather than an implemented
handoff.

`TestUDPAssociationEndpointOwnership` counts the two named socketpair ends in
`/proc/self/fd`: before handoff, after a real `SCM_RIGHTS` receive and on a
forced reply write failure. It checks the association registry as well as
descriptor cleanup; the successful receive is in the test process.
Verification: `env -u LD_PRELOAD task test` and 50 repetitions of this targeted
test with `-race`.

## Stage 7.2: setup and partial reply failures

`newUDPAssociation` closes both raw fds on either bind failure, closes each
successfully wrapped file (or its raw fd if wrapping failed), and closes the
broker file after `net.FileConn` duplicates it. On conversion/type, initial
relay, or cancellation failure it also closes the remaining application file
and any connection, without registering an association. Socket operation
injection is private to an individual setup call and does not use global state.

After a partial `WriteMsgUnix`, a failed or short remainder closes the association
and the sender's file. A received SCM_RIGHTS copy remains valid but its broker
peer is closed; the receiving RPC must close its copy on incomplete reply.
Successful completion retains the association. Completion of the writes does
not guarantee that the client actually received or accepted the full reply.

`TestUDPAssociationSetupFailures` covers allocation, both binds, file wrapping,
conversion/type, cancelled setup and failed initial relay. It checks raw fd
closure, named endpoint counts and the registry. `TestUDPAssociationPartialReply`
uses a real Unix stream and SCM_RIGHTS, injecting a split first write, first
write error, zero write, failed remainder and short remainder; it checks both
endpoint ownership and receiver-visible EOF.

## Stage 7.3: association IDs and socket names

Each server allocates monotonically increasing nonzero IDs under its mutex,
including IDs consumed by failed setups. On reaching the maximum `uint64`, it
rejects further allocations rather than wrapping and reusing a live or past ID.
Each endpoint is bound in the Linux abstract Unix namespace as
`@pxy-u-<server token>-<ID>-a` or `-b`. Distinct tokens separate servers in
normal operation; a token is not a guarantee of global uniqueness. If tokens
and IDs collide, the kernel rejects the bind and setup fails without replacing
the other association; a subsequent attempt uses a new ID.

Concurrent tests issue 64 real `ConnectUDP` requests across two servers, check
the registered IDs and both actual endpoint names, then close all copies and
rebind every name to verify release. Separate tests force token collision and
concurrent ID exhaustion without requiring an external proxy.

## Stage 7.4: UDP goroutine lifetime

The `Server` owns the association goroutines collectively through `assocWG`;
`Serve` is the production waiter. Tests creating associations directly must
close them and wait themselves. No individual goroutine calls `Wait`: `close`
may run inside any reader, including a failed response write.

| Goroutine | Who starts and registers it | Stop path |
| --- | --- | --- |
| `readApp` | The `ConnectUDP` handler's `newUDPAssociation`, after insertion in `associations` and before the handler returns. | App endpoint EOF/read error, including local close. Its deferred `close` tears down the association. Per-frame validation and send errors do not end the loop. |
| `readRelay` | `ensureRelay`, after successful initial or lazy handshake, under `relayMu`. | Relay UDP read error, including local socket close. A failed app response write also invokes `close`; the resulting socket close ends this loop. An independent UDP read error merely ends this reader, not the association. |
| `readDirect` | `sendDirect`, when creating the direct socket under `directMu`. | Direct UDP read error, including local close, or an app response write failure followed by socket close. An independent UDP read error merely ends this reader. |
| `watchControl` | `ensureRelay`, alongside `readRelay`, under `relayMu`. | TCP control read error/EOF; it invokes `closeWithControlError`. A local close unblocks the read without attributing control loss. Unexpected data is discarded. |

`Serve` cancels its context, waits for request handlers (including initial
relay setup and `readApp` registration), closes registered associations, then
waits on `assocWG`. Initial relay readers can start before map insertion, but
their handler remains active until registration or rollback. Lazy relay and
direct setup normally runs in the counted `readApp`: a positive registration
while `Wait` is active is safe because the group is already nonempty. The
resource mutexes serialize installation against `close`; cancellation is
checked under each mutex, and relay setup rechecks after its interruptible
handshake. If cancellation happens just after a check, setup can still register
a reader while teardown waits for that lock; teardown then closes its socket,
and the existing counted owner ensures that the waiter cannot miss it. The two
relay `Go` calls are separate, not an atomic registration.

Context cancellation alone is not a socket-close callback for a live
association. It marks the association dead and interrupts a pending relay
handshake; `Serve`'s subsequent `closeUDPAssociations`, application EOF,
control error, or explicit `close` closes the endpoints and unblocks reads and
blocked response writes. `close` cancels before acquiring resource locks, closes
the app endpoint before the relay/direct sockets, and does not wait for the
goroutines. The final waiter runs only after the close operations; no guarantee
is made for callers starting untracked setup concurrently with that waiter.

`TestUDPGoroutinesLazyStartAndApplicationEOF` starts a waiter with `readApp`
alive, creates both lazy routes, and checks that EOF closes every resource and
allows the group to finish. `TestUDPGoroutinesStartAfterCancellation` holds
each resource lock across cancellation and verifies a later start cannot
install a resource. `TestUDPGoroutinesParentCancellationRequiresClose` checks
that parent cancellation alone does not close an established endpoint.
`TestUDPGoroutinesUDPReadErrorDoesNotCloseAssociation` joins separately started
UDP readers after socket errors and checks that control EOF, unlike those
errors, closes the association. The tests use only local sockets. Verification:
`GOPROXY=off GOSUMDB=off go test -race ./internal/broker -run TestUDPGoroutines -count=100`,
`go test ./...`, `go test -race ./...`, and `go vet ./...` (all with
`LD_PRELOAD` unset and Go network downloads disabled).

## Stage 7.5: association lock ordering

`closeOnce` serializes teardown, including callers from `readApp`,
`watchControl`, a failed `writeResponse`, and broker shutdown. Inside the
winning call, cancellation and app close precede resource cleanup. The sequence
is `relayMu`, then `directMu`, then `Server.mu` in `removeUDP`; each mutex is
released before the next is acquired. `closeUDPAssociations` snapshots under
`Server.mu` and releases it before calling `close`. Registration likewise
releases `Server.mu` before closing on failure.

`ensureRelay` holds `relayMu` through its handshake and starts the relay
reader and control watcher without waiting for them. Association cancellation
interrupts the handshake before teardown waits for `relayMu`. `sendDirect`
holds `directMu` during socket installation and reader registration, but
releases it before writing. Neither resource lock is held when a reader calls
`close`. `writeResponse` holds only `writeMu` across the app write and releases
it before calling `close` on error. Teardown must not acquire `writeMu`:
closing the app socket instead interrupts a writer blocked by a full queue.
No association goroutine is joined by `close`; `Serve` waits after teardown.
Thus `closeOnce` may wait for a resource mutex, but holders do not wait for
`closeOnce`, and the reply writer does not hold a mutex needed by teardown.
Do not introduce calls to `close` under any of these mutexes or under `Server.mu`.

`TestUDPLockingCloseWithBlockedReplyAndControlError` fills an actual Unix
seqpacket reply queue and drives both the real direct and relay reader loops.
For each reader it forces, in turn, explicit close, control EOF, and a reply
write timeout to win `closeOnce`, while the resource locks delay teardown and
the other close paths run. It checks that the write lock is released, relay
cleanup completes, concurrent close returns and all tracked goroutines exit.
The deadline is test-injected: production has no reply write deadline, so a
live application that stops reading can apply backpressure until a teardown
event closes the socket. These tests do not prove scheduling-independent
correctness for arbitrary future changes or indefinitely blocking external
operations.

## Stage 7.6: `Serve` shutdown ordering

On context cancellation, the listener-close callback and each accepted
connection's close callback run asynchronously. They can run in either order
and race with `AcceptUnix`; a connection already accepted during cancellation
may still get a handler, whose connection and context are then canceled. Once
the accept loop exits, `Serve` cancels its derived context, waits for every
handler it started, snapshots and closes registered associations, and finally
waits for `assocWG` before returning. A handler may finish before acceptance
stops, and an association can independently close earlier on EOF or error:
the ordering describes `Serve`'s own teardown, not a global event sequence.
Closing the listener externally also ends acceptance and triggers this same
derived-context cancellation and cleanup. Cancellation or `net.ErrClosed`
returns nil; another accept error is returned after cleanup.

Waiting for handlers before the association snapshot includes initial relay
setup, rollback, and registration. Lazy reader registration is covered by the
already-counted `readApp` and resource-lock rules in Stage 7.4. A successful
return means the accepted handlers and tracked association goroutines have
finished and the registered associations were closed; it does not join the
`context.AfterFunc` callbacks themselves. The contract assumes one `Serve`
owner and no independent callers creating associations concurrently with
shutdown. It offers no fixed shutdown deadline: a handler, logger, or other
dependency that does not respond to cancellation can delay cleanup.

`TestServeShutdownOrdering` uses a blocked real handler and a separate tracked
goroutine as barriers: it checks listener closure, handler-before-association
cleanup, endpoint closure, registry removal and the final group wait.
`TestServeShutdownConcurrentRequests` sends 16 local `ConnectUDP` requests,
then races 16 more with cancellation. Existing `TestUDPRelayBrokerShutdownClosesSockets` and
`TestUDPRelayBrokerCancellationDuringHandshake` cover both context and listener
shutdown, live relay/direct sockets and an in-flight handshake. All use local
sockets without external services. Linux can report EOF or `ECONNRESET` when
the peer closes with unread seqpacket data.

Verification with `LD_PRELOAD` unset and downloads disabled:
`go test -race ./internal/broker -run '^TestServeShutdown' -count=100`,
`go test ./...`, `go test -race ./...`, and `go vet ./...`.

## Stage 7.7: last application descriptor

With the broker and other teardown triggers still running normally, the
application socketpair endpoint stays alive while any descriptor referring to
it remains open. After the final reference is closed, `readApp` observes the
peer closure; its deferred `close` cancels the association, closes its
resources, removes its registry entry, and lets `assocWG` finish. This is an
asynchronous consequence of the kernel socket lifetime, not a notification
from the shim. Broker shutdown, a lost control connection, or a failed broker
reply can terminate an association earlier.

`TestUDPAssociationLastApplicationFD` exercises Linux `dup` and a child process
in both close orders: the parent or the child holds the final reference. After
each early close, a datagram through a remaining endpoint must reach a local UDP
receiver and the exact association must remain registered. After the last
close, the test waits for all association goroutines, checks the registry and
context, counts both named socketpair fds in the broker process, and verifies
the broker and direct UDP sockets are closed. Child commands and replies are
pipe barriers with a bounded process context, not sleeps.

The child is launched by fork+exec with the endpoint in `ExtraFiles`: it shares
the same kernel open-file description, so it tests the broker's last-reference
semantics across processes. It does **not** test shim memory, `pthread_atfork`
handlers, or the behavior of an application between fork and exec. The original
and duplicated parent fds are marked close-on-exec in the test so only the
explicitly passed child fd survives exec.

Verification with `LD_PRELOAD` unset and downloads disabled:
`go test -race ./internal/broker -run '^TestUDPAssociationLastApplicationFD$' -count=20 -timeout=180s`,
`go test ./...`, `go test -race ./...`, and `go vet ./...`.

## Stage 7.8: association and queue limits

The current broker deliberately has **no configured association-count limit**
or fixed queue length. Its effective capacity depends on available resources in
each process and Linux network namespace; it is not a number that can be
deduced from the configured proxy alone. This documents the existing design
rather than adding a global constant.

- Each live association has one broker-side Unix `SOCK_SEQPACKET` descriptor
  and one application-side endpoint descriptor after handoff. During setup,
  both ends are in the broker and `net.FileConn` duplicates the broker end
  temporarily, requiring three available broker fd slots at that instant.
  The control RPC and concurrent requests need further descriptors. A live
  proxy relay additionally holds one broker UDP and one TCP control fd;
  a used direct route holds another broker UDP fd. Route selection temporarily
  opens a UDP fd. Duplication, fork, a planned shim bind-reservation fd, and
  the application's other files add further process-specific pressure.
- Linux `RLIMIT_NOFILE` is one greater than the largest fd number the process
  may allocate, not an association quota. The broker and application have
  separate fd tables and limits; inspect `/proc/<pid>/limits` and
  `/proc/<pid>/fd`. Other open fds and concurrent setup mean there is no
  reliable formula equating this limit to a usable association count.
  System-wide open-file exhaustion can produce `ENFILE` (`fs.file-max` and
  `/proc/sys/fs/file-nr`); `/proc/sys/fs/nr_open` caps raising the hard
  `RLIMIT_NOFILE`. Kernel memory, process address space, container/cgroup
  memory, proxy capacity and UDP port availability can be tighter.
- A handed-off fd also consumes the receiver's fd limit. Linux can discard
  excess received `SCM_RIGHTS` fds and set `MSG_CTRUNC`; since Linux 4.5 an
  unprivileged sender can also hit `ETOOMANYREFS` when too many fds are in
  flight against `RLIMIT_NOFILE`. These are separate from socketpair creation.
  The planned shim must reject missing/truncated rights, not fall back to a
  native socket; its implementation and end-to-end tests remain future work.
- IDs are monotonically allocated from 1 to `2^64-1` per broker, including
  attempts that later fail. At exhaustion creation returns an error rather
  than wrapping or reusing an ID. This is an identifier lifetime bound, not a
  practical simultaneous-association limit (Stage 7.3).
- For each direction the Linux AF_UNIX sender's `SO_SNDBUF` controls kernel
  send-memory accounting; `SO_RCVBUF` has no effect for AF_UNIX. The initial
  send-buffer default and unprivileged setting ceiling are
  `/proc/sys/net/core/wmem_default` and `wmem_max`; Linux doubles a requested
  `SO_SNDBUF` for accounting and returns the doubled value through
  `getsockopt`. The number and total payload bytes of records that fit depend
  on kernel bookkeeping, record size and kernel version, not just the reported
  byte value. The Stage 3 experiment is an observation, not a universal queue
  limit. UDP relay/direct sockets have their own kernel buffers, subject to
  UDP memory pressure and port allocation (`ip_local_port_range` and reserved
  ports); proxy, network-device and network queues have separate limits.
- Broker user-space memory is bounded **per association**, not globally:
  `readApp` uses 65544 bytes; each active relay/direct reader uses 65536
  bytes; up to two reply frames can coexist while the relay and direct readers
  contend for `writeMu`. Goroutine stacks, association/map state, Go allocation
  overhead and kernel buffers are additional. No per-datagram goroutines or
  unbounded application-level datagram queue are added. Total resource usage
  still grows with the number of associations; OOM or a cgroup kill can
  terminate the process instead of yielding a recoverable error.

On recoverable setup failure the broker returns `Failed` without an fd and
closes partial resources; protocol v1 carries no errno. A lazy proxied send
failure drops and logs the datagram without opening a direct socket, and a
later datagram may retry. Queue-full nonblocking writes return `EAGAIN` without
closing the association; after the reader drains, retry can succeed. In the
reverse direction `writeResponse` can block until the application drains or
the association is closed; closing unblocks it. A successful frame write is
not a network delivery guarantee. These are broker/kernel observations, not
proof that the still-unimplemented shim exposes the planned application errno.

`TestUDPAssociationFDExhaustion` runs a separate exec child with its soft
`RLIMIT_NOFILE` reduced to at most 128 and fills only that child's fd table.
It checks actual `EMFILE` from socketpair, failed `ConnectUDP` without rights,
lazy relay allocation and its asynchronous proxied path, absence of a packet
at a local target, `net.FileConn` duplication failure with both socketpair
ends closed, recovery after releasing fds, registry and fd cleanup.
`TestUDPAssociationQueueExhaustion` bounds only its own socket buffers: it
fills both directions, checks `EAGAIN`, association survival, retry after
drain, blocked reply-writer release on close, cleanup, and no direct packet.
The tests do not exhaust system-wide files, memory, UDP ports or `SCM_RIGHTS`
in-flight limits, and do not test shim hooks.

Linux references: [getrlimit(2)](https://man7.org/linux/man-pages/man2/getrlimit.2.html),
[unix(7)](https://man7.org/linux/man-pages/man7/unix.7.html),
[socket(7)](https://man7.org/linux/man-pages/man7/socket.7.html) and
[udp(7)](https://man7.org/linux/man-pages/man7/udp.7.html).
Other OS implementations may differ and are not supported by this project.

Verification with `LD_PRELOAD` unset and downloads disabled:
`go test -race ./internal/broker -run '^TestUDPAssociation(FDExhaustion|QueueExhaustion)$' -count=10 -timeout=120s`,
`go test ./...`, `go test -race ./...`, and `go vet ./...`.

## Stage 7.9: concurrent shutdown and relay creation

`TestUDPShutdownConcurrentRepeatedClose` holds `relayMu` after a close has
canceled the association, starts 16 more closes and a registry-wide close,
then cancels `Serve` and closes its listener before releasing the lock. It
checks completion of all callers, repeated close after shutdown, `assocWG`,
registry and resource fields, EOF on the TCP control and application endpoint,
and closure of the relay and direct UDP sockets.

`TestUDPShutdownDuringLazyRelayHandshake` uses an already registered
association and pauses its `readApp` during SOCKS5 negotiation on the first
proxied datagram. Separately canceling `Serve` and closing its listener must
finish shutdown, close the control TCP connection and in-flight relay UDP
socket, close an already active direct UDP socket and the application endpoint,
empty the registry, and join `assocWG`. The UDP socket is identified by its
Linux `/proc/self/fd` inode while the handshake is paused.

These supplement the existing repeated-close, lock-order and *initial* relay
handshake tests; they do not prove every possible scheduling interleaving or
exercise the not-yet-implemented UDP shim. Verification with `LD_PRELOAD`
unset and downloads disabled: `go test -race ./internal/broker -run
'^TestUDPShutdown' -count=100 -timeout=180s` and `task test`.

## Stage 8.1: existing IPv4 destination order

The existing `Server.destination()` is shared by TCP `Connect` and the UDP
broker. No routing behavior was changed for this check. Reading `broker.go`
and `config.go` establishes this order:

1. A matching `ips` mapping returns its hostname, the original port and a
   proxy route immediately. Otherwise, with `ProxyDNS` enabled, an unmapped
   address contained in the configured `RemoteSubnet` IPv4 prefix (default
   `198.18.0.0/15`) returns an error.
2. A matching `local` entry returns the original IPv4 and port as direct,
   before DNAT and localnet.
3. For other IPv4 addresses, apply at most one DNAT: matching port-specific
   rules take priority over address-only rules, regardless of declaration
   order; within either class, the first matching rule wins. A zero target port
   preserves the original port. DNAT is not applied recursively.
4. Match `localnet` against the resulting IPv4 and port. Any matching rule
   selects direct; port zero in a localnet rule matches any port. If none
   matches, select proxy.

`destination()` itself does not reject port zero. The TCP `Connect` handler
rejects a zero resulting port; for a direct result it replies with the
rewritten IPv4 and port, without a passed descriptor.

`TestDestinationOrdinaryIPv4` covers ordinary proxy/direct addresses and
ports, port-specific localnet, overlapping DNAT priority and declaration order,
non-recursive rewrite and routing after rewrite. `TestConnectOrdinaryIPv4DirectReply`
checks the rewritten direct TCP reply and zero-port rejection. These are
offline broker tests, not tests of UDP delivery. The DNS mapping, localname and
hosts paths and the fuller DNAT/UDP scenarios remain separate checks in
Stages 8.2–8.8.

Verification with `LD_PRELOAD` unset and Go downloads disabled:
`go test ./internal/broker -run '^(TestDestinationOrdinaryIPv4|TestConnectOrdinaryIPv4DirectReply)$' -count=1`
and `task test` (including build, checks, all tests and race tests).

## Stage 8.2: synthetic IPv4 to SOCKS5 domain

`TestUDPLookupSyntheticIPv4ToSOCKS5Domain` calls `Lookup` on a mixed-case
hostname with a trailing dot and checks that the normalized spelling returns
the same synthetic IPv4. It feeds that IPv4 into both an initial-default UDP
association and an explicit-destination application frame. A local mock SOCKS5
proxy performs UDP ASSOCIATE; its relay checks the actual datagram bytes:
zero RSV and FRAG, domain ATYP and length, the normalized hostname, original
big-endian port and unchanged binary payload. A localnet matching the synthetic
subnet must not cause a direct route, and no direct UDP socket is created.

The test clears hosts entries, disables localname rules, uses only loopback
proxy addresses and passes an already-canceled lookup context; it does not
require real DNS or external network access. It checks outgoing traffic only,
not relay responses or other DNS and routing cases. No implementation change was
needed.

Verification with `LD_PRELOAD` unset and Go downloads disabled:
`go test ./internal/broker -run '^TestUDPLookupSyntheticIPv4ToSOCKS5Domain$' -count=100 -timeout=120s`,
the same test with `-race -count=30`, `go test ./...`, and
`go test -race ./internal/broker`.

## Stage 8.3: unknown synthetic IPv4

With `ProxyDNS` enabled, an unmapped IPv4 in `RemoteSubnet` returns
`unknown synthetic DNS address` before `local`, DNAT or localnet routing.
An initial `ConnectUDP` default fails synchronously, without an fd or registered
association. For an explicit datagram on an existing association, `readApp`
logs a routing failure unless quiet, drops the datagram without an application
error frame, and keeps the association open. With `ProxyDNS` disabled, the same
unmapped IPv4 is an ordinary address and follows the usual routing rules; the
subnet alone does not cause a rejection.

`TestDestinationUnknownSyntheticIPv4` checks the error and precedence over
local, DNAT and localnet, plus the disabled-`ProxyDNS` routes.
`TestUDPUnknownSyntheticDefaultRejected` checks the setup error and the actual
`ConnectUDP` reply, no association, proxy connection, or UDP packet.
`TestUDPUnknownSyntheticDatagramRouting` sends frames through a real Unix
association with an established mock SOCKS5 relay: it verifies the drop for
both a matching localnet and a proxy route, quiet/normal diagnostics, no
application error frame, and no packets at either the loopback direct target or
relay. Positive disabled-`ProxyDNS` cases verify actual direct and proxy
delivery. A subsequent relay marker is a processing barrier; bounded UDP and
application read deadlines check for unexpected packets after that barrier.
The tests use `127` as an artificial synthetic subnet to observe direct traffic
on loopback and do not use external DNS or networks. No implementation change
was needed.

Verification with `LD_PRELOAD` unset and Go downloads disabled:
`go test -race ./internal/broker -run '^(TestDestinationUnknownSyntheticIPv4|TestUDPUnknownSyntheticDefaultRejected|TestUDPUnknownSyntheticDatagramRouting)$' -count=10 -timeout=120s`,
`go test ./... -timeout=180s`, and
`go test -race ./internal/broker -timeout=180s`.

## Stage 8.4: localname, hosts and shared addresses

`Lookup` checks `localname` first, even when proxy DNS is disabled or the
broker's hosts snapshot contains the name. The system resolver supplies IPv4
addresses; the first is returned and every returned IPv4 is added to the
broker-wide `local` set. Errors and empty results fail the lookup without
marking addresses. These marks have no per-name or per-port association and
are not removed during the broker's lifetime. Consequently a literal IPv4,
another hostname, or a hosts alias sharing a marked address also routes direct,
before DNAT and localnet. A later lookup can change the route of an already
known real IPv4. Both TCP and UDP use `destination`.

With proxy DNS enabled, a non-`localname` hosts entry returns its stored IPv4
without adding it to `local`. It follows DNAT and localnet, or proxy otherwise;
sharing an IPv4 previously marked by `localname` instead makes it direct.
With proxy DNS disabled, non-`localname` lookup returns `Direct` to the
application before consulting the hosts snapshot. Mapped synthetic addresses
and the unknown-synthetic-subnet error take precedence over `local`, even when
the system resolver returned the same IPv4.

The offline tests inject a per-server resolver function and parse a controlled
hosts fixture using the same parser as startup, replacing the real snapshot.
They do not modify or rely on the host's `/etc/hosts`, resolver configuration,
or network DNS. This tests broker behavior given resolver results, not the
system resolver's platform-specific ordering or sources. The production
default remains `net.DefaultResolver.LookupIP`.
`TestLookupLocalNameMarksEveryIPv4`, `TestLookupLocalNameFailureDoesNotMarkAddresses`,
`TestLookupHostsSnapshotRouting`, and `TestLookupLocalNameSyntheticCollision`
cover lookup precedence, multiple results, failure, hosts and synthetic
collisions. `TestUDPLookupHostsLocalNameSharedIPv4` observes an actual
loopback SOCKS5 relay datagram before the localname lookup and direct UDP
delivery to both returned addresses afterwards; an unrelated hosts address
still reaches the relay. It also checks the direct TCP Connect reply for the
shared address. No routing behavior was changed.

Verification with `LD_PRELOAD` unset and Go downloads disabled: the five tests
above with `go test -race ./internal/broker -run '^(TestLookupLocalNameMarksEveryIPv4|TestLookupLocalNameFailureDoesNotMarkAddresses|TestLookupHostsSnapshotRouting|TestLookupLocalNameSyntheticCollision|TestUDPLookupHostsLocalNameSharedIPv4)$' -count=30 -timeout=120s`,
`go test ./... -timeout=180s`, and `task test` (including build and all race
tests).

## Stage 8.5: DNAT with/without ports and localnet on rewritten destinations

For UDP, each explicit or default destination passes through the same
`destination()` logic as TCP: `local` lookup, synthetic DNS validation, one
non-recursive DNAT rewrite, then `localnet` matching against the rewritten IPv4
and resulting port. Port-specific DNAT rules (`from` with a port) win over
address-only rules regardless of declaration order. A DNAT target without a
port preserves the incoming datagram port; a target with a port replaces it.
A non-matching rule by source address or source port leaves both proxied and
direct routes unchanged.

Reply source mapping reverses DNAT for both routes before a broker-to-application
frame is written (Stages 9.7 and 9.8). A reply source IPv4/port matches a rule
when the IPv4 equals the rule's `to` address and the port equals its effective
rewritten target port: `to`'s explicit port when non-zero; otherwise the rule's
`from` port for a port-specific rule (`from` has a port), matching forward port
preservation; or any port for an address-only rule with no target port. A match
maps the source back to the rule's `from` address and its `from` port when
non-zero, otherwise the reply port is preserved. This keeps an application's
logical source (including an exact connected-peer match on the original `from`
address and port) consistent with the destination it used, for example a request
to `203.0.113.7:443` rewritten to `127.0.0.2:port` reports replies from
`127.0.0.2:port` as `203.0.113.7:443`. Port-specific rules are checked before
address-only rules regardless of declaration order, with declaration order
breaking ties within each class, mirroring forward `Rewrite`. Because the broker
is stateless with no per-flow request/reply correlation, when multiple rules
share the same target address/port the first matching rule in that priority
order wins; a reply cannot identify which rule rewrote its request. With no
matching rule the reply source is unchanged. In `readRelay()`, reverse DNAT runs
after the Stage 9.7 `responseIP()` mapping and only for a literal IPv4 reply
source (including IPv4-mapped IPv6); a known hostname mapped to a synthetic IPv4
keeps that synthetic source because hostname destinations bypass forward DNAT.

`TestUDPDNATPortSpecificDirect` observes actual direct UDP delivery to a
loopback target rewritten in address and port, for both an explicit application
frame and the association's initial default. `TestUDPDNATAddressOnlyPreservesPort`
sends to two original ports and verifies that the address-only rewrite delivers
each datagram to the same port at the new address, with no relay datagram or
proxy connection. `TestUDPDNATPortSpecificWinsOverAddressOnly` declares the
address-only rule first and verifies that port 443 uses the port-specific target
while port 444 still uses the general target. `TestUDPDNATLocalnetUsesRewrittenAddress`
covers both directions: rewritten loopback targets in `localnet` go direct even
when the original is not local, while an original localnet address rewritten to
a non-local IPv4 goes through the mock SOCKS5 relay with the rewritten
address/port and creates no direct UDP socket. `TestUDPDNATNonmatchingRuleKeepsRoute`
verifies that mismatching port and source address still reach the relay with
the original destination, and that an unrelated direct destination remains
direct.

The routing tests use only loopback UDP sockets, a local mock SOCKS5 proxy and
bounded read deadlines; they do not use external DNS or network. They observe
outgoing datagrams and direct/proxy routing, not multiple mixed destinations in
one association or the C shim. No implementation change was needed for forward
routing.

Reverse DNAT reply-source mapping is implemented by `reverseDNAT()` in
`internal/broker/udp.go`. `TestUDPDNATReverseDirectReplySource` proves a direct
reply maps back to `from`/`from` port for a connected-style initial default and
leaves a non-matching reply port unchanged. `TestUDPDNATReverseRelayReplySource`
proves the same over the mock SOCKS5 relay for a literal IPv4 reply and leaves
non-matching port and address unchanged. `TestUDPDNATReverseAddressOnlyPreservesPort`
proves an address-only rule maps the target IPv4 back while preserving the reply
port, including a different reply port. `TestUDPDNATReversePriorityAmbiguity`
proves a port-specific rule wins over an earlier address-only rule for the same
target, declaration order breaks ties, specific rules with no target port match
only `from` port, and the first matching rule wins under a shared target.
`TestUDPDNATReverseKeepsSyntheticHostnameReply` proves a known hostname's
synthetic reply source is not reverse-mapped even when a DNAT target matches it.

Verification with `LD_PRELOAD` unset and Go downloads disabled:
`go test ./internal/broker -run 'TestUDPDNAT|TestUDPResponseIP|TestReadRelay' -count=1 -timeout=120s`,
`go test ./internal/broker -run '^TestUDPDNAT' -count=1 -timeout=120s`,
`go test ./internal/broker -run '^(TestUDPDNAT|TestDestinationOrdinaryIPv4|TestConnectOrdinaryIPv4DirectReply)' -count=20 -timeout=180s`,
and the same selection with `-race` and `-count=20`.

## Stage 8.6: direct UDP socket creation, lifetime, destinations and reply source

The broker creates a direct UDP socket lazily, only when `readApp()` routes
the association's first direct datagram through `sendDirect()`. Association
creation with an initial direct default does not create it, and a direct route
needs no proxy configuration, relay socket, or proxy connection. The socket is
a normal unconnected IPv4 UDP socket bound to wildcard `0.0.0.0` and an
ephemeral port, stored in `udpAssociation.directUDP` under `directMu`.

There is at most one direct socket per association. Every later direct
datagram reuses the same socket regardless of destination IPv4 address or
port; it is not replaced per destination. A `readDirect()` reader reports
each received datagram's actual UDP sender address and port in the
broker-to-application frame's source header, even when that sender differs
from the destination used for the request. Since the socket is unconnected,
the broker does not filter direct replies by destination; this is the final
transport contract, with logical connected-peer filtering left to the C shim
as fixed in Stage 9.8.

The direct socket lives with the association and is closed on every
association teardown path (`close()`/`closeOnce`): application endpoint
EOF/close of the last application descriptor, explicit association close,
control-connection loss, and broker shutdown. It is not recreated after
closure. A proxy-only association (initial proxied default, explicit proxied
frames, or relay replies) creates no direct socket.

`TestUDPDirectSocketLazyCreationAndDestinations` sends from one association
to three loopback direct destinations (two different ports on `127.0.0.1` and
another on `127.0.0.2`), checks lazy creation and reuse of the same wildcard
socket, verifies each reply payload and source address, and checks a reply
sent from a different address/port than the request destination. It then
closes the last application endpoint and verifies the association is removed
and the direct socket is closed. `TestUDPDirectSocketClosedWithAssociation`
checks the explicit `close()` path for a direct-only association.
`TestUDPProxyOnlyAssociationHasNoDirectSocket` checks both an initial proxied
default and explicit proxied destination with a local mock SOCKS5 proxy and
verifies no direct socket exists after setup, request, or reply.

The tests use only loopback UDP sockets, a local mock SOCKS5 proxy, and bounded
deadlines; they do not use external DNS or network and need no implementation
change. They observe broker socket lifetime and direct delivery, not the later
C-shim connected-peer filtering (Stage 9.8/11) or relay source validation
(Stage 9.6).

Verification with `LD_PRELOAD` unset and Go downloads disabled:
`go test ./internal/broker -run '^(TestUDPDirectSocketLazyCreationAndDestinations|TestUDPDirectSocketClosedWithAssociation|TestUDPProxyOnlyAssociationHasNoDirectSocket)$' -count=20 -timeout=120s`,
the same selection with `-race` and `-count=50`,
`go test ./internal/broker -count=1 -timeout=180s`,
`go test -race ./internal/broker -count=1 -timeout=240s`,
`go test ./... -count=1 -timeout=240s`, and
`go test -race ./... -count=1 -timeout=300s`.

## Stage 8.7: proxy hostname preservation and `dns.proxy: false`

For the proxy route, the broker preserves a destination hostname through
`destination()` into `socks5UDPDatagram()` when the synthetic DNS map has a
reverse mapping (`ips`). Such a mapping is created by `Lookup` only with
`ProxyDNS` enabled. Both initial-default and explicit-destination frames then
encode SOCKS5 UDP domain `ATYP=3` with the normalized lowercase hostname (no
trailing dot), its length byte, the big-endian port and the unchanged payload,
instead of the synthetic IPv4; no direct UDP socket is created. The shared
`destination()` path means the TCP `Connect` contract is unchanged.

Local resolutions are deliberately not presented as remote DNS:

- With `ProxyDNS` enabled, a non-`localname` `/etc/hosts` snapshot entry returns
  its stored IPv4 and is not marked direct. If routing selects the proxy, the
  SOCKS5 UDP datagram uses IPv4 `ATYP=1` with that stored address and port, not
  the hosts hostname, because the address already came from local resolution.
- With `ProxyDNS` disabled, a non-`localname` `Lookup` returns `Direct` with a
  zero IPv4 before consulting the hosts snapshot, creates no synthetic mapping,
  and `Reverse` for that locally resolved IPv4 stays `Direct` with an empty
  name. When the application sends that locally resolved IPv4 to a proxied
  destination, the SOCKS5 UDP datagram uses IPv4 `ATYP=1`, never a domain name.
- `localname` still resolves through the system resolver even with
  `ProxyDNS` disabled and returns `OK` with the resolved IPv4, but every
  returned IPv4 is marked in `local`, so the UDP route is direct (actual
  loopback delivery, direct UDP socket, no relay connection or datagram).

`TestUDPProxyKnownHostnameDomain` covers the synthetic hostname mapping and
observes the exact domain-ATYP relay bytes. `TestUDPProxyHostsSnapshotStaysIPv4`
covers a local hosts snapshot on a proxied destination. Both clear the hosts
snapshot and use an injected resolver/canceled lookup context to avoid real
DNS. `TestUDPProxyDNSDisabledLocalResolution` covers the disabled-`ProxyDNS`
hosts/non-localname proxy IPv4 datagram and reverse-reply status, plus a
`localname` direct loopback delivery. All use only `127.0.0.1` loopback sockets,
the local mock SOCKS5 UDP relay and bounded deadlines. They observe outgoing
datagrams, routing and reverse status only, not relay responses, real
`/etc/hosts` loading, the platform resolver, the C shim or later stage checks.
No implementation change was needed.

Verification with `LD_PRELOAD` unset and Go downloads disabled:
`go test ./internal/broker -run '^(TestUDPProxyKnownHostnameDomain|TestUDPProxyHostsSnapshotStaysIPv4|TestUDPProxyDNSDisabledLocalResolution)$' -count=20 -timeout=120s`,
the same selection with `-race -count=30 -timeout=180s`,
`go test ./... -count=1 -timeout=240s`, and
`go test -race ./internal/broker -count=1 -timeout=240s`.

## Stage 8.8: alternating direct and proxy routes on one association

`readApp()` routes each datagram independently on the same association and
application endpoint descriptor. With only `127.0.0.1/32` in `localnet`,
datagrams to `127.0.0.1` take `sendDirect()` and the lazy direct UDP socket,
while datagrams to `127.0.0.2` take `sendProxied()` and the SOCKS5 relay even
though both destinations are loopback. Explicit-destination frames override an
initial association default per datagram without replacing the default or
either lazily created socket. A proxied datagram does not create the direct
socket and does not change an existing one, and the destination does not leak
between routes. Replies from the direct peer and the relay are delivered to the
same application endpoint with their respective source IPv4/port in the frame
header and the association's `writeMu` serialization. The TCP `Connect`
contract is unaffected.

`TestUDPAlternatingDirectAndProxyRoutes` exercises four alternating rounds in
three variants: no initial default, an initial direct default overridden by
explicit proxy frames, and an initial proxy default overridden by explicit
direct frames. It verifies that the direct target receives only direct
payloads, the mock relay receives only proxy payloads with the correct SOCKS5
destination, both reply paths return the correct payload and source header,
the proxy is dialed only once, the direct socket is created lazily, reused and
unchanged across proxy sends, and no extra datagram reaches the proxy target,
direct target or relay (including the proxy target as a direct-socket leak
detector). All traffic uses loopback sockets, the local mock SOCKS5 relay and
bounded deadlines; no external network or DNS is used and no implementation
change was needed. The test covers broker routing for one application
descriptor, not the C shim, concurrent application writers or relay response
source validation (Stages 9.6/9.8 and 11).

Verification with `LD_PRELOAD` unset and Go downloads disabled:
`go test ./internal/broker -run '^TestUDPAlternatingDirectAndProxyRoutes$' -count=20 -timeout=120s`,
the same selection with `-race -count=50 -timeout=180s`,
`go test ./... -count=1 -timeout=240s`, and
`go test -race ./internal/broker -count=1 -timeout=240s`.

## Stage 9.1: IPv4 SOCKS5 UDP datagram encoding

`socks5UDPDatagram()` in `internal/broker/udp.go` encodes a literal IPv4
destination with the RFC 1928 UDP request header followed by the payload
unchanged. For a `host` for which `net.ParseIP(host).To4()` succeeds, the bytes
are:

| Offset | Size | Field | Value |
| --- | --- | --- | --- |
| 0 | 2 | `RSV` | `0x00 0x00` |
| 2 | 1 | `FRAG` | `0x00` |
| 3 | 1 | `ATYP` | `0x01` (IPv4) |
| 4 | 4 | `DST.ADDR` | The four IPv4 octets in network order, not reversed. |
| 8 | 2 | `DST.PORT` | Unsigned 16-bit big-endian port (`0x0102` → `01 02`, `65535` → `ff ff`, `0` → `00 00`). |
| 10 | n | payload | Exact copy of the input payload; `n >= 0`, so nil and empty payloads produce a 10-byte datagram and arbitrary binary bytes are unchanged. |

The total length is exactly `10 + len(payload)`, and encoding does not modify the
input payload. No implementation defect was found and the function keeps its
existing `[]byte` contract without an error return. The IPv4 path covers
unspecified, loopback, ordinary and broadcast addresses.

`TestSOCKS5UDPDatagramIPv4` in `internal/broker/udp_test.go` is a deterministic
table-driven test with no sockets or external network; it lives in package
`broker` because `socks5UDPDatagram()` is unexported there. It checks the exact
whole datagram and each header field for `RSV`, `FRAG`, `ATYP`, octet order,
big-endian port (`0`, `0x0102`, `1`, `0x1234`, `65535`), correct length, empty
and binary payloads, and that the input payload is not mutated. Coverage is
limited to literal IPv4 encoding: domain `ATYP=3` (9.2), maximum payload sizes
(9.3), parser errors such as unsupported `ATYP`/`FRAG` (9.4/9.5), relay traffic
and the C shim are outside this check.

Verification with `LD_PRELOAD` unset:
`go test ./internal/broker -run '^TestSOCKS5UDPDatagramIPv4$' -count=20 -timeout=120s`,
`CGO_ENABLED=1 go test -race ./internal/broker -run '^TestSOCKS5UDPDatagramIPv4$' -count=20 -timeout=180s`,
`go test ./... -count=1 -timeout=240s`, and
`go test -race ./... -count=1 -timeout=300s`.

## Stage 9.2: domain SOCKS5 UDP datagram encoding

For a `host` that is not a literal IPv4 address (`net.ParseIP(host).To4()`
returns nil), `socks5UDPDatagram()` uses domain `ATYP=3`. A valid domain has
byte length `1..255` and the encoded bytes are:

| Offset | Size | Field | Value |
| --- | --- | --- | --- |
| 0 | 2 | `RSV` | `0x00 0x00` |
| 2 | 1 | `FRAG` | `0x00` |
| 3 | 1 | `ATYP` | `0x03` (domain name) |
| 4 | 1 | `DST.ADDR` length | `N = len(host)` in bytes (`1..255`). |
| 5 | `N` | `DST.ADDR` | The exact bytes of `host`, with no lowercasing, normalization, trailing-dot removal or other rewriting. |
| `5+N` | 2 | `DST.PORT` | Unsigned 16-bit big-endian port. |
| `7+N` | n | payload | Exact copy of the input payload, including nil/empty and arbitrary binary bytes. |

The total length is exactly `7 + N + len(payload)` and the input payload is not
mutated. Because `N` is a byte count, `len(host)` measures UTF-8 bytes, not
runes.

`socks5UDPDatagram()` keeps its existing `[]byte` contract without an error
return and does not itself validate the domain length; converting an
unchecked length to `byte` would wrap `256` to `0`. The enforcement point is
`sendProxied()`, which rejects an empty name (`len(host) == 0`) and any name
longer than 255 bytes with `SOCKS5 UDP domain length <N> out of range` before
calling `socks5UDPDatagram()` or `ensureRelay()`. Thus an invalid or
unsupported length fails with the actual length, creates no relay socket, and
never reaches the one-byte conversion. No implementation defect was found.

`TestSOCKS5UDPDatagramDomain` is a deterministic table-driven offline test in
`internal/broker/udp_test.go`; it checks exact whole-datagram bytes and every
header field for domains of length 1, ordinary ASCII, mixed case and a trailing
dot, UTF-8 multibyte text, and the maximum length 255, with ports `0`, `1`,
`0x0102`, `0x1234`, `65535`, nil/empty/binary/ASCII payloads, and unchanged
input bytes. `TestSOCKS5UDPDatagramDomainLengthRejectedBeforeByteConversion`
checks empty, 256-byte and 300-byte names through `sendProxied()`: the error
reports 0, 256 and 300 respectively and no relay resources are created.
Coverage is limited to encoding and length rejection; maximum payload sizes
(9.3), parser errors (9.4/9.5), relay traffic and the C shim are outside this
check.

Verification with `LD_PRELOAD` unset:
`go test ./internal/broker -run '^(TestSOCKS5UDPDatagramIPv4|TestSOCKS5UDPDatagramDomain|TestSOCKS5UDPDatagramDomainLengthRejectedBeforeByteConversion)$' -count=20 -timeout=120s`,
`CGO_ENABLED=1 go test -race ./internal/broker -run '^(TestSOCKS5UDPDatagramDomain|TestSOCKS5UDPDatagramDomainLengthRejectedBeforeByteConversion)$' -count=20 -timeout=180s`,
`go test ./... -count=1 -timeout=240s`, and
`go test -race ./... -count=1 -timeout=300s`.

## Stage 9.3: empty datagrams and maximum payload by address type

The wire contract from Stages 3.2 and 4.5 is unchanged: `udpMaxPayload = 65507`
is the largest IPv4 UDP wire datagram, and the SOCKS5 UDP request header
consumes part of it. The 8-byte IPC frame header is additional and does not
consume the network budget. For a payload of `P` bytes and domain name of `N`
bytes (`1..255`):

| Address type | SOCKS5 header | Max application payload | Max wire datagram | Max IPC frame | Empty datagram |
| --- | --- | --- | --- | --- | --- |
| Direct IPv4 | `0` | `65507` | payload only | `65515` | 8-byte frame |
| SOCKS5 IPv4 | `10` (`RSV+FRAG+ATYP+IPv4+port`) | `65497` (`65507-10`) | `65507` (`10+P`) | `65505` (`8+65497`) | 10-byte wire datagram, 8-byte frame |
| SOCKS5 domain, `nameLen = N` | `7+N` (`RSV+FRAG+ATYP+len+name+port`) | `65500-N` (`65499`..`65245`) | `65507` (`7+N+P`) | `65508-N` (`65507`..`65253`) | `7+N`-byte wire datagram, 8-byte frame |

- `socks5UDPDatagram()` keeps its exact `[]byte` contract: it returns
  `headerLen + len(payload)` bytes (`10+P` for IPv4, `7+N+P` for a domain),
  copies nil/empty payloads as header-only datagrams, and neither truncates nor
  mutates the input. `sendProxied()` enforces `P + headerLen <= 65507` after
  validating the domain length `1..255`, returning `syscall.EMSGSIZE` before
  creating or using relay resources when one byte over the limit.
- The IPC read/allocation ceilings remain `udpMaxDatagram = 65536` and
  `readApp()` frame buffer `8 + 65536 = 65544`, covering the largest valid
  frame (`65515`) and relay/direct packet (`65507`) without truncation.
  `udpMaxPayload` and `sendProxied()` comments in `internal/broker/udp.go` now
  spell out the 10-byte IPv4 and `7+N`-byte domain header accounting; no
  implementation behavior changed because no defect was found.
- Direct IPv4 empty and maximum (`65507`) payloads through the application
  frame and response serialization were already covered by
  `TestUDPRequestFrameDeserialization` and `TestUDPResponseFrameSerialization`
  (including rejection of a `65508`-byte direct payload).

New deterministic offline tests in `internal/broker/udp_test.go`:

- `TestSOCKS5UDPDatagramEmptyAndMaxPayload` checks nil and non-nil empty
  payloads for IPv4 and domains, exact maximum payloads for IPv4 (`65497`) and
  domains with `N=1` (`65499`) and `N=255` (`65245`), exact whole-datagram
  bytes, wire length `65507`, header lengths, unchanged inputs and no
  truncation or distortion.
- `TestSendProxiedEmptyAndMaxPayload` drives `sendProxied()` against the local
  offline mock SOCKS5 relay and verifies the relay receives header-only empty
  IPv4/domain datagrams and exact `65507`-byte wire datagrams with the full
  unchanged payload for IPv4 and domain `N=1`/`N=255`, using one relay and no
  direct socket.
- `TestSendProxiedOversizeRejectedBeforeRelay` checks one byte above each limit
  returns `EMSGSIZE` and creates no relay or direct resources.
- `TestUDPAppFrameProxiedEmptyAndMaxPayload` sends empty and maximum proxied
  IPv4 and synthetic-domain datagrams through the 8-byte IPC frame and
  `readApp()`, verifying the relay receives the exact expected wire datagram
  without truncation after the 65544-byte read buffer.

Coverage is limited to outbound encoding and broker send/app-frame paths;
parser validation/`FRAG` handling (9.4/9.5), relay response source checks
(9.6), reverse source mapping (9.7), direct filtering (9.8) and the C shim are
outside this check.

Verification with `LD_PRELOAD` unset:
`go test ./internal/broker -run '^(TestSOCKS5UDPDatagramEmptyAndMaxPayload|TestSendProxiedEmptyAndMaxPayload|TestSendProxiedOversizeRejectedBeforeRelay|TestUDPAppFrameProxiedEmptyAndMaxPayload)$' -count=20 -timeout=120s`,
`CGO_ENABLED=1 go test -race ./internal/broker -run '^(TestSOCKS5UDPDatagramEmptyAndMaxPayload|TestSendProxiedEmptyAndMaxPayload|TestSendProxiedOversizeRejectedBeforeRelay|TestUDPAppFrameProxiedEmptyAndMaxPayload)$' -count=20 -timeout=180s`,
`go test ./... -count=1 -timeout=240s`, and
`go test -race ./... -count=1 -timeout=300s`.

## Stage 9.4: SOCKS5 UDP datagram parsing and bounds

`parseSOCKS5UDP()` in `internal/broker/udp.go` validates a received SOCKS5
UDP datagram before `readRelay()` maps its source and payload to the
application frame. A datagram is accepted only when:

- the buffer has at least 4 header bytes (`RSV` 2 bytes, `FRAG`, `ATYP`);
- `RSV` is exactly `0x00 0x00` and `FRAG` is exactly `0x00`;
- `ATYP` is a known address type: `1` (IPv4), `4` (IPv6) or `3` (domain);
- `ATYP=1` has 4 address bytes followed by exactly 2 port bytes within the
  buffer (10-byte minimum header);
- `ATYP=4` has 16 address bytes followed by exactly 2 port bytes within the
  buffer (22-byte minimum header);
- `ATYP=3` has a length byte, a non-zero length `1..255`, that many name bytes
  and exactly 2 port bytes within the buffer (`7+N`-byte minimum header);
- the unsigned 16-bit port is read big-endian and all remaining bytes are the
  payload (possibly empty).

**Confirmed defect and minimal fix:** the parser previously accepted a
zero-length domain (`ATYP=3`, length byte `0`), returning an empty hostname
and `ok=true`, even though Stage 9.2 restricts encoded domains to `1..255` and
`readSOCKS5Address()` in `internal/chain/chain.go` already rejects zero-length
domain addresses per RFC 1928. `parseSOCKS5UDP()` now returns `ok=false` for
domain length zero, before advancing past the length byte. All other bounds
and field checks were already present and correct: header length `< 4`,
IPv4 `< 10`, IPv6 `< 22`, domain length byte, domain name plus 2 port bytes,
and both port bytes; no other implementation change was needed. Non-zero
`FRAG` is rejected by the parser's existing `b[2] != 0` check, but fragment
reassembly policy and the broader malformed/truncated packet matrix remain
Stage 9.5; no 9.5 requirements are folded into this stage.

New deterministic, table-driven offline tests in
`internal/broker/udp_test.go` (no sockets, proxy or external network):

- `TestParseSOCKS5UDPValid` builds exact wire bytes independently of the
  parser and checks valid IPv4 and domain datagrams, including empty and
  binary payloads, zero/max ports and both big-endian port orders
  (`0x0102`/`0x3412`), preserved domain bytes (mixed case, trailing dot, UTF-8,
  max length 255) and existing IPv6 `ATYP=4` support. It also verifies the
  input buffer is not mutated.
- `TestParseSOCKS5UDPInvalid` checks nil/empty buffers, truncated headers,
  non-zero `RSV` in either byte, non-zero `FRAG` (`1` and `0xff`), unknown
  `ATYP` (`0`, `2`, `255`), zero-length domain, missing domain length byte,
  declared domain length beyond the buffer (`5` and `255`), domain maximum
  length missing a port byte, missing port (0 or 1 byte) for IPv4, domain and
  IPv6, and IPv4/IPv6 address truncation. Rejected datagrams must return
  `"", 0, nil, false`.
- `TestParseSOCKS5UDPShortBuffers` passes every prefix of a full header-only
  IPv4, domain and IPv6 datagram (lengths `0..len-1`, i.e. every boundary
  before the complete header) and checks that each is rejected with zero
  values; an explicit `recover` also fails the test on any panic.

Coverage is limited to parsing fields and bounds. The Stage 9.5 fragment
policy/malformed packet sweep, relay sender validation (9.6), reverse source
mapping (9.7), direct response filtering (9.8) and the C shim are outside this
check.

Verification with `LD_PRELOAD` unset:
`go test ./internal/broker -run '^TestParseSOCKS5UDP' -count=20 -timeout=120s`,
`CGO_ENABLED=1 go test -race ./internal/broker -run '^TestParseSOCKS5UDP' -count=20 -timeout=180s`,
`go test ./... -count=1 -timeout=240s`, and
`go test -race ./... -count=1 -timeout=300s`.

## Stage 9.5: fragment rejection and malformed/truncated packet tests

**Decision: no fragment reassembly in the MVP.** A SOCKS5 UDP datagram whose
`FRAG` byte (offset 2) is non-zero is rejected as a whole and dropped; there is
no fragment cache, reassembly timer, ordering logic or partial-payload
delivery. This applies to every supported `ATYP` (`1` IPv4, `3` domain,
`4` IPv6) and matches Stage 4.5/9.4, where the only accepted `FRAG` value is
`0x00`.

`parseSOCKS5UDP()` in `internal/broker/udp.go` now checks `FRAG` in an explicit
branch with its own policy comment instead of folding it into the `RSV`
condition; `RSV` (`b[0]`/`b[1]`) remains a separate check. Behavior is
unchanged (any non-zero `FRAG` was already rejected), but the rejection is now
explicit and self-documenting. `readRelay()` keeps using the parser result:
malformed or fragmented relay replies are a datagram-level loss, dropped
silently without replying and without closing the association; later valid
replies and traffic continue normally.

New deterministic tests in `internal/broker/udp_test.go` run offline (no
external network and no `LD_PRELOAD`):

- `TestParseSOCKS5UDPRejectsAllFragments` checks that `FRAG=0` baseline IPv4,
  domain and IPv6 datagrams parse and that every `FRAG` value `1..255` is
  rejected for each of those `ATYP`s with zero return values.
- `TestParseSOCKS5UDPCorruptedAndTruncated` sweeps every prefix of a
  payload-carrying IPv4, domain and IPv6 datagram that ends inside its header,
  and checks corrupted `RSV`, unknown `ATYP`, truncated addresses, missing
  domain length/port bytes, zero-length domains and declared lengths beyond the
  buffer. All rejected datagrams return `"", 0, nil, false`.
- `TestReadRelayDropsFragmentsAndMalformedPackets` drives `readRelay()` through
  the offline mock SOCKS5 relay: fragmented IPv4/domain/IPv6 replies and
  corrupted, truncated, unknown-`ATYP` and empty UDP datagrams are sent before a
  valid reply. The test verifies the association stays registered, the valid
  reply is delivered with its exact source/payload, and no extra application
  frame appears.

Coverage is limited to fragment rejection, malformed/truncated datagram parsing
and relay-side dropping. Relay sender address/port validation (9.6), reverse
source mapping (9.7), direct response filtering (9.8) and the C shim are
outside this check.

Verification with `LD_PRELOAD` unset:
`LD_PRELOAD= go test ./internal/broker -run '^(TestParseSOCKS5UDP|TestReadRelayDropsFragmentsAndMalformedPackets)' -count=20 -timeout=120s`,
`CGO_ENABLED=1 LD_PRELOAD= go test -race ./internal/broker -run '^(TestParseSOCKS5UDP|TestReadRelayDropsFragmentsAndMalformedPackets)' -count=20 -timeout=180s`,
`LD_PRELOAD= go test ./... -count=1 -timeout=240s`, and
`CGO_ENABLED=1 LD_PRELOAD= go test -race ./... -count=1 -timeout=300s`.

## Stage 9.6: relay sender address and port validation

**Decision: `readRelay()` accepts SOCKS5 UDP replies only from the exact relay
endpoint negotiated by `UDP ASSOCIATE`.** After Stage 6.5 `relay.Server` is
always a concrete IPv4 address and non-zero port: an unspecified `0.0.0.0`/`::`
reply has already fallen back to the resolved IPv4 proxy host, and a
domain or non-unspecified IPv6 reply is rejected during the handshake. There is
no wildcard relay endpoint left to match at read time. `ensureRelay()` passes
that endpoint to `readRelay(udp, relay.Server)` rather than re-reading mutable
association state.

Every datagram from `udp.ReadFromUDP()` is checked before parsing: it is
accepted only when `src.Port == relay.Port` and `src.IP.Equal(relay.IP)`
(`net.IP.Equal` handles IPv4 and IPv4-mapped 16-byte forms consistently). A
datagram from any other network source — different address, different port, or
both — is silently dropped as an unauthenticated datagram. It is not delivered
to the application, does not consume the SOCKS5 reply payload, and does not
close or otherwise alter the association; later valid replies from the relay
and later application sends continue normally. This validates the relay
transport endpoint only; the SOCKS5 reply's own reported remote source remains
relay-supplied and is mapped by `responseIP()` (Stage 9.7).

`TestReadRelayDropsForeignSender` in `internal/broker/udp_test.go` drives this
offline with the local mock SOCKS5 relay. After the application sends a proxied
datagram and the mock relay learns the broker's UDP endpoint, valid SOCKS5
replies are sent from two foreign sockets: the relay IP with a different port
and a different loopback IP (`127.0.0.2`) with the relay port. The test verifies
that neither produces an application frame within a bounded read deadline, then
sends a valid reply from the negotiated relay socket and verifies its exact
source/payload frame and that the association is still registered. A second
application send, relay reply and application receive confirm the association
and both directions remain alive, with no extra application frames.

Verification with `LD_PRELOAD` unset:
`LD_PRELOAD= go test ./internal/broker -run '^(TestReadRelay|TestUDPGoroutinesUDPReadErrorDoesNotCloseAssociation)' -count=20 -timeout=120s`,
`CGO_ENABLED=1 LD_PRELOAD= go test -race ./internal/broker -run '^(TestReadRelay|TestUDPGoroutinesUDPReadErrorDoesNotCloseAssociation)' -count=20 -timeout=180s`,
`LD_PRELOAD= go test ./... -count=1 -timeout=240s`, and
`CGO_ENABLED=1 LD_PRELOAD= go test -race ./... -count=1 -timeout=300s`.

## Stage 9.7: reverse mapping of relay response sources

**Decision: `responseIP()` returns a literal IPv4 unchanged, maps a known
hostname to its existing synthetic IPv4, and reports an unknown hostname or an
IPv6 literal as unmappable so `readRelay()` drops that reply as a
datagram-level loss.** The broker-to-application frame header is only four
bytes of IPv4 plus a 16-bit port, so a relay-reported source has to follow
this explicit mapping instead of the old common `0.0.0.0` fallback:

- **Real IPv4 from the relay:** if the SOCKS5 UDP response header carries
  `ATYP=1` (or any textual IPv4 accepted by `net.ParseIP(...).To4()`), that
  literal IPv4 is copied unchanged into the frame header. It is not rewritten
  to the synthetic address of the domain request it answers and not to
  `0.0.0.0`. Literal parsing takes precedence over the synthetic hostname map,
  so even a hostname key that happens to look like an IPv4 string cannot
  replace the relay's real IPv4. A literal `0.0.0.0` reported by the relay is
  still a real literal IPv4 and is passed through as such; it is distinct from
  an unmappable source.
- **Known domain name:** if the header carries a hostname that already has a
  broker reverse mapping (`names`, created by `Lookup` with `ProxyDNS`
  enabled), the response frame uses that stable synthetic IPv4. Matching
  normalizes the relay hostname with lowercase and one trailing-dot removal,
  the same way `Lookup` stores keys. Different known hostnames have distinct
  synthetic addresses from `Lookup`, so they remain distinguishable as
  application-visible senders.
- **Unknown domain name:** a hostname with no existing broker mapping has no
  IPv4 source mapping without a DNS lookup or a fabricated address. It is
  treated as unmappable: `responseIP()` returns `ok=false` and `readRelay()`
  drops the reply silently. No DNS query is issued, and the association stays
  open for later replies. Two different unknown hostnames therefore never
  collapse into one shared address (in particular not `0.0.0.0`); neither is
  delivered.
- **IPv6:** a SOCKS5 `ATYP=4` source literal is outside the IPv4-only shim
  socket model and is dropped the same way when it does not reduce to IPv4.
  An IPv4-mapped IPv6 literal (`::ffff:a.b.c.d`) is normalized by the parser
  and `net.ParseIP(...).To4()` to its actual IPv4 address and is returned as
  that literal IPv4; other IPv6 literals (`::1`, `2001:db8::1`, ...) are
  unmappable and dropped.

After `responseIP()`, `readRelay()` applies the Stage 8.5 reverse DNAT mapping
to a literal IPv4 reply source (including an IPv4-mapped IPv6 literal) before
writing the frame. A known hostname mapped to a synthetic IPv4 is not
reverse-mapped: hostname destinations bypass forward DNAT, so the synthetic
source stays unchanged even if a DNAT target happens to equal it.

Dropping was chosen over allocating new synthetic addresses on the reply path
because an unknown name or IPv6 sender has no established forward mapping:
allocating one would risk colliding with real IPv4 sources or the configured
synthetic subnet, would consume DNS mapping space, would require a reverse
routing decision if the application echoed `recvfrom`'s source back, and would
misrepresent an IPv6 source as IPv4. Real IPv4 and known hostname replies keep
their exact/documented addresses, and unmappable replies are a datagram-level
loss like malformed relay replies. For a connected synthetic-DNS peer this is
consistent with Stage 2.7: a legitimate reply whose relay header reports the
real destination IPv4 is delivered with that real IPv4, not the synthetic peer
address.

`TestUDPResponseIPMapping` in `internal/broker/udp_reverse_source_test.go`
covers the pure mapping table: real IPv4, literal precedence over a
numeric-looking synthetic hostname key, literal `0.0.0.0`, IPv4-mapped IPv6,
known hostnames (including case/trailing-dot normalization and two distinct
mappings), two distinct unknown hostnames, global/loopback IPv6 and empty
input. `TestReadRelayResponseSourceMapping` drives all cases end to end over
the offline mock SOCKS5 relay: a domain request answered with real IPv4 yields
that real IPv4, known domain replies yield their stable synthetic addresses,
different known and real senders stay distinct, and two unknown hostnames plus
an IPv6 reply are dropped (`0.0.0.0` never delivered), followed by a valid
barrier reply that proves the association is still alive with no extra frames.
No external network or `LD_PRELOAD` is used.

Verification with `LD_PRELOAD` unset:
`LD_PRELOAD= go test ./internal/broker -run '^(TestUDPResponseIPMapping|TestReadRelayResponseSourceMapping)$' -count=20 -timeout=120s`,
`CGO_ENABLED=1 LD_PRELOAD= go test -race ./internal/broker -run '^(TestUDPResponseIPMapping|TestReadRelayResponseSourceMapping)$' -count=20 -timeout=180s`,
`LD_PRELOAD= go test ./... -count=1 -timeout=240s`, and
`CGO_ENABLED=1 LD_PRELOAD= go test -race ./... -count=1 -timeout=300s`.

## Stage 9.8: direct reply semantics and connected peer

**Decision: the broker does not filter direct replies by the last destination,
an association default destination, or a peer. `readDirect()` delivers every
IPv4 datagram received on the association's direct UDP socket with its actual
sender IPv4 and port in the broker-to-application frame header, except that a
sender matching a Stage 8.5 reverse DNAT target is mapped back to the rule's
`from` address/port. Logical connected-peer filtering belongs to the C shim
(Stage 11), which applies the Stage 2.7 contract to the source reported in the
frame.**

The current `readDirect()` reads with `udp.ReadFromUDP()`, converts
`src.IP.To4()` into the four-byte frame source (skipping non-IPv4 senders),
passes the source IPv4 and `src.Port` through `reverseDNAT()`, and writes the
unchanged payload with flags and reserved zero. The reverse mapping is what
makes a connected peer rewritten by DNAT still match the original logical peer;
without a matching DNAT rule the sender is reported unchanged. It never filters
by the requested destination, the association's `defaultIP`/`defaultPort`, or
any previously seen peer, and a mismatching source does not close the
association.

This is intentional because:

- Early activation (Stage 3.4) creates the association with zero IP/port: it
  has no default peer, no relay and no direct socket. The same association is
  shared by connected, unconnected and disconnected sockets and by all
  descriptors created with `dup`/`fork` (2.9), while `connect()`,
  re-connect and `connect(AF_UNSPEC)` change logical peer/filter state only in
  the shim and perform no broker RPC on disconnect (2.2/2.3/3.4). The broker
  therefore does not know the application's current committed peer or whether
  a socket is connected, and filtering there would be stale or would require
  new peer-update protocol traffic.
- The single association direct socket is unconnected and reused for every
  direct destination (8.6) and while alternating direct and proxy routes
  (8.8). Legitimate replies can arrive from a source other than the last
  destination: an unconnected socket accepts every sender, and a temporary
  `sendto()` override on a connected socket sends to the explicit destination
  while the committed-peer filter and reply rule stay unchanged (2.7).
  Filtering by the last destination would break those contracts.
- The broker's task is to report the actual source distinctly per direction:
  the direct UDP sender for direct replies, and the relay-reported source
  mapped as in Stage 9.7 for proxied replies, after the relay transport check
  of Stage 9.6. A non-zero `ConnectUDP` initial default only selects the
  destination for frames with flags clear in `readApp()`; it never restricts
  direct replies.

For a connected socket, the shim compares the frame source IPv4 and port with
its committed peer per 2.7 (exact address and port on the direct route; the
mapped source plus the documented synthetic-DNS rule on the proxied route) and
discards non-matching frames at admission, so filtered datagrams do not signal
readiness. For an unconnected or disconnected socket it reports the source
without filtering. Because the broker preserves the exact direct sender, the
shim can implement both behaviors without changing the direct transport.

`TestUDPDirectSocketLazyCreationAndDestinations` already checks that a direct
reply from a different address and port than the request destination is
delivered with that actual source and does not replace the direct socket.
`TestUDPDirectReplySourceWithProxyRoute` additionally drives an
early-activated association with no initial default through a direct request
answered from a different source, an interleaved proxied exchange with its own
relay-supplied source, and a later direct request answered by the requested
destination; it verifies each frame has the correct source and payload,
neither route disturbs the other or the shared direct socket, there is exactly
one association and one proxy dial, and no extra application frame is queued.
`TestUDPAlternatingDirectAndProxyRoutes` continues to cover alternating direct
and proxy replies for the three initial-default variants (8.8). No broker code
change was needed; the C-shim filtering is implemented and tested in Stages
11 and 15. All tests are offline loopback tests with bounded deadlines and no
external DNS, network or `LD_PRELOAD`.

Verification with `LD_PRELOAD` unset:
`LD_PRELOAD= go test ./internal/broker -run '^(TestUDPDirectReplySourceWithProxyRoute|TestUDPDirectSocketLazyCreationAndDestinations|TestUDPAlternatingDirectAndProxyRoutes)$' -count=20 -timeout=120s`,
`CGO_ENABLED=1 LD_PRELOAD= go test -race ./internal/broker -run '^(TestUDPDirectReplySourceWithProxyRoute|TestUDPDirectSocketLazyCreationAndDestinations|TestUDPAlternatingDirectAndProxyRoutes)$' -count=20 -timeout=180s`,
`LD_PRELOAD= go test ./... -count=1 -timeout=240s`, and
`CGO_ENABLED=1 LD_PRELOAD= go test -race ./... -count=1 -timeout=300s`.

## DNS-over-TCP for proxied UDP port 53

**Decision: application UDP datagrams whose effective proxied destination port
is 53 travel as DNS-over-TCP over an ordinary TCP `CONNECT` through the chain.
This is a DNS-only exception, not general UDP-over-TCP.**

- **Policy (`dns.tcp`, default `true`).** Proxied port-53 datagrams use
  DNS-over-TCP through the chain by default, including a single `socks5`
  proxy. Setting `dns.tcp: false` makes a single `socks5` proxy keep using
  SOCKS5 `UDP ASSOCIATE` for port 53; chains that cannot use `UDP ASSOCIATE`
  (`http`, `socks4`, `raw`, or multiple hops) still use DNS-over-TCP for port
  53. Non-53 proxied UDP on those chains retains the existing explicit
  unsupported-configuration error. Direct destinations (including port 53)
  stay on the direct UDP path.
- **Detection and routing.** The decision uses the effective destination
  after `destination()`/DNAT and synthetic-hostname reverse mapping, i.e. the
  proxied target port passes through `targetPort == 53`. `readApp()` copies the
  payload and starts a tracked `assocWG` goroutine, so the association's
  receive buffer can be reused for the next frame. For an initial default
  destination that will use DNS-over-TCP, `newUDPAssociationWithSocketOps`
  skips eager relay validation/setup; no `UDP ASSOCIATE` is opened.
- **Wire exchange.** `exchangeDNSOverTCP` dials the effective destination via
  `chain.Dial(ctx, cfg, host, port)` on every query, writes the payload with a
  2-byte big-endian length prefix (`writeDNSOverTCP`), and reads one framed
  response (`readDNSOverTCP`) over that connection. The connection is closed
  after the exchange. Each query is bounded by
  `requestTimeout(connect, read, len(proxies))` and a `ReadTimeout` I/O
  deadline; `context.AfterFunc` closes the connection when the context is
  cancelled or the association tears down, and `assocWG` keeps teardown from
  returning while an exchange is in flight.
- **Responses and sources.** The exchange has no relay-reported sender. A
  synthetic hostname destination keeps its synthetic IPv4 source via
  `responseIP(host)` and the effective destination port. A literal IPv4
  destination passes through `reverseDNAT` with the effective port, so the
  application sees the pre-DNAT destination as the reply source.
- **Limits and failures.** The TCP framing limit is 65 535 bytes; responses
  above the UDP payload limit of 65 507 bytes are dropped and logged rather
  than truncated. Dial, framing, deadline and I/O failures are logged (unless
  `quiet`) and drop that reply; they do not close the association, which stays
  usable for later datagrams. Association teardown cancels in-flight queries.
- **Shim/protocol impact.** None: the application still uses a normal covered
  UDP socket and receives an ordinary broker-to-shim frame. DNS-over-TCP is
  entirely broker-side, so no `ConnectUDP`, frame, or shim ABI change is
  required.

Offline coverage lives in `internal/broker/udp_dns_test.go` (single SOCKS5
TCP path, opt-out, automatic HTTP chain, non-53 behavior, synthetic hostname source,
reverse DNAT, framing partial reads/writes and zero/truncated/oversize cases,
policy matrix, failed-query association survival, timeout survival, teardown
cancellation, failure logging, oversize response dropping) and
`tests/integration` (`TestUDPDNSOverTCPChains`,
`TestUDPDNSOverTCPLiteralReverseDNAT`). Live `tests/smoke_e2e.py` covers
the default DNS-over-TCP path and `dns.tcp: false` through the real SOCKS5
proxy.

Verification with `LD_PRELOAD` unset:
`LD_PRELOAD= go test ./internal/broker -run 'DNS|UDP' -count=1 -timeout=180s`,
`LD_PRELOAD= go test ./tests/integration -run 'TestUDPDNSOverTCP' -count=1 -timeout=180s`,
`LD_PRELOAD= go test ./... -count=1 -timeout=240s`, and
`CGO_ENABLED=1 LD_PRELOAD= go test -race ./... -count=1 -timeout=300s`.
