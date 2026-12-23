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
activation (at socket creation) and lazy activation (at `connect()` or first
send) are both valid, decided in Stage 3. `bind()` is a local operation and
never requires activation (2.4). However, an IPv4 `connect()` always exposes
validation at the `connect()` call as fixed in 2.2, regardless of whether the
association was created earlier or is created by that call.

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
| Kernel fd | Original `AF_INET` `SOCK_DGRAM` fd before activation; after activation all application descriptors sharing the object refer to the Unix `SOCK_SEQPACKET` endpoint obtained from the broker. While a local bind is recorded, a hidden `AF_INET` kernel socket bound to that address/port (the original fd before activation, or a reservation fd after activation) keeps the port reserved per 2.4. | Descriptor table and open-file description semantics are kernel-owned and shared across `dup` and `fork`; closing one duplicate does not destroy the object while another reference lives. `exec` keeps only descriptors without `FD_CLOEXEC`, without their shim state. The hidden reservation fd is shim-owned, not application-visible, inherited by `fork`, and always `FD_CLOEXEC` (2.9). |
| Broker association | Broker-side `SOCK_SEQPACKET` peer, association id, mutable optional default destination, SOCKS5 control connection and relay UDP socket, optional direct UDP socket. | Created only on activation. Its lifetime ends on EOF/close of the last application-side endpoint fd (including kernel copies inherited by `fork` or surviving `exec`) or on broker shutdown; shim memory is never authoritative for broker resources. |

### State table

| State | Typical entry | Allowed calls (covered API) | Data owner | Error / invariant |
| --- | --- | --- | --- | --- |
| `created` | `socket(AF_INET, SOCK_DGRAM, 0)` | `setsockopt`/`getsockopt`, `fcntl`, `getsockname` (`0.0.0.0:0`), `bind`, `connect`, `sendto`, `sendmsg`, `recvfrom`, `recvmsg`, `dup*`, `close`. `send`/`write` without a destination fails. | Shim entry with no bind/peer and no association; original IPv4 kernel fd. | Calls are native/libc or shim-handled. `send`/`write` on unconnected socket returns `EDESTADDRREQ`. No broker error is possible before activation. |
| `bound` | Successful `bind()` (semantics in 2.4). | All `created` calls; `getsockname()` returns the recorded local address; send/receive as unconnected. | Shim records shadow local IP/port; the original kernel fd before activation or the hidden reservation fd after activation holds the address/port in the kernel. | `bind` failure (e.g. `EADDRINUSE`, `EADDRNOTAVAIL`, `EINVAL`, `EAFNOSUPPORT` or reservation-fd failure) leaves the previous state unchanged. Cannot report a fake successful bind if it cannot be honored. |
| `connected` | Successful `connect()` with IPv4 peer (details in 2.2). | `send`, `recv`, `read`, `write`, `sendmsg`/`recvmsg`, plus `sendto`/`recvfrom` according to 2.7; `getpeername()` returns the default peer; `connect(AF_UNSPEC)` disconnects. | Shim records default peer; association if activated stores the default destination; kernel fd is original or Unix endpoint. | Argument, validation, activation or proxy failure at this transition returns the agreed error (broker/RPC failure currently `ECONNREFUSED`; final mapping in Stage 5) and leaves the previous state and peer unchanged. Re-connect validates the candidate before committing a new peer and reuses a live association (2.2). |
| `disconnected` | `connect(AF_UNSPEC)` from `connected` (details in 2.3). | Same as `bound`/unconnected: `sendto`, `recvfrom`, `sendmsg`/`recvmsg`, reconnect; `bind` returns `EINVAL` once a local bind is recorded per 2.4. `send`/`write` returns `EDESTADDRREQ`; `getpeername` returns `ENOTCONN`. | Shim default peer and connected filter cleared; a live association is preserved (not recreated or closed) per 2.3, but its owner remains the broker. | `connect(AF_UNSPEC)` succeeds even when a previous peer existed; no direct fallback. Failed calls do not invent a peer. |
| `activated` | Successful broker association from any non-closed state (timing per Stage 3). Logical bind/peer attributes are preserved. | All operations covered by the Stage 2 API matrix route through the shim and Unix `SOCK_SEQPACKET` frames; `poll`/`select`/`epoll`, `dup`, `close` according to 2.9/Stage 13. Unsupported options/calls fail explicitly rather than silently claiming success. | Shim owns routing state and frame format; broker association owns relay/direct sockets and lifecycle; kernel owns the replaced Unix endpoint, shared by all descriptors of the object, and its flags. | Activation failure leaves prior state unchanged and returns an error (no direct bypass). After successful activation, datagram delivery errors may be asynchronous (Stage 5); unknown/unsupported configuration returns an explicit error where observable. |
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
| any non-closed state → `activated` | Activation hook (early or first covered send/connect per Stage 3) | Request `ConnectUDP`, receive broker fd, replace every application descriptor sharing the socket object with the same Unix endpoint open file description, preserving `O_NONBLOCK` and each descriptor's `FD_CLOEXEC`; logical state preserved. | Previous state unchanged; covered call returns error; original fd remains owned by shim and no descriptor is replaced. |
| unbound `activated` → `activated` with bind | `bind()` on an activated socket still in logical `created` (possible with early activation) | Create a hidden reservation socket, validate/record shadow bind per 2.4; existing association unchanged. | Stay unbound and activated with the previous association, return error. A socket that already has a recorded bind returns `EINVAL`. |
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
2. If the socket is not activated, request activation (`ConnectUDP`) with the
   candidate peer; if it is already activated, ask the broker to validate the
   candidate and prepare the association for it without changing the old
   default yet.
3. The broker validates `destination()` for the candidate (including unknown
   synthetic DNS addresses, a zero port produced by `DNAT`, and routing) and,
   when the candidate is proxied, validates that the configuration is a single
   SOCKS5 proxy and ensures a live relay, performing `UDP ASSOCIATE` if the
   association has no live relay yet. A direct candidate needs broker routing
   validation only, not a proxy handshake.
4. Only after the whole check succeeds does the shim commit the default peer
   in the socket object and the broker association, adopt a newly received fd
   if activation happened, and return `0`.

Broker availability, configuration of a proxied destination, routing and the
initial proxy `UDP ASSOCIATE` are therefore checked synchronously at a covered
IPv4 `connect()`, even if activation is lazy at `connect()` and even on an
early-activated socket whose association was created without a peer. A live
relay is not re-probed or recreated on every subsequent send. For an
unconnected socket with no default destination, these checks still wait for
activation/first send as described in Stage 1.

Validation is limited to the pxy layer: broker reachability, supported
configuration for a proxied candidate, route resolution and relay setup. No
probe datagram is sent to the remote destination, so a successful `connect()`
is still a "lucky connect": it does not prove that the remote host or service
is reachable. ICMP/relay loss and remote failures remain asynchronous
(Stage 5), though a later send/receive may observe them.

On any failure, the previous logical state, committed peer and existing
association are left unchanged; a newly created association/fd is discarded,
the application's original fd is retained, and there is no direct fallback.
The current error for broker/RPC/proxy failure is `ECONNREFUSED`, with the
final mapping fixed in Stage 5; invalid arguments use the libc `errno` above.
From `created`/`bound`/`disconnected` the socket stays in that state; from
`connected` the old peer remains in use.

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
  untouched. If the association has already failed, the Stage 6.8 failure
  policy applies instead of pretending it is a fresh healthy association.
- **Different peer:** the candidate is validated first under the old peer;
  on success the new peer is committed atomically and is what `getpeername()`
  reports afterwards, while the live association/relay is retained. Switching
  between direct and proxied candidates is allowed when the configuration
  supports it and lazily ensures the needed relay/direct socket. On validation
  failure the old peer and association remain usable and the call returns an
  error.
- **Dead association:** if the previous association/relay has failed, a
  repeated `connect()` follows the recovery policy fixed in Stage 6.8 (error
  or bounded recreation). It never silently falls back to direct networking;
  failure leaves the last committed peer unchanged.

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
- Disconnect never triggers activation: on a not-yet-activated socket it
  performs no `ConnectUDP` RPC, no `UDP ASSOCIATE` and no relay/direct socket
  setup, and succeeds even when the broker is unavailable or UDP configuration
  is unsupported. Those failures surface at the next IPv4 `connect()` or send
  per Stage 1 and 2.2, not at disconnect.
- If the socket is already activated, the association, its
  `SOCK_SEQPACKET` endpoint, the live SOCKS5 control connection/relay and any
  direct socket are preserved, not recreated or closed. No new
  `UDP ASSOCIATE` is performed. The broker's optional default destination is
  cleared through the Stage 4 control exchange or is never consulted again
  because every post-disconnect send carries an explicit destination
  (`udpFlagDest`). Queued datagrams are not flushed or discarded.
- Disconnect leaves a healthy association available for a later
  `connect(IPv4)` per 2.2. If the association has already failed, disconnect
  itself still succeeds; the Stage 6.8 policy applies on the next send or
  `connect()`. Association teardown remains tied to the last fd `close()` or
  broker shutdown (2.9, Stage 7).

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

### `bind()` before activation (2.4)

This applies to `bind(fd, addr, len)` on a covered `AF_INET`/`SOCK_DGRAM`
socket. Non-datagram sockets and other address families keep the existing libc
path unchanged.

**Local operation and argument checks**

- `bind()` is a local operation and never requires an association. It validates
  and records the local address without sending `ConnectUDP`, running
  `UDP ASSOCIATE` or creating relay/direct sockets. It therefore succeeds even
  when the broker is unavailable or the UDP proxy configuration is unsupported;
  those errors appear at the first IPv4 `connect()` or send (Stage 1, 2.2).
  Activation remains early at socket creation or lazy at `connect()`/first send
  (Stage 3).
- Arguments follow Linux `AF_INET` UDP bind:
  - `addr == NULL` fails with `EFAULT`;
  - `len < sizeof(struct sockaddr_in)` or
    `len > sizeof(struct sockaddr_storage)` fails with `EINVAL`;
  - lengths from `sizeof(struct sockaddr_in)` through
    `sizeof(struct sockaddr_storage)` are accepted and bytes beyond
    `struct sockaddr_in` are ignored;
  - `addr->sa_family != AF_INET` fails with `EAFNOSUPPORT` (in particular
    `AF_UNSPEC` is not a valid bind family, unlike `connect(AF_UNSPEC)`).
  Before activation the shim may delegate to the native IPv4 fd so the kernel
  error is preserved; on an activated fd it produces the same errors itself.
  Argument failure never changes state and never records a partial bind.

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
- `bind()` after activation is supported when the socket was early-activated at
  creation and is still logically `created` with no recorded local bind: the
  shim creates a new hidden `AF_INET` reservation socket, validates and binds it
  (including kernel-chosen port retrieval), records the shadow bind and keeps
  the reservation. The existing association is unchanged and no broker RPC or
  new `UDP ASSOCIATE` is needed. If this bind fails, the new reservation socket
  is closed and the socket stays activated and unbound with its association
  intact.
- Once the socket already has a recorded bind, or is `connected`/`disconnected`
  with its shadow bind preserved, `bind()` after activation returns `EINVAL`
  for the repeat-bind reason above. Bind never triggers a new association.

**Kernel port reservation, association independence and rollback**

- Before activation, the application's original `AF_INET` fd is the kernel
  socket holding the address/port, so the kernel reserves it normally. When
  activation replaces the application fd with the broker's Unix
  `SOCK_SEQPACKET` endpoint, the shim first retains a hidden `AF_INET`
  reservation fd bound to the same address/port (a duplicate of the original
  kernel socket, or a new socket bound to the same recorded endpoint on the
  early-activated path). The reservation fd is owned by the shim socket object,
  is not exposed to the application and is not used for sending or receiving.
  It keeps the port occupied in the kernel until the last descriptor/socket
  object is cleaned up, so other binds still observe `EADDRINUSE` and normal
  reuse semantics. Its `dup`/`fork`/`exec` lifetime is fixed in 2.9; it should
  not leak as an application-visible descriptor.
- The broker does not need the application's local bind to route datagrams: the
  existing `ConnectUDP` port field remains the default-destination slot, and
  `UDP ASSOCIATE` advertises the broker's own relay endpoint. A local bind does
  not update or recreate an association and is not reported to the remote peer
  as the source address (2.5).
- Rollback is explicit:
  - If a bind fails (argument error, `EADDRNOTAVAIL`, `EADDRINUSE`, or inability
    to create/bind the reservation socket), the shadow bind is unchanged, any
    newly created reservation socket is closed, and a previously activated
    association is untouched.
  - If activation fails after a successful bind, the received broker fd and any
    newly created hidden reservation duplicate are closed, the original bound
    application fd remains in place, the shadow bind/port is unchanged, and the
    triggering call returns an error with no direct fallback.
  - If fd replacement fails during activation, the new reservation copy is
    rolled back and the original bound fd remains owned by the application.
    Only after replacement and flag restoration succeed is the association and
    reservation adoption committed (Stage 10.6).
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
  successful local bind but no association; such pure bind-and-wait sockets
  are excluded from the MVP (2.6). Bind itself guarantees only local validation
  and port reservation, never a proxy association or a remotely reachable
  listening endpoint.
- Each bound activated socket keeps one additional hidden kernel descriptor
  for port reservation. Failure to allocate it is reported as the bind/activation
  error (`EMFILE`/`ENFILE`/`ENOMEM`) rather than silently dropping the
  reservation.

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
  reserves a real ephemeral port on a kernel `AF_INET` socket (the original fd
  or a hidden reservation socket) and reads the assigned port from the kernel.
  This is recorded as the shadow local endpoint and reported as
  `0.0.0.0:ephemeral-port`; like a wildcard explicit bind it does not choose a
  concrete interface IP even when connected. This is a deliberate deviation
  from Linux, where connected UDP reports the route-selected source IP.
  Automatic bind is local only (no broker RPC or association change), occurs
  only for connect/send (not `recv*`, `getsockname()` or
  `connect(AF_UNSPEC)`), and is committed only when that operation succeeds; a
  failed `connect()`/activation leaves `0.0.0.0:0` and no reservation behind.
  Once recorded, an automatic bind follows the same shadow-bind rules as an
  explicit bind: a later `bind()` returns `EINVAL` (2.4), including after
  disconnect.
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
  (`send`/`sendto`/`sendmsg`) on the same socket. That operation activates the
  association; replies to the outgoing datagram return over the association and
  are delivered to the application (with the source mapping of 9.7). The local
  bind remains a shadow/reservation and `getsockname()` value, not the network
  receive endpoint (2.4, 2.5).
- **Unsupported — bind and wait only:** the application calls `bind()` and then
  waits in `recvfrom`/`recvmsg` for packets from a remote peer without ever
  calling `connect()` or sending an outgoing datagram. There is no guarantee
  that the peer's datagrams are delivered.

**Why a transparent bind-only inbound socket is not reliable over a single
SOCKS5 UDP association:**

- `bind()` is a local operation and never requires activation (2.4), so a
  bind-only socket may have no association at all. Even if activation happens
  earlier, no destination has been supplied and no relay has been contacted.
- `UDP ASSOCIATE` establishes a client-to-relay association. The relay forwards
  inbound datagrams to the client endpoint known to or registered with that
  association; SOCKS5 has no operation by which a client publishes an arbitrary
  local `bind()` IP/port as a listening endpoint for unsolicited inbound
  traffic. The application's bound port is only a local shadow reservation and
  the relay's remote address/port is chosen by the proxy and unknown to the
  remote peer as the app's port (2.5). pxy cannot force the proxy relay to bind
  the application's local port.
- Activating on `bind()` alone would still not make the bound address reachable
  through the proxy, and the hidden reservation socket would receive any
  locally delivered packet without exposing it as a relay reply.

Consequently a bind-only socket has no association, no `UDP ASSOCIATE` and no
relay traffic from `bind()` itself, and `recvfrom`/`recvmsg` may block,
return `EAGAIN` or time out without a proxied datagram.

**Required negative test (Stage 15/16):** add an integration test where a
client socket calls `bind()` only (no `connect()`, `send`, `sendto` or
`sendmsg`), a peer sends a datagram toward the bound endpoint, and the client
calls `recvfrom`/`recvmsg` with a timeout or nonblocking mode. Expected
behavior: no association/`UDP ASSOCIATE` is created by `bind()`, no proxied or
relay-forwarded datagram is delivered (the call blocks until the timeout or
returns `EAGAIN`), and `getsockname()` still reports the recorded local bind
from 2.4/2.5. A purely same-host sender is not sufficient to prove relay
delivery because the hidden kernel reservation can receive it; the test must
also verify the absence of relay association/traffic. The companion positive
test covers bind + later-send: after `bind()`, the client sends or connects,
then receives and verifies the reply through the mock proxy. Tests are added in
the integration stage; no failing test is added in Stage 2.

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
| `socket(AF_INET, SOCK_DGRAM, ...)` | Supported | Covered socket created with logical state `created`; protocol `0` or `IPPROTO_UDP`. Other families/types/protocols native. | 15.5–15.7, 16.7 | IPv6 and non-UDP sockets uncovered. |
| `connect(IPv4)` / `connect(AF_UNSPEC)` | Supported | IPv4 commits default peer after synchronous validation/activation (2.2); `AF_UNSPEC` disconnects locally without broker RPC (2.3). Errors leave prior state/peer unchanged. Non-IPv4/non-UDP native. | 15.5, 15.6, 16.1–16.4 | Lucky connect; no probe packet; zero port `EINVAL` deviation; IPv6 native. |
| `sendto` / `recvfrom` | Supported | Explicit destination routes per datagram; null destination uses default peer (`EDESTADDRREQ` if none). Connected explicit `sendto` is temporary override (2.7). `recvfrom` reports mapped source and source length per 9.7. | 15.6, 15.7, 16.2, 16.3 | Source mapping/connected filter limitations from 2.7 and 9.7; remote errors may be asynchronous. |
| `send` / `recv` | Supported | On connected socket use default peer/filter; on no-peer socket `send`/`write` fails `EDESTADDRREQ`, `recv` waits for any accepted datagram. Datagram boundaries preserved. | 15.5, 16.7 | No destination/source argument; no peer means no implicit target. |
| `sendmsg` / `recvmsg` | Supported | Scatter/gather over `msg_iov`, `msg_name`/`msg_namelen` and `msg_flags` as in `sendto`/`recvfrom`; zero-length datagrams and empty iovecs supported. | 15.7, 11.5 | Ancillary data limited (below); invalid/oversized `msg_iov` returns native errors; `msg_control` rules below. |
| `read` / `write` | Emulated | On covered connected UDP fds behave as `recv`/`send` without addresses; other fds (files, pipes, Unix RPC) untouched. Unconnected/no-peer `write` -> `EDESTADDRREQ`. | 15.5, 16.6 | Only shim-covered connected UDP fds; no source/destination reporting. |
| `readv` / `writev` | Emulated | Gathered/scattered equivalent of `recvmsg`/`sendmsg` on covered UDP fds; datagram boundaries preserved; other fds untouched. | 15.7 | No `msg_name`/flags/ancillary; zero-iovec rules follow Linux. |
| `getsockname` | Emulated | Returns shadow local `AF_INET` address: `0.0.0.0:0` before bind, recorded/auto-bound value afterwards, preserved across connect/disconnect (2.4/2.5); copies/truncates per Linux and reports 16 bytes. | 12.1, 16.6 | Never reports the Unix fd; wildcard `0.0.0.0` rather than route-selected IP; not remotely reachable endpoint. |
| `getpeername` | Emulated | Returns committed `sockaddr_in` while connected; `ENOTCONN` with buffer unchanged when no peer, including after `AF_UNSPEC`. | 12.1, 16.6 | Never reads Unix peer; synthetic DNS peer reports committed synthetic address, not reply's real IP. |
| `getsockopt` / `setsockopt` | Emulated | Listed options below supported/emulated; unsupported `SOL_SOCKET`/`IPPROTO_IP` option names return `ENOPROTOOPT` without state change. | 12.2, 12.3, 16.7 | Only explicit matrix supported; no fake success for ignored options; ancillary options unsupported. |
| `bind` | Emulated | Local-only validation + shadow bind + kernel reservation; port 0 obtains real ephemeral port; `EADDRINUSE`/`EADDRNOTAVAIL`/argument errors per 2.4. | 12.3, 16.6 | Repeat or post-disconnect `bind` returns `EINVAL` deviation; local bind not sender address; bind-only sockets excluded (2.6). |
| `close` | Supported | Closes kernel fd and removes shim entry; last reference closes reservation and broker association asynchronously via EOF; single `close` returns 0. | 12.5, 16.6 | Double close on reused fd is new object; broker teardown not reported as data error. |
| `dup` / `dup2` / `dup3` / `fcntl(F_DUPFD*)` | Emulated | Descriptors share one socket object/state and refcount; fd replacement and `FD_CLOEXEC` follow Linux; closing one copy keeps object/association alive. | 12.4, 16.6 | Shared state is per-process shim memory; fork/exec and kernel epoll identity details fixed in 2.9. |
| `poll` / `select` / `epoll` | Supported | Readiness reflects application-side datagrams queued on the current endpoint; nonblocking and timeouts honored. `poll`/`select` work across activation; `epoll` uses current fd identity. | 13.1–13.4, 16.7 | Pre-activation `epoll` registration on the original fd is not inherited by the replacement fd; re-add needed after activation (2.9, 3.3). Direct `io_uring` uncovered. |
| `sendmmsg` / `recvmmsg` | Deferred | Intercepted on covered UDP fds and fail explicitly with `ENOSYS` so there is no direct bypass; multiple datagrams not supported in MVP. | 13.5, 13.6, 15.9 | Vector batching/partial success not implemented; decision/positive support deferred to 13.5. |
| `shutdown` | Error | On covered UDP fd returns `EOPNOTSUPP`; does not forward `shutdown` to the Unix endpoint, peer/filter/association stay unchanged. | 13.6, 16.7 | Linux connected-UDP shutdown semantics emulated only as explicit error; apps relying on it unsupported. |
| `socket` | Supported | See `socket(AF_INET, SOCK_DGRAM, ...)` above; created sockets are covered immediately or on first activation per Stage 3. | 15.5–15.7 | Same as above. |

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
| `SO_REUSEADDR` / `SO_REUSEPORT` | Supported | Applied to the AF_INET socket that holds the local bind/reservation so kernel port reuse semantics are preserved per 2.4; readable back via `getsockopt`. | 12.3, 16.6 | Affects local port reservation only; never changes broker relay/direct source port or `UDP ASSOCIATE` endpoint. |
| `SO_BROADCAST` | Emulated | Tracked on socket; required to send to broadcast address (`EACCES` without it); broker enables broadcast on its direct UDP socket. | 12.3, 16.3 | Proxied broadcast delivery depends on SOCKS5 relay; not guaranteed. |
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
- Before activation, the duplicates share the original `AF_INET` kernel open
  file description. Activation replaces every descriptor sharing the object
  with the same broker-issued Unix `SOCK_SEQPACKET` endpoint open file
  description, preserving `O_NONBLOCK` and each descriptor's `FD_CLOEXEC`; the
  hidden reservation fd (if any) stays shim-owned, not application-visible and
  `FD_CLOEXEC`.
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
  is quiescent across the fork.
- Each process gets an independent copy of the shim table and socket objects
  with reference counts reflecting its own inherited descriptors; state changes
  after `fork` (connect/disconnect, shadow bind, options, refcounts) are not
  shared between processes. The kernel descriptor table is copied, so the
  inherited application descriptors share the same back-end open file
  description and broker association: before activation they refer to the same
  original IPv4 socket; after activation they refer to the same Unix endpoint.
  Reads consume queued datagrams for whichever process reads first, sends
  interleave as whole frames, and each process applies its own copied connected
  filter/peer state. The hidden reservation fd is inherited and keeps the port
  reserved in the child; its `FD_CLOEXEC` flag is set.
- The broker association lives until the last endpoint fd in every process
  (including a child that kept a non-`FD_CLOEXEC` descriptor across `exec`) is
  closed; the shim's per-process copy is never authoritative for broker
  lifetime (7.7).

**`exec` and explicit limitation**

- `exec` keeps only descriptors without `FD_CLOEXEC` and closes the hidden
  reservation fd (always `FD_CLOEXEC`). All shim state is process memory and is
  lost; the new program's shim starts with an empty table.
- **Explicit limitation:** an inherited descriptor that was already activated
  and is kept across `exec` remains the Unix `SOCK_SEQPACKET` endpoint to the
  old association, but the new program has no shim state for it. It is not
  recognized as a covered `AF_INET` UDP socket: `getsockname`/`getsockopt` see
  the Unix endpoint (`AF_UNIX`, `SOCK_SEQPACKET`), raw frames include the 8-byte
  header, and later UDP hooks treat it as an ordinary non-covered fd (no peer
  tracking, filter or translation, and no transparent proxy behavior). An
  inherited *unactivated* IPv4 fd without `FD_CLOEXEC` is likewise unknown to
  the new shim and behaves as a normal native UDP socket, so it is not proxied.
  Programs expecting UDP semantics across `exec` must recreate the socket in
  the new image.
- **Required negative test (Stage 12.7/16.6):** exec a child that keeps a
  non-`FD_CLOEXEC` inherited activated UDP fd and assert the documented loss of
  shim state (Unix `AF_UNIX`/`SOCK_SEQPACKET` identity or header-bearing raw
  read, no IPv4 `getsockname()`), plus the `FD_CLOEXEC` companion where the
  child sees `EBADF` and the parent's association remains usable.

**`poll`/`select`/`epoll` readiness**

- Readiness is the kernel readiness of the current application endpoint. Before
  activation this is the original `AF_INET` fd: writable immediately, readable
  only for data queued locally (no association/relay traffic before
  activation). After activation it is the Unix `SOCK_SEQPACKET` endpoint:
  readable when at least one complete admitted datagram frame is queued
  (connected-peer filtering per 2.7 is applied at admission, so filtered
  datagrams do not signal readiness), writable when a frame can be queued
  without blocking. Nonblocking `EAGAIN`, `SO_RCVTIMEO`/`SO_SNDTIMEO` and
  `poll`/`select` timeouts follow the endpoint/queue rules; broker/relay errors
  remain asynchronous (Stage 5), while endpoint EOF/broker teardown surfaces as
  readable/HUP with no direct fallback.
- `poll` and `select` take fd numbers and therefore work across activation
  transparently. `epoll` registers interest against the fd's current open file
  description, not the fd number. **Pre-activation registration limitation:**
  an `epoll_ctl` registration made on the original `AF_INET` fd before lazy
  activation is not inherited by the replacement Unix endpoint fd (the old
  open file description is replaced/closed); the application must re-add the
  fd to the epoll instance after activation (2.8, 3.3). Early activation avoids
  this because registration already targets the Unix endpoint. Duplicated
  descriptors share the endpoint open file description; Linux keys epoll
  registrations by `(open file description, fd number)`, so adding a *different
  duplicate fd number* of the same endpoint succeeds and is tracked separately
  (`EEXIST` applies only when the same fd number is added again; 3.3). Each
  registered duplicate receives its own event notification, and readiness
  refers to the shared object.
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
  registration and the post-activation re-add requirement.
