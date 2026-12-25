# pxy — Go broker / thin C shim

Run dynamically linked TCP and UDP clients through SOCKS4a, SOCKS5, HTTP
CONNECT or raw proxy chains without modifying the application. UDP datagrams
are proxied through a single SOCKS5 `UDP ASSOCIATE` hop, with a DNS-over-TCP
exception for port 53 through ordinary `CONNECT` chains.

The launcher, configuration parser, proxy protocols, chain selection and DNS
mapping are implemented in Go. Only libc interception and socket handoff remain
in C. The Go runtime is **not** loaded into the target application.

## Build

Requirements: Go 1.27+, a C11 compiler, binutils (`strip`, `objcopy`), and
[Task](https://taskfile.dev). **Linux only.** Other operating systems are not
supported. Docker is required only for `task libs`.

```sh
task check
task test
task build
```

Outputs in `bin/`:

- `pxy` — static Go launcher and broker with all embedded preload shims.
- `libpxy.so.4` — native Linux C shim for the build host (used by local tests,
  `task install` and e2e checks).
- `_pxy` — zsh completion generated from Cobra, not maintained by hand.

The launcher embeds five shims in `internal/shim/libs/debian10` through
`debian14`, built by `task libs` in matching Debian Docker images (glibc 2.28,
2.31, 2.36, 2.41 and 2.43 respectively). Debian 14 currently uses
`debian:forky-slim`; override `DEBIAN14_IMAGE` if a different image is needed.
The embedded libraries are tracked in the repository, so normal builds do not
need Docker. Rerun `task libs` after changing `src/libpxy.c` or the image
versions.

The Taskfile follows the same structure as `pandaxng`: optional `build.env`,
`GOBIN`/`GO_PACKAGES`/`BIN`/`APP` variables, internal `setup`, and
`check`/`test`/`build`/`package`/`release` tasks. `task check` runs `go vet`,
`go fmt`, `go fix`, and the C syntax check; `task test` depends on `build`, which
runs `setup` and `check`. The Go binary is static, stripped and built with
`CGO_ENABLED=0`, `-tags netgo`, `-trimpath`, `-extldflags '-static' -w -s
-buildid=`, and `-gcflags "all=-dwarf=false -l"`, followed by `strip` and
`objcopy --strip-unneeded`. Version and commit are injected through `main.version`
and `main.commit` only when `VERSION` is supplied. The shim is necessarily a
separate dynamic library. Build natively for the target architecture and libc; do
not set `GOOS`/`GOARCH` to a different target while compiling the shim with the
host C compiler.

```sh
task libs                            # rebuild embedded Debian 10–14 shims; needs Docker
task install                         # /usr/local; may require elevated privileges
task install PREFIX="$HOME/.local"
task install DESTDIR=/path/to/staging # package staging, not the runtime prefix
task package                         # local archive, no publication
task e2e-local                       # offline local rules/DNAT/UDP checks; no proxy/Internet needed
task e2e                             # full e2e: local rules + TCP/HTTPS + DNS + UDP via SOCKS5
task release VERSION=v5.0.0           # explicitly publishes via gh
```

`task package` and `task release` create an archive containing the `pxy` binary
and the commented example `pxy.yaml` at its root. Extract and install the binary,
then run `pxy setup` once to select and install the matching embedded shim:

```sh
tar -xzf bin/pxy_linux_amd64.tar.gz
sudo install -m 755 pxy /usr/local/bin/pxy
sudo pxy setup
```

`pxy setup` detects the host glibc, writes the newest compatible shim to
`/usr/local/lib/libpxy.so.4`, creates the standard configuration at
`/usr/local/etc/pxy.yaml` (mode `0644`, preserving an existing file), and
installs the zsh completion at `/usr/local/share/zsh/site-functions/_pxy`.
`task install` still installs the build-host shim and commented example config
directly; both paths preserve an existing `pxy.yaml`. Task is the supported
build interface. `task install` and `pxy setup` install the generated zsh
completion for `pxy`; enable zsh's `compinit` to use it. Completion
delegates program names and their arguments to zsh, without reserving a
`completion` subcommand; `setup` is the one reserved subcommand name.

Docker Compose builds a glibc-based release archive into `bin/` with the same
Task tasks, running the container as a non-root user:

```sh
mkdir -p bin
env UID="$(id -u)" GID="$(id -g)" docker compose run --rm --build pxy
```

`UID`/`GID` are passed explicitly because shells normally do not export them
(and `UID` is readonly in POSIX shells); Compose cannot otherwise discover the
host IDs. The bind mount requires the matching host UID/GID so the non-root
container user can write `bin/`.

## Usage

```sh
sudo pxy setup
bin/pxy --write-config ./pxy.local.yaml
bin/pxy --file ./pxy.local.yaml curl https://example.com
bin/pxy -q -f my.yaml ssh user@example.com
bin/pxy -v
```

The CLI uses Cobra + Fang v2 (`charm.land/fang/v2`). All user-facing flags have
long and short forms; `--version` is provided by Fang from the injected
`main.version`/`main.commit` values:

| Long | Short | Purpose |
| --- | --- | --- |
| `--file PATH` | `-f PATH` | YAML configuration file |
| `--write-config PATH` | `-w PATH` | Save the bundled standard YAML to a new file |
| `--quiet` | `-q` | Suppress diagnostics |
| `--debug` | `-d` | Trace target/child syscalls to a private `/tmp` log; requires `strace` |
| `--resolve` | `-r` | Resolve the following hostname through the chain |
| `--help` | `-h` | Show help |
| `--version` | `-v` | Show version |

Place pxy flags before the program name. All arguments after that name
are passed unchanged to the program, including its own `--quiet`, `-f`, etc.

The Go launcher replaces itself with the application using `exec`, preserving
its PID, signals and exit status. Child processes inherit the preload settings.
The old shell-only `on`/`off`/`show` commands are not supported; launch a shell
with `pxy -f my.yaml sh` instead.

### Configuration

Configuration is **YAML only**, parsed and validated entirely in Go. The legacy
v4 text format (`[ProxyList]`, `strict_chain`, etc.) is no longer supported.
Generate the standard configuration without a proxy, existing config,
or preload library:

```sh
bin/pxy --write-config ./pxy.yaml
bin/pxy -w ./another.yaml
```

Standard values are defined by `var defaultConfig` in
[`internal/config/config.go`](internal/config/config.go) and serialized to YAML;
no template file or checkout is required. The parent
directory must exist. New files are private (`0600`, subject to umask); existing
files and symlinks are never overwritten. Use `--quiet/-q` to suppress the success
message. `--write-config` cannot be combined with `--file`, `--resolve` or a target
program. The generated configuration uses SOCKS5 `127.0.0.1:1080`; edit `proxies`
to match your setup before launching a client.

[`pxy.yaml`](pxy.yaml) in the repository root is the commented
example included by `task install`. Its settings match the generated standard
configuration written by `--write-config` and `pxy setup`, which includes
direct-network exclusions for `10.0.0.0/8`, `100.76.0.0/16`, `127.0.0.0/8`,
`172.16.0.0/12` and `192.168.0.0/16`, plus hostname exclusions for `*.ru`
and `localhost`.

```yaml
chain:
  mode: strict
  length: 0
dns:
  proxy: true
  tcp: true
  remote_subnet: 198.18.0.0/15
timeouts:
  connect: 8s
  read: 15s
quiet: false

proxies:
  - type: socks5
    host: 127.0.0.1
    port: 1080
    # username: user
    # password: "secret with spaces or # characters"
  # Or as a proxy URL with optional percent-encoded credentials:
  # - socks5://user:secret@192.0.2.10:1080

localnet:
  - network: 127.0.0.0/8
  - network: 192.168.1.0/24
    port: 443
localname:
  - "*.example.internal"
dnat:
  - from: 1.1.1.1:443
    to: 2.2.2.2:8443
```

| Setting | Default / allowed values |
| --- | --- |
| `chain.mode` | `dynamic`; also `strict` or `random` |
| `chain.length` | `1` when omitted; `0` uses all configured proxies; otherwise positive and at most the number of proxies; number of proxy hops in each chain attempt for all modes |
| `dns.proxy` | `false` |
| `dns.tcp` | `true`; send proxied UDP port 53 datagrams as DNS-over-TCP through any chain; `false` keeps `UDP ASSOCIATE` for a single SOCKS5 proxy (chains without `UDP ASSOCIATE` still use DNS-over-TCP) |
| `dns.remote_subnet` | `198.18.0.0/15`; IPv4 CIDR network, or legacy integer 0–255 meaning `N.0.0.0/8` |
| `timeouts.connect` | `10s`; duration greater than zero, at most `1h` |
| `timeouts.read` | `4s`; duration greater than zero, at most `1h` |
| `quiet` | `false` |
| `proxies` | Required non-empty list; each entry is a `type`/`host`/`port` mapping (optional `username`/`password`) or a URL string such as `socks5://user:pass@192.0.2.10:1080` |
| `localnet` | Empty; list of `network` (IPv4/CIDR or dotted netmask) and optional `port` |
| `localname` | Empty; case-insensitive hostnames or quoted `"*.domain.com"` patterns |
| `dnat` | Empty; list of `from`/`to` IPv4 addresses with optional `:port` |

Omit optional settings to use defaults. Unknown fields, duplicate keys, null
values, invalid values and multiple YAML documents are rejected. The maximum
file size is 1 MiB. Durations must include units (`500ms`, `8s`, `1m`), not bare
millisecond numbers. Quote wildcard patterns and passwords containing YAML
special characters.

`localnet.port: 0` or an omitted port matches every port. DNAT rules with a
source port take precedence over address-only rules; omitting the destination
port preserves the original port. Rewritten IPs still follow `localnet`.

Proxy hosts may be numeric IPv4 addresses or DNS hostnames. Hostnames are
resolved locally when dialing the proxy endpoint (or by the previous proxy when
the hostname names a later chain hop). SOCKS5 username/password and HTTP Basic
authentication are supported. `raw` performs no handshake: the listener
at that hop is responsible for forwarding to the next destination.

A proxy entry may be written either as a structured mapping or as a URL string
with scheme `socks5`, `socks4`, `http` or `raw`:

```yaml
proxies:
  - socks5://user:password@192.0.2.10:1080
```

The URL requires a numeric IPv4 host or DNS hostname and an explicit port, and
must not include a path, query or fragment. Percent-encode special characters
in username and password (for example, `@` as `%40` and `:` as `%3A`).

`chain.length` limits the number of proxy hops in every chain attempt. A value
of `0` automatically uses all configured proxies; when the field is omitted it
defaults to `1`. Strict chains use the first `chain.length` proxies in
configured order and require every selected hop. Dynamic chains use up to
`chain.length` available proxies through the preceding hops, skip a failed hop,
and replenish from the remaining list on retry. Random chains choose
`chain.length` distinct proxies at random. A rejected final destination is
never retried directly.

Configuration precedence:

1. `PXY_SOCKS5_PORT` (with optional `PXY_SOCKS5_HOST`, default `127.0.0.1`).
2. `--file path` / `-f path`, then `PXY_CONF_FILE`.
3. Current working directory.
4. `$HOME/.pxy/`.
5. `<build-time PREFIX>/etc/`.
6. `/etc/`.

In each directory, names are tried in this order: `pxy.yaml`,
`pxy.yml`. Directory priority wins: a project-local
`pxy.yml` is preferred over a home-directory `pxy.yaml`.
Legacy `pxy.conf` files are not searched. No `--file` is needed when a
standard name is found. The first existing file is used; an invalid or unreadable
candidate fails rather than silently trying another configuration.

Legacy text configurations must be converted to the YAML structure above;
no automatic conversion or overwrite is performed.

For the environment shortcut, set `PXY_DNS` to enable remote DNS.
`PXY_QUIET_MODE=1` or `-q` suppresses broker diagnostics. Invalid
configuration and explicitly missing files now fail early instead of silently
falling back. `PXY_LIB` can override the shim's absolute path.

Unless `quiet` is enabled, every proxy-chain hop prints
`[pxy] proxy: <host:port> connected` as soon as it is established, or
`[pxy] proxy: <host:port> failed: <error>` when that hop fails. Failures also
include the error. Credentials are never printed.

```sh
PXY_SOCKS5_HOST=127.0.0.1 \
PXY_SOCKS5_PORT=1080 \
PXY_DNS=1 \
bin/pxy curl https://example.com
```

### DNS

With `dns.proxy: true`, the broker assigns synthetic IPv4 addresses from
`dns.remote_subnet` (default `198.18.0.0/15`, the IANA Benchmarking range
commonly used for fake-IP addressing) and sends the original hostname to the
last proxy. A legacy integer `0`–`255` is accepted as `N.0.0.0/8`. DNS mappings are shared by
all processes using that broker, including a child resolving a name before its
parent connects. `/etc/hosts` entries and explicit `localname` exceptions are
handled locally. Only `localname` addresses are automatically marked direct;
other locally sourced addresses still follow `localnet` and proxy rules.
For `localname`, the system resolver supplies IPv4 addresses: the first is
returned and all are marked direct for the lifetime of the broker, regardless
of port or which name (or literal address) is later used. Thus another name
sharing an address can also bypass the proxy. A mapped or unknown synthetic
address takes precedence over that direct mark. With `dns.proxy: true`, an
IPv4 from the broker's startup `/etc/hosts` snapshot is returned without a
direct mark; DNAT and `localnet` still apply unless it was marked by
`localname`. With `dns.proxy: false`, non-`localname` lookups are delegated to
the application instead of consulting that snapshot.

`pxy --resolve` returns **real** IPv4 records using DNS-over-TCP through the chain,
without `drill` or `dig`:

```sh
bin/pxy --file my.yaml --resolve example.com
PXY_DNS_SERVER=8.8.8.8 bin/pxy --file my.yaml --resolve example.com
```

`PXY_DNS_SERVER` affects this helper only, not `dns.proxy`.

### UDP

Outgoing IPv4 UDP (`AF_INET`, `SOCK_DGRAM`) from dynamically linked
applications normally travels through a single SOCKS5 proxy using
`UDP ASSOCIATE`. The single `socks5` entry from `proxies` above serves TCP and
UDP alike, including its optional `username`/`password`. Both structured
entries and proxy URL strings such as
`socks5://user:password@127.0.0.1:1080` are accepted. Non-DNS UDP through any
other proxy configuration (`http`, `socks4`, `raw`, or more than one hop) fails
with an explicit error instead of a direct fallback.

Proxied UDP to port 53 is a DNS-only exception: each application datagram is
sent as DNS-over-TCP (2-byte big-endian length framing) over an ordinary TCP
`CONNECT` through the chain, not as general UDP-over-TCP. This is the default
(`dns.tcp: true`) for every chain configuration, including a single SOCKS5
proxy; `dns.tcp: false` keeps normal `UDP ASSOCIATE` for a single SOCKS5 proxy,
while chains that cannot use `UDP ASSOCIATE` (`http`, `socks4`, `raw`, or
multiple hops) still use DNS-over-TCP for port 53.

The minimal single-SOCKS5 configuration for TCP and UDP:

```yaml
proxies:
  - type: socks5
    host: 127.0.0.1
    port: 1080
    # username: user
    # password: "secret with spaces or # characters"
```

DNS-over-TCP for port 53 is the default. To keep port 53 on SOCKS5
`UDP ASSOCIATE` for that same single SOCKS5 proxy:

```yaml
dns:
  tcp: false
proxies:
  - type: socks5
    host: 127.0.0.1
    port: 1080
```

UDP destinations follow the same routing rules as TCP (`localnet`,
`localname`, DNAT); with `dns.proxy: true`, names resolved through the broker
are also usable as UDP destinations. These rules, local DNS behavior and the
`bind`/event-loop/`fork`/`exec` limitations are detailed in **UDP routing and
DNS** below.

Launch UDP applications through the launcher like any TCP client — it starts
the broker and preloads the shim itself, so setting `LD_PRELOAD` manually is
not sufficient:

```sh
bin/pxy --file pxy.yaml dig @1.1.1.1 example.com
bin/pxy -q -f pxy.yaml nc -u 1.1.1.1 53
```

The implemented MVP covers outgoing IPv4 `SOCK_DGRAM` through that one
`UDP ASSOCIATE` hop, plus the port-53 DNS-over-TCP exception — connected and
unconnected datagrams, including sockets that `bind()` a local port first and
send later. IPv6 UDP, non-DNS UDP over multi-hop or non-SOCKS5 chains, and
bind-only receive sockets are outside it;
[`docs/udp-design.md`](docs/udp-design.md) records the exact scope, exceptions
and error behavior. This coverage is interception-based, not a sandbox: pxy
proxies only the libc calls it hooks, so it does not guarantee isolation of
all network traffic — see the first bullet of **General limitations**.

### UDP routing and DNS

UDP shares the broker's DNS mappings with TCP (see **DNS** above), and each
datagram is routed per destination by the same rules as a TCP connect, in
order: a synthetic address with a broker mapping is proxied as the original
hostname; an address marked by `localname` routes direct before DNAT and
`localnet`; at most one non-recursive DNAT rewrite is applied; `localnet` is
matched against the rewritten address and port; everything else goes through
the SOCKS5 relay (or, for port 53, through the DNS-over-TCP exception
described in **UDP** above). Direct and proxied destinations may alternate
freely within one association.

- **Local DNS.** With `dns.proxy: true`, names resolved through the broker map
  to synthetic IPv4 addresses, and the relay receives the original hostname as
  a domain destination, never the synthetic address. With `dns.proxy: false`,
  lookups are delegated to the application: the broker sees only literal IPv4
  addresses and never forwards a UDP hostname, so no remote DNS is claimed.
  `localname` patterns resolve through the system resolver and every returned
  address is marked direct; `/etc/hosts` entries also resolve locally but,
  unless `localname` marked them, still follow DNAT and `localnet` and
  otherwise relay as literal IPv4. With `dns.proxy: true`, an unmapped address
  inside the synthetic subnet is rejected before all other rules: the datagram
  is dropped with a logged error and the association stays alive.
- **`localnet` and DNAT.** A `localnet` match (or a `localname` mark) sends
  the datagram from a broker-owned UDP socket bound to the wildcard address —
  one per association, created lazily — and replies carry the responder's real
  source address and port, not the relay's. DNAT is applied before `localnet`
  and is not recursive, so the rewritten address is what `localnet` matches. A
  destination that no rule sends direct is never bypassed: it goes through the
  relay, and relay failures are datagram losses, not direct fallbacks.
- **DNS-over-TCP exception.** A proxied datagram whose effective destination
  port is 53 is sent as one DNS-over-TCP exchange (2-byte big-endian length
  prefix) over an ordinary TCP `CONNECT` through the chain. This applies
  by default, including a single SOCKS5 proxy; `dns.tcp: false` opts a single
  SOCKS5 proxy back into `UDP ASSOCIATE`, while chains that cannot use
  `UDP ASSOCIATE` (`http`, `socks4`, `raw`, or multiple hops) always use
  DNS-over-TCP. Direct port-53 destinations still use direct UDP. Each
  query owns its TCP connection and is bounded by the configured timeouts;
  failures are logged and drop that reply without closing the association,
  while association teardown cancels any in-flight exchange. A literal IPv4
  reply source goes through reverse DNAT, and a hostname destination keeps
  its synthetic IPv4 source (there is no relay-reported source in this path).
  Responses above the UDP payload limit (`65 507` bytes) are dropped and
  logged. This is only a DNS exception, not general UDP-over-TCP: other ports
  on chains without `UDP ASSOCIATE` still fail explicitly.
- **Relay loss.** A lost SOCKS5 control connection is fatal to the
  association: the relay, the direct socket and the endpoint are closed, and
  nothing re-associates, retries or reroutes on that socket. Recovery means a
  new socket and thus a new association; the observable errors are enumerated
  in **UDP coverage and errors** below.
- **`bind`.** Binding a covered socket is local: it reserves a real local port
  on a hidden reservation socket, feeds `getsockname()`, and never affects
  routing or relay setup. Bind plus a later send is supported, while bind-only
  receive sockets get no relay (see the `bind` row in **UDP coverage and
  errors**).
- **Event loops.** `poll`, `select` and `epoll` are not intercepted: readiness
  is the kernel readiness of the endpoint descriptor, so broker or relay
  failure surfaces only as endpoint EOF/HUP (see the coverage table).
- **`fork`/`exec`.** Shim state is per-process logical state. After `fork` the
  endpoint and its broker association are shared and both processes can use
  them: reads drain the same queue and sends interleave as whole frames. After
  `exec` the shim state is lost, and a covered descriptor kept open is an
  unrecognized Unix endpoint whose reads return raw framed records — recreate
  UDP sockets in the executed image (see **UDP coverage and errors**).

## Architecture

```text
Go launcher ── starts broker, sets preload, execs application
                                      │
Application + C shim ── Unix socket ── Go broker
                                      ├── parses configuration
                                      ├── owns shared DNS mappings
                                      └── establishes proxy tunnels

Connected TCP descriptor ── SCM_RIGHTS ── C shim ── dup2(application fd)
Application data ───────────────────────────────── proxy chain
```

Control messages are versioned and fixed-size. Each hook uses a separate Unix
connection, avoiding inherited connection locks after `fork`. The socket is
inside a private `0700` directory and has mode `0600`. A dead or unavailable
broker causes intercepted operations to fail closed, not bypass the proxy.
After handoff, the broker closes its socket copies; **it does not relay payload**.

An inherited pipe starts broker lifetime tracking across `fork`/`exec`. On
load the shim also registers its PID with the broker and holds a lifetime
control connection; fork children register their own PIDs. Where `pidfd_open`
is available the broker tracks each registered process independently of its
descriptors, so detached/daemonized children that close inherited descriptors
(`close_fds`) keep working after the launcher exits. Older kernels fall back to
the held lifetime connection. The broker cleans up when the
launcher pipe is gone and all registered processes/connections are gone, after
a short handoff grace period. The application must retain access to the broker
socket (e.g. across `chroot`).

Internal re-execution uses `PXY_INTERNAL_BROKER` (socket path) or
`PXY_INTERNAL_COMPLETION` (`zsh` or `context`), not CLI flags. These
selectors are consumed and removed from the environment before running a mode
or launching children; they are not user configuration options. The launcher
also passes `PXY_INTERNAL_PROXY_DNS` (`0` or `1`) and
`PXY_INTERNAL_REMOTE_SUBNET` (IPv4 CIDR, e.g. `198.18.0.0/15`) to the C shim
for synthetic-DNS connected filtering; these are internal as well, not user
configuration.

## Limitations and compatibility

There is no binary compatibility preflight: linkage alone cannot prove whether
an application uses interposable libc functions.

### Diagnostic mode

```sh
pxy --debug curl https://example.com
pxy -d curl https://example.com
```

Requires `strace` in `PATH` and permission to trace a child process. No `sudo` is
normally needed; container/security policies may prohibit tracing. If tracing
cannot start, debug mode fails instead of silently running without diagnostics.
Normal mode has no `strace` dependency.

Each run creates `/tmp/pxy-debug-<random>.log` with mode `0600` (subject
to umask). Its path is printed to stderr even with `--quiet`; application stdout
is unchanged. Logs are retained for inspection; delete them when no longer
needed. There is no automatic rotation/size limit, so long runs can fill `/tmp`.

The trace follows threads and child processes, recording timestamps, syscall
durations and socket addresses. Only the target tree is traced, not the Go
broker. The tracer itself does not load the C shim. Exec arguments, environment
and network payloads are not decoded; other than socket metadata, selected
syscall arguments are printed as raw numbers/pointers. Logs still contain
sensitive addresses, paths and process metadata.

`AF_UNIX` connects to `broker.sock` show shim requests. Target `AF_INET`/`AF_INET6`
connects are direct calls, but can be intentional `localnet`/`localname`
exclusions, not necessarily leaks. Already-open/passed sockets, `io_uring` and
other unobserved mechanisms need further analysis. The log does **not** give an
automatic compatibility verdict, block connections or guarantee future behavior.

For UDP the trace shows the shim-emulated calls of the application, never the
network operations behind them. On a covered UDP descriptor `socket()` issues
no `AF_INET` syscall: the visible lines are the shim's `AF_UNIX` control
connection to `broker.sock` (the ASSOCIATE request) and the endpoint setup
around it (`dup3`, `fcntl`). `connect()` changes shadow state only and makes
no `connect` syscall; `getsockname()`/`getpeername()` are answered from shadow
state with no syscall either. `bind()` never touches the endpoint fd: it
appears in the trace only through the hidden reservation socket's own decoded
`socket`/`bind` lines (plus its `setsockopt` reuse options and, for a zero
port, `getsockname`) — including the automatic bind a first `connect()` or
destination send performs. Datagram `sendto`/`sendmsg`/`recvfrom`/`recvmsg`
are raw hex calls on the Unix endpoint: no payload or destination is decoded,
and a successful send records only that a frame was queued toward the broker,
not that it was routed or delivered.

Everything the broker does is invisible in the trace: ASSOCIATE establishment,
synthetic DNS reverse mapping, direct/proxy routing decisions, relay datagram
forwarding, direct-route sends from broker-owned sockets, association loss and
drop logging. Those failures surface as broker warnings on stderr (run without
`--quiet`), e.g. `[pxy] datagram failed`, never in the strace log; the mock or
real relay's traffic is the other place to observe it. A trace free of errors
is therefore no evidence that any datagram reached its destination.

Tracing adds overhead and can change timings, privilege handling and signal
behavior. `strace -D` runs the tracer separately while the launcher process
becomes the target, preserving its PID, parent relationship and exit status.
Traced descendants can keep the tracer/log active after the initial target exits.
`--debug` requires a program; it cannot be combined with `--resolve` or
`--write-config`.

### General limitations

- **Not a network sandbox or a universal traffic/DNS leak prevention tool.**
  Coverage is limited to intercepted libc calls: IPv4 TCP `connect`, the
  intercepted resolver APIs and the IPv4 UDP operations described in this
  document. Raw sockets, direct syscalls, unhooked resolver APIs and IPv6
  connections are not proxied; IPv6 `connect` calls pass through unchanged.
- **UDP MVP scope:** outgoing IPv4 `SOCK_DGRAM` datagrams through a single
  SOCKS5 proxy (`UDP ASSOCIATE`), plus the port-53 DNS-over-TCP exception over
  ordinary `CONNECT` chains; the per-call coverage, supported modes and error
  behavior are enumerated in **UDP coverage and errors** below. `bind()`
  reserves a local port and feeds `getsockname()`, but bind-only receive
  sockets — ones that never send — get no relay and receive nothing. IPv6 UDP
  and non-DNS UDP over non-SOCKS5 chains remain outside the MVP. See
  [`docs/udp-design.md`](docs/udp-design.md).
- Statically linked applications and binaries bypassing libc networking do not
  become proxied. The Go launcher being static does not change this restriction.
- Setuid/secure-execution programs may ignore
  preload variables. Do not rely on this tool for their traffic isolation.
- As in the C implementation, proxied connects establish a new socket and
  replace the caller's descriptor. Original bind state, socket options, duplicate
  descriptors and pre-existing event-loop registrations are not preserved.
  File status flags and `FD_CLOEXEC` are restored; proxied nonblocking connects
  still perform a synchronous handshake.
- `localname` resolution uses Go's system resolver (`/etc/hosts` and DNS), not
  arbitrary libc NSS plugins. A matching wildcard excludes subdomains, not the
  bare parent domain.
- Directly setting `LD_PRELOAD` is no longer sufficient: use the Go launcher
  so a broker exists. Configuration is snapshotted once at launch.
- Shared-library architecture and libc must match the target application.
  `pxy setup` selects the embedded shim for the host's glibc (2.28 or newer;
  Debian 10–14 baselines), but a shim built for a newer glibc will not load on
  an older one. Non-glibc systems such as musl are not supported by `setup`.
  This rewrite intentionally targets Linux only.

### UDP coverage and errors

A covered UDP socket is one created through the shim as `AF_INET`/`SOCK_DGRAM`
with protocol `0` or `IPPROTO_UDP`. Activation replaces the descriptor with a
Unix `SOCK_SEQPACKET` endpoint, so every covered call is classified in the shim:

| Call | Behavior on a covered descriptor |
| --- | --- |
| `socket` | Early activation through the broker; fails closed with no native UDP fd when the broker is unavailable (`ECONNREFUSED`, `ENOENT`, `ECONNRESET`, `EPROTO`). |
| `connect` | Local state change only: IPv4 commits or replaces the default peer (`EINVAL` for port 0), `AF_UNSPEC` disconnects, non-IPv4 fails `EAFNOSUPPORT`. No broker RPC, so proxy/relay problems surface on datagrams, not here. |
| `send`, `sendto`, `sendmsg` | One framed datagram to the endpoint; `EDESTADDRREQ` without a committed peer, `EMSGSIZE` above 65 507 payload bytes (per-route SOCKS5 limits are smaller and enforced asynchronously), `EAGAIN` on a full nonblocking queue. |
| `recv`, `recvfrom`, `recvmsg` | Frame decoding and source mapping; connected sockets admit only datagrams whose mapped source matches the committed peer address and port. |
| `read`, `write`, `readv`, `writev` | Emulated as the calls above on covered fds; other descriptors untouched. |
| `dup`, `dup2`, `dup3`, `fcntl(F_DUPFD*)` | Copies share one socket object, state and endpoint; `FD_CLOEXEC` follows Linux. |
| `close` | Drops one reference; the association ends with the last copy. |
| `getsockname`, `getpeername` | Answered from shim state, never from the endpoint: `getsockname` reports the recorded `bind()` address — `0.0.0.0:0` before any bind or automatic bind, the bound or kernel-chosen port afterwards — and `getpeername` fails `ENOTCONN` while unconnected. |
| `getsockopt`, `setsockopt` | Emulated `SO_TYPE`/`SO_DOMAIN`/`SO_PROTOCOL`/`SO_ERROR`, `SO_RCVTIMEO`/`SO_SNDTIMEO` (applied to the endpoint) and `SO_SNDBUF`/`SO_RCVBUF` (delegated to the endpoint); `SO_REUSEADDR`/`SO_REUSEPORT`/`SO_BROADCAST` are recorded in shadow state and applied by `bind()` to its hidden reservation socket. `SO_BROADCAST` is also required for sends to broadcast IPv4 destinations (`EACCES` without it), and the broker enables broadcast on its direct UDP socket. Unlisted options, including all `IP_*` and multicast ones, fail with `ENOPROTOOPT`. |
| `poll`, `select`, `epoll` | Not intercepted: readiness is the kernel readiness of the endpoint; broker/relay failures surface only as endpoint EOF/HUP. |
| `bind` | Local only, no broker RPC: argument checks (`EFAULT`, `EINVAL`, `EAFNOSUPPORT`), `EINVAL` on any recorded bind including after connect and disconnect (a documented deviation), kernel `EADDRINUSE`/`EADDRNOTAVAIL` from a hidden reservation socket that holds the port until the last descriptor closes and carries the shadowed reuse options. `INADDR_ANY` stays `0.0.0.0`; a zero port reports the kernel-chosen port. Bind-only receive sockets get no relay. |
| `ioctl` | Not intercepted: `FIONREAD` counts frame bytes including 8-byte IPC headers, not the next datagram's payload length. |
| `sendmmsg`, `recvmmsg`, `splice`, `sendfile` | Explicit `ENOSYS` on a covered descriptor (either one for `splice`/`sendfile`); other descriptors keep the native calls. |
| `shutdown` | Always `EOPNOTSUPP`; peer, filter and association stay unchanged. |

Supported modes: connected and unconnected datagrams, explicit per-datagram
`sendto`/`sendmsg` destinations on connected sockets, `SOCK_NONBLOCK`/
`O_NONBLOCK` and `MSG_DONTWAIT` (both return `EAGAIN` when nothing is queued),
`MSG_PEEK` and `MSG_TRUNC` with Linux conventions, `MSG_NOSIGNAL` on sends,
zero-length datagrams, descriptor sharing across `dup` and `fork` (threads
share the shim safely; each process keeps its own logical state), and
`bind()` with a later `connect()` or send — the first connect or destination
send on an unbound socket automatically records `0.0.0.0` with an ephemeral
port, and a bound socket reports its reservation through `getsockname()`.
Unsupported
send/receive flags and `msg_control` ancillary data fail with `EOPNOTSUPP`; no
cmsgs are ever produced. After `exec` the shim state is lost: a covered
descriptor kept open without `FD_CLOEXEC` is an unrecognized Unix endpoint
whose reads return raw framed records, so UDP sockets must be recreated in the
executed image.

Error behavior is fail-closed with no direct fallback. A successful send means
only that the frame was queued toward the broker, not delivered: routing, relay
and delivery failures after that point are datagram losses logged by the broker
(unless `--quiet`), and receive windows simply see no data (`EAGAIN` when
nonblocking). A dead broker, a lost SOCKS5 control connection or broker
shutdown tears the association down without recovery: receives return
`ECONNRESET`, later sends fail with `EPIPE`/`ECONNRESET`, and no datagram is
ever rerouted directly. An unsupported UDP configuration (`http`, `socks4`,
`raw`, or more than one proxy) is an explicit error instead of a fallback; an
unconnected socket discovers it only when its first proxied datagram is
dropped.

Outside the MVP: IPv6 UDP (such sockets are created natively and pass through
unproxied), multi-hop and non-SOCKS5 chains, receiving on a bound local port
(bind-only receive sockets get a local reservation but no relay),
`sendmmsg`/`recvmmsg`,
`splice`/`sendfile`/`shutdown`, ancillary data (`IP_PKTINFO`,
`IP_RECVORIGDSTADDR`, timestamps), statically linked binaries, `io_uring` and
direct syscalls, and sockets inherited already open or passed between
processes.

## Tests

`task test` runs `task check`, builds the production binaries (which also runs
`strip` and `objcopy`), and runs self-contained unit and integration tests, both
normally and with the Go race detector (`CGO_ENABLED=1` for race tests only).
Integration tests compile their own launcher, shim and C
client and use only loopback proxy/echo servers: no public proxies or Internet
access required. They cover authentication, mixed chains, dead proxies, remote
DNS, `fork`/`exec`, concurrent calls, bypass/DNAT rules, descriptor flags,
fail-closed behavior and broker cleanup.

### End-to-end test

```sh
task e2e
task e2e SMOKE_PROXY_HOST=127.0.0.1 SMOKE_PROXY_PORT=1080
task e2e SMOKE_PROXY_USER=user SMOKE_PROXY_PASSWORD=secret
task e2e-local # offline subset; no external SOCKS proxy or Internet needed
```

`task e2e` builds the current code, first runs `e2e-local`, and then runs
`tests/smoke_e2e.py` against the configured SOCKS5 proxy (default
`127.0.0.1:1080`).

The offline stage starts a Python HTTP server and a UDP echo server on random
IPv4 loopback ports, serving unique response tokens, and reserves a separate
non-listening TCP port as a dead proxy:

- Checks `localnet` for TCP and UDP: matching CIDR/dotted-mask rules bypass the
  dead proxy; absent rules, wrong networks and wrong ports must fail without
  reaching the local server.
- Checks `localname` through Python's clients: TCP exact and normalized names
  and an exact UDP hostname work, while absent/unrelated rules and a wildcard
  for the bare parent must fail. Modern curl handles `localhost` internally,
  and `--resolve` also skips libc DNS, so neither would test the actual
  hostname rule.
- Checks TCP `dnat` rewriting to a local server, including the required follow-up
  `localnet` match and a wrong-from-port negative control.
- Verifies exact response bodies and hit counts, not just exit status. Local
  servers and temporary YAML files are cleaned up on exit.

The live end-to-end stage creates a separate strict single-SOCKS5 YAML config
with remote DNS enabled and checks all of the following through pxy:

- `getaddrinfo("ident.me")` returns synthetic `198.18.0.0/15` addresses while
  direct resolution returns real IPv4.
- `https://ident.me` works directly and through pxy, both returning valid
  non-empty external IPv4 addresses (they may be equal behind a shared NAT). A
  dead-proxy negative control with the same curl request must fail, proving
  requests actually use the configured proxy chain.
- `pxy --resolve example.com` returns real A records through DNS-over-TCP and
  the proxy chain, never synthetic broker addresses.
- UDP DNS queries reach `1.1.1.1:53` as a literal destination and
  `ns1.cloudflare.com:53` through synthetic remote DNS, using both connected
  and unconnected sockets. DNS responses must have matching IDs, no error code,
  and A records; hostname replies must report the real source IPv4 while
  `getpeername()` keeps the synthetic committed peer.
- With the default `dns.tcp: true`, a connected hostname query and an
  unconnected literal query to port 53 complete through ordinary CONNECT
  DNS-over-TCP; hostname
  replies keep the synthetic source address and literal replies keep the
  literal destination as source.

The environment shortcut, curlrc and curl's own proxy settings are disabled so
they cannot bypass the intended test path. Python 3 and curl are required; the
complete `task e2e` also requires Internet access and a running SOCKS5 proxy
that supports TCP plus `UDP ASSOCIATE` relay to the public destinations above.
Use `SMOKE_PROXY_USER`/`SMOKE_PROXY_PASSWORD` for an authenticated proxy.
`task e2e-local` works offline. None of the checks changes system DNS/hosts,
uses namespaces, or needs sudo.

## License

GPL-2.0-or-later; see [LICENSE](LICENSE).
