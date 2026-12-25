//go:build linux

// Package integration contains offline end-to-end tests for the launcher, shim
// and broker using loopback servers.
package integration

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"pxy/internal/config"
)

var launcher, client, directClient, shim, root string

func TestMain(m *testing.M) {
	var err error
	root, err = filepath.Abs("../..")
	if err != nil {
		panic(err)
	}
	dir, err := os.MkdirTemp("", "pxy-test-")
	if err != nil {
		panic(err)
	}
	launcher, client = filepath.Join(dir, "pxy"), filepath.Join(dir, "client")
	directClient = filepath.Join(dir, "direct-client")
	libName := "libpxy.so.4"
	flags := []string{"-shared", "-ldl"}
	shim = filepath.Join(dir, libName)
	commands := [][]string{
		{"go", "build", "-o", launcher, "./cmd/pxy"},
		{"go", "build", "-o", directClient, "./tests/integration/testdata/direct.go"},
		append([]string{"cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fPIC", "-pthread",
			"src/libpxy.c", "-o", shim}, flags...),
		{"cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread",
			"tests/integration/testdata/client.c", "-o", client},
	}
	for _, args := range commands {
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Dir = root
		cmd.Env = append(cleanEnv(), "CGO_ENABLED=0")
		if output, err := cmd.CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "%v: %v\n%s", args, err, output)
			os.RemoveAll(dir)
			os.Exit(1)
		}
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// syntheticIPv4 reports whether ip is in the default 198.18.0.0/15 synthetic
// DNS range.
func syntheticIPv4(ip net.IP) bool {
	v4 := ip.To4()
	return v4 != nil && v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)
}

func cleanEnv() []string {
	var env []string
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "PXY_") && !strings.HasPrefix(entry, "LD_PRELOAD=") &&
			!strings.HasPrefix(entry, "CGO_ENABLED=") {
			env = append(env, entry)
		}
	}
	return env
}

func TestInternalCompletionEnvironment(t *testing.T) {
	for _, tc := range []struct {
		mode string
		args []string
		want string
	}{
		{"zsh", nil, "#compdef pxy\n"},
		{"context", nil, "-1\n"},
		{"context", []string{"-f"}, "0\n"},
		{"context", []string{"-q", "-f", "settings.yaml", "curl", "--output"}, "2\n"},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cmd := exec.CommandContext(ctx, launcher, tc.args...)
		cmd.Env = append(cleanEnv(), "PXY_INTERNAL_COMPLETION="+tc.mode,
			"PXY_CONF_FILE=/nonexistent/config.yaml")
		out, err := cmd.CombinedOutput()
		cancel()
		if err != nil || !strings.HasPrefix(string(out), tc.want) {
			t.Fatalf("completion %s %q: %v\n%s", tc.mode, tc.args, err, out)
		}
	}
}

func TestInternalBrokerRequiresPipes(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "broker.sock")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, launcher)
	cmd.Env = append(cleanEnv(), "PXY_INTERNAL_BROKER="+socket)
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "internal broker requires launcher pipes") {
		t.Fatalf("broker without launcher pipes: %v\n%s", err, out)
	}
	if _, err := os.Lstat(socket); !os.IsNotExist(err) {
		t.Fatalf("broker without launcher pipes created socket: %v", err)
	}
}

func TestInternalEnvironmentNotInheritedByTarget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pxy.yaml")
	if err := config.WriteDefault(path); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, launcher, "-q", "-f", path, "sh", "-c",
		`test "${PXY_INTERNAL_BROKER+x}" != x && test "${PXY_INTERNAL_COMPLETION+x}" != x`)
	cmd.Env = append(cleanEnv(), "PXY_INTERNAL_BROKER=", "PXY_INTERNAL_COMPLETION=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("internal selectors leaked into target: %v\n%s", err, out)
	}
}

func listen(t *testing.T, handler func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				handler(c)
			})
		}
	}()
	t.Cleanup(func() { ln.Close(); <-done; wg.Wait() })
	return ln.Addr().String()
}

func echo(t *testing.T) string {
	return listen(t, func(c net.Conn) { io.Copy(c, c) })
}

type proxy struct {
	address string
	mu      sync.Mutex
	targets []string

	// Stage 15.3 observation store: every SOCKS5 request the mock parsed,
	// every payload chunk it tunneled from a CONNECT client toward the
	// upstream and every datagram its UDP relays exchanged, all appended
	// under mu so tests can take snapshots while connections are still live.
	requests  []socks5Request
	tunneled  [][]byte
	datagrams []relayDatagram

	// UDP ASSOCIATE relay tracking: every relay socket counts in openRelay for
	// as long as it is open and its serving goroutine is registered in relays,
	// so tests can assert that closing the TCP control connection closes the
	// relay socket and stops the goroutine without leaving anything behind.
	relays    sync.WaitGroup
	openRelay atomic.Int32

	// Stage 15.4 failure-mode state. mode selects a negative-path behavior
	// (mockFailAuth, mockFailAssociate, mockFailDrop); the zero value serves
	// normally. failedAuths records one entry per rejected username/password
	// subnegotiation, stating whether the client offered credentials. drop is
	// closed once by the relay goroutine of mockFailDrop's first association
	// right after it forwarded the first datagram, triggering the abrupt
	// control-connection drop.
	mode        string
	failedAuths []bool
	drop        chan struct{}
	dropOnce    sync.Once

	// backend is the stand-in for destinations the mock cannot resolve. The
	// TCP path dials it for every `.invalid` CONNECT target; the UDP relay
	// (Stage 16.1) forwards `.invalid` domain datagrams to it as a UDP
	// address. Empty disables the convention.
	backend string

	// tcpRewrites maps exact CONNECT/SOCKS4 target strings to the upstream
	// address the mock actually dials. Tests use it when a DNAT destination
	// must keep its original port (for example a literal IP on port 53).
	tcpRewrites map[string]string
}

func (p *proxy) rewriteTCP(target, replacement string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.tcpRewrites == nil {
		p.tcpRewrites = make(map[string]string)
	}
	p.tcpRewrites[target] = replacement
}

// The Stage 15.4 mock failure modes. They only affect the SOCKS5 kind; every
// other kind serves normally regardless of mode.
const (
	// mockFailAuth completes the greeting, selects username/password
	// authentication and rejects the subnegotiation with status 1, even for
	// correct credentials: authentication fails without the 0xFF
	// no-acceptable-method path, so the client's credential offer is observed.
	mockFailAuth = "auth"
	// mockFailAssociate completes authentication and answers every UDP
	// ASSOCIATE with REP 5 (connection refused) without allocating a relay;
	// CONNECT requests on the same mock still succeed.
	mockFailAssociate = "associate"
	// mockFailDrop completes UDP ASSOCIATE, allocates the relay and abruptly
	// closes the TCP control connection (RST, as on a proxy crash) as soon as
	// the relay forwarded the association's first datagram.
	mockFailDrop = "drop"
)

// socks5Request is one parsed SOCKS5 request: the requested command (1
// CONNECT, 3 UDP ASSOCIATE), the negotiated authentication method (0x00 none,
// 0x02 username/password) with whether the client then offered
// username/password credentials, where the credentials themselves are never
// recorded, and the requested destination: the upstream target for CONNECT,
// the advertised client endpoint for UDP ASSOCIATE.
type socks5Request struct {
	cmd     byte
	method  byte
	offered bool
	dest    string
}

// relayDatagram is one datagram a mock UDP relay exchanged: the port of the
// relay socket, which belongs to exactly one UDP ASSOCIATE and attributes the
// record to that association, the inner peer address, where an outbound
// datagram was forwarded or where an inbound reply came from, its
// decapsulated payload and the direction. Outbound datagrams travel from the
// client toward the destination, inbound ones are destination replies
// encapsulated back to the client. For domain destinations (Stage 16.1) the
// recorded address keeps the observed hostname instead of the backend address
// the datagram was actually forwarded to.
type relayDatagram struct {
	relay    int
	outbound bool
	dst      string
	payload  []byte
}

func (p *proxy) seen(target string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Contains(p.targets, target)
}

// socks5Requests returns a snapshot of every SOCKS5 request observed so far.
func (p *proxy) socks5Requests() []socks5Request {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.requests)
}

// waitSocks5Requests waits until at least n SOCKS5 requests have been
// observed, then returns the snapshot.
func (p *proxy) waitSocks5Requests(t *testing.T, n int) []socks5Request {
	t.Helper()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for {
		requests := p.socks5Requests()
		if len(requests) >= n {
			return requests
		}
		select {
		case <-timer.C:
			t.Fatalf("mock proxy observed %d SOCKS5 requests, want at least %d", len(requests), n)
		case <-time.After(time.Millisecond):
		}
	}
}

// tunneledChunks returns a snapshot of the CONNECT payload chunks tunneled
// from clients toward their upstream destinations so far.
func (p *proxy) tunneledChunks() [][]byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.tunneled)
}

// targetCount reports how many CONNECT/SOCKS4 requests the mock served. An
// unsupported-chain UDP test asserts zero: the broker must reject the
// configuration before dialing any proxy hop (Stage 5.4).
func (p *proxy) targetCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.targets)
}

// relayDatagrams returns a snapshot of every datagram the UDP relays
// exchanged so far.
func (p *proxy) relayDatagrams() []relayDatagram {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.datagrams)
}

// waitRelayDatagrams waits until at least n relay datagrams have been
// observed, then returns the snapshot.
func (p *proxy) waitRelayDatagrams(t *testing.T, n int) []relayDatagram {
	t.Helper()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for {
		datagrams := p.relayDatagrams()
		if len(datagrams) >= n {
			return datagrams
		}
		select {
		case <-timer.C:
			t.Fatalf("mock proxy relayed %d datagrams, want at least %d", len(datagrams), n)
		case <-time.After(time.Millisecond):
		}
	}
}

// authFailures returns a snapshot of the rejected username/password
// subnegotiations observed so far; each entry states whether the client
// offered credentials.
func (p *proxy) authFailures() []bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.failedAuths)
}

// waitAuthFailures waits until at least n username/password rejections have
// been observed, then returns the snapshot.
func (p *proxy) waitAuthFailures(t *testing.T, n int) []bool {
	t.Helper()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for {
		failures := p.authFailures()
		if len(failures) >= n {
			return failures
		}
		select {
		case <-timer.C:
			t.Fatalf("mock proxy rejected %d authentications, want at least %d", len(failures), n)
		case <-time.After(time.Millisecond):
		}
	}
}

// relayedToward splits the recorded datagrams exchanged with one inner peer
// address into the outbound datagrams the relay forwarded to it and the
// inbound replies it encapsulated back to the client.
func relayedToward(datagrams []relayDatagram, dst string) (outbound, inbound []relayDatagram) {
	for _, rec := range datagrams {
		if rec.dst != dst {
			continue
		}
		if rec.outbound {
			outbound = append(outbound, rec)
		} else {
			inbound = append(inbound, rec)
		}
	}
	return outbound, inbound
}

// waitUDPAssociation waits for the mock to observe exactly one SOCKS5 request
// and pins its shape: a no-auth UDP ASSOCIATE advertising a nonzero client
// port — the observation every single-socket relayed UDP mode produces. Call
// it after the client exited and its datagrams were observed, so a stray
// second association cannot hide behind the wait window.
func waitUDPAssociation(t *testing.T, p *proxy) {
	t.Helper()
	requests := p.waitSocks5Requests(t, 1)
	if len(requests) != 1 {
		t.Fatalf("mock observed %d SOCKS5 requests, want 1 UDP association", len(requests))
	}
	req := requests[0]
	if req.cmd != 3 || req.method != 0 || req.offered {
		t.Fatalf("unexpected UDP ASSOCIATE observation: %+v", req)
	}
	if _, port, err := net.SplitHostPort(req.dest); err != nil || port == "0" {
		t.Fatalf("UDP ASSOCIATE request recorded destination %q, want a nonzero advertised client port", req.dest)
	}
}

// relayedRound asserts that toward one destination the relay recorded one
// outbound datagram per wanted payload and the destination's identical reply
// for each, in send order: the observation contract of the relayed modes that
// block on every echo reply before sending the next datagram.
func relayedRound(t *testing.T, datagrams []relayDatagram, dst string, want []string) {
	t.Helper()
	out, in := relayedToward(datagrams, dst)
	if len(out) != len(want) || len(in) != len(want) {
		t.Fatalf("relay recorded %d outbound and %d inbound datagrams toward %s, want %d each",
			len(out), len(in), dst, len(want))
	}
	for i, rec := range out {
		if string(rec.payload) != want[i] {
			t.Fatalf("relay forwarded datagram %d = %q toward %s, want %q", i, rec.payload, dst, want[i])
		}
	}
	for i, rec := range in {
		if string(rec.payload) != want[i] {
			t.Fatalf("relay returned reply %d = %q from %s, want %q", i, rec.payload, dst, want[i])
		}
	}
}

// sortedPayloads lists the payloads of the given datagrams in sorted order,
// so relayed payloads can be compared with expected payloads as a multiset
// where the order between concurrent associations is not deterministic.
func sortedPayloads(datagrams []relayDatagram) []string {
	payloads := make([]string, len(datagrams))
	for i, rec := range datagrams {
		payloads[i] = string(rec.payload)
	}
	slices.Sort(payloads)
	return payloads
}

// openRelays reports how many UDP ASSOCIATE relay sockets are currently open.
func (p *proxy) openRelays() int {
	return int(p.openRelay.Load())
}

// waitRelays waits until exactly n UDP relay sockets are open. With n == 0 it
// then also waits for every relay goroutine to exit, so a relay socket or
// goroutine that outlives its control connection fails the test instead of
// leaking past it.
func (p *proxy) waitRelays(t *testing.T, n int) {
	t.Helper()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for p.openRelays() != n {
		select {
		case <-timer.C:
			t.Fatalf("mock proxy has %d open UDP relays, want %d", p.openRelays(), n)
		case <-time.After(time.Millisecond):
		}
	}
	if n != 0 {
		return
	}
	done := make(chan struct{})
	go func() {
		p.relays.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-timer.C:
		t.Fatalf("mock proxy kept %d UDP relay goroutines alive with no relays open", p.openRelays())
	}
}

// tunnelRecorder observes the payload the mock tunnels from a CONNECT client
// toward the upstream destination: io.Copy writes each chunk through it and
// it appends a copy to the observation store under the proxy mutex.
type tunnelRecorder struct {
	p *proxy
}

func (rec tunnelRecorder) Write(chunk []byte) (int, error) {
	rec.p.mu.Lock()
	rec.p.tunneled = append(rec.p.tunneled, append([]byte(nil), chunk...))
	rec.p.mu.Unlock()
	return len(chunk), nil
}

// mockProxy starts a mock proxy server of the given kind with default
// behavior; see mockProxyMode for the Stage 15.4 failure modes.
func mockProxy(t *testing.T, kind, backend, user, password string, reject bool) *proxy {
	return mockProxyMode(t, kind, backend, user, password, reject, "")
}

// mockProxyMode starts a mock proxy server whose SOCKS5 behavior follows
// mode: "" serves normally, mockFailAuth rejects the username/password
// subnegotiation, mockFailAssociate refuses every UDP ASSOCIATE with REP 5
// and mockFailDrop tears the control connection down mid-association. The
// mode only affects the socks5 kind and is independent of reject.
func mockProxyMode(t *testing.T, kind, backend, user, password string, reject bool, mode string) *proxy {
	t.Helper()
	p := &proxy{mode: mode, backend: backend}
	if mode == mockFailDrop {
		p.drop = make(chan struct{})
	}
	p.address = listen(t, func(c net.Conn) {
		r := bufio.NewReader(c)
		var target string
		switch kind {
		case "raw":
			target = backend
		case "http":
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			parts := strings.Fields(line)
			if len(parts) != 3 || parts[0] != "CONNECT" {
				return
			}
			target = parts[1]
			header := ""
			for {
				line, err = r.ReadString('\n')
				if err != nil {
					return
				}
				header += line
				if line == "\r\n" {
					break
				}
			}
			if reject || (user != "" && !strings.Contains(header, "Proxy-Authorization: Basic dXNlcjpwYXNz")) {
				io.WriteString(c, "HTTP/1.0 407 Denied\r\n\r\n")
				return
			}
			io.WriteString(c, "HTTP/1.0 200 OK\r\n\r\n")
		case "socks4":
			var head [8]byte
			if _, err := io.ReadFull(r, head[:]); err != nil || head[0] != 4 || head[1] != 1 {
				return
			}
			gotUser, err := r.ReadString(0)
			if err != nil || strings.TrimSuffix(gotUser, "\x00") != user {
				return
			}
			host := net.IP(head[4:8]).String()
			if head[4] == 0 && head[5] == 0 && head[6] == 0 && head[7] != 0 {
				host, err = r.ReadString(0)
				if err != nil {
					return
				}
				host = strings.TrimSuffix(host, "\x00")
			}
			target = net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(head[2:4]))))
			status := byte(90)
			if reject {
				status = 91
			}
			c.Write([]byte{0, status, 0, 0, 0, 0, 0, 0})
			if reject {
				return
			}
		case "socks5":
			head := make([]byte, 2)
			if _, err := io.ReadFull(r, head); err != nil || head[0] != 5 {
				return
			}
			methods := make([]byte, int(head[1]))
			if _, err := io.ReadFull(r, methods); err != nil {
				return
			}
			method := byte(0)
			if user != "" || p.mode == mockFailAuth {
				method = 2
			}
			c.Write([]byte{5, method})
			offered := false
			if method == 2 {
				if _, err := io.ReadFull(r, head); err != nil || head[0] != 1 {
					return
				}
				u := make([]byte, int(head[1]))
				if _, err := io.ReadFull(r, u); err != nil {
					return
				}
				length, err := r.ReadByte()
				if err != nil {
					return
				}
				pw := make([]byte, int(length))
				if _, err := io.ReadFull(r, pw); err != nil {
					return
				}
				// The client offered username/password credentials: their
				// presence is observed, never their contents.
				offered = true
				status := byte(0)
				if p.mode == mockFailAuth || string(u) != user || string(pw) != password {
					status = 1
				}
				if status != 0 {
					// Observe the rejected subnegotiation before answering:
					// the method was selected and credentials were offered,
					// so this is an authentication failure, not the 0xFF
					// no-acceptable-method path (Stage 15.4).
					p.mu.Lock()
					p.failedAuths = append(p.failedAuths, offered)
					p.mu.Unlock()
				}
				c.Write([]byte{1, status})
				if status != 0 {
					return
				}
			}
			header := make([]byte, 4)
			if _, err := io.ReadFull(r, header); err != nil || header[0] != 5 ||
				(header[1] != 1 && header[1] != 3) {
				return
			}
			var host string
			if header[3] == 1 {
				ip := make([]byte, 4)
				if _, err := io.ReadFull(r, ip); err != nil {
					return
				}
				host = net.IP(ip).String()
			} else if header[3] == 3 {
				length, err := r.ReadByte()
				if err != nil {
					return
				}
				name := make([]byte, int(length))
				if _, err := io.ReadFull(r, name); err != nil {
					return
				}
				host = string(name)
			} else {
				return
			}
			if _, err := io.ReadFull(r, head); err != nil {
				return
			}
			target = net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(head))))
			// Observe the parsed request before answering it, so the command
			// and destination of rejected requests are recorded as well.
			p.mu.Lock()
			p.requests = append(p.requests, socks5Request{
				cmd:     header[1],
				method:  method,
				offered: offered,
				dest:    target,
			})
			p.mu.Unlock()
			if header[1] == 3 {
				// UDP ASSOCIATE: the control connection stays open for the
				// lifetime of the association and no upstream is dialed.
				p.udpAssociate(c, reject || p.mode == mockFailAssociate)
				return
			}
			status := byte(0)
			if reject {
				status = 5
			}
			c.Write([]byte{5, status, 0, 1, 0, 0, 0, 0, 0, 0})
			if reject {
				return
			}
		}
		p.mu.Lock()
		p.targets = append(p.targets, target)
		address := target
		if rewritten := p.tcpRewrites[address]; rewritten != "" {
			address = rewritten
		}
		p.mu.Unlock()
		if strings.Contains(address, ".invalid:") {
			address = backend
		}
		upstream, err := net.DialTimeout("tcp4", address, time.Second)
		if err != nil {
			return
		}
		defer upstream.Close()
		done := make(chan struct{})
		go func() {
			io.Copy(io.MultiWriter(upstream, tunnelRecorder{p}), r)
			upstream.(*net.TCPConn).CloseWrite()
			close(done)
		}()
		io.Copy(c, upstream)
		c.(*net.TCPConn).CloseWrite()
		<-done
	})
	return p
}

// udpAssociate handles one SOCKS5 UDP ASSOCIATE request on a fresh control
// connection (greeting and optional authentication already succeeded). With
// refuse set (reject or the mockFailAssociate mode) it answers REP 5 without
// allocating a relay. Otherwise it binds a loopback UDP relay socket, replies
// with the wildcard BND.ADDR convention from Stage 6.5 (a conforming client
// falls back to the proxy host it dialed) and the real relay port, and relays
// encapsulated datagrams until the TCP control connection closes: the relay
// socket is then closed, which stops its serving goroutine, so nothing
// outlives the control connection. In mockFailDrop mode the relay goroutine
// itself closes the control connection abruptly after the first forwarded
// datagram, simulating a proxy crash while the association is in use.
//
// The relay socket is closed only after a short grace period (Stage 16.3
// hardening of the flaky concurrent-association count): when the client exits
// right after its last send, destination replies may already sit in the relay
// socket's receive queue, and an immediate close would discard them before
// the serving goroutine records them — the observation store would then
// permanently miss datagrams the exchange actually delivered. A real server
// may drop those datagrams, but the mock's purpose is observation, so it
// drains first.
func (p *proxy) udpAssociate(c net.Conn, refuse bool) {
	if refuse {
		c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0}) // connection refused
		return
	}
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0}) // general SOCKS server failure
		return
	}
	defer func() {
		// Grace period before closing: let the serving goroutine drain
		// destination replies already queued in the socket (see the comment
		// above). The drain loop itself is fast; the period only delays
		// teardown, it never blocks datagram exchange.
		time.Sleep(250 * time.Millisecond)
		relay.Close()
	}()
	port := relay.LocalAddr().(*net.UDPAddr).Port
	// BND.ADDR stays 0.0.0.0 (Stage 6.5); BND.PORT is always the relay port.
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, byte(port >> 8), byte(port)}); err != nil {
		return
	}
	p.relays.Add(1)
	p.openRelay.Add(1)
	go p.serveUDPRelay(relay, c)
	// RFC 1928 sends no control data after the reply, so the association ends
	// when the control connection does: read until EOF or the listen deadline
	// elapses, then return and let the deferred Close stop the relay.
	var buf [512]byte
	for {
		if _, err := c.Read(buf[:]); err != nil {
			return
		}
	}
}

// serveUDPRelay exchanges datagrams for one UDP ASSOCIATE until the relay
// socket is closed by the control-connection teardown. Datagrams from the
// client endpoint, learned from the first datagram like an RFC 1928 server,
// are decapsulated and forwarded to their destination from the relay socket;
// datagrams from any other endpoint are destination replies and are
// encapsulated back to the client from the same relay socket, so their source
// matches the endpoint the client was told to use. IPv4 destinations are
// forwarded to their literal address; domain destinations (Stage 16.1, the
// broker preserves the application's hostname under dns.proxy: true) are
// forwarded only through the `.invalid` backend convention, because the mock
// never resolves domain names. Every forwarded datagram and every encapsulated
// reply is recorded in the observation store with the relay port, the inner
// peer address (the hostname itself for domain destinations) and the payload
// (Stage 15.3). In mockFailDrop mode control is the association's TCP control
// connection and the first forwarded datagram triggers its abrupt close
// (Stage 15.4).
func (p *proxy) serveUDPRelay(relay *net.UDPConn, control net.Conn) {
	defer p.relays.Done()
	defer p.openRelay.Add(-1)
	port := relay.LocalAddr().(*net.UDPAddr).Port
	buf := make([]byte, 65536)
	var client *net.UDPAddr
	for {
		n, src, err := relay.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if src == nil {
			continue
		}
		if client == nil {
			client = src
		} else if !src.IP.Equal(client.IP) || src.Port != client.Port {
			p.udpRelayReply(relay, port, client, src, buf[:n])
			continue
		}
		var dst *net.UDPAddr // forwarding address
		var observed string  // inner destination as recorded
		var payload []byte
		if addr, data, ok := udpRelayRequest(buf[:n]); ok {
			dst, payload, observed = addr, data, addr.String()
		} else if domain, dport, data, ok := udpRelayDomain(buf[:n]); ok {
			if dst = p.udpBackendAddr(domain); dst == nil {
				continue // the mock never resolves names outside the convention
			}
			payload, observed = data, net.JoinHostPort(domain, strconv.Itoa(dport))
		} else {
			continue // malformed datagram: dropped, the relay stays up
		}
		if _, err := relay.WriteToUDP(payload, dst); err != nil {
			continue
		}
		// The datagram passed through the relay toward its destination:
		// record the decapsulated payload the destination was sent.
		p.mu.Lock()
		p.datagrams = append(p.datagrams, relayDatagram{
			relay:    port,
			outbound: true,
			dst:      observed,
			payload:  append([]byte(nil), payload...),
		})
		p.mu.Unlock()
		if p.drop != nil {
			// Stage 15.4 mockFailDrop: the association's first relayed
			// datagram proves the relay is in use, so the mock now drops the
			// TCP control connection the way a crashed proxy would: with
			// SO_LINGER zero the close sends RST instead of a clean FIN. The
			// read loop in udpAssociate notices and its deferred relay Close
			// stops this goroutine.
			p.dropOnce.Do(func() {
				if tcp, ok := control.(*net.TCPConn); ok {
					tcp.SetLinger(0)
				}
				control.Close()
			})
		}
	}
}

// udpRelayRequest parses the RFC 1928 UDP request header of a client datagram
// (Stage 9): RSV and FRAG must be zero and only IPv4 destinations are relayed
// by this parser, because the mock never resolves domain names. It returns the
// destination and the unchanged payload.
func udpRelayRequest(b []byte) (*net.UDPAddr, []byte, bool) {
	if len(b) < 10 || b[0] != 0 || b[1] != 0 || b[2] != 0 || b[3] != 1 {
		return nil, nil, false
	}
	return &net.UDPAddr{IP: net.IP(b[4:8]), Port: int(binary.BigEndian.Uint16(b[8:10]))}, b[10:], true
}

// udpRelayDomain parses the ATYP=3 (domain) variant of the RFC 1928 UDP
// request header (Stage 9): RSV and FRAG must be zero and the name must be
// non-empty. It returns the bare hostname, its port and the unchanged
// payload. The relay observes the hostname the broker preserved (Stage 16.1)
// but never resolves it: forwarding goes through udpBackendAddr.
func udpRelayDomain(b []byte) (domain string, port int, payload []byte, ok bool) {
	if len(b) < 8 || b[0] != 0 || b[1] != 0 || b[2] != 0 || b[3] != 3 {
		return "", 0, nil, false
	}
	length := int(b[4])
	if length == 0 || len(b) < 7+length {
		return "", 0, nil, false
	}
	return string(b[5 : 5+length]),
		int(binary.BigEndian.Uint16(b[5+length : 7+length])), b[7+length:], true
}

// udpBackendAddr maps a relayed domain destination to the mock's backend UDP
// address when the name follows the `.invalid` convention — the UDP
// counterpart of the TCP rule that dials the backend for `.invalid` targets.
// Like the TCP path, the mock never resolves names; it substitutes its
// backend for names the convention covers and drops every other name. It
// returns nil when the backend is not a usable UDP address.
func (p *proxy) udpBackendAddr(domain string) *net.UDPAddr {
	if p.backend == "" || !strings.HasSuffix(domain, ".invalid") {
		return nil
	}
	addr, err := net.ResolveUDPAddr("udp4", p.backend)
	if err != nil {
		return nil
	}
	return addr
}

// udpRelayReply encapsulates one destination reply as a SOCKS5 UDP datagram
// (RSV/FRAG zero, ATYP=1, the reply's source as DST.ADDR/DST.PORT) and sends
// it to the client endpoint from the relay socket. A reply that was sent back
// is recorded as an inbound relay datagram.
func (p *proxy) udpRelayReply(relay *net.UDPConn, port int, client, from *net.UDPAddr, payload []byte) {
	ip := from.IP.To4()
	if ip == nil {
		return // non-IPv4 reply sources have no encoding without DNS
	}
	frame := make([]byte, 10, 10+len(payload))
	frame[3] = 1
	copy(frame[4:8], ip)
	binary.BigEndian.PutUint16(frame[8:10], uint16(from.Port))
	frame = append(frame, payload...)
	if _, err := relay.WriteToUDP(frame, client); err != nil {
		return
	}
	p.mu.Lock()
	p.datagrams = append(p.datagrams, relayDatagram{
		relay:    port,
		outbound: false,
		dst:      from.String(),
		payload:  append([]byte(nil), payload...),
	})
	p.mu.Unlock()
}

func proxyLine(kind string, p *proxy, credentials string) string {
	host, port, _ := net.SplitHostPort(p.address)
	entry := fmt.Sprintf("  - type: %s\n    host: %s\n    port: %s\n", kind, host, port)
	if fields := strings.Fields(credentials); len(fields) == 2 {
		entry += fmt.Sprintf("    username: %s\n    password: %s\n", strconv.Quote(fields[0]), strconv.Quote(fields[1]))
	}
	return entry
}

func runClient(t *testing.T, conf, mode, host, port string, quiet bool,
	extraEnv ...string) ([]byte, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pxy.yaml")
	if err := os.WriteFile(path, []byte(conf), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	argv := []string{launcher}
	if quiet {
		argv = append(argv, "--quiet")
	}
	argv = append(argv, "--file", path, client, mode, host, port)
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = append(cleanEnv(), extraEnv...)
	out, err := cmd.CombinedOutput()
	if err == nil && !strings.Contains(string(out), "OK") {
		t.Fatalf("client did not complete: %s", out)
	}
	for line := range strings.SplitSeq(string(out), "\n") {
		if after, ok := strings.CutPrefix(line, "socket="); ok {
			// CombinedOutput also waits for the broker's inherited stdout/stderr
			// to close, so cleanup must have completed by this point.
			dir := filepath.Dir(after)
			if _, statErr := os.Stat(dir); !os.IsNotExist(statErr) {
				t.Errorf("broker directory was not removed: %s (%v)", dir, statErr)
			}
		}
	}
	return out, err
}

func invoke(t *testing.T, conf, mode, host, port string, extraEnv ...string) ([]byte, error) {
	t.Helper()
	return runClient(t, conf, mode, host, port, true, extraEnv...)
}

// invokeLoud is invoke without --quiet: the launcher keeps the broker's
// warnings on stderr, so tests can pin their exact shape (Stages 15.9/16.4).
func invokeLoud(t *testing.T, conf, mode, host, port string, extraEnv ...string) ([]byte, error) {
	t.Helper()
	return runClient(t, conf, mode, host, port, false, extraEnv...)
}

func TestProtocols(t *testing.T) {
	for _, kind := range []string{"socks4", "socks5", "http", "raw"} {
		t.Run(kind, func(t *testing.T) {
			backend := echo(t)
			user, pass, creds := "user", "pass", "user pass"
			if kind == "raw" {
				user, pass, creds = "", "", ""
			}
			p := mockProxy(t, kind, backend, user, pass, false)
			conf := "chain: {mode: strict}\ndns: {proxy: true}\nproxies:\n" + proxyLine(kind, p, creds)
			out, err := invoke(t, conf, "connect", "service.invalid", "443")
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			if kind != "raw" && !p.seen("service.invalid:443") {
				t.Fatal("destination was not sent as a hostname")
			}
			if kind == "socks5" {
				// Stage 15.3: the mock observed the CONNECT request with the
				// username/password method it selected, the offered
				// credentials and the destination, and the tunneled payload
				// the client sent toward the upstream echo.
				requests := p.waitSocks5Requests(t, 1)
				i := slices.IndexFunc(requests, func(req socks5Request) bool {
					return req.dest == "service.invalid:443"
				})
				if i < 0 {
					t.Fatalf("CONNECT request was not observed: %+v", requests)
				}
				if requests[i].cmd != 1 || requests[i].method != 2 || !requests[i].offered {
					t.Fatalf("unexpected CONNECT observation: %+v", requests[i])
				}
				if !slices.ContainsFunc(p.tunneledChunks(), func(chunk []byte) bool {
					return string(chunk) == "ping"
				}) {
					t.Fatal("tunneled payload was not observed")
				}
			}
		})
	}
}

func TestMixedChain(t *testing.T) {
	backend := echo(t)
	p1 := mockProxy(t, "socks5", backend, "", "", false)
	p2 := mockProxy(t, "http", backend, "user", "pass", false)
	p3 := mockProxy(t, "socks4", backend, "", "", false)
	conf := "chain: {mode: strict, length: 3}\ndns: {proxy: true}\nproxies:\n" +
		proxyLine("socks5", p1, "") + proxyLine("http", p2, "user pass") + proxyLine("socks4", p3, "")
	out, err := invoke(t, conf, "connect", "mixed.invalid", "80")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !p1.seen(p2.address) || !p2.seen(p3.address) || !p3.seen("mixed.invalid:80") {
		t.Fatal("mixed chain hops were not visited")
	}
	// Stage 15.3: the no-authentication SOCKS5 hop observed the CONNECT
	// request toward the next hop with no credentials offered.
	requests := p1.waitSocks5Requests(t, 1)
	i := slices.IndexFunc(requests, func(req socks5Request) bool { return req.dest == p2.address })
	if i < 0 || requests[i].cmd != 1 || requests[i].method != 0 || requests[i].offered {
		t.Fatalf("CONNECT observation for the next hop: %+v", requests)
	}
}

func TestProxyConnectionPrint(t *testing.T) {
	backend := echo(t)
	p := mockProxy(t, "socks5", backend, "proxy-user", "proxy-secret", false)
	conf := "chain: {mode: strict}\ndns: {proxy: true}\nproxies:\n" +
		proxyLine("socks5", p, "proxy-user proxy-secret")
	out, err := invokeLoud(t, conf, "connect", "printed.invalid", "80")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{"[pxy] proxy: " + p.address + " connected"} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("connection log %q missing %q", out, want)
		}
	}
	for _, secret := range []string{"proxy-user", "proxy-secret"} {
		if strings.Contains(string(out), secret) {
			t.Fatalf("connection log leaked %q: %s", secret, out)
		}
	}
	quietOut, err := invoke(t, conf, "connect", "printed-quiet.invalid", "80")
	if err != nil {
		t.Fatalf("%v\n%s", err, quietOut)
	}
	if strings.Contains(string(quietOut), "[pxy] proxy:") {
		t.Fatalf("quiet mode printed proxy diagnostics: %s", quietOut)
	}

	deadListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddress := deadListener.Addr().String()
	deadListener.Close()
	deadHost, deadPort, err := net.SplitHostPort(deadAddress)
	if err != nil {
		t.Fatal(err)
	}
	failConf := "chain: {mode: strict}\ndns: {proxy: true}\ntimeouts: {connect: 100ms}\nproxies:\n" +
		"  - {type: socks5, host: " + deadHost + ", port: " + deadPort + "}\n"
	failOut, err := invokeLoud(t, failConf, "connect", "failed.invalid", "80")
	if err == nil {
		t.Fatalf("connection through dead proxy unexpectedly succeeded: %s", failOut)
	}
	for _, want := range []string{"[pxy] proxy: " + deadAddress + " failed: ", "connection refused"} {
		if !strings.Contains(string(failOut), want) {
			t.Fatalf("failure log %q missing %q", failOut, want)
		}
	}
}

func TestDomainProxyHost(t *testing.T) {
	backend := echo(t)
	p := mockProxy(t, "socks5", backend, "", "", false)
	_, port, _ := net.SplitHostPort(p.address)
	conf := "chain: {mode: strict}\ndns: {proxy: true}\nproxies:\n" +
		"  - {type: socks5, host: localhost, port: " + port + "}\n"
	if out, err := invoke(t, conf, "connect", "domain-proxy.invalid", "80"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestStrictChainLength(t *testing.T) {
	backend := echo(t)
	p1 := mockProxy(t, "socks5", backend, "", "", false)
	p2 := mockProxy(t, "http", backend, "", "", false)
	p3 := mockProxy(t, "socks5", backend, "", "", false)
	conf := "chain: {mode: strict, length: 2}\ndns: {proxy: true}\nproxies:\n" +
		proxyLine("socks5", p1, "") + proxyLine("http", p2, "") + proxyLine("socks5", p3, "")
	if out, err := invoke(t, conf, "connect", "limited.invalid", "80"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !p1.seen(p2.address) || !p2.seen("limited.invalid:80") {
		t.Fatal("first two proxies were not chained in order")
	}
	if n := p3.targetCount(); n != 0 {
		t.Fatalf("third proxy received %d connections, want none with length 2", n)
	}
}

func TestStrictChainAutoLength(t *testing.T) {
	backend := echo(t)
	p1 := mockProxy(t, "socks5", backend, "", "", false)
	p2 := mockProxy(t, "http", backend, "", "", false)
	p3 := mockProxy(t, "socks5", backend, "", "", false)
	conf := "chain: {mode: strict, length: 0}\ndns: {proxy: true}\nproxies:\n" +
		proxyLine("socks5", p1, "") + proxyLine("http", p2, "") + proxyLine("socks5", p3, "")
	if out, err := invoke(t, conf, "connect", "all.invalid", "80"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !p1.seen(p2.address) || !p2.seen(p3.address) || !p3.seen("all.invalid:80") {
		t.Fatal("length 0 did not chain all proxies in order")
	}
}

func TestDNSForkExecAndThreads(t *testing.T) {
	for _, mode := range []string{"dns", "fork", "exec", "threads"} {
		t.Run(mode, func(t *testing.T) {
			backend := echo(t)
			p := mockProxy(t, "socks5", backend, "", "", false)
			conf := "dns: {proxy: true}\nproxies:\n" + proxyLine("socks5", p, "")
			out, err := invoke(t, conf, mode, "shared.invalid", "80")
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
		})
	}
}

func TestBrokerLifetimeDetachedCloseFds(t *testing.T) {
	backend := echo(t)
	p := mockProxy(t, "socks5", backend, "", "", false)
	conf := "dns: {proxy: true}\nproxies:\n" + proxyLine("socks5", p, "")
	path := filepath.Join(t.TempDir(), "pxy.yaml")
	if err := os.WriteFile(path, []byte(conf), 0600); err != nil {
		t.Fatal(err)
	}
	resultPath := filepath.Join(t.TempDir(), "result")
	result, err := os.Create(resultPath)
	if err != nil {
		t.Fatal(err)
	}
	defer result.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, launcher, "--quiet", "--file", path,
		client, "detached", "detached.invalid", "80")
	cmd.Env = cleanEnv()
	cmd.Stdout, cmd.Stderr = result, result
	if err := cmd.Run(); err != nil {
		t.Fatalf("detached launcher parent: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	var got []byte
	for {
		got, _ = os.ReadFile(resultPath)
		if strings.Contains(string(got), "OK") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("detached child never completed through broker:\n%s", got)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestDynamicAndStrict(t *testing.T) {
	for _, mode := range []string{"dynamic", "strict"} {
		t.Run(mode, func(t *testing.T) {
			backend := echo(t)
			p := mockProxy(t, "socks5", backend, "", "", false)
			// Reserve then close a port instead of assuming port 1 is unused.
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			dead := &proxy{address: ln.Addr().String()}
			ln.Close()
			conf := "chain: {mode: " + mode + "}\ndns: {proxy: true}\ntimeouts: {connect: 100ms}\nproxies:\n" +
				proxyLine("socks5", dead, "") + proxyLine("socks5", p, "")
			out, err := invoke(t, conf, "connect", "dynamic.invalid", "80")
			if (mode == "dynamic") != (err == nil) {
				t.Fatalf("unexpected result: %v\n%s", err, out)
			}
		})
	}
}

func TestRandomChain(t *testing.T) {
	backend := echo(t)
	p1 := mockProxy(t, "socks5", backend, "", "", false)
	p2 := mockProxy(t, "http", backend, "", "", false)
	conf := "chain: {mode: random, length: 2}\ndns: {proxy: true}\nproxies:\n" +
		proxyLine("socks5", p1, "") + proxyLine("http", p2, "")
	out, err := invoke(t, conf, "connect", "random.invalid", "80")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !p1.seen(p2.address) && !p2.seen(p1.address) {
		t.Fatal("random chain did not include both proxies")
	}
}

func TestDynamicSkipsUnreachableMiddleHop(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := &proxy{address: ln.Addr().String()}
	ln.Close()
	// This proxy rejects only the dead middle hop, but accepts the eventual
	// destination. The broker must restart the tunnel without the failed hop.
	address := listen(t, func(conn net.Conn) {
		reader := bufio.NewReader(conn)
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return
		}
		for {
			line, err = reader.ReadString('\n')
			if err != nil {
				return
			}
			if line == "\r\n" {
				break
			}
		}
		if fields[1] == dead.address {
			io.WriteString(conn, "HTTP/1.0 503 Unreachable\r\n\r\n")
			return
		}
		io.WriteString(conn, "HTTP/1.0 200 OK\r\n\r\n")
		// The test client exchanges exactly four bytes, avoiding a relay loop.
		var payload [4]byte
		if _, err := io.ReadFull(reader, payload[:]); err == nil {
			conn.Write(payload[:])
		}
	})
	first := &proxy{address: address}
	conf := "chain: {mode: dynamic, length: 2}\ndns: {proxy: true}\nproxies:\n" +
		proxyLine("http", first, "") + proxyLine("socks5", dead, "")
	out, err := invoke(t, conf, "connect", "dynamic.invalid", "80")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestLocalRulesAndDNAT(t *testing.T) {
	backend := echo(t)
	_, port, _ := net.SplitHostPort(backend)
	for _, tc := range []struct{ name, rule, host string }{
		{"localnet", "localnet: [{network: 127.0.0.0/8}]", "127.0.0.1"},
		{"localname", "localname: [localhost]\ndns: {proxy: true}", "localhost"},
		{"dnat-direct", "dnat: [{from: 1.1.1.1, to: 127.0.0.1}]\nlocalnet: [{network: 127.0.0.0/8}]", "1.1.1.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := tc.rule + "\nproxies:\n  - {type: socks5, host: 127.0.0.1, port: 1}\n"
			out, err := invoke(t, conf, "connect", tc.host, port)
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
		})
	}
	p := mockProxy(t, "socks5", backend, "", "", false)
	conf := "dnat: [{from: '1.1.1.1:443', to: '" + backend + "'}]\nproxies:\n" + proxyLine("socks5", p, "")
	out, err := invoke(t, conf, "connect", "1.1.1.1", "443")
	if err != nil || !p.seen(backend) {
		t.Fatalf("proxied DNAT: %v\n%s", err, out)
	}
}

func TestEnvironmentShortcut(t *testing.T) {
	p := mockProxy(t, "socks5", echo(t), "", "", false)
	host, port, _ := net.SplitHostPort(p.address)
	out, err := invoke(t, "invalid ignored config", "connect", "env.invalid", "80",
		"PXY_SOCKS5_HOST="+host, "PXY_SOCKS5_PORT="+port, "PXY_DNS=1")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestRejectedProxyNeverFallsBack(t *testing.T) {
	backend := echo(t)
	_, port, _ := net.SplitHostPort(backend)
	for _, kind := range []string{"http", "socks4", "socks5"} {
		t.Run(kind, func(t *testing.T) {
			p := mockProxy(t, kind, backend, "", "", true)
			conf := "chain: {mode: dynamic}\nproxies:\n" + proxyLine(kind, p, "")
			out, err := invoke(t, conf, "connect", "127.0.0.1", port)
			if err == nil {
				t.Fatalf("rejected proxy fell back to direct connection: %s", out)
			}
		})
	}
}

func TestMissingBrokerFailsClosed(t *testing.T) {
	backend := echo(t)
	_, port, _ := net.SplitHostPort(backend)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, client, "connect", "127.0.0.1", port)
	cmd.Env = append(cleanEnv(), "LD_PRELOAD="+shim)
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("missing broker allowed direct connect: %s", out)
	}
}

func TestUDPSocketActivation(t *testing.T) {
	conf := "proxies:\n  - {type: socks5, host: 127.0.0.1, port: 1}\n"
	if out, err := invoke(t, conf, "udp-socket", "127.0.0.1", "1"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestUDPFrameHelpers(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "udp-frame-test")
	build := exec.Command("cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
		"-pthread", "tests/udp_frame_test.c", "-ldl", "-o", binary)
	build.Dir = root
	build.Env = append(cleanEnv(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("compile UDP frame helper tests: %v\n%s", err, out)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	run := exec.CommandContext(ctx, binary)
	run.Env = cleanEnv()
	if out, err := run.CombinedOutput(); err != nil {
		t.Fatalf("UDP frame helper tests failed: %v\n%s", err, out)
	}
}

func TestUDPConcurrentActivationCloseDup2(t *testing.T) {
	conf := "proxies:\n  - {type: socks5, host: 127.0.0.1, port: 1}\n"
	if out, err := invoke(t, conf, "udp-threads", "127.0.0.1", "1"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestUDPFDReuse(t *testing.T) {
	conf := "proxies:\n  - {type: socks5, host: 127.0.0.1, port: 1}\n"
	if out, err := invoke(t, conf, "udp-reuse", "127.0.0.1", "1"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestUDPFDReuseFileAndBroker(t *testing.T) {
	// Stage 12.8 through the real broker: after a covered socket at a
	// number is closed, a regular file at that number gets plain file
	// semantics (no emulated socket identity, sends fail with ENOTSOCK),
	// and a fresh covered socket at the same number exchanges datagrams
	// with a local echo over the broker's direct UDP route with empty
	// inherited state.
	echo := localUDPEcho(t)
	if out, err := invoke(t, directUDPConf(), "udp-reuse2", "127.0.0.1",
		echo.port); err != nil {
		t.Fatalf("UDP fd reuse with file and broker: %v\n%s", err, out)
	}
	waitUDPPayloads(t, echo, []string{"reuse-before", "reuse-after"})
}

func TestUDPDup(t *testing.T) {
	// No UDP proxy is contacted: dup/dup2/dup3 and fcntl(F_DUPFD*) only
	// re-register descriptors on the shared socket object, and the checked
	// options are answered from shadow state in the current scaffold.
	conf := "proxies:\n  - {type: socks5, host: 127.0.0.1, port: 1}\n"
	if out, err := invoke(t, conf, "udp-dup", "127.0.0.1", "1"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestUDPClose(t *testing.T) {
	// No UDP proxy is contacted successfully (port 1 is unreachable):
	// close() bookkeeping is local to the shim. The mode closes originals
	// and duplicates in varied orders, fails double closes with EBADF,
	// reaps stale state from bypassed closes, and closes a duplicate while
	// a sender loops on another duplicate of the same broker association.
	conf := "proxies:\n  - {type: socks5, host: 127.0.0.1, port: 1}\n"
	if out, err := invoke(t, conf, "udp-close", "127.0.0.1", "1"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestUDPFork(t *testing.T) {
	// fork() from a covered-socket application: the child inherits the
	// endpoint copies and answers identity options from the reinitialized
	// shim state, its connect commits only in its own object copy, and a
	// fresh covered socket in the child proves rpc() opens a new broker
	// control connection per call instead of inheriting one (Stage
	// 2.9/3.5). The parent's association copy and committed peer are
	// unaffected by everything the child does. The SOCKS5 proxy stays
	// unreachable: no relay traffic is needed, only broker RPC.
	conf := "proxies:\n  - {type: socks5, host: 127.0.0.1, port: 1}\n"
	if out, err := invoke(t, conf, "udp-fork", "127.0.0.1", "1"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestUDPExec(t *testing.T) {
	// Stage 12.7: exec() with and without FD_CLOEXEC. With FD_CLOEXEC the
	// descriptor is closed by execve (the exec'd image sees EBADF) while
	// this process's association copy stays usable. Without FD_CLOEXEC the
	// descriptor survives as the bare Unix SOCK_SEQPACKET endpoint with no
	// shim state in the new image — the documented Stage 2.9 explicit
	// limitation: identity queries report AF_UNIX/SOCK_SEQPACKET instead of
	// the emulated IPv4 UDP socket, UDP-style calls act on the raw endpoint
	// (fail closed or pass through verbatim), both with and without
	// LD_PRELOAD in the exec'd image. Malformed raw records written by such
	// an fd are dropped by the broker without crashing or hanging it: a
	// fresh covered socket still activates afterwards. The SOCKS5 proxy
	// stays unreachable: only broker RPC is exercised, no network.
	conf := "proxies:\n  - {type: socks5, host: 127.0.0.1, port: 1}\n"
	if out, err := invoke(t, conf, "udp-exec", "127.0.0.1", "1"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestUDPConnectState(t *testing.T) {
	// No UDP proxy is contacted: connect is local in the current scaffold,
	// even for a proxied destination with an unreachable SOCKS5 proxy.
	conf := "proxies:\n  - {type: socks5, host: 127.0.0.1, port: 1}\n"
	if out, err := invoke(t, conf, "udp-connect", "127.0.0.1", "1"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestUDPNames(t *testing.T) {
	// No UDP proxy is contacted: getsockname/getpeername are answered from
	// shim state, and connect is local in the current scaffold.
	conf := "proxies:\n  - {type: socks5, host: 127.0.0.1, port: 1}\n"
	if out, err := invoke(t, conf, "udp-names", "127.0.0.1", "1"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestUDPSockopts(t *testing.T) {
	// No UDP proxy is contacted: identity options, SO_ERROR and timeouts
	// are answered from shim state in the current scaffold.
	conf := "proxies:\n  - {type: socks5, host: 127.0.0.1, port: 1}\n"
	if out, err := invoke(t, conf, "udp-sockopts", "127.0.0.1", "1"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// udpRecord is one datagram a loopback echo server received: its payload and
// the source address it arrived from.
type udpRecord struct {
	from    *net.UDPAddr
	payload []byte
}

// udpEchoServer is a loopback UDP echo server with managed shutdown and
// recording: every received datagram is recorded with its source address for
// assertions, Close stops the server and waits for the read goroutine to exit,
// and any number of Close calls (including the registered t.Cleanup one after
// an explicit close) are harmless.
type udpEchoServer struct {
	port string
	conn *net.UDPConn

	closeOnce sync.Once
	done      chan struct{} // closed when the read goroutine has exited

	mu      sync.Mutex
	recs    []udpRecord // every datagram received so far
	next    int         // prefix of records consumed by waitUDPPayloads
	changed chan struct{}
}

func localUDPEcho(t *testing.T) *udpEchoServer {
	t.Helper()
	return localUDPEchoOn(t, "127.0.0.1")
}

// localUDPEchoOn starts the recording echo server bound to the given IPv4
// loopback address (the whole 127/8 range resolves to the loopback interface)
// with an ephemeral port, so DNAT tests can run echoes at several loopback
// addresses at once.
func localUDPEchoOn(t *testing.T, ip string) *udpEchoServer {
	t.Helper()
	addr, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	s := &udpEchoServer{
		port:    strconv.Itoa(conn.LocalAddr().(*net.UDPAddr).Port),
		conn:    conn,
		done:    make(chan struct{}),
		changed: make(chan struct{}, 1),
	}
	go s.serve()
	t.Cleanup(s.Close)
	return s
}

// serve echoes every datagram back to its sender and records it, until Close
// closes the socket: the pending ReadFromUDP then fails and the goroutine
// exits even when no datagram ever arrived.
func (s *udpEchoServer) serve() {
	defer close(s.done)
	buf := make([]byte, 65536)
	for {
		n, addr, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		s.record(addr, buf[:n])
		_, _ = s.conn.WriteToUDP(buf[:n], addr)
	}
}

// record stores one received datagram and wakes any waiter. Recording never
// blocks the read loop: the store is a mutex-protected slice, so a full or
// unconsumed buffer cannot stall echoing, and the wake-up is a non-blocking
// send on a one-slot channel.
func (s *udpEchoServer) record(from *net.UDPAddr, payload []byte) {
	rec := udpRecord{from: from, payload: append([]byte(nil), payload...)}
	s.mu.Lock()
	s.recs = append(s.recs, rec)
	s.mu.Unlock()
	select {
	case s.changed <- struct{}{}:
	default:
	}
}

// Close stops the echo server and waits for its read goroutine, so nothing
// outlives the test. Repeated calls are no-ops after the first.
func (s *udpEchoServer) Close() {
	s.closeOnce.Do(func() { _ = s.conn.Close() })
	<-s.done
}

// records returns a snapshot of every datagram recorded so far.
func (s *udpEchoServer) records() []udpRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.recs)
}

// waitUDPRecords waits until the server has recorded at least n datagrams or
// a timeout elapses, then returns the snapshot. Waiters must not run
// concurrently on one server.
func waitUDPRecords(t *testing.T, s *udpEchoServer, n int) []udpRecord {
	t.Helper()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for {
		records := s.records()
		if len(records) >= n {
			return records
		}
		select {
		case <-s.changed:
		case <-timer.C:
			t.Fatalf("local UDP echo timed out; got %d of %d datagrams", len(records), n)
		}
	}
}

// waitUDPPayloads waits until the server has received one datagram for each
// wanted payload, in any order. Payloads consumed by one call are not matched
// again by a later call on the same server, but every datagram stays available
// in records for assertions.
func waitUDPPayloads(t *testing.T, s *udpEchoServer, want []string) {
	t.Helper()
	remaining := make(map[string]int)
	for _, payload := range want {
		remaining[payload]++
	}
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for len(remaining) > 0 {
		s.mu.Lock()
		for s.next < len(s.recs) && len(remaining) > 0 {
			got := string(s.recs[s.next].payload)
			s.next++
			if remaining[got] > 0 {
				remaining[got]--
				if remaining[got] == 0 {
					delete(remaining, got)
				}
			}
		}
		s.mu.Unlock()
		if len(remaining) == 0 {
			return
		}
		select {
		case <-s.changed:
		case <-timer.C:
			t.Fatalf("local UDP echo timed out; missing payloads: %v", remaining)
		}
	}
}

func TestUDPEchoShutdown(t *testing.T) {
	// Stage 15.1: the recording echo's shutdown is managed. A datagram sent
	// straight at the loopback socket is recorded with its source, an
	// explicit Close waits for the read goroutine and keeps the records
	// readable afterwards, a second Close (like the registered t.Cleanup
	// one) is a no-op, and an idle server — no datagram ever arriving —
	// still shuts down promptly instead of leaking the read goroutine.
	echo := localUDPEcho(t)
	conn, err := net.Dial("udp", "127.0.0.1:"+echo.port)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("shutdown-probe")); err != nil {
		t.Fatal(err)
	}
	records := waitUDPRecords(t, echo, 1)
	if string(records[0].payload) != "shutdown-probe" ||
		records[0].from == nil || !records[0].from.IP.IsLoopback() {
		t.Fatalf("unexpected record: %+v", records[0])
	}
	echo.Close()
	echo.Close()
	if got := echo.records(); len(got) != 1 || string(got[0].payload) != "shutdown-probe" {
		t.Fatalf("records after close: %+v", got)
	}
	idle := localUDPEcho(t)
	idle.Close()
	idle.Close()
}

// proxyUDPConf routes every destination through the SOCKS5 mock: with no
// localnet rule even loopback echo servers are proxied, so the datagram path
// crosses a full UDP ASSOCIATE relay.
func proxyUDPConf(p *proxy) string {
	host, port, _ := net.SplitHostPort(p.address)
	return fmt.Sprintf("proxies:\n  - {type: socks5, host: %s, port: %s}\n", host, port)
}

// startUDPSend launches the udp-send client against the primary destination
// host:port with alt as the per-datagram override destination under the given
// configuration, returning the command, a release function that closes the
// client's stdin (the client blocks on stdin after sending so the test can
// hold its associations open) and the combined output buffer.
func startUDPSend(t *testing.T, conf, host, port, alt string) (*exec.Cmd, func(), *bytes.Buffer) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pxy.yaml")
	if err := os.WriteFile(path, []byte(conf), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, launcher, "--quiet", "--file", path,
		client, "udp-send", host, port)
	cmd.Env = append(cleanEnv(), "PXY_TEST_UDP_ALT="+alt)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	released := false
	release := func() {
		if !released {
			released = true
			stdin.Close()
		}
	}
	t.Cleanup(release)
	return cmd, release, &out
}

// udpSendPrimaryPayloads lists the datagrams the udp-send client delivers to
// its primary echo server; the per-datagram override datagram
// ("explicit-override") is delivered to the alternate echo.
var udpSendPrimaryPayloads = []string{
	"unconn-sendto",
	"unconn-flags",
	"",
	"connected-send",
	"connected-flags",
	"null-peer",
	"zero-len-addr",
	"after-override",
	"still-primary",
}

// udpRecvPayloads lists the datagrams the udp-recv client delivers to the echo
// server and waits for as replies, in send order.
var udpRecvPayloads = []string{
	"full-addr", "null-both", "null-addr", "null-len", "short-buffer",
	"abcdefghij", "", "peekme", "unconn-recv", "connected-recv",
	"connected-from", "",
}

func TestUDPProxyRelayEcho(t *testing.T) {
	// Stage 15.2: the mock SOCKS5 answers UDP ASSOCIATE and relays datagrams
	// end to end. With no localnet rule the loopback echo is proxied: the
	// client runs its full send/receive sequence through the broker's relay
	// and verifies every echo reply (its source mapped back to the echo
	// address), the echo records every payload in send order from the mock's
	// relay ports, and once the client and its broker control connections are
	// gone, no relay socket or relay goroutine is left on the mock.
	echo := localUDPEcho(t)
	p := mockProxy(t, "socks5", "", "", "", false)
	if out, err := invoke(t, proxyUDPConf(p), "udp-recv", "127.0.0.1", echo.port); err != nil {
		t.Fatalf("UDP relay echo client: %v\n%s", err, out)
	}
	want := udpRecvPayloads
	records := waitUDPRecords(t, echo, len(want))
	if len(records) != len(want) {
		t.Fatalf("echo server recorded %d datagrams, want %d", len(records), len(want))
	}
	for i, rec := range records {
		if string(rec.payload) != want[i] {
			t.Fatalf("echo received datagram %d = %q, want %q", i, rec.payload, want[i])
		}
		if rec.from == nil || !rec.from.IP.IsLoopback() || rec.from.Port == 0 {
			t.Fatalf("echo received datagram %d from unexpected source %v", i, rec.from)
		}
	}
	// Stage 15.3: the mock observed both associations and every relayed
	// datagram. Both UDP ASSOCIATE requests carry command 3, the
	// no-authentication method and the advertised client endpoint; the
	// decapsulated payloads forwarded toward the echo match the client's
	// sends in order, and so do the echo replies the relay encapsulated back
	// to the client, since the client waits for every reply.
	requests := p.waitSocks5Requests(t, 2)
	if len(requests) != 2 {
		t.Fatalf("mock observed %d SOCKS5 requests, want 2 associations", len(requests))
	}
	for _, req := range requests {
		if req.cmd != 3 || req.method != 0 || req.offered {
			t.Fatalf("unexpected UDP ASSOCIATE observation: %+v", req)
		}
		if _, port, err := net.SplitHostPort(req.dest); err != nil || port == "0" {
			t.Fatalf("UDP ASSOCIATE request recorded destination %q, want a nonzero advertised client port", req.dest)
		}
	}
	datagrams := p.waitRelayDatagrams(t, 2*len(want))
	outbound, inbound := relayedToward(datagrams, net.JoinHostPort("127.0.0.1", echo.port))
	if len(outbound) != len(want) || len(inbound) != len(want) {
		t.Fatalf("relay recorded %d outbound and %d inbound datagrams, want %d each",
			len(outbound), len(inbound), len(want))
	}
	for i, rec := range outbound {
		if string(rec.payload) != want[i] {
			t.Fatalf("relay forwarded datagram %d = %q, want %q", i, rec.payload, want[i])
		}
	}
	for i, rec := range inbound {
		if string(rec.payload) != want[i] {
			t.Fatalf("relay returned reply %d = %q, want %q", i, rec.payload, want[i])
		}
	}
	p.waitRelays(t, 0)
}

func TestUDPProxyRelayConnected(t *testing.T) {
	// Stage 15.5: one connected covered socket across the relay. connect()
	// commits the echo as the peer, getpeername reports it, a receive on the
	// still-empty socket is EAGAIN, and both the send/recv and the write/read
	// pairs round-trip through the full UDP ASSOCIATE relay. The mock
	// observes exactly the one association (the client's single socket) and
	// every relayed datagram carries the committed peer as the inner
	// destination; the echo records both payloads in send order.
	echo := localUDPEcho(t)
	p := mockProxy(t, "socks5", "", "", "", false)
	if out, err := invoke(t, proxyUDPConf(p), "udp-connected", "127.0.0.1", echo.port); err != nil {
		t.Fatalf("UDP connected relay client: %v\n%s", err, out)
	}
	want := []string{"relay-send", "relay-write"}
	records := waitUDPRecords(t, echo, len(want))
	if len(records) != len(want) {
		t.Fatalf("echo server recorded %d datagrams, want %d", len(records), len(want))
	}
	for i, rec := range records {
		if string(rec.payload) != want[i] {
			t.Fatalf("echo received datagram %d = %q, want %q", i, rec.payload, want[i])
		}
		if rec.from == nil || !rec.from.IP.IsLoopback() || rec.from.Port == 0 {
			t.Fatalf("echo received datagram %d from unexpected source %v", i, rec.from)
		}
	}
	requests := p.waitSocks5Requests(t, 1)
	if len(requests) != 1 {
		t.Fatalf("mock observed %d SOCKS5 requests, want 1 association", len(requests))
	}
	if req := requests[0]; req.cmd != 3 || req.method != 0 || req.offered {
		t.Fatalf("unexpected UDP ASSOCIATE observation: %+v", req)
	} else if _, port, err := net.SplitHostPort(req.dest); err != nil || port == "0" {
		t.Fatalf("UDP ASSOCIATE request recorded destination %q, want a nonzero advertised client port", req.dest)
	}
	// Two payloads relayed toward the committed peer and their two echoes
	// encapsulated back to the client.
	datagrams := p.waitRelayDatagrams(t, 2*len(want))
	outbound, inbound := relayedToward(datagrams, net.JoinHostPort("127.0.0.1", echo.port))
	if len(outbound) != len(want) || len(inbound) != len(want) {
		t.Fatalf("relay recorded %d outbound and %d inbound datagrams, want %d each",
			len(outbound), len(inbound), len(want))
	}
	for i, rec := range outbound {
		if string(rec.payload) != want[i] {
			t.Fatalf("relay forwarded datagram %d = %q, want %q", i, rec.payload, want[i])
		}
	}
	for i, rec := range inbound {
		if string(rec.payload) != want[i] {
			t.Fatalf("relay returned reply %d = %q, want %q", i, rec.payload, want[i])
		}
	}
	p.waitRelays(t, 0)
}

// assertSingleRelay fails the test if the datagrams were not all exchanged on
// one and the same relay socket, the relay-side observation of ONE broker
// association shared by every descriptor involved.
func assertSingleRelay(t *testing.T, datagrams []relayDatagram) {
	t.Helper()
	for _, rec := range datagrams {
		if rec.relay != datagrams[0].relay {
			t.Fatalf("relay datagram observed on relay port %d, want the single shared association relay %d",
				rec.relay, datagrams[0].relay)
		}
	}
}

// assertUDPAssociateRequests asserts the mock observed exactly n UDP
// ASSOCIATE requests (command 3, no authentication, nonzero advertised client
// endpoint) and returns them.
func assertUDPAssociateRequests(t *testing.T, p *proxy, n int) []socks5Request {
	t.Helper()
	requests := p.waitSocks5Requests(t, n)
	if len(requests) != n {
		t.Fatalf("mock observed %d SOCKS5 requests, want %d UDP ASSOCIATEs", len(requests), n)
	}
	for _, req := range requests {
		if req.cmd != 3 || req.method != 0 || req.offered {
			t.Fatalf("unexpected UDP ASSOCIATE observation: %+v", req)
		}
		if _, port, err := net.SplitHostPort(req.dest); err != nil || port == "0" {
			t.Fatalf("UDP ASSOCIATE request recorded destination %q, want a nonzero advertised client port", req.dest)
		}
	}
	return requests
}

// assertEchoPayloads waits for the echo server to record len(want) datagrams
// and compares their payloads either in order or (unordered) as a multiset.
func assertEchoPayloads(t *testing.T, echo *udpEchoServer, want []string, ordered bool) {
	t.Helper()
	records := waitUDPRecords(t, echo, len(want))
	if len(records) != len(want) {
		t.Fatalf("echo server recorded %d datagrams, want %d", len(records), len(want))
	}
	got := make([]string, 0, len(records))
	for _, rec := range records {
		if rec.from == nil || !rec.from.IP.IsLoopback() || rec.from.Port == 0 {
			t.Fatalf("echo received datagram %q from unexpected source %v", rec.payload, rec.from)
		}
		got = append(got, string(rec.payload))
	}
	if !ordered {
		slices.Sort(got)
		want = slices.Clone(want)
		slices.Sort(want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("echo received datagram %d = %q, want %q (all: %v)", i, got[i], want[i], got)
		}
	}
}

func TestUDPBindExplicit(t *testing.T) {
	// Stage 2.4: an explicit loopback bind with a kernel-chosen port is a
	// local reservation recorded in the shim; repeat binds and binds after
	// connect and disconnect fail EINVAL; the bound socket still round-trips
	// through the full UDP ASSOCIATE relay and the mock observes exactly the
	// one association for the client's single socket.
	echo := localUDPEcho(t)
	p := mockProxy(t, "socks5", "", "", "", false)
	if out, err := invoke(t, proxyUDPConf(p), "udp-bind", "127.0.0.1", echo.port); err != nil {
		t.Fatalf("UDP bind client: %v\n%s", err, out)
	}
	assertEchoPayloads(t, echo, []string{"bind-send"}, true)
	assertUDPAssociateRequests(t, p, 1)
	p.waitRelays(t, 0)
}

func TestUDPBindWildcard(t *testing.T) {
	// A 0.0.0.0:0 bind records the kernel-chosen port with the wildcard
	// address and the socket still round-trips through the relay.
	echo := localUDPEcho(t)
	p := mockProxy(t, "socks5", "", "", "", false)
	if out, err := invoke(t, proxyUDPConf(p), "udp-bind-wildcard", "127.0.0.1", echo.port); err != nil {
		t.Fatalf("UDP wildcard bind client: %v\n%s", err, out)
	}
	assertEchoPayloads(t, echo, []string{"wildcard-send"}, true)
	assertUDPAssociateRequests(t, p, 1)
	p.waitRelays(t, 0)
}

func TestUDPBindHeldPort(t *testing.T) {
	// The echo server holds a real kernel UDP port: the covered bind of the
	// same address/port fails EADDRINUSE by the kernel bind on the hidden
	// reservation socket, records nothing and needs no proxy traffic.
	echo := localUDPEcho(t)
	p := mockProxy(t, "socks5", "", "", "", false)
	if out, err := invoke(t, proxyUDPConf(p), "udp-bind-eaddrinuse", "127.0.0.1", echo.port); err != nil {
		t.Fatalf("UDP bind EADDRINUSE client: %v\n%s", err, out)
	}
	if requests := p.socks5Requests(); len(requests) != 0 {
		t.Fatalf("mock observed %d SOCKS5 requests, want none: %+v", len(requests), requests)
	}
	p.waitRelays(t, 0)
}

func TestUDPBindEADDRNOTAVAIL(t *testing.T) {
	// An address assigned to no local interface fails EADDRNOTAVAIL, leaves
	// the socket unbound and bindable, and never reaches the proxy.
	p := mockProxy(t, "socks5", "", "", "", false)
	if out, err := invoke(t, proxyUDPConf(p), "udp-bind-eaddrnotavail", "127.0.0.1", "1"); err != nil {
		t.Fatalf("UDP bind EADDRNOTAVAIL client: %v\n%s", err, out)
	}
	if requests := p.socks5Requests(); len(requests) != 0 {
		t.Fatalf("mock observed %d SOCKS5 requests, want none: %+v", len(requests), requests)
	}
	p.waitRelays(t, 0)
}

func TestUDPBindErrors(t *testing.T) {
	// Argument failures (EFAULT, EINVAL, EAFNOSUPPORT) precede any state
	// change; a bind after the automatic bind of the first connect — and
	// still after its disconnect — is the repeat-bind EINVAL (2.4/2.5).
	echo := localUDPEcho(t)
	p := mockProxy(t, "socks5", "", "", "", false)
	if out, err := invoke(t, proxyUDPConf(p), "udp-bind-errors", "127.0.0.1", echo.port); err != nil {
		t.Fatalf("UDP bind errors client: %v\n%s", err, out)
	}
	// The second socket only connects (auto-bind is local); it sends
	// nothing, so the mock observed no SOCKS5 request at all.
	if requests := p.socks5Requests(); len(requests) != 0 {
		t.Fatalf("mock observed %d SOCKS5 requests, want none: %+v", len(requests), requests)
	}
	p.waitRelays(t, 0)
}

func TestUDPBindAutomatic(t *testing.T) {
	// Stage 2.5: the first successful connect records the automatic
	// 0.0.0.0:ephemeral bind with no explicit bind; the socket round-trips
	// through the relay; the recorded bind survives the disconnect.
	echo := localUDPEcho(t)
	p := mockProxy(t, "socks5", "", "", "", false)
	if out, err := invoke(t, proxyUDPConf(p), "udp-bind-auto", "127.0.0.1", echo.port); err != nil {
		t.Fatalf("UDP automatic bind client: %v\n%s", err, out)
	}
	assertEchoPayloads(t, echo, []string{"auto-bind-send"}, true)
	assertUDPAssociateRequests(t, p, 1)
	p.waitRelays(t, 0)
}

func TestUDPBindOnly(t *testing.T) {
	// Stage 2.6 negative: a bind-only socket reserves its local port but
	// creates no relay and sends no UDP ASSOCIATE. A raw-syscall peer in
	// the client sends a datagram toward the bound endpoint (the required
	// negative shape from design 2.6): the kernel delivers it to the
	// hidden reservation socket, the bounded receive still times out, and
	// the association observes zero SOCKS5 activity.
	p := mockProxy(t, "socks5", "", "", "", false)
	if out, err := invoke(t, proxyUDPConf(p), "udp-bind-only", "127.0.0.1", "1"); err != nil {
		t.Fatalf("UDP bind-only client: %v\n%s", err, out)
	}
	if requests := p.socks5Requests(); len(requests) != 0 {
		t.Fatalf("mock observed %d SOCKS5 requests, want none: %+v", len(requests), requests)
	}
	p.waitRelays(t, 0)
}

func TestUDPProxyRelayDup(t *testing.T) {
	// Stage 16.6: dup across the relay. The mode dups one covered socket
	// and exchanges datagrams through the original, a dup() copy, a
	// survivor after the original closed and the last remaining copy after
	// every other duplicate closed: all of them share ONE association, so
	// the mock observes a single UDP ASSOCIATE and relays every datagram
	// through the same relay socket in send order. Only after the last
	// copy closes does the relay disappear (last-copy close teardown).
	echo := localUDPEcho(t)
	p := mockProxy(t, "socks5", "", "", "", false)
	if out, err := invoke(t, proxyUDPConf(p), "udp-dup", "127.0.0.1", echo.port,
		"PXY_TEST_UDP_ECHO=127.0.0.1:"+echo.port); err != nil {
		t.Fatalf("UDP dup relay client: %v\n%s", err, out)
	}
	want := []string{"dup-original", "dup-duplicate", "dup-survivor", "dup-last-copy"}
	assertEchoPayloads(t, echo, want, true)
	assertUDPAssociateRequests(t, p, 1)
	datagrams := p.waitRelayDatagrams(t, 2*len(want))
	outbound, inbound := relayedToward(datagrams, net.JoinHostPort("127.0.0.1", echo.port))
	if len(outbound) != len(want) || len(inbound) != len(want) {
		t.Fatalf("relay recorded %d outbound and %d inbound datagrams, want %d each",
			len(outbound), len(inbound), len(want))
	}
	for i, rec := range outbound {
		if string(rec.payload) != want[i] {
			t.Fatalf("relay forwarded datagram %d = %q, want %q", i, rec.payload, want[i])
		}
	}
	for i, rec := range inbound {
		if string(rec.payload) != want[i] {
			t.Fatalf("relay returned reply %d = %q, want %q", i, rec.payload, want[i])
		}
	}
	assertSingleRelay(t, datagrams)
	p.waitRelays(t, 0)
}

func TestUDPProxyRelayFork(t *testing.T) {
	// Stage 16.6: fork across the relay. The parent establishes the
	// association with a datagram before fork(); the forked child sends on
	// its inherited copy of the SAME association while the parent is
	// blocked in waitpid, and the parent exchanges another datagram after
	// reaping the child. The mock observes one UDP ASSOCIATE whose relay
	// socket carries all datagrams, so the association demonstrably
	// survives the fork with datagrams flowing from both processes, and it
	// is torn down only when both processes closed their copies.
	echo := localUDPEcho(t)
	p := mockProxy(t, "socks5", "", "", "", false)
	if out, err := invoke(t, proxyUDPConf(p), "udp-fork", "127.0.0.1", echo.port,
		"PXY_TEST_UDP_ECHO=127.0.0.1:"+echo.port); err != nil {
		t.Fatalf("UDP fork relay client: %v\n%s", err, out)
	}
	want := []string{"fork-before", "fork-child", "fork-after"}
	assertEchoPayloads(t, echo, want, true)
	assertUDPAssociateRequests(t, p, 1)
	datagrams := p.waitRelayDatagrams(t, 2*len(want))
	outbound, inbound := relayedToward(datagrams, net.JoinHostPort("127.0.0.1", echo.port))
	if len(outbound) != len(want) || len(inbound) != len(want) {
		t.Fatalf("relay recorded %d outbound and %d inbound datagrams, want %d each",
			len(outbound), len(inbound), len(want))
	}
	for i, rec := range outbound {
		if string(rec.payload) != want[i] {
			t.Fatalf("relay forwarded datagram %d = %q, want %q", i, rec.payload, want[i])
		}
	}
	for i, rec := range inbound {
		if string(rec.payload) != want[i] {
			t.Fatalf("relay returned reply %d = %q, want %q", i, rec.payload, want[i])
		}
	}
	assertSingleRelay(t, datagrams)
	p.waitRelays(t, 0)
}

func TestUDPProxyRelayExec(t *testing.T) {
	// Stage 16.6: exec across the relay. The parent exchanges a datagram
	// before exec'ing itself (association established, relay open), and the
	// exec'd image keeps the inherited descriptor without shim state
	// (Stage 2.9): a well-formed raw frame written to it is still forwarded
	// through the SAME association, proving the association survives exec
	// on the very relay socket that served it before the exec. A fresh
	// covered socket in the exec'd image exchanges datagrams through a NEW
	// second association, and both relays disappear only once the exec'd
	// image — the last holder of both endpoint copies — exits.
	echo := localUDPEcho(t)
	p := mockProxy(t, "socks5", "", "", "", false)
	if out, err := invoke(t, proxyUDPConf(p), "udp-exec", "127.0.0.1", echo.port,
		"PXY_TEST_UDP_ECHO=127.0.0.1:"+echo.port); err != nil {
		t.Fatalf("UDP exec relay client: %v\n%s", err, out)
	}
	// The raw frame through the surviving association and the fresh
	// socket's datagram are sent back to back on different relays, so
	// their arrival order at the echo is not deterministic.
	assertEchoPayloads(t, echo, []string{"exec-before", "exec-raw", "exec-fresh"}, false)
	assertUDPAssociateRequests(t, p, 2)
	datagrams := p.waitRelayDatagrams(t, 6)
	byRelay := make(map[int][]relayDatagram)
	for _, rec := range datagrams {
		byRelay[rec.relay] = append(byRelay[rec.relay], rec)
	}
	if len(byRelay) != 2 {
		t.Fatalf("relay datagrams observed on %d relay sockets, want one per association (2)", len(byRelay))
	}
	survived, fresh := false, false
	for _, recs := range byRelay {
		var outbound, inbound []relayDatagram
		for _, rec := range recs {
			if rec.outbound {
				outbound = append(outbound, rec)
			} else {
				inbound = append(inbound, rec)
			}
		}
		var payloads []string
		for _, rec := range outbound {
			payloads = append(payloads, string(rec.payload))
		}
		if slices.Contains(payloads, "exec-before") {
			// The surviving association: one datagram before the exec
			// and the exec'd image's raw frame after it, on the same
			// relay socket, each answered by the echo.
			survived = true
			if len(outbound) != 2 || payloads[0] != "exec-before" || payloads[1] != "exec-raw" {
				t.Fatalf("surviving association relayed %v, want [exec-before exec-raw] on one relay", payloads)
			}
			if len(inbound) != 2 {
				t.Fatalf("surviving association relay recorded %d inbound datagrams, want 2", len(inbound))
			}
		} else {
			// The fresh socket's own association in the exec'd image.
			fresh = true
			if len(payloads) != 1 || payloads[0] != "exec-fresh" || len(inbound) != 1 {
				t.Fatalf("fresh association relayed %v (outbound) with %d inbound, want only exec-fresh and one reply", payloads, len(inbound))
			}
		}
	}
	if !survived || !fresh {
		t.Fatalf("expected one surviving pre-exec association (exec-before, exec-raw) and one fresh post-exec association (exec-fresh), got %v", byRelay)
	}
	p.waitRelays(t, 0)
}

func TestUDPProxyRelayThreads(t *testing.T) {
	// Stage 16.6: multithreaded sends and receives on the SAME covered
	// socket across the relay: two pthreads each send three uniquely named
	// datagrams and then consume three replies from the shared endpoint
	// queue (replies interleave across threads), the echo records every
	// datagram exactly once, the mock relays all of them on the one
	// association's relay socket, and the relay disappears when the socket
	// is closed after both threads join.
	echo := localUDPEcho(t)
	p := mockProxy(t, "socks5", "", "", "", false)
	if out, err := invoke(t, proxyUDPConf(p), "udp-threads", "127.0.0.1", echo.port,
		"PXY_TEST_UDP_ECHO=127.0.0.1:"+echo.port); err != nil {
		t.Fatalf("UDP threads relay client: %v\n%s", err, out)
	}
	want := []string{"thr0-0", "thr0-1", "thr0-2", "thr1-0", "thr1-1", "thr1-2"}
	assertEchoPayloads(t, echo, want, false)
	assertUDPAssociateRequests(t, p, 1)
	datagrams := p.waitRelayDatagrams(t, 2*len(want))
	outbound, inbound := relayedToward(datagrams, net.JoinHostPort("127.0.0.1", echo.port))
	if len(outbound) != len(want) || len(inbound) != len(want) {
		t.Fatalf("relay recorded %d outbound and %d inbound datagrams, want %d each",
			len(outbound), len(inbound), len(want))
	}
	if got := sortedPayloads(outbound); !slices.Equal(got, want) {
		t.Fatalf("relay forwarded datagrams %v, want %v", got, want)
	}
	if got := sortedPayloads(inbound); !slices.Equal(got, want) {
		t.Fatalf("relay returned replies %v, want %v", got, want)
	}
	assertSingleRelay(t, datagrams)
	p.waitRelays(t, 0)
}

func TestUDPProxyRelayHostname(t *testing.T) {
	// Stage 16.1: with dns.proxy: true a UDP datagram addressed to a
	// hostname crosses the relay with the original hostname as its inner
	// destination, not the synthetic IPv4 the broker's resolver handed to
	// the application. UDP sends carry IPv4 addresses only, so the client
	// first resolves echo.invalid through the intercepted getaddrinfo (the
	// client asserts the answer is a synthetic 198.18.0.0/15 address), sends to
	// that synthetic address, and the broker reverse-maps it into a
	// domain-ATYP relay datagram. The mock never resolves names: it records
	// the observed hostname and forwards `.invalid` names to its UDP echo
	// backend, whose reply is encapsulated with the real source back to the
	// client (9.7).
	echo := localUDPEcho(t)
	p := mockProxy(t, "socks5", "127.0.0.1:"+echo.port, "", "", false)
	conf := "dns: {proxy: true}\nproxies:\n" + proxyLine("socks5", p, "")
	if out, err := invoke(t, conf, "udp-hostname", "echo.invalid", echo.port); err != nil {
		t.Fatalf("UDP hostname relay client: %v\n%s", err, out)
	}
	// The echo recorded the datagram from a loopback relay source, so the
	// mock forwarded it under the `.invalid` convention and the echo's reply
	// reached the client through the relay.
	records := waitUDPRecords(t, echo, 1)
	if len(records) != 1 {
		t.Fatalf("echo server recorded %d datagrams, want 1", len(records))
	}
	if string(records[0].payload) != "hostname-datagram" {
		t.Fatalf("echo received payload %q, want %q", records[0].payload, "hostname-datagram")
	}
	if records[0].from == nil || !records[0].from.IP.IsLoopback() || records[0].from.Port == 0 {
		t.Fatalf("echo received datagram from unexpected source %v", records[0].from)
	}
	// Exactly one UDP ASSOCIATE for the client's single socket.
	requests := p.waitSocks5Requests(t, 1)
	if len(requests) != 1 {
		t.Fatalf("mock observed %d SOCKS5 requests, want 1 association", len(requests))
	}
	if req := requests[0]; req.cmd != 3 || req.method != 0 || req.offered {
		t.Fatalf("unexpected UDP ASSOCIATE observation: %+v", req)
	} else if _, port, err := net.SplitHostPort(req.dest); err != nil || port == "0" {
		t.Fatalf("UDP ASSOCIATE request recorded destination %q, want a nonzero advertised client port", req.dest)
	}
	// The 16.1 observation: the datagram relayed toward the destination
	// carries the original hostname as its inner destination, and the only
	// other recorded datagram is the echo reply from the real address. No
	// synthetic 198.18.0.0/15 address ever appears as an inner destination.
	datagrams := p.waitRelayDatagrams(t, 2)
	if len(datagrams) != 2 {
		t.Fatalf("relay recorded %d datagrams, want exactly 2", len(datagrams))
	}
	hostname := net.JoinHostPort("echo.invalid", echo.port)
	outbound, inbound := relayedToward(datagrams, hostname)
	if len(outbound) != 1 || len(inbound) != 0 {
		t.Fatalf("relay recorded %d outbound and %d inbound datagrams toward %q, want 1 and 0",
			len(outbound), len(inbound), hostname)
	}
	if string(outbound[0].payload) != "hostname-datagram" {
		t.Fatalf("relay forwarded payload %q, want %q", outbound[0].payload, "hostname-datagram")
	}
	domain := net.JoinHostPort("127.0.0.1", echo.port)
	_, reply := relayedToward(datagrams, domain)
	if len(reply) != 1 || reply[0].outbound {
		t.Fatalf("relay recorded %d datagrams from the echo at %q, want 1 inbound", len(reply), domain)
	}
	if string(reply[0].payload) != "hostname-datagram" {
		t.Fatalf("relay returned reply payload %q, want %q", reply[0].payload, "hostname-datagram")
	}
	for _, rec := range datagrams {
		if host, _, err := net.SplitHostPort(rec.dst); err == nil {
			if syntheticIPv4(net.ParseIP(host)) {
				t.Fatalf("relay observed synthetic IPv4 destination %q instead of the hostname", rec.dst)
			}
		}
	}
	p.waitRelays(t, 0)
}

func TestUDPProxyDNSConnectedHostname(t *testing.T) {
	// Stage 2.7/16.1: a UDP socket connected to the synthetic address the
	// broker returned for a hostname still receives the relay's reply keyed by
	// the destination's real IPv4. The committed peer port matches while the
	// IPv4 differs, so the synthetic-DNS connected filter accepts it;
	// recvfrom reports the real echo address and getpeername keeps the
	// synthetic peer. Without the rule every reply would be filtered out.
	echo := localUDPEcho(t)
	p := mockProxy(t, "socks5", "127.0.0.1:"+echo.port, "", "", false)
	conf := "dns: {proxy: true}\nproxies:\n" + proxyLine("socks5", p, "")
	if out, err := invoke(t, conf, "udp-connected-hostname", "echo.invalid", echo.port); err != nil {
		t.Fatalf("UDP connected hostname relay client: %v\n%s", err, out)
	}
	want := []string{"connected-send", "connected-write", "connected-source"}
	records := waitUDPRecords(t, echo, len(want))
	if len(records) != len(want) {
		t.Fatalf("echo server recorded %d datagrams, want %d", len(records), len(want))
	}
	for i, rec := range records {
		if string(rec.payload) != want[i] {
			t.Fatalf("echo received datagram %d = %q, want %q", i, rec.payload, want[i])
		}
		if rec.from == nil || !rec.from.IP.IsLoopback() || rec.from.Port == 0 {
			t.Fatalf("echo received datagram %d from unexpected source %v", i, rec.from)
		}
	}
	requests := p.waitSocks5Requests(t, 1)
	if len(requests) != 1 {
		t.Fatalf("mock observed %d SOCKS5 requests, want 1 association", len(requests))
	}
	if req := requests[0]; req.cmd != 3 || req.method != 0 || req.offered {
		t.Fatalf("unexpected UDP ASSOCIATE observation: %+v", req)
	} else if _, port, err := net.SplitHostPort(req.dest); err != nil || port == "0" {
		t.Fatalf("UDP ASSOCIATE request recorded destination %q, want a nonzero advertised client port", req.dest)
	}
	datagrams := p.waitRelayDatagrams(t, 2*len(want))
	hostname := net.JoinHostPort("echo.invalid", echo.port)
	outbound, inbound := relayedToward(datagrams, hostname)
	if len(outbound) != len(want) || len(inbound) != 0 {
		t.Fatalf("relay recorded %d outbound and %d inbound datagrams toward %q, want %d and 0",
			len(outbound), len(inbound), hostname, len(want))
	}
	for i, rec := range outbound {
		if string(rec.payload) != want[i] {
			t.Fatalf("relay forwarded datagram %d = %q, want %q", i, rec.payload, want[i])
		}
	}
	domain := net.JoinHostPort("127.0.0.1", echo.port)
	_, reply := relayedToward(datagrams, domain)
	if len(reply) != len(want) {
		t.Fatalf("relay recorded %d datagrams from the echo at %q, want %d", len(reply), domain, len(want))
	}
	for i, rec := range reply {
		if rec.outbound || string(rec.payload) != want[i] {
			t.Fatalf("relay returned reply %d = %q (outbound=%v), want %q", i, rec.payload, rec.outbound, want[i])
		}
	}
	p.waitRelays(t, 0)
}

func TestUDPProxyDNSConnectedNonDefaultSubnet(t *testing.T) {
	// A non-default dns.remote_subnet CIDR reaches both the broker's synthetic
	// resolver and the shim's load-time selector snapshot. The client asserts
	// the expected synthetic prefix from PXY_TEST_SYNTHETIC_PREFIX while the
	// default remains 198.18.0.0/15.
	echo := localUDPEcho(t)
	p := mockProxy(t, "socks5", "127.0.0.1:"+echo.port, "", "", false)
	conf := "dns: {proxy: true, remote_subnet: 203.0.113.0/24}\nproxies:\n" + proxyLine("socks5", p, "")
	if out, err := invoke(t, conf, "udp-connected-hostname", "echo.invalid", echo.port,
		"PXY_TEST_SYNTHETIC_PREFIX=203.0.113."); err != nil {
		t.Fatalf("UDP connected hostname non-default subnet client: %v\n%s", err, out)
	}
	want := []string{"connected-send", "connected-write", "connected-source"}
	records := waitUDPRecords(t, echo, len(want))
	if len(records) != len(want) {
		t.Fatalf("echo server recorded %d datagrams, want %d", len(records), len(want))
	}
	for i, rec := range records {
		if string(rec.payload) != want[i] {
			t.Fatalf("echo received datagram %d = %q, want %q", i, rec.payload, want[i])
		}
		if rec.from == nil || !rec.from.IP.IsLoopback() || rec.from.Port == 0 {
			t.Fatalf("echo received datagram %d from unexpected source %v", i, rec.from)
		}
	}
	requests := p.waitSocks5Requests(t, 1)
	if len(requests) != 1 {
		t.Fatalf("mock observed %d SOCKS5 requests, want 1 association", len(requests))
	}
	if req := requests[0]; req.cmd != 3 || req.method != 0 || req.offered {
		t.Fatalf("unexpected UDP ASSOCIATE observation: %+v", req)
	} else if _, port, err := net.SplitHostPort(req.dest); err != nil || port == "0" {
		t.Fatalf("UDP ASSOCIATE request recorded destination %q, want a nonzero advertised client port", req.dest)
	}
	datagrams := p.waitRelayDatagrams(t, 2*len(want))
	hostname := net.JoinHostPort("echo.invalid", echo.port)
	outbound, inbound := relayedToward(datagrams, hostname)
	if len(outbound) != len(want) || len(inbound) != 0 {
		t.Fatalf("relay recorded %d outbound and %d inbound datagrams toward %q, want %d and 0",
			len(outbound), len(inbound), hostname, len(want))
	}
	for i, rec := range outbound {
		if string(rec.payload) != want[i] {
			t.Fatalf("relay forwarded datagram %d = %q, want %q", i, rec.payload, want[i])
		}
	}
	domain := net.JoinHostPort("127.0.0.1", echo.port)
	_, reply := relayedToward(datagrams, domain)
	if len(reply) != len(want) {
		t.Fatalf("relay recorded %d datagrams from the echo at %q, want %d", len(reply), domain, len(want))
	}
	for i, rec := range reply {
		if rec.outbound || string(rec.payload) != want[i] {
			t.Fatalf("relay returned reply %d = %q (outbound=%v), want %q", i, rec.payload, rec.outbound, want[i])
		}
	}
	p.waitRelays(t, 0)
}

func TestUDPProxyDNSDisabledRealIPv4Relay(t *testing.T) {
	// Stage 16.2: dns.proxy: false never claims remote DNS. The client's
	// getaddrinfo is answered Direct by the broker and falls through to the
	// system resolver, so the datagram targets the real locally resolved
	// loopback address — the client asserts the answer is never a synthetic
	// 198.18.0.0/15 one. With no localnet or localname rule for it, the locally
	// resolved IPv4 still routes through the relay, and the relay must
	// observe the literal IPv4 (ATYP=1) as the inner destination: claiming
	// the local resolution as remote DNS would instead show the hostname
	// (16.1) or a synthetic 198.18.0.0/15 address. The /etc/hosts snapshot
	// counterpart of this pin cannot be exercised portably in an
	// integration run (the broker reads the real /etc/hosts at startup) and
	// stays covered at unit level (TestUDPProxyHostsSnapshotStaysIPv4).
	echo := localUDPEcho(t)
	p := mockProxy(t, "socks5", "", "", "", false)
	conf := "dns: {proxy: false}\nproxies:\n" + proxyLine("socks5", p, "")
	if out, err := invoke(t, conf, "udp-localres", "localhost", echo.port); err != nil {
		t.Fatalf("UDP dns.proxy false client: %v\n%s", err, out)
	}
	records := waitUDPRecords(t, echo, 1)
	if len(records) != 1 || string(records[0].payload) != "localres-datagram" {
		t.Fatalf("echo server recorded %+v, want one %q datagram", records, "localres-datagram")
	}
	if records[0].from == nil || !records[0].from.IP.IsLoopback() || records[0].from.Port == 0 {
		t.Fatalf("echo received datagram from unexpected source %v", records[0].from)
	}
	requests := p.waitSocks5Requests(t, 1)
	if len(requests) != 1 {
		t.Fatalf("mock observed %d SOCKS5 requests, want 1 association", len(requests))
	}
	if req := requests[0]; req.cmd != 3 || req.method != 0 || req.offered {
		t.Fatalf("unexpected UDP ASSOCIATE observation: %+v", req)
	} else if _, port, err := net.SplitHostPort(req.dest); err != nil || port == "0" {
		t.Fatalf("UDP ASSOCIATE request recorded destination %q, want a nonzero advertised client port", req.dest)
	}
	datagrams := p.waitRelayDatagrams(t, 2)
	if len(datagrams) != 2 {
		t.Fatalf("relay recorded %d datagrams, want exactly 2", len(datagrams))
	}
	literal := net.JoinHostPort("127.0.0.1", echo.port)
	outbound, inbound := relayedToward(datagrams, literal)
	if len(outbound) != 1 || len(inbound) != 1 {
		t.Fatalf("relay recorded %d outbound and %d inbound datagrams toward %q, want 1 and 1",
			len(outbound), len(inbound), literal)
	}
	if string(outbound[0].payload) != "localres-datagram" {
		t.Fatalf("relay forwarded payload %q, want %q", outbound[0].payload, "localres-datagram")
	}
	if string(inbound[0].payload) != "localres-datagram" {
		t.Fatalf("relay returned reply payload %q, want %q", inbound[0].payload, "localres-datagram")
	}
	// Every inner destination the relay saw is the literal locally resolved
	// IPv4: no hostname (that would present local resolution as remote DNS)
	// and no synthetic 198.18.0.0/15 address.
	for _, rec := range datagrams {
		host, _, err := net.SplitHostPort(rec.dst)
		if err != nil {
			t.Fatalf("relay recorded inner destination %q: %v", rec.dst, err)
		}
		if ip := net.ParseIP(host); ip == nil || ip.To4() == nil || syntheticIPv4(ip) {
			t.Fatalf("relay recorded inner destination %q, want the literal IPv4 %q", rec.dst, literal)
		}
	}
	p.waitRelays(t, 0)
}

func TestUDPDNSOverTCPChains(t *testing.T) {
	// Port 53 on chains without SOCKS5 UDP ASSOCIATE travels as framed
	// DNS-over-TCP through ordinary CONNECT requests. The mock TCP echo
	// returns the framed query unchanged, so the client completing one UDP
	// round proves both length framing directions, while the mock observes
	// only CONNECT requests and no UDP relay.
	for _, kind := range []string{"http", "socks4"} {
		t.Run(kind, func(t *testing.T) {
			backend := echo(t)
			p := mockProxy(t, kind, backend, "", "", false)
			conf := "dns: {proxy: true}\nproxies:\n" + proxyLine(kind, p, "")
			if out, err := invoke(t, conf, "udp-dns-tcp-hostname", "dns.invalid", "53"); err != nil {
				t.Fatalf("DNS-over-TCP %s client: %v\n%s", kind, err, out)
			}
			if !p.seen("dns.invalid:53") {
				t.Fatalf("mock %s did not receive CONNECT target dns.invalid:53", kind)
			}
			if n := p.targetCount(); n != 1 {
				t.Fatalf("mock %s served %d CONNECT requests, want 1", kind, n)
			}
			if datagrams := p.relayDatagrams(); len(datagrams) != 0 {
				t.Fatalf("mock %s relayed %d UDP datagrams, want none for DNS-over-TCP", kind, len(datagrams))
			}
			p.waitRelays(t, 0)
		})
	}

	t.Run("multi-hop", func(t *testing.T) {
		backend := echo(t)
		first := mockProxy(t, "http", "", "", "", false)
		second := mockProxy(t, "socks5", backend, "", "", false)
		conf := "chain: {mode: strict, length: 2}\ndns: {proxy: true}\nproxies:\n" +
			proxyLine("http", first, "") + proxyLine("socks5", second, "")
		if out, err := invoke(t, conf, "udp-dns-tcp-hostname", "dns.invalid", "53"); err != nil {
			t.Fatalf("DNS-over-TCP multi-hop client: %v\n%s", err, out)
		}
		if !first.seen(second.address) {
			t.Fatalf("first hop did not tunnel to second hop %s", second.address)
		}
		if !second.seen("dns.invalid:53") {
			t.Fatal("second hop did not receive CONNECT target dns.invalid:53")
		}
		requests := second.waitSocks5Requests(t, 1)
		if len(requests) != 1 || requests[0].cmd != 1 || requests[0].dest != "dns.invalid:53" {
			t.Fatalf("second hop SOCKS5 requests = %+v, want one CONNECT to dns.invalid:53", requests)
		}
		if datagrams := second.relayDatagrams(); len(datagrams) != 0 {
			t.Fatalf("second hop relayed %d UDP datagrams, want none for DNS-over-TCP", len(datagrams))
		}
		second.waitRelays(t, 0)
	})

	t.Run("single-socks5-default", func(t *testing.T) {
		backend := echo(t)
		p := mockProxy(t, "socks5", backend, "", "", false)
		// dns.tcp is omitted: DNS-over-TCP is the default even for a single
		// SOCKS5 proxy.
		conf := "dns: {proxy: true}\nproxies:\n" + proxyLine("socks5", p, "")
		if out, err := invoke(t, conf, "udp-dns-tcp-hostname", "dns.invalid", "53"); err != nil {
			t.Fatalf("default DNS-over-TCP SOCKS5 client: %v\n%s", err, out)
		}
		requests := p.waitSocks5Requests(t, 1)
		if len(requests) != 1 || requests[0].cmd != 1 || requests[0].dest != "dns.invalid:53" ||
			requests[0].method != 0 || requests[0].offered {
			t.Fatalf("SOCKS5 requests = %+v, want one plain CONNECT to dns.invalid:53", requests)
		}
		if datagrams := p.relayDatagrams(); len(datagrams) != 0 {
			t.Fatalf("default DNS-over-TCP relayed %d UDP datagrams, want none", len(datagrams))
		}
		p.waitRelays(t, 0)
	})
}

func TestUDPDNSOverTCPLiteralReverseDNAT(t *testing.T) {
	// A literal destination on port 53 uses DNS-over-TCP on a CONNECT-only
	// chain. DNAT keeps the DNS port but rewrites the target address to
	// 127.0.0.1:53; the mock redirects that exact CONNECT target to a local
	// TCP echo. Reverse DNAT must restore the pre-DNAT literal source address
	// and port in the application-visible reply frame.
	backend := echo(t)
	p := mockProxy(t, "http", "", "", "", false)
	p.rewriteTCP("127.0.0.1:53", backend)
	conf := "dns: {proxy: true}\n" +
		"dnat: [{from: '203.0.113.7:53', to: '127.0.0.1:53'}]\n" +
		"proxies:\n" + proxyLine("http", p, "")
	if out, err := invoke(t, conf, "udp-dns-tcp-literal", "203.0.113.7", "53"); err != nil {
		t.Fatalf("DNS-over-TCP reverse DNAT client: %v\n%s", err, out)
	}
	if !p.seen("127.0.0.1:53") {
		t.Fatal("mock HTTP proxy did not receive DNAT target 127.0.0.1:53")
	}
	if n := p.targetCount(); n != 1 {
		t.Fatalf("mock served %d CONNECT requests, want 1", n)
	}
	if datagrams := p.relayDatagrams(); len(datagrams) != 0 {
		t.Fatalf("mock relayed %d UDP datagrams, want none for DNS-over-TCP", len(datagrams))
	}
	p.waitRelays(t, 0)
}

func TestUDPLocalnameDirect(t *testing.T) {
	// Stage 16.2: a localname resolves through the system resolver even
	// with dns.proxy: false and marks every returned IPv4 local, so the
	// datagram to the resolved address goes direct: the echo records it
	// while the mock observes nothing at all — no UDP ASSOCIATE and no
	// relay datagram — and no relay socket outlives the client.
	echo := localUDPEcho(t)
	p := mockProxy(t, "socks5", "", "", "", false)
	conf := "localname: [localhost]\ndns: {proxy: false}\nproxies:\n" + proxyLine("socks5", p, "")
	if out, err := invoke(t, conf, "udp-localres", "localhost", echo.port); err != nil {
		t.Fatalf("UDP localname client: %v\n%s", err, out)
	}
	records := waitUDPRecords(t, echo, 1)
	if len(records) != 1 || string(records[0].payload) != "localres-datagram" {
		t.Fatalf("echo server recorded %+v, want one %q datagram", records, "localres-datagram")
	}
	if records[0].from == nil || !records[0].from.IP.IsLoopback() || records[0].from.Port == 0 {
		t.Fatalf("echo received datagram from unexpected source %v", records[0].from)
	}
	if requests := p.socks5Requests(); len(requests) != 0 {
		t.Fatalf("mock observed %d SOCKS5 requests, want none for a direct datagram", len(requests))
	}
	if datagrams := p.relayDatagrams(); len(datagrams) != 0 {
		t.Fatalf("mock relayed %d datagrams, want none for a direct datagram", len(datagrams))
	}
	p.waitRelays(t, 0)
}

// TestUDPLocalnetDirectRoute covers the 16.3 direct half of the localnet
// rule against a fully reachable SOCKS5 mock: a localnet rule matching the
// echo address must win over the configured proxy, so the whole udp-recv
// send/receive sequence round-trips on the broker's direct socket, every
// reply reports the echo's real address as its source (direct-socket
// semantics, not a relay-rewritten one), and the mock observes nothing at
// all — no UDP ASSOCIATE, no relay datagram, no open relay.
func TestUDPLocalnetDirectRoute(t *testing.T) {
	echo := localUDPEcho(t)
	p := mockProxy(t, "socks5", "", "", "", false)
	conf := "localnet: [{network: 127.0.0.1/32}]\nproxies:\n" + proxyLine("socks5", p, "")
	if out, err := invoke(t, conf, "udp-recv", "127.0.0.1", echo.port); err != nil {
		t.Fatalf("UDP localnet direct client: %v\n%s", err, out)
	}
	records := waitUDPRecords(t, echo, len(udpRecvPayloads))
	if len(records) != len(udpRecvPayloads) {
		t.Fatalf("echo server recorded %d datagrams, want %d", len(records), len(udpRecvPayloads))
	}
	for i, rec := range records {
		if string(rec.payload) != udpRecvPayloads[i] {
			t.Fatalf("echo received datagram %d = %q, want %q", i, rec.payload, udpRecvPayloads[i])
		}
		if rec.from == nil || !rec.from.IP.IsLoopback() || rec.from.Port == 0 {
			t.Fatalf("echo received datagram %d from unexpected source %v", i, rec.from)
		}
	}
	if requests := p.socks5Requests(); len(requests) != 0 {
		t.Fatalf("mock observed %d SOCKS5 requests, want none for a localnet direct route", len(requests))
	}
	if datagrams := p.relayDatagrams(); len(datagrams) != 0 {
		t.Fatalf("mock relayed %d datagrams, want none for a localnet direct route", len(datagrams))
	}
	p.waitRelays(t, 0)
}

// TestUDPLocalnetNonMatchStillRelays covers the 16.3 non-bypass half of the
// localnet rule: a rule that does not cover the destination (10/8 only, echo
// on 127.0.0.1) must not enable a direct route even though the SOCKS5 mock is
// fully reachable. The whole udp-recv sequence crosses the relay — the mock
// observes both UDP ASSOCIATEs and every datagram in both directions in send
// order, the echo is reached only from the mock's recorded relay ports, and
// no relay outlives the client.
func TestUDPLocalnetNonMatchStillRelays(t *testing.T) {
	echo := localUDPEcho(t)
	p := mockProxy(t, "socks5", "", "", "", false)
	conf := "localnet: [{network: 10.0.0.0/8}]\nproxies:\n" + proxyLine("socks5", p, "")
	if out, err := invoke(t, conf, "udp-recv", "127.0.0.1", echo.port); err != nil {
		t.Fatalf("UDP localnet non-match client: %v\n%s", err, out)
	}
	records := waitUDPRecords(t, echo, len(udpRecvPayloads))
	if len(records) != len(udpRecvPayloads) {
		t.Fatalf("echo server recorded %d datagrams, want %d", len(records), len(udpRecvPayloads))
	}
	for i, rec := range records {
		if string(rec.payload) != udpRecvPayloads[i] {
			t.Fatalf("echo received datagram %d = %q, want %q", i, rec.payload, udpRecvPayloads[i])
		}
	}
	requests := p.waitSocks5Requests(t, 2)
	if len(requests) != 2 {
		t.Fatalf("mock observed %d SOCKS5 requests, want 2 associations", len(requests))
	}
	for _, req := range requests {
		if req.cmd != 3 || req.method != 0 || req.offered {
			t.Fatalf("unexpected UDP ASSOCIATE observation: %+v", req)
		}
	}
	datagrams := p.waitRelayDatagrams(t, 2*len(udpRecvPayloads))
	if len(datagrams) != 2*len(udpRecvPayloads) {
		t.Fatalf("relay recorded %d datagrams, want exactly %d", len(datagrams), 2*len(udpRecvPayloads))
	}
	outbound, inbound := relayedToward(datagrams, net.JoinHostPort("127.0.0.1", echo.port))
	if len(outbound) != len(udpRecvPayloads) || len(inbound) != len(udpRecvPayloads) {
		t.Fatalf("relay recorded %d outbound and %d inbound datagrams toward the echo, want %d each",
			len(outbound), len(inbound), len(udpRecvPayloads))
	}
	for i, rec := range outbound {
		if string(rec.payload) != udpRecvPayloads[i] {
			t.Fatalf("relay forwarded datagram %d = %q, want %q", i, rec.payload, udpRecvPayloads[i])
		}
	}
	// The relay-port attribution proves the datagram path: the source ports
	// the echo observed are exactly the relay ports the mock recorded as the
	// deliverers, so no datagram reached the echo by bypassing the relay.
	seen := make(map[int]bool)
	for _, rec := range records {
		if rec.from == nil || !rec.from.IP.IsLoopback() || rec.from.Port == 0 {
			t.Fatalf("echo received datagram from unexpected source %v", rec.from)
		}
		seen[rec.from.Port] = true
	}
	delivered := make(map[int]bool, len(outbound))
	for _, rec := range outbound {
		delivered[rec.relay] = true
	}
	if !maps.Equal(seen, delivered) {
		t.Fatalf("echo saw relay source ports %v, mock recorded delivery from %v", seen, delivered)
	}
	p.waitRelays(t, 0)
}

// TestUDPDNATToLocalnetDirect covers the 16.3 direct half of DNAT: the rule
// rewrites 203.0.113.7:443 to an echo bound at 127.0.0.2 and localnet is
// evaluated against the rewritten address (8.5), so every datagram reaches
// the rewritten destination direct although the original address is not
// local. The override datagram addressed straight at 127.0.0.2 also goes
// direct via localnet, the echo records all ten payloads, and the reachable
// mock observes nothing at all — no association, no relay datagram.
func TestUDPDNATToLocalnetDirect(t *testing.T) {
	echo := localUDPEchoOn(t, "127.0.0.2")
	p := mockProxy(t, "socks5", "", "", "", false)
	conf := fmt.Sprintf("dnat: [{from: '203.0.113.7:443', to: '127.0.0.2:%s'}]\n"+
		"localnet: [{network: 127.0.0.2/32}]\nproxies:\n%s", echo.port, proxyLine("socks5", p, ""))
	cmd, release, out := startUDPSend(t, conf, "203.0.113.7", "443", "127.0.0.2:"+echo.port)
	want := append(slices.Clone(udpSendPrimaryPayloads), "explicit-override")
	waitUDPPayloads(t, echo, want)
	if requests := p.socks5Requests(); len(requests) != 0 {
		t.Fatalf("mock observed %d SOCKS5 requests, want none for a direct rewritten destination", len(requests))
	}
	if datagrams := p.relayDatagrams(); len(datagrams) != 0 {
		t.Fatalf("mock relayed %d datagrams, want none for a direct rewritten destination", len(datagrams))
	}
	release()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("UDP DNAT direct client: %v\n%s", err, out.String())
	}
	p.waitRelays(t, 0)
}

// TestUDPDNATNonMatchKeepsOriginalDestination covers the 16.3 non-bypass half
// of DNAT: the rule matches the destination address but not its port, so no
// rewrite happens and every datagram crosses the relay toward its ORIGINAL
// destination — the mock records all payloads toward the original host:port,
// the would-be rewrite target at 127.0.0.2 receives nothing (a rule that
// ignored the port would visibly redirect there), and a matching localnet
// rule stays out of the way because the echo network is not covered.
func TestUDPDNATNonMatchKeepsOriginalDestination(t *testing.T) {
	echo := localUDPEcho(t)
	rewritten := localUDPEchoOn(t, "127.0.0.2")
	p := mockProxy(t, "socks5", "", "", "", false)
	conf := fmt.Sprintf("dnat: [{from: '127.0.0.1:443', to: '127.0.0.2:%s'}]\n"+
		"localnet: [{network: 10.0.0.0/8}]\nproxies:\n%s", rewritten.port, proxyLine("socks5", p, ""))
	cmd, release, out := startUDPSend(t, conf, "127.0.0.1", echo.port, "127.0.0.1:"+echo.port)
	want := append(slices.Clone(udpSendPrimaryPayloads), "explicit-override")
	waitUDPPayloads(t, echo, want)
	datagrams := p.waitRelayDatagrams(t, 2*len(want))
	if len(datagrams) != 2*len(want) {
		t.Fatalf("relay recorded %d datagrams, want exactly %d", len(datagrams), 2*len(want))
	}
	original := net.JoinHostPort("127.0.0.1", echo.port)
	outbound, inbound := relayedToward(datagrams, original)
	if len(outbound) != len(want) || len(inbound) != len(want) {
		t.Fatalf("relay recorded %d outbound and %d inbound datagrams toward the original destination, want %d each",
			len(outbound), len(inbound), len(want))
	}
	slices.Sort(want)
	if got := sortedPayloads(outbound); !slices.Equal(got, want) {
		t.Fatalf("relay delivered %q toward the original destination, want %q", got, want)
	}
	if got := sortedPayloads(inbound); !slices.Equal(got, want) {
		t.Fatalf("relay returned %q from the original destination, want %q", got, want)
	}
	if got := rewritten.records(); len(got) != 0 {
		t.Fatalf("DNAT rewrite target recorded %+v, want nothing for a non-matching rule", got)
	}
	if requests := p.socks5Requests(); len(requests) != 2 {
		t.Fatalf("mock observed %d SOCKS5 requests, want 2 associations", len(requests))
	}
	release()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("UDP DNAT non-match client: %v\n%s", err, out.String())
	}
	p.waitRelays(t, 0)
	if got := rewritten.records(); len(got) != 0 {
		t.Fatalf("DNAT rewrite target recorded %v after exit, want nothing", got)
	}
}

// TestUDPDNATConnectedDirect proves a connected UDP socket whose committed
// peer is the pre-DNAT address still receives replies through the C BPF
// connected-peer filter: the broker rewrites the outgoing datagram to the
// localnet echo on 127.0.0.2 and reverse-DNATs the reply source back to
// 203.0.113.7:443 so the literal peer filter admits it. The direct route never
// touches the mock proxy, which observes no association, relay or datagram.
func TestUDPDNATConnectedDirect(t *testing.T) {
	echo := localUDPEchoOn(t, "127.0.0.2")
	p := mockProxy(t, "socks5", "", "", "", false)
	conf := fmt.Sprintf("dnat: [{from: '203.0.113.7:443', to: '127.0.0.2:%s'}]\n"+
		"localnet: [{network: 127.0.0.2/32}]\nproxies:\n%s", echo.port, proxyLine("socks5", p, ""))
	if out, err := invoke(t, conf, "udp-connected", "203.0.113.7", "443"); err != nil {
		t.Fatalf("UDP DNAT connected direct client: %v\n%s", err, out)
	}
	want := []string{"relay-send", "relay-write"}
	records := waitUDPRecords(t, echo, len(want))
	if len(records) != len(want) {
		t.Fatalf("echo server recorded %d datagrams, want %d", len(records), len(want))
	}
	for i, rec := range records {
		if string(rec.payload) != want[i] {
			t.Fatalf("echo received datagram %d = %q, want %q", i, rec.payload, want[i])
		}
		if rec.from == nil || !rec.from.IP.IsLoopback() || rec.from.Port == 0 {
			t.Fatalf("echo received datagram %d from unexpected source %v", i, rec.from)
		}
	}
	if requests := p.socks5Requests(); len(requests) != 0 {
		t.Fatalf("mock observed %d SOCKS5 requests, want none for a direct rewritten destination", len(requests))
	}
	if datagrams := p.relayDatagrams(); len(datagrams) != 0 {
		t.Fatalf("mock relayed %d datagrams, want none for a direct rewritten destination", len(datagrams))
	}
	p.waitRelays(t, 0)
}

// TestUDPDNATConnectedProxied proves the same connected-peer BPF path through
// the relay: the committed peer is the pre-DNAT 203.0.113.7:443 while the
// relay forwards to the rewritten 127.0.0.1 echo, and reverse DNAT restores the
// original source so the literal connected-peer filter admits every reply.
// The mock sees one UDP ASSOCIATE whose relay carries both directions toward
// the rewritten destination and closes after the client exits.
func TestUDPDNATConnectedProxied(t *testing.T) {
	echo := localUDPEcho(t)
	p := mockProxy(t, "socks5", "", "", "", false)
	conf := fmt.Sprintf("dnat: [{from: '203.0.113.7:443', to: '127.0.0.1:%s'}]\nproxies:\n%s",
		echo.port, proxyLine("socks5", p, ""))
	if out, err := invoke(t, conf, "udp-connected", "203.0.113.7", "443"); err != nil {
		t.Fatalf("UDP DNAT connected proxied client: %v\n%s", err, out)
	}
	want := []string{"relay-send", "relay-write"}
	records := waitUDPRecords(t, echo, len(want))
	if len(records) != len(want) {
		t.Fatalf("echo server recorded %d datagrams, want %d", len(records), len(want))
	}
	for i, rec := range records {
		if string(rec.payload) != want[i] {
			t.Fatalf("echo received datagram %d = %q, want %q", i, rec.payload, want[i])
		}
		if rec.from == nil || !rec.from.IP.IsLoopback() || rec.from.Port == 0 {
			t.Fatalf("echo received datagram %d from unexpected source %v", i, rec.from)
		}
	}
	assertUDPAssociateRequests(t, p, 1)
	datagrams := p.waitRelayDatagrams(t, 2*len(want))
	if len(datagrams) != 2*len(want) {
		t.Fatalf("relay recorded %d datagrams, want exactly %d", len(datagrams), 2*len(want))
	}
	relayedRound(t, datagrams, net.JoinHostPort("127.0.0.1", echo.port), want)
	p.waitRelays(t, 0)
}

func TestUDPUnknownSyntheticDatagramDrop(t *testing.T) {
	// Stage 16.2: datagrams addressed to a synthetic-subnet address no
	// lookup ever mapped (8.3). With dns.proxy: true the datagram is
	// dropped without an application error frame and the association stays
	// open: the next datagram on the same association still crosses the
	// relay, the unknown destination appears nowhere — no direct leak to
	// the echo and nothing at the mock — and, without --quiet, the broker
	// logs the routing failure with the unknown-synthetic reason. With
	// dns.proxy: false the subnet alone rejects nothing: the same kind of
	// address is an ordinary literal IPv4 that crosses the relay
	// (remote_subnet pinned to 127.0.0.0/8 so the mock's forwarding stays on
	// loopback).
	t.Run("proxy-dns", func(t *testing.T) {
		echo := localUDPEcho(t)
		p := mockProxy(t, "socks5", "127.0.0.1:"+echo.port, "", "", false)
		conf := "dns: {proxy: true}\nproxies:\n" + proxyLine("socks5", p, "")
		path := filepath.Join(t.TempDir(), "pxy.yaml")
		if err := os.WriteFile(path, []byte(conf), 0600); err != nil {
			t.Fatal(err)
		}
		// Without --quiet the broker logs every dropped datagram with its
		// route and reason (the Stage 15.9 pattern).
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, launcher, "--file", path,
			client, "udp-unknown-synthetic", "echo.invalid", echo.port)
		cmd.Env = cleanEnv()
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("UDP unknown-synthetic client: %v\n%s", err, out)
		}
		for _, want := range []string{
			"[pxy] datagram failed",
			"unknown synthetic DNS address 198.18.0.100",
			"destination=198.18.0.100:" + echo.port,
			"route=routing",
		} {
			if !strings.Contains(string(out), want) {
				t.Fatalf("datagram log %q missing %q", out, want)
			}
		}
		// The client's datagram after the drop round-tripped: the
		// association survived, and only the resolved destination ever
		// reached the echo.
		records := waitUDPRecords(t, echo, 1)
		if len(records) != 1 || string(records[0].payload) != "after-synthetic" {
			t.Fatalf("echo server recorded %+v, want one %q datagram", records, "after-synthetic")
		}
		if records[0].from == nil || !records[0].from.IP.IsLoopback() || records[0].from.Port == 0 {
			t.Fatalf("echo received datagram from unexpected source %v", records[0].from)
		}
		// Exactly one association for the client's single socket: the drop
		// never tore it down or re-associated.
		requests := p.waitSocks5Requests(t, 1)
		if len(requests) != 1 {
			t.Fatalf("mock observed %d SOCKS5 requests, want 1 association", len(requests))
		}
		if req := requests[0]; req.cmd != 3 || req.method != 0 || req.offered {
			t.Fatalf("unexpected UDP ASSOCIATE observation: %+v", req)
		}
		// The relay exchanged only the hostname datagram and its reply; the
		// unknown synthetic destination never crossed it.
		datagrams := p.waitRelayDatagrams(t, 2)
		if len(datagrams) != 2 {
			t.Fatalf("relay recorded %d datagrams, want exactly 2", len(datagrams))
		}
		hostname := net.JoinHostPort("echo.invalid", echo.port)
		outbound, _ := relayedToward(datagrams, hostname)
		if len(outbound) != 1 || string(outbound[0].payload) != "after-synthetic" {
			t.Fatalf("relay recorded %d outbound datagrams toward %q, want one %q",
				len(outbound), hostname, "after-synthetic")
		}
		loopback := net.JoinHostPort("127.0.0.1", echo.port)
		_, inbound := relayedToward(datagrams, loopback)
		if len(inbound) != 1 || string(inbound[0].payload) != "after-synthetic" {
			t.Fatalf("relay recorded %d inbound datagrams from %q, want one %q",
				len(inbound), loopback, "after-synthetic")
		}
		for _, rec := range datagrams {
			if rec.dst == net.JoinHostPort("198.18.0.100", echo.port) {
				t.Fatalf("relay observed the unknown synthetic destination %q", rec.dst)
			}
		}
		p.waitRelays(t, 0)
	})
	t.Run("dns-disabled", func(t *testing.T) {
		echo := localUDPEcho(t)
		p := mockProxy(t, "socks5", "", "", "", false)
		conf := "dns: {proxy: false, remote_subnet: 127.0.0.0/8}\nproxies:\n" + proxyLine("socks5", p, "")
		// udp-noecho sends one datagram to the literal address and spends
		// its bounded receive window on EAGAIN: nothing answers at
		// 127.0.0.100, and an unknown-synthetic rejection would keep the
		// mock silent instead.
		if out, err := invoke(t, conf, "udp-noecho", "127.0.0.100", echo.port); err != nil {
			t.Fatalf("UDP disabled-subnet client: %v\n%s", err, out)
		}
		// The datagram crossed the relay addressed to the literal IPv4:
		// with proxy DNS disabled the subnet alone rejected nothing.
		requests := p.waitSocks5Requests(t, 1)
		if len(requests) != 1 {
			t.Fatalf("mock observed %d SOCKS5 requests, want 1 association", len(requests))
		}
		if req := requests[0]; req.cmd != 3 || req.method != 0 || req.offered {
			t.Fatalf("unexpected UDP ASSOCIATE observation: %+v", req)
		}
		datagrams := p.waitRelayDatagrams(t, 1)
		if len(datagrams) != 1 {
			t.Fatalf("relay recorded %d datagrams, want exactly 1", len(datagrams))
		}
		literal := net.JoinHostPort("127.0.0.100", echo.port)
		outbound, inbound := relayedToward(datagrams, literal)
		if len(outbound) != 1 || string(outbound[0].payload) != "dropped" {
			t.Fatalf("relay recorded %d outbound datagrams toward %q, want one %q",
				len(outbound), literal, "dropped")
		}
		if len(inbound) != 0 {
			t.Fatalf("relay recorded %d inbound datagrams, want none", len(inbound))
		}
		// No direct leak: the datagram exists only at the relay, and the
		// echo at the same port on 127.0.0.1 stays silent.
		if records := echo.records(); len(records) != 0 {
			t.Fatalf("echo received %d datagrams, want none", len(records))
		}
		p.waitRelays(t, 0)
	})
}

func TestUDPUnconnectedTwoDestinations(t *testing.T) {
	// Stage 15.6: one unconnected socket alternates sendto/recvfrom between
	// two proxied echo destinations over a single association. Every datagram
	// carries its explicit destination, every reply reports the destination
	// its request went to as the relay-mapped source (Stage 9.7), the return
	// to the first destination proves the alternation, and a zero-length
	// datagram round-trips as a 0-byte receive with its source. The mock
	// observes one association whose relayed datagrams carry two distinct
	// inner destinations, and each echo records exactly its own payloads.
	first := localUDPEcho(t)
	second := localUDPEcho(t)
	if first.port == second.port {
		t.Fatalf("both echo servers listen on port %s, want distinct destinations", first.port)
	}
	p := mockProxy(t, "socks5", "", "", "", false)
	if out, err := invoke(t, proxyUDPConf(p), "udp-unconnected", "127.0.0.1", first.port,
		"PXY_TEST_UDP_ALT=127.0.0.1:"+second.port); err != nil {
		t.Fatalf("UDP unconnected two-destination client: %v\n%s", err, out)
	}
	want := map[*udpEchoServer][]string{
		first:  {"unconn-two-a", "unconn-two-a2"},
		second: {"unconn-two-b", ""},
	}
	names := map[*udpEchoServer]string{first: "first", second: "second"}
	for _, echo := range []*udpEchoServer{first, second} {
		records := waitUDPRecords(t, echo, len(want[echo]))
		if len(records) != len(want[echo]) {
			t.Fatalf("%s echo recorded %d datagrams, want %d", names[echo], len(records), len(want[echo]))
		}
		for i, rec := range records {
			if string(rec.payload) != want[echo][i] {
				t.Fatalf("%s echo received datagram %d = %q, want %q", names[echo], i, rec.payload, want[echo][i])
			}
			if rec.from == nil || !rec.from.IP.IsLoopback() || rec.from.Port == 0 {
				t.Fatalf("%s echo received datagram %d from unexpected source %v", names[echo], i, rec.from)
			}
		}
	}
	// Stage 15.3: one covered socket means one association, so alternating
	// destinations multiplexes two inner peers over one relay: the client's
	// sends reach each destination in order and the echo replies come back
	// with the same payloads, split by destination.
	requests := p.waitSocks5Requests(t, 1)
	if len(requests) != 1 {
		t.Fatalf("mock observed %d SOCKS5 requests, want 1 association", len(requests))
	}
	if req := requests[0]; req.cmd != 3 || req.method != 0 || req.offered {
		t.Fatalf("unexpected UDP ASSOCIATE observation: %+v", req)
	} else if _, port, err := net.SplitHostPort(req.dest); err != nil || port == "0" {
		t.Fatalf("UDP ASSOCIATE request recorded destination %q, want a nonzero advertised client port", req.dest)
	}
	datagrams := p.waitRelayDatagrams(t, 2*(len(want[first])+len(want[second])))
	for _, echo := range []*udpEchoServer{first, second} {
		outbound, inbound := relayedToward(datagrams, net.JoinHostPort("127.0.0.1", echo.port))
		if len(outbound) != len(want[echo]) || len(inbound) != len(want[echo]) {
			t.Fatalf("relay recorded %d outbound and %d inbound datagrams toward the %s echo, want %d each",
				len(outbound), len(inbound), names[echo], len(want[echo]))
		}
		for i, rec := range outbound {
			if string(rec.payload) != want[echo][i] {
				t.Fatalf("relay forwarded datagram %d toward the %s echo = %q, want %q",
					i, names[echo], rec.payload, want[echo][i])
			}
		}
		for i, rec := range inbound {
			if string(rec.payload) != want[echo][i] {
				t.Fatalf("relay returned reply %d from the %s echo = %q, want %q",
					i, names[echo], rec.payload, want[echo][i])
			}
		}
	}
	p.waitRelays(t, 0)
}

func TestUDPProxyRelayControlClose(t *testing.T) {
	// Stage 15.2: a relay lives exactly as long as its TCP control connection.
	// The client sends its datagrams through two held-open covered sockets and
	// then blocks on stdin: both relay sockets stay open (a third, short-lived
	// socket connected and closed before the block, and its relay is already
	// gone), and the primary echo saw one distinct relay source port per
	// association. Stage 15.8: while the client is still held open, the
	// mock's own observation proves the datagrams crossed the relay — both
	// associations, every payload in both directions and the relay ports that
	// delivered to each echo. Releasing the client exits the process, the
	// broker drops both control connections, and the mock tears down both
	// relays and their goroutines promptly.
	primary := localUDPEcho(t)
	alt := localUDPEcho(t)
	p := mockProxy(t, "socks5", "", "", "", false)
	cmd, release, out := startUDPSend(t, proxyUDPConf(p), "127.0.0.1", primary.port,
		"127.0.0.1:"+alt.port)
	waitUDPPayloads(t, primary, udpSendPrimaryPayloads)
	waitUDPPayloads(t, alt, []string{"explicit-override"})
	// Stage 15.8: the client-side payload checks would also pass for a
	// datagram path that bypasses the relay, so the mock's own observation
	// must prove the traffic crossed it. Both held-open sockets made one UDP
	// ASSOCIATE request each (the short-lived disconnected socket never sends
	// a datagram and never associates), with command 3, the no-authentication
	// method and a nonzero advertised client endpoint. All ten datagrams
	// crossed the relay in both directions — nine toward the primary echo and
	// the override toward the alternate, each echoed back — and the relay
	// ports that delivered to each echo are exactly the source ports that
	// echo observed, so no delivery is attributed to the wrong association.
	// The two associations interleave, so payloads are compared as sets.
	requests := p.waitSocks5Requests(t, 2)
	if len(requests) != 2 {
		t.Fatalf("mock observed %d SOCKS5 requests, want 2 associations", len(requests))
	}
	for _, req := range requests {
		if req.cmd != 3 || req.method != 0 || req.offered {
			t.Fatalf("unexpected UDP ASSOCIATE observation: %+v", req)
		}
		if _, port, err := net.SplitHostPort(req.dest); err != nil || port == "0" {
			t.Fatalf("UDP ASSOCIATE request recorded destination %q, want a nonzero advertised client port", req.dest)
		}
	}
	total := 2 * (len(udpSendPrimaryPayloads) + 1)
	datagrams := p.waitRelayDatagrams(t, total)
	if len(datagrams) != total {
		t.Fatalf("relay recorded %d datagrams, want exactly %d", len(datagrams), total)
	}
	primaryWant := slices.Clone(udpSendPrimaryPayloads)
	slices.Sort(primaryWant)
	for _, tc := range []struct {
		name string
		s    *udpEchoServer
		want []string
	}{
		{"primary", primary, primaryWant},
		{"alternate", alt, []string{"explicit-override"}},
	} {
		outbound, inbound := relayedToward(datagrams, net.JoinHostPort("127.0.0.1", tc.s.port))
		if len(outbound) != len(tc.want) || len(inbound) != len(tc.want) {
			t.Fatalf("relay recorded %d outbound and %d inbound datagrams toward the %s echo, want %d each",
				len(outbound), len(inbound), tc.name, len(tc.want))
		}
		if got := sortedPayloads(outbound); !slices.Equal(got, tc.want) {
			t.Fatalf("relay delivered %q toward the %s echo, want %q", got, tc.name, tc.want)
		}
		if got := sortedPayloads(inbound); !slices.Equal(got, tc.want) {
			t.Fatalf("relay returned %q from the %s echo, want %q", got, tc.name, tc.want)
		}
		seen := make(map[int]bool)
		for _, rec := range tc.s.records() {
			if rec.from != nil && rec.from.Port != 0 {
				seen[rec.from.Port] = true
			}
		}
		delivered := make(map[int]bool, len(outbound))
		for _, rec := range outbound {
			delivered[rec.relay] = true
		}
		if !maps.Equal(seen, delivered) {
			t.Fatalf("%s echo saw relay source ports %v, mock recorded delivery from %v",
				tc.name, seen, delivered)
		}
	}
	p.waitRelays(t, 2)
	release()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("UDP send client: %v\n%s", err, out.String())
	}
	// Control EOF must close every relay socket and stop every relay
	// goroutine: the open count returns to the pre-association baseline.
	p.waitRelays(t, 0)
}

func TestUDPProxyAuthFail(t *testing.T) {
	// Stage 15.4: the mock completes the greeting, selects the
	// username/password method and rejects the subnegotiation with status 1
	// even though the client offers exactly the credentials the mock accepts
	// — an authentication failure, not the 0xFF no-acceptable-method path.
	// The association's lazy handshake fails before any SOCKS5 request and
	// the datagram is dropped: the client's send stays locally accepted, its
	// bounded receive window sees only EAGAIN (no reply, no association end,
	// Stage 5) and the echo never records a datagram, so nothing fell back
	// to a direct route.
	echo := localUDPEcho(t)
	p := mockProxyMode(t, "socks5", "", "user", "pass", false, mockFailAuth)
	conf := "proxies:\n" + proxyLine("socks5", p, "user pass")
	// Stage 16.4: run without --quiet and pin the same datagram-drop
	// diagnostic shape the dead proxy and refused-ASSOCIATE failures
	// produce, so the signaling stays consistent across failure classes.
	out, err := invokeLoud(t, conf, "udp-noecho", "127.0.0.1", echo.port)
	if err != nil {
		t.Fatalf("UDP auth-failure client: %v\n%s", err, out)
	}
	assertDatagramDropLog(t, out, net.JoinHostPort("127.0.0.1", echo.port),
		p.address, "SOCKS5 authentication failed (status 1)")
	failures := p.waitAuthFailures(t, 1)
	if !failures[0] {
		t.Fatal("mock rejected an authentication without the client offering credentials")
	}
	if requests := p.socks5Requests(); len(requests) != 0 {
		t.Fatalf("mock parsed %d SOCKS5 requests despite the authentication failure", len(requests))
	}
	if datagrams := p.relayDatagrams(); len(datagrams) != 0 {
		t.Fatalf("mock relayed %d datagrams despite the authentication failure", len(datagrams))
	}
	if records := echo.records(); len(records) != 0 {
		t.Fatalf("echo received %d datagrams despite the authentication failure", len(records))
	}
	p.waitRelays(t, 0)
}

func TestUDPProxyAssociateFail(t *testing.T) {
	// Stage 15.4: the mock completes authentication and answers UDP
	// ASSOCIATE with REP 5 without allocating a relay, while CONNECT on the
	// same mock keeps working. The association's lazy handshake fails per
	// datagram, the datagram is dropped and the echo never records one — no
	// direct fallback and no relay socket left behind.
	backend := echo(t)
	udpEcho := localUDPEcho(t)
	p := mockProxyMode(t, "socks5", "", "", "", false, mockFailAssociate)
	// Stage 16.4: the refused ASSOCIATE logs the same datagram-drop
	// diagnostic shape as every other proxy-route failure class.
	out, err := invokeLoud(t, proxyUDPConf(p), "udp-noecho", "127.0.0.1", udpEcho.port)
	if err != nil {
		t.Fatalf("UDP associate-failure client: %v\n%s", err, out)
	}
	assertDatagramDropLog(t, out, net.JoinHostPort("127.0.0.1", udpEcho.port),
		p.address, "SOCKS5 UDP ASSOCIATE failed with REP 5")
	requests := p.waitSocks5Requests(t, 1)
	if len(requests) != 1 {
		t.Fatalf("mock observed %d SOCKS5 requests, want the one refused association", len(requests))
	}
	if requests[0].cmd != 3 || requests[0].method != 0 || requests[0].offered {
		t.Fatalf("unexpected UDP ASSOCIATE observation: %+v", requests[0])
	}
	if datagrams := p.relayDatagrams(); len(datagrams) != 0 {
		t.Fatalf("mock relayed %d datagrams despite the refused ASSOCIATE", len(datagrams))
	}
	if records := udpEcho.records(); len(records) != 0 {
		t.Fatalf("echo received %d datagrams despite the refused ASSOCIATE", len(records))
	}
	p.waitRelays(t, 0)
	// The failure mode only covers UDP ASSOCIATE: a CONNECT through the same
	// mock tunnels to the backend as usual.
	_, port, _ := net.SplitHostPort(backend)
	conf := "chain: {mode: strict}\nproxies:\n" + proxyLine("socks5", p, "")
	if out, err := invoke(t, conf, "connect", "127.0.0.1", port); err != nil {
		t.Fatalf("CONNECT through the associate-failing mock: %v\n%s", err, out)
	}
}

// assertDatagramDropLog pins the broker's datagram-drop diagnostic for one
// proxied datagram (Stage 5, Stage 16.4 error-signaling consistency): every
// proxy-route failure class — dead proxy, rejected authentication, refused
// UDP ASSOCIATE, unsupported chain — logs the same `[pxy] datagram failed`
// warning carrying the error text, the effective destination, the proxy route
// and the configured proxy addresses, never payload bytes or credentials.
func assertDatagramDropLog(t *testing.T, out []byte, destination, proxies, wantErr string) {
	t.Helper()
	for _, want := range []string{
		"[pxy] datagram failed",
		wantErr,
		"destination=" + destination,
		"route=proxy",
		"proxy=" + proxies,
	} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("datagram log %q missing %q", out, want)
		}
	}
}

func TestUDPNoDirectFallbackWithDeadProxy(t *testing.T) {
	// Stage 15.9 negative control: with a single dead SOCKS5 proxy — a
	// loopback port nothing listens on — and no localnet/localname rule, the
	// loopback echo would be reachable directly if the shim ever fell back;
	// it must stay silent. The association's lazy handshake dies at the TCP
	// dial (ECONNREFUSED) before any SOCKS5 byte is exchanged: a dial error,
	// not the mock's protocol refusal, repeated on every send retry. The
	// datagram is dropped on the proxy route (Stage 5: the send stays locally
	// accepted) and the echo never records one.
	echo := localUDPEcho(t)
	conf := "proxies:\n  - {type: socks5, host: 127.0.0.1, port: 1}\n"
	// Without --quiet the broker logs every dropped datagram with its route:
	// the log pins that the datagram was handed to the proxy route and
	// dropped there instead of being sent to the reachable echo directly.
	out, err := invokeLoud(t, conf, "udp-noecho", "127.0.0.1", echo.port)
	if err != nil {
		t.Fatalf("UDP dead-proxy client: %v\n%s", err, out)
	}
	assertDatagramDropLog(t, out, net.JoinHostPort("127.0.0.1", echo.port),
		"127.0.0.1:1", "connection refused")
	// The client has spent its whole bounded receive window (udp-noecho: the
	// send accepted, receives only EAGAIN) since queueing the datagram, so a
	// direct fallback would have delivered it long ago. The echo must have
	// recorded nothing.
	if records := echo.records(); len(records) != 0 {
		t.Fatalf("echo received %d datagrams despite the dead proxy", len(records))
	}
}

func TestUDPUnsupportedChain(t *testing.T) {
	// Stage 6.4/16.4: UDP proxying requires exactly one SOCKS5 hop
	// (chain.UDPAssociate: "UDP proxying requires a single SOCKS5 proxy").
	// http, socks4 and multi-hop chains pass generic config validation but
	// cannot carry UDP ASSOCIATE, so the broker rejects the first proxied
	// datagram inside ensureRelay() — before dialing any proxy, as the
	// untouched live mocks prove — and drops it on the proxy route with the
	// same diagnostic as every other proxy-route failure (no direct
	// fallback, no hang). The udp-noecho client pins the app-visible side:
	// the send stays locally accepted and its bounded receive window only
	// ever sees EAGAIN, so the association also stayed alive across the
	// failed relay setup. Every proxy in every chain is live, so the drop
	// is attributable to the chain shape alone, not to reachability.
	echo := localUDPEcho(t)
	destination := net.JoinHostPort("127.0.0.1", echo.port)
	wantErr := "UDP proxying requires a single SOCKS5 proxy"
	httpMock := mockProxy(t, "http", "", "", "", false)
	socks4Mock := mockProxy(t, "socks4", "", "", "", false)
	firstSocks5 := mockProxy(t, "socks5", "", "", "", false)
	secondSocks5 := mockProxy(t, "socks5", "", "", "", false)
	for _, tc := range []struct {
		name    string
		conf    string
		proxies string
		mocks   []*proxy
	}{
		{"http-single", "proxies:\n" + proxyLine("http", httpMock, ""),
			httpMock.address, []*proxy{httpMock}},
		{"socks4-single", "proxies:\n" + proxyLine("socks4", socks4Mock, ""),
			socks4Mock.address, []*proxy{socks4Mock}},
		{"socks5-then-socks5",
			"proxies:\n" + proxyLine("socks5", firstSocks5, "") +
				proxyLine("socks5", secondSocks5, ""),
			firstSocks5.address + "," + secondSocks5.address,
			[]*proxy{firstSocks5, secondSocks5}},
		{"http-then-socks5",
			"proxies:\n" + proxyLine("http", httpMock, "") +
				proxyLine("socks5", firstSocks5, ""),
			httpMock.address + "," + firstSocks5.address,
			[]*proxy{httpMock, firstSocks5}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := invokeLoud(t, tc.conf, "udp-noecho", "127.0.0.1", echo.port)
			if err != nil {
				t.Fatalf("UDP unsupported-chain client: %v\n%s", err, out)
			}
			assertDatagramDropLog(t, out, destination, tc.proxies, wantErr)
			// The datagram never reached the reachable echo directly and
			// no proxy was ever contacted for the unsupported chain.
			if records := echo.records(); len(records) != 0 {
				t.Fatalf("echo received %d datagrams despite the unsupported chain", len(records))
			}
			for _, p := range tc.mocks {
				if n := p.targetCount(); n != 0 {
					t.Fatalf("mock %s served %d proxy requests despite the unsupported chain",
						p.address, n)
				}
			}
		})
	}
}

// brokerPID finds the launcher's internal broker child for the given client
// PID: the launcher exec'd into the client program, so the broker process —
// started with PXY_INTERNAL_BROKER in its environment — is the surviving
// child of the client's PID.
func brokerPID(t *testing.T, clientPID int) *os.Process {
	t.Helper()
	const marker = "PXY_INTERNAL_BROKER="
	deadline := time.Now().Add(5 * time.Second)
	for {
		entries, err := os.ReadDir("/proc")
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			pid, err := strconv.Atoi(entry.Name())
			if err != nil {
				continue
			}
			stat, err := os.ReadFile("/proc/" + entry.Name() + "/stat")
			if err != nil {
				continue
			}
			// The comm field may contain spaces and parentheses; after its
			// closing parenthesis the fields are state, ppid, ... .
			_, after, ok := strings.Cut(string(stat), ") ")
			if !ok {
				continue
			}
			fields := strings.Fields(after)
			if len(fields) < 2 {
				continue
			}
			ppid, err := strconv.Atoi(fields[1])
			if err != nil || ppid != clientPID {
				continue
			}
			environ, err := os.ReadFile("/proc/" + entry.Name() + "/environ")
			if err != nil || !bytes.Contains(environ, []byte(marker)) {
				continue
			}
			process, err := os.FindProcess(pid)
			if err != nil {
				continue
			}
			return process
		}
		if time.Now().After(deadline) {
			t.Fatalf("internal broker child of PID %d not found", clientPID)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestUDPBrokerDeath(t *testing.T) {
	// Stage 5.3 planned verification (16.4): the broker dies while an
	// activated association is open. The client activates its covered
	// socket, signals "activated" on stdout and blocks on one stdin byte;
	// the test then kills the launcher's internal broker child (SIGKILL, as
	// on a crash) and releases the client. The covered receive maps the
	// broker endpoint's EOF to ECONNRESET, a repeated receive stays there,
	// the next send fails locally with EPIPE/ECONNRESET instead of
	// re-associating or falling back, and a fresh covered socket() fails
	// closed with ECONNREFUSED against the dead broker's stale listener
	// path. The reachable echo never records a datagram.
	echo := localUDPEcho(t)
	conf := "proxies:\n  - {type: socks5, host: 127.0.0.1, port: 1}\n"
	path := filepath.Join(t.TempDir(), "pxy.yaml")
	if err := os.WriteFile(path, []byte(conf), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, launcher, "--file", path,
		client, "udp-broker-death", "127.0.0.1", echo.port)
	cmd.Env = cleanEnv()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = cmd.Stdout
	var out bytes.Buffer
	activated := make(chan struct{})
	var once sync.Once
	done := make(chan struct{})
	go func() {
		defer close(done)
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			out.WriteString(scanner.Text())
			out.WriteString("\n")
			if scanner.Text() == "activated" {
				once.Do(func() { close(activated) })
			}
		}
	}()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-activated:
	case <-time.After(10 * time.Second):
		cmd.Process.Kill()
		t.Fatalf("client never activated its association: %s", out.String())
	}
	broker := brokerPID(t, cmd.Process.Pid)
	if err := broker.Kill(); err != nil {
		t.Fatal(err)
	}
	// The broker's descriptor teardown reaches the association as endpoint
	// EOF; release the client to observe it and finish its pins.
	if _, err := stdin.Write([]byte{'x'}); err != nil {
		t.Fatal(err)
	}
	stdin.Close()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		cmd.Process.Kill()
		t.Fatalf("client did not exit after the broker died: %s", out.String())
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("UDP broker-death client: %v\n%s", err, out.String())
	}
	if records := echo.records(); len(records) != 0 {
		t.Fatalf("echo received %d datagrams despite the dead broker", len(records))
	}
}

func TestUDPProxyControlDrop(t *testing.T) {
	// Stage 15.4: the mock completes UDP ASSOCIATE, allocates the relay and
	// abruptly closes the TCP control connection (RST, as on a proxy crash)
	// as soon as the association's first datagram has been relayed. The
	// client pins the implemented Stage 6.8 policy: the association ends for
	// good — the receive poll ends at ECONNRESET (the Stage 5.3 IPC EOF
	// mapping), a repeated receive stays there and the next send fails with
	// EPIPE or ECONNRESET instead of re-associating — while the echo only
	// ever received the datagram that triggered the drop and the broker
	// logged the control loss (the launcher runs without --quiet).
	udpEcho := localUDPEcho(t)
	p := mockProxyMode(t, "socks5", "", "", "", false, mockFailDrop)
	path := filepath.Join(t.TempDir(), "pxy.yaml")
	if err := os.WriteFile(path, []byte(proxyUDPConf(p)), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, launcher, "--file", path,
		client, "udp-drop", "127.0.0.1", udpEcho.port)
	cmd.Env = cleanEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("UDP control-drop client: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "udp association closed") {
		t.Fatalf("broker did not log the lost control connection: %s", out)
	}
	// The datagram that triggered the drop reached the echo through the
	// relay; nothing followed it.
	records := waitUDPRecords(t, udpEcho, 1)
	if len(records) != 1 || string(records[0].payload) != "dropped" {
		t.Fatalf("echo recorded %d datagrams, want exactly one \"dropped\"", len(records))
	}
	datagrams := p.waitRelayDatagrams(t, 1)
	outbound, _ := relayedToward(datagrams, net.JoinHostPort("127.0.0.1", udpEcho.port))
	if len(outbound) != 1 || string(outbound[0].payload) != "dropped" {
		t.Fatalf("relay recorded %d datagrams toward the echo, want exactly one \"dropped\"", len(outbound))
	}
	// The dropped control connection tore the mock's relay down with it.
	p.waitRelays(t, 0)
}

func TestUDPProxyControlDropRecovery(t *testing.T) {
	// Stage 16.5: the control-connection drop of Stage 15.4 with observation
	// of the released old association's resources and of the accepted Stage
	// 6.8 recovery policy. The client's first association dies with its
	// control connection (the udp-drop pins), but the client and its broker
	// stay alive: the test then observes mid-flight that the mock's relay of
	// the dead association is gone (no socket, no goroutine) and its relay
	// datagram store is frozen, and only then releases the client. Recovery
	// follows Stage 6.8's only path — a fresh socket() sends a new
	// ConnectUDP request and the alive broker sets up a new association, so
	// the mock sees a second UDP ASSOCIATE and the fresh datagram round-trips
	// through a new relay (the old relay's goroutine had already exited, so
	// any later record belongs to the new association's relay). The client
	// holds the new association open until the test has pinned that exactly
	// one relay — the new one — is open, then exits and releases everything.
	udpEcho := localUDPEcho(t)
	p := mockProxyMode(t, "socks5", "", "", "", false, mockFailDrop)
	path := filepath.Join(t.TempDir(), "pxy.yaml")
	if err := os.WriteFile(path, []byte(proxyUDPConf(p)), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, launcher, "--file", path,
		client, "udp-recover", "127.0.0.1", udpEcho.port)
	cmd.Env = cleanEnv()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = cmd.Stdout
	var out bytes.Buffer
	dropped := make(chan struct{})
	recovered := make(chan struct{})
	var droppedOnce, recoveredOnce sync.Once
	done := make(chan struct{})
	go func() {
		defer close(done)
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			out.WriteString(scanner.Text())
			out.WriteString("\n")
			switch scanner.Text() {
			case "dropped":
				droppedOnce.Do(func() { close(dropped) })
			case "recovered":
				recoveredOnce.Do(func() { close(recovered) })
			}
		}
	}()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-dropped:
	case <-time.After(10 * time.Second):
		cmd.Process.Kill()
		t.Fatalf("client never observed the control drop: %s", out.String())
	}
	// The drop alone — the client and its broker are still running — released
	// the dead association's relay at the mock: no relay socket and no relay
	// goroutine is left.
	p.waitRelays(t, 0)
	// With the relay goroutine exited, its datagram records are final: the
	// dead association relayed exactly one datagram toward the echo, and the
	// store freezes — nothing flows for the dead association while nothing
	// new is sent.
	datagrams := p.waitRelayDatagrams(t, 1)
	outbound, _ := relayedToward(datagrams, net.JoinHostPort("127.0.0.1", udpEcho.port))
	if len(outbound) != 1 || string(outbound[0].payload) != "dropped" {
		t.Fatalf("dead association's relay recorded %d datagrams toward the echo, want exactly one \"dropped\"", len(outbound))
	}
	frozen := len(p.relayDatagrams())
	records := waitUDPRecords(t, udpEcho, 1)
	if len(records) != 1 || string(records[0].payload) != "dropped" {
		t.Fatalf("echo recorded %d datagrams after the drop, want exactly one \"dropped\"", len(records))
	}
	time.Sleep(250 * time.Millisecond)
	if now := len(p.relayDatagrams()); now != frozen {
		t.Fatalf("relay datagram store grew from %d to %d after the control drop", frozen, now)
	}
	if now := udpEcho.records(); len(now) != 1 {
		t.Fatalf("echo recorded %d datagrams after the freeze window, want still 1", len(now))
	}
	// Release the client into Stage 6.8's recovery: a fresh socket() makes
	// the alive broker set up a new association and round-trip a datagram.
	if _, err := stdin.Write([]byte{'x'}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-recovered:
	case <-time.After(10 * time.Second):
		cmd.Process.Kill()
		t.Fatalf("client never recovered with a fresh socket: %s", out.String())
	}
	// While the client holds the new association open, exactly one relay —
	// the new association's — is open at the mock; the old one never came
	// back and no third association exists.
	p.waitRelays(t, 1)
	// The second release byte ends the client through the normal close path.
	if _, err := stdin.Write([]byte{'y'}); err != nil {
		t.Fatal(err)
	}
	stdin.Close()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		cmd.Process.Kill()
		t.Fatalf("client did not exit after recovery: %s", out.String())
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("UDP control-drop recovery client: %v\n%s", err, out.String())
	}
	// Resource boundedness after recovery and exit: every relay is gone.
	p.waitRelays(t, 0)
	// Exactly two associations were made, both plain UDP ASSOCIATE requests
	// with a nonzero advertised client endpoint: the dropped one and the
	// fresh socket's. The dropped association was not revived in place.
	requests := p.waitSocks5Requests(t, 2)
	if len(requests) != 2 {
		t.Fatalf("mock observed %d SOCKS5 requests, want exactly 2 associations", len(requests))
	}
	for _, req := range requests {
		if req.cmd != 3 || req.method != 0 || req.offered {
			t.Fatalf("unexpected UDP ASSOCIATE observation: %+v", req)
		}
		if _, port, err := net.SplitHostPort(req.dest); err != nil || port == "0" {
			t.Fatalf("UDP ASSOCIATE request recorded destination %q, want a nonzero advertised client port", req.dest)
		}
	}
	// The echo received exactly the two datagrams, in phase order: the one
	// that triggered the drop and the fresh association's.
	records = waitUDPRecords(t, udpEcho, 2)
	if len(records) != 2 || string(records[0].payload) != "dropped" ||
		string(records[1].payload) != "recovered" {
		t.Fatalf("echo recorded %v, want [dropped recovered]", records)
	}
	outbound, _ = relayedToward(p.relayDatagrams(), net.JoinHostPort("127.0.0.1", udpEcho.port))
	if got := sortedPayloads(outbound); !slices.Equal(got, []string{"dropped", "recovered"}) {
		t.Fatalf("relays delivered %q toward the echo, want [dropped recovered]", got)
	}
	// The broker logged the lost control connection of the first association
	// exactly once (the launcher runs without --quiet); the fresh
	// association's normal close stays silent.
	if n := strings.Count(out.String(), "udp association closed"); n != 1 {
		t.Fatalf("broker logged %d association-closed warnings, want exactly 1: %s",
			n, out.String())
	}
}

func TestUDPProxyRelayConcurrentAssociations(t *testing.T) {
	// Stage 15.2: concurrent UDP ASSOCIATE clients each get their own relay on
	// one mock. All four relay sockets (two held-open sending sockets per
	// udp-send client) are open while both clients block; releasing the first
	// client closes exactly its two relays on control EOF while the second
	// client's relays stay open, and the second client still shuts down
	// cleanly afterwards.
	aPrimary, aAlt := localUDPEcho(t), localUDPEcho(t)
	bPrimary, bAlt := localUDPEcho(t), localUDPEcho(t)
	p := mockProxy(t, "socks5", "", "", "", false)
	aCmd, aRelease, aOut := startUDPSend(t, proxyUDPConf(p), "127.0.0.1", aPrimary.port,
		"127.0.0.1:"+aAlt.port)
	bCmd, bRelease, bOut := startUDPSend(t, proxyUDPConf(p), "127.0.0.1", bPrimary.port,
		"127.0.0.1:"+bAlt.port)
	waitUDPPayloads(t, aPrimary, udpSendPrimaryPayloads)
	waitUDPPayloads(t, aAlt, []string{"explicit-override"})
	waitUDPPayloads(t, bPrimary, udpSendPrimaryPayloads)
	waitUDPPayloads(t, bAlt, []string{"explicit-override"})
	p.waitRelays(t, 4)
	aRelease()
	if err := aCmd.Wait(); err != nil {
		t.Fatalf("first UDP send client: %v\n%s", err, aOut.String())
	}
	// Only the first client's two relays are gone; the second client's
	// associations keep their relays.
	p.waitRelays(t, 2)
	bRelease()
	if err := bCmd.Wait(); err != nil {
		t.Fatalf("second UDP send client: %v\n%s", err, bOut.String())
	}
	p.waitRelays(t, 0)
	// Stage 15.3: both clients' associations and datagrams are recorded on
	// one mock and correctly attributed. Each client's two sending sockets
	// make one UDP ASSOCIATE request each, all with command 3, the
	// no-authentication method and a nonzero advertised client endpoint; the
	// short-lived disconnected socket never relays a datagram and never
	// associates. Every payload relayed toward each echo is present, and the
	// relay ports that delivered to an echo are exactly the source ports
	// that echo observed, so no record is attributed to the wrong
	// association. Order between the concurrent connections is not
	// deterministic, so payloads are compared as sets.
	requests := p.waitSocks5Requests(t, 4)
	if len(requests) != 4 {
		t.Fatalf("mock observed %d SOCKS5 requests, want 4 associations", len(requests))
	}
	for _, req := range requests {
		if req.cmd != 3 || req.method != 0 || req.offered {
			t.Fatalf("unexpected UDP ASSOCIATE observation: %+v", req)
		}
		if _, port, err := net.SplitHostPort(req.dest); err != nil || port == "0" {
			t.Fatalf("UDP ASSOCIATE request recorded destination %q, want a nonzero advertised client port", req.dest)
		}
	}
	// Two clients × (nine primary + one alternate) datagrams, forwarded and
	// echoed back again.
	datagrams := p.waitRelayDatagrams(t, 40)
	primary := slices.Clone(udpSendPrimaryPayloads)
	slices.Sort(primary)
	for _, s := range []*udpEchoServer{aPrimary, bPrimary} {
		outbound, _ := relayedToward(datagrams, net.JoinHostPort("127.0.0.1", s.port))
		if got := sortedPayloads(outbound); !slices.Equal(got, primary) {
			t.Fatalf("relay delivered %q toward %s, want %q", got, s.port, primary)
		}
	}
	for _, s := range []*udpEchoServer{aAlt, bAlt} {
		outbound, _ := relayedToward(datagrams, net.JoinHostPort("127.0.0.1", s.port))
		if got := sortedPayloads(outbound); !slices.Equal(got, []string{"explicit-override"}) {
			t.Fatalf("relay delivered %q toward %s, want [explicit-override]", got, s.port)
		}
	}
	for _, s := range []*udpEchoServer{aPrimary, aAlt, bPrimary, bAlt} {
		seen := make(map[int]bool)
		for _, rec := range s.records() {
			if rec.from != nil && rec.from.Port != 0 {
				seen[rec.from.Port] = true
			}
		}
		outbound, _ := relayedToward(datagrams, net.JoinHostPort("127.0.0.1", s.port))
		delivered := make(map[int]bool, len(outbound))
		for _, rec := range outbound {
			delivered[rec.relay] = true
		}
		if !maps.Equal(seen, delivered) {
			t.Fatalf("echo %s saw relay source ports %v, mock recorded delivery from %v",
				s.port, seen, delivered)
		}
	}
}

func TestUDPSendAndSendto(t *testing.T) {
	primary := localUDPEcho(t)
	alt := localUDPEcho(t)
	conf := "localnet: [{network: 127.0.0.1/32}]\n" +
		"proxies:\n  - {type: socks5, host: 127.0.0.1, port: 1}\n"
	path := filepath.Join(t.TempDir(), "pxy.yaml")
	if err := os.WriteFile(path, []byte(conf), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, launcher, "--quiet", "--file", path,
		client, "udp-send", "127.0.0.1", primary.port)
	cmd.Env = append(cleanEnv(), "PXY_TEST_UDP_ALT=127.0.0.1:"+alt.port)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	released := false
	release := func() {
		if !released {
			released = true
			stdin.Close()
		}
	}
	defer release()
	waitUDPPayloads(t, primary, []string{
		"unconn-sendto",
		"unconn-flags",
		"",
		"connected-send",
		"connected-flags",
		"null-peer",
		"zero-len-addr",
		"after-override",
		"still-primary",
	})
	waitUDPPayloads(t, alt, []string{"explicit-override"})
	release()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("UDP send client: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "OK") {
		t.Fatalf("UDP send client did not complete: %s", out.String())
	}
}

func TestUDPRecvAndRecvfrom(t *testing.T) {
	echo := localUDPEcho(t)
	conf := "localnet: [{network: 127.0.0.1/32}]\n" +
		"proxies:\n  - {type: socks5, host: 127.0.0.1, port: 1}\n"
	path := filepath.Join(t.TempDir(), "pxy.yaml")
	if err := os.WriteFile(path, []byte(conf), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, launcher, "--quiet", "--file", path,
		client, "udp-recv", "127.0.0.1", echo.port)
	cmd.Env = cleanEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("UDP recv client: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "OK") {
		t.Fatalf("UDP recv client did not complete: %s", out)
	}
	// The datagram path is proven on the echo side too: the recording echo
	// retained every payload the client sent, in send order (the client
	// blocks on each echo reply before the next send), each from a loopback
	// relay port.
	want := udpRecvPayloads
	records := waitUDPRecords(t, echo, len(want))
	if len(records) != len(want) {
		t.Fatalf("echo server recorded %d datagrams, want %d", len(records), len(want))
	}
	for i, rec := range records {
		if string(rec.payload) != want[i] {
			t.Fatalf("echo received datagram %d = %q, want %q", i, rec.payload, want[i])
		}
		if rec.from == nil || !rec.from.IP.IsLoopback() || rec.from.Port == 0 {
			t.Fatalf("echo received datagram %d from unexpected source %v", i, rec.from)
		}
	}
}

func TestUDPSendmsgAndRecvmsg(t *testing.T) {
	echo := localUDPEcho(t)
	alt := localUDPEcho(t)
	conf := "localnet: [{network: 127.0.0.1/32}]\n" +
		"proxies:\n  - {type: socks5, host: 127.0.0.1, port: 1}\n"
	path := filepath.Join(t.TempDir(), "pxy.yaml")
	if err := os.WriteFile(path, []byte(conf), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, launcher, "--quiet", "--file", path,
		client, "udp-msg", "127.0.0.1", echo.port)
	cmd.Env = append(cleanEnv(), "PXY_TEST_UDP_ALT=127.0.0.1:"+alt.port)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("UDP sendmsg/recvmsg client: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "OK") {
		t.Fatalf("UDP sendmsg/recvmsg client did not complete: %s", out)
	}
	waitUDPPayloads(t, alt, []string{"sendmsg-override"})
}

func TestUDPProxyRelaySendmsgRecvmsg(t *testing.T) {
	// Stage 15.7: the udp-msg mode drives covered sendmsg/recvmsg across the
	// full UDP ASSOCIATE relay: multi-iovec gather with empty elements into
	// one datagram, scatter receives reporting the relay-mapped source and
	// its namelen, short-buffer and MSG_TRUNC receives, MSG_DONTWAIT EAGAIN
	// on the drained socket, MSG_PEEK leaving the frame queued, empty
	// datagrams from all-empty and zero iovecs, and a connected socket whose
	// msg_name override reaches the alternate echo while the committed peer
	// stays the primary. The mock observes one association per socket and
	// every relayed datagram, and the echo records the payloads in send
	// order.
	echo := localUDPEcho(t)
	alt := localUDPEcho(t)
	p := mockProxy(t, "socks5", "", "", "", false)
	if out, err := invoke(t, proxyUDPConf(p), "udp-msg", "127.0.0.1", echo.port,
		"PXY_TEST_UDP_ALT=127.0.0.1:"+alt.port); err != nil {
		t.Fatalf("UDP sendmsg/recvmsg relay client: %v\n%s", err, out)
	}
	want := []string{
		"gather-msg", "abcdefghij", "abcdefghij", "", "", "peek-msg",
		"noname", "shortname", "conn-default", "still-primary",
	}
	records := waitUDPRecords(t, echo, len(want))
	if len(records) != len(want) {
		t.Fatalf("echo server recorded %d datagrams, want %d", len(records), len(want))
	}
	for i, rec := range records {
		if string(rec.payload) != want[i] {
			t.Fatalf("echo received datagram %d = %q, want %q", i, rec.payload, want[i])
		}
		if rec.from == nil || !rec.from.IP.IsLoopback() || rec.from.Port == 0 {
			t.Fatalf("echo received datagram %d from unexpected source %v", i, rec.from)
		}
	}
	waitUDPPayloads(t, alt, []string{"sendmsg-override"})
	// One association per covered socket: the mock observed both UDP
	// ASSOCIATE requests and every relayed datagram. The client blocks on
	// every echo reply before its next send and finishes the unconnected
	// socket before connecting the second one, so the relayed payloads keep
	// the send order toward each destination.
	requests := p.waitSocks5Requests(t, 2)
	if len(requests) != 2 {
		t.Fatalf("mock observed %d SOCKS5 requests, want 2 associations", len(requests))
	}
	for _, req := range requests {
		if req.cmd != 3 || req.method != 0 || req.offered {
			t.Fatalf("unexpected UDP ASSOCIATE observation: %+v", req)
		}
		if _, port, err := net.SplitHostPort(req.dest); err != nil || port == "0" {
			t.Fatalf("UDP ASSOCIATE request recorded destination %q, want a nonzero advertised client port", req.dest)
		}
	}
	datagrams := p.waitRelayDatagrams(t, 2*(len(want)+1))
	echoOut, echoIn := relayedToward(datagrams, net.JoinHostPort("127.0.0.1", echo.port))
	altOut, altIn := relayedToward(datagrams, net.JoinHostPort("127.0.0.1", alt.port))
	if len(echoOut) != len(want) || len(echoIn) != len(want) {
		t.Fatalf("relay recorded %d outbound and %d inbound datagrams toward the echo, want %d each",
			len(echoOut), len(echoIn), len(want))
	}
	if len(altOut) != 1 || len(altIn) != 1 {
		t.Fatalf("relay recorded %d outbound and %d inbound datagrams toward the alternate echo, want 1 each",
			len(altOut), len(altIn))
	}
	for i, rec := range echoOut {
		if string(rec.payload) != want[i] {
			t.Fatalf("relay forwarded datagram %d = %q, want %q", i, rec.payload, want[i])
		}
	}
	for i, rec := range echoIn {
		if string(rec.payload) != want[i] {
			t.Fatalf("relay returned reply %d = %q, want %q", i, rec.payload, want[i])
		}
	}
	if string(altOut[0].payload) != "sendmsg-override" || string(altIn[0].payload) != "sendmsg-override" {
		t.Fatalf("relay exchanged %q/%q with the alternate echo, want sendmsg-override",
			altOut[0].payload, altIn[0].payload)
	}
	p.waitRelays(t, 0)
}

func TestUDPProxyRelayPoll(t *testing.T) {
	// Stage 16.7: the Stage 13.2 readiness contract over the full UDP
	// ASSOCIATE relay. poll and select are not intercepted, so readiness on
	// the covered socket is the kernel readiness of the Unix endpoint; what
	// the relay adds is the reply path: the bounded 150 ms wait on the empty
	// associated socket still really waits and times out silent, POLLOUT is
	// ready before any datagram, the echo reply that crossed the SOCKS5 UDP
	// relay wakes a blocking poll and then a blocking select for the
	// receive, and a mixed fd set reports the pipe beside the drained
	// socket. The mock observes one association and both exchanges in send
	// order.
	echo := localUDPEcho(t)
	p := mockProxy(t, "socks5", "", "", "", false)
	if out, err := invoke(t, proxyUDPConf(p), "udp-poll", "127.0.0.1", echo.port); err != nil {
		t.Fatalf("UDP poll relay client: %v\n%s", err, out)
	}
	waitUDPPayloads(t, echo, []string{"poll-echo", "poll-select"})
	datagrams := p.waitRelayDatagrams(t, 4)
	relayedRound(t, datagrams, net.JoinHostPort("127.0.0.1", echo.port),
		[]string{"poll-echo", "poll-select"})
	waitUDPAssociation(t, p)
	p.waitRelays(t, 0)
}

func TestUDPProxyRelayEpoll(t *testing.T) {
	// Stage 16.7: the Stage 13.3/13.4 epoll contract over the relay path.
	// epoll is not intercepted either, so a registration made right after
	// socket() sees the relay-backed endpoint's readiness: EPOLLOUT only
	// while empty, the bounded EPOLLIN wait times out silent, and every
	// wakeup — level-triggered, on a dup'd fd registered separately, and
	// edge-triggered with its re-arm and drain-until-EAGAIN loop — is caused
	// by a reply that crossed the SOCKS5 UDP relay. The mock observes one
	// association; the outbound datagrams keep the send order, while the
	// three back-to-back drain replies are compared as a set because their
	// arrival order through the relay is not contracted.
	echo := localUDPEcho(t)
	p := mockProxy(t, "socks5", "", "", "", false)
	if out, err := invoke(t, proxyUDPConf(p), "udp-epoll", "127.0.0.1", echo.port); err != nil {
		t.Fatalf("UDP epoll relay client: %v\n%s", err, out)
	}
	want := []string{
		"epoll-echo", "epoll-dup", "epoll-et", "epoll-et2",
		"et-drain-1", "et-drain-2", "et-drain-3",
	}
	waitUDPPayloads(t, echo, want)
	datagrams := p.waitRelayDatagrams(t, 2*len(want))
	out, in := relayedToward(datagrams, net.JoinHostPort("127.0.0.1", echo.port))
	if len(out) != len(want) || len(in) != len(want) {
		t.Fatalf("relay recorded %d outbound and %d inbound datagrams toward the echo, want %d each",
			len(out), len(in), len(want))
	}
	for i, rec := range out {
		if string(rec.payload) != want[i] {
			t.Fatalf("relay forwarded datagram %d = %q, want %q", i, rec.payload, want[i])
		}
	}
	wantSorted := slices.Clone(want)
	slices.Sort(wantSorted)
	if got := sortedPayloads(in); !slices.Equal(got, wantSorted) {
		t.Fatalf("relay returned replies %v, want %v as a set", got, wantSorted)
	}
	waitUDPAssociation(t, p)
	p.waitRelays(t, 0)
}

func TestUDPProxyRelayNonblock(t *testing.T) {
	// Stage 16.7: the Stage 13.1 nonblocking contract over the relay path.
	// Before any datagram the associated socket reports EAGAIN immediately
	// — per-call MSG_DONTWAIT and the fcntl-raised O_NONBLOCK alike, without
	// waiting for a reply that can only arrive through the SOCKS5 UDP relay
	// — and each nonblocking exchange completes exactly when the relayed
	// reply lands on the endpoint. Clearing O_NONBLOCK restores blocking
	// receives through the relay. The mock observes one association and both
	// exchanges in send order.
	echo := localUDPEcho(t)
	p := mockProxy(t, "socks5", "", "", "", false)
	if out, err := invoke(t, proxyUDPConf(p), "udp-nonblock", "127.0.0.1", echo.port); err != nil {
		t.Fatalf("UDP nonblock relay client: %v\n%s", err, out)
	}
	waitUDPPayloads(t, echo, []string{"nb-fsetfl", "nb-restored"})
	datagrams := p.waitRelayDatagrams(t, 4)
	relayedRound(t, datagrams, net.JoinHostPort("127.0.0.1", echo.port),
		[]string{"nb-fsetfl", "nb-restored"})
	waitUDPAssociation(t, p)
	p.waitRelays(t, 0)
}

func TestUDPProxyRelayTrunc(t *testing.T) {
	// Stage 16.7: the Stage 11.7 MSG_TRUNC semantics over the relay path.
	// The client receives relayed datagrams into short buffers: recvfrom,
	// recv and recvmsg return the full datagram length with only the prefix
	// copied, msg_flags carries MSG_TRUNC with and without the flag in the
	// call, a zero-length buffer still consumes the datagram and a fitting
	// buffer leaves the flag clear. Truncation is purely the shim's
	// presentation to the application: the mock observes every full payload
	// — led by the 14-byte datagram whose 5-byte prefix the client consumed
	// — crossing the relay in both directions in send order, under one
	// association.
	echo := localUDPEcho(t)
	p := mockProxy(t, "socks5", "", "", "", false)
	if out, err := invoke(t, proxyUDPConf(p), "udp-trunc", "127.0.0.1", echo.port); err != nil {
		t.Fatalf("UDP trunc relay client: %v\n%s", err, out)
	}
	want := []string{
		"trunc-recvfrom", "trunc-recv", "zero-buffer", "fits-buffer", "",
		"0123456789", "0123456789", "fits-buffer", "fits-buffer",
		"0123456789", "", "send-trunc",
	}
	waitUDPPayloads(t, echo, want)
	datagrams := p.waitRelayDatagrams(t, 2*len(want))
	relayedRound(t, datagrams, net.JoinHostPort("127.0.0.1", echo.port), want)
	// The datagram the client received as a 5-byte prefix with MSG_TRUNC
	// traveled complete in both relay directions.
	out, in := relayedToward(datagrams, net.JoinHostPort("127.0.0.1", echo.port))
	if len(out[0].payload) != 14 || len(in[0].payload) != 14 {
		t.Fatalf("relay exchanged payloads of %d/%d bytes for the truncated receive, want the full 14",
			len(out[0].payload), len(in[0].payload))
	}
	waitUDPAssociation(t, p)
	p.waitRelays(t, 0)
}

func TestUDPProxyRelayLimit(t *testing.T) {
	// Stage 16.7: the Stage 13.5/13.6 API-matrix limitations pinned on a
	// live relayed association. The udp-limit mode exercises the rejected
	// calls on the associated socket — sendmmsg/recvmmsg with ENOSYS,
	// shutdown with EOPNOTSUPP for every how value, and splice plus
	// sendfile/sendfile64 with ENOSYS whichever descriptor argument is
	// covered — and proves between the rejected groups and at the end that
	// the association still exchanges datagrams: no rejection reached the
	// broker, delivered an EOF or injected a raw byte. The mock observes one
	// association and the four echo rounds crossing the relay in order.
	echo := localUDPEcho(t)
	p := mockProxy(t, "socks5", "", "", "", false)
	if out, err := invoke(t, proxyUDPConf(p), "udp-limit", "127.0.0.1", echo.port); err != nil {
		t.Fatalf("UDP limitation relay client: %v\n%s", err, out)
	}
	want := []string{"limit-before", "limit-mmsg", "limit-shutdown", "limit-after"}
	waitUDPPayloads(t, echo, want)
	datagrams := p.waitRelayDatagrams(t, 2*len(want))
	relayedRound(t, datagrams, net.JoinHostPort("127.0.0.1", echo.port), want)
	waitUDPAssociation(t, p)
	p.waitRelays(t, 0)
}

func TestUDPReadWriteReadvWritev(t *testing.T) {
	echo := localUDPEcho(t)
	conf := "localnet: [{network: 127.0.0.1/32}]\n" +
		"proxies:\n  - {type: socks5, host: 127.0.0.1, port: 1}\n"
	path := filepath.Join(t.TempDir(), "pxy.yaml")
	if err := os.WriteFile(path, []byte(conf), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, launcher, "--quiet", "--file", path,
		client, "udp-rw", "127.0.0.1", echo.port)
	cmd.Env = cleanEnv()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	released := false
	release := func() {
		if !released {
			released = true
			stdin.Close()
		}
	}
	defer release()
	release()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("UDP read/write client: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "OK") {
		t.Fatalf("UDP read/write client did not complete: %s", out.String())
	}
}

func TestUDPFilesAndRPC(t *testing.T) {
	conf := "localnet: [{network: 127.0.0.1/32}]\n" +
		"proxies:\n  - {type: socks5, host: 127.0.0.1, port: 1}\n"
	path := filepath.Join(t.TempDir(), "pxy.yaml")
	if err := os.WriteFile(path, []byte(conf), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, launcher, "--quiet", "--file", path,
		client, "udp-files-rpc", "127.0.0.1", "1")
	cmd.Env = cleanEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("UDP files/RPC client: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "OK") {
		t.Fatalf("UDP files/RPC client did not complete: %s", out)
	}
}

// directUDPConf routes the loopback echo servers through the broker's direct
// UDP route; the proxy entry is never contacted.
func directUDPConf() string {
	return "localnet: [{network: 127.0.0.1/32}]\n" +
		"proxies:\n  - {type: socks5, host: 127.0.0.1, port: 1}\n"
}

func TestUDPPeek(t *testing.T) {
	echo := localUDPEcho(t)
	alt := localUDPEcho(t)
	if out, err := invoke(t, directUDPConf(), "udp-peek", "127.0.0.1", echo.port,
		"PXY_TEST_UDP_ALT=127.0.0.1:"+alt.port); err != nil {
		t.Fatalf("UDP MSG_PEEK client: %v\n%s", err, out)
	}
	waitUDPPayloads(t, echo, []string{
		"peek-first", "peek-second", "0123456789", "klmnopqrst", "",
		"after-empty", "peek-late", "from-peer",
	})
	// The datagram sent to the other server reached it, although its reply
	// was filtered on the connected socket and never delivered to the client.
	waitUDPPayloads(t, alt, []string{"from-alt"})
}

func TestUDPTrunc(t *testing.T) {
	echo := localUDPEcho(t)
	if out, err := invoke(t, directUDPConf(), "udp-trunc", "127.0.0.1", echo.port); err != nil {
		t.Fatalf("UDP MSG_TRUNC client: %v\n%s", err, out)
	}
	waitUDPPayloads(t, echo, []string{
		"trunc-recvfrom", "trunc-recv", "zero-buffer", "fits-buffer", "",
		"0123456789", "send-trunc",
	})
}

func TestUDPDontWait(t *testing.T) {
	echo := localUDPEcho(t)
	if out, err := invoke(t, directUDPConf(), "udp-dontwait", "127.0.0.1", echo.port); err != nil {
		t.Fatalf("UDP MSG_DONTWAIT client: %v\n%s", err, out)
	}
	waitUDPPayloads(t, echo, []string{
		"delayed", "queued", "nonblock", "readv-nonblock", "toggle",
		"send-blocking", "send-nonblock",
	})
}

func TestUDPNonblock(t *testing.T) {
	echo := localUDPEcho(t)
	if out, err := invoke(t, directUDPConf(), "udp-nonblock", "127.0.0.1", echo.port); err != nil {
		t.Fatalf("UDP nonblock client: %v\n%s", err, out)
	}
	waitUDPPayloads(t, echo, []string{"nb-fsetfl", "nb-restored"})
}

func TestUDPPoll(t *testing.T) {
	// Stage 13.2 through the real broker: poll and select are not
	// intercepted, so readiness on the covered socket is the kernel
	// readiness of the Unix endpoint: POLLOUT and no POLLIN before the
	// first datagram, a bounded wait times out on the empty socket, the
	// echo reply wakes a blocking poll and select for the receive, and a
	// mixed fd set reports the pipe's events beside the silent socket.
	echo := localUDPEcho(t)
	if out, err := invoke(t, directUDPConf(), "udp-poll", "127.0.0.1", echo.port); err != nil {
		t.Fatalf("UDP poll client: %v\n%s", err, out)
	}
	waitUDPPayloads(t, echo, []string{"poll-echo", "poll-select"})
}

func TestUDPEpoll(t *testing.T) {
	// Stage 13.3 through the real broker: epoll is not intercepted either,
	// and under early activation the fd is the final Unix endpoint from
	// the moment socket() returns, so a registration made right after
	// socket() is never stale and needs no re-add: the empty socket
	// reports EPOLLOUT only, the echo reply wakes a blocking epoll_wait, a
	// dup'd fd registered separately receives the same events, and an
	// EPOLLET registration wakes once per arrival. Stage 13.4 adds the
	// edge semantics: the consumed edge re-arms (the next reply wakes) and
	// the standard drain-until-EAGAIN loop consumes every queued reply,
	// safe because one frame is one SEQPACKET record.
	echo := localUDPEcho(t)
	if out, err := invoke(t, directUDPConf(), "udp-epoll", "127.0.0.1", echo.port); err != nil {
		t.Fatalf("UDP epoll client: %v\n%s", err, out)
	}
	waitUDPPayloads(t, echo, []string{
		"epoll-echo", "epoll-dup", "epoll-et", "epoll-et2",
		"et-drain-1", "et-drain-2", "et-drain-3",
	})
}

func TestUDPMmsg(t *testing.T) {
	// Stage 13.5 through the real broker: sendmmsg and recvmmsg are
	// intercepted on covered sockets and fail explicitly with ENOSYS, so a
	// batch can neither feed raw frames to the broker nor send anything to
	// the destination directly; the association keeps working afterwards
	// (the plain sendto is echoed), while a native AF_UNIX datagram
	// socketpair still batches through libc.
	echo := localUDPEcho(t)
	if out, err := invoke(t, directUDPConf(), "udp-mmsg", "127.0.0.1", echo.port); err != nil {
		t.Fatalf("UDP mmsg client: %v\n%s", err, out)
	}
	waitUDPPayloads(t, echo, []string{"mmsg-echo"})
}

func TestUDPZeroPayload(t *testing.T) {
	echo := localUDPEcho(t)
	if out, err := invoke(t, directUDPConf(), "udp-zero", "127.0.0.1", echo.port); err != nil {
		t.Fatalf("UDP zero-length datagram client: %v\n%s", err, out)
	}
	// The empty payload proves the zero-length datagrams reached the echo
	// server through the broker rather than being dropped by the shim.
	waitUDPPayloads(t, echo, []string{"", "second", "first", "kept", "alive"})
}

func TestUDPShortBuffer(t *testing.T) {
	echo := localUDPEcho(t)
	if out, err := invoke(t, directUDPConf(), "udp-short", "127.0.0.1", echo.port); err != nil {
		t.Fatalf("UDP short buffer client: %v\n%s", err, out)
	}
	waitUDPPayloads(t, echo, []string{
		"short-recvfrom-A", "short-recvfrom-B", "short-recv-A", "short-recv-B",
		"short-recvmsg-A", "short-recvmsg-B", "short-read-A", "short-read-B",
		"short-readv-A", "short-readv-B", "nine-byte", "consumed", "kept",
		"after-big",
	})
}

// staleSocketPath leaves an unused Unix socket file at a fresh path: the
// listener is closed without unlinking, so the path exists while nothing
// listens on it — the Stage 5.3 "dead/removed listener or stale-path refusal"
// case that connect() answers with ECONNREFUSED.
func staleSocketPath(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "stale.sock")
	addr, err := net.ResolveUnixAddr("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	ln.SetUnlinkOnClose(false)
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestUDPSocketActivationRollback(t *testing.T) {
	// Stage 5.3 broker-unavailable matrix through the real shim: a covered
	// UDP socket() never hands out a native fallback when the broker is
	// unreachable. PXY_SOCKET unset and a missing socket path fail with the
	// direct rpc() errnos, and a stale socket file — bound once, its
	// listener closed without unlinking, as after a broker crash — refuses
	// the control connect with ECONNREFUSED. Every variant closes the
	// native fd and installs no shim state (udp-socket-fail re-checks the
	// fd table afterwards).
	stale := staleSocketPath(t)
	for _, tc := range []struct {
		name, socket string
		want         syscall.Errno
	}{
		{"unset", "", syscall.ECONNREFUSED},
		{"missing", filepath.Join(t.TempDir(), "missing.sock"), syscall.ENOENT},
		{"stale", stale, syscall.ECONNREFUSED},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, client, "udp-socket-fail", strconv.Itoa(int(tc.want)), "0")
			env := append(cleanEnv(), "LD_PRELOAD="+shim)
			if tc.socket != "" {
				env = append(env, "PXY_SOCKET="+tc.socket)
			}
			cmd.Env = env
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("rollback failed: %v\n%s", err, out)
			}
		})
	}
}

func TestProxyResolv(t *testing.T) {
	dns := listen(t, func(conn net.Conn) {
		var length [2]byte
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			return
		}
		query := make([]byte, int(binary.BigEndian.Uint16(length[:])))
		if _, err := io.ReadFull(conn, query); err != nil || len(query) < 12 {
			return
		}
		end := 12
		for end < len(query) && query[end] != 0 {
			end += 1 + int(query[end])
		}
		end += 5 // terminating zero, QTYPE, QCLASS
		if end > len(query) {
			return
		}
		answer := append([]byte(nil), query[:end]...)
		answer[2], answer[3] = 0x81, 0x80
		binary.BigEndian.PutUint16(answer[6:8], 1)
		binary.BigEndian.PutUint16(answer[8:10], 0)
		binary.BigEndian.PutUint16(answer[10:12], 0)
		answer = append(answer, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7)
		binary.BigEndian.PutUint16(length[:], uint16(len(answer)))
		conn.Write(append(length[:], answer...))
	})
	p := mockProxy(t, "socks5", dns, "", "", false)
	conf := filepath.Join(t.TempDir(), "pxy.yaml")
	if err := os.WriteFile(conf, []byte("proxies:\n"+proxyLine("socks5", p, "")), 0600); err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"--resolve", "-r"} {
		args := []string{"-q", "-f", conf, flag, "lookup.invalid."}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cmd := exec.CommandContext(ctx, launcher, args...)
		cmd.Env = append(cleanEnv(), "PXY_CONF_FILE="+conf,
			"PXY_QUIET_MODE=1", "PXY_DNS_SERVER="+dns)
		out, err := cmd.CombinedOutput()
		cancel()
		if err != nil || strings.TrimSpace(string(out)) != "192.0.2.7" {
			t.Fatalf("DNS-over-TCP: %v\n%s", err, out)
		}
	}
	if !p.seen(dns) {
		t.Fatal("DNS lookup did not use proxy")
	}
}

func TestExitStatusAndArguments(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "pxy.yaml")
	if err := os.WriteFile(conf, []byte("proxies:\n  - {type: socks5, host: 127.0.0.1, port: 1}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		code int
	}{
		{[]string{"-v"}, 0},
		{[]string{"-h"}, 0},
		{[]string{"-f"}, 1},
		{[]string{"-unknown"}, 1},
		{[]string{"-f", "/nonexistent/pxy.yaml", "true"}, 1},
		{[]string{"-q", "-f", conf, "sh", "-c", "exit 42"}, 42},
		{[]string{"-q", "-f", conf, "sh", "-c",
			`test "$PXY_CONF_FILE" = "$1" && test "$PXY_QUIET_MODE" = 1`, "sh", conf}, 0},
		{[]string{"-q", "-f", conf, "sh", "-c", "kill -TERM $$"}, -1},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cmd := exec.CommandContext(ctx, launcher, tc.args...)
		cmd.Env = cleanEnv()
		out, err := cmd.CombinedOutput()
		cancel()
		code := 0
		if exit, ok := err.(*exec.ExitError); ok {
			code = exit.ExitCode()
			if tc.code == -1 {
				status := exit.Sys().(syscall.WaitStatus)
				if !status.Signaled() || status.Signal() != syscall.SIGTERM {
					t.Fatalf("signal not preserved: %v", status)
				}
			}
		} else if err != nil {
			t.Fatal(err)
		}
		if code != tc.code {
			t.Fatalf("%v: wanted exit %d, got %d: %s", tc.args, tc.code, code, out)
		}
	}
}

func TestStandaloneWriteConfig(t *testing.T) {
	dir := t.TempDir()
	standalone := filepath.Join(dir, "pxy")
	executable, err := os.ReadFile(launcher)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(standalone, executable, 0755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "generated.yaml")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, standalone, "--quiet", "--write-config", path)
	cmd.Dir = dir
	cmd.Env = append(cleanEnv(), "PXY_LIB=/nonexistent/library.so",
		"PXY_CONF_FILE=/nonexistent/config.yaml", "PXY_SOCKS5_PORT=invalid")
	if out, err := cmd.CombinedOutput(); err != nil || len(out) != 0 {
		t.Fatalf("standalone generation: %v\n%s", err, out)
	}
	want, err := os.ReadFile(filepath.Join(root, "pxy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	generated, err := config.Parse(bytes.NewReader(got))
	if err != nil {
		t.Fatal(err)
	}
	example, err := config.Parse(bytes.NewReader(want))
	if err != nil || !reflect.DeepEqual(generated, example) {
		t.Fatal("standalone output differs from standard configuration:", err)
	}
	// A second invocation must not truncate a user's modified configuration.
	sentinel := []byte("# preserve user configuration\n")
	if err := os.WriteFile(path, sentinel, 0600); err != nil {
		t.Fatal(err)
	}
	cmd = exec.CommandContext(ctx, standalone, "-w", path)
	cmd.Env = cleanEnv()
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("existing file was accepted: %s", out)
	}
	got, err = os.ReadFile(path)
	if err != nil || string(got) != string(sentinel) {
		t.Fatal("existing configuration was modified:", err)
	}
}

func TestGeneratedConfigAutomaticallyDiscovered(t *testing.T) {
	for _, name := range []string{"pxy.yaml", "pxy.yml"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			generate := exec.CommandContext(ctx, launcher, "--quiet", "-w", name)
			generate.Dir, generate.Env = dir, cleanEnv()
			if out, err := generate.CombinedOutput(); err != nil {
				t.Fatalf("generate %s: %v\n%s", name, err, out)
			}
			// No --file: the generated standard name must be discovered and
			// exported as an absolute path for the wrapped program.
			cmd := exec.CommandContext(ctx, launcher, "--quiet", "sh", "-c",
				`test "$PXY_CONF_FILE" = "$PWD/$1"`, "sh", name)
			cmd.Dir, cmd.Env = dir, cleanEnv()
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("discover %s: %v\n%s", name, err, out)
			}
		})
	}
}

func TestNoCompatibilityPreflight(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pxy.yaml")
	if err := os.WriteFile(path, []byte("proxies:\n  - {type: socks5, host: 127.0.0.1, port: 1}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// Static Go is allowed to launch again; this does not make its network
	// traffic interceptable. Version output requires no network access.
	cmd := exec.Command(launcher, "-q", "-f", path, launcher, "--version")
	cmd.Env = cleanEnv()
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "Pxy") {
		t.Fatalf("unexpected compatibility rejection: %v\n%s", err, out)
	}
}

func diagnosticLog(t *testing.T, stderr string) string {
	t.Helper()
	for line := range strings.SplitSeq(stderr, "\n") {
		if path, ok := strings.CutPrefix(line, "[pxy] diagnostic log: "); ok {
			if filepath.Dir(path) != "/tmp" || !strings.HasPrefix(filepath.Base(path), "pxy-debug-") {
				t.Fatalf("unexpected log path %q", path)
			}
			t.Cleanup(func() { os.Remove(path) })
			info, err := os.Stat(path)
			if err != nil || info.Mode().Perm()&0077 != 0 {
				t.Fatalf("log must be private: %v %v", info, err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			return string(data)
		}
	}
	t.Fatalf("missing diagnostic path in stderr: %s", stderr)
	return ""
}

func TestDebugTracing(t *testing.T) {
	if _, err := exec.LookPath("strace"); err != nil {
		t.Skip("optional strace dependency not installed")
	}
	for _, flag := range []string{"--debug", "-d"} {
		t.Run(flag, func(t *testing.T) {
			backend := echo(t)
			p := mockProxy(t, "socks5", backend, "secret-user", "secret-password", false)
			path := filepath.Join(t.TempDir(), "pxy.yaml")
			if err := os.WriteFile(path, []byte("dns: {proxy: true}\nproxies:\n"+
				proxyLine("socks5", p, "secret-user secret-password")), 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			// The networking client runs in a descendant, not the initial shell.
			cmd := exec.CommandContext(ctx, launcher, "-q", flag, "-f", path,
				"sh", "-c", `"$1" connect debug.invalid 443 & wait`, "sh", client)
			cmd.Env = cleanEnv()
			var out, stderr strings.Builder
			cmd.Stdout, cmd.Stderr = &out, &stderr
			if err := cmd.Run(); err != nil {
				t.Fatalf("debug launch: %v\n%s\n%s", err, out.String(), stderr.String())
			}
			log := diagnosticLog(t, stderr.String())
			if !strings.Contains(out.String(), "OK") || !p.seen("debug.invalid:443") ||
				!strings.Contains(log, "connect(") || !strings.Contains(log, "broker.sock") ||
				!strings.Contains(log, "recvmsg(") {
				t.Fatalf("missing traced child/shim activity:\n%s\n%s", out.String(), log)
			}
			for _, secret := range []string{"secret-user", "secret-password", `"ping"`, "debug.invalid"} {
				if strings.Contains(log, secret) {
					t.Fatalf("diagnostic log disclosed decoded secret/payload %q:\n%s", secret, log)
				}
			}
		})
	}
	t.Run("static-direct-syscall", func(t *testing.T) {
		backend := echo(t)
		_, port, _ := net.SplitHostPort(backend)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, launcher, "-q", "-d", directClient, backend)
		cmd.Env = append(cleanEnv(), "PXY_SOCKS5_PORT=1", "SECRET_TOKEN=environment-secret")
		var out, stderr strings.Builder
		cmd.Stdout, cmd.Stderr = &out, &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("trace static Go: %v\n%s", err, stderr.String())
		}
		log := diagnosticLog(t, stderr.String())
		if !strings.Contains(out.String(), "OK") || !strings.Contains(log, "connect(") ||
			!strings.Contains(log, "sa_family=AF_INET") || !strings.Contains(log, "htons("+port+")") {
			t.Fatalf("direct syscall not observed:\n%s", log)
		}
		for _, secret := range []string{"diagnostic-secret-payload", "environment-secret", directClient} {
			if strings.Contains(log, secret) {
				t.Fatalf("trace decoded payload/environment/exec path %q", secret)
			}
		}
	})
	t.Run("exit-status", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, launcher, "-q", "-d", "sh", "-c",
			`read value; printf '%s:%s\n' "$$" "$value"; exit 17`)
		cmd.Env = append(cleanEnv(), "PXY_SOCKS5_PORT=1")
		cmd.Stdin = strings.NewReader("stdin-secret\n")
		out, err := cmd.CombinedOutput()
		exit, ok := err.(*exec.ExitError)
		if !ok || exit.ExitCode() != 17 {
			t.Fatalf("target exit status lost: %v\n%s", err, out)
		}
		if !strings.Contains(string(out), strconv.Itoa(cmd.Process.Pid)+":stdin-secret") {
			t.Fatalf("target PID or stdin changed: %s", out)
		}
		if log := diagnosticLog(t, string(out)); strings.Contains(log, "stdin-secret") {
			t.Fatal("stdin payload was logged")
		}
	})
	t.Run("signal-status", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, launcher, "-q", "-d", "sh", "-c", "kill -TERM $$")
		cmd.Env = append(cleanEnv(), "PXY_SOCKS5_PORT=1")
		out, err := cmd.CombinedOutput()
		exit, ok := err.(*exec.ExitError)
		if !ok || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGTERM {
			t.Fatalf("target signal status lost: %v\n%s", err, out)
		}
		diagnosticLog(t, string(out))
	})
}

func TestDebugMissingTracer(t *testing.T) {
	for _, debug := range []bool{false, true} {
		args := []string{"-q"}
		if debug {
			args = append(args, "--debug")
		}
		args = append(args, "/bin/sh", "-c", "exit 0")
		cmd := exec.Command(launcher, args...)
		cmd.Env = append(cleanEnv(), "PATH=", "PXY_SOCKS5_PORT=1")
		out, err := cmd.CombinedOutput()
		if debug {
			if err == nil || !strings.Contains(strings.ToLower(string(out)), "requires strace") {
				t.Fatalf("missing strace was not reported: %v\n%s", err, out)
			}
		} else if err != nil {
			t.Fatalf("normal launch must not require strace: %v\n%s", err, out)
		}
	}
}
