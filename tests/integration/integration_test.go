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
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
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

	// Observation store: every SOCKS5 request the mock parsed and every
	// payload chunk it tunneled from a CONNECT client toward the upstream,
	// appended under mu so tests can take snapshots while connections live.
	requests []socks5Request
	tunneled [][]byte

	// backend is the stand-in for destinations the mock cannot resolve. The
	// TCP path dials it for every `.invalid` CONNECT target. Empty disables
	// the convention.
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

// socks5Request is one parsed SOCKS5 request: the requested command (1
// CONNECT), the negotiated authentication method (0x00 none, 0x02
// username/password) with whether the client then offered username/password
// credentials, where the credentials themselves are never recorded, and the
// requested destination.
type socks5Request struct {
	cmd     byte
	method  byte
	offered bool
	dest    string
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

// targetCount reports how many CONNECT/SOCKS4 requests the mock served.
func (p *proxy) targetCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.targets)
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

// mockProxy starts a mock proxy server of the given kind.
func mockProxy(t *testing.T, kind, backend, user, password string, reject bool) *proxy {
	t.Helper()
	p := &proxy{backend: backend}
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
			if user != "" {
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
				if string(u) != user || string(pw) != password {
					status = 1
				}
				c.Write([]byte{1, status})
				if status != 0 {
					return
				}
			}
			header := make([]byte, 4)
			if _, err := io.ReadFull(r, header); err != nil || header[0] != 5 || header[1] != 1 {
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

func TestUDPSocketWithoutBroker(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, client, "udp-socket", "127.0.0.1", "0")
	cmd.Env = append(cleanEnv(), "LD_PRELOAD="+shim)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "OK") {
		t.Fatalf("UDP socket creation required a broker: %v\n%s", err, out)
	}
}

func localUDPEcho(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 65536)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = conn.WriteToUDP(buf[:n], addr)
		}
	}()
	t.Cleanup(func() { conn.Close(); <-done })
	_, port, _ := net.SplitHostPort(conn.LocalAddr().String())
	return port
}

func TestUDPNativeNon53(t *testing.T) {
	// A non-53 destination stays a native UDP socket before activation and
	// therefore needs neither a broker nor a proxy connection.
	port := localUDPEcho(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, client, "udp-native", "127.0.0.1", port)
	cmd.Env = append(cleanEnv(), "LD_PRELOAD="+shim)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "OK") {
		t.Fatalf("native non-53 UDP failed without a broker: %v\n%s", err, out)
	}
}

func TestUDPDNSOverTCPChains(t *testing.T) {
	// Port 53 on single or chained proxies travels as framed DNS-over-TCP
	// through ordinary CONNECT requests, never a UDP ASSOCIATE relay.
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
	})

	t.Run("single-socks5-default", func(t *testing.T) {
		backend := echo(t)
		p := mockProxy(t, "socks5", backend, "", "", false)
		conf := "dns: {proxy: true}\nproxies:\n" + proxyLine("socks5", p, "")
		if out, err := invoke(t, conf, "udp-dns-tcp-hostname", "dns.invalid", "53"); err != nil {
			t.Fatalf("default DNS-over-TCP SOCKS5 client: %v\n%s", err, out)
		}
		requests := p.waitSocks5Requests(t, 1)
		if len(requests) != 1 || requests[0].cmd != 1 || requests[0].dest != "dns.invalid:53" ||
			requests[0].method != 0 || requests[0].offered {
			t.Fatalf("SOCKS5 requests = %+v, want one plain CONNECT to dns.invalid:53", requests)
		}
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
}

func TestUDPDNSOverTCPSendmsgRecvmsg(t *testing.T) {
	backend := echo(t)
	p := mockProxy(t, "socks5", backend, "", "", false)
	conf := "dns: {proxy: true}\nproxies:\n" + proxyLine("socks5", p, "")
	if out, err := invoke(t, conf, "udp-msg", "dns.invalid", "53"); err != nil {
		t.Fatalf("DNS-over-TCP sendmsg/recvmsg client: %v\n%s", err, out)
	}
	requests := p.waitSocks5Requests(t, 1)
	if len(requests) != 1 || requests[0].cmd != 1 || requests[0].dest != "dns.invalid:53" {
		t.Fatalf("SOCKS5 requests = %+v, want one CONNECT to dns.invalid:53", requests)
	}
}

func TestUDPDNSOverTCPConnectedAndUnconnected(t *testing.T) {
	for _, mode := range []string{"udp-recv", "udp-send"} {
		t.Run(mode, func(t *testing.T) {
			backend := echo(t)
			p := mockProxy(t, "http", backend, "", "", false)
			conf := "dns: {proxy: true}\nproxies:\n" + proxyLine("http", p, "")
			if out, err := invoke(t, conf, mode, "dns.invalid", "53"); err != nil {
				t.Fatalf("DNS-over-TCP %s client: %v\n%s", mode, err, out)
			}
			if !p.seen("dns.invalid:53") {
				t.Fatalf("mock HTTP proxy did not receive CONNECT target dns.invalid:53 for %s", mode)
			}
			if n := p.targetCount(); n != 1 {
				t.Fatalf("mock served %d CONNECT requests, want 1", n)
			}
		})
	}
}

func TestUDPDirectPort53DNAT(t *testing.T) {
	// DNAT plus localnet routes a port-53 destination directly to a local UDP
	// echo. The dead proxy proves the direct route never touches the proxy
	// chain, and reverse DNAT restores the pre-DNAT source address and port.
	port := localUDPEcho(t)
	conf := "dnat: [{from: '203.0.113.7:53', to: '127.0.0.1:" + port + "'}]\n" +
		"localnet: [{network: 127.0.0.0/8}]\n" +
		"proxies:\n  - {type: socks5, host: 127.0.0.1, port: 1}\n"
	if out, err := invoke(t, conf, "udp-dns-tcp-literal", "203.0.113.7", "53"); err != nil {
		t.Fatalf("direct port-53 DNAT client: %v\n%s", err, out)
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
