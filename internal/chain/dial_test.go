package chain

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pxy/internal/config"
)

type tcpTestServer struct {
	listener net.Listener
	count    atomic.Int32
	wg       sync.WaitGroup
}

func startTCPServer(t *testing.T, handle func(net.Conn) error) *tcpTestServer {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &tcpTestServer{listener: ln}
	s.wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.count.Add(1)
			s.wg.Go(func() {
				defer conn.Close()
				_ = handle(conn)
			})
		}
	})
	t.Cleanup(func() {
		ln.Close()
		done := make(chan struct{})
		go func() {
			s.wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Errorf("mock TCP server handler did not exit")
		}
	})
	return s
}

func (s *tcpTestServer) hostPort() (string, int) {
	addr := s.listener.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

// handleEcho implements a TCP echo destination for Dial to connect to.
func handleEcho(conn net.Conn) error {
	_, err := io.Copy(conn, conn)
	return err
}

// handleForwardSocks5 implements a no-auth SOCKS5 proxy that dials the
// requested target and bridges the two streams.
func handleForwardSocks5(conn net.Conn) error {
	hdr, err := read(conn, 2)
	if err != nil {
		return err
	}
	if hdr[0] != 5 {
		return fmt.Errorf("SOCKS5 greeting version %d", hdr[0])
	}
	methods, err := read(conn, int(hdr[1]))
	if err != nil {
		return err
	}
	if !bytes.Contains(methods, []byte{0}) {
		return fmt.Errorf("SOCKS5 greeting did not offer no-auth: %x", methods)
	}
	if err := writeAll(conn, []byte{5, 0}); err != nil {
		return err
	}
	req, err := read(conn, 4)
	if err != nil {
		return err
	}
	if req[0] != 5 || req[1] != 1 || req[2] != 0 {
		return fmt.Errorf("unexpected SOCKS5 request header %x", req)
	}
	host, port, err := readSOCKS5Address(conn, req[3])
	if err != nil {
		return err
	}
	target, err := net.DialTimeout("tcp4", net.JoinHostPort(host, strconv.Itoa(port)), time.Second)
	if err != nil {
		return writeAll(conn, []byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
	}
	defer target.Close()
	if err := writeAll(conn, []byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(target, conn)
		if tc, ok := target.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		close(done)
	}()
	_, _ = io.Copy(conn, target)
	<-done
	return nil
}

// handleBrokenSocks5Handshake rejects the method negotiation.
func handleBrokenSocks5Handshake(conn net.Conn) error {
	hdr, err := read(conn, 2)
	if err != nil {
		return err
	}
	if _, err := read(conn, int(hdr[1])); err != nil {
		return err
	}
	return writeAll(conn, []byte{5, 0xff})
}

// handleBrokenSocks5Auth selects username/password authentication and rejects it.
func handleBrokenSocks5Auth(conn net.Conn) error {
	hdr, err := read(conn, 2)
	if err != nil {
		return err
	}
	if _, err := read(conn, int(hdr[1])); err != nil {
		return err
	}
	if err := writeAll(conn, []byte{5, 2}); err != nil {
		return err
	}
	ver, err := read(conn, 1)
	if err != nil {
		return err
	}
	if ver[0] != 1 {
		return fmt.Errorf("SOCKS5 auth version %d", ver[0])
	}
	ulen, err := read(conn, 1)
	if err != nil {
		return err
	}
	if _, err := read(conn, int(ulen[0])); err != nil {
		return err
	}
	plen, err := read(conn, 1)
	if err != nil {
		return err
	}
	if _, err := read(conn, int(plen[0])); err != nil {
		return err
	}
	return writeAll(conn, []byte{1, 1})
}

func assertConnEcho(t *testing.T, conn net.Conn) {
	t.Helper()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	const payload = "pxy-dial"
	if err := writeAll(conn, []byte(payload)); err != nil {
		t.Fatal(err)
	}
	got, err := read(conn, len(payload))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != payload {
		t.Fatalf("echo got %q, want %q", got, payload)
	}
}

func dialTestConfig(proxies ...config.Proxy) config.Config {
	c := config.Defaults()
	c.Mode = "dynamic"
	c.ChainLen = 1
	c.ConnectTimeout = time.Second
	c.ReadTimeout = time.Second
	c.Proxies = proxies
	return c
}

func brokenSOCKS5Cases() []struct {
	name    string
	handler func(net.Conn) error
	proxy   config.Proxy
} {
	return []struct {
		name    string
		handler func(net.Conn) error
		proxy   config.Proxy
	}{
		{
			name:    "handshake-failure",
			handler: handleBrokenSocks5Handshake,
			proxy:   config.Proxy{Type: "socks5"},
		},
		{
			name:    "auth-failure",
			handler: handleBrokenSocks5Auth,
			proxy:   config.Proxy{Type: "socks5", User: "alice", Password: "wrong"},
		},
	}
}

// TestDialDynamicSkipsBrokenCurrentProxy ensures a failed handshake/auth of the
// current proxy removes that proxy rather than the working next proxy.
func TestDialDynamicSkipsBrokenCurrentProxy(t *testing.T) {
	for _, tc := range brokenSOCKS5Cases() {
		t.Run(tc.name, func(t *testing.T) {
			brokenSrv := startTCPServer(t, tc.handler)
			workingSrv := startTCPServer(t, handleForwardSocks5)
			targetSrv := startTCPServer(t, handleEcho)

			broken := tc.proxy
			broken.Host, broken.Port = brokenSrv.hostPort()
			workingHost, workingPort := workingSrv.hostPort()
			working := config.Proxy{Type: "socks5", Host: workingHost, Port: workingPort}
			targetHost, targetPort := targetSrv.hostPort()

			c := dialTestConfig(broken, working)
			conn, err := Dial(context.Background(), c, targetHost, targetPort)
			if err != nil {
				t.Fatalf("Dial through dynamic chain: %v", err)
			}
			defer conn.Close()
			assertConnEcho(t, conn)

			if got := brokenSrv.count.Load(); got == 0 {
				t.Fatal("broken proxy was never tried")
			}
			if got := workingSrv.count.Load(); got != 1 {
				t.Fatalf("working proxy connections = %d, want 1", got)
			}
		})
	}
}

// cancelOnErrContext cancels its embedded context when Err is first observed
// but still reports nil. It models cancellation happening right at the
// post-handshake cancellation check, after the check has seen a live context.
type cancelOnErrContext struct {
	context.Context
	cancel        context.CancelFunc
	closeObserved <-chan struct{}
	triggered     atomic.Bool
}

func (c *cancelOnErrContext) Err() error {
	if c.triggered.CompareAndSwap(false, true) {
		c.cancel()
		// Wait for the AfterFunc close to propagate to the peer. The timeout
		// keeps the test fast when the close hook was already stopped.
		select {
		case <-c.closeObserved:
		case <-time.After(100 * time.Millisecond):
		}
	}
	// Reentrant calls from context.AfterFunc's propagation goroutine must not
	// block, and report nil like the first check did.
	return nil
}

// TestDialCancellationBetweenCheckAndReturn ensures a context canceled at the
// post-handshake cancellation check never returns an already-closed connection
// with a nil error.
func TestDialCancellationBetweenCheckAndReturn(t *testing.T) {
	closeSeen := make(chan struct{})
	proxySrv := startTCPServer(t, func(conn net.Conn) error {
		_, err := io.Copy(io.Discard, conn)
		close(closeSeen)
		return err
	})
	host, port := proxySrv.hostPort()
	c := dialTestConfig(config.Proxy{Type: "raw", Host: host, Port: port})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	checkCtx := &cancelOnErrContext{Context: ctx, cancel: cancel, closeObserved: closeSeen}

	conn, err := Dial(checkCtx, c, "192.0.2.1", 80)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("x")); err != nil {
		t.Fatalf("Dial returned an already-closed connection: %v", err)
	}
}

// TestDialDynamicRetriesLastHopHandshake ensures a handshake/auth failure of the
// last proxy hop drops that hop and retries instead of treating it as a
// rejected final destination.
func TestDialDynamicRetriesLastHopHandshake(t *testing.T) {
	for _, tc := range brokenSOCKS5Cases() {
		t.Run(tc.name, func(t *testing.T) {
			workingSrv := startTCPServer(t, handleForwardSocks5)
			brokenSrv := startTCPServer(t, tc.handler)
			targetSrv := startTCPServer(t, handleEcho)

			workingHost, workingPort := workingSrv.hostPort()
			working := config.Proxy{Type: "socks5", Host: workingHost, Port: workingPort}
			broken := tc.proxy
			broken.Host, broken.Port = brokenSrv.hostPort()
			targetHost, targetPort := targetSrv.hostPort()

			c := dialTestConfig(working, broken)
			c.ChainLen = 2
			conn, err := Dial(context.Background(), c, targetHost, targetPort)
			if err != nil {
				t.Fatalf("Dial through dynamic chain: %v", err)
			}
			defer conn.Close()
			assertConnEcho(t, conn)

			if got := workingSrv.count.Load(); got != 2 {
				t.Fatalf("working proxy connections = %d, want 2", got)
			}
			if got := brokenSrv.count.Load(); got != 1 {
				t.Fatalf("broken last hop connections = %d, want 1", got)
			}
		})
	}
}

func TestDialObserverReportsAttempts(t *testing.T) {
	targetSrv := startTCPServer(t, handleEcho)
	brokenSrv := startTCPServer(t, handleBrokenSocks5Handshake)
	workingSrv := startTCPServer(t, handleForwardSocks5)
	brokenHost, brokenPort := brokenSrv.hostPort()
	workingHost, workingPort := workingSrv.hostPort()
	broken := config.Proxy{Type: "socks5", Host: brokenHost, Port: brokenPort}
	working := config.Proxy{Type: "socks5", Host: workingHost, Port: workingPort}
	c := dialTestConfig(broken, working)
	c.Mode = "dynamic"
	c.ChainLen = 1
	targetHost, targetPort := targetSrv.hostPort()

	var attempts []Attempt
	conn, err := DialWithObserver(context.Background(), c, targetHost, targetPort, func(attempt Attempt) {
		attempts = append(attempts, attempt)
	})
	if err != nil {
		t.Fatalf("DialWithObserver: %v", err)
	}
	defer conn.Close()
	assertConnEcho(t, conn)
	if len(attempts) != 2 {
		t.Fatalf("attempts = %d, want 2", len(attempts))
	}
	if len(attempts[0].Proxies) != 1 || attempts[0].Proxies[0] != broken || attempts[0].Err == nil {
		t.Fatalf("first attempt = %+v, want failed broken proxy", attempts[0])
	}
	if len(attempts[1].Proxies) != 1 || attempts[1].Proxies[0] != working || attempts[1].Err != nil {
		t.Fatalf("second attempt = %+v, want successful working proxy", attempts[1])
	}
}

func TestDialStrictRespectsChainLen(t *testing.T) {
	for _, tc := range []struct {
		name    string
		length  int
		wantHit [3]int32
	}{
		{"length-1", 1, [3]int32{1, 0, 0}},
		{"length-2", 2, [3]int32{1, 1, 0}},
		{"length-3", 3, [3]int32{1, 1, 1}},
		{"length-auto", 0, [3]int32{1, 1, 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			targetSrv := startTCPServer(t, handleEcho)
			servers := []*tcpTestServer{
				startTCPServer(t, handleForwardSocks5),
				startTCPServer(t, handleForwardSocks5),
				startTCPServer(t, handleForwardSocks5),
			}
			proxies := make([]config.Proxy, len(servers))
			for i, srv := range servers {
				host, port := srv.hostPort()
				proxies[i] = config.Proxy{Type: "socks5", Host: host, Port: port}
			}
			targetHost, targetPort := targetSrv.hostPort()
			c := dialTestConfig(proxies...)
			c.Mode = "strict"
			c.ChainLen = tc.length

			conn, err := Dial(context.Background(), c, targetHost, targetPort)
			if err != nil {
				t.Fatalf("Dial through strict chain: %v", err)
			}
			defer conn.Close()
			assertConnEcho(t, conn)
			for i, srv := range servers {
				if got := srv.count.Load(); got != tc.wantHit[i] {
					t.Fatalf("proxy %d connections = %d, want %d", i, got, tc.wantHit[i])
				}
			}
		})
	}
}

func TestDialDynamicRespectsChainLenAndReplenishes(t *testing.T) {
	t.Run("initial chain", func(t *testing.T) {
		targetSrv := startTCPServer(t, handleEcho)
		servers := []*tcpTestServer{
			startTCPServer(t, handleForwardSocks5),
			startTCPServer(t, handleForwardSocks5),
			startTCPServer(t, handleForwardSocks5),
		}
		proxies := make([]config.Proxy, len(servers))
		for i, srv := range servers {
			host, port := srv.hostPort()
			proxies[i] = config.Proxy{Type: "socks5", Host: host, Port: port}
		}
		targetHost, targetPort := targetSrv.hostPort()
		c := dialTestConfig(proxies...)
		c.Mode = "dynamic"
		c.ChainLen = 2

		conn, err := Dial(context.Background(), c, targetHost, targetPort)
		if err != nil {
			t.Fatalf("Dial through dynamic chain: %v", err)
		}
		defer conn.Close()
		assertConnEcho(t, conn)
		for i, want := range []int32{1, 1, 0} {
			if got := servers[i].count.Load(); got != want {
				t.Fatalf("proxy %d connections = %d, want %d", i, got, want)
			}
		}
	})

	t.Run("replenishes failed hop", func(t *testing.T) {
		targetSrv := startTCPServer(t, handleEcho)
		first := startTCPServer(t, handleForwardSocks5)
		broken := startTCPServer(t, handleBrokenSocks5Handshake)
		last := startTCPServer(t, handleForwardSocks5)
		servers := []*tcpTestServer{first, broken, last}
		proxies := make([]config.Proxy, len(servers))
		for i, srv := range servers {
			host, port := srv.hostPort()
			proxies[i] = config.Proxy{Type: "socks5", Host: host, Port: port}
		}
		targetHost, targetPort := targetSrv.hostPort()
		c := dialTestConfig(proxies...)
		c.Mode = "dynamic"
		c.ChainLen = 2

		conn, err := Dial(context.Background(), c, targetHost, targetPort)
		if err != nil {
			t.Fatalf("Dial through dynamic chain after failed hop: %v", err)
		}
		defer conn.Close()
		assertConnEcho(t, conn)
		for i, want := range []int32{2, 1, 1} {
			if got := servers[i].count.Load(); got != want {
				t.Fatalf("proxy %d connections = %d, want %d", i, got, want)
			}
		}
	})
}

// TestDialRandomInsufficientCandidatesAfterFailure ensures a random chain that
// drops a failed proxy but no longer has ChainLen candidates stops retrying and
// reports the last attempt error instead of attempting an empty path.
func TestDialRandomInsufficientCandidatesAfterFailure(t *testing.T) {
	targetSrv := startTCPServer(t, handleEcho)
	brokenSrv := startTCPServer(t, handleBrokenSocks5Handshake)
	workingSrv := startTCPServer(t, handleForwardSocks5)
	brokenHost, brokenPort := brokenSrv.hostPort()
	workingHost, workingPort := workingSrv.hostPort()
	targetHost, targetPort := targetSrv.hostPort()

	c := dialTestConfig(
		config.Proxy{Type: "socks5", Host: brokenHost, Port: brokenPort},
		config.Proxy{Type: "socks5", Host: workingHost, Port: workingPort},
	)
	c.Mode = "random"
	c.ChainLen = 2

	_, err := Dial(context.Background(), c, targetHost, targetPort)
	if err == nil {
		t.Fatal("Dial succeeded through a broken random chain")
	}
	msg := err.Error()
	if !strings.Contains(msg, "chain unavailable") {
		t.Fatalf("error = %q, want chain unavailable", msg)
	}
	if strings.Contains(msg, "empty proxy chain") {
		t.Fatalf("error = %q, must not report empty proxy chain", msg)
	}
	brokenAddr := net.JoinHostPort(brokenHost, strconv.Itoa(brokenPort))
	if !strings.Contains(msg, brokenAddr) {
		t.Fatalf("error = %q, want last proxy error mentioning %s", msg, brokenAddr)
	}
}

func TestDialRandomInitialInsufficientCandidates(t *testing.T) {
	targetSrv := startTCPServer(t, handleEcho)
	workingSrv := startTCPServer(t, handleForwardSocks5)
	workingHost, workingPort := workingSrv.hostPort()
	targetHost, targetPort := targetSrv.hostPort()

	c := dialTestConfig(config.Proxy{Type: "socks5", Host: workingHost, Port: workingPort})
	c.Mode = "random"
	c.ChainLen = 2

	_, err := Dial(context.Background(), c, targetHost, targetPort)
	if err == nil {
		t.Fatal("Dial succeeded with too few random candidates")
	}
	msg := err.Error()
	if !strings.Contains(msg, "chain unavailable") || !strings.Contains(msg, "not enough proxies") {
		t.Fatalf("error = %q, want chain unavailable wrapping not enough proxies", msg)
	}
	if got := workingSrv.count.Load(); got != 0 {
		t.Fatalf("working proxy connections = %d, want 0", got)
	}
}

// TestDialDynamicRemovesExactDuplicateCandidate ensures a failed duplicate
// proxy entry is removed by its exact candidate index rather than by value.
// With dynamic mode the candidate order determines which proxy is retried first.
func TestDialDynamicRemovesExactDuplicateCandidate(t *testing.T) {
	targetSrv := startTCPServer(t, handleEcho)
	var firstConnections atomic.Int32
	aSrv := startTCPServer(t, func(conn net.Conn) error {
		if firstConnections.Add(1) == 1 {
			return handleForwardSocks5(conn)
		}
		return handleBrokenSocks5Handshake(conn)
	})
	bSrv := startTCPServer(t, handleForwardSocks5)
	aHost, aPort := aSrv.hostPort()
	bHost, bPort := bSrv.hostPort()
	targetHost, targetPort := targetSrv.hostPort()

	a := config.Proxy{Type: "socks5", Host: aHost, Port: aPort}
	b := config.Proxy{Type: "socks5", Host: bHost, Port: bPort}
	c := dialTestConfig(a, b, a)
	c.Mode = "dynamic"
	c.ChainLen = 3

	conn, err := Dial(context.Background(), c, targetHost, targetPort)
	if err != nil {
		t.Fatalf("Dial through dynamic duplicate chain: %v", err)
	}
	defer conn.Close()
	assertConnEcho(t, conn)

	if got := bSrv.count.Load(); got != 2 {
		t.Fatalf("working proxy connections = %d, want 2 (exact duplicate removal)", got)
	}
}
