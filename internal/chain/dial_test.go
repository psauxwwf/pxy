package chain

import (
	"bytes"
	"context"
	"errors"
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
	"pxy/internal/shadowsocks/shadowsockstest"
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
		case <-time.After(30 * time.Second):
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
	target, err := net.DialTimeout("tcp4", net.JoinHostPort(host, strconv.Itoa(port)), 10*time.Second)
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
	if err := conn.SetDeadline(time.Now().Add(2 * 10 * time.Second)); err != nil {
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

	var hops []Hop
	conn, err := DialWithObserver(context.Background(), c, targetHost, targetPort, func(hop Hop) {
		hops = append(hops, hop)
	})
	if err != nil {
		t.Fatalf("DialWithObserver: %v", err)
	}
	defer conn.Close()
	assertConnEcho(t, conn)
	if len(hops) != 2 {
		t.Fatalf("hops = %d, want 2", len(hops))
	}
	if hops[0].Proxy != broken || hops[0].Err == nil {
		t.Fatalf("first hop = %+v, want failed broken proxy", hops[0])
	}
	if hops[1].Proxy != working || hops[1].Err != nil {
		t.Fatalf("second hop = %+v, want successful working proxy", hops[1])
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

func TestDialShadowsocks(t *testing.T) {
	t.Run("single-aes", func(t *testing.T) {
		targetSrv := startTCPServer(t, handleEcho)
		targetHost, targetPort := targetSrv.hostPort()

		var observed []string
		var mu sync.Mutex
		record := func(target string) {
			mu.Lock()
			observed = append(observed, target)
			mu.Unlock()
		}
		ssSrv, err := shadowsockstest.NewServer("aes-256-gcm", "pass", net.JoinHostPort(targetHost, strconv.Itoa(targetPort)), record)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ssSrv.Close() })

		c := dialTestConfig(config.Proxy{Type: "ss", Host: "127.0.0.1", Port: 8388, Method: "aes-256-gcm", Password: "pass"})
		c.Mode = "strict"
		c.ChainLen = 1
		c.ConnectTimeout = 5 * time.Second
		c.ReadTimeout = 5 * time.Second
		h, ptStr, _ := net.SplitHostPort(ssSrv.Address())
		pt, _ := strconv.Atoi(ptStr)
		c.Proxies[0].Host = h
		c.Proxies[0].Port = pt

		conn, err := Dial(context.Background(), c, targetHost, targetPort)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		assertConnEcho(t, conn)
		mu.Lock()
		got := append([]string(nil), observed...)
		mu.Unlock()
		if len(got) != 1 || !strings.Contains(got[0], "127.0.0.1:") {
			t.Fatalf("observed = %v", got)
		}
	})

	t.Run("single-2022", func(t *testing.T) {
		targetSrv := startTCPServer(t, handleEcho)
		targetHost, targetPort := targetSrv.hostPort()

		var observed []string
		var mu sync.Mutex
		record := func(target string) {
			mu.Lock()
			observed = append(observed, target)
			mu.Unlock()
		}
		ssSrv, err := shadowsockstest.NewServer("2022-blake3-aes-128-gcm", "5mOQSa20Kt6ay2LXruBoHQ==", net.JoinHostPort(targetHost, strconv.Itoa(targetPort)), record)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ssSrv.Close() })

		c := dialTestConfig(config.Proxy{Type: "ss", Host: "127.0.0.1", Port: 8388, Method: "2022-blake3-aes-128-gcm", Password: "5mOQSa20Kt6ay2LXruBoHQ=="})
		c.Mode = "strict"
		c.ChainLen = 1
		c.ConnectTimeout = 5 * time.Second
		c.ReadTimeout = 5 * time.Second
		h, ptStr, _ := net.SplitHostPort(ssSrv.Address())
		pt, _ := strconv.Atoi(ptStr)
		c.Proxies[0].Host = h
		c.Proxies[0].Port = pt

		conn, err := Dial(context.Background(), c, targetHost, targetPort)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		assertConnEcho(t, conn)
		mu.Lock()
		got := append([]string(nil), observed...)
		mu.Unlock()
		if len(got) != 1 || !strings.Contains(got[0], "127.0.0.1:") {
			t.Fatalf("observed = %v", got)
		}
	})

	t.Run("socks5-then-ss", func(t *testing.T) {
		targetSrv := startTCPServer(t, handleEcho)
		targetHost, targetPort := targetSrv.hostPort()

		var observed []string
		var mu sync.Mutex
		record := func(target string) {
			mu.Lock()
			observed = append(observed, target)
			mu.Unlock()
		}

		socks5Srv := startTCPServer(t, handleForwardSocks5)
		ssSrv, err := shadowsockstest.NewServer("aes-256-gcm", "pass", net.JoinHostPort(targetHost, strconv.Itoa(targetPort)), record)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ssSrv.Close() })

		c := dialTestConfig(
			config.Proxy{Type: "socks5", Host: "127.0.0.1", Port: 1080},
			config.Proxy{Type: "ss", Host: "127.0.0.1", Port: 8388, Method: "aes-256-gcm", Password: "pass"},
		)
		c.Mode = "strict"
		c.ChainLen = 2
		c.ConnectTimeout = 5 * time.Second
		c.ReadTimeout = 5 * time.Second

		h, ptStr, _ := net.SplitHostPort(func() string { h, pt := socks5Srv.hostPort(); return net.JoinHostPort(h, strconv.Itoa(pt)) }())
		pt, _ := strconv.Atoi(ptStr)
		c.Proxies[0].Host = h
		c.Proxies[0].Port = pt

		h, ptStr, _ = net.SplitHostPort(ssSrv.Address())
		pt, _ = strconv.Atoi(ptStr)
		c.Proxies[1].Host = h
		c.Proxies[1].Port = pt

		conn, err := Dial(context.Background(), c, targetHost, targetPort)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		assertConnEcho(t, conn)
		mu.Lock()
		got := append([]string(nil), observed...)
		mu.Unlock()
		if len(got) != 1 || !strings.Contains(got[0], "127.0.0.1:") {
			t.Fatalf("observed = %v", got)
		}
	})

	t.Run("ss-then-socks5", func(t *testing.T) {
		targetSrv := startTCPServer(t, handleEcho)
		targetHost, targetPort := targetSrv.hostPort()

		var observed []string
		var mu sync.Mutex
		record := func(target string) {
			mu.Lock()
			observed = append(observed, target)
			mu.Unlock()
		}

		socks5Srv := startTCPServer(t, handleForwardSocks5)
		ssSrv, err := shadowsockstest.NewServer("aes-256-gcm", "pass", func() string { h, pt := socks5Srv.hostPort(); return net.JoinHostPort(h, strconv.Itoa(pt)) }(), record)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ssSrv.Close() })

		c := dialTestConfig(
			config.Proxy{Type: "ss", Host: "127.0.0.1", Port: 8388, Method: "aes-256-gcm", Password: "pass"},
			config.Proxy{Type: "socks5", Host: "127.0.0.1", Port: 1080},
		)
		c.Mode = "strict"
		c.ChainLen = 2
		c.ConnectTimeout = 5 * time.Second
		c.ReadTimeout = 5 * time.Second

		h, ptStr, _ := net.SplitHostPort(ssSrv.Address())
		pt, _ := strconv.Atoi(ptStr)
		c.Proxies[0].Host = h
		c.Proxies[0].Port = pt

		h, ptStr, _ = net.SplitHostPort(func() string { h, pt := socks5Srv.hostPort(); return net.JoinHostPort(h, strconv.Itoa(pt)) }())
		pt, _ = strconv.Atoi(ptStr)
		c.Proxies[1].Host = h
		c.Proxies[1].Port = pt
		socks5Addr := net.JoinHostPort(h, strconv.Itoa(pt))

		conn, err := Dial(context.Background(), c, targetHost, targetPort)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		assertConnEcho(t, conn)
		mu.Lock()
		got := append([]string(nil), observed...)
		mu.Unlock()
		if len(got) != 1 || !strings.Contains(got[0], socks5Addr) {
			t.Fatalf("observed = %v, want %s", got, socks5Addr)
		}
	})

	t.Run("wrong-password", func(t *testing.T) {
		targetSrv := startTCPServer(t, handleEcho)
		targetHost, targetPort := targetSrv.hostPort()

		ssSrv, err := shadowsockstest.NewServer("aes-256-gcm", "pass", net.JoinHostPort(targetHost, strconv.Itoa(targetPort)), nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ssSrv.Close() })

		c := dialTestConfig(config.Proxy{Type: "ss", Host: "127.0.0.1", Port: 8388, Method: "aes-256-gcm", Password: "wrong"})
		c.Mode = "strict"
		c.ChainLen = 1
		c.ConnectTimeout = 5 * time.Second
		c.ReadTimeout = 5 * time.Second
		h, ptStr, _ := net.SplitHostPort(ssSrv.Address())
		pt, _ := strconv.Atoi(ptStr)
		c.Proxies[0].Host = h
		c.Proxies[0].Port = pt

		conn, err := Dial(context.Background(), c, targetHost, targetPort)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write([]byte("pxy-dial")); err != nil {
			return
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(conn, buf); err == nil {
			t.Fatal("expected read error or EOF with wrong password")
		}
	})
}

func TestDialDynamicUnconfirmedShadowsocksFallback(t *testing.T) {
	target := startTCPServer(t, handleEcho)
	first := startTCPServer(t, handleForwardSocks5)
	second := startTCPServer(t, handleForwardSocks5)
	ss, err := shadowsockstest.NewServer("aes-256-gcm", "correct", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Close() })

	ssHost, ssPortText, err := net.SplitHostPort(ss.Address())
	if err != nil {
		t.Fatal(err)
	}
	ssPort, err := strconv.Atoi(ssPortText)
	if err != nil {
		t.Fatal(err)
	}
	firstHost, firstPort := first.hostPort()
	secondHost, secondPort := second.hostPort()
	targetHost, targetPort := target.hostPort()
	c := dialTestConfig(
		config.Proxy{Type: "ss", Host: ssHost, Port: ssPort, Method: "aes-256-gcm", Password: "wrong"},
		config.Proxy{Type: "socks5", Host: firstHost, Port: firstPort},
		config.Proxy{Type: "socks5", Host: secondHost, Port: secondPort},
	)
	c.ChainLen = 2

	conn, err := Dial(context.Background(), c, targetHost, targetPort)
	if err != nil {
		t.Fatalf("Dial through fallback proxies: %v", err)
	}
	defer conn.Close()
	assertConnEcho(t, conn)
	if got := first.count.Load(); got != 1 {
		t.Fatalf("first working proxy connections = %d, want 1", got)
	}
	if got := second.count.Load(); got != 1 {
		t.Fatalf("second working proxy connections = %d, want 1", got)
	}
	if got := target.count.Load(); got != 1 {
		t.Fatalf("target connections = %d, want 1", got)
	}
}

func TestDialDynamicUnconfirmedShadowsocksDownstreamFailure(t *testing.T) {
	target := startTCPServer(t, handleEcho)
	broken := startTCPServer(t, func(conn net.Conn) error {
		hdr, err := read(conn, 2)
		if err != nil {
			return err
		}
		_, err = read(conn, int(hdr[1]))
		return err
	})
	working := startTCPServer(t, handleForwardSocks5)
	observed := make(chan string, 2)
	ss, err := shadowsockstest.NewServer("aes-256-gcm", "correct", "", func(addr string) {
		observed <- addr
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Close() })

	ssHost, ssPortText, err := net.SplitHostPort(ss.Address())
	if err != nil {
		t.Fatal(err)
	}
	ssPort, err := strconv.Atoi(ssPortText)
	if err != nil {
		t.Fatal(err)
	}
	brokenHost, brokenPort := broken.hostPort()
	workingHost, workingPort := working.hostPort()
	targetHost, targetPort := target.hostPort()
	c := dialTestConfig(
		config.Proxy{Type: "ss", Host: ssHost, Port: ssPort, Method: "aes-256-gcm", Password: "correct"},
		config.Proxy{Type: "socks5", Host: brokenHost, Port: brokenPort},
		config.Proxy{Type: "socks5", Host: workingHost, Port: workingPort},
	)
	c.ChainLen = 2

	conn, err := Dial(context.Background(), c, targetHost, targetPort)
	if err != nil {
		t.Fatalf("Dial after downstream failure: %v", err)
	}
	defer conn.Close()
	assertConnEcho(t, conn)
	for _, want := range []string{net.JoinHostPort(brokenHost, strconv.Itoa(brokenPort)), net.JoinHostPort(workingHost, strconv.Itoa(workingPort))} {
		select {
		case got := <-observed:
			if got != want {
				t.Fatalf("Shadowsocks target = %s, want %s", got, want)
			}
		default:
			t.Fatalf("Shadowsocks did not reach %s", want)
		}
	}
	if got := working.count.Load(); got != 1 {
		t.Fatalf("working proxy connections = %d, want 1", got)
	}
}

func TestDialStrictUnconfirmedShadowsocksDoesNotFallback(t *testing.T) {
	target := startTCPServer(t, handleEcho)
	first := startTCPServer(t, handleForwardSocks5)
	second := startTCPServer(t, handleForwardSocks5)
	ss, err := shadowsockstest.NewServer("aes-256-gcm", "correct", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	ssHost, ssPortText, err := net.SplitHostPort(ss.Address())
	if err != nil {
		t.Fatal(err)
	}
	ssPort, err := strconv.Atoi(ssPortText)
	if err != nil {
		t.Fatal(err)
	}
	firstHost, firstPort := first.hostPort()
	secondHost, secondPort := second.hostPort()
	targetHost, targetPort := target.hostPort()
	c := dialTestConfig(
		config.Proxy{Type: "ss", Host: ssHost, Port: ssPort, Method: "aes-256-gcm", Password: "wrong"},
		config.Proxy{Type: "socks5", Host: firstHost, Port: firstPort},
		config.Proxy{Type: "socks5", Host: secondHost, Port: secondPort},
	)
	c.Mode = "strict"
	c.ChainLen = 2

	conn, err := Dial(context.Background(), c, targetHost, targetPort)
	if err == nil {
		conn.Close()
		t.Fatal("strict chain unexpectedly succeeded")
	}
	if got := first.count.Load(); got != 0 {
		t.Fatalf("first proxy connections = %d, want 0", got)
	}
	if got := second.count.Load(); got != 0 {
		t.Fatalf("fallback proxy connections = %d, want 0", got)
	}
	if got := target.count.Load(); got != 0 {
		t.Fatalf("target connections = %d, want 0", got)
	}
}

func TestDialDynamicMultipleUnconfirmedShadowsocks(t *testing.T) {
	target := startTCPServer(t, handleEcho)
	first := startTCPServer(t, handleForwardSocks5)
	second := startTCPServer(t, handleForwardSocks5)
	ss1, err := shadowsockstest.NewServer("aes-256-gcm", "correct", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss1.Close() })
	ss2, err := shadowsockstest.NewServer("aes-256-gcm", "correct", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss2.Close() })

	ss1Host, ss1PortText, err := net.SplitHostPort(ss1.Address())
	if err != nil {
		t.Fatal(err)
	}
	ss1Port, err := strconv.Atoi(ss1PortText)
	if err != nil {
		t.Fatal(err)
	}
	ss2Host, ss2PortText, err := net.SplitHostPort(ss2.Address())
	if err != nil {
		t.Fatal(err)
	}
	ss2Port, err := strconv.Atoi(ss2PortText)
	if err != nil {
		t.Fatal(err)
	}
	firstHost, firstPort := first.hostPort()
	secondHost, secondPort := second.hostPort()
	targetHost, targetPort := target.hostPort()
	c := dialTestConfig(
		config.Proxy{Type: "ss", Host: ss1Host, Port: ss1Port, Method: "aes-256-gcm", Password: "wrong"},
		config.Proxy{Type: "ss", Host: ss2Host, Port: ss2Port, Method: "aes-256-gcm", Password: "wrong"},
		config.Proxy{Type: "socks5", Host: firstHost, Port: firstPort},
		config.Proxy{Type: "socks5", Host: secondHost, Port: secondPort},
	)
	c.ChainLen = 3

	conn, err := Dial(context.Background(), c, targetHost, targetPort)
	if err != nil {
		t.Fatalf("Dial through fallback proxies: %v", err)
	}
	defer conn.Close()
	assertConnEcho(t, conn)
	if got := first.count.Load(); got != 1 {
		t.Fatalf("first working proxy connections = %d, want 1", got)
	}
	if got := second.count.Load(); got != 1 {
		t.Fatalf("second working proxy connections = %d, want 1", got)
	}
}

func TestDialDynamicUnconfirmedShadowsocksNoUsableFallback(t *testing.T) {
	target := startTCPServer(t, handleEcho)
	broken := startTCPServer(t, handleBrokenSocks5Handshake)
	ss, err := shadowsockstest.NewServer("aes-256-gcm", "correct", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	ssHost, ssPortText, err := net.SplitHostPort(ss.Address())
	if err != nil {
		t.Fatal(err)
	}
	ssPort, err := strconv.Atoi(ssPortText)
	if err != nil {
		t.Fatal(err)
	}
	brokenHost, brokenPort := broken.hostPort()
	targetHost, targetPort := target.hostPort()
	c := dialTestConfig(
		config.Proxy{Type: "ss", Host: ssHost, Port: ssPort, Method: "aes-256-gcm", Password: "wrong"},
		config.Proxy{Type: "socks5", Host: brokenHost, Port: brokenPort},
	)
	c.ChainLen = 2

	conn, err := Dial(context.Background(), c, targetHost, targetPort)
	if err == nil {
		conn.Close()
		t.Fatal("Dial succeeded with no usable proxy")
	}
	if !strings.Contains(err.Error(), "cannot distinguish unconfirmed Shadowsocks") {
		t.Fatalf("error = %v, want the ambiguous downstream failure", err)
	}
	if got := target.count.Load(); got != 0 {
		t.Fatalf("target connections = %d, want 0", got)
	}
}

func TestDialDynamicManyUnconfirmedShadowsocks(t *testing.T) {
	target := startTCPServer(t, handleEcho)
	working := startTCPServer(t, handleForwardSocks5)
	proxies := make([]config.Proxy, 0, 6)
	for range 5 {
		ss, err := shadowsockstest.NewServer("aes-256-gcm", "correct", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ss.Close() })
		// Keep the client side open after the real server rejects the password,
		// as a silent intermediate network can. This forces all nested SS
		// requests to remain unconfirmed until the later SOCKS handshake.
		relay := startTCPServer(t, func(conn net.Conn) error {
			upstream, err := net.DialTimeout("tcp4", ss.Address(), time.Second)
			if err != nil {
				return err
			}
			defer upstream.Close()
			if _, err := io.Copy(upstream, conn); err != nil {
				_, _ = io.Copy(io.Discard, conn)
			}
			return nil
		})
		host, port := relay.hostPort()
		proxies = append(proxies, config.Proxy{Type: "ss", Host: host, Port: port, Method: "aes-256-gcm", Password: "wrong"})
	}
	workingHost, workingPort := working.hostPort()
	proxies = append(proxies, config.Proxy{Type: "socks5", Host: workingHost, Port: workingPort})
	targetHost, targetPort := target.hostPort()
	c := dialTestConfig(proxies...)
	c.ChainLen = len(proxies)
	c.ReadTimeout = 250 * time.Millisecond

	conn, err := Dial(context.Background(), c, targetHost, targetPort)
	if err != nil {
		t.Fatalf("Dial through fallback proxy: %v", err)
	}
	defer conn.Close()
	assertConnEcho(t, conn)
	if got := working.count.Load(); got != 1 {
		t.Fatalf("working proxy connections = %d, want 1", got)
	}
}

func TestDialObserverCannotChangeRetryCandidates(t *testing.T) {
	target := startTCPServer(t, handleEcho)
	broken := startTCPServer(t, handleBrokenSocks5Handshake)
	working := startTCPServer(t, handleForwardSocks5)
	brokenHost, brokenPort := broken.hostPort()
	workingHost, workingPort := working.hostPort()
	targetHost, targetPort := target.hostPort()
	badProxy := config.Proxy{Type: "socks5", Host: brokenHost, Port: brokenPort}
	c := dialTestConfig(badProxy, config.Proxy{Type: "socks5", Host: workingHost, Port: workingPort})

	conn, err := DialWithObserver(context.Background(), c, targetHost, targetPort, func(hop Hop) {
		if hop.Proxy == badProxy && hop.Err != nil {
			c.Proxies[1] = badProxy
		}
	})
	if err != nil {
		t.Fatalf("Dial after observer changed config: %v", err)
	}
	defer conn.Close()
	assertConnEcho(t, conn)
	if got := working.count.Load(); got != 1 {
		t.Fatalf("working proxy connections = %d, want 1", got)
	}
}

func TestDialDynamicCanceledDuringAmbiguousFailure(t *testing.T) {
	target := startTCPServer(t, handleEcho)
	first := startTCPServer(t, handleForwardSocks5)
	second := startTCPServer(t, handleForwardSocks5)
	ss, err := shadowsockstest.NewServer("aes-256-gcm", "correct", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	ssHost, ssPortText, err := net.SplitHostPort(ss.Address())
	if err != nil {
		t.Fatal(err)
	}
	ssPort, err := strconv.Atoi(ssPortText)
	if err != nil {
		t.Fatal(err)
	}
	firstHost, firstPort := first.hostPort()
	secondHost, secondPort := second.hostPort()
	targetHost, targetPort := target.hostPort()
	c := dialTestConfig(
		config.Proxy{Type: "ss", Host: ssHost, Port: ssPort, Method: "aes-256-gcm", Password: "wrong"},
		config.Proxy{Type: "socks5", Host: firstHost, Port: firstPort},
		config.Proxy{Type: "socks5", Host: secondHost, Port: secondPort},
	)
	c.ChainLen = 2
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	conn, err := DialWithObserver(ctx, c, targetHost, targetPort, func(hop Hop) {
		if hop.Err != nil {
			cancel()
		}
	})
	if err == nil {
		conn.Close()
		t.Fatal("Dial succeeded after cancellation")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context canceled", err)
	}
	if got := first.count.Load(); got != 0 {
		t.Fatalf("first proxy connections = %d, want 0", got)
	}
	if got := second.count.Load(); got != 0 {
		t.Fatalf("second proxy connections = %d, want 0", got)
	}
	if got := target.count.Load(); got != 0 {
		t.Fatalf("target connections = %d, want 0", got)
	}
}
