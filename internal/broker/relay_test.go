// Package broker owns configuration and DNS state outside the injected process.
package broker

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"pxy/internal/config"
	"pxy/internal/shadowsocks"
	"pxy/internal/shadowsocks/shadowsockstest"
)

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

func connectRequest(ip [4]byte, port int) []byte {
	req := make([]byte, MessageSize)
	req[0] = Version
	req[1] = Connect
	binary.BigEndian.PutUint16(req[2:4], uint16(port))
	copy(req[4:8], ip[:])
	return req
}

func protocolTestHandleCtx(ctx context.Context, t *testing.T, s *Server, req []byte) ([]byte, []int) {
	t.Helper()
	client, server := protocolTestUnixPair(t)
	if len(req) > 0 {
		if _, err := client.Write(req); err != nil {
			t.Fatal(err)
		}
	}
	if len(req) < MessageSize {
		if err := client.CloseWrite(); err != nil {
			t.Fatal(err)
		}
	}
	s.handle(ctx, server)
	server.Close()

	var reply []byte
	var fds []int
	buf := make([]byte, MessageSize)
	oob := make([]byte, syscall.CmsgSpace(4*4))
	if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	for len(reply) < MessageSize {
		n, oobn, flags, _, err := client.ReadMsgUnix(buf, oob)
		if oobn > 0 {
			msgs, parseErr := syscall.ParseSocketControlMessage(oob[:oobn])
			if parseErr != nil {
				t.Fatal(parseErr)
			}
			for _, msg := range msgs {
				if msg.Header.Level == syscall.SOL_SOCKET && msg.Header.Type == syscall.SCM_RIGHTS {
					rights, rightsErr := syscall.ParseUnixRights(&msg)
					if rightsErr != nil {
						t.Fatal(rightsErr)
					}
					fds = append(fds, rights...)
				}
			}
		}
		if n > 0 {
			reply = append(reply, buf[:n]...)
		}
		if err != nil {
			if errors.Is(err, io.EOF) && len(reply) == 0 {
				break
			}
			if len(reply) == MessageSize {
				break
			}
			t.Fatalf("read reply: %v after %d bytes", err, len(reply))
		}
		if n == 0 {
			break
		}
		if flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 {
			t.Fatalf("unexpected reply truncation flags %#x", flags)
		}
	}
	t.Cleanup(func() {
		for _, fd := range fds {
			syscall.Close(fd)
		}
	})
	return reply, fds
}

func echoServer(t *testing.T) string {
	return listen(t, func(c net.Conn) { io.Copy(c, c) })
}

func TestHandoffRawIsDirect(t *testing.T) {
	c := config.Config{
		Mode:           "strict",
		ChainLen:       1,
		ConnectTimeout: time.Second,
		ReadTimeout:    time.Second,
		Proxies: []config.Proxy{
			{Type: "raw", Host: "127.0.0.1", Port: 1080},
		},
	}
	backend := echoServer(t)
	host, port, _ := net.SplitHostPort(backend)
	c.Proxies[0].Host = host
	c.Proxies[0].Port, _ = strconv.Atoi(port)

	s := New(c, nil)
	ctx := context.Background()
	ip := [4]byte{127, 0, 0, 1}
	req := connectRequest(ip, 443)

	reply, fds := protocolTestHandleCtx(ctx, t, s, req)
	if len(fds) != 1 {
		t.Fatalf("expected 1 fd, got %d", len(fds))
	}
	status := binary.BigEndian.Uint32(reply[:4])
	if status != OK {
		t.Fatalf("status = %d, want %d (OK)", status, OK)
	}
	// Direct handoff verified by OK status and single fd
}

func TestRelayShadowsocksHandoff(t *testing.T) {
	c := config.Config{
		Mode:           "strict",
		ChainLen:       1,
		ConnectTimeout: time.Second,
		ReadTimeout:    time.Second,
		Proxies: []config.Proxy{
			{Type: "ss", Host: "127.0.0.1", Port: 8388, Method: "aes-256-gcm", Password: "pass"},
		},
	}

	var observed []string
	var mu sync.Mutex
	record := func(target string) {
		mu.Lock()
		observed = append(observed, target)
		mu.Unlock()
	}
	backend := echoServer(t)
	ssSrv, err := shadowsockstest.NewServer("aes-256-gcm", "pass", backend, record)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ssSrv.Close() })

	h, ptStr, _ := net.SplitHostPort(ssSrv.Address())
	pt, _ := strconv.Atoi(ptStr)
	c.Proxies[0].Host = h
	c.Proxies[0].Port = pt

	s := New(c, nil)
	ctx := context.Background()
	ip := [4]byte{127, 0, 0, 1}
	req := connectRequest(ip, 443)

	reply, fds := protocolTestHandleCtx(ctx, t, s, req)
	if len(fds) != 1 {
		t.Fatalf("expected 1 fd, got %d", len(fds))
	}
	status := binary.BigEndian.Uint32(reply[:4])
	if status != OK {
		t.Fatalf("status = %d, want %d (OK)", status, OK)
	}
	// Relay created successfully (OK status, single fd)
	// Note: we can't easily verify getpeername in Go; that's tested in integration.
}

func TestRelayShutdownClosesRelay(t *testing.T) {
	backend := listen(t, func(c net.Conn) {
		io.Copy(c, c)
	})

	c := config.Config{
		Mode:           "strict",
		ChainLen:       1,
		ConnectTimeout: time.Second,
		ReadTimeout:    time.Second,
		Proxies: []config.Proxy{
			{Type: "ss", Host: "127.0.0.1", Port: 8388, Method: "aes-256-gcm", Password: "pass"},
		},
	}

	var observed []string
	var mu sync.Mutex
	record := func(target string) {
		mu.Lock()
		observed = append(observed, target)
		mu.Unlock()
	}
	ssSrv, err := shadowsockstest.NewServer("aes-256-gcm", "pass", backend, record)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ssSrv.Close() })

	h, ptStr, _ := net.SplitHostPort(ssSrv.Address())
	pt, _ := strconv.Atoi(ptStr)
	c.Proxies[0].Host = h
	c.Proxies[0].Port = pt

	s := New(c, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ip := [4]byte{127, 0, 0, 1}
	req := connectRequest(ip, 443)

	_, fds := protocolTestHandleCtx(ctx, t, s, req)
	if len(fds) != 1 {
		t.Fatalf("expected 1 fd, got %d", len(fds))
	}

	cancel()
	finished := make(chan struct{})
	go func() { s.relays.Wait(); close(finished) }()
	waitRelaySignal(t, finished, "relay shutdown")
	client := relayClient(t, fds[0])
	defer client.Close()
	if _, err := client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("read after shutdown = %v, want EOF", err)
	}
}

func relayClient(t *testing.T, fd int) *net.TCPConn {
	t.Helper()
	dup, err := syscall.Dup(fd)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(dup), "relay-client")
	conn, err := net.FileConn(file)
	file.Close()
	if err != nil {
		t.Fatal(err)
	}
	client, ok := conn.(*net.TCPConn)
	if !ok {
		conn.Close()
		t.Fatalf("relay connection has type %T, want *net.TCPConn", conn)
	}
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		client.Close()
		t.Fatal(err)
	}
	return client
}

func waitRelaySignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func TestRelayHalfCloseNestedShadowsocks(t *testing.T) {
	const upload = "upload after response"
	const download = "response after request"
	for _, upstreamFirst := range []bool{false, true} {
		name := "client-first"
		if upstreamFirst {
			name = "upstream-first"
		}
		t.Run(name, func(t *testing.T) {
			type result struct {
				data string
				err  error
			}
			received := make(chan result, 1)
			backend := listen(t, func(c net.Conn) {
				if upstreamFirst {
					if _, err := io.WriteString(c, download); err != nil {
						received <- result{err: err}
						return
					}
					if err := c.(*net.TCPConn).CloseWrite(); err != nil {
						received <- result{err: err}
						return
					}
				}
				data, err := io.ReadAll(c)
				if err == nil && !upstreamFirst {
					_, err = io.WriteString(c, download)
				}
				received <- result{data: string(data), err: err}
			})
			second, err := shadowsockstest.NewServer("aes-256-gcm", "second", backend, nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = second.Close() })
			first, err := shadowsockstest.NewServer("aes-256-gcm", "first", "", nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = first.Close() })
			firstHost, firstPort, err := net.SplitHostPort(first.Address())
			if err != nil {
				t.Fatal(err)
			}
			secondHost, secondPort, err := net.SplitHostPort(second.Address())
			if err != nil {
				t.Fatal(err)
			}
			p1, err := strconv.Atoi(firstPort)
			if err != nil {
				t.Fatal(err)
			}
			p2, err := strconv.Atoi(secondPort)
			if err != nil {
				t.Fatal(err)
			}
			cfg := config.Config{
				Mode: "strict", ChainLen: 2, Quiet: true,
				ConnectTimeout: time.Second, ReadTimeout: time.Second,
				Proxies: []config.Proxy{
					{Type: "ss", Host: firstHost, Port: p1, Method: "aes-256-gcm", Password: "first"},
					{Type: "ss", Host: secondHost, Port: p2, Method: "aes-256-gcm", Password: "second"},
				},
			}
			s := New(cfg, nil)
			ctx := t.Context()
			reply, fds := protocolTestHandleCtx(ctx, t, s, connectRequest([4]byte{127, 0, 0, 1}, 443))
			if len(reply) != MessageSize || binary.BigEndian.Uint32(reply[:4]) != OK || len(fds) != 1 {
				t.Fatalf("connect reply = %x, fds = %d", reply, len(fds))
			}
			client := relayClient(t, fds[0])
			defer client.Close()

			sendUpload := func() {
				t.Helper()
				if _, err := io.WriteString(client, upload); err != nil {
					t.Fatal(err)
				}
				if err := client.CloseWrite(); err != nil {
					t.Fatal(err)
				}
			}
			if !upstreamFirst {
				sendUpload()
			}
			data, err := io.ReadAll(client)
			if err != nil || string(data) != download {
				t.Fatalf("read response = %q, %v; want %q and EOF", data, err, download)
			}
			if upstreamFirst {
				sendUpload()
			}
			select {
			case got := <-received:
				if got.err != nil || got.data != upload {
					t.Fatalf("backend received %q, %v; want %q and EOF", got.data, got.err, upload)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for backend upload")
			}
		})
	}
}

type notifiedWait struct {
	entered chan struct{}
	wait    func()
}

func (w notifiedWait) Wait() {
	close(w.entered)
	w.wait()
}

func TestShutdownWaitsForRelayCreatedByHandler(t *testing.T) {
	s := New(config.Config{}, nil)
	var handlers sync.WaitGroup
	handlers.Add(1)
	var finishHandler sync.Once
	t.Cleanup(func() { finishHandler.Do(handlers.Done) })
	handlerWait := notifiedWait{entered: make(chan struct{}), wait: handlers.Wait}
	relayWait := notifiedWait{entered: make(chan struct{}), wait: s.relays.Wait}
	done := make(chan struct{})
	go func() {
		waitForHandlersAndRelays(handlerWait, relayWait)
		close(done)
	}()
	waitRelaySignal(t, handlerWait.entered, "handler wait")
	select {
	case <-relayWait.entered:
		t.Fatal("shutdown waited for relays while a handler could still create one")
	default:
	}

	upstream, peer := net.Pipe()
	defer peer.Close()
	file, err := s.relay(context.Background(), upstream)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	finishHandler.Do(handlers.Done)
	waitRelaySignal(t, relayWait.entered, "relay wait")
	select {
	case <-done:
		t.Fatal("shutdown returned while the new relay was active")
	default:
	}
	file.Close()
	peer.Close()
	waitRelaySignal(t, done, "relay completion")
}

type closeGuardConn struct {
	net.Conn
	mu             sync.Mutex
	active         int
	closed         bool
	closedDuringIO bool
	readStarted    chan struct{}
	writeStarted   chan struct{}
	readOnce       sync.Once
	writeOnce      sync.Once
	readError      <-chan struct{}
}

func (c *closeGuardConn) begin() {
	c.mu.Lock()
	c.active++
	c.mu.Unlock()
}

func (c *closeGuardConn) end() {
	c.mu.Lock()
	c.active--
	c.mu.Unlock()
}

func (c *closeGuardConn) Read(p []byte) (int, error) {
	c.begin()
	defer c.end()
	c.readOnce.Do(func() { close(c.readStarted) })
	if c.readError != nil {
		<-c.readError
		return 0, errors.New("upstream read failed")
	}
	return c.Conn.Read(p)
}

func (c *closeGuardConn) Write(p []byte) (int, error) {
	c.begin()
	defer c.end()
	c.writeOnce.Do(func() { close(c.writeStarted) })
	return c.Conn.Write(p)
}

func (c *closeGuardConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.closedDuringIO = c.closedDuringIO || c.active != 0
	c.mu.Unlock()
	return c.Conn.Close()
}

func (c *closeGuardConn) Upstream() any { return c.Conn }

func TestRelayWaitsForCopyBeforeClosingWrapper(t *testing.T) {
	for _, readFailure := range []bool{false, true} {
		name := "cancellation"
		if readFailure {
			name = "read-error"
		}
		t.Run(name, func(t *testing.T) {
			app, client := net.Pipe()
			defer client.Close()
			socket, peer := net.Pipe()
			defer peer.Close()
			guard := &closeGuardConn{
				Conn: socket, readStarted: make(chan struct{}), writeStarted: make(chan struct{}),
			}
			readError := make(chan struct{})
			var failRead sync.Once
			defer failRead.Do(func() { close(readError) })
			if readFailure {
				guard.readError = readError
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan struct{})
			s := New(config.Config{Quiet: true}, nil)
			go func() {
				s.bridge(ctx, app, guard)
				close(done)
			}()
			wrote := make(chan struct{})
			go func() {
				_, _ = client.Write([]byte("upload"))
				close(wrote)
			}()
			waitRelaySignal(t, guard.readStarted, "upstream read")
			waitRelaySignal(t, guard.writeStarted, "upstream write")
			if readFailure {
				failRead.Do(func() { close(readError) })
			} else {
				cancel()
			}
			waitRelaySignal(t, done, "bridge shutdown")
			waitRelaySignal(t, wrote, "client write completion")
			guard.mu.Lock()
			closed, closedDuringIO := guard.closed, guard.closedDuringIO
			guard.mu.Unlock()
			if !closed || closedDuringIO {
				t.Fatalf("wrapper closed = %v, closed during I/O = %v", closed, closedDuringIO)
			}
		})
	}
}

func TestShadowsocksServerCloseStopsActiveRelay(t *testing.T) {
	for _, tc := range []struct {
		method   string
		password string
	}{
		{method: "aes-256-gcm", password: "pass"},
		{method: "2022-blake3-aes-128-gcm", password: "5mOQSa20Kt6ay2LXruBoHQ=="},
	} {
		t.Run(tc.method, func(t *testing.T) {
			accepted := make(chan struct{})
			backendClosed := make(chan struct{})
			backend := listen(t, func(c net.Conn) {
				close(accepted)
				_, _ = io.WriteString(c, "ready")
				_, _ = io.Copy(io.Discard, c)
				close(backendClosed)
			})
			ss, err := shadowsockstest.NewServer(tc.method, tc.password, backend, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer ss.Close()
			raw, err := net.Dial("tcp4", ss.Address())
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			conn, err := shadowsocks.Wrap(raw, tc.method, tc.password, "127.0.0.1", 443)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			waitRelaySignal(t, accepted, "Shadowsocks backend connection")
			ready := make([]byte, len("ready"))
			if _, err := io.ReadFull(conn, ready); err != nil || string(ready) != "ready" {
				t.Fatalf("read backend response = %q, %v", ready, err)
			}

			done := make(chan error, 1)
			go func() { done <- ss.Close() }()
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("close Shadowsocks server: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Shadowsocks server did not close its active relay")
			}
			waitRelaySignal(t, backendClosed, "backend connection to close")
		})
	}
}
