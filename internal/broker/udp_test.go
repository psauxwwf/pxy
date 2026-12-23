package broker

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"pxy/internal/config"
)

func TestEnsureRelayAdvertisesActualClientEndpoint(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	requests := make(chan []byte, 1)
	serverResult := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverResult <- err
			return
		}
		defer conn.Close()
		greeting := make([]byte, 3)
		if _, err := io.ReadFull(conn, greeting); err != nil {
			serverResult <- err
			return
		}
		if !bytes.Equal(greeting, []byte{5, 1, 0}) {
			serverResult <- fmt.Errorf("unexpected greeting %x", greeting)
			return
		}
		if _, err := conn.Write([]byte{5, 0}); err != nil {
			serverResult <- err
			return
		}
		req := make([]byte, 10)
		if _, err := io.ReadFull(conn, req); err != nil {
			serverResult <- err
			return
		}
		requests <- req
		if _, err := conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0x9c, 0x40}); err != nil {
			serverResult <- err
			return
		}
		_, err = io.Copy(io.Discard, conn)
		serverResult <- err
	}()
	c := config.Defaults()
	c.Proxies = []config.Proxy{{Type: "socks5", Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port}}
	c.ConnectTimeout = time.Second
	c.ReadTimeout = time.Second
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &udpAssociation{server: New(c, nil), ctx: ctx, cancel: cancel}
	relay, udp, err := a.ensureRelay(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Control.Close()
	defer udp.Close()
	req := <-requests
	if !bytes.Equal(req[:4], []byte{5, 3, 0, 1}) {
		t.Fatalf("UDP ASSOCIATE header = %x, want 05030001", req[:4])
	}
	ip := net.IP(req[4:8])
	port := int(binary.BigEndian.Uint16(req[8:10]))
	local := udp.LocalAddr().(*net.UDPAddr)
	if !ip.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("advertised client IP = %s, want 127.0.0.1", ip)
	}
	if port == 0 || port != local.Port {
		t.Fatalf("advertised client port = %d, relay socket port = %d", port, local.Port)
	}
	if !local.IP.IsUnspecified() {
		t.Fatalf("relay socket bound to %s, want wildcard IPv4", local.IP)
	}
	if !relay.Server.IP.Equal(net.IPv4(127, 0, 0, 1)) || relay.Server.Port != 40000 {
		t.Fatalf("unexpected relay address %v", relay.Server)
	}
	relay.Control.Close()
	udp.Close()
	select {
	case err := <-serverResult:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("mock SOCKS5 server did not finish")
	}
}

type udpTestProxyResult struct {
	conn net.Conn
	err  error
}

// udpTestStartProxy starts an offline SOCKS5 server that completes one UDP
// ASSOCIATE handshake and hands the live control connection to the test.
func udpTestStartProxy(t *testing.T) (config.Config, <-chan udpTestProxyResult) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	result := make(chan udpTestProxyResult, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			result <- udpTestProxyResult{err: err}
			return
		}
		fail := func(err error) {
			conn.Close()
			result <- udpTestProxyResult{err: err}
		}
		greeting := make([]byte, 3)
		if _, err := io.ReadFull(conn, greeting); err != nil {
			fail(fmt.Errorf("read greeting: %w", err))
			return
		}
		if !bytes.Equal(greeting, []byte{5, 1, 0}) {
			fail(fmt.Errorf("unexpected greeting %x", greeting))
			return
		}
		if _, err := conn.Write([]byte{5, 0}); err != nil {
			fail(fmt.Errorf("write method reply: %w", err))
			return
		}
		req := make([]byte, 10)
		if _, err := io.ReadFull(conn, req); err != nil {
			fail(fmt.Errorf("read UDP ASSOCIATE: %w", err))
			return
		}
		if _, err := conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0x9c, 0x40}); err != nil {
			fail(fmt.Errorf("write UDP ASSOCIATE reply: %w", err))
			return
		}
		result <- udpTestProxyResult{conn: conn}
	}()
	c := config.Defaults()
	c.Proxies = []config.Proxy{{Type: "socks5", Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port}}
	c.ConnectTimeout = time.Second
	c.ReadTimeout = time.Second
	return c, result
}

func udpTestWaitControl(t *testing.T, results <-chan udpTestProxyResult) net.Conn {
	t.Helper()
	select {
	case res := <-results:
		if res.err != nil {
			t.Fatal(res.err)
		}
		t.Cleanup(func() { res.conn.Close() })
		return res.conn
	case <-time.After(2 * time.Second):
		t.Fatal("mock proxy did not complete UDP ASSOCIATE handshake")
		return nil
	}
}

func udpTestWaitAssocWG(t *testing.T, s *Server) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		s.assocWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("association goroutines did not exit")
	}
}

func udpTestNewAssociation(t *testing.T, c config.Config) (*udpAssociation, *os.File, *Server) {
	t.Helper()
	s := New(c, nil)
	ctx := context.Background()
	a, app, err := s.newUDPAssociation(ctx, [4]byte{8, 8, 8, 8}, 53, ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		app.Close()
		s.closeUDPAssociations()
		udpTestWaitAssocWG(t, s)
	})
	return a, app, s
}

func udpTestAssociationCount(s *Server) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.associations)
}

func TestControlEOFClosesUDPAssociation(t *testing.T) {
	c, results := udpTestStartProxy(t)
	a, app, s := udpTestNewAssociation(t, c)
	control := udpTestWaitControl(t, results)

	a.relayMu.Lock()
	relay, relayUDP := a.relay, a.relayUDP
	a.relayMu.Unlock()
	if relay == nil || relayUDP == nil {
		t.Fatal("association has no relay before control EOF")
	}
	if err := control.Close(); err != nil {
		t.Fatal(err)
	}

	select {
	case <-a.ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("control EOF did not close the association")
	}
	udpTestWaitAssocWG(t, s)
	if n := udpTestAssociationCount(s); n != 0 {
		t.Fatalf("registered associations = %d after control EOF, want 0", n)
	}
	a.relayMu.Lock()
	relayAfter, relayUDPAfter := a.relay, a.relayUDP
	a.relayMu.Unlock()
	if relayAfter != nil || relayUDPAfter != nil {
		t.Fatal("relay resources still referenced after control EOF")
	}
	if _, err := relayUDP.WriteToUDP([]byte("x"), relay.Server); err == nil {
		t.Fatal("relay UDP socket is still open after control EOF")
	}
	if _, err := app.Read(make([]byte, 1)); err == nil {
		t.Fatal("application endpoint is still open after control EOF")
	}
}

func TestUDPAssociationCloseClosesControlAndWatcher(t *testing.T) {
	c, results := udpTestStartProxy(t)
	a, app, s := udpTestNewAssociation(t, c)
	control := udpTestWaitControl(t, results)

	a.close()
	a.close()
	udpTestWaitAssocWG(t, s)
	if n := udpTestAssociationCount(s); n != 0 {
		t.Fatalf("registered associations = %d after close, want 0", n)
	}
	if err := control.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := control.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("server control read after association close = %v, want EOF", err)
	}
	if _, err := app.Read(make([]byte, 1)); err == nil {
		t.Fatal("application endpoint is still open after close")
	}
	// Repeated close after all goroutines have exited stays harmless.
	a.close()
}

func TestUDPAssociationConcurrentClose(t *testing.T) {
	c, results := udpTestStartProxy(t)
	a, app, s := udpTestNewAssociation(t, c)
	control := udpTestWaitControl(t, results)

	frame := protocolTestFrame(0, 0, 0, [4]byte{}, []byte("x"))
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(a.close)
	}
	wg.Go(func() { control.Close() })
	wg.Go(func() {
		for range 8 {
			_, _ = app.Write(frame)
		}
	})
	wg.Wait()
	udpTestWaitAssocWG(t, s)
	if n := udpTestAssociationCount(s); n != 0 {
		t.Fatalf("registered associations = %d after concurrent close, want 0", n)
	}
	a.close()
}
