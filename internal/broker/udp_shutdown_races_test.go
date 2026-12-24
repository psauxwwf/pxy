package broker

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"pxy/internal/config"
)

func udpShutdownAssociation(t *testing.T, listener *net.UnixListener, port uint16) *net.UnixConn {
	t.Helper()
	client := serveShutdownDial(t, listener)
	req := make([]byte, MessageSize)
	req[0], req[1] = Version, ConnectUDP
	binary.BigEndian.PutUint16(req[2:4], port)
	if port != 0 {
		copy(req[4:8], []byte{8, 8, 8, 8})
	}
	if _, err := client.Write(req); err != nil {
		t.Fatal(err)
	}
	return serveShutdownReceiveFD(t, client)
}

func udpShutdownOnlyAssociation(t *testing.T, s *Server) *udpAssociation {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.associations) != 1 {
		t.Fatalf("registered associations = %d, want 1", len(s.associations))
	}
	for _, a := range s.associations {
		return a
	}
	panic("unreachable")
}

// A close winner is held at relayMu while other closes and both Serve shutdown
// triggers contend. No closer may return before that winner completes cleanup.
func TestUDPShutdownConcurrentRepeatedClose(t *testing.T) {
	p := udpTestStartRelayProxy(t)
	s := New(p.config, nil)
	listener := serveShutdownListener(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	served := make(chan error, 1)
	go func() { served <- s.Serve(ctx, listener) }()
	app := udpShutdownAssociation(t, listener, 53)
	a := udpShutdownOnlyAssociation(t, s)
	control := udpTestWaitControl(t, p.control)
	a.relayMu.Lock()
	relay, relayUDP := a.relay, a.relayUDP
	a.relayMu.Unlock()
	target := udpTestListenUDP(t, net.IPv4(127, 0, 0, 1))
	if err := a.sendDirect("127.0.0.1", target.LocalAddr().(*net.UDPAddr).Port, []byte("direct")); err != nil {
		t.Fatal(err)
	}
	protocolTestRecvUDP(t, target, []byte("direct"))
	a.directMu.Lock()
	directUDP := a.directUDP
	a.directMu.Unlock()
	if relay == nil || relayUDP == nil || directUDP == nil {
		t.Fatal("expected live relay and direct sockets")
	}

	a.relayMu.Lock()
	locked := true
	defer func() {
		if locked {
			a.relayMu.Unlock()
		}
	}()
	first := make(chan struct{})
	go func() { a.close(); close(first) }()
	serveShutdownWait(t, a.ctx.Done(), "first close cancellation")

	const closers = 16
	ready := make(chan struct{}, closers+2)
	start := make(chan struct{})
	calling := make(chan struct{}, closers+1)
	returned := make(chan struct{}, closers+2)
	closeReturned := make(chan struct{}, closers+1)
	shutdownStarted := make(chan struct{})
	var wg sync.WaitGroup
	for range closers {
		wg.Go(func() {
			ready <- struct{}{}
			<-start
			calling <- struct{}{}
			a.close()
			closeReturned <- struct{}{}
			returned <- struct{}{}
		})
	}
	wg.Go(func() {
		ready <- struct{}{}
		<-start
		calling <- struct{}{}
		s.closeUDPAssociations()
		closeReturned <- struct{}{}
		returned <- struct{}{}
	})
	wg.Go(func() {
		ready <- struct{}{}
		<-start
		cancel()
		listener.Close()
		close(shutdownStarted)
		returned <- struct{}{}
	})
	for range closers + 2 {
		serveShutdownWait(t, ready, "shutdown participant ready")
	}
	close(start)
	for range closers + 1 {
		serveShutdownWait(t, calling, "close participant calling")
	}
	serveShutdownWait(t, shutdownStarted, "Serve shutdown triggers")
	// The winning close and competing closes cannot complete until relayMu is released.
	select {
	case <-first:
		t.Fatal("first close returned while relayMu was held")
	default:
	}
	select {
	case <-closeReturned:
		t.Fatal("competing close returned while relayMu was held")
	default:
	}
	a.relayMu.Unlock()
	locked = false
	serveShutdownWait(t, first, "first close completion")
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	serveShutdownWait(t, done, "concurrent closers and shutdown")
	if len(returned) != closers+2 {
		t.Fatalf("completed shutdown participants = %d, want %d", len(returned), closers+2)
	}
	if err := udpLifecycleWait(t, served); err != nil {
		t.Fatal(err)
	}
	udpTestWaitAssocWG(t, s)
	again := make(chan struct{})
	go func() { a.close(); s.closeUDPAssociations(); close(again) }()
	serveShutdownWait(t, again, "repeated close after shutdown")
	if n := udpTestAssociationCount(s); n != 0 {
		t.Fatalf("registered associations = %d, want 0", n)
	}
	a.relayMu.Lock()
	remainingRelay, remainingRelayUDP := a.relay, a.relayUDP
	a.relayMu.Unlock()
	a.directMu.Lock()
	remainingDirect := a.directUDP
	a.directMu.Unlock()
	if remainingRelay != nil || remainingRelayUDP != nil || remainingDirect != nil {
		t.Fatal("association retains closed sockets")
	}
	if _, err := relayUDP.WriteToUDP(nil, relay.Server); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("relay UDP after shutdown = %v, want closed", err)
	}
	if _, err := directUDP.WriteToUDP(nil, target.LocalAddr().(*net.UDPAddr)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("direct UDP after shutdown = %v, want closed", err)
	}
	if err := control.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := control.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("control after shutdown = %v, want EOF", err)
	}
	udpTestExpectDeadEndpoint(t, app, protocolTestFrame(0, 0, 0, [4]byte{}, nil))
}

// Unlike the eager handshake in TestUDPRelayBrokerCancellationDuringHandshake,
// this handshake runs inside the already registered association's readApp.
func TestUDPShutdownDuringLazyRelayHandshake(t *testing.T) {
	for _, shutdown := range []string{"context", "listener"} {
		t.Run(shutdown, func(t *testing.T) {
			proxy, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { proxy.Close() })
			if err := proxy.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			c := config.Defaults()
			c.Proxies = []config.Proxy{{Type: "socks5", Host: "127.0.0.1", Port: proxy.Addr().(*net.TCPAddr).Port}}
			c.ConnectTimeout, c.ReadTimeout = time.Second, 10*time.Second
			c.DNSOverTCP = false
			s := New(c, nil)
			listener := serveShutdownListener(t)
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			served := make(chan error, 1)
			go func() { served <- s.Serve(ctx, listener) }()
			app := udpShutdownAssociation(t, listener, 0)
			a := udpShutdownOnlyAssociation(t, s)
			target := udpTestListenUDP(t, net.IPv4(127, 0, 0, 1))
			if err := a.sendDirect("127.0.0.1", target.LocalAddr().(*net.UDPAddr).Port, []byte("direct")); err != nil {
				t.Fatal(err)
			}
			protocolTestRecvUDP(t, target, []byte("direct"))
			a.directMu.Lock()
			directUDP := a.directUDP
			a.directMu.Unlock()
			before := udpLifecycleSockets(t)
			frame := protocolTestFrame(udpFlagDest, 0, 53, [4]byte{8, 8, 8, 8}, []byte("proxy"))
			udpTestAppSend(t, app, frame)
			control, err := proxy.Accept()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { control.Close() })
			if err := control.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(control, make([]byte, 3)); err != nil {
				t.Fatal(err)
			}
			inode := udpLifecycleNewSocket(t, before)
			if n := udpTestAssociationCount(s); n != 1 {
				t.Fatalf("associations during handshake = %d, want 1", n)
			}
			if shutdown == "context" {
				cancel()
			} else if err := listener.Close(); err != nil {
				t.Fatal(err)
			}
			if err := udpLifecycleWait(t, served); err != nil {
				t.Fatal(err)
			}
			udpTestWaitAssocWG(t, s)
			if _, err := control.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatalf("control after canceled handshake = %v, want EOF", err)
			}
			udpLifecycleClosed(t, inode)
			if _, err := directUDP.WriteToUDP(nil, target.LocalAddr().(*net.UDPAddr)); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("direct UDP after shutdown = %v, want closed", err)
			}
			udpTestExpectDeadEndpoint(t, app, frame)
			a.relayMu.Lock()
			relay, relayUDP := a.relay, a.relayUDP
			a.relayMu.Unlock()
			if relay != nil || relayUDP != nil || udpTestAssociationCount(s) != 0 {
				t.Fatal("relay or association survived shutdown")
			}
		})
	}
}
