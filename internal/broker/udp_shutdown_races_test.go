package broker

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"testing"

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

// A close winner is held at directMu while other closes and both Serve shutdown
// triggers contend. No closer may return before that winner completes cleanup.
func TestUDPShutdownConcurrentRepeatedClose(t *testing.T) {
	c := config.Defaults()
	c.LocalNets = []config.LocalNet{{IP: net.IPv4(127, 0, 0, 1).To4(), Mask: net.IPv4(255, 255, 255, 255).To4()}}
	s := New(c, nil)
	listener := serveShutdownListener(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	served := make(chan error, 1)
	go func() { served <- s.Serve(ctx, listener) }()
	app := udpShutdownAssociation(t, listener, 53)
	a := udpShutdownOnlyAssociation(t, s)
	target := udpTestListenUDP(t, net.IPv4(127, 0, 0, 1))
	if err := a.sendDirect("127.0.0.1", target.LocalAddr().(*net.UDPAddr).Port, []byte("direct")); err != nil {
		t.Fatal(err)
	}
	protocolTestRecvUDP(t, target, []byte("direct"))
	a.directMu.Lock()
	directUDP := a.directUDP
	a.directMu.Unlock()
	if directUDP == nil {
		t.Fatal("expected live direct socket")
	}

	a.directMu.Lock()
	locked := true
	defer func() {
		if locked {
			a.directMu.Unlock()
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
	// The winning close and competing closes cannot complete until directMu is released.
	select {
	case <-first:
		t.Fatal("first close returned while directMu was held")
	default:
	}
	select {
	case <-closeReturned:
		t.Fatal("competing close returned while directMu was held")
	default:
	}
	a.directMu.Unlock()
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
	a.directMu.Lock()
	remainingDirect := a.directUDP
	a.directMu.Unlock()
	if remainingDirect != nil {
		t.Fatal("association retains closed sockets")
	}
	if _, err := directUDP.WriteToUDP(nil, target.LocalAddr().(*net.UDPAddr)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("direct UDP after shutdown = %v, want closed", err)
	}
	udpTestExpectDeadEndpoint(t, app, protocolTestFrame(0, 0, 0, [4]byte{}, nil))
}

// The DNS-over-TCP exchange runs inside the already registered association's
// reader goroutine; shutdown must cancel it and close the direct UDP socket.
func TestUDPShutdownDuringLazyDNSOverTCPExchange(t *testing.T) {
	for _, shutdown := range []string{"context", "listener"} {
		t.Run(shutdown, func(t *testing.T) {
			p := udpDNSTestStartHold(t, "http")
			c := p.config
			c.LocalNets = []config.LocalNet{{IP: net.IPv4(127, 0, 0, 1).To4(), Mask: net.IPv4(255, 255, 255, 255).To4()}}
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
			frame := protocolTestFrame(udpFlagDest, 0, 53, [4]byte{8, 8, 8, 8}, []byte("proxy"))
			udpTestAppSend(t, app, frame)
			if got := udpDNSTestWaitTarget(t, p); got != "8.8.8.8:53" {
				t.Fatalf("HTTP CONNECT target = %q, want 8.8.8.8:53", got)
			}
			if got := udpDNSTestWaitQuery(t, p); string(got) != "proxy" {
				t.Fatalf("DNS-over-TCP query = %q, want proxy", got)
			}
			if n := udpTestAssociationCount(s); n != 1 {
				t.Fatalf("associations during exchange = %d, want 1", n)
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
			if _, err := directUDP.WriteToUDP(nil, target.LocalAddr().(*net.UDPAddr)); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("direct UDP after shutdown = %v, want closed", err)
			}
			udpTestExpectDeadEndpoint(t, app, frame)
			if udpTestAssociationCount(s) != 0 {
				t.Fatal("association survived shutdown")
			}
		})
	}
}
