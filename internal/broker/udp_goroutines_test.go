package broker

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"pxy/internal/config"
)

// The waiter starts before lazy direct/relay creation: readApp keeps the group
// nonempty while it registers the other readers.
func TestUDPGoroutinesLazyStartAndApplicationEOF(t *testing.T) {
	p := udpTestStartRelayProxy(t)
	c := p.config
	c.LocalNets = []config.LocalNet{{IP: net.IPv4(127, 0, 0, 1).To4(), Mask: net.IPv4(255, 255, 255, 255).To4()}}
	target := udpTestListenUDP(t, net.IPv4(127, 0, 0, 1))
	a, app, s := udpTestNewAssociationTo(t, c, nil, [4]byte{}, 0)

	waiting, done := make(chan struct{}), make(chan struct{})
	go func() {
		close(waiting)
		s.assocWG.Wait()
		close(done)
	}()
	<-waiting
	select {
	case <-done:
		t.Fatal("wait returned while readApp was alive")
	default:
	}

	directPort := target.LocalAddr().(*net.UDPAddr).Port
	if _, err := app.Write(protocolTestFrame(udpFlagDest, 0, uint16(directPort), [4]byte{127, 0, 0, 1}, []byte("direct"))); err != nil {
		t.Fatal(err)
	}
	protocolTestRecvUDP(t, target, []byte("direct"))
	if _, err := app.Write(protocolTestFrame(udpFlagDest, 0, 53, [4]byte{127, 0, 0, 2}, []byte("relay"))); err != nil {
		t.Fatal(err)
	}
	control := udpTestWaitControl(t, p.control)
	udpTestRelayDatagram(t, p.relay, "127.0.0.2", 53, []byte("relay"))

	a.directMu.Lock()
	direct := a.directUDP
	a.directMu.Unlock()
	a.relayMu.Lock()
	relay := a.relayUDP
	a.relayMu.Unlock()
	if direct == nil || relay == nil {
		t.Fatal("lazy UDP readers did not acquire their sockets")
	}
	select {
	case <-done:
		t.Fatal("wait returned while association goroutines were alive")
	default:
	}
	if err := app.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("wait did not return after application EOF")
	}
	if udpTestAssociationCount(s) != 0 {
		t.Fatal("association remains registered after its goroutines exited")
	}
	if _, err := direct.WriteToUDP(nil, target.LocalAddr().(*net.UDPAddr)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("direct socket after EOF: %v", err)
	}
	if _, err := relay.WriteToUDP(nil, p.relay.LocalAddr().(*net.UDPAddr)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("relay socket after EOF: %v", err)
	}
	if err := control.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := control.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("control read after application EOF: %v, want EOF", err)
	}
}

// Cancellation is the dead marker even when close is waiting on a resource
// lock. A later lazy start must not install a socket or register a reader.
func TestUDPGoroutinesStartAfterCancellation(t *testing.T) {
	for _, resource := range []string{"direct", "relay"} {
		t.Run(resource, func(t *testing.T) {
			p := udpTestStartRelayProxy(t)
			a, _, s := udpTestNewAssociationTo(t, p.config, nil, [4]byte{}, 0)
			mu := &a.directMu
			if resource == "relay" {
				mu = &a.relayMu
			}
			mu.Lock()
			closed := make(chan struct{})
			go func() { a.close(); close(closed) }()
			select {
			case <-a.ctx.Done():
			case <-time.After(2 * time.Second):
				mu.Unlock()
				t.Fatal("close did not cancel association")
			}
			result := make(chan error, 1)
			go func() {
				if resource == "direct" {
					result <- a.sendDirect("127.0.0.1", 53, nil)
				} else {
					_, _, err := a.ensureRelay(context.Background())
					result <- err
				}
			}()
			mu.Unlock()
			if err := udpLifecycleWait(t, result); !errors.Is(err, context.Canceled) {
				t.Fatalf("lazy start after cancellation = %v, want context canceled", err)
			}
			select {
			case <-closed:
			case <-time.After(2 * time.Second):
				t.Fatal("close did not finish")
			}
			udpTestWaitAssocWG(t, s)
			if a.directUDP != nil || a.relayUDP != nil || p.dials.Load() != 0 {
				t.Fatal("a resource was created after cancellation")
			}
		})
	}
}

func TestUDPGoroutinesParentCancellationRequiresClose(t *testing.T) {
	s := New(config.Defaults(), nil)
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, app, err := s.newUDPAssociation(parent, [4]byte{}, 0, parent)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		app.Close()
		a.close()
		udpTestWaitAssocWG(t, s)
	})
	cancel()
	<-a.ctx.Done()
	if _, err := app.Write(protocolTestFrame(0, 0, 0, [4]byte{}, nil)); err != nil {
		t.Fatalf("parent cancellation unexpectedly closed the application endpoint: %v", err)
	}
	if udpTestAssociationCount(s) != 1 {
		t.Fatal("parent cancellation unexpectedly removed the association")
	}
	a.close()
	udpTestWaitAssocWG(t, s)
	if udpTestAssociationCount(s) != 0 {
		t.Fatal("explicit close did not remove the canceled association")
	}
}

func TestUDPGoroutinesUDPReadErrorDoesNotCloseAssociation(t *testing.T) {
	p := udpTestStartRelayProxy(t)
	a, app, s := udpTestNewAssociation(t, p.config)
	control := udpTestWaitControl(t, p.control)
	a.relayMu.Lock()
	relayServer := a.relay.Server
	a.relayMu.Unlock()
	for _, reader := range []struct {
		name string
		read func(*net.UDPConn)
	}{
		{"direct", func(udp *net.UDPConn) { a.readDirect(udp) }},
		{"relay", func(udp *net.UDPConn) { a.readRelay(udp, relayServer) }},
	} {
		t.Run(reader.name, func(t *testing.T) {
			socket := udpTestListenUDP(t, net.IPv4(127, 0, 0, 1))
			done := make(chan struct{})
			go func() { reader.read(socket); close(done) }()
			if err := socket.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("UDP reader did not exit after socket close")
			}
		})
	}
	select {
	case <-a.ctx.Done():
		t.Fatal("UDP read error closed the association")
	default:
	}
	if udpTestAssociationCount(s) != 1 {
		t.Fatal("UDP read error removed the live association")
	}
	// A control EOF is fatal even though UDP read errors were not.
	if err := control.Close(); err != nil {
		t.Fatal(err)
	}
	udpTestWaitAssocWG(t, s)
	if udpTestAssociationCount(s) != 0 {
		t.Fatal("control EOF did not remove the association")
	}
	if _, err := app.Read(make([]byte, 1)); err == nil {
		t.Fatal("application endpoint survived control EOF")
	}
}
