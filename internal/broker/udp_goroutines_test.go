package broker

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"pxy/internal/config"
)

// The waiter starts before lazy direct socket creation and an asynchronous
// DNS-over-TCP exchange: readApp keeps the group nonempty while it registers
// the direct reader and starts the exchange goroutine.
func TestUDPGoroutinesLazyStartAndApplicationEOF(t *testing.T) {
	p := udpDNSTestStartHold(t, "http")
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
	if _, err := app.Write(protocolTestFrame(udpFlagDest, 0, 53, [4]byte{8, 8, 8, 8}, []byte("dns"))); err != nil {
		t.Fatal(err)
	}
	if got := udpDNSTestWaitTarget(t, p); got != "8.8.8.8:53" {
		t.Fatalf("HTTP CONNECT target = %q, want 8.8.8.8:53", got)
	}
	if got := udpDNSTestWaitQuery(t, p); string(got) != "dns" {
		t.Fatalf("DNS-over-TCP query = %q, want dns", got)
	}

	a.directMu.Lock()
	direct := a.directUDP
	a.directMu.Unlock()
	if direct == nil {
		t.Fatal("lazy direct UDP reader did not acquire its socket")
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
}

// Cancellation is the dead marker even when close is waiting on a resource
// lock. A later lazy start must not install a socket or register a reader.
func TestUDPGoroutinesStartAfterCancellation(t *testing.T) {
	a, _, s := udpTestNewAssociationTo(t, config.Defaults(), nil, [4]byte{}, 0)
	a.directMu.Lock()
	closed := make(chan struct{})
	go func() { a.close(); close(closed) }()
	select {
	case <-a.ctx.Done():
	case <-time.After(2 * time.Second):
		a.directMu.Unlock()
		t.Fatal("close did not cancel association")
	}
	result := make(chan error, 1)
	go func() {
		result <- a.sendDirect("127.0.0.1", 53, nil)
	}()
	a.directMu.Unlock()
	if err := udpLifecycleWait(t, result); !errors.Is(err, context.Canceled) {
		t.Fatalf("lazy start after cancellation = %v, want context canceled", err)
	}
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("close did not finish")
	}
	udpTestWaitAssocWG(t, s)
	a.directMu.Lock()
	direct := a.directUDP
	a.directMu.Unlock()
	if direct != nil {
		t.Fatal("a direct socket was created after cancellation")
	}
}

func TestUDPGoroutinesParentCancellationRequiresClose(t *testing.T) {
	s := New(config.Defaults(), nil)
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, app, err := s.newUDPAssociation(parent, [4]byte{}, 0)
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
	a, app, s := udpTestNewAssociationTo(t, udpTestDirectConfig(), nil, [4]byte{}, 0)
	socket := udpTestListenUDP(t, net.IPv4(127, 0, 0, 1))
	done := make(chan struct{})
	go func() { a.readDirect(socket); close(done) }()
	if err := socket.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("UDP reader did not exit after socket close")
	}
	select {
	case <-a.ctx.Done():
		t.Fatal("UDP read error closed the association")
	default:
	}
	if udpTestAssociationCount(s) != 1 {
		t.Fatal("UDP read error removed the live association")
	}
	if err := app.Close(); err != nil {
		t.Fatal(err)
	}
	udpTestWaitAssocWG(t, s)
	if udpTestAssociationCount(s) != 0 {
		t.Fatal("application EOF did not remove the association")
	}
}
