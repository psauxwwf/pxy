package broker

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"slices"
	"sort"
	"sync"
	"testing"
	"time"
)

// udpTestWaitGoroutines fails the test unless the process-wide goroutine count
// returns to baseline within a bounded time. Teardown closes sockets and lets
// readers exit asynchronously, so the count is sampled with retries instead of
// once. On failure the live stacks are printed to make a leak actionable.
func udpTestWaitGoroutines(t *testing.T, baseline int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		n := runtime.NumGoroutine()
		if n <= baseline {
			return
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			buf = buf[:runtime.Stack(buf, true)]
			t.Fatalf("goroutine count %d did not return to baseline %d:\n%s", n, baseline, buf)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// udpTestPayloadSet reads count datagrams from conn and returns their payloads
// sorted, so a test can compare the whole set without depending on the order
// in which parallel associations transmit.
func udpTestPayloadSet(t *testing.T, conn *net.UDPConn, count int) []string {
	t.Helper()
	got := make([]string, 0, count)
	buf := make([]byte, udpMaxDatagram)
	for range count {
		if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("datagram %d of %d: %v", len(got)+1, count, err)
		}
		got = append(got, string(buf[:n]))
	}
	sort.Strings(got)
	return got
}

// TestUDPParallelAssociationsConcurrentTeardown keeps several associations
// alive at the same time, each with its own socketpair, SOCKS5 control
// connection and relay socket, checks that their traffic stays isolated, then
// closes the different associations concurrently — racing per-association
// close, application EOF and a registry-wide close — and verifies complete
// teardown without leaked goroutines (TODO 14.8). Only the loopback mock
// proxy is used: no Internet and no external proxy.
func TestUDPParallelAssociationsConcurrentTeardown(t *testing.T) {
	baseline := runtime.NumGoroutine()
	// Registered first so it runs after every other cleanup, in particular
	// after the mock proxy accept loop has exited.
	t.Cleanup(func() { udpTestWaitGoroutines(t, baseline) })
	p := udpTestStartRelayProxy(t)
	const n = 8
	s := New(p.config, nil)
	files := make([]*os.File, n)
	t.Cleanup(func() {
		for _, f := range files {
			if f != nil {
				f.Close()
			}
		}
		s.closeUDPAssociations()
		udpTestWaitAssocWG(t, s)
	})

	type parallelAssociation struct {
		a        *udpAssociation
		app      *net.UnixConn
		target   *net.UDPConn
		relayUDP *net.UDPConn
		relaySrv *net.UDPAddr
		direct   *net.UDPConn
		src      *net.UDPAddr
	}
	assocs := make([]parallelAssociation, n)
	// Sequential creation with an initial default: every UDP ASSOCIATE
	// handshake completes before the next association is created, so all n
	// relays are simultaneously alive afterwards. Concurrent creation and
	// identifier uniqueness are separate Stage 7.3 tests.
	for i := range assocs {
		a, file, err := s.newUDPAssociation(context.Background(), [4]byte{8, 8, 8, 8}, 53, context.Background())
		if err != nil {
			t.Fatal(err)
		}
		files[i] = file
		assocs[i].a = a
		assocs[i].app = udpTestAppConn(t, file)
		assocs[i].target = udpTestListenUDP(t, net.IPv4(127, 0, 0, 2))
		a.relayMu.Lock()
		assocs[i].relayUDP, assocs[i].relaySrv = a.relayUDP, a.relay.Server
		a.relayMu.Unlock()
		if assocs[i].relayUDP == nil {
			t.Fatal("eager association has no relay socket")
		}
	}
	// Every association has its own registered identifier, broker endpoint
	// name and relay socket, all live at the same time.
	ids := make(map[uint64]bool, n)
	for _, as := range assocs {
		if ids[as.a.id] {
			t.Fatalf("duplicate association id %d", as.a.id)
		}
		ids[as.a.id] = true
	}
	// The first handshake lands on control, the rest on extra.
	controls := []net.Conn{udpTestWaitControl(t, p.control)}
	for range n - 1 {
		controls = append(controls, udpTestWaitControl(t, p.extra))
	}
	if dials := p.dials.Load(); dials != n {
		t.Fatalf("proxy dials = %d, want %d", dials, n)
	}

	// Each association sends through its own relay to its own target and
	// receives its own reply; parallel associations never exchange datagrams.
	for i, as := range assocs {
		port := as.target.LocalAddr().(*net.UDPAddr).Port
		query := []byte(fmt.Sprintf("query-%d", i))
		udpTestAppSend(t, as.app, protocolTestFrame(udpFlagDest, 0, uint16(port), [4]byte{127, 0, 0, 2}, query))
		src := udpTestRelayDatagram(t, p.relay, "127.0.0.2", port, query)
		assocs[i].src = src
		reply := []byte(fmt.Sprintf("reply-%d", i))
		if _, err := p.relay.WriteToUDP(socks5UDPDatagram("127.0.0.2", port, reply), src); err != nil {
			t.Fatal(err)
		}
		flags, _, gotPort, gotIP, payload := protocolTestDecodeFrame(t, udpTestAppRecv(t, as.app))
		if flags != 0 || gotPort != uint16(port) || gotIP != [4]byte{127, 0, 0, 2} || string(payload) != string(reply) {
			t.Fatalf("association %d reply frame = flags %d, %v:%d, %q; want %v:%d %q",
				i, flags, gotIP, gotPort, payload, [4]byte{127, 0, 0, 2}, port, reply)
		}
	}

	// Every association also holds a live direct socket; their datagrams all
	// reach one shared local target with per-association payloads.
	directTarget := udpTestListenUDP(t, net.IPv4(127, 0, 0, 1))
	directPort := directTarget.LocalAddr().(*net.UDPAddr).Port
	want := make([]string, 0, n)
	for i, as := range assocs {
		payload := []byte(fmt.Sprintf("direct-%d", i))
		if err := as.a.sendDirect("127.0.0.1", directPort, payload); err != nil {
			t.Fatal(err)
		}
		want = append(want, string(payload))
		as.a.directMu.Lock()
		assocs[i].direct = as.a.directUDP
		as.a.directMu.Unlock()
		if assocs[i].direct == nil {
			t.Fatalf("association %d has no direct socket", i)
		}
	}
	if got := udpTestPayloadSet(t, directTarget, n); !slices.Equal(got, want) {
		t.Fatalf("direct payloads = %v, want %v", got, want)
	}

	// One more relay reply for association 0 stays queued and unread, so the
	// concurrent teardown must not discard frames already delivered to the
	// application endpoint.
	pending := []byte("pending-0")
	pendingPort := assocs[0].target.LocalAddr().(*net.UDPAddr).Port
	if _, err := p.relay.WriteToUDP(socks5UDPDatagram("127.0.0.2", pendingPort, pending), assocs[0].src); err != nil {
		t.Fatal(err)
	}
	udpTestWaitQueued(t, assocs[0].app)

	// Application EOF races broker-side close on association 1: closing every
	// descriptor of the application endpoint ends readApp, whose deferred
	// close contends with the explicit close on closeOnce.
	eofAssoc := assocs[1]
	var eofWG sync.WaitGroup
	eofWG.Go(func() {
		if err := files[1].Close(); err != nil {
			t.Error(err)
		}
		eofAssoc.app.Close()
	})
	eofWG.Go(func() { eofAssoc.a.close() })
	eofWG.Wait()
	if _, err := eofAssoc.app.Write(nil); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed application endpoint write = %v, want closed connection", err)
	}

	// Concurrent teardown of the remaining associations: per-association
	// close and a registry-wide close race each other, and application frames
	// race the close on every association except 0, whose queued reply must
	// survive teardown and stay readable.
	var wg sync.WaitGroup
	for i, as := range assocs {
		if i == 1 {
			continue
		}
		if i > 1 {
			wg.Go(func() {
				frame := protocolTestFrame(udpFlagDest, 0, 53, [4]byte{8, 8, 8, 8}, []byte("late"))
				for range 4 {
					_, _ = as.app.Write(frame) // Fails once the endpoint is closed.
				}
			})
		}
		wg.Go(func() { as.a.close() })
	}
	wg.Go(s.closeUDPAssociations)
	wg.Wait()

	// Repeated teardown after everything closed stays harmless.
	s.closeUDPAssociations()
	s.closeUDPAssociations()
	assocs[0].a.close()
	eofAssoc.a.close()

	udpTestWaitAssocWG(t, s)
	if count := udpTestAssociationCount(s); count != 0 {
		t.Fatalf("registered associations = %d after concurrent teardown, want 0", count)
	}
	for i, as := range assocs {
		if err := as.a.ctx.Err(); !errors.Is(err, context.Canceled) {
			t.Fatalf("association %d context = %v, want canceled", i, err)
		}
		if _, err := as.relayUDP.WriteToUDP(nil, as.relaySrv); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("association %d relay UDP write = %v, want closed socket", i, err)
		}
		if _, err := as.direct.WriteToUDP(nil, directTarget.LocalAddr().(*net.UDPAddr)); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("association %d direct UDP write = %v, want closed socket", i, err)
		}
	}
	// The frame queued before teardown is still delivered; the endpoint then
	// behaves as dead for both directions. Association 1's endpoint is closed
	// at the application level and was checked above.
	flags, _, gotPort, gotIP, payload := protocolTestDecodeFrame(t, udpTestAppRecv(t, assocs[0].app))
	if flags != 0 || gotPort != uint16(pendingPort) || gotIP != [4]byte{127, 0, 0, 2} || string(payload) != string(pending) {
		t.Fatalf("queued frame = flags %d, %v:%d, %q; want %v:%d %q",
			flags, gotIP, gotPort, payload, [4]byte{127, 0, 0, 2}, pendingPort, pending)
	}
	for i, as := range assocs {
		if i == 1 {
			continue
		}
		udpTestExpectDeadEndpoint(t, as.app, protocolTestFrame(0, 0, 0, [4]byte{}, nil))
	}
	for _, control := range controls {
		if err := control.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := control.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("proxy control read after teardown = %v, want EOF", err)
		}
	}
}

// TestServeCancellationWithParallelAssociations cancels the Serve context
// while several associations simultaneously hold open relays and direct
// sockets with datagrams in flight in both directions. Serve must run its
// shutdown sequence to the end: every association is closed, reply frames
// queued before cancellation are still delivered, every proxy control
// connection sees EOF, all sockets close and no goroutine is left over
// (TODO 14.8). The mock SOCKS5 proxy keeps the test offline.
func TestServeCancellationWithParallelAssociations(t *testing.T) {
	baseline := runtime.NumGoroutine()
	t.Cleanup(func() { udpTestWaitGoroutines(t, baseline) })
	p := udpTestStartRelayProxy(t)
	s := New(p.config, nil)
	listener := serveShutdownListener(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	served := make(chan error, 1)
	go func() { served <- s.Serve(ctx, listener) }()

	const n = 6
	clients := make([]*net.UnixConn, n)
	for i := range clients {
		clients[i] = serveShutdownDial(t, listener)
	}
	req := make([]byte, MessageSize)
	req[0], req[1] = Version, ConnectUDP
	binary.BigEndian.PutUint16(req[2:4], 53)
	copy(req[4:8], []byte{8, 8, 8, 8})
	for _, client := range clients {
		if _, err := client.Write(req); err != nil {
			t.Fatal(err)
		}
	}
	// An initial default makes every request perform its UDP ASSOCIATE before
	// the reply, so all n relays are open once the descriptors arrive.
	apps := make([]*net.UnixConn, n)
	names := make([]string, n)
	for i := range clients {
		apps[i] = serveShutdownReceiveFD(t, clients[i])
		names[i] = apps[i].LocalAddr().String()
	}
	s.mu.Lock()
	if len(s.associations) != n {
		s.mu.Unlock()
		t.Fatalf("registered associations = %d, want %d", len(s.associations), n)
	}
	byID := make(map[uint64]*udpAssociation, n)
	for id, a := range s.associations {
		byID[id] = a
	}
	s.mu.Unlock()
	assocs := make([]*udpAssociation, n)
	prefix := fmt.Sprintf("@pxy-u-%s-", s.token)
	for i, name := range names {
		var id uint64
		if _, err := fmt.Sscanf(name, prefix+"%d-a", &id); err != nil {
			t.Fatalf("application endpoint name %q: %v", name, err)
		}
		a, ok := byID[id]
		if !ok || a.app.LocalAddr().String() != fmt.Sprintf("%s%d-b", prefix, id) {
			t.Fatalf("no registered association for endpoint %q", name)
		}
		assocs[i] = a
	}
	controls := []net.Conn{udpTestWaitControl(t, p.control)}
	for range n - 1 {
		controls = append(controls, udpTestWaitControl(t, p.extra))
	}
	if dials := p.dials.Load(); dials != n {
		t.Fatalf("proxy dials = %d, want %d", dials, n)
	}
	relayUDPs := make([]*net.UDPConn, n)
	relaySrvs := make([]*net.UDPAddr, n)
	for i, a := range assocs {
		a.relayMu.Lock()
		relayUDPs[i], relaySrvs[i] = a.relayUDP, a.relay.Server
		a.relayMu.Unlock()
		if relayUDPs[i] == nil {
			t.Fatalf("association %d has no relay socket", i)
		}
	}

	// Every association also owns a live direct socket.
	directTarget := udpTestListenUDP(t, net.IPv4(127, 0, 0, 1))
	directPort := directTarget.LocalAddr().(*net.UDPAddr).Port
	directUDPs := make([]*net.UDPConn, n)
	want := make([]string, 0, n)
	for i, a := range assocs {
		payload := []byte(fmt.Sprintf("direct-%d", i))
		if err := a.sendDirect("127.0.0.1", directPort, payload); err != nil {
			t.Fatal(err)
		}
		want = append(want, string(payload))
		a.directMu.Lock()
		directUDPs[i] = a.directUDP
		a.directMu.Unlock()
		if directUDPs[i] == nil {
			t.Fatalf("association %d has no direct socket", i)
		}
	}
	if got := udpTestPayloadSet(t, directTarget, n); !slices.Equal(got, want) {
		t.Fatalf("direct payloads = %v, want %v", got, want)
	}

	// Application -> relay datagrams in flight on every parallel association,
	// using the association default destination.
	wantQueries := make([]string, 0, n)
	for i, app := range apps {
		query := []byte(fmt.Sprintf("query-%d", i))
		udpTestAppSend(t, app, protocolTestFrame(0, 0, 0, [4]byte{}, query))
		wantQueries = append(wantQueries, string(query))
	}
	buf := make([]byte, udpMaxDatagram)
	srcs := make(map[string]*net.UDPAddr, n)
	gotQueries := make([]string, 0, n)
	for range n {
		if err := p.relay.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		m, src, err := p.relay.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("relay datagram %d of %d: %v", len(gotQueries)+1, n, err)
		}
		host, port, payload, ok := parseSOCKS5UDP(buf[:m])
		if !ok || host != "8.8.8.8" || port != 53 {
			t.Fatalf("relay datagram = %q:%d %q (valid %t), want 8.8.8.8:53", host, port, truncate(payload), ok)
		}
		gotQueries = append(gotQueries, string(payload))
		srcs[string(payload)] = src
	}
	sort.Strings(gotQueries)
	if !slices.Equal(gotQueries, wantQueries) {
		t.Fatalf("relay payloads = %v, want %v", gotQueries, wantQueries)
	}
	// Relay -> application frames queued but deliberately left unread before
	// cancellation.
	for i := range n {
		pending := []byte(fmt.Sprintf("pending-%d", i))
		if _, err := p.relay.WriteToUDP(socks5UDPDatagram("8.8.8.8", 53, pending), srcs[fmt.Sprintf("query-%d", i)]); err != nil {
			t.Fatal(err)
		}
		udpTestWaitQueued(t, apps[i])
	}

	cancel()
	if err := udpLifecycleWait(t, served); err != nil {
		t.Fatal(err)
	}
	udpTestWaitAssocWG(t, s)
	if count := udpTestAssociationCount(s); count != 0 {
		t.Fatalf("registered associations = %d after Serve returned, want 0", count)
	}
	// Repeated Server teardown after Serve returned stays harmless.
	s.closeUDPAssociations()
	s.closeUDPAssociations()

	for i, a := range assocs {
		if err := a.ctx.Err(); !errors.Is(err, context.Canceled) {
			t.Fatalf("association %d context = %v, want canceled", i, err)
		}
		if _, err := relayUDPs[i].WriteToUDP(nil, relaySrvs[i]); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("association %d relay UDP write = %v, want closed socket", i, err)
		}
		if _, err := directUDPs[i].WriteToUDP(nil, directTarget.LocalAddr().(*net.UDPAddr)); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("association %d direct UDP write = %v, want closed socket", i, err)
		}
	}
	// Frames queued before cancellation are still delivered; the endpoint
	// then fails in both directions.
	for i, app := range apps {
		flags, _, port, ip, payload := protocolTestDecodeFrame(t, udpTestAppRecv(t, app))
		if flags != 0 || port != 53 || ip != [4]byte{8, 8, 8, 8} || string(payload) != fmt.Sprintf("pending-%d", i) {
			t.Fatalf("association %d queued frame = flags %d, %v:%d, %q; want pending-%d",
				i, flags, ip, port, payload, i)
		}
		udpTestExpectDeadEndpoint(t, app, protocolTestFrame(0, 0, 0, [4]byte{}, nil))
	}
	for _, control := range controls {
		if err := control.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := control.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("proxy control read after shutdown = %v, want EOF", err)
		}
	}
}
