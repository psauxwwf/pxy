package broker

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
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

// udpTestProxy is an offline SOCKS5 server with a UDP relay socket on
// 127.0.0.1. The live control connection of the first UDP ASSOCIATE handshake
// is delivered on control. Every later control connection counts in dials and
// is delivered on extra, so a test can prove that the broker did not dial the
// proxy again. relay is the UDP socket whose port the server advertises as its
// relay, so it receives whatever the broker sends through the proxy.
type udpTestProxy struct {
	config  config.Config
	control chan udpTestProxyResult
	extra   chan udpTestProxyResult
	dials   atomic.Int32
	relay   *net.UDPConn
}

// udpTestHandshake performs one no-auth SOCKS5 UDP ASSOCIATE handshake on conn
// and advertises relayPort on 127.0.0.1 as the relay. On failure conn is
// closed and the error returned.
func udpTestHandshake(conn net.Conn, relayPort int) udpTestProxyResult {
	fail := func(err error) udpTestProxyResult {
		conn.Close()
		return udpTestProxyResult{err: err}
	}
	greeting := make([]byte, 3)
	if _, err := io.ReadFull(conn, greeting); err != nil {
		return fail(fmt.Errorf("read greeting: %w", err))
	}
	if !bytes.Equal(greeting, []byte{5, 1, 0}) {
		return fail(fmt.Errorf("unexpected greeting %x", greeting))
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil {
		return fail(fmt.Errorf("write method reply: %w", err))
	}
	req := make([]byte, 10)
	if _, err := io.ReadFull(conn, req); err != nil {
		return fail(fmt.Errorf("read UDP ASSOCIATE: %w", err))
	}
	if !bytes.Equal(req[:4], []byte{5, 3, 0, 1}) {
		return fail(fmt.Errorf("unexpected UDP ASSOCIATE request %x", req))
	}
	reply := []byte{5, 0, 0, 1, 127, 0, 0, 1, byte(relayPort >> 8), byte(relayPort)}
	if _, err := conn.Write(reply); err != nil {
		return fail(fmt.Errorf("write UDP ASSOCIATE reply: %w", err))
	}
	return udpTestProxyResult{conn: conn}
}

// udpTestStartRelayProxy starts udpTestProxy. The accept loop stops with the
// listener in t.Cleanup, which also fails the test if it does not exit.
func udpTestStartRelayProxy(t *testing.T) *udpTestProxy {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		listener.Close()
		t.Fatal(err)
	}
	done := make(chan struct{})
	p := &udpTestProxy{
		control: make(chan udpTestProxyResult, 1),
		extra:   make(chan udpTestProxyResult, 8),
		relay:   relay,
	}
	c := config.Defaults()
	c.Proxies = []config.Proxy{{Type: "socks5", Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port}}
	c.ConnectTimeout = time.Second
	c.ReadTimeout = time.Second
	// The mock speaks only UDP ASSOCIATE, so tests using it exercise the
	// relay path even on port 53.
	c.DNSOverTCP = false
	p.config = c
	relayPort := relay.LocalAddr().(*net.UDPAddr).Port
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			count := p.dials.Add(1)
			conn.SetDeadline(time.Now().Add(2 * time.Second))
			res := udpTestHandshake(conn, relayPort)
			if res.err == nil {
				conn.SetDeadline(time.Time{})
			}
			if count == 1 {
				p.control <- res
				continue
			}
			select {
			case p.extra <- res:
			default:
				if res.conn != nil {
					res.conn.Close()
				}
			}
		}
	}()
	t.Cleanup(func() {
		listener.Close()
		relay.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("mock proxy did not stop")
		}
		for {
			select {
			case res := <-p.extra:
				if res.err == nil {
					res.conn.Close()
				}
				continue
			default:
			}
			break
		}
	})
	return p
}

// udpTestStartProxy starts an offline SOCKS5 server that completes one UDP
// ASSOCIATE handshake and hands the live control connection to the test.
func udpTestStartProxy(t *testing.T) (config.Config, <-chan udpTestProxyResult) {
	t.Helper()
	p := udpTestStartRelayProxy(t)
	return p.config, p.control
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
	return udpTestNewAssociationTo(t, c, nil, [4]byte{8, 8, 8, 8}, 53)
}

// udpTestNewAssociationTo creates one association with the given initial
// default destination and broker logger. The cleanup closes the application
// endpoint, tears every association down and fails if goroutines are left.
func udpTestNewAssociationTo(t *testing.T, c config.Config, logger *slog.Logger, ip [4]byte, port int) (*udpAssociation, *os.File, *Server) {
	t.Helper()
	s := New(c, logger)
	ctx := context.Background()
	a, app, err := s.newUDPAssociation(ctx, ip, port, ctx)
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

func udpTestListenUDP(t *testing.T, ip net.IP) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// udpTestAppConn returns a second descriptor for the application endpoint.
// Unlike the os.File handed to the shim it supports deadlines, so a missing
// frame fails the test instead of hanging it. Both share one socket.
func udpTestAppConn(t *testing.T, app *os.File) *net.UnixConn {
	t.Helper()
	conn, err := net.FileConn(app)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		t.Fatalf("application endpoint type = %T, want *net.UnixConn", conn)
	}
	return uc
}

func udpTestAppSend(t *testing.T, app *net.UnixConn, frame []byte) {
	t.Helper()
	n, err := app.Write(frame)
	if err != nil || n != len(frame) {
		t.Fatalf("application write = %d, %v; want %d, nil", n, err, len(frame))
	}
}

func udpTestAppRecv(t *testing.T, app *net.UnixConn) []byte {
	t.Helper()
	if err := app.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, udpHeaderSize+udpMaxDatagram)
	n, err := app.Read(buf)
	if err != nil {
		t.Fatalf("application read: %v", err)
	}
	return append([]byte(nil), buf[:n]...)
}

// udpTestWaitQueued waits until a frame is queued at the application endpoint
// without consuming it, so a test can leave a broker reply unread on purpose.
func udpTestWaitQueued(t *testing.T, app *net.UnixConn) {
	t.Helper()
	if err := app.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	raw, err := app.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var n int
	var recvErr error
	err = raw.Read(func(fd uintptr) bool {
		n, _, recvErr = syscall.Recvfrom(int(fd), make([]byte, 1), syscall.MSG_PEEK|syscall.MSG_DONTWAIT)
		return recvErr != syscall.EAGAIN && recvErr != syscall.EWOULDBLOCK
	})
	if err != nil || recvErr != nil || n != 1 {
		t.Fatalf("peek application endpoint: n=%d, recv=%v, wait=%v", n, recvErr, err)
	}
}

// udpTestExpectDeadEndpoint fails unless a write and then a read on the
// application endpoint report the closed broker end: EPIPE or ECONNRESET for
// the write, EOF or ECONNRESET for the read.
func udpTestExpectDeadEndpoint(t *testing.T, app *net.UnixConn, frame []byte) {
	t.Helper()
	if n, err := app.Write(frame); n != 0 || !(errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET)) {
		t.Fatalf("application write after teardown = %d, %v; want 0 and EPIPE/ECONNRESET", n, err)
	}
	if err := app.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := app.Read(make([]byte, udpHeaderSize)); n != 0 || !(errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET)) {
		t.Fatalf("application read after teardown = %d, %v; want 0 and EOF/ECONNRESET", n, err)
	}
}

// udpTestRelayDatagram reads one SOCKS5 UDP datagram arriving at the mock
// relay, checks its destination and payload, and returns the broker socket
// that sent it so the test can reply.
func udpTestRelayDatagram(t *testing.T, relay *net.UDPConn, host string, port int, payload []byte) *net.UDPAddr {
	t.Helper()
	if err := relay.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, udpMaxDatagram)
	n, src, err := relay.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("relay did not receive the datagram: %v", err)
	}
	gotHost, gotPort, gotPayload, ok := parseSOCKS5UDP(buf[:n])
	if !ok || gotHost != host || gotPort != port || !bytes.Equal(gotPayload, payload) {
		t.Fatalf("relay datagram = %q:%d %q (valid %t), want %q:%d %q", gotHost, gotPort, truncate(gotPayload), ok, host, port, payload)
	}
	return src
}

// TestControlBreakIsFatalWithoutRecovery verifies the Stage 6.8 post-break
// policy. Losing the SOCKS5 control connection closes the association for
// good: nothing re-associates, no datagram reaches a proxied or a direct
// destination afterwards, the application endpoint fails, and the broker logs
// one warning unless quiet.
func TestControlBreakIsFatalWithoutRecovery(t *testing.T) {
	breaks := []struct {
		name  string
		sever func(net.Conn) error
		err   string
	}{
		{name: "close", sever: func(c net.Conn) error { return c.Close() }, err: "EOF"},
		{name: "reset", sever: func(c net.Conn) error {
			if err := c.(*net.TCPConn).SetLinger(0); err != nil {
				return err
			}
			return c.Close()
		}, err: "connection reset by peer"},
	}
	for _, br := range breaks {
		for _, quiet := range []bool{false, true} {
			name := br.name + "/normal"
			if quiet {
				name = br.name + "/quiet"
			}
			t.Run(name, func(t *testing.T) {
				p := udpTestStartRelayProxy(t)
				// Only 127.0.0.1 is direct by configuration. 127.0.0.2 is a
				// local address too, but it must go through the proxy.
				c := p.config
				c.Quiet = quiet
				c.LocalNets = []config.LocalNet{{IP: net.IPv4(127, 0, 0, 1).To4(), Mask: net.IPv4(255, 255, 255, 255).To4()}}
				targetConn := udpTestListenUDP(t, net.IPv4(127, 0, 0, 2))
				directConn := udpTestListenUDP(t, net.IPv4(127, 0, 0, 1))
				target, direct := targetConn.LocalAddr().(*net.UDPAddr), directConn.LocalAddr().(*net.UDPAddr)

				var buf bytes.Buffer
				logger := slog.New(slog.NewTextHandler(&buf, nil))
				// Early socket activation has no default destination; the
				// first proxied frame lazily establishes the relay.
				a, app, s := udpTestNewAssociationTo(t, c, logger, [4]byte{}, 0)
				appConn := udpTestAppConn(t, app)
				directFrame := protocolTestFrame(udpFlagDest, 0, uint16(direct.Port), [4]byte{127, 0, 0, 1}, []byte("local"))
				proxiedFrame := protocolTestFrame(udpFlagDest, 0, uint16(target.Port), [4]byte{127, 0, 0, 2}, []byte("query"))

				// Healthy association: the proxied default goes through the
				// relay and never straight to the target, a reply comes back,
				// and the direct route serves the address configured as local.
				udpTestAppSend(t, appConn, proxiedFrame)
				control := udpTestWaitControl(t, p.control)
				relaySrc := udpTestRelayDatagram(t, p.relay, "127.0.0.2", target.Port, []byte("query"))
				protocolTestExpectNoUDP(t, targetConn)
				if _, err := p.relay.WriteToUDP(socks5UDPDatagram("127.0.0.2", target.Port, []byte("reply")), relaySrc); err != nil {
					t.Fatal(err)
				}
				flags, _, port, ip, payload := protocolTestDecodeFrame(t, udpTestAppRecv(t, appConn))
				if flags != 0 || port != uint16(target.Port) || ip != [4]byte{127, 0, 0, 2} || string(payload) != "reply" {
					t.Fatalf("relay reply frame = flags %d, %v:%d, %q", flags, ip, port, payload)
				}
				udpTestAppSend(t, appConn, directFrame)
				protocolTestRecvUDP(t, directConn, []byte("local"))
				a.directMu.Lock()
				directUDP := a.directUDP
				a.directMu.Unlock()
				if directUDP == nil {
					t.Fatal("direct socket was not created before the break")
				}
				// One more relay reply is queued at the application endpoint
				// and deliberately left unread until after the break.
				if _, err := p.relay.WriteToUDP(socks5UDPDatagram("127.0.0.2", target.Port, []byte("pending")), relaySrc); err != nil {
					t.Fatal(err)
				}
				udpTestWaitQueued(t, appConn)

				// The proxy breaks the TCP control connection.
				if err := br.sever(control); err != nil {
					t.Fatal(err)
				}
				select {
				case <-a.ctx.Done():
				case <-time.After(2 * time.Second):
					t.Fatal("control break did not close the association")
				}
				udpTestWaitAssocWG(t, s)
				if n := udpTestAssociationCount(s); n != 0 {
					t.Fatalf("registered associations = %d after the break, want 0", n)
				}
				a.relayMu.Lock()
				relay, relayUDP := a.relay, a.relayUDP
				a.relayMu.Unlock()
				a.directMu.Lock()
				directAfter := a.directUDP
				a.directMu.Unlock()
				if relay != nil || relayUDP != nil || directAfter != nil {
					t.Fatal("association still references relay or direct sockets after the break")
				}

				// A closed association is never revived, not even by an
				// explicit relay request: the proxy is not dialed again.
				if _, _, err := a.ensureRelay(context.Background()); !errors.Is(err, context.Canceled) {
					t.Fatalf("ensureRelay on a closed association = %v, want context canceled", err)
				}
				if err := a.sendDirect("127.0.0.1", direct.Port, []byte("after")); !errors.Is(err, context.Canceled) {
					t.Fatalf("sendDirect on a closed association = %v, want context canceled", err)
				}
				if dials := p.dials.Load(); dials != 1 {
					t.Fatalf("proxy was dialed %d times, want only the initial UDP ASSOCIATE", dials)
				}

				// The reply queued before the break is still delivered. Later
				// application traffic fails at the endpoint: nothing is queued,
				// so nothing reaches the relay, the proxied target or the
				// direct destination.
				if _, _, _, _, payload := protocolTestDecodeFrame(t, udpTestAppRecv(t, appConn)); string(payload) != "pending" {
					t.Fatalf("frame queued before the break = %q, want %q", payload, "pending")
				}
				udpTestExpectDeadEndpoint(t, appConn, proxiedFrame)
				udpTestExpectDeadEndpoint(t, appConn, directFrame)
				protocolTestExpectNoUDP(t, p.relay)
				protocolTestExpectNoUDP(t, targetConn)
				protocolTestExpectNoUDP(t, directConn)
				if dials := p.dials.Load(); dials != 1 {
					t.Fatalf("proxy was dialed %d times after the break, want no re-association", dials)
				}

				out := strings.TrimSpace(buf.String())
				if quiet {
					if out != "" {
						t.Fatalf("quiet mode logged %q", out)
					}
					return
				}
				for _, want := range []string{
					"[pxy] udp association closed",
					"SOCKS5 control connection lost: ",
					br.err,
					"proxy=" + c.Proxies[0].Address(),
				} {
					if !strings.Contains(out, want) {
						t.Fatalf("association log %q missing %q", out, want)
					}
				}
				if n := strings.Count(out, "\n") + 1; n != 1 {
					t.Fatalf("control break logged %d lines, want one: %q", n, out)
				}
			})
		}
	}
}

func TestUDPAssociationCanceledWithLiveSockets(t *testing.T) {
	p := udpTestStartRelayProxy(t)
	var logs bytes.Buffer
	a, _, s := udpTestNewAssociationTo(t, p.config, slog.New(slog.NewTextHandler(&logs, nil)), [4]byte{8, 8, 8, 8}, 53)
	udpTestWaitControl(t, p.control)
	direct := udpTestListenUDP(t, net.IPv4(127, 0, 0, 1))
	port := direct.LocalAddr().(*net.UDPAddr).Port
	if err := a.sendDirect("127.0.0.1", port, []byte("before")); err != nil {
		t.Fatal(err)
	}
	protocolTestRecvUDP(t, direct, []byte("before"))

	// Model the interval after cancellation but before close has acquired the
	// relay/direct locks: both sockets are still present and must not be reused.
	a.cancel()
	if _, _, err := a.ensureRelay(context.Background()); !errors.Is(err, context.Canceled) {
		t.Fatalf("ensureRelay after cancellation = %v, want context canceled", err)
	}
	if err := a.sendDirect("127.0.0.1", port, []byte("after")); !errors.Is(err, context.Canceled) {
		t.Fatalf("sendDirect after cancellation = %v, want context canceled", err)
	}
	a.close()
	udpTestWaitAssocWG(t, s)
	protocolTestExpectNoUDP(t, direct)
	if logs.Len() != 0 {
		t.Fatalf("intentional cancellation logged control loss: %q", logs.String())
	}
}

func TestUDPAssociationLocalCloseWinsControlError(t *testing.T) {
	p := udpTestStartRelayProxy(t)
	var logs bytes.Buffer
	a, _, s := udpTestNewAssociationTo(t, p.config, slog.New(slog.NewTextHandler(&logs, nil)), [4]byte{8, 8, 8, 8}, 53)
	udpTestWaitControl(t, p.control)
	a.close()
	// A concurrent observer reporting an error after normal teardown must not
	// misattribute that teardown to a lost proxy control connection.
	a.closeWithControlError(io.EOF)
	udpTestWaitAssocWG(t, s)
	if logs.Len() != 0 {
		t.Fatalf("intentional close logged control loss: %q", logs.String())
	}
}

func TestControlBreakRequiresNewAssociation(t *testing.T) {
	p := udpTestStartRelayProxy(t)
	a, app, s := udpTestNewAssociation(t, p.config)
	control := udpTestWaitControl(t, p.control)
	if err := control.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-a.ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("control break did not close the association")
	}
	udpTestWaitAssocWG(t, s)
	old := udpTestAppConn(t, app)
	frame := protocolTestFrame(0, 0, 0, [4]byte{}, []byte("new"))
	udpTestExpectDeadEndpoint(t, old, frame)

	ctx := context.Background()
	_, newApp, err := s.newUDPAssociation(ctx, [4]byte{8, 8, 8, 8}, 53, ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		newApp.Close()
		s.closeUDPAssociations()
		udpTestWaitAssocWG(t, s)
	})
	udpTestWaitControl(t, p.extra)
	if got := p.dials.Load(); got != 2 {
		t.Fatalf("proxy connections after creating a new association = %d, want 2", got)
	}
	udpTestAppSend(t, udpTestAppConn(t, newApp), frame)
	udpTestRelayDatagram(t, p.relay, "8.8.8.8", 53, []byte("new"))
	udpTestExpectDeadEndpoint(t, old, frame)
}

func TestSOCKS5UDPDatagramIPv4(t *testing.T) {
	binaryPayload := make([]byte, 256)
	for i := range binaryPayload {
		binaryPayload[i] = byte(i)
	}
	cases := []struct {
		name     string
		host     string
		port     int
		wantAddr [4]byte
		wantPort [2]byte
		payload  []byte
	}{
		{
			name:     "unspecified-address-zero-port-nil-payload",
			host:     "0.0.0.0",
			port:     0,
			wantAddr: [4]byte{0, 0, 0, 0},
			wantPort: [2]byte{0, 0},
			payload:  nil,
		},
		{
			name:     "octet-order-port-0x0102-empty-payload",
			host:     "192.0.2.10",
			port:     0x0102,
			wantAddr: [4]byte{192, 0, 2, 10},
			wantPort: [2]byte{0x01, 0x02},
			payload:  []byte{},
		},
		{
			name:     "max-port-binary-payload",
			host:     "10.20.30.40",
			port:     65535,
			wantAddr: [4]byte{10, 20, 30, 40},
			wantPort: [2]byte{0xff, 0xff},
			payload:  binaryPayload,
		},
		{
			name:     "loopback-port-one-ascii-payload",
			host:     "127.0.0.1",
			port:     1,
			wantAddr: [4]byte{127, 0, 0, 1},
			wantPort: [2]byte{0x00, 0x01},
			payload:  []byte("hello"),
		},
		{
			name:     "loopback-port-443-abc-payload",
			host:     "127.0.0.1",
			port:     443,
			wantAddr: [4]byte{127, 0, 0, 1},
			wantPort: [2]byte{0x01, 0xbb},
			payload:  []byte("abc"),
		},
		{
			name:     "broadcast-address-port-0x1234-zero-bytes-payload",
			host:     "255.255.255.255",
			port:     0x1234,
			wantAddr: [4]byte{255, 255, 255, 255},
			wantPort: [2]byte{0x12, 0x34},
			payload:  []byte{0, 0xff, 0x80, 0, 1, 0},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payloadBefore := append([]byte(nil), tc.payload...)
			got := socks5UDPDatagram(tc.host, tc.port, tc.payload)

			if len(got) != 10+len(tc.payload) {
				t.Fatalf("datagram length = %d, want %d", len(got), 10+len(tc.payload))
			}
			if got[0] != 0 || got[1] != 0 {
				t.Fatalf("RSV = %02x %02x, want 00 00", got[0], got[1])
			}
			if got[2] != 0 {
				t.Fatalf("FRAG = %#x, want 0", got[2])
			}
			if got[3] != 1 {
				t.Fatalf("ATYP = %d, want 1 (IPv4)", got[3])
			}
			if !bytes.Equal(got[4:8], tc.wantAddr[:]) {
				t.Fatalf("IPv4 bytes = %x, want %x", got[4:8], tc.wantAddr)
			}
			if !bytes.Equal(got[8:10], tc.wantPort[:]) {
				t.Fatalf("port bytes = %x, want %x", got[8:10], tc.wantPort)
			}
			if !bytes.Equal(got[10:], tc.payload) {
				t.Fatalf("payload = %x, want %x", got[10:], tc.payload)
			}
			if !bytes.Equal(tc.payload, payloadBefore) {
				t.Fatalf("input payload was mutated: got %x, want %x", tc.payload, payloadBefore)
			}

			want := make([]byte, 0, 10+len(tc.payload))
			want = append(want, 0, 0, 0, 1)
			want = append(want, tc.wantAddr[:]...)
			want = append(want, tc.wantPort[:]...)
			want = append(want, tc.payload...)
			if !bytes.Equal(got, want) {
				t.Fatalf("datagram = %x, want %x", got, want)
			}
		})
	}
}

func TestSOCKS5UDPDatagramDomain(t *testing.T) {
	cases := []struct {
		name    string
		host    string
		port    int
		payload []byte
	}{
		{
			name:    "single-byte-domain-zero-port-nil-payload",
			host:    "a",
			port:    0,
			payload: nil,
		},
		{
			name:    "mixed-case-preserved-empty-payload",
			host:    "Mixed.Case.Example",
			port:    0x0102,
			payload: []byte{},
		},
		{
			name:    "trailing-dot-preserved-max-port-binary-payload",
			host:    "Trailing.Dot.Example.",
			port:    65535,
			payload: []byte{0, 0xff, 0x80, 0, 1},
		},
		{
			name:    "utf8-length-is-bytes",
			host:    "münchen.example",
			port:    1,
			payload: []byte("x"),
		},
		{
			name:    "max-domain-length-255",
			host:    strings.Repeat("a", 255),
			port:    0x1234,
			payload: []byte("max-domain"),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hostBefore := tc.host
			payloadBefore := append([]byte(nil), tc.payload...)
			got := socks5UDPDatagram(tc.host, tc.port, tc.payload)

			nameLen := len(tc.host)
			if nameLen < 1 || nameLen > 255 {
				t.Fatalf("test domain length = %d, want 1..255", nameLen)
			}
			if len(got) != 7+nameLen+len(tc.payload) {
				t.Fatalf("datagram length = %d, want %d", len(got), 7+nameLen+len(tc.payload))
			}
			if got[0] != 0 || got[1] != 0 {
				t.Fatalf("RSV = %02x %02x, want 00 00", got[0], got[1])
			}
			if got[2] != 0 {
				t.Fatalf("FRAG = %#x, want 0", got[2])
			}
			if got[3] != 3 {
				t.Fatalf("ATYP = %d, want 3 (domain)", got[3])
			}
			if got[4] != byte(nameLen) {
				t.Fatalf("domain length byte = %d, want %d", got[4], nameLen)
			}
			if !bytes.Equal(got[5:5+nameLen], []byte(tc.host)) {
				t.Fatalf("domain bytes = %q, want %q", got[5:5+nameLen], tc.host)
			}
			portOffset := 5 + nameLen
			if !bytes.Equal(got[portOffset:portOffset+2], []byte{byte(tc.port >> 8), byte(tc.port)}) {
				t.Fatalf("port bytes = %x, want %04x", got[portOffset:portOffset+2], tc.port)
			}
			if !bytes.Equal(got[portOffset+2:], tc.payload) {
				t.Fatalf("payload = %x, want %x", got[portOffset+2:], tc.payload)
			}
			if tc.host != hostBefore {
				t.Fatalf("input host was mutated: got %q, want %q", tc.host, hostBefore)
			}
			if !bytes.Equal(tc.payload, payloadBefore) {
				t.Fatalf("input payload was mutated: got %x, want %x", tc.payload, payloadBefore)
			}

			want := make([]byte, 0, 7+nameLen+len(tc.payload))
			want = append(want, 0, 0, 0, 3, byte(nameLen))
			want = append(want, tc.host...)
			want = append(want, byte(tc.port>>8), byte(tc.port))
			want = append(want, tc.payload...)
			if !bytes.Equal(got, want) {
				t.Fatalf("datagram = %x, want %x", got, want)
			}
		})
	}
}

func TestSOCKS5UDPDatagramDomainLengthRejectedBeforeByteConversion(t *testing.T) {
	cases := []struct {
		name    string
		host    string
		wantErr string
	}{
		{
			name:    "empty-name",
			host:    "",
			wantErr: "SOCKS5 UDP domain length 0 out of range",
		},
		{
			name:    "length-256-not-wrapped-to-zero",
			host:    strings.Repeat("a", 256),
			wantErr: "SOCKS5 UDP domain length 256 out of range",
		},
		{
			name:    "length-300",
			host:    strings.Repeat("b", 300),
			wantErr: "SOCKS5 UDP domain length 300 out of range",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := &udpAssociation{ctx: context.Background(), server: New(config.Defaults(), nil)}
			err := a.sendProxied(tc.host, 53, []byte("payload"))
			if err == nil || err.Error() != tc.wantErr {
				t.Fatalf("sendProxied error = %v, want %q", err, tc.wantErr)
			}
			if a.relay != nil || a.relayUDP != nil {
				t.Fatal("invalid domain length created relay resources")
			}
		})
	}
}

// udpLimitPayload returns n bytes with a non-repeating pattern so tests can
// detect truncation, extension or byte reordering in a large payload.
func udpLimitPayload(n int) []byte {
	payload := make([]byte, n)
	for i := range payload {
		payload[i] = byte(i*31 + i/251 + 7)
	}
	return payload
}

// udpLimitWantWire builds the exact SOCKS5 UDP request datagram for host,
// port and payload, independently of socks5UDPDatagram, and returns its
// header length.
func udpLimitWantWire(t *testing.T, host string, port int, payload []byte) ([]byte, int) {
	t.Helper()
	var header []byte
	if ip := net.ParseIP(host).To4(); ip != nil {
		header = append(header, 0, 0, 0, 1)
		header = append(header, ip...)
	} else {
		if len(host) < 1 || len(host) > 255 {
			t.Fatalf("test domain length = %d, want 1..255", len(host))
		}
		header = append(header, 0, 0, 0, 3, byte(len(host)))
		header = append(header, host...)
	}
	header = binary.BigEndian.AppendUint16(header, uint16(port))
	want := append(header, payload...)
	return want, len(header)
}

// TestSOCKS5UDPDatagramEmptyAndMaxPayload verifies the SOCKS5 UDP wire limit
// (65507 bytes including the address header) for both supported address types:
// empty datagrams and the exact maximum payload for IPv4 (10-byte header) and
// domain names (7+N-byte header, N=1..255).
func TestSOCKS5UDPDatagramEmptyAndMaxPayload(t *testing.T) {
	longName := strings.Repeat("d", 255)
	cases := []struct {
		name    string
		host    string
		port    int
		payload []byte
		wantLen int
	}{
		{
			name:    "ipv4-empty-nil",
			host:    "192.0.2.10",
			port:    53,
			payload: nil,
			wantLen: 10,
		},
		{
			name:    "ipv4-empty-non-nil",
			host:    "203.0.113.7",
			port:    0x1234,
			payload: []byte{},
			wantLen: 10,
		},
		{
			name:    "ipv4-max-payload",
			host:    "203.0.113.7",
			port:    0x1234,
			payload: udpLimitPayload(udpMaxPayload - 10),
			wantLen: udpMaxPayload,
		},
		{
			name:    "domain-empty-nil",
			host:    "example.invalid",
			port:    53,
			payload: nil,
			wantLen: 7 + len("example.invalid"),
		},
		{
			name:    "domain-empty-non-nil",
			host:    "Empty.Example",
			port:    53,
			payload: []byte{},
			wantLen: 7 + len("Empty.Example"),
		},
		{
			name:    "domain-min-name-max-payload",
			host:    "a",
			port:    0x0102,
			payload: udpLimitPayload(udpMaxPayload - (7 + 1)),
			wantLen: udpMaxPayload,
		},
		{
			name:    "domain-max-name-max-payload",
			host:    longName,
			port:    65535,
			payload: udpLimitPayload(udpMaxPayload - (7 + 255)),
			wantLen: udpMaxPayload,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hostBefore := tc.host
			payloadBefore := append([]byte(nil), tc.payload...)
			want, headerLen := udpLimitWantWire(t, tc.host, tc.port, tc.payload)
			if len(want) != tc.wantLen {
				t.Fatalf("test wire length = %d, want %d", len(want), tc.wantLen)
			}

			got := socks5UDPDatagram(tc.host, tc.port, tc.payload)

			if len(got) != tc.wantLen {
				t.Fatalf("datagram length = %d, want %d", len(got), tc.wantLen)
			}
			if len(got) != headerLen+len(tc.payload) {
				t.Fatalf("datagram length = %d, want header %d + payload %d", len(got), headerLen, len(tc.payload))
			}
			if len(got) > udpMaxPayload {
				t.Fatalf("datagram length = %d, exceeds %d", len(got), udpMaxPayload)
			}
			if !bytes.Equal(got[:headerLen], want[:headerLen]) {
				t.Fatalf("header = %x, want %x", got[:headerLen], want[:headerLen])
			}
			if !bytes.Equal(got[headerLen:], tc.payload) {
				t.Fatalf("payload length = %d, want %d", len(got)-headerLen, len(tc.payload))
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("datagram differs from exact expected bytes")
			}
			if tc.host != hostBefore {
				t.Fatalf("input host mutated: got %q, want %q", tc.host, hostBefore)
			}
			if !bytes.Equal(tc.payload, payloadBefore) {
				t.Fatalf("input payload mutated: got length %d, want length %d", len(tc.payload), len(payloadBefore))
			}
		})
	}
}

// TestSendProxiedEmptyAndMaxPayload verifies the exact route limit enforced by
// sendProxied() for IPv4 and domain destinations over the offline mock relay:
// empty payloads stay header-only, maximum payloads fit exactly in 65507 wire
// bytes, and the relay receives the complete payload unchanged.
func TestSendProxiedEmptyAndMaxPayload(t *testing.T) {
	p := udpTestStartRelayProxy(t)
	a, _, _ := udpTestNewAssociationTo(t, p.config, nil, [4]byte{}, 0)
	if _, _, err := a.ensureRelay(context.Background()); err != nil {
		t.Fatal(err)
	}
	udpTestWaitControl(t, p.control)

	longName := strings.Repeat("d", 255)
	cases := []struct {
		name    string
		host    string
		port    int
		payload []byte
	}{
		{name: "ipv4-empty-nil", host: "203.0.113.7", port: 5353, payload: nil},
		{name: "ipv4-empty-non-nil", host: "203.0.113.7", port: 5353, payload: []byte{}},
		{name: "ipv4-max", host: "203.0.113.7", port: 0x1234, payload: udpLimitPayload(udpMaxPayload - 10)},
		{name: "domain-empty-nil", host: "empty.example", port: 5353, payload: nil},
		{name: "domain-empty-non-nil", host: "empty.example", port: 5353, payload: []byte{}},
		{name: "domain-min-name-max", host: "a", port: 1, payload: udpLimitPayload(udpMaxPayload - (7 + 1))},
		{name: "domain-max-name-max", host: longName, port: 65535, payload: udpLimitPayload(udpMaxPayload - (7 + 255))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want, headerLen := udpLimitWantWire(t, tc.host, tc.port, tc.payload)
			payloadBefore := append([]byte(nil), tc.payload...)

			if err := a.sendProxied(tc.host, tc.port, tc.payload); err != nil {
				t.Fatalf("sendProxied: %v", err)
			}
			got := udpProxyDNSReadRelayRaw(t, p.relay)

			if len(got) != headerLen+len(tc.payload) {
				t.Fatalf("relay datagram length = %d, want header %d + payload %d", len(got), headerLen, len(tc.payload))
			}
			if len(got) > udpMaxPayload {
				t.Fatalf("relay datagram length = %d, exceeds %d", len(got), udpMaxPayload)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("relay datagram differs from exact header+payload (got %d bytes, want %d)", len(got), len(want))
			}
			if !bytes.Equal(got[headerLen:], tc.payload) {
				t.Fatalf("relay payload differs from input payload")
			}
			if !bytes.Equal(tc.payload, payloadBefore) {
				t.Fatalf("input payload mutated")
			}
			udpProxyDNSCheckNoDirectSocket(t, a)
		})
	}
	if got := p.dials.Load(); got != 1 {
		t.Fatalf("SOCKS5 control connections = %d, want 1", got)
	}
	protocolTestExpectNoUDP(t, p.relay)
}

// TestSendProxiedOversizeRejectedBeforeRelay verifies that one byte above each
// supported address type's maximum payload returns EMSGSIZE before relay
// resources are created.
func TestSendProxiedOversizeRejectedBeforeRelay(t *testing.T) {
	longName := strings.Repeat("d", 255)
	cases := []struct {
		name    string
		host    string
		payload int
	}{
		{name: "ipv4-max-plus-one", host: "203.0.113.7", payload: udpMaxPayload - 10 + 1},
		{name: "domain-min-name-max-plus-one", host: "a", payload: udpMaxPayload - (7 + 1) + 1},
		{name: "domain-max-name-max-plus-one", host: longName, payload: udpMaxPayload - (7 + 255) + 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := &udpAssociation{ctx: context.Background(), server: New(config.Defaults(), nil)}
			err := a.sendProxied(tc.host, 53, udpLimitPayload(tc.payload))
			if !errors.Is(err, syscall.EMSGSIZE) {
				t.Fatalf("sendProxied error = %v, want EMSGSIZE", err)
			}
			if a.relay != nil || a.relayUDP != nil || a.directUDP != nil {
				t.Fatal("oversized payload created relay or direct resources")
			}
		})
	}
}

// TestUDPAppFrameProxiedEmptyAndMaxPayload verifies empty and maximum proxied
// datagrams through readApp() and the 8-byte IPC frame: the frame is not
// truncated after the 65544-byte read buffer and both IPv4 and domain
// destinations reach the relay as exact SOCKS5 UDP wire datagrams.
func TestUDPAppFrameProxiedEmptyAndMaxPayload(t *testing.T) {
	const domain = "app-path.example.invalid"
	const port = 5353

	p := udpTestStartRelayProxy(t)
	c := p.config
	c.ProxyDNS = true
	c.LocalNames = nil
	c.LocalNets = nil
	s := New(c, nil)
	s.hosts = make(map[string][4]byte)
	lookupCtx, cancel := context.WithCancel(context.Background())
	cancel()
	domainIP, status, err := s.Lookup(lookupCtx, domain)
	if err != nil || status != OK {
		t.Fatalf("Lookup = %v, %d, %v", domainIP, status, err)
	}

	a, app := udpProxyDNSNewAssociation(t, s)
	if _, _, err := a.ensureRelay(context.Background()); err != nil {
		t.Fatal(err)
	}
	udpTestWaitControl(t, p.control)

	cases := []struct {
		name    string
		ip      [4]byte
		host    string
		payload []byte
	}{
		{name: "ipv4-empty", ip: [4]byte{203, 0, 113, 7}, host: "203.0.113.7", payload: nil},
		{name: "domain-empty", ip: domainIP, host: domain, payload: []byte{}},
		{name: "ipv4-max", ip: [4]byte{203, 0, 113, 7}, host: "203.0.113.7", payload: udpLimitPayload(udpMaxPayload - 10)},
		{name: "domain-max", ip: domainIP, host: domain, payload: udpLimitPayload(udpMaxPayload - (7 + len(domain)))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want, headerLen := udpLimitWantWire(t, tc.host, port, tc.payload)
			frame := protocolTestFrame(udpFlagDest, 0, uint16(port), tc.ip, tc.payload)
			if len(frame) != udpHeaderSize+len(tc.payload) {
				t.Fatalf("test frame length = %d, want %d", len(frame), udpHeaderSize+len(tc.payload))
			}
			udpTestAppSend(t, app, frame)
			got := udpProxyDNSReadRelayRaw(t, p.relay)

			if len(got) != headerLen+len(tc.payload) {
				t.Fatalf("relay datagram length = %d, want header %d + payload %d", len(got), headerLen, len(tc.payload))
			}
			if len(got) > udpMaxPayload {
				t.Fatalf("relay datagram length = %d, exceeds %d", len(got), udpMaxPayload)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("relay datagram differs from exact header+payload (got %d bytes, want %d)", len(got), len(want))
			}
			udpProxyDNSCheckNoDirectSocket(t, a)
		})
	}
	if got := p.dials.Load(); got != 1 {
		t.Fatalf("SOCKS5 control connections = %d, want 1", got)
	}
	protocolTestExpectNoUDP(t, p.relay)
}

// udpParseWireIPv4 builds a SOCKS5 UDP IPv4 datagram independently of
// parseSOCKS5UDP so parser tests use exact wire bytes.
func udpParseWireIPv4(ip [4]byte, port uint16, payload []byte) []byte {
	wire := []byte{0, 0, 0, 1}
	wire = append(wire, ip[:]...)
	wire = binary.BigEndian.AppendUint16(wire, port)
	return append(wire, payload...)
}

// udpParseWireDomain builds a SOCKS5 UDP domain datagram independently of
// parseSOCKS5UDP so parser tests use exact wire bytes.
func udpParseWireDomain(name string, port uint16, payload []byte) []byte {
	wire := []byte{0, 0, 0, 3, byte(len(name))}
	wire = append(wire, name...)
	wire = binary.BigEndian.AppendUint16(wire, port)
	return append(wire, payload...)
}

// udpParseWireIPv6 builds a SOCKS5 UDP IPv6 datagram independently of
// parseSOCKS5UDP so parser tests use exact wire bytes.
func udpParseWireIPv6(ip [16]byte, port uint16, payload []byte) []byte {
	wire := []byte{0, 0, 0, 4}
	wire = append(wire, ip[:]...)
	wire = binary.BigEndian.AppendUint16(wire, port)
	return append(wire, payload...)
}

func TestParseSOCKS5UDPValid(t *testing.T) {
	binaryPayload := make([]byte, 256)
	for i := range binaryPayload {
		binaryPayload[i] = byte(i)
	}
	longName := strings.Repeat("d", 255)
	ipv6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	cases := []struct {
		name        string
		wire        []byte
		wantHost    string
		wantPort    int
		wantPayload []byte
	}{
		{
			name:        "ipv4-empty-payload",
			wire:        udpParseWireIPv4([4]byte{192, 0, 2, 10}, 53, nil),
			wantHost:    "192.0.2.10",
			wantPort:    53,
			wantPayload: nil,
		},
		{
			name:        "ipv4-port-big-endian-nonempty-payload",
			wire:        udpParseWireIPv4([4]byte{127, 0, 0, 1}, 0x0102, []byte("hello")),
			wantHost:    "127.0.0.1",
			wantPort:    0x0102,
			wantPayload: []byte("hello"),
		},
		{
			name:        "ipv4-opposite-port-byte-order-binary-payload",
			wire:        udpParseWireIPv4([4]byte{10, 20, 30, 40}, 0x3412, []byte{0, 0xff, 0x80, 0}),
			wantHost:    "10.20.30.40",
			wantPort:    0x3412,
			wantPayload: []byte{0, 0xff, 0x80, 0},
		},
		{
			name:        "ipv4-max-port-binary-payload",
			wire:        udpParseWireIPv4([4]byte{255, 255, 255, 255}, 65535, binaryPayload),
			wantHost:    "255.255.255.255",
			wantPort:    65535,
			wantPayload: binaryPayload,
		},
		{
			name:        "ipv4-zero-port-empty-payload",
			wire:        udpParseWireIPv4([4]byte{0, 0, 0, 0}, 0, []byte{}),
			wantHost:    "0.0.0.0",
			wantPort:    0,
			wantPayload: []byte{},
		},
		{
			name:        "domain-empty-payload",
			wire:        udpParseWireDomain("example.invalid", 53, nil),
			wantHost:    "example.invalid",
			wantPort:    53,
			wantPayload: nil,
		},
		{
			name:        "domain-mixed-case-trailing-dot-big-endian-port",
			wire:        udpParseWireDomain("Mixed.Case.Example.", 0x1234, []byte{0, 1, 0xff}),
			wantHost:    "Mixed.Case.Example.",
			wantPort:    0x1234,
			wantPayload: []byte{0, 1, 0xff},
		},
		{
			name:        "domain-opposite-port-byte-order-nonempty-payload",
			wire:        udpParseWireDomain("münchen.example", 0x0102, []byte("payload")),
			wantHost:    "münchen.example",
			wantPort:    0x0102,
			wantPayload: []byte("payload"),
		},
		{
			name:        "domain-max-length-255-binary-payload",
			wire:        udpParseWireDomain(longName, 65535, binaryPayload),
			wantHost:    longName,
			wantPort:    65535,
			wantPayload: binaryPayload,
		},
		{
			name:        "ipv6-existing-atyp-support",
			wire:        udpParseWireIPv6(ipv6, 5353, []byte("v6")),
			wantHost:    "2001:db8::1",
			wantPort:    5353,
			wantPayload: []byte("v6"),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wireBefore := bytes.Clone(tc.wire)
			host, port, payload, ok := parseSOCKS5UDP(tc.wire)
			if !ok {
				t.Fatalf("parseSOCKS5UDP(%x) ok = false, want true", tc.wire)
			}
			if host != tc.wantHost || port != tc.wantPort {
				t.Fatalf("parseSOCKS5UDP(%x) = %q:%d, want %q:%d", tc.wire, host, port, tc.wantHost, tc.wantPort)
			}
			if !bytes.Equal(payload, tc.wantPayload) {
				t.Fatalf("parseSOCKS5UDP(%x) payload = %x, want %x", tc.wire, payload, tc.wantPayload)
			}
			if !bytes.Equal(tc.wire, wireBefore) {
				t.Fatalf("parseSOCKS5UDP mutated input wire: got %x, want %x", tc.wire, wireBefore)
			}
		})
	}
}

func TestParseSOCKS5UDPInvalid(t *testing.T) {
	validIPv4 := udpParseWireIPv4([4]byte{192, 0, 2, 10}, 53, []byte("payload"))
	validDomain := udpParseWireDomain("example.invalid", 53, []byte("payload"))
	withByte := func(wire []byte, index int, value byte) []byte {
		bad := bytes.Clone(wire)
		bad[index] = value
		return bad
	}
	cases := []struct {
		name string
		wire []byte
	}{
		{name: "nil", wire: nil},
		{name: "empty", wire: []byte{}},
		{name: "short-header-1", wire: []byte{0}},
		{name: "short-header-2", wire: []byte{0, 0}},
		{name: "short-header-3", wire: []byte{0, 0, 0}},
		{name: "rsv-first-byte-nonzero", wire: withByte(validIPv4, 0, 1)},
		{name: "rsv-second-byte-nonzero", wire: withByte(validIPv4, 1, 1)},
		{name: "rsv-both-bytes-nonzero", wire: withByte(withByte(validIPv4, 0, 2), 1, 0x80)},
		{name: "frag-nonzero-1", wire: withByte(validIPv4, 2, 1)},
		{name: "frag-nonzero-255", wire: withByte(validDomain, 2, 0xff)},
		{name: "unknown-atyp-0", wire: withByte(validIPv4, 3, 0)},
		{name: "unknown-atyp-2", wire: withByte(validIPv4, 3, 2)},
		{name: "unknown-atyp-5", wire: withByte(validDomain, 3, 5)},
		{name: "unknown-atyp-255", wire: withByte(validDomain, 3, 0xff)},
		{name: "domain-zero-length", wire: []byte{0, 0, 0, 3, 0, 0, 53}},
		{name: "domain-zero-length-empty-port", wire: []byte{0, 0, 0, 3, 0}},
		{name: "domain-missing-length-byte", wire: []byte{0, 0, 0, 3}},
		{name: "domain-declared-length-exceeds-buffer", wire: []byte{0, 0, 0, 3, 5, 'a', 'b', 'c', 0, 53}},
		{name: "domain-declared-255-truncated-name", wire: []byte{0, 0, 0, 3, 255, 'a', 'b', 'c', 0, 53}},
		{
			name: "domain-max-length-missing-one-port-byte",
			wire: append(append([]byte{0, 0, 0, 3, 255}, strings.Repeat("a", 255)...), 0x00),
		},
		{name: "domain-missing-port-zero-bytes", wire: []byte{0, 0, 0, 3, 4, 't', 'e', 's', 't'}},
		{name: "domain-missing-port-one-byte", wire: []byte{0, 0, 0, 3, 4, 't', 'e', 's', 't', 0x00}},
		{name: "ipv4-truncated-address", wire: []byte{0, 0, 0, 1, 192, 0, 2}},
		{name: "ipv4-missing-port-zero-bytes", wire: []byte{0, 0, 0, 1, 192, 0, 2, 10}},
		{name: "ipv4-missing-port-one-byte", wire: []byte{0, 0, 0, 1, 192, 0, 2, 10, 0x00}},
		{name: "ipv6-truncated-address", wire: []byte{0, 0, 0, 4, 0x20, 0x01}},
		{name: "ipv6-missing-port-one-byte", wire: append(append([]byte{0, 0, 0, 4}, make([]byte, 16)...), 0x00)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			host, port, payload, ok := parseSOCKS5UDP(tc.wire)
			if ok || host != "" || port != 0 || payload != nil {
				t.Fatalf("parseSOCKS5UDP(%x) = %q, %d, %v, %v; want zero values, false", tc.wire, host, port, payload, ok)
			}
		})
	}
}

// TestParseSOCKS5UDPShortBuffers checks every prefix shorter than the full
// header-only datagram for IPv4, domain and IPv6, and fails on any panic.
func TestParseSOCKS5UDPShortBuffers(t *testing.T) {
	cases := []struct {
		name string
		wire []byte
	}{
		{name: "ipv4", wire: udpParseWireIPv4([4]byte{192, 0, 2, 10}, 0x1234, nil)},
		{name: "domain", wire: udpParseWireDomain("example.invalid", 0x5678, nil)},
		{
			name: "ipv6",
			wire: udpParseWireIPv6([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, 53, nil),
		},
	}
	for _, tc := range cases {
		if len(tc.wire) < 5 {
			t.Fatalf("%s test wire too short: %d", tc.name, len(tc.wire))
		}
		for n := 0; n < len(tc.wire); n++ {
			t.Run(fmt.Sprintf("%s/%d", tc.name, n), func(t *testing.T) {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("parseSOCKS5UDP panicked on %d-byte prefix: %v", n, r)
					}
				}()
				host, port, payload, ok := parseSOCKS5UDP(tc.wire[:n])
				if ok || host != "" || port != 0 || payload != nil {
					t.Fatalf("parseSOCKS5UDP(%d-byte prefix) = %q, %d, %v, %v; want zero values, false", n, host, port, payload, ok)
				}
			})
		}
	}
}

// TestParseSOCKS5UDPRejectsAllFragments verifies the Stage 9.5 fragment policy:
// fragment reassembly is not in the MVP, so every non-zero FRAG value 1..255
// is rejected for IPv4, domain and IPv6 datagrams, while FRAG=0 is accepted.
func TestParseSOCKS5UDPRejectsAllFragments(t *testing.T) {
	ipv6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	bases := []struct {
		name string
		wire []byte
	}{
		{name: "ipv4", wire: udpParseWireIPv4([4]byte{192, 0, 2, 10}, 53, []byte("payload"))},
		{name: "domain", wire: udpParseWireDomain("example.invalid", 53, []byte("payload"))},
		{name: "ipv6", wire: udpParseWireIPv6(ipv6, 53, []byte("payload"))},
	}
	for _, base := range bases {
		t.Run(base.name, func(t *testing.T) {
			if _, _, _, ok := parseSOCKS5UDP(base.wire); !ok {
				t.Fatalf("parser rejected FRAG=0 baseline %x", base.wire)
			}
			for frag := 1; frag <= 255; frag++ {
				wire := bytes.Clone(base.wire)
				wire[2] = byte(frag)
				host, port, payload, ok := parseSOCKS5UDP(wire)
				if ok || host != "" || port != 0 || payload != nil {
					t.Fatalf("FRAG=%d: parseSOCKS5UDP(%x) = %q, %d, %v, %v; want zero values, false", frag, wire, host, port, payload, ok)
				}
			}
		})
	}
}

// TestParseSOCKS5UDPCorruptedAndTruncated sweeps every header cut for packets
// that carry a payload and checks corrupted fields, missing length/port bytes
// and unknown address types across IPv4, domain and IPv6.
func TestParseSOCKS5UDPCorruptedAndTruncated(t *testing.T) {
	ipv6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	validIPv4 := udpParseWireIPv4([4]byte{192, 0, 2, 10}, 0x1234, []byte("payload"))
	validDomain := udpParseWireDomain("example.invalid", 0x5678, []byte("payload"))
	validIPv6 := udpParseWireIPv6(ipv6, 53, []byte("payload"))

	truncated := []struct {
		name      string
		wire      []byte
		headerLen int
	}{
		{name: "ipv4", wire: validIPv4, headerLen: 10},
		{name: "domain", wire: validDomain, headerLen: 7 + len("example.invalid")},
		{name: "ipv6", wire: validIPv6, headerLen: 22},
	}
	for _, tc := range truncated {
		t.Run("truncated/"+tc.name, func(t *testing.T) {
			if len(tc.wire) <= tc.headerLen {
				t.Fatalf("%s test wire has no payload: %d", tc.name, len(tc.wire))
			}
			for n := 0; n < tc.headerLen; n++ {
				host, port, payload, ok := parseSOCKS5UDP(tc.wire[:n])
				if ok || host != "" || port != 0 || payload != nil {
					t.Fatalf("parseSOCKS5UDP(%d-byte prefix of %s) = %q, %d, %v, %v; want zero values, false",
						n, tc.name, host, port, payload, ok)
				}
			}
		})
	}

	maxName := strings.Repeat("a", 255)
	corrupted := []struct {
		name string
		wire []byte
	}{
		{name: "ipv4-reserved-first-byte", wire: []byte{1, 0, 0, 1, 192, 0, 2, 10, 0x12, 0x34}},
		{name: "ipv4-reserved-second-byte", wire: []byte{0, 1, 0, 1, 192, 0, 2, 10, 0x12, 0x34}},
		{name: "ipv4-reserved-both-bytes", wire: []byte{0x80, 0x80, 0, 1, 192, 0, 2, 10, 0x12, 0x34}},
		{name: "ipv4-unknown-atyp-0", wire: []byte{0, 0, 0, 0, 192, 0, 2, 10, 0x12, 0x34}},
		{name: "ipv4-unknown-atyp-2", wire: []byte{0, 0, 0, 2, 192, 0, 2, 10, 0x12, 0x34}},
		{name: "ipv4-unknown-atyp-255", wire: []byte{0, 0, 0, 255, 192, 0, 2, 10, 0x12, 0x34}},
		{name: "ipv4-address-truncated", wire: []byte{0, 0, 0, 1, 192, 0, 2}},
		{name: "ipv4-missing-port-byte", wire: []byte{0, 0, 0, 1, 192, 0, 2, 10, 0x12}},
		{name: "domain-missing-length-byte", wire: []byte{0, 0, 0, 3}},
		{name: "domain-zero-length", wire: []byte{0, 0, 0, 3, 0, 0x12, 0x34}},
		{name: "domain-declared-length-exceeds-buffer", wire: []byte{0, 0, 0, 3, 5, 'a', 'b', 'c', 0x12, 0x34}},
		{name: "domain-max-length-missing-port-byte", wire: append(append([]byte{0, 0, 0, 3, 255}, maxName...), 0x12)},
		{name: "domain-missing-port-both-bytes", wire: []byte{0, 0, 0, 3, 4, 't', 'e', 's', 't'}},
		{name: "ipv6-address-truncated", wire: []byte{0, 0, 0, 4, 0x20, 0x01, 0x0d, 0xb8}},
		{name: "ipv6-missing-port-byte", wire: append(append([]byte{0, 0, 0, 4}, ipv6[:]...), 0x00)},
		{name: "ipv6-unknown-atyp-after-address", wire: append(append([]byte{0, 0, 0, 9}, ipv6[:]...), 0x00, 53)},
	}
	for _, tc := range corrupted {
		t.Run("corrupted/"+tc.name, func(t *testing.T) {
			host, port, payload, ok := parseSOCKS5UDP(tc.wire)
			if ok || host != "" || port != 0 || payload != nil {
				t.Fatalf("parseSOCKS5UDP(%x) = %q, %d, %v, %v; want zero values, false",
					tc.wire, host, port, payload, ok)
			}
		})
	}
}

// TestSOCKS5UDPDatagramRoundTrip ties both codec directions together: the
// datagram produced by socks5UDPDatagram() for every supported address type
// and payload size class decodes through parseSOCKS5UDP() back to the same
// host, port and payload. Maximum-payload cases sit exactly at the 65507-byte
// wire limit per address type (Stage 9.3) and must round-trip unchanged.
func TestSOCKS5UDPDatagramRoundTrip(t *testing.T) {
	longName := strings.Repeat("r", 255)
	cases := []struct {
		name        string
		host        string
		port        int
		payload     []byte
		wantWireLen int
	}{
		{
			name:        "ipv4-empty-nil",
			host:        "192.0.2.10",
			port:        53,
			payload:     nil,
			wantWireLen: 10,
		},
		{
			name:        "ipv4-empty-non-nil",
			host:        "127.0.0.1",
			port:        443,
			payload:     []byte{},
			wantWireLen: 10,
		},
		{
			name:        "ipv4-ascii-payload",
			host:        "127.0.0.1",
			port:        443,
			payload:     []byte("abc"),
			wantWireLen: 13,
		},
		{
			name:        "ipv4-binary-max-port",
			host:        "10.20.30.40",
			port:        65535,
			payload:     []byte{0, 0xff, 0x80, 0, 1},
			wantWireLen: 15,
		},
		{
			name:        "ipv4-max-payload",
			host:        "203.0.113.7",
			port:        0x1234,
			payload:     udpLimitPayload(udpMaxPayload - 10),
			wantWireLen: udpMaxPayload,
		},
		{
			name:        "domain-empty-nil",
			host:        "example.invalid",
			port:        53,
			payload:     nil,
			wantWireLen: 7 + len("example.invalid"),
		},
		{
			name:        "domain-utf8",
			host:        "münchen.example",
			port:        0x0102,
			payload:     []byte("x"),
			wantWireLen: 7 + len("münchen.example") + 1,
		},
		{
			name:        "domain-min-name-max-payload",
			host:        "a",
			port:        5353,
			payload:     udpLimitPayload(udpMaxPayload - (7 + 1)),
			wantWireLen: udpMaxPayload,
		},
		{
			name:        "domain-max-name-max-payload",
			host:        longName,
			port:        65535,
			payload:     udpLimitPayload(udpMaxPayload - (7 + 255)),
			wantWireLen: udpMaxPayload,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payloadBefore := append([]byte(nil), tc.payload...)
			if tc.wantWireLen > udpMaxPayload {
				t.Fatalf("test wire length = %d, exceeds %d", tc.wantWireLen, udpMaxPayload)
			}

			wire := socks5UDPDatagram(tc.host, tc.port, tc.payload)
			if len(wire) != tc.wantWireLen {
				t.Fatalf("datagram length = %d, want %d", len(wire), tc.wantWireLen)
			}

			gotHost, gotPort, gotPayload, ok := parseSOCKS5UDP(wire)
			if !ok {
				t.Fatalf("parseSOCKS5UDP rejected the %d-byte encoded datagram", len(wire))
			}
			if gotHost != tc.host || gotPort != tc.port {
				t.Fatalf("round trip = %q:%d, want %q:%d", gotHost, gotPort, tc.host, tc.port)
			}
			if !bytes.Equal(gotPayload, tc.payload) {
				t.Fatalf("round trip payload = %d bytes, want %d bytes equal to the input", len(gotPayload), len(tc.payload))
			}
			if !bytes.Equal(tc.payload, payloadBefore) {
				t.Fatalf("input payload mutated: got %d bytes, want %d", len(tc.payload), len(payloadBefore))
			}
		})
	}
}

// TestReadRelayDropsFragmentsAndMalformedPackets verifies the Stage 9.5 relay
// path end to end offline: fragments and corrupted/truncated SOCKS5 UDP replies
// are dropped by readRelay without closing the association, and a valid reply
// after them is still delivered unchanged.
func TestReadRelayDropsFragmentsAndMalformedPackets(t *testing.T) {
	p := udpTestStartRelayProxy(t)
	_, app, s := udpTestNewAssociation(t, p.config)
	appConn := udpTestAppConn(t, app)
	udpTestAppSend(t, appConn, protocolTestFrame(udpFlagDest, 0, 53, [4]byte{8, 8, 8, 8}, []byte("query")))
	udpTestWaitControl(t, p.control)
	relaySrc := udpTestRelayDatagram(t, p.relay, "8.8.8.8", 53, []byte("query"))

	withFrag := func(wire []byte, frag byte) []byte {
		bad := bytes.Clone(wire)
		bad[2] = frag
		return bad
	}
	ipv6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	malformed := [][]byte{
		withFrag(udpParseWireIPv4([4]byte{8, 8, 8, 8}, 53, []byte("bad")), 1),
		withFrag(udpParseWireDomain("fragment.example", 53, []byte("bad")), 255),
		withFrag(udpParseWireIPv6(ipv6, 53, []byte("bad")), 128),
		[]byte{0, 1, 0, 1, 8, 8, 8, 8, 0, 53},
		[]byte{0, 0, 0, 1, 8, 8},
		[]byte{0, 0, 0, 3, 0, 0, 53},
		[]byte{0, 0, 0, 9, 8, 8, 8, 8, 0, 53},
		{},
	}
	for i, wire := range malformed {
		if _, err := p.relay.WriteToUDP(wire, relaySrc); err != nil {
			t.Fatalf("send malformed packet %d: %v", i, err)
		}
	}
	if _, err := p.relay.WriteToUDP(socks5UDPDatagram("8.8.8.8", 53, []byte("ok")), relaySrc); err != nil {
		t.Fatalf("send valid relay reply: %v", err)
	}

	flags, reserved, port, ip, payload := protocolTestDecodeFrame(t, udpTestAppRecv(t, appConn))
	if flags != 0 || reserved != 0 || port != 53 || ip != [4]byte{8, 8, 8, 8} || string(payload) != "ok" {
		t.Fatalf("valid reply frame = flags %d, reserved %d, %v:%d, %q; want 0, 0, 8.8.8.8:53, \"ok\"",
			flags, reserved, ip, port, payload)
	}
	if n := udpTestAssociationCount(s); n != 1 {
		t.Fatalf("registered associations = %d after malformed replies, want 1", n)
	}
	if err := appConn.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	extra := make([]byte, udpHeaderSize+udpMaxDatagram)
	if n, err := appConn.Read(extra); err == nil {
		t.Fatalf("unexpected extra application frame of %d bytes after valid reply", n)
	} else {
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			t.Fatalf("unexpected application read error after valid reply: %v", err)
		}
	}
}

// TestReadRelayDropsForeignSender verifies the Stage 9.6 relay endpoint
// policy end to end offline: valid SOCKS5 replies sent from a foreign UDP
// source (different port at the relay IP, and the relay port at a different
// loopback IP) are dropped without reaching the application or breaking the
// association, while replies from the negotiated relay endpoint are delivered
// and later traffic still works.
func TestReadRelayDropsForeignSender(t *testing.T) {
	p := udpTestStartRelayProxy(t)
	_, app, s := udpTestNewAssociation(t, p.config)
	appConn := udpTestAppConn(t, app)
	udpTestAppSend(t, appConn, protocolTestFrame(udpFlagDest, 0, 53, [4]byte{8, 8, 8, 8}, []byte("query")))
	udpTestWaitControl(t, p.control)
	relaySrc := udpTestRelayDatagram(t, p.relay, "8.8.8.8", 53, []byte("query"))

	relayAddr := p.relay.LocalAddr().(*net.UDPAddr)
	if relayAddr.Port == 0 || relayAddr.IP.To4() == nil {
		t.Fatalf("mock relay address = %v, want concrete IPv4:port", relayAddr)
	}
	sameIPOtherPort := udpTestListenUDP(t, net.IPv4(127, 0, 0, 1))
	otherIPSamePort, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: relayAddr.Port})
	if err != nil {
		t.Fatalf("listen on foreign relay port: %v", err)
	}
	t.Cleanup(func() { otherIPSamePort.Close() })
	for _, foreign := range []struct {
		name string
		conn *net.UDPConn
	}{
		{"same-ip-other-port", sameIPOtherPort},
		{"other-ip-same-port", otherIPSamePort},
	} {
		wire := socks5UDPDatagram("8.8.8.8", 53, []byte(foreign.name))
		if _, err := foreign.conn.WriteToUDP(wire, relaySrc); err != nil {
			t.Fatalf("send %s foreign reply: %v", foreign.name, err)
		}
	}

	if err := appConn.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	extra := make([]byte, udpHeaderSize+udpMaxDatagram)
	if n, err := appConn.Read(extra); err == nil {
		t.Fatalf("foreign relay sender delivered a %d-byte application frame", n)
	} else {
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			t.Fatalf("unexpected application read error after foreign replies: %v", err)
		}
	}

	if _, err := p.relay.WriteToUDP(socks5UDPDatagram("8.8.8.8", 53, []byte("ok")), relaySrc); err != nil {
		t.Fatalf("send valid relay reply: %v", err)
	}
	flags, reserved, port, ip, payload := protocolTestDecodeFrame(t, udpTestAppRecv(t, appConn))
	if flags != 0 || reserved != 0 || port != 53 || ip != [4]byte{8, 8, 8, 8} || string(payload) != "ok" {
		t.Fatalf("valid reply frame = flags %d, reserved %d, %v:%d, %q; want 0, 0, 8.8.8.8:53, \"ok\"",
			flags, reserved, ip, port, payload)
	}
	if n := udpTestAssociationCount(s); n != 1 {
		t.Fatalf("registered associations = %d after foreign replies, want 1", n)
	}

	udpTestAppSend(t, appConn, protocolTestFrame(udpFlagDest, 0, 53, [4]byte{8, 8, 8, 8}, []byte("second")))
	relaySrc = udpTestRelayDatagram(t, p.relay, "8.8.8.8", 53, []byte("second"))
	if _, err := p.relay.WriteToUDP(socks5UDPDatagram("8.8.8.8", 53, []byte("again")), relaySrc); err != nil {
		t.Fatalf("send second valid relay reply: %v", err)
	}
	_, _, port, ip, payload = protocolTestDecodeFrame(t, udpTestAppRecv(t, appConn))
	if port != 53 || ip != [4]byte{8, 8, 8, 8} || string(payload) != "again" {
		t.Fatalf("second reply = %v:%d, %q; want 8.8.8.8:53, \"again\"", ip, port, payload)
	}
	if n := udpTestAssociationCount(s); n != 1 {
		t.Fatalf("registered associations = %d after second reply, want 1", n)
	}
	if err := appConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := appConn.Read(extra); err == nil {
		t.Fatalf("unexpected extra application frame of %d bytes", n)
	} else {
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			t.Fatalf("unexpected application read error after second reply: %v", err)
		}
	}
}

// TestReadRelayDropsGarbageAndForeignDatagrams completes the Stage 9.5/9.6
// drop policy: non-SOCKS5 garbage sent by the negotiated relay endpoint and a
// valid SOCKS5 reply sent from a foreign endpoint that differs in both address
// and port never reach the application and do not close or disturb the
// association, while valid relay replies before and after them are delivered
// unchanged and both directions keep working.
func TestReadRelayDropsGarbageAndForeignDatagrams(t *testing.T) {
	p := udpTestStartRelayProxy(t)
	_, app, s := udpTestNewAssociation(t, p.config)
	appConn := udpTestAppConn(t, app)
	udpTestAppSend(t, appConn, protocolTestFrame(0, 0, 0, [4]byte{}, []byte("query")))
	udpTestWaitControl(t, p.control)
	relaySrc := udpTestRelayDatagram(t, p.relay, "8.8.8.8", 53, []byte("query"))

	// A valid reply from the negotiated endpoint is delivered first, so the
	// drops below cannot be mistaken for a dead relay path.
	if _, err := p.relay.WriteToUDP(socks5UDPDatagram("8.8.8.8", 53, []byte("ok")), relaySrc); err != nil {
		t.Fatalf("send valid relay reply: %v", err)
	}
	flags, reserved, port, ip, payload := protocolTestDecodeFrame(t, udpTestAppRecv(t, appConn))
	if flags != 0 || reserved != 0 || port != 53 || ip != [4]byte{8, 8, 8, 8} || string(payload) != "ok" {
		t.Fatalf("valid reply frame = flags %d, reserved %d, %v:%d, %q; want 0, 0, 8.8.8.8:53, \"ok\"",
			flags, reserved, ip, port, payload)
	}

	// Non-SOCKS5 garbage from the negotiated relay endpoint itself: text,
	// binary junk, a TCP method greeting on the UDP path, and reserved bytes
	// with an unknown address type.
	relayPort := p.relay.LocalAddr().(*net.UDPAddr).Port
	garbage := [][]byte{
		[]byte("HTTP/1.1 400 Bad Request\r\n\r\n"),
		bytes.Repeat([]byte{0xff}, 64),
		[]byte{5, 1, 0},
		[]byte{0, 0, 0, 0, 1, 2, 3},
	}
	for i, wire := range garbage {
		if _, err := p.relay.WriteToUDP(wire, relaySrc); err != nil {
			t.Fatalf("send garbage packet %d: %v", i, err)
		}
	}

	// A valid SOCKS5 reply from a foreign endpoint that differs in both
	// address and port from the negotiated relay endpoint.
	foreign := udpTestListenUDP(t, net.IPv4(127, 0, 0, 2))
	foreignPort := foreign.LocalAddr().(*net.UDPAddr).Port
	if foreignPort == relayPort {
		t.Fatalf("foreign endpoint port %d equals the relay port", foreignPort)
	}
	if _, err := foreign.WriteToUDP(socks5UDPDatagram("8.8.8.8", 53, []byte("foreign-both")), relaySrc); err != nil {
		t.Fatalf("send foreign reply: %v", err)
	}

	if err := appConn.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	extra := make([]byte, udpHeaderSize+udpMaxDatagram)
	if n, err := appConn.Read(extra); err == nil {
		t.Fatalf("unexpected application frame of %d bytes after garbage and foreign replies", n)
	} else {
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			t.Fatalf("unexpected application read error after garbage and foreign replies: %v", err)
		}
	}

	// The association stays open and both directions keep working.
	if n := udpTestAssociationCount(s); n != 1 {
		t.Fatalf("registered associations = %d after garbage and foreign replies, want 1", n)
	}
	udpTestAppSend(t, appConn, protocolTestFrame(0, 0, 0, [4]byte{}, []byte("second")))
	relaySrc = udpTestRelayDatagram(t, p.relay, "8.8.8.8", 53, []byte("second"))
	if _, err := p.relay.WriteToUDP(socks5UDPDatagram("8.8.8.8", 53, []byte("again")), relaySrc); err != nil {
		t.Fatalf("send second valid relay reply: %v", err)
	}
	_, _, port, ip, payload = protocolTestDecodeFrame(t, udpTestAppRecv(t, appConn))
	if port != 53 || ip != [4]byte{8, 8, 8, 8} || string(payload) != "again" {
		t.Fatalf("second reply = %v:%d, %q; want 8.8.8.8:53, \"again\"", ip, port, payload)
	}
	if err := appConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := appConn.Read(extra); err == nil {
		t.Fatalf("unexpected extra application frame of %d bytes", n)
	} else {
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			t.Fatalf("unexpected application read error after second reply: %v", err)
		}
	}
}

// TestUDPMultipleProxiedDestinations verifies Stage 8 multiplexing on one
// association: two distinct proxied IPv4 destinations share the single
// negotiated relay endpoint, and replies from both are delivered with their
// correct distinct relay-reported sources. A reply whose inner source differs
// from the last requested destination is not filtered: the broker reports the
// actual mapped source (Stage 9.7) without broker-side destination filtering
// (Stage 9.8), after the Stage 9.6 transport check.
func TestUDPMultipleProxiedDestinations(t *testing.T) {
	p := udpTestStartRelayProxy(t)
	c := p.config
	c.LocalNets = nil
	a, app, s := udpTestNewAssociationTo(t, c, nil, [4]byte{}, 0)
	appConn := udpTestAppConn(t, app)
	if direct := udpDirectSocket(a); direct != nil {
		t.Fatal("direct UDP socket was created at association setup")
	}

	dests := []struct {
		ip      [4]byte
		host    string
		port    uint16
		srcIP   [4]byte
		srcPort uint16
	}{
		{ip: [4]byte{203, 0, 113, 10}, host: "203.0.113.10", port: 5353, srcIP: [4]byte{198, 51, 100, 10}, srcPort: 5001},
		{ip: [4]byte{203, 0, 113, 11}, host: "203.0.113.11", port: 5354, srcIP: [4]byte{198, 51, 100, 11}, srcPort: 5002},
	}

	controlReady := false
	request := func(i int, payload string) *net.UDPAddr {
		t.Helper()
		d := dests[i]
		udpTestAppSend(t, appConn, protocolTestFrame(udpFlagDest, 0, d.port, d.ip, []byte(payload)))
		if !controlReady {
			udpTestWaitControl(t, p.control)
			controlReady = true
		}
		return udpTestRelayDatagram(t, p.relay, d.host, int(d.port), []byte(payload))
	}
	reply := func(i int, relaySrc *net.UDPAddr, payload string) {
		t.Helper()
		d := dests[i]
		// The reply's inner source is the destination's real responder
		// (198.51.100.x), not the requested destination address itself.
		srcHost := net.IP(d.srcIP[:]).String()
		if _, err := p.relay.WriteToUDP(socks5UDPDatagram(srcHost, int(d.srcPort), []byte(payload)), relaySrc); err != nil {
			t.Fatalf("send reply from %s: %v", srcHost, err)
		}
	}
	expect := func(i int, payload string) {
		t.Helper()
		d := dests[i]
		flags, reserved, port, ip, got := protocolTestDecodeFrame(t, udpTestAppRecv(t, appConn))
		if flags != 0 || reserved != 0 || ip != d.srcIP || port != d.srcPort || string(got) != payload {
			t.Fatalf("reply frame = flags %#x reserved %#x %v:%d %q, want %v:%d %q",
				flags, reserved, ip, port, got, d.srcIP, d.srcPort, payload)
		}
	}

	// Both destinations are served by the same negotiated relay endpoint.
	relaySrcA := request(0, "query-a")
	relaySrcB := request(1, "query-b")
	if !relaySrcA.IP.Equal(relaySrcB.IP) || relaySrcA.Port != relaySrcB.Port {
		t.Fatalf("relay endpoints differ: %v and %v, want one endpoint for both destinations", relaySrcA, relaySrcB)
	}

	reply(0, relaySrcA, "reply-a")
	expect(0, "reply-a")
	reply(1, relaySrcB, "reply-b")
	expect(1, "reply-b")

	// After a request to destination A, a relay datagram whose inner source is
	// destination B is still delivered with B's actual source, and the
	// following A reply keeps its own distinct source.
	request(0, "query-a-2")
	reply(1, relaySrcB, "late-b")
	expect(1, "late-b")
	reply(0, relaySrcA, "late-a")
	expect(0, "late-a")

	if got := p.dials.Load(); got != 1 {
		t.Fatalf("SOCKS5 control connections = %d, want 1", got)
	}
	if n := udpTestAssociationCount(s); n != 1 {
		t.Fatalf("registered associations = %d, want 1", n)
	}
	if direct := udpDirectSocket(a); direct != nil {
		t.Fatal("proxied destinations created a direct UDP socket")
	}
	if err := appConn.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	extra := make([]byte, udpHeaderSize+udpMaxDatagram)
	if n, err := appConn.Read(extra); err == nil {
		t.Fatalf("unexpected extra application frame of %d bytes", n)
	} else {
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			t.Fatalf("unexpected application read error: %v", err)
		}
	}
	protocolTestExpectNoUDP(t, p.relay)
}
