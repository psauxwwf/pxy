package broker

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"

	"pxy/internal/config"
)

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
	a, app, err := s.newUDPAssociation(context.Background(), ip, port)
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

func udpTestDirectConfig() config.Config {
	c := config.Defaults()
	c.LocalNets = []config.LocalNet{{
		IP: net.IPv4(127, 0, 0, 0).To4(), Mask: net.IPv4(255, 0, 0, 0).To4(),
	}}
	c.Proxies = nil
	return c
}

func TestUDPAssociationConcurrentClose(t *testing.T) {
	c := udpTestDirectConfig()
	target := udpTestListenUDP(t, net.IPv4(127, 0, 0, 1))
	port := target.LocalAddr().(*net.UDPAddr).Port
	a, app, s := udpTestNewAssociationTo(t, c, nil, [4]byte{}, 0)
	appConn := udpTestAppConn(t, app)

	frame := protocolTestFrame(udpFlagDest, 0, uint16(port), [4]byte{127, 0, 0, 1}, []byte("x"))
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(a.close)
	}
	wg.Go(func() {
		for range 8 {
			_, _ = appConn.Write(frame)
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

// udpLimitPayload returns n bytes with a non-repeating pattern so tests can
// detect truncation, extension or byte reordering in a large payload.
func udpLimitPayload(n int) []byte {
	payload := make([]byte, n)
	for i := range payload {
		payload[i] = byte(i*31 + i/251 + 7)
	}
	return payload
}
