package broker

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"pxy/internal/config"
)

// A blocked diagnostic keeps a real Serve handler alive independently of its
// canceled context, allowing the shutdown ordering to be observed.
type serveShutdownWriter struct {
	entered chan struct{}
	release chan struct{}
}

func (w *serveShutdownWriter) Write(p []byte) (int, error) {
	close(w.entered)
	<-w.release
	return len(p), nil
}

func serveShutdownListener(t *testing.T) *net.UnixListener {
	t.Helper()
	addr := &net.UnixAddr{Name: filepath.Join(t.TempDir(), "broker.sock"), Net: "unix"}
	listener, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	return listener
}

func serveShutdownDial(t *testing.T, listener *net.UnixListener) *net.UnixConn {
	t.Helper()
	conn, err := net.DialUnix("unix", nil, listener.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn
}

func serveShutdownReceiveFD(t *testing.T, conn *net.UnixConn) *net.UnixConn {
	t.Helper()
	reply := make([]byte, MessageSize)
	oob := make([]byte, syscall.CmsgSpace(4))
	n, oobn, flags, _, err := conn.ReadMsgUnix(reply, oob)
	if err != nil {
		t.Fatal(err)
	}
	messages, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		t.Fatal(err)
	}
	var fds []int
	for _, msg := range messages {
		rights, err := syscall.ParseUnixRights(&msg)
		if err != nil {
			t.Fatal(err)
		}
		fds = append(fds, rights...)
	}
	t.Cleanup(func() {
		for _, fd := range fds {
			syscall.Close(fd)
		}
	})
	if flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 || len(fds) != 1 {
		t.Fatalf("reply flags %#x, fds %v", flags, fds)
	}
	if _, err := io.ReadFull(conn, reply[n:]); err != nil {
		t.Fatal(err)
	}
	if got := binary.BigEndian.Uint32(reply[:4]); got != OK {
		t.Fatalf("ConnectUDP status = %d, want OK", got)
	}
	file := os.NewFile(uintptr(fds[0]), "serve-shutdown-app")
	app, err := net.FileConn(file)
	file.Close()
	fds = nil
	if err != nil {
		t.Fatal(err)
	}
	unix, ok := app.(*net.UnixConn)
	if !ok {
		app.Close()
		t.Fatalf("application connection = %T", app)
	}
	t.Cleanup(func() { unix.Close() })
	return unix
}

func serveShutdownWait(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func TestServeShutdownOrdering(t *testing.T) {
	writer := &serveShutdownWriter{entered: make(chan struct{}), release: make(chan struct{})}
	var releaseHandler sync.Once
	t.Cleanup(func() { releaseHandler.Do(func() { close(writer.release) }) })
	s := New(config.Defaults(), slog.New(slog.NewTextHandler(writer, nil)))
	listener := serveShutdownListener(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	served := make(chan error, 1)
	go func() { served <- s.Serve(ctx, listener) }()

	client := serveShutdownDial(t, listener)
	req := make([]byte, MessageSize)
	req[0], req[1] = Version, ConnectUDP
	if _, err := client.Write(req); err != nil {
		t.Fatal(err)
	}
	app := serveShutdownReceiveFD(t, client)
	s.mu.Lock()
	var a *udpAssociation
	for _, association := range s.associations {
		a = association
	}
	s.mu.Unlock()
	if a == nil {
		t.Fatal("association not registered")
	}

	// An extra tracked goroutine acts as a deterministic assocWG barrier.
	groupRelease := make(chan struct{})
	var releaseGroup sync.Once
	t.Cleanup(func() { releaseGroup.Do(func() { close(groupRelease) }) })
	s.assocWG.Go(func() { <-groupRelease })

	blocked := serveShutdownDial(t, listener)
	req[0] = Version + 1
	if _, err := blocked.Write(req); err != nil {
		t.Fatal(err)
	}
	serveShutdownWait(t, writer.entered, "handler entering logger")
	cancel()

	// An additional AcceptUnix must wake with the listener closed; it cannot
	// consume a connection because no further client dials are made.
	acceptDone := make(chan error, 1)
	go func() {
		conn, err := listener.AcceptUnix()
		if conn != nil {
			conn.Close()
		}
		acceptDone <- err
	}()
	if err := udpLifecycleWait(t, acceptDone); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("accept after cancellation = %v, want closed listener", err)
	}
	serveShutdownWait(t, a.ctx.Done(), "association context cancellation")
	if udpTestAssociationCount(s) != 1 {
		t.Fatal("association removed before blocked handler exited")
	}
	if _, err := app.Write(protocolTestFrame(0, 0, 0, [4]byte{}, nil)); err != nil {
		t.Fatalf("association closed before blocked handler exited: %v", err)
	}
	select {
	case err := <-served:
		t.Fatalf("Serve returned before blocked handler exited: %v", err)
	default:
	}

	releaseHandler.Do(func() { close(writer.release) })
	if err := app.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Read(make([]byte, 1)); !errors.Is(err, io.EOF) && !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("association endpoint after shutdown = %v, want EOF or reset", err)
	}
	// close waits for any concurrent closeOnce winner, so the registry and
	// resource cleanup have completed before checking the final group barrier.
	a.close()
	if n := udpTestAssociationCount(s); n != 0 {
		t.Fatalf("registered associations after close = %d", n)
	}
	select {
	case err := <-served:
		t.Fatalf("Serve returned before association goroutines completed: %v", err)
	default:
	}
	releaseGroup.Do(func() { close(groupRelease) })
	if err := udpLifecycleWait(t, served); err != nil {
		t.Fatal(err)
	}
}

func TestServeShutdownConcurrentRequests(t *testing.T) {
	const requests = 32
	s := New(config.Defaults(), nil)
	listener := serveShutdownListener(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	served := make(chan error, 1)
	go func() { served <- s.Serve(ctx, listener) }()

	clients := make([]*net.UnixConn, requests)
	for i := range clients {
		clients[i] = serveShutdownDial(t, listener)
	}
	req := make([]byte, MessageSize)
	req[0], req[1] = Version, ConnectUDP
	// Ensure requests have reached the listener before racing the rest with
	// cancellation. Their replies deliberately remain unread.
	for _, client := range clients[:requests/2] {
		if _, err := client.Write(req); err != nil {
			t.Fatal(err)
		}
	}
	start := make(chan struct{})
	var writers sync.WaitGroup
	for _, client := range clients[requests/2:] {
		writers.Go(func() {
			<-start
			_, _ = client.Write(req) // Cancellation can close any request.
		})
	}
	close(start)
	cancel()
	writers.Wait()
	if err := udpLifecycleWait(t, served); err != nil {
		t.Fatal(err)
	}
	if n := udpTestAssociationCount(s); n != 0 {
		t.Fatalf("registered associations after Serve returned = %d", n)
	}
	// Closing every client also releases any descriptors queued in unread
	// SCM_RIGHTS replies; the server has already joined its tracked goroutines.
}
