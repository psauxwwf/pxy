package broker

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"path/filepath"
	"sync"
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

	blocked := serveShutdownDial(t, listener)
	req := make([]byte, MessageSize)
	req[0], req[1] = Version+1, Resolve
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
	select {
	case err := <-acceptDone:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("accept after cancellation = %v, want closed listener", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for listener close")
	}
	select {
	case err := <-served:
		t.Fatalf("Serve returned before blocked handler exited: %v", err)
	default:
	}

	releaseHandler.Do(func() { close(writer.release) })
	select {
	case err := <-served:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after blocked handler exited")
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
	req[0], req[1] = Version, Resolve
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
	select {
	case err := <-served:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after concurrent requests")
	}
}
