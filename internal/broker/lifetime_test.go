//go:build linux

package broker

import (
	"context"
	"encoding/binary"
	"net"
	"os/exec"
	"testing"
	"time"

	"pxy/internal/config"
)

func lifetimeWait(t *testing.T, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func lifetimeRequest(pid int) []byte {
	req := make([]byte, MessageSize)
	req[0], req[1] = Version, Lifetime
	binary.BigEndian.PutUint32(req[4:8], uint32(pid))
	return req
}

func startLifetimeServe(t *testing.T, grace time.Duration) (*Server, *net.UnixListener, chan struct{}, <-chan error) {
	t.Helper()
	s := New(config.Defaults(), nil)
	listener := serveShutdownListener(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	gone := make(chan struct{})
	served := make(chan error, 1)
	go func() {
		served <- s.ServeWithLifetime(ctx, listener, gone, grace)
	}()
	return s, listener, gone, served
}

// Registering a PID and then closing the lifetime connection (as close_fds
// daemonization does) must keep the broker alive until the process exits.
func TestLifetimePidSurvivesClosedConnection(t *testing.T) {
	s, listener, gone, served := startLifetimeServe(t, 50*time.Millisecond)
	child := exec.Command("sleep", "30")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = child.Process.Kill()
		_ = child.Wait()
	})
	conn := serveShutdownDial(t, listener)
	if _, err := conn.Write(lifetimeRequest(child.Process.Pid)); err != nil {
		t.Fatal(err)
	}
	lifetimeWait(t, func() bool {
		s.lifetime.mu.Lock()
		defer s.lifetime.mu.Unlock()
		_, ok := s.lifetime.pids[child.Process.Pid]
		return ok
	}, "pidfd registration")
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	close(gone)
	select {
	case err := <-served:
		t.Fatalf("broker exited while registered process is alive: %v", err)
	case <-time.After(3 * 50 * time.Millisecond):
	}
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = child.Wait()
	select {
	case err := <-served:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("broker did not exit after registered process died")
	}
}

// Without pidfd tracking (invalid PID), the held-open lifetime connection is
// the fallback lease. It keeps the broker alive until the caller closes it.
func TestLifetimeConnectionFallback(t *testing.T) {
	s, listener, gone, served := startLifetimeServe(t, 50*time.Millisecond)
	conn := serveShutdownDial(t, listener)
	if _, err := conn.Write(lifetimeRequest(0)); err != nil {
		t.Fatal(err)
	}
	lifetimeWait(t, func() bool { return s.lifetime.active() }, "lifetime connection")
	close(gone)
	select {
	case err := <-served:
		t.Fatalf("broker exited while lifetime connection is open: %v", err)
	case <-time.After(3 * 50 * time.Millisecond):
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-served:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("broker did not exit after lifetime connection closed")
	}
}
