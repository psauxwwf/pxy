package broker

import (
	"context"
	"errors"
	"net"
	"runtime"
	"syscall"
	"testing"
	"time"
)

// udpLockingFillReplies fills the real seqpacket send queue without blocking.
// With no application reader, the next normal reply write must wait.
func udpLockingFillReplies(t *testing.T, conn *net.UnixConn) {
	t.Helper()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var sendErr error
	full := false
	err = raw.Control(func(fd uintptr) {
		for range 10000 {
			_, sendErr = syscall.SendmsgN(int(fd), []byte{0}, nil, nil, syscall.MSG_DONTWAIT|syscall.MSG_NOSIGNAL)
			if errors.Is(sendErr, syscall.EAGAIN) || errors.Is(sendErr, syscall.EWOULDBLOCK) {
				full = true
				return
			}
			if sendErr != nil {
				return
			}
		}
	})
	if err != nil || !full {
		t.Fatalf("fill reply queue: full=%v, send=%v, control=%v", full, sendErr, err)
	}
}

func udpLockingWait(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// No other writer is active, so seeing writeMu held confirms the chosen reader
// has reached the full app queue. Seeing it free after close confirms that the
// interrupted writer released it before entering closeOnce.
func udpLockingWaitWriteMu(t *testing.T, a *udpAssociation, held bool) {
	t.Helper()
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	for {
		acquired := a.writeMu.TryLock()
		if acquired {
			a.writeMu.Unlock()
		}
		if acquired != held {
			return
		}
		select {
		case <-deadline.C:
			t.Fatalf("timed out waiting for writeMu held=%v", held)
		default:
			runtime.Gosched()
		}
	}
}

func udpLockingWaitRelayClosed(t *testing.T, a *udpAssociation) {
	t.Helper()
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	for {
		if a.relayMu.TryLock() {
			closed := a.relay == nil && a.relayUDP == nil
			a.relayMu.Unlock()
			if closed {
				return
			}
		}
		select {
		case <-deadline.C:
			t.Fatal("timed out waiting for relay teardown")
		default:
			runtime.Gosched()
		}
	}
}

// Exercise the actual reader goroutines and a full Unix socket queue. Both
// control, reply-write error, and explicit close winners are forced while close
// is held at relayMu; directMu keeps teardown in progress as writers unwind.
func TestUDPLockingCloseWithBlockedReplyAndControlError(t *testing.T) {
	for _, reader := range []string{"direct", "relay"} {
		for _, winner := range []string{"close", "control", "reply"} {
			t.Run(reader+"/"+winner, func(t *testing.T) {
				p := udpTestStartRelayProxy(t)
				s := New(p.config, nil)
				a, app, err := s.newUDPAssociation(context.Background(), [4]byte{8, 8, 8, 8}, 53, context.Background())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					app.Close()
					done := make(chan struct{})
					go func() {
						s.closeUDPAssociations()
						s.assocWG.Wait()
						close(done)
					}()
					select {
					case <-done:
					case <-time.After(3 * time.Second):
						t.Error("cleanup: association goroutines did not exit")
					}
				})
				control := udpTestWaitControl(t, p.control)
				target := udpTestListenUDP(t, net.IPv4(127, 0, 0, 1))
				if err := a.sendDirect("127.0.0.1", target.LocalAddr().(*net.UDPAddr).Port, []byte("direct")); err != nil {
					t.Fatal(err)
				}
				if err := target.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
					t.Fatal(err)
				}
				_, directAddr, err := target.ReadFromUDP(make([]byte, 32))
				if err != nil {
					t.Fatal(err)
				}
				if err := a.sendProxied("8.8.8.8", 53, []byte("relay")); err != nil {
					t.Fatal(err)
				}
				relayAddr := udpTestRelayDatagram(t, p.relay, "8.8.8.8", 53, []byte("relay"))
				udpLockingFillReplies(t, a.app)
				if reader == "direct" {
					_, err = target.WriteToUDP([]byte("reply"), directAddr)
				} else {
					_, err = p.relay.WriteToUDP(socks5UDPDatagram("8.8.8.8", 53, []byte("reply")), relayAddr)
				}
				if err != nil {
					t.Fatal(err)
				}
				udpLockingWaitWriteMu(t, a, true)

				a.relayMu.Lock()
				a.directMu.Lock()
				relayLocked, directLocked := true, true
				defer func() {
					if relayLocked {
						a.relayMu.Unlock()
					}
					if directLocked {
						a.directMu.Unlock()
					}
				}()
				closed := make(chan struct{})
				startClose := func() { go func() { a.close(); close(closed) }() }
				switch winner {
				case "close":
					startClose()
				case "control":
					if err := control.Close(); err != nil {
						t.Fatal(err)
					}
				case "reply":
					if err := a.app.SetWriteDeadline(time.Now()); err != nil {
						t.Fatal(err)
					}
				}
				udpLockingWait(t, a.ctx.Done(), "winning close cancellation")
				if winner != "control" {
					if err := control.Close(); err != nil {
						t.Fatal(err)
					}
				}
				if winner != "close" {
					startClose()
				}
				udpLockingWaitWriteMu(t, a, false)
				a.relayMu.Unlock()
				relayLocked = false
				udpLockingWaitRelayClosed(t, a)
				a.directMu.Unlock()
				directLocked = false
				udpLockingWait(t, closed, "concurrent close")
				done := make(chan struct{})
				go func() { s.assocWG.Wait(); close(done) }()
				udpLockingWait(t, done, "association readers")
				if n := udpTestAssociationCount(s); n != 0 {
					t.Fatalf("registered associations = %d, want 0", n)
				}
			})
		}
	}
}
