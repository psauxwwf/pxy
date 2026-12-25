package broker

import (
	"context"
	"errors"
	"net"
	"runtime"
	"syscall"
	"testing"
	"time"

	"pxy/internal/config"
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

// Exercise the actual reader goroutines and a full Unix socket queue. Reply-write
// error and explicit close winners are forced while close is held at directMu.
func TestUDPLockingCloseWithBlockedReply(t *testing.T) {
	for _, reader := range []string{"direct", "dns-tcp"} {
		for _, winner := range []string{"close", "reply"} {
			t.Run(reader+"/"+winner, func(t *testing.T) {
				p := udpDNSTestStartHold(t, "http")
				c := p.config
				c.LocalNets = []config.LocalNet{{IP: net.IPv4(127, 0, 0, 1).To4(), Mask: net.IPv4(255, 255, 255, 255).To4()}}
				s := New(c, nil)
				a, app, err := s.newUDPAssociation(context.Background(), [4]byte{}, 0)
				if err != nil {
					t.Fatal(err)
				}
				appConn := udpTestAppConn(t, app)
				t.Cleanup(func() {
					app.Close()
					appConn.Close()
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

				var trigger func()
				switch reader {
				case "direct":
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
					trigger = func() {
						if _, err := target.WriteToUDP([]byte("reply"), directAddr); err != nil {
							t.Errorf("direct reply: %v", err)
						}
					}
				case "dns-tcp":
					udpTestAppSend(t, appConn, protocolTestFrame(udpFlagDest, 0, 53, [4]byte{8, 8, 8, 8}, []byte("dns")))
					if got := udpDNSTestWaitTarget(t, p); got != "8.8.8.8:53" {
						t.Fatalf("HTTP CONNECT target = %q, want 8.8.8.8:53", got)
					}
					if got := udpDNSTestWaitQuery(t, p); string(got) != "dns" {
						t.Fatalf("DNS-over-TCP query = %q, want dns", got)
					}
					trigger = p.releaseHold
				}
				udpLockingFillReplies(t, a.app)
				trigger()
				udpLockingWaitWriteMu(t, a, true)

				a.directMu.Lock()
				directLocked := true
				defer func() {
					if directLocked {
						a.directMu.Unlock()
					}
				}()
				closed := make(chan struct{})
				startClose := func() { go func() { a.close(); close(closed) }() }
				switch winner {
				case "close":
					startClose()
				case "reply":
					if err := a.app.SetWriteDeadline(time.Now()); err != nil {
						t.Fatal(err)
					}
				}
				udpLockingWait(t, a.ctx.Done(), "winning close cancellation")
				if winner != "close" {
					startClose()
				}
				udpLockingWaitWriteMu(t, a, false)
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
