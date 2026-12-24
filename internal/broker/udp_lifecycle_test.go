package broker

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"pxy/internal/config"
)

// udpLifecycleSockets identifies open IPv4 datagram sockets by kernel inode.
// The tests do not run in parallel: the proxy uses TCP only and the transient
// route-selection UDP socket has already closed by the handshake barrier.
func udpLifecycleSockets(t *testing.T) map[string]bool {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	sockets := make(map[string]bool)
	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		kind, err := syscallSocketType(fd)
		if err != nil || !kind {
			continue
		}
		name, err := os.Readlink(filepath.Join("/proc/self/fd", entry.Name()))
		if err == nil && strings.HasPrefix(name, "socket:[") {
			sockets[name] = true
		}
	}
	return sockets
}

func syscallSocketType(fd int) (bool, error) {
	kind, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_TYPE)
	if err != nil || kind != syscall.SOCK_DGRAM {
		return false, err
	}
	addr, err := syscall.Getsockname(fd)
	_, ipv4 := addr.(*syscall.SockaddrInet4)
	return ipv4, err
}

func udpLifecycleNewSocket(t *testing.T, before map[string]bool) string {
	t.Helper()
	var found string
	for inode := range udpLifecycleSockets(t) {
		if !before[inode] {
			if found != "" {
				t.Fatalf("multiple new UDP sockets: %s and %s", found, inode)
			}
			found = inode
		}
	}
	if found == "" {
		t.Fatal("relay UDP socket not found during handshake")
	}
	return found
}

func udpLifecycleClosed(t *testing.T, inode string) {
	t.Helper()
	if udpLifecycleSockets(t)[inode] {
		t.Fatalf("relay UDP socket %s leaked", inode)
	}
}

func udpLifecycleWait(t *testing.T, ch <-chan error) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for lifecycle operation")
		return nil
	}
}

func TestUDPRelayHandshakeClosesSocketsOnFailure(t *testing.T) {
	tests := []struct {
		name   string
		stage  string
		action string
	}{
		{"method-refused", "method", "reply"},
		{"auth-refused", "auth", "reply"},
		{"associate-refused", "associate", "reply"},
		{"invalid-header", "header", "reply"},
		{"truncated-address", "truncated", "reply"},
		{"zero-port", "zero-port", "reply"},
		{"unsupported-domain", "domain", "reply"},
		{"handshake-timeout", "stall", "reply"},
		{"request-context-cancel", "stall", "request-cancel"},
		{"association-close", "stall", "association-close"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			c := config.Defaults()
			c.Proxies = []config.Proxy{{Type: "socks5", Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port}}
			if tc.stage == "auth" {
				c.Proxies[0].User, c.Proxies[0].Password = "u", "p"
			}
			c.ConnectTimeout = time.Second
			c.ReadTimeout = 5 * time.Second
			if tc.name == "handshake-timeout" {
				c.ReadTimeout = time.Second
			}
			before := udpLifecycleSockets(t)
			ready, release := make(chan struct{}), make(chan struct{})
			proxyDone := make(chan error, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					proxyDone <- err
					return
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(3 * time.Second))
				greeting := make([]byte, 3)
				if tc.stage == "auth" {
					greeting = make([]byte, 4)
				}
				if _, err = io.ReadFull(conn, greeting); err != nil {
					proxyDone <- err
					return
				}
				close(ready)
				<-release
				switch tc.stage {
				case "method":
					_, err = conn.Write([]byte{5, 0xff})
				case "stall":
				default:
					method := byte(0)
					if tc.stage == "auth" {
						method = 2
					}
					_, err = conn.Write([]byte{5, method})
					if err == nil && tc.stage == "auth" {
						_, err = io.ReadFull(conn, make([]byte, 5))
						if err == nil {
							_, err = conn.Write([]byte{1, 1})
						}
					} else if err == nil {
						_, err = io.ReadFull(conn, make([]byte, 10))
						if err == nil {
							reply := map[string][]byte{
								"associate": {5, 7, 0, 1},
								"header":    {4, 0, 0, 1},
								"truncated": {5, 0, 0, 1, 127, 0},
								"zero-port": {5, 0, 0, 1, 127, 0, 0, 1, 0, 0},
								"domain":    {5, 0, 0, 3, 1, 'x', 0, 1},
							}[tc.stage]
							_, err = conn.Write(reply)
							if err == nil && tc.stage == "truncated" {
								err = conn.(*net.TCPConn).CloseWrite()
							}
						}
					}
				}
				if err == nil {
					var b [1]byte
					_, err = conn.Read(b[:])
					if errors.Is(err, io.EOF) {
						err = nil
					} else if err == nil {
						err = errors.New("unexpected control data instead of EOF")
					}
				}
				proxyDone <- err
			}()
			assocCtx, assocCancel := context.WithCancel(context.Background())
			a := &udpAssociation{server: New(c, nil), ctx: assocCtx, cancel: assocCancel}
			request, cancelRequest := context.WithCancel(context.Background())
			defer cancelRequest()
			result := make(chan error, 1)
			go func() {
				_, _, err := a.ensureRelay(request)
				result <- err
			}()
			select {
			case <-ready:
			case <-time.After(2 * time.Second):
				cancelRequest()
				close(release)
				t.Fatal("proxy did not receive greeting")
			}
			inode := udpLifecycleNewSocket(t, before)
			close(release)
			closeDone := make(chan error, 1)
			switch tc.action {
			case "request-cancel":
				cancelRequest()
			case "association-close":
				go func() { a.close(); closeDone <- nil }()
			}
			if err := udpLifecycleWait(t, result); err == nil {
				t.Fatal("handshake unexpectedly succeeded")
			}
			if tc.action == "association-close" {
				udpLifecycleWait(t, closeDone)
			} else {
				a.close()
			}
			if err := udpLifecycleWait(t, proxyDone); err != nil {
				t.Fatalf("proxy did not observe control EOF: %v", err)
			}
			udpLifecycleClosed(t, inode)
			udpTestWaitAssocWG(t, a.server)
		})
	}
}

func TestUDPRelayEarlySetupFailureLeavesNoSockets(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	for _, scenario := range []string{"unsupported-proxy", "connect-refused", "request-canceled", "parent-canceled"} {
		t.Run(scenario, func(t *testing.T) {
			c := config.Defaults()
			c.Proxies = []config.Proxy{{Type: "socks5", Host: "127.0.0.1", Port: port}}
			c.ConnectTimeout, c.ReadTimeout = time.Second, time.Second
			c.DNSOverTCP = false
			if scenario == "unsupported-proxy" {
				c.Proxies[0].Type = "http"
			}
			parent, cancelParent := context.WithCancel(context.Background())
			defer cancelParent()
			request, cancelRequest := context.WithCancel(context.Background())
			defer cancelRequest()
			if scenario == "request-canceled" {
				cancelRequest()
			}
			if scenario == "parent-canceled" {
				cancelParent()
			}
			s := New(c, nil)
			before := udpLifecycleSockets(t)
			initialPort := 53
			if scenario == "unsupported-proxy" {
				// Port 53 on a CONNECT-only chain is the DNS-over-TCP
				// exception; a non-53 destination still needs UDP ASSOCIATE.
				initialPort = 5353
			}
			a, file, err := s.newUDPAssociation(parent, [4]byte{8, 8, 8, 8}, initialPort, request)
			if err == nil || a != nil || file != nil {
				if file != nil {
					file.Close()
				}
				if a != nil {
					a.close()
				}
				t.Fatalf("newUDPAssociation = %v, %v, %v; want nil, nil, error", a, file, err)
			}
			if n := udpTestAssociationCount(s); n != 0 {
				t.Fatalf("registered associations = %d", n)
			}
			for inode := range udpLifecycleSockets(t) {
				if !before[inode] {
					t.Fatalf("unexpected UDP socket %s after setup failure", inode)
				}
			}
			udpTestWaitAssocWG(t, s)
		})
	}
}

func TestUDPRelayBrokerShutdownClosesSockets(t *testing.T) {
	for _, shutdown := range []string{"context", "listener"} {
		t.Run(shutdown, func(t *testing.T) {
			p := udpTestStartRelayProxy(t)
			s := New(p.config, nil)
			addr := &net.UnixAddr{Name: filepath.Join(t.TempDir(), "broker.sock"), Net: "unix"}
			listener, err := net.ListenUnix("unix", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			served := make(chan error, 1)
			go func() { served <- s.Serve(ctx, listener) }()
			a, file, err := s.newUDPAssociation(ctx, [4]byte{8, 8, 8, 8}, 53, ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			app := udpTestAppConn(t, file)
			control := udpTestWaitControl(t, p.control)
			a.relayMu.Lock()
			relay, udp := a.relay, a.relayUDP
			a.relayMu.Unlock()
			directTarget := udpTestListenUDP(t, net.IPv4(127, 0, 0, 1))
			if err := a.sendDirect("127.0.0.1", directTarget.LocalAddr().(*net.UDPAddr).Port, []byte("x")); err != nil {
				t.Fatal(err)
			}
			protocolTestRecvUDP(t, directTarget, []byte("x"))
			a.directMu.Lock()
			directUDP := a.directUDP
			a.directMu.Unlock()
			if shutdown == "context" {
				cancel()
			} else if err := listener.Close(); err != nil {
				t.Fatal(err)
			}
			if err := udpLifecycleWait(t, served); err != nil {
				t.Fatal(err)
			}
			if err := control.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := control.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatalf("proxy control read = %v, want EOF", err)
			}
			if _, err := udp.WriteToUDP([]byte("x"), relay.Server); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("relay UDP write = %v, want closed socket", err)
			}
			if _, err := directUDP.WriteToUDP([]byte("x"), directTarget.LocalAddr().(*net.UDPAddr)); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("direct UDP write = %v, want closed socket", err)
			}
			udpTestExpectDeadEndpoint(t, app, protocolTestFrame(0, 0, 0, [4]byte{}, nil))
			if n := udpTestAssociationCount(s); n != 0 {
				t.Fatalf("registered associations = %d", n)
			}
		})
	}
}

func TestUDPRelayBrokerCancellationDuringHandshake(t *testing.T) {
	for _, shutdown := range []string{"context", "listener"} {
		t.Run(shutdown, func(t *testing.T) { udpLifecycleShutdownDuringHandshake(t, shutdown) })
	}
}

func udpLifecycleShutdownDuringHandshake(t *testing.T, shutdown string) {
	t.Helper()
	proxy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	if err := proxy.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	c := config.Defaults()
	c.Proxies = []config.Proxy{{Type: "socks5", Host: "127.0.0.1", Port: proxy.Addr().(*net.TCPAddr).Port}}
	c.ConnectTimeout, c.ReadTimeout = time.Second, 10*time.Second
	c.DNSOverTCP = false
	s := New(c, nil)
	addr := &net.UnixAddr{Name: filepath.Join(t.TempDir(), "broker.sock"), Net: "unix"}
	listener, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- s.Serve(ctx, listener) }()
	before := udpLifecycleSockets(t)
	client, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	req := make([]byte, MessageSize)
	req[0], req[1] = Version, ConnectUDP
	binary.BigEndian.PutUint16(req[2:4], 53)
	copy(req[4:8], []byte{8, 8, 8, 8})
	if _, err := client.Write(req); err != nil {
		t.Fatal(err)
	}
	control, err := proxy.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	control.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(control, make([]byte, 3)); err != nil {
		t.Fatal(err)
	}
	inode := udpLifecycleNewSocket(t, before)
	if shutdown == "context" {
		cancel()
	} else if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	if err := udpLifecycleWait(t, served); err != nil {
		t.Fatal(err)
	}
	if _, err := control.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatal(fmt.Errorf("proxy control read = %v, want EOF", err))
	}
	udpLifecycleClosed(t, inode)
	if n := udpTestAssociationCount(s); n != 0 {
		t.Fatalf("registered associations = %d", n)
	}
}
