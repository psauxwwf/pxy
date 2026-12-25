package broker

import (
	"context"
	"encoding/binary"
	"errors"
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
// The tests do not run in parallel.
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
		t.Fatal("new UDP socket not found")
	}
	return found
}

func udpLifecycleClosed(t *testing.T, inode string) {
	t.Helper()
	if udpLifecycleSockets(t)[inode] {
		t.Fatalf("UDP socket %s leaked", inode)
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

func TestUDPAssociationEarlySetupFailureLeavesNoSockets(t *testing.T) {
	for _, scenario := range []string{"unknown-synthetic", "parent-canceled"} {
		t.Run(scenario, func(t *testing.T) {
			c := config.Defaults()
			if scenario == "unknown-synthetic" {
				c.ProxyDNS = true
				c.RemoteSubnet = testRemoteSubnet("127.0.0.0/8")
			} else {
				c.LocalNets = []config.LocalNet{{IP: net.IPv4(127, 0, 0, 1).To4(), Mask: net.IPv4(255, 255, 255, 255).To4()}}
			}
			parent, cancelParent := context.WithCancel(context.Background())
			defer cancelParent()
			ip := [4]byte{8, 8, 8, 8}
			if scenario == "unknown-synthetic" {
				ip = [4]byte{127, 0, 0, 2}
			}
			if scenario == "parent-canceled" {
				cancelParent()
			}
			s := New(c, nil)
			before := udpLifecycleSockets(t)
			a, file, err := s.newUDPAssociation(parent, ip, 53)
			if err == nil || a != nil || file != nil {
				if file != nil {
					file.Close()
				}
				if a != nil {
					a.close()
				}
				t.Fatalf("newUDPAssociation = %v, %v, %v; want nil, nil, error", a, file, err)
			}
			if scenario == "unknown-synthetic" && !strings.Contains(err.Error(), "unknown synthetic DNS address 127.0.0.2") {
				t.Fatalf("error = %v, want unknown synthetic DNS address", err)
			}
			if scenario == "parent-canceled" && !errors.Is(err, context.Canceled) {
				t.Fatalf("error = %v, want context canceled", err)
			}
			if n := udpTestAssociationCount(s); n != 0 {
				t.Fatalf("registered associations = %d", n)
			}
			for inode := range udpLifecycleSockets(t) {
				if !before[inode] {
					t.Fatalf("unexpected UDP socket %s after setup", inode)
				}
			}
			udpTestWaitAssocWG(t, s)
		})
	}
}

func TestUDPDirectBrokerShutdownClosesSockets(t *testing.T) {
	for _, shutdown := range []string{"context", "listener"} {
		t.Run(shutdown, func(t *testing.T) {
			c := config.Defaults()
			c.LocalNets = []config.LocalNet{{IP: net.IPv4(127, 0, 0, 1).To4(), Mask: net.IPv4(255, 255, 255, 255).To4()}}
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
			app := serveShutdownDial(t, listener)
			req := make([]byte, MessageSize)
			req[0], req[1] = Version, ConnectUDP
			if _, err := app.Write(req); err != nil {
				t.Fatal(err)
			}
			apps := serveShutdownReceiveFD(t, app)
			a := udpShutdownOnlyAssociation(t, s)
			directTarget := udpTestListenUDP(t, net.IPv4(127, 0, 0, 1))
			before := udpLifecycleSockets(t)
			frame := protocolTestFrame(udpFlagDest, 0, uint16(directTarget.LocalAddr().(*net.UDPAddr).Port), [4]byte{127, 0, 0, 1}, []byte("x"))
			udpTestAppSend(t, apps, frame)
			protocolTestRecvUDP(t, directTarget, []byte("x"))
			inode := udpLifecycleNewSocket(t, before)
			a.directMu.Lock()
			directUDP := a.directUDP
			a.directMu.Unlock()
			if directUDP == nil {
				t.Fatal("direct UDP socket missing after direct datagram")
			}
			if shutdown == "context" {
				cancel()
			} else if err := listener.Close(); err != nil {
				t.Fatal(err)
			}
			if err := udpLifecycleWait(t, served); err != nil {
				t.Fatal(err)
			}
			udpLifecycleClosed(t, inode)
			if _, err := directUDP.WriteToUDP([]byte("x"), directTarget.LocalAddr().(*net.UDPAddr)); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("direct UDP write = %v, want closed socket", err)
			}
			udpTestExpectDeadEndpoint(t, apps, frame)
			if n := udpTestAssociationCount(s); n != 0 {
				t.Fatalf("registered associations = %d", n)
			}
		})
	}
}

func TestUDPDNSOverTCPBrokerCancellationDuringExchange(t *testing.T) {
	for _, shutdown := range []string{"context", "listener"} {
		t.Run(shutdown, func(t *testing.T) {
			p := udpDNSTestStartHold(t, "http")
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
			app := serveShutdownReceiveFD(t, client)
			frame := protocolTestFrame(udpFlagDest, 0, 53, [4]byte{8, 8, 8, 8}, []byte("dns"))
			udpTestAppSend(t, app, frame)
			if got := udpDNSTestWaitTarget(t, p); got != "8.8.8.8:53" {
				t.Fatalf("HTTP CONNECT target = %q, want 8.8.8.8:53", got)
			}
			if got := udpDNSTestWaitQuery(t, p); string(got) != "dns" {
				t.Fatalf("DNS-over-TCP query = %q, want dns", got)
			}
			if n := udpTestAssociationCount(s); n != 1 {
				t.Fatalf("associations during exchange = %d, want 1", n)
			}
			if shutdown == "context" {
				cancel()
			} else if err := listener.Close(); err != nil {
				t.Fatal(err)
			}
			if err := udpLifecycleWait(t, served); err != nil {
				t.Fatal(err)
			}
			udpTestWaitAssocWG(t, s)
			if n := udpTestAssociationCount(s); n != 0 {
				t.Fatalf("registered associations = %d", n)
			}
			udpTestExpectDeadEndpoint(t, app, frame)
		})
	}
}
