package broker

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"pxy/internal/config"
)

func TestUDPAssociationSetupFailures(t *testing.T) {
	injected := errors.New("injected setup failure")
	tests := []struct {
		name string
		fail string
	}{
		{"socketpair", "socketpair"},
		{"first bind", "bind1"},
		{"second bind", "bind2"},
		{"application file", "file1"},
		{"broker file", "file2"},
		{"both files", "files"},
		{"file connection", "conn"},
		{"wrong connection type", "type"},
		{"cancelled association", "cancel"},
		{"initial relay failure", "relay"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := config.Defaults()
			if tt.fail == "relay" {
				cfg.Proxies = []config.Proxy{{Type: "socks5", Host: "127.0.0.1", Port: 1}}
				cfg.DNSOverTCP = false
			}
			s := New(cfg, nil)
			t.Cleanup(protocolTestStopServer(s))
			var fds [2]int
			created, binds, files := false, 0, 0
			var other net.Conn
			ops := udpSocketOps{
				socketpair: func(domain, typ, proto int) ([2]int, error) {
					if domain != syscall.AF_UNIX || typ != syscall.SOCK_SEQPACKET || proto != 0 {
						t.Fatalf("socketpair arguments = %d, %d, %d", domain, typ, proto)
					}
					if tt.fail == "socketpair" {
						return [2]int{}, injected
					}
					var err error
					fds, err = syscall.Socketpair(domain, typ, proto)
					created = err == nil
					return fds, err
				},
				bind: func(fd int, addr syscall.Sockaddr) error {
					binds++
					if (tt.fail == "bind1" && binds == 1) || (tt.fail == "bind2" && binds == 2) {
						return injected
					}
					return syscall.Bind(fd, addr)
				},
				newFile: func(fd uintptr, name string) *os.File {
					files++
					if tt.fail == "files" || (tt.fail == "file1" && files == 1) || (tt.fail == "file2" && files == 2) {
						return nil
					}
					return os.NewFile(fd, name)
				},
				fileConn: func(file *os.File) (net.Conn, error) {
					if tt.fail == "conn" {
						return nil, injected
					}
					if tt.fail == "type" {
						var conn net.Conn
						conn, other = net.Pipe()
						return conn, nil
					}
					return net.FileConn(file)
				},
			}
			ctx, request := context.Background(), context.Background()
			ip, port := [4]byte{}, 0
			if tt.fail == "cancel" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if tt.fail == "relay" {
				var cancel context.CancelFunc
				request, cancel = context.WithCancel(request)
				cancel()
				ip, port = [4]byte{8, 8, 8, 8}, 53
			}
			a, app, err := s.newUDPAssociationWithSocketOps(ctx, ip, port, request, ops)
			if a != nil || app != nil || err == nil {
				t.Fatalf("association = %v, file = %v, error = %v; want nil, nil, error", a, app, err)
			}
			if tt.fail == "socketpair" || tt.fail == "bind1" || tt.fail == "bind2" || tt.fail == "conn" {
				if !errors.Is(err, injected) {
					t.Fatalf("error = %v, want injected error", err)
				}
			}
			if (tt.fail == "cancel" || tt.fail == "relay") && !errors.Is(err, context.Canceled) {
				t.Fatalf("error = %v, want context canceled", err)
			}
			if created {
				for _, fd := range fds {
					if _, err := syscall.Getsockname(fd); !errors.Is(err, syscall.EBADF) {
						t.Errorf("socketpair fd %d: getsockname error = %v, want EBADF", fd, err)
					}
				}
			}
			if other != nil {
				defer other.Close()
				other.SetReadDeadline(time.Now().Add(time.Second))
				if _, err := other.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
					t.Errorf("wrong-type connection not closed: %v", err)
				}
			}
			if n := udpTestAssociationCount(s); n != 0 {
				t.Errorf("registered associations = %d, want 0", n)
			}
			udpOwnershipWant(t, s, 0, 0)
		})
	}
}

type partialReplyConn struct {
	*net.UnixConn
	remainder string
}

func (c *partialReplyConn) WriteMsgUnix(p, oob []byte, addr *net.UnixAddr) (int, int, error) {
	if c.remainder == "zero" {
		return 0, 0, nil
	}
	n, oobn, err := c.UnixConn.WriteMsgUnix(p[:10], oob, addr)
	if err == nil && c.remainder == "first-error" {
		err = syscall.EPIPE
	}
	return n, oobn, err
}

func (c *partialReplyConn) Write(p []byte) (int, error) {
	switch c.remainder {
	case "error":
		return 0, syscall.EPIPE
	case "short":
		return c.UnixConn.Write(p[:1])
	default:
		return c.UnixConn.Write(p)
	}
}

func TestUDPAssociationPartialReply(t *testing.T) {
	for _, mode := range []string{"success", "error", "short", "first-error", "zero"} {
		t.Run(mode, func(t *testing.T) {
			s := New(config.Defaults(), nil)
			t.Cleanup(protocolTestStopServer(s))
			client, server := protocolTestUnixPair(t)
			req := make([]byte, MessageSize)
			req[0], req[1] = Version, ConnectUDP
			if _, err := client.Write(req); err != nil {
				t.Fatal(err)
			}
			s.handle(context.Background(), &partialReplyConn{UnixConn: server, remainder: mode})
			server.Close()

			buf := make([]byte, MessageSize)
			oob := make([]byte, syscall.CmsgSpace(4))
			n, oobn, _, _, err := client.ReadMsgUnix(buf, oob)
			if mode == "zero" {
				if n != 0 || oobn != 0 || !errors.Is(err, io.EOF) {
					t.Fatalf("empty reply: n=%d, oobn=%d, err=%v", n, oobn, err)
				}
				udpTestWaitAssocWG(t, s)
				if count := udpTestAssociationCount(s); count != 0 {
					t.Fatalf("registered associations = %d, want 0", count)
				}
				udpOwnershipWant(t, s, 0, 0)
				return
			}
			if err != nil || n < 10 {
				t.Fatalf("read first reply segment: n=%d, err=%v", n, err)
			}
			msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
			if err != nil || len(msgs) != 1 {
				t.Fatalf("control messages = %v, err = %v", msgs, err)
			}
			fds, err := syscall.ParseUnixRights(&msgs[0])
			if err != nil || len(fds) != 1 {
				t.Fatalf("received fds = %v, err = %v", fds, err)
			}
			defer syscall.Close(fds[0])
			remaining, err := io.ReadAll(client)
			if err != nil {
				t.Fatal(err)
			}
			got := n + len(remaining)
			if mode == "success" {
				if got != MessageSize || udpTestAssociationCount(s) != 1 {
					t.Fatalf("reply bytes = %d, associations = %d; want %d, 1", got, udpTestAssociationCount(s), MessageSize)
				}
				udpOwnershipWant(t, s, 1, 1)
			} else {
				udpTestWaitAssocWG(t, s)
				if got >= MessageSize || udpTestAssociationCount(s) != 0 {
					t.Fatalf("reply bytes = %d, associations = %d; want partial, 0", got, udpTestAssociationCount(s))
				}
				// The receiver owns this copy even though the broker closed its end.
				udpOwnershipWant(t, s, 1, 0)
				if n, err := syscall.Read(fds[0], make([]byte, 1)); n != 0 || err != nil {
					t.Fatalf("received endpoint after failed reply: read = %d, %v; want EOF", n, err)
				}
			}
		})
	}
}
