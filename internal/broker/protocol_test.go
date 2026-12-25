package broker

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"pxy/internal/config"
)

func protocolTestUnixPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	addr := &net.UnixAddr{Name: filepath.Join(t.TempDir(), "broker.sock"), Net: "unix"}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	server, err := ln.AcceptUnix()
	if err != nil {
		client.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		client.Close()
		server.Close()
	})
	return client, server
}

// protocolTestHandle sends req to one broker handle() invocation and returns
// the 264-byte reply and all descriptors carried by SCM_RIGHTS. A partial
// request (req shorter than MessageSize) is followed by a write-side EOF and
// is expected to produce no reply.
func protocolTestHandle(t *testing.T, s *Server, req []byte) ([]byte, []int) {
	t.Helper()
	client, server := protocolTestUnixPair(t)
	if len(req) > 0 {
		if _, err := client.Write(req); err != nil {
			t.Fatal(err)
		}
	}
	if len(req) < MessageSize {
		if err := client.CloseWrite(); err != nil {
			t.Fatal(err)
		}
	}
	s.handle(context.Background(), server)
	server.Close()

	var reply []byte
	var fds []int
	buf := make([]byte, MessageSize)
	oob := make([]byte, syscall.CmsgSpace(4*4))
	if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	for len(reply) < MessageSize {
		n, oobn, flags, _, err := client.ReadMsgUnix(buf, oob)
		if oobn > 0 {
			msgs, parseErr := syscall.ParseSocketControlMessage(oob[:oobn])
			if parseErr != nil {
				t.Fatal(parseErr)
			}
			for _, msg := range msgs {
				if msg.Header.Level == syscall.SOL_SOCKET && msg.Header.Type == syscall.SCM_RIGHTS {
					rights, rightsErr := syscall.ParseUnixRights(&msg)
					if rightsErr != nil {
						t.Fatal(rightsErr)
					}
					fds = append(fds, rights...)
				}
			}
		}
		if n > 0 {
			reply = append(reply, buf[:n]...)
		}
		if err != nil {
			if errors.Is(err, io.EOF) && len(reply) == 0 {
				break
			}
			if len(reply) == MessageSize {
				break
			}
			t.Fatalf("read reply: %v after %d bytes", err, len(reply))
		}
		if n == 0 {
			break
		}
		if flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 {
			t.Fatalf("unexpected reply truncation flags %#x", flags)
		}
	}
	t.Cleanup(func() {
		for _, fd := range fds {
			syscall.Close(fd)
		}
	})
	return reply, fds
}

func protocolTestStatus(t *testing.T, reply []byte) uint32 {
	t.Helper()
	if len(reply) != MessageSize {
		t.Fatalf("reply length = %d, want %d", len(reply), MessageSize)
	}
	return binary.BigEndian.Uint32(reply[:4])
}

func TestControlRequestReplyLayout(t *testing.T) {
	t.Run("Resolve", func(t *testing.T) {
		c := config.Defaults()
		c.ProxyDNS = true
		s := New(c, nil)

		req := make([]byte, MessageSize)
		req[0] = Version
		req[1] = Resolve
		copy(req[8:], "foo.invalid")
		reply, fds := protocolTestHandle(t, s, req)
		if got := protocolTestStatus(t, reply); got != OK {
			t.Fatalf("status = %d, want OK", got)
		}
		if len(fds) != 0 {
			t.Fatalf("Resolve reply carried %d descriptors, want 0", len(fds))
		}
		if !bytes.Equal(reply[4:8], []byte{198, 18, 0, 1}) {
			t.Fatalf("resolved IPv4 = %v, want 198.18.0.1", reply[4:8])
		}
		for i := 8; i < MessageSize; i++ {
			if reply[i] != 0 {
				t.Fatalf("reply byte %d = %#x, want 0", i, reply[i])
			}
		}
	})

	t.Run("Reverse", func(t *testing.T) {
		c := config.Defaults()
		c.ProxyDNS = true
		s := New(c, nil)
		ip, _, err := s.Lookup(context.Background(), "foo.invalid")
		if err != nil {
			t.Fatal(err)
		}

		req := make([]byte, MessageSize)
		req[0] = Version
		req[1] = Reverse
		copy(req[4:8], ip[:])
		reply, fds := protocolTestHandle(t, s, req)
		if got := protocolTestStatus(t, reply); got != OK {
			t.Fatalf("status = %d, want OK", got)
		}
		if len(fds) != 0 {
			t.Fatalf("Reverse reply carried %d descriptors, want 0", len(fds))
		}
		end := bytes.IndexByte(reply[8:], 0)
		if end < 0 {
			t.Fatal("Reverse reply name is not NUL-terminated")
		}
		if got := string(reply[8 : 8+end]); got != "foo.invalid" {
			t.Fatalf("reverse name = %q, want foo.invalid", got)
		}
		for i := 8 + end; i < MessageSize; i++ {
			if reply[i] != 0 {
				t.Fatalf("reply byte %d = %#x, want 0", i, reply[i])
			}
		}
	})

	t.Run("ConnectDirect", func(t *testing.T) {
		c := config.Defaults()
		c.LocalNets = []config.LocalNet{{IP: net.IPv4(127, 0, 0, 0).To4(), Mask: net.IP{255, 0, 0, 0}}}
		s := New(c, nil)

		req := make([]byte, MessageSize)
		req[0] = Version
		req[1] = Connect
		binary.BigEndian.PutUint16(req[2:4], 8080)
		copy(req[4:8], []byte{127, 0, 0, 1})
		reply, fds := protocolTestHandle(t, s, req)
		if got := protocolTestStatus(t, reply); got != Direct {
			t.Fatalf("status = %d, want Direct", got)
		}
		if len(fds) != 0 {
			t.Fatalf("Direct Connect reply carried %d descriptors, want 0", len(fds))
		}
		if !bytes.Equal(reply[4:8], []byte{127, 0, 0, 1}) || binary.BigEndian.Uint16(reply[8:10]) != 8080 {
			t.Fatalf("direct destination = %v:%d", reply[4:8], binary.BigEndian.Uint16(reply[8:10]))
		}
	})
}

func TestControlMalformedMessages(t *testing.T) {
	validRequest := func() []byte {
		req := make([]byte, MessageSize)
		req[0] = Version
		req[1] = Resolve
		copy(req[8:], "foo.invalid")
		return req
	}
	requests := []struct {
		name string
		req  []byte
	}{
		{
			name: "unknown-version",
			req: func() []byte {
				req := make([]byte, MessageSize)
				req[0] = 2
				req[1] = Resolve
				copy(req[8:], "foo.invalid")
				return req
			}(),
		},
		{
			name: "zero-version",
			req: func() []byte {
				req := validRequest()
				req[0] = 0
				return req
			}(),
		},
		{
			name: "unknown-opcode",
			req: func() []byte {
				req := validRequest()
				req[1] = 99
				return req
			}(),
		},
		{
			name: "all-ff",
			req:  bytes.Repeat([]byte{0xff}, MessageSize),
		},
		{
			name: "connect-validation-failure",
			req: func() []byte {
				req := make([]byte, MessageSize)
				req[0] = Version
				req[1] = Connect
				binary.BigEndian.PutUint16(req[2:4], 53)
				copy(req[4:8], []byte{127, 0, 0, 2})
				return req
			}(),
		},
	}
	want := make([]byte, MessageSize)
	want[3] = Failed
	for _, tc := range requests {
		t.Run(tc.name, func(t *testing.T) {
			c := config.Defaults()
			if tc.name == "connect-validation-failure" {
				c.ProxyDNS = true
				c.RemoteSubnet = testRemoteSubnet("127.0.0.0/8")
			}
			s := New(c, nil)
			reply, fds := protocolTestHandle(t, s, tc.req)
			if !bytes.Equal(reply, want) {
				t.Fatalf("reply = %x, want all-zero fields with Failed status", reply)
			}
			if len(fds) != 0 {
				t.Fatalf("malformed request carried %d descriptors, want 0", len(fds))
			}
		})
	}
}

func TestControlPartialRequest(t *testing.T) {
	for _, n := range []int{0, 1, 7, MessageSize - 1} {
		t.Run(map[int]string{0: "empty", 1: "version-only", 7: "short-header", MessageSize - 1: "missing-last-byte"}[n], func(t *testing.T) {
			s := New(config.Defaults(), nil)
			req := make([]byte, MessageSize)
			req[0] = Version
			req[1] = Resolve
			reply, fds := protocolTestHandle(t, s, req[:n])
			if len(reply) != 0 {
				t.Fatalf("partial request produced reply %x, want none", reply)
			}
			if len(fds) != 0 {
				t.Fatalf("partial request produced %d descriptors, want 0", len(fds))
			}
		})
	}
}
