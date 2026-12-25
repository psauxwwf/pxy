package broker

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"pxy/internal/config"
)

func protocolTestStopServer(s *Server) func() {
	return func() {
		s.closeUDPAssociations()
		s.assocWG.Wait()
	}
}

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
		t.Cleanup(protocolTestStopServer(s))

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
		t.Cleanup(protocolTestStopServer(s))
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
		t.Cleanup(protocolTestStopServer(s))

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

	t.Run("ConnectUDPZeroPort", func(t *testing.T) {
		s := New(config.Defaults(), nil)
		t.Cleanup(protocolTestStopServer(s))

		req := make([]byte, MessageSize)
		req[0] = Version
		req[1] = ConnectUDP
		reply, fds := protocolTestHandle(t, s, req)
		if got := protocolTestStatus(t, reply); got != OK {
			t.Fatalf("status = %d, want OK", got)
		}
		if len(fds) != 1 {
			t.Fatalf("ConnectUDP reply carried %d descriptors, want 1", len(fds))
		}
		if !bytes.Equal(reply, make([]byte, MessageSize)) {
			t.Fatal("ConnectUDP reply has non-zero fields")
		}
		sockType, err := syscall.GetsockoptInt(fds[0], syscall.SOL_SOCKET, syscall.SO_TYPE)
		if err != nil {
			t.Fatal(err)
		}
		if sockType != syscall.SOCK_SEQPACKET {
			t.Fatalf("ConnectUDP descriptor type = %d, want SOCK_SEQPACKET", sockType)
		}
	})

	t.Run("ConnectUDPInitialDefault", func(t *testing.T) {
		c := config.Defaults()
		c.LocalNets = []config.LocalNet{{IP: net.IPv4(127, 0, 0, 0).To4(), Mask: net.IP{255, 0, 0, 0}}}
		s := New(c, nil)
		t.Cleanup(protocolTestStopServer(s))

		req := make([]byte, MessageSize)
		req[0] = Version
		req[1] = ConnectUDP
		binary.BigEndian.PutUint16(req[2:4], 5353)
		copy(req[4:8], []byte{127, 0, 0, 1})
		copy(req[8:], "ignored")
		reply, fds := protocolTestHandle(t, s, req)
		if got := protocolTestStatus(t, reply); got != OK {
			t.Fatalf("status = %d, want OK", got)
		}
		if len(fds) != 1 {
			t.Fatalf("ConnectUDP reply carried %d descriptors, want 1", len(fds))
		}
		if !bytes.Equal(reply, make([]byte, MessageSize)) {
			t.Fatal("ConnectUDP reply has non-zero fields")
		}
	})
}

func TestControlMalformedMessages(t *testing.T) {
	validConnectUDP := func() []byte {
		req := make([]byte, MessageSize)
		req[0] = Version
		req[1] = ConnectUDP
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
				req := validConnectUDP()
				req[0] = 0
				return req
			}(),
		},
		{
			name: "unknown-opcode",
			req: func() []byte {
				req := validConnectUDP()
				req[1] = 99
				binary.BigEndian.PutUint16(req[2:4], 53)
				copy(req[4:8], []byte{127, 0, 0, 1})
				return req
			}(),
		},
		{
			name: "all-ff",
			req:  bytes.Repeat([]byte{0xff}, MessageSize),
		},
		{
			name: "connectudp-validation-failure",
			req: func() []byte {
				req := validConnectUDP()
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
			if tc.name == "connectudp-validation-failure" {
				c.ProxyDNS = true
				c.RemoteSubnet = testRemoteSubnet("127.0.0.0/8")
			}
			s := New(c, nil)
			t.Cleanup(protocolTestStopServer(s))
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
			t.Cleanup(protocolTestStopServer(s))
			req := make([]byte, MessageSize)
			req[0] = Version
			req[1] = ConnectUDP
			reply, fds := protocolTestHandle(t, s, req[:n])
			if len(reply) != 0 {
				t.Fatalf("partial request produced reply %x, want none", reply)
			}
			if len(fds) != 0 {
				t.Fatalf("partial request produced %d descriptors, want 0", len(fds))
			}
			s.mu.Lock()
			associations := len(s.associations)
			s.mu.Unlock()
			if associations != 0 {
				t.Fatalf("partial request registered %d associations, want 0", associations)
			}
		})
	}
}

func protocolTestAssociation(t *testing.T, c config.Config, ip [4]byte, port int) (*udpAssociation, *os.File) {
	t.Helper()
	s := New(c, nil)
	ctx := context.Background()
	a, app, err := s.newUDPAssociation(ctx, ip, port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		app.Close()
		protocolTestStopServer(s)()
	})
	return a, app
}

func protocolTestFrame(flags, reserved byte, port uint16, ip [4]byte, payload []byte) []byte {
	frame := make([]byte, udpHeaderSize+len(payload))
	frame[0] = flags
	frame[1] = reserved
	binary.BigEndian.PutUint16(frame[2:4], port)
	copy(frame[4:8], ip[:])
	copy(frame[udpHeaderSize:], payload)
	return frame
}

func protocolTestDecodeFrame(t *testing.T, frame []byte) (flags, reserved byte, port uint16, ip [4]byte, payload []byte) {
	t.Helper()
	if len(frame) < udpHeaderSize {
		t.Fatalf("frame length = %d, want at least %d", len(frame), udpHeaderSize)
	}
	flags, reserved = frame[0], frame[1]
	port = binary.BigEndian.Uint16(frame[2:4])
	copy(ip[:], frame[4:8])
	return flags, reserved, port, ip, frame[udpHeaderSize:]
}

func protocolTestWriteFrame(t *testing.T, app *os.File, frame []byte) {
	t.Helper()
	n, err := app.Write(frame)
	if err != nil {
		t.Fatalf("write frame: %v", err)
	}
	if n != len(frame) {
		t.Fatalf("write frame = %d bytes, want %d", n, len(frame))
	}
}

func protocolTestReadFrame(t *testing.T, app *os.File) []byte {
	t.Helper()
	buf := make([]byte, udpHeaderSize+udpMaxDatagram)
	n, err := app.Read(buf)
	if err != nil {
		t.Fatalf("read frame: %v", err)
	}
	return append([]byte(nil), buf[:n]...)
}

func protocolTestRecvUDP(t *testing.T, conn *net.UDPConn, want []byte) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, udpMaxDatagram)
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("receive UDP: %v", err)
	}
	if !bytes.Equal(buf[:n], want) {
		t.Fatalf("received UDP payload length %d (%q...), want length %d", n, truncate(buf[:min(n, 32)]), len(want))
	}
}

func protocolTestExpectNoUDP(t *testing.T, conn *net.UDPConn) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, udpMaxDatagram)
	n, _, err := conn.ReadFromUDP(buf)
	if err == nil {
		t.Fatalf("unexpected extra UDP datagram of %d bytes (%q...)", n, truncate(buf[:min(n, 32)]))
	}
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("unexpected UDP read error: %v", err)
	}
}

func truncate(b []byte) []byte {
	if len(b) > 32 {
		return b[:32]
	}
	return b
}

func TestUDPResponseFrameSerialization(t *testing.T) {
	maxPayload := make([]byte, udpMaxPayload)
	for i := range maxPayload {
		maxPayload[i] = byte(i)
	}
	cases := []struct {
		name    string
		ip      [4]byte
		port    int
		payload []byte
	}{
		{name: "empty-payload", ip: [4]byte{192, 0, 2, 1}, port: 5353, payload: nil},
		{name: "payload", ip: [4]byte{203, 0, 113, 9}, port: 12345, payload: []byte("hello")},
		{name: "zero-source-port", ip: [4]byte{127, 0, 0, 1}, port: 0, payload: []byte("zero-port")},
		{name: "max-frame", ip: [4]byte{198, 51, 100, 7}, port: 65535, payload: maxPayload},
	}
	a, app := protocolTestAssociation(t, config.Defaults(), [4]byte{}, 0)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a.writeResponse(tc.ip, tc.port, tc.payload)
			frame := protocolTestReadFrame(t, app)
			flags, reserved, port, ip, payload := protocolTestDecodeFrame(t, frame)
			if flags != 0 || reserved != 0 {
				t.Fatalf("flags/reserved = %#x/%#x, want 0/0", flags, reserved)
			}
			if port != uint16(tc.port) {
				t.Fatalf("port = %d, want %d", port, tc.port)
			}
			if ip != tc.ip {
				t.Fatalf("ip = %v, want %v", ip, tc.ip)
			}
			if !bytes.Equal(payload, tc.payload) {
				t.Fatalf("payload length = %d, want %d", len(payload), len(tc.payload))
			}
			if len(frame) != udpHeaderSize+len(tc.payload) {
				t.Fatalf("frame length = %d, want %d", len(frame), udpHeaderSize+len(tc.payload))
			}
			wantHeader := protocolTestFrame(0, 0, uint16(tc.port), tc.ip, nil)
			if !bytes.Equal(frame[:udpHeaderSize], wantHeader) {
				t.Fatalf("header = %x, want %x", frame[:udpHeaderSize], wantHeader)
			}
		})
	}
}

func TestUDPRequestFrameDeserialization(t *testing.T) {
	recv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { recv.Close() })
	recvPort := uint16(recv.LocalAddr().(*net.UDPAddr).Port)
	peerIP := [4]byte{127, 0, 0, 1}

	c := config.Defaults()
	c.LocalNets = []config.LocalNet{{IP: net.IPv4(127, 0, 0, 0).To4(), Mask: net.IP{255, 0, 0, 0}}}

	t.Run("ExplicitDestination", func(t *testing.T) {
		_, app := protocolTestAssociation(t, c, [4]byte{}, 0)

		protocolTestWriteFrame(t, app, protocolTestFrame(udpFlagDest, 0, recvPort, peerIP, nil))
		protocolTestRecvUDP(t, recv, nil)

		protocolTestWriteFrame(t, app, protocolTestFrame(udpFlagDest, 0, recvPort, peerIP, []byte("hello")))
		protocolTestRecvUDP(t, recv, []byte("hello"))

		maxPayload := make([]byte, udpMaxPayload)
		for i := range maxPayload {
			maxPayload[i] = byte(i)
		}
		protocolTestWriteFrame(t, app, protocolTestFrame(udpFlagDest, 0, recvPort, peerIP, maxPayload))
		protocolTestRecvUDP(t, recv, maxPayload)

		malformed := [][]byte{
			protocolTestFrame(udpFlagDest|udpFlagError, 0, recvPort, peerIP, []byte("unknown flags 3")),
			protocolTestFrame(udpFlagError, 0, recvPort, peerIP, []byte("reserved error flag 2")),
			protocolTestFrame(0xff, 0, recvPort, peerIP, []byte("unknown flags ff")),
			protocolTestFrame(udpFlagDest, 1, recvPort, peerIP, []byte("nonzero reserved")),
			protocolTestFrame(udpFlagDest, 0, 0, peerIP, []byte("explicit zero port")),
			protocolTestFrame(0, 0, recvPort, peerIP, []byte("flags zero without default")),
			protocolTestFrame(udpFlagDest, 0, recvPort, peerIP, make([]byte, udpMaxPayload+1)),
			{1, 2, 3},
			{1, 0, 0, 0, 127, 0, 0, 1},
		}
		for _, frame := range malformed {
			protocolTestWriteFrame(t, app, frame)
		}
		protocolTestWriteFrame(t, app, protocolTestFrame(udpFlagDest, 0, recvPort, peerIP, []byte("sentinel")))
		protocolTestRecvUDP(t, recv, []byte("sentinel"))
		protocolTestExpectNoUDP(t, recv)

		// Malformed frames are datagram-level drops, not association failures.
		protocolTestWriteFrame(t, app, protocolTestFrame(udpFlagDest, 0, recvPort, peerIP, []byte("still alive")))
		protocolTestRecvUDP(t, recv, []byte("still alive"))
	})

	t.Run("AssociationDefault", func(t *testing.T) {
		_, app := protocolTestAssociation(t, c, peerIP, int(recvPort))

		protocolTestWriteFrame(t, app, protocolTestFrame(0, 0, 0, [4]byte{}, []byte("default zero header")))
		protocolTestRecvUDP(t, recv, []byte("default zero header"))

		// With flags 0 the header port/IPv4 fields are ignored.
		protocolTestWriteFrame(t, app, protocolTestFrame(0, 0, 9999, [4]byte{10, 0, 0, 1}, []byte("default ignored header")))
		protocolTestRecvUDP(t, recv, []byte("default ignored header"))
	})
}
