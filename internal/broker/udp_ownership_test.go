package broker

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"syscall"
	"testing"

	"pxy/internal/config"
)

// udpOwnershipCounts counts this process's open descriptors for each uniquely
// named socketpair end. Received SCM_RIGHTS fds are in this process during tests.
func udpOwnershipCounts(t *testing.T, s *Server) (app, broker int) {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	appName := fmt.Sprintf("@pxy-u-%s-1-a", s.token)
	brokerName := fmt.Sprintf("@pxy-u-%s-1-b", s.token)
	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		addr, err := syscall.Getsockname(fd)
		if err != nil {
			continue
		}
		unix, ok := addr.(*syscall.SockaddrUnix)
		if !ok {
			continue
		}
		switch unix.Name {
		case appName:
			app++
		case brokerName:
			broker++
		}
	}
	return app, broker
}

func udpOwnershipWant(t *testing.T, s *Server, wantApp, wantBroker int) {
	t.Helper()
	app, broker := udpOwnershipCounts(t, s)
	if app != wantApp || broker != wantBroker {
		t.Fatalf("application/broker endpoint descriptors = %d/%d, want %d/%d", app, broker, wantApp, wantBroker)
	}
}

func TestUDPAssociationEndpointOwnership(t *testing.T) {
	t.Run("before handoff", func(t *testing.T) {
		s := New(config.Defaults(), nil)
		t.Cleanup(protocolTestStopServer(s))
		ctx := context.Background()
		a, app, err := s.newUDPAssociation(ctx, [4]byte{}, 0, ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer app.Close()
		udpOwnershipWant(t, s, 1, 1)
		a.close()
		if err := app.Close(); err != nil {
			t.Fatal(err)
		}
		udpTestWaitAssocWG(t, s)
		udpOwnershipWant(t, s, 0, 0)
	})

	t.Run("successful handoff", func(t *testing.T) {
		s := New(config.Defaults(), nil)
		t.Cleanup(protocolTestStopServer(s))
		req := make([]byte, MessageSize)
		req[0], req[1] = Version, ConnectUDP
		reply, fds := protocolTestHandle(t, s, req)
		if protocolTestStatus(t, reply) != OK || len(fds) != 1 {
			t.Fatalf("ConnectUDP reply carried %d descriptors, want OK and one descriptor", len(fds))
		}
		if n := udpTestAssociationCount(s); n != 1 {
			t.Fatalf("registered associations = %d, want 1", n)
		}
		// handle has returned and closed its file. The only app-end descriptor
		// is the one installed by recvmsg; FileConn left one broker-end copy.
		udpOwnershipWant(t, s, 1, 1)
	})

	t.Run("reply write error", func(t *testing.T) {
		s := New(config.Defaults(), nil)
		t.Cleanup(protocolTestStopServer(s))
		client, server := protocolTestUnixPair(t)
		req := make([]byte, MessageSize)
		req[0], req[1] = Version, ConnectUDP
		if _, err := client.Write(req); err != nil {
			t.Fatal(err)
		}
		if err := client.CloseRead(); err != nil {
			t.Fatal(err)
		}
		// Confirm the peer's read shutdown makes the reply path fail before
		// invoking handle; the request is already buffered on the server.
		if _, err := server.Write([]byte{0}); err == nil {
			t.Fatal("write to read-shut control peer unexpectedly succeeded")
		}
		s.handle(context.Background(), server)
		udpTestWaitAssocWG(t, s)
		if s.nextID != 1 {
			t.Fatalf("created association IDs = %d, want 1", s.nextID)
		}
		if n := udpTestAssociationCount(s); n != 0 {
			t.Fatalf("registered associations = %d after failed write, want 0", n)
		}
		udpOwnershipWant(t, s, 0, 0)
	})
}
