package broker

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"

	"pxy/internal/config"
)

// Each request has its own control connection; all returned endpoints remain
// open until every name and registry entry has been checked.
func TestUDPConcurrentRequestIdentities(t *testing.T) {
	const servers, perServer = 2, 32
	type request struct {
		client, server *net.UnixConn
		owner          *Server
	}
	owners := make([]*Server, servers)
	var requests []request
	var received []int
	t.Cleanup(func() {
		for _, fd := range received {
			if fd >= 0 {
				syscall.Close(fd)
			}
		}
		for _, s := range owners {
			if s != nil {
				protocolTestStopServer(s)()
			}
		}
	})

	for i := range owners {
		s := New(config.Defaults(), nil)
		// Keep the namespaces distinct even if the generated tokens coincide.
		s.token = fmt.Sprintf("%s-%d", s.token, i)
		owners[i] = s
		for range perServer {
			client, server := protocolTestUnixPair(t)
			req := make([]byte, MessageSize)
			req[0], req[1] = Version, ConnectUDP
			if _, err := client.Write(req); err != nil {
				t.Fatal(err)
			}
			requests = append(requests, request{client, server, s})
		}
	}
	start := make(chan struct{})
	var handlers sync.WaitGroup
	for _, r := range requests {
		handlers.Go(func() {
			<-start
			r.owner.handle(context.Background(), r.server)
		})
	}
	close(start)
	handlers.Wait()

	names := make(map[string]bool)
	ids := make(map[*Server]map[uint64]bool)
	for _, s := range owners {
		ids[s] = make(map[uint64]bool)
		s.mu.Lock()
		if len(s.associations) != perServer {
			s.mu.Unlock()
			t.Fatalf("registered associations = %d, want %d", udpTestAssociationCount(s), perServer)
		}
		for id, a := range s.associations {
			if id == 0 || a.id != id || ids[s][id] {
				s.mu.Unlock()
				t.Fatalf("invalid association registry ID %d (association ID %d)", id, a.id)
			}
			ids[s][id] = true
			want := fmt.Sprintf("@pxy-u-%s-%d-b", s.token, id)
			got := a.app.LocalAddr().String()
			if got != want || names[got] {
				s.mu.Unlock()
				t.Fatalf("broker endpoint name = %q, want unique %q", got, want)
			}
			names[got] = true
		}
		s.mu.Unlock()
	}

	for _, r := range requests {
		if err := r.client.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, MessageSize)
		oob := make([]byte, syscall.CmsgSpace(4))
		n, oobn, flags, _, err := r.client.ReadMsgUnix(reply, oob)
		if err != nil {
			t.Fatal(err)
		}
		msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
		if err != nil {
			t.Fatal(err)
		}
		var fds []int
		for _, msg := range msgs {
			rights, err := syscall.ParseUnixRights(&msg)
			if err != nil {
				t.Fatal(err)
			}
			fds = append(fds, rights...)
		}
		received = append(received, fds...)
		if flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 || len(fds) != 1 {
			t.Fatalf("reply flags %#x, descriptors %v; want one descriptor", flags, fds)
		}
		if _, err := io.ReadFull(r.client, reply[n:]); err != nil {
			t.Fatal(err)
		}
		if status := binary.BigEndian.Uint32(reply[:4]); status != OK {
			t.Fatalf("ConnectUDP status = %d, want OK", status)
		}
		addr, err := syscall.Getsockname(fds[0])
		if err != nil {
			t.Fatal(err)
		}
		unix, ok := addr.(*syscall.SockaddrUnix)
		if !ok {
			t.Fatalf("application endpoint address = %T, want Unix", addr)
		}
		var id uint64
		prefix := fmt.Sprintf("@pxy-u-%s-", r.owner.token)
		if _, err := fmt.Sscanf(unix.Name, prefix+"%d-a", &id); err != nil {
			t.Fatalf("application endpoint name %q: %v", unix.Name, err)
		}
		want := fmt.Sprintf("%s%d-a", prefix, id)
		if unix.Name != want || !ids[r.owner][id] || names[unix.Name] {
			t.Fatalf("application endpoint name = %q, want unique registered %q", unix.Name, want)
		}
		names[unix.Name] = true
		delete(ids[r.owner], id)
	}
	for _, s := range owners {
		if len(ids[s]) != 0 {
			t.Fatalf("%d registered associations have no received endpoint", len(ids[s]))
		}
	}

	for i, fd := range received {
		if err := syscall.Close(fd); err != nil {
			t.Fatal(err)
		}
		received[i] = -1
	}
	received = nil
	for _, s := range owners {
		s.closeUDPAssociations()
		udpTestWaitAssocWG(t, s)
		if count := udpTestAssociationCount(s); count != 0 {
			t.Fatalf("registered associations after close = %d", count)
		}
	}
	// A successful bind proves that no descriptor still holds that abstract name.
	for name := range names {
		fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_SEQPACKET, 0)
		if err != nil {
			t.Fatal(err)
		}
		err = syscall.Bind(fd, &syscall.SockaddrUnix{Name: name})
		syscall.Close(fd)
		if err != nil {
			t.Errorf("socket name %q not released: %v", name, err)
		}
	}
}

func TestUDPConcurrentIdentityExhaustion(t *testing.T) {
	const requests = 32
	s := New(config.Defaults(), nil)
	s.nextID = ^uint64(0) - 1
	t.Cleanup(protocolTestStopServer(s))
	type result struct {
		association *udpAssociation
		file        *os.File
		err         error
	}
	results := make(chan result, requests)
	start := make(chan struct{})
	var workers sync.WaitGroup
	for range requests {
		workers.Go(func() {
			<-start
			a, f, err := s.newUDPAssociation(context.Background(), [4]byte{}, 0, context.Background())
			results <- result{a, f, err}
		})
	}
	close(start)
	workers.Wait()
	close(results)
	var successes int
	for r := range results {
		if r.err != nil {
			if r.err.Error() != "UDP association identifiers exhausted" {
				t.Errorf("exhausted request error = %v", r.err)
			}
			if r.association != nil || r.file != nil {
				t.Error("exhausted request returned resources")
				if r.association != nil {
					r.association.close()
				}
				if r.file != nil {
					r.file.Close()
				}
			}
			continue
		}
		successes++
		if r.file == nil || r.association == nil {
			t.Fatal("successful request returned nil resources")
		}
		defer r.file.Close()
		if r.association.id != ^uint64(0) {
			t.Errorf("last association ID = %d, want maximum uint64", r.association.id)
		}
	}
	if successes != 1 || udpTestAssociationCount(s) != 1 || s.nextID != ^uint64(0) {
		t.Fatalf("successes = %d, associations = %d, next ID = %d; want 1, 1, maximum",
			successes, udpTestAssociationCount(s), s.nextID)
	}
}

func TestUDPConcurrentServerTokenCollision(t *testing.T) {
	servers := []*Server{New(config.Defaults(), nil), New(config.Defaults(), nil)}
	servers[1].token = servers[0].token
	for _, s := range servers {
		t.Cleanup(protocolTestStopServer(s))
	}
	type result struct {
		server *Server
		assoc  *udpAssociation
		file   *os.File
		err    error
	}
	start := make(chan struct{})
	results := make(chan result, len(servers))
	var workers sync.WaitGroup
	for _, s := range servers {
		workers.Go(func() {
			<-start
			a, f, err := s.newUDPAssociation(context.Background(), [4]byte{}, 0, context.Background())
			results <- result{s, a, f, err}
		})
	}
	close(start)
	workers.Wait()
	close(results)
	var winner, loser result
	for r := range results {
		if r.file != nil {
			defer r.file.Close()
		}
		if r.err == nil {
			winner = r
		} else {
			loser = r
		}
	}
	if winner.assoc == nil || winner.file == nil || winner.assoc.id != 1 ||
		loser.server == nil || loser.assoc != nil || loser.file != nil || loser.err != syscall.EADDRINUSE {
		t.Fatalf("unexpected collision results: winner=%+v loser=%+v", winner, loser)
	}
	if udpTestAssociationCount(winner.server) != 1 || udpTestAssociationCount(loser.server) != 0 {
		t.Fatal("collision changed the wrong server's registry")
	}
	a, f, err := loser.server.newUDPAssociation(context.Background(), [4]byte{}, 0, context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if a.id != 2 || udpTestAssociationCount(winner.server) != 1 || udpTestAssociationCount(loser.server) != 1 {
		t.Fatalf("retry ID = %d, want 2 and one live association per server", a.id)
	}
}
