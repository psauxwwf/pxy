package broker

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"pxy/internal/config"
)

func TestEnsureRelayAdvertisesActualClientEndpoint(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	requests := make(chan []byte, 1)
	serverResult := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverResult <- err
			return
		}
		defer conn.Close()
		greeting := make([]byte, 3)
		if _, err := io.ReadFull(conn, greeting); err != nil {
			serverResult <- err
			return
		}
		if !bytes.Equal(greeting, []byte{5, 1, 0}) {
			serverResult <- fmt.Errorf("unexpected greeting %x", greeting)
			return
		}
		if _, err := conn.Write([]byte{5, 0}); err != nil {
			serverResult <- err
			return
		}
		req := make([]byte, 10)
		if _, err := io.ReadFull(conn, req); err != nil {
			serverResult <- err
			return
		}
		requests <- req
		if _, err := conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0x9c, 0x40}); err != nil {
			serverResult <- err
			return
		}
		_, err = io.Copy(io.Discard, conn)
		serverResult <- err
	}()
	c := config.Defaults()
	c.Proxies = []config.Proxy{{Type: "socks5", Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port}}
	c.ConnectTimeout = time.Second
	c.ReadTimeout = time.Second
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &udpAssociation{server: New(c, nil), ctx: ctx, cancel: cancel}
	relay, udp, err := a.ensureRelay(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Control.Close()
	defer udp.Close()
	req := <-requests
	if !bytes.Equal(req[:4], []byte{5, 3, 0, 1}) {
		t.Fatalf("UDP ASSOCIATE header = %x, want 05030001", req[:4])
	}
	ip := net.IP(req[4:8])
	port := int(binary.BigEndian.Uint16(req[8:10]))
	local := udp.LocalAddr().(*net.UDPAddr)
	if !ip.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("advertised client IP = %s, want 127.0.0.1", ip)
	}
	if port == 0 || port != local.Port {
		t.Fatalf("advertised client port = %d, relay socket port = %d", port, local.Port)
	}
	if !local.IP.IsUnspecified() {
		t.Fatalf("relay socket bound to %s, want wildcard IPv4", local.IP)
	}
	if !relay.Server.IP.Equal(net.IPv4(127, 0, 0, 1)) || relay.Server.Port != 40000 {
		t.Fatalf("unexpected relay address %v", relay.Server)
	}
	relay.Control.Close()
	udp.Close()
	select {
	case err := <-serverResult:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("mock SOCKS5 server did not finish")
	}
}
