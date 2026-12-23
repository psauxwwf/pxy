package chain

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"pxy/internal/config"
)

func TestHTTPDoesNotConsumePayload(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		var header strings.Builder
		var b [1]byte
		for !strings.HasSuffix(header.String(), "\r\n\r\n") {
			if _, err := io.ReadFull(server, b[:]); err != nil {
				return
			}
			header.WriteByte(b[0])
		}
		io.WriteString(server, "HTTP/1.1 200 OK\r\n\r\nPAYLOAD")
	}()
	if err := Tunnel(client, config.Proxy{Type: "http"}, "foo.invalid", 443, time.Second); err != nil {
		t.Fatal(err)
	}
	b, err := read(client, 7)
	if err != nil || string(b) != "PAYLOAD" {
		t.Fatal(string(b), err)
	}
}

func TestMalformedReplies(t *testing.T) {
	for _, reply := range []string{
		"HTTP/1.1 407 Denied\r\n\r\n", "nonsense\r\n\r\n", strings.Repeat("x", 8192),
	} {
		t.Run(reply[:8], func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			go func() {
				defer server.Close()
				var b [1]byte
				var req strings.Builder
				for !strings.HasSuffix(req.String(), "\r\n\r\n") {
					if _, err := io.ReadFull(server, b[:]); err != nil {
						return
					}
					req.WriteByte(b[0])
				}
				io.WriteString(server, reply)
			}()
			if err := Tunnel(client, config.Proxy{Type: "http"}, "foo.invalid", 80, time.Second); err == nil {
				t.Fatal("accepted malformed reply")
			}
		})
	}
}

func TestTimeout(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	if err := Tunnel(client, config.Proxy{Type: "socks5"}, "foo.invalid", 80, 10*time.Millisecond); err == nil {
		t.Fatal("missing timeout")
	}
}

func TestCanceledDial(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := config.Defaults()
	c.Proxies = []config.Proxy{{Type: "socks5", Host: "127.0.0.1", Port: 1}}
	if _, err := Dial(ctx, c, "foo.invalid", 80); err == nil {
		t.Fatal("dial ignored cancellation")
	}
}

func TestMalformedSOCKS5(t *testing.T) {
	for _, tc := range []struct {
		name  string
		hello []byte
		reply []byte
	}{
		{"bad-version", []byte{4, 0}, nil},
		{"unoffered-method", []byte{5, 2}, nil},
		{"no-methods", []byte{5, 255}, nil},
		{"reply-version", []byte{5, 0}, []byte{4, 0, 0, 1}},
		{"reply-reserved", []byte{5, 0}, []byte{5, 0, 1, 1}},
		{"reply-type", []byte{5, 0}, []byte{5, 0, 0, 9}},
		{"truncated", []byte{5, 0}, []byte{5, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			go func() {
				defer server.Close()
				if _, err := read(server, 3); err != nil {
					return
				}
				server.Write(tc.hello)
				if tc.reply != nil {
					if _, err := read(server, 10); err != nil {
						return
					}
					server.Write(tc.reply)
				}
			}()
			if err := Tunnel(client, config.Proxy{Type: "socks5"}, "127.0.0.1", 80, time.Second); err == nil {
				t.Fatal("accepted invalid SOCKS5 response")
			}
		})
	}
}

func TestUDPAssociateCanceledDial(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := config.Defaults()
	c.Proxies = []config.Proxy{{Type: "socks5", Host: "127.0.0.1", Port: 1}}
	relay, err := UDPAssociate(ctx, c, nil)
	if err == nil {
		relay.Control.Close()
		t.Fatal("dial ignored cancellation")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
}

func TestUDPAssociateDialRefused(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	c := config.Defaults()
	c.Proxies = []config.Proxy{{Type: "socks5", Host: "127.0.0.1", Port: port}}
	c.ConnectTimeout = time.Second
	c.ReadTimeout = time.Second
	relay, err := UDPAssociate(context.Background(), c, nil)
	if err == nil {
		relay.Control.Close()
		t.Fatal("dial to closed local port succeeded")
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("got %v, want connection refused", err)
	}
}

func TestUDPAssociateCanceledDuringHandshake(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan struct{})
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if _, err := read(conn, 3); err != nil {
			return
		}
		close(accepted)
		io.Copy(io.Discard, conn)
	}()
	c := config.Defaults()
	c.Proxies = []config.Proxy{{Type: "socks5", Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port}}
	c.ConnectTimeout = 5 * time.Second
	c.ReadTimeout = 5 * time.Second
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-accepted
		cancel()
	}()
	start := time.Now()
	relay, err := UDPAssociate(ctx, c, nil)
	if err == nil {
		relay.Control.Close()
		t.Fatal("handshake ignored cancellation")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("cancellation took %v", elapsed)
	}
	listener.Close()
	select {
	case <-serverDone:
	case <-time.After(time.Second):
		t.Fatal("server goroutine did not exit")
	}
}

func TestUDPAssociateHandshakeUsesReadTimeout(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		<-release
	}()
	defer func() {
		close(release)
		listener.Close()
		<-serverDone
	}()
	c := config.Defaults()
	c.Proxies = []config.Proxy{{Type: "socks5", Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port}}
	c.ConnectTimeout = 10 * time.Millisecond
	c.ReadTimeout = 150 * time.Millisecond
	start := time.Now()
	relay, err := UDPAssociate(context.Background(), c, nil)
	if err == nil {
		relay.Control.Close()
		t.Fatal("silent proxy did not time out")
	}
	elapsed := time.Since(start)
	if elapsed < 100*time.Millisecond {
		t.Fatalf("handshake used ConnectTimeout instead of ReadTimeout: %v", elapsed)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("handshake timeout took too long: %v", elapsed)
	}
}

func TestUDPAssociateSuccess(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverResult := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverResult <- err
			return
		}
		defer conn.Close()
		greeting, err := read(conn, 3)
		if err != nil {
			serverResult <- err
			return
		}
		if string(greeting) != "\x05\x01\x00" {
			serverResult <- fmt.Errorf("unexpected greeting %v", greeting)
			return
		}
		if err := writeAll(conn, []byte{5, 0}); err != nil {
			serverResult <- err
			return
		}
		req, err := read(conn, 10)
		if err != nil {
			serverResult <- err
			return
		}
		if req[0] != 5 || req[1] != 3 || req[2] != 0 || req[3] != 1 {
			serverResult <- fmt.Errorf("unexpected UDP ASSOCIATE request %v", req)
			return
		}
		reply := []byte{5, 0, 0, 1, 127, 0, 0, 1, 0x9c, 0x40}
		if err := writeAll(conn, reply); err != nil {
			serverResult <- err
			return
		}
		var marker [1]byte
		if _, err := io.ReadFull(conn, marker[:]); err != nil {
			serverResult <- err
			return
		}
		if err := writeAll(conn, []byte{'A'}); err != nil {
			serverResult <- err
			return
		}
		serverResult <- nil
	}()
	c := config.Defaults()
	c.Proxies = []config.Proxy{{Type: "socks5", Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port}}
	c.ConnectTimeout = time.Second
	c.ReadTimeout = time.Second
	ctx, cancel := context.WithCancel(context.Background())
	relay, err := UDPAssociate(ctx, c, &net.UDPAddr{IP: net.IPv4zero, Port: 40000})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if !relay.Server.IP.Equal(net.IPv4(127, 0, 0, 1)) || relay.Server.Port != 40000 {
		relay.Control.Close()
		cancel()
		t.Fatalf("unexpected relay address %v", relay.Server)
	}
	// The temporary AfterFunc hook must be stopped once control is returned.
	cancel()
	time.Sleep(100 * time.Millisecond)
	relay.Control.SetDeadline(time.Now().Add(time.Second))
	if err := writeAll(relay.Control, []byte{'Z'}); err != nil {
		relay.Control.Close()
		t.Fatalf("control closed after canceled context: %v", err)
	}
	ack, err := read(relay.Control, 1)
	relay.Control.Close()
	if err != nil || ack[0] != 'A' {
		t.Fatalf("control round trip failed: %q, %v", ack, err)
	}
	select {
	case err := <-serverResult:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("mock SOCKS5 server did not finish")
	}
}
