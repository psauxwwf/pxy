package chain

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/haad/proxychains/internal/config"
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
