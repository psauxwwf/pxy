package chain

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"pxy/internal/config"
)

func readExpect(conn net.Conn, want []byte) error {
	got, err := read(conn, len(want))
	if err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("got %x, want %x", got, want)
	}
	return nil
}

func negotiateOverPipe(t *testing.T, p config.Proxy, server func(net.Conn) error) error {
	t.Helper()
	client, peer := net.Pipe()
	done := make(chan error, 1)
	go func() {
		defer peer.Close()
		done <- server(peer)
	}()
	if err := client.SetDeadline(time.Now().Add(time.Second)); err != nil {
		client.Close()
		t.Fatal(err)
	}
	err := socks5Negotiate(client, p)
	client.Close()
	if serverErr := <-done; serverErr != nil {
		t.Fatalf("mock SOCKS5 server: %v", serverErr)
	}
	return err
}

func TestSocks5NegotiateNoAuth(t *testing.T) {
	for _, tc := range []struct {
		name    string
		reply   []byte
		wantErr string
		isErr   error
	}{
		{"success", []byte{5, 0}, "", nil},
		{"method-2-without-credentials", []byte{5, 2}, "without configured credentials", nil},
		{"unsupported-method", []byte{5, 1}, "unsupported authentication method 1", nil},
		{"no-acceptable-method", []byte{5, 0xff}, "no acceptable authentication method", nil},
		{"wrong-version", []byte{4, 0}, "version 4, want 5", nil},
		{"truncated-reply", []byte{5}, "", io.ErrUnexpectedEOF},
		{"eof-reply", nil, "", io.EOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := negotiateOverPipe(t, config.Proxy{}, func(conn net.Conn) error {
				if err := readExpect(conn, []byte{5, 1, 0}); err != nil {
					return err
				}
				if len(tc.reply) == 0 {
					return nil
				}
				return writeAll(conn, tc.reply)
			})
			if tc.isErr != nil {
				if !errors.Is(err, tc.isErr) {
					t.Fatalf("got %v, want %v", err, tc.isErr)
				}
				return
			}
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("got %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestSocks5NegotiateUserPass(t *testing.T) {
	const (
		user = "alice"
		pass = "s3cr3t"
	)
	p := config.Proxy{User: user, Password: pass}
	greeting := []byte{5, 2, 0, 2}
	wantAuth := []byte{1, 5, 'a', 'l', 'i', 'c', 'e', 6, 's', '3', 'c', 'r', '3', 't'}
	for _, tc := range []struct {
		name        string
		methodReply []byte
		authReply   []byte
		expectAuth  bool
		wantErr     string
		isErr       error
	}{
		{"auth-success", []byte{5, 2}, []byte{1, 0}, true, "", nil},
		{"server-selects-no-auth", []byte{5, 0}, nil, false, "", nil},
		{"auth-status-failure", []byte{5, 2}, []byte{1, 1}, true, "SOCKS5 authentication failed (status 1)", nil},
		{"wrong-auth-version", []byte{5, 2}, []byte{2, 0}, true, "authentication reply has version 2, want 1", nil},
		{"truncated-auth-reply", []byte{5, 2}, []byte{1}, true, "", io.ErrUnexpectedEOF},
		{"eof-auth-reply", []byte{5, 2}, nil, true, "", io.EOF},
		{"wrong-method-version", []byte{4, 0}, nil, false, "method reply has version 4, want 5", nil},
		{"unsupported-method", []byte{5, 1}, nil, false, "unsupported authentication method 1", nil},
		{"method-rejection", []byte{5, 0xff}, nil, false, "no acceptable authentication method", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := negotiateOverPipe(t, p, func(conn net.Conn) error {
				if err := readExpect(conn, greeting); err != nil {
					return err
				}
				if err := writeAll(conn, tc.methodReply); err != nil {
					return err
				}
				if !tc.expectAuth {
					return nil
				}
				if err := readExpect(conn, wantAuth); err != nil {
					return err
				}
				if len(tc.authReply) == 0 {
					return nil
				}
				return writeAll(conn, tc.authReply)
			})
			if err != nil {
				for _, secret := range []string{user, pass} {
					if strings.Contains(err.Error(), secret) {
						t.Fatalf("error %q leaks credential %q", err, secret)
					}
				}
			}
			if tc.isErr != nil {
				if !errors.Is(err, tc.isErr) {
					t.Fatalf("got %v, want %v", err, tc.isErr)
				}
				return
			}
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("got %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

// TestSocks5AuthServerValidatesCredentials checks the username/password
// subnegotiation against a server that parses it per RFC 1929 (VER, ULEN,
// UNAME, PLEN, PASSWD) and validates the credentials instead of comparing a
// fixed byte array: the configured credentials must arrive verbatim and a
// wrong password must be rejected with status 1.
func TestSocks5AuthServerValidatesCredentials(t *testing.T) {
	const (
		user = "alice"
		pass = "s3cr3t"
	)
	for _, tc := range []struct {
		name       string
		clientPass string
		wantErr    string
	}{
		{"matching-password", pass, ""},
		{"wrong-password", "hunter2", "SOCKS5 authentication failed (status 1)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := negotiateOverPipe(t, config.Proxy{User: user, Password: tc.clientPass}, func(conn net.Conn) error {
				if err := readExpect(conn, []byte{5, 2, 0, 2}); err != nil {
					return err
				}
				if err := writeAll(conn, []byte{5, 2}); err != nil {
					return err
				}
				ver, err := read(conn, 1)
				if err != nil {
					return err
				}
				if ver[0] != 1 {
					return fmt.Errorf("auth VER %d, want 1", ver[0])
				}
				ulen, err := read(conn, 1)
				if err != nil {
					return err
				}
				uname, err := read(conn, int(ulen[0]))
				if err != nil {
					return err
				}
				plen, err := read(conn, 1)
				if err != nil {
					return err
				}
				passwd, err := read(conn, int(plen[0]))
				if err != nil {
					return err
				}
				if int(ulen[0]) != len(uname) || int(plen[0]) != len(passwd) {
					return fmt.Errorf("auth lengths inconsistent: ulen %d, plen %d", ulen[0], plen[0])
				}
				if string(uname) != user || string(passwd) != pass {
					return writeAll(conn, []byte{1, 1})
				}
				return writeAll(conn, []byte{1, 0})
			})
			if err != nil {
				for _, secret := range []string{user, tc.clientPass} {
					if strings.Contains(err.Error(), secret) {
						t.Fatalf("error %q leaks credential %q", err, secret)
					}
				}
			}
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("got %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestTunnelSOCKS5Negotiation(t *testing.T) {
	const (
		user = "alice"
		pass = "s3cr3t"
	)
	wantAuth := []byte{1, 5, 'a', 'l', 'i', 'c', 'e', 6, 's', '3', 'c', 'r', '3', 't'}
	for _, tc := range []struct {
		name         string
		proxy        config.Proxy
		wantGreeting []byte
		wantAuth     []byte
		method       byte
	}{
		{"no-auth", config.Proxy{Type: "socks5"}, []byte{5, 1, 0}, nil, 0},
		{"user-pass", config.Proxy{Type: "socks5", User: user, Password: pass}, []byte{5, 2, 0, 2}, wantAuth, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			serverDone := make(chan error, 1)
			go func() {
				defer server.Close()
				if err := readExpect(server, tc.wantGreeting); err != nil {
					serverDone <- err
					return
				}
				if err := writeAll(server, []byte{5, tc.method}); err != nil {
					serverDone <- err
					return
				}
				if tc.wantAuth != nil {
					if err := readExpect(server, tc.wantAuth); err != nil {
						serverDone <- err
						return
					}
					if err := writeAll(server, []byte{1, 0}); err != nil {
						serverDone <- err
						return
					}
				}
				if err := readExpect(server, []byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 80}); err != nil {
					serverDone <- err
					return
				}
				serverDone <- writeAll(server, []byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 80, 'P', 'A', 'Y'})
			}()
			if err := client.SetDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := Tunnel(client, tc.proxy, "127.0.0.1", 80, time.Second); err != nil {
				t.Fatal(err)
			}
			b, err := read(client, 3)
			if err != nil || string(b) != "PAY" {
				t.Fatalf("got %q, %v", b, err)
			}
			if err := <-serverDone; err != nil {
				t.Fatal(err)
			}
		})
	}
}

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
	if _, err := Tunnel(client, config.Proxy{Type: "http"}, "foo.invalid", 443, time.Second); err != nil {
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
			if _, err := Tunnel(client, config.Proxy{Type: "http"}, "foo.invalid", 80, time.Second); err == nil {
				t.Fatal("accepted malformed reply")
			}
		})
	}
}

func TestTimeout(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	if _, err := Tunnel(client, config.Proxy{Type: "socks5"}, "foo.invalid", 80, 10*time.Millisecond); err == nil {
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
			if _, err := Tunnel(client, config.Proxy{Type: "socks5"}, "127.0.0.1", 80, time.Second); err == nil {
				t.Fatal("accepted invalid SOCKS5 response")
			}
		})
	}
}
