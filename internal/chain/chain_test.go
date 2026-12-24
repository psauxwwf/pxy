package chain

import (
	"bytes"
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
			if err := Tunnel(client, tc.proxy, "127.0.0.1", 80, time.Second); err != nil {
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

func TestUDPAssociateAuthSuccess(t *testing.T) {
	const (
		user = "alice"
		pass = "s3cr3t"
	)
	wantAuth := []byte{1, 5, 'a', 'l', 'i', 'c', 'e', 6, 's', '3', 'c', 'r', '3', 't'}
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
		if err := readExpect(conn, []byte{5, 2, 0, 2}); err != nil {
			serverResult <- err
			return
		}
		if err := writeAll(conn, []byte{5, 2}); err != nil {
			serverResult <- err
			return
		}
		if err := readExpect(conn, wantAuth); err != nil {
			serverResult <- err
			return
		}
		if err := writeAll(conn, []byte{1, 0}); err != nil {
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
		if err := writeAll(conn, []byte{5, 0, 0, 1, 127, 0, 0, 1, 0x9c, 0x40}); err != nil {
			serverResult <- err
			return
		}
		_, err = io.Copy(io.Discard, conn)
		serverResult <- err
	}()
	c := config.Defaults()
	c.Proxies = []config.Proxy{{Type: "socks5", Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port, User: user, Password: pass}}
	c.ConnectTimeout = time.Second
	c.ReadTimeout = time.Second
	relay, err := UDPAssociate(context.Background(), c, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !relay.Server.IP.Equal(net.IPv4(127, 0, 0, 1)) || relay.Server.Port != 40000 {
		relay.Control.Close()
		t.Fatalf("unexpected relay address %v", relay.Server)
	}
	relay.Control.Close()
	select {
	case err := <-serverResult:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("mock SOCKS5 server did not finish")
	}
}

func TestUDPAssociateExactRequestBytesAfterAuth(t *testing.T) {
	const (
		user = "alice"
		pass = "s3cr3t"
	)
	wantAuth := []byte{1, 5, 'a', 'l', 'i', 'c', 'e', 6, 's', '3', 'c', 'r', '3', 't'}
	for _, tc := range []struct {
		name   string
		client *net.UDPAddr
		want   []byte
	}{
		{"nil-client", nil, []byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}},
		{"zero-address", &net.UDPAddr{}, []byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}},
		{"zero-ip-known-port", &net.UDPAddr{IP: net.IPv4zero, Port: 40000}, []byte{5, 3, 0, 1, 0, 0, 0, 0, 0x9c, 0x40}},
		{"concrete-endpoint", &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 0x1234}, []byte{5, 3, 0, 1, 192, 0, 2, 10, 0x12, 0x34}},
		{"concrete-ip-zero-port", &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 0}, []byte{5, 3, 0, 1, 192, 0, 2, 10, 0, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
				if err := readExpect(conn, []byte{5, 2, 0, 2}); err != nil {
					serverResult <- err
					return
				}
				if err := writeAll(conn, []byte{5, 2}); err != nil {
					serverResult <- err
					return
				}
				if err := readExpect(conn, wantAuth); err != nil {
					serverResult <- err
					return
				}
				if err := writeAll(conn, []byte{1, 0}); err != nil {
					serverResult <- err
					return
				}
				req, err := read(conn, 10)
				if err != nil {
					serverResult <- err
					return
				}
				if !bytes.Equal(req, tc.want) {
					serverResult <- fmt.Errorf("UDP ASSOCIATE request = %x, want %x", req, tc.want)
					return
				}
				if err := writeAll(conn, []byte{5, 0, 0, 1, 127, 0, 0, 1, 0x9c, 0x40}); err != nil {
					serverResult <- err
					return
				}
				_, err = io.Copy(io.Discard, conn)
				serverResult <- err
			}()
			c := config.Defaults()
			c.Proxies = []config.Proxy{{Type: "socks5", Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port, User: user, Password: pass}}
			c.ConnectTimeout = time.Second
			c.ReadTimeout = time.Second
			relay, err := UDPAssociate(context.Background(), c, tc.client)
			if err != nil {
				t.Fatal(err)
			}
			if relay.Server.Port != 40000 {
				relay.Control.Close()
				t.Fatalf("unexpected relay address %v", relay.Server)
			}
			relay.Control.Close()
			select {
			case err := <-serverResult:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("mock SOCKS5 server did not finish")
			}
		})
	}
}

func TestUDPAssociateRejectsInvalidClient(t *testing.T) {
	for _, tc := range []struct {
		name    string
		client  *net.UDPAddr
		wantErr string
	}{
		{"ipv6-address", &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 53}, "not IPv4"},
		{"negative-port", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: -1}, "out of range"},
		{"port-too-large", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 65536}, "out of range"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := config.Defaults()
			// Validation happens before dialing, so this closed port is never reached.
			c.Proxies = []config.Proxy{{Type: "socks5", Host: "127.0.0.1", Port: 1}}
			c.ConnectTimeout = time.Second
			c.ReadTimeout = time.Second
			relay, err := UDPAssociate(context.Background(), c, tc.client)
			if err == nil {
				relay.Control.Close()
				t.Fatalf("accepted invalid client %v", tc.client)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("got %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

func udpAssociateReplyErr(t *testing.T, reply []byte) error {
	t.Helper()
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
		if err := readExpect(conn, []byte{5, 1, 0}); err != nil {
			serverResult <- err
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
		if len(reply) > 0 {
			if err := writeAll(conn, reply); err != nil {
				serverResult <- err
				return
			}
		}
		serverResult <- nil
	}()
	c := config.Defaults()
	c.Proxies = []config.Proxy{{Type: "socks5", Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port}}
	c.ConnectTimeout = time.Second
	c.ReadTimeout = time.Second
	start := time.Now()
	relay, err := UDPAssociate(context.Background(), c, nil)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("malformed reply %x handling took %v, timeouts not bounded", reply, elapsed)
	}
	if err == nil {
		relay.Control.Close()
		t.Fatalf("accepted malformed UDP ASSOCIATE reply %x", reply)
	}
	select {
	case serverErr := <-serverResult:
		if serverErr != nil {
			t.Fatal(serverErr)
		}
	case <-time.After(time.Second):
		t.Fatal("mock SOCKS5 server did not finish")
	}
	return err
}

func udpAssociateWithReply(t *testing.T, proxyHost string, reply []byte) (*UDPRelay, error) {
	t.Helper()
	listener, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	serverResult := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverResult <- err
			return
		}
		defer conn.Close()
		if err := readExpect(conn, []byte{5, 1, 0}); err != nil {
			serverResult <- err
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
		serverResult <- writeAll(conn, reply)
	}()
	c := config.Defaults()
	c.Proxies = []config.Proxy{{Type: "socks5", Host: proxyHost, Port: listener.Addr().(*net.TCPAddr).Port}}
	c.ConnectTimeout = time.Second
	c.ReadTimeout = time.Second
	relay, err := UDPAssociate(context.Background(), c, nil)
	select {
	case serverErr := <-serverResult:
		if serverErr != nil {
			t.Fatal(serverErr)
		}
	case <-time.After(time.Second):
		t.Fatal("mock SOCKS5 server did not finish")
	}
	return relay, err
}

func TestUDPAssociateWildcardRelayFallsBackToProxyHost(t *testing.T) {
	ipv6Unspecified := append([]byte{5, 0, 0, 4}, net.ParseIP("::").To16()...)
	ipv6Unspecified = append(ipv6Unspecified, 0x9c, 0x40)
	for _, tc := range []struct {
		name  string
		reply []byte
	}{
		{"ipv4-unspecified", []byte{5, 0, 0, 1, 0, 0, 0, 0, 0x9c, 0x40}},
		{"ipv6-unspecified", ipv6Unspecified},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// 127.0.0.2 differs from the wildcard BND.ADDR so success proves
			// the configured numeric proxy host was used.
			relay, err := udpAssociateWithReply(t, "127.0.0.2", tc.reply)
			if err != nil {
				t.Fatal(err)
			}
			relay.Control.Close()
			if !relay.Server.IP.Equal(net.IPv4(127, 0, 0, 2)) || relay.Server.Port != 40000 {
				t.Fatalf("unexpected relay address %v", relay.Server)
			}
		})
	}
}

func TestUDPAssociateWildcardRelayUsesResolvedProxyHost(t *testing.T) {
	reply := []byte{5, 0, 0, 1, 0, 0, 0, 0, 0x9c, 0x40}
	relay, err := udpAssociateWithReply(t, "localhost", reply)
	if err != nil {
		t.Fatal(err)
	}
	relay.Control.Close()
	if !relay.Server.IP.Equal(net.IPv4(127, 0, 0, 1)) || relay.Server.Port != 40000 {
		t.Fatalf("unexpected relay address %v", relay.Server)
	}
}

func TestUDPAssociateRejectsDomainRelayWithoutDNS(t *testing.T) {
	for _, name := range []string{"localhost", "relay.example", "0.0.0.0", "::"} {
		reply := append([]byte{5, 0, 0, 3, byte(len(name))}, name...)
		reply = append(reply, 0x9c, 0x40)
		t.Run(name, func(t *testing.T) {
			relay, err := udpAssociateWithReply(t, "127.0.0.1", reply)
			if err == nil {
				relay.Control.Close()
				t.Fatalf("accepted domain relay %q", name)
			}
			if !strings.Contains(err.Error(), "hostname") || !strings.Contains(err.Error(), "not supported") {
				t.Fatalf("got %v, want hostname not supported error", err)
			}
		})
	}
}

func TestUDPAssociateRejectsIPv6Relay(t *testing.T) {
	for _, addr := range []string{"2001:db8::1", "::1", "::ffff:127.0.0.1", "::ffff:0.0.0.0"} {
		reply := append([]byte{5, 0, 0, 4}, net.ParseIP(addr).To16()...)
		reply = append(reply, 0x9c, 0x40)
		t.Run(addr, func(t *testing.T) {
			relay, err := udpAssociateWithReply(t, "127.0.0.1", reply)
			if err == nil {
				relay.Control.Close()
				t.Fatalf("accepted IPv6 relay %q", addr)
			}
			if !strings.Contains(err.Error(), "IPv6") || !strings.Contains(err.Error(), "not supported") {
				t.Fatalf("got %v, want IPv6 not supported error", err)
			}
		})
	}
}

func TestUDPRelayAddressValidation(t *testing.T) {
	for _, tc := range []struct {
		name      string
		atyp      byte
		host      string
		proxyHost string
		wantErr   string
	}{
		{"invalid-ipv4", 1, "not-an-ip", "127.0.0.1", "IPv4 address is invalid"},
		{"invalid-ipv6", 4, "not-an-ip", "127.0.0.1", "IPv6 address is invalid"},
		{"unsupported-atyp", 5, "", "127.0.0.1", "unsupported address type 5"},
		{"wildcard-invalid-proxy-host", 1, "0.0.0.0", "localhost", "not a numeric IPv4 address"},
		{"ipv6-wildcard-invalid-proxy-host", 4, "::", "localhost", "not a numeric IPv4 address"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ip, err := udpRelayAddress(tc.atyp, tc.host, tc.proxyHost)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("got (%v, %v), want error containing %q", ip, err, tc.wantErr)
			}
		})
	}
}

// TestUDPAssociateReplyFailureClosesControl verifies that a UDP ASSOCIATE
// reply with REP != 0 fails with an error naming the reply code and that the
// client then closes the TCP control connection instead of leaving it open:
// after sending the failure reply the mock server must observe a read error
// (EOF, or RST because the client closed with the reply tail unread).
func TestUDPAssociateReplyFailureClosesControl(t *testing.T) {
	for _, rep := range []byte{1, 5} {
		t.Run(fmt.Sprintf("rep-%d", rep), func(t *testing.T) {
			err := udpAssociateWithServer(t, config.Proxy{}, func(conn net.Conn) error {
				if err := readExpect(conn, []byte{5, 1, 0}); err != nil {
					return err
				}
				if err := writeAll(conn, []byte{5, 0}); err != nil {
					return err
				}
				req, err := read(conn, 10)
				if err != nil {
					return err
				}
				wantRequest := []byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}
				if !bytes.Equal(req, wantRequest) {
					return fmt.Errorf("UDP ASSOCIATE request = %x, want %x", req, wantRequest)
				}
				if err := writeAll(conn, []byte{5, rep, 0, 1, 127, 0, 0, 1, 0x9c, 0x40}); err != nil {
					return err
				}
				// The client must close the control connection instead of
				// leaving it open. It stops reading after the reply header,
				// so the unread BND.ADDR/BND.PORT tail makes the kernel send
				// RST rather than FIN: accept either teardown error.
				if _, err := read(conn, 1); err != nil {
					if !errors.Is(err, io.EOF) && !errors.Is(err, syscall.ECONNRESET) {
						return fmt.Errorf("control after REP %d: got %v, want EOF or connection reset", rep, err)
					}
				} else {
					return fmt.Errorf("control after REP %d: client kept the control connection open", rep)
				}
				return nil
			})
			if !strings.Contains(err.Error(), fmt.Sprintf("REP %d", rep)) {
				t.Fatalf("got %v, want error containing REP %d", err, rep)
			}
		})
	}
}

func TestUDPAssociateRejectsMalformedReply(t *testing.T) {
	ipv6Reply := append([]byte{5, 0, 0, 4}, net.ParseIP("2001:db8::1").To16()...)
	ipv6Reply = append(ipv6Reply, 0x9c, 0x40)
	domainReply := append([]byte{5, 0, 0, 3, byte(len("relay.example"))}, "relay.example"...)
	domainReply = append(domainReply, 0x9c, 0x40)
	for _, tc := range []struct {
		name    string
		reply   []byte
		wantErr string
		isErr   error
	}{
		{"wrong-version", []byte{4, 0, 0, 1, 127, 0, 0, 1, 0x9c, 0x40}, "version 4, want 5", nil},
		{"nonzero-rep", []byte{5, 7, 0, 1, 127, 0, 0, 1, 0x9c, 0x40}, "REP 7", nil},
		{"wrong-rsv", []byte{5, 0, 1, 1, 127, 0, 0, 1, 0x9c, 0x40}, "RSV 1, want 0", nil},
		{"unsupported-atyp-0", []byte{5, 0, 0, 0, 127, 0, 0, 1, 0x9c, 0x40}, "unsupported address type 0", nil},
		{"unsupported-atyp-2", []byte{5, 0, 0, 2, 127, 0, 0, 1, 0x9c, 0x40}, "unsupported address type 2", nil},
		{"unsupported-atyp-5", []byte{5, 0, 0, 5, 127, 0, 0, 1, 0x9c, 0x40}, "unsupported address type 5", nil},
		{"unsupported-atyp-7", []byte{5, 0, 0, 7, 127, 0, 0, 1, 0x9c, 0x40}, "unsupported address type 7", nil},
		{"empty-reply", []byte{}, "reply header", io.EOF},
		{"truncated-header", []byte{5, 0, 0}, "reply header", io.ErrUnexpectedEOF},
		{"truncated-ipv4-address", []byte{5, 0, 0, 1, 127, 0}, "IPv4 address", io.ErrUnexpectedEOF},
		{"truncated-ipv6-address", []byte{5, 0, 0, 4, 0x20, 0x01}, "IPv6 address", io.ErrUnexpectedEOF},
		{"truncated-domain-length", []byte{5, 0, 0, 3}, "domain address length", io.EOF},
		{"truncated-domain", []byte{5, 0, 0, 3, 4, 'a', 'b'}, "domain address", io.ErrUnexpectedEOF},
		{"zero-length-domain", []byte{5, 0, 0, 3, 0, 0x9c, 0x40}, "zero length", nil},
		{"truncated-port", []byte{5, 0, 0, 1, 127, 0, 0, 1, 0x9c}, "address port", io.ErrUnexpectedEOF},
		{"relay-port-zero", []byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}, "port zero", nil},
		{"ipv6-relay", ipv6Reply, "IPv6 address is not supported", nil},
		{"hostname-relay", domainReply, "hostname is not supported", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := udpAssociateReplyErr(t, tc.reply)
			if tc.isErr != nil && !errors.Is(err, tc.isErr) {
				t.Fatalf("got %v, want %v", err, tc.isErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("got %v, want error containing %q", err, tc.wantErr)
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

// TestUDPAssociateCanceledDuringDial cancels the context while the TCP dial to
// the proxy is still in progress: the dial must stop at the cancellation
// instead of running to ConnectTimeout, and the error must be recognizable as
// context.Canceled. The unroutable RFC 1918 address blackholes the SYN so an
// uncancelled dial would hang; environments that fail such dials immediately
// (no blackhole route) skip instead of failing.
func TestUDPAssociateCanceledDuringDial(t *testing.T) {
	c := config.Defaults()
	c.Proxies = []config.Proxy{{Type: "socks5", Host: "10.255.255.1", Port: 1}}
	c.ConnectTimeout = 30 * time.Second
	c.ReadTimeout = time.Second
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const cancelDelay = 150 * time.Millisecond
	go func() {
		time.Sleep(cancelDelay)
		cancel()
	}()
	start := time.Now()
	relay, err := UDPAssociate(ctx, c, nil)
	elapsed := time.Since(start)
	if err == nil {
		relay.Control.Close()
		t.Fatal("dial to a blackholed address succeeded")
	}
	if elapsed > time.Second {
		t.Fatalf("cancellation took %v, dial did not stop at the context", elapsed)
	}
	if !errors.Is(err, context.Canceled) {
		if elapsed < cancelDelay {
			t.Skipf("environment fails the dial before cancellation: %v", err)
		}
		t.Fatalf("got %v, want context.Canceled", err)
	}
}

// TestUDPAssociateCanceledDuringReplyWait cancels the context while the client
// waits for the UDP ASSOCIATE reply after successful authentication: the wait
// must stop at the cancellation, the error must be context.Canceled rather
// than the raw closed-connection I/O error produced by the AfterFunc close,
// and the mock server must observe the control connection being closed
// instead of hanging on its side.
func TestUDPAssociateCanceledDuringReplyWait(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	requestSeen := make(chan struct{})
	serverDone := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer conn.Close()
		if err := readExpect(conn, []byte{5, 1, 0}); err != nil {
			serverDone <- err
			return
		}
		if err := writeAll(conn, []byte{5, 0}); err != nil {
			serverDone <- err
			return
		}
		if _, err := read(conn, 10); err != nil { // UDP ASSOCIATE request
			serverDone <- err
			return
		}
		close(requestSeen)
		// The reply is never sent: the client must be interrupted by the
		// context, and its close must reach the server as a read error.
		if _, err := read(conn, 1); err == nil {
			serverDone <- fmt.Errorf("control connection stayed open after cancellation")
			return
		}
		serverDone <- nil
	}()
	c := config.Defaults()
	c.Proxies = []config.Proxy{{Type: "socks5", Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port}}
	c.ConnectTimeout = 5 * time.Second
	c.ReadTimeout = 5 * time.Second
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-requestSeen
		cancel()
	}()
	start := time.Now()
	relay, err := UDPAssociate(ctx, c, nil)
	elapsed := time.Since(start)
	if err == nil {
		relay.Control.Close()
		t.Fatal("reply wait ignored cancellation")
	}
	if elapsed > time.Second {
		t.Fatalf("cancellation took %v", elapsed)
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
	select {
	case serverErr := <-serverDone:
		if serverErr != nil {
			t.Fatal(serverErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("mock SOCKS5 server did not observe the control close")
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

// udpAssociateWithServer runs one UDPAssociate attempt against a one-shot mock
// SOCKS5 server on a real TCP listener and returns the client error. It fails
// the test if the client unexpectedly succeeds, if the server goroutine hangs
// or if the attempt is not bounded by the configured timeouts.
func udpAssociateWithServer(t *testing.T, p config.Proxy, server func(net.Conn) error) error {
	t.Helper()
	p.Type = "socks5"
	p.Host = "127.0.0.1"
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	p.Port = listener.Addr().(*net.TCPAddr).Port
	serverDone := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer conn.Close()
		serverDone <- server(conn)
	}()
	c := config.Defaults()
	c.Proxies = []config.Proxy{p}
	c.ConnectTimeout = time.Second
	c.ReadTimeout = time.Second
	start := time.Now()
	relay, err := UDPAssociate(context.Background(), c, nil)
	if err == nil {
		relay.Control.Close()
		t.Fatal("UDPAssociate succeeded, want error")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("connection drop took %v, timeouts not bounded", elapsed)
	}
	select {
	case serverErr := <-serverDone:
		if serverErr != nil {
			t.Fatal(serverErr)
		}
	case <-time.After(time.Second):
		t.Fatal("mock SOCKS5 server did not finish")
	}
	return err
}

// TestUDPAssociateConnectionDrop verifies that a server closing the TCP
// connection at any point of the handshake produces an error instead of a
// hang: on accept, while the client waits for the authentication reply, and
// after a successful auth while the client waits for the UDP ASSOCIATE reply.
func TestUDPAssociateConnectionDrop(t *testing.T) {
	const (
		user = "alice"
		pass = "s3cr3t"
	)
	wantAuth := []byte{1, 5, 'a', 'l', 'i', 'c', 'e', 6, 's', '3', 'c', 'r', '3', 't'}
	for _, tc := range []struct {
		name    string
		proxy   config.Proxy
		server  func(net.Conn) error
		isErr   error
		wantErr string
	}{
		{
			// Close before reading the greeting; the client must not hang.
			name:   "close-on-accept",
			server: func(net.Conn) error { return nil },
		},
		{
			// Read the auth request, then drop before replying.
			name:  "drop-during-auth",
			proxy: config.Proxy{User: user, Password: pass},
			server: func(conn net.Conn) error {
				if err := readExpect(conn, []byte{5, 2, 0, 2}); err != nil {
					return err
				}
				if err := writeAll(conn, []byte{5, 2}); err != nil {
					return err
				}
				return readExpect(conn, wantAuth)
			},
			isErr: io.EOF,
		},
		{
			// Complete the auth, read the UDP ASSOCIATE request, then drop
			// before sending the reply.
			name:  "drop-before-associate-reply",
			proxy: config.Proxy{User: user, Password: pass},
			server: func(conn net.Conn) error {
				if err := readExpect(conn, []byte{5, 2, 0, 2}); err != nil {
					return err
				}
				if err := writeAll(conn, []byte{5, 2}); err != nil {
					return err
				}
				if err := readExpect(conn, wantAuth); err != nil {
					return err
				}
				if err := writeAll(conn, []byte{1, 0}); err != nil {
					return err
				}
				req, err := read(conn, 10)
				if err != nil {
					return err
				}
				if req[0] != 5 || req[1] != 3 || req[2] != 0 || req[3] != 1 {
					return fmt.Errorf("unexpected UDP ASSOCIATE request %x", req)
				}
				return nil
			},
			isErr:   io.EOF,
			wantErr: "SOCKS5 UDP ASSOCIATE reply header",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := udpAssociateWithServer(t, tc.proxy, tc.server)
			if tc.isErr != nil && !errors.Is(err, tc.isErr) {
				t.Fatalf("got %v, want %v", err, tc.isErr)
			}
			if tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("got %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestUDPAssociateControlStaysOpenAfterReadTimeout(t *testing.T) {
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
		if _, err := read(conn, 3); err != nil {
			serverResult <- err
			return
		}
		if err := writeAll(conn, []byte{5, 0}); err != nil {
			serverResult <- err
			return
		}
		if _, err := read(conn, 10); err != nil {
			serverResult <- err
			return
		}
		if err := writeAll(conn, []byte{5, 0, 0, 1, 127, 0, 0, 1, 0x9c, 0x40}); err != nil {
			serverResult <- err
			return
		}
		marker, err := read(conn, 1)
		if err != nil {
			serverResult <- err
			return
		}
		if marker[0] != 'Z' {
			serverResult <- fmt.Errorf("unexpected marker %q", marker)
			return
		}
		if err := writeAll(conn, []byte{'A'}); err != nil {
			serverResult <- err
			return
		}
		if _, err := read(conn, 1); !errors.Is(err, io.EOF) {
			serverResult <- fmt.Errorf("control close: got %v, want EOF", err)
			return
		}
		serverResult <- nil
	}()
	const readTimeout = 150 * time.Millisecond
	c := config.Defaults()
	c.Proxies = []config.Proxy{{Type: "socks5", Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port}}
	c.ConnectTimeout = time.Second
	c.ReadTimeout = readTimeout
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	relay, err := UDPAssociate(ctx, c, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The request-scoped context and handshake deadline are both finished once
	// control has been handed off, so the connection must outlive ReadTimeout.
	cancel()
	time.Sleep(3 * readTimeout)
	if err := writeAll(relay.Control, []byte{'Z'}); err != nil {
		relay.Control.Close()
		t.Fatalf("control write after ReadTimeout: %v", err)
	}
	ackCh := make(chan error, 1)
	go func() {
		ack, err := read(relay.Control, 1)
		if err == nil && ack[0] != 'A' {
			err = fmt.Errorf("unexpected ack %q", ack)
		}
		ackCh <- err
	}()
	select {
	case err := <-ackCh:
		if err != nil {
			relay.Control.Close()
			t.Fatalf("control read after ReadTimeout: %v", err)
		}
	case <-time.After(time.Second):
		relay.Control.Close()
		t.Fatal("control read hung after handshake")
	}
	relay.Control.Close()
	select {
	case err := <-serverResult:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("mock SOCKS5 server did not observe control close")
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
		// The zero-IP client endpoint with port 40000 must advertise the
		// wildcard IPv4 address with that exact big-endian port.
		wantRequest := []byte{5, 3, 0, 1, 0, 0, 0, 0, 0x9c, 0x40}
		if !bytes.Equal(req, wantRequest) {
			serverResult <- fmt.Errorf("UDP ASSOCIATE request = %x, want %x", req, wantRequest)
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
