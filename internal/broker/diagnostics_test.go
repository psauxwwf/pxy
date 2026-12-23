package broker

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"pxy/internal/config"
)

func TestRequestDiagnostics(t *testing.T) {
	req := make([]byte, MessageSize)
	req[0] = 2
	req[1] = Resolve
	for _, quiet := range []bool{false, true} {
		name := "normal"
		if quiet {
			name = "quiet"
		}
		t.Run(name, func(t *testing.T) {
			c := config.Defaults()
			c.Quiet = quiet
			var buf bytes.Buffer
			s := New(c, slog.New(slog.NewTextHandler(&buf, nil)))
			t.Cleanup(protocolTestStopServer(s))
			protocolTestHandle(t, s, req)

			out := buf.String()
			if quiet {
				if out != "" {
					t.Fatalf("quiet mode logged %q", out)
				}
				return
			}
			for _, want := range []string{"[pxy] request failed", "unsupported protocol version 2"} {
				if !strings.Contains(out, want) {
					t.Fatalf("request log %q missing %q", out, want)
				}
			}
		})
	}
}

func TestDatagramDiagnostics(t *testing.T) {
	const (
		user    = "diag-user"
		pass    = "super-secret-password"
		target  = "192.0.2.55"
		port    = 5353
		payload = "payload-secret-bytes"
	)
	for _, quiet := range []bool{false, true} {
		name := "normal"
		if quiet {
			name = "quiet"
		}
		t.Run(name, func(t *testing.T) {
			proxy, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { proxy.Close() })
			proxyPort := proxy.Addr().(*net.TCPAddr).Port
			served := make(chan struct{})
			go func() {
				defer close(served)
				conn, err := proxy.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				// Read the method greeting, select username/password, then read
				// the RFC 1929 request and reject authentication.
				var header [2]byte
				if _, err := io.ReadFull(conn, header[:]); err != nil {
					return
				}
				methods := make([]byte, int(header[1]))
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				if _, err := conn.Write([]byte{5, 2}); err != nil {
					return
				}
				if _, err := io.ReadFull(conn, header[:]); err != nil {
					return
				}
				userPass := make([]byte, int(header[1]))
				if _, err := io.ReadFull(conn, userPass); err != nil {
					return
				}
				if _, err := io.ReadFull(conn, header[:1]); err != nil {
					return
				}
				password := make([]byte, int(header[0]))
				if _, err := io.ReadFull(conn, password); err != nil {
					return
				}
				_, _ = conn.Write([]byte{1, 1})
			}()

			c := config.Defaults()
			c.Quiet = quiet
			c.ConnectTimeout = time.Second
			c.ReadTimeout = time.Second
			c.Proxies = []config.Proxy{{Type: "socks5", Host: "127.0.0.1", Port: proxyPort, User: user, Password: pass}}
			var buf bytes.Buffer
			s := New(c, slog.New(slog.NewTextHandler(&buf, nil)))
			t.Cleanup(protocolTestStopServer(s))

			ctx := context.Background()
			_, app, err := s.newUDPAssociation(ctx, [4]byte{}, 0, ctx)
			if err != nil {
				t.Fatal(err)
			}
			protocolTestWriteFrame(t, app, protocolTestFrame(udpFlagDest, 0, port, [4]byte{192, 0, 2, 55}, []byte(payload)))
			if err := app.Close(); err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				s.assocWG.Wait()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("association did not finish")
			}
			select {
			case <-served:
			case <-time.After(time.Second):
				t.Fatal("fake proxy did not finish")
			}

			out := buf.String()
			if quiet {
				if out != "" {
					t.Fatalf("quiet mode logged %q", out)
				}
				return
			}
			for _, want := range []string{
				"[pxy] datagram failed",
				"destination=" + net.JoinHostPort(target, strconv.Itoa(port)),
				"route=proxy",
				"proxy=" + net.JoinHostPort("127.0.0.1", strconv.Itoa(proxyPort)),
				"SOCKS5 authentication failed",
			} {
				if !strings.Contains(out, want) {
					t.Fatalf("datagram log %q missing %q", out, want)
				}
			}
			for _, secret := range []string{user, pass, payload} {
				if strings.Contains(out, secret) {
					t.Fatalf("datagram log disclosed %q: %q", secret, out)
				}
			}
		})
	}
}
