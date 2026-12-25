package broker

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"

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
			var buf testLogBuffer
			s := New(c, slog.New(slog.NewTextHandler(&buf, nil)))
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

func TestProxyResultPrint(t *testing.T) {
	proxy := config.Proxy{Type: "socks5", Host: "127.0.0.1", Port: 1080, User: "secret-user", Password: "secret-pass"}
	for _, tc := range []struct {
		name  string
		quiet bool
		err   error
		want  string
	}{
		{name: "connected", want: "[pxy] proxy: 127.0.0.1:1080 connected\n"},
		{name: "failed", err: errors.New("connection refused"), want: "[pxy] proxy: 127.0.0.1:1080 failed: connection refused\n"},
		{name: "quiet connected", quiet: true},
		{name: "quiet failed", quiet: true, err: errors.New("connection refused")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := config.Defaults()
			c.Proxies = []config.Proxy{proxy}
			c.Quiet = tc.quiet
			s := New(c, nil)
			var out bytes.Buffer
			s.printOut = &out
			s.printProxyResult(proxy, tc.err)
			if got := out.String(); got != tc.want {
				t.Fatalf("printProxyResult = %q, want %q", got, tc.want)
			}
			for _, secret := range []string{"secret-user", "secret-pass"} {
				if strings.Contains(out.String(), secret) {
					t.Fatalf("printProxyResult disclosed %q: %q", secret, out.String())
				}
			}
		})
	}
}

type testLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *testLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *testLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
