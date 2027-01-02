//go:build linux

package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func TestCheckEndToEnd(t *testing.T) {
	t.Setenv("PXY_SOCKS5_PORT", "")
	if err := os.Unsetenv("PXY_SOCKS5_PORT"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PXY_QUIET_MODE", "0")
	t.Setenv("PXY_CONF_FILE", "")

	var mu sync.Mutex
	var events []string
	record := func(name string, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, name)
		if r.Method != http.MethodConnect || r.Host != "example.invalid:80" {
			t.Errorf("%s request: method = %s, host = %s", name, r.Method, r.Host)
		}
	}

	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record("good", r)
		conn, buffered, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		defer conn.Close()
		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			t.Errorf("CONNECT response: %v", err)
			return
		}
		request, err := http.ReadRequest(buffered.Reader)
		if err != nil {
			t.Errorf("tunneled request: %v", err)
			return
		}
		defer request.Body.Close()
		if request.Method != http.MethodGet || request.URL.Path != "/data" || request.Host != "example.invalid" {
			t.Errorf("unexpected tunneled request: %s %s host %s", request.Method, request.URL, request.Host)
		}
		if _, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\n\r\n"); err != nil {
			t.Errorf("download response: %v", err)
			return
		}
		if _, err := io.CopyN(conn, strings.NewReader(strings.Repeat("x", 1<<20)), 1<<20); err != nil {
			t.Errorf("download body: %v", err)
		}
	}))
	defer good.Close()
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record("bad", r)
		http.Error(w, "server-private-message", http.StatusBadGateway)
	}))
	defer bad.Close()

	goodURL := strings.TrimPrefix(good.URL, "http://")
	badURL := strings.TrimPrefix(bad.URL, "http://")
	goodEntry := fmt.Sprintf("  - http://good-user:good-password@%s # working\n", goodURL)
	badEntry := fmt.Sprintf("  - http://bad-user:bad-password@%s # failing\n", badURL)
	original := "# private-comment-marker\nchain:\n  mode: strict\n  length: 1\nproxies:\n" + goodEntry + badEntry + goodEntry + "# trailing-comment-marker\n"
	want := "# private-comment-marker\nchain:\n  mode: strict\n  length: 1\nproxies:\n" + goodEntry + "  # " + strings.TrimPrefix(badEntry, "  ") + goodEntry + "# trailing-comment-marker\n"
	path := filepath.Join(t.TempDir(), "proxies.yaml")
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	cmd := rootCmd()
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs([]string{"check", "--file", path, "--url", "http://example.invalid/data"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("check failed: %v", err)
	}
	mu.Lock()
	gotEvents := append([]string(nil), events...)
	mu.Unlock()
	if !reflect.DeepEqual(gotEvents, []string{"good", "bad", "good"}) {
		t.Errorf("CONNECT order = %v, want [good bad good]", gotEvents)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != want {
		t.Errorf("updated YAML differs from expected: got %q, want %q", data, want)
	}
	wantProgress := fmt.Sprintf("[pxy] proxy 1 %s: ok\n[pxy] proxy 2 %s: failed\n[pxy] proxy 3 %s: ok\n", goodURL, badURL, goodURL)
	if stderr.String() != wantProgress {
		t.Errorf("progress = %q, want %q", stderr.String(), wantProgress)
	}
	if !strings.Contains(stdout.String(), "Commented 1 failed proxies") {
		t.Errorf("missing success message: %q", stdout.String())
	}
	output := stdout.String() + stderr.String()
	for _, secret := range []string{"good-user", "good-password", "bad-user", "bad-password", "private-comment-marker", "trailing-comment-marker", "server-private-message"} {
		if strings.Contains(output, secret) {
			t.Errorf("output leaked %q", secret)
		}
	}
}
