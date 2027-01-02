package proxycheck

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"pxy/internal/config"
)

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func proxyConfig(t *testing.T, server *httptest.Server) config.Proxy {
	t.Helper()
	host, portText, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	return config.Proxy{Type: "http", Host: host, Port: port}
}

// forwardProxy resolves every requested hostname at the proxy, directing it to
// the local destination. No connection to the target hostname is made locally.
func forwardProxy(t *testing.T, destination string, onConnect func(string)) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
			return
		}
		if onConnect != nil {
			onConnect(r.Host)
		}
		upstream, err := net.Dial("tcp", destination)
		if err != nil {
			http.Error(w, "destination unavailable", http.StatusBadGateway)
			return
		}
		client, buffered, err := w.(http.Hijacker).Hijack()
		if err != nil {
			upstream.Close()
			return
		}
		defer client.Close()
		defer upstream.Close()
		if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		done := make(chan struct{})
		go func() {
			_, _ = io.Copy(upstream, buffered)
			upstream.Close()
			close(done)
		}()
		_, _ = io.Copy(client, upstream)
		client.Close()
		<-done
	}))
	t.Cleanup(server.Close)
	return server
}

func targetURL(t *testing.T, server *httptest.Server) string {
	t.Helper()
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return "http://destination.invalid:" + port + "/download?token=target-secret"
}

func checkConfig(proxies ...config.Proxy) config.Config {
	cfg := config.Defaults()
	cfg.ConnectTimeout = 2 * time.Second
	cfg.ReadTimeout = 2 * time.Second
	cfg.Proxies = proxies
	return cfg
}

func TestCheckHTTPResponses(t *testing.T) {
	for _, tc := range []struct {
		name       string
		status     int
		bytes      int64
		encoding   string
		wantFailed bool
	}{
		{name: "complete", status: http.StatusOK, bytes: downloadSize},
		{name: "larger", status: http.StatusOK, bytes: downloadSize + 128},
		{name: "short", status: http.StatusOK, bytes: downloadSize - 1, wantFailed: true},
		{name: "http error", status: http.StatusBadGateway, bytes: downloadSize, wantFailed: true},
		{name: "redirect", status: http.StatusFound, wantFailed: true},
		{name: "compressed", status: http.StatusOK, bytes: downloadSize, encoding: "gzip", wantFailed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var hosts []string
			destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/download" {
					t.Errorf("unexpected redirected path %q", r.URL.Path)
				}
				if got := r.Header.Get("Accept-Encoding"); got != "identity" {
					t.Errorf("Accept-Encoding = %q, want identity", got)
				}
				if tc.encoding != "" {
					w.Header().Set("Content-Encoding", tc.encoding)
				}
				if tc.status == http.StatusFound {
					w.Header().Set("Location", "/redirected")
				}
				w.WriteHeader(tc.status)
				_, _ = io.CopyN(w, zeroReader{}, tc.bytes)
			}))
			defer destination.Close()
			proxy := forwardProxy(t, destination.Listener.Addr().String(), func(host string) {
				mu.Lock()
				hosts = append(hosts, host)
				mu.Unlock()
			})
			cfg := checkConfig(proxyConfig(t, proxy))
			var reports []error
			failed, err := Check(context.Background(), cfg, targetURL(t, destination), func(index int, proxy config.Proxy, err error) {
				if index != 0 || proxy != cfg.Proxies[0] {
					t.Errorf("unexpected report: index %d, proxy %#v", index, proxy)
				}
				reports = append(reports, err)
			})
			if err != nil {
				t.Fatalf("Check: %v", err)
			}
			if len(reports) != 1 || (reports[0] != nil) != tc.wantFailed {
				t.Fatalf("reports = %v, want failure %v", reports, tc.wantFailed)
			}
			if tc.wantFailed && !reflect.DeepEqual(failed, []int{0}) || !tc.wantFailed && len(failed) != 0 {
				t.Fatalf("failed = %v, want failure %v", failed, tc.wantFailed)
			}
			if reports[0] != nil && strings.Contains(reports[0].Error(), "target-secret") {
				t.Fatalf("report exposed URL query: %v", reports[0])
			}
			mu.Lock()
			defer mu.Unlock()
			_, port, _ := net.SplitHostPort(destination.Listener.Addr().String())
			if !reflect.DeepEqual(hosts, []string{net.JoinHostPort("destination.invalid", port)}) {
				t.Fatalf("proxy CONNECT hosts = %v", hosts)
			}
		})
	}
}

func TestCheckProxiesIndependentlyInOrder(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "")
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.CopyN(w, zeroReader{}, downloadSize)
	}))
	defer destination.Close()
	var mu sync.Mutex
	var events []string
	add := func(event string) {
		mu.Lock()
		events = append(events, event)
		mu.Unlock()
	}
	first := forwardProxy(t, destination.Listener.Addr().String(), func(string) { add("connect 0") })
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		add("connect 1")
		http.Error(w, "no tunnel", http.StatusBadGateway)
	}))
	defer broken.Close()
	third := forwardProxy(t, destination.Listener.Addr().String(), func(string) { add("connect 2") })
	cfg := checkConfig(proxyConfig(t, first), proxyConfig(t, broken), proxyConfig(t, third))
	cfg.Mode, cfg.ChainLen, cfg.ProxyDNS = "random", 3, false
	cfg.Proxies[1].User, cfg.Proxies[1].Password = "proxy-user-secret", "proxy-password-secret"
	failed, err := Check(context.Background(), cfg, targetURL(t, destination), func(index int, proxy config.Proxy, err error) {
		add(fmt.Sprintf("report %d", index))
		if proxy != cfg.Proxies[index] || (err != nil) != (index == 1) {
			t.Errorf("report %d: proxy = %#v, error = %v", index, proxy, err)
		}
		if err != nil && (strings.Contains(err.Error(), "proxy-user-secret") || strings.Contains(err.Error(), "proxy-password-secret") || strings.Contains(err.Error(), "target-secret")) {
			t.Errorf("report exposes a secret: %v", err)
		}
	})
	if err != nil || !reflect.DeepEqual(failed, []int{1}) {
		t.Fatalf("Check = %v, %v; want [1], nil", failed, err)
	}
	mu.Lock()
	defer mu.Unlock()
	want := []string{"connect 0", "report 0", "connect 1", "report 1", "connect 2", "report 2"}
	if !reflect.DeepEqual(events, want) {
		t.Fatalf("events = %v, want %v", events, want)
	}
}

func TestCheckCancellationDoesNotReportFailure(t *testing.T) {
	started := make(chan struct{})
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		close(started)
		<-r.Context().Done()
	}))
	defer destination.Close()
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "no tunnel", http.StatusBadGateway)
	}))
	defer broken.Close()
	proxy := forwardProxy(t, destination.Listener.Addr().String(), nil)
	cfg := checkConfig(proxyConfig(t, broken), proxyConfig(t, proxy))
	target := targetURL(t, destination)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type result struct {
		failed  []int
		err     error
		reports []int
	}
	done := make(chan result, 1)
	go func() {
		var reports []int
		failed, err := Check(ctx, cfg, target, func(index int, _ config.Proxy, _ error) {
			reports = append(reports, index)
		})
		done <- result{failed, err, reports}
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("download did not start")
	}
	cancel()
	select {
	case got := <-done:
		if !errors.Is(got.err, context.Canceled) || got.failed != nil || !reflect.DeepEqual(got.reports, []int{0}) {
			t.Fatalf("canceled Check = %+v", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Check did not return after cancellation")
	}
}

func TestCheckReadTimeout(t *testing.T) {
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer destination.Close()
	proxy := forwardProxy(t, destination.Listener.Addr().String(), nil)
	cfg := checkConfig(proxyConfig(t, proxy))
	cfg.ReadTimeout = 100 * time.Millisecond
	var report error
	failed, err := Check(context.Background(), cfg, targetURL(t, destination), func(_ int, _ config.Proxy, checkErr error) {
		report = checkErr
	})
	if err != nil || !reflect.DeepEqual(failed, []int{0}) || report == nil || !strings.Contains(report.Error(), "timed out") {
		t.Fatalf("timeout Check = %v, %v, report %v", failed, err, report)
	}
}

func TestCheckRejectsInvalidURLWithoutExposingSecrets(t *testing.T) {
	cfg := checkConfig()
	for _, target := range []string{
		"http://user-secret:password-secret@example.test/",
		"ftp://example.test/?token=target-secret",
		"://invalid?token=target-secret",
		"http://example.test:65536/?token=target-secret",
	} {
		failed, err := Check(context.Background(), cfg, target, nil)
		if err == nil || failed != nil {
			t.Errorf("invalid URL accepted: failed = %v, err = %v", failed, err)
			continue
		}
		for _, secret := range []string{"user-secret", "password-secret", "target-secret"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("URL error exposes %q: %v", secret, err)
			}
		}
	}
}

func TestCheckHandshakeCancellationAndTimeout(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cancel bool
	}{
		{name: "cancellation", cancel: true},
		{name: "timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			started := make(chan struct{})
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					return
				}
				defer conn.Close()
				close(started)
				_, _ = io.Copy(io.Discard, conn)
			}))
			defer proxy.Close()
			cfg := checkConfig(proxyConfig(t, proxy))
			if !tc.cancel {
				cfg.ReadTimeout = 100 * time.Millisecond
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			type result struct {
				failed []int
				err    error
				report error
			}
			done := make(chan result, 1)
			go func() {
				var report error
				failed, err := Check(ctx, cfg, "http://destination.invalid/", func(_ int, _ config.Proxy, checkErr error) {
					report = checkErr
				})
				done <- result{failed, err, report}
			}()
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				t.Fatal("proxy handshake did not start")
			}
			if tc.cancel {
				cancel()
			}
			select {
			case got := <-done:
				if tc.cancel {
					if !errors.Is(got.err, context.Canceled) || got.failed != nil || got.report != nil {
						t.Fatalf("canceled handshake = %v, %v, report %v", got.failed, got.err, got.report)
					}
				} else if got.err != nil || !reflect.DeepEqual(got.failed, []int{0}) || got.report == nil || !strings.Contains(got.report.Error(), "timed out") {
					t.Fatalf("handshake timeout = %v, %v, report %v", got.failed, got.err, got.report)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("handshake did not finish")
			}
		})
	}
}

func TestCheckCancellationAfterReportDiscardsFailures(t *testing.T) {
	var mu sync.Mutex
	var requests int
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		requests++
		mu.Unlock()
		http.Error(w, "no tunnel", http.StatusBadGateway)
	}))
	defer broken.Close()
	proxy := proxyConfig(t, broken)
	cfg := checkConfig(proxy, proxy)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var reports []int
	failed, err := Check(ctx, cfg, "http://destination.invalid/", func(index int, _ config.Proxy, _ error) {
		reports = append(reports, index)
		cancel()
	})
	if !errors.Is(err, context.Canceled) || failed != nil || !reflect.DeepEqual(reports, []int{0}) {
		t.Fatalf("canceled Check = %v, %v, reports %v", failed, err, reports)
	}
	mu.Lock()
	defer mu.Unlock()
	if requests != 1 {
		t.Fatalf("proxy requests = %d, want 1", requests)
	}
}
