// Package proxycheck verifies proxies independently using an HTTP download.
package proxycheck

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"pxy/internal/chain"
	"pxy/internal/config"
)

// DefaultURL serves a 1 MiB download for proxy checks.
const DefaultURL = "https://lil1-rbx.speedtest.network.ovh.net/files/1Mb.dat"

const downloadSize = 1 << 20

// Check tests each configured proxy in order, independently of the chain mode,
// local routing rules and proxy environment variables. It reads 1 MiB
// of an uncompressed HTTP 200 response without following redirects. The report
// callback, if non-nil, runs once after each completed check. Failed indexes are
// returned in configuration order; cancellation returns the context error instead.
func Check(ctx context.Context, cfg config.Config, targetURL string, report func(index int, proxy config.Proxy, err error)) ([]int, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if cfg.ConnectTimeout <= 0 || cfg.ReadTimeout <= 0 || cfg.ConnectTimeout > time.Hour || cfg.ReadTimeout > time.Hour {
		return nil, errors.New("invalid proxy check timeouts")
	}
	parsed, err := url.Parse(targetURL)
	if err != nil || parsed == nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" || parsed.Opaque != "" || parsed.User != nil {
		return nil, errors.New("proxy check URL must be a valid HTTP or HTTPS URL without user information")
	}
	if port := parsed.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return nil, errors.New("proxy check URL has an invalid port")
		}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, errors.New("proxy check URL must be a valid HTTP or HTTPS URL")
	}
	request.Header.Set("Accept-Encoding", "identity")

	var failed []int
	for i, proxy := range cfg.Proxies {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		single := cfg
		single.Mode = "strict"
		single.ChainLen = 1
		single.Proxies = cfg.Proxies[i : i+1]
		err := checkOne(ctx, single, request)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			failed = append(failed, i)
		}
		if report != nil {
			report(i, proxy, err)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return failed, nil
}

func checkOne(parent context.Context, cfg config.Config, request *http.Request) error {
	// The chain can spend one connect timeout and one read timeout on its
	// handshake; the HTTP exchange gets one further read timeout.
	ctx, cancel := context.WithTimeout(parent, cfg.ConnectTimeout+2*cfg.ReadTimeout)
	defer cancel()
	transport := &http.Transport{
		Proxy:               nil,
		DisableKeepAlives:   true,
		DisableCompression:  true,
		TLSHandshakeTimeout: cfg.ReadTimeout,
		DialContext: func(_ context.Context, network, address string) (net.Conn, error) {
			host, portText, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			port, err := strconv.Atoi(portText)
			if err != nil {
				return nil, err
			}
			conn, err := chain.Dial(ctx, cfg, host, port)
			if err != nil {
				return nil, err
			}
			if err := conn.SetDeadline(time.Now().Add(cfg.ReadTimeout)); err != nil {
				conn.Close()
				return nil, err
			}
			return conn, nil
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := client.Do(request.Clone(ctx))
	if err != nil {
		return requestError(ctx, err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected HTTP status %d", response.StatusCode)
	}
	for _, value := range response.Header.Values("Content-Encoding") {
		for encoding := range strings.SplitSeq(value, ",") {
			if encoding = strings.TrimSpace(encoding); encoding != "" && !strings.EqualFold(encoding, "identity") {
				return errors.New("response uses content encoding")
			}
		}
	}
	read, err := io.CopyN(io.Discard, response.Body, downloadSize)
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return fmt.Errorf("response ended after %d of %d bytes", read, downloadSize)
		}
		return requestError(ctx, err)
	}
	return nil
}

// Do not expose request URLs, proxy credentials or server-supplied text in errors.
func requestError(ctx context.Context, err error) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return errors.New("proxy request timed out")
	}
	// A url.Error can report Timeout() == false even when a wrapped inner
	// error timed out. Inspect each layer instead of stopping at the first
	// error implementing net.Error.
	for current := err; current != nil; current = errors.Unwrap(current) {
		if netErr, ok := current.(net.Error); ok && netErr.Timeout() {
			return errors.New("proxy request timed out")
		}
	}
	return errors.New("proxy request failed")
}
