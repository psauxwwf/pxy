package broker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"pxy/internal/config"
)

// udpDNSTestProxy is a tiny CONNECT proxy (HTTP or SOCKS5) that tunnels one
// DNS-over-TCP message per accepted connection and answers it with a
// recognizable transformed payload. It records every requested target and
// every length-framed DNS query it received.
type udpDNSTestProxy struct {
	config    config.Config
	listener  net.Listener
	targets   chan string
	queries   chan []byte
	accepted  atomic.Int32
	failFirst bool
	closeOnce sync.Once
	mu        sync.Mutex
	conns     map[net.Conn]struct{}
	wg        sync.WaitGroup

	// hold, when non-nil, blocks each handler after it has received the DNS
	// query until released. Tests use it to time out or tear down an in-flight
	// exchange deterministically without sleeping for a fixed delay.
	hold     chan struct{}
	holdOnce sync.Once

	// responseLen, when non-zero, makes the handler reply with that many bytes
	// instead of echoing the prefixed query.
	responseLen int
}

type udpDNSTestOptions struct {
	failFirst   bool
	hold        bool
	responseLen int
}

func udpDNSTestStart(t *testing.T, kind string, failFirst bool) *udpDNSTestProxy {
	t.Helper()
	return udpDNSTestStartWith(t, kind, udpDNSTestOptions{failFirst: failFirst})
}

func udpDNSTestStartHold(t *testing.T, kind string) *udpDNSTestProxy {
	t.Helper()
	return udpDNSTestStartWith(t, kind, udpDNSTestOptions{hold: true})
}

func udpDNSTestStartWith(t *testing.T, kind string, opts udpDNSTestOptions) *udpDNSTestProxy {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c := config.Defaults()
	c.Proxies = []config.Proxy{{Type: kind, Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port}}
	c.ConnectTimeout, c.ReadTimeout = time.Second, time.Second
	c.LocalNets, c.LocalNames = nil, nil
	p := &udpDNSTestProxy{
		config:      c,
		listener:    ln,
		targets:     make(chan string, 16),
		queries:     make(chan []byte, 16),
		failFirst:   opts.failFirst,
		conns:       make(map[net.Conn]struct{}),
		responseLen: opts.responseLen,
	}
	if opts.hold {
		p.hold = make(chan struct{})
	}
	go p.serve()
	t.Cleanup(p.close)
	return p
}

func (p *udpDNSTestProxy) releaseHold() {
	if p.hold != nil {
		p.holdOnce.Do(func() { close(p.hold) })
	}
}

func (p *udpDNSTestProxy) close() {
	p.closeOnce.Do(func() {
		p.releaseHold()
		p.listener.Close()
		p.mu.Lock()
		for c := range p.conns {
			c.Close()
		}
		p.mu.Unlock()
		p.wg.Wait()
	})
}

func (p *udpDNSTestProxy) serve() {
	for {
		conn, err := p.listener.Accept()
		if err != nil {
			return
		}
		p.mu.Lock()
		p.conns[conn] = struct{}{}
		p.mu.Unlock()
		p.wg.Go(func() {
			defer func() {
				p.mu.Lock()
				delete(p.conns, conn)
				p.mu.Unlock()
				conn.Close()
			}()
			p.handle(conn)
		})
	}
}

func (p *udpDNSTestProxy) handle(conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	kind := p.config.Proxies[0].Type
	var target string
	var r io.Reader = conn
	var err error
	switch kind {
	case "http":
		target, r, err = udpDNSTestHTTPHandshake(conn)
	case "socks5":
		target, err = udpDNSTestSOCKS5Handshake(conn)
	default:
		err = fmt.Errorf("unsupported kind %q", kind)
	}
	if err != nil {
		return
	}
	count := p.accepted.Add(1)
	first := p.failFirst && count == 1
	select {
	case p.targets <- target:
	default:
	}
	if first {
		return
	}
	var length [2]byte
	if _, err := io.ReadFull(r, length[:]); err != nil {
		return
	}
	query := make([]byte, binary.BigEndian.Uint16(length[:]))
	if _, err := io.ReadFull(r, query); err != nil {
		return
	}
	select {
	case p.queries <- append([]byte(nil), query...):
	default:
	}
	if p.hold != nil {
		<-p.hold
	}
	response := append([]byte("tcp:"), query...)
	if p.responseLen > 0 {
		response = bytes.Repeat([]byte("x"), p.responseLen)
	}
	binary.BigEndian.PutUint16(length[:], uint16(len(response)))
	if err := writeFull(conn, length[:]); err != nil {
		return
	}
	_ = writeFull(conn, response)
}

func udpDNSTestHTTPHandshake(c net.Conn) (string, io.Reader, error) {
	r := bufio.NewReader(c)
	line, err := r.ReadString('\n')
	if err != nil {
		return "", r, err
	}
	parts := strings.Fields(line)
	if len(parts) != 3 || parts[0] != "CONNECT" {
		return "", r, fmt.Errorf("unexpected HTTP request %q", line)
	}
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return "", r, err
		}
		if line == "\r\n" {
			break
		}
	}
	if _, err := io.WriteString(c, "HTTP/1.0 200 OK\r\n\r\n"); err != nil {
		return "", r, err
	}
	return parts[1], r, nil
}

func udpDNSTestSOCKS5Handshake(c net.Conn) (string, error) {
	var head [2]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		return "", err
	}
	if head[0] != 5 {
		return "", fmt.Errorf("unexpected SOCKS5 greeting version %d", head[0])
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return "", err
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return "", err
	}
	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil {
		return "", err
	}
	if req[0] != 5 || req[1] != 1 || req[2] != 0 {
		return "", fmt.Errorf("unexpected SOCKS5 request %x", req)
	}
	var host string
	switch req[3] {
	case 1:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(c, ip); err != nil {
			return "", err
		}
		host = net.IP(ip).String()
	case 3:
		var length [1]byte
		if _, err := io.ReadFull(c, length[:]); err != nil {
			return "", err
		}
		name := make([]byte, int(length[0]))
		if _, err := io.ReadFull(c, name); err != nil {
			return "", err
		}
		host = string(name)
	case 4:
		ip := make([]byte, 16)
		if _, err := io.ReadFull(c, ip); err != nil {
			return "", err
		}
		host = net.IP(ip).String()
	default:
		return "", fmt.Errorf("unsupported SOCKS5 ATYP %d", req[3])
	}
	var portBytes [2]byte
	if _, err := io.ReadFull(c, portBytes[:]); err != nil {
		return "", err
	}
	port := int(binary.BigEndian.Uint16(portBytes[:]))
	if _, err := c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

func udpDNSTestWaitTarget(t *testing.T, p *udpDNSTestProxy) string {
	t.Helper()
	select {
	case target := <-p.targets:
		return target
	case <-time.After(2 * time.Second):
		t.Fatal("CONNECT proxy did not receive a request")
		return ""
	}
}

func udpDNSTestWaitQuery(t *testing.T, p *udpDNSTestProxy) []byte {
	t.Helper()
	select {
	case query := <-p.queries:
		return query
	case <-time.After(2 * time.Second):
		t.Fatal("CONNECT proxy did not receive a DNS-over-TCP query")
		return nil
	}
}

func TestUDPDNSOverTCPDefaultSingleSOCKS5(t *testing.T) {
	p := udpDNSTestStart(t, "socks5", false)
	c := p.config
	a, app, s := udpTestNewAssociationTo(t, c, nil, [4]byte{8, 8, 8, 8}, 53)
	if direct := udpDirectSocket(a); direct != nil {
		t.Fatal("DNS-over-TCP association eagerly created a direct UDP socket")
	}
	appConn := udpTestAppConn(t, app)
	payload := []byte{0x12, 0x34, 0x01, 0x00, 'q', 'u', 'e', 'r', 'y'}
	udpTestAppSend(t, appConn, protocolTestFrame(udpFlagDest, 0, 53, [4]byte{8, 8, 8, 8}, payload))
	if got := udpDNSTestWaitTarget(t, p); got != "8.8.8.8:53" {
		t.Fatalf("SOCKS5 CONNECT target = %q, want 8.8.8.8:53", got)
	}
	if got := udpDNSTestWaitQuery(t, p); !bytes.Equal(got, payload) {
		t.Fatalf("DNS-over-TCP query = %x, want %x", got, payload)
	}
	_, _, port, ip, response := protocolTestDecodeFrame(t, udpTestAppRecv(t, appConn))
	if port != 53 || ip != [4]byte{8, 8, 8, 8} || !bytes.Equal(response, append([]byte("tcp:"), payload...)) {
		t.Fatalf("DNS-over-TCP reply = %v:%d %x, want 8.8.8.8:53 tcp:%x", ip, port, response, payload)
	}
	if n := udpTestAssociationCount(s); n != 1 {
		t.Fatalf("registered associations = %d after DNS-over-TCP reply, want 1", n)
	}
}

func TestUDPDNSOverTCPAutoHTTPChain(t *testing.T) {
	p := udpDNSTestStart(t, "http", false)
	a, app, _ := udpTestNewAssociationTo(t, p.config, nil, [4]byte{1, 1, 1, 1}, 53)
	if direct := udpDirectSocket(a); direct != nil {
		t.Fatal("CONNECT-only DNS-over-TCP association created a direct UDP socket")
	}
	appConn := udpTestAppConn(t, app)
	payload := []byte("dns-query")
	udpTestAppSend(t, appConn, protocolTestFrame(0, 0, 0, [4]byte{}, payload))
	if got := udpDNSTestWaitTarget(t, p); got != "1.1.1.1:53" {
		t.Fatalf("HTTP CONNECT target = %q, want 1.1.1.1:53", got)
	}
	if got := udpDNSTestWaitQuery(t, p); !bytes.Equal(got, payload) {
		t.Fatalf("DNS-over-TCP query = %x, want %x", got, payload)
	}
	_, _, port, ip, response := protocolTestDecodeFrame(t, udpTestAppRecv(t, appConn))
	if port != 53 || ip != [4]byte{1, 1, 1, 1} || !bytes.Equal(response, append([]byte("tcp:"), payload...)) {
		t.Fatalf("HTTP DNS-over-TCP reply = %v:%d %x", ip, port, response)
	}
}

func TestUDPDNSOverTCPOnlyPort53(t *testing.T) {
	p := udpDNSTestStart(t, "http", false)
	logs := &udpDNSTestLog{}
	logger := slog.New(slog.NewTextHandler(logs, nil))
	a, app, s := udpTestNewAssociationTo(t, p.config, logger, [4]byte{1, 1, 1, 1}, 5353)
	appConn := udpTestAppConn(t, app)
	// A non-53 initial default is accepted and its proxied datagram is
	// dropped with a datagram-level log while the association stays alive.
	udpTestAppSend(t, appConn, protocolTestFrame(0, 0, 0, [4]byte{}, []byte("non-dns")))
	out := udpDNSTestWaitLog(t, logs, "proxied UDP is only supported for DNS port 53 (got 5353)")
	for _, want := range []string{"destination=1.1.1.1:5353", "route=proxy"} {
		if !strings.Contains(out, want) {
			t.Fatalf("non-DNS drop log %q missing %q", out, want)
		}
	}
	if n := udpTestAssociationCount(s); n != 1 {
		t.Fatalf("registered associations = %d after non-DNS drop, want 1", n)
	}
	// Port 53 on the same association uses DNS-over-TCP.
	udpTestAppSend(t, appConn, protocolTestFrame(udpFlagDest, 0, 53, [4]byte{1, 1, 1, 1}, []byte("dns")))
	if got := udpDNSTestWaitTarget(t, p); got != "1.1.1.1:53" {
		t.Fatalf("HTTP CONNECT target = %q, want 1.1.1.1:53", got)
	}
	if got := udpDNSTestWaitQuery(t, p); string(got) != "dns" {
		t.Fatalf("DNS-over-TCP query = %q, want dns", got)
	}
	_, _, port, ip, response := protocolTestDecodeFrame(t, udpTestAppRecv(t, appConn))
	if port != 53 || ip != [4]byte{1, 1, 1, 1} || string(response) != "tcp:dns" {
		t.Fatalf("DNS-over-TCP reply = %v:%d %q, want 1.1.1.1:53 tcp:dns", ip, port, response)
	}
	if direct := udpDirectSocket(a); direct != nil {
		t.Fatal("proxied destinations created a direct UDP socket")
	}
}

func TestUDPDNSOverTCPHostnameSyntheticSource(t *testing.T) {
	p := udpDNSTestStart(t, "socks5", false)
	c := p.config
	c.ProxyDNS = true
	c.LocalNets, c.LocalNames = nil, nil
	s := New(c, nil)
	s.hosts = make(map[string][4]byte)
	lookupCtx, cancel := context.WithCancel(context.Background())
	cancel()
	ip, status, err := s.Lookup(lookupCtx, "resolver.example.invalid")
	if err != nil || status != OK || ip != [4]byte{198, 18, 0, 1} {
		t.Fatalf("Lookup = %v, %d, %v; want 198.18.0.1, OK, nil", ip, status, err)
	}
	ctx := context.Background()
	_, file, err := s.newUDPAssociation(ctx, ip, 53)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		file.Close()
		s.closeUDPAssociations()
		udpTestWaitAssocWG(t, s)
	})
	app := udpTestAppConn(t, file)
	payload := []byte("hostname-dns")
	udpTestAppSend(t, app, protocolTestFrame(0, 0, 0, [4]byte{}, payload))
	if got := udpDNSTestWaitTarget(t, p); got != "resolver.example.invalid:53" {
		t.Fatalf("SOCKS5 CONNECT target = %q, want resolver.example.invalid:53", got)
	}
	_ = udpDNSTestWaitQuery(t, p)
	_, _, port, source, response := protocolTestDecodeFrame(t, udpTestAppRecv(t, app))
	if source != ip || port != 53 || !bytes.Equal(response, append([]byte("tcp:"), payload...)) {
		t.Fatalf("hostname DNS-over-TCP reply source = %v:%d payload %x, want %v:53", source, port, response, ip)
	}
}

func TestUDPDNSOverTCPReverseDNAT(t *testing.T) {
	p := udpDNSTestStart(t, "socks5", false)
	c := p.config
	c.DNATs = []config.DNAT{{From: "203.0.113.7", FromPort: 53, To: "1.1.1.1", ToPort: 53}}
	_, app, _ := udpTestNewAssociationTo(t, c, nil, [4]byte{}, 0)
	appConn := udpTestAppConn(t, app)
	payload := []byte("dnat-dns")
	udpTestAppSend(t, appConn, protocolTestFrame(udpFlagDest, 0, 53, [4]byte{203, 0, 113, 7}, payload))
	if got := udpDNSTestWaitTarget(t, p); got != "1.1.1.1:53" {
		t.Fatalf("SOCKS5 CONNECT target = %q, want 1.1.1.1:53", got)
	}
	_ = udpDNSTestWaitQuery(t, p)
	_, _, port, source, _ := protocolTestDecodeFrame(t, udpTestAppRecv(t, appConn))
	if source != [4]byte{203, 0, 113, 7} || port != 53 {
		t.Fatalf("reverse DNAT source = %v:%d, want 203.0.113.7:53", source, port)
	}
}

func TestUDPDNSOverTCPFailureKeepsAssociationAlive(t *testing.T) {
	p := udpDNSTestStart(t, "http", true)
	c := p.config
	c.ReadTimeout = 300 * time.Millisecond
	_, app, s := udpTestNewAssociationTo(t, c, nil, [4]byte{}, 0)
	appConn := udpTestAppConn(t, app)
	// The first CONNECT succeeds but closes before sending a response.
	udpTestAppSend(t, appConn, protocolTestFrame(udpFlagDest, 0, 53, [4]byte{1, 1, 1, 1}, []byte("first")))
	if got := udpDNSTestWaitTarget(t, p); got != "1.1.1.1:53" {
		t.Fatalf("first CONNECT target = %q", got)
	}
	// A second query uses a fresh CONNECT and is answered while the first
	// failure remains a datagram-level loss.
	udpTestAppSend(t, appConn, protocolTestFrame(udpFlagDest, 0, 53, [4]byte{1, 1, 1, 1}, []byte("second")))
	if got := udpDNSTestWaitTarget(t, p); got != "1.1.1.1:53" {
		t.Fatalf("second CONNECT target = %q", got)
	}
	if got := udpDNSTestWaitQuery(t, p); string(got) != "second" {
		t.Fatalf("second DNS-over-TCP query = %q, want second", got)
	}
	_, _, port, ip, payload := protocolTestDecodeFrame(t, udpTestAppRecv(t, appConn))
	if port != 53 || ip != [4]byte{1, 1, 1, 1} || string(payload) != "tcp:second" {
		t.Fatalf("reply after failed query = %v:%d %q", ip, port, payload)
	}
	if n := udpTestAssociationCount(s); n != 1 {
		t.Fatalf("registered associations = %d, want 1", n)
	}
}

type udpDNSTestLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *udpDNSTestLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *udpDNSTestLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func udpDNSTestWaitLog(t *testing.T, l *udpDNSTestLog, want string) string {
	t.Helper()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for {
		if got := l.String(); strings.Contains(got, want) {
			return got
		}
		select {
		case <-timer.C:
			t.Fatalf("log %q did not contain %q", l.String(), want)
		case <-time.After(5 * time.Millisecond):
		}
	}
}

type udpDNSTestZeroWriter struct{}

func (udpDNSTestZeroWriter) Write([]byte) (int, error) { return 0, nil }

type udpDNSTestOneByteWriter struct{ w io.Writer }

func (w udpDNSTestOneByteWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return w.w.Write(p[:1])
}

func TestDNSOverTCPFraming(t *testing.T) {
	for _, payload := range [][]byte{
		nil,
		{},
		{0x12, 0x34, 0x01, 0x00},
		bytes.Repeat([]byte{0xab}, 0xffff),
	} {
		var framed bytes.Buffer
		if err := writeDNSOverTCP(udpDNSTestOneByteWriter{&framed}, payload); err != nil {
			t.Fatalf("writeDNSOverTCP(%d bytes): %v", len(payload), err)
		}
		raw := framed.Bytes()
		if len(raw) != len(payload)+2 {
			t.Fatalf("framed length = %d, want %d+2", len(raw), len(payload))
		}
		if got := int(binary.BigEndian.Uint16(raw[:2])); got != len(payload) {
			t.Fatalf("prefix length = %d, want %d", got, len(payload))
		}
		if !bytes.Equal(raw[2:], payload) {
			t.Fatal("framed payload changed")
		}
		got, err := readDNSOverTCP(iotest.OneByteReader(bytes.NewReader(raw)))
		if err != nil {
			t.Fatalf("readDNSOverTCP(%d bytes): %v", len(payload), err)
		}
		if len(got) != len(payload) || !bytes.Equal(got, payload) {
			t.Fatalf("decoded payload = %x (len %d), want len %d", got, len(got), len(payload))
		}
	}
	if err := writeDNSOverTCP(udpDNSTestZeroWriter{}, []byte("x")); err != io.ErrShortWrite {
		t.Fatalf("writeDNSOverTCP zero-progress writer = %v, want io.ErrShortWrite", err)
	}
	if err := writeDNSOverTCP(io.Discard, make([]byte, 0x10000)); err == nil ||
		!strings.Contains(err.Error(), "exceeds TCP framing limit") {
		t.Fatalf("writeDNSOverTCP 65536 bytes = %v, want framing-limit error", err)
	}
	for _, truncated := range [][]byte{
		{},
		{0},
		{0, 3},
		{0, 3, 1},
		{0, 3, 1, 2},
	} {
		if _, err := readDNSOverTCP(bytes.NewReader(truncated)); err == nil {
			t.Fatalf("readDNSOverTCP(%x) succeeded, want truncated read error", truncated)
		}
	}
}

func TestUDPDNSOverTCPPolicy(t *testing.T) {
	socks5 := config.Proxy{Type: "socks5", Host: "127.0.0.1", Port: 1080}
	http := config.Proxy{Type: "http", Host: "127.0.0.1", Port: 8080}
	socks4 := config.Proxy{Type: "socks4", Host: "127.0.0.1", Port: 9050}
	raw := config.Proxy{Type: "raw", Host: "127.0.0.1", Port: 9000}
	for _, tc := range []struct {
		name    string
		proxies []config.Proxy
		port    int
		want    bool
	}{
		{"single socks5 port 53", []config.Proxy{socks5}, 53, true},
		{"single socks5 non-53", []config.Proxy{socks5}, 5353, false},
		{"single http port 53", []config.Proxy{http}, 53, true},
		{"single socks4 port 53", []config.Proxy{socks4}, 53, true},
		{"single raw port 53", []config.Proxy{raw}, 53, true},
		{"multi-hop s5+http port 53", []config.Proxy{socks5, http}, 53, true},
		{"multi-hop non-53", []config.Proxy{socks5, http}, 5353, false},
		{"no proxies port 53", nil, 53, true},
		{"no proxies non-53", nil, 5353, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := config.Defaults()
			c.Proxies = tc.proxies
			if got := New(c, nil).dnsOverTCP(tc.port); got != tc.want {
				t.Fatalf("dnsOverTCP(%d) = %t, want %t", tc.port, got, tc.want)
			}
		})
	}
}

func TestUDPDNSOverTCPTimeoutKeepsAssociationAlive(t *testing.T) {
	p := udpDNSTestStartHold(t, "http")
	c := p.config
	c.ReadTimeout = 200 * time.Millisecond
	logs := &udpDNSTestLog{}
	logger := slog.New(slog.NewTextHandler(logs, nil))
	_, app, s := udpTestNewAssociationTo(t, c, logger, [4]byte{}, 0)
	appConn := udpTestAppConn(t, app)
	udpTestAppSend(t, appConn, protocolTestFrame(udpFlagDest, 0, 53, [4]byte{1, 1, 1, 1}, []byte("first")))
	if got := udpDNSTestWaitTarget(t, p); got != "1.1.1.1:53" {
		t.Fatalf("first CONNECT target = %q", got)
	}
	if got := udpDNSTestWaitQuery(t, p); string(got) != "first" {
		t.Fatalf("first DNS-over-TCP query = %q", got)
	}
	udpDNSTestWaitLog(t, logs, "datagram failed")
	if err := appConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, udpHeaderSize+udpMaxDatagram)
	if n, err := appConn.Read(buf); err == nil {
		t.Fatalf("timed-out DNS-over-TCP query delivered %d-byte frame", n)
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("application read after timeout = %v, want timeout", err)
	}
	p.releaseHold()
	udpTestAppSend(t, appConn, protocolTestFrame(udpFlagDest, 0, 53, [4]byte{1, 1, 1, 1}, []byte("second")))
	if got := udpDNSTestWaitTarget(t, p); got != "1.1.1.1:53" {
		t.Fatalf("second CONNECT target = %q", got)
	}
	if got := udpDNSTestWaitQuery(t, p); string(got) != "second" {
		t.Fatalf("second DNS-over-TCP query = %q", got)
	}
	_, _, port, ip, payload := protocolTestDecodeFrame(t, udpTestAppRecv(t, appConn))
	if port != 53 || ip != [4]byte{1, 1, 1, 1} || string(payload) != "tcp:second" {
		t.Fatalf("reply after timeout = %v:%d %q", ip, port, payload)
	}
	if n := udpTestAssociationCount(s); n != 1 {
		t.Fatalf("registered associations = %d, want 1", n)
	}
}

func TestUDPDNSOverTCPTeardownCancelsInFlight(t *testing.T) {
	p := udpDNSTestStartHold(t, "socks5")
	c := p.config
	c.ConnectTimeout, c.ReadTimeout = 5*time.Second, 5*time.Second
	_, app, s := udpTestNewAssociationTo(t, c, nil, [4]byte{}, 0)
	appConn := udpTestAppConn(t, app)
	udpTestAppSend(t, appConn, protocolTestFrame(udpFlagDest, 0, 53, [4]byte{1, 1, 1, 1}, []byte("query")))
	if got := udpDNSTestWaitTarget(t, p); got != "1.1.1.1:53" {
		t.Fatalf("SOCKS5 CONNECT target = %q", got)
	}
	if got := udpDNSTestWaitQuery(t, p); string(got) != "query" {
		t.Fatalf("DNS-over-TCP query = %q", got)
	}
	// The proxy holds the response; teardown must cancel the in-flight read
	// promptly instead of waiting for the 5s read timeout.
	start := time.Now()
	s.closeUDPAssociations()
	udpTestWaitAssocWG(t, s)
	if elapsed := time.Since(start); elapsed >= 2*time.Second {
		t.Fatalf("in-flight DNS-over-TCP exchange survived teardown for %v", elapsed)
	}
	if n := udpTestAssociationCount(s); n != 0 {
		t.Fatalf("registered associations = %d after teardown, want 0", n)
	}
}

func TestUDPDNSOverTCPFailureLogsProxyDrop(t *testing.T) {
	p := udpDNSTestStart(t, "http", true)
	c := p.config
	c.ReadTimeout = 200 * time.Millisecond
	logs := &udpDNSTestLog{}
	logger := slog.New(slog.NewTextHandler(logs, nil))
	_, app, s := udpTestNewAssociationTo(t, c, logger, [4]byte{}, 0)
	appConn := udpTestAppConn(t, app)
	udpTestAppSend(t, appConn, protocolTestFrame(udpFlagDest, 0, 53, [4]byte{1, 1, 1, 1}, []byte("secret-dns-query")))
	if got := udpDNSTestWaitTarget(t, p); got != "1.1.1.1:53" {
		t.Fatalf("HTTP CONNECT target = %q", got)
	}
	out := udpDNSTestWaitLog(t, logs, "[pxy] datagram failed")
	for _, want := range []string{
		"destination=1.1.1.1:53",
		"route=proxy",
		"proxy=127.0.0.1:" + strconv.Itoa(p.config.Proxies[0].Port),
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("DNS-over-TCP drop log %q missing %q", out, want)
		}
	}
	if strings.Contains(out, "secret-dns-query") {
		t.Fatalf("DNS-over-TCP drop log leaked payload: %q", out)
	}
	if err := appConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, udpHeaderSize+udpMaxDatagram)
	if n, err := appConn.Read(buf); err == nil {
		t.Fatalf("failed DNS-over-TCP query delivered %d-byte frame", n)
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("application read after failed query = %v, want timeout", err)
	}
	if n := udpTestAssociationCount(s); n != 1 {
		t.Fatalf("registered associations = %d, want 1", n)
	}
}

func TestUDPDNSOverTCPOversizeResponseDropped(t *testing.T) {
	p := udpDNSTestStartWith(t, "http", udpDNSTestOptions{responseLen: udpMaxPayload + 1})
	c := p.config
	logs := &udpDNSTestLog{}
	logger := slog.New(slog.NewTextHandler(logs, nil))
	_, app, s := udpTestNewAssociationTo(t, c, logger, [4]byte{}, 0)
	appConn := udpTestAppConn(t, app)
	udpTestAppSend(t, appConn, protocolTestFrame(udpFlagDest, 0, 53, [4]byte{1, 1, 1, 1}, []byte("query")))
	if got := udpDNSTestWaitTarget(t, p); got != "1.1.1.1:53" {
		t.Fatalf("HTTP CONNECT target = %q", got)
	}
	_ = udpDNSTestWaitQuery(t, p)
	out := udpDNSTestWaitLog(t, logs, "exceeds UDP payload limit")
	if !strings.Contains(out, "destination=1.1.1.1:53") {
		t.Fatalf("oversize response log %q missing destination", out)
	}
	if err := appConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, udpHeaderSize+udpMaxDatagram)
	if n, err := appConn.Read(buf); err == nil {
		t.Fatalf("oversize DNS-over-TCP response delivered %d-byte frame", n)
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("application read after oversize response = %v, want timeout", err)
	}
	if n := udpTestAssociationCount(s); n != 1 {
		t.Fatalf("registered associations = %d, want 1", n)
	}
}
