package broker

import (
	"bytes"
	"context"
	"net"
	"strings"
	"testing"
)

func udpProxyDNSNewAssociation(t *testing.T, s *Server) (*udpAssociation, *net.UnixConn) {
	t.Helper()
	a, file, err := s.newUDPAssociation(context.Background(), [4]byte{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		file.Close()
		s.closeUDPAssociations()
		udpTestWaitAssocWG(t, s)
	})
	return a, udpTestAppConn(t, file)
}

func udpProxyDNSCheckNoDirectSocket(t *testing.T, a *udpAssociation) {
	t.Helper()
	a.directMu.Lock()
	direct := a.directUDP
	a.directMu.Unlock()
	if direct != nil {
		t.Fatal("proxied destination created a direct UDP socket")
	}
}

// TestUDPProxyKnownHostnameDomain verifies that a hostname known through the
// broker's synthetic DNS mapping reaches the proxy as a CONNECT target with the
// normalized hostname and original port, with the unchanged payload sent as a
// framed DNS-over-TCP query rather than as a literal IPv4 address.
func TestUDPProxyKnownHostnameDomain(t *testing.T) {
	const hostname = "proxy.example.invalid"
	const port = 53
	payload := []byte{0x00, 0xff, 'k', 'n', 'o', 'w', 'n'}

	p := udpDNSTestStart(t, "socks5", false)
	c := p.config
	c.ProxyDNS = true
	c.LocalNames = nil
	c.LocalNets = nil
	s := New(c, nil)
	// Do not depend on the host's /etc/hosts.
	s.hosts = make(map[string][4]byte)

	lookupCtx, cancel := context.WithCancel(context.Background())
	cancel()
	ip, status, err := s.Lookup(lookupCtx, "PrOxY.ExAmPlE.InVaLiD.")
	if err != nil || status != OK || ip != [4]byte{198, 18, 0, 1} {
		t.Fatalf("Lookup = %v, %d, %v; want 198.18.0.1, OK, nil", ip, status, err)
	}
	host, gotPort, direct, err := s.destination(ip, port)
	if err != nil || host != hostname || gotPort != port || direct {
		t.Fatalf("destination = (%q, %d, %t, %v), want (%q, %d, false, nil)",
			host, gotPort, direct, err, hostname, port)
	}

	a, app := udpProxyDNSNewAssociation(t, s)
	udpTestAppSend(t, app, protocolTestFrame(udpFlagDest, 0, uint16(port), ip, payload))
	if got := udpDNSTestWaitTarget(t, p); got != hostname+":53" {
		t.Fatalf("SOCKS5 CONNECT target = %q, want %s:53", got, hostname)
	}
	if got := udpDNSTestWaitQuery(t, p); !bytes.Equal(got, payload) {
		t.Fatalf("DNS-over-TCP query = %x, want %x", got, payload)
	}
	_, _, replyPort, replyIP, reply := protocolTestDecodeFrame(t, udpTestAppRecv(t, app))
	wantReply := append([]byte("tcp:"), payload...)
	if replyPort != port || replyIP != ip || !bytes.Equal(reply, wantReply) {
		t.Fatalf("reply frame = %v:%d %x, want %v:%d %x", replyIP, replyPort, reply, ip, port, wantReply)
	}
	if got := p.accepted.Load(); got != 1 {
		t.Fatalf("SOCKS5 connections = %d, want 1", got)
	}
	udpProxyDNSCheckNoDirectSocket(t, a)
}

// TestUDPProxyHostsSnapshotStaysIPv4 verifies that a non-localname /etc/hosts
// snapshot result is local resolution: with proxy DNS enabled it follows the
// proxy route but keeps the literal IPv4 CONNECT target instead of a domain
// name requiring remote DNS at the proxy.
func TestUDPProxyHostsSnapshotStaysIPv4(t *testing.T) {
	const hostname = "hosts.example"
	hostIP := [4]byte{192, 0, 2, 10}
	const port = 53
	payload := []byte("hosts-local-ipv4")

	p := udpDNSTestStart(t, "http", false)
	c := p.config
	c.ProxyDNS = true
	c.LocalNames = nil
	c.LocalNets = nil
	s := New(c, nil)
	s.hosts = make(map[string][4]byte)
	s.loadHosts(strings.NewReader("192.0.2.10 HOSTS.example alias.example # fixture\n"))
	s.lookupIP = func(context.Context, string, string) ([]net.IP, error) {
		t.Fatal("non-localname lookup invoked the system resolver")
		return nil, nil
	}

	ip, status, err := s.Lookup(context.Background(), "HoStS.ExAmPlE.")
	if err != nil || status != OK || ip != hostIP {
		t.Fatalf("Lookup = %v, %d, %v; want %v, OK, nil", ip, status, err, hostIP)
	}
	if len(s.local) != 0 {
		t.Fatalf("hosts lookup marked direct addresses: %v", s.local)
	}

	a, app := udpProxyDNSNewAssociation(t, s)
	udpTestAppSend(t, app, protocolTestFrame(udpFlagDest, 0, uint16(port), hostIP, payload))
	if got := udpDNSTestWaitTarget(t, p); got != "192.0.2.10:53" {
		t.Fatalf("HTTP CONNECT target = %q, want 192.0.2.10:53", got)
	}
	if got := udpDNSTestWaitQuery(t, p); !bytes.Equal(got, payload) {
		t.Fatalf("DNS-over-TCP query = %q, want %q", got, payload)
	}
	_, _, replyPort, replyIP, reply := protocolTestDecodeFrame(t, udpTestAppRecv(t, app))
	wantReply := append([]byte("tcp:"), payload...)
	if replyPort != port || replyIP != hostIP || !bytes.Equal(reply, wantReply) {
		t.Fatalf("reply frame = %v:%d %q, want %v:%d %q", replyIP, replyPort, reply, hostIP, port, wantReply)
	}
	if got := p.accepted.Load(); got != 1 {
		t.Fatalf("HTTP connections = %d, want 1", got)
	}
	udpProxyDNSCheckNoDirectSocket(t, a)
}

// TestUDPProxyDNSDisabledLocalResolution verifies the dns.proxy: false
// contract. A non-localname lookup is delegated to the application (Direct,
// zero IPv4) before consulting the hosts snapshot, Reverse stays Direct, and
// the locally resolved address reaches the proxy as an IPv4 CONNECT target,
// not as a domain name. A localname lookup still resolves locally and goes
// direct.
func TestUDPProxyDNSDisabledLocalResolution(t *testing.T) {
	const port = 53

	t.Run("hosts snapshot stays local IPv4", func(t *testing.T) {
		const hostname = "hosts.example"
		hostIP := [4]byte{192, 0, 2, 10}
		payload := []byte("dns-disabled-local-ipv4")

		p := udpDNSTestStart(t, "http", false)
		c := p.config
		c.ProxyDNS = false
		c.LocalNames = nil
		c.LocalNets = nil
		s := New(c, nil)
		s.hosts = make(map[string][4]byte)
		s.loadHosts(strings.NewReader("192.0.2.10 hosts.example alias.example\n"))
		s.lookupIP = func(context.Context, string, string) ([]net.IP, error) {
			t.Fatal("non-localname lookup invoked the system resolver")
			return nil, nil
		}

		ip, status, err := s.Lookup(context.Background(), "HoStS.ExAmPlE.")
		if err != nil || status != Direct || ip != [4]byte{} {
			t.Fatalf("Lookup = %v, %d, %v; want zero IPv4, Direct, nil", ip, status, err)
		}
		if len(s.names) != 0 || len(s.ips) != 0 {
			t.Fatalf("disabled proxy DNS created synthetic mappings: names=%v ips=%v", s.names, s.ips)
		}
		host, gotPort, direct, err := s.destination(hostIP, port)
		if err != nil || host != "192.0.2.10" || gotPort != port || direct {
			t.Fatalf("destination = (%q, %d, %t, %v), want (%q, %d, false, nil)",
				host, gotPort, direct, err, "192.0.2.10", port)
		}

		req := make([]byte, MessageSize)
		req[0], req[1] = Version, Reverse
		copy(req[4:8], hostIP[:])
		reply, fds := protocolTestHandle(t, s, req)
		if status := protocolTestStatus(t, reply); status != Direct || len(fds) != 0 {
			t.Fatalf("Reverse status = %d, fds = %d; want Direct and no fd", status, len(fds))
		}
		for i, b := range reply[8:] {
			if b != 0 {
				t.Fatalf("Reverse Direct reply name byte %d = %#x, want zero", i, b)
			}
		}

		a, app := udpProxyDNSNewAssociation(t, s)
		// The application resolved hosts.example locally and supplies that IPv4.
		udpTestAppSend(t, app, protocolTestFrame(udpFlagDest, 0, uint16(port), hostIP, payload))
		if got := udpDNSTestWaitTarget(t, p); got != "192.0.2.10:53" {
			t.Fatalf("HTTP CONNECT target = %q, want 192.0.2.10:53", got)
		}
		if got := udpDNSTestWaitQuery(t, p); !bytes.Equal(got, payload) {
			t.Fatalf("DNS-over-TCP query = %q, want %q", got, payload)
		}
		_, _, replyPort, replyIP, reply := protocolTestDecodeFrame(t, udpTestAppRecv(t, app))
		wantReply := append([]byte("tcp:"), payload...)
		if replyPort != port || replyIP != hostIP || !bytes.Equal(reply, wantReply) {
			t.Fatalf("reply frame = %v:%d %q, want %v:%d %q for locally resolved %q", replyIP, replyPort, reply, hostIP, port, wantReply, hostname)
		}
		if got := p.accepted.Load(); got != 1 {
			t.Fatalf("HTTP connections = %d, want 1", got)
		}
		udpProxyDNSCheckNoDirectSocket(t, a)
	})

	t.Run("localname resolves direct", func(t *testing.T) {
		const hostname = "local.example"
		resolvedIP := net.IPv4(127, 0, 0, 2)
		target := udpTestListenUDP(t, resolvedIP)
		targetPort := target.LocalAddr().(*net.UDPAddr).Port
		payload := []byte("localname-direct")

		p := udpDNSTestStart(t, "http", false)
		c := p.config
		c.ProxyDNS = false
		c.LocalNames = []string{hostname}
		c.LocalNets = nil
		s := New(c, nil)
		s.hosts = make(map[string][4]byte)
		s.lookupIP = func(_ context.Context, network, name string) ([]net.IP, error) {
			if network != "ip4" || name != hostname {
				t.Fatalf("resolver arguments = %q, %q; want ip4, %q", network, name, hostname)
			}
			return []net.IP{resolvedIP}, nil
		}

		ip, status, err := s.Lookup(context.Background(), hostname)
		if err != nil || status != OK || ip != [4]byte{127, 0, 0, 2} {
			t.Fatalf("Lookup = %v, %d, %v; want 127.0.0.2, OK, nil", ip, status, err)
		}

		a, app := udpProxyDNSNewAssociation(t, s)
		udpTestAppSend(t, app, protocolTestFrame(udpFlagDest, 0, uint16(targetPort), ip, payload))
		protocolTestRecvUDP(t, target, payload)
		if got := p.accepted.Load(); got != 0 {
			t.Fatalf("proxy connections = %d, want 0 for direct localname", got)
		}
		a.directMu.Lock()
		direct := a.directUDP
		a.directMu.Unlock()
		if direct == nil {
			t.Fatal("localname destination did not create the direct UDP socket")
		}
	})
}
