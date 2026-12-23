package broker

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

func udpProxyDNSReadRelayRaw(t *testing.T, relay *net.UDPConn) []byte {
	t.Helper()
	if err := relay.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, udpMaxDatagram)
	n, _, err := relay.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("receive SOCKS5 relay datagram: %v", err)
	}
	return append([]byte(nil), buf[:n]...)
}

func udpProxyDNSNewAssociation(t *testing.T, s *Server) (*udpAssociation, *net.UnixConn) {
	t.Helper()
	ctx := context.Background()
	a, file, err := s.newUDPAssociation(ctx, [4]byte{}, 0, ctx)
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
// broker's synthetic DNS mapping reaches the SOCKS5 relay as a domain ATYP with
// the normalized hostname, original port and unchanged payload, not as IPv4.
func TestUDPProxyKnownHostnameDomain(t *testing.T) {
	const hostname = "proxy.example.invalid"
	const port = 5353
	payload := []byte{0x00, 0xff, 'k', 'n', 'o', 'w', 'n'}

	p := udpTestStartRelayProxy(t)
	c := p.config
	c.ProxyDNS = true
	c.RemoteSubnet = 198
	c.LocalNames = nil
	c.LocalNets = nil
	s := New(c, nil)
	// Do not depend on the host's /etc/hosts.
	s.hosts = make(map[string][4]byte)

	lookupCtx, cancel := context.WithCancel(context.Background())
	cancel()
	ip, status, err := s.Lookup(lookupCtx, "PrOxY.ExAmPlE.InVaLiD.")
	if err != nil || status != OK || ip != [4]byte{198, 0, 0, 1} {
		t.Fatalf("Lookup = %v, %d, %v; want 198.0.0.1, OK, nil", ip, status, err)
	}
	host, gotPort, direct, err := s.destination(ip, port)
	if err != nil || host != hostname || gotPort != port || direct {
		t.Fatalf("destination = (%q, %d, %t, %v), want (%q, %d, false, nil)",
			host, gotPort, direct, err, hostname, port)
	}

	a, app := udpProxyDNSNewAssociation(t, s)
	udpTestAppSend(t, app, protocolTestFrame(udpFlagDest, 0, uint16(port), ip, payload))
	udpTestWaitControl(t, p.control)

	want := append([]byte{0, 0, 0, 3, byte(len(hostname))}, hostname...)
	want = binary.BigEndian.AppendUint16(want, uint16(port))
	want = append(want, payload...)
	if got := udpProxyDNSReadRelayRaw(t, p.relay); !bytes.Equal(got, want) {
		t.Fatalf("SOCKS5 UDP bytes = %x, want domain ATYP %x", got, want)
	}
	if got := p.dials.Load(); got != 1 {
		t.Fatalf("SOCKS5 control connections = %d, want 1", got)
	}
	udpProxyDNSCheckNoDirectSocket(t, a)
	protocolTestExpectNoUDP(t, p.relay)
}

// TestUDPProxyHostsSnapshotStaysIPv4 verifies that a non-localname /etc/hosts
// snapshot result is local resolution: with proxy DNS enabled it follows the
// proxy route but is sent as IPv4 ATYP, not as a domain name requiring remote
// DNS at the proxy.
func TestUDPProxyHostsSnapshotStaysIPv4(t *testing.T) {
	const hostname = "hosts.example"
	hostIP := [4]byte{192, 0, 2, 10}
	const port = 5353
	payload := []byte("hosts-local-ipv4")

	p := udpTestStartRelayProxy(t)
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
	udpTestWaitControl(t, p.control)

	want := append([]byte{0, 0, 0, 1}, hostIP[:]...)
	want = binary.BigEndian.AppendUint16(want, uint16(port))
	want = append(want, payload...)
	if got := udpProxyDNSReadRelayRaw(t, p.relay); !bytes.Equal(got, want) {
		t.Fatalf("SOCKS5 UDP bytes = %x, want IPv4 ATYP %x for local hosts entry %q", got, want, hostname)
	}
	if got := p.dials.Load(); got != 1 {
		t.Fatalf("SOCKS5 control connections = %d, want 1", got)
	}
	udpProxyDNSCheckNoDirectSocket(t, a)
	protocolTestExpectNoUDP(t, p.relay)
}

// TestUDPProxyDNSDisabledLocalResolution verifies the dns.proxy: false
// contract. A non-localname lookup is delegated to the application (Direct,
// zero IPv4) before consulting the hosts snapshot, Reverse stays Direct, and
// the locally resolved address is sent to the proxy as IPv4 ATYP, not as a
// domain name. A localname lookup still resolves locally and goes direct.
func TestUDPProxyDNSDisabledLocalResolution(t *testing.T) {
	const port = 5353

	t.Run("hosts snapshot stays local IPv4", func(t *testing.T) {
		const hostname = "hosts.example"
		hostIP := [4]byte{192, 0, 2, 10}
		payload := []byte("dns-disabled-local-ipv4")

		p := udpTestStartRelayProxy(t)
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
		udpTestWaitControl(t, p.control)

		want := append([]byte{0, 0, 0, 1}, hostIP[:]...)
		want = binary.BigEndian.AppendUint16(want, uint16(port))
		want = append(want, payload...)
		if got := udpProxyDNSReadRelayRaw(t, p.relay); !bytes.Equal(got, want) {
			t.Fatalf("SOCKS5 UDP bytes = %x, want IPv4 ATYP %x for locally resolved %q", got, want, hostname)
		}
		if got := p.dials.Load(); got != 1 {
			t.Fatalf("SOCKS5 control connections = %d, want 1", got)
		}
		udpProxyDNSCheckNoDirectSocket(t, a)
		protocolTestExpectNoUDP(t, p.relay)
	})

	t.Run("localname resolves direct", func(t *testing.T) {
		const hostname = "local.example"
		resolvedIP := net.IPv4(127, 0, 0, 2)
		target := udpTestListenUDP(t, resolvedIP)
		targetPort := target.LocalAddr().(*net.UDPAddr).Port
		payload := []byte("localname-direct")

		p := udpTestStartRelayProxy(t)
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
		protocolTestExpectNoUDP(t, p.relay)
		if got := p.dials.Load(); got != 0 {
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
