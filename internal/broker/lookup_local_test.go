package broker

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"testing"

	"pxy/internal/config"
)

func TestLookupLocalNameMarksEveryIPv4(t *testing.T) {
	for _, proxyDNS := range []bool{false, true} {
		t.Run(map[bool]string{false: "dns direct", true: "dns proxy"}[proxyDNS], func(t *testing.T) {
			c := config.Defaults()
			c.ProxyDNS = proxyDNS
			c.LocalNames = []string{"local.example"}
			c.LocalNets = nil
			c.DNATs = []config.DNAT{{From: "192.0.2.2", To: "192.0.2.99"}}
			s := New(c, nil)
			// The snapshot deliberately disagrees with the resolver, proving
			// that localname takes precedence over the broker's hosts map.
			s.hosts = map[string][4]byte{"local.example": {192, 0, 2, 99}}
			calls := 0
			s.lookupIP = func(_ context.Context, network, name string) ([]net.IP, error) {
				calls++
				if network != "ip4" || name != "local.example" {
					t.Fatalf("resolver arguments = %q, %q", network, name)
				}
				return []net.IP{net.IPv4(192, 0, 2, 1), net.IPv4(192, 0, 2, 2)}, nil
			}
			ip, status, err := s.Lookup(context.Background(), "LoCaL.ExAmPlE.")
			if err != nil || status != OK || ip != [4]byte{192, 0, 2, 1} || calls != 1 {
				t.Fatalf("Lookup = %v, %d, %v; resolver calls %d", ip, status, err, calls)
			}
			for _, addr := range [][4]byte{{192, 0, 2, 1}, {192, 0, 2, 2}} {
				for _, port := range []int{53, 443} {
					host, gotPort, direct, err := s.destination(addr, port)
					if err != nil || host != net.IP(addr[:]).String() || gotPort != port || !direct {
						t.Fatalf("destination(%v, %d) = %q, %d, %t, %v", addr, port, host, gotPort, direct, err)
					}
				}
			}
			if s.local[[4]byte{192, 0, 2, 99}] {
				t.Fatal("hosts snapshot address was marked direct")
			}
		})
	}
}

func TestLookupLocalNameFailureDoesNotMarkAddresses(t *testing.T) {
	for _, tt := range []struct {
		name string
		err  error
	}{
		{"resolver error", errors.New("resolver failed")},
		{"empty result", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := config.Defaults()
			c.ProxyDNS = true
			c.LocalNames = []string{"local.example"}
			s := New(c, nil)
			s.hosts = map[string][4]byte{"local.example": {192, 0, 2, 1}}
			s.lookupIP = func(context.Context, string, string) ([]net.IP, error) {
				return nil, tt.err
			}
			ip, status, err := s.Lookup(context.Background(), "local.example")
			if ip != [4]byte{} || status != Failed || err == nil || len(s.local) != 0 {
				t.Fatalf("Lookup = %v, %d, %v; local = %v", ip, status, err, s.local)
			}
		})
	}
}

func TestLookupHostsSnapshotRouting(t *testing.T) {
	for _, proxyDNS := range []bool{false, true} {
		t.Run(map[bool]string{false: "dns direct", true: "dns proxy"}[proxyDNS], func(t *testing.T) {
			c := config.Defaults()
			c.ProxyDNS = proxyDNS
			c.LocalNames = nil
			c.LocalNets = []config.LocalNet{{IP: net.IPv4(192, 0, 2, 0), Mask: net.IPv4(255, 255, 255, 0), Port: 53}}
			s := New(c, nil)
			s.hosts = make(map[string][4]byte)
			s.loadHosts(strings.NewReader("# controlled hosts fixture\n::1 ipv6.example\n192.0.2.10 HOSTS.example alias.example # ignored\n"))
			s.lookupIP = func(context.Context, string, string) ([]net.IP, error) {
				t.Fatal("non-localname lookup invoked resolver")
				return nil, nil
			}
			ip, status, err := s.Lookup(context.Background(), "HoStS.ExAmPlE.")
			if proxyDNS {
				if err != nil || status != OK || ip != [4]byte{192, 0, 2, 10} {
					t.Fatalf("Lookup = %v, %d, %v", ip, status, err)
				}
			} else if err != nil || status != Direct || ip != [4]byte{} {
				t.Fatalf("Lookup = %v, %d, %v; want Direct", ip, status, err)
			}
			if s.hosts["alias.example"] != [4]byte{192, 0, 2, 10} || len(s.hosts) != 2 {
				t.Fatalf("parsed hosts snapshot = %v", s.hosts)
			}
			if len(s.local) != 0 {
				t.Fatalf("hosts lookup marked direct addresses: %v", s.local)
			}
			for _, tt := range []struct {
				port   int
				direct bool
			}{{53, true}, {443, false}} {
				host, port, direct, err := s.destination([4]byte{192, 0, 2, 10}, tt.port)
				if err != nil || host != "192.0.2.10" || port != tt.port || direct != tt.direct {
					t.Fatalf("destination = %q, %d, %t, %v", host, port, direct, err)
				}
			}
		})
	}
}

func TestLookupLocalNameSyntheticCollision(t *testing.T) {
	c := config.Defaults()
	c.ProxyDNS = true
	c.LocalNames = []string{"local.example"}
	s := New(c, nil)
	s.hosts = map[string][4]byte{}
	s.lookupIP = func(context.Context, string, string) ([]net.IP, error) {
		return []net.IP{net.IPv4(198, 18, 0, 1), net.IPv4(198, 18, 0, 2)}, nil
	}
	mapped, status, err := s.Lookup(context.Background(), "proxy.example")
	if err != nil || status != OK || mapped != [4]byte{198, 18, 0, 1} {
		t.Fatalf("synthetic Lookup = %v, %d, %v", mapped, status, err)
	}
	if _, status, err = s.Lookup(context.Background(), "local.example"); err != nil || status != OK {
		t.Fatalf("local Lookup = %d, %v", status, err)
	}
	host, port, direct, err := s.destination(mapped, 53)
	if err != nil || host != "proxy.example" || port != 53 || direct {
		t.Fatalf("mapped collision destination = %q, %d, %t, %v", host, port, direct, err)
	}
	if _, _, direct, err := s.destination([4]byte{198, 18, 0, 2}, 53); err == nil || direct {
		t.Fatalf("unmapped synthetic collision: direct = %t, error = %v", direct, err)
	}
}

func TestUDPLookupHostsLocalNameSharedIPv4(t *testing.T) {
	p := udpDNSTestStart(t, "http", false)
	sharedTarget := udpTestListenUDP(t, net.IPv4(127, 0, 0, 2))
	firstTarget := udpTestListenUDP(t, net.IPv4(127, 0, 0, 3))
	sharedPort := sharedTarget.LocalAddr().(*net.UDPAddr).Port
	firstPort := firstTarget.LocalAddr().(*net.UDPAddr).Port
	c := p.config
	c.ProxyDNS = true
	c.LocalNames = []string{"local.example"}
	c.LocalNets = nil
	s := New(c, nil)
	s.hosts = make(map[string][4]byte)
	s.loadHosts(strings.NewReader("127.0.0.2 hosts.example alias.example\n127.0.0.4 other.example\n"))
	s.lookupIP = func(_ context.Context, network, name string) ([]net.IP, error) {
		if network != "ip4" || name != "local.example" {
			t.Fatalf("unexpected resolver arguments %q, %q", network, name)
		}
		return []net.IP{net.IPv4(127, 0, 0, 3), net.IPv4(127, 0, 0, 2)}, nil
	}
	ctx := context.Background()
	shared, status, err := s.Lookup(ctx, "hosts.example")
	if err != nil || status != OK || shared != [4]byte{127, 0, 0, 2} {
		t.Fatalf("hosts Lookup = %v, %d, %v", shared, status, err)
	}
	_, file, err := s.newUDPAssociation(ctx, [4]byte{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		file.Close()
		s.closeUDPAssociations()
		udpTestWaitAssocWG(t, s)
	})
	app := udpTestAppConn(t, file)
	send := func(ip [4]byte, port int, payload string) {
		udpTestAppSend(t, app, protocolTestFrame(udpFlagDest, 0, uint16(port), ip, []byte(payload)))
	}
	// Before localname resolution marks 127.0.0.2 local, the host entry routes
	// through the proxy as DNS-over-TCP on port 53.
	send(shared, 53, "before")
	if got := udpDNSTestWaitTarget(t, p); got != "127.0.0.2:53" {
		t.Fatalf("HTTP CONNECT target = %q, want 127.0.0.2:53", got)
	}
	if got := udpDNSTestWaitQuery(t, p); string(got) != "before" {
		t.Fatalf("DNS-over-TCP query = %q, want before", got)
	}
	protocolTestExpectNoUDP(t, sharedTarget)

	first, status, err := s.Lookup(ctx, "local.example")
	if err != nil || status != OK || first != [4]byte{127, 0, 0, 3} {
		t.Fatalf("localname Lookup = %v, %d, %v", first, status, err)
	}
	alias, status, err := s.Lookup(ctx, "alias.example")
	if err != nil || status != OK || alias != shared {
		t.Fatalf("alias hosts Lookup = %v, %d, %v", alias, status, err)
	}
	send(shared, sharedPort, "shared direct")
	send(first, firstPort, "first direct")
	other, status, err := s.Lookup(ctx, "other.example")
	if err != nil || status != OK || other != [4]byte{127, 0, 0, 4} {
		t.Fatalf("other hosts Lookup = %v, %d, %v", other, status, err)
	}
	// 127.0.0.4 was not marked local, so port 53 still uses the proxy.
	send(other, 53, "other proxy")
	if got := udpDNSTestWaitTarget(t, p); got != "127.0.0.4:53" {
		t.Fatalf("HTTP CONNECT target = %q, want 127.0.0.4:53", got)
	}
	if got := udpDNSTestWaitQuery(t, p); string(got) != "other proxy" {
		t.Fatalf("DNS-over-TCP query = %q, want other proxy", got)
	}
	protocolTestRecvUDP(t, sharedTarget, []byte("shared direct"))
	protocolTestRecvUDP(t, firstTarget, []byte("first direct"))
	protocolTestExpectNoUDP(t, sharedTarget)
	protocolTestExpectNoUDP(t, firstTarget)

	req := make([]byte, MessageSize)
	req[0], req[1] = Version, Connect
	binary.BigEndian.PutUint16(req[2:4], uint16(sharedPort))
	copy(req[4:8], shared[:])
	reply, fds := protocolTestHandle(t, s, req)
	if protocolTestStatus(t, reply) != Direct || len(fds) != 0 ||
		[4]byte(reply[4:8]) != shared || int(binary.BigEndian.Uint16(reply[8:10])) != sharedPort {
		t.Fatalf("TCP Connect reply = %v, fds = %d; want direct %v:%d", reply[:10], len(fds), shared, sharedPort)
	}
}
