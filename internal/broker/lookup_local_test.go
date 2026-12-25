package broker

import (
	"context"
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
