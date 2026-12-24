package broker

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"

	"pxy/internal/config"
)

func testRemoteSubnet(s string) netip.Prefix {
	return netip.MustParsePrefix(s)
}

func TestSharedDNSMap(t *testing.T) {
	c := config.Defaults()
	c.ProxyDNS = true
	s := New(c, nil)
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() {
			ip, status, err := s.Lookup(context.Background(), "FOO.invalid.")
			if err != nil || status != OK || ip != [4]byte{198, 18, 0, 1} {
				t.Errorf("lookup: %v %d %v", ip, status, err)
			}
			host, port, direct, err := s.destination(ip, 443)
			if err != nil || host != "foo.invalid" || port != 443 || direct {
				t.Errorf("destination: %s %d %t %v", host, port, direct, err)
			}
		})
	}
	wg.Wait()
	if _, _, _, err := s.destination([4]byte{198, 19, 255, 254}, 443); err == nil {
		t.Fatal("unknown synthetic IP in the second half of /15 accepted")
	}
	host, port, direct, err := s.destination([4]byte{198, 20, 0, 1}, 443)
	if err != nil || host != "198.20.0.1" || port != 443 || direct {
		t.Fatalf("address outside /15 = (%q, %d, %t, %v), want literal proxy route", host, port, direct, err)
	}
}

func TestLocalAndRewrite(t *testing.T) {
	c := config.Defaults()
	c.ProxyDNS = true
	c.LocalNames = []string{"localhost"}
	c.DNATs = []config.DNAT{{From: "1.1.1.1", To: "127.0.0.1", ToPort: 80}}
	c.LocalNets = []config.LocalNet{{IP: net.IPv4(127, 0, 0, 0).To4(), Mask: net.IP{255, 0, 0, 0}}}
	s := New(c, nil)
	ip, status, err := s.Lookup(context.Background(), "localhost")
	if err != nil || status != OK || ip[0] != 127 {
		t.Fatal(ip, status, err)
	}
	_, _, direct, err := s.destination(ip, 123)
	if err != nil || !direct {
		t.Fatal(direct, err)
	}
	host, port, direct, err := s.destination([4]byte{1, 1, 1, 1}, 443)
	if err != nil || host != "127.0.0.1" || port != 80 || !direct {
		t.Fatal(host, port, direct, err)
	}
}

func TestDNSDisabled(t *testing.T) {
	s := New(config.Defaults(), nil)
	_, status, err := s.Lookup(context.Background(), "foo.invalid")
	if status != Direct || err != nil {
		t.Fatal(status, err)
	}
}
