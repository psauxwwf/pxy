package broker

import (
	"context"
	"net"
	"sync"
	"testing"

	"github.com/haad/proxychains/internal/config"
)

func TestSharedDNSMap(t *testing.T) {
	c := config.Defaults()
	c.ProxyDNS = true
	s := New(c)
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ip, status, err := s.Lookup(context.Background(), "FOO.invalid.")
			if err != nil || status != OK || ip != [4]byte{224, 0, 0, 1} {
				t.Errorf("lookup: %v %d %v", ip, status, err)
			}
			host, port, direct, err := s.destination(ip, 443)
			if err != nil || host != "foo.invalid" || port != 443 || direct {
				t.Errorf("destination: %s %d %t %v", host, port, direct, err)
			}
		}()
	}
	wg.Wait()
	if _, _, _, err := s.destination([4]byte{224, 0, 1, 1}, 443); err == nil {
		t.Fatal("unknown synthetic IP accepted")
	}
}

func TestLocalAndRewrite(t *testing.T) {
	c := config.Defaults()
	c.ProxyDNS = true
	c.LocalNames = []string{"localhost"}
	c.DNATs = []config.DNAT{{From: "1.1.1.1", To: "127.0.0.1", ToPort: 80}}
	c.LocalNets = []config.LocalNet{{IP: net.IPv4(127, 0, 0, 0).To4(), Mask: net.IP{255, 0, 0, 0}}}
	s := New(c)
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
	s := New(config.Defaults())
	_, status, err := s.Lookup(context.Background(), "foo.invalid")
	if status != Direct || err != nil {
		t.Fatal(status, err)
	}
}
