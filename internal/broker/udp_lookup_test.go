package broker

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"pxy/internal/config"
)

func TestUDPLookupSyntheticIPv4ToSOCKS5Domain(t *testing.T) {
	const hostname = "broker.example.invalid"
	const port = 0x1234
	payload := []byte{0x00, 0xff, 'u', 'd', 'p'}

	for _, tt := range []struct {
		name     string
		explicit bool
	}{
		{name: "initial default"},
		{name: "explicit datagram destination", explicit: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := udpTestStartRelayProxy(t)
			c := p.config
			c.ProxyDNS = true
			c.RemoteSubnet = 198
			c.LocalNames = nil
			// Even a matching localnet must not turn a mapped synthetic IP
			// into a direct destination.
			c.LocalNets = []config.LocalNet{{
				IP: net.IPv4(198, 0, 0, 0), Mask: net.IPv4(255, 0, 0, 0),
			}}
			s := New(c, nil)
			// Do not depend on the machine's /etc/hosts.
			s.hosts = make(map[string][4]byte)

			// A canceled context rules out a successful context-aware real
			// DNS lookup: this path must use the synthetic map instead.
			lookupCtx, cancel := context.WithCancel(context.Background())
			cancel()
			ip, status, err := s.Lookup(lookupCtx, "BrOkEr.ExAmPlE.InVaLiD.")
			if err != nil || status != OK || ip != [4]byte{198, 0, 0, 1} {
				t.Fatalf("Lookup = %v, %d, %v; want 198.0.0.1, OK, nil", ip, status, err)
			}
			again, status, err := s.Lookup(lookupCtx, hostname)
			if err != nil || status != OK || again != ip {
				t.Fatalf("normalized Lookup = %v, %d, %v; want %v, OK, nil", again, status, err, ip)
			}

			initialIP, initialPort := ip, port
			if tt.explicit {
				initialIP, initialPort = [4]byte{}, 0
			}
			ctx := context.Background()
			a, app, err := s.newUDPAssociation(ctx, initialIP, initialPort, ctx)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				app.Close()
				s.closeUDPAssociations()
				udpTestWaitAssocWG(t, s)
			})

			flags, frameIP, framePort := byte(0), [4]byte{}, uint16(0)
			if tt.explicit {
				flags, frameIP, framePort = udpFlagDest, ip, port
			}
			udpTestAppSend(t, udpTestAppConn(t, app), protocolTestFrame(flags, 0, framePort, frameIP, payload))
			udpTestWaitControl(t, p.control)

			if err := p.relay.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 512)
			n, _, err := p.relay.ReadFromUDP(buf)
			if err != nil {
				t.Fatalf("receive SOCKS5 relay datagram: %v", err)
			}
			want := append([]byte{0, 0, 0, 3, byte(len(hostname))}, hostname...)
			want = append(want, 0x12, 0x34)
			want = append(want, payload...)
			if !bytes.Equal(buf[:n], want) {
				t.Fatalf("SOCKS5 UDP bytes = %x, want %x", buf[:n], want)
			}
			a.directMu.Lock()
			direct := a.directUDP
			a.directMu.Unlock()
			if direct != nil {
				t.Fatal("synthetic destination created a direct UDP socket")
			}
			if got := p.dials.Load(); got != 1 {
				t.Fatalf("SOCKS5 control connections = %d, want 1", got)
			}
		})
	}
}
