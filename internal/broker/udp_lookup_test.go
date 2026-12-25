package broker

import (
	"bytes"
	"context"
	"net"
	"testing"

	"pxy/internal/config"
)

func TestUDPLookupSyntheticIPv4ToProxyHostname(t *testing.T) {
	const hostname = "broker.example.invalid"
	const port = 53
	payload := []byte{0x00, 0xff, 'u', 'd', 'p'}

	for _, tt := range []struct {
		name     string
		explicit bool
	}{
		{name: "initial default"},
		{name: "explicit datagram destination", explicit: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := udpDNSTestStart(t, "socks5", false)
			c := p.config
			c.ProxyDNS = true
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
			if err != nil || status != OK || ip != [4]byte{198, 18, 0, 1} {
				t.Fatalf("Lookup = %v, %d, %v; want 198.18.0.1, OK, nil", ip, status, err)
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
			a, app, err := s.newUDPAssociation(ctx, initialIP, initialPort)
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
			appConn := udpTestAppConn(t, app)
			udpTestAppSend(t, appConn, protocolTestFrame(flags, 0, framePort, frameIP, payload))
			if got := udpDNSTestWaitTarget(t, p); got != hostname+":53" {
				t.Fatalf("SOCKS5 CONNECT target = %q, want %s:53", got, hostname)
			}
			if got := udpDNSTestWaitQuery(t, p); !bytes.Equal(got, payload) {
				t.Fatalf("DNS-over-TCP query = %x, want %x", got, payload)
			}
			_, _, replyPort, replyIP, reply := protocolTestDecodeFrame(t, udpTestAppRecv(t, appConn))
			wantReply := append([]byte("tcp:"), payload...)
			if replyPort != port || replyIP != ip || !bytes.Equal(reply, wantReply) {
				t.Fatalf("reply frame = %v:%d %x, want %v:%d %x", replyIP, replyPort, reply, ip, port, wantReply)
			}
			if direct := udpDirectSocket(a); direct != nil {
				t.Fatal("synthetic destination created a direct UDP socket")
			}
			if got := p.accepted.Load(); got != 1 {
				t.Fatalf("SOCKS5 connections = %d, want 1", got)
			}
		})
	}
}
