package broker

import (
	"net"
	"testing"

	"pxy/internal/config"
)

// TestUDPDNATPortSpecificDirect checks that a port-specific DNAT rewrites both
// the destination address and port before localnet routing, for an explicit
// datagram destination and for an initial association default.
func TestUDPDNATPortSpecificDirect(t *testing.T) {
	for _, tt := range []struct {
		name    string
		initial bool
	}{
		{name: "explicit destination"},
		{name: "initial default", initial: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := udpTestStartRelayProxy(t)
			target := udpTestListenUDP(t, net.IPv4(127, 0, 0, 2))
			targetPort := target.LocalAddr().(*net.UDPAddr).Port
			c := p.config
			c.LocalNets = []config.LocalNet{{
				IP: net.IPv4(127, 0, 0, 2), Mask: net.IPv4(255, 255, 255, 255),
			}}
			c.DNATs = []config.DNAT{{
				From: "203.0.113.1", FromPort: 443,
				To: "127.0.0.2", ToPort: targetPort,
			}}

			initialIP, initialPort := [4]byte{}, 0
			if tt.initial {
				initialIP, initialPort = [4]byte{203, 0, 113, 1}, 443
			}
			a, file, _ := udpTestNewAssociationTo(t, c, nil, initialIP, initialPort)
			app := udpTestAppConn(t, file)
			flags, frameIP, framePort := byte(0), [4]byte{}, uint16(0)
			if !tt.initial {
				flags, frameIP, framePort = udpFlagDest, [4]byte{203, 0, 113, 1}, 443
			}
			udpTestAppSend(t, app, protocolTestFrame(flags, 0, framePort, frameIP, []byte("dnat-port")))

			protocolTestRecvUDP(t, target, []byte("dnat-port"))
			protocolTestExpectNoUDP(t, p.relay)
			if got := p.dials.Load(); got != 0 {
				t.Fatalf("proxy connections = %d, want 0 for a direct rewritten target", got)
			}
			a.directMu.Lock()
			direct := a.directUDP
			a.directMu.Unlock()
			if direct == nil {
				t.Fatal("rewritten localnet destination did not use the direct UDP socket")
			}
		})
	}
}

// TestUDPDNATAddressOnlyPreservesPort checks that an address-only DNAT keeps
// the original destination port for every datagram and routes directly only
// after localnet sees the rewritten address.
func TestUDPDNATAddressOnlyPreservesPort(t *testing.T) {
	p := udpTestStartRelayProxy(t)
	first := udpTestListenUDP(t, net.IPv4(127, 0, 0, 2))
	second := udpTestListenUDP(t, net.IPv4(127, 0, 0, 2))
	firstPort := first.LocalAddr().(*net.UDPAddr).Port
	secondPort := second.LocalAddr().(*net.UDPAddr).Port
	if firstPort == secondPort {
		t.Fatalf("test listeners received the same port %d", firstPort)
	}
	c := p.config
	c.LocalNets = []config.LocalNet{{
		IP: net.IPv4(127, 0, 0, 2), Mask: net.IPv4(255, 255, 255, 255),
	}}
	c.DNATs = []config.DNAT{{From: "203.0.113.2", To: "127.0.0.2"}}

	_, file, _ := udpTestNewAssociationTo(t, c, nil, [4]byte{}, 0)
	app := udpTestAppConn(t, file)
	send := func(port int, payload string) {
		udpTestAppSend(t, app, protocolTestFrame(udpFlagDest, 0, uint16(port),
			[4]byte{203, 0, 113, 2}, []byte(payload)))
	}
	send(firstPort, "first-port")
	send(secondPort, "second-port")

	protocolTestRecvUDP(t, first, []byte("first-port"))
	protocolTestRecvUDP(t, second, []byte("second-port"))
	protocolTestExpectNoUDP(t, p.relay)
	if got := p.dials.Load(); got != 0 {
		t.Fatalf("proxy connections = %d, want 0 for a direct rewritten target", got)
	}
}

// TestUDPDNATPortSpecificWinsOverAddressOnly declares the address-only rule
// first to prove that a port-specific match takes priority regardless of
// declaration order, while a non-matching port still reaches the general rule.
func TestUDPDNATPortSpecificWinsOverAddressOnly(t *testing.T) {
	p := udpTestStartRelayProxy(t)
	generalTarget := udpTestListenUDP(t, net.IPv4(127, 0, 0, 2))
	specificTarget := udpTestListenUDP(t, net.IPv4(127, 0, 0, 2))
	generalPort := generalTarget.LocalAddr().(*net.UDPAddr).Port
	specificPort := specificTarget.LocalAddr().(*net.UDPAddr).Port
	if generalPort == specificPort {
		t.Fatalf("test listeners received the same port %d", generalPort)
	}
	c := p.config
	c.LocalNets = []config.LocalNet{{
		IP: net.IPv4(127, 0, 0, 2), Mask: net.IPv4(255, 255, 255, 255),
	}}
	c.DNATs = []config.DNAT{
		{From: "203.0.113.9", To: "127.0.0.2", ToPort: generalPort},
		{From: "203.0.113.9", FromPort: 443, To: "127.0.0.2", ToPort: specificPort},
	}

	_, file, _ := udpTestNewAssociationTo(t, c, nil, [4]byte{}, 0)
	app := udpTestAppConn(t, file)
	send := func(port int, payload string) {
		udpTestAppSend(t, app, protocolTestFrame(udpFlagDest, 0, uint16(port),
			[4]byte{203, 0, 113, 9}, []byte(payload)))
	}
	send(443, "specific-rule")
	protocolTestRecvUDP(t, specificTarget, []byte("specific-rule"))
	protocolTestExpectNoUDP(t, generalTarget)

	send(444, "general-rule")
	protocolTestRecvUDP(t, generalTarget, []byte("general-rule"))
	protocolTestExpectNoUDP(t, specificTarget)
	protocolTestExpectNoUDP(t, p.relay)
	if got := p.dials.Load(); got != 0 {
		t.Fatalf("proxy connections = %d, want 0 for direct rewritten targets", got)
	}
}

// TestUDPDNATLocalnetUsesRewrittenAddress checks that localnet is evaluated
// against the DNAT result, not the original address: the original address is
// in localnet but its rewritten destination is proxied.
func TestUDPDNATLocalnetUsesRewrittenAddress(t *testing.T) {
	p := udpTestStartRelayProxy(t)
	original := udpTestListenUDP(t, net.IPv4(127, 0, 0, 3))
	originalPort := original.LocalAddr().(*net.UDPAddr).Port
	c := p.config
	c.LocalNets = []config.LocalNet{{
		IP: net.IPv4(127, 0, 0, 3), Mask: net.IPv4(255, 255, 255, 255),
	}}
	c.DNATs = []config.DNAT{{
		From: "127.0.0.3", FromPort: originalPort,
		To: "198.51.100.7", ToPort: 443,
	}}

	a, file, _ := udpTestNewAssociationTo(t, c, nil, [4]byte{}, 0)
	app := udpTestAppConn(t, file)
	udpTestAppSend(t, app, protocolTestFrame(udpFlagDest, 0, uint16(originalPort),
		[4]byte{127, 0, 0, 3}, []byte("rewritten-proxy")))
	udpTestWaitControl(t, p.control)
	udpTestRelayDatagram(t, p.relay, "198.51.100.7", 443, []byte("rewritten-proxy"))

	protocolTestExpectNoUDP(t, original)
	if got := p.dials.Load(); got != 1 {
		t.Fatalf("proxy connections = %d, want 1", got)
	}
	a.directMu.Lock()
	direct := a.directUDP
	a.directMu.Unlock()
	if direct != nil {
		t.Fatal("original localnet address created a direct UDP socket for a proxied rewrite")
	}
}

// TestUDPDNATNonmatchingRuleKeepsRoute checks that a non-matching DNAT rule
// by port or source address leaves proxied and direct routes unchanged.
func TestUDPDNATNonmatchingRuleKeepsRoute(t *testing.T) {
	p := udpTestStartRelayProxy(t)
	dnatTarget := udpTestListenUDP(t, net.IPv4(127, 0, 0, 2))
	directTarget := udpTestListenUDP(t, net.IPv4(127, 0, 0, 3))
	dnatPort := dnatTarget.LocalAddr().(*net.UDPAddr).Port
	directPort := directTarget.LocalAddr().(*net.UDPAddr).Port
	c := p.config
	c.LocalNets = []config.LocalNet{
		{IP: net.IPv4(127, 0, 0, 2), Mask: net.IPv4(255, 255, 255, 255)},
		{IP: net.IPv4(127, 0, 0, 3), Mask: net.IPv4(255, 255, 255, 255)},
	}
	c.DNATs = []config.DNAT{{
		From: "203.0.113.1", FromPort: 443,
		To: "127.0.0.2", ToPort: dnatPort,
	}}

	a, file, _ := udpTestNewAssociationTo(t, c, nil, [4]byte{}, 0)
	app := udpTestAppConn(t, file)
	udpTestAppSend(t, app, protocolTestFrame(udpFlagDest, 0, 444,
		[4]byte{203, 0, 113, 1}, []byte("different-port")))
	udpTestWaitControl(t, p.control)
	udpTestRelayDatagram(t, p.relay, "203.0.113.1", 444, []byte("different-port"))
	protocolTestExpectNoUDP(t, dnatTarget)

	udpTestAppSend(t, app, protocolTestFrame(udpFlagDest, 0, 443,
		[4]byte{198, 51, 100, 20}, []byte("different-address")))
	udpTestRelayDatagram(t, p.relay, "198.51.100.20", 443, []byte("different-address"))
	protocolTestExpectNoUDP(t, dnatTarget)

	udpTestAppSend(t, app, protocolTestFrame(udpFlagDest, 0, uint16(directPort),
		[4]byte{127, 0, 0, 3}, []byte("direct-unchanged")))
	protocolTestRecvUDP(t, directTarget, []byte("direct-unchanged"))
	protocolTestExpectNoUDP(t, dnatTarget)
	protocolTestExpectNoUDP(t, p.relay)
	if got := p.dials.Load(); got != 1 {
		t.Fatalf("proxy connections = %d, want 1", got)
	}
	a.directMu.Lock()
	direct := a.directUDP
	a.directMu.Unlock()
	if direct == nil {
		t.Fatal("unchanged direct route did not use the direct UDP socket")
	}
}
