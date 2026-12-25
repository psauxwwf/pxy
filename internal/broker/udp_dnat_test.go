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
			target := udpTestListenUDP(t, net.IPv4(127, 0, 0, 2))
			targetPort := target.LocalAddr().(*net.UDPAddr).Port
			c := config.Defaults()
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
	first := udpTestListenUDP(t, net.IPv4(127, 0, 0, 2))
	second := udpTestListenUDP(t, net.IPv4(127, 0, 0, 2))
	firstPort := first.LocalAddr().(*net.UDPAddr).Port
	secondPort := second.LocalAddr().(*net.UDPAddr).Port
	if firstPort == secondPort {
		t.Fatalf("test listeners received the same port %d", firstPort)
	}
	c := config.Defaults()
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
}

// TestUDPDNATPortSpecificWinsOverAddressOnly declares the address-only rule
// first to prove that a port-specific match takes priority regardless of
// declaration order, while a non-matching port still reaches the general rule.
func TestUDPDNATPortSpecificWinsOverAddressOnly(t *testing.T) {
	generalTarget := udpTestListenUDP(t, net.IPv4(127, 0, 0, 2))
	specificTarget := udpTestListenUDP(t, net.IPv4(127, 0, 0, 2))
	generalPort := generalTarget.LocalAddr().(*net.UDPAddr).Port
	specificPort := specificTarget.LocalAddr().(*net.UDPAddr).Port
	if generalPort == specificPort {
		t.Fatalf("test listeners received the same port %d", generalPort)
	}
	c := config.Defaults()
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
}

// TestUDPDNATLocalnetUsesRewrittenAddress checks that localnet is evaluated
// against the DNAT result, not the original address: the original address is
// in localnet but its rewritten destination is proxied.
func TestUDPDNATLocalnetUsesRewrittenAddress(t *testing.T) {
	p := udpDNSTestStart(t, "http", false)
	original := udpTestListenUDP(t, net.IPv4(127, 0, 0, 3))
	originalPort := original.LocalAddr().(*net.UDPAddr).Port
	c := p.config
	c.LocalNets = []config.LocalNet{{
		IP: net.IPv4(127, 0, 0, 3), Mask: net.IPv4(255, 255, 255, 255),
	}}
	c.DNATs = []config.DNAT{{
		From: "127.0.0.3", FromPort: originalPort,
		To: "198.51.100.7", ToPort: 53,
	}}

	a, file, _ := udpTestNewAssociationTo(t, c, nil, [4]byte{}, 0)
	app := udpTestAppConn(t, file)
	udpTestAppSend(t, app, protocolTestFrame(udpFlagDest, 0, uint16(originalPort),
		[4]byte{127, 0, 0, 3}, []byte("rewritten-proxy")))
	if got := udpDNSTestWaitTarget(t, p); got != "198.51.100.7:53" {
		t.Fatalf("HTTP CONNECT target = %q, want 198.51.100.7:53", got)
	}
	if got := udpDNSTestWaitQuery(t, p); string(got) != "rewritten-proxy" {
		t.Fatalf("DNS-over-TCP query = %q, want rewritten-proxy", got)
	}
	protocolTestExpectNoUDP(t, original)
	_, _, port, ip, response := protocolTestDecodeFrame(t, udpTestAppRecv(t, app))
	if ip != [4]byte{127, 0, 0, 3} || port != uint16(originalPort) || string(response) != "tcp:rewritten-proxy" {
		t.Fatalf("reverse DNAT reply = %v:%d %q, want 127.0.0.3:%d tcp:rewritten-proxy", ip, port, response, originalPort)
	}
	if got := p.accepted.Load(); got != 1 {
		t.Fatalf("proxy connections = %d, want 1", got)
	}
	if direct := udpDirectSocket(a); direct != nil {
		t.Fatal("original localnet address created a direct UDP socket for a proxied rewrite")
	}
}

// TestUDPDNATNonmatchingRuleKeepsRoute checks that a non-matching DNAT rule
// by port or source address leaves proxied and direct routes unchanged.
func TestUDPDNATNonmatchingRuleKeepsRoute(t *testing.T) {
	p := udpDNSTestStart(t, "http", false)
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
	// Port 53 is proxied, but the rule's FromPort 443 does not match.
	udpTestAppSend(t, app, protocolTestFrame(udpFlagDest, 0, 53,
		[4]byte{203, 0, 113, 1}, []byte("different-port")))
	if got := udpDNSTestWaitTarget(t, p); got != "203.0.113.1:53" {
		t.Fatalf("HTTP CONNECT target = %q, want 203.0.113.1:53", got)
	}
	if got := udpDNSTestWaitQuery(t, p); string(got) != "different-port" {
		t.Fatalf("DNS-over-TCP query = %q, want different-port", got)
	}
	protocolTestExpectNoUDP(t, dnatTarget)

	udpTestAppSend(t, app, protocolTestFrame(udpFlagDest, 0, 53,
		[4]byte{198, 51, 100, 20}, []byte("different-address")))
	if got := udpDNSTestWaitTarget(t, p); got != "198.51.100.20:53" {
		t.Fatalf("HTTP CONNECT target = %q, want 198.51.100.20:53", got)
	}
	if got := udpDNSTestWaitQuery(t, p); string(got) != "different-address" {
		t.Fatalf("DNS-over-TCP query = %q, want different-address", got)
	}
	protocolTestExpectNoUDP(t, dnatTarget)

	udpTestAppSend(t, app, protocolTestFrame(udpFlagDest, 0, uint16(directPort),
		[4]byte{127, 0, 0, 3}, []byte("direct-unchanged")))
	protocolTestRecvUDP(t, directTarget, []byte("direct-unchanged"))
	protocolTestExpectNoUDP(t, dnatTarget)
	if got := p.accepted.Load(); got != 2 {
		t.Fatalf("proxy connections = %d, want 2", got)
	}
	if direct := udpDirectSocket(a); direct == nil {
		t.Fatal("unchanged direct route did not use the direct UDP socket")
	}
}
