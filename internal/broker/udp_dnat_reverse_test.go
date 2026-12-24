package broker

import (
	"bytes"
	"context"
	"net"
	"testing"

	"pxy/internal/config"
)

func udpDNATReverseExpectFrame(t *testing.T, app *net.UnixConn, wantIP [4]byte, wantPort uint16, wantPayload string) {
	t.Helper()
	flags, reserved, port, ip, payload := protocolTestDecodeFrame(t, udpTestAppRecv(t, app))
	if flags != 0 || reserved != 0 || ip != wantIP || port != wantPort || string(payload) != wantPayload {
		t.Fatalf("reply frame = flags %d, reserved %d, %v:%d, %q; want 0, 0, %v:%d, %q",
			flags, reserved, ip, port, payload, wantIP, wantPort, wantPayload)
	}
}

// TestUDPDNATReverseDirectReplySource proves that a direct DNAT reply source
// maps back to the rule's From address and FromPort, so a connected peer
// matches the original configured peer after the broker rewrote the request
// destination. A non-matching reply source on the same target IP keeps its
// actual port.
func TestUDPDNATReverseDirectReplySource(t *testing.T) {
	p := udpTestStartRelayProxy(t)
	target := udpTestListenUDP(t, net.IPv4(127, 0, 0, 2))
	targetAddr := target.LocalAddr().(*net.UDPAddr)
	other := udpTestListenUDP(t, net.IPv4(127, 0, 0, 2))
	otherAddr := other.LocalAddr().(*net.UDPAddr)
	if targetAddr.Port == otherAddr.Port {
		t.Fatalf("test listeners received the same port %d", targetAddr.Port)
	}
	c := p.config
	c.LocalNets = []config.LocalNet{{
		IP: net.IPv4(127, 0, 0, 2), Mask: net.IPv4(255, 255, 255, 255),
	}}
	c.DNATs = []config.DNAT{{
		From: "203.0.113.7", FromPort: 443,
		To: "127.0.0.2", ToPort: targetAddr.Port,
	}}

	// An initial default behaves like a connected peer whose destination was
	// rewritten before routing.
	_, file, _ := udpTestNewAssociationTo(t, c, nil, [4]byte{203, 0, 113, 7}, 443)
	app := udpTestAppConn(t, file)
	udpTestAppSend(t, app, protocolTestFrame(0, 0, 0, [4]byte{}, []byte("dnat-direct")))
	brokerAddr, gotRequest := udpDirectRecv(t, target)
	if !bytes.Equal(gotRequest, []byte("dnat-direct")) {
		t.Fatalf("target payload = %q, want %q", gotRequest, "dnat-direct")
	}
	if _, err := target.WriteToUDP([]byte("direct-reply"), brokerAddr); err != nil {
		t.Fatal(err)
	}
	udpDNATReverseExpectFrame(t, app, [4]byte{203, 0, 113, 7}, 443, "direct-reply")

	// A reply from the same rewritten IPv4 at another port is not that rule's
	// target and keeps its actual source port.
	if _, err := other.WriteToUDP([]byte("other-port"), brokerAddr); err != nil {
		t.Fatal(err)
	}
	udpDNATReverseExpectFrame(t, app, [4]byte{127, 0, 0, 2}, uint16(otherAddr.Port), "other-port")

	protocolTestExpectNoUDP(t, p.relay)
	if got := p.dials.Load(); got != 0 {
		t.Fatalf("proxy connections = %d, want 0 for a direct DNAT route", got)
	}
}

// TestUDPDNATReverseRelayReplySource proves that a proxied DNAT reply source
// maps back to the rule's From address and FromPort for a literal relay IPv4,
// while non-matching source port and address are delivered unchanged.
func TestUDPDNATReverseRelayReplySource(t *testing.T) {
	p := udpTestStartRelayProxy(t)
	c := p.config
	c.LocalNets = nil
	c.DNATs = []config.DNAT{{
		From: "203.0.113.7", FromPort: 443,
		To: "198.51.100.20", ToPort: 8443,
	}}
	a, file, _ := udpTestNewAssociationTo(t, c, nil, [4]byte{}, 0)
	app := udpTestAppConn(t, file)
	udpTestAppSend(t, app, protocolTestFrame(udpFlagDest, 0, 443,
		[4]byte{203, 0, 113, 7}, []byte("dnat-proxy")))
	udpTestWaitControl(t, p.control)
	relaySrc := udpTestRelayDatagram(t, p.relay, "198.51.100.20", 8443, []byte("dnat-proxy"))
	udpProxyDNSCheckNoDirectSocket(t, a)

	if _, err := p.relay.WriteToUDP(socks5UDPDatagram("198.51.100.20", 8443, []byte("proxied-reply")), relaySrc); err != nil {
		t.Fatal(err)
	}
	udpDNATReverseExpectFrame(t, app, [4]byte{203, 0, 113, 7}, 443, "proxied-reply")

	if _, err := p.relay.WriteToUDP(socks5UDPDatagram("198.51.100.20", 8444, []byte("wrong-port")), relaySrc); err != nil {
		t.Fatal(err)
	}
	udpDNATReverseExpectFrame(t, app, [4]byte{198, 51, 100, 20}, 8444, "wrong-port")

	if _, err := p.relay.WriteToUDP(socks5UDPDatagram("198.51.100.21", 8443, []byte("wrong-addr")), relaySrc); err != nil {
		t.Fatal(err)
	}
	udpDNATReverseExpectFrame(t, app, [4]byte{198, 51, 100, 21}, 8443, "wrong-addr")
}

// TestUDPDNATReverseAddressOnlyPreservesPort proves that an address-only DNAT
// reply maps the target IPv4 back to From and preserves the reply port,
// including a reply from a port other than the request destination port.
func TestUDPDNATReverseAddressOnlyPreservesPort(t *testing.T) {
	p := udpTestStartRelayProxy(t)
	target := udpTestListenUDP(t, net.IPv4(127, 0, 0, 2))
	targetAddr := target.LocalAddr().(*net.UDPAddr)
	other := udpTestListenUDP(t, net.IPv4(127, 0, 0, 2))
	otherAddr := other.LocalAddr().(*net.UDPAddr)
	if targetAddr.Port == otherAddr.Port {
		t.Fatalf("test listeners received the same port %d", targetAddr.Port)
	}
	c := p.config
	c.LocalNets = []config.LocalNet{{
		IP: net.IPv4(127, 0, 0, 2), Mask: net.IPv4(255, 255, 255, 255),
	}}
	c.DNATs = []config.DNAT{{From: "203.0.113.2", To: "127.0.0.2"}}

	_, file, _ := udpTestNewAssociationTo(t, c, nil, [4]byte{}, 0)
	app := udpTestAppConn(t, file)
	udpTestAppSend(t, app, protocolTestFrame(udpFlagDest, 0, uint16(targetAddr.Port),
		[4]byte{203, 0, 113, 2}, []byte("addr-only")))
	brokerAddr, gotRequest := udpDirectRecv(t, target)
	if !bytes.Equal(gotRequest, []byte("addr-only")) {
		t.Fatalf("target payload = %q, want %q", gotRequest, "addr-only")
	}

	if _, err := target.WriteToUDP([]byte("same-port"), brokerAddr); err != nil {
		t.Fatal(err)
	}
	udpDNATReverseExpectFrame(t, app, [4]byte{203, 0, 113, 2}, uint16(targetAddr.Port), "same-port")

	if _, err := other.WriteToUDP([]byte("other-port"), brokerAddr); err != nil {
		t.Fatal(err)
	}
	udpDNATReverseExpectFrame(t, app, [4]byte{203, 0, 113, 2}, uint16(otherAddr.Port), "other-port")
}

// TestUDPDNATReversePriorityAmbiguity proves the deterministic reverse priority
// consistent with forward Rewrite: a port-specific rule wins over an earlier
// address-only rule for the same target, declaration order breaks ties within
// each class, and the first rule wins when multiple rules share one target.
func TestUDPDNATReversePriorityAmbiguity(t *testing.T) {
	p := udpTestStartRelayProxy(t)
	target := udpTestListenUDP(t, net.IPv4(127, 0, 0, 2))
	targetAddr := target.LocalAddr().(*net.UDPAddr)
	c := p.config
	c.LocalNets = []config.LocalNet{{
		IP: net.IPv4(127, 0, 0, 2), Mask: net.IPv4(255, 255, 255, 255),
	}}
	c.DNATs = []config.DNAT{
		// Address-only rule declared first, targeting the same rewritten port.
		{From: "203.0.113.10", To: "127.0.0.2", ToPort: targetAddr.Port},
		// Port-specific rules targeting the same address and port; the first
		// port-specific rule in declaration order must win reverse lookup.
		{From: "203.0.113.20", FromPort: 443, To: "127.0.0.2", ToPort: targetAddr.Port},
		{From: "203.0.113.30", FromPort: 8443, To: "127.0.0.2", ToPort: targetAddr.Port},
	}

	_, file, _ := udpTestNewAssociationTo(t, c, nil, [4]byte{}, 0)
	app := udpTestAppConn(t, file)
	// The request is rewritten by the address-only rule, but the reply source
	// cannot reveal which rule matched; the port-specific first rule wins.
	udpTestAppSend(t, app, protocolTestFrame(udpFlagDest, 0, 1234,
		[4]byte{203, 0, 113, 10}, []byte("ambiguous")))
	brokerAddr, gotRequest := udpDirectRecv(t, target)
	if !bytes.Equal(gotRequest, []byte("ambiguous")) {
		t.Fatalf("target payload = %q, want %q", gotRequest, "ambiguous")
	}
	if _, err := target.WriteToUDP([]byte("first-specific"), brokerAddr); err != nil {
		t.Fatal(err)
	}
	udpDNATReverseExpectFrame(t, app, [4]byte{203, 0, 113, 20}, 443, "first-specific")

	// A pure table check covers the remaining ordering rules: declaration
	// order within address-only rules, specific rules with ToPort zero matching
	// only FromPort, and a non-matching port leaving the source unchanged.
	tcConfig := config.Defaults()
	tcConfig.DNATs = []config.DNAT{
		{From: "203.0.113.40", To: "198.51.100.40", ToPort: 7000},
		{From: "203.0.113.41", To: "198.51.100.40", ToPort: 7000},
		{From: "203.0.113.42", To: "198.51.100.41"},
		{From: "203.0.113.43", To: "198.51.100.41"},
		{From: "203.0.113.50", FromPort: 5353, To: "198.51.100.50"},
	}
	table := New(tcConfig, nil)
	cases := []struct {
		name     string
		ip       [4]byte
		port     int
		wantIP   [4]byte
		wantPort int
	}{
		{name: "address-only-first-declared-wins", ip: [4]byte{198, 51, 100, 40}, port: 7000,
			wantIP: [4]byte{203, 0, 113, 40}, wantPort: 7000},
		{name: "address-only-target-port-mismatch-unchanged", ip: [4]byte{198, 51, 100, 40}, port: 7001,
			wantIP: [4]byte{198, 51, 100, 40}, wantPort: 7001},
		{name: "address-only-no-target-port-first-wins", ip: [4]byte{198, 51, 100, 41}, port: 9999,
			wantIP: [4]byte{203, 0, 113, 42}, wantPort: 9999},
		{name: "specific-to-port-zero-matches-from-port", ip: [4]byte{198, 51, 100, 50}, port: 5353,
			wantIP: [4]byte{203, 0, 113, 50}, wantPort: 5353},
		{name: "specific-to-port-zero-other-port-unchanged", ip: [4]byte{198, 51, 100, 50}, port: 5354,
			wantIP: [4]byte{198, 51, 100, 50}, wantPort: 5354},
		{name: "no-rule-unchanged", ip: [4]byte{198, 51, 100, 99}, port: 7000,
			wantIP: [4]byte{198, 51, 100, 99}, wantPort: 7000},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotIP, gotPort := table.reverseDNAT(tc.ip, tc.port)
			if gotIP != tc.wantIP || gotPort != tc.wantPort {
				t.Fatalf("reverseDNAT(%v, %d) = %v, %d; want %v, %d",
					tc.ip, tc.port, gotIP, gotPort, tc.wantIP, tc.wantPort)
			}
		})
	}
}

// TestUDPDNATReverseKeepsSyntheticHostnameReply proves that a known hostname
// relay reply mapped to its synthetic IPv4 is not reverse-mapped even when a
// DNAT rule's To address and port equal that synthetic address and port,
// because hostname destinations bypass forward DNAT.
func TestUDPDNATReverseKeepsSyntheticHostnameReply(t *testing.T) {
	p := udpTestStartRelayProxy(t)
	c := udpReverseSourceConfig(p.config)
	c.DNATs = []config.DNAT{{
		From: "203.0.113.7", FromPort: 443,
		To: "198.18.0.1", ToPort: 5353,
	}}
	s := New(c, nil)
	s.hosts = make(map[string][4]byte)
	_, app := udpProxyDNSNewAssociation(t, s)
	// The first Lookup assigns synthetic 198.18.0.1, matching the DNAT To.
	lookupCtx, cancel := context.WithCancel(context.Background())
	cancel()
	knownIP, status, err := s.Lookup(lookupCtx, "known.example.invalid")
	if err != nil || status != OK || knownIP != [4]byte{198, 18, 0, 1} {
		t.Fatalf("known Lookup = %v, %d, %v; want 198.18.0.1, OK, nil", knownIP, status, err)
	}

	udpTestAppSend(t, app, protocolTestFrame(udpFlagDest, 0, 5353, knownIP, []byte("hostname-query")))
	udpTestWaitControl(t, p.control)
	relaySrc := udpTestRelayDatagram(t, p.relay, "known.example.invalid", 5353, []byte("hostname-query"))
	if _, err := p.relay.WriteToUDP(udpParseWireDomain("known.example.invalid", 5353, []byte("synthetic-reply")), relaySrc); err != nil {
		t.Fatal(err)
	}
	udpDNATReverseExpectFrame(t, app, [4]byte{198, 18, 0, 1}, 5353, "synthetic-reply")
}
