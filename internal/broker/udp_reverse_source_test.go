package broker

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"pxy/internal/config"
)

func udpReverseSourceConfig(c config.Config) config.Config {
	c.ProxyDNS = true
	c.RemoteSubnet = 198
	c.LocalNames = nil
	c.LocalNets = nil
	return c
}

// TestUDPResponseIPMapping verifies the pure Stage 9.7 reverse source mapping:
// literal IPv4 wins over any synthetic hostname key, known hostnames map to
// their stable synthetic IPv4, and unknown hostnames or IPv6 literals are
// unmappable (reported as ok=false instead of 0.0.0.0) without conflating
// distinct senders.
func TestUDPResponseIPMapping(t *testing.T) {
	s := New(udpReverseSourceConfig(config.Defaults()), nil)
	s.hosts = make(map[string][4]byte)
	lookupCtx, cancel := context.WithCancel(context.Background())
	cancel()
	knownIP, status, err := s.Lookup(lookupCtx, "known.example.invalid")
	if err != nil || status != OK || knownIP != [4]byte{198, 0, 0, 1} {
		t.Fatalf("known Lookup = %v, %d, %v; want 198.0.0.1, OK, nil", knownIP, status, err)
	}
	otherIP, status, err := s.Lookup(lookupCtx, "other.example.invalid")
	if err != nil || status != OK || otherIP != [4]byte{198, 0, 0, 2} {
		t.Fatalf("other Lookup = %v, %d, %v; want 198.0.0.2, OK, nil", otherIP, status, err)
	}
	numericHostIP, status, err := s.Lookup(lookupCtx, "203.0.113.9")
	if err != nil || status != OK || numericHostIP != [4]byte{198, 0, 0, 3} {
		t.Fatalf("numeric-name Lookup = %v, %d, %v; want 198.0.0.3, OK, nil", numericHostIP, status, err)
	}

	cases := []struct {
		name   string
		host   string
		wantIP [4]byte
		wantOK bool
	}{
		{name: "real-ipv4", host: "203.0.113.7", wantIP: [4]byte{203, 0, 113, 7}, wantOK: true},
		{name: "real-ipv4-beats-numeric-hostname-key", host: "203.0.113.9", wantIP: [4]byte{203, 0, 113, 9}, wantOK: true},
		{name: "literal-zero-ipv4", host: "0.0.0.0", wantIP: [4]byte{}, wantOK: true},
		{name: "ipv4-mapped-ipv6-text", host: "::ffff:203.0.113.7", wantIP: [4]byte{203, 0, 113, 7}, wantOK: true},
		{name: "known-hostname", host: "known.example.invalid", wantIP: knownIP, wantOK: true},
		{name: "known-hostname-case-and-dot", host: "KNOWN.Example.Invalid.", wantIP: knownIP, wantOK: true},
		{name: "other-known-hostname", host: "other.example.invalid", wantIP: otherIP, wantOK: true},
		{name: "unknown-hostname", host: "unknown-one.example.invalid", wantOK: false},
		{name: "second-unknown-hostname", host: "unknown-two.example.invalid", wantOK: false},
		{name: "ipv6-global", host: "2001:db8::1", wantOK: false},
		{name: "ipv6-loopback", host: "::1", wantOK: false},
		{name: "empty-host", host: "", wantOK: false},
	}
	if knownIP == otherIP || knownIP == [4]byte{} || otherIP == [4]byte{} {
		t.Fatalf("known mappings are not distinct non-zero addresses: %v, %v", knownIP, otherIP)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotIP, gotOK := s.responseIP(tc.host)
			if gotOK != tc.wantOK || gotIP != tc.wantIP {
				t.Fatalf("responseIP(%q) = %v, %t; want %v, %t", tc.host, gotIP, gotOK, tc.wantIP, tc.wantOK)
			}
		})
	}
}

// TestReadRelayResponseSourceMapping drives Stage 9.7 end to end over the
// offline mock SOCKS5 relay. A domain request whose reply reports a real IPv4
// yields that real IPv4 (not the synthetic address or 0.0.0.0), known domain
// replies map to their distinct stable synthetic addresses, and unknown names
// plus IPv6 are dropped without closing the association or being reported as
// 0.0.0.0; a later valid reply proves the association is still alive.
func TestReadRelayResponseSourceMapping(t *testing.T) {
	p := udpTestStartRelayProxy(t)
	s := New(udpReverseSourceConfig(p.config), nil)
	s.hosts = make(map[string][4]byte)
	lookupCtx, cancel := context.WithCancel(context.Background())
	cancel()
	knownIP, status, err := s.Lookup(lookupCtx, "known.example.invalid")
	if err != nil || status != OK || knownIP != [4]byte{198, 0, 0, 1} {
		t.Fatalf("known Lookup = %v, %d, %v; want 198.0.0.1, OK, nil", knownIP, status, err)
	}
	otherIP, status, err := s.Lookup(lookupCtx, "other.example.invalid")
	if err != nil || status != OK || otherIP != [4]byte{198, 0, 0, 2} {
		t.Fatalf("other Lookup = %v, %d, %v; want 198.0.0.2, OK, nil", otherIP, status, err)
	}

	_, app := udpProxyDNSNewAssociation(t, s)
	request := func(destIP [4]byte, destHost string, port int, payload []byte) *net.UDPAddr {
		t.Helper()
		udpTestAppSend(t, app, protocolTestFrame(udpFlagDest, 0, uint16(port), destIP, payload))
		return udpTestRelayDatagram(t, p.relay, destHost, port, payload)
	}
	reply := func(relaySrc *net.UDPAddr, wire []byte) {
		t.Helper()
		if _, err := p.relay.WriteToUDP(wire, relaySrc); err != nil {
			t.Fatalf("send relay reply: %v", err)
		}
	}
	expectFrame := func(wantIP [4]byte, wantPort uint16, wantPayload string) {
		t.Helper()
		flags, reserved, port, ip, payload := protocolTestDecodeFrame(t, udpTestAppRecv(t, app))
		if flags != 0 || reserved != 0 || port != wantPort || ip != wantIP || string(payload) != wantPayload {
			t.Fatalf("reply frame = flags %d, reserved %d, %v:%d, %q; want 0, 0, %v:%d, %q",
				flags, reserved, ip, port, payload, wantIP, wantPort, wantPayload)
		}
	}

	// The request is sent as the domain name (synthetic IPv4 maps back to it),
	// but the relay answers with the destination's real IPv4. The application
	// must see that real IPv4, never the synthetic address or 0.0.0.0.
	relaySrc := request(knownIP, "known.example.invalid", 5353, []byte("domain-query"))
	udpTestWaitControl(t, p.control)
	reply(relaySrc, udpParseWireIPv4([4]byte{203, 0, 113, 7}, 5353, []byte("real-v4")))
	expectFrame([4]byte{203, 0, 113, 7}, 5353, "real-v4")

	// A known hostname reported by the relay maps stably to its synthetic
	// address, accepting mixed case and a trailing dot.
	relaySrc = request(knownIP, "known.example.invalid", 5354, []byte("known-query"))
	reply(relaySrc, udpParseWireDomain("KNOWN.Example.Invalid.", 5354, []byte("known-domain")))
	expectFrame(knownIP, 5354, "known-domain")

	// Different known senders remain distinct.
	relaySrc = request(otherIP, "other.example.invalid", 5355, []byte("other-query"))
	reply(relaySrc, udpParseWireDomain("other.example.invalid", 5355, []byte("other-domain")))
	expectFrame(otherIP, 5355, "other-domain")

	// Different real IPv4 senders remain distinct too.
	relaySrc = request(knownIP, "known.example.invalid", 5356, []byte("second-real-query"))
	reply(relaySrc, udpParseWireIPv4([4]byte{203, 0, 113, 8}, 5356, []byte("real-v4-two")))
	expectFrame([4]byte{203, 0, 113, 8}, 5356, "real-v4-two")

	// Unknown names and IPv6 have no IPv4 mapping. Send two distinct unknown
	// senders and an IPv6 sender before a valid barrier reply: none may be
	// delivered as 0.0.0.0 (or as one shared synthetic address), and the
	// barrier must be the first frame received.
	relaySrc = request(knownIP, "known.example.invalid", 5357, []byte("barrier-query"))
	ipv6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	for _, wire := range [][]byte{
		udpParseWireDomain("unknown-one.example.invalid", 5357, []byte("unknown-one")),
		udpParseWireDomain("unknown-two.example.invalid", 5357, []byte("unknown-two")),
		udpParseWireIPv6(ipv6, 5357, []byte("ipv6")),
	} {
		reply(relaySrc, wire)
	}
	reply(relaySrc, udpParseWireIPv4([4]byte{203, 0, 113, 9}, 5357, []byte("barrier")))
	expectFrame([4]byte{203, 0, 113, 9}, 5357, "barrier")

	if err := app.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := app.Read(make([]byte, udpHeaderSize+udpMaxDatagram)); err == nil {
		t.Fatalf("unexpected extra application frame of %d bytes", n)
	} else {
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			t.Fatalf("unexpected application read error after barrier: %v", err)
		}
	}
	if n := udpTestAssociationCount(s); n != 1 {
		t.Fatalf("registered associations = %d after unmappable replies, want 1", n)
	}
	if got := p.dials.Load(); got != 1 {
		t.Fatalf("SOCKS5 control connections = %d, want 1", got)
	}
}
