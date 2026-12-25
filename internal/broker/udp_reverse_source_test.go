package broker

import (
	"context"
	"testing"

	"pxy/internal/config"
)

func udpReverseSourceConfig(c config.Config) config.Config {
	c.ProxyDNS = true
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
	if err != nil || status != OK || knownIP != [4]byte{198, 18, 0, 1} {
		t.Fatalf("known Lookup = %v, %d, %v; want 198.18.0.1, OK, nil", knownIP, status, err)
	}
	otherIP, status, err := s.Lookup(lookupCtx, "other.example.invalid")
	if err != nil || status != OK || otherIP != [4]byte{198, 18, 0, 2} {
		t.Fatalf("other Lookup = %v, %d, %v; want 198.18.0.2, OK, nil", otherIP, status, err)
	}
	numericHostIP, status, err := s.Lookup(lookupCtx, "203.0.113.9")
	if err != nil || status != OK || numericHostIP != [4]byte{198, 18, 0, 3} {
		t.Fatalf("numeric-name Lookup = %v, %d, %v; want 198.18.0.3, OK, nil", numericHostIP, status, err)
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

// TestUDPDNSOverTCPSourceMapping drives the Stage 9.7 source mapping end to
// end over DNS-over-TCP with the offline mock CONNECT proxy. A literal IPv4
// destination reports that real IPv4 (even when its text is also stored as a
// numeric synthetic hostname key), known hostname destinations report their
// distinct stable synthetic IPv4, and replies on the same association stay
// distinct and never close it.
func TestUDPDNSOverTCPSourceMapping(t *testing.T) {
	p := udpDNSTestStart(t, "http", false)
	s := New(udpReverseSourceConfig(p.config), nil)
	s.hosts = make(map[string][4]byte)
	lookupCtx, cancel := context.WithCancel(context.Background())
	cancel()
	knownIP, status, err := s.Lookup(lookupCtx, "known.example.invalid")
	if err != nil || status != OK || knownIP != [4]byte{198, 18, 0, 1} {
		t.Fatalf("known Lookup = %v, %d, %v; want 198.18.0.1, OK, nil", knownIP, status, err)
	}
	otherIP, status, err := s.Lookup(lookupCtx, "other.example.invalid")
	if err != nil || status != OK || otherIP != [4]byte{198, 18, 0, 2} {
		t.Fatalf("other Lookup = %v, %d, %v; want 198.18.0.2, OK, nil", otherIP, status, err)
	}
	numericIP, status, err := s.Lookup(lookupCtx, "203.0.113.9")
	if err != nil || status != OK || numericIP != [4]byte{198, 18, 0, 3} {
		t.Fatalf("numeric Lookup = %v, %d, %v; want 198.18.0.3, OK, nil", numericIP, status, err)
	}

	_, app := udpProxyDNSNewAssociation(t, s)
	request := func(destIP [4]byte, wantTarget, wantQuery, wantReply string, wantSource [4]byte) {
		t.Helper()
		udpTestAppSend(t, app, protocolTestFrame(udpFlagDest, 0, 53, destIP, []byte(wantQuery)))
		if got := udpDNSTestWaitTarget(t, p); got != wantTarget {
			t.Fatalf("CONNECT target = %q, want %q", got, wantTarget)
		}
		if got := udpDNSTestWaitQuery(t, p); string(got) != wantQuery {
			t.Fatalf("DNS-over-TCP query = %q, want %q", got, wantQuery)
		}
		flags, reserved, port, ip, payload := protocolTestDecodeFrame(t, udpTestAppRecv(t, app))
		if flags != 0 || reserved != 0 || port != 53 || ip != wantSource || string(payload) != wantReply {
			t.Fatalf("reply frame = flags %d, reserved %d, %v:%d, %q; want 0, 0, %v:53, %q",
				flags, reserved, ip, port, payload, wantSource, wantReply)
		}
	}

	// Literal IPv4 destination reports its real IPv4, never synthetic 0.0.0.0.
	request([4]byte{203, 0, 113, 7}, "203.0.113.7:53", "real-v4", "tcp:real-v4", [4]byte{203, 0, 113, 7})

	// A known hostname destination maps stably to its synthetic address.
	request(knownIP, "known.example.invalid:53", "known-query", "tcp:known-query", knownIP)

	// Different known senders remain distinct.
	request(otherIP, "other.example.invalid:53", "other-query", "tcp:other-query", otherIP)

	// Different real IPv4 senders remain distinct too.
	request([4]byte{203, 0, 113, 8}, "203.0.113.8:53", "real-v4-two", "tcp:real-v4-two", [4]byte{203, 0, 113, 8})

	// A synthetic destination whose hostname text is itself an IPv4 literal
	// reports the real IPv4, not the synthetic mapping.
	request(numericIP, "203.0.113.9:53", "numeric-name", "tcp:numeric-name", [4]byte{203, 0, 113, 9})

	if n := udpTestAssociationCount(s); n != 1 {
		t.Fatalf("registered associations = %d after reply mapping, want 1", n)
	}
	if got := p.accepted.Load(); got != 5 {
		t.Fatalf("CONNECT connections = %d, want 5", got)
	}
}
