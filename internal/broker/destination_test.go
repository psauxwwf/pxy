package broker

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"

	"pxy/internal/config"
)

func TestDestinationOrdinaryIPv4(t *testing.T) {
	c := config.Defaults()
	c.LocalNets = []config.LocalNet{
		{IP: net.IPv4(10, 0, 0, 0), Mask: net.IPv4(255, 0, 0, 0)},
		{IP: net.IPv4(192, 0, 2, 0), Mask: net.IPv4(255, 255, 255, 0), Port: 8443},
	}
	c.DNATs = []config.DNAT{
		{From: "203.0.113.1", To: "198.51.100.1"},
		{From: "203.0.113.1", FromPort: 443, To: "192.0.2.1", ToPort: 8443},
		{From: "203.0.113.1", FromPort: 443, To: "198.51.100.2", ToPort: 9443},
		{From: "203.0.113.1", To: "198.51.100.3"},
		{From: "192.0.2.1", To: "198.51.100.4"},
		{From: "10.0.0.1", To: "198.51.100.5"},
	}
	s := New(c, nil)

	tests := []struct {
		name       string
		ip         [4]byte
		port       int
		wantHost   string
		wantPort   int
		wantDirect bool
	}{
		{"ordinary proxy low port", [4]byte{198, 51, 100, 10}, 1, "198.51.100.10", 1, false},
		{"ordinary proxy high port", [4]byte{198, 51, 100, 10}, 65535, "198.51.100.10", 65535, false},
		{"local network any port", [4]byte{10, 1, 2, 3}, 443, "10.1.2.3", 443, true},
		{"local network matching port", [4]byte{192, 0, 2, 2}, 8443, "192.0.2.2", 8443, true},
		{"local network other port", [4]byte{192, 0, 2, 2}, 443, "192.0.2.2", 443, false},
		{"specific DNAT wins and localnet sees target", [4]byte{203, 0, 113, 1}, 443, "192.0.2.1", 8443, true},
		{"first address-only DNAT preserves port", [4]byte{203, 0, 113, 1}, 80, "198.51.100.1", 80, false},
		{"DNAT before original localnet", [4]byte{10, 0, 0, 1}, 443, "198.51.100.5", 443, false},
		{"destination alone does not reject port zero", [4]byte{198, 51, 100, 10}, 0, "198.51.100.10", 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			host, port, direct, err := s.destination(tt.ip, tt.port)
			if err != nil || host != tt.wantHost || port != tt.wantPort || direct != tt.wantDirect {
				t.Fatalf("destination(%v, %d) = (%q, %d, %t, %v), want (%q, %d, %t, nil)",
					tt.ip, tt.port, host, port, direct, err, tt.wantHost, tt.wantPort, tt.wantDirect)
			}
		})
	}
}

func TestConnectOrdinaryIPv4DirectReply(t *testing.T) {
	c := config.Defaults()
	c.LocalNets = []config.LocalNet{
		{IP: net.IPv4(192, 0, 2, 0), Mask: net.IPv4(255, 255, 255, 0), Port: 8443},
	}
	c.DNATs = []config.DNAT{{From: "203.0.113.1", FromPort: 443, To: "192.0.2.1", ToPort: 8443}}
	s := New(c, nil)

	for _, tt := range []struct {
		name       string
		port       uint16
		wantStatus uint32
	}{
		{"rewritten direct destination", 443, Direct},
		{"zero port rejected by Connect", 0, Failed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := make([]byte, MessageSize)
			req[0], req[1] = Version, Connect
			binary.BigEndian.PutUint16(req[2:4], tt.port)
			copy(req[4:8], []byte{203, 0, 113, 1})
			reply, fds := protocolTestHandle(t, s, req)
			if status := protocolTestStatus(t, reply); status != tt.wantStatus {
				t.Fatalf("status = %d, want %d", status, tt.wantStatus)
			}
			if len(fds) != 0 {
				t.Fatalf("reply carried %d descriptors, want 0", len(fds))
			}
			if tt.wantStatus == Direct && (!bytes.Equal(reply[4:8], []byte{192, 0, 2, 1}) ||
				binary.BigEndian.Uint16(reply[8:10]) != 8443) {
				t.Fatalf("direct destination = %v:%d, want 192.0.2.1:8443",
					reply[4:8], binary.BigEndian.Uint16(reply[8:10]))
			}
		})
	}
}
