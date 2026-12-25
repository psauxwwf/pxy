package broker

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"pxy/internal/config"
)

func TestDestinationUnknownSyntheticIPv4(t *testing.T) {
	ip := [4]byte{127, 0, 0, 2}
	for _, tt := range []struct {
		name       string
		proxyDNS   bool
		local      bool
		dnat       bool
		localnet   bool
		wantHost   string
		wantPort   int
		wantDirect bool
		wantErr    bool
	}{
		{"enabled before local", true, true, true, true, "", 1234, false, true},
		{"enabled before dnat and localnet", true, false, true, true, "", 1234, false, true},
		{"disabled local", false, true, true, true, "127.0.0.2", 1234, true, false},
		{"disabled dnat and localnet", false, false, true, true, "127.0.0.3", 4321, true, false},
		{"disabled ordinary proxy", false, false, false, false, "127.0.0.2", 1234, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := config.Defaults()
			c.ProxyDNS, c.RemoteSubnet = tt.proxyDNS, testRemoteSubnet("127.0.0.0/8")
			c.LocalNets = nil
			if tt.localnet {
				c.LocalNets = []config.LocalNet{{IP: net.IPv4(127, 0, 0, 0), Mask: net.IPv4(255, 0, 0, 0)}}
			}
			if tt.dnat {
				c.DNATs = []config.DNAT{{From: "127.0.0.2", FromPort: 1234, To: "127.0.0.3", ToPort: 4321}}
			}
			s := New(c, nil)
			if tt.local {
				s.local[ip] = true
			}
			host, port, direct, err := s.destination(ip, 1234)
			if (err != nil) != tt.wantErr || host != tt.wantHost || port != tt.wantPort || direct != tt.wantDirect {
				t.Fatalf("destination = (%q, %d, %t, %v), want (%q, %d, %t, error=%t)",
					host, port, direct, err, tt.wantHost, tt.wantPort, tt.wantDirect, tt.wantErr)
			}
			if tt.wantErr && err.Error() != "unknown synthetic DNS address 127.0.0.2" {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestUDPUnknownSyntheticDefaultRejected(t *testing.T) {
	target := udpTestListenUDP(t, net.IPv4(127, 0, 0, 2))
	port := target.LocalAddr().(*net.UDPAddr).Port
	c := config.Defaults()
	c.ProxyDNS, c.RemoteSubnet = true, testRemoteSubnet("127.0.0.0/8")
	c.LocalNets = []config.LocalNet{{IP: net.IPv4(127, 0, 0, 0), Mask: net.IPv4(255, 0, 0, 0)}}
	s := New(c, nil)
	t.Cleanup(protocolTestStopServer(s))

	ctx := context.Background()
	a, app, err := s.newUDPAssociation(ctx, [4]byte{127, 0, 0, 2}, port)
	if a != nil || app != nil || err == nil || err.Error() != "unknown synthetic DNS address 127.0.0.2" {
		if app != nil {
			app.Close()
		}
		if a != nil {
			a.close()
		}
		t.Fatalf("newUDPAssociation = %v, %v, %v; want nil, nil, unknown synthetic error", a, app, err)
	}
	req := make([]byte, MessageSize)
	req[0], req[1] = Version, ConnectUDP
	binary.BigEndian.PutUint16(req[2:4], uint16(port))
	copy(req[4:8], []byte{127, 0, 0, 2})
	reply, fds := protocolTestHandle(t, s, req)
	if status := protocolTestStatus(t, reply); status != Failed || len(fds) != 0 {
		t.Fatalf("ConnectUDP status = %d, fds = %d; want Failed and no fd", status, len(fds))
	}
	if n := udpTestAssociationCount(s); n != 0 {
		t.Fatalf("registered associations = %d, want 0", n)
	}
	protocolTestExpectNoUDP(t, target)
}

func TestUDPUnknownSyntheticDatagramRouting(t *testing.T) {
	for _, tt := range []struct {
		name     string
		proxyDNS bool
		direct   bool
		quiet    bool
	}{
		{"enabled matching localnet", true, true, false},
		{"enabled proxy route quiet", true, false, true},
		{"disabled direct", false, true, false},
		{"disabled proxy", false, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := udpDNSTestStart(t, "http", false)
			target := udpTestListenUDP(t, net.IPv4(127, 0, 0, 2))
			port := target.LocalAddr().(*net.UDPAddr).Port
			c := p.config
			c.ProxyDNS, c.RemoteSubnet, c.Quiet = tt.proxyDNS, testRemoteSubnet("127.0.0.0/8"), tt.quiet
			c.LocalNets = nil
			if tt.direct {
				c.LocalNets = []config.LocalNet{{IP: net.IPv4(127, 0, 0, 0), Mask: net.IPv4(255, 0, 0, 0)}}
			}
			var logs bytes.Buffer
			a, file, s := udpTestNewAssociationTo(t, c, slog.New(slog.NewTextHandler(&logs, nil)), [4]byte{8, 8, 8, 8}, 53)
			app := udpTestAppConn(t, file)
			payload := []byte("unknown-synthetic")
			udpTestAppSend(t, app, protocolTestFrame(udpFlagDest, 0, uint16(port), [4]byte{127, 0, 0, 2}, payload))
			// readApp processes frames serially. Observing this subsequent
			// DNS-over-TCP reply proves that the preceding frame was processed,
			// including any local UDP send.
			udpTestAppSend(t, app, protocolTestFrame(udpFlagDest, 0, 53, [4]byte{8, 8, 8, 8}, []byte("barrier")))
			if got := udpDNSTestWaitTarget(t, p); got != "8.8.8.8:53" {
				t.Fatalf("HTTP CONNECT target = %q, want 8.8.8.8:53", got)
			}
			if got := udpDNSTestWaitQuery(t, p); string(got) != "barrier" {
				t.Fatalf("DNS-over-TCP query = %q, want barrier", got)
			}
			flags, reserved, replyPort, replyIP, reply := protocolTestDecodeFrame(t, udpTestAppRecv(t, app))
			if flags != 0 || reserved != 0 || replyPort != 53 || replyIP != [4]byte{8, 8, 8, 8} || string(reply) != "tcp:barrier" {
				t.Fatalf("barrier reply frame = flags %#x reserved %#x %v:%d %q", flags, reserved, replyIP, replyPort, reply)
			}
			if !tt.proxyDNS && tt.direct {
				protocolTestRecvUDP(t, target, payload)
			}
			protocolTestExpectNoUDP(t, target)
			if got := p.accepted.Load(); got != 1 {
				t.Fatalf("proxy connections = %d, want 1", got)
			}
			if err := app.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			if n, err := app.Read(make([]byte, udpHeaderSize)); err == nil {
				t.Fatalf("unexpected application frame of %d bytes", n)
			} else {
				var netErr net.Error
				if !errors.As(err, &netErr) || !netErr.Timeout() {
					t.Fatalf("application read = %v, want timeout with association open", err)
				}
			}
			// Join the reader before inspecting its log buffer.
			a.close()
			udpTestWaitAssocWG(t, s)
			out := logs.String()
			switch {
			case tt.proxyDNS && !tt.quiet:
				for _, want := range []string{"[pxy] datagram failed", "unknown synthetic DNS address 127.0.0.2",
					"destination=" + net.JoinHostPort("127.0.0.2", strconv.Itoa(port)), "route=routing"} {
					if !strings.Contains(out, want) {
						t.Fatalf("log %q missing %q", out, want)
					}
				}
			case !tt.proxyDNS && !tt.direct && !tt.quiet:
				for _, want := range []string{"[pxy] datagram failed",
					"proxied UDP is only supported for DNS port 53 (got " + strconv.Itoa(port) + ")",
					"destination=" + net.JoinHostPort("127.0.0.2", strconv.Itoa(port)), "route=proxy"} {
					if !strings.Contains(out, want) {
						t.Fatalf("log %q missing %q", out, want)
					}
				}
			case out != "":
				t.Fatalf("unexpected log: %q", out)
			}
		})
	}
}
