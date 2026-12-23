package broker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"pxy/internal/config"
)

func udpDirectSocket(a *udpAssociation) *net.UDPConn {
	a.directMu.Lock()
	defer a.directMu.Unlock()
	return a.directUDP
}

func udpRelaySocket(a *udpAssociation) *net.UDPConn {
	a.relayMu.Lock()
	defer a.relayMu.Unlock()
	return a.relayUDP
}

func udpDirectRecv(t *testing.T, conn *net.UDPConn) (*net.UDPAddr, []byte) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, udpMaxDatagram)
	n, src, err := conn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("receive direct UDP: %v", err)
	}
	return src, append([]byte(nil), buf[:n]...)
}

func udpDirectIPv4(t *testing.T, addr *net.UDPAddr) [4]byte {
	t.Helper()
	ip := addr.IP.To4()
	if ip == nil {
		t.Fatalf("destination address %s is not IPv4", addr.IP)
	}
	var out [4]byte
	copy(out[:], ip)
	return out
}

// TestUDPDirectSocketLazyCreationAndDestinations checks that one association
// opens its direct UDP socket only for the first direct datagram, reuses the
// same wildcard socket for several direct IPv4 addresses and ports, reports
// each reply's actual source address, and closes the socket with the
// association after the last application endpoint closes.
func TestUDPDirectSocketLazyCreationAndDestinations(t *testing.T) {
	for _, tt := range []struct {
		name           string
		initialDefault bool
	}{
		{name: "explicit destination"},
		{name: "initial direct default", initialDefault: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			targets := []*net.UDPConn{
				udpTestListenUDP(t, net.IPv4(127, 0, 0, 1)),
				udpTestListenUDP(t, net.IPv4(127, 0, 0, 1)),
				udpTestListenUDP(t, net.IPv4(127, 0, 0, 2)),
			}
			c := config.Defaults()
			c.LocalNets = []config.LocalNet{{
				IP: net.IPv4(127, 0, 0, 0).To4(), Mask: net.IPv4(255, 0, 0, 0).To4(),
			}}
			// A direct route must work without any proxy configuration.
			c.Proxies = nil

			initialIP, initialPort := [4]byte{}, 0
			if tt.initialDefault {
				first := targets[0].LocalAddr().(*net.UDPAddr)
				initialIP, initialPort = udpDirectIPv4(t, first), first.Port
			}
			a, app, s := udpTestNewAssociationTo(t, c, nil, initialIP, initialPort)
			if direct := udpDirectSocket(a); direct != nil {
				t.Fatal("direct UDP socket was created before the first direct datagram")
			}
			appConn := udpTestAppConn(t, app)

			var direct *net.UDPConn
			for i, target := range targets {
				local := target.LocalAddr().(*net.UDPAddr)
				destIP := udpDirectIPv4(t, local)
				flags, frameIP, framePort := byte(udpFlagDest), destIP, uint16(local.Port)
				if i == 0 && tt.initialDefault {
					flags, frameIP, framePort = 0, [4]byte{}, 0
				}
				request := []byte(fmt.Sprintf("direct-request-%d", i))
				udpTestAppSend(t, appConn, protocolTestFrame(flags, 0, framePort, frameIP, request))

				brokerAddr, gotRequest := udpDirectRecv(t, target)
				if !bytes.Equal(gotRequest, request) {
					t.Fatalf("target %d requested payload = %q, want %q", i, gotRequest, request)
				}
				gotDirect := udpDirectSocket(a)
				if gotDirect == nil {
					t.Fatalf("direct UDP socket missing after datagram %d", i)
				}
				if direct == nil {
					direct = gotDirect
					localDirect := direct.LocalAddr().(*net.UDPAddr)
					if localDirect.IP.To4() == nil || !localDirect.IP.IsUnspecified() || localDirect.Port == 0 {
						t.Fatalf("direct UDP socket local address = %v, want wildcard IPv4 with a non-zero port", localDirect)
					}
				} else if gotDirect != direct {
					t.Fatalf("direct destination %d replaced the association's direct UDP socket", i)
				}
				if relay := udpRelaySocket(a); relay != nil {
					t.Fatal("direct-only association unexpectedly created a relay UDP socket")
				}

				reply := []byte(fmt.Sprintf("direct-reply-%d", i))
				if _, err := target.WriteToUDP(reply, brokerAddr); err != nil {
					t.Fatal(err)
				}
				flags, reserved, port, ip, gotReply := protocolTestDecodeFrame(t, udpTestAppRecv(t, appConn))
				if flags != 0 || reserved != 0 {
					t.Fatalf("reply %d flags/reserved = %#x/%#x, want 0/0", i, flags, reserved)
				}
				if ip != destIP || port != uint16(local.Port) {
					t.Fatalf("reply %d source = %v:%d, want %v:%d", i, ip, port, destIP, local.Port)
				}
				if !bytes.Equal(gotReply, reply) {
					t.Fatalf("reply %d payload = %q, want %q", i, gotReply, reply)
				}
			}

			// The response frame reports the actual UDP sender, not the
			// destination stored in the request frame.
			responder := udpTestListenUDP(t, net.IPv4(127, 0, 0, 2))
			responderAddr := responder.LocalAddr().(*net.UDPAddr)
			request := []byte("different-source-request")
			udpTestAppSend(t, appConn, protocolTestFrame(udpFlagDest, 0,
				uint16(targets[0].LocalAddr().(*net.UDPAddr).Port), [4]byte{127, 0, 0, 1}, request))
			brokerAddr, gotRequest := udpDirectRecv(t, targets[0])
			if !bytes.Equal(gotRequest, request) {
				t.Fatalf("different-source request payload = %q, want %q", gotRequest, request)
			}
			reply := []byte("from-different-source")
			if _, err := responder.WriteToUDP(reply, brokerAddr); err != nil {
				t.Fatal(err)
			}
			flags, reserved, port, ip, gotReply := protocolTestDecodeFrame(t, udpTestAppRecv(t, appConn))
			wantIP := udpDirectIPv4(t, responderAddr)
			if flags != 0 || reserved != 0 || ip != wantIP || port != uint16(responderAddr.Port) || !bytes.Equal(gotReply, reply) {
				t.Fatalf("different-source reply frame = flags %#x reserved %#x %v:%d %q, want %v:%d %q",
					flags, reserved, ip, port, gotReply, wantIP, responderAddr.Port, reply)
			}
			if got := udpDirectSocket(a); got != direct {
				t.Fatal("different-source reply replaced the direct UDP socket")
			}

			// Closing the last application endpoint descriptor ends the
			// association and closes its direct UDP socket.
			if err := appConn.Close(); err != nil {
				t.Fatal(err)
			}
			if err := app.Close(); err != nil {
				t.Fatal(err)
			}
			udpTestWaitAssocWG(t, s)
			if n := udpTestAssociationCount(s); n != 0 {
				t.Fatalf("registered associations after application EOF = %d, want 0", n)
			}
			if !errors.Is(a.ctx.Err(), context.Canceled) {
				t.Fatalf("association context after application EOF = %v, want context canceled", a.ctx.Err())
			}
			if got := udpDirectSocket(a); got != nil {
				t.Fatal("association still references its direct UDP socket after close")
			}
			if _, err := direct.WriteToUDP([]byte("closed"), targets[0].LocalAddr().(*net.UDPAddr)); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("direct UDP socket write after application EOF = %v, want closed socket", err)
			}
		})
	}
}

// TestUDPDirectSocketClosedWithAssociation checks the explicit association
// close path for a direct-only association and its direct UDP socket.
func TestUDPDirectSocketClosedWithAssociation(t *testing.T) {
	c := config.Defaults()
	c.LocalNets = []config.LocalNet{{
		IP: net.IPv4(127, 0, 0, 0).To4(), Mask: net.IPv4(255, 0, 0, 0).To4(),
	}}
	c.Proxies = nil
	target := udpTestListenUDP(t, net.IPv4(127, 0, 0, 1))
	local := target.LocalAddr().(*net.UDPAddr)
	ip := udpDirectIPv4(t, local)
	a, app, s := udpTestNewAssociationTo(t, c, nil, ip, local.Port)
	appConn := udpTestAppConn(t, app)
	if direct := udpDirectSocket(a); direct != nil {
		t.Fatal("direct UDP socket was created before the first direct datagram")
	}

	udpTestAppSend(t, appConn, protocolTestFrame(0, 0, 0, [4]byte{}, []byte("before-close")))
	protocolTestRecvUDP(t, target, []byte("before-close"))
	direct := udpDirectSocket(a)
	if direct == nil {
		t.Fatal("direct UDP socket missing after delivery")
	}

	a.close()
	udpTestWaitAssocWG(t, s)
	if n := udpTestAssociationCount(s); n != 0 {
		t.Fatalf("registered associations after close = %d, want 0", n)
	}
	if !errors.Is(a.ctx.Err(), context.Canceled) {
		t.Fatalf("association context after close = %v, want context canceled", a.ctx.Err())
	}
	if got := udpDirectSocket(a); got != nil {
		t.Fatal("association still references its direct UDP socket after close")
	}
	if _, err := direct.WriteToUDP(nil, local); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("direct UDP socket write after close = %v, want closed socket", err)
	}
}

// TestUDPProxyOnlyAssociationHasNoDirectSocket verifies that neither an
// initial proxied destination nor explicit proxied datagrams create a direct
// UDP socket on the association.
func TestUDPProxyOnlyAssociationHasNoDirectSocket(t *testing.T) {
	for _, tt := range []struct {
		name           string
		initialDefault bool
	}{
		{name: "explicit destination"},
		{name: "initial proxy default", initialDefault: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := udpTestStartRelayProxy(t)
			c := p.config
			c.LocalNets = nil
			destIP := [4]byte{203, 0, 113, 10}
			const destPort = 5353
			initialIP, initialPort := [4]byte{}, 0
			if tt.initialDefault {
				initialIP, initialPort = destIP, destPort
			}
			a, app, _ := udpTestNewAssociationTo(t, c, nil, initialIP, initialPort)
			if direct := udpDirectSocket(a); direct != nil {
				t.Fatal("proxy-only association created a direct UDP socket at setup")
			}
			appConn := udpTestAppConn(t, app)

			flags, frameIP, framePort := byte(udpFlagDest), destIP, uint16(destPort)
			if tt.initialDefault {
				flags, frameIP, framePort = 0, [4]byte{}, 0
			}
			udpTestAppSend(t, appConn, protocolTestFrame(flags, 0, framePort, frameIP, []byte("via-proxy")))
			udpTestWaitControl(t, p.control)
			relaySrc := udpTestRelayDatagram(t, p.relay, "203.0.113.10", destPort, []byte("via-proxy"))
			if direct := udpDirectSocket(a); direct != nil {
				t.Fatal("proxied datagram created a direct UDP socket")
			}
			if got := p.dials.Load(); got != 1 {
				t.Fatalf("proxy connections = %d, want 1", got)
			}

			if _, err := p.relay.WriteToUDP(socks5UDPDatagram("203.0.113.10", destPort, []byte("proxy-reply")), relaySrc); err != nil {
				t.Fatal(err)
			}
			flags, reserved, port, ip, payload := protocolTestDecodeFrame(t, udpTestAppRecv(t, appConn))
			if flags != 0 || reserved != 0 || ip != destIP || port != destPort || !bytes.Equal(payload, []byte("proxy-reply")) {
				t.Fatalf("relay reply frame = flags %#x reserved %#x %v:%d %q", flags, reserved, ip, port, payload)
			}
			if direct := udpDirectSocket(a); direct != nil {
				t.Fatal("relay reply created a direct UDP socket")
			}
		})
	}
}
