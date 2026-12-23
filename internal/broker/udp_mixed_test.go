package broker

import (
	"bytes"
	"fmt"
	"net"
	"testing"

	"pxy/internal/config"
)

// TestUDPAlternatingDirectAndProxyRoutes sends interleaved datagrams through
// one association and one application endpoint descriptor. Only 127.0.0.1 is
// local, so 127.0.0.1:directPort is direct while 127.0.0.2:proxyPort must use
// the mock SOCKS5 relay even though both are loopback IPv4 addresses. Each
// direct or proxy request is acknowledged on its own route, and the test checks
// payloads, destinations, reply source headers and that no route receives the
// other route's traffic. The variants cover no initial default and an initial
// default on either route, with explicit-destination frames overriding it
// without replacing or disturbing the default.
func TestUDPAlternatingDirectAndProxyRoutes(t *testing.T) {
	directTargetIP := [4]byte{127, 0, 0, 1}
	proxyTargetIP := [4]byte{127, 0, 0, 2}
	const proxyHost = "127.0.0.2"
	for _, tt := range []struct {
		name           string
		initialDefault string
	}{
		{name: "no initial default", initialDefault: "none"},
		{name: "initial direct default", initialDefault: "direct"},
		{name: "initial proxy default", initialDefault: "proxy"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := udpTestStartRelayProxy(t)
			directTarget := udpTestListenUDP(t, net.IPv4(directTargetIP[0], directTargetIP[1], directTargetIP[2], directTargetIP[3]))
			proxyTarget := udpTestListenUDP(t, net.IPv4(proxyTargetIP[0], proxyTargetIP[1], proxyTargetIP[2], proxyTargetIP[3]))
			directAddr := directTarget.LocalAddr().(*net.UDPAddr)
			proxyAddr := proxyTarget.LocalAddr().(*net.UDPAddr)

			c := p.config
			c.LocalNets = []config.LocalNet{{
				IP: net.IPv4(127, 0, 0, 1).To4(), Mask: net.IPv4(255, 255, 255, 255).To4(),
			}}
			initialIP, initialPort := [4]byte{}, 0
			switch tt.initialDefault {
			case "direct":
				initialIP, initialPort = directTargetIP, directAddr.Port
			case "proxy":
				initialIP, initialPort = proxyTargetIP, proxyAddr.Port
			}

			a, app, _ := udpTestNewAssociationTo(t, c, nil, initialIP, initialPort)
			appConn := udpTestAppConn(t, app)
			if udpDirectSocket(a) != nil {
				t.Fatal("direct UDP socket was created at association setup")
			}

			var directSock *net.UDPConn
			controlReady := false
			sendDirect := func(useDefault bool, i int) {
				t.Helper()
				payload := []byte(fmt.Sprintf("direct-request-%d", i))
				flags, frameIP, framePort := byte(udpFlagDest), directTargetIP, uint16(directAddr.Port)
				if useDefault {
					flags, frameIP, framePort = 0, [4]byte{}, 0
				}
				udpTestAppSend(t, appConn, protocolTestFrame(flags, 0, framePort, frameIP, payload))

				brokerAddr, got := udpDirectRecv(t, directTarget)
				if !bytes.Equal(got, payload) {
					t.Fatalf("direct target payload = %q, want %q", got, payload)
				}
				gotSock := udpDirectSocket(a)
				if gotSock == nil {
					t.Fatalf("direct UDP socket missing after direct datagram %d", i)
				}
				if directSock == nil {
					directSock = gotSock
					local := directSock.LocalAddr().(*net.UDPAddr)
					if local.IP.To4() == nil || !local.IP.IsUnspecified() || local.Port == 0 {
						t.Fatalf("direct UDP socket local address = %v, want wildcard IPv4 with a non-zero port", local)
					}
				} else if gotSock != directSock {
					t.Fatalf("direct datagram %d replaced the association's direct UDP socket", i)
				}

				reply := []byte(fmt.Sprintf("direct-reply-%d", i))
				if _, err := directTarget.WriteToUDP(reply, brokerAddr); err != nil {
					t.Fatal(err)
				}
				flags, reserved, port, ip, gotReply := protocolTestDecodeFrame(t, udpTestAppRecv(t, appConn))
				if flags != 0 || reserved != 0 || ip != directTargetIP || port != uint16(directAddr.Port) || !bytes.Equal(gotReply, reply) {
					t.Fatalf("direct reply frame = flags %#x reserved %#x %v:%d %q, want %v:%d %q",
						flags, reserved, ip, port, gotReply, directTargetIP, directAddr.Port, reply)
				}
			}
			sendProxy := func(useDefault bool, i int) {
				t.Helper()
				payload := []byte(fmt.Sprintf("proxy-request-%d", i))
				flags, frameIP, framePort := byte(udpFlagDest), proxyTargetIP, uint16(proxyAddr.Port)
				if useDefault {
					flags, frameIP, framePort = 0, [4]byte{}, 0
				}
				udpTestAppSend(t, appConn, protocolTestFrame(flags, 0, framePort, frameIP, payload))
				if !controlReady {
					udpTestWaitControl(t, p.control)
					controlReady = true
				}
				relaySrc := udpTestRelayDatagram(t, p.relay, proxyHost, proxyAddr.Port, payload)
				if got := udpDirectSocket(a); got != directSock {
					t.Fatalf("proxied datagram %d changed direct UDP socket from %v to %v", i, directSock, got)
				}

				reply := []byte(fmt.Sprintf("proxy-reply-%d", i))
				if _, err := p.relay.WriteToUDP(socks5UDPDatagram(proxyHost, proxyAddr.Port, reply), relaySrc); err != nil {
					t.Fatal(err)
				}
				flags, reserved, port, ip, gotReply := protocolTestDecodeFrame(t, udpTestAppRecv(t, appConn))
				if flags != 0 || reserved != 0 || ip != proxyTargetIP || port != uint16(proxyAddr.Port) || !bytes.Equal(gotReply, reply) {
					t.Fatalf("proxy reply frame = flags %#x reserved %#x %v:%d %q, want %v:%d %q",
						flags, reserved, ip, port, gotReply, proxyTargetIP, proxyAddr.Port, reply)
				}
			}

			for i := range 4 {
				switch tt.initialDefault {
				case "direct":
					sendDirect(true, i)
					sendProxy(false, i)
				case "proxy":
					sendProxy(true, i)
					sendDirect(false, i)
				default:
					sendDirect(false, i)
					sendProxy(false, i)
				}
			}

			if !controlReady {
				t.Fatal("proxy route was never used")
			}
			if got := p.dials.Load(); got != 1 {
				t.Fatalf("SOCKS5 control connections = %d, want 1", got)
			}
			if got := udpDirectSocket(a); got == nil || got != directSock {
				t.Fatalf("final direct UDP socket = %v, want the unchanged %v", got, directSock)
			}
			// A direct-socket leak to the proxied destination would arrive at
			// proxyTarget; extra relay or direct traffic would be queued too.
			protocolTestExpectNoUDP(t, proxyTarget)
			protocolTestExpectNoUDP(t, directTarget)
			protocolTestExpectNoUDP(t, p.relay)
		})
	}
}
