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
// local, so 127.0.0.1:directPort is direct while 127.0.0.2:53 must use
// DNS-over-TCP through the mock CONNECT proxy even though both are loopback
// IPv4 addresses. Each direct or proxy request is acknowledged on its own
// route, and the test checks payloads, destinations, reply source headers and
// that no route receives the other route's traffic. The variants cover no
// initial default and an initial default on either route, with
// explicit-destination frames overriding it without replacing or disturbing
// the default.
func TestUDPAlternatingDirectAndProxyRoutes(t *testing.T) {
	directTargetIP := [4]byte{127, 0, 0, 1}
	proxyTargetIP := [4]byte{127, 0, 0, 2}
	const proxyPort = 53
	for _, tt := range []struct {
		name           string
		initialDefault string
	}{
		{name: "no initial default", initialDefault: "none"},
		{name: "initial direct default", initialDefault: "direct"},
		{name: "initial proxy default", initialDefault: "proxy"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := udpDNSTestStart(t, "http", false)
			directTarget := udpTestListenUDP(t, net.IPv4(directTargetIP[0], directTargetIP[1], directTargetIP[2], directTargetIP[3]))
			directAddr := directTarget.LocalAddr().(*net.UDPAddr)

			c := p.config
			c.LocalNets = []config.LocalNet{{
				IP: net.IPv4(127, 0, 0, 1).To4(), Mask: net.IPv4(255, 255, 255, 255).To4(),
			}}
			initialIP, initialPort := [4]byte{}, 0
			switch tt.initialDefault {
			case "direct":
				initialIP, initialPort = directTargetIP, directAddr.Port
			case "proxy":
				initialIP, initialPort = proxyTargetIP, proxyPort
			}

			a, app, _ := udpTestNewAssociationTo(t, c, nil, initialIP, initialPort)
			appConn := udpTestAppConn(t, app)
			if udpDirectSocket(a) != nil {
				t.Fatal("direct UDP socket was created at association setup")
			}

			var directSock *net.UDPConn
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
				flags, frameIP, framePort := byte(udpFlagDest), proxyTargetIP, uint16(proxyPort)
				if useDefault {
					flags, frameIP, framePort = 0, [4]byte{}, 0
				}
				udpTestAppSend(t, appConn, protocolTestFrame(flags, 0, framePort, frameIP, payload))
				if got := udpDNSTestWaitTarget(t, p); got != "127.0.0.2:53" {
					t.Fatalf("HTTP CONNECT target = %q, want 127.0.0.2:53", got)
				}
				if got := udpDNSTestWaitQuery(t, p); !bytes.Equal(got, payload) {
					t.Fatalf("DNS-over-TCP query = %q, want %q", got, payload)
				}
				if got := udpDirectSocket(a); got != directSock {
					t.Fatalf("proxied datagram %d changed direct UDP socket from %v to %v", i, directSock, got)
				}

				reply := append([]byte("tcp:"), payload...)
				flags, reserved, port, ip, gotReply := protocolTestDecodeFrame(t, udpTestAppRecv(t, appConn))
				if flags != 0 || reserved != 0 || ip != proxyTargetIP || port != uint16(proxyPort) || !bytes.Equal(gotReply, reply) {
					t.Fatalf("proxy reply frame = flags %#x reserved %#x %v:%d %q, want %v:%d %q",
						flags, reserved, ip, port, gotReply, proxyTargetIP, proxyPort, reply)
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

			if got := p.accepted.Load(); got != 4 {
				t.Fatalf("proxy DNS-over-TCP connections = %d, want 4", got)
			}
			if got := udpDirectSocket(a); got == nil || got != directSock {
				t.Fatalf("final direct UDP socket = %v, want the unchanged %v", got, directSock)
			}
			protocolTestExpectNoUDP(t, directTarget)
		})
	}
}
