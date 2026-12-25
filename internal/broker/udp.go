package broker

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
)

const (
	// udpHeaderSize is the fixed header of every frame on the Unix
	// SOCK_SEQPACKET association socketpair:
	// [flags:1, reserved:1, port:2 big-endian, IPv4:4] + payload.
	udpHeaderSize = 8

	// udpFlagDest marks an application -> broker frame whose header carries an
	// explicit datagram destination (IPv4 and non-zero port) instead of the
	// association default. With this bit clear the broker ignores the header
	// port/IPv4 and uses the association default. Broker -> application frames
	// always carry the source IPv4/port and set flags to 0. Only bit 0 is
	// defined; any other flag bit makes an application frame malformed.
	udpFlagDest = 1

	// udpFlagError is reserved for a possible future broker -> application error
	// frame, separate from data frames. It is not emitted or accepted in
	// protocol v1: both the broker and shim still accept only flags 0 and
	// udpFlagDest, and the format must change on both sides together. Reserved
	// layout: flags = 2, reserved = 0, port/IPv4 = the failed datagram's
	// destination (both zero for an association-level error), payload =
	// [errno:4 big-endian]; see docs/udp-design.md Stage 4.6.
	udpFlagError = 2

	// udpMaxPayload is the largest application payload for a direct IPv4 UDP
	// datagram or a DNS-over-TCP reply (65 507 bytes). The largest valid IPC
	// frame is udpHeaderSize+udpMaxPayload = 65 515 bytes. Oversized direct
	// sends fail with EMSGSIZE rather than truncating; oversized DNS-over-TCP
	// replies are dropped rather than truncated.
	udpMaxPayload = 65507

	// udpMaxDatagram is the read/allocation ceiling for an IPC payload, not a
	// guaranteed payload limit for every route. The matching read buffer/frame
	// ceiling is udpHeaderSize+udpMaxDatagram = 65544 bytes, exceeding the
	// largest valid frame (65 515 bytes) with headroom; exact frame rules are
	// documented in docs/udp-design.md (Stage 4.5).
	udpMaxDatagram = 65536
)

// udpAssociation owns one application UDP socket routed to proxied
// DNS-over-TCP (port 53 only) or direct UDP destinations. Datagrams crossing
// the Unix socketpair are framed with an 8-byte header:
// [flags:1, reserved:1, port:2 BE, IPv4:4], followed by payload. The reserved
// byte must be zero in both directions. Application -> broker frames use flags
// 0 (association default destination; port/IPv4 ignored) or udpFlagDest
// (explicit destination; port must be non-zero). Broker -> application frames
// use flags 0, reserved 0, and always set the source IPv4/port reported by the
// DNS-over-TCP exchange or direct UDP socket.
//
// An association is created only by newUDPAssociation (ConnectUDP) and is
// never revived: close() is terminal (Stage 6.8). It cancels ctx before
// anything else, and the lazily created direct socket checks ctx first, so a
// closed association cannot create a socket or send another datagram.
type udpAssociation struct {
	server *Server
	id     uint64
	ctx    context.Context
	cancel context.CancelFunc
	app    *net.UnixConn

	defaultValid bool
	defaultIP    [4]byte
	defaultPort  int

	// Locking: closeOnce may acquire directMu, then server.mu, but releases
	// each before taking the next. Never call close while holding a resource
	// mutex or writeMu: a concurrent closeOnce may be waiting for it. In
	// particular, close must close app without taking writeMu, to unblock a
	// reply writer. See docs/udp-design.md, Stage 7.5.
	writeMu sync.Mutex

	directMu  sync.Mutex
	directUDP *net.UDPConn

	closeOnce sync.Once
}

// newUDPAssociation implements ConnectUDP. A zero port means no initial default
// destination (the IPv4 field is canonically zero and ignored), as sent by early
// socket() activation; a non-zero port is an initial default (ip, port) validated
// through destination() before the association is returned. Later peer changes
// are carried per datagram with udpFlagDest rather than by another ConnectUDP.
// On success the caller owns the returned application-end file; the association
// owns the independent broker-end connection until close. See Stage 7.1.
func (s *Server) newUDPAssociation(parent context.Context, ip [4]byte, port int) (*udpAssociation, *os.File, error) {
	return s.newUDPAssociationWithSocketOps(parent, ip, port, udpSocketOps{
		socketpair: syscall.Socketpair,
		bind:       syscall.Bind,
		newFile:    os.NewFile,
		fileConn:   net.FileConn,
	})
}

// udpSocketOps keeps setup failure injection local to a single association.
type udpSocketOps struct {
	socketpair func(int, int, int) ([2]int, error)
	bind       func(int, syscall.Sockaddr) error
	newFile    func(uintptr, string) *os.File
	fileConn   func(*os.File) (net.Conn, error)
}

func (s *Server) newUDPAssociationWithSocketOps(parent context.Context, ip [4]byte, port int, ops udpSocketOps) (*udpAssociation, *os.File, error) {
	hasDefault := port != 0
	if hasDefault {
		_, targetPort, _, err := s.destination(ip, port)
		if err != nil {
			return nil, nil, err
		}
		if targetPort == 0 {
			return nil, nil, errors.New("UDP destination has port zero")
		}
	}
	s.mu.Lock()
	if s.nextID == ^uint64(0) {
		s.mu.Unlock()
		return nil, nil, errors.New("UDP association identifiers exhausted")
	}
	s.nextID++
	id := s.nextID
	s.mu.Unlock()

	fds, err := ops.socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET, 0)
	if err != nil {
		return nil, nil, err
	}
	cleanup := func() {
		syscall.Close(fds[0])
		syscall.Close(fds[1])
	}
	if err := ops.bind(fds[0], &syscall.SockaddrUnix{Name: fmt.Sprintf("@pxy-u-%s-%d-a", s.token, id)}); err != nil {
		cleanup()
		return nil, nil, err
	}
	if err := ops.bind(fds[1], &syscall.SockaddrUnix{Name: fmt.Sprintf("@pxy-u-%s-%d-b", s.token, id)}); err != nil {
		cleanup()
		return nil, nil, err
	}
	appFile := ops.newFile(uintptr(fds[0]), "pxy-udp-app")
	brokerFile := ops.newFile(uintptr(fds[1]), "pxy-udp-broker")
	if appFile == nil || brokerFile == nil {
		if appFile != nil {
			appFile.Close()
		} else {
			syscall.Close(fds[0])
		}
		if brokerFile != nil {
			brokerFile.Close()
		} else {
			syscall.Close(fds[1])
		}
		return nil, nil, errors.New("cannot create UDP socketpair files")
	}
	conn, err := ops.fileConn(brokerFile)
	brokerFile.Close()
	if err != nil {
		appFile.Close()
		return nil, nil, err
	}
	appConn, ok := conn.(*net.UnixConn)
	if !ok {
		conn.Close()
		appFile.Close()
		return nil, nil, errors.New("unexpected UDP broker socket type")
	}

	ctx, cancel := context.WithCancel(parent)
	a := &udpAssociation{
		server: s, id: id, ctx: ctx, cancel: cancel, app: appConn,
		defaultValid: hasDefault, defaultIP: ip, defaultPort: port,
	}

	s.mu.Lock()
	// Check under s.mu so an association closed during setup is never
	// registered after removeUDP has already run.
	if err := a.ctx.Err(); err != nil {
		s.mu.Unlock()
		a.close()
		appFile.Close()
		return nil, nil, fmt.Errorf("UDP association is closed: %w", err)
	}
	s.associations[id] = a
	s.mu.Unlock()
	s.assocWG.Go(a.readApp)
	return a, appFile, nil
}

func (s *Server) removeUDP(id uint64) {
	s.mu.Lock()
	delete(s.associations, id)
	s.mu.Unlock()
}

func (s *Server) closeUDPAssociations() {
	s.mu.Lock()
	all := make([]*udpAssociation, 0, len(s.associations))
	for _, a := range s.associations {
		all = append(all, a)
	}
	s.mu.Unlock()
	for _, a := range all {
		a.close()
	}
}

// close is the single teardown path for application EOF, a failed reply write
// and broker shutdown. It runs once: cancel the context (the dead marker),
// close the application endpoint and the direct socket, then remove the
// association from the server. Nothing is re-created afterwards and no
// datagram is sent by another route.
func (a *udpAssociation) close() {
	a.closeOnce.Do(func() {
		a.cancel()
		if a.app != nil {
			a.app.Close()
		}
		a.directMu.Lock()
		if a.directUDP != nil {
			a.directUDP.Close()
			a.directUDP = nil
		}
		a.directMu.Unlock()
		a.server.removeUDP(a.id)
	})
}

func (a *udpAssociation) readApp() {
	defer a.close()
	buf := make([]byte, udpHeaderSize+udpMaxDatagram)
	for {
		n, err := a.app.Read(buf)
		if err != nil {
			return
		}
		if n < udpHeaderSize {
			continue
		}
		flags := buf[0]
		// Drop malformed frames: reserved must be zero and only udpFlagDest is
		// defined. A frame without an explicit destination falls back to the
		// association default; with no default it has nowhere to go.
		if buf[1] != 0 || (flags != 0 && flags != udpFlagDest) {
			continue
		}
		var ip [4]byte
		port := 0
		if flags == udpFlagDest {
			port = int(binary.BigEndian.Uint16(buf[2:4]))
			if port == 0 {
				continue
			}
			copy(ip[:], buf[4:8])
		} else if a.defaultValid {
			ip, port = a.defaultIP, a.defaultPort
		} else {
			continue
		}
		payload := buf[udpHeaderSize:n]
		host, targetPort, direct, err := a.server.destination(ip, port)
		if err != nil || targetPort == 0 {
			if err == nil {
				err = errors.New("UDP destination has port zero")
			}
			a.server.logDatagram(err, net.IP(ip[:]).String(), port, "routing")
			continue
		}
		if direct {
			if err := a.sendDirect(host, targetPort, payload); err != nil {
				a.server.logDatagram(err, host, targetPort, "direct")
			}
			continue
		}
		if a.server.dnsOverTCP(targetPort) {
			a.startDNSOverTCP(host, targetPort, payload)
			continue
		}
		// Proxied UDP is only supported for DNS port 53 (over TCP). Drop
		// other proxied datagrams without tearing down the association.
		a.server.logDatagram(fmt.Errorf("proxied UDP is only supported for DNS port %d (got %d)", udpDNSPort, targetPort), host, targetPort, "proxy")
	}
}

// enableUDPBroadcast sets SO_BROADCAST on conn, as Linux requires for sends to
// broadcast IPv4 destinations. It preserves the socket's existing nonblocking
// mode by using SyscallConn().Control only for the option call.
func enableUDPBroadcast(conn *net.UDPConn) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
	}); err != nil {
		return err
	}
	return sockErr
}

func (a *udpAssociation) sendDirect(host string, port int, payload []byte) error {
	ip := net.ParseIP(host).To4()
	if ip == nil {
		return fmt.Errorf("direct UDP destination is not IPv4: %q", host)
	}
	if len(payload) > udpMaxPayload {
		return syscall.EMSGSIZE
	}
	a.directMu.Lock()
	if err := a.ctx.Err(); err != nil {
		a.directMu.Unlock()
		return fmt.Errorf("UDP association is closed: %w", err)
	}
	if a.directUDP == nil {
		udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		if err != nil {
			a.directMu.Unlock()
			return err
		}
		// Linux requires SO_BROADCAST to send to 255.255.255.255 or a
		// directed broadcast address (WriteToUDP would otherwise fail
		// with EACCES). Enable it before publishing the socket and
		// starting its reader; a failure leaves directUDP nil so a later
		// direct datagram retries creation.
		if err := enableUDPBroadcast(udp); err != nil {
			udp.Close()
			a.directMu.Unlock()
			return fmt.Errorf("enable SO_BROADCAST on direct UDP socket: %w", err)
		}
		a.directUDP = udp
		a.server.assocWG.Go(func() { a.readDirect(udp) })
	}
	udp := a.directUDP
	a.directMu.Unlock()
	_, err := udp.WriteToUDP(payload, &net.UDPAddr{IP: ip, Port: port})
	return err
}

func (a *udpAssociation) readDirect(udp *net.UDPConn) {
	buf := make([]byte, udpMaxDatagram)
	for {
		n, src, err := udp.ReadFromUDP(buf)
		if err != nil {
			return
		}
		ip := src.IP.To4()
		if ip == nil {
			continue
		}
		var out [4]byte
		copy(out[:], ip)
		out, port := a.server.reverseDNAT(out, src.Port)
		a.writeResponse(out, port, buf[:n])
	}
}

// writeResponse sends a broker -> application frame. flags and reserved stay
// zero; IPv4 and port are always the datagram source (the DNS-over-TCP
// destination/synthetic address, or the UDP peer for direct replies), never an
// association default. The payload may be empty.
func (a *udpAssociation) writeResponse(ip [4]byte, port int, payload []byte) {
	frame := make([]byte, udpHeaderSize+len(payload))
	binary.BigEndian.PutUint16(frame[2:4], uint16(port))
	copy(frame[4:8], ip[:])
	copy(frame[udpHeaderSize:], payload)
	a.writeMu.Lock()
	_, err := a.app.Write(frame)
	a.writeMu.Unlock()
	if err != nil {
		a.close()
	}
}

// responseIP maps a DNS-over-TCP destination host to the four-byte IPv4 source
// in the broker -> application frame (Stage 9.7). A literal IPv4 is returned
// unchanged, even when the same text is also a synthetic hostname key, so the
// real IPv4 of a domain destination is never rewritten to the synthetic
// address or to 0.0.0.0. A hostname with an existing broker mapping (created
// by Lookup with ProxyDNS enabled) maps to that stable synthetic IPv4. An
// unknown hostname has no reverse mapping and an IPv6 literal has no IPv4
// representation, so both return ok=false: exchangeDNSOverTCP drops the reply
// rather than inventing a shared address (in particular 0.0.0.0 or one
// synthetic address for different unknown senders) or issuing a DNS lookup.
func (s *Server) responseIP(host string) ([4]byte, bool) {
	if parsed := net.ParseIP(host).To4(); parsed != nil {
		var out [4]byte
		copy(out[:], parsed)
		return out, true
	}
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	s.mu.Lock()
	ip, ok := s.names[name]
	s.mu.Unlock()
	return ip, ok
}

// reverseDNAT maps a reply source IPv4 and port back through a configured DNAT
// rule before it is written to the application frame (Stage 8.5). A rule's
// rewritten target matches when the source IPv4 equals the rule's To address
// and its port equals the effective rewritten port: ToPort when non-zero;
// otherwise FromPort for a port-specific rule (FromPort != 0), because forward
// Rewrite preserves that port; or any port for an address-only rule (both
// ports zero), because forward Rewrite preserves the incoming port. A matching
// source is mapped to the rule's From IPv4 and its FromPort when non-zero,
// otherwise the reply port is preserved. Port-specific rules are checked before
// address-only rules regardless of declaration order, with declaration order
// deciding within each class, mirroring forward Rewrite. The broker is
// stateless with no per-flow request/reply correlation, so when multiple rules
// share the same target the first rule in this order wins. With no matching
// rule the source is returned unchanged.
func (s *Server) reverseDNAT(ip [4]byte, port int) ([4]byte, int) {
	for _, specific := range []bool{true, false} {
		for _, d := range s.config.DNATs {
			if (d.FromPort != 0) != specific {
				continue
			}
			to := net.ParseIP(d.To).To4()
			if to == nil || [4]byte(to) != ip {
				continue
			}
			switch {
			case d.ToPort != 0:
				if port != d.ToPort {
					continue
				}
			case d.FromPort != 0:
				if port != d.FromPort {
					continue
				}
			}
			from := net.ParseIP(d.From).To4()
			if from == nil {
				continue
			}
			var out [4]byte
			copy(out[:], from)
			if d.FromPort != 0 {
				port = d.FromPort
			}
			return out, port
		}
	}
	return ip, port
}
