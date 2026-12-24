// Package chain establishes proxy tunnels. It never relays application data.
package chain

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"strconv"
	"strings"
	"time"

	"pxy/internal/config"
)

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

func read(r io.Reader, n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}

func socks5Negotiate(conn net.Conn, p config.Proxy) error {
	// With credentials configured, offer both no-auth and username/password so a
	// server that does not require authentication may still select method 0.
	methods := []byte{5, 1, 0}
	if p.User != "" {
		methods = []byte{5, 2, 0, 2}
	}
	if err := writeAll(conn, methods); err != nil {
		return err
	}
	reply, err := read(conn, 2)
	if err != nil {
		return err
	}
	if reply[0] != 5 {
		return fmt.Errorf("SOCKS5 method reply has version %d, want 5", reply[0])
	}
	switch reply[1] {
	case 0:
		return nil
	case 2:
		if p.User == "" {
			return errors.New("SOCKS5 selected username/password authentication without configured credentials")
		}
	case 0xff:
		return errors.New("SOCKS5 no acceptable authentication method")
	default:
		return fmt.Errorf("SOCKS5 selected unsupported authentication method %d", reply[1])
	}
	auth := append([]byte{1, byte(len(p.User))}, p.User...)
	auth = append(append(auth, byte(len(p.Password))), p.Password...)
	if err := writeAll(conn, auth); err != nil {
		return err
	}
	reply, err = read(conn, 2)
	if err != nil {
		return err
	}
	if reply[0] != 1 {
		return fmt.Errorf("SOCKS5 authentication reply has version %d, want 1", reply[0])
	}
	if reply[1] != 0 {
		return fmt.Errorf("SOCKS5 authentication failed (status %d)", reply[1])
	}
	return nil
}

func socks5Address(host string, port int) []byte {
	req := []byte{5, 1, 0}
	if ip := net.ParseIP(host).To4(); ip != nil {
		req = append(append(req, 1), ip...)
	} else {
		req = append(append(req, 3, byte(len(host))), host...)
	}
	return binary.BigEndian.AppendUint16(req, uint16(port))
}

// readSOCKS5Address reads the ATYP, address and port fields of a SOCKS5 reply.
// RFC 1928 gives ATYP values 1, 3 and 4; any other value is rejected with an
// explicit error. A zero-length domain name (ATYP=3) is rejected because RFC
// 1928 requires a non-empty domain name.
func readSOCKS5Address(conn net.Conn, atyp byte) (string, int, error) {
	var host string
	switch atyp {
	case 1:
		b, err := read(conn, 4)
		if err != nil {
			return "", 0, fmt.Errorf("SOCKS5 IPv4 address: %w", err)
		}
		host = net.IP(b).String()
	case 4:
		b, err := read(conn, 16)
		if err != nil {
			return "", 0, fmt.Errorf("SOCKS5 IPv6 address: %w", err)
		}
		host = net.IP(b).String()
	case 3:
		b, err := read(conn, 1)
		if err != nil {
			return "", 0, fmt.Errorf("SOCKS5 domain address length: %w", err)
		}
		if b[0] == 0 {
			return "", 0, errors.New("SOCKS5 domain address has zero length")
		}
		name, err := read(conn, int(b[0]))
		if err != nil {
			return "", 0, fmt.Errorf("SOCKS5 domain address: %w", err)
		}
		host = string(name)
	default:
		return "", 0, fmt.Errorf("SOCKS5 unsupported address type %d", atyp)
	}
	b, err := read(conn, 2)
	if err != nil {
		return "", 0, fmt.Errorf("SOCKS5 address port: %w", err)
	}
	return host, int(binary.BigEndian.Uint16(b)), nil
}

// targetError marks a Tunnel failure attributable to the CONNECT target (the
// next proxy hop or the final destination) rather than to a handshake or
// authentication failure of the current proxy. Dial uses this distinction to
// drop only the hop responsible for the failure.
type targetError struct{ err error }

func (e *targetError) Error() string { return e.err.Error() }
func (e *targetError) Unwrap() error { return e.err }

func targetFailure(err error) error { return &targetError{err: err} }

func isTargetFailure(err error) bool {
	var te *targetError
	return errors.As(err, &te)
}

// Tunnel performs exactly one handshake without reading any payload bytes.
func Tunnel(conn net.Conn, p config.Proxy, host string, port int, timeout time.Duration) error {
	if len(host) == 0 || len(host) > 255 || strings.ContainsAny(host, "\x00\r\n") {
		return targetFailure(fmt.Errorf("invalid destination hostname"))
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	switch p.Type {
	case "raw":
		return nil
	case "http":
		address := net.JoinHostPort(host, strconv.Itoa(port))
		request := "CONNECT " + address + " HTTP/1.0\r\nHost: " + address + "\r\n"
		if p.User != "" {
			request += "Proxy-Authorization: Basic " +
				base64.StdEncoding.EncodeToString([]byte(p.User+":"+p.Password)) + "\r\n"
		}
		if err := writeAll(conn, []byte(request+"\r\n")); err != nil {
			return err
		}
		var header []byte
		for len(header) < 8192 {
			b, err := read(conn, 1)
			if err != nil {
				return err
			}
			header = append(header, b[0])
			if strings.HasSuffix(string(header), "\r\n\r\n") {
				status := strings.Fields(strings.SplitN(string(header), "\r\n", 2)[0])
				if len(status) < 2 || !strings.HasPrefix(status[0], "HTTP/1.") {
					return fmt.Errorf("HTTP CONNECT denied")
				}
				if status[1] != "200" {
					// 407 is an authentication failure of this proxy; other
					// non-200 statuses are failures to reach the target.
					if status[1] == "407" {
						return fmt.Errorf("HTTP CONNECT denied")
					}
					return targetFailure(fmt.Errorf("HTTP CONNECT denied"))
				}
				return nil
			}
		}
		return fmt.Errorf("HTTP CONNECT headers exceed 8192 bytes")
	case "socks4":
		req := []byte{4, 1, byte(port >> 8), byte(port)}
		ip := net.ParseIP(host).To4()
		if ip == nil {
			req = append(req, 0, 0, 0, 1)
		} else {
			req = append(req, ip...)
		}
		req = append(append(req, p.User...), 0)
		if ip == nil {
			req = append(append(req, host...), 0)
		}
		if err := writeAll(conn, req); err != nil {
			return err
		}
		reply, err := read(conn, 8)
		if err != nil {
			return err
		}
		if reply[0] != 0 {
			return fmt.Errorf("SOCKS4 CONNECT denied")
		}
		if reply[1] != 90 {
			return targetFailure(fmt.Errorf("SOCKS4 CONNECT denied"))
		}
		return nil
	case "socks5":
		if err := socks5Negotiate(conn, p); err != nil {
			return err
		}
		if err := writeAll(conn, socks5Address(host, port)); err != nil {
			return err
		}
		reply, err := read(conn, 4)
		if err != nil {
			return err
		}
		if reply[0] != 5 || reply[2] != 0 {
			return fmt.Errorf("SOCKS5 CONNECT denied")
		}
		if reply[1] != 0 {
			return targetFailure(fmt.Errorf("SOCKS5 CONNECT denied"))
		}
		_, _, err = readSOCKS5Address(conn, reply[3])
		return err
	default:
		return fmt.Errorf("unknown proxy type %q", p.Type)
	}
}

// UDPRelay is one live SOCKS5 UDP association. The TCP control connection must
// stay open for as long as datagrams are exchanged with Server.
type UDPRelay struct {
	Control net.Conn
	Server  *net.UDPAddr
}

// udpAssociateRequest encodes the SOCKS5 UDP ASSOCIATE request:
// VER=5, CMD=3, RSV=0, ATYP=1, 4 IPv4 bytes, 2 big-endian port bytes. Only a
// non-nil client supplies address and port, and the IPv4 address and port are
// encoded independently: an empty or IPv4-unspecified client IP leaves the
// address bytes zero, and a zero port leaves the port zero. A nil client
// encodes as the wildcard 0.0.0.0:0. Zero address bytes and/or a zero port
// tell the server to learn the client's UDP endpoint from the source of its
// first datagram. Only IPv4 client addresses are supported.
func udpAssociateRequest(client *net.UDPAddr) ([]byte, error) {
	var address [4]byte
	port := 0
	if client != nil {
		port = client.Port
		if port < 0 || port > 65535 {
			return nil, fmt.Errorf("SOCKS5 UDP ASSOCIATE client port %d out of range", port)
		}
		if len(client.IP) != 0 {
			ip := client.IP.To4()
			if ip == nil {
				return nil, fmt.Errorf("SOCKS5 UDP ASSOCIATE client address is not IPv4: %q", client.IP)
			}
			copy(address[:], ip)
		}
	}
	req := []byte{5, 3, 0, 1}
	req = append(req, address[:]...)
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	return req, nil
}

// udpRelayAddress turns the BND.ADDR/BND.PORT address from a UDP ASSOCIATE
// reply into a literal IPv4 relay address without performing DNS lookups:
//   - ATYP=1 IPv4: 0.0.0.0 (unspecified) falls back to proxyHost; any other
//     IPv4 is used as-is.
//   - ATYP=4 IPv6: only "::" (unspecified) falls back to proxyHost. Other IPv6
//     literals (including IPv4-mapped addresses) are rejected explicitly until
//     IPv6 relay support exists.
//   - ATYP=3 domain name: rejected explicitly instead of resolving it locally,
//     so a relay reply can never trigger an unexpected DNS query.
//
// proxyHost must be a numeric IPv4 address; callers resolve a configured
// hostname through the established TCP connection before calling this helper.
// It is parsed with net.ParseIP and never resolved here.
func udpRelayAddress(atyp byte, host, proxyHost string) (net.IP, error) {
	fallback := func() (net.IP, error) {
		ip := net.ParseIP(proxyHost).To4()
		if ip == nil {
			return nil, fmt.Errorf("SOCKS5 UDP relay wildcard fallback host is not a numeric IPv4 address: %q", proxyHost)
		}
		return ip, nil
	}
	switch atyp {
	case 1:
		ip := net.ParseIP(host)
		if ip == nil || ip.To4() == nil {
			return nil, fmt.Errorf("SOCKS5 UDP relay IPv4 address is invalid: %q", host)
		}
		if ip.Equal(net.IPv4zero) {
			return fallback()
		}
		return ip.To4(), nil
	case 4:
		if net.ParseIP(host) == nil || host == "" {
			return nil, fmt.Errorf("SOCKS5 UDP relay IPv6 address is invalid: %q", host)
		}
		if host == "::" {
			return fallback()
		}
		return nil, fmt.Errorf("SOCKS5 UDP relay IPv6 address is not supported: %q", host)
	case 3:
		return nil, fmt.Errorf("SOCKS5 UDP relay hostname is not supported (no DNS lookup): %q", host)
	default:
		return nil, fmt.Errorf("SOCKS5 UDP relay has unsupported address type %d", atyp)
	}
}

// associateError replaces a handshake error with the context error when the
// context finished first. Cancellation closes the control connection through
// the context.AfterFunc hook, so the pending I/O only reports a generic
// "use of closed network connection" error; the context error is the actual
// cause and must stay recognizable to callers (errors.Is against
// context.Canceled or context.DeadlineExceeded).
func associateError(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	return err
}

// UDPAssociate opens a SOCKS5 UDP ASSOCIATE session. Only one SOCKS5 proxy hop
// can be used: standard UDP ASSOCIATE has no way to traverse HTTP, SOCKS4 or
// additional TCP-tunnelled proxy hops. The relay address follows the no-DNS
// policy in udpRelayAddress; a wildcard relay reply falls back to the proxy's
// resolved IPv4 address from the TCP connection. A context canceled before or
// during the dial and handshake is reported as the context error itself; the
// handshake deadline is governed by c.ReadTimeout and the dial by
// c.ConnectTimeout.
func UDPAssociate(ctx context.Context, c config.Config, client *net.UDPAddr) (*UDPRelay, error) {
	if len(c.Proxies) != 1 || c.Proxies[0].Type != "socks5" {
		return nil, errors.New("UDP proxying requires a single SOCKS5 proxy")
	}
	req, err := udpAssociateRequest(client)
	if err != nil {
		return nil, err
	}
	p := c.Proxies[0]
	dialer := net.Dialer{Timeout: c.ConnectTimeout, KeepAlive: -1}
	conn, err := dialer.DialContext(ctx, "tcp4", p.Address())
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	handedOff := false
	defer func() {
		if !handedOff {
			stop()
			conn.Close()
		}
	}()
	if err := conn.SetDeadline(time.Now().Add(c.ReadTimeout)); err != nil {
		return nil, associateError(ctx, err)
	}
	if err := socks5Negotiate(conn, p); err != nil {
		return nil, associateError(ctx, err)
	}
	if err := writeAll(conn, req); err != nil {
		return nil, associateError(ctx, err)
	}
	reply, err := read(conn, 4)
	if err != nil {
		return nil, associateError(ctx, fmt.Errorf("SOCKS5 UDP ASSOCIATE reply header: %w", err))
	}
	if reply[0] != 5 {
		return nil, fmt.Errorf("SOCKS5 UDP ASSOCIATE reply has version %d, want 5", reply[0])
	}
	if reply[2] != 0 {
		return nil, fmt.Errorf("SOCKS5 UDP ASSOCIATE reply has RSV %d, want 0", reply[2])
	}
	if reply[1] != 0 {
		return nil, fmt.Errorf("SOCKS5 UDP ASSOCIATE failed with REP %d", reply[1])
	}
	host, relayPort, err := readSOCKS5Address(conn, reply[3])
	if err != nil {
		return nil, associateError(ctx, err)
	}
	if relayPort == 0 {
		return nil, fmt.Errorf("SOCKS5 UDP relay has port zero")
	}
	proxyHost := p.Host
	if addr, ok := conn.RemoteAddr().(*net.TCPAddr); ok && addr.IP.To4() != nil {
		proxyHost = addr.IP.To4().String()
	}
	ip, err := udpRelayAddress(reply[3], host, proxyHost)
	if err != nil {
		return nil, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, associateError(ctx, err)
	}
	stop()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	handedOff = true
	return &UDPRelay{Control: conn, Server: &net.UDPAddr{IP: ip, Port: relayPort}}, nil
}

// Hop describes one proxy-chain hop for diagnostics. Err is nil when the hop
// connected successfully and non-nil when that hop failed.
type Hop struct {
	Proxy config.Proxy
	Err   error
}

// Dial retries only failed proxy hops, never a rejected final destination.
func Dial(ctx context.Context, c config.Config, host string, port int) (net.Conn, error) {
	return DialWithObserver(ctx, c, host, port, nil)
}

// DialWithObserver is Dial with an optional callback invoked as each proxy hop
// is established, reporting that proxy and whether the hop succeeded. ChainLen
// limits every attempt to that many hops: strict uses the first ChainLen
// proxies in order, dynamic uses up to ChainLen available proxies and
// replenishes from the remaining list after dropping a failed hop, and random
// picks ChainLen distinct proxies. A zero ChainLen means all configured proxies.
// Each attempt gets a new socket, so a failed tunnel cannot contaminate retries.
func DialWithObserver(ctx context.Context, c config.Config, host string, port int, observe func(Hop)) (net.Conn, error) {
	chainLen := c.ChainLen
	if chainLen == 0 {
		chainLen = len(c.Proxies)
	}
	candidates := append([]config.Proxy(nil), c.Proxies...)
	var lastErr error
loop:
	for len(candidates) > 0 {
		var path []config.Proxy
		var pathIdx []int
		switch c.Mode {
		case "strict", "dynamic":
			n := min(chainLen, len(candidates))
			path = candidates[:n]
			pathIdx = make([]int, n)
			for i := range pathIdx {
				pathIdx[i] = i
			}
		case "random":
			if len(candidates) < chainLen {
				break loop
			}
			order := rand.Perm(len(candidates))
			path = make([]config.Proxy, chainLen)
			pathIdx = make([]int, chainLen)
			for i := range path {
				pathIdx[i] = order[i]
				path[i] = candidates[order[i]]
			}
		default:
			return nil, fmt.Errorf("unknown chain mode %q", c.Mode)
		}
		conn, failed, err := attempt(ctx, c, path, host, port, observe)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if c.Mode == "strict" || failed < 0 || ctx.Err() != nil {
			return nil, err
		}
		i := pathIdx[failed]
		candidates = append(candidates[:i], candidates[i+1:]...)
	}
	if lastErr == nil {
		lastErr = errors.New("not enough proxies")
	}
	return nil, fmt.Errorf("chain unavailable: %w", lastErr)
}

func attempt(ctx context.Context, c config.Config, path []config.Proxy, host string, port int, observe func(Hop)) (net.Conn, int, error) {
	if len(path) == 0 {
		return nil, -1, errors.New("empty proxy chain")
	}
	dialer := net.Dialer{Timeout: c.ConnectTimeout, KeepAlive: -1}
	conn, err := dialer.DialContext(ctx, "tcp4", path[0].Address())
	if err != nil {
		if observe != nil {
			observe(Hop{Proxy: path[0], Err: err})
		}
		return nil, 0, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	handedOff := false
	defer func() {
		if !handedOff {
			stop()
			conn.Close()
		}
	}()
	for i, p := range path {
		nextHost, nextPort := host, port
		last := i+1 == len(path)
		if !last {
			nextHost, nextPort = path[i+1].Host, path[i+1].Port
		}
		if err := Tunnel(conn, p, nextHost, nextPort, c.ReadTimeout); err != nil {
			if observe != nil {
				observe(Hop{Proxy: p, Err: err})
			}
			// A target failure is attributable to the next hop, or to the
			// final destination for the last hop. Any other failure belongs to
			// the current proxy's own handshake or connection.
			failed := i
			if isTargetFailure(err) {
				if last {
					failed = -1
				} else {
					failed = i + 1
				}
			}
			return nil, failed, fmt.Errorf("%s: %w", p.Address(), err)
		}
		if observe != nil {
			observe(Hop{Proxy: p})
		}
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, -1, err
	}
	stop()
	if err := ctx.Err(); err != nil {
		return nil, -1, err
	}
	handedOff = true
	return conn, -1, nil
}
