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
