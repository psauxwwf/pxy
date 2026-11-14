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

	"github.com/haad/proxychains/internal/config"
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

// Tunnel performs exactly one handshake without reading any payload bytes.
func Tunnel(conn net.Conn, p config.Proxy, host string, port int, timeout time.Duration) error {
	if len(host) == 0 || len(host) > 255 || strings.ContainsAny(host, "\x00\r\n") {
		return fmt.Errorf("invalid destination hostname")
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
				if len(status) < 2 || !strings.HasPrefix(status[0], "HTTP/1.") || status[1] != "200" {
					return fmt.Errorf("HTTP CONNECT denied")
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
		if reply[0] != 0 || reply[1] != 90 {
			return fmt.Errorf("SOCKS4 CONNECT denied")
		}
		return nil
	case "socks5":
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
		if reply[0] != 5 || (reply[1] != 0 && reply[1] != 2) || (reply[1] == 2 && p.User == "") {
			return fmt.Errorf("SOCKS5 rejected authentication methods")
		}
		if reply[1] == 2 {
			auth := append([]byte{1, byte(len(p.User))}, p.User...)
			auth = append(append(auth, byte(len(p.Password))), p.Password...)
			if err := writeAll(conn, auth); err != nil {
				return err
			}
			reply, err = read(conn, 2)
			if err != nil {
				return err
			}
			if reply[0] != 1 || reply[1] != 0 {
				return fmt.Errorf("SOCKS5 authentication failed")
			}
		}
		req := []byte{5, 1, 0}
		if ip := net.ParseIP(host).To4(); ip != nil {
			req = append(append(req, 1), ip...)
		} else {
			req = append(append(req, 3, byte(len(host))), host...)
		}
		req = binary.BigEndian.AppendUint16(req, uint16(port))
		if err := writeAll(conn, req); err != nil {
			return err
		}
		reply, err = read(conn, 4)
		if err != nil {
			return err
		}
		if reply[0] != 5 || reply[1] != 0 || reply[2] != 0 {
			return fmt.Errorf("SOCKS5 CONNECT denied")
		}
		size := 0
		switch reply[3] {
		case 1:
			size = 4
		case 4:
			size = 16
		case 3:
			b, err := read(conn, 1)
			if err != nil {
				return err
			}
			size = int(b[0])
		default:
			return fmt.Errorf("invalid SOCKS5 address type")
		}
		_, err = read(conn, size+2)
		return err
	default:
		return fmt.Errorf("unknown proxy type %q", p.Type)
	}
}

// Dial retries only failed proxy hops, never a rejected final destination.
// Each attempt gets a new socket, so a failed tunnel cannot contaminate retries.
func Dial(ctx context.Context, c config.Config, host string, port int) (net.Conn, error) {
	candidates := append([]config.Proxy(nil), c.Proxies...)
	var lastErr error
	for len(candidates) > 0 {
		path := candidates
		if c.Mode == "random" {
			if len(candidates) < c.ChainLen {
				break
			}
			order := rand.Perm(len(candidates))
			path = make([]config.Proxy, c.ChainLen)
			for i := range path {
				path[i] = candidates[order[i]]
			}
		}
		conn, failed, err := attempt(ctx, c, path, host, port)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if c.Mode == "strict" || failed < 0 || ctx.Err() != nil {
			return nil, err
		}
		bad := path[failed]
		for i, p := range candidates {
			if p == bad {
				candidates = append(candidates[:i], candidates[i+1:]...)
				break
			}
		}
	}
	if lastErr == nil {
		lastErr = errors.New("not enough proxies")
	}
	return nil, fmt.Errorf("chain unavailable: %w", lastErr)
}

func attempt(ctx context.Context, c config.Config, path []config.Proxy, host string, port int) (net.Conn, int, error) {
	if len(path) == 0 {
		return nil, -1, errors.New("empty proxy chain")
	}
	dialer := net.Dialer{Timeout: c.ConnectTimeout, KeepAlive: -1}
	conn, err := dialer.DialContext(ctx, "tcp4", path[0].Address())
	if err != nil {
		return nil, 0, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	for i, p := range path {
		nextHost, nextPort := host, port
		failed := -1
		if i+1 < len(path) {
			nextHost, nextPort = path[i+1].Host, path[i+1].Port
			failed = i + 1
		}
		if err := Tunnel(conn, p, nextHost, nextPort, c.ReadTimeout); err != nil {
			conn.Close()
			return nil, failed, fmt.Errorf("%s: %w", p.Address(), err)
		}
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		conn.Close()
		return nil, -1, err
	}
	if err := ctx.Err(); err != nil {
		conn.Close()
		return nil, -1, err
	}
	return conn, -1, nil
}
