package broker

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"

	"pxy/internal/chain"
)

const udpDNSPort = 53

// dnsOverTCP reports whether proxied UDP datagrams to port should travel as
// DNS-over-TCP over an ordinary CONNECT chain connection. It is enabled by
// default; dns.tcp: false makes a single SOCKS5 hop use UDP ASSOCIATE instead,
// while chains that cannot use UDP ASSOCIATE (HTTP, SOCKS4, raw or multiple
// hops) still use DNS-over-TCP for port 53.
func (s *Server) dnsOverTCP(port int) bool {
	if port != udpDNSPort {
		return false
	}
	if s.config.DNSOverTCP {
		return true
	}
	if len(s.config.Proxies) == 0 {
		return false
	}
	return len(s.config.Proxies) != 1 || s.config.Proxies[0].Type != "socks5"
}

// startDNSOverTCP exchanges one application DNS datagram asynchronously. The
// payload is copied because readApp reuses its receive buffer for the next
// frame. The association's wait group covers the whole exchange so teardown
// cannot return while a query still owns a connection.
func (a *udpAssociation) startDNSOverTCP(host string, port int, payload []byte) {
	if a.ctx.Err() != nil {
		return
	}
	data := append([]byte(nil), payload...)
	a.server.assocWG.Go(func() { a.exchangeDNSOverTCP(host, port, data) })
}

// exchangeDNSOverTCP sends one DNS message using the DNS-over-TCP 2-byte
// big-endian length prefix over chain.Dial, then writes the framed response to
// the application. The application-visible source follows the UDP relay rules:
// literal IPv4 destinations use the rewritten destination with reverse DNAT,
// while synthetic hostname destinations keep their synthetic source.
func (a *udpAssociation) exchangeDNSOverTCP(host string, port int, payload []byte) {
	c := a.server.config
	timeout := requestTimeout(c.ConnectTimeout, c.ReadTimeout, len(c.Proxies))
	ctx, cancel := context.WithTimeout(a.ctx, timeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return
	}
	conn, err := chain.DialWithObserver(ctx, c, host, port, a.server.logDialAttempt)
	if err != nil {
		if a.ctx.Err() == nil {
			a.server.logDatagram(err, host, port, "proxy")
		}
		return
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := conn.SetDeadline(time.Now().Add(c.ReadTimeout)); err != nil {
		if a.ctx.Err() == nil {
			a.server.logDatagram(err, host, port, "proxy")
		}
		return
	}
	if err := writeDNSOverTCP(conn, payload); err != nil {
		if a.ctx.Err() == nil {
			a.server.logDatagram(err, host, port, "proxy")
		}
		return
	}
	response, err := readDNSOverTCP(conn)
	if err != nil {
		if a.ctx.Err() == nil {
			a.server.logDatagram(err, host, port, "proxy")
		}
		return
	}
	if len(response) > udpMaxPayload {
		// DNS-over-TCP can carry up to 65535 bytes, but the application's
		// UDP socket cannot receive more than 65507: drop rather than
		// truncate or emit a frame the shim would reject as malformed.
		a.server.logDatagram(fmt.Errorf("DNS-over-TCP response length %d exceeds UDP payload limit %d", len(response), udpMaxPayload), host, port, "proxy")
		return
	}
	if a.ctx.Err() != nil {
		return
	}
	ip, ok := a.server.responseIP(host)
	if !ok {
		return
	}
	if net.ParseIP(host).To4() != nil {
		ip, port = a.server.reverseDNAT(ip, port)
	}
	a.writeResponse(ip, port, response)
}

func writeDNSOverTCP(w io.Writer, msg []byte) error {
	if len(msg) > 0xffff {
		return fmt.Errorf("DNS message length %d exceeds TCP framing limit", len(msg))
	}
	var header [2]byte
	binary.BigEndian.PutUint16(header[:], uint16(len(msg)))
	if err := writeFull(w, header[:]); err != nil {
		return err
	}
	return writeFull(w, msg)
}

func readDNSOverTCP(r io.Reader) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	length := int(binary.BigEndian.Uint16(header[:]))
	if length == 0 {
		return []byte{}, nil
	}
	msg := make([]byte, length)
	if _, err := io.ReadFull(r, msg); err != nil {
		return nil, err
	}
	return msg, nil
}

func writeFull(w io.Writer, b []byte) error {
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
