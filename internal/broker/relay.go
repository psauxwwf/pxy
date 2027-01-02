// Package broker owns configuration and DNS state outside the injected process.
package broker

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
)

// handoff duplicates target's socket for SCM_RIGHTS delivery. A plain TCP
// socket is passed directly. Any other stream — a Shadowsocks tunnel — must
// stay in the broker: the application receives one end of a loopback TCP
// pair and the broker copies payload between it and the stream.
func (s *Server) handoff(ctx context.Context, target net.Conn) (*os.File, error) {
	if tcp, ok := target.(*net.TCPConn); ok {
		file, err := tcp.File()
		target.Close()
		return file, err
	}
	return s.relay(ctx, target)
}

// relay returns a duplicate of the application side of a loopback TCP pair
// bridged to upstream and starts the bridge on the server's relay group.
func (s *Server) relay(ctx context.Context, upstream net.Conn) (*os.File, error) {
	lc := net.ListenConfig{KeepAliveConfig: net.KeepAliveConfig{Enable: false}}
	ln, err := lc.Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		upstream.Close()
		return nil, err
	}
	defer ln.Close()
	brokerSide, err := (&net.Dialer{KeepAlive: -1}).DialContext(ctx, "tcp4", ln.Addr().String())
	if err != nil {
		upstream.Close()
		return nil, err
	}
	// Accept only the connection this process just dialed; any other local
	// connection to the ephemeral port is closed.
	var app *net.TCPConn
	for app == nil {
		accepted, err := ln.Accept()
		if err != nil {
			brokerSide.Close()
			upstream.Close()
			return nil, err
		}
		if accepted.RemoteAddr().String() == brokerSide.LocalAddr().String() {
			app = accepted.(*net.TCPConn)
		} else {
			accepted.Close()
		}
	}
	file, err := app.File()
	app.Close()
	if err != nil {
		brokerSide.Close()
		upstream.Close()
		return nil, err
	}
	s.relays.Go(func() { s.bridge(ctx, brokerSide, upstream) })
	return file, nil
}

// bridge copies payload in both directions until both sides finish. EOF from
// one side is forwarded as a half-close so shutdown(SHUT_WR) reaches the
// destination; a read error tears the stream down.
func (s *Server) bridge(ctx context.Context, app, upstream net.Conn) {
	// Shadowsocks wrappers may not support Close concurrently with Read/Write.
	// Interrupt the copies through the socket, then close the wrapper once
	// both copies have exited.
	socket := underlyingConn(upstream)
	closeBoth := func() { app.Close(); socket.Close() }
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()
	defer app.Close()
	defer upstream.Close()
	// Some stream WriterTo implementations return io.EOF directly from
	// io.Copy; it still means the sending direction finished normally.
	var wg sync.WaitGroup
	wg.Go(func() {
		if _, err := io.Copy(upstream, app); err != nil && !errors.Is(err, io.EOF) {
			closeBoth()
			return
		}
		if err := closeWrite(upstream); err != nil {
			closeBoth()
		}
	})
	wg.Go(func() {
		if _, err := io.Copy(app, upstream); err != nil && !errors.Is(err, io.EOF) {
			if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
				s.logMessage("[pxy] relay failed", err)
			}
			closeBoth()
			return
		}
		if err := closeWrite(app); err != nil {
			closeBoth()
		}
	})
	wg.Wait()
}

func underlyingConn(conn net.Conn) net.Conn {
	for {
		u, ok := conn.(interface{ Upstream() any })
		if !ok {
			return conn
		}
		up, ok := u.Upstream().(net.Conn)
		if !ok {
			return conn
		}
		conn = up
	}
}

// closeWrite half-closes c, unwrapping Shadowsocks streams until it reaches
// a connection that supports sending FIN.
func closeWrite(c net.Conn) error {
	for {
		if cw, ok := c.(interface{ CloseWrite() error }); ok {
			return cw.CloseWrite()
		}
		u, ok := c.(interface{ Upstream() any })
		if !ok {
			return nil
		}
		up, ok := u.Upstream().(net.Conn)
		if !ok {
			return nil
		}
		c = up
	}
}
