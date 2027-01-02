// Package shadowsockstest starts loopback Shadowsocks servers for tests.
package shadowsockstest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"

	sshadows "github.com/sagernet/sing-shadowsocks"
	"github.com/sagernet/sing-shadowsocks/shadowaead"
	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Server is a Shadowsocks server on a loopback ephemeral port.
type Server struct {
	listener net.Listener
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	mu       sync.Mutex
	closed   bool
	conns    map[net.Conn]struct{}
}

// NewServer starts a server for method/password. If backend is non-empty, every
// decrypted connection is relayed to that fixed backend. If backend is empty,
// the requested destination from the Shadowsocks metadata is used. observe,
// when non-nil, receives each requested destination as host:port before
// relaying and may be called concurrently.
func NewServer(method, password, backend string, observe func(string)) (*Server, error) {
	var svc sshadows.Service
	var err error
	if slices.Contains(shadowaead.List, method) {
		svc, err = shadowaead.NewService(method, nil, password, 0, &relayHandler{backend: backend, observe: observe})
		if err != nil {
			return nil, err
		}
	} else if slices.Contains(shadowaead_2022.List, method) {
		svc, err = shadowaead_2022.NewServiceWithPassword(method, password, 0, &relayHandler{backend: backend, observe: observe}, nil)
		if err != nil {
			return nil, err
		}
	} else {
		return nil, fmt.Errorf("unsupported shadowsocks method %q", method)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{listener: ln, cancel: cancel, conns: make(map[net.Conn]struct{})}
	s.wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			if s.closed {
				s.mu.Unlock()
				c.Close()
				return
			}
			s.conns[c] = struct{}{}
			s.mu.Unlock()
			s.wg.Go(func() {
				defer func() {
					c.Close()
					s.mu.Lock()
					delete(s.conns, c)
					s.mu.Unlock()
				}()
				_ = svc.NewConnection(ctx, c, M.Metadata{Source: M.SocksaddrFromNet(c.RemoteAddr())})
			})
		}
	})
	return s, nil
}

// Address returns the server's host:port.
func (s *Server) Address() string { return s.listener.Addr().String() }

// Close closes the listener and active connections, then waits for handlers.
func (s *Server) Close() error {
	err := s.listener.Close()
	s.cancel()
	s.mu.Lock()
	s.closed = true
	for c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	return err
}

// relayHandler is a shadowsocks.Handler that forwards every decrypted
// connection to a fixed backend or to the requested destination.
type relayHandler struct {
	backend string
	observe func(string)
}

func (h *relayHandler) NewConnection(ctx context.Context, conn net.Conn, metadata M.Metadata) error {
	// The protocol connection may hold mutable reader/writer state. Close it
	// only after both copy goroutines have stopped using that state.
	defer conn.Close()
	if h.observe != nil {
		h.observe(metadata.Destination.String())
	}

	var dialer net.Dialer
	var backend string
	if h.backend == "" || h.backend == "auto" {
		backend = metadata.Destination.String()
	} else {
		backend = h.backend
	}
	upstream, err := dialer.DialContext(ctx, "tcp4", backend)
	if err != nil {
		return err
	}
	defer upstream.Close()

	socket := underlyingConn(conn)
	stop := context.AfterFunc(ctx, func() { socket.Close(); upstream.Close() })
	defer stop()
	copyHalf := func(dst, src net.Conn) {
		// A stream's WriterTo can return io.EOF directly from io.Copy.
		if _, err := io.Copy(dst, src); err != nil && !errors.Is(err, io.EOF) {
			socket.Close()
			upstream.Close()
			return
		}
		if err := closeWrite(dst); err != nil {
			socket.Close()
			upstream.Close()
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		copyHalf(upstream, conn)
	}()
	copyHalf(conn, upstream)
	<-done
	return nil
}

// The underlying socket is safe to close concurrently with protocol reads
// and writes, unlike some Shadowsocks connection wrappers.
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

func closeWrite(conn net.Conn) error {
	for {
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			return cw.CloseWrite()
		}
		u, ok := conn.(interface{ Upstream() any })
		if !ok {
			return nil
		}
		up, ok := u.Upstream().(net.Conn)
		if !ok {
			return nil
		}
		conn = up
	}
}

func (h *relayHandler) NewPacket(context.Context, N.PacketConn, *buf.Buffer, M.Metadata) error {
	return nil
}

func (h *relayHandler) NewPacketConnection(context.Context, N.PacketConn, M.Metadata) error {
	return nil
}

func (h *relayHandler) NewError(context.Context, error) {}
