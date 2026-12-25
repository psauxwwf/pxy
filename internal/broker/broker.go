// Package broker owns configuration and DNS state outside the injected process.
// Protocol v1 uses fixed 264-byte messages; only successful Connect and
// ConnectUDP replies carry an SCM_RIGHTS descriptor. Integers use network byte
// order.
package broker

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"pxy/internal/chain"
	"pxy/internal/config"
)

const (
	// Version is the protocol version in byte 0 of every request. ConnectUDP
	// was added without bumping it; other versions get Failed.
	Version = 1

	// MessageSize is the fixed size of protocol v1 requests and replies in bytes.
	MessageSize = 264

	// Request opcodes.
	Connect    = 1
	Resolve    = 2
	Reverse    = 3
	ConnectUDP = 4
	Lifetime   = 5

	// Reply status values.
	OK     = 0
	Direct = 1
	Failed = 2
)

// Server owns shared DNS mappings and broker state for one launcher process.
type Server struct {
	config   config.Config
	logger   *slog.Logger
	printOut io.Writer
	printMu  sync.Mutex
	mu       sync.Mutex
	names    map[string][4]byte
	ips      map[[4]byte]string
	local    map[[4]byte]bool
	hosts    map[string][4]byte
	// lookupIP optionally replaces the system resolver for this server.
	lookupIP     func(context.Context, string, string) ([]net.IP, error)
	token        string
	nextID       uint64
	associations map[uint64]*udpAssociation
	assocWG      sync.WaitGroup
	lifetime     *lifetimeRegistry
}

func randomToken() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		now := time.Now().UnixNano()
		for i := range b {
			b[i] = byte(now >> (8 * i))
		}
	}
	const hex = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2], out[i*2+1] = hex[v>>4], hex[v&15]
	}
	return string(out)
}

// New creates a broker server for c. logger receives request diagnostics;
// nil discards them.
func New(c config.Config, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	s := &Server{config: c, logger: logger, printOut: os.Stderr,
		names: make(map[string][4]byte), ips: make(map[[4]byte]string),
		local: make(map[[4]byte]bool), hosts: make(map[string][4]byte), token: randomToken(),
		associations: make(map[uint64]*udpAssociation), lifetime: newLifetimeRegistry()}
	if f, err := os.Open("/etc/hosts"); err == nil {
		defer f.Close()
		s.loadHosts(f)
	}
	return s
}

func (s *Server) loadHosts(r io.Reader) {
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line, _, _ := strings.Cut(scanner.Text(), "#")
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ip := net.ParseIP(fields[0]).To4()
		if ip != nil {
			for _, name := range fields[1:] {
				s.hosts[strings.ToLower(name)] = [4]byte(ip)
			}
		}
	}
}

// Lookup resolves name according to the configured DNS rules. It returns OK
// with a synthetic or /etc/hosts address, Direct when proxied DNS is disabled,
// or Failed for invalid input and localname resolution failures.
func (s *Server) Lookup(ctx context.Context, name string) ([4]byte, uint32, error) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if name == "" || len(name) > 253 || strings.ContainsAny(name, "\x00\r\n /\\") {
		return [4]byte{}, Failed, errors.New("invalid hostname")
	}
	if s.config.LocalName(name) {
		lookupIP := s.lookupIP
		if lookupIP == nil {
			lookupIP = net.DefaultResolver.LookupIP
		}
		ips, err := lookupIP(ctx, "ip4", name)
		if err != nil {
			return [4]byte{}, Failed, fmt.Errorf("localname resolution failed: %w", err)
		}
		if len(ips) == 0 {
			return [4]byte{}, Failed, errors.New("localname resolution returned no IPv4 addresses")
		}
		s.mu.Lock()
		for _, ip := range ips {
			s.local[[4]byte(ip.To4())] = true
		}
		s.mu.Unlock()
		return [4]byte(ips[0].To4()), OK, nil
	}
	if !s.config.ProxyDNS {
		return [4]byte{}, Direct, nil
	}
	if ip, ok := s.hosts[name]; ok {
		return ip, OK, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ip, ok := s.names[name]; ok {
		return ip, OK, nil
	}
	prefix := s.config.RemoteSubnet
	if !prefix.IsValid() {
		return [4]byte{}, Failed, errors.New("invalid synthetic DNS subnet")
	}
	prefix = prefix.Masked()
	hostBits := uint(32 - prefix.Bits())
	total := uint64(1) << hostBits
	capacity := total - 1
	if total == 1 { // /32: the network address is the only address
		capacity = 1
	}
	n := uint64(len(s.names)) + 1
	if n > capacity {
		return [4]byte{}, Failed, errors.New("DNS mapping exhausted")
	}
	offset := n
	if total == 1 {
		offset = 0
	}
	base := prefix.Addr().As4()
	value := binary.BigEndian.Uint32(base[:]) + uint32(offset)
	ip := [4]byte{byte(value >> 24), byte(value >> 16), byte(value >> 8), byte(value)}
	s.names[name], s.ips[ip] = ip, name
	return ip, OK, nil
}

func (s *Server) destination(ip [4]byte, port int) (host string, newPort int, direct bool, err error) {
	s.mu.Lock()
	name, mapped := s.ips[ip]
	local := s.local[ip]
	s.mu.Unlock()
	if mapped {
		return name, port, false, nil
	}
	if s.config.ProxyDNS && s.config.IsSyntheticIPv4(ip) {
		return "", port, false, fmt.Errorf("unknown synthetic DNS address %s", net.IP(ip[:]))
	}
	host = net.IP(ip[:]).String()
	if local {
		return host, port, true, nil
	}
	host, port = s.config.Rewrite(host, port)
	return host, port, s.config.LocalIP(net.ParseIP(host), port), nil
}

func (s *Server) log(err error) {
	if err != nil && !s.config.Quiet {
		s.logger.Warn("[pxy] request failed", "error", err)
	}
}

// logDatagram records one asynchronous datagram failure. It logs the effective
// destination, route and (for proxied routes) configured proxy addresses, never
// payload bytes or credentials.
func (s *Server) logDatagram(err error, host string, port int, route string) {
	if err == nil || s.config.Quiet {
		return
	}
	attrs := []any{"error", err, "destination", net.JoinHostPort(host, strconv.Itoa(port)), "route", route}
	if route == "proxy" {
		attrs = append(attrs, "proxy", s.proxyAddresses())
	}
	s.logger.Warn("[pxy] datagram failed", attrs...)
}

// proxyAddresses lists the configured proxy host:port values for diagnostics.
// It never includes credentials.
func (s *Server) proxyAddresses() string {
	proxies := make([]string, 0, len(s.config.Proxies))
	for _, p := range s.config.Proxies {
		proxies = append(proxies, p.Address())
	}
	return strings.Join(proxies, ",")
}

// printProxyResult prints one proxy hop and whether connecting through it
// succeeded, in the same [pxy] style as the launcher's config line. It never
// includes credentials or traffic contents.
func (s *Server) printProxyResult(proxy config.Proxy, err error) {
	if s.config.Quiet {
		return
	}
	out := s.printOut
	if out == nil {
		out = os.Stderr
	}
	s.printMu.Lock()
	defer s.printMu.Unlock()
	if err != nil {
		fmt.Fprintf(out, "[pxy] proxy: %s failed: %v\n", proxy.Address(), err)
		return
	}
	fmt.Fprintf(out, "[pxy] proxy: %s connected\n", proxy.Address())
}

func (s *Server) logDialHop(hop chain.Hop) {
	s.printProxyResult(hop.Proxy, hop.Err)
}

// Serve handles requests concurrently. Closing the listener or canceling ctx
// stops acceptance and cancels active requests and outgoing dials.
func (s *Server) Serve(ctx context.Context, listener *net.UnixListener) error {
	return s.serve(ctx, listener, nil, 0)
}

// ServeWithLifetime is Serve plus broker lifetime tracking. Once launcherGone
// closes, the broker keeps serving while any shim process or lifetime
// connection remains registered; when none remain, it waits grace for a
// fork/exec handoff before shutting down.
func (s *Server) ServeWithLifetime(ctx context.Context, listener *net.UnixListener, launcherGone <-chan struct{}, grace time.Duration) error {
	return s.serve(ctx, listener, launcherGone, grace)
}

func (s *Server) serve(ctx context.Context, listener *net.UnixListener, launcherGone <-chan struct{}, grace time.Duration) error {
	var wg sync.WaitGroup
	// Defers run in reverse: wait for handlers, then close their UDP
	// associations, then wait for association read loops, then stop lifetime
	// tracking.
	defer s.lifetime.close()
	defer s.assocWG.Wait()
	defer s.closeUDPAssociations()
	defer wg.Wait()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if launcherGone != nil {
		go s.watchLifetime(ctx, cancel, launcherGone, grace)
	}
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	for {
		conn, err := listener.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		wg.Go(func() {
			defer conn.Close()
			stop := context.AfterFunc(ctx, func() { conn.Close() })
			defer stop()
			s.handle(ctx, conn)
		})
	}
}

func (s *Server) watchLifetime(ctx context.Context, cancel context.CancelFunc, launcherGone <-chan struct{}, grace time.Duration) {
	select {
	case <-ctx.Done():
		return
	case <-launcherGone:
	}
	for {
		if !s.lifetime.active() {
			if grace <= 0 {
				cancel()
				return
			}
			timer := time.NewTimer(grace)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-s.lifetime.changes():
				timer.Stop()
				continue
			case <-timer.C:
				if !s.lifetime.active() {
					cancel()
					return
				}
				continue
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-s.lifetime.changes():
		}
	}
}

type controlConn interface {
	io.Reader
	io.Writer
	SetDeadline(time.Time) error
	WriteMsgUnix([]byte, []byte, *net.UnixAddr) (int, int, error)
}

// requestTimeout computes the overall request deadline for a chain of proxies.
// Each of the n = proxies+1 attempts may spend ConnectTimeout+n*ReadTimeout, so
// the uncapped result is n*(ConnectTimeout+n*ReadTimeout). Arithmetic saturates
// at one hour instead of overflowing time.Duration for large proxy counts.
func requestTimeout(connectTimeout, readTimeout time.Duration, proxies int) time.Duration {
	const limit = uint64(time.Hour)
	satMul := func(a, b uint64) uint64 {
		if a == 0 || b == 0 {
			return 0
		}
		if a > limit/b {
			return limit
		}
		return a * b
	}
	satAdd := func(a, b uint64) uint64 {
		if a >= limit || b >= limit || a > limit-b {
			return limit
		}
		return a + b
	}
	if proxies < 0 {
		proxies = 0
	}
	n := uint64(proxies) + 1
	connect := min(uint64(max(connectTimeout, 0)), limit)
	read := min(uint64(max(readTimeout, 0)), limit)
	attempt := satAdd(connect, satMul(n, read))
	return time.Duration(satMul(n, attempt))
}

func (s *Server) handle(parent context.Context, conn controlConn) {
	// Bound stalled/malformed clients separately from network timeouts.
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	var req, reply [MessageSize]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil {
		return
	}
	reply[3] = Failed
	if req[0] != Version {
		s.log(fmt.Errorf("unsupported protocol version %d (want %d)", req[0], Version))
		conn.Write(reply[:])
		return
	}
	if req[1] == Lifetime {
		pid := int(binary.BigEndian.Uint32(req[4:8]))
		conn.SetDeadline(time.Time{})
		s.lifetime.addConn(pid)
		defer s.lifetime.removeConn()
		_, _ = io.Copy(io.Discard, conn)
		return
	}
	// Chain retries are bounded by the number of proxies. An overall timeout
	// also bounds DNS resolution and makes shutdown independent of dead peers.
	timeout := requestTimeout(s.config.ConnectTimeout, s.config.ReadTimeout, len(s.config.Proxies))
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	port := int(binary.BigEndian.Uint16(req[2:4]))
	ip := [4]byte(req[4:8])
	name := string(req[8:])
	if end := strings.IndexByte(name, 0); end >= 0 {
		name = name[:end]
	}
	var file *os.File
	var err error
	var association *udpAssociation
	switch req[1] {
	case Resolve:
		var status uint32
		ip, status, err = s.Lookup(ctx, name)
		binary.BigEndian.PutUint32(reply[:4], status)
		copy(reply[4:8], ip[:])
	case Reverse:
		s.mu.Lock()
		name = s.ips[ip]
		s.mu.Unlock()
		if name == "" {
			if !s.config.ProxyDNS {
				reply[3] = Direct
			} else {
				name = net.IP(ip[:]).String()
				reply[3] = OK
			}
		} else {
			reply[3] = OK
		}
		copy(reply[8:], name)
	case Connect:
		var host string
		var direct bool
		host, port, direct, err = s.destination(ip, port)
		if err != nil || port == 0 {
			break
		}
		if direct {
			reply[3] = Direct
			copy(reply[4:8], net.ParseIP(host).To4())
			binary.BigEndian.PutUint16(reply[8:10], uint16(port))
			break
		}
		var target net.Conn
		target, err = chain.DialWithObserver(ctx, s.config, host, port, s.logDialHop)
		if err == nil {
			// File duplicates the connected socket. Closing both broker copies
			// after sendmsg leaves the caller as the sole socket owner.
			file, err = target.(*net.TCPConn).File()
			target.Close()
			if err == nil {
				reply[3] = OK
			}
		}
	case ConnectUDP:
		// port 0 = no initial default (IPv4 zero, ignored); non-zero port =
		// optional initial destination. The name area req[8:] is unused.
		association, file, err = s.newUDPAssociation(parent, ip, port, ctx)
		if err == nil {
			reply[3] = OK
		}
	default:
		err = fmt.Errorf("unknown opcode %d", req[1])
	}
	s.log(err)
	if file != nil {
		// SCM_RIGHTS copies a reference; it does not close this sender's file.
		// For UDP, close the broker end if any part of the reply fails.
		defer file.Close()
		n, _, err := conn.WriteMsgUnix(reply[:], syscall.UnixRights(int(file.Fd())), nil)
		if err == nil && n == 0 {
			err = io.ErrShortWrite
		} else if err == nil && n < len(reply) {
			var written int
			written, err = conn.Write(reply[n:])
			if err == nil && written != len(reply)-n {
				err = io.ErrShortWrite
			}
		}
		if err != nil && association != nil {
			association.close()
		}
		return
	}
	conn.Write(reply[:])
}
