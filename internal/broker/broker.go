// Package broker owns configuration and DNS state outside the injected process.
// Protocol v1 uses fixed 264-byte messages; only successful Connect replies carry
// an SCM_RIGHTS descriptor. Integers use network byte order.
package broker

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/haad/proxychains/internal/chain"
	"github.com/haad/proxychains/internal/config"
)

const (
	MessageSize = 264
	Connect     = 1
	Resolve     = 2
	Reverse     = 3
	OK          = 0
	Direct      = 1
	Failed      = 2
)

type Server struct {
	Config config.Config
	mu     sync.Mutex
	names  map[string][4]byte
	ips    map[[4]byte]string
	local  map[[4]byte]bool
	hosts  map[string][4]byte
}

func New(c config.Config) *Server {
	s := &Server{Config: c, names: make(map[string][4]byte), ips: make(map[[4]byte]string),
		local: make(map[[4]byte]bool), hosts: make(map[string][4]byte)}
	if f, err := os.Open("/etc/hosts"); err == nil {
		defer f.Close()
		scanner := bufio.NewScanner(f)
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
	return s
}

func (s *Server) Lookup(ctx context.Context, name string) ([4]byte, uint32, error) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if name == "" || len(name) > 253 || strings.ContainsAny(name, "\x00\r\n /\\") {
		return [4]byte{}, Failed, fmt.Errorf("invalid hostname")
	}
	if s.Config.LocalName(name) {
		ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", name)
		if err != nil || len(ips) == 0 {
			return [4]byte{}, Failed, fmt.Errorf("localname resolution failed: %v", err)
		}
		s.mu.Lock()
		for _, ip := range ips {
			s.local[[4]byte(ip.To4())] = true
		}
		s.mu.Unlock()
		return [4]byte(ips[0].To4()), OK, nil
	}
	if !s.Config.ProxyDNS {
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
	n := len(s.names) + 1
	if n > 0xffffff {
		return [4]byte{}, Failed, fmt.Errorf("DNS mapping exhausted")
	}
	ip := [4]byte{s.Config.RemoteSubnet, byte(n >> 16), byte(n >> 8), byte(n)}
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
	if s.Config.ProxyDNS && ip[0] == s.Config.RemoteSubnet {
		return "", port, false, fmt.Errorf("unknown synthetic DNS address")
	}
	host = net.IP(ip[:]).String()
	if local {
		return host, port, true, nil
	}
	host, port = s.Config.Rewrite(host, port)
	return host, port, s.Config.LocalIP(net.ParseIP(host), port), nil
}

func (s *Server) log(err error) {
	if err != nil && !s.Config.Quiet {
		log.Printf("[proxychains] %v", err)
	}
}

// Serve handles requests concurrently. Closing the listener stops acceptance;
// canceling ctx also closes active control sockets and cancels outgoing dials.
func (s *Server) Serve(ctx context.Context, listener *net.UnixListener) error {
	var wg sync.WaitGroup
	defer wg.Wait()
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
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer conn.Close()
			stop := context.AfterFunc(ctx, func() { conn.Close() })
			defer stop()
			s.handle(ctx, conn)
		}()
	}
}

func (s *Server) handle(parent context.Context, conn *net.UnixConn) {
	// Bound stalled/malformed clients separately from network timeouts.
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	var req, reply [MessageSize]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil {
		return
	}
	reply[3] = Failed
	if req[0] != 1 {
		conn.Write(reply[:])
		return
	}
	// Chain retries are bounded by the number of proxies. An overall timeout
	// also bounds DNS resolution and makes shutdown independent of dead peers.
	timeout := (s.Config.ConnectTimeout + time.Duration(len(s.Config.Proxies)+1)*s.Config.ReadTimeout) *
		time.Duration(len(s.Config.Proxies)+1)
	if timeout > time.Hour {
		timeout = time.Hour
	}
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
			if !s.Config.ProxyDNS {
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
		target, err = chain.Dial(ctx, s.Config, host, port)
		if err == nil {
			// File duplicates the connected socket. Closing both broker copies
			// after sendmsg leaves the caller as the sole socket owner.
			file, err = target.(*net.TCPConn).File()
			target.Close()
			if err == nil {
				reply[3] = OK
			}
		}
	}
	s.log(err)
	if file != nil {
		defer file.Close()
		n, _, err := conn.WriteMsgUnix(reply[:], syscall.UnixRights(int(file.Fd())), nil)
		if err == nil && n < len(reply) {
			conn.Write(reply[n:])
		}
		return
	}
	conn.Write(reply[:])
}
