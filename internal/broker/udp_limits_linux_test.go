package broker

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"pxy/internal/config"
)

type udpLimitControl struct {
	*bytes.Reader
	reply  bytes.Buffer
	rights bool
}

type udpLimitLogs chan string

func (logs udpLimitLogs) Write(p []byte) (int, error) {
	logs <- string(p)
	return len(p), nil
}

func (c *udpLimitControl) Write(p []byte) (int, error) { return c.reply.Write(p) }
func (c *udpLimitControl) SetDeadline(time.Time) error { return nil }
func (c *udpLimitControl) WriteMsgUnix(p, oob []byte, _ *net.UnixAddr) (int, int, error) {
	c.rights = len(oob) != 0
	n, err := c.reply.Write(p)
	return n, len(oob), err
}

// Exhaustion is confined to an exec child: changing RLIMIT_NOFILE in the test
// process would affect unrelated tests, the Go runtime and their descriptors.
func TestUDPAssociationFDExhaustion(t *testing.T) {
	if os.Getenv("PXY_TEST_UDP_FD_LIMIT") == "1" {
		udpTestFDExhaustionChild(t)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestUDPAssociationFDExhaustion$")
	cmd.Env = append(os.Environ(), "PXY_TEST_UDP_FD_LIMIT=1")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("limited child: %v, context: %v\n%s", err, ctx.Err(), output)
	}
}

func udpTestFDExhaustionChild(t *testing.T) {
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatal(err)
	}
	limit.Cur = min(limit.Cur, 128)
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatal(err)
	}
	target := udpTestListenUDP(t, net.IPv4(127, 0, 0, 1))
	cfg := config.Defaults()
	cfg.LocalNets = []config.LocalNet{{IP: net.IPv4(127, 0, 0, 1).To4(), Mask: net.IPv4(255, 255, 255, 255).To4()}}
	cfg.Proxies = nil
	logs := make(udpLimitLogs, 4)
	s := New(cfg, slog.New(slog.NewTextHandler(logs, nil)))
	t.Cleanup(protocolTestStopServer(s))
	ctx := context.Background()
	a, app, err := s.newUDPAssociation(ctx, [4]byte{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	defer a.close()

	var fillers []int
	defer func() {
		for _, fd := range fillers {
			syscall.Close(fd)
		}
	}()
	for {
		fd, err := syscall.Open("/dev/null", syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
		if errors.Is(err, syscall.EMFILE) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		fillers = append(fillers, fd)
	}
	if len(fillers) < 2 {
		t.Fatal("insufficient descriptor headroom for test")
	}

	if got, file, err := s.newUDPAssociation(ctx, [4]byte{}, 0); got != nil || file != nil || !errors.Is(err, syscall.EMFILE) {
		t.Fatalf("socketpair exhaustion: association=%v file=%v error=%v", got, file, err)
	}
	req := make([]byte, MessageSize)
	req[0], req[1] = Version, ConnectUDP
	control := &udpLimitControl{Reader: bytes.NewReader(req)}
	s.handle(ctx, control)
	if control.rights || protocolTestStatus(t, control.reply.Bytes()) != Failed {
		t.Fatal("exhausted ConnectUDP must return Failed without a descriptor")
	}
	<-logs // Failed control request was logged synchronously.
	port := target.LocalAddr().(*net.UDPAddr).Port
	if err := a.sendDirect("127.0.0.1", port, []byte("no fallback")); !errors.Is(err, syscall.EMFILE) {
		t.Fatalf("direct allocation error = %v, want EMFILE", err)
	}
	frame := protocolTestFrame(udpFlagDest, 0, uint16(port), [4]byte{127, 0, 0, 1}, []byte("no fallback"))
	if n, err := syscall.SendmsgN(int(app.Fd()), frame, nil, nil, syscall.MSG_NOSIGNAL); err != nil || n != len(frame) {
		t.Fatalf("application frame: n=%d err=%v", n, err)
	}
	select {
	case message := <-logs:
		if !strings.Contains(message, "route=direct") || !strings.Contains(message, "too many open files") {
			t.Fatalf("unexpected asynchronous failure log: %s", message)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("broker did not process exhausted relay allocation")
	}
	if direct := udpDirectSocket(a); direct != nil || udpTestAssociationCount(s) != 1 {
		t.Fatal("failed allocation changed association or installed a network socket")
	}
	protocolTestExpectNoUDP(t, target)

	// Free exactly two slots: socketpair succeeds, but FileConn's dup hits
	// EMFILE. Capture both original fds and verify rollback before reuse.
	for range 2 {
		i := len(fillers) - 1
		syscall.Close(fillers[i])
		fillers = fillers[:i]
	}
	var pair [2]int
	ops := udpSocketOps{
		socketpair: func(domain, typ, proto int) ([2]int, error) {
			var err error
			pair, err = syscall.Socketpair(domain, typ, proto)
			return pair, err
		},
		bind: syscall.Bind, newFile: os.NewFile, fileConn: net.FileConn,
	}
	if got, file, err := s.newUDPAssociationWithSocketOps(ctx, [4]byte{}, 0, ops); got != nil || file != nil || !errors.Is(err, syscall.EMFILE) {
		t.Fatalf("FileConn exhaustion: association=%v file=%v error=%v", got, file, err)
	}
	for _, fd := range pair {
		if _, err := syscall.Getsockname(fd); !errors.Is(err, syscall.EBADF) {
			t.Fatalf("setup fd %d not closed: %v", fd, err)
		}
	}
	if udpTestAssociationCount(s) != 1 {
		t.Fatal("failed FileConn left a registered association")
	}
	for _, fd := range fillers {
		syscall.Close(fd)
	}
	fillers = nil
	recovered, recoveredApp, err := s.newUDPAssociation(ctx, [4]byte{}, 0)
	if err != nil {
		t.Fatalf("association after releasing descriptors: %v", err)
	}
	recovered.close()
	recoveredApp.Close()
	a.close()
	app.Close()
	udpTestWaitAssocWG(t, s)
	if udpTestAssociationCount(s) != 0 {
		t.Fatal("associations remain after cleanup")
	}
	udpOwnershipWant(t, s, 0, 0)
}

func TestUDPAssociationQueueExhaustion(t *testing.T) {
	t.Run("application to broker", func(t *testing.T) {
		target := udpTestListenUDP(t, net.IPv4(127, 0, 0, 1))
		cfg := config.Defaults()
		cfg.LocalNets = []config.LocalNet{{IP: net.IPv4(127, 0, 0, 1).To4(), Mask: net.IPv4(255, 255, 255, 255).To4()}}
		cfg.Proxies = nil
		s := New(cfg, nil)
		t.Cleanup(protocolTestStopServer(s))
		ctx := context.Background()
		a, app, err := s.newUDPAssociation(ctx, [4]byte{}, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer app.Close()
		if err := syscall.SetsockoptInt(int(app.Fd()), syscall.SOL_SOCKET, syscall.SO_SNDBUF, 4096); err != nil {
			t.Fatal(err)
		}
		// Pause processing at the direct socket lock so readApp cannot drain
		// indefinitely while its first frame creates the direct UDP socket.
		a.directMu.Lock()
		locked := true
		defer func() {
			if locked {
				a.directMu.Unlock()
			}
		}()
		frame := make([]byte, 512)
		frame[0] = udpFlagDest
		binary.BigEndian.PutUint16(frame[2:4], uint16(target.LocalAddr().(*net.UDPAddr).Port))
		copy(frame[4:8], []byte{127, 0, 0, 1})
		sent := 0
		for ; sent < 10000; sent++ {
			n, err := syscall.SendmsgN(int(app.Fd()), frame, nil, nil, syscall.MSG_DONTWAIT|syscall.MSG_NOSIGNAL)
			if errors.Is(err, syscall.EAGAIN) {
				break
			}
			if err != nil || n != len(frame) {
				t.Fatalf("send record: n=%d err=%v", n, err)
			}
		}
		if sent == 0 || sent == 10000 {
			t.Fatalf("queue did not fill after %d records", sent)
		}
		if udpTestAssociationCount(s) != 1 || a.ctx.Err() != nil {
			t.Fatal("EAGAIN closed association")
		}
		a.directMu.Unlock()
		locked = false
		deadline := time.Now().Add(3 * time.Second)
		for {
			n, err := syscall.SendmsgN(int(app.Fd()), frame, nil, nil, syscall.MSG_DONTWAIT|syscall.MSG_NOSIGNAL)
			if err == nil && n == len(frame) {
				break
			}
			if !errors.Is(err, syscall.EAGAIN) || time.Now().After(deadline) {
				t.Fatalf("send after queue drains: n=%d err=%v", n, err)
			}
			runtime.Gosched()
		}
		a.close()
		app.Close()
		udpTestWaitAssocWG(t, s)
		if udpTestAssociationCount(s) != 0 {
			t.Fatal("association remains after queue-full shutdown")
		}
	})

	t.Run("broker to application", func(t *testing.T) {
		s := New(config.Defaults(), nil)
		t.Cleanup(protocolTestStopServer(s))
		ctx := context.Background()
		a, app, err := s.newUDPAssociation(ctx, [4]byte{}, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer app.Close()
		raw, err := a.app.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var fillErr error
		sent := 0
		if err := raw.Control(func(fd uintptr) {
			if fillErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, 4096); fillErr != nil {
				return
			}
			for ; sent < 10000; sent++ {
				_, fillErr = syscall.SendmsgN(int(fd), make([]byte, 512), nil, nil, syscall.MSG_DONTWAIT|syscall.MSG_NOSIGNAL)
				if fillErr != nil {
					return
				}
			}
		}); err != nil {
			t.Fatal(err)
		}
		if sent == 0 || !errors.Is(fillErr, syscall.EAGAIN) {
			t.Fatalf("queue fill: sent=%d err=%v", sent, fillErr)
		}
		done := make(chan struct{})
		go func() {
			a.writeResponse([4]byte{127, 0, 0, 1}, 53, []byte("reply"))
			close(done)
		}()
		select {
		case <-done:
			t.Fatal("writeResponse returned despite full queue")
		case <-time.After(100 * time.Millisecond):
		}
		a.close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("closing association did not unblock reply writer")
		}
		app.Close()
		udpTestWaitAssocWG(t, s)
		if udpTestAssociationCount(s) != 0 {
			t.Fatal("association remains after queue-full shutdown")
		}
	})
}
