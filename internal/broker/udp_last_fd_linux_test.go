package broker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"testing"
	"time"

	"pxy/internal/config"
)

// TestUDPAssociationFDChild runs only as a subprocess. Its fd 3 is the same
// kernel socket endpoint as the parent's ExtraFiles entry, across fork+exec.
func TestUDPAssociationFDChild(t *testing.T) {
	portText := os.Getenv("PXY_TEST_ASSOC_CHILD_PORT")
	if portText == "" {
		return
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	app := os.NewFile(3, "inherited-app")
	defer app.Close()
	frame := protocolTestFrame(udpFlagDest, 0, uint16(port), [4]byte{127, 0, 0, 1}, []byte("alive"))
	if _, err := os.Stdout.Write([]byte{'r'}); err != nil {
		t.Fatal(err)
	}
	var command [1]byte
	for {
		if _, err := io.ReadFull(os.Stdin, command[:]); err != nil {
			t.Fatal(err)
		}
		switch command[0] {
		case 'w':
			if n, err := app.Write(frame); err != nil || n != len(frame) {
				t.Fatalf("child write = %d, %v", n, err)
			}
		case 'c':
			if err := app.Close(); err != nil {
				t.Fatal(err)
			}
		case 'q':
			return
		default:
			t.Fatalf("unknown command %q", command[0])
		}
		if _, err := os.Stdout.Write(command[:]); err != nil {
			t.Fatal(err)
		}
	}
}

type udpLastFDChild struct {
	in  io.WriteCloser
	out io.ReadCloser
}

func udpLastFDStartChild(t *testing.T, app *os.File, port int) *udpLastFDChild {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestUDPAssociationFDChild$")
	cmd.Env = append(os.Environ(), fmt.Sprintf("PXY_TEST_ASSOC_CHILD_PORT=%d", port))
	cmd.ExtraFiles = []*os.File{app}
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		in.Close()
		cancel()
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		in.Close()
		out.Close()
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			cancel()
		}
		in.Close()
		if err := cmd.Wait(); err != nil && !t.Failed() {
			t.Errorf("child exit: %v", err)
		}
		out.Close()
		cancel()
	})
	child := &udpLastFDChild{in: in, out: out}
	child.expect(t, 'r')
	return child
}

func (c *udpLastFDChild) expect(t *testing.T, want byte) {
	t.Helper()
	var reply [1]byte
	if _, err := io.ReadFull(c.out, reply[:]); err != nil {
		t.Fatalf("child reply %q: %v", want, err)
	}
	if reply[0] != want {
		t.Fatalf("child reply = %q, want %q", reply[0], want)
	}
}

func (c *udpLastFDChild) command(t *testing.T, command byte) {
	t.Helper()
	if _, err := c.in.Write([]byte{command}); err != nil {
		t.Fatalf("child command %q: %v", command, err)
	}
	if command != 'q' {
		c.expect(t, command)
	}
}

func TestUDPAssociationLastApplicationFD(t *testing.T) {
	for _, scenario := range []string{"dup", "child-last", "parent-last"} {
		t.Run(scenario, func(t *testing.T) {
			c := config.Defaults()
			c.LocalNets = []config.LocalNet{{IP: net.IPv4(127, 0, 0, 1).To4(), Mask: net.IPv4(255, 255, 255, 255).To4()}}
			target := udpTestListenUDP(t, net.IPv4(127, 0, 0, 1))
			port := target.LocalAddr().(*net.UDPAddr).Port
			a, app, s := udpTestNewAssociationTo(t, c, nil, [4]byte{}, 0)
			fd, err := syscall.Dup(int(app.Fd()))
			if err != nil {
				t.Fatal(err)
			}
			duplicate := os.NewFile(uintptr(fd), "duplicate-app")
			t.Cleanup(func() { duplicate.Close() })
			// socketpair and dup produce non-CLOEXEC fds. Prevent accidental
			// inheritance alongside the one explicitly passed in ExtraFiles.
			syscall.CloseOnExec(int(app.Fd()))
			syscall.CloseOnExec(fd)
			udpOwnershipWant(t, s, 2, 1)
			var child *udpLastFDChild
			if scenario != "dup" {
				child = udpLastFDStartChild(t, app, port)
			}

			frame := protocolTestFrame(udpFlagDest, 0, uint16(port), [4]byte{127, 0, 0, 1}, []byte("alive"))
			checkAlive := func(file *os.File) {
				t.Helper()
				protocolTestWriteFrame(t, file, frame)
				protocolTestRecvUDP(t, target, []byte("alive"))
				s.mu.Lock()
				registered := s.associations[a.id] == a && len(s.associations) == 1
				s.mu.Unlock()
				if !registered || a.ctx.Err() != nil {
					t.Fatal("live endpoint lost its association")
				}
			}
			checkAlive(app)
			if scenario == "parent-last" {
				child.command(t, 'c')
				checkAlive(app)
			}
			if err := app.Close(); err != nil {
				t.Fatal(err)
			}
			checkAlive(duplicate)
			if scenario == "child-last" {
				if err := duplicate.Close(); err != nil {
					t.Fatal(err)
				}
				udpOwnershipWant(t, s, 0, 1)
				child.command(t, 'w')
				protocolTestRecvUDP(t, target, []byte("alive"))
				s.mu.Lock()
				registered := s.associations[a.id] == a && len(s.associations) == 1
				s.mu.Unlock()
				if !registered || a.ctx.Err() != nil {
					t.Fatal("child's live endpoint lost its association")
				}
			}

			a.directMu.Lock()
			direct := a.directUDP
			a.directMu.Unlock()
			if direct == nil {
				t.Fatal("direct UDP socket was not created")
			}
			if scenario == "child-last" {
				child.command(t, 'c')
			} else if err := duplicate.Close(); err != nil {
				t.Fatal(err)
			}
			udpTestWaitAssocWG(t, s)
			if n := udpTestAssociationCount(s); n != 0 {
				t.Fatalf("associations after last close = %d, want 0", n)
			}
			if !errors.Is(a.ctx.Err(), context.Canceled) {
				t.Fatalf("association context after last close = %v", a.ctx.Err())
			}
			udpOwnershipWant(t, s, 0, 0)
			if _, err := a.app.Write(frame); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("broker endpoint after last close: %v", err)
			}
			if _, err := direct.WriteToUDP(nil, target.LocalAddr().(*net.UDPAddr)); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("direct socket after last close: %v", err)
			}
			if child != nil {
				child.command(t, 'q')
			}
		})
	}
}
