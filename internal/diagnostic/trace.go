//go:build linux

// Package diagnostic builds an opt-in syscall trace of the application, not
// the broker. Traces are evidence from one run, never a compatibility verdict.
package diagnostic

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
)

// Trace describes the strace command and private log file for one debug run.
type Trace struct {
	Tracer string
	Path   string
}

// New locates strace and creates a private diagnostic log in /tmp.
func New() (*Trace, error) {
	tracer, err := exec.LookPath("strace")
	if err != nil {
		return nil, fmt.Errorf("--debug requires strace in PATH: %w", err)
	}
	// /tmp is intentionally fixed by the public debug-mode contract, not TMPDIR.
	f, err := os.CreateTemp("/tmp", "pxy-debug-*.log")
	if err != nil {
		return nil, fmt.Errorf("create diagnostic log: %w", err)
	}
	_, writeErr := io.WriteString(f, "# pxy target/child syscall trace (broker is not traced).\n"+
		"# AF_UNIX connections to broker.sock are shim control requests.\n"+
		"# Target AF_INET/AF_INET6 connects are direct, including intentional localnet/localname bypasses.\n"+
		"# UDP: connect/getsockname are shadow state (no syscall); bind runs on a hidden reservation\n"+
		"# socket; datagrams are raw send/receive on the Unix endpoint. Broker routing/relay is untraced.\n"+
		"# No automatic leak verdict: inherited/passed sockets and io_uring require further analysis.\n"+
		"# Payloads, exec arguments and environment are not decoded. Addresses and PIDs remain sensitive.\n")
	if err := errors.Join(writeErr, f.Close()); err != nil {
		os.Remove(f.Name())
		return nil, fmt.Errorf("initialize diagnostic log: %w", err)
	}
	return &Trace{Tracer: tracer, Path: f.Name()}, nil
}

// Command keeps LD_PRELOAD out of strace itself, applying it only to the tracee.
// Decode only socket metadata: all other selected calls (including exec and
// send/receive) use raw pointers/numbers, never argv, environment or payloads.
// argv is the complete target argv, including argv[0], as passed to syscall.Exec.
func (t *Trace) Command(program string, argv, environ []string) ([]string, []string) {
	traceArgs := []string{t.Tracer, "-D", "-f", "-qq", "-ttt", "-T", "-yy", "-A", "-o", t.Path,
		"-e", "trace=%network,%process,io_uring_setup,io_uring_enter,io_uring_register",
		"-e", "raw=!socket,connect,bind,listen,accept,accept4,getsockname,getpeername,shutdown"}
	var traceEnv []string
	for _, entry := range environ {
		if strings.HasPrefix(entry, "LD_PRELOAD=") {
			traceArgs = append(traceArgs, "-E", entry)
		} else {
			traceEnv = append(traceEnv, entry)
		}
	}
	var argv0 string
	if len(argv) > 0 {
		argv0 = argv[0]
	}
	// Preserve the original invocation string instead of letting strace set
	// argv[0] to the resolved program path.
	traceArgs = append(traceArgs, "--argv0="+argv0, "--", program)
	if len(argv) > 1 {
		traceArgs = append(traceArgs, argv[1:]...)
	}
	return traceArgs, traceEnv
}
