//go:build linux

// pxy launches an application with a minimal libc interposition shim.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"charm.land/fang/v2"

	"pxy/internal/broker"
	"pxy/internal/config"
	"pxy/internal/diagnostic"
)

var (
	version = "dev"
	commit  = "none"
	prefix  = "/usr/local"
	libDir  = "/usr/local/lib"
)

const (
	internalBrokerEnv       = "PXY_INTERNAL_BROKER"
	internalCompletionEnv   = "PXY_INTERNAL_COMPLETION"
	internalProxyDNSEnv     = "PXY_INTERNAL_PROXY_DNS"
	internalRemoteSubnetEnv = "PXY_INTERNAL_REMOTE_SUBNET"
)

func library() (string, error) {
	if path := os.Getenv("PXY_LIB"); path != "" {
		absolute, err := filepath.Abs(path)
		if err != nil {
			return "", err
		}
		info, err := os.Stat(absolute)
		if err != nil {
			return "", err
		}
		if !info.Mode().IsRegular() {
			return "", errors.New("PXY_LIB must name a regular shared library file")
		}
		return absolute, nil
	}
	name := "libpxy.so.4"
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		return "", err
	}
	for _, dir := range []string{filepath.Dir(exe), libDir} {
		path := filepath.Join(dir, name)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			return path, nil
		}
	}
	return "", fmt.Errorf("%s not found; run pxy setup or set PXY_LIB", name)
}

func daemon(parent context.Context, socket string) error {
	lifetime := os.NewFile(3, "lifetime")
	ready := os.NewFile(4, "ready")
	settings := os.NewFile(5, "config")
	defer lifetime.Close()
	defer ready.Close()
	defer settings.Close()
	info, err := lifetime.Stat()
	if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		return errors.New("internal broker requires launcher pipes")
	}
	var c config.Config
	if err := json.NewDecoder(settings).Decode(&c); err != nil {
		return err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		return err
	}
	// Remove only our socket and its now-empty private directory; never
	// recursively remove a directory provided through the internal environment.
	defer os.Remove(filepath.Dir(socket))
	defer listener.Close()
	if err := os.Chmod(socket, 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	lifetimeDone := make(chan struct{})
	go func() {
		io.Copy(io.Discard, lifetime)
		close(lifetimeDone)
	}()
	if _, err := ready.Write([]byte{1}); err != nil {
		return err
	}
	ready.Close()
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	// The inherited pipe covers the gap before the shim registers the target
	// process. Shim-registered PIDs/lifetime connections then keep the broker
	// alive across detached children that close inherited descriptors. A short
	// grace absorbs fork/exec handoffs before the next process registers.
	return broker.New(c, logger).ServeWithLifetime(ctx, listener, lifetimeDone, 100*time.Millisecond)
}

func launch(c config.Config, args []string, debug bool) error {
	program, err := exec.LookPath(args[0])
	if err != nil {
		return err
	}
	lib, err := library()
	if err != nil {
		return err
	}
	var trace *diagnostic.Trace
	if debug {
		trace, err = diagnostic.New()
		if err != nil {
			return err
		}
		// Exec does not run defers on success; remove the log on failed launches only.
		defer os.Remove(trace.Path)
		fmt.Fprintln(os.Stderr, "[pxy] diagnostic log:", trace.Path)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "pxy-")
	if err != nil {
		return err
	}
	// Exec does not run defers on success; these clean up failed launches only.
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "broker.sock")
	if len(socket) >= 108 {
		return errors.New("temporary directory path too long for Unix socket; set TMPDIR")
	}
	lifeR, lifeW, err := os.Pipe()
	if err != nil {
		return err
	}
	defer lifeR.Close()
	defer lifeW.Close()
	readyR, readyW, err := os.Pipe()
	if err != nil {
		return err
	}
	defer readyR.Close()
	defer readyW.Close()
	configR, configW, err := os.Pipe()
	if err != nil {
		return err
	}
	defer configR.Close()
	defer configW.Close()
	cmd := exec.Command(exe)
	cmd.ExtraFiles = []*os.File{lifeR, readyW, configR}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	// A nested invocation must not inject the shim into its own Go broker.
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "LD_PRELOAD=") &&
			!strings.HasPrefix(entry, internalBrokerEnv+"=") &&
			!strings.HasPrefix(entry, internalCompletionEnv+"=") &&
			!strings.HasPrefix(entry, internalProxyDNSEnv+"=") &&
			!strings.HasPrefix(entry, internalRemoteSubnetEnv+"=") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env, internalBrokerEnv+"="+socket)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	lifeR.Close()
	readyW.Close()
	configR.Close()
	if err := json.NewEncoder(configW).Encode(c); err != nil {
		return err
	}
	configW.Close()
	readyR.SetReadDeadline(time.Now().Add(10 * time.Second))
	var ready [1]byte
	if _, err := io.ReadFull(readyR, ready[:]); err != nil {
		return fmt.Errorf("broker failed to start: %w", err)
	}
	if ready[0] != 1 {
		return errors.New("broker failed to start")
	}
	os.Setenv("PXY_SOCKET", socket)
	os.Setenv("LD_PRELOAD", lib+separator(os.Getenv("LD_PRELOAD"), " "))
	proxyDNS := "0"
	if c.ProxyDNS {
		proxyDNS = "1"
	}
	os.Setenv(internalProxyDNSEnv, proxyDNS)
	os.Setenv(internalRemoteSubnetEnv, c.RemoteSubnet.String())
	// Keep the broker alive across exec and fork without putting Go in the
	// application. CLOEXEC remains set on every other launcher descriptor.
	_, _, errno := syscall.Syscall(syscall.SYS_FCNTL, lifeW.Fd(), syscall.F_SETFD, 0)
	if errno != 0 {
		return errno
	}
	if trace != nil {
		// strace -D becomes a separate grandchild tracer, while this process
		// becomes the target. In particular the tracer must not become the
		// existing broker's parent and wait on its own lifetime pipe.
		traceArgs, traceEnv := trace.Command(program, args, os.Environ())
		err = syscall.Exec(trace.Tracer, traceArgs, traceEnv)
	} else {
		err = syscall.Exec(program, args, os.Environ())
	}
	runtime.KeepAlive(lifeW)
	return err
}

func separator(value, sep string) string {
	if value == "" {
		return ""
	}
	return sep + value
}

func execute(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	socket := os.Getenv(internalBrokerEnv)
	completion := os.Getenv(internalCompletionEnv)
	// Consume internal selectors before any mode can spawn or exec children.
	os.Unsetenv(internalBrokerEnv)
	os.Unsetenv(internalCompletionEnv)
	os.Unsetenv(internalProxyDNSEnv)
	os.Unsetenv(internalRemoteSubnetEnv)
	if socket != "" && completion != "" {
		return errors.New("internal broker and completion modes cannot be combined")
	}
	if completion != "" {
		return internalCompletion(completion, args, stdout)
	}
	if socket != "" {
		if len(args) != 0 {
			return errors.New("internal broker mode does not accept arguments")
		}
		if err := daemon(ctx, socket); err != nil {
			fmt.Fprintln(stderr, "pxy:", err)
			return err
		}
		return nil
	}
	root := rootCmd()
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)
	// Do not inject "man" or "completion" subcommands: those may be names
	// of real programs the user wants to launch through the proxy.
	return fang.Execute(ctx, root, executeOptions()...)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := execute(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		os.Exit(1)
	}
}
