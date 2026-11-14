//go:build linux

// proxychains4 launches an application with a minimal libc interposition shim.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/haad/proxychains/internal/broker"
	"github.com/haad/proxychains/internal/config"
	"github.com/haad/proxychains/internal/diagnostic"

	"github.com/charmbracelet/fang"
)

var (
	version = "5.0.0-dev"
	prefix  = "/usr/local"
	libDir  = "/usr/local/lib"
)

func library() (string, error) {
	if path := os.Getenv("PROXYCHAINS_LIB"); path != "" {
		absolute, err := filepath.Abs(path)
		if err != nil {
			return "", err
		}
		info, err := os.Stat(absolute)
		if err != nil {
			return "", err
		}
		if !info.Mode().IsRegular() {
			return "", errors.New("PROXYCHAINS_LIB must name a regular shared library file")
		}
		return absolute, nil
	}
	name := "libproxychains.so.4"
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
	return "", fmt.Errorf("%s not found; run task build or set PROXYCHAINS_LIB", name)
}

func daemon(socket string) error {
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
	// recursively remove a directory provided to the internal CLI.
	defer os.Remove(filepath.Dir(socket))
	defer listener.Close()
	if err := os.Chmod(socket, 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		io.Copy(io.Discard, lifetime)
		cancel()
	}()
	if _, err := ready.Write([]byte{1}); err != nil {
		return err
	}
	ready.Close()
	return broker.New(c).Serve(ctx, listener)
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
		fmt.Fprintln(os.Stderr, "[proxychains] diagnostic log:", trace.Path)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "proxychains-")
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
	cmd := exec.Command(exe, "--internal-broker", socket)
	cmd.ExtraFiles = []*os.File{lifeR, readyW, configR}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	// A nested invocation must not inject the shim into its own Go broker.
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "LD_PRELOAD=") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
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
	if _, err := io.ReadFull(readyR, ready[:]); err != nil || ready[0] != 1 {
		return fmt.Errorf("broker failed to start: %v", err)
	}
	os.Setenv("PROXYCHAINS_SOCKET", socket)
	os.Setenv("LD_PRELOAD", lib+separator(os.Getenv("LD_PRELOAD"), " "))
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
		traceArgs, traceEnv := trace.Command(program, args[1:], os.Environ())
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

func run(args []string) error {
	if len(args) == 2 && args[0] == "--internal-broker" {
		if err := daemon(args[1]); err != nil {
			fmt.Fprintln(os.Stderr, "proxychains4:", err)
			return err
		}
		return nil
	}
	root := rootCmd()
	root.SetArgs(args)
	// Do not inject "man" or "completion" subcommands: those may be names
	// of real programs the user wants to launch through the proxy.
	return fang.Execute(context.Background(), root,
		fang.WithoutVersion(), fang.WithoutCompletions(), fang.WithoutManpage())
}

func main() {
	args := os.Args[1:]
	if filepath.Base(os.Args[0]) == "proxyresolv" {
		args = append([]string{"--resolve"}, args...)
	}
	if err := run(args); err != nil {
		os.Exit(1)
	}
}
