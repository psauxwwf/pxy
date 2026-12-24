//go:build linux

package main

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"

	"pxy/internal/config"
)

func TestInternalModeEnvironmentConsumed(t *testing.T) {
	for _, tc := range []struct {
		name                                       string
		broker, completion, proxyDNS, remoteSubnet string
		args                                       []string
		message                                    string
	}{
		{"conflicting modes", "broker.sock", "context", "1", "16", nil, "cannot be combined"},
		{"unknown completion", "", "invalid", "", "", nil, "invalid internal completion request"},
		{"generation arguments", "", "zsh", "", "", []string{"curl"}, "invalid internal completion request"},
		{"broker arguments", "broker.sock", "", "", "", []string{"curl"}, "does not accept arguments"},
		{"udp selectors combined", "broker.sock", "", "1", "198.18.0.0/15", []string{"curl"}, "does not accept arguments"},
		{"udp selectors only", "", "", "1", "198.18.0.0/15", []string{"--no-such-flag"}, "unknown flag"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(internalBrokerEnv, tc.broker)
			t.Setenv(internalCompletionEnv, tc.completion)
			t.Setenv(internalProxyDNSEnv, tc.proxyDNS)
			t.Setenv(internalRemoteSubnetEnv, tc.remoteSubnet)
			err := execute(context.Background(), tc.args, io.Discard, io.Discard)
			if err == nil || !strings.Contains(err.Error(), tc.message) {
				t.Fatalf("unexpected result: %v", err)
			}
			for _, key := range []string{
				internalBrokerEnv,
				internalCompletionEnv,
				internalProxyDNSEnv,
				internalRemoteSubnetEnv,
			} {
				if _, exists := os.LookupEnv(key); exists {
					t.Fatalf("internal selector was not consumed: %s", key)
				}
			}
		})
	}
}

func TestLaunchDebugRemovesTraceOnFailure(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(bin+"/strace", []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	lib := t.TempDir() + "/libpxy.so.4"
	if err := os.WriteFile(lib, []byte("shim"), 0600); err != nil {
		t.Fatal(err)
	}
	// A nonexistent TMPDIR makes os.MkdirTemp fail after diagnostic.New succeeds.
	t.Setenv("PATH", bin)
	t.Setenv("PXY_LIB", lib)
	t.Setenv("TMPDIR", t.TempDir()+"/missing")

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldStderr := os.Stderr
	os.Stderr = w
	launchErr := launch(config.Config{}, []string{"/bin/true"}, true)
	os.Stderr = oldStderr
	w.Close()
	stderr, err := io.ReadAll(r)
	r.Close()
	if err != nil {
		t.Fatal(err)
	}
	if launchErr == nil {
		t.Fatal("launch unexpectedly succeeded")
	}
	const prefix = "[pxy] diagnostic log: "
	line := strings.TrimSpace(string(stderr))
	path, ok := strings.CutPrefix(line, prefix)
	if !ok || !strings.HasPrefix(path, "/tmp/pxy-debug-") {
		t.Fatalf("missing diagnostic log path in stderr: %q", stderr)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		os.Remove(path)
		t.Fatalf("diagnostic log leaked after failed launch: %s (stat err: %v)", path, err)
	}
}
