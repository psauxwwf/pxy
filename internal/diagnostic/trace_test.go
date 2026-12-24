//go:build linux

package diagnostic

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestNewRequiresStrace(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	if _, err := New(); err == nil || !strings.Contains(err.Error(), "requires strace") {
		t.Fatal("missing tracer must be an error:", err)
	}
}

func TestTrace(t *testing.T) {
	bin := t.TempDir()
	tracer := filepath.Join(bin, "strace")
	if err := os.WriteFile(tracer, []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	t.Setenv("TMPDIR", t.TempDir())
	trace, err := New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(trace.Path) })
	second, err := New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(second.Path) })
	if trace.Tracer != tracer || trace.Path == second.Path || filepath.Dir(trace.Path) != "/tmp" {
		t.Fatalf("unexpected trace: %+v", trace)
	}
	info, err := os.Stat(trace.Path)
	if err != nil || info.Mode().Perm()&0077 != 0 {
		t.Fatalf("log must be private: %v %v", info, err)
	}
	args, env := trace.Command("/bin/example", []string{"example", "--token", "sensitive"},
		[]string{"PATH=/usr/bin", "LD_PRELOAD=/lib/shim.so /lib/other.so", "PXY_SOCKET=/tmp/broker.sock"})
	if !reflect.DeepEqual(env, []string{"PATH=/usr/bin", "PXY_SOCKET=/tmp/broker.sock"}) {
		t.Fatalf("tracer must not inherit LD_PRELOAD: %q", env)
	}
	if !reflect.DeepEqual(args[len(args)-5:], []string{"--argv0=example", "--", "/bin/example", "--token", "sensitive"}) {
		t.Fatal("target argv changed:", args)
	}
	joined := strings.Join(args, "\n")
	for _, want := range []string{"-D", "-f", "trace=%network,%process", "raw=!socket,connect",
		"-E\nLD_PRELOAD=/lib/shim.so /lib/other.so", trace.Path} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q: %q", want, args)
		}
	}
	header, err := os.ReadFile(trace.Path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"broker is not traced", "UDP: connect/getsockname are shadow state",
		"bind runs on a hidden reservation", "Broker routing/relay is untraced"} {
		if !strings.Contains(string(header), want) {
			t.Fatalf("missing %q in trace header: %s", want, header)
		}
	}
}

func TestTracePreservesInvocationArgv0(t *testing.T) {
	trace := &Trace{Tracer: "/usr/bin/strace", Path: "/tmp/pxy-debug-test.log"}
	for _, tc := range []struct {
		name       string
		program    string
		invocation string
		extraArgs  []string
	}{
		{"path lookup", "/usr/bin/busybox", "busybox", []string{"sh", "-c", "echo \"$0\""}},
		{"relative path", "./bin/tool", "./bin/tool", []string{"--flag"}},
		{"absolute path", "/opt/tool", "/opt/tool", []string{"--flag"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			argv := append([]string{tc.invocation}, tc.extraArgs...)
			args, _ := trace.Command(tc.program, argv, nil)
			wantTail := append([]string{"--argv0=" + tc.invocation, "--", tc.program}, tc.extraArgs...)
			if !reflect.DeepEqual(args[len(args)-len(wantTail):], wantTail) {
				t.Fatalf("target invocation changed: %q", args)
			}
		})
	}
}
