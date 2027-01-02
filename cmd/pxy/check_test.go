//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"pxy/internal/config"
)

const checkTestConfig = `chain:
  mode: strict
  length: 2
proxies:
  - type: http
    host: 127.0.0.1
    port: 3128
    username: alice
    password: secret-password
  - "socks5://bob:other-password@127.0.0.1:1080"
`

func checkTestFile(t *testing.T) string {
	t.Helper()
	value, present := os.LookupEnv("PXY_SOCKS5_PORT")
	if err := os.Unsetenv("PXY_SOCKS5_PORT"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if present {
			_ = os.Setenv("PXY_SOCKS5_PORT", value)
		} else {
			_ = os.Unsetenv("PXY_SOCKS5_PORT")
		}
	})
	t.Setenv("PXY_QUIET_MODE", "0")
	t.Setenv("PXY_CONF_FILE", "")
	path := filepath.Join(t.TempDir(), "proxies.yaml")
	if err := os.WriteFile(path, []byte(checkTestConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCheckHelp(t *testing.T) {
	cmd := rootCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"check", "--help"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"--file", "--quiet", "--url", "1 MiB", "invalid"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("help missing %q: %s", want, &out)
		}
	}
}

func TestCheckInvalidArguments(t *testing.T) {
	path := checkTestFile(t)
	for _, args := range [][]string{
		{"check", "unexpected"},
		{"check", "--unknown"},
		{"check", "--url"},
		{"check", "--file="},
		{"--file=", "check"},
		{"--debug", "check", "-f", path},
		{"--resolve", "check", "-f", path},
		{"--write-config", "out.yaml", "check", "-f", path},
	} {
		cmd := rootCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(args)
		if err := cmd.Execute(); err == nil {
			t.Errorf("accepted invalid arguments %q", args)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != checkTestConfig {
		t.Fatalf("invalid command changed config: %v %q", err, data)
	}
}

func TestCheckFlagRouting(t *testing.T) {
	path := checkTestFile(t)
	for _, args := range [][]string{
		{"check", "-f", path, "-q", "--url", "http://127.0.0.1/custom"},
		{"--file", path, "--quiet", "check", "--url", "http://127.0.0.1/custom"},
	} {
		cmd := rootCmd()
		check, _, err := cmd.Find([]string{"check"})
		if err != nil {
			t.Fatal(err)
		}
		called := false
		check.RunE = func(cmd *cobra.Command, _ []string) error {
			called = true
			file, _ := cmd.Flags().GetString("file")
			quiet, _ := cmd.Flags().GetBool("quiet")
			url, _ := cmd.Flags().GetString("url")
			if file != path || !quiet || url != "http://127.0.0.1/custom" {
				t.Errorf("file=%q quiet=%t url=%q", file, quiet, url)
			}
			return nil
		}
		cmd.SetArgs(args)
		if err := cmd.Execute(); err != nil || !called {
			t.Errorf("args %q: err=%v called=%t", args, err, called)
		}
	}
}

func TestCheckFileFlagsAndCancellation(t *testing.T) {
	path := checkTestFile(t)
	for _, args := range [][]string{
		{"check", "-f", path, "--url", "http://127.0.0.1:1/"},
		{"check", "--file", path, "--quiet"},
		{"-f", path, "check", "--url", "http://127.0.0.1:1/"},
		{"--file", path, "--quiet", "check"},
	} {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		cmd := rootCmd()
		cmd.SetContext(ctx)
		cmd.SetArgs(args)
		if err := cmd.Execute(); !errors.Is(err, context.Canceled) {
			t.Errorf("%q: got %v, want context.Canceled", args, err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != checkTestConfig {
		t.Fatalf("canceled check changed config: %v %q", err, data)
	}
}

func TestCheckRejectsEnvironmentShortcut(t *testing.T) {
	path := checkTestFile(t)
	t.Setenv("PXY_SOCKS5_PORT", "1080")
	cmd := rootCmd()
	cmd.SetArgs([]string{"check", "-f", path})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "PXY_SOCKS5_PORT") {
		t.Fatalf("got %v, want environment shortcut error", err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != checkTestConfig {
		t.Fatalf("environment check changed config: %v %q", err, data)
	}
}

func TestCheckReportsAndCommentsFailures(t *testing.T) {
	path := checkTestFile(t)
	var stdout, stderr bytes.Buffer
	checker := func(_ context.Context, cfg config.Config, url string, report func(int, config.Proxy, error)) ([]int, error) {
		if url != "http://127.0.0.1/test" || len(cfg.Proxies) != 2 {
			t.Fatalf("unexpected check: url=%q proxies=%d", url, len(cfg.Proxies))
		}
		report(0, cfg.Proxies[0], nil)
		report(1, cfg.Proxies[1], errors.New("other-password"))
		return []int{1}, nil
	}
	if err := runCheck(context.Background(), options{file: path}, "http://127.0.0.1/test", &stdout, &stderr, checker); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	commented := false
	for line := range strings.SplitSeq(string(data), "\n") {
		if strings.Contains(line, "socks5://bob:other-password@127.0.0.1:1080") {
			commented = strings.HasPrefix(strings.TrimSpace(line), "#")
		}
	}
	if !commented {
		t.Fatalf("failed proxy not commented: %s", data)
	}
	if !strings.Contains(stdout.String(), "Commented 1") || !strings.Contains(stderr.String(), "127.0.0.1:3128: ok") ||
		!strings.Contains(stderr.String(), "127.0.0.1:1080: failed") || !strings.Contains(stderr.String(), "configuration is invalid") {
		t.Fatalf("unexpected output: stdout=%s stderr=%s", &stdout, &stderr)
	}
	for _, secret := range []string{"alice", "secret-password", "bob", "other-password"} {
		if strings.Contains(stdout.String(), secret) || strings.Contains(stderr.String(), secret) {
			t.Errorf("output exposed credential %q", secret)
		}
	}
}

func TestQuietCheckWarnsWhenAllProxiesFail(t *testing.T) {
	path := checkTestFile(t)
	var stdout, stderr bytes.Buffer
	checker := func(_ context.Context, cfg config.Config, _ string, report func(int, config.Proxy, error)) ([]int, error) {
		for i, proxy := range cfg.Proxies {
			report(i, proxy, errors.New("failed"))
		}
		return []int{0, 1}, nil
	}
	if err := runCheck(context.Background(), options{file: path, quiet: true}, "http://127.0.0.1/", &stdout, &stderr, checker); err != nil {
		t.Fatal(err)
	}
	if stdout.Len() != 0 || strings.Contains(stderr.String(), "127.0.0.1") || !strings.Contains(stderr.String(), "configuration is invalid") {
		t.Fatalf("quiet output: stdout=%s stderr=%s", &stdout, &stderr)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := config.Parse(bytes.NewReader(data)); err == nil {
		t.Fatal("all proxies failed but the configuration remains valid")
	}
}

func TestCheckCancellationAndConcurrentEditPreserveFile(t *testing.T) {
	for _, edit := range []bool{false, true} {
		t.Run(fmt.Sprintf("edited=%t", edit), func(t *testing.T) {
			path := checkTestFile(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			expected := checkTestConfig
			checker := func(_ context.Context, _ config.Config, _ string, _ func(int, config.Proxy, error)) ([]int, error) {
				if edit {
					expected += "# concurrent edit\n"
					if err := os.WriteFile(path, []byte(expected), 0o600); err != nil {
						t.Fatal(err)
					}
				} else {
					cancel()
				}
				return []int{0}, nil
			}
			var out bytes.Buffer
			err := runCheck(ctx, options{file: path}, "http://127.0.0.1/", &out, &out, checker)
			if err == nil || (!edit && !errors.Is(err, context.Canceled)) {
				t.Fatalf("got %v, want cancellation or changed-file error", err)
			}
			data, readErr := os.ReadFile(path)
			if readErr != nil || string(data) != expected {
				t.Fatalf("configuration overwritten: %v %q", readErr, data)
			}
		})
	}
}

func TestCheckRejectsInvalidURLWithoutExposingCredentials(t *testing.T) {
	path := checkTestFile(t)
	for _, args := range [][]string{
		{"check", "-f", path, "--url", "http://user:secret@127.0.0.1:1/data"},
		{"-f", path, "check", "--url", "not-a-url?token=secret"},
	} {
		var out bytes.Buffer
		cmd := rootCmd()
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(args)
		err := cmd.Execute()
		if err == nil || strings.Contains(err.Error(), "secret") || strings.Contains(out.String(), "secret") {
			t.Fatalf("args %q: err=%v output=%q", args, err, &out)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != checkTestConfig {
		t.Fatalf("invalid URL changed config: %v %q", err, data)
	}
}
