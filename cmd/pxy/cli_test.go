//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"charm.land/fang/v2"
	"github.com/spf13/cobra"

	"pxy/internal/config"
)

func TestErrorPreservesPathCase(t *testing.T) {
	for _, path := range []string{"/home/d6f/.pxy/pxy.yaml", "/home/mixedCase/Config.yaml"} {
		cmd := rootCmd()
		var out bytes.Buffer
		cmd.SetErr(&out)
		cmd.SetArgs([]string{"curl"})
		cmd.RunE = func(_ *cobra.Command, _ []string) error {
			return fmt.Errorf("%s: YAML configuration must be a mapping", path)
		}
		err := fang.Execute(context.Background(), cmd, executeOptions()...)
		if err == nil || !strings.Contains(out.String(), path) {
			t.Fatalf("error changed path %q: %v\n%s", path, err, out.String())
		}
	}
}

func TestFlagAliasesAndPassthrough(t *testing.T) {
	for _, prefix := range [][]string{
		{"--quiet", "--debug", "--file", "custom.yaml"},
		{"-q", "-d", "-f", "custom.yaml"},
	} {
		target := []string{"curl", "--quiet", "-f", "output", "-r", "--version", "--debug", "--write-config", "output.yaml", "--", "url"}
		cmd := rootCmd()
		cmd.SetArgs(append(append([]string(nil), prefix...), target...))
		called := false
		cmd.RunE = func(cmd *cobra.Command, args []string) error {
			called = true
			quiet, _ := cmd.Flags().GetBool("quiet")
			debug, _ := cmd.Flags().GetBool("debug")
			file, _ := cmd.Flags().GetString("file")
			if !quiet || !debug || file != "custom.yaml" || !reflect.DeepEqual(args, target) {
				t.Fatalf("quiet=%t file=%q args=%q", quiet, file, args)
			}
			return nil
		}
		if err := cmd.Execute(); err != nil || !called {
			t.Fatal(err, called)
		}
	}
}

func TestResolveAliases(t *testing.T) {
	for _, flag := range []string{"--resolve", "-r"} {
		cmd := rootCmd()
		cmd.SetArgs([]string{flag, "example.com"})
		cmd.RunE = func(cmd *cobra.Command, args []string) error {
			resolve, _ := cmd.Flags().GetBool("resolve")
			if !resolve || len(args) != 1 || args[0] != "example.com" {
				t.Fatal(resolve, args)
			}
			return nil
		}
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestHelpAndVersionAliases(t *testing.T) {
	for _, flag := range []string{"--help", "-h", "--version", "-v"} {
		cmd := rootCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs([]string{flag})
		if err := fang.Execute(context.Background(), cmd, executeOptions()...); err != nil {
			t.Fatal(err)
		}
		if flag == "-h" || flag == "--help" {
			for _, name := range []string{"--quiet", "--file", "--debug", "--write-config", "--resolve", "--help", "--version"} {
				if !strings.Contains(out.String(), name) {
					t.Errorf("help missing %s: %s", name, out.String())
				}
			}
		} else if !strings.Contains(out.String(), version) {
			t.Fatal(out.String())
		}
	}
}

func TestHelpDescribesTCP(t *testing.T) {
	root := rootCmd()
	if root.Short != "Run a Linux TCP client through a chain of proxies" {
		t.Errorf("Short = %q", root.Short)
	}
	for _, want := range []string{
		"Run a Linux TCP client through a chain of proxies.",
		"TCP is proxied through every chain type; direct routes use localnet,",
		"localname and DNAT rules. Use --resolve to look up real IPv4 addresses",
		"through the chain.",
		"Omitted YAML sections use: chain.mode dynamic, chain.length 1,",
		"dns.proxy false, timeouts connect 10s and read 4s.",
		"from --write-config (and pxy.yaml) instead sets strict, dns.proxy true,",
		"localnet/localname exclusions, connect 8s and read 15s.",
	} {
		if !strings.Contains(root.Long, want) {
			t.Errorf("Long missing %q: %q", want, root.Long)
		}
	}
	cmd := rootCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"--help"})
	if err := fang.Execute(context.Background(), cmd, executeOptions()...); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"TCP", "--resolve"} {
		if !strings.Contains(out.String(), name) {
			t.Errorf("rendered help missing %s: %s", name, out.String())
		}
	}
}

func TestWriteConfigAliases(t *testing.T) {
	t.Setenv("PXY_SOCKS5_PORT", "invalid")
	t.Setenv("PXY_CONF_FILE", "/nonexistent/config.yaml")
	t.Setenv("PXY_LIB", "/nonexistent/library.so")
	for _, flag := range []string{"--write-config", "-w"} {
		t.Run(flag, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "generated.yaml")
			cmd := rootCmd()
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SetArgs([]string{flag, path})
			if err := cmd.Execute(); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := config.Parse(bytes.NewReader(data)); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), path) {
				t.Fatal("missing success message:", out.String())
			}
		})
	}
}

func TestWriteConfigQuiet(t *testing.T) {
	path := filepath.Join(t.TempDir(), "generated.yaml")
	cmd := rootCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"--quiet", "-w", path})
	if err := cmd.Execute(); err != nil || out.Len() != 0 {
		t.Fatal(err, out.String())
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
}

func TestWriteConfigInvalidArguments(t *testing.T) {
	path := filepath.Join(t.TempDir(), "generated.yaml")
	for _, args := range [][]string{
		{"--write-config"},
		{"--write-config="},
		{"-w", path, "curl"},
		{"-w", path, "--file", "existing.yaml"},
		{"-w", path, "--resolve", "example.com"},
		{"-w", path, "--resolve=false"},
		{"-w", path, "--debug"},
	} {
		cmd := rootCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(args)
		if err := cmd.Execute(); err == nil {
			t.Fatalf("accepted invalid arguments: %q", args)
		}
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("invalid arguments created output: %v", err)
		}
	}
}

func TestEmptyExplicitFileIsRejected(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := config.WriteDefault(configPath); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PXY_CONF_FILE", configPath)
	for _, args := range [][]string{
		{"--file", "", "curl"},
		{"--file=", "curl"},
		{"-f", "", "curl"},
		{"--file=", "--resolve", "example.com"},
		{"--file=", "--write-config", filepath.Join(t.TempDir(), "generated.yaml")},
	} {
		cmd := rootCmd()
		called := false
		cmd.RunE = func(_ *cobra.Command, _ []string) error {
			called = true
			return nil
		}
		cmd.SetArgs(args)
		err := cmd.Execute()
		if err == nil || !strings.Contains(err.Error(), "--file requires a non-empty path") {
			t.Fatalf("args %q: err = %v, want non-empty --file error", args, err)
		}
		if called {
			t.Fatalf("args %q ran command instead of rejecting empty --file", args)
		}
	}
}

func TestDebugRequiresProgram(t *testing.T) {
	for _, args := range [][]string{
		{"--debug"},
		{"-d", "--resolve", "example.com"},
	} {
		cmd := rootCmd()
		cmd.SetArgs(args)
		if err := cmd.Execute(); err == nil {
			t.Fatalf("accepted debug mode without a target: %q", args)
		}
	}
}

func TestFangDoesNotReserveProgramNames(t *testing.T) {
	for _, program := range []string{"man", "help", "completion"} {
		cmd := rootCmd()
		cmd.SetArgs([]string{program, "--help"})
		called := false
		cmd.RunE = func(_ *cobra.Command, args []string) error {
			called = reflect.DeepEqual(args, []string{program, "--help"})
			return nil
		}
		if err := fang.Execute(context.Background(), cmd, executeOptions()...); err != nil || !called {
			t.Fatal(program, err, called)
		}
	}
}

func TestUnknownFlagAndMissingProgram(t *testing.T) {
	for _, args := range [][]string{
		{"--definitely-unknown"},
		{"-f"},
		{},
	} {
		cmd := rootCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(args)
		if err := cmd.Execute(); err == nil {
			t.Fatalf("accepted invalid arguments: %q", args)
		}
	}
}

func TestContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	path := filepath.Join(t.TempDir(), "generated.yaml")
	cmd := rootCmd()
	cmd.SetContext(ctx)
	cmd.SetArgs([]string{"--write-config", path})
	if err := cmd.Execute(); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("canceled run created output: %v", err)
	}
}
