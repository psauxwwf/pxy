//go:build linux

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pxy/internal/config"
	"pxy/internal/shim"
)

func TestSetupInstallsMatchingShimConfigAndCompletion(t *testing.T) {
	root := t.TempDir()
	prefix := filepath.Join(root, "usr", "local")
	libDir := filepath.Join(prefix, "lib")
	var out bytes.Buffer
	if err := setupWithVersion(prefix, libDir, shim.Version{Major: 2, Minor: 28}, &out); err != nil {
		t.Fatal(err)
	}
	want, err := shim.Select(shim.Version{Major: 2, Minor: 28})
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(libDir, "libpxy.so.4"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want.Data) {
		t.Fatal("setup installed a different shim")
	}
	configData, err := os.ReadFile(filepath.Join(prefix, "etc", config.Filename))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := config.Parse(bytes.NewReader(configData)); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(prefix, "etc", config.Filename))
	if err != nil || info.Mode().Perm() != 0644 {
		t.Fatalf("configuration permissions: %v %v", info, err)
	}
	completion, err := os.ReadFile(filepath.Join(prefix, "share", "zsh", "site-functions", "_pxy"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(completion), "#compdef pxy\n") {
		t.Fatal("invalid completion installed")
	}
	for _, text := range []string{"debian10", filepath.Join(libDir, "libpxy.so.4"), filepath.Join(prefix, "etc", config.Filename)} {
		if !strings.Contains(out.String(), text) {
			t.Errorf("setup output missing %q: %s", text, out.String())
		}
	}
}

func TestSetupPreservesExistingConfig(t *testing.T) {
	root := t.TempDir()
	prefix := filepath.Join(root, "usr", "local")
	libDir := filepath.Join(prefix, "lib")
	configPath := filepath.Join(prefix, "etc", config.Filename)
	if err := os.MkdirAll(filepath.Dir(configPath), 0755); err != nil {
		t.Fatal(err)
	}
	sentinel := []byte("# user configuration\n")
	if err := os.WriteFile(configPath, sentinel, 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := setupWithVersion(prefix, libDir, shim.Version{Major: 2, Minor: 31}, &out); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(configPath)
	if err != nil || !bytes.Equal(got, sentinel) {
		t.Fatalf("existing config changed: %v %q", err, got)
	}
	if !strings.Contains(out.String(), "Kept existing configuration") {
		t.Fatalf("missing preserved-config message: %s", out.String())
	}
	if _, err := os.Stat(filepath.Join(libDir, "libpxy.so.4")); err != nil {
		t.Fatal(err)
	}
}

func TestSetupRejectsNonRegularConfigPath(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, path string)
	}{
		{"directory", func(t *testing.T, path string) {
			if err := os.MkdirAll(path, 0755); err != nil {
				t.Fatal(err)
			}
		}},
		{"symlink to directory", func(t *testing.T, path string) {
			target := filepath.Join(filepath.Dir(path), "dir")
			if err := os.Mkdir(target, 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		}},
		{"dangling symlink", func(t *testing.T, path string) {
			if err := os.Symlink(filepath.Join(filepath.Dir(path), "missing"), path); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			prefix := filepath.Join(root, "usr", "local")
			libDir := filepath.Join(prefix, "lib")
			configPath := filepath.Join(prefix, "etc", config.Filename)
			if err := os.MkdirAll(filepath.Dir(configPath), 0755); err != nil {
				t.Fatal(err)
			}
			tc.setup(t, configPath)
			var out bytes.Buffer
			if err := setupWithVersion(prefix, libDir, shim.Version{Major: 2, Minor: 31}, &out); err == nil {
				t.Fatal("expected setup to fail for non-regular configuration path")
			}
			if strings.Contains(out.String(), "Kept existing configuration") {
				t.Fatalf("non-regular path reported as existing config: %s", out.String())
			}
			if _, err := os.Lstat(configPath); err != nil {
				t.Fatalf("configuration path changed: %v", err)
			}
		})
	}
}

func TestSetupCommandRegistered(t *testing.T) {
	oldPrefix, oldLibDir := prefix, libDir
	t.Cleanup(func() { prefix, libDir = oldPrefix, oldLibDir })
	prefix = filepath.Join(t.TempDir(), "usr", "local")
	libDir = filepath.Join(prefix, "lib")
	cmd := rootCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"setup"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(libDir, "libpxy.so.4")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(prefix, "etc", config.Filename)); err != nil {
		t.Fatal(err)
	}
}

func TestRunSetupDetectsHostGlibc(t *testing.T) {
	host, err := shim.DetectGlibc(context.Background())
	if err != nil {
		t.Skipf("glibc detection unavailable: %v", err)
	}
	if _, err := shim.Select(host); err != nil {
		t.Skipf("host glibc %s unsupported: %v", host, err)
	}
	prefix := filepath.Join(t.TempDir(), "usr", "local")
	var out bytes.Buffer
	if err := runSetup(context.Background(), prefix, filepath.Join(prefix, "lib"), &out); err != nil {
		t.Fatal(err)
	}
}
