package config

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestWriteDefault(t *testing.T) {
	path := filepath.Join(t.TempDir(), Filename)
	if err := WriteDefault(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("../../pxy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("generated YAML is invalid: %v", err)
	}
	example, err := Parse(bytes.NewReader(want))
	if err != nil || !reflect.DeepEqual(c, example) {
		t.Fatalf("root example differs from standard values: %v", err)
	}
	if c.Mode != "strict" || c.ChainLen != 1 || !c.ProxyDNS || !c.DNSOverTCP || c.RemoteSubnet.String() != "198.18.0.0/15" ||
		c.ConnectTimeout.String() != "8s" || c.ReadTimeout.String() != "15s" ||
		len(c.Proxies) != 1 || c.Proxies[0].Type != "socks5" ||
		c.Proxies[0].Address() != "127.0.0.1:1080" ||
		len(c.LocalNets) != 5 || len(c.LocalNames) != 2 ||
		c.LocalNames[0] != "*.ru" || c.LocalNames[1] != "localhost" {
		t.Fatalf("unexpected standard settings: %+v", c)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("configuration must be private: %v %v", info, err)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(entries) != 1 || entries[0].Name() != Filename {
		t.Fatalf("unexpected leftover files: %v %v", entries, err)
	}
}

func TestWriteDefaultNeverOverwrites(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing.yaml")
	sentinel := []byte("# user configuration\n")
	if err := os.WriteFile(existing, sentinel, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.yaml")
	dangling := filepath.Join(dir, "dangling.yaml")
	missing := filepath.Join(dir, "missing.yaml")
	if err := os.Symlink(existing, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(missing, dangling); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{existing, link, dangling, dir} {
		if err := WriteDefault(path); !errors.Is(err, os.ErrExist) {
			t.Errorf("expected refusal to replace %s, got %v", path, err)
		}
	}
	data, err := os.ReadFile(existing)
	if err != nil || !bytes.Equal(data, sentinel) {
		t.Fatal("existing file changed:", string(data), err)
	}
	if _, err := os.Lstat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("dangling symlink target was created:", err)
	}
}

func TestWriteDefaultCleansUpTempFilesOnRefusal(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, path string)
	}{
		{"file", func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("# existing\n"), 0600); err != nil {
				t.Fatal(err)
			}
		}},
		{"directory", func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0755); err != nil {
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
			dir := t.TempDir()
			path := filepath.Join(dir, Filename)
			tc.setup(t, path)
			if err := WriteDefault(path); !errors.Is(err, os.ErrExist) {
				t.Fatalf("expected refusal to replace %s, got %v", path, err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 || entries[0].Name() != Filename {
				t.Fatalf("unexpected leftover files: %v", entries)
			}
		})
	}
}

func TestWriteDefaultUsesDefaultConfig(t *testing.T) {
	original := defaultConfig
	t.Cleanup(func() { defaultConfig = original })
	defaultConfig.Chain.Mode = "random"
	defaultConfig.Proxies = []Proxy{{Type: "http", Host: "192.0.2.10", Port: 8080}}

	path := filepath.Join(t.TempDir(), Filename)
	if err := WriteDefault(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(bytes.NewReader(data))
	if err != nil || c.Mode != "random" || len(c.Proxies) != 1 || c.Proxies[0] != defaultConfig.Proxies[0] {
		t.Fatalf("dump did not use defaultConfig: %+v, %v", c, err)
	}
}

func TestWriteDefaultMissingParent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing", Filename)
	if err := WriteDefault(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expected missing parent error:", err)
	}
}
