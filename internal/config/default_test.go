package config

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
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
	if string(data) != defaultYAML {
		t.Fatal("output differs from the embedded standard template")
	}
	if _, err := Parse(bytes.NewReader(data)); err != nil {
		t.Fatalf("generated YAML is invalid: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm()&0077 != 0 {
		t.Fatalf("configuration must be private: %v %v", info, err)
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

func TestWriteDefaultMissingParent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing", Filename)
	if err := WriteDefault(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expected missing parent error:", err)
	}
}
