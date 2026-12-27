package shim

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSelectEmbeddedShims(t *testing.T) {
	for _, tc := range []struct {
		host Version
		want string
	}{
		{Version{2, 28}, "debian10"},
		{Version{2, 30}, "debian10"},
		{Version{2, 31}, "debian11"},
		{Version{2, 35}, "debian11"},
		{Version{2, 36}, "debian12"},
		{Version{2, 40}, "debian12"},
		{Version{2, 41}, "debian13"},
		{Version{2, 42}, "debian13"},
		{Version{2, 43}, "debian14"},
		{Version{2, 44}, "debian14"},
	} {
		lib, err := Select(tc.host)
		if err != nil {
			t.Fatalf("host %s: %v", tc.host, err)
		}
		if lib.Distro != tc.want {
			t.Errorf("host %s: got %s, want %s", tc.host, lib.Distro, tc.want)
		}
		if !bytes.HasPrefix(lib.Data, []byte("\x7fELF")) {
			t.Errorf("host %s: embedded shim is not ELF", tc.host)
		}
	}
	if _, err := Select(Version{2, 27}); err == nil || !strings.Contains(err.Error(), "2.28") {
		t.Fatalf("unsupported glibc: %v", err)
	}
}

func TestParseGlibcVersion(t *testing.T) {
	for _, tc := range []struct {
		output string
		want   Version
	}{
		{"ldd (Debian GLIBC 2.36-9+deb12u15) 2.36\nCopyright (C) 2022\n", Version{2, 36}},
		{"ldd (GNU libc) 2.43\nCopyright (C) 2025\n", Version{2, 43}},
		{"glibc 2.28\n", Version{2, 28}},
	} {
		got, err := parseGlibcVersion(tc.output)
		if err != nil || got != tc.want {
			t.Fatalf("%q: got %v, %v; want %v", tc.output, got, err, tc.want)
		}
	}
	for _, output := range []string{
		"unrelated output 1.2",
		"ldd (musl libc (x86_64)) Version 1.2.4",
	} {
		if _, err := parseGlibcVersion(output); err == nil {
			t.Fatalf("accepted non-glibc output %q", output)
		}
	}
}

func TestWriteAtomicReplacesAndCleansUp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "target")
	if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomic(path, []byte("new"), 0644); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "new" {
		t.Fatalf("content = %q, %v", got, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0644 {
		t.Fatalf("permissions = %v, %v", info, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "target" {
		t.Fatalf("leftover files = %v, %v", entries, err)
	}
}

func TestInstallWritesSelectedShim(t *testing.T) {
	libDir := filepath.Join(t.TempDir(), "usr", "local", "lib")
	lib, path, err := Install(libDir, Version{2, 28})
	if err != nil {
		t.Fatal(err)
	}
	if lib.Distro != "debian10" || path != filepath.Join(libDir, "libpxy.so.4") {
		t.Fatalf("unexpected install: %s %s", lib.Distro, path)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, lib.Data) {
		t.Fatal("installed shim differs from embedded data")
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0644 {
		t.Fatalf("shim permissions: %v %v", info, err)
	}
}
