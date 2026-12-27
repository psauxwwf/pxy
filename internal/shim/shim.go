// Package shim embeds C preload libraries built against supported Debian
// glibc releases and installs the best match for the running host.
package shim

import (
	"context"
	"embed"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Version is a glibc major.minor version.
type Version struct {
	Major int
	Minor int
}

// String returns the version as major.minor.
func (v Version) String() string {
	return fmt.Sprintf("%d.%d", v.Major, v.Minor)
}

func (v Version) atLeast(min Version) bool {
	return v.Major > min.Major || (v.Major == min.Major && v.Minor >= min.Minor)
}

type variant struct {
	distro string
	glibc  Version
}

// variants must stay ordered by glibc version. Debian images provide the
// baseline glibc tags; Debian 14 (forky) currently uses glibc 2.43.
var variants = []variant{
	{"debian10", Version{2, 28}},
	{"debian11", Version{2, 31}},
	{"debian12", Version{2, 36}},
	{"debian13", Version{2, 41}},
	{"debian14", Version{2, 43}},
}

//go:embed libs/debian10/libpxy.so.4 libs/debian11/libpxy.so.4 libs/debian12/libpxy.so.4 libs/debian13/libpxy.so.4 libs/debian14/libpxy.so.4
var files embed.FS

// Library is one embedded preload library variant.
type Library struct {
	// Distro is the Debian major release the shim was built against.
	Distro string
	// Glibc is the glibc version available in that Debian release.
	Glibc Version
	// Data is the shared library image.
	Data []byte
}

var versionRE = regexp.MustCompile(`\b(\d+)\.(\d+)\b`)

func parseGlibcVersion(output string) (Version, error) {
	for line := range strings.SplitSeq(output, "\n") {
		lower := strings.ToLower(line)
		if !strings.Contains(lower, "glibc") && !strings.Contains(lower, "gnu libc") &&
			!strings.Contains(lower, "gnu c library") {
			continue
		}
		match := versionRE.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		major, errMajor := strconv.Atoi(match[1])
		minor, errMinor := strconv.Atoi(match[2])
		if errMajor != nil || errMinor != nil {
			continue
		}
		return Version{Major: major, Minor: minor}, nil
	}
	return Version{}, fmt.Errorf("missing glibc version in %q", strings.TrimSpace(output))
}

// DetectGlibc reports the glibc version used by the running system.
func DetectGlibc(ctx context.Context) (Version, error) {
	probes := []struct {
		name string
		args []string
	}{
		{"ldd", []string{"--version"}},
		{"getconf", []string{"GNU_LIBC_VERSION"}},
	}
	var failures []string
	for _, probe := range probes {
		cmd := exec.CommandContext(ctx, probe.name, probe.args...)
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		output, err := cmd.CombinedOutput()
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", probe.name, err))
			continue
		}
		version, err := parseGlibcVersion(string(output))
		if err == nil {
			return version, nil
		}
		failures = append(failures, fmt.Sprintf("%s: %v", probe.name, err))
	}
	return Version{}, fmt.Errorf("cannot detect glibc version: %s", strings.Join(failures, "; "))
}

// Select returns the newest embedded shim compatible with host glibc.
func Select(host Version) (Library, error) {
	var selected variant
	found := false
	for _, candidate := range variants {
		if host.atLeast(candidate.glibc) {
			selected = candidate
			found = true
		}
	}
	if !found {
		return Library{}, fmt.Errorf("glibc %s is older than minimum supported %s (debian10)",
			host, variants[0].glibc)
	}
	path := filepath.Join("libs", selected.distro, "libpxy.so.4")
	data, err := files.ReadFile(path)
	if err != nil {
		return Library{}, fmt.Errorf("read embedded %s shim: %w", selected.distro, err)
	}
	return Library{Distro: selected.distro, Glibc: selected.glibc, Data: data}, nil
}

// WriteAtomic writes data to path through a temporary file in the same
// directory and renames it into place, replacing any existing file.
func WriteAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	temp := f.Name()
	defer os.Remove(temp)
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(temp, path)
}

// Install writes the shim selected for host glibc to libDir as libpxy.so.4.
func Install(libDir string, host Version) (Library, string, error) {
	library, err := Select(host)
	if err != nil {
		return Library{}, "", err
	}
	if err := os.MkdirAll(libDir, 0755); err != nil {
		return Library{}, "", fmt.Errorf("create shim directory %q: %w", libDir, err)
	}
	path := filepath.Join(libDir, "libpxy.so.4")
	if err := WriteAtomic(path, library.Data, 0644); err != nil {
		return Library{}, "", fmt.Errorf("install shim %q: %w", path, err)
	}
	return library, path, nil
}
