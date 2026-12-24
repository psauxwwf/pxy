package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"go.yaml.in/yaml/v3"
)

// WriteDefault creates a private standard configuration without replacing an
// existing file or following an existing symlink. The parent must exist.
func WriteDefault(path string) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create configuration: %w", err)
	}
	tmp := f.Name()
	cleanup := func() { _ = os.Remove(tmp) }

	encoder := yaml.NewEncoder(f)
	encoder.SetIndent(2)
	writeErr := encoder.Encode(defaultConfig)
	if err := errors.Join(writeErr, encoder.Close()); err != nil {
		_ = f.Close()
		cleanup()
		return fmt.Errorf("write standard configuration %q: %w", path, err)
	}
	// CreateTemp uses 0600; set it explicitly so the published file keeps
	// that mode regardless of umask or platform defaults.
	if err := errors.Join(f.Chmod(0600), f.Sync(), f.Close()); err != nil {
		cleanup()
		return fmt.Errorf("write standard configuration %q: %w", path, err)
	}

	// Hard-linking publishes the completed file atomically and fails with
	// EEXIST for any existing directory entry, including symlinks and
	// directories, so the never-overwrite contract is preserved.
	linkErr := os.Link(tmp, path)
	if linkErr != nil {
		cleanup()
		if errors.Is(linkErr, os.ErrExist) {
			return fmt.Errorf("refusing to overwrite existing configuration %q: %w", path, linkErr)
		}
		return fmt.Errorf("install standard configuration %q: %w", path, linkErr)
	}
	if err := os.Remove(tmp); err != nil {
		return fmt.Errorf("remove temporary configuration %q: %w", tmp, err)
	}

	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open configuration directory %q: %w", dir, err)
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return fmt.Errorf("sync configuration directory %q: %w", dir, syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close configuration directory %q: %w", dir, closeErr)
	}
	return nil
}
