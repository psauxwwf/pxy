package config

import (
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
)

// Keep one commented template for the CLI, installation and release archive.
//
//go:embed proxychains.yaml
var defaultYAML string

// WriteDefault creates a private standard configuration without replacing an
// existing file or following an existing symlink. The parent must exist.
func WriteDefault(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("refusing to overwrite existing configuration %q: %w", path, err)
		}
		return fmt.Errorf("create configuration: %w", err)
	}
	_, writeErr := io.WriteString(f, defaultYAML)
	if err := errors.Join(writeErr, f.Close()); err != nil {
		return fmt.Errorf("write standard configuration %q: %w", path, err)
	}
	return nil
}
