//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"pxy/internal/config"
	"pxy/internal/shim"
)

func setupCmd() *cobra.Command {
	return &cobra.Command{
		Use:           "setup",
		Short:         "Install the matching preload shim, standard config and zsh completion",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runSetup(cmd.Context(), prefix, libDir, cmd.OutOrStdout())
		},
	}
}

func runSetup(ctx context.Context, prefix, libDir string, stdout io.Writer) error {
	host, err := shim.DetectGlibc(ctx)
	if err != nil {
		return err
	}
	return setupWithVersion(prefix, libDir, host, stdout)
}

func setupWithVersion(prefix, libDir string, host shim.Version, stdout io.Writer) error {
	library, libPath, err := shim.Install(libDir, host)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(stdout, "Installed %s shim to %s\n", library.Distro, libPath); err != nil {
		return err
	}

	etcDir := filepath.Join(prefix, "etc")
	if err := os.MkdirAll(etcDir, 0755); err != nil {
		return fmt.Errorf("create configuration directory %q: %w", etcDir, err)
	}
	configPath := filepath.Join(etcDir, config.Filename)
	if err := config.WriteDefault(configPath); err != nil {
		if errors.Is(err, os.ErrExist) {
			info, statErr := os.Stat(configPath)
			if statErr != nil {
				return fmt.Errorf("inspect existing configuration %q: %w", configPath, statErr)
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("configuration path %q exists but is not a regular file", configPath)
			}
			if _, err := fmt.Fprintln(stdout, "Kept existing configuration", configPath); err != nil {
				return err
			}
		} else {
			return err
		}
	} else {
		// WriteDefault uses 0600 for user-generated files; the system
		// configuration must be readable by every user running pxy.
		if err := os.Chmod(configPath, 0644); err != nil {
			return fmt.Errorf("set configuration permissions %q: %w", configPath, err)
		}
		if _, err := fmt.Fprintln(stdout, "Wrote standard configuration to", configPath); err != nil {
			return err
		}
	}

	var completion bytes.Buffer
	if err := generateZshCompletion(&completion); err != nil {
		return err
	}
	completionDir := filepath.Join(prefix, "share", "zsh", "site-functions")
	if err := os.MkdirAll(completionDir, 0755); err != nil {
		return fmt.Errorf("create completion directory %q: %w", completionDir, err)
	}
	completionPath := filepath.Join(completionDir, "_pxy")
	if err := shim.WriteAtomic(completionPath, completion.Bytes(), 0644); err != nil {
		return fmt.Errorf("install completion %q: %w", completionPath, err)
	}
	_, err = fmt.Fprintln(stdout, "Installed zsh completion to", completionPath)
	return err
}
