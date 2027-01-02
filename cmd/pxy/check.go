//go:build linux

package main

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"pxy/internal/config"
	"pxy/internal/proxycheck"
)

type checkFunc func(context.Context, config.Config, string, func(int, config.Proxy, error)) ([]int, error)

func checkCmd(opts *options) *cobra.Command {
	var url string
	cmd := &cobra.Command{
		Use:   "check",
		Short: "Check each proxy independently and comment out failures",
		Long: "Check each active proxy sequentially and independently by downloading 1 MiB\n" +
			"(1,048,576 bytes) through it. Failed entries are commented out in the\n" +
			"selected YAML file after all checks finish. A failed endpoint can cause\n" +
			"working proxies to be commented out; use --url to choose an alternative.\n" +
			"The URL must return an uncompressed HTTP 200 response without redirects;\n" +
			"URL credentials are not supported. If too few proxies remain, the\n" +
			"resulting configuration may be invalid. The PXY_SOCKS5_PORT environment\n" +
			"shortcut cannot be edited.",
		Args: func(cmd *cobra.Command, args []string) error {
			if err := cobra.NoArgs(cmd, args); err != nil {
				return err
			}
			if (cmd.Flags().Changed("file") || cmd.Root().Flags().Changed("file")) && opts.file == "" {
				return fmt.Errorf("--file requires a non-empty path")
			}
			for _, name := range []string{"write-config", "resolve", "debug"} {
				if cmd.Root().Flags().Changed(name) {
					return fmt.Errorf("check cannot be combined with --%s", name)
				}
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runCheck(cmd.Context(), *opts, url, cmd.OutOrStdout(), cmd.ErrOrStderr(), proxycheck.Check)
		},
	}
	cmd.Flags().StringVarP(&opts.file, "file", "f", "", "Path to the YAML configuration file")
	cmd.Flags().BoolVarP(&opts.quiet, "quiet", "q", false, "Suppress proxy check progress")
	cmd.Flags().StringVar(&url, "url", proxycheck.DefaultURL, "HTTP(S) download URL serving at least 1 MiB")
	_ = cmd.MarkFlagFilename("file", "yaml", "yml")
	return cmd
}

func runCheck(ctx context.Context, opts options, url string, stdout, stderr io.Writer, check checkFunc) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cfg, path, original, err := config.LoadForCheck(opts.file, prefix)
	if err != nil {
		return err
	}

	var outputErr error
	failed, err := check(ctx, cfg, url, func(index int, proxy config.Proxy, err error) {
		if cfg.Quiet || opts.quiet || outputErr != nil {
			return
		}
		status := "ok"
		if err != nil {
			status = "failed"
		}
		_, outputErr = fmt.Fprintf(stderr, "[pxy] proxy %d %s: %s\n", index+1, proxy.Address(), status)
	})
	if err != nil {
		return err
	}
	if outputErr != nil {
		return fmt.Errorf("write proxy check progress: %w", outputErr)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(failed) == 0 {
		if !cfg.Quiet && !opts.quiet {
			_, err = fmt.Fprintln(stdout, "All proxies passed; configuration unchanged")
		}
		return err
	}
	if err := config.CommentFailedProxies(ctx, path, original, failed); err != nil {
		return err
	}
	if !cfg.Quiet && !opts.quiet {
		if _, err := fmt.Fprintf(stdout, "Commented %d failed proxies in %s\n", len(failed), path); err != nil {
			return err
		}
	}
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("proxies were commented, but the updated configuration could not be read: %w", err)
	}
	defer file.Close()
	if _, err := config.Parse(file); err != nil {
		_, err = fmt.Fprintln(stderr, "[pxy] warning: the updated configuration is invalid; edit it before use (all proxies may have failed or chain.length may exceed the remaining count)")
		return err
	}
	return nil
}
