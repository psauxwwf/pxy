//go:build linux

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"charm.land/fang/v2"
	"github.com/spf13/cobra"

	"pxy/internal/config"
	"pxy/internal/resolve"
)

type options struct {
	file, writeConfig       string
	quiet, resolving, debug bool
}

func printError(w io.Writer, styles fang.Styles, err error) {
	// Fang title-cases the first word, which may be a case-sensitive path.
	styles.ErrorText = styles.ErrorText.UnsetTransform()
	fang.DefaultErrorHandler(w, styles, err)
}

func executeOptions() []fang.Option {
	return []fang.Option{
		fang.WithVersion(version),
		fang.WithCommit(commit),
		fang.WithoutCompletions(),
		fang.WithoutManpage(),
		fang.WithErrorHandler(printError),
	}
}

func rootCmd() *cobra.Command {
	var opts options
	root := &cobra.Command{
		Use:   "pxy [flags] program [arguments...]",
		Short: "Run a Linux TCP client through a chain of proxies",
		Long: "Run a Linux TCP client through a chain of proxies.\n" +
			"TCP is proxied through every chain type; direct routes use localnet,\n" +
			"localname and DNAT rules. Use --resolve to look up real IPv4 addresses\n" +
			"through the chain.\n\n" +
			"Omitted YAML sections use: chain.mode dynamic, chain.length 1,\n" +
			"dns.proxy false, timeouts connect 10s and read 4s. The standard config\n" +
			"from --write-config (and pxy.yaml) instead sets strict, dns.proxy true,\n" +
			"localnet/localname exclusions, connect 8s and read 15s.\n\n" +
			"pxy flags must come BEFORE the program name. All arguments after\n" +
			"the program name are passed to that program unchanged. The setup and\n" +
			"check command names are reserved.",
		Example: "  pxy --write-config pxy.yaml\n" +
			"  pxy --file pxy.yaml curl --silent https://ident.me\n" +
			"  pxy -q -f pxy.yaml ssh user@example.com\n" +
			"  pxy --file pxy.yaml --resolve example.com\n" +
			"  pxy check --file pxy.yaml",
		SilenceUsage:          true,
		SilenceErrors:         true,
		DisableFlagsInUseLine: true,
		CompletionOptions:     cobra.CompletionOptions{DisableDefaultCmd: true},
		TraverseChildren:      true,
		Args: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("file") && opts.file == "" {
				return fmt.Errorf("--file requires a non-empty path")
			}
			if cmd.Flags().Changed("write-config") {
				if opts.writeConfig == "" {
					return fmt.Errorf("--write-config requires a non-empty path")
				}
				if cmd.Flags().Changed("file") || cmd.Flags().Changed("resolve") || opts.debug {
					return fmt.Errorf("--write-config cannot be combined with --file, --resolve or --debug")
				}
				return cobra.NoArgs(cmd, args)
			}
			if opts.resolving {
				if opts.debug {
					return fmt.Errorf("--debug requires a target program; cannot combine with --resolve")
				}
				return cobra.ExactArgs(1)(cmd, args)
			}
			return cobra.MinimumNArgs(1)(cmd, args)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			return run(cmd.Context(), opts, args, cmd.OutOrStdout(), cmd.ErrOrStderr())
		},
	}
	root.Flags().StringVarP(&opts.file, "file", "f", "", "Path to the YAML configuration file")
	root.Flags().StringVarP(&opts.writeConfig, "write-config", "w", "", "Write the standard YAML configuration to a new file")
	root.Flags().BoolVarP(&opts.quiet, "quiet", "q", false, "Suppress proxy diagnostics")
	root.Flags().BoolVarP(&opts.debug, "debug", "d", false, "Trace target and child network syscalls to a private /tmp log (requires strace)")
	root.Flags().BoolVarP(&opts.resolving, "resolve", "r", false, "Resolve a hostname to real IPv4 addresses through the chain")
	// The wrapped program owns every argument after its name, including flags
	// that happen to also be recognized by pxy.
	root.Flags().SetInterspersed(false)
	configureCompletion(root)
	root.AddCommand(setupCmd(), checkCmd(&opts))
	// A real subcommand makes Cobra install its default "help" command,
	// which would shadow a wrapped program named help.
	root.SetHelpCommand(&cobra.Command{Use: "__pxy_help", Hidden: true, Run: func(*cobra.Command, []string) {}})
	root.SetVersionTemplate("Pxy {{.Version}} (Go broker / C shim)\n")
	return root
}

func run(ctx context.Context, opts options, args []string, stdout, stderr io.Writer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if opts.writeConfig != "" {
		if err := config.WriteDefault(opts.writeConfig); err != nil {
			return err
		}
		if !opts.quiet {
			_, err := fmt.Fprintln(stdout, "Wrote standard configuration to", opts.writeConfig)
			return err
		}
		return nil
	}
	c, source, err := config.Load(opts.file, prefix)
	if err != nil {
		return err
	}
	c.Quiet = c.Quiet || opts.quiet
	// Keep nested launchers on the chosen config after chdir.
	if source != "environment" {
		absolute, err := filepath.Abs(source)
		if err != nil {
			return err
		}
		os.Setenv("PXY_CONF_FILE", absolute)
	}
	if c.Quiet {
		os.Setenv("PXY_QUIET_MODE", "1")
	}
	if !c.Quiet {
		fmt.Fprintln(stderr, "[pxy] config:", source)
	}
	if opts.resolving {
		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		ips, err := resolve.Lookup(ctx, c, args[0], os.Getenv("PXY_DNS_SERVER"))
		if err != nil {
			return err
		}
		for _, ip := range ips {
			fmt.Fprintln(stdout, ip)
		}
		return nil
	}
	return launch(c, args, opts.debug)
}
