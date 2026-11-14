//go:build linux

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/charmbracelet/fang"
	"github.com/spf13/cobra"

	"proxychains/internal/config"
	"proxychains/internal/resolve"
)

func printError(w io.Writer, styles fang.Styles, err error) {
	// Fang title-cases the first word, which may be a case-sensitive path.
	styles.ErrorText = styles.ErrorText.UnsetTransform()
	fang.DefaultErrorHandler(w, styles, err)
}

func rootCmd() *cobra.Command {
	var file, writeConfig string
	var quiet, resolving, debug bool
	root := &cobra.Command{
		Use:   "proxychains4 [flags] program [arguments...]",
		Short: "Run a Linux TCP client through a chain of proxies",
		Long: "Run a Linux TCP client through a chain of proxies.\n\n" +
			"ProxyChains flags must come BEFORE the program name. All arguments after\n" +
			"the program name are passed to that program unchanged.",
		Version: version,
		Example: "  proxychains4 --write-config proxychains.yaml\n" +
			"  proxychains4 --file proxychains.yaml curl --silent https://ident.me\n" +
			"  proxychains4 -q -f proxychains.yaml ssh user@example.com\n" +
			"  proxychains4 --file proxychains.yaml --resolve example.com",
		SilenceUsage:          true,
		SilenceErrors:         true,
		DisableFlagsInUseLine: true,
		CompletionOptions:     cobra.CompletionOptions{DisableDefaultCmd: true},
		Args: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("write-config") {
				if writeConfig == "" {
					return fmt.Errorf("--write-config requires a non-empty path")
				}
				if cmd.Flags().Changed("file") || cmd.Flags().Changed("resolve") || debug {
					return fmt.Errorf("--write-config cannot be combined with --file, --resolve or --debug")
				}
				return cobra.NoArgs(cmd, args)
			}
			if resolving {
				if debug {
					return fmt.Errorf("--debug requires a target program; cannot combine with --resolve")
				}
				return cobra.ExactArgs(1)(cmd, args)
			}
			return cobra.MinimumNArgs(1)(cmd, args)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("write-config") {
				if err := config.WriteDefault(writeConfig); err != nil {
					return err
				}
				if !quiet {
					_, err := fmt.Fprintln(cmd.OutOrStdout(), "Wrote standard configuration to", writeConfig)
					return err
				}
				return nil
			}
			c, source, err := config.Load(file, prefix)
			if err != nil {
				return err
			}
			c.Quiet = c.Quiet || quiet
			// Keep nested launchers on the chosen config after chdir.
			if source != "environment" {
				absolute, err := filepath.Abs(source)
				if err != nil {
					return err
				}
				os.Setenv("PROXYCHAINS_CONF_FILE", absolute)
			}
			if c.Quiet {
				os.Setenv("PROXYCHAINS_QUIET_MODE", "1")
			}
			if !c.Quiet {
				fmt.Fprintln(cmd.ErrOrStderr(), "[proxychains] config:", source)
			}
			if !resolving {
				return launch(c, args, debug)
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), time.Minute)
			defer cancel()
			ips, err := resolve.Lookup(ctx, c, args[0], os.Getenv("PROXY_DNS_SERVER"))
			if err != nil {
				return err
			}
			for _, ip := range ips {
				fmt.Fprintln(cmd.OutOrStdout(), ip)
			}
			return nil
		},
	}
	root.Flags().StringVarP(&file, "file", "f", "", "Path to the YAML configuration file")
	root.Flags().StringVarP(&writeConfig, "write-config", "w", "", "Write the standard YAML configuration to a new file")
	root.Flags().BoolVarP(&quiet, "quiet", "q", false, "Suppress proxy diagnostics")
	root.Flags().BoolVarP(&debug, "debug", "d", false, "Trace target and child network syscalls to a private /tmp log (requires strace)")
	root.Flags().BoolVarP(&resolving, "resolve", "r", false, "Resolve a hostname to real IPv4 addresses through the chain")
	// The wrapped program owns every argument after its name, including flags
	// that happen to also be recognized by ProxyChains.
	root.Flags().SetInterspersed(false)
	configureCompletion(root)
	root.SetVersionTemplate("Proxychains4 {{.Version}} (Go broker / C shim)\n")
	return root
}
