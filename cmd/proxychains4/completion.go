//go:build linux

package main

import (
	"fmt"
	"io"

	"github.com/spf13/cobra"
)

// completionContext parses only completed words, never executing the target.
// Positive values count target words, -1 expects a program, 0 expects a flag/value.
func completionContext(args []string) int {
	cmd := rootCmd()
	cmd.InitDefaultHelpFlag()
	cmd.InitDefaultVersionFlag()
	if err := cmd.Flags().Parse(args); err != nil {
		return 0
	}
	if cmd.Flags().Changed("write-config") || cmd.Flags().Changed("resolve") {
		return 0
	}
	if n := cmd.Flags().NArg(); n > 0 {
		return n
	}
	return -1
}

func generateZshCompletion(w io.Writer) error {
	// Isolate Cobra's auto-invocation footer while loading its functions.
	if _, err := io.WriteString(w, "#compdef proxychains4\n_proxychains4_setup() {\n"); err != nil {
		return err
	}
	if err := rootCmd().GenZshCompletion(w); err != nil {
		return err
	}
	_, err := io.WriteString(w, `
}
_proxychains4_setup
unfunction _proxychains4_setup
functions[_proxychains4_flags]=$functions[_proxychains4]

# Cobra owns the flags; zsh owns completion of the wrapped command.
_proxychains4() {
    local -a words=("${words[@]}")
    local CURRENT=$CURRENT
    local count
    count=$("${words[1]}" --internal-completion context "${(@)words[2,CURRENT-1]}" 2>/dev/null)
    if [[ $count == <1-> ]]; then
        local first=$((CURRENT - count))
        words=("${(@)words[first,-1]}")
        (( CURRENT -= first - 1 ))
        _normal
    elif [[ $count == -1 && ${words[CURRENT]} != -* ]]; then
        _command_names -e
    else
        _proxychains4_flags "$@"
    fi
}
compdef _proxychains4 proxychains4
if [[ $funcstack[1] == _proxychains4 ]]; then
    _proxychains4 "$@"
fi
`)
	return err
}

func internalCompletion(args []string, w io.Writer) error {
	if len(args) == 1 && args[0] == "zsh" {
		return generateZshCompletion(w)
	}
	if len(args) > 0 && args[0] == "context" {
		_, err := fmt.Fprintln(w, completionContext(args[1:]))
		return err
	}
	return fmt.Errorf("invalid internal completion request")
}

// Keep the flag metadata in Cobra, including filename filtering.
func configureCompletion(cmd *cobra.Command) {
	_ = cmd.MarkFlagFilename("file", "yaml", "yml")
	_ = cmd.MarkFlagFilename("write-config")
}
