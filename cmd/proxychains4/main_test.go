//go:build linux

package main

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"
)

func TestInternalModeEnvironmentConsumed(t *testing.T) {
	for _, tc := range []struct {
		name, broker, completion string
		args                     []string
		message                  string
	}{
		{"conflicting modes", "broker.sock", "context", nil, "cannot be combined"},
		{"unknown completion", "", "invalid", nil, "invalid internal completion request"},
		{"generation arguments", "", "zsh", []string{"curl"}, "invalid internal completion request"},
		{"broker arguments", "broker.sock", "", []string{"curl"}, "does not accept arguments"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(internalBrokerEnv, tc.broker)
			t.Setenv(internalCompletionEnv, tc.completion)
			err := execute(context.Background(), tc.args, io.Discard, io.Discard)
			if err == nil || !strings.Contains(err.Error(), tc.message) {
				t.Fatalf("unexpected result: %v", err)
			}
			for _, key := range []string{internalBrokerEnv, internalCompletionEnv} {
				if _, exists := os.LookupEnv(key); exists {
					t.Fatalf("internal selector was not consumed: %s", key)
				}
			}
		})
	}
}
