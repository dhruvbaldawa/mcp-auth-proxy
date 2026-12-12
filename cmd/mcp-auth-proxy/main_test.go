// ABOUTME: Tests for CLI dispatch: exit codes, stdout/stderr separation,
// ABOUTME: and the ldflags-set version appearing in usage.

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunExitCodes(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStderr []string
	}{
		{"no subcommand", nil, exitUsage, []string{"Usage:"}},
		{"unknown subcommand", []string{"bogus"}, exitUsage, []string{`unknown subcommand "bogus"`, "Usage:"}},
		{"-h", []string{"-h"}, exitOK, []string{"Usage:"}},
		{"-help", []string{"-help"}, exitOK, []string{"Usage:"}},
		{"--help", []string{"--help"}, exitOK, []string{"Usage:"}},
		{"help", []string{"help"}, exitOK, []string{"Usage:"}},
		{"serve without flags", []string{"serve"}, exitUsage, []string{"--config is required"}},
		{"consent without flags", []string{"consent"}, exitUsage, []string{"--config is required"}},
		{"set-key without flags", []string{"set-key"}, exitUsage, []string{"mcp-auth-proxy set-key: --config is required"}},
		{"recipient without flags", []string{"recipient"}, exitUsage, []string{"mcp-auth-proxy recipient: --config is required"}},
		{"usage lists new subcommands", []string{"help"}, exitOK, []string{"set-key ", "recipient "}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if got := run(tt.args, &stdout, &stderr); got != tt.wantCode {
				t.Errorf("run(%q) = %d, want %d", tt.args, got, tt.wantCode)
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty (human text belongs on stderr)", stdout.String())
			}
			for _, want := range tt.wantStderr {
				if !strings.Contains(stderr.String(), want) {
					t.Errorf("stderr = %q, want it to contain %q", stderr.String(), want)
				}
			}
		})
	}
}

func TestUsageShowsVersion(t *testing.T) {
	old := version
	t.Cleanup(func() { version = old })
	version = "v9.9.9-test"

	for _, args := range [][]string{nil, {"--help"}} {
		var stderr bytes.Buffer
		code := run(args, &bytes.Buffer{}, &stderr)
		want := exitUsage
		if args != nil {
			want = exitOK
		}
		if code != want || !strings.Contains(stderr.String(), "mcp-auth-proxy v9.9.9-test\n") {
			t.Errorf("run(%q) = %d, usage %q; want %d and the version banner", args, code, stderr.String(), want)
		}
	}
}
