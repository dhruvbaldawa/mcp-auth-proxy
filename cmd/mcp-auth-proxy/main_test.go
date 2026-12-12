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
		{"help", []string{"-h"}, exitOK, []string{"Usage:"}},
		{"serve without flags", []string{"serve"}, exitUsage, []string{"--config is required"}},
		{"consent without flags", []string{"consent"}, exitUsage, []string{"--instance is required"}},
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

	var stderr bytes.Buffer
	run(nil, &bytes.Buffer{}, &stderr)
	if !strings.Contains(stderr.String(), "v9.9.9-test") {
		t.Errorf("usage = %q, want it to contain the version", stderr.String())
	}
}
