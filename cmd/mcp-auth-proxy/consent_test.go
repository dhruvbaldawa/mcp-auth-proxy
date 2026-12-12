// ABOUTME: Tests for the consent subcommand wiring: TTY refusal, flag checks
// ABOUTME: before any I/O, and stdout carrying only the JSON object.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/consent"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/testutil"
)

const fakeSecret = "fake-client-secret-cmd-1"

// stubDeps records what the subcommand did and lets run return canned output.
type stubDeps struct {
	tty       bool
	listened  bool
	ran       bool
	gotOpts   consent.Options
	runOutput []byte
	runErr    error
}

func (s *stubDeps) deps() consentDeps {
	return consentDeps{
		isTTY: func(io.Writer) bool { return s.tty },
		listen: func(ctx context.Context, _ int) (net.Listener, error) {
			s.listened = true
			var lc net.ListenConfig
			return lc.Listen(ctx, "tcp", "127.0.0.1:0")
		},
		readFile: func(path string) ([]byte, error) {
			if path == "/run/secrets/client_secret" {
				return []byte("  " + fakeSecret + "\n"), nil
			}
			return nil, errors.New("open " + path + ": no such file")
		},
		run: func(_ context.Context, o consent.Options, d consent.Deps) ([]byte, error) {
			s.ran = true
			s.gotOpts = o
			_ = d.Listener.Close()
			_, _ = io.WriteString(d.Stderr, "Open this URL in a browser\n")
			return s.runOutput, s.runErr
		},
	}
}

func TestConsentCommand(t *testing.T) {
	base := []string{"--instance", "todoist", "--resource", "https://ai.todoist.net/mcp"}
	cases := []struct {
		name     string
		args     []string
		tty      bool
		runErr   error
		wantCode int
		wantRun  bool
		says     string
	}{
		{"register ok", append(base, "--register"), false, nil, exitOK, true, ""},
		{"tty refused", append(base, "--register"), true, nil, exitUsage, false, "stdout is a terminal"},
		{"tty with force", append(base, "--register", "--force"), true, nil, exitOK, true, ""},
		{"reserved auth param", append(base, "--register", "--auth-param", "state=x"), false, nil, exitUsage, false, "reserved"},
		{"malformed auth param", append(base, "--register", "--auth-param", "novalue"), false, nil, exitUsage, false, "key=value"},
		{"secret without token url", append(base, "--client-id", "cid", "--client-secret-file", "/run/secrets/client_secret"), false, nil, exitUsage, false, "requires --token-url"},
		{"missing secret file", append(base, "--client-id", "cid", "--client-secret-file", "/nope", "--token-url", "https://t/token"), false, nil, exitError, false, "no such file"},
		{"bad port", append(base, "--register", "--port", "70000"), false, nil, exitUsage, false, "--port"},
		{"stray argument", append(base, "--register", "extra"), false, nil, exitUsage, false, "unexpected argument"},
		{"run fails", append(base, "--register"), false, consent.ErrStateMismatch, exitError, true, "state does not match"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := testutil.NewHygiene(t)
			h.Register(fakeSecret, "fake-refresh-token-cmd-9")
			s := &stubDeps{tty: tc.tty, runErr: tc.runErr, runOutput: []byte(`{"v":1,"refresh_token":"fake-refresh-token-cmd-9"}`)}
			var stdout bytes.Buffer
			code := runConsent(tc.args, &stdout, h, s.deps())
			if code != tc.wantCode || s.ran != tc.wantRun {
				t.Fatalf("code=%d ran=%v, want %d %v\nstderr: %s", code, s.ran, tc.wantCode, tc.wantRun, h.Output())
			}
			if !tc.wantRun && s.listened {
				t.Error("listener opened although the command was refused")
			}
			if !strings.Contains(h.Output(), tc.says) {
				t.Errorf("stderr %q does not contain %q", h.Output(), tc.says)
			}
			if code != exitOK {
				if stdout.Len() != 0 {
					t.Errorf("stdout = %q, want empty on failure", stdout.String())
				}
				return
			}
			// Success: stdout is exactly the one JSON object plus a newline;
			// the human text went to stderr.
			got := stdout.Bytes()
			var m map[string]any
			if string(got) != string(s.runOutput)+"\n" || json.Unmarshal(got, &m) != nil {
				t.Errorf("stdout = %q, want exactly the JSON object and a newline", got)
			}
			if strings.Contains(h.Output(), `"v":1`) || !strings.Contains(h.Output(), "Open this URL") {
				t.Errorf("stderr = %q", h.Output())
			}
		})
	}
}

func TestConsentCommandPassesOptions(t *testing.T) {
	h := testutil.NewHygiene(t)
	h.Register(fakeSecret)
	s := &stubDeps{runOutput: []byte(`{}`)}
	args := []string{
		"--instance", "gmail-read", "--resource", "https://gmailmcp.googleapis.com/mcp/v1",
		"--client-id", "cid", "--client-secret-file", "/run/secrets/client_secret",
		"--token-url", "https://oauth2.googleapis.com/token", "--auth-url", "https://accounts.google.com/o/oauth2/v2/auth",
		"--scopes", "a b,c", "--auth-param", "access_type=offline", "--auth-param", "prompt=consent",
	}
	if code := runConsent(args, &bytes.Buffer{}, h, s.deps()); code != exitOK {
		t.Fatalf("code = %d, stderr %s", code, h.Output())
	}
	o := s.gotOpts
	if o.ClientSecret != fakeSecret || strings.Join(o.Scopes, "|") != "a|b|c" || len(o.AuthParams) != 2 ||
		o.AuthParams[1] != (consent.Param{Key: "prompt", Value: "consent"}) || o.TokenURL != "https://oauth2.googleapis.com/token" {
		t.Errorf("options = %+v", o.AuthParams)
	}
}

func TestIsTerminal(t *testing.T) {
	if isTerminal(&bytes.Buffer{}) {
		t.Error("buffer reported as a terminal")
	}
	if isTerminal(io.Discard) {
		t.Error("io.Discard reported as a terminal")
	}
}
