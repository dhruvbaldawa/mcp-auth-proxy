// ABOUTME: Tests for LoadSecrets via a fake reader: trimming, optional client
// ABOUTME: secret, missing/empty/control-char failures, and redaction of Secrets.

package config

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/testutil"
)

const (
	fakeInbound      = "fake-inbound-token-7c1e"
	fakeClientSecret = "fake-client-secret-42ab"
	fakeRefresh      = "fake-refresh-token-1d9f"
	fakeStatic       = "fake-static-api-key-88e0"
)

// fakeFS returns a readFile over an in-memory map; absent paths give fs.ErrNotExist.
func fakeFS(files map[string]string) func(string) ([]byte, error) {
	return func(p string) ([]byte, error) {
		v, ok := files[p]
		if !ok {
			return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrNotExist}
		}
		return []byte(v), nil
	}
}

func newHygiene(t *testing.T) *testutil.Hygiene {
	h := testutil.NewHygiene(t)
	h.Register(fakeInbound, fakeClientSecret, fakeRefresh, fakeStatic)
	return h
}

func TestLoadSecretsOAuth2TrimsValues(t *testing.T) {
	h := newHygiene(t)
	cfg := mustParse(t, gmailExample)
	s, err := LoadSecrets(cfg, fakeFS(map[string]string{
		"/run/secrets/inbound_token": "  " + fakeInbound + "\n",
		"/run/secrets/client_secret": "\t" + fakeClientSecret + "\r\n",
		"/run/secrets/refresh_token": "\n" + fakeRefresh + "\n\n",
	}))
	if err != nil {
		t.Fatalf("LoadSecrets: %v", err)
	}
	if s.InboundToken != fakeInbound || s.ClientSecret != fakeClientSecret || s.RefreshTokenFile != fakeRefresh || s.StaticValue != "" {
		t.Fatal("LoadSecrets returned untrimmed or misplaced values")
	}
	// Accidental printing or logging of Secrets is redacted.
	h.Capture(fmt.Sprintf("%v %+v %#v %s", s, s, s, s))
	h.Logger().Info("loaded", "secrets", s)
	if !strings.Contains(h.Output(), "REDACTED") {
		t.Fatal("expected redacted output")
	}
}

func TestLoadSecretsPublicClientSkipsClientSecret(t *testing.T) {
	newHygiene(t)
	cfg := mustParse(t, strings.Replace(readwiseExample, "rotation:\n  age_recipients: [\"RECIPIENT\"]              # public key only\n  state_file: /var/lib/mcp-auth-proxy/readwise.refresh.age\n", "", 1))
	s, err := LoadSecrets(cfg, fakeFS(map[string]string{
		"/run/secrets/inbound_token": fakeInbound,
		"/run/secrets/refresh_token": "{\n  \"v\": 1\n}\n",
	}))
	if err != nil {
		t.Fatalf("LoadSecrets: %v", err)
	}
	if s.ClientSecret != "" {
		t.Fatal("public client should have no client secret")
	}
	if s.RefreshTokenFile != "{\n  \"v\": 1\n}" {
		t.Fatalf("refresh token file should keep inner newlines (envelope JSON), got %q", s.RefreshTokenFile)
	}
}

func TestLoadSecretsStatic(t *testing.T) {
	newHygiene(t)
	cfg := mustParse(t, staticBase)
	s, err := LoadSecrets(cfg, fakeFS(map[string]string{
		"/run/secrets/in":  fakeInbound,
		"/run/secrets/key": fakeStatic + "\n",
	}))
	if err != nil {
		t.Fatalf("LoadSecrets: %v", err)
	}
	if s.StaticValue != fakeStatic || s.InboundToken != fakeInbound || s.RefreshTokenFile != "" {
		t.Fatal("static secrets not loaded as expected")
	}
}

func TestLoadSecretsFailures(t *testing.T) {
	cfg := mustParse(t, gmailExample)
	good := map[string]string{
		"/run/secrets/inbound_token": fakeInbound,
		"/run/secrets/client_secret": fakeClientSecret,
		"/run/secrets/refresh_token": fakeRefresh,
	}
	with := func(path, content string, drop bool) map[string]string {
		m := map[string]string{}
		for k, v := range good {
			m[k] = v
		}
		if drop {
			delete(m, path)
		} else {
			m[path] = content
		}
		return m
	}
	cases := []struct {
		name    string
		files   map[string]string
		mention string
		notExst bool
	}{
		{"missing inbound", with("/run/secrets/inbound_token", "", true), "inbound_token_file", true},
		{"missing client secret", with("/run/secrets/client_secret", "", true), "client_secret_file", true},
		{"missing refresh token", with("/run/secrets/refresh_token", "", true), "refresh_token_file", true},
		{"empty inbound", with("/run/secrets/inbound_token", "", false), "inbound_token_file /run/secrets/inbound_token: file is empty", false},
		{"whitespace-only refresh", with("/run/secrets/refresh_token", " \n\t\n", false), "refresh_token_file /run/secrets/refresh_token: file is empty", false},
		{"inbound with inner newline", with("/run/secrets/inbound_token", fakeInbound+"\n"+fakeInbound, false), "single line", false},
		{"client secret with control char", with("/run/secrets/client_secret", fakeClientSecret+"\x00", false), "single line", false},
		{"inbound invalid utf8", with("/run/secrets/inbound_token", fakeInbound+"\xff", false), "UTF-8", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHygiene(t)
			_, err := LoadSecrets(cfg, fakeFS(tc.files))
			if err == nil {
				t.Fatal("LoadSecrets succeeded, want error")
			}
			h.Capture(err.Error())
			if !strings.Contains(err.Error(), tc.mention) {
				t.Fatalf("error %q does not mention %q", err, tc.mention)
			}
			if tc.notExst != errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("errors.Is(err, fs.ErrNotExist) = %v, want %v", !tc.notExst, tc.notExst)
			}
		})
	}
}
