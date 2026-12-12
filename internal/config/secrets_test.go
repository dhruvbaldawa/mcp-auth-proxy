// ABOUTME: Tests for LoadSecrets via a fake reader: the PQ identity, per-provider
// ABOUTME: trimming, distinct inbound tokens, unread seeds, failures, and redaction of Secrets.

package config

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/testutil"
)

const (
	fakeInbound      = "fake-inbound-token-7c1e"
	fakeInbound2     = "fake-inbound-token-2b4d"
	fakeInbound3     = "fake-inbound-token-93aa"
	fakeClientSecret = "fake-client-secret-42ab"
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

// identityFile returns a fresh hybrid identity and its file content in
// age-keygen's format (comment lines, then the key).
func identityFile(t *testing.T) (*age.HybridIdentity, string) {
	t.Helper()
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id, "# created: 2026-12-12\n# public key: " + id.Recipient().String() + "\n" + id.String() + "\n"
}

func newHygiene(t *testing.T, extra ...string) *testutil.Hygiene {
	h := testutil.NewHygiene(t)
	h.Register(fakeInbound, fakeInbound2, fakeInbound3, fakeClientSecret, fakeStatic)
	h.Register(extra...)
	return h
}

// multiFiles returns the secret files multiExample references.
func multiFiles(identity string) map[string]string {
	return map[string]string{
		"/run/secrets/age.key":              identity,
		"/run/secrets/google_inbound":       "  " + fakeInbound + "\n",
		"/run/secrets/google_client_secret": "\t" + fakeClientSecret + "\r\n",
		"/run/secrets/todoist_inbound":      fakeInbound2,
		"/run/secrets/readwise_inbound":     fakeInbound3 + "\n",
	}
}

func TestLoadSecretsMultiProvider(t *testing.T) {
	id, idFile := identityFile(t)
	h := newHygiene(t, id.String())
	s, err := LoadSecrets(mustParse(t, multiExample), fakeFS(multiFiles(idFile)))
	if err != nil {
		t.Fatalf("LoadSecrets: %v", err)
	}
	if s.Identity == nil || s.Identity.Recipient().String() != id.Recipient().String() {
		t.Fatal("identity not loaded")
	}
	g, td, rw := s.Providers["google"], s.Providers["todoist"], s.Providers["readwise"]
	if g.InboundToken != fakeInbound || g.ClientSecret != fakeClientSecret {
		t.Fatal("google secrets untrimmed or misplaced")
	}
	if td.InboundToken != fakeInbound2 || td.ClientSecret != "" || rw.InboundToken != fakeInbound3 || rw.ClientSecret != "" {
		t.Fatal("public clients' secrets wrong")
	}
	// Accidental printing or logging of Secrets is redacted, identity included.
	h.Capture(fmt.Sprintf("%v %+v %#v %s %v %#v", s, s, s, s, g, g))
	h.Logger().Info("loaded", "secrets", s, "google", g)
	if !strings.Contains(h.Output(), "REDACTED") {
		t.Fatal("expected redacted output")
	}
}

func TestLoadSecretsSeedIsNotRead(t *testing.T) {
	newHygiene(t)
	_, idFile := identityFile(t)
	files := multiFiles(idFile)
	var read []string
	readFile := func(p string) ([]byte, error) {
		read = append(read, p)
		return fakeFS(files)(p)
	}
	if _, err := LoadSecrets(mustParse(t, multiExample), readFile); err != nil {
		t.Fatalf("LoadSecrets: %v", err)
	}
	for _, p := range read {
		if p == "/run/secrets/google_seed" {
			t.Fatal("LoadSecrets read the refresh_token_file seed; it is read only when the state file is absent")
		}
	}
}

// TestLoadSecretsStaticSeedIsNotRead: a static provider's value_file is a
// seed read only when its state file is absent (rotation.LoadStatic), so
// LoadSecrets reads just the inbound token and a missing seed is no error.
func TestLoadSecretsStaticSeedIsNotRead(t *testing.T) {
	newHygiene(t)
	var read []string
	files := fakeFS(map[string]string{"/run/secrets/in": fakeInbound})
	s, err := LoadSecrets(mustParse(t, staticBase), func(p string) ([]byte, error) {
		read = append(read, p)
		return files(p)
	})
	if err != nil {
		t.Fatalf("LoadSecrets: %v", err)
	}
	if s.Identity != nil || s.Providers["t"].InboundToken != fakeInbound || len(read) != 1 {
		t.Fatalf("read %v; want only the inbound token", read)
	}
}

func TestLoadIdentityRejections(t *testing.T) {
	legacy, err := age.GenerateX25519Identity() //nolint:staticcheck // SA1019: a legacy key is needed to test its rejection.
	if err != nil {
		t.Fatal(err)
	}
	pq, pqFile := identityFile(t)
	pq2, _ := identityFile(t)
	// A malformed key whose text must not be echoed.
	garbage := "AGE-SECRET-KEY-PQ-1NOTAVALIDKEYxyz0123456789"
	cases := []struct {
		name, content, mention string
		want                   error
	}{
		{"legacy X25519", legacy.String() + "\n", "post-quantum", ErrLegacyIdentity},
		{"garbage", garbage + "\n", "not a valid age identity file", ErrInvalid},
		{"empty", "# only a comment\n", "not a valid age identity file", ErrInvalid},
		{"two identities", pqFile + pq2.String() + "\n", "exactly one identity", ErrInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHygiene(t, legacy.String(), pq.String(), pq2.String(), garbage)
			_, err := LoadIdentity("/k", fakeFS(map[string]string{"/k": tc.content}))
			if !errors.Is(err, tc.want) || !strings.Contains(err.Error(), tc.mention) {
				t.Fatalf("LoadIdentity error = %v, want %v mentioning %q", err, tc.want, tc.mention)
			}
			h.Capture(err.Error())
		})
	}
	t.Run("missing", func(t *testing.T) {
		_, err := LoadIdentity("/k", fakeFS(nil))
		if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), "age_identity_file") {
			t.Fatalf("LoadIdentity error = %v", err)
		}
	})
}

func TestLoadSecretsFailures(t *testing.T) {
	cfg := mustParse(t, multiExample)
	_, idFile := identityFile(t)
	good := multiFiles(idFile)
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
		{"missing identity", with("/run/secrets/age.key", "", true), "age_identity_file", true},
		{"missing inbound", with("/run/secrets/todoist_inbound", "", true), "providers.todoist.inbound_token_file", true},
		{"missing client secret", with("/run/secrets/google_client_secret", "", true), "providers.google.credential.client_secret_file", true},
		{"empty inbound", with("/run/secrets/google_inbound", "", false), "inbound_token_file /run/secrets/google_inbound: file is empty", false},
		{"inbound with inner newline", with("/run/secrets/google_inbound", fakeInbound+"\n"+fakeInbound, false), "single line", false},
		{"client secret with control char", with("/run/secrets/google_client_secret", fakeClientSecret+"\x00", false), "single line", false},
		{"inbound invalid utf8", with("/run/secrets/google_inbound", fakeInbound+"\xff", false), "UTF-8", false},
		{"same inbound token in two providers", with("/run/secrets/readwise_inbound", fakeInbound2, false), "providers todoist and readwise have the same inbound token", false},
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

func TestLoadSecretsTelemetryHeaders(t *testing.T) {
	const fakeOTLP = "fake-otlp-auth-value-5d1f"
	cfg := mustParse(t, minimal+"telemetry: {endpoint: \"https://otel.example.com\", headers_file: /run/secrets/otlp}\n")
	_, idFile := identityFile(t)
	files := func(headers string) map[string]string {
		return map[string]string{"/run/secrets/age.key": idFile, "/run/secrets/in": fakeInbound, "/run/secrets/otlp": headers}
	}

	t.Run("parsed", func(t *testing.T) {
		h := newHygiene(t, fakeOTLP)
		s, err := LoadSecrets(cfg, fakeFS(files("\nAuthorization:  Bearer "+fakeOTLP+" \r\nX-Scope-OrgID: tenant-1\n\n")))
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]string{"Authorization": "Bearer " + fakeOTLP, "X-Scope-OrgID": "tenant-1"}
		if fmt.Sprint(s.TelemetryHeaders) != fmt.Sprint(want) {
			t.Fatalf("TelemetryHeaders = %d entries, want %d", len(s.TelemetryHeaders), len(want))
		}
		h.Capture(fmt.Sprintf("%v %+v %#v", s, s, s))
	})

	t.Run("no headers_file", func(t *testing.T) {
		s, err := LoadSecrets(mustParse(t, minimal+"telemetry: {endpoint: \"https://otel.example.com\"}\n"), fakeFS(files("")))
		if err != nil || s.TelemetryHeaders != nil {
			t.Fatalf("TelemetryHeaders = %v, err = %v; want nil, nil", s.TelemetryHeaders, err)
		}
	})

	rejections := []struct{ name, content, mention string }{
		{"no colon", "Authorization Bearer " + fakeOTLP, "line 1 must be \"Name: value\""},
		{"bad name", "Auth orization: " + fakeOTLP, "line 1 must be"},
		{"empty value", "X-A: ok\nAuthorization:  \n", "line 2 needs a non-empty value"},
		{"control char", "Authorization: " + fakeOTLP + "\x00", "line 1 needs"},
		{"invalid utf8", "Authorization: " + fakeOTLP + "\xff", "line 1 needs"},
		{"repeated name", "Authorization: " + fakeOTLP + "\nauthorization: " + fakeOTLP, "line 2 repeats"},
		{"empty file", "\n\n", "file has no headers"},
	}
	for _, tc := range rejections {
		t.Run(tc.name, func(t *testing.T) {
			h := newHygiene(t, fakeOTLP)
			_, err := LoadSecrets(cfg, fakeFS(files(tc.content)))
			if err == nil {
				t.Fatal("LoadSecrets succeeded, want error")
			}
			h.Capture(err.Error())
			if !strings.Contains(err.Error(), "telemetry.headers_file /run/secrets/otlp: "+tc.mention) {
				t.Fatalf("error %q does not mention %q", err, tc.mention)
			}
		})
	}

	t.Run("missing file", func(t *testing.T) {
		f := files("")
		delete(f, "/run/secrets/otlp")
		if _, err := LoadSecrets(cfg, fakeFS(f)); !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), "telemetry.headers_file") {
			t.Fatalf("error = %v, want a not-exist error naming telemetry.headers_file", err)
		}
	})
}
