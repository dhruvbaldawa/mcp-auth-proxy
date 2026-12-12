// ABOUTME: Tests for the consent subcommand: options from the provider config,
// ABOUTME: refusals before any I/O, the encrypted state file, and --force stdout.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"filippo.io/age"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/consent"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/envelope"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/rotation"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/testutil"
)

const (
	fakeSecret       = "fake-client-secret-cmd-1"
	fakeConsentToken = "fake-refresh-token-cmd-9"
	fakeIssuedSecret = "fake-dcr-issued-secret-cmd-3"
)

// consentFixture is a config with an oauth2 provider "todoist" (configured
// client, callback port 53682), an oauth2 provider "google" (confidential
// client, no callback port) and a static provider "static", plus the age
// identity and state directory it names.
type consentFixture struct {
	dir, cfgPath, stateDir string
	id                     *age.HybridIdentity
}

func newConsentFixture(t *testing.T, tokenURL, upstream string) consentFixture {
	t.Helper()
	dir := t.TempDir()
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(dir, "state")
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	idPath := writeFile(t, dir, "age.key", id.String()+"\n")
	secret := writeFile(t, dir, "client_secret", "  "+fakeSecret+"\n")
	cfg := writeFile(t, dir, "config.yaml", fmt.Sprintf(`
age_identity_file: %s
state_dir: %s
allow_insecure_loopback: true
providers:
  - name: todoist
    inbound_token_file: /run/secrets/todoist_inbound
    credential:
      type: oauth2_refresh
      token_url: %s
      client_id: todoist-client
      scopes: [data:read]
      callback_port: 53682
      resource: %s
    routes:
      - prefix: /todoist
        upstream: %s
      - prefix: /todoist2
        upstream: https://second.example/mcp
  - name: google
    inbound_token_file: /run/secrets/google_inbound
    credential:
      type: oauth2_refresh
      token_url: https://oauth2.googleapis.com/token
      client_id: google-client
      client_secret_file: %s
      scopes: [a, b]
    routes:
      - prefix: /gmail
        upstream: https://gmailmcp.googleapis.com/mcp/v1
  - name: static
    inbound_token_file: /run/secrets/static_inbound
    credential: {type: static, value_file: /run/secrets/key}
    routes:
      - prefix: /static
        upstream: https://static.example/mcp
`, idPath, stateDir, tokenURL, upstream, upstream, secret))
	return consentFixture{dir: dir, cfgPath: cfg, stateDir: stateDir, id: id}
}

// stubDeps records what the subcommand did and lets run return a canned result.
type stubDeps struct {
	listened, ran, wrote bool
	port                 int
	gotOpts              consent.Options
	result               consent.Result
	runErr               error
}

func (s *stubDeps) deps() consentDeps {
	d := defaultConsentDeps()
	d.listen = func(ctx context.Context, port int) (net.Listener, error) {
		s.listened, s.port = true, port
		var lc net.ListenConfig
		return lc.Listen(ctx, "tcp", "127.0.0.1:0")
	}
	write := d.writeState
	d.writeState = func(p string, b []byte) error {
		s.wrote = true
		return write(p, b)
	}
	d.run = func(_ context.Context, o consent.Options, cd consent.Deps) (consent.Result, error) {
		s.ran, s.gotOpts = true, o
		_ = cd.Listener.Close()
		_, _ = io.WriteString(cd.Stderr, "Open this URL in a browser\n")
		return s.result, s.runErr
	}
	return d
}

// todoistResult is a consent result bound to the fixture's todoist provider.
func todoistResult(tokenURL string) consent.Result {
	return consent.Result{Envelope: envelope.Envelope{
		Instance: "todoist", TokenURL: tokenURL, ClientID: "todoist-client",
		Scopes: []string{"data:read"}, RefreshToken: fakeConsentToken,
	}}
}

func consentHygiene(t *testing.T, id *age.HybridIdentity) *testutil.Hygiene {
	t.Helper()
	h := testutil.NewHygiene(t)
	h.Register(fakeSecret, fakeConsentToken, fakeIssuedSecret, id.String())
	return h
}

func TestConsentRefusals(t *testing.T) {
	const tokenURL = "https://todoist.com/oauth/access_token"
	fx := newConsentFixture(t, tokenURL, "https://ai.todoist.net/mcp")
	noSeedCfg := writeFile(t, fx.dir, "nosecret.yaml", strings.Replace(mustRead(t, fx.cfgPath), "client_secret_file: "+filepath.Join(fx.dir, "client_secret"), "client_secret_file: /nonexistent", 1))
	badID := writeFile(t, fx.dir, "badid.yaml", strings.Replace(mustRead(t, fx.cfgPath), filepath.Join(fx.dir, "age.key"), writeFile(t, fx.dir, "legacy.key", legacyIdentity(t)), 1))
	cfg := []string{"--config", fx.cfgPath}
	cases := []struct {
		name     string
		args     []string
		wantCode int
		says     string
	}{
		{"no config", []string{"--provider", "todoist"}, exitUsage, "--config is required"},
		{"no provider", cfg, exitUsage, "--provider is required"},
		{"bad port", append(cfg, "--provider", "todoist", "--port", "70000"), exitUsage, "--port"},
		{"negative port", append(cfg, "--provider", "todoist", "--port", "-2"), exitUsage, "--port"},
		{"stray argument", append(cfg, "--provider", "todoist", "extra"), exitUsage, "unexpected argument"},
		{"unknown flag", append(cfg, "--instance", "x"), exitUsage, "flag provided but not defined"},
		{"missing config", []string{"--config", "/nonexistent.yaml", "--provider", "todoist"}, exitError, "reading config"},
		{"unknown provider", append(cfg, "--provider", "nope"), exitUsage, `--provider "nope" is not in the config`},
		{"static provider", append(cfg, "--provider", "static"), exitUsage, "only to oauth2_refresh"},
		{"port required", append(cfg, "--provider", "google"), exitUsage, "--port is required"},
		{"reserved auth param", append(cfg, "--provider", "todoist", "--auth-param", "state=x"), exitUsage, "reserved"},
		{"malformed auth param", append(cfg, "--provider", "todoist", "--auth-param", "novalue"), exitUsage, "key=value"},
		{"missing client secret file", []string{"--config", noSeedCfg, "--provider", "google", "--port", "0"}, exitError, "client_secret_file"},
		{"legacy identity", []string{"--config", badID, "--provider", "todoist"}, exitError, "post-quantum"},
		{"--force with --recipient", append(cfg, "--provider", "todoist", "--force", "--recipient", fx.id.Recipient().String()), exitUsage, "can't be combined with --recipient"},
		{"both recipient flags", append(cfg, "--provider", "todoist", "--recipient", fx.id.Recipient().String(), "--recipient-file", "/x"), exitUsage, "mutually exclusive"},
		{"non-PQ recipient", append(cfg, "--provider", "todoist", "--recipient", "age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq"), exitError, "--recipient"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := consentHygiene(t, fx.id)
			s := &stubDeps{result: todoistResult(tokenURL)}
			var stdout bytes.Buffer
			code := runConsent(tc.args, &stdout, h, s.deps())
			if code != tc.wantCode || s.ran || s.listened {
				t.Fatalf("code=%d ran=%v listened=%v, want %d and no I/O\nstderr: %s", code, s.ran, s.listened, tc.wantCode, h.Output())
			}
			if !strings.Contains(h.Output(), tc.says) {
				t.Errorf("stderr %q does not contain %q", h.Output(), tc.says)
			}
			if stdout.Len() != 0 || s.wrote {
				t.Errorf("stdout = %q, wrote = %v; want neither", stdout.String(), s.wrote)
			}
		})
	}
	t.Run("client_id missing without --register", func(t *testing.T) {
		h := consentHygiene(t, fx.id)
		noID := writeFile(t, fx.dir, "noid.yaml", strings.Replace(mustRead(t, fx.cfgPath), "      client_id: todoist-client\n", "", 1))
		s := &stubDeps{}
		if code := runConsent([]string{"--config", noID, "--provider", "todoist"}, io.Discard, h, s.deps()); code != exitUsage || s.ran {
			t.Fatalf("code = %d ran = %v", code, s.ran)
		}
		if !strings.Contains(h.Output(), "pass --register") {
			t.Fatalf("stderr = %q", h.Output())
		}
	})
}

func TestConsentOptionsComeFromConfig(t *testing.T) {
	fx := newConsentFixture(t, "https://todoist.com/oauth/access_token", "https://ai.todoist.net/mcp")
	for _, tc := range []struct {
		name     string
		args     []string
		wantPort int
		check    func(t *testing.T, o consent.Options)
	}{
		{"configured client reuses callback_port", []string{"--provider", "todoist", "--auth-param", "prompt=consent"}, 53682, func(t *testing.T, o consent.Options) {
			if o.Instance != "todoist" || o.Resource != "https://ai.todoist.net/mcp" || o.ClientID != "todoist-client" ||
				o.TokenURL != "https://todoist.com/oauth/access_token" || strings.Join(o.Scopes, " ") != "data:read" ||
				o.Register || o.ClientSecret != "" || len(o.AuthParams) != 1 || o.AuthParams[0] != (consent.Param{Key: "prompt", Value: "consent"}) {
				t.Errorf("options = %+v", o)
			}
		}},
		{"--port overrides callback_port", []string{"--provider", "todoist", "--port", "9000"}, 9000, nil},
		{"--register takes a free port and no client id", []string{"--provider", "todoist", "--register"}, 0, func(t *testing.T, o consent.Options) {
			if !o.Register || o.ClientID != "" || o.ClientSecret != "" {
				t.Errorf("options = %+v", o)
			}
		}},
		{"confidential client reads its secret", []string{"--provider", "google", "--port", "0", "--auth-url", "https://accounts.google.com/o/oauth2/v2/auth"}, 0, func(t *testing.T, o consent.Options) {
			if o.ClientID != "google-client" || o.ClientSecret != fakeSecret || o.AuthURL != "https://accounts.google.com/o/oauth2/v2/auth" ||
				o.TokenURL != "https://oauth2.googleapis.com/token" || o.Resource != "https://gmailmcp.googleapis.com/mcp/v1" {
				t.Errorf("options = %+v", o)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := consentHygiene(t, fx.id)
			s := &stubDeps{runErr: consent.ErrStateMismatch}
			code := runConsent(append([]string{"--config", fx.cfgPath}, tc.args...), io.Discard, h, s.deps())
			if code != exitError || !s.ran || !strings.Contains(h.Output(), "state does not match") {
				t.Fatalf("code = %d ran = %v; stderr %s", code, s.ran, h.Output())
			}
			if s.port != tc.wantPort {
				t.Errorf("listen port = %d, want %d", s.port, tc.wantPort)
			}
			if tc.check != nil {
				tc.check(t, s.gotOpts)
			}
			if s.wrote {
				t.Error("a failed run wrote state")
			}
		})
	}
}

// TestConsentResourceComesFromCredential checks that consent sends
// credential.resource, not the first route's upstream.
func TestConsentResourceComesFromCredential(t *testing.T) {
	fx := newConsentFixture(t, "https://todoist.com/oauth/access_token", "https://ai.todoist.net/mcp")
	cfg := writeFile(t, fx.dir, "resource.yaml", strings.Replace(mustRead(t, fx.cfgPath), "resource: https://ai.todoist.net/mcp", "resource: https://second.example/mcp", 1))
	h := consentHygiene(t, fx.id)
	s := &stubDeps{runErr: consent.ErrStateMismatch}
	_ = runConsent([]string{"--config", cfg, "--provider", "todoist"}, io.Discard, h, s.deps())
	if !s.ran || s.gotOpts.Resource != "https://second.example/mcp" {
		t.Fatalf("ran = %v resource = %q; stderr %s", s.ran, s.gotOpts.Resource, h.Output())
	}
}

func TestConsentWritesEncryptedState(t *testing.T) {
	const tokenURL = "https://todoist.com/oauth/access_token"
	fx := newConsentFixture(t, tokenURL, "https://ai.todoist.net/mcp")
	h := consentHygiene(t, fx.id)
	s := &stubDeps{result: todoistResult(tokenURL)}
	var stdout bytes.Buffer
	if code := runConsent([]string{"--config", fx.cfgPath, "--provider", "todoist"}, &stdout, h, s.deps()); code != exitOK {
		t.Fatalf("code = %d; stderr %s", code, h.Output())
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want nothing without --force", stdout.String())
	}
	path := filepath.Join(fx.stateDir, "todoist.age")
	if !strings.Contains(h.Output(), "Wrote the encrypted state for provider todoist to "+path) || strings.Contains(h.Output(), "Warning") {
		t.Fatalf("stderr = %q", h.Output())
	}
	assertState(t, fx, path)
}

// TestConsentRecipientWithoutIdentity: with --recipient, consent seals to
// the given recipient and never reads the identity, so it can run off-host
// (on a laptop with a browser); the proxy's identity then decrypts the state.
func TestConsentRecipientWithoutIdentity(t *testing.T) {
	const tokenURL = "https://todoist.com/oauth/access_token"
	fx := newConsentFixture(t, tokenURL, "https://ai.todoist.net/mcp")
	noID := writeFile(t, fx.dir, "offhost.yaml", strings.Replace(mustRead(t, fx.cfgPath), filepath.Join(fx.dir, "age.key"), "/nonexistent/age.key", 1))
	h := consentHygiene(t, fx.id)
	s := &stubDeps{result: todoistResult(tokenURL)}
	var stdout bytes.Buffer
	if code := runConsent([]string{"--config", noID, "--provider", "todoist", "--recipient", fx.id.Recipient().String()}, &stdout, h, s.deps()); code != exitOK {
		t.Fatalf("code = %d; stderr %s", code, h.Output())
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want nothing", stdout.String())
	}
	assertState(t, fx, filepath.Join(fx.stateDir, "todoist.age"))

	// Without --recipient, the same config fails on the missing identity before the browser step.
	s = &stubDeps{result: todoistResult(tokenURL)}
	if code := runConsent([]string{"--config", noID, "--provider", "todoist"}, &stdout, h, s.deps()); code != exitError || s.ran || !strings.Contains(h.Output(), "age_identity_file") {
		t.Fatalf("code = %d ran = %v; stderr %s", code, s.ran, h.Output())
	}
}

func TestConsentForcePrintsEnvelope(t *testing.T) {
	const tokenURL = "https://todoist.com/oauth/access_token"
	fx := newConsentFixture(t, tokenURL, "https://ai.todoist.net/mcp")
	h := consentHygiene(t, fx.id)
	res := todoistResult(tokenURL)
	res.ClientSecret = fakeIssuedSecret
	s := &stubDeps{result: res}
	var stdout bytes.Buffer
	if code := runConsent([]string{"--config", fx.cfgPath, "--provider", "todoist", "--register", "--force"}, &stdout, h, s.deps()); code != exitOK {
		t.Fatalf("code = %d; stderr %s", code, h.Output())
	}
	var m map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &m); err != nil || m["refresh_token"] != fakeConsentToken || m["client_secret"] != fakeIssuedSecret ||
		!strings.HasSuffix(stdout.String(), "}\n") || strings.Count(stdout.String(), "\n") != 1 {
		t.Fatalf("stdout is not the one-line envelope with client_secret (err %v)", err)
	}
	if s.wrote || len(dirNames(t, fx.stateDir)) != 0 {
		t.Fatal("--force wrote a state file")
	}
	if !strings.Contains(h.Output(), "Set credential.client_id") {
		t.Fatalf("stderr does not say how to record the registration: %q", h.Output())
	}
}

func TestConsentRegisteredSecretNeedsForce(t *testing.T) {
	const tokenURL = "https://todoist.com/oauth/access_token"
	fx := newConsentFixture(t, tokenURL, "https://ai.todoist.net/mcp")
	h := consentHygiene(t, fx.id)
	res := todoistResult(tokenURL)
	res.ClientSecret = fakeIssuedSecret
	s := &stubDeps{result: res}
	var stdout bytes.Buffer
	if code := runConsent([]string{"--config", fx.cfgPath, "--provider", "todoist", "--register"}, &stdout, h, s.deps()); code != exitError {
		t.Fatalf("code = %d; stderr %s", code, h.Output())
	}
	if !strings.Contains(h.Output(), "rerun with --force") || stdout.Len() != 0 || s.wrote {
		t.Fatalf("stderr %q stdout %q wrote %v", h.Output(), stdout.String(), s.wrote)
	}
}

// TestConsentRefusesUnbindableGrant checks that a grant serve would refuse
// fails the command and leaves the existing state file untouched.
func TestConsentRefusesUnbindableGrant(t *testing.T) {
	const tokenURL = "https://todoist.com/oauth/access_token"
	cases := []struct {
		name, field string
		args        []string
		mutate      func(*envelope.Envelope)
	}{
		{"extra granted scope", "envelope does not match config: scopes", nil, func(e *envelope.Envelope) { e.Scopes = []string{"data:read", "data:delete"} }},
		{"client_id differs without --register", "envelope does not match config: client_id", nil, func(e *envelope.Envelope) { e.ClientID = "other-client" }},
		{"extra granted scope with --register", "envelope does not match config: scopes", []string{"--register"}, func(e *envelope.Envelope) {
			e.ClientID = "dcr-client"
			e.Scopes = []string{"data:read", "data:delete"}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := newConsentFixture(t, tokenURL, "https://ai.todoist.net/mcp")
			h := consentHygiene(t, fx.id)
			path := writeFile(t, fx.stateDir, "todoist.age", "existing state")
			res := todoistResult(tokenURL)
			tc.mutate(&res.Envelope)
			s := &stubDeps{result: res}
			args := append([]string{"--config", fx.cfgPath, "--provider", "todoist"}, tc.args...)
			if code := runConsent(args, io.Discard, h, s.deps()); code != exitError {
				t.Fatalf("code = %d; stderr %s", code, h.Output())
			}
			if s.wrote || mustRead(t, path) != "existing state" {
				t.Fatal("the existing state file was replaced")
			}
			if !strings.Contains(h.Output(), "no state was written") || !strings.Contains(h.Output(), tc.field) || strings.Contains(h.Output(), "Wrote the encrypted state") {
				t.Fatalf("stderr = %q", h.Output())
			}
		})
	}
}

// TestConsentRegisterWritesNewClientState checks that --register tolerates
// the newly issued client_id differing from the config.
func TestConsentRegisterWritesNewClientState(t *testing.T) {
	const tokenURL = "https://todoist.com/oauth/access_token"
	fx := newConsentFixture(t, tokenURL, "https://ai.todoist.net/mcp")
	h := consentHygiene(t, fx.id)
	res := todoistResult(tokenURL)
	res.Envelope.ClientID = "dcr-client"
	s := &stubDeps{result: res}
	if code := runConsent([]string{"--config", fx.cfgPath, "--provider", "todoist", "--register"}, io.Discard, h, s.deps()); code != exitOK {
		t.Fatalf("code = %d; stderr %s", code, h.Output())
	}
	if !s.wrote || !strings.Contains(h.Output(), `Set credential.client_id: "dcr-client"`) {
		t.Fatalf("wrote %v; stderr = %q", s.wrote, h.Output())
	}
}

// TestConsentEndToEnd runs the real consent flow against a fake protected
// resource and authorization server, with a fake browser following the
// printed URL, and checks the state file the command writes.
func TestConsentEndToEnd(t *testing.T) {
	as := newFakeAuthServer(t, "data:read")
	fx := newConsentFixture(t, as.URL+"/token", as.URL+"/mcp")
	h := consentHygiene(t, fx.id)
	var stdout bytes.Buffer
	if code := runE2EConsent(fx, &stdout, h); code != exitOK {
		t.Fatalf("code = %d; stderr %s", code, h.Output())
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q", stdout.String())
	}
	assertState(t, fx, filepath.Join(fx.stateDir, "todoist.age"))
}

// TestConsentEndToEndRefusesBroaderGrant checks that a real flow whose
// server grants an unrequested scope warns, exits 1 and writes no state.
func TestConsentEndToEndRefusesBroaderGrant(t *testing.T) {
	as := newFakeAuthServer(t, "data:read data:delete")
	fx := newConsentFixture(t, as.URL+"/token", as.URL+"/mcp")
	h := consentHygiene(t, fx.id)
	var stdout bytes.Buffer
	if code := runE2EConsent(fx, &stdout, h); code != exitError {
		t.Fatalf("code = %d; stderr %s", code, h.Output())
	}
	out := h.Output()
	if !strings.Contains(out, "not requested: data:delete") || !strings.Contains(out, "envelope does not match config: scopes") || !strings.Contains(out, "no state was written") {
		t.Fatalf("stderr = %q", out)
	}
	if stdout.Len() != 0 || len(dirNames(t, fx.stateDir)) != 0 {
		t.Fatalf("stdout = %q, state dir = %q; want neither", stdout.String(), dirNames(t, fx.stateDir))
	}
}

// runE2EConsent runs the real consent flow for the fixture's todoist provider
// on a free port, with a fake browser following the printed URL.
func runE2EConsent(fx consentFixture, stdout io.Writer, h *testutil.Hygiene) int {
	d := defaultConsentDeps()
	d.allowInsecureLoopback = true
	return runConsent([]string{"--config", fx.cfgPath, "--provider", "todoist", "--port", "0"}, stdout, &browserWriter{h: h}, d)
}

// assertState checks that path is the only file in the state directory, is
// mode 0600 binary age with no plaintext token, and decrypts with the
// fixture's identity to a seq-0 envelope bound to the todoist provider.
func assertState(t *testing.T, fx consentFixture, path string) {
	t.Helper()
	if names := dirNames(t, fx.stateDir); len(names) != 1 || names[0] != "todoist.age" {
		t.Fatalf("state dir = %q, want only todoist.age", names)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", fi.Mode())
	}
	raw := []byte(mustRead(t, path))
	if bytes.Contains(raw, []byte(fakeConsentToken)) || !bytes.HasPrefix(raw, []byte("age-encryption.org/v1\n")) {
		t.Fatal("state file is not binary age, or holds the plaintext token")
	}
	e, err := rotation.Open(fx.id, raw)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if e.RefreshToken != fakeConsentToken || e.Seq != 0 || e.Instance != "todoist" || e.ClientID != "todoist-client" {
		t.Fatalf("state = %v", e)
	}
	// serve's startup precedence accepts it.
	rt, err := rotation.Load(fixtureProvider(t, fx), fx.id, path, os.ReadFile)
	if err != nil || rt.Token != fakeConsentToken {
		t.Fatalf("Load: %v", err)
	}
}

// newFakeAuthServer serves RFC 9728 metadata for /mcp, RFC 8414 metadata at
// the root issuer, an authorize endpoint that redirects straight back with a
// code, and a token endpoint that redeems it for fakeConsentToken granting
// scope.
func newFakeAuthServer(t *testing.T, scope string) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON := func(v any) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(v)
		}
		switch r.URL.Path {
		case "/.well-known/oauth-protected-resource/mcp":
			writeJSON(map[string]any{"resource": srv.URL + "/mcp", "authorization_servers": []string{srv.URL}})
		case "/.well-known/oauth-authorization-server":
			writeJSON(map[string]any{"issuer": srv.URL, "authorization_endpoint": srv.URL + "/authorize",
				"token_endpoint": srv.URL + "/token", "code_challenge_methods_supported": []string{"S256"}})
		case "/authorize":
			q := r.URL.Query()
			cb, err := url.Parse(q.Get("redirect_uri"))
			if err != nil || q.Get("client_id") != "todoist-client" {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			cb.RawQuery = url.Values{"state": {q.Get("state")}, "code": {"fake-code-e2e"}}.Encode()
			http.Redirect(w, r, cb.String(), http.StatusFound)
		case "/token":
			if err := r.ParseForm(); err != nil || r.PostForm.Get("code") != "fake-code-e2e" {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
				return
			}
			writeJSON(map[string]any{"access_token": "fake-access-e2e-token", "token_type": "Bearer", "refresh_token": fakeConsentToken, "scope": scope})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// browserWriter forwards stderr to the hygiene capture and opens the first
// authorize URL it sees, following the redirect to the loopback callback.
type browserWriter struct {
	h      *testutil.Hygiene
	mu     sync.Mutex
	buf    bytes.Buffer
	opened bool
}

func (b *browserWriter) Write(p []byte) (int, error) {
	_, _ = b.h.Write(p)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Write(p)
	if b.opened {
		return len(p), nil
	}
	for line := range strings.SplitSeq(b.buf.String(), "\n") {
		if strings.HasPrefix(line, "http") && strings.Contains(line, "/authorize") {
			b.opened = true
			go func() {
				req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, line, nil)
				if res, err := http.DefaultClient.Do(req); err == nil {
					_ = res.Body.Close()
				}
			}()
			break
		}
	}
	return len(p), nil
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // G304: the test's own temp file.
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	return names
}

// legacyIdentity returns a legacy X25519 identity file's content.
func legacyIdentity(t *testing.T) string {
	t.Helper()
	id, err := age.GenerateX25519Identity() //nolint:staticcheck // SA1019: a legacy key is needed to test its rejection.
	if err != nil {
		t.Fatal(err)
	}
	return id.String() + "\n"
}

// fixtureProvider returns the fixture config's todoist provider.
func fixtureProvider(t *testing.T, fx consentFixture) config.Provider {
	t.Helper()
	cfg, err := config.Parse([]byte(mustRead(t, fx.cfgPath)))
	if err != nil {
		t.Fatal(err)
	}
	p, _ := cfg.Provider("todoist")
	return p
}
