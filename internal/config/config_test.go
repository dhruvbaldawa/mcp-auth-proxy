// ABOUTME: Tests for Parse: the brief's example configs, defaults, and every
// ABOUTME: rejection class (inline secrets, unknown keys, "*", S9, S10, age keys).

package config

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/testutil"
)

const gmailExample = `
# gmail-read: one Google grant, two routes
name: gmail-read
listen: ":8080"
inbound_token_file: /run/secrets/inbound_token
credential:
  type: oauth2_refresh
  token_url: https://oauth2.googleapis.com/token
  client_id: "892874869434-....apps.googleusercontent.com"   # not secret
  client_secret_file: /run/secrets/client_secret
  refresh_token_file: /run/secrets/refresh_token
  scopes:
    - https://www.googleapis.com/auth/gmail.readonly
    - https://www.googleapis.com/auth/calendar.events.readonly
routes:
  - prefix: /gmail
    upstream: https://gmailmcp.googleapis.com/mcp/v1
    allow_tools: [search_threads, get_thread, get_message, list_labels, list_drafts, get_draft]
  - prefix: /calendar
    upstream: https://calendarmcp.googleapis.com/mcp/v1
    allow_tools: []          # empty = deny all
`

const readwiseExample = `
# readwise: DCR public client, refresh token may rotate
name: readwise
listen: ":8080"
inbound_token_file: /run/secrets/inbound_token
credential:
  type: oauth2_refresh
  token_url: https://readwise.io/o/token/
  client_id: "<from consent --register>"
  refresh_token_file: /run/secrets/refresh_token
rotation:
  age_recipients: ["RECIPIENT"]              # public key only
  state_file: /var/lib/mcp-auth-proxy/readwise.refresh.age
routes:
  - prefix: /readwise
    upstream: https://mcp2.readwise.io/mcp
    allow_tools: [search_readwise_highlights]
`

// minimal is the smallest valid config; cases edit it with strings.Replace.
const minimal = `
name: t
inbound_token_file: /run/secrets/in
credential:
  type: oauth2_refresh
  token_url: https://auth.example.com/token
  client_id: cid
  refresh_token_file: /run/secrets/rt
routes:
  - prefix: /a
    upstream: https://mcp.example.com/mcp
`

func pqRecipient(t *testing.T) string {
	t.Helper()
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id.Recipient().String()
}

func mustParse(t *testing.T, yml string) Config {
	t.Helper()
	cfg, err := Parse([]byte(yml))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return cfg
}

func TestParseGmailExample(t *testing.T) {
	cfg := mustParse(t, gmailExample)
	if cfg.Name != "gmail-read" || cfg.Listen != ":8080" || cfg.InboundTokenFile != "/run/secrets/inbound_token" {
		t.Fatalf("top level = %q %q %q", cfg.Name, cfg.Listen, cfg.InboundTokenFile)
	}
	o := cfg.Credential.OAuth2
	if cfg.Credential.Type != CredentialOAuth2Refresh || o == nil || cfg.Credential.Static != nil {
		t.Fatalf("credential = %+v", cfg.Credential)
	}
	if o.ClientSecretFile != "/run/secrets/client_secret" || o.AuthStyle != AuthStyleAuto || len(o.Scopes) != 2 {
		t.Fatalf("oauth2 = %+v", o)
	}
	if cfg.Rotation.Enabled() {
		t.Fatal("rotation enabled without recipients")
	}
	if len(cfg.Routes) != 2 {
		t.Fatalf("routes = %d", len(cfg.Routes))
	}
	gmail, cal := cfg.Routes[0], cfg.Routes[1]
	if len(gmail.AllowTools) != 6 || gmail.AllowAllTools {
		t.Fatalf("gmail tools = %v all=%v", gmail.AllowTools, gmail.AllowAllTools)
	}
	if cal.AllowTools == nil || len(cal.AllowTools) != 0 {
		t.Fatalf("calendar tools = %#v, want empty non-nil (deny all)", cal.AllowTools)
	}
	for _, r := range cfg.Routes {
		if !slices.Equal(r.AllowMethods, DefaultAllowMethods) {
			t.Fatalf("%s methods = %v, want default", r.Prefix, r.AllowMethods)
		}
		if r.AllowClientResponses || r.AllowGetStream {
			t.Fatalf("%s per-route flags should default to false", r.Prefix)
		}
	}
	// The default must be a copy: mutating one route can't alter another or the package default.
	gmail.AllowMethods[0] = "mutated"
	if cal.AllowMethods[0] != "initialize" || DefaultAllowMethods[0] != "initialize" {
		t.Fatal("routes share the default allow_methods backing array")
	}
}

func TestParseReadwiseExampleWithPQRecipient(t *testing.T) {
	rec := pqRecipient(t)
	cfg := mustParse(t, strings.Replace(readwiseExample, "RECIPIENT", rec, 1))
	if !cfg.Rotation.Enabled() || len(cfg.Rotation.Recipients) != 1 || cfg.Rotation.AgeRecipients[0] != rec {
		t.Fatalf("rotation = %+v", cfg.Rotation)
	}
	if cfg.Rotation.StateFile != "/var/lib/mcp-auth-proxy/readwise.refresh.age" {
		t.Fatalf("state_file = %q", cfg.Rotation.StateFile)
	}
	if cfg.Credential.OAuth2.ClientSecretFile != "" || cfg.Credential.OAuth2.Scopes != nil {
		t.Fatalf("public client = %+v", cfg.Credential.OAuth2)
	}
}

func TestParseDefaultsAndOptions(t *testing.T) {
	cfg := mustParse(t, minimal)
	if cfg.Listen != DefaultListen {
		t.Fatalf("listen = %q, want %q", cfg.Listen, DefaultListen)
	}
	if cfg.Routes[0].AllowTools == nil || len(cfg.Routes[0].AllowTools) != 0 {
		t.Fatalf("absent allow_tools = %#v, want empty (deny all)", cfg.Routes[0].AllowTools)
	}

	cfg = mustParse(t, strings.Replace(minimal, "    upstream: https://mcp.example.com/mcp", `    upstream: https://mcp.example.com/mcp
    allow_methods: []
    allow_tools: ["*"]
    allow_all_tools: true
    allow_client_responses: true
    allow_get_stream: true`, 1))
	r := cfg.Routes[0]
	if r.AllowMethods == nil || len(r.AllowMethods) != 0 {
		t.Fatalf("explicit empty allow_methods = %#v, want empty", r.AllowMethods)
	}
	if !r.AllowAllTools || !r.AllowClientResponses || !r.AllowGetStream {
		t.Fatalf("route flags = %+v", r)
	}

	for _, style := range []AuthStyle{AuthStyleHeader, AuthStyleParams, AuthStyleAuto} {
		cfg = mustParse(t, strings.Replace(minimal, "  client_id: cid", "  client_id: cid\n  auth_style: "+string(style), 1))
		if cfg.Credential.OAuth2.AuthStyle != style {
			t.Fatalf("auth_style = %q, want %q", cfg.Credential.OAuth2.AuthStyle, style)
		}
	}
}

const staticBase = `
name: t
inbound_token_file: /run/secrets/in
credential:
  type: static
  value_file: /run/secrets/key
routes:
  - prefix: /todoist
    upstream: https://ai.todoist.net/mcp
`

func TestParseStatic(t *testing.T) {
	cfg := mustParse(t, staticBase)
	s := cfg.Credential.Static
	if cfg.Credential.Type != CredentialStatic || s == nil || cfg.Credential.OAuth2 != nil {
		t.Fatalf("credential = %+v", cfg.Credential)
	}
	if s.Header != DefaultStaticHeader || s.Format != DefaultStaticFormat || s.ValueFile != "/run/secrets/key" {
		t.Fatalf("static defaults = %+v", s)
	}
	cfg = mustParse(t, strings.Replace(staticBase, "  value_file: /run/secrets/key",
		"  value_file: /run/secrets/key\n  header: X-Api-Key\n  format: \"Token {{value}}\"", 1))
	if cfg.Credential.Static.Header != "X-Api-Key" || cfg.Credential.Static.Format != "Token {{value}}" {
		t.Fatalf("static = %+v", cfg.Credential.Static)
	}
}

func TestParseLoopbackAllowance(t *testing.T) {
	for _, host := range []string{"127.0.0.1:9000", "localhost:9000", "[::1]:9000"} {
		yml := strings.NewReplacer(
			"https://auth.example.com/token", "http://"+host+"/token",
			"https://mcp.example.com/mcp", "http://"+host+"/mcp",
		).Replace(minimal) + "allow_insecure_loopback: true\n"
		cfg := mustParse(t, yml)
		if !cfg.AllowInsecureLoopback || cfg.Routes[0].Upstream != "http://"+host+"/mcp" {
			t.Fatalf("%s: cfg = %+v", host, cfg)
		}
	}
}

func TestParseRejections(t *testing.T) {
	legacy, err := age.GenerateX25519Identity() //nolint:staticcheck // SA1019: a legacy key is needed to test its rejection.
	if err != nil {
		t.Fatal(err)
	}
	pq := pqRecipient(t)
	upstream := "    upstream: https://mcp.example.com/mcp"
	withRoute := func(extra string) string { return strings.Replace(minimal, upstream, upstream+"\n"+extra, 1) }
	withCred := func(extra string) string {
		return strings.Replace(minimal, "  client_id: cid", "  client_id: cid\n"+extra, 1)
	}
	withStatic := func(extra string) string {
		return strings.Replace(staticBase, "  value_file: /run/secrets/key", "  value_file: /run/secrets/key\n"+extra, 1)
	}
	secondRoute := func(prefix string) string {
		return minimal + "  - prefix: " + prefix + "\n    upstream: https://other.example.com/mcp\n"
	}
	rotation := func(body string) string { return minimal + "rotation:\n" + body }

	cases := []struct {
		name    string
		yml     string
		want    error
		mention string // substring the error must contain
	}{
		{"empty", "", ErrInvalid, "empty"},
		{"two documents", minimal + "---\n" + minimal, ErrInvalid, "single YAML document"},
		{"duplicate key", minimal + "name: u\n", ErrInvalid, "already defined"},
		{"unknown top-level key", minimal + "extra: 1\n", ErrUnknownKey, "extra"},
		{"unknown nested key", withRoute("    allow_tool: [x]"), ErrUnknownKey, "allow_tool"},
		{"unknown credential key", withCred("  audience: x"), ErrUnknownKey, "audience"},
		{"missing name", strings.Replace(minimal, "name: t\n", "", 1), ErrInvalid, "name is required"},
		{"bad name", strings.Replace(minimal, "name: t", "name: ../evil", 1), ErrInvalid, "name"},
		{"bad listen", minimal + "listen: nope\n", ErrInvalid, "listen"},
		{"missing inbound_token_file", strings.Replace(minimal, "inbound_token_file: /run/secrets/in\n", "", 1), ErrInvalid, "inbound_token_file"},
		{"missing credential type", strings.Replace(minimal, "  type: oauth2_refresh\n", "", 1), ErrInvalid, "credential.type"},
		{"unknown credential type", strings.Replace(minimal, "oauth2_refresh", "basic", 1), ErrInvalid, "credential.type"},
		{"missing client_id", strings.Replace(minimal, "  client_id: cid\n", "", 1), ErrInvalid, "client_id"},
		{"missing refresh_token_file", strings.Replace(minimal, "  refresh_token_file: /run/secrets/rt\n", "", 1), ErrInvalid, "refresh_token_file"},
		{"missing token_url", strings.Replace(minimal, "  token_url: https://auth.example.com/token\n", "", 1), ErrInvalid, "token_url"},
		{"empty scope", withCred("  scopes: [\"\"]"), ErrInvalid, "scopes"},
		{"bad auth_style", withCred("  auth_style: basic"), ErrInvalid, "auth_style"},
		{"static key on oauth2", withCred("  value_file: /x"), ErrInvalid, "credential.value_file is not valid for type oauth2_refresh"},
		{"oauth2 key on static", withStatic("  token_url: https://a.example.com/t"), ErrInvalid, "credential.token_url is not valid for type static"},
		{"static missing value_file", strings.Replace(staticBase, "  value_file: /run/secrets/key\n", "", 1), ErrInvalid, "value_file"},
		{"static format without placeholder", withStatic("  format: Bearer"), ErrInvalid, "{{value}}"},
		{"static format with newline", withStatic("  format: \"Bearer {{value}}\\r\\nX-Evil: 1\""), ErrInvalid, "control"},
		{"static bad header", withStatic("  header: \"X Api\""), ErrInvalid, "header"},

		// "*" gate.
		{"star without allow_all_tools", withRoute(`    allow_tools: ["*"]`), ErrWildcardTools, "allow_all_tools"},
		{"star mixed with names", withRoute(`    allow_tools: ["*", "x"]`), ErrWildcardTools, ""},
		{"star mixed with allow_all", withRoute("    allow_tools: [\"*\", \"x\"]\n    allow_all_tools: true"), ErrInvalid, `allow_tools: ["*"]`},
		{"allow_all without star", withRoute("    allow_tools: [x]\n    allow_all_tools: true"), ErrInvalid, `allow_tools: ["*"]`},
		{"duplicate tool", withRoute("    allow_tools: [x, x]"), ErrInvalid, "unique"},
		{"empty tool", withRoute(`    allow_tools: [""]`), ErrInvalid, "unique"},
		{"bare star method", withRoute(`    allow_methods: ["*"]`), ErrInvalid, "allow_methods"},
		{"mid star method", withRoute(`    allow_methods: ["tools/*/x"]`), ErrInvalid, "allow_methods"},

		// S9.
		{"http upstream", strings.Replace(minimal, "https://mcp.example.com", "http://mcp.example.com", 1), ErrInsecureURL, "routes[0].upstream"},
		{"http token_url", strings.Replace(minimal, "https://auth.example.com", "http://auth.example.com", 1), ErrInsecureURL, "token_url"},
		{"loopback http without allowance", strings.Replace(minimal, "https://mcp.example.com", "http://127.0.0.1:9", 1), ErrInsecureURL, "allow_insecure_loopback"},
		{"non-loopback http with allowance", strings.Replace(minimal, "https://mcp.example.com", "http://10.0.0.1", 1) + "allow_insecure_loopback: true\n", ErrInsecureURL, "https"},
		{"loopback lookalike with allowance", strings.Replace(minimal, "https://mcp.example.com", "http://127.0.0.1.evil.com", 1) + "allow_insecure_loopback: true\n", ErrInsecureURL, "https"},
		{"ftp upstream", strings.Replace(minimal, "https://mcp.example.com", "ftp://mcp.example.com", 1), ErrInsecureURL, "https"},
		{"upstream userinfo", strings.Replace(minimal, "https://mcp.example.com", "https://u:p@mcp.example.com", 1), ErrInvalid, "userinfo"},
		{"upstream query", strings.Replace(minimal, "/mcp\n", "/mcp?x=1\n", 1), ErrInvalid, "query"},
		{"upstream fragment", strings.Replace(minimal, "/mcp\n", "/mcp#f\n", 1), ErrInvalid, "fragment"},
		{"relative upstream", strings.Replace(minimal, "https://mcp.example.com/mcp", "/mcp", 1), ErrInvalid, "host"},
		{"missing upstream", strings.Replace(minimal, upstream+"\n", "", 1), ErrInvalid, "upstream is required"},

		// S10.
		{"no routes", strings.Replace(minimal, "routes:\n  - prefix: /a\n"+upstream+"\n", "", 1), ErrInvalid, "at least one route"},
		{"duplicate prefix", secondRoute("/a"), ErrRouteConflict, "overlaps"},
		{"nested prefix", secondRoute("/a/b"), ErrRouteConflict, "overlaps"},
		{"shadows healthz", secondRoute("/healthz"), ErrRouteConflict, "/healthz"},
		{"under readyz", secondRoute("/readyz/x"), ErrRouteConflict, "/readyz"},
		{"root prefix", strings.Replace(minimal, "prefix: /a", "prefix: /", 1), ErrInvalid, "prefix"},
		{"trailing slash", strings.Replace(minimal, "prefix: /a", "prefix: /a/", 1), ErrInvalid, "prefix"},
		{"double slash", strings.Replace(minimal, "prefix: /a", "prefix: /a//b", 1), ErrInvalid, "prefix"},
		{"dot segment", strings.Replace(minimal, "prefix: /a", "prefix: /a/../b", 1), ErrInvalid, "prefix"},
		{"relative prefix", strings.Replace(minimal, "prefix: /a", "prefix: a", 1), ErrInvalid, "prefix"},
		{"query in prefix", strings.Replace(minimal, "prefix: /a", "prefix: /a?x", 1), ErrInvalid, "prefix"},

		// Rotation.
		{"legacy X25519 recipient", rotation("  age_recipients: [\"" + legacy.Recipient().String() + "\"]\n  state_file: /var/lib/x.age\n"), ErrLegacyRecipient, "age-keygen"},
		{"garbage recipient", rotation("  age_recipients: [\"nope\"]\n  state_file: /var/lib/x.age\n"), ErrInvalid, "age_recipients[0]"},
		{"recipient smuggling a second line", rotation("  age_recipients: [\"" + pq + "\\n" + pq + "\"]\n  state_file: /var/lib/x.age\n"), ErrInvalid, "single age1pq1"},
		{"recipients without state_file", rotation("  age_recipients: [\"" + pq + "\"]\n"), ErrInvalid, "requires rotation.state_file"},
		{"state_file without recipients", rotation("  state_file: /var/lib/x.age\n"), ErrInvalid, "requires rotation.age_recipients"},
		{"relative state_file", rotation("  age_recipients: [\"" + pq + "\"]\n  state_file: x.age\n"), ErrInvalid, "absolute"},
		{"rotation on static", staticBase + "rotation:\n  age_recipients: [\"" + pq + "\"]\n  state_file: /var/lib/x.age\n", ErrInvalid, "oauth2_refresh"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.yml))
			if !errors.Is(err, tc.want) {
				t.Fatalf("Parse error = %v, want %v", err, tc.want)
			}
			if !strings.Contains(err.Error(), tc.mention) {
				t.Fatalf("Parse error %q does not mention %q", err, tc.mention)
			}
		})
	}
}

func TestParseRejectsInlineSecretsAtAnyDepth(t *testing.T) {
	const fake = "fake-inline-secret-9f3a1c"
	cases := []struct {
		name, yml, path, hint string
	}{
		{"top-level inbound_token", minimal + "inbound_token: " + fake + "\n", `"inbound_token"`, "inbound_token_file"},
		{"credential client_secret", strings.Replace(minimal, "  client_id: cid", "  client_id: cid\n  client_secret: "+fake, 1), `"credential.client_secret"`, "client_secret_file"},
		{"credential refresh_token", strings.Replace(minimal, "  client_id: cid", "  client_id: cid\n  refresh_token: "+fake, 1), `"credential.refresh_token"`, "refresh_token_file"},
		{"static value", strings.Replace(staticBase, "  value_file: /run/secrets/key", "  value: "+fake, 1), `"credential.value"`, "value_file"},
		{"route token", strings.Replace(minimal, "prefix: /a", "prefix: /a\n    token: "+fake, 1), `"routes[0].token"`, "_file"},
		{"deep under unknown key", minimal + "extra:\n  nested:\n    - api_key: " + fake + "\n", `"extra.nested[0].api_key"`, "value_file"},
		{"case-insensitive", minimal + "Password: " + fake + "\n", `"Password"`, "value_file"},
		{"secret", minimal + "secret: " + fake + "\n", `"secret"`, "_file"},
		{"empty value still rejected", minimal + "client_secret:\n", `"client_secret"`, "client_secret_file"},
		{"multi-line value", minimal + "refresh_token: |\n  " + fake + "\n  more\n", `"refresh_token"`, "refresh_token_file"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := testutil.NewHygiene(t)
			h.Register(fake)
			_, err := Parse([]byte(tc.yml))
			if !errors.Is(err, ErrInlineSecret) {
				t.Fatalf("Parse error = %v, want ErrInlineSecret", err)
			}
			h.Capture(err.Error())
			if !strings.Contains(err.Error(), tc.path) || !strings.Contains(err.Error(), tc.hint) {
				t.Fatalf("error %q should name %s and point to %s", err, tc.path, tc.hint)
			}
		})
	}
}

func TestCheckURL(t *testing.T) {
	ok := []struct {
		raw      string
		loopback bool
	}{
		{"https://example.com/x", false},
		{"https://example.com:8443/x", true},
		{"http://127.0.0.1:1/x", true},
		{"http://localhost/x", true},
		{"http://[::1]:1/x", true},
	}
	for _, c := range ok {
		if err := CheckURL("f", c.raw, c.loopback); err != nil {
			t.Errorf("CheckURL(%q, %v) = %v, want nil", c.raw, c.loopback, err)
		}
	}
	bad := []struct {
		raw      string
		loopback bool
		want     error
	}{
		{"", true, ErrInvalid},
		{"http://localhost/x", false, ErrInsecureURL},
		{"http://[::2]/x", true, ErrInsecureURL},
		{"https://", true, ErrInvalid},
		{"https://example.com/?", true, ErrInvalid},
		{"mailto:a@example.com", true, ErrInvalid},
		{"https://ex ample.com", true, ErrInvalid},
	}
	for _, c := range bad {
		if err := CheckURL("f", c.raw, c.loopback); !errors.Is(err, c.want) {
			t.Errorf("CheckURL(%q, %v) = %v, want %v", c.raw, c.loopback, err, c.want)
		}
	}
}
