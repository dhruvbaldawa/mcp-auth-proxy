// ABOUTME: Tests for Parse: the multi-provider example, defaults, and every
// ABOUTME: rejection class (inline secrets, unknown keys, providers, tools, S9, S10).

package config

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/testutil"
)

// multiExample is one process serving three providers: Google (two routes,
// one grant), Todoist and Readwise (DCR public clients that rotate).
const multiExample = `
listen: ":8080"
age_identity_file: /run/secrets/age.key
state_dir: /var/lib/mcp-auth-proxy
providers:
  - name: google
    inbound_token_file: /run/secrets/google_inbound
    credential:
      type: oauth2_refresh
      token_url: https://oauth2.googleapis.com/token
      client_id: "892874869434-....apps.googleusercontent.com"   # not secret
      client_secret_file: /run/secrets/google_client_secret
      refresh_token_file: /run/secrets/google_seed   # optional seed
      resource: https://gmailmcp.googleapis.com/mcp/v1  # routes differ, so name one
      scopes:
        - https://www.googleapis.com/auth/gmail.readonly
        - https://www.googleapis.com/auth/calendar.events.readonly
    routes:
      - prefix: /gmail
        upstream: https://gmailmcp.googleapis.com/mcp/v1
        allow_tools: [search_threads, get_thread]
      - prefix: /calendar
        upstream: https://calendarmcp.googleapis.com/mcp/v1
        allow_tools: []          # empty = deny every tool
  - name: todoist
    inbound_token_file: /run/secrets/todoist_inbound
    credential:
      type: oauth2_refresh
      token_url: https://todoist.com/oauth/access_token
      client_id: todoist-dcr-client
      callback_port: 53682
    routes:
      - prefix: /todoist
        upstream: https://ai.todoist.net/mcp
        deny_tools: [delete-object]
  - name: readwise
    inbound_token_file: /run/secrets/readwise_inbound
    credential:
      type: oauth2_refresh
      token_url: https://readwise.io/o/token/
      client_id: readwise-dcr-client
      scopes: [openid, read, write]
    routes:
      - prefix: /readwise
        upstream: https://mcp2.readwise.io/mcp
`

// minimal is the smallest valid config; cases edit it with strings.Replace.
const minimal = `
age_identity_file: /run/secrets/age.key
providers:
  - name: t
    inbound_token_file: /run/secrets/in
    credential:
      type: oauth2_refresh
      token_url: https://auth.example.com/token
      client_id: cid
    routes:
      - prefix: /a
        upstream: https://mcp.example.com/mcp
`

// secondProvider appends a provider named name with one route at prefix.
func secondProvider(yml, name, tokenFile, prefix string) string {
	return yml + `  - name: ` + name + `
    inbound_token_file: ` + tokenFile + `
    credential: {type: static, value_file: /run/secrets/key2}
    routes: [{prefix: ` + prefix + `, upstream: "https://other.example.com/mcp"}]
`
}

func mustParse(t *testing.T, yml string) Config {
	t.Helper()
	cfg, err := Parse([]byte(yml))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return cfg
}

func TestParseMultiProviderExample(t *testing.T) {
	cfg := mustParse(t, multiExample)
	if cfg.Listen != ":8080" || cfg.AgeIdentityFile != "/run/secrets/age.key" || cfg.StateDir != "/var/lib/mcp-auth-proxy" {
		t.Fatalf("top level = %q %q %q", cfg.Listen, cfg.AgeIdentityFile, cfg.StateDir)
	}
	if len(cfg.Providers) != 3 {
		t.Fatalf("providers = %d", len(cfg.Providers))
	}
	google, todoist, readwise := cfg.Providers[0], cfg.Providers[1], cfg.Providers[2]
	if google.Name != "google" || google.InboundTokenFile != "/run/secrets/google_inbound" {
		t.Fatalf("google = %q %q", google.Name, google.InboundTokenFile)
	}
	o := google.Credential.OAuth2
	if google.Credential.Type != CredentialOAuth2Refresh || o == nil || google.Credential.Static != nil {
		t.Fatalf("credential = %+v", google.Credential)
	}
	if o.ClientSecretFile != "/run/secrets/google_client_secret" || o.RefreshTokenFile != "/run/secrets/google_seed" ||
		o.AuthStyle != AuthStyleAuto || len(o.Scopes) != 2 || o.CallbackPort != 0 {
		t.Fatalf("oauth2 = %+v", o)
	}
	if o.Resource != "https://gmailmcp.googleapis.com/mcp/v1" {
		t.Fatalf("google resource = %q, want the explicit one", o.Resource)
	}
	if todoist.Credential.OAuth2.Resource != "https://ai.todoist.net/mcp" {
		t.Fatalf("todoist resource = %q, want its single upstream", todoist.Credential.OAuth2.Resource)
	}
	if todoist.Credential.OAuth2.CallbackPort != 53682 || todoist.Credential.OAuth2.RefreshTokenFile != "" {
		t.Fatalf("todoist oauth2 = %+v", todoist.Credential.OAuth2)
	}
	if !slices.Equal(readwise.Credential.OAuth2.Scopes, []string{"openid", "read", "write"}) || readwise.Credential.OAuth2.ClientSecretFile != "" {
		t.Fatalf("readwise oauth2 = %+v", readwise.Credential.OAuth2)
	}
	if got := cfg.StatePath("todoist"); got != "/var/lib/mcp-auth-proxy/todoist.age" {
		t.Fatalf("StatePath = %q", got)
	}
	if p, ok := cfg.Provider("readwise"); !ok || p.Name != "readwise" {
		t.Fatal("Provider(readwise) not found")
	}
	if _, ok := cfg.Provider("nope"); ok {
		t.Fatal("Provider(nope) found")
	}

	gmail, cal := google.Routes[0], google.Routes[1]
	if !slices.Equal(gmail.AllowTools, []string{"search_threads", "get_thread"}) || gmail.DenyTools != nil {
		t.Fatalf("gmail tools = %v deny=%v", gmail.AllowTools, gmail.DenyTools)
	}
	if cal.AllowTools == nil || len(cal.AllowTools) != 0 {
		t.Fatalf("calendar tools = %#v, want empty non-nil (deny every tool)", cal.AllowTools)
	}
	td := todoist.Routes[0]
	if td.AllowTools != nil || !slices.Equal(td.DenyTools, []string{"delete-object"}) {
		t.Fatalf("todoist tools allow=%#v deny=%v, want allow nil (every tool) and the deny list", td.AllowTools, td.DenyTools)
	}
	for _, p := range cfg.Providers {
		for _, r := range p.Routes {
			if !slices.Equal(r.AllowMethods, DefaultAllowMethods) {
				t.Fatalf("%s methods = %v, want default", r.Prefix, r.AllowMethods)
			}
			if r.AllowClientResponses || r.AllowGetStream {
				t.Fatalf("%s per-route flags should default to false", r.Prefix)
			}
		}
	}
	// The default must be a copy: mutating one route can't alter another or the package default.
	gmail.AllowMethods[0] = "mutated"
	if cal.AllowMethods[0] != "initialize" || DefaultAllowMethods[0] != "initialize" {
		t.Fatal("routes share the default allow_methods backing array")
	}
}

func TestParseDefaultsAndOptions(t *testing.T) {
	cfg := mustParse(t, minimal)
	if cfg.Listen != DefaultListen || cfg.StateDir != DefaultStateDir {
		t.Fatalf("listen = %q state_dir = %q, want defaults", cfg.Listen, cfg.StateDir)
	}
	if got := cfg.StatePath("t"); got != DefaultStateDir+"/t.age" {
		t.Fatalf("StatePath = %q", got)
	}
	o := cfg.Providers[0].Credential.OAuth2
	if o.RefreshTokenFile != "" || o.ClientSecretFile != "" || o.Scopes != nil {
		t.Fatalf("optional oauth2 keys = %+v", o)
	}
	if cfg.Providers[0].Routes[0].AllowTools != nil {
		t.Fatalf("absent allow_tools = %#v, want nil (every tool allowed)", cfg.Providers[0].Routes[0].AllowTools)
	}

	cfg = mustParse(t, strings.Replace(minimal, "        upstream: https://mcp.example.com/mcp", `        upstream: https://mcp.example.com/mcp
        allow_methods: []
        allow_tools: [a, b]
        deny_tools: [b]
        allow_client_responses: true
        allow_get_stream: true`, 1))
	r := cfg.Providers[0].Routes[0]
	if r.AllowMethods == nil || len(r.AllowMethods) != 0 {
		t.Fatalf("explicit empty allow_methods = %#v, want empty", r.AllowMethods)
	}
	if !slices.Equal(r.AllowTools, []string{"a", "b"}) || !slices.Equal(r.DenyTools, []string{"b"}) || !r.AllowClientResponses || !r.AllowGetStream {
		t.Fatalf("route = %+v", r)
	}

	for _, style := range []AuthStyle{AuthStyleHeader, AuthStyleParams, AuthStyleAuto} {
		cfg = mustParse(t, strings.Replace(minimal, "      client_id: cid", "      client_id: cid\n      auth_style: "+string(style), 1))
		if cfg.Providers[0].Credential.OAuth2.AuthStyle != style {
			t.Fatalf("auth_style = %q, want %q", cfg.Providers[0].Credential.OAuth2.AuthStyle, style)
		}
	}

	// Two routes sharing one upstream default the resource to it.
	cfg = mustParse(t, strings.Replace(minimal, "        upstream: https://mcp.example.com/mcp",
		"        upstream: https://mcp.example.com/mcp\n      - prefix: /b\n        upstream: https://mcp.example.com/mcp", 1))
	if got := cfg.Providers[0].Credential.OAuth2.Resource; got != "https://mcp.example.com/mcp" {
		t.Fatalf("shared-upstream resource = %q", got)
	}

	// client_id may be absent until consent --register issues one.
	cfg = mustParse(t, strings.Replace(minimal, "      client_id: cid\n", "", 1))
	if cfg.Providers[0].Credential.OAuth2.ClientID != "" {
		t.Fatal("absent client_id should parse as empty")
	}
}

const staticBase = `
providers:
  - name: t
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
	if cfg.AgeIdentityFile != "" {
		t.Fatal("a static-only config needs no age identity")
	}
	c := cfg.Providers[0].Credential
	s := c.Static
	if c.Type != CredentialStatic || s == nil || c.OAuth2 != nil {
		t.Fatalf("credential = %+v", c)
	}
	if s.Header != DefaultStaticHeader || s.Format != DefaultStaticFormat || s.ValueFile != "/run/secrets/key" {
		t.Fatalf("static defaults = %+v", s)
	}
	cfg = mustParse(t, strings.Replace(staticBase, "      value_file: /run/secrets/key",
		"      value_file: /run/secrets/key\n      header: X-Api-Key\n      format: \"Token {{value}}\"", 1))
	if s := cfg.Providers[0].Credential.Static; s.Header != "X-Api-Key" || s.Format != "Token {{value}}" {
		t.Fatalf("static = %+v", s)
	}
	// value_file is an optional seed; without it set-key's state file is the
	// only source, so the identity is required.
	cfg = mustParse(t, "age_identity_file: /run/secrets/age.key\n"+strings.Replace(staticBase, "      value_file: /run/secrets/key\n", "", 1))
	if s := cfg.Providers[0].Credential.Static; s.ValueFile != "" || cfg.AgeIdentityFile == "" {
		t.Fatalf("static without seed = %+v", s)
	}
}

func TestParseLoopbackAllowance(t *testing.T) {
	for _, host := range []string{"127.0.0.1:9000", "localhost:9000", "[::1]:9000"} {
		yml := strings.NewReplacer(
			"https://auth.example.com/token", "http://"+host+"/token",
			"https://mcp.example.com/mcp", "http://"+host+"/mcp",
		).Replace(minimal) + "allow_insecure_loopback: true\n"
		cfg := mustParse(t, yml)
		if !cfg.AllowInsecureLoopback || cfg.Providers[0].Routes[0].Upstream != "http://"+host+"/mcp" {
			t.Fatalf("%s: cfg = %+v", host, cfg)
		}
	}
}

func TestParseTelemetry(t *testing.T) {
	if cfg := mustParse(t, minimal); cfg.Telemetry != nil {
		t.Fatalf("no telemetry block: Telemetry = %+v, want nil", cfg.Telemetry)
	}
	cases := []struct {
		name, yml string
		want      Telemetry
	}{
		{"https with headers", minimal + "telemetry:\n  endpoint: https://otel.example.com/otlp/\n  headers_file: /run/secrets/otlp\n",
			Telemetry{Endpoint: "https://otel.example.com/otlp", HeadersFile: "/run/secrets/otlp"}},
		{"loopback with allowance", minimal + "allow_insecure_loopback: true\ntelemetry: {endpoint: \"http://127.0.0.1:4318\"}\n",
			Telemetry{Endpoint: "http://127.0.0.1:4318"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := mustParse(t, tc.yml)
			if cfg.Telemetry == nil || *cfg.Telemetry != tc.want {
				t.Fatalf("Telemetry = %+v, want %+v", cfg.Telemetry, tc.want)
			}
		})
	}
}

func TestParseRejections(t *testing.T) {
	upstream := "        upstream: https://mcp.example.com/mcp"
	withRoute := func(extra string) string { return strings.Replace(minimal, upstream, upstream+"\n"+extra, 1) }
	withCred := func(extra string) string {
		return strings.Replace(minimal, "      client_id: cid", "      client_id: cid\n"+extra, 1)
	}
	withStatic := func(extra string) string {
		return strings.Replace(staticBase, "      value_file: /run/secrets/key", "      value_file: /run/secrets/key\n"+extra, 1)
	}
	secondRoute := func(prefix string) string {
		return strings.Replace(minimal, upstream, upstream+"\n      - prefix: "+prefix+"\n        upstream: https://other.example.com/mcp", 1)
	}

	cases := []struct {
		name    string
		yml     string
		want    error
		mention string // substring the error must contain
	}{
		{"empty", "", ErrInvalid, "empty"},
		{"two documents", minimal + "---\n" + minimal, ErrInvalid, "single YAML document"},
		{"duplicate key", minimal + "listen: \":1\"\nlisten: \":2\"\n", ErrInvalid, "already defined"},
		{"unknown top-level key", minimal + "extra: 1\n", ErrUnknownKey, "extra"},
		{"v1 top-level name", "name: t\n" + minimal, ErrUnknownKey, "name"},
		{"v1 rotation block", minimal + "rotation: {state_file: /x}\n", ErrUnknownKey, "rotation"},
		{"unknown nested key", withRoute("        allow_tool: [x]"), ErrUnknownKey, "allow_tool"},
		{"unknown credential key", withCred("      audience: x"), ErrUnknownKey, "audience"},
		{"removed allow_all_tools", withRoute("        allow_all_tools: true"), ErrUnknownKey, "allow_all_tools"},
		{"bad listen", minimal + "listen: nope\n", ErrInvalid, "listen must be host:port"},
		{"relative state_dir", minimal + "state_dir: state\n", ErrInvalid, "state_dir"},
		{"unclean state_dir", minimal + "state_dir: /var/lib/../x\n", ErrInvalid, "state_dir"},
		{"no providers", "providers: []\n", ErrInvalid, "at least one provider"},
		{"missing age_identity_file", strings.Replace(minimal, "age_identity_file: /run/secrets/age.key\n", "", 1), ErrInvalid, "age_identity_file is required"},

		// Providers.
		{"missing name", strings.Replace(minimal, "  - name: t\n    inbound", "  - inbound", 1), ErrInvalid, "providers[0].name is required"},
		{"bad name", strings.Replace(minimal, "name: t", "name: ../evil", 1), ErrInvalid, "providers[0].name is required and must match"},
		{"duplicate provider name", secondProvider(minimal, "t", "/run/secrets/in2", "/b"), ErrInvalid, "providers[1].name t duplicates providers[0].name"},
		{"duplicate provider name folded", secondProvider(minimal, "T", "/run/secrets/in2", "/b"), ErrInvalid, "duplicates"},
		{"missing inbound_token_file", strings.Replace(minimal, "    inbound_token_file: /run/secrets/in\n", "", 1), ErrInvalid, "providers[0].inbound_token_file is required"},
		{"shared inbound_token_file", secondProvider(minimal, "u", "/run/secrets/in", "/b"), ErrInvalid, "own inbound token"},
		{"shared inbound_token_file unclean", secondProvider(minimal, "u", "/run/secrets/./in", "/b"), ErrInvalid, "own inbound token"},
		{"route overlaps another provider", secondProvider(minimal, "u", "/run/secrets/in2", "/a"), ErrRouteConflict, "provider t"},
		{"route nested under another provider", secondProvider(minimal, "u", "/run/secrets/in2", "/a/b"), ErrRouteConflict, "provider t"},

		// Credentials.
		{"missing credential type", strings.Replace(minimal, "      type: oauth2_refresh\n", "", 1), ErrInvalid, "providers[0].credential.type"},
		{"unknown credential type", strings.Replace(minimal, "oauth2_refresh", "basic", 1), ErrInvalid, "credential.type"},
		{"missing token_url", strings.Replace(minimal, "      token_url: https://auth.example.com/token\n", "", 1), ErrInvalid, "token_url"},
		{"empty scope", withCred("      scopes: [\"\"]"), ErrInvalid, "scopes"},
		{"bad auth_style", withCred("      auth_style: basic"), ErrInvalid, "auth_style"},
		{"negative callback_port", withCred("      callback_port: -1"), ErrInvalid, "callback_port"},
		{"huge callback_port", withCred("      callback_port: 70000"), ErrInvalid, "callback_port"},
		{"static key on oauth2", withCred("      value_file: /x"), ErrInvalid, "credential.value_file is not valid for type oauth2_refresh"},
		{"oauth2 key on static", withStatic("      token_url: https://a.example.com/t"), ErrInvalid, "credential.token_url is not valid for type static"},
		{"callback_port on static", withStatic("      callback_port: 8000"), ErrInvalid, "credential.callback_port is not valid for type static"},
		// Without a value_file seed the key comes only from the encrypted state file.
		{"static without value_file needs identity", strings.Replace(staticBase, "      value_file: /run/secrets/key\n", "", 1), ErrInvalid, "age_identity_file is required when a provider uses oauth2_refresh or a static provider has no value_file"},
		{"static format without placeholder", withStatic("      format: Bearer"), ErrInvalid, "{{value}}"},
		{"static format with newline", withStatic("      format: \"Bearer {{value}}\\r\\nX-Evil: 1\""), ErrInvalid, "control"},
		{"static bad header", withStatic("      header: \"X Api\""), ErrInvalid, "header is not a valid header name"},
		{"resource on static", withStatic("      resource: https://a.example.com/mcp"), ErrInvalid, "credential.resource is not valid for type static"},
		{"http resource", withCred("      resource: http://mcp.example.com/mcp"), ErrInsecureURL, "providers[0].credential.resource must use https"},
		{"routes with different upstreams need resource", secondRoute("/b"), ErrInvalid, "providers[0].credential.resource is required when the provider's routes have different upstreams"},
		{"relative age_identity_file", strings.Replace(minimal, "age_identity_file: /run/secrets/age.key", "age_identity_file: age.key", 1), ErrInvalid, "age_identity_file must be an absolute path"},
		{"relative inbound_token_file", strings.Replace(minimal, "inbound_token_file: /run/secrets/in", "inbound_token_file: in", 1), ErrInvalid, "providers[0].inbound_token_file must be an absolute path"},
		{"relative client_secret_file", withCred("      client_secret_file: cs"), ErrInvalid, "providers[0].credential.client_secret_file must be an absolute path"},
		{"relative refresh_token_file", withCred("      refresh_token_file: rt"), ErrInvalid, "providers[0].credential.refresh_token_file must be an absolute path"},
		{"relative value_file", strings.Replace(staticBase, "value_file: /run/secrets/key", "value_file: key", 1), ErrInvalid, "providers[0].credential.value_file must be an absolute path"},

		// Tools and methods.
		{"star in allow_tools", withRoute(`        allow_tools: ["*"]`), ErrInvalid, "omit allow_tools"},
		{"star in deny_tools", withRoute(`        deny_tools: ["*"]`), ErrInvalid, "deny_tools"},
		{"duplicate tool", withRoute("        allow_tools: [x, x]"), ErrInvalid, "unique"},
		{"empty tool", withRoute(`        allow_tools: [""]`), ErrInvalid, "unique"},
		{"duplicate denied tool", withRoute("        deny_tools: [x, x]"), ErrInvalid, "deny_tools entries"},
		{"bare star method", withRoute(`        allow_methods: ["*"]`), ErrInvalid, "allow_methods"},
		{"mid star method", withRoute(`        allow_methods: ["tools/*/x"]`), ErrInvalid, "allow_methods"},

		// S9.
		{"http upstream", strings.Replace(minimal, "https://mcp.example.com", "http://mcp.example.com", 1), ErrInsecureURL, "providers[0].routes[0].upstream"},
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
		{"no routes", strings.Replace(minimal, "    routes:\n      - prefix: /a\n"+upstream+"\n", "", 1), ErrInvalid, "at least one route"},
		{"duplicate prefix", secondRoute("/a"), ErrRouteConflict, "overlaps"},
		{"nested prefix", secondRoute("/a/b"), ErrRouteConflict, "overlaps"},
		{"shadows healthz", secondRoute("/healthz"), ErrRouteConflict, "/healthz"},
		{"under readyz", secondRoute("/readyz/x"), ErrRouteConflict, "/readyz"},
		{"root prefix", strings.Replace(minimal, "prefix: /a", "prefix: /", 1), ErrInvalid, "prefix must be an absolute, clean path"},
		{"trailing slash", strings.Replace(minimal, "prefix: /a", "prefix: /a/", 1), ErrInvalid, "prefix must be an absolute, clean path"},
		{"double slash", strings.Replace(minimal, "prefix: /a", "prefix: /a//b", 1), ErrInvalid, "prefix must be an absolute, clean path"},
		{"dot segment", strings.Replace(minimal, "prefix: /a", "prefix: /a/../b", 1), ErrInvalid, "prefix must be an absolute, clean path"},
		{"relative prefix", strings.Replace(minimal, "prefix: /a", "prefix: a", 1), ErrInvalid, "prefix must be an absolute, clean path"},
		{"query in prefix", strings.Replace(minimal, "prefix: /a", "prefix: /a?x", 1), ErrInvalid, "prefix must be an absolute, clean path"},

		// Telemetry.
		{"telemetry without endpoint", minimal + "telemetry: {headers_file: /run/secrets/otlp}\n", ErrInvalid, "telemetry.endpoint is required"},
		{"telemetry http endpoint", minimal + "telemetry: {endpoint: \"http://otel.example.com:4318\"}\n", ErrInsecureURL, "telemetry.endpoint must use https"},
		{"telemetry loopback without allowance", minimal + "telemetry: {endpoint: \"http://127.0.0.1:4318\"}\n", ErrInsecureURL, "allow_insecure_loopback"},
		{"telemetry endpoint query", minimal + "telemetry: {endpoint: \"https://otel.example.com/?k=v\"}\n", ErrInvalid, "query"},
		{"telemetry relative headers_file", minimal + "telemetry: {endpoint: \"https://otel.example.com\", headers_file: otlp}\n", ErrInvalid, "telemetry.headers_file must be an absolute path"},
		{"telemetry unknown key", minimal + "telemetry: {endpoint: \"https://otel.example.com\", protocol: grpc}\n", ErrUnknownKey, "protocol"},
		{"telemetry inline headers", minimal + "telemetry: {endpoint: \"https://otel.example.com\", headers: {authorization: x}}\n", ErrUnknownKey, "headers"},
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
		{"provider inbound_token", strings.Replace(minimal, "  - name: t", "  - name: t\n    inbound_token: "+fake, 1), `"providers[0].inbound_token"`, "inbound_token_file"},
		{"credential client_secret", strings.Replace(minimal, "      client_id: cid", "      client_id: cid\n      client_secret: "+fake, 1), `"providers[0].credential.client_secret"`, "client_secret_file"},
		{"credential refresh_token", strings.Replace(minimal, "      client_id: cid", "      client_id: cid\n      refresh_token: "+fake, 1), `"providers[0].credential.refresh_token"`, "refresh_token_file"},
		{"static value", strings.Replace(staticBase, "      value_file: /run/secrets/key", "      value: "+fake, 1), `"providers[0].credential.value"`, "value_file"},
		{"route token", strings.Replace(minimal, "prefix: /a", "prefix: /a\n        token: "+fake, 1), `"providers[0].routes[0].token"`, "_file"},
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

// TestParseErrorsDoNotEchoValues covers the errors a value placed under the
// wrong key produces: yaml type errors, a pasted secret instead of a *_file
// path, and a bad listen value. None may quote the value.
func TestParseErrorsDoNotEchoValues(t *testing.T) {
	const short = "sk-ab12cd9" // 10 bytes: yaml.v3 quotes values this short in full
	const long = "ghp_LONGSECRETVALUE123"
	cases := []struct {
		name, yml string
		want      error
		mention   string
	}{
		{"credential is a scalar", strings.Replace(minimal, "    credential:\n      type: oauth2_refresh\n      token_url: https://auth.example.com/token\n      client_id: cid\n",
			"    credential: "+short+"\n", 1), ErrInvalid, "cannot unmarshal !!str value into config.rawCredential"},
		{"long scalar into bool", minimal + "allow_insecure_loopback: " + long + "\n", ErrInvalid, "line 13: cannot unmarshal !!str value into bool"},
		{"short scalar into bool", minimal + "allow_insecure_loopback: " + short + "\n", ErrInvalid, "into bool"},
		{"scalar into list", strings.Replace(minimal, "      client_id: cid", "      client_id: cid\n      scopes: "+short, 1), ErrInvalid, "into []string"},
		{"scalar into port next to an unknown key", strings.Replace(minimal, "      client_id: cid", "      client_id: cid\n      callback_port: "+short+"\n      audience: x", 1), ErrUnknownKey, "into int"},
		{"pasted inbound token as path", strings.Replace(minimal, "inbound_token_file: /run/secrets/in", "inbound_token_file: "+long, 1), ErrInvalid, "must be an absolute path"},
		{"pasted client secret as path", strings.Replace(minimal, "      client_id: cid", "      client_id: cid\n      client_secret_file: "+long, 1), ErrInvalid, "must be an absolute path"},
		{"secret as listen", minimal + "listen: " + long + "\n", ErrInvalid, "listen must be host:port"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := testutil.NewHygiene(t)
			h.Register(long)
			_, err := Parse([]byte(tc.yml))
			h.Capture(err.Error())
			// Below the harness's minimum length: the short value, and the
			// 7-byte prefix yaml.v3 quotes for longer ones.
			for i, v := range []string{short, long[:7]} {
				if strings.Contains(err.Error(), v) {
					t.Fatalf("Parse error quotes value #%d", i)
				}
			}
			if !errors.Is(err, tc.want) || !strings.Contains(err.Error(), tc.mention) {
				t.Fatalf("Parse error = %v, want %v mentioning %q", err, tc.want, tc.mention)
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
