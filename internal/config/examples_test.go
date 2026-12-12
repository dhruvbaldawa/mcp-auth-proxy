// ABOUTME: Parses every config under examples/config and pins the policy facts
// ABOUTME: the README promises for each provider (tool locks, deny lists, headers).

package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// examplesDir holds the shipped example configs, relative to this package.
const examplesDir = "../../examples/config"

// TestExampleConfigsParse parses every example config. The set of files is
// pinned, so a new example must be added here and a removed one is noticed.
func TestExampleConfigsParse(t *testing.T) {
	entries, err := os.ReadDir(examplesDir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	want := []string{"context7.yaml", "google.yaml", "parallel.yaml", "readwise.yaml", "todoist.yaml"}
	if !slices.Equal(got, want) {
		t.Fatalf("examples/config holds %v, want %v", got, want)
	}
	for _, name := range want {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse(readExample(t, name)); err != nil {
				t.Fatalf("Parse: %v", err)
			}
		})
	}
}

// TestExampleConfigsPolicy pins what each example promises: the provider and
// route the README names, and the tool policy and credential shape it relies on.
func TestExampleConfigsPolicy(t *testing.T) {
	type want struct {
		file, provider, prefix string
		allow, deny            []string
		check                  func(t *testing.T, p Provider)
	}
	oauth2Scopes := func(scopes ...string) func(*testing.T, Provider) {
		return func(t *testing.T, p Provider) {
			if p.Credential.Type != CredentialOAuth2Refresh || !slices.Equal(p.Credential.OAuth2.Scopes, scopes) {
				t.Errorf("credential = %+v, want oauth2_refresh with scopes %v", p.Credential, scopes)
			}
		}
	}
	static := func(header, format string) func(*testing.T, Provider) {
		return func(t *testing.T, p Provider) {
			s := p.Credential.Static
			if p.Credential.Type != CredentialStatic || s.Header != header || s.Format != format || s.ValueFile != "" {
				t.Errorf("credential = %+v %+v, want static %s: %s with no value_file (set-key only)", p.Credential, s, header, format)
			}
		}
	}
	cases := []want{
		{file: "google.yaml", provider: "google", prefix: "/gmail", check: oauth2Scopes(
			"https://www.googleapis.com/auth/gmail.readonly",
			"https://www.googleapis.com/auth/calendar.events.readonly")},
		{file: "google.yaml", provider: "google", prefix: "/calendar",
			allow: []string{"list_events", "get_event", "search_events"}},
		{file: "todoist.yaml", provider: "todoist", prefix: "/todoist",
			deny: []string{"delete-object"}, check: oauth2Scopes("data:read")},
		{file: "readwise.yaml", provider: "readwise", prefix: "/readwise",
			deny:  []string{"readwise_delete_highlight", "books_delete_books", "books_delete_sessions"},
			check: oauth2Scopes("openid", "read", "write")},
		{file: "parallel.yaml", provider: "parallel", prefix: "/parallel",
			check: static("Authorization", "Bearer {{value}}")},
		{file: "context7.yaml", provider: "context7", prefix: "/context7",
			check: static("CONTEXT7_API_KEY", "{{value}}")},
	}
	for _, c := range cases {
		t.Run(c.file+c.prefix, func(t *testing.T) {
			cfg, err := Parse(readExample(t, c.file))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			p, ok := cfg.Provider(c.provider)
			if !ok {
				t.Fatalf("no provider %q", c.provider)
			}
			i := slices.IndexFunc(p.Routes, func(r Route) bool { return r.Prefix == c.prefix })
			if i < 0 {
				t.Fatalf("provider %s has no route %s", c.provider, c.prefix)
			}
			r := p.Routes[i]
			// nil allow means every tool is allowed; the examples rely on that.
			if !slices.Equal(r.AllowTools, c.allow) || (c.allow == nil) != (r.AllowTools == nil) {
				t.Errorf("allow_tools = %#v, want %#v", r.AllowTools, c.allow)
			}
			if !slices.Equal(r.DenyTools, c.deny) {
				t.Errorf("deny_tools = %v, want %v", r.DenyTools, c.deny)
			}
			if !slices.Equal(r.AllowMethods, DefaultAllowMethods) {
				t.Errorf("allow_methods = %v, want the default", r.AllowMethods)
			}
			if !strings.HasPrefix(r.Upstream, "https://") {
				t.Errorf("upstream %s is not https", r.Upstream)
			}
			if c.check != nil {
				c.check(t, p)
			}
		})
	}
}

// readExample returns the bytes of one example config.
func readExample(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(examplesDir, name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}
