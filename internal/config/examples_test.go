// ABOUTME: Parses every config under examples/config and pins the policy facts
// ABOUTME: the README promises for each provider, and the hardening in examples/compose.yaml.

package config

import (
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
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

// TestExampleComposeHardening pins the hardening examples/compose.yaml gives
// the proxy (the README's container guidance), and checks that every
// `docker exec -i <name>` and `docker cp - <name>:` in the README and the
// example configs names the container_name compose sets.
func TestExampleComposeHardening(t *testing.T) {
	var compose struct {
		Services map[string]struct {
			ContainerName string   `yaml:"container_name"`
			ReadOnly      bool     `yaml:"read_only"`
			CapDrop       []string `yaml:"cap_drop"`
			SecurityOpt   []string `yaml:"security_opt"`
			User          string   `yaml:"user"`
			Ports         []any    `yaml:"ports"`
			Networks      []string `yaml:"networks"`
			Volumes       []string `yaml:"volumes"`
		} `yaml:"services"`
		Networks map[string]struct {
			Internal bool `yaml:"internal"`
		} `yaml:"networks"`
	}
	if err := yaml.Unmarshal(readExample(t, "../compose.yaml"), &compose); err != nil {
		t.Fatal(err)
	}
	svc, ok := compose.Services["mcp-auth-proxy"]
	if !ok || len(compose.Services) != 1 {
		t.Fatalf("services = %v, want only mcp-auth-proxy", slices.Collect(maps.Keys(compose.Services)))
	}
	switch {
	case !svc.ReadOnly:
		t.Error("read_only is not true")
	case !slices.Equal(svc.CapDrop, []string{"ALL"}):
		t.Errorf("cap_drop = %v, want [ALL]", svc.CapDrop)
	case !slices.Contains(svc.SecurityOpt, "no-new-privileges:true"):
		t.Errorf("security_opt = %v, want no-new-privileges:true", svc.SecurityOpt)
	case svc.User != "65532:65532":
		t.Errorf("user = %q, want 65532:65532", svc.User)
	case len(svc.Ports) != 0:
		t.Errorf("ports = %v, want none published", svc.Ports)
	case !slices.Equal(svc.Networks, []string{"mcp", "egress"}):
		t.Errorf("networks = %v, want [mcp egress]", svc.Networks)
	case !compose.Networks["mcp"].Internal || compose.Networks["egress"].Internal:
		t.Errorf("networks = %+v, want mcp internal and egress not", compose.Networks)
	case !slices.Contains(svc.Volumes, "state:/var/lib/mcp-auth-proxy"):
		t.Errorf("volumes = %v, want the state volume at /var/lib/mcp-auth-proxy", svc.Volumes)
	case !slices.ContainsFunc(svc.Volumes, func(v string) bool { return strings.HasSuffix(v, ":/run/secrets:ro") }):
		t.Errorf("volumes = %v, want the secrets mounted read-only at /run/secrets", svc.Volumes)
	case svc.ContainerName != "mcp-auth-proxy":
		t.Errorf("container_name = %q, want mcp-auth-proxy", svc.ContainerName)
	}

	docs := []string{"../../README.md"}
	configs, err := filepath.Glob(filepath.Join(examplesDir, "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, path := range append(docs, configs...) {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range dockerTarget.FindAllStringSubmatch(string(data), -1) {
			found++
			if m[1] != svc.ContainerName {
				t.Errorf("%s: %q names container %q, compose sets %q", path, m[0], m[1], svc.ContainerName)
			}
		}
	}
	if found < 3 { // the README's docker cp and the parallel and context7 set-key comments
		t.Fatalf("found %d docker exec/cp commands, want at least 3", found)
	}
}

// dockerTarget matches the container a `docker exec -i` or `docker cp -`
// command addresses.
var dockerTarget = regexp.MustCompile(`docker (?:exec -i|cp -) ([A-Za-z0-9_.-]+)`)

// readExample returns the bytes of one example config.
func readExample(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(examplesDir, name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}
