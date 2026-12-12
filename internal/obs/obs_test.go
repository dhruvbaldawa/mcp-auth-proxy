// ABOUTME: Tests for the bounded label helpers and that Nop satisfies Observer
// ABOUTME: without altering the context.

package obs

import (
	"context"
	"testing"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/policy"
)

var _ Observer = Nop{}

func TestMethodLabel(t *testing.T) {
	allow := []string{"initialize", "tools/call", "notifications/*"}
	cases := map[string]string{
		"initialize":                "initialize",
		"tools/call":                "tools/call",
		"notifications/initialized": "notifications/*",
		"notifications/x/y":         "notifications/*",
		// The policy denies it (the glob needs something after the slash),
		// so the label must say so too.
		"notifications/":   DeniedLabel,
		"notifications":    DeniedLabel,
		"resources/read":   DeniedLabel,
		"":                 DeniedLabel,
		"tools/call/extra": DeniedLabel,
	}
	for method, want := range cases {
		if got := MethodLabel(method, allow); got != want {
			t.Errorf("MethodLabel(%q) = %q, want %q", method, got, want)
		}
	}
	if got := MethodLabel("x", nil); got != DeniedLabel {
		t.Errorf("empty allowlist: got %q", got)
	}
	// A bare "*" is not a prefix pattern.
	if got := MethodLabel("anything", []string{"*"}); got != DeniedLabel {
		t.Errorf("bare star: got %q", got)
	}
}

// The label must never claim a method was admitted when the policy denies it,
// or the reverse.
func TestMethodLabelAgreesWithPolicy(t *testing.T) {
	allow := append([]string{"resources/*", "a/b/*"}, config.DefaultAllowMethods...)
	for _, m := range []string{
		"initialize", "ping", "tools/list", "tools/call", "tools/call/x", "notifications/",
		"notifications/initialized", "notifications", "resources/", "resources/read",
		"a/b/", "a/b/c", "a/bc", "Ping", "", "*", "notifications/*",
	} {
		if denied := MethodLabel(m, allow) == DeniedLabel; denied == policy.MethodAllowed(m, allow) {
			t.Errorf("%q: label %q disagrees with MethodAllowed=%v", m, MethodLabel(m, allow), policy.MethodAllowed(m, allow))
		}
	}
}

func TestToolLabel(t *testing.T) {
	allow := []string{"search", "get"}
	cases := map[string]string{"search": "search", "get": "get", "delete": OtherLabel, "": ""}
	for tool, want := range cases {
		if got := ToolLabel(tool, allow); got != want {
			t.Errorf("ToolLabel(%q) = %q, want %q", tool, got, want)
		}
	}
	if got := ToolLabel("anything", []string{"*"}); got != OtherLabel {
		t.Errorf("allow-all: got %q, want %q", got, OtherLabel)
	}
	if got := ToolLabel("*", []string{"*"}); got != OtherLabel {
		t.Errorf("literal star tool: got %q, want %q", got, OtherLabel)
	}
}

func TestNopKeepsContext(t *testing.T) {
	type key struct{}
	ctx := context.WithValue(context.Background(), key{}, 1)
	var o Observer = Nop{}
	if o.RequestStart(ctx, Request{}) != ctx || o.UpstreamStart(ctx, "/r") != ctx {
		t.Fatal("Nop changed the context")
	}
	o.RequestEnd(ctx, Request{}, "allow", 200, 0)
	o.UpstreamEnd(ctx, "/r", 200, 0)
	o.TokenRefresh("ok", false)
	o.Rotation(true)
	o.Ready(true)
}
