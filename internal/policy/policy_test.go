// ABOUTME: Tests for method globs, allow-all / deny-list / lock-down tool
// ABOUTME: policy, client-response gating and the Mcp-Method/Mcp-Name check.

package policy

import (
	"encoding/base64"
	"net/http"
	"testing"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/jsonrpc"
)

// parse parses a test message, failing the test if it is invalid.
func parse(t *testing.T, body string) jsonrpc.Message {
	t.Helper()
	m, err := jsonrpc.Parse([]byte(body))
	if err != nil {
		t.Fatalf("Parse(%s): %v", body, err)
	}
	return m
}

func call(t *testing.T, tool string) jsonrpc.Message {
	t.Helper()
	return parse(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+tool+`"}}`)
}

func TestMethodAllowed(t *testing.T) {
	allow := config.DefaultAllowMethods
	for method, want := range map[string]bool{
		"initialize":                true,
		"ping":                      true,
		"tools/list":                true,
		"tools/call":                true,
		"server/discover":           true,
		"notifications/initialized": true,
		"notifications/a/b":         true,
		"notifications/":            false, // the glob needs something after the slash
		"notifications":             false,
		"Notifications/initialized": false,
		"Ping":                      false,
		"resources/read":            false,
		"prompts/get":               false,
		"completion/complete":       false,
		"tools/list2":               false,
		"tools":                     false,
		"":                          false,
	} {
		if got := MethodAllowed(method, allow); got != want {
			t.Errorf("MethodAllowed(%q) = %v, want %v", method, got, want)
		}
	}
	if MethodAllowed("ping", []string{}) {
		t.Error("an explicit empty allow_methods must deny everything")
	}
	if !MethodAllowed("resources/read", []string{"resources/*"}) {
		t.Error("resources/* must allow resources/read")
	}
}

// TestToolPolicy covers the three tool modes: allow-all (no allow_tools), a
// deny list on top of allow-all, and an explicit allow_tools lock-down.
func TestToolPolicy(t *testing.T) {
	methods := config.DefaultAllowMethods
	cases := []struct {
		name  string
		route config.Route
		allow []string
		deny  []string
	}{
		{
			name:  "allow-all",
			route: config.Route{AllowMethods: methods},
			allow: []string{"get_task", "delete_task", "anything"},
		},
		{
			name:  "deny-list",
			route: config.Route{AllowMethods: methods, DenyTools: []string{"delete_task"}},
			allow: []string{"get_task", "anything", "Delete_task"},
			deny:  []string{"delete_task"},
		},
		{
			name:  "lock-down",
			route: config.Route{AllowMethods: methods, AllowTools: []string{"get_task", "list_tasks"}},
			allow: []string{"get_task", "list_tasks"},
			deny:  []string{"delete_task", "Get_task", "get_task ", ""},
		},
		{
			name:  "lock-down with deny",
			route: config.Route{AllowMethods: methods, AllowTools: []string{"get_task", "delete_task"}, DenyTools: []string{"delete_task"}},
			allow: []string{"get_task"},
			deny:  []string{"delete_task", "list_tasks"},
		},
		{
			name:  "empty allow_tools denies every tool",
			route: config.Route{AllowMethods: methods, AllowTools: []string{}},
			deny:  []string{"get_task"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			for _, tool := range c.allow {
				if err := Check(c.route, call(t, tool)); err != nil {
					t.Errorf("tool %q denied: %v", tool, err)
				}
			}
			for _, tool := range c.deny {
				err := Check(c.route, call(t, tool))
				if err == nil || err.Code != jsonrpc.CodeInvalidParams {
					t.Errorf("tool %q: err = %v, want -32602", tool, err)
				}
			}
		})
	}
}

func TestCheckMethodsAndResponses(t *testing.T) {
	route := config.Route{AllowMethods: config.DefaultAllowMethods}
	if err := Check(route, parse(t, `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///etc/passwd"}}`)); err == nil || err.Code != jsonrpc.CodeMethodNotFound {
		t.Errorf("denied method: err = %v, want -32601", err)
	}
	if err := Check(route, parse(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)); err != nil {
		t.Errorf("allowed notification denied: %v", err)
	}
	if err := Check(route, parse(t, `{"jsonrpc":"2.0","method":"bogus/notify"}`)); err == nil || err.Code != jsonrpc.CodeMethodNotFound {
		t.Errorf("unlisted notification: err = %v, want -32601", err)
	}
	// tools/call needs the method allowed before the tool is considered.
	noCall := config.Route{AllowMethods: []string{"tools/list"}}
	if err := Check(noCall, call(t, "get_task")); err == nil || err.Code != jsonrpc.CodeMethodNotFound {
		t.Errorf("tools/call without the method: err = %v, want -32601", err)
	}

	resp := parse(t, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	if err := Check(route, resp); err == nil || err.Code != jsonrpc.CodeInvalidRequest {
		t.Errorf("client response without the flag: err = %v, want -32600", err)
	}
	route.AllowClientResponses = true
	if err := Check(route, resp); err != nil {
		t.Errorf("client response with the flag: %v", err)
	}
}

func TestCheckHeaders(t *testing.T) {
	b64 := func(s string) string { return "=?base64?" + base64.StdEncoding.EncodeToString([]byte(s)) + "?=" }
	tool := call(t, "get_task")
	unicode := call(t, "größe")
	ping := parse(t, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	sentinelName := call(t, "=?base64?x?=")
	resp := parse(t, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	read := parse(t, `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///a b"}}`)

	cases := []struct {
		name string
		m    jsonrpc.Message
		h    http.Header
		ok   bool
	}{
		{"no headers (2025-06-18 client)", tool, http.Header{}, true},
		{"matching method and name", tool, http.Header{"Mcp-Method": {"tools/call"}, "Mcp-Name": {"get_task"}}, true},
		{"method only", tool, http.Header{"Mcp-Method": {"tools/call"}}, true},
		{"base64 name", tool, http.Header{"Mcp-Name": {b64("get_task")}}, true},
		{"base64 unicode name", unicode, http.Header{"Mcp-Name": {b64("größe")}}, true},
		{"base64 sentinel-looking name", sentinelName, http.Header{"Mcp-Name": {b64("=?base64?x?=")}}, true},
		{"resource uri with space", read, http.Header{"Mcp-Method": {"resources/read"}, "Mcp-Name": {"file:///a b"}}, true},
		{"ping with method", ping, http.Header{"Mcp-Method": {"ping"}}, true},

		{"method mismatch", tool, http.Header{"Mcp-Method": {"tools/list"}}, false},
		{"method case mismatch", tool, http.Header{"Mcp-Method": {"Tools/Call"}}, false},
		{"name mismatch", tool, http.Header{"Mcp-Name": {"delete_task"}}, false},
		{"name case mismatch", tool, http.Header{"Mcp-Name": {"Get_task"}}, false},
		{"base64 name mismatch", tool, http.Header{"Mcp-Name": {b64("delete_task")}}, false},
		{"bad base64", tool, http.Header{"Mcp-Name": {"=?base64?!!!?="}}, false},
		{"base64 of invalid utf8", tool, http.Header{"Mcp-Name": {"=?base64?" + base64.StdEncoding.EncodeToString([]byte{0xff}) + "?="}}, false},
		{"plain unicode name", unicode, http.Header{"Mcp-Name": {"größe"}}, false},
		{"plain name with control byte", tool, http.Header{"Mcp-Name": {"get_task\x00"}}, false},
		{"duplicate method", tool, http.Header{"Mcp-Method": {"tools/call", "tools/call"}}, false},
		{"duplicate name", tool, http.Header{"Mcp-Name": {"get_task", "get_task"}}, false},
		{"duplicate name across spellings", tool, http.Header{"Mcp-Name": {"get_task"}, "mcp-name": {"get_task"}}, false},
		{"name on a method without one", ping, http.Header{"Mcp-Name": {"get_task"}}, false},
		{"method header on a response", resp, http.Header{"Mcp-Method": {"tools/call"}}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := CheckHeaders(c.h, c.m)
			if c.ok && err != nil {
				t.Fatalf("CheckHeaders = %v, want nil", err)
			}
			if !c.ok && (err == nil || err.Code != jsonrpc.CodeHeaderMismatch) {
				t.Fatalf("CheckHeaders = %v, want -32020", err)
			}
		})
	}
}
