// ABOUTME: Tests for the tools/list filter (only tools[] changes) and the
// ABOUTME: credential-reflection detector.

package policy

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
)

// decode unmarshals b into a generic value for order-insensitive comparison.
func decode(t *testing.T, b []byte) any {
	t.Helper()
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("decode %s: %v", b, err)
	}
	return v
}

func TestFilterToolsListKeepsEverythingButDisallowedTools(t *testing.T) {
	in := []byte(`{"jsonrpc":"2.0","id":7,"result":{
		"tools":[
			{"name":"get_task","description":"<b>read</b> & list","inputSchema":{"type":"object","properties":{"Q":{"type":"string"},"q":{"type":"string"}}}},
			{"name":"delete_task","inputSchema":{"type":"object"}},
			{"title":"no name"},
			{"name":7},
			{"Name":"delete_task"},
			{"name":"list_tasks","_meta":{"x":1}}
		],
		"nextCursor":"abc",
		"_meta":{"k":[1,2]}
	}}`)
	route := config.Route{DenyTools: []string{"delete_task"}}
	out, err := FilterToolsList(route, in)
	if err != nil {
		t.Fatalf("FilterToolsList: %v", err)
	}
	want := `{"jsonrpc":"2.0","id":7,"result":{
		"tools":[
			{"name":"get_task","description":"<b>read</b> & list","inputSchema":{"type":"object","properties":{"Q":{"type":"string"},"q":{"type":"string"}}}},
			{"name":"list_tasks","_meta":{"x":1}}
		],
		"nextCursor":"abc",
		"_meta":{"k":[1,2]}
	}}`
	if got, w := decode(t, out), decode(t, []byte(want)); !reflect.DeepEqual(got, w) {
		t.Fatalf("filtered = %s\nwant %s", out, want)
	}
	if !strings.Contains(string(out), `"<b>read</b> & list"`) {
		t.Fatalf("kept tool content was re-escaped: %s", out)
	}

	locked := config.Route{AllowTools: []string{"list_tasks"}}
	out, err = FilterToolsList(locked, in)
	if err != nil {
		t.Fatalf("FilterToolsList(locked): %v", err)
	}
	var got struct {
		Result struct {
			Tools []struct{ Name string } `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(out, &got); err != nil || len(got.Result.Tools) != 1 || got.Result.Tools[0].Name != "list_tasks" {
		t.Fatalf("locked route kept %+v (%v), want only list_tasks", got.Result.Tools, err)
	}

	out, err = FilterToolsList(config.Route{AllowTools: []string{}}, in)
	if err != nil {
		t.Fatalf("FilterToolsList(deny all): %v", err)
	}
	if err := json.Unmarshal(out, &got); err != nil || len(got.Result.Tools) != 0 {
		t.Fatalf("empty allow_tools kept %+v (%v)", got.Result.Tools, err)
	}
	if v := decode(t, out).(map[string]any)["result"].(map[string]any)["tools"]; v == nil {
		t.Fatal("tools must stay an empty array, not null")
	}
}

// A Go client reads the last member that folds to "name", so a tool whose
// "name" is allowed but which also carries "Name" could be listed to it under
// a denied name. Such tools are dropped; members that don't fold to "name"
// (naſme: ſ folds to s, and "name" has no s) leave the tool alone.
func TestFilterToolsListDropsToolsWithAmbiguousName(t *testing.T) {
	route := config.Route{AllowTools: []string{"find-tasks"}}
	for _, tc := range []struct {
		tool string
		kept bool
	}{
		{`{"name":"find-tasks"}`, true},
		{`{"name":"find-tasks","Name":"delete-object"}`, false},
		{`{"Name":"delete-object","name":"find-tasks"}`, false},
		{`{"name":"find-tasks","NAME":"delete-object"}`, false},
		{`{"name":"find-tasks","naſme":"delete-object"}`, true},
	} {
		in := []byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[` + tc.tool + `]}}`)
		out, err := FilterToolsList(route, in)
		if err != nil {
			t.Fatalf("FilterToolsList(%s): %v", tc.tool, err)
		}
		var got struct {
			Result struct {
				Tools []struct{ Name string } `json:"tools"`
			} `json:"result"`
		}
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatalf("decode %s: %v", out, err)
		}
		if kept := len(got.Result.Tools) == 1; kept != tc.kept {
			t.Errorf("tool %s: kept = %v, want %v (out %s)", tc.tool, kept, tc.kept, out)
		}
		for _, tool := range got.Result.Tools {
			if tool.Name != "find-tasks" {
				t.Errorf("tool %s: a Go client reads name %q", tc.tool, tool.Name)
			}
		}
	}
}

func TestFilterToolsListPassesOtherMessages(t *testing.T) {
	route := config.Route{AllowTools: []string{}}
	for _, msg := range []string{
		`{"jsonrpc":"2.0","method":"notifications/progress","params":{"tools":[{"name":"x"}]}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"no"}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"other":1}}`,
		`{"jsonrpc":"2.0","id":1,"result":null}`,
	} {
		out, err := FilterToolsList(route, []byte(msg))
		if err != nil || string(out) != msg {
			t.Errorf("FilterToolsList(%s) = %s, %v; want unchanged", msg, out, err)
		}
	}
}

func TestFilterToolsListRejectsAmbiguousOrMalformed(t *testing.T) {
	route := config.Route{}
	for _, msg := range []string{
		`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"a"}],"tools":[{"name":"b"}]}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"tools":[]},"result":{"tools":[]}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"tools":{"name":"a"}}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"tools":[]}} trailing`,
		`not json`,
		"\xef\xbb\xbf" + `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`,
		// Members a Go client would read as "tools" or "result" (Unicode
		// simple folding: ſ is s, K is the Kelvin sign) but the filter would not.
		`{"jsonrpc":"2.0","id":1,"result":{"tools":[],"toolſ":[{"name":"delete_task"}]}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"toolſ":[{"name":"delete_task"}]}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"tools":[],"Tools":[{"name":"delete_task"}]}}`,
		`{"jsonrpc":"2.0","id":1,"reſult":{"tools":[{"name":"delete_task"}]}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"other":1},"Result":{"tools":[{"name":"delete_task"}]}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"no"},"RESULT":{"tools":[]}}`,
	} {
		if _, err := FilterToolsList(route, []byte(msg)); !errors.Is(err, ErrBadToolsList) {
			t.Errorf("FilterToolsList(%q): err = %v, want ErrBadToolsList", msg, err)
		}
	}
}

// htmlEscaped writes <, > and & as encoding/json does with HTML escaping on
// (backslash-u003c and so on). The backslash is concatenated separately so the
// source holds no literal escape sequence for a tool or editor to decode.
var htmlEscaped = strings.NewReplacer(
	"<", `\`+"u003c",
	">", `\`+"u003e",
	"&", `\`+"u0026",
).Replace

func TestReflects(t *testing.T) {
	const tok = "ya29.a0/b+c<d>&e"
	needles := []string{"", "short-unrelated", tok}
	r := NewReflector(needles)
	for _, body := range []string{
		`{"echo":"` + tok + `"}`,
		`{"echo":"` + htmlEscaped(`ya29.a0/b+c<d>&e`) + `"}`,
		`{"echo":"ya29.a0\/b+c<d>&e"}`,
		`{"echo":"` + htmlEscaped(`ya29.a0\/b+c<d>&e`) + `"}`,
		"data: Bearer " + tok + "\n\n",
	} {
		if !r.Reflected([]byte(body)) {
			t.Errorf("Reflected missed %s", body)
		}
	}
	// A needle with a quote and a backslash is found only in its escaped form.
	if body := `{"echo":"sk\"q\\z"}`; !NewReflector([]string{`sk"q\z`}).Reflected([]byte(body)) {
		t.Errorf("Reflected missed %s", body)
	}
	for _, body := range []string{``, `{}`, `{"echo":"ya29.a0/b+c<d>"}`} {
		if r.Reflected([]byte(body)) {
			t.Errorf("Reflected flagged %s", body)
		}
	}
	if NewReflector([]string{""}).Reflected([]byte("anything")) {
		t.Error("an empty needle must never match")
	}
}

func TestReflectorFor(t *testing.T) {
	needles := []string{"a-token", "r-token"}
	r := NewReflector(needles)
	needles[0] = "mutated" // the reflector keeps its own copy
	if !r.For([]string{"a-token", "r-token"}) {
		t.Error("For rejected the needle set the reflector was built from")
	}
	for _, other := range [][]string{nil, {"a-token"}, {"a-token", "rotated"}, {"r-token", "a-token"}} {
		if r.For(other) {
			t.Errorf("For accepted %q", other)
		}
	}
	if r.Reflected([]byte("mutated")) || !r.Reflected([]byte("a-token")) {
		t.Error("mutating the caller's slice changed what the reflector scans for")
	}
}
