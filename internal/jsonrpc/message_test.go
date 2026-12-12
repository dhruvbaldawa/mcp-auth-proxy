// ABOUTME: Tests for strict JSON-RPC parsing: the S1/S2 differential table,
// ABOUTME: shape classification, re-marshaling and error bodies.

package jsonrpc

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestErrorIsNotAnError pins the typed-nil guard: *Error must not implement
// error, so a nil *Error (allow) can never become a non-nil error interface
// (deny everything) at a call site.
func TestErrorIsNotAnError(t *testing.T) {
	if _, isErr := any(&Error{}).(error); isErr {
		t.Fatal("*jsonrpc.Error implements error; a nil *Error returned as error would deny every request")
	}
	if _, isErr := any(Error{}).(error); isErr {
		t.Fatal("jsonrpc.Error implements error")
	}
}

// TestParseRejects is the differential table: every input that a lenient or
// case-insensitive parser could read differently from the policy must be
// refused with the listed code.
func TestParseRejects(t *testing.T) {
	cases := []struct {
		name string
		body string
		code int
	}{
		// S1: one strict UTF-8 JSON value.
		{"empty", ``, CodeParseError},
		{"not json", `hello`, CodeParseError},
		{"truncated", `{"jsonrpc":"2.0","id":1,"method":"ping"`, CodeParseError},
		{"trailing object", `{"jsonrpc":"2.0","id":1,"method":"ping"}{}`, CodeParseError},
		{"trailing garbage", `{"jsonrpc":"2.0","id":1,"method":"ping"}x`, CodeParseError},
		{"trailing comma", `{"jsonrpc":"2.0","id":1,"method":"ping",}`, CodeParseError},
		{"bom", "\xef\xbb\xbf" + `{"jsonrpc":"2.0","id":1,"method":"ping"}`, CodeParseError},
		{"invalid utf8 in string", `{"jsonrpc":"2.0","id":1,"method":"p` + "\xff" + `ing"}`, CodeParseError},
		{"invalid utf8 outside", `{"jsonrpc":"2.0","id":1,"method":"ping"}` + " \xc3", CodeParseError},
		{"too deep", strings.Repeat(`[`, 70) + strings.Repeat(`]`, 70), CodeParseError},

		// Duplicates, exact and case-folded, at every level.
		{"duplicate method", `{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/call"}`, CodeParseError},
		{"case duplicate method", `{"jsonrpc":"2.0","id":1,"method":"ping","Method":"tools/call"}`, CodeParseError},
		{"duplicate id", `{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}`, CodeParseError},
		{"case duplicate id", `{"jsonrpc":"2.0","id":1,"ID":2,"method":"ping"}`, CodeParseError},
		{"duplicate params", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a"},"params":{"name":"b"}}`, CodeParseError},
		{"case duplicate params", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a"},"PARAMS":{"name":"b"}}`, CodeParseError},
		{"duplicate name", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","name":"b"}}`, CodeParseError},
		{"case duplicate name", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","Name":"b"}}`, CodeParseError},
		{"duplicate result", `{"jsonrpc":"2.0","id":1,"result":{},"result":{}}`, CodeParseError},
		{"case duplicate result", `{"jsonrpc":"2.0","id":1,"result":{},"Result":{}}`, CodeParseError},
		{"nested case duplicate", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","arguments":{"q":1,"Q":2}}}`, CodeParseError},
		// Go's encoding/json folds ſ (U+017F) with s and K (U+212A) with k.
		{"long-s duplicate arguments", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","arguments":{},"argumentſ":{}}}`, CodeParseError},
		{"long-s duplicate name", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","ſ":1,"s":2}}`, CodeParseError},
		{"kelvin duplicate", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","arguments":{"kind":1,"` + "Kind" + `":2}}}`, CodeParseError},

		// Envelope members: exact case, no unknowns, jsonrpc 2.0.
		{"case variant method alone", `{"jsonrpc":"2.0","id":1,"Method":"ping"}`, CodeInvalidRequest},
		{"case variant params alone", `{"jsonrpc":"2.0","id":1,"method":"ping","Params":{}}`, CodeInvalidRequest},
		{"unknown member", `{"jsonrpc":"2.0","id":1,"method":"ping","extra":1}`, CodeInvalidRequest},
		{"missing jsonrpc", `{"id":1,"method":"ping"}`, CodeInvalidRequest},
		{"wrong jsonrpc", `{"jsonrpc":"1.0","id":1,"method":"ping"}`, CodeInvalidRequest},
		{"numeric jsonrpc", `{"jsonrpc":2.0,"id":1,"method":"ping"}`, CodeInvalidRequest},

		// Non-objects and batches.
		{"batch", `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`, CodeInvalidRequest},
		{"empty batch", `[]`, CodeInvalidRequest},
		{"string", `"ping"`, CodeInvalidRequest},
		{"null", `null`, CodeInvalidRequest},

		// Params and id types.
		{"array params", `{"jsonrpc":"2.0","id":1,"method":"ping","params":[]}`, CodeInvalidRequest},
		{"string params", `{"jsonrpc":"2.0","id":1,"method":"ping","params":"x"}`, CodeInvalidRequest},
		{"null params", `{"jsonrpc":"2.0","id":1,"method":"ping","params":null}`, CodeInvalidRequest},
		{"null id", `{"jsonrpc":"2.0","id":null,"method":"ping"}`, CodeInvalidRequest},
		{"object id", `{"jsonrpc":"2.0","id":{},"method":"ping"}`, CodeInvalidRequest},
		{"bool id", `{"jsonrpc":"2.0","id":true,"method":"ping"}`, CodeInvalidRequest},
		{"numeric method", `{"jsonrpc":"2.0","id":1,"method":1}`, CodeInvalidRequest},
		{"empty method", `{"jsonrpc":"2.0","id":1,"method":""}`, CodeInvalidRequest},

		// S2: mixed shapes.
		{"request with result", `{"jsonrpc":"2.0","id":1,"method":"ping","result":{}}`, CodeInvalidRequest},
		{"notification with error", `{"jsonrpc":"2.0","method":"ping","error":{"code":1,"message":"x"}}`, CodeInvalidRequest},
		{"response with both", `{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":1,"message":"x"}}`, CodeInvalidRequest},
		{"response with neither", `{"jsonrpc":"2.0","id":1}`, CodeInvalidRequest},
		{"response with params", `{"jsonrpc":"2.0","id":1,"result":{},"params":{}}`, CodeInvalidRequest},
		{"response without id", `{"jsonrpc":"2.0","result":{}}`, CodeInvalidRequest},
		{"error not object", `{"jsonrpc":"2.0","id":1,"error":"boom"}`, CodeInvalidRequest},
		{"nothing", `{"jsonrpc":"2.0"}`, CodeInvalidRequest},

		// Name sources must be exact-case strings.
		{"tools/call without params", `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`, CodeInvalidParams},
		{"tools/call without name", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"arguments":{}}}`, CodeInvalidParams},
		{"tools/call case variant name only", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"Name":"delete_all"}}`, CodeInvalidParams},
		{"tools/call numeric name", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":7}}`, CodeInvalidParams},
		{"tools/call null name", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":null}}`, CodeInvalidParams},
		{"tools/call array name", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":["a"]}}`, CodeInvalidParams},
		{"resources/read without uri", `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"name":"x"}}`, CodeInvalidParams},
		{"prompts/get without name", `{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{}}`, CodeInvalidParams},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, err := Parse([]byte(c.body))
			if err == nil {
				t.Fatalf("Parse accepted %q as %+v", c.body, m)
			}
			if err.Code != c.code {
				t.Fatalf("code = %d (%s), want %d", err.Code, err.Message, c.code)
			}
		})
	}
}

func TestParseShapes(t *testing.T) {
	cases := []struct {
		name    string
		body    string
		want    Message
		marshal string
	}{
		{
			name:    "request",
			body:    ` {"method":"ping","id":1,"jsonrpc":"2.0"} ` + "\n",
			want:    Message{Kind: Request, ID: json.RawMessage(`1`), Method: "ping"},
			marshal: `{"jsonrpc":"2.0","id":1,"method":"ping"}`,
		},
		{
			name:    "string id and params",
			body:    `{"jsonrpc":"2.0","id":"a-1","method":"tools/list","params":{"cursor":"x"}}`,
			want:    Message{Kind: Request, ID: json.RawMessage(`"a-1"`), Method: "tools/list", Params: json.RawMessage(`{"cursor":"x"}`)},
			marshal: `{"jsonrpc":"2.0","id":"a-1","method":"tools/list","params":{"cursor":"x"}}`,
		},
		{
			name:    "notification",
			body:    `{"jsonrpc":"2.0","method":"notifications/initialized"}`,
			want:    Message{Kind: Notification, Method: "notifications/initialized"},
			marshal: `{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		},
		{
			name:    "result response",
			body:    `{"jsonrpc":"2.0","id":-2.5e3,"result":{}}`,
			want:    Message{Kind: Response, ID: json.RawMessage(`-2.5e3`), Result: json.RawMessage(`{}`)},
			marshal: `{"jsonrpc":"2.0","id":-2.5e3,"result":{}}`,
		},
		{
			name:    "error response",
			body:    `{"jsonrpc":"2.0","id":3,"error":{"code":-1,"message":"no"}}`,
			want:    Message{Kind: Response, ID: json.RawMessage(`3`), Error: json.RawMessage(`{"code":-1,"message":"no"}`)},
			marshal: `{"jsonrpc":"2.0","id":3,"error":{"code":-1,"message":"no"}}`,
		},
		{
			name: "tools/call name with escapes",
			body: `{"jsonrpc":"2.0","id":1,"method":"tools\/call","params":{"name":"delete","arguments":{"html":"<a>&"}}}`,
			want: Message{Kind: Request, ID: json.RawMessage(`1`), Method: "tools/call",
				Params: json.RawMessage(`{"name":"delete","arguments":{"html":"<a>&"}}`), Name: "delete", HasName: true},
			marshal: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete","arguments":{"html":"<a>&"}}}`,
		},
		{
			name: "resources/read uri",
			body: `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///x"}}`,
			want: Message{Kind: Request, ID: json.RawMessage(`1`), Method: "resources/read",
				Params: json.RawMessage(`{"uri":"file:///x"}`), Name: "file:///x", HasName: true},
			marshal: `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///x"}}`,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, err := Parse([]byte(c.body))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if m.Kind != c.want.Kind || string(m.ID) != string(c.want.ID) || m.Method != c.want.Method ||
				string(m.Params) != string(c.want.Params) || m.Name != c.want.Name || m.HasName != c.want.HasName ||
				string(m.Result) != string(c.want.Result) || string(m.Error) != string(c.want.Error) {
				t.Fatalf("Parse = %+v, want %+v", m, c.want)
			}
			if got := string(m.Marshal()); got != c.marshal {
				t.Fatalf("Marshal = %s, want %s", got, c.marshal)
			}
			// What is forwarded must parse back to the same decision inputs.
			again, err := Parse(m.Marshal())
			if err != nil || again.Method != m.Method || again.Name != m.Name || again.Kind != m.Kind {
				t.Fatalf("re-parse of forwarded bytes = %+v, %v", again, err)
			}
		})
	}
}

// TestCanonicalFoldCase: upstream replies may carry
// keys that differ only in case; only exact duplicates are rejected there.
func TestCanonicalFoldCase(t *testing.T) {
	in := []byte(`{"a":1,"A":2}`)
	if _, err := Canonical(in, true); err != ErrDuplicateKey {
		t.Fatalf("fold: err = %v, want ErrDuplicateKey", err)
	}
	out, err := Canonical(in, false)
	if err != nil || string(out) != `{"a":1,"A":2}` {
		t.Fatalf("no fold: %s, %v", out, err)
	}
	// Unicode simple folding, as Go's encoding/json matches names: ſ/s/S and
	// K/k/U+212A are one key; ß and ss are not (that is full, not simple, folding).
	for _, dup := range []string{"{\"s\":1,\"ſ\":2}", "{\"S\":1,\"ſ\":2}", "{\"k\":1,\"K\":2}", "{\"K\":1,\"K\":2}"} {
		if _, err := Canonical([]byte(dup), true); err != ErrDuplicateKey {
			t.Errorf("fold %s: err = %v, want ErrDuplicateKey", dup, err)
		}
		if _, err := Canonical([]byte(dup), false); err != nil {
			t.Errorf("no fold %s: err = %v", dup, err)
		}
	}
	if _, err := Canonical([]byte(`{"ß":1,"ss":2}`), true); err != nil {
		t.Errorf("ß and ss are distinct under simple folding: err = %v", err)
	}
	if _, err := Canonical([]byte(`{"a":1,"a":2}`), false); err != ErrDuplicateKey {
		t.Fatalf("exact duplicate without fold: err = %v", err)
	}
	if _, err := Canonical([]byte(strings.Repeat(`[`, 64)+strings.Repeat(`]`, 64)), false); err != nil {
		t.Fatalf("64 levels must be accepted: %v", err)
	}
	if _, err := Canonical([]byte(strings.Repeat(`[`, 65)+strings.Repeat(`]`, 65)), false); err != ErrTooDeep {
		t.Fatalf("65 levels: err = %v, want ErrTooDeep", err)
	}
}

func TestErrorBody(t *testing.T) {
	_, perr := Parse([]byte(`[]`))
	got := string(ErrorBody(nil, perr))
	want := `{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"batches are not supported"}}`
	if got != want {
		t.Fatalf("ErrorBody(nil) = %s, want %s", got, want)
	}
	got = string(ErrorBody(json.RawMessage(`"x"`), &Error{CodeHeaderMismatch, "header mismatch"}))
	want = `{"jsonrpc":"2.0","id":"x","error":{"code":-32020,"message":"header mismatch"}}`
	if got != want {
		t.Fatalf("ErrorBody(id) = %s, want %s", got, want)
	}
}

// TestParseErrorsDoNotEchoInput: error messages are fixed text.
func TestParseErrorsDoNotEchoInput(t *testing.T) {
	const marker = "SECRETMARKER"
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"` + marker + `","x":1}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":{"` + marker + `":1}}}`,
		marker,
	} {
		_, err := Parse([]byte(body))
		if err == nil {
			t.Fatalf("accepted %q", body)
		}
		if strings.Contains(string(ErrorBody(nil, err)), marker) {
			t.Fatalf("error body echoes input: %s", ErrorBody(nil, err))
		}
	}
}
