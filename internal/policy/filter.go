// ABOUTME: Pure transforms of upstream replies: drop disallowed tools from a
// ABOUTME: tools/list result, and detect a credential reflected in a body.

package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/jsonrpc"
)

// ErrBadToolsList reports an upstream tools/list reply the filter can't
// safely rewrite. The proxy answers 502 rather than pass it through unfiltered.
var ErrBadToolsList = errors.New("policy: malformed tools/list reply")

// FilterToolsList rewrites one upstream JSON-RPC message from a tools/list
// exchange so that result.tools holds only the tools route r allows. Every
// other member of the message and of result is kept. Messages without a
// result object (notifications, error responses) come back unchanged. A tool
// without a string name, or with a second member a case-insensitive client
// would read as its name (such as "Name"), is dropped.
//
// The message is parsed strictly first (exact duplicates rejected), so the
// filter and the client can't read different "tools" members. Only exact
// duplicates are rejected there, so tool schemas may keep properties such as
// "Q" and "q"; a member that a case-insensitive client (Go's encoding/json)
// would read as "result" or "tools" without being spelled exactly so (such as
// "Tools" or "toolſ") returns ErrBadToolsList instead of slipping past the
// filter. A malformed message or a result.tools that isn't an array also
// returns ErrBadToolsList.
func FilterToolsList(r config.Route, msg []byte) ([]byte, error) {
	canon, err := jsonrpc.Canonical(msg, false)
	if err != nil {
		return nil, ErrBadToolsList
	}
	var env map[string]json.RawMessage
	if err := json.Unmarshal(canon, &env); err != nil {
		return nil, ErrBadToolsList
	}
	if foldVariant(env, "result") {
		return nil, ErrBadToolsList
	}
	res, ok := env["result"]
	if !ok || res[0] != '{' {
		return msg, nil
	}
	var result map[string]json.RawMessage
	if err := json.Unmarshal(res, &result); err != nil {
		return nil, ErrBadToolsList
	}
	if foldVariant(result, "tools") {
		return nil, ErrBadToolsList
	}
	toolsRaw, ok := result["tools"]
	if !ok {
		return msg, nil
	}
	var tools []json.RawMessage
	if err := json.Unmarshal(toolsRaw, &tools); err != nil {
		return nil, ErrBadToolsList
	}
	kept := make([]json.RawMessage, 0, len(tools))
	for _, t := range tools {
		if name, ok := toolName(t); ok && ToolAllowed(r, name) {
			kept = append(kept, t)
		}
	}
	result["tools"] = marshal(kept)
	env["result"] = marshal(result)
	return marshal(env), nil
}

// foldVariant reports whether members has a key that Go's encoding/json would
// match to name (equal jsonrpc.FoldKey) but that is not spelled exactly name.
func foldVariant(members map[string]json.RawMessage, name string) bool {
	want := jsonrpc.FoldKey(name)
	for k := range members {
		if k != name && jsonrpc.FoldKey(k) == want {
			return true
		}
	}
	return false
}

// marshal encodes v, whose leaves are already-valid canonical JSON, without
// HTML escaping, so kept tools reach the client byte-for-byte as the upstream
// sent their content. Only map member order may change.
func marshal(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v) // maps and slices of valid RawMessage cannot fail
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// toolName returns a tool object's exact-case "name" member when it is a
// string. It reports false when the object also has a member a Go client would
// read as "name" (such as "Name"), since that client could then see a
// different name than the one the policy checked.
func toolName(tool json.RawMessage) (string, bool) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(tool, &members); err != nil {
		return "", false
	}
	if foldVariant(members, "name") {
		return "", false
	}
	raw, ok := members["name"]
	if !ok || len(raw) == 0 || raw[0] != '"' {
		return "", false
	}
	var name string
	if err := json.Unmarshal(raw, &name); err != nil {
		return "", false
	}
	return name, true
}

// Reflector detects a credential reflected in an upstream body. It holds the
// escaped forms of one needle set, computed once by NewReflector, so a
// streamed reply's every event is scanned without re-encoding the needles.
type Reflector struct {
	needles []string
	forms   [][]byte
}

// NewReflector returns the detector for needles; empty needles are skipped.
func NewReflector(needles []string) *Reflector {
	r := &Reflector{needles: slices.Clone(needles)}
	for _, n := range needles {
		if n == "" {
			continue
		}
		for _, form := range escapedForms(n) {
			r.forms = append(r.forms, []byte(form))
		}
	}
	return r
}

// For reports whether r was built from exactly needles, so a caller can keep
// using r until the credential's needles change.
func (r *Reflector) For(needles []string) bool { return slices.Equal(r.needles, needles) }

// Reflected reports whether body contains any needle, either raw or as
// encoding/json would escape it inside a string (with or without HTML
// escaping, and with "/" written as "\/"). The proxy turns a hit into a 502
// so an upstream that echoes the injected credential can't leak it (S11).
func (r *Reflector) Reflected(body []byte) bool {
	for _, form := range r.forms {
		if bytes.Contains(body, form) {
			return true
		}
	}
	return false
}

// escapedForms returns s raw and in the JSON string escapings a reflecting
// upstream would plausibly produce, without surrounding quotes.
func escapedForms(s string) []string {
	forms := []string{s}
	for _, html := range []bool{true, false} {
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(html)
		_ = enc.Encode(s) // encoding a string cannot fail
		quoted := strings.TrimSuffix(b.String(), "\n")
		esc := quoted[1 : len(quoted)-1]
		forms = append(forms, esc, strings.ReplaceAll(esc, "/", `\/`))
	}
	return forms
}
