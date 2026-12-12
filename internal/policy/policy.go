// ABOUTME: Pure per-route policy decisions: method globs, tool allow/deny,
// ABOUTME: client-response gating and the Mcp-Method/Mcp-Name header check.

// Package policy decides, without I/O, whether a parsed JSON-RPC message may
// be forwarded on a route, and transforms upstream tools/list results to match.
package policy

import (
	"encoding/base64"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/jsonrpc"
)

// Fixed denial errors. Their text never echoes the caller's method or name.
var (
	errMethodDenied    = &jsonrpc.Error{Code: jsonrpc.CodeMethodNotFound, Message: "method not allowed"}
	errToolDenied      = &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "tool not allowed"}
	errResponsesDenied = &jsonrpc.Error{Code: jsonrpc.CodeInvalidRequest, Message: "client responses are not allowed on this route"}
	errHeaderMismatch  = &jsonrpc.Error{Code: jsonrpc.CodeHeaderMismatch, Message: "header mismatch"}
)

// MatchMethod returns the allow entry that admits method: the method itself
// when allow lists it exactly, else the first "prefix/*" entry covering a
// method that starts with "prefix/" and has something after it. ok is false
// when no entry admits it. This is the one method glob: the policy decision
// and the bounded telemetry label (obs.MethodLabel) both use it.
func MatchMethod(method string, allow []string) (entry string, ok bool) {
	if slices.Contains(allow, method) {
		return method, true
	}
	for _, a := range allow {
		if prefix, glob := strings.CutSuffix(a, "*"); glob && strings.HasSuffix(prefix, "/") &&
			len(method) > len(prefix) && strings.HasPrefix(method, prefix) {
			return a, true
		}
	}
	return "", false
}

// MethodAllowed reports whether some allow entry admits method (MatchMethod).
func MethodAllowed(method string, allow []string) bool {
	_, ok := MatchMethod(method, allow)
	return ok
}

// ToolAllowed reports whether the route permits the named tool. A nil
// AllowTools permits every tool; an explicit list locks the route to it. A
// DenyTools entry blocks the tool either way. Names compare exactly.
func ToolAllowed(r config.Route, name string) bool {
	for _, d := range r.DenyTools {
		if d == name {
			return false
		}
	}
	if r.AllowTools == nil {
		return true
	}
	for _, a := range r.AllowTools {
		if a == name {
			return true
		}
	}
	return false
}

// Check decides whether m may be forwarded on route r. It returns nil to
// allow, or the JSON-RPC error to answer with locally. Requests and
// notifications need an allowed method, and a tools/call also an allowed
// tool. A client-sent response needs AllowClientResponses.
func Check(r config.Route, m jsonrpc.Message) *jsonrpc.Error {
	if m.Kind == jsonrpc.Response {
		if !r.AllowClientResponses {
			return errResponsesDenied
		}
		return nil
	}
	if !MethodAllowed(m.Method, r.AllowMethods) {
		return errMethodDenied
	}
	if m.Method == "tools/call" && !ToolAllowed(r, m.Name) {
		return errToolDenied
	}
	return nil
}

// CheckHeaders enforces MCP's mirrored request headers (Streamable HTTP,
// 2026-07-28) against the parsed body. Each of Mcp-Method and Mcp-Name may
// appear at most once; when present it must equal the body's method and name
// source (Mcp-Name decoded from the "=?base64?…?=" form first). A missing
// header is allowed, because clients of 2025-06-18 and earlier never send them.
// It returns nil or the -32020 HeaderMismatch error.
func CheckHeaders(h http.Header, m jsonrpc.Message) *jsonrpc.Error {
	if v, ok, err := single(h, "Mcp-Method"); err || (ok && (m.Kind == jsonrpc.Response || v != m.Method)) {
		return errHeaderMismatch
	}
	v, ok, err := single(h, "Mcp-Name")
	if err {
		return errHeaderMismatch
	}
	if ok {
		name, valid := decodeHeaderValue(v)
		if !valid || !m.HasName || name != m.Name {
			return errHeaderMismatch
		}
	}
	return nil
}

// single returns the one value of header key. multiple is true when the
// header appears more than once, under any spelling of its name.
func single(h http.Header, key string) (value string, ok, multiple bool) {
	var vals []string
	for k, vs := range h {
		if strings.EqualFold(k, key) {
			vals = append(vals, vs...)
		}
	}
	switch len(vals) {
	case 0:
		return "", false, false
	case 1:
		return vals[0], true, false
	default:
		return "", false, true
	}
}

// base64 sentinel markers for header values that are not plain ASCII.
const (
	sentinelPrefix = "=?base64?"
	sentinelSuffix = "?="
)

// decodeHeaderValue returns the value an MCP mirrored header carries: the
// UTF-8 text inside a "=?base64?…?=" sentinel, or the plain value itself,
// which must be visible ASCII, space or tab. valid is false for a malformed
// sentinel or a plain value with other bytes.
func decodeHeaderValue(v string) (value string, valid bool) {
	if strings.HasPrefix(v, sentinelPrefix) && strings.HasSuffix(v, sentinelSuffix) && len(v) >= len(sentinelPrefix)+len(sentinelSuffix) {
		raw, err := base64.StdEncoding.DecodeString(v[len(sentinelPrefix) : len(v)-len(sentinelSuffix)])
		if err != nil || !utf8.Valid(raw) {
			return "", false
		}
		return string(raw), true
	}
	for i := 0; i < len(v); i++ {
		if c := v[i]; c != '\t' && (c < 0x20 || c > 0x7e) {
			return "", false
		}
	}
	return v, true
}
