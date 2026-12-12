// ABOUTME: Strict parsing of one client-sent JSON-RPC message into an
// ABOUTME: unambiguous request, notification or response, plus error bodies.

// Package jsonrpc parses client-sent JSON-RPC 2.0 messages strictly (security
// rules S1 and S2) and re-marshals them, so the bytes sent upstream decode to
// exactly the method, name and shape that the policy checked.
//
// Everything here is pure: functions take bytes and return values.
package jsonrpc

import (
	"bytes"
	"encoding/json"
)

// JSON-RPC and MCP error codes the proxy answers with.
const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	// CodeHeaderMismatch is MCP's HeaderMismatch (Streamable HTTP, 2026-07-28):
	// a mirrored header disagrees with the body or is malformed.
	CodeHeaderMismatch = -32020
)

// Error is a JSON-RPC error the proxy answers with locally. Message is fixed
// text chosen by the proxy, never caller input.
//
// Design: *Error deliberately does not implement the error interface. Parse,
// policy.Check and policy.CheckHeaders return a nil *Error to allow; were it
// an error, returning that nil pointer through an `error` result would make a
// non-nil interface and deny every request. As a plain type, that conversion
// does not compile.
type Error struct {
	Code    int
	Message string
}

// Kind is the shape of a message (S2).
type Kind int

// Message shapes.
const (
	Request      Kind = iota + 1 // method and id
	Notification                 // method, no id
	Response                     // id and exactly one of result or error
)

// Message is one validated JSON-RPC message. Raw fields hold canonical bytes
// (see Canonical).
type Message struct {
	Kind Kind
	// ID is the canonical id (a JSON string or number); nil for notifications.
	ID json.RawMessage
	// Method is empty for responses.
	Method string
	// Params is a canonical JSON object, or nil when absent.
	Params json.RawMessage
	// Name is the value MCP mirrors into Mcp-Name: params.name for tools/call
	// and prompts/get, params.uri for resources/read. HasName reports whether
	// the method has such a value.
	Name    string
	HasName bool
	// Result and Error hold a response's canonical payload; exactly one is set.
	Result json.RawMessage
	Error  json.RawMessage
}

// nameSource maps the methods whose target MCP mirrors into Mcp-Name to the
// params member that holds it.
var nameSource = map[string]string{
	"tools/call":     "name",
	"prompts/get":    "name",
	"resources/read": "uri",
}

// envelopeMembers are the only top-level members a message may carry, in their
// exact case. Anything else is rejected rather than forwarded unchecked.
var envelopeMembers = map[string]bool{
	"jsonrpc": true, "id": true, "method": true, "params": true, "result": true, "error": true,
}

// Parse validates body as one client-sent JSON-RPC message (S1, S2). On
// failure it returns the error to answer with: -32700 for
// bytes that are not one strict JSON value, -32600 for a batch or a malformed
// or ambiguous message, -32602 for a missing or mistyped name source.
func Parse(body []byte) (Message, *Error) {
	canon, err := Canonical(body, true)
	if err != nil {
		return Message{}, &Error{CodeParseError, "parse error"}
	}
	switch canon[0] {
	case '[':
		return Message{}, &Error{CodeInvalidRequest, "batches are not supported"}
	case '{':
	default:
		return Message{}, &Error{CodeInvalidRequest, "message must be a JSON object"}
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(canon, &members); err != nil {
		return Message{}, &Error{CodeParseError, "parse error"}
	}
	for k := range members {
		if !envelopeMembers[k] {
			return Message{}, &Error{CodeInvalidRequest, "unknown message member"}
		}
	}
	if !bytes.Equal(members["jsonrpc"], []byte(`"2.0"`)) {
		return Message{}, &Error{CodeInvalidRequest, `jsonrpc must be "2.0"`}
	}
	return classify(members)
}

// classify sorts the members of a message into exactly one shape (S2).
func classify(m map[string]json.RawMessage) (Message, *Error) {
	id, hasID := m["id"]
	_, hasMethod := m["method"]
	_, hasParams := m["params"]
	result, hasResult := m["result"]
	errVal, hasError := m["error"]

	if hasID && !isID(id) {
		return Message{}, &Error{CodeInvalidRequest, "id must be a string or a number"}
	}
	if !hasMethod {
		// A response: id plus exactly one of result or error, nothing else.
		if !hasID || hasParams || hasResult == hasError {
			return Message{}, &Error{CodeInvalidRequest, "ambiguous message shape"}
		}
		if hasError && errVal[0] != '{' {
			return Message{}, &Error{CodeInvalidRequest, "error must be an object"}
		}
		return Message{Kind: Response, ID: id, Result: result, Error: errVal}, nil
	}
	if hasResult || hasError {
		return Message{}, &Error{CodeInvalidRequest, "ambiguous message shape"}
	}
	var method string
	if err := json.Unmarshal(m["method"], &method); err != nil || method == "" {
		return Message{}, &Error{CodeInvalidRequest, "method must be a non-empty string"}
	}
	msg := Message{Kind: Notification, Method: method}
	if hasID {
		msg.Kind, msg.ID = Request, id
	}
	if hasParams {
		if m["params"][0] != '{' {
			return Message{}, &Error{CodeInvalidRequest, "params must be an object"}
		}
		msg.Params = m["params"]
	}
	if src, ok := nameSource[method]; ok {
		name, err := paramString(msg.Params, src)
		if err != nil {
			return Message{}, err
		}
		msg.Name, msg.HasName = name, true
	}
	return msg, nil
}

// isID reports whether raw is a JSON string or number (MCP forbids null ids).
func isID(raw json.RawMessage) bool {
	c := raw[0]
	return c == '"' || c == '-' || (c >= '0' && c <= '9')
}

// paramString returns the string member key of a params object. The member
// must be present in exactly this case: Parse already rejected case variants
// living beside it, so a lone "Name" cannot stand in for "name".
func paramString(params json.RawMessage, key string) (string, *Error) {
	bad := &Error{CodeInvalidParams, "params." + key + " must be a string"}
	if params == nil {
		return "", bad
	}
	var p map[string]json.RawMessage
	if err := json.Unmarshal(params, &p); err != nil {
		return "", bad
	}
	raw, ok := p[key]
	if !ok || len(raw) == 0 || raw[0] != '"' {
		return "", bad
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", bad
	}
	return s, nil
}

// Marshal re-encodes m with members in a fixed order. Its output is what the
// proxy forwards upstream.
func (m Message) Marshal() []byte {
	var b bytes.Buffer
	b.WriteString(`{"jsonrpc":"2.0"`)
	if m.ID != nil {
		b.WriteString(`,"id":`)
		b.Write(m.ID)
	}
	if m.Method != "" {
		b.WriteString(`,"method":`)
		method, _ := json.Marshal(m.Method) // a string always marshals
		b.Write(method)
	}
	for _, f := range []struct {
		key string
		raw json.RawMessage
	}{{"params", m.Params}, {"result", m.Result}, {"error", m.Error}} {
		if f.raw != nil {
			b.WriteString(`,"` + f.key + `":`)
			b.Write(f.raw)
		}
	}
	b.WriteByte('}')
	return b.Bytes()
}

// ErrorBody returns the JSON-RPC error response for e, answering id (or null
// when id is nil, as for a message that could not be parsed).
func ErrorBody(id json.RawMessage, e *Error) []byte {
	if id == nil {
		id = json.RawMessage("null")
	}
	body, _ := json.Marshal(struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   *Error          `json:"error"`
	}{"2.0", id, e})
	return body
}

// MarshalJSON encodes e as a JSON-RPC error object.
func (e *Error) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}{e.Code, e.Message})
}
