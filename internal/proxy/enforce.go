// ABOUTME: The JSON-RPC policy gate: parses each POST body strictly, checks the
// ABOUTME: mirrored headers and the route's policy, and forwards re-marshaled bytes.

package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/jsonrpc"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/obs"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/policy"
)

// Decisions logged for messages the policy gate answers locally.
const (
	decisionBadMessage     = "bad_message"
	decisionHeaderMismatch = "header_mismatch"
	decisionDenied         = "denied"
)

// enforce is the route's policy gate. It runs after capBody, so a POST body is
// already buffered and bounded. The body must parse as one strict JSON-RPC
// message (S1, S2), Mcp-Method/Mcp-Name must agree with it, and route rt's
// policy must allow it; otherwise the caller gets a JSON-RPC error and nothing
// is forwarded. An allowed message is forwarded as its re-marshaled bytes, so
// the upstream decodes exactly the method and name the policy approved. GET
// and DELETE carry no body and pass through untouched.
func enforce(rt config.Route) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				next.ServeHTTP(w, r)
				return
			}
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				failBody.write(w, r)
				return
			}
			msg, perr := jsonrpc.Parse(raw)
			if perr != nil {
				answer(w, r, decisionBadMessage, http.StatusBadRequest, nil, perr)
				return
			}
			label(recordFrom(r.Context()), rt, msg)
			if herr := policy.CheckHeaders(r.Header, msg); herr != nil {
				answer(w, r, decisionHeaderMismatch, http.StatusBadRequest, msg.ID, herr)
				return
			}
			if cerr := policy.Check(rt, msg); cerr != nil {
				answerDenied(w, r, msg, cerr)
				return
			}
			body := msg.Marshal()
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.ContentLength = int64(len(body))
			r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
			next.ServeHTTP(w, r)
		})
	}
}

// label records the message's method and tool on the request record: the raw
// names for the log line (truncated there) and the bounded labels for the
// Observer. A client response has neither.
func label(rec *record, rt config.Route, msg jsonrpc.Message) {
	if msg.Kind == jsonrpc.Response {
		return
	}
	rec.method, rec.methodLabel = msg.Method, obs.MethodLabel(msg.Method, rt.AllowMethods)
	if msg.Method == "tools/call" {
		rec.tool, rec.toolLabel = msg.Name, obs.ToolLabel(msg.Name, rt.AllowTools)
	}
}

// answerDenied answers a message the route's policy refuses. A request gets
// HTTP 200 with the JSON-RPC error for its id, so the client sees an ordinary
// failed call. A notification or client response cannot be answered in
// JSON-RPC; Streamable HTTP says a server that does not accept one answers
// with an HTTP error status, so it gets 400 and an error body with a null id.
func answerDenied(w http.ResponseWriter, r *http.Request, msg jsonrpc.Message, e *jsonrpc.Error) {
	if msg.Kind == jsonrpc.Request {
		answer(w, r, decisionDenied, http.StatusOK, msg.ID, e)
		return
	}
	answer(w, r, decisionDenied, http.StatusBadRequest, nil, e)
}

// answer records decision and writes the JSON-RPC error body for e (fixed
// text, never caller input) answering id, with status.
func answer(w http.ResponseWriter, r *http.Request, decision string, status int, id json.RawMessage, e *jsonrpc.Error) {
	recordFrom(r.Context()).decision = decision
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(jsonrpc.ErrorBody(id, e), '\n')) //nolint:gosec // G705: a JSON body sent as application/json; the only caller data is the validated id, which JSON-RPC requires echoing.
}
