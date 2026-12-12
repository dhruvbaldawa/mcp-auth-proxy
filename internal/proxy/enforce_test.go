// ABOUTME: Behaviour tests for the JSON-RPC policy gate: denials answered locally
// ABOUTME: with zero upstream requests, and re-marshaled bytes forwarded upstream.

package proxy

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/obs"
)

// wantRPCError asserts a local JSON-RPC error answer: status, and exactly the
// error body for id (a JSON literal) with code and message.
func wantRPCError(t *testing.T, res *reply, body string, status int, id string, code int, msg string) {
	t.Helper()
	want := `{"jsonrpc":"2.0","id":` + id + `,"error":{"code":` + strconv.Itoa(code) + `,"message":"` + msg + `"}}` + "\n"
	if res.StatusCode != status || body != want {
		t.Fatalf("got %d %q, want %d %q", res.StatusCode, body, status, want)
	}
	if ct := res.Header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q", ct)
	}
}

// policyHarness serves one static provider whose /mcp route is rt (Prefix and
// Upstream filled in) in front of a fake upstream that answers ok.
func policyHarness(t *testing.T, edit func(*config.Route)) (*harness, *upstream) {
	t.Helper()
	up := newUpstream(t, ok)
	cfg := staticConfig(up.url(), "")
	if edit != nil {
		edit(&cfg.Routes[0])
	}
	return newHarness(t, cfg, static(cfg), nil), up
}

// toolCall is a tools/call request for tool with id 5.
func toolCall(tool string) string {
	return `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"` + tool + `","arguments":{}}}`
}

func TestDeniedToolNeverReachesUpstream(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*config.Route)
	}{
		{"deny_tools", func(r *config.Route) { r.DenyTools = []string{"delete-object"} }},
		{"allow_tools lock-down", func(r *config.Route) { r.AllowTools = []string{"find-tasks"} }},
		{"deny_tools beats allow_tools", func(r *config.Route) {
			r.AllowTools, r.DenyTools = []string{"find-tasks", "delete-object"}, []string{"delete-object"}
		}},
		{"empty allow_tools denies all", func(r *config.Route) { r.AllowTools = []string{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hn, up := policyHarness(t, tc.edit)
			res, body := hn.do(http.MethodPost, "/mcp", toolCall("delete-object"), nil)
			wantRPCError(t, res, body, http.StatusOK, "5", -32602, "tool not allowed")
			if n := len(up.requests()); n != 0 {
				t.Fatalf("upstream saw %d requests for a denied tool", n)
			}
		})
	}
	t.Run("allowed tool is forwarded", func(t *testing.T) {
		hn, up := policyHarness(t, func(r *config.Route) { r.AllowTools = []string{"find-tasks"}; r.DenyTools = []string{"delete-object"} })
		if res, body := hn.do(http.MethodPost, "/mcp", toolCall("find-tasks"), nil); res.StatusCode != http.StatusOK || !strings.Contains(body, `"result"`) {
			t.Fatalf("allowed tool = %d %q", res.StatusCode, body)
		}
		if n := len(up.requests()); n != 1 {
			t.Fatalf("upstream requests = %d, want 1", n)
		}
	})
	t.Run("no tool policy allows every tool", func(t *testing.T) {
		hn, up := policyHarness(t, nil)
		if res, _ := hn.do(http.MethodPost, "/mcp", toolCall("delete-object"), nil); res.StatusCode != http.StatusOK {
			t.Fatalf("status = %d", res.StatusCode)
		}
		if n := len(up.requests()); n != 1 {
			t.Fatalf("upstream requests = %d, want 1", n)
		}
	})
}

func TestUnknownMethodsDenied(t *testing.T) {
	hn, up := policyHarness(t, nil)
	for _, method := range []string{"resources/read", "prompts/get", "completion/complete", "Tools/list", "tools/list2", "notifications"} {
		t.Run(method, func(t *testing.T) {
			body := `{"jsonrpc":"2.0","id":"a","method":"` + method + `","params":{"name":"x","uri":"file:///x"}}`
			res, rbody := hn.do(http.MethodPost, "/mcp", body, nil)
			wantRPCError(t, res, rbody, http.StatusOK, `"a"`, -32601, "method not allowed")
		})
	}
	t.Run("denied notification gets 400", func(t *testing.T) {
		res, body := hn.do(http.MethodPost, "/mcp", `{"jsonrpc":"2.0","method":"resources/subscribe"}`, nil)
		wantRPCError(t, res, body, http.StatusBadRequest, "null", -32601, "method not allowed")
	})
	if n := len(up.requests()); n != 0 {
		t.Fatalf("upstream saw %d requests for denied methods", n)
	}
	t.Run("an explicit allow_methods entry admits it", func(t *testing.T) {
		hn, up := policyHarness(t, func(r *config.Route) { r.AllowMethods = append(r.AllowMethods, "resources/*") })
		if res, _ := hn.do(http.MethodPost, "/mcp", `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///x"}}`, nil); res.StatusCode != http.StatusOK {
			t.Fatalf("status = %d", res.StatusCode)
		}
		if n := len(up.requests()); n != 1 {
			t.Fatalf("upstream requests = %d, want 1", n)
		}
	})
	t.Run("allowed notification is forwarded", func(t *testing.T) {
		hn, up := policyHarness(t, nil)
		if res, _ := hn.do(http.MethodPost, "/mcp", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, nil); res.StatusCode != http.StatusOK {
			t.Fatalf("status = %d", res.StatusCode)
		}
		if n := len(up.requests()); n != 1 {
			t.Fatalf("upstream requests = %d, want 1", n)
		}
	})
}

func TestHeaderMismatchNeverReachesUpstream(t *testing.T) {
	hn, up := policyHarness(t, nil)
	for _, tc := range []struct {
		name string
		set  func(http.Header)
	}{
		{"Mcp-Name names another tool", func(h http.Header) { h.Set("Mcp-Name", "find-tasks") }},
		{"Mcp-Method names another method", func(h http.Header) { h.Set("Mcp-Method", "tools/list") }},
		{"Mcp-Name malformed base64", func(h http.Header) { h.Set("Mcp-Name", "=?base64?!!!?=") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, body := hn.do(http.MethodPost, "/mcp", toolCall("delete-object"), func(r *http.Request) { tc.set(r.Header) })
			wantRPCError(t, res, body, http.StatusBadRequest, "5", -32020, "header mismatch")
		})
	}
	// A repeated Mcp-Name in any spelling arrives as one canonical key and is
	// refused earlier by gateHeaders (TestRepeatedForwardedHeaderRejected).
	t.Run("Mcp-Name on a method without a name", func(t *testing.T) {
		res, body := hn.post(func(r *http.Request) { r.Header.Set("Mcp-Name", "delete-object") })
		wantRPCError(t, res, body, http.StatusBadRequest, "1", -32020, "header mismatch")
	})
	if n := len(up.requests()); n != 0 {
		t.Fatalf("upstream saw %d requests with mismatched headers", n)
	}
	t.Run("matching headers are forwarded", func(t *testing.T) {
		res, _ := hn.do(http.MethodPost, "/mcp", toolCall("delete-object"), func(r *http.Request) {
			r.Header.Set("Mcp-Method", "tools/call")
			r.Header.Set("Mcp-Name", "=?base64?ZGVsZXRlLW9iamVjdA==?=") // "delete-object"
		})
		if res.StatusCode != http.StatusOK {
			t.Fatalf("status = %d", res.StatusCode)
		}
		reqs := up.requests()
		if len(reqs) != 1 || reqs[0].header.Get("Mcp-Name") != "=?base64?ZGVsZXRlLW9iamVjdA==?=" {
			t.Fatal("the matching request did not reach the upstream with its Mcp-Name")
		}
	})
}

func TestMalformedMessagesNeverReachUpstream(t *testing.T) {
	hn, up := policyHarness(t, nil)
	for _, tc := range []struct {
		name, body string
		code       int
		msg        string
	}{
		{"not json", `hello`, -32700, "parse error"},
		{"empty", ``, -32700, "parse error"},
		{"trailing data", listTools + `{}`, -32700, "parse error"},
		{"case-variant duplicate method", `{"jsonrpc":"2.0","id":1,"method":"tools/list","Method":"resources/read"}`, -32700, "parse error"},
		{"case-variant duplicate tool name", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"find-tasks","Name":"delete-object"}}`, -32700, "parse error"},
		{"batch", `[` + listTools + `]`, -32600, "batches are not supported"},
		{"unknown member", `{"jsonrpc":"2.0","id":1,"method":"tools/list","Params":{}}`, -32600, "unknown message member"},
		{"mixed shape", `{"jsonrpc":"2.0","id":1,"method":"tools/list","result":{}}`, -32600, "ambiguous message shape"},
		{"tools/call without name", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}`, -32602, "params.name must be a string"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, body := hn.do(http.MethodPost, "/mcp", tc.body, nil)
			wantRPCError(t, res, body, http.StatusBadRequest, "null", tc.code, tc.msg)
		})
	}
	if n := len(up.requests()); n != 0 {
		t.Fatalf("upstream saw %d malformed requests", n)
	}
}

func TestClientResponsesGatedByRoute(t *testing.T) {
	const response = `{"jsonrpc":"2.0","id":"srv-1","result":{"action":"accept"}}`
	t.Run("denied by default", func(t *testing.T) {
		hn, up := policyHarness(t, nil)
		res, body := hn.do(http.MethodPost, "/mcp", response, nil)
		wantRPCError(t, res, body, http.StatusBadRequest, "null", -32600, "client responses are not allowed on this route")
		if n := len(up.requests()); n != 0 {
			t.Fatalf("upstream saw %d requests", n)
		}
	})
	t.Run("forwarded with allow_client_responses", func(t *testing.T) {
		hn, up := policyHarness(t, func(r *config.Route) { r.AllowClientResponses = true })
		if res, _ := hn.do(http.MethodPost, "/mcp", response, nil); res.StatusCode != http.StatusOK {
			t.Fatalf("status = %d", res.StatusCode)
		}
		if reqs := up.requests(); len(reqs) != 1 || reqs[0].body != response {
			t.Fatal("the client response did not reach the upstream intact")
		}
	})
}

func TestEncodedOrNonJSONRequestBodiesRejected(t *testing.T) {
	hn, up := policyHarness(t, nil)
	for _, ce := range []string{"gzip", "br", "deflate", "identity", "GZIP"} {
		t.Run("Content-Encoding "+ce, func(t *testing.T) {
			res, body := hn.post(func(r *http.Request) { r.Header.Set("Content-Encoding", ce) })
			wantFailure(t, res, body, http.StatusUnsupportedMediaType, failReqEncoding)
		})
	}
	t.Run("gzip bytes labelled as JSON", func(t *testing.T) {
		gz := "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff"
		res, body := hn.do(http.MethodPost, "/mcp", gz, nil)
		wantRPCError(t, res, body, http.StatusBadRequest, "null", -32700, "parse error")
	})
	t.Run("non-JSON Content-Type", func(t *testing.T) {
		res, body := hn.post(func(r *http.Request) { r.Header.Set("Content-Type", "application/x-www-form-urlencoded") })
		wantFailure(t, res, body, http.StatusUnsupportedMediaType, failContentType)
	})
	if n := len(up.requests()); n != 0 {
		t.Fatalf("upstream saw %d requests", n)
	}
}

// TestUpstreamReceivesWhatThePolicyApproved: a valid but non-canonical body
// (reordered members, whitespace, escaped characters) reaches the upstream
// as canonical bytes that decode to exactly the approved method and name.
func TestUpstreamReceivesWhatThePolicyApproved(t *testing.T) {
	hn, up := policyHarness(t, func(r *config.Route) { r.AllowTools = []string{"find/tasks"} })
	esc := strings.NewReplacer("#", string(rune(92))) // # stands for a backslash
	sent := esc.Replace(`{ "params" : {"arguments":{"q":"a#u0026b"}, "name":"find#/tasks"},
		"method":"tools#u002fcall", "id": 1.50, "jsonrpc":"2.0" }`)
	res, body := hn.do(http.MethodPost, "/mcp", sent, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d %q", res.StatusCode, body)
	}
	reqs := up.requests()
	if len(reqs) != 1 {
		t.Fatalf("upstream requests = %d", len(reqs))
	}
	const want = `{"jsonrpc":"2.0","id":1.50,"method":"tools/call","params":{"arguments":{"q":"a&b"},"name":"find/tasks"}}`
	if reqs[0].body != want {
		t.Fatalf("upstream body = %q, want %q", reqs[0].body, want)
	}
	if reqs[0].header.Get("Content-Length") != strconv.Itoa(len(want)) {
		t.Fatalf("Content-Length = %q, want %d", reqs[0].header.Get("Content-Length"), len(want))
	}
	var got struct {
		Method string
		Params struct{ Name string }
	}
	if err := json.Unmarshal([]byte(reqs[0].body), &got); err != nil || got.Method != "tools/call" || got.Params.Name != "find/tasks" {
		t.Fatalf("upstream decodes method %q name %q (%v)", got.Method, got.Params.Name, err)
	}
}

// TestRetryResendsReMarshaledBody: after an upstream 401 and a forced
// refresh, the retry carries the same canonical bytes, not the caller's.
func TestRetryResendsReMarshaledBody(t *testing.T) {
	up := newUpstream(t, func(n int, w http.ResponseWriter, r *http.Request) {
		if n == 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		ok(n, w, r)
	})
	ep := newTokenEndpoint(t, mints)
	hn := newHarness(t, oauthConfig(up.url(), ep.srv.URL), minted(ep.srv.URL), nil)
	res, body := hn.do(http.MethodPost, "/mcp", `{"method":"tools/list", "jsonrpc":"2.0", "id":1}`, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d %q", res.StatusCode, body)
	}
	reqs := up.requests()
	if len(reqs) != 2 {
		t.Fatalf("upstream requests = %d, want 2", len(reqs))
	}
	for i, r := range reqs {
		if r.body != listTools {
			t.Fatalf("attempt %d body = %q, want %q", i+1, r.body, listTools)
		}
	}
}

func TestPolicyDecisionsLoggedAndObserved(t *testing.T) {
	hn, _ := policyHarness(t, func(r *config.Route) { r.AllowTools = []string{"find-tasks"} })
	hn.do(http.MethodPost, "/mcp", toolCall("delete-object"), nil)
	hn.do(http.MethodPost, "/mcp", toolCall("find-tasks"), nil)
	hn.do(http.MethodPost, "/mcp", `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"x"}}`, nil)
	hn.do(http.MethodPost, "/mcp", `nope`, nil)

	var lines []map[string]any
	for l := range strings.SplitSeq(hn.h.Output(), "\n") {
		if strings.Contains(l, `"msg":"request"`) {
			var line map[string]any
			if err := json.Unmarshal([]byte(l), &line); err != nil {
				t.Fatal(err)
			}
			lines = append(lines, line)
		}
	}
	want := []struct{ method, tool, decision string }{
		{"tools/call", "delete-object", decisionDenied},
		{"tools/call", "find-tasks", decisionForwarded},
		{"resources/read", "", decisionDenied},
		{"", "", decisionBadMessage},
	}
	if len(lines) != len(want) {
		t.Fatalf("request lines = %d, want %d", len(lines), len(want))
	}
	for i, w := range want {
		if l := lines[i]; l["method"] != w.method || l["tool"] != w.tool || l["decision"] != w.decision {
			t.Errorf("line %d = method %v tool %v decision %v, want %+v", i, l["method"], l["tool"], l["decision"], w)
		}
	}

	var ends []obsEvent
	for _, e := range hn.obs.snapshot() {
		if e.kind == "request_end" {
			ends = append(ends, e)
		}
	}
	wantEnds := []obsEvent{
		{kind: "request_end", route: "/mcp", method: "tools/call", tool: obs.OtherLabel, decision: decisionDenied, status: 200},
		{kind: "request_end", route: "/mcp", method: "tools/call", tool: "find-tasks", decision: decisionForwarded, status: 200},
		{kind: "request_end", route: "/mcp", method: obs.DeniedLabel, decision: decisionDenied, status: 200},
		{kind: "request_end", route: "/mcp", decision: decisionBadMessage, status: 400},
	}
	if !slices.Equal(ends, wantEnds) {
		t.Fatalf("observer request ends = %v, want %v", ends, wantEnds)
	}
}

// TestDeniedRequestBodyNotEchoed: the local answer carries only fixed text,
// never the caller's method, tool or arguments.
func TestDeniedRequestBodyNotEchoed(t *testing.T) {
	hn, _ := policyHarness(t, func(r *config.Route) { r.DenyTools = []string{"secret-tool-name-0001"} })
	res, body := hn.do(http.MethodPost, "/mcp", toolCall("secret-tool-name-0001"), nil)
	if res.StatusCode != http.StatusOK || strings.Contains(body, "secret-tool-name-0001") {
		t.Fatalf("denial = %d %q", res.StatusCode, body)
	}
}
