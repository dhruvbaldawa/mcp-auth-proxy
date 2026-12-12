// ABOUTME: Tests for the response transforms: tools/list filtering in JSON, SSE and
// ABOUTME: GET streams, gzip, type and size rules, idle cut-off and the reflection guard.

package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/credential"
)

// toolsResult is a tools/list result offering find-tasks and delete-object,
// with an extra result member the filter must keep.
const toolsResult = `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"find-tasks","inputSchema":{"type":"object"}},` +
	`{"name":"delete-object"}],"nextCursor":"c2"}}`

// filteredResult is toolsResult as the caller sees it on a route denying delete-object.
const filteredResult = `{"id":1,"jsonrpc":"2.0","result":{"nextCursor":"c2","tools":[{"name":"find-tasks","inputSchema":{"type":"object"}}]}}`

// gzipBytes returns s gzip-compressed.
func gzipBytes(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	if _, err := io.WriteString(z, s); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// reply writes a fixed upstream answer with a content type and optional encoding.
func replyWith(contentType, encoding string, body []byte) func(int, http.ResponseWriter, *http.Request) {
	return func(_ int, w http.ResponseWriter, _ *http.Request) {
		if contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		if encoding != "" {
			w.Header().Set("Content-Encoding", encoding)
		}
		_, _ = w.Write(body)
	}
}

// denyDelete is a harness for up whose route denies delete-object and allows the GET stream.
func denyDelete(t *testing.T, up *upstream, edit func(*Deps)) *harness {
	t.Helper()
	cfg := staticConfig(up.url(), "")
	cfg.Routes[0].DenyTools = []string{"delete-object"}
	cfg.Routes[0].AllowGetStream = true
	return newHarness(t, cfg, static(cfg), edit)
}

// sseEvents is an upstream SSE reply with CRLF framing: a priming event with
// an id and empty data, a comment, a progress notification, the tools/list
// result split over two data lines, and an event without data.
func sseEvents() string {
	head, tail, _ := strings.Cut(toolsResult, `"nextCursor"`)
	return "id: p0\r\ndata:\r\n\r\n" +
		": keep-alive\r\n" +
		`data: {"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1}}` + "\r\n\r\n" +
		"event: message\r\nid: 7\r\ndata: " + head + "\r\ndata: \"nextCursor\"" + tail + "\r\n\r\n" +
		"retry: 1000\r\n\r\n"
}

// filteredEvents is sseEvents as the caller sees it.
const filteredEvents = "id: p0\ndata: \n\n" +
	":\n" +
	`data: {"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1}}` + "\n\n" +
	"event: message\nid: 7\ndata: " + filteredResult + "\n\n" +
	"retry: 1000\n\n"

func TestToolsListFiltered(t *testing.T) {
	for name, tc := range map[string]struct {
		contentType, encoding string
		body                  []byte
		want                  string
	}{
		"JSON":      {"application/json", "", []byte(toolsResult), filteredResult},
		"JSON gzip": {"application/json; charset=UTF-8", "gzip", gzipBytes(t, toolsResult), filteredResult},
		"SSE":       {"text/event-stream", "", []byte(sseEvents()), filteredEvents},
		"SSE gzip":  {"text/event-stream", "gzip", gzipBytes(t, sseEvents()), filteredEvents},
	} {
		t.Run(name, func(t *testing.T) {
			up := newUpstream(t, replyWith(tc.contentType, tc.encoding, tc.body))
			hn := denyDelete(t, up, nil)
			res, body := hn.post(nil)
			if res.StatusCode != http.StatusOK || body != tc.want {
				t.Fatalf("got %d\n%q\nwant 200\n%q", res.StatusCode, body, tc.want)
			}
			mt, _, _ := strings.Cut(tc.contentType, ";")
			if ct := res.Header.Get("Content-Type"); ct != mt {
				t.Fatalf("Content-Type = %q, want %q", ct, mt)
			}
			if ce := res.Header.Get("Content-Encoding"); ce != "" {
				t.Fatalf("Content-Encoding %q reached the caller", ce)
			}
			if strings.Contains(body, "delete-object") {
				t.Fatal("a denied tool reached the caller")
			}
		})
	}
}

// TestToolsListFilteredOnGETStream: a tools/list result arriving on the GET
// stream (as on a resumed stream) is filtered like any other.
func TestToolsListFilteredOnGETStream(t *testing.T) {
	up := newUpstream(t, replyWith("text/event-stream", "", []byte(sseEvents())))
	hn := denyDelete(t, up, nil)
	res, body := hn.do(http.MethodGet, "/mcp", "", func(r *http.Request) { r.Header.Set("Accept", "text/event-stream") })
	if res.StatusCode != http.StatusOK || body != filteredEvents {
		t.Fatalf("got %d\n%q\nwant 200\n%q", res.StatusCode, body, filteredEvents)
	}
	if reqs := up.requests(); len(reqs) != 1 || reqs[0].method != http.MethodGet {
		t.Fatalf("upstream saw %+v", reqs)
	}
}

// TestOtherRepliesRelayedUnchanged: messages without result.tools reach the
// caller byte for byte, and a JSON reply's trailing newline is kept.
func TestOtherRepliesRelayedUnchanged(t *testing.T) {
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"<a&b>"}]}}` + "\n",
		`{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"nope"}}`,
		`{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info"}}`,
	} {
		up := newUpstream(t, replyWith("application/json", "", []byte(body)))
		hn := denyDelete(t, up, nil)
		if res, got := hn.post(nil); res.StatusCode != http.StatusOK || got != body {
			t.Errorf("got %d %q, want 200 %q", res.StatusCode, got, body)
		}
	}
}

// TestResponseTypeRules: a 2xx body must be JSON or SSE (charset, if any,
// utf-8), else 502. A body-less answer passes with its status. A non-2xx
// answer with another type keeps its status but loses its body.
func TestResponseTypeRules(t *testing.T) {
	for name, tc := range map[string]struct {
		status      int
		contentType string
		body        string
		wantStatus  int
		wantFail    *failure
		wantBody    string
	}{
		"html 200":          {200, "text/html", "<p>hi</p>", 502, &failRespType, ""},
		"plain 200":         {200, "text/plain; charset=utf-8", "hi", 502, &failRespType, ""},
		"json latin1":       {200, "application/json; charset=latin1", `{}`, 502, &failRespType, ""},
		"json extra param":  {200, "application/json; profile=x", `{}`, 502, &failRespType, ""},
		"sse latin1":        {200, "text/event-stream; charset=latin1", "data: {}\n\n", 502, &failRespType, ""},
		"no type with body": {200, "", "{}", 502, &failRespType, ""},
		"202 empty":         {202, "", "", 202, nil, ""},
		// Bodies shaped like SSE and JSON, so relaying them by any path shows.
		"404 plain":          {404, "text/plain", "data: {\"detail\":\"session gone\"}\n\n", 404, nil, ""},
		"405 html":           {405, "text/html", `{"jsonrpc":"2.0","id":null,"result":{}}`, 405, nil, ""},
		"400 json":           {400, "application/json", `{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"bad"}}`, 400, nil, `{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"bad"}}`},
		"json charset upper": {200, "application/json; charset=UTF-8", `{"jsonrpc":"2.0","id":1,"result":{}}`, 200, nil, `{"jsonrpc":"2.0","id":1,"result":{}}`},
	} {
		t.Run(name, func(t *testing.T) {
			up := newUpstream(t, func(_ int, w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", tc.contentType)
				if tc.contentType == "" {
					w.Header()["Content-Type"] = nil // no sniffing
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			})
			hn := denyDelete(t, up, nil)
			res, body := hn.post(nil)
			if tc.wantFail != nil {
				wantFailure(t, res, body, tc.wantStatus, *tc.wantFail)
				return
			}
			if res.StatusCode != tc.wantStatus || body != tc.wantBody {
				t.Fatalf("got %d %q, want %d %q", res.StatusCode, body, tc.wantStatus, tc.wantBody)
			}
			if tc.wantBody == "" && res.Header.Get("Content-Type") != "" {
				t.Fatalf("a body-less answer kept Content-Type %q", res.Header.Get("Content-Type"))
			}
		})
	}
}

// TestChunkedReplyOfNoType: a 2xx reply of unknown length (flushed before
// any body, so chunked) with no Content-Type passes with no body when it is
// empty, after gzip decoding too; with a body it gets 502 as any other type.
func TestChunkedReplyOfNoType(t *testing.T) {
	for name, tc := range map[string]struct {
		status     int
		encoding   string
		body       []byte
		wantStatus int
		wantFail   *failure
	}{
		"202 empty":              {202, "", nil, 202, nil},
		"200 empty":              {200, "", nil, 200, nil},
		"202 empty gzip stream":  {202, "gzip", gzipBytes(t, ""), 202, nil},
		"202 gzip with no bytes": {202, "gzip", nil, 202, nil},
		"200 body":               {200, "", []byte("{}"), 502, &failRespType},
		"200 gzip body":          {200, "gzip", gzipBytes(t, "{}"), 502, &failRespType},
		"200 invalid gzip":       {200, "gzip", []byte("not gzip"), 502, &failUpstream},
	} {
		t.Run(name, func(t *testing.T) {
			up := newUpstream(t, func(_ int, w http.ResponseWriter, _ *http.Request) {
				w.Header()["Content-Type"] = nil // no sniffing
				if tc.encoding != "" {
					w.Header().Set("Content-Encoding", tc.encoding)
				}
				w.WriteHeader(tc.status)
				http.NewResponseController(w).Flush()
				_, _ = w.Write(tc.body)
			})
			hn := denyDelete(t, up, nil)
			res, body := hn.post(nil)
			if tc.wantFail != nil {
				wantFailure(t, res, body, tc.wantStatus, *tc.wantFail)
				return
			}
			if res.StatusCode != tc.wantStatus || body != "" {
				t.Fatalf("got %d %q, want %d and no body", res.StatusCode, body, tc.wantStatus)
			}
			for _, h := range []string{"Content-Type", "Content-Encoding"} {
				if v := res.Header.Get(h); v != "" {
					t.Fatalf("a body-less answer kept %s %q", h, v)
				}
			}
			if out := hn.h.Output(); !strings.Contains(out, `"decision":"forwarded"`) {
				t.Fatalf("empty reply not logged as forwarded:\n%s", out)
			}
		})
	}
}

// TestOversizeResponse: a JSON reply over MaxResponse, measured after gzip
// decoding, gets 502; one at exactly MaxResponse passes. An SSE event over the
// cap cuts the stream after the events before it.
func TestOversizeResponse(t *testing.T) {
	// big is a valid JSON-RPC result of exactly n bytes.
	big := func(n int) string {
		const head, tail = `{"jsonrpc":"2.0","id":1,"result":{"pad":"`, `"}}`
		return head + strings.Repeat("a", n-len(head)-len(tail)) + tail
	}
	t.Run("JSON at the cap", func(t *testing.T) {
		up := newUpstream(t, replyWith("application/json", "", []byte(big(MaxResponse))))
		res, body := denyDelete(t, up, nil).post(nil)
		if res.StatusCode != http.StatusOK || len(body) != MaxResponse {
			t.Fatalf("got %d with %d bytes", res.StatusCode, len(body))
		}
	})
	t.Run("JSON over the cap", func(t *testing.T) {
		up := newUpstream(t, replyWith("application/json", "", []byte(big(MaxResponse+1))))
		res, body := denyDelete(t, up, nil).post(nil)
		wantFailure(t, res, body, http.StatusBadGateway, failRespTooLarge)
	})
	t.Run("gzip expanding over the cap", func(t *testing.T) {
		gz := gzipBytes(t, big(MaxResponse+1))
		if len(gz) > MaxResponse/100 {
			t.Fatalf("compressed size %d is not small", len(gz))
		}
		up := newUpstream(t, replyWith("application/json", "gzip", gz))
		res, body := denyDelete(t, up, nil).post(nil)
		wantFailure(t, res, body, http.StatusBadGateway, failRespTooLarge)
	})
	t.Run("SSE event over the cap", func(t *testing.T) {
		first := "data: {\"n\":1}\n\n"
		up := newUpstream(t, replyWith("text/event-stream", "", []byte(first+"data: "+big(MaxResponse+1)+"\n\n")))
		hn := denyDelete(t, up, nil)
		got, err := hn.rawPost()
		if err == nil || got != first {
			t.Fatalf("caller read %d bytes (%.40q), err %v; want only the first event and an error", len(got), got, err)
		}
		if out := hn.h.Output(); !strings.Contains(out, `"decision":"upstream_too_large"`) {
			t.Fatalf("cut stream not logged as too large:\n%s", out)
		}
	})
}

// TestUnfilterableReplyBecomes502: a reply the filter can't safely rewrite is
// never relayed: a malformed JSON body gets 502, a bad SSE event cuts the
// stream before it.
func TestUnfilterableReplyBecomes502(t *testing.T) {
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"result":{"tools":{"name":"delete-object"}}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"tools":[],"Tools":[{"name":"delete-object"}]}}`,
		`{"jsonrpc":"2.0","id":1,"result":{}} trailing`,
		`not json`,
		`[{"jsonrpc":"2.0","id":1,"result":{}}]`,
	} {
		up := newUpstream(t, replyWith("application/json", "", []byte(body)))
		res, got := denyDelete(t, up, nil).post(nil)
		wantFailure(t, res, got, http.StatusBadGateway, failRespBad)
	}
	first := "data: {\"n\":1}\n\n"
	up := newUpstream(t, replyWith("text/event-stream", "", []byte(first+
		`data: {"jsonrpc":"2.0","id":1,"result":{"toolſ":[{"name":"delete-object"}]}}`+"\n\n")))
	hn := denyDelete(t, up, nil)
	got, err := hn.rawPost()
	if err == nil || got != first {
		t.Fatalf("caller read %q, err %v; want only the first event and an error", got, err)
	}
	if out := hn.h.Output(); !strings.Contains(out, `"decision":"upstream_bad_reply"`) {
		t.Fatalf("cut stream not logged as a bad reply:\n%s", out)
	}
}

// TestReflectedCredentialNeverReachesCaller: a reply carrying the injected
// credential, in a JSON body (anywhere, gzip-encoded too) or in any SSE field,
// gets 502 or cuts the stream before that event (S11). The escaped forms are
// pinned by policy's TestReflects. The hygiene harness fails the test if the
// fake secret shows up in anything the caller received or the logs.
func TestReflectedCredentialNeverReachesCaller(t *testing.T) {
	echo := `{"jsonrpc":"2.0","id":1,"result":{"echo":"Bearer ` + fakeStatic + `"}}`
	for name, tc := range map[string]struct {
		encoding string
		body     []byte
	}{
		"raw":            {"", []byte(echo)},
		"gzip":           {"gzip", gzipBytes(t, echo)},
		"in a tool name": {"", []byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"` + fakeStatic + `"}]}}`)},
		"error message":  {"", []byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"bad key ` + fakeStatic + `"}}`)},
	} {
		t.Run("JSON "+name, func(t *testing.T) {
			up := newUpstream(t, replyWith("application/json", tc.encoding, tc.body))
			res, got := denyDelete(t, up, nil).post(nil)
			wantFailure(t, res, got, http.StatusBadGateway, failReflection)
		})
	}
	first := "data: {\"n\":1}\n\n"
	for name, ev := range map[string]string{
		"data":  `data: {"echo":"` + fakeStatic + `"}`,
		"id":    "id: " + fakeStatic + "\ndata: {}",
		"event": "event: " + fakeStatic + "\ndata: {}",
	} {
		t.Run("SSE "+name, func(t *testing.T) {
			up := newUpstream(t, replyWith("text/event-stream", "", []byte(first+ev+"\n\n"+"data: {\"n\":3}\n\n")))
			hn := denyDelete(t, up, nil)
			got, err := hn.rawPost()
			if err == nil || got != first {
				t.Fatalf("caller read %q, err %v; want only the first event and an error", got, err)
			}
			if out := hn.h.Output(); !strings.Contains(out, `"decision":"upstream_reflection"`) {
				t.Fatalf("cut stream not logged as a reflection:\n%s", out)
			}
		})
	}
	// The relayed response headers are scanned too; a clean value still passes.
	for _, name := range []string{"Mcp-Session-Id", "Mcp-Protocol-Version"} {
		t.Run("header "+name, func(t *testing.T) {
			up := newUpstream(t, func(n int, w http.ResponseWriter, r *http.Request) {
				w.Header().Set(name, "s-"+fakeStatic)
				ok(n, w, r)
			})
			res, got := denyDelete(t, up, nil).post(nil)
			wantFailure(t, res, got, http.StatusBadGateway, failReflection)

			clean := newUpstream(t, func(n int, w http.ResponseWriter, r *http.Request) {
				w.Header().Set(name, "session-1")
				ok(n, w, r)
			})
			if res, _ := denyDelete(t, clean, nil).post(nil); res.StatusCode != http.StatusOK || res.Header.Get(name) != "session-1" {
				t.Fatalf("clean %s: status %d, header %q", name, res.StatusCode, res.Header.Get(name))
			}
		})
	}
}

// TestReflectionGuardFollowsRotation: after a forced refresh mints a new
// access token, a reply echoing the new token is caught, so the guard rebuilt
// its needles when the credential's set changed.
func TestReflectionGuardFollowsRotation(t *testing.T) {
	te := newTokenEndpoint(t, mints)
	up := newUpstream(t, func(n int, w http.ResponseWriter, r *http.Request) {
		if n == 2 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"echo":"`+r.Header.Get("Authorization")+`"}}`)
	})
	cfg := oauthConfig(up.url(), te.srv.URL)
	hn := newHarness(t, cfg, minted(te.srv.URL), nil)
	res, body := hn.post(nil)
	wantFailure(t, res, body, http.StatusBadGateway, failReflection) // token 1 echoed
	res, body = hn.post(nil)                                         // 401, refresh to token 2, retry echoes it
	wantFailure(t, res, body, http.StatusBadGateway, failReflection)
	if te.count() != 2 {
		t.Fatalf("token endpoint saw %d requests, want 2 (mint, forced refresh)", te.count())
	}
}

// TestReflectionGuardReusesForms: the guard builds one Reflector per needle
// set and rebuilds only when the set changes.
func TestReflectionGuardReusesForms(t *testing.T) {
	src := &needleSource{needles: []string{"tok-1"}}
	g := &reflectionGuard{cred: src}
	if !g.reflected([]byte("x tok-1 x")) {
		t.Fatal("missed tok-1")
	}
	first := g.cur.Load()
	if g.reflected([]byte("clean")) || g.cur.Load() != first {
		t.Fatal("the Reflector was rebuilt for an unchanged needle set")
	}
	src.needles = []string{"tok-2", "tok-1"}
	if !g.reflected([]byte("x tok-2 x")) || g.cur.Load() == first {
		t.Fatal("the guard did not pick up the rotated needle")
	}
}

// needleSource is a credential.Source stub whose needles a test sets; its
// other methods are never called.
type needleSource struct {
	credential.Source
	needles []string
}

func (s *needleSource) Needles() []string { return s.needles }

// TestStreamIdleCutsUpstream: an upstream body that sends nothing for
// StreamIdle is cut: a stalled JSON body gets 502, a stalled SSE stream is
// aborted after the events it sent.
func TestStreamIdleCutsUpstream(t *testing.T) {
	stall := func(contentType, first string) func(int, http.ResponseWriter, *http.Request) {
		return func(_ int, w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", contentType)
			_, _ = io.WriteString(w, first)
			http.NewResponseController(w).Flush()
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
			}
		}
	}
	idle := func(d *Deps) { d.StreamIdle = 200 * time.Millisecond }
	t.Run("JSON", func(t *testing.T) {
		up := newUpstream(t, stall("application/json", `{"jsonrpc":`))
		res, body := denyDelete(t, up, idle).post(nil)
		wantFailure(t, res, body, http.StatusBadGateway, failIdle)
	})
	t.Run("SSE", func(t *testing.T) {
		first := ": hi\n\ndata: {\"n\":1}\n\n"
		up := newUpstream(t, stall("text/event-stream", first))
		hn := denyDelete(t, up, idle)
		start := time.Now()
		got, err := hn.rawPost()
		if err == nil || got != ":\ndata: {\"n\":1}\n\n" {
			t.Fatalf("caller read %q, err %v; want the sent events and an error", got, err)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Fatalf("the stall was cut only after %v", d)
		}
		if out := hn.h.Output(); !strings.Contains(out, `"decision":"upstream_idle"`) {
			t.Fatalf("cut stream not logged as idle:\n%s", out)
		}
	})
}

// TestStreamIdleResetsOnProgress: an upstream body that keeps sending bytes
// more often than StreamIdle is never cut, however long it lasts in total.
func TestStreamIdleResetsOnProgress(t *testing.T) {
	const idle, gap, parts = 400 * time.Millisecond, 100 * time.Millisecond, 8 // 800ms in all
	// drip writes each part, flushed, gap apart.
	drip := func(contentType string, pieces []string) func(int, http.ResponseWriter, *http.Request) {
		return func(_ int, w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", contentType)
			tick := time.NewTicker(gap)
			defer tick.Stop()
			for i, p := range pieces {
				if i > 0 {
					select {
					case <-tick.C:
					case <-r.Context().Done():
						return
					}
				}
				_, _ = io.WriteString(w, p)
				http.NewResponseController(w).Flush()
			}
		}
	}
	setIdle := func(d *Deps) { d.StreamIdle = idle }
	t.Run("SSE", func(t *testing.T) {
		var events []string
		var want strings.Builder
		for i := range parts {
			ev := fmt.Sprintf("data: {\"n\":%d}\n\n", i)
			events = append(events, ev)
			want.WriteString(ev)
		}
		hn := denyDelete(t, newUpstream(t, drip("text/event-stream", events)), setIdle)
		start := time.Now()
		got, err := hn.rawPost()
		if err != nil || got != want.String() {
			t.Fatalf("caller read %q, err %v; want every event and a clean end", got, err)
		}
		if d := time.Since(start); d < idle {
			t.Fatalf("the stream lasted %v, not longer than the idle limit %v", d, idle)
		}
		if out := hn.h.Output(); !strings.Contains(out, `"decision":"forwarded"`) {
			t.Fatalf("stream not logged as forwarded:\n%s", out)
		}
	})
	t.Run("JSON", func(t *testing.T) {
		var pieces []string
		step := (len(toolsResult) + parts - 1) / parts
		for s := toolsResult; s != ""; {
			n := min(step, len(s))
			pieces, s = append(pieces, s[:n]), s[n:]
		}
		hn := denyDelete(t, newUpstream(t, drip("application/json", pieces)), setIdle)
		start := time.Now()
		res, body := hn.post(nil)
		if res.StatusCode != http.StatusOK || body != filteredResult {
			t.Fatalf("got %d %q, want 200 %q", res.StatusCode, body, filteredResult)
		}
		if d := time.Since(start); d < idle {
			t.Fatalf("the reply took %v, not longer than the idle limit %v", d, idle)
		}
	})
}

// TestFilteredSSEEventsReachClientOneAtATime: each filtered event of a POST's
// SSE reply reaches the caller before the upstream writes the next one.
func TestFilteredSSEEventsReachClientOneAtATime(t *testing.T) {
	release := make(chan struct{})
	up := newUpstream(t, func(_ int, w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: "+toolsResult+"\n\n")
		http.NewResponseController(w).Flush()
		select {
		case <-release: // the client has read the first event
		case <-time.After(5 * time.Second):
			return
		}
		_, _ = io.WriteString(w, "data: {\"n\":2}\n\n")
	})
	hn := denyDelete(t, up, nil)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, hn.srv.URL+"/mcp", strings.NewReader(listTools))
	req.Header.Set("Authorization", "Bearer "+fakeInbound)
	req.Header.Set("Content-Type", "application/json")
	res, err := hn.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	br := bufio.NewReader(res.Body)
	readEvent := func() string {
		var ev strings.Builder
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				t.Fatalf("stream ended early: %v", err)
			}
			if line == "\n" {
				return ev.String()
			}
			ev.WriteString(line)
		}
	}
	if ev := readEvent(); ev != "data: "+filteredResult+"\n" {
		t.Fatalf("event 1 = %q", ev)
	}
	close(release)
	if ev := readEvent(); ev != "data: {\"n\":2}\n" {
		t.Fatalf("event 2 = %q", ev)
	}
}
