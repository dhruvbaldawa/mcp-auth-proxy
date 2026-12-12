// ABOUTME: Behaviour tests for the proxy against a recording fake
// ABOUTME: upstream: auth, injection, allowlists, 401 retry, errors, streaming, limits.

package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/credential"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/obs"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/testutil"
)

func TestInjectsStaticCredential(t *testing.T) {
	for _, tc := range []struct {
		name, header, want string
	}{
		{"default Authorization", "", "Bearer " + fakeStatic},
		{"custom header", "X-Api-Key", fakeStatic},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := newUpstream(t, ok)
			cfg := staticConfig(up.url(), tc.header)
			hn := newHarness(t, cfg, static(cfg), nil)
			res, body := hn.post(func(r *http.Request) {
				r.Header.Set("X-Api-Key", "caller-supplied-key-value")
			})
			if res.StatusCode != http.StatusOK {
				t.Fatalf("status = %d body %q", res.StatusCode, body)
			}
			reqs := up.requests()
			if len(reqs) != 1 {
				t.Fatalf("upstream requests = %d", len(reqs))
			}
			name := cmpOr(tc.header, "Authorization")
			if got := reqs[0].header.Values(name); len(got) != 1 || got[0] != tc.want {
				t.Fatalf("upstream %s has %d values, want exactly the configured credential", name, len(got))
			}
			if tc.header != "" && reqs[0].header.Get("Authorization") != "" {
				t.Fatal("inbound Authorization reached the upstream")
			}
		})
	}
}

// cmpOr returns a unless it is empty, else b.
func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func TestInjectsOAuth2Credential(t *testing.T) {
	up := newUpstream(t, ok)
	ep := newTokenEndpoint(t, mints)
	hn := newHarness(t, oauthConfig(up.url(), ep.srv.URL), minted(ep.srv.URL), nil)
	for range 3 {
		if res, body := hn.post(nil); res.StatusCode != http.StatusOK {
			t.Fatalf("status = %d body %q", res.StatusCode, body)
		}
	}
	for i, r := range up.requests() {
		if r.header.Get("Authorization") != "Bearer "+accessToken(1) {
			t.Fatalf("request %d: upstream did not get the minted access token", i)
		}
	}
	if ep.count() != 1 {
		t.Fatalf("token requests = %d, want 1 (mint, then reuse)", ep.count())
	}
}

func TestInboundBearer(t *testing.T) {
	up := newUpstream(t, ok)
	cfg := staticConfig(up.url(), "")
	hn := newHarness(t, cfg, static(cfg), nil)
	for _, tc := range []struct {
		name string
		auth []string
	}{
		{"missing", nil},
		{"wrong", []string{"Bearer wrong-inbound-token-0001"}},
		{"prefix of the right token", []string{"Bearer " + fakeInbound[:len(fakeInbound)-1]}},
		{"right token, wrong scheme", []string{"Basic " + fakeInbound}},
		{"bare token", []string{fakeInbound}},
		{"empty bearer", []string{"Bearer "}},
		{"duplicate, both right", []string{"Bearer " + fakeInbound, "Bearer " + fakeInbound}},
		{"duplicate, one wrong", []string{"Bearer " + fakeInbound, "Bearer wrong-inbound-token-0001"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, body := hn.post(func(r *http.Request) { r.Header["Authorization"] = tc.auth })
			wantFailure(t, res, body, http.StatusUnauthorized, failUnauthorized)
			if res.Header.Get("WWW-Authenticate") != "" {
				t.Fatal("401 carries WWW-Authenticate")
			}
		})
	}
	if n := len(up.requests()); n != 0 {
		t.Fatalf("upstream saw %d requests from unauthenticated callers", n)
	}
	t.Run("right token, any scheme case", func(t *testing.T) {
		res, _ := hn.post(func(r *http.Request) { r.Header.Set("Authorization", "bearer "+fakeInbound) })
		if res.StatusCode != http.StatusOK {
			t.Fatalf("status = %d", res.StatusCode)
		}
	})
	t.Run("unknown path needs the bearer first", func(t *testing.T) {
		res, body := hn.do(http.MethodPost, "/nope", "{}", func(r *http.Request) { r.Header.Del("Authorization") })
		wantFailure(t, res, body, http.StatusUnauthorized, failUnauthorized)
		res, body = hn.do(http.MethodPost, "/nope", "{}", nil)
		wantFailure(t, res, body, http.StatusNotFound, failNotFound)
	})
}

func TestOutboundRequestIsBuiltFromAllowlist(t *testing.T) {
	up := newUpstream(t, ok)
	cfg := staticConfig(up.url(), "X-Api-Key")
	hn := newHarness(t, cfg, static(cfg), nil)
	upHost := strings.TrimPrefix(up.srv.URL, "http://")
	const body = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"x"}}`

	res, rbody := hn.do(http.MethodPost, "/mcp/?target=evil&x=1", body, func(r *http.Request) {
		r.Host = "evil.example"
		r.Header.Set("Content-Type", "application/json; charset=UTF-8")
		r.Header.Set("Accept", "application/json, text/event-stream")
		r.Header.Set("Mcp-Session-Id", "session-abc")
		r.Header.Set("MCP-Protocol-Version", "2025-06-18")
		r.Header.Set("Mcp-Name", "x")
		r.Header.Set("Last-Event-ID", "41")
		// Named in Connection, so hop-by-hop: never forwarded.
		r.Header.Set("Mcp-Method", "tools/call")
		r.Header.Set("Connection", "Mcp-Method")
		r.Header.Set("X-Api-Key", "caller-supplied-key-value")
		r.Header["X_Api_Key"] = []string{"caller-supplied-key-value"}
		r.Header.Set("X-Forwarded-For", "10.6.6.6")
		r.Header.Set("X-Forwarded-Host", "evil.example")
		r.Header.Set("Forwarded", "for=10.6.6.6")
		r.Header.Set("Cookie", "session=caller-cookie")
		r.Header.Set("X-HTTP-Method-Override", "DELETE")
		r.Header.Set("Accept-Encoding", "gzip, br")
		r.Header.Set("Proxy-Authorization", "Basic caller-proxy-auth")
		r.Header.Set("Traceparent", "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d body %q", res.StatusCode, rbody)
	}
	reqs := up.requests()
	if len(reqs) != 1 {
		t.Fatalf("upstream requests = %d", len(reqs))
	}
	got := reqs[0]
	if got.method != http.MethodPost || got.host != upHost || got.path != "/mcp/v1" || got.rawQuery != "" {
		t.Fatalf("upstream saw %s host=%q path=%q query=%q; want POST to exactly the upstream URL",
			got.method, got.host, got.path, got.rawQuery)
	}
	if got.body != body {
		t.Fatalf("upstream body = %q", got.body)
	}
	want := http.Header{
		"Accept":               {"application/json, text/event-stream"},
		"Content-Type":         {"application/json"},
		"Mcp-Session-Id":       {"session-abc"},
		"Mcp-Protocol-Version": {"2025-06-18"},
		"Mcp-Name":             {"x"},
		"Last-Event-Id":        {"41"},
		"X-Api-Key":            {fakeStatic},
		"Content-Length":       {strconv.Itoa(len(body))},
		"User-Agent":           {DefaultUserAgent},
	}
	if !headersEqual(got.header, want) {
		t.Fatalf("upstream headers = %v, want exactly %v", keys(got.header), keys(want))
	}

	t.Run("Mcp-Method is forwarded when not hop-by-hop", func(t *testing.T) {
		hn.post(func(r *http.Request) { r.Header.Set("Mcp-Method", "tools/list") })
		reqs := up.requests()
		if reqs[len(reqs)-1].header.Get("Mcp-Method") != "tools/list" {
			t.Fatal("Mcp-Method was not forwarded")
		}
	})
}

// headersEqual compares header sets exactly.
func headersEqual(a, b http.Header) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range b {
		if !slices.Equal(a[k], v) {
			return false
		}
	}
	return true
}

// keys returns the sorted header names (values are not printed: one is a fake credential).
func keys(h http.Header) []string {
	var ks []string
	for k := range h {
		ks = append(ks, k)
	}
	slices.Sort(ks)
	return ks
}

func TestRepeatedForwardedHeaderRejected(t *testing.T) {
	up := newUpstream(t, ok)
	cfg := staticConfig(up.url(), "")
	hn := newHarness(t, cfg, static(cfg), nil)
	for _, name := range forwardedRequestHeaders {
		t.Run(name, func(t *testing.T) {
			res, body := hn.post(func(r *http.Request) {
				r.Header.Set(name, "application/json")
				r.Header.Add(name, "application/json")
			})
			wantFailure(t, res, body, http.StatusBadRequest, failHeader)
		})
	}
	if n := len(up.requests()); n != 0 {
		t.Fatalf("upstream saw %d requests", n)
	}
}

func TestPostContentTypeGate(t *testing.T) {
	up := newUpstream(t, ok)
	cfg := staticConfig(up.url(), "")
	hn := newHarness(t, cfg, static(cfg), nil)
	for _, ct := range []string{"", "text/plain", "application/json; charset=latin1", "application/json; foo=bar", "application/jsonx"} {
		res, body := hn.post(func(r *http.Request) { r.Header.Set("Content-Type", ct) })
		wantFailure(t, res, body, http.StatusUnsupportedMediaType, failContentType)
	}
	if n := len(up.requests()); n != 0 {
		t.Fatalf("upstream saw %d requests", n)
	}
}

func TestHTTPMethodGate(t *testing.T) {
	up := newUpstream(t, ok)
	cfg := staticConfig(up.url(), "")
	hn := newHarness(t, cfg, static(cfg), nil)
	for _, m := range []string{http.MethodPut, http.MethodPatch, http.MethodOptions, http.MethodHead, http.MethodGet, "PROPFIND"} {
		t.Run(m, func(t *testing.T) {
			res, body := hn.do(m, "/mcp", "", nil)
			if res.StatusCode != http.StatusMethodNotAllowed {
				t.Fatalf("status = %d", res.StatusCode)
			}
			if m != http.MethodHead {
				wantFailure(t, res, body, http.StatusMethodNotAllowed, failMethod)
			}
			if res.Header.Get("Allow") != "POST, DELETE" {
				t.Fatalf("Allow = %q", res.Header.Get("Allow"))
			}
		})
	}
	if n := len(up.requests()); n != 0 {
		t.Fatalf("upstream saw %d requests", n)
	}
}

func TestGetAndDeleteForwardedWithEmptyBody(t *testing.T) {
	up := newUpstream(t, ok)
	cfg := staticConfig(up.url(), "")
	cfg.Routes[0].AllowGetStream = true
	hn := newHarness(t, cfg, static(cfg), nil)
	for _, m := range []string{http.MethodGet, http.MethodDelete} {
		res, body := hn.do(m, "/mcp", `{"smuggled":"body"}`, func(r *http.Request) {
			r.Header.Set("Mcp-Session-Id", "session-abc")
			r.Header.Set("Content-Type", "application/json")
		})
		if res.StatusCode != http.StatusOK {
			t.Fatalf("%s status = %d body %q", m, res.StatusCode, body)
		}
	}
	reqs := up.requests()
	if len(reqs) != 2 {
		t.Fatalf("upstream requests = %d", len(reqs))
	}
	for i, m := range []string{http.MethodGet, http.MethodDelete} {
		r := reqs[i]
		if r.method != m || r.body != "" || r.header.Get("Content-Length") != "" || r.header.Get("Content-Type") != "" {
			t.Fatalf("%s reached upstream as %s with body %q, Content-Length %q, Content-Type %q",
				m, r.method, r.body, r.header.Get("Content-Length"), r.header.Get("Content-Type"))
		}
		if r.header.Get("Mcp-Session-Id") != "session-abc" {
			t.Fatalf("%s lost Mcp-Session-Id", m)
		}
	}
	res, _ := hn.do(http.MethodPut, "/mcp", "", nil)
	if res.Header.Get("Allow") != "GET, POST, DELETE" {
		t.Fatalf("Allow with get stream = %q", res.Header.Get("Allow"))
	}
}

func TestBodyCap(t *testing.T) {
	up := newUpstream(t, ok)
	cfg := staticConfig(up.url(), "")
	hn := newHarness(t, cfg, static(cfg), nil)
	res, body := hn.do(http.MethodPost, "/mcp", strings.Repeat("a", MaxBody+1), nil)
	wantFailure(t, res, body, http.StatusRequestEntityTooLarge, failTooLarge)
	if n := len(up.requests()); n != 0 {
		t.Fatalf("an oversized body reached the upstream (%d requests)", n)
	}
	// A valid message of exactly MaxBody bytes, already canonical, so the
	// re-marshaled bytes the upstream gets are the same.
	head, tail := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"pad":"`, `"}}`
	exact := head + strings.Repeat("b", MaxBody-len(head)-len(tail)) + tail
	if res, _ := hn.do(http.MethodPost, "/mcp", exact, nil); res.StatusCode != http.StatusOK {
		t.Fatalf("a body of exactly MaxBody got %d", res.StatusCode)
	}
	if reqs := up.requests(); len(reqs) != 1 || reqs[0].body != exact {
		t.Fatal("the MaxBody request was not forwarded intact")
	}
}

func TestExactRouteMatch(t *testing.T) {
	up := newUpstream(t, ok)
	cfg := staticConfig(up.url(), "")
	hn := newHarness(t, cfg, static(cfg), nil)
	for _, p := range []string{"/mcp", "/mcp/"} {
		if res, _ := hn.do(http.MethodPost, p, listTools, nil); res.StatusCode != http.StatusOK {
			t.Fatalf("%s got %d", p, res.StatusCode)
		}
	}
	for _, p := range []string{"/mcp/x", "/mcpx", "/", "/mcp//", "/MCP"} {
		res, body := hn.do(http.MethodPost, p, listTools, nil)
		wantFailure(t, res, body, http.StatusNotFound, failNotFound)
	}
	if n := len(up.requests()); n != 2 {
		t.Fatalf("upstream requests = %d, want 2", n)
	}
}

func TestUpstream401ForcesOneRefreshAndOneRetry(t *testing.T) {
	t.Run("still 401 after the retry gives 502", func(t *testing.T) {
		up := newUpstream(t, func(_ int, w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="https://evil.example/.well-known/oauth-protected-resource"`)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"isError":true}}`)
		})
		ep := newTokenEndpoint(t, mints)
		hn := newHarness(t, oauthConfig(up.url(), ep.srv.URL), minted(ep.srv.URL), nil)
		res, body := hn.post(nil)
		wantFailure(t, res, body, http.StatusBadGateway, failUnauthorizedUp)
		if res.Header.Get("WWW-Authenticate") != "" {
			t.Fatal("the upstream's OAuth challenge reached the caller")
		}
		if ep.count() != 2 {
			t.Fatalf("token requests = %d, want mint + exactly one forced refresh", ep.count())
		}
		reqs := up.requests()
		if len(reqs) != 2 {
			t.Fatalf("upstream requests = %d, want the original and exactly one retry", len(reqs))
		}
		if reqs[0].header.Get("Authorization") != "Bearer "+accessToken(1) || reqs[1].header.Get("Authorization") != "Bearer "+accessToken(2) {
			t.Fatal("the retry did not carry the refreshed access token")
		}
		if reqs[1].body != reqs[0].body || reqs[1].body == "" {
			t.Fatal("the retry did not resend the buffered body")
		}
		t.Run("a second request within the force interval does not refresh again", func(t *testing.T) {
			res, body := hn.post(nil)
			wantFailure(t, res, body, http.StatusBadGateway, failUnauthorizedUp)
			if ep.count() != 2 || len(up.requests()) != 3 {
				t.Fatalf("token requests = %d, upstream = %d; want 2 and 3", ep.count(), len(up.requests()))
			}
		})
	})

	t.Run("200 after the retry is relayed", func(t *testing.T) {
		up := newUpstream(t, func(n int, w http.ResponseWriter, r *http.Request) {
			if n == 1 {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			ok(n, w, r)
		})
		ep := newTokenEndpoint(t, mints)
		hn := newHarness(t, oauthConfig(up.url(), ep.srv.URL), minted(ep.srv.URL), nil)
		if res, body := hn.post(nil); res.StatusCode != http.StatusOK || !strings.Contains(body, `"result"`) {
			t.Fatalf("status = %d body %q", res.StatusCode, body)
		}
		if reqs := up.requests(); len(reqs) != 2 || reqs[1].header.Get("Authorization") != "Bearer "+accessToken(2) {
			t.Fatal("the retry did not use the refreshed token")
		}
	})

	t.Run("static credential: no refresh, no retry, 502", func(t *testing.T) {
		up := newUpstream(t, func(_ int, w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			w.WriteHeader(http.StatusUnauthorized)
		})
		cfg := staticConfig(up.url(), "")
		hn := newHarness(t, cfg, static(cfg), nil)
		res, body := hn.post(nil)
		wantFailure(t, res, body, http.StatusBadGateway, failUnauthorizedUp)
		if res.Header.Get("WWW-Authenticate") != "" || len(up.requests()) != 1 {
			t.Fatalf("WWW-Authenticate=%q upstream=%d", res.Header.Get("WWW-Authenticate"), len(up.requests()))
		}
	})

	t.Run("refresh fails: 502 credential error", func(t *testing.T) {
		up := newUpstream(t, func(_ int, w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
		ep := newTokenEndpoint(t, func(n int) (int, string) {
			if n == 1 {
				return mints(1)
			}
			return http.StatusBadRequest, `{"error":"invalid_grant","error_description":"` + fakeRefresh + ` revoked"}`
		})
		hn := newHarness(t, oauthConfig(up.url(), ep.srv.URL), minted(ep.srv.URL), nil)
		res, body := hn.post(nil)
		wantFailure(t, res, body, http.StatusBadGateway, failCredential)
		if len(up.requests()) != 1 {
			t.Fatalf("upstream requests = %d, want 1 (no retry after a failed refresh)", len(up.requests()))
		}
		res, body = hn.do(http.MethodGet, "/readyz", "", nil)
		if res.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, `"ready":false`) {
			t.Fatalf("/readyz after invalid_grant = %d %q", res.StatusCode, body)
		}
	})
}

// fakeSource is a Source whose ForceRefresh answer is fixed, for the gate
// outcomes a real source only reaches under races or timing.
type fakeSource struct {
	mu       sync.Mutex
	gen      credential.Generation
	forceErr error
	forces   int
}

func (f *fakeSource) Mint(context.Context) error { return nil }
func (f *fakeSource) Apply(_ context.Context, r *http.Request) (credential.Generation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r.Header.Set("Authorization", "Bearer "+accessToken(int(f.gen)))
	return f.gen, nil
}
func (f *fakeSource) ForceRefresh(context.Context, credential.Generation) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.forces++
	if errors.Is(f.forceErr, credential.ErrStaleGeneration) {
		f.gen++ // another request already replaced the token
	}
	return f.forceErr
}
func (f *fakeSource) Ready() bool       { return true }
func (f *fakeSource) Needles() []string { return nil }

func TestForceRefreshGateOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name      string
		err       error
		wantCalls int
		want      failure
	}{
		{"stale generation retries with the current token", credential.ErrStaleGeneration, 2, failUnauthorizedUp},
		{"rate limited does not retry", credential.ErrForceRateLimited, 1, failUnauthorizedUp},
		{"transport failure does not retry", credential.ErrTransport, 1, failCredential},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := newUpstream(t, func(_ int, w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
			src := &fakeSource{gen: 1, forceErr: tc.err}
			hn := newHarness(t, staticConfig(up.url(), ""), func(*testutil.Hygiene) credential.Source { return src }, nil)
			res, body := hn.post(nil)
			wantFailure(t, res, body, http.StatusBadGateway, tc.want)
			reqs := up.requests()
			if len(reqs) != tc.wantCalls || src.forces != 1 {
				t.Fatalf("upstream requests = %d, forces = %d; want %d and 1", len(reqs), src.forces, tc.wantCalls)
			}
			if tc.wantCalls == 2 && reqs[1].header.Get("Authorization") != "Bearer "+accessToken(2) {
				t.Fatal("the retry after a stale generation did not use the current token")
			}
		})
	}
}

func TestUpstreamRedirectBecomes502(t *testing.T) {
	var targetHits int
	var mu sync.Mutex
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		mu.Lock()
		targetHits++
		mu.Unlock()
	}))
	t.Cleanup(target.Close)
	for _, code := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect, http.StatusNotModified} {
		up := newUpstream(t, func(_ int, w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", target.URL+"/steal")
			w.WriteHeader(code)
		})
		cfg := staticConfig(up.url(), "")
		hn := newHarness(t, cfg, static(cfg), nil)
		res, body := hn.post(nil)
		wantFailure(t, res, body, http.StatusBadGateway, failRedirect)
		if res.Header.Get("Location") != "" {
			t.Fatalf("%d: Location reached the caller", code)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if targetHits != 0 {
		t.Fatalf("redirect target got %d requests", targetHits)
	}
}

func TestInvalidGrantAtStartup(t *testing.T) {
	up := newUpstream(t, ok)
	ep := newTokenEndpoint(t, func(int) (int, string) {
		return http.StatusBadRequest, `{"error":"invalid_grant"}`
	})
	hn := newHarness(t, oauthConfig(up.url(), ep.srv.URL), minted(ep.srv.URL), nil)
	res, body := hn.post(nil)
	wantFailure(t, res, body, http.StatusBadGateway, failCredential)
	if len(up.requests()) != 0 {
		t.Fatal("a request without a credential reached the upstream")
	}
	res, body = hn.do(http.MethodGet, "/readyz", "", func(r *http.Request) { r.Header.Del("Authorization") })
	if res.StatusCode != http.StatusServiceUnavailable || body != `{"ready":false,"providers":{"test":{"ready":false,"rotated":false}}}`+"\n" {
		t.Fatalf("/readyz = %d %q", res.StatusCode, body)
	}
	if ep.count() != 1 {
		t.Fatalf("token requests = %d, want 1 (invalid_grant is terminal)", ep.count())
	}
	// Liveness does not depend on the credential.
	if res, body := hn.do(http.MethodGet, "/healthz", "", func(r *http.Request) { r.Header.Del("Authorization") }); res.StatusCode != http.StatusOK || body != "ok\n" {
		t.Fatalf("/healthz with a dead credential = %d %q", res.StatusCode, body)
	}
}

func TestHealthAndReadiness(t *testing.T) {
	up := newUpstream(t, ok)
	cfg := staticConfig(up.url(), "")
	// persisted is reported only after a rotation: a provider that never
	// rotated has no rotated token whose persistence could be in question.
	for _, tc := range []struct {
		name               string
		rotated, persisted bool
		wantEntry          string
	}{
		{"no rotation", false, false, `{"ready":true,"rotated":false}`},
		{"no rotation ignores persisted", false, true, `{"ready":true,"rotated":false}`},
		{"rotated, persisted", true, true, `{"ready":true,"rotated":true,"persisted":true}`},
		{"rotated, not persisted", true, false, `{"ready":true,"rotated":true,"persisted":false}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hn := serveProviders(t, nil, func(*testutil.Hygiene) []Provider {
				return []Provider{{Config: cfg, InboundToken: fakeInbound,
					Credential: credential.NewStatic(*cfg.Credential.Static, fakeStatic),
					Rotation:   func() (bool, bool) { return tc.rotated, tc.persisted }}}
			})
			noAuth := func(r *http.Request) { r.Header.Del("Authorization") }
			res, body := hn.do(http.MethodGet, "/healthz", "", noAuth)
			if res.StatusCode != http.StatusOK || body != "ok\n" {
				t.Fatalf("/healthz = %d %q", res.StatusCode, body)
			}
			if !strings.Contains(hn.h.Output(), `"decision":"health"`) {
				t.Fatal("health request not logged with decision health")
			}
			res, body = hn.do(http.MethodGet, "/readyz", "", noAuth)
			want := `{"ready":true,"providers":{"test":` + tc.wantEntry + `}}` + "\n"
			if res.StatusCode != http.StatusOK || body != want {
				t.Fatalf("/readyz = %d %q, want 200 %q", res.StatusCode, body, want)
			}
		})
	}
}

func TestResponseHeadersAllowlisted(t *testing.T) {
	up := newUpstream(t, func(_ int, w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Type", "application/json")
		h.Set("Mcp-Session-Id", "echo-"+r.Header.Get("Mcp-Session-Id"))
		h.Set("MCP-Protocol-Version", r.Header.Get("MCP-Protocol-Version"))
		h.Set("WWW-Authenticate", "Bearer")
		h.Set("Set-Cookie", "upstream=cookie")
		h.Set("Location", "https://evil.example/")
		h.Set("Link", "<https://evil.example/>; rel=preload")
		h.Set("X-Upstream-Internal", "1")
		h.Set("Trailer", "X-Upstream-Trailer")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
		h.Set("X-Upstream-Trailer", "t")
		h.Set(http.TrailerPrefix+"X-Undeclared-Trailer", "u")
	})
	cfg := staticConfig(up.url(), "")
	hn := newHarness(t, cfg, static(cfg), nil)
	res, _ := hn.post(func(r *http.Request) {
		r.Header.Set("Mcp-Session-Id", "s-1")
		r.Header.Set("MCP-Protocol-Version", "2026-07-28")
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", res.StatusCode)
	}
	if res.Header.Get("Mcp-Session-Id") != "echo-s-1" || res.Header.Get("MCP-Protocol-Version") != "2026-07-28" {
		t.Fatal("session or protocol header did not pass both ways")
	}
	for k := range res.Header {
		switch k {
		case "Content-Type", "Mcp-Session-Id", "Mcp-Protocol-Version", "Date", "Content-Length":
		default:
			t.Errorf("response header %s reached the caller", k)
		}
	}
	if len(res.Trailer) != 0 {
		t.Errorf("trailers reached the caller: %v", keys(res.Trailer))
	}
}

func TestRepeatedResponseHeaderBecomes502(t *testing.T) {
	up := newUpstream(t, func(_ int, w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("Mcp-Session-Id", "a")
		w.Header().Add("Mcp-Session-Id", "b")
	})
	cfg := staticConfig(up.url(), "")
	hn := newHarness(t, cfg, static(cfg), nil)
	res, body := hn.post(nil)
	wantFailure(t, res, body, http.StatusBadGateway, failRespHeader)
}

// TestEncodedResponseBecomes502: an encoding the proxy can't decode, or more
// than one, gets 502, and so does a body that claims gzip but isn't. The
// caller's Accept-Encoding never reaches the upstream.
func TestEncodedResponseBecomes502(t *testing.T) {
	for name, tc := range map[string]struct {
		encodings []string
		body      string
		want      failure
	}{
		"br":             {[]string{"br"}, "not really br", failEncoding},
		"deflate":        {[]string{"deflate"}, "x", failEncoding},
		"gzip twice":     {[]string{"gzip", "gzip"}, "x", failEncoding},
		"gzip, br":       {[]string{"gzip, br"}, "x", failEncoding},
		"gzip not gzip":  {[]string{"gzip"}, "\x1f\x8b not really gzip", failUpstream},
		"gzip truncated": {[]string{"gzip"}, string(gzipBytes(t, `{"jsonrpc":"2.0","id":1,"result":{}}`)[:20]), failUpstream},
	} {
		t.Run(name, func(t *testing.T) {
			up := newUpstream(t, func(_ int, w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Accept-Encoding") != "" {
					t.Error("Accept-Encoding reached the upstream")
				}
				w.Header().Set("Content-Type", "application/json")
				for _, e := range tc.encodings {
					w.Header().Add("Content-Encoding", e)
				}
				_, _ = io.WriteString(w, tc.body)
			})
			cfg := staticConfig(up.url(), "")
			hn := newHarness(t, cfg, static(cfg), nil)
			res, body := hn.post(func(r *http.Request) { r.Header.Set("Accept-Encoding", "gzip") })
			wantFailure(t, res, body, http.StatusBadGateway, tc.want)
		})
	}
}

func TestEarlyHintsNotRelayed(t *testing.T) {
	up := newUpstream(t, func(n int, w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", "<https://evil.example/x>; rel=preload")
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Del("Link")
		ok(n, w, r)
	})
	cfg := staticConfig(up.url(), "")
	hn := newHarness(t, cfg, static(cfg), nil)
	var got1xx []int
	trace := &httptrace.ClientTrace{Got1xxResponse: func(code int, _ textproto.MIMEHeader) error {
		got1xx = append(got1xx, code)
		return nil
	}}
	res, _ := hn.post(func(r *http.Request) { *r = *r.WithContext(httptrace.WithClientTrace(r.Context(), trace)) })
	if res.StatusCode != http.StatusOK || len(got1xx) != 0 {
		t.Fatalf("status = %d, 1xx relayed = %v", res.StatusCode, got1xx)
	}
}

func TestSSEEventsReachClientOneAtATime(t *testing.T) {
	release := make(chan struct{})
	up := newUpstream(t, func(_ int, w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "id: 1\ndata: {\"n\":1}\n\n")
		http.NewResponseController(w).Flush()
		select {
		case <-release: // the client has read event 1
		case <-time.After(5 * time.Second):
			return
		}
		_, _ = io.WriteString(w, "id: 2\ndata: {\"n\":2}\n\n")
	})
	cfg := staticConfig(up.url(), "")
	cfg.Routes[0].AllowGetStream = true
	hn := newHarness(t, cfg, static(cfg), nil)

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, hn.srv.URL+"/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+fakeInbound)
	req.Header.Set("Accept", "text/event-stream")
	res, err := hn.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("Content-Type = %q", res.Header.Get("Content-Type"))
	}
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
	start := time.Now()
	if ev := readEvent(); ev != "id: 1\ndata: {\"n\":1}\n" {
		t.Fatalf("event 1 = %q", ev)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("event 1 arrived only after the upstream gave up: the stream was buffered")
	}
	close(release)
	if ev := readEvent(); ev != "id: 2\ndata: {\"n\":2}\n" {
		t.Fatalf("event 2 = %q", ev)
	}
}

func TestSlowHeaderClientCutOff(t *testing.T) {
	cfg := staticConfig("https://mcp.example/mcp", "")
	h := testutil.NewHygiene(t)
	handler, err := New([]Provider{{Config: cfg, InboundToken: fakeInbound, Credential: credential.NewStatic(*cfg.Credential.Static, fakeStatic)}}, Deps{Logger: h.Logger()})
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer("127.0.0.1:0", handler, h.Logger())
	if srv.ReadHeaderTimeout != 10*time.Second || srv.IdleTimeout != 120*time.Second || srv.MaxHeaderBytes != 64<<10 || srv.ErrorLog == nil {
		t.Fatal("NewServer does not apply the S7 limits")
	}
	srv.ReadHeaderTimeout = 200 * time.Millisecond // keep the test fast
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	var d net.Dialer
	conn, err := d.DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := io.WriteString(conn, "POST /mcp HTTP/1.1\r\nHost: x\r\n"); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	_, err = io.ReadAll(conn)
	if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
		t.Fatal("the server kept a connection with unfinished headers open")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("cut off only after %v", time.Since(start))
	}
}

// panicTransport panics with a value that looks like a secret.
type panicTransport struct{}

func (panicTransport) RoundTrip(*http.Request) (*http.Response, error) {
	panic("boom: " + fakePanicValue)
}

func TestHandlerPanicGivesFixed500(t *testing.T) {
	cfg := staticConfig("https://mcp.example/mcp", "")
	hn := newHarness(t, cfg, static(cfg), func(d *Deps) { d.Transport = panicTransport{} })
	res, body := hn.post(nil)
	wantFailure(t, res, body, http.StatusInternalServerError, failPanic)
	if strings.Contains(body, "goroutine") || strings.Contains(hn.h.Output(), "goroutine") {
		t.Fatal("a stack trace was written")
	}
	if !strings.Contains(hn.h.Output(), `"decision":"panic"`) {
		t.Fatal("the request line does not record the panic")
	}
	// The server keeps serving.
	if res, _ := hn.do(http.MethodGet, "/healthz", "", nil); res.StatusCode != http.StatusOK {
		t.Fatal("server unhealthy after a panic")
	}
}

func TestConcurrencyCap(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	up := newUpstream(t, func(n int, w http.ResponseWriter, r *http.Request) {
		if n == 1 {
			close(entered)
			<-release
		}
		ok(n, w, r)
	})
	t.Cleanup(unblock) // registered after the upstream's Close, so it runs first
	cfg := staticConfig(up.url(), "")
	ended := make(chan struct{}, 4)
	hn := newHarness(t, cfg, static(cfg), func(d *Deps) {
		d.MaxConcurrent = 1
		d.Observer = endSignal{ended: ended}
	})
	done := make(chan int)
	go func() {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, hn.srv.URL+"/mcp", strings.NewReader(listTools))
		req.Header.Set("Authorization", "Bearer "+fakeInbound)
		req.Header.Set("Content-Type", "application/json")
		res, err := hn.srv.Client().Do(req)
		if err != nil {
			done <- 0
			return
		}
		_ = res.Body.Close()
		done <- res.StatusCode
	}()
	<-entered
	res, body := hn.post(nil)
	wantFailure(t, res, body, http.StatusServiceUnavailable, failOverloaded)
	if res, _ := hn.do(http.MethodGet, "/healthz", "", nil); res.StatusCode != http.StatusOK {
		t.Fatal("/healthz is subject to the concurrency cap")
	}
	unblock()
	if code := <-done; code != http.StatusOK {
		t.Fatalf("in-flight request = %d", code)
	}
	// The caller can read the whole response before limit's deferred release
	// runs. The end is reported only after limit has returned, so waiting for
	// it makes the release ordered before the next request.
	<-ended
	if res, _ := hn.post(nil); res.StatusCode != http.StatusOK {
		t.Fatal("the slot was not released")
	}
}

// endSignal is an Observer that signals every routed request's end on ended.
// logRequests reports the end after every inner middleware, including the
// concurrency cap, has returned.
type endSignal struct {
	obs.Nop
	ended chan struct{}
}

func (e endSignal) RequestEnd(context.Context, obs.Request, string, int, time.Duration) {
	e.ended <- struct{}{}
}

func TestRequestLogAndObserver(t *testing.T) {
	up := newUpstream(t, ok)
	long := "/" + strings.Repeat("r", 140)
	cfg := staticConfig(up.url(), "")
	cfg.Routes[0].Prefix = long
	hn := newHarness(t, cfg, static(cfg), nil)
	if res, _ := hn.do(http.MethodPost, long, listTools, nil); res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", res.StatusCode)
	}
	var line map[string]any
	for l := range strings.SplitSeq(hn.h.Output(), "\n") {
		if strings.Contains(l, `"msg":"request"`) {
			if err := json.Unmarshal([]byte(l), &line); err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	if line == nil {
		t.Fatal("no request log line")
	}
	wantRoute := long[:MaxLoggedName]
	if line["provider"] != "test" || line["route"] != wantRoute || line["method"] != "tools/list" || line["tool"] != "" || line["decision"] != "forwarded" ||
		line["status"] != float64(200) || line["upstream_status"] != float64(200) {
		t.Fatalf("request line = %v", line)
	}
	if _, ok := line["latency_ms"].(float64); !ok {
		t.Fatal("request line lacks latency_ms")
	}
	for k := range line {
		switch k {
		case "time", "level", "msg", "provider", "route", "method", "tool", "decision", "status", "upstream_status", "latency_ms":
		default:
			t.Errorf("request line has unexpected field %q", k)
		}
	}
	want := []obsEvent{
		{kind: "request_start", route: long},
		{kind: "upstream_start", route: long},
		{kind: "upstream_end", route: long, status: 200},
		{kind: "request_end", route: long, method: "tools/list", decision: "forwarded", status: 200},
	}
	if got := hn.obs.snapshot(); !slices.Equal(got, want) {
		t.Fatalf("observer events = %v, want %v", got, want)
	}
}

func TestCredentialTransportRefusesOtherOrigins(t *testing.T) {
	var calls int
	base := roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
	})
	src := &fakeSource{gen: 1}
	up, _ := url.Parse("https://mcp.example/mcp")
	tr := &credentialTransport{base: base, cred: src, origin: origin(up), obs: (&recorder{}), now: time.Now}
	for _, target := range []string{
		"https://evil.example/mcp", "http://mcp.example/mcp", "https://mcp.example:8443/mcp", "https://mcp.example.evil/mcp",
	} {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, target, nil)
		res, err := tr.RoundTrip(req)
		if err == nil {
			_ = res.Body.Close()
			t.Fatalf("%s: credential transport sent to another origin", target)
		}
		if req.Header.Get("Authorization") != "" {
			t.Fatalf("%s: credential applied to the caller's request", target)
		}
	}
	for _, target := range []string{"https://mcp.example/mcp", "https://MCP.example:443/mcp"} {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, target, nil)
		res, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatalf("%s: %v", target, err)
		}
		_ = res.Body.Close()
	}
	if calls != 2 {
		t.Fatalf("base transport calls = %d, want 2", calls)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestStaticCredentialHeaderMustNotBeReserved(t *testing.T) {
	for _, h := range []string{"Mcp-Session-Id", "mcp-protocol-version", "Host", "Content-Length", "Transfer-Encoding", "Content-Type", "Accept", "Connection", "User-Agent"} {
		cfg := staticConfig("https://mcp.example/mcp", h)
		if _, err := New([]Provider{{Config: cfg, InboundToken: fakeInbound, Credential: credential.NewStatic(*cfg.Credential.Static, fakeStatic)}}, Deps{}); err == nil {
			t.Errorf("credential.header %s accepted", h)
		}
	}
	cfg := staticConfig("https://mcp.example/mcp", "X-Api-Key")
	if _, err := New([]Provider{{Config: cfg, InboundToken: fakeInbound, Credential: credential.NewStatic(*cfg.Credential.Static, fakeStatic)}}, Deps{}); err != nil {
		t.Fatalf("X-Api-Key rejected: %v", err)
	}
}

// twoProviders serves provider "alpha" (route /alpha, inbound fakeInbound,
// static X-Api-Key) and "beta" (route /beta, inbound fakeInbound2, static
// Authorization) in front of their own upstreams.
func twoProviders(t *testing.T) (*harness, *upstream, *upstream) {
	t.Helper()
	upA, upB := newUpstream(t, ok), newUpstream(t, ok)
	a := staticConfig(upA.url(), "X-Api-Key")
	a.Name, a.Routes[0].Prefix = "alpha", "/alpha"
	b := staticConfig(upB.url(), "")
	b.Name, b.Routes[0].Prefix = "beta", "/beta"
	hn := serveProviders(t, nil, func(*testutil.Hygiene) []Provider {
		return []Provider{
			{Config: a, InboundToken: fakeInbound, Credential: credential.NewStatic(*a.Credential.Static, fakeStatic)},
			{Config: b, InboundToken: fakeInbound2, Credential: credential.NewStatic(*b.Credential.Static, fakeStatic)},
		}
	})
	return hn, upA, upB
}

// TestInboundTokenAuthorizesOnlyItsProvider covers S10 across providers: a
// provider's inbound token reaches its own routes, with its own credential,
// and is rejected on another provider's routes before anything is forwarded.
func TestInboundTokenAuthorizesOnlyItsProvider(t *testing.T) {
	hn, upA, upB := twoProviders(t)
	const call = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	bearer := func(tok string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+tok) }
	}

	res, body := hn.do(http.MethodPost, "/beta", call, bearer(fakeInbound))
	wantFailure(t, res, body, http.StatusUnauthorized, failUnauthorized)
	res, body = hn.do(http.MethodPost, "/alpha/", call, bearer(fakeInbound2))
	wantFailure(t, res, body, http.StatusUnauthorized, failUnauthorized)
	if len(upA.requests()) != 0 || len(upB.requests()) != 0 {
		t.Fatal("a request with another provider's token reached an upstream")
	}
	// The rejection names the presenting provider and the route it targeted,
	// unlike a bad token, and reaches the Observer.
	for _, want := range []string{
		`"provider":"alpha","route":"/beta","method":"","tool":"","decision":"unauthorized"`,
		`"provider":"beta","route":"/alpha","method":"","tool":"","decision":"unauthorized"`,
	} {
		if !strings.Contains(hn.h.Output(), want) {
			t.Fatalf("cross-provider rejection not logged as %s", want)
		}
	}
	if got := hn.obs.snapshot(); !slices.Contains(got, obsEvent{kind: "request_end", route: "/beta", decision: "unauthorized", status: http.StatusUnauthorized}) {
		t.Fatalf("observer events = %v, want the /beta rejection", got)
	}

	if res, _ := hn.do(http.MethodPost, "/alpha", call, bearer(fakeInbound)); res.StatusCode != http.StatusOK {
		t.Fatalf("alpha with its own token = %d", res.StatusCode)
	}
	if res, _ := hn.do(http.MethodPost, "/beta", call, bearer(fakeInbound2)); res.StatusCode != http.StatusOK {
		t.Fatalf("beta with its own token = %d", res.StatusCode)
	}
	ra, rb := upA.requests(), upB.requests()
	if len(ra) != 1 || len(rb) != 1 {
		t.Fatalf("upstream requests alpha=%d beta=%d, want 1 each", len(ra), len(rb))
	}
	if ra[0].header.Get("X-Api-Key") != fakeStatic || ra[0].header.Get("Authorization") != "" {
		t.Fatal("alpha's upstream did not get alpha's credential only")
	}
	if rb[0].header.Get("Authorization") != "Bearer "+fakeStatic || rb[0].header.Get("X-Api-Key") != "" {
		t.Fatal("beta's upstream did not get beta's credential only")
	}

	// An unknown path still needs a valid token first, from any provider.
	res, body = hn.do(http.MethodPost, "/gamma", call, func(r *http.Request) { r.Header.Del("Authorization") })
	wantFailure(t, res, body, http.StatusUnauthorized, failUnauthorized)
	res, body = hn.do(http.MethodPost, "/gamma", call, bearer(fakeInbound2))
	wantFailure(t, res, body, http.StatusNotFound, failNotFound)
}

func TestProviderObserverOverridesDeps(t *testing.T) {
	up := newUpstream(t, ok)
	a := staticConfig(up.url(), "")
	a.Name, a.Routes[0].Prefix = "alpha", "/alpha"
	b := staticConfig(up.url(), "")
	b.Name, b.Routes[0].Prefix = "beta", "/beta"
	alphaObs := &recorder{}
	hn := serveProviders(t, nil, func(*testutil.Hygiene) []Provider {
		return []Provider{
			{Config: a, InboundToken: fakeInbound, Credential: credential.NewStatic(*a.Credential.Static, fakeStatic), Observer: alphaObs},
			{Config: b, InboundToken: fakeInbound2, Credential: credential.NewStatic(*b.Credential.Static, fakeStatic)},
		}
	})
	hn.do(http.MethodPost, "/alpha", listTools, nil)
	// Another provider's token on alpha's route is still alpha's route event.
	hn.do(http.MethodPost, "/alpha", listTools, func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+fakeInbound2) })
	hn.do(http.MethodPost, "/beta", listTools, func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+fakeInbound2) })

	routes := func(evs []obsEvent) []string {
		var rs []string
		for _, e := range evs {
			rs = append(rs, e.kind+" "+e.route)
		}
		return rs
	}
	wantA := []string{"request_start /alpha", "upstream_start /alpha", "upstream_end /alpha", "request_end /alpha", "request_start /alpha", "request_end /alpha"}
	if got := routes(alphaObs.snapshot()); !slices.Equal(got, wantA) {
		t.Fatalf("alpha's observer saw %v, want %v", got, wantA)
	}
	wantB := []string{"request_start /beta", "upstream_start /beta", "upstream_end /beta", "request_end /beta"}
	if got := routes(hn.obs.snapshot()); !slices.Equal(got, wantB) {
		t.Fatalf("the Deps observer saw %v, want only beta's %v", got, wantB)
	}
}

func TestReadinessPerProvider(t *testing.T) {
	up := newUpstream(t, ok)
	a := staticConfig(up.url(), "")
	a.Name = "alpha"
	b := oauthConfig(up.url(), "https://oauth.example/token")
	b.Name, b.Routes[0].Prefix = "beta", "/beta"
	hn := serveProviders(t, nil, func(*testutil.Hygiene) []Provider {
		return []Provider{
			{Config: a, InboundToken: fakeInbound, Credential: credential.NewStatic(*a.Credential.Static, fakeStatic)},
			// Never minted, so not ready.
			{Config: b, InboundToken: fakeInbound2,
				Credential: credential.NewOAuth2(*b.Credential.OAuth2, "", fakeRefresh, credential.Deps{}),
				Rotation:   func() (bool, bool) { return true, false }},
		}
	})
	res, body := hn.do(http.MethodGet, "/readyz", "", func(r *http.Request) { r.Header.Del("Authorization") })
	want := `{"ready":false,"providers":{"alpha":{"ready":true,"rotated":false},"beta":{"ready":false,"rotated":true,"persisted":false}}}` + "\n"
	if res.StatusCode != http.StatusServiceUnavailable || body != want {
		t.Fatalf("/readyz = %d %q, want 503 %q", res.StatusCode, body, want)
	}
}

func TestNewRejectsBadProviders(t *testing.T) {
	cfg := staticConfig("https://mcp.example/mcp", "")
	src := credential.NewStatic(*cfg.Credential.Static, fakeStatic)
	other := staticConfig("https://other.example/mcp", "")
	other.Name, other.Routes[0].Prefix = "other", "/other"
	for name, providers := range map[string][]Provider{
		"no providers":         nil,
		"missing credential":   {{Config: cfg, InboundToken: fakeInbound}},
		"empty inbound token":  {{Config: cfg, Credential: src}},
		"shared inbound token": {{Config: cfg, InboundToken: fakeInbound, Credential: src}, {Config: other, InboundToken: fakeInbound, Credential: src}},
	} {
		t.Run(name, func(t *testing.T) {
			h := testutil.NewHygiene(t)
			h.Register(fakeInbound)
			_, err := New(providers, Deps{})
			if err == nil {
				t.Fatal("New succeeded")
			}
			h.Capture(err.Error())
		})
	}
}

func TestUserAgentFromDeps(t *testing.T) {
	up := newUpstream(t, ok)
	cfg := staticConfig(up.url(), "")
	hn := newHarness(t, cfg, static(cfg), func(d *Deps) { d.UserAgent = "mcp-auth-proxy/v1.2.3" })
	hn.post(func(r *http.Request) { r.Header.Set("User-Agent", "caller-agent/9") })
	if got := up.requests()[0].header.Values("User-Agent"); !slices.Equal(got, []string{"mcp-auth-proxy/v1.2.3"}) {
		t.Fatalf("upstream User-Agent = %q", got)
	}
}

// blockingUpstream holds every request until release is closed and counts
// the requests that have arrived.
func blockingUpstream(t *testing.T) (*upstream, *atomic.Int32, func()) {
	t.Helper()
	var arrived atomic.Int32
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	up := newUpstream(t, func(n int, w http.ResponseWriter, r *http.Request) {
		arrived.Add(1)
		<-release
		ok(n, w, r)
	})
	t.Cleanup(unblock) // registered after the upstream's Close, so it runs first
	return up, &arrived, unblock
}

// send sends method to path in the background and reports its status (0 on a transport error).
func (hn *harness) send(method, path string) <-chan int {
	done := make(chan int, 1)
	go func() {
		req, _ := http.NewRequestWithContext(context.Background(), method, hn.srv.URL+path, strings.NewReader(listTools))
		req.Header.Set("Authorization", "Bearer "+fakeInbound)
		req.Header.Set("Content-Type", "application/json")
		res, err := hn.srv.Client().Do(req)
		if err != nil {
			done <- 0
			return
		}
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
		done <- res.StatusCode
	}()
	return done
}

// waitFor polls cond for up to 5s.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !cond(); {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestDefaultConcurrencyCap pins DefaultMaxConcurrent through behaviour: 64
// requests in flight, the 65th gets 503.
func TestDefaultConcurrencyCap(t *testing.T) {
	up, arrived, unblock := blockingUpstream(t)
	cfg := staticConfig(up.url(), "")
	hn := newHarness(t, cfg, static(cfg), nil)
	var done []<-chan int
	for range DefaultMaxConcurrent {
		done = append(done, hn.send(http.MethodPost, "/mcp"))
	}
	waitFor(t, "64 requests at the upstream", func() bool { return arrived.Load() == DefaultMaxConcurrent })
	res, body := hn.post(nil)
	wantFailure(t, res, body, http.StatusServiceUnavailable, failOverloaded)
	unblock()
	for _, d := range done {
		if code := <-d; code != http.StatusOK {
			t.Fatalf("in-flight request = %d", code)
		}
	}
}

// TestGetStreamsHaveTheirOwnBudget: open GET streams do not use POST slots,
// and POSTs do not use stream slots; each budget still caps its own kind.
func TestGetStreamsHaveTheirOwnBudget(t *testing.T) {
	up, arrived, unblock := blockingUpstream(t)
	cfg := staticConfig(up.url(), "")
	cfg.Routes[0].AllowGetStream = true
	hn := newHarness(t, cfg, static(cfg), func(d *Deps) { d.MaxConcurrent = 1 })
	stream := hn.send(http.MethodGet, "/mcp")
	waitFor(t, "the stream at the upstream", func() bool { return arrived.Load() == 1 })
	call := hn.send(http.MethodPost, "/mcp")
	waitFor(t, "the POST at the upstream", func() bool { return arrived.Load() == 2 })

	res, body := hn.do(http.MethodGet, "/mcp", "", nil)
	wantFailure(t, res, body, http.StatusServiceUnavailable, failOverloaded)
	res, body = hn.post(nil)
	wantFailure(t, res, body, http.StatusServiceUnavailable, failOverloaded)
	unblock()
	if s, c := <-stream, <-call; s != http.StatusOK || c != http.StatusOK {
		t.Fatalf("stream = %d, call = %d, want 200 both", s, c)
	}
}

func TestUpstreamErrorClassLogged(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL + "/mcp"
	dead.Close() // nothing listens there now
	cfg := staticConfig(deadURL, "")
	hn := newHarness(t, cfg, static(cfg), nil)
	res, body := hn.post(nil)
	wantFailure(t, res, body, http.StatusBadGateway, failUpstream)
	if !strings.Contains(hn.h.Output(), `"msg":"upstream request failed","route":"/mcp","class":"conn_refused"`) {
		t.Fatalf("no conn_refused class line:\n%s", hn.h.Output())
	}
}

func TestUpstreamErrorClass(t *testing.T) {
	cases := map[string]error{
		"client_canceled": fmt.Errorf("wrapped: %w", context.Canceled),
		"timeout":         &net.OpError{Op: "dial", Err: os.ErrDeadlineExceeded},
		"dns":             &net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host", Name: "mcp.example"}},
		"tls":             &tls.CertificateVerificationError{Err: errors.New("x509: unknown authority")},
		"conn_refused":    &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)},
		"other":           io.ErrUnexpectedEOF,
	}
	for want, err := range cases {
		if got := upstreamErrorClass(err); got != want {
			t.Errorf("upstreamErrorClass(%v) = %q, want %q", err, got, want)
		}
	}
}

// breakAfter writes the headers and first, flushes, then drops the
// connection mid-body.
func breakAfter(contentType, first string) func(int, http.ResponseWriter, *http.Request) {
	return func(_ int, w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Content-Length", "100")
		_, _ = io.WriteString(w, first)
		http.NewResponseController(w).Flush()
		conn, _, err := http.NewResponseController(w).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}
}

// TestUpstreamBodyBreaks: a JSON reply is read whole before anything is
// relayed, so a body that breaks part-way gets the fixed 502. An SSE stream
// relays events as they arrive, so once headers are out a broken body aborts
// the caller's connection: the caller gets the events sent so far and no
// fixed error appended, ReverseProxy's ErrorLog line goes through the logger,
// and the request is logged with the upstream failure.
func TestUpstreamBodyBreaks(t *testing.T) {
	t.Run("JSON", func(t *testing.T) {
		up := newUpstream(t, breakAfter("application/json", `{"jsonrpc":`))
		cfg := staticConfig(up.url(), "")
		hn := newHarness(t, cfg, static(cfg), nil)
		res, body := hn.post(nil)
		wantFailure(t, res, body, http.StatusBadGateway, failUpstream)
	})
	t.Run("SSE", func(t *testing.T) {
		up := newUpstream(t, breakAfter("text/event-stream", "data: {\"n\":1}\n\ndata: {\"n\""))
		cfg := staticConfig(up.url(), "")
		hn := newHarness(t, cfg, static(cfg), nil)
		got, err := hn.rawPost()
		if err == nil || got != "data: {\"n\":1}\n\n" {
			t.Fatalf("caller read %q, err %v; want the first event and an error", got, err)
		}
		out := hn.h.Output()
		if !strings.Contains(out, `"level":"ERROR","msg":"httputil: ReverseProxy read error during body copy`) {
			t.Fatalf("ReverseProxy's error log did not reach the logger:\n%s", out)
		}
		if !strings.Contains(out, `"decision":"upstream_error","status":200`) {
			t.Fatalf("request not logged as a cut stream:\n%s", out)
		}
	})
}

// panicBody returns data once, then panics on the next Read.
type panicBody struct{ done bool }

func (b *panicBody) Read(p []byte) (int, error) {
	if b.done {
		panic("boom: " + fakePanicValue)
	}
	b.done = true
	return copy(p, ": keep-alive\n"), nil
}

func (*panicBody) Close() error { return nil }

// TestPanicAfterHeadersDropsConnection: a panic once the status is out (here
// in the SSE transform's goroutine, which recoverPanics can't see) can't
// become the fixed 500, so the connection is dropped, the process survives
// and the line says panic.
func TestPanicAfterHeadersDropsConnection(t *testing.T) {
	cfg := staticConfig("https://mcp.example/mcp", "")
	tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/event-stream"}},
			Body: &panicBody{}, ContentLength: -1, Request: r}, nil
	})
	hn := newHarness(t, cfg, static(cfg), func(d *Deps) { d.Transport = tr })
	got, err := hn.rawPost()
	if err == nil || got != ":\n" {
		t.Fatalf("caller read %q, err %v; want the keep-alive, then a dropped stream without the fixed 500", got, err)
	}
	if out := hn.h.Output(); !strings.Contains(out, `"decision":"panic","status":200`) || strings.Contains(out, "goroutine") {
		t.Fatalf("request line does not record the panic after headers, or a stack leaked:\n%s", out)
	}
}

// rawPost POSTs a JSON-RPC call and returns whatever body arrived and the read error.
func (hn *harness) rawPost() (string, error) {
	hn.t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, hn.srv.URL+"/mcp", strings.NewReader(listTools))
	if err != nil {
		hn.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+fakeInbound)
	req.Header.Set("Content-Type", "application/json")
	res, err := hn.srv.Client().Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	hn.h.Capture(string(b))
	return string(b), err
}

// TestJSONReplyFilteredWhole: a JSON reply is read whole before anything is
// relayed, so a tools/list result written in two flushed parts is filtered as
// one message; relaying the first part as it arrived would let part of the
// unfiltered list through.
func TestJSONReplyFilteredWhole(t *testing.T) {
	up := newUpstream(t, func(_ int, w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"delete-object"},`)
		http.NewResponseController(w).Flush()
		_, _ = io.WriteString(w, `{"name":"find-tasks"}]}}`)
	})
	cfg := staticConfig(up.url(), "")
	cfg.Routes[0].DenyTools = []string{"delete-object"}
	hn := newHarness(t, cfg, static(cfg), nil)
	res, body := hn.post(nil)
	if want := `{"id":1,"jsonrpc":"2.0","result":{"tools":[{"name":"find-tasks"}]}}`; res.StatusCode != http.StatusOK || body != want {
		t.Fatalf("got %d %q, want 200 %q", res.StatusCode, body, want)
	}
}

// TestChunkedBodyCapAndReadFailure: a chunked body over MaxBody (no
// Content-Length) gets 413, and a malformed chunked body gets 400; neither
// reaches the upstream.
func TestChunkedBodyCapAndReadFailure(t *testing.T) {
	up := newUpstream(t, ok)
	cfg := staticConfig(up.url(), "")
	hn := newHarness(t, cfg, static(cfg), nil)
	res, body := hn.do(http.MethodPost, "/mcp", "", func(r *http.Request) {
		r.Body = io.NopCloser(io.MultiReader(strings.NewReader(strings.Repeat("a", MaxBody)), strings.NewReader("b")))
		r.ContentLength = -1 // unknown, so the client sends it chunked
	})
	wantFailure(t, res, body, http.StatusRequestEntityTooLarge, failTooLarge)

	var d net.Dialer
	conn, err := d.DialContext(context.Background(), "tcp", strings.TrimPrefix(hn.srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_, _ = io.WriteString(conn, "POST /mcp HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer "+fakeInbound+
		"\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n")
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	raw, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(raw.Body)
	_ = raw.Body.Close()
	hn.h.Capture(string(b))
	wantFailure(t, &reply{raw.StatusCode, raw.Header, nil}, string(b), http.StatusBadRequest, failBody)
	if n := len(up.requests()); n != 0 {
		t.Fatalf("upstream saw %d requests", n)
	}
}
