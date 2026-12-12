// ABOUTME: Test fakes for the proxy: a fake upstream that records full requests,
// ABOUTME: a fake token endpoint, a recording Observer and the proxy harness.

package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/credential"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/obs"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/testutil"
)

// Obviously fake secrets, registered with the hygiene harness by newHarness.
const (
	fakeInbound      = "fake-inbound-token-0001"
	fakeInbound2     = "fake-inbound-token-0002"
	fakeStatic       = "fake-static-upstream-key-0001"
	fakeRefresh      = "fake-refresh-token-0001"
	fakeClientSecret = "fake-client-secret-0001"
	fakePanicValue   = "fake-panic-secret-0001"
)

// accessToken is the fake access token the token endpoint mints n-th.
func accessToken(n int) string { return fmt.Sprintf("fake-access-token-%04d", n) }

// seen is one request the fake upstream received.
type seen struct {
	method, host, path, rawQuery string
	header                       http.Header
	body                         string
}

// upstream is a fake MCP server recording every request in full.
type upstream struct {
	srv  *httptest.Server
	mu   sync.Mutex
	reqs []seen
}

// newUpstream starts a fake upstream; handle answers request n (1-based).
func newUpstream(t *testing.T, handle func(n int, w http.ResponseWriter, r *http.Request)) *upstream {
	t.Helper()
	u := &upstream{}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		u.reqs = append(u.reqs, seen{r.Method, r.Host, r.URL.Path, r.URL.RawQuery, r.Header.Clone(), string(body)})
		n := len(u.reqs)
		u.mu.Unlock()
		handle(n, w, r)
	}))
	t.Cleanup(u.srv.Close)
	return u
}

// ok answers 200 with a small JSON-RPC result.
func ok(_ int, w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
}

// requests returns a copy of the recorded requests.
func (u *upstream) requests() []seen {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]seen(nil), u.reqs...)
}

// url is the upstream MCP endpoint; the path proves the proxy adds no suffix.
func (u *upstream) url() string { return u.srv.URL + "/mcp/v1" }

// tokenEndpoint is a fake OAuth token endpoint counting refreshes; respond
// returns the status and body for request n.
type tokenEndpoint struct {
	srv *httptest.Server
	mu  sync.Mutex
	n   int
}

func newTokenEndpoint(t *testing.T, respond func(n int) (int, string)) *tokenEndpoint {
	t.Helper()
	e := &tokenEndpoint{}
	e.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		e.mu.Lock()
		e.n++
		n := e.n
		e.mu.Unlock()
		status, body := respond(n)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(e.srv.Close)
	return e
}

// mints answers every request with access token n, valid for an hour.
func mints(n int) (int, string) {
	return http.StatusOK, fmt.Sprintf(`{"access_token":%q,"token_type":"Bearer","expires_in":3600}`, accessToken(n))
}

func (e *tokenEndpoint) count() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.n
}

// obsEvent is one Observer call, flattened for comparison.
type obsEvent struct {
	kind, route, decision string
	method, tool          string
	status                int
}

// recorder is an Observer that records request and upstream events.
type recorder struct {
	obs.Nop
	mu     sync.Mutex
	events []obsEvent
}

func (r *recorder) add(e obsEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

func (r *recorder) RequestStart(ctx context.Context, q obs.Request) context.Context {
	r.add(obsEvent{kind: "request_start", route: q.Route, method: q.Method, tool: q.Tool})
	return ctx
}

func (r *recorder) RequestEnd(_ context.Context, q obs.Request, decision string, status int, _ time.Duration) {
	r.add(obsEvent{kind: "request_end", route: q.Route, method: q.Method, tool: q.Tool, decision: decision, status: status})
}

func (r *recorder) UpstreamStart(ctx context.Context, route string) context.Context {
	r.add(obsEvent{kind: "upstream_start", route: route})
	return ctx
}

func (r *recorder) UpstreamEnd(_ context.Context, route string, status int, _ time.Duration) {
	r.add(obsEvent{kind: "upstream_end", route: route, status: status})
}

func (r *recorder) snapshot() []obsEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]obsEvent(nil), r.events...)
}

// staticConfig is a provider with one route /mcp to up, the default method
// allowlist and every tool allowed, and a static credential sent as header
// (Authorization when empty).
func staticConfig(up, header string) config.Provider {
	format := config.DefaultStaticFormat
	if header == "" {
		header = config.DefaultStaticHeader
	} else {
		format = config.ValuePlaceholder
	}
	return config.Provider{
		Name: "test",
		Credential: config.Credential{Type: config.CredentialStatic,
			Static: &config.Static{Header: header, Format: format}},
		Routes: []config.Route{defaultRoute(up)},
	}
}

// defaultRoute is /mcp to up with the policy a route gets when the config
// sets none: the default methods, every tool.
func defaultRoute(up string) config.Route {
	return config.Route{Prefix: "/mcp", Upstream: up, AllowMethods: slices.Clone(config.DefaultAllowMethods)}
}

// oauthConfig is a provider with one route /mcp to up and an oauth2 credential.
func oauthConfig(up, tokenURL string) config.Provider {
	return config.Provider{
		Name: "test",
		Credential: config.Credential{Type: config.CredentialOAuth2Refresh,
			OAuth2: &config.OAuth2{TokenURL: tokenURL, ClientID: "client-id-not-secret", AuthStyle: config.AuthStyleAuto}},
		Routes: []config.Route{defaultRoute(up)},
	}
}

// harness is a running proxy plus everything a test inspects.
type harness struct {
	t   *testing.T
	srv *httptest.Server
	h   *testutil.Hygiene
	obs *recorder
}

// newHarness serves the single provider cfg, reached with fakeInbound, with
// the source mk returns (given the capture, for its logs; edit adjusts Deps).
func newHarness(t *testing.T, cfg config.Provider, mk func(*testutil.Hygiene) credential.Source, edit func(*Deps)) *harness {
	t.Helper()
	return serveProviders(t, edit, func(hy *testutil.Hygiene) []Provider {
		return []Provider{{Config: cfg, InboundToken: fakeInbound, Credential: mk(hy)}}
	})
}

// serveProviders registers the fake secrets, builds the proxy for the
// providers mk returns (given the capture) and serves it with
// proxy.NewServer's settings. Every log line, including the server's error
// log, goes to the hygiene capture.
func serveProviders(t *testing.T, edit func(*Deps), mk func(*testutil.Hygiene) []Provider) *harness {
	t.Helper()
	hy := testutil.NewHygiene(t)
	hy.Register(fakeInbound, fakeInbound2, fakeStatic, fakeRefresh, fakeClientSecret, fakePanicValue)
	for i := 1; i <= 5; i++ {
		hy.Register(accessToken(i))
	}
	rec := &recorder{}
	d := Deps{Observer: rec, Logger: hy.Logger()}
	if edit != nil {
		edit(&d)
	}
	handler, err := New(mk(hy), d)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(handler)
	ref := NewServer("", handler, hy.Logger())
	srv.Config.ReadHeaderTimeout, srv.Config.IdleTimeout = ref.ReadHeaderTimeout, ref.IdleTimeout
	srv.Config.MaxHeaderBytes, srv.Config.ErrorLog = ref.MaxHeaderBytes, ref.ErrorLog
	srv.Start()
	t.Cleanup(srv.Close)
	return &harness{t: t, srv: srv, h: hy, obs: rec}
}

// static returns a source builder for the static fake secret in cfg's format.
func static(cfg config.Provider) func(*testutil.Hygiene) credential.Source {
	return func(*testutil.Hygiene) credential.Source {
		return credential.NewStatic(*cfg.Credential.Static, fakeStatic)
	}
}

// minted returns a source builder for a real oauth2 source against the fake
// token endpoint, logging into the capture, with the startup mint done (its
// error, class only, is captured too).
func minted(tokenURL string) func(*testutil.Hygiene) credential.Source {
	return func(hy *testutil.Hygiene) credential.Source {
		c := oauthConfig("", tokenURL).Credential.OAuth2
		src := credential.NewOAuth2(*c, fakeClientSecret, fakeRefresh, credential.Deps{
			Client: credential.NewTokenClient(5 * time.Second),
			Logger: hy.Logger(),
		})
		if err := src.Mint(context.Background()); err != nil {
			hy.Capture(err.Error())
		}
		return src
	}
}

// reply is a response whose body was read and closed.
type reply struct {
	StatusCode      int
	Header, Trailer http.Header
}

// do sends a request to the proxy with the inbound bearer (unless edit
// removes it), records the response body and headers in the hygiene capture
// and returns the response and its body.
func (hn *harness) do(method, path, body string, edit func(*http.Request)) (*reply, string) {
	hn.t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, hn.srv.URL+path, strings.NewReader(body))
	if err != nil {
		hn.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+fakeInbound)
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	if edit != nil {
		edit(req)
	}
	res, err := hn.srv.Client().Do(req)
	if err != nil {
		hn.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		hn.t.Fatal(err)
	}
	hn.h.Capture(string(b))
	for k, vs := range res.Header {
		hn.h.Capture(k + ": " + strings.Join(vs, ","))
	}
	return &reply{res.StatusCode, res.Header, res.Trailer}, string(b)
}

// listTools is a JSON-RPC tools/list request in canonical form, so the
// upstream receives exactly these bytes.
const listTools = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`

// post sends a JSON-RPC POST to /mcp.
func (hn *harness) post(edit func(*http.Request)) (*reply, string) {
	hn.t.Helper()
	return hn.do(http.MethodPost, "/mcp", listTools, edit)
}

// wantFailure asserts a fixed JSON-RPC error answer with status.
func wantFailure(t *testing.T, res *reply, body string, status int, f failure) {
	t.Helper()
	if res.StatusCode != status {
		t.Fatalf("status = %d, want %d (body %q)", res.StatusCode, status, body)
	}
	want := `{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"mcp-auth-proxy: ` + f.message + `"}}` + "\n"
	if body != want {
		t.Fatalf("body = %q, want %q", body, want)
	}
	if ct := res.Header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q", ct)
	}
}
