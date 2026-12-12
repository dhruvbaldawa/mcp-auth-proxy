// ABOUTME: Test fakes for the credential package: a recording token endpoint,
// ABOUTME: a fake clock and a recording Observer.

package credential

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/obs"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/testutil"
)

// Fake secrets, all registered with the hygiene harness by newHarness.
const (
	fakeClientID     = "client-id-not-secret"
	fakeClientSecret = "fake-client-secret-0001"
	fakeRefresh      = "fake-refresh-token-0001"
)

// tokenRequest is one request the fake endpoint received.
type tokenRequest struct {
	form       url.Values
	basicUser  string
	basicPass  string
	hasBasic   bool
	authHeader string
}

// endpoint is a fake token endpoint. respond is called once per request with
// its 1-based index and returns the status and JSON body to send.
type endpoint struct {
	srv     *httptest.Server
	mu      sync.Mutex
	reqs    []tokenRequest
	respond func(n int, r tokenRequest) (int, string)
}

func newEndpoint(t *testing.T, respond func(n int, r tokenRequest) (int, string)) *endpoint {
	t.Helper()
	e := &endpoint{respond: respond}
	e.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(body))
		tr := tokenRequest{form: form, authHeader: r.Header.Get("Authorization")}
		tr.basicUser, tr.basicPass, tr.hasBasic = r.BasicAuth()
		e.mu.Lock()
		e.reqs = append(e.reqs, tr)
		n := len(e.reqs)
		e.mu.Unlock()
		status, out := e.respond(n, tr)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, out)
	}))
	t.Cleanup(e.srv.Close)
	return e
}

func (e *endpoint) requests() []tokenRequest {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]tokenRequest(nil), e.reqs...)
}

func (e *endpoint) count() int { return len(e.requests()) }

// tokenJSON is a successful token response body.
func tokenJSON(access string, expiresIn int, refresh string) string {
	s := `{"access_token":"` + access + `","token_type":"bearer","expires_in":` + strconv.Itoa(expiresIn)
	if refresh != "" {
		s += `,"refresh_token":"` + refresh + `"`
	}
	return s + "}"
}

// fakeClock is a settable clock for the forced-refresh rate limit.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock { return &fakeClock{t: time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// recorder is an Observer that records refresh, rotation and readiness events.
type recorder struct {
	obs.Nop
	mu        sync.Mutex
	refreshes []string // "class" or "class/forced"
	rotations []bool
	readies   []bool
}

func (r *recorder) TokenRefresh(class string, forced bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if forced {
		class += "/forced"
	}
	r.refreshes = append(r.refreshes, class)
}

func (r *recorder) Rotation(persisted bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rotations = append(r.rotations, persisted)
}

func (r *recorder) Ready(ready bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.readies = append(r.readies, ready)
}

func (r *recorder) snapshot() (refreshes []string, rotations, readies []bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.refreshes...), append([]bool(nil), r.rotations...), append([]bool(nil), r.readies...)
}

// harness bundles the hygiene capture, observer and clock for one source.
type harness struct {
	h     *testutil.Hygiene
	rec   *recorder
	clock *fakeClock
}

func newHarness(t *testing.T, secrets ...string) *harness {
	t.Helper()
	h := testutil.NewHygiene(t)
	h.Register(fakeClientSecret, fakeRefresh)
	h.Register(secrets...)
	return &harness{h: h, rec: &recorder{}, clock: newClock()}
}

func (hn *harness) deps(client *http.Client) Deps {
	return Deps{Client: client, Now: hn.clock.Now, Observer: hn.rec, Logger: hn.h.Logger()}
}

// capture records err's text in the hygiene output and returns err.
func (hn *harness) capture(err error) error {
	if err != nil {
		hn.h.Capture(err.Error())
	}
	return err
}

func oauthConfig(tokenURL string, style config.AuthStyle) config.OAuth2 {
	return config.OAuth2{TokenURL: tokenURL, ClientID: fakeClientID, AuthStyle: style, Scopes: []string{"read"}}
}

// applyHeader runs Apply on a fresh request and returns its Authorization
// header. It is safe to call from any goroutine: it reports failures as errors.
func applyHeader(s Source) (string, Generation, error) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://upstream.example/mcp", nil)
	if err != nil {
		return "", 0, err
	}
	gen, err := s.Apply(context.Background(), req)
	return req.Header.Get("Authorization"), gen, err
}
