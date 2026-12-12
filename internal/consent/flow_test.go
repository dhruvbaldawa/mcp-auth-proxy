// ABOUTME: Consent flow tests against a fake protected resource and authorization
// ABOUTME: server; a fake browser follows the printed URL to the loopback callback.

package consent

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/envelope"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/testutil"
)

const (
	fakeCode         = "fake-auth-code-AAA111"
	fakeRefresh      = "fake-refresh-token-BBB222"
	fakeAccess       = "fake-access-token-CCC333"
	fakeClientSecret = "fake-client-secret-DDD444"
	fakeDCRSecret    = "fake-dcr-secret-EEE555"
)

// fakeAS is a fake protected resource and authorization server in one
// httptest server. The issuer has a path (/o/), so discovery needs path
// insertion. Knobs change one behaviour each; counters record what was hit.
type fakeAS struct {
	srv *httptest.Server

	// knobs
	noResourceMetadata bool
	rootIssuer         bool   // Google's shape: 9728 lists <srv>/, 8414 at the root says <srv>
	resourceOverride   string // resource member of 9728 metadata
	issuerOverride     string // issuer member of 8414 metadata
	tokenEndpoint      string // token_endpoint member of 8414 metadata
	issSupported       bool
	authMethods        []string
	challengeMethods   []string
	dcrRedirects       []string // nil echoes the request
	dcrSecret          string
	callbackState      string // non-empty replaces the state
	callbackIss        *string
	callbackError      string
	tokenRedirect      bool
	tokenStatus        int
	tokenBody          string
	metadataRedirect   bool   // 9728 metadata answers 302
	metadataPad        int    // bytes of padding added to the 9728 metadata body
	extraAS            bool   // 9728 lists a second authorization server
	dcrStatus          int    // non-zero replaces DCR's 201
	dcrResponse        string // non-empty replaces DCR's JSON body
	dcrRedirect        bool   // DCR answers 307

	mu            sync.Mutex
	dcrBody       map[string]any
	authQuery     url.Values
	tokenRequests int
	tokenForm     url.Values
	tokenAuth     string
	altToken      int // requests to /alt-token
	redirectHits  int // requests to the token redirect target
}

func newFakeAS(t *testing.T) *fakeAS {
	t.Helper()
	f := &fakeAS{tokenStatus: http.StatusOK, challengeMethods: []string{"S256"}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeAS) issuer() string   { return f.srv.URL + "/o/" }
func (f *fakeAS) resource() string { return f.srv.URL + "/mcp" }

func (f *fakeAS) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	writeJSON := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	switch r.URL.Path {
	case "/.well-known/oauth-protected-resource/mcp":
		if f.noResourceMetadata {
			http.NotFound(w, r)
			return
		}
		if f.metadataRedirect {
			http.Redirect(w, r, f.srv.URL+"/redirect-target", http.StatusFound)
			return
		}
		res := f.resource()
		if f.resourceOverride != "" {
			res = f.resourceOverride
		}
		as := f.issuer()
		if f.rootIssuer {
			as = f.srv.URL + "/"
		}
		servers := []string{as}
		if f.extraAS {
			servers = append(servers, "https://second-as.example/")
		}
		writeJSON(200, map[string]any{"resource": res, "authorization_servers": servers, "scopes_supported": []string{"data:read"},
			"padding": strings.Repeat("x", f.metadataPad)})
	case "/.well-known/oauth-authorization-server/o", "/.well-known/oauth-authorization-server":
		if (r.URL.Path == "/.well-known/oauth-authorization-server") != f.rootIssuer {
			http.NotFound(w, r)
			return
		}
		iss := f.issuer()
		if f.rootIssuer {
			iss = f.srv.URL
		}
		if f.issuerOverride != "" {
			iss = f.issuerOverride
		}
		tok := f.srv.URL + "/o/token/"
		if f.tokenEndpoint != "" {
			tok = f.tokenEndpoint
		}
		writeJSON(200, map[string]any{
			"issuer": iss, "authorization_endpoint": f.srv.URL + "/o/authorize/", "token_endpoint": tok,
			"registration_endpoint": f.srv.URL + "/o/register/", "code_challenge_methods_supported": f.challengeMethods,
			"authorization_response_iss_parameter_supported": f.issSupported,
			"token_endpoint_auth_methods_supported":          f.authMethods,
		})
	case "/o/register/":
		_ = json.NewDecoder(r.Body).Decode(&f.dcrBody)
		switch {
		case f.dcrRedirect:
			http.Redirect(w, r, f.srv.URL+"/redirect-target", http.StatusTemporaryRedirect)
			return
		case f.dcrStatus != 0 || f.dcrResponse != "":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(cmp.Or(f.dcrStatus, http.StatusCreated))
			_, _ = io.WriteString(w, f.dcrResponse)
			return
		}
		redirects := f.dcrRedirects
		if redirects == nil {
			for _, u := range f.dcrBody["redirect_uris"].([]any) {
				redirects = append(redirects, u.(string))
			}
		}
		resp := map[string]any{"client_id": "dcr-client-id", "redirect_uris": redirects}
		if f.dcrSecret != "" {
			resp["client_secret"] = f.dcrSecret
		}
		writeJSON(201, resp)
	case "/o/authorize/", "/alt-authorize":
		f.authQuery = r.URL.Query()
		cb, _ := url.Parse(f.authQuery.Get("redirect_uri"))
		q := url.Values{}
		state := f.authQuery.Get("state")
		if f.callbackState != "" {
			state = f.callbackState
		}
		q.Set("state", state)
		if f.callbackError != "" {
			q.Set("error", f.callbackError)
			q.Set("error_description", "denied\r\nINJECTED LOG LINE \x1b[31m")
		} else {
			q.Set("code", fakeCode)
		}
		if f.callbackIss != nil {
			q.Set("iss", *f.callbackIss)
		}
		cb.RawQuery = q.Encode()
		http.Redirect(w, r, cb.String(), http.StatusFound)
	case "/o/token/", "/alt-token":
		if r.URL.Path == "/alt-token" {
			f.altToken++
		}
		f.tokenRequests++
		_ = r.ParseForm()
		f.tokenForm = r.PostForm
		f.tokenAuth = r.Header.Get("Authorization")
		if f.tokenRedirect {
			http.Redirect(w, r, f.srv.URL+"/redirect-target", http.StatusTemporaryRedirect)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(f.tokenStatus)
		body := f.tokenBody
		if body == "" {
			body = `{"access_token":"` + fakeAccess + `","token_type":"Bearer","expires_in":3600,"refresh_token":"` + fakeRefresh + `"}`
		}
		_, _ = io.WriteString(w, body)
	case "/redirect-target":
		f.redirectHits++
		http.NotFound(w, r)
	default:
		http.NotFound(w, r)
	}
}

// browser is the Stderr writer: it forwards everything to the hygiene
// capture and, on seeing a line with the authorize URL, GETs it once (as a
// real browser would), following the redirect to the loopback callback.
type browser struct {
	h      *testutil.Hygiene
	mu     sync.Mutex
	buf    bytes.Buffer
	opened bool
	// probe makes the browser first send a bare GET /callback (no query) to
	// the redirect URI, recording its status in probeStatus.
	probe       bool
	probeStatus int
}

func newBrowser(h *testutil.Hygiene) *browser { return &browser{h: h} }

func (b *browser) Write(p []byte) (int, error) {
	_, _ = b.h.Write(p)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Write(p)
	if b.opened {
		return len(p), nil
	}
	for _, line := range strings.Split(b.buf.String(), "\n") {
		if strings.Contains(line, "authorize") && strings.HasPrefix(line, "http") {
			b.opened = true
			go b.open(line)
			break
		}
	}
	return len(p), nil
}

func (b *browser) open(u string) {
	if b.probe {
		au, _ := url.Parse(u)
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, au.Query().Get("redirect_uri"), nil)
		if resp, err := http.DefaultClient.Do(req); err == nil {
			_ = resp.Body.Close()
			b.mu.Lock()
			b.probeStatus = resp.StatusCode
			b.mu.Unlock()
		}
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, u, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return
	}
	_ = resp.Body.Close()
}

func (b *browser) text() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// runFlow runs consent against f and returns the result as Output encodes it,
// the error and the browser. Every output and error goes through the hygiene harness.
func runFlow(t *testing.T, f *fakeAS, o Options, allowLoopback bool) ([]byte, *browser, error) {
	t.Helper()
	return runFlowProbe(t, f, o, allowLoopback, false)
}

// runFlowProbe is runFlow with the browser's probe setting.
func runFlowProbe(t *testing.T, f *fakeAS, o Options, allowLoopback, probe bool) ([]byte, *browser, error) {
	t.Helper()
	h := testutil.NewHygiene(t)
	h.Register(fakeCode, fakeRefresh, fakeAccess, fakeClientSecret, fakeDCRSecret)
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := newBrowser(h)
	b.probe = probe
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// A plain client that would follow redirects: Run itself must refuse them (S5).
	res, err := Run(ctx, o, Deps{Client: &http.Client{}, Listener: ln, Stderr: b, AllowInsecureLoopback: allowLoopback})
	var out []byte
	if err == nil {
		// The --force encoding, so assertions see every field the result carries.
		out, err = Output(res.Envelope, res.ClientSecret)
	}
	if err != nil {
		h.Capture(err.Error())
	}
	f.mu.Lock()
	if v := f.tokenForm.Get("code_verifier"); v != "" {
		h.Register(v)
	}
	f.mu.Unlock()
	return out, b, err
}

func TestDiscoveryRegisterHappyPath(t *testing.T) {
	f := newFakeAS(t)
	iss := f.issuer()
	f.callbackIss = &iss
	f.issSupported = true
	o := Options{Instance: "readwise", Resource: f.resource(), Register: true}

	out, b, err := runFlow(t, f, o, true)
	if err != nil {
		t.Fatalf("Run: %v\nstderr:\n%s", err, b.text())
	}

	// stdout: exactly one JSON object, the v1 envelope, no client_secret.
	dec := json.NewDecoder(bytes.NewReader(out))
	var m map[string]any
	if err := dec.Decode(&m); err != nil || dec.More() {
		t.Fatalf("stdout is not exactly one JSON object: %v", err)
	}
	env, err := envelope.Decode(out)
	if err != nil {
		t.Fatalf("stdout is not a valid envelope: %v", err)
	}
	if env.Instance != "readwise" || env.Issuer != iss || env.TokenURL != f.srv.URL+"/o/token/" ||
		env.ClientID != "dcr-client-id" || env.RefreshToken != fakeRefresh || strings.Join(env.Scopes, " ") != "data:read" {
		t.Errorf("envelope = %v scopes=%v", env, env.Scopes)
	}
	// stderr: the human text, never the JSON or the token.
	stderr := b.text()
	if strings.Contains(stderr, `"kind"`) || !strings.Contains(stderr, "Open this URL") {
		t.Errorf("stderr = %q", stderr)
	}
	// No credential.scopes: all of scopes_supported is requested, with a note; the
	// token response has no scope member, so no narrowing warning.
	if !strings.Contains(stderr, "No credential.scopes configured; requesting the resource's scopes_supported: data:read") || strings.Contains(stderr, "Warning") {
		t.Errorf("stderr lacks the default-scopes note or warns: %q", stderr)
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	redirectURI := f.authQuery.Get("redirect_uri")
	if !strings.HasPrefix(redirectURI, "http://127.0.0.1:") || !strings.HasSuffix(redirectURI, "/callback") {
		t.Errorf("redirect_uri = %q", redirectURI)
	}
	// DCR: native public client for exactly this redirect URI.
	if f.dcrBody["application_type"] != "native" || f.dcrBody["token_endpoint_auth_method"] != "none" {
		t.Errorf("DCR body = %v", f.dcrBody)
	}
	if uris, _ := f.dcrBody["redirect_uris"].([]any); len(uris) != 1 || uris[0] != redirectURI {
		t.Errorf("DCR redirect_uris = %v, want [%s]", f.dcrBody["redirect_uris"], redirectURI)
	}
	// Authorization request.
	aq := f.authQuery
	if aq.Get("client_id") != "dcr-client-id" || aq.Get("response_type") != "code" ||
		aq.Get("code_challenge_method") != "S256" || aq.Get("resource") != f.resource() || aq.Get("scope") != "data:read" {
		t.Errorf("authorize query = %v", aq)
	}
	// Token request: PKCE pairing, same redirect URI, resource, public client.
	tf := f.tokenForm
	if f.tokenRequests != 1 || tf.Get("grant_type") != "authorization_code" || tf.Get("code") != fakeCode ||
		tf.Get("redirect_uri") != redirectURI || tf.Get("resource") != f.resource() || tf.Get("client_id") != "dcr-client-id" ||
		f.tokenAuth != "" {
		t.Errorf("token requests=%d form=%v auth=%q", f.tokenRequests, tf, f.tokenAuth)
	}
	if v := tf.Get("code_verifier"); len(v) != 43 || pkceChallenge(v) != aq.Get("code_challenge") {
		t.Errorf("code_challenge %q is not base64url(sha256(verifier))", aq.Get("code_challenge"))
	}
	if aq.Get("state") == "" || aq.Get("state") == aq.Get("code_challenge") {
		t.Errorf("state = %q", aq.Get("state"))
	}
}

func TestExplicitOverridesConfidentialClient(t *testing.T) {
	f := newFakeAS(t)
	f.noResourceMetadata = true
	o := Options{
		Instance: "gmail-read", Resource: f.resource(), ClientID: "google-cid", ClientSecret: fakeClientSecret,
		AuthURL: f.srv.URL + "/alt-authorize", TokenURL: f.srv.URL + "/alt-token",
		Scopes:     []string{"https://www.googleapis.com/auth/gmail.readonly"},
		AuthParams: []Param{{"access_type", "offline"}, {"prompt", "consent"}},
	}
	out, b, err := runFlow(t, f, o, true)
	if err != nil {
		t.Fatalf("Run: %v\nstderr:\n%s", err, b.text())
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatal(err)
	}
	if m["client_secret"] != fakeClientSecret || m["token_url"] != o.TokenURL || m["client_id"] != "google-cid" {
		t.Errorf("output = %v", m)
	}
	if _, has := m["issuer"]; has {
		t.Errorf("issuer must be absent without metadata: %v", m["issuer"])
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.altToken != 1 || f.authQuery.Get("access_type") != "offline" || f.authQuery.Get("prompt") != "consent" {
		t.Errorf("alt token=%d authorize=%v", f.altToken, f.authQuery)
	}
	if f.authQuery.Has("resource") || f.tokenForm.Has("resource") {
		t.Error("resource sent although no resource metadata exists")
	}
	user, pass, ok := (&http.Request{Header: http.Header{"Authorization": {f.tokenAuth}}}).BasicAuth()
	if !ok || user != "google-cid" || pass != fakeClientSecret || f.tokenForm.Has("client_secret") {
		t.Errorf("confidential client must use HTTP Basic only: ok=%v form=%v", ok, f.tokenForm)
	}
}

func TestTokenURLOverrideWithDiscovery(t *testing.T) {
	f := newFakeAS(t)
	f.authMethods = []string{"client_secret_post"}
	o := Options{Instance: "todoist", Resource: f.resource(), ClientID: "cid", ClientSecret: fakeClientSecret, TokenURL: f.srv.URL + "/alt-token"}
	out, b, err := runFlow(t, f, o, true)
	if err != nil {
		t.Fatalf("Run: %v\nstderr:\n%s", err, b.text())
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.altToken != 1 || f.tokenRequests != 1 {
		t.Errorf("discovered token endpoint used: alt=%d total=%d", f.altToken, f.tokenRequests)
	}
	if f.tokenAuth != "" || f.tokenForm.Get("client_secret") != fakeClientSecret || f.tokenForm.Get("client_id") != "cid" {
		t.Errorf("post-only server: auth=%q form has secret=%v", f.tokenAuth, f.tokenForm.Has("client_secret"))
	}
	if !bytes.Contains(out, []byte(`"issuer":"`+f.issuer()+`"`)) {
		t.Errorf("issuer missing from output")
	}
}

// Every S8 rejection aborts before the authorization code is redeemed.
func TestRejectionsBeforeRedeem(t *testing.T) {
	evil := "https://evil.example/"
	cases := []struct {
		name   string
		setup  func(*fakeAS, *Options)
		allow  bool
		want   error
		reason string
	}{
		{"issuer mismatch", func(f *fakeAS, _ *Options) { f.issuerOverride = f.srv.URL + "/o" }, true, ErrIssuerMismatch, ""},
		{"resource mismatch", func(f *fakeAS, _ *Options) { f.resourceOverride = f.srv.URL + "/other" }, true, ErrResourceMismatch, ""},
		{"http endpoint without loopback allowance", func(*fakeAS, *Options) {}, false, ErrInsecureEndpoint, ""},
		{"non-loopback http token endpoint", func(f *fakeAS, _ *Options) { f.tokenEndpoint = "http://as.example/token" }, true, ErrInsecureEndpoint, ""},
		{"http credential.token_url", func(_ *fakeAS, o *Options) {
			o.Register, o.ClientID, o.ClientSecret, o.TokenURL = false, "cid", fakeClientSecret, "http://as.example/token"
		}, true, ErrInsecureEndpoint, ""},
		{"no S256", func(f *fakeAS, _ *Options) { f.challengeMethods = []string{"plain"} }, true, ErrDiscovery, ""},
		{"dcr redirect_uris differ", func(f *fakeAS, _ *Options) { f.dcrRedirects = []string{"http://127.0.0.1:1/callback"} }, true, ErrRedirectURIs, ""},
		{"dcr redirect_uris extra", func(f *fakeAS, _ *Options) { f.dcrRedirects = []string{"x", "y"} }, true, ErrRedirectURIs, ""},
		{"state mismatch", func(f *fakeAS, _ *Options) { f.callbackState = "attacker-state" }, true, ErrStateMismatch, ""},
		{"iss mismatch", func(f *fakeAS, _ *Options) { f.callbackIss = &evil }, true, ErrIssMismatch, ""},
		{"iss missing but advertised", func(f *fakeAS, _ *Options) { f.issSupported = true }, true, ErrIssMismatch, ""},
		{"as error sanitized", func(f *fakeAS, _ *Options) { f.callbackError = "access_denied" }, true, ErrAuthorization, "access_denied: deniedINJECTED LOG LINE [31m"},
		{"reserved auth param", func(_ *fakeAS, o *Options) { o.AuthParams = []Param{{"redirect_uri", "https://evil.example/cb"}} }, true, ErrReservedParam, ""},
		{"secret without token url", func(_ *fakeAS, o *Options) { o.Register, o.ClientID, o.ClientSecret = false, "cid", fakeClientSecret }, true, ErrUsage, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAS(t)
			o := Options{Instance: "readwise", Resource: f.resource(), Register: true}
			tc.setup(f, &o)
			out, _, err := runFlow(t, f, o, tc.allow)
			if !errors.Is(err, tc.want) || out != nil {
				t.Fatalf("Run = %q, %v; want %v", out, err, tc.want)
			}
			if tc.reason != "" && !strings.Contains(err.Error(), tc.reason) {
				t.Errorf("error %q does not contain %q", err, tc.reason)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.tokenRequests != 0 {
				t.Errorf("token endpoint saw %d requests, want 0", f.tokenRequests)
			}
		})
	}
}

func TestTokenEndpointFailures(t *testing.T) {
	cases := []struct {
		name   string
		setup  func(*fakeAS)
		want   error
		reason string
	}{
		{"redirect not followed", func(f *fakeAS) { f.tokenRedirect = true }, ErrTokenEndpoint, "redirect"},
		{"missing refresh_token", func(f *fakeAS) { f.tokenBody = `{"access_token":"` + fakeAccess + `","token_type":"Bearer"}` }, ErrNoRefreshToken, ""},
		{"oauth error sanitized", func(f *fakeAS) {
			f.tokenStatus = 400
			f.tokenBody = `{"error":"invalid_grant","error_description":"bad\u001b]0;title\u0007"}`
		}, ErrTokenEndpoint, "HTTP 400: invalid_grant: bad]0;title"},
		{"not json", func(f *fakeAS) { f.tokenBody = "<html>" + fakeRefresh }, ErrTokenEndpoint, "not a valid JSON"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAS(t)
			tc.setup(f)
			o := Options{Instance: "readwise", Resource: f.resource(), Register: true}
			out, _, err := runFlow(t, f, o, true)
			if !errors.Is(err, tc.want) || out != nil {
				t.Fatalf("Run = %q, %v; want %v", out, err, tc.want)
			}
			if !strings.Contains(err.Error(), tc.reason) || strings.ContainsAny(err.Error(), "\x1b\x07") {
				t.Errorf("error %q: want %q and no control characters", err, tc.reason)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.tokenRequests != 1 || f.redirectHits != 0 {
				t.Errorf("token requests=%d redirect target hits=%d", f.tokenRequests, f.redirectHits)
			}
		})
	}
}

func TestDCRSecretIsOutput(t *testing.T) {
	f := newFakeAS(t)
	f.dcrSecret = fakeDCRSecret
	out, _, err := runFlow(t, f, Options{Instance: "readwise", Resource: f.resource(), Register: true}, true)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil || m["client_secret"] != fakeDCRSecret {
		t.Errorf("client_secret from DCR missing: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, _, ok := (&http.Request{Header: http.Header{"Authorization": {f.tokenAuth}}}).BasicAuth(); !ok {
		t.Error("issued client secret not used at the token endpoint")
	}
}

// Google's shape: 9728 lists the root issuer with a slash, 8414 and iss
// spell it without. Discovery tolerates that difference; iss does not.
func TestRootIssuerSlashTolerance(t *testing.T) {
	t.Run("iss equals the metadata spelling", func(t *testing.T) {
		f := newFakeAS(t)
		f.rootIssuer, f.issSupported = true, true
		iss := f.srv.URL
		f.callbackIss = &iss
		out, b, err := runFlow(t, f, Options{Instance: "gmail-read", Resource: f.resource(), Register: true}, true)
		if err != nil {
			t.Fatalf("Run: %v\nstderr:\n%s", err, b.text())
		}
		env, err := envelope.Decode(out)
		if err != nil || env.Issuer != f.srv.URL {
			t.Errorf("envelope issuer = %q, %v; want the 8414 spelling %q", env.Issuer, err, f.srv.URL)
		}
	})
	t.Run("iss with the 9728 slash spelling is rejected", func(t *testing.T) {
		f := newFakeAS(t)
		f.rootIssuer, f.issSupported = true, true
		iss := f.srv.URL + "/"
		f.callbackIss = &iss
		out, _, err := runFlow(t, f, Options{Instance: "gmail-read", Resource: f.resource(), Register: true}, true)
		if !errors.Is(err, ErrIssMismatch) || out != nil {
			t.Fatalf("Run = %q, %v; want ErrIssMismatch", out, err)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.tokenRequests != 0 {
			t.Errorf("token endpoint saw %d requests, want 0", f.tokenRequests)
		}
	})
}

func TestNarrowerGrantRecordsGrantedScopes(t *testing.T) {
	f := newFakeAS(t)
	f.tokenBody = `{"access_token":"` + fakeAccess + `","token_type":"Bearer","refresh_token":"` + fakeRefresh + `","scope":"data:read"}`
	o := Options{Instance: "todoist", Resource: f.resource(), Register: true, Scopes: []string{"data:read", "data:write"}}
	out, b, err := runFlow(t, f, o, true)
	if err != nil {
		t.Fatalf("Run: %v\nstderr:\n%s", err, b.text())
	}
	env, err := envelope.Decode(out)
	if err != nil || strings.Join(env.Scopes, " ") != "data:read" {
		t.Errorf("envelope scopes = %v, %v; want the granted [data:read]", env.Scopes, err)
	}
	if !strings.Contains(b.text(), "Warning: the authorization server granted different scopes than requested (not granted: data:write; not requested: ). The envelope records the granted scopes: data:read.") {
		t.Errorf("stderr lacks the narrower-grant warning: %q", b.text())
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.authQuery.Get("scope") != "data:read data:write" {
		t.Errorf("requested scope = %q", f.authQuery.Get("scope"))
	}
}

func TestStrayCallbackIsIgnored(t *testing.T) {
	f := newFakeAS(t)
	out, b, err := runFlowProbe(t, f, Options{Instance: "readwise", Resource: f.resource(), Register: true}, true, true)
	if err != nil || out == nil {
		t.Fatalf("Run = %q, %v; a bare GET /callback must not settle the run\nstderr:\n%s", out, err, b.text())
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.probeStatus != http.StatusBadRequest {
		t.Errorf("bare GET /callback status = %d, want 400", b.probeStatus)
	}
}

// unixAddrListener reports a non-TCP address.
type unixAddrListener struct{ net.Listener }

func (unixAddrListener) Addr() net.Addr { return &net.UnixAddr{Name: "/x", Net: "unix"} }

func TestNonTCPListenerIsAnError(t *testing.T) {
	h := testutil.NewHygiene(t)
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, err = Run(context.Background(), Options{Instance: "readwise", Resource: "https://mcp.example/mcp", Register: true},
		Deps{Listener: unixAddrListener{ln}, Stderr: h})
	if err == nil || !strings.Contains(err.Error(), "TCP listener") {
		t.Errorf("err = %v, want a TCP listener error", err)
	}
}

// cancelOnURL is a Stderr writer that cancels the run once the authorize URL
// is printed, so the context ends while Run waits for the callback, not
// during discovery.
type cancelOnURL struct {
	h      *testutil.Hygiene
	cancel context.CancelFunc
}

func (c cancelOnURL) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("/o/authorize/")) {
		c.cancel()
	}
	return c.h.Write(p)
}

func TestCallbackWaitEndsWithContext(t *testing.T) {
	h := testutil.NewHygiene(t)
	f := newFakeAS(t)
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Nobody opens the URL; the context ends the wait.
	_, err = Run(ctx, Options{Instance: "readwise", Resource: f.resource(), Register: true}, Deps{Listener: ln, Stderr: cancelOnURL{h, cancel}, AllowInsecureLoopback: true})
	if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "waiting for the authorization callback") {
		t.Errorf("err = %v, want the callback wait cancelled", err)
	}
}

// A grant broader than the request (Google's include_granted_scopes) is
// recorded and the operator is told the exact list to configure.
func TestBroaderGrantWarnsWithGrantedList(t *testing.T) {
	f := newFakeAS(t)
	f.tokenBody = `{"access_token":"` + fakeAccess + `","token_type":"Bearer","refresh_token":"` + fakeRefresh + `","scope":"data:read extra:old"}`
	o := Options{Instance: "todoist", Resource: f.resource(), Register: true, Scopes: []string{"data:read"}}
	out, b, err := runFlow(t, f, o, true)
	if err != nil {
		t.Fatalf("Run: %v\nstderr:\n%s", err, b.text())
	}
	env, err := envelope.Decode(out)
	if err != nil || strings.Join(env.Scopes, " ") != "data:read extra:old" {
		t.Errorf("envelope scopes = %v, %v; want the granted set", env.Scopes, err)
	}
	if !strings.Contains(b.text(), "(not granted: ; not requested: extra:old). The envelope records the granted scopes: data:read extra:old. credential.scopes must list exactly these.") {
		t.Errorf("stderr lacks the broader-grant warning: %q", b.text())
	}
}

// Discovery and registration failures abort before the browser step.
func TestDiscoveryAndRegistrationFailures(t *testing.T) {
	cases := []struct {
		name   string
		setup  func(*fakeAS)
		want   error
		reason string
	}{
		{"no 9728 metadata and no overrides", func(f *fakeAS) { f.noResourceMetadata = true }, ErrDiscovery, "HTTP 404"},
		{"9728 redirect not followed", func(f *fakeAS) { f.metadataRedirect = true }, ErrDiscovery, "redirect (HTTP 302), which is not followed"},
		{"9728 body over the cap", func(f *fakeAS) { f.metadataPad = maxBody }, ErrDiscovery, "response larger than"},
		{"dcr error status", func(f *fakeAS) {
			f.dcrStatus, f.dcrResponse = http.StatusBadRequest, `{"error":"invalid_redirect_uri","error_description":"no\u001b[31m"}`
		}, ErrRegistration, "HTTP 400: invalid_redirect_uri: no[31m"},
		{"dcr without client_id", func(f *fakeAS) { f.dcrResponse = `{"redirect_uris":[]}` }, ErrRegistration, "no client_id"},
		{"dcr redirect not followed", func(f *fakeAS) { f.dcrRedirect = true }, ErrRegistration, "redirect (HTTP 307)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAS(t)
			tc.setup(f)
			out, b, err := runFlow(t, f, Options{Instance: "readwise", Resource: f.resource(), Register: true}, true)
			if !errors.Is(err, tc.want) || out != nil || !strings.Contains(err.Error(), tc.reason) || strings.ContainsAny(err.Error(), "\x1b") {
				t.Fatalf("Run = %q, %v; want %v mentioning %q", out, err, tc.want, tc.reason)
			}
			if strings.Contains(b.text(), "authorize") {
				t.Error("the authorize URL was printed after a discovery or registration failure")
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.redirectHits != 0 || f.tokenRequests != 0 {
				t.Errorf("redirect target hits=%d token requests=%d, want 0", f.redirectHits, f.tokenRequests)
			}
		})
	}
}

func TestSeveralAuthorizationServersNoted(t *testing.T) {
	f := newFakeAS(t)
	f.extraAS = true
	out, b, err := runFlow(t, f, Options{Instance: "readwise", Resource: f.resource(), Register: true}, true)
	if err != nil || out == nil {
		t.Fatalf("Run: %v", err)
	}
	if !strings.Contains(b.text(), "The resource lists 2 authorization servers; using the first, "+f.issuer()+".") {
		t.Errorf("stderr lacks the several-servers note: %q", b.text())
	}
}

// TestCallbackHandlerAnswers covers each answer of the loopback handler.
func TestCallbackHandlerAnswers(t *testing.T) {
	results := make(chan result, 1)
	h := callbackHandler(Callback{State: "s-1"}, results)
	get := func(method, target string) int {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), method, target, nil))
		if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s %s lacks the no-store/nosniff headers", method, target)
		}
		return rec.Code
	}
	for _, c := range []struct {
		method, target string
		want           int
	}{
		{http.MethodGet, "/other?state=s-1&code=c", http.StatusNotFound},
		{http.MethodPost, "/callback?state=s-1&code=c", http.StatusNotFound},
		{http.MethodGet, "/callback", http.StatusBadRequest},
		{http.MethodGet, "/callback?state=s-1&code=" + fakeCode, http.StatusOK},
		{http.MethodGet, "/callback?state=s-1&code=" + fakeCode, http.StatusConflict},
	} {
		if got := get(c.method, c.target); got != c.want {
			t.Errorf("%s %s = %d, want %d", c.method, c.target, got, c.want)
		}
	}
	if r := <-results; r.err != nil || r.code != fakeCode {
		t.Fatalf("result = %q, %v", r.code, r.err)
	}
	select {
	case r := <-results:
		t.Fatalf("a second result was sent: %v", r)
	default:
	}
}
