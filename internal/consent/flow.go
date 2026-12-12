// ABOUTME: The consent flow's I/O: discovery fetches, dynamic client registration,
// ABOUTME: the loopback callback server, the code exchange, and the result encoding.

package consent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/credential"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/envelope"
)

// DefaultHTTPTimeout bounds each discovery, registration and token request.
const DefaultHTTPTimeout = 30 * time.Second

// maxBody caps every response body consent reads.
const maxBody = 1 << 20

// Deps are the flow's I/O edges.
type Deps struct {
	// Client makes discovery, registration and token requests. Nil means
	// credential.NewTokenClient(DefaultHTTPTimeout). Run never follows
	// redirects with it, and gives it DefaultHTTPTimeout if it has none.
	Client *http.Client
	// Listener is the bound loopback listener for the redirect URI. Run
	// serves /callback on it and closes it when done.
	Listener net.Listener
	// Rand supplies the PKCE verifier and state; nil means crypto/rand.
	Rand io.Reader
	// Stderr receives every human-facing line, including the URL to open.
	Stderr io.Writer
	// AllowInsecureLoopback accepts http endpoints on loopback hosts. Tests
	// set it; it is deliberately not a CLI flag (S8).
	AllowInsecureLoopback bool
}

// flow carries one Run's settled inputs.
type flow struct {
	o      Options
	d      Deps
	client *http.Client
	port   int // the listener's loopback port
}

// Result is what consent obtained: the v1 envelope (seq 0, no rotated_at)
// and the client secret, which is set when the operator supplied one or
// dynamic registration issued one. String, GoString and LogValue redact both.
type Result struct {
	Envelope     envelope.Envelope
	ClientSecret string
}

// String redacts the token and secret.
func (r Result) String() string { return "consent.Result{" + r.Envelope.String() + "}" }

// GoString is String, for %#v.
func (r Result) GoString() string { return r.String() }

// LogValue logs the envelope's binding fields only.
func (r Result) LogValue() slog.Value { return r.Envelope.LogValue() }

// Run performs consent and returns the result. Every S8 check that can fail
// does so before the authorization code is redeemed.
func Run(ctx context.Context, o Options, d Deps) (Result, error) {
	if err := o.Validate(); err != nil {
		return Result{}, err
	}
	if d.Listener == nil || d.Stderr == nil {
		return Result{}, errors.New("consent: Deps.Listener and Deps.Stderr are required")
	}
	defer func() { _ = d.Listener.Close() }()
	addr, ok := d.Listener.Addr().(*net.TCPAddr)
	if !ok {
		return Result{}, fmt.Errorf("consent: Deps.Listener must be a TCP listener, got %s", d.Listener.Addr().Network())
	}
	if d.Rand == nil {
		d.Rand = rand.Reader
	}
	f := &flow{o: o, d: d, client: noRedirectClient(d.Client), port: addr.Port}
	return f.run(ctx)
}

// noRedirectClient copies c (or a default token client) with redirects
// disabled (S5) and a timeout set.
func noRedirectClient(c *http.Client) *http.Client {
	if c == nil {
		c = credential.NewTokenClient(DefaultHTTPTimeout)
	}
	cp := *c
	cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if cp.Timeout == 0 {
		cp.Timeout = DefaultHTTPTimeout
	}
	return &cp
}

// endpoints are the settled authorization server values.
type endpoints struct {
	issuer, authURL, tokenURL, registrationURL string
	tokenAuthMethods                           []string
	issRequired, resourceParam                 bool
}

// run is Run after the inputs are settled.
func (f *flow) run(ctx context.Context) (Result, error) {
	allow := f.d.AllowInsecureLoopback
	for _, e := range [][2]string{{"credential.resource", f.o.Resource}, {"--auth-url", f.o.AuthURL}, {"credential.token_url", f.o.TokenURL}} {
		if e[1] != "" {
			if err := CheckEndpoint(e[0], e[1], allow); err != nil {
				return Result{}, err
			}
		}
	}

	prm, err := f.resourceMetadata(ctx)
	if err != nil {
		return Result{}, err
	}
	ep, err := f.authServer(ctx, prm)
	if err != nil {
		return Result{}, err
	}

	scopes := f.o.Scopes
	if len(scopes) == 0 && prm != nil && len(prm.ScopesSupported) > 0 {
		scopes = prm.ScopesSupported
		f.say("No credential.scopes configured; requesting the resource's scopes_supported: %s", Sanitize(strings.Join(scopes, " ")))
	}
	resource := ""
	if prm != nil || ep.resourceParam {
		resource = f.o.Resource
	}

	redirectURI := fmt.Sprintf("http://127.0.0.1:%d/callback", f.port)

	clientID, clientSecret := f.o.ClientID, f.o.ClientSecret
	if f.o.Register {
		clientID, clientSecret, err = f.register(ctx, ep.registrationURL, redirectURI, scopes)
		if err != nil {
			return Result{}, err
		}
		f.say("Registered client %s", Sanitize(clientID))
	}

	pkce, err := NewPKCE(f.d.Rand)
	if err != nil {
		return Result{}, err
	}
	state, err := NewState(f.d.Rand)
	if err != nil {
		return Result{}, err
	}
	authURL, err := AuthURL(AuthRequest{
		Endpoint: ep.authURL, ClientID: clientID, RedirectURI: redirectURI, Scopes: scopes,
		State: state, Challenge: pkce.Challenge, Resource: resource, Extra: f.o.AuthParams,
	})
	if err != nil {
		return Result{}, err
	}

	cb := Callback{State: state, Issuer: ep.issuer, IssRequired: ep.issRequired}
	f.say("Open this URL in a browser to authorize, then return here:\n\n%s\n", authURL)
	code, err := f.awaitCallback(ctx, cb)
	if err != nil {
		return Result{}, err
	}

	refresh, grantedScope, err := f.exchange(ctx, ep, tokenRequest{
		code: code, verifier: pkce.Verifier, redirectURI: redirectURI,
		clientID: clientID, clientSecret: clientSecret, resource: resource,
	})
	if err != nil {
		return Result{}, err
	}
	granted := scopes
	if g := strings.Fields(grantedScope); len(g) > 0 {
		granted = g
		notGranted, notRequested := missingScopes(scopes, g), missingScopes(g, scopes)
		if len(notGranted)+len(notRequested) > 0 {
			// Serve binds the state to credential.scopes, so the operator
			// needs the exact granted list.
			f.say("Warning: the authorization server granted different scopes than requested (not granted: %s; not requested: %s). The envelope records the granted scopes: %s. credential.scopes must list exactly these.",
				Sanitize(strings.Join(notGranted, " ")), Sanitize(strings.Join(notRequested, " ")), Sanitize(strings.Join(g, " ")))
		}
	}
	f.say("Authorization complete.")
	return Result{
		Envelope: envelope.Envelope{
			Instance: f.o.Instance, Issuer: ep.issuer, TokenURL: ep.tokenURL,
			ClientID: clientID, Scopes: granted, RefreshToken: refresh,
		},
		ClientSecret: clientSecret,
	}, nil
}

// missingScopes returns the scopes in want absent from have, in want's order.
func missingScopes(want, have []string) []string {
	var missing []string
	for _, s := range want {
		if !slices.Contains(have, s) {
			missing = append(missing, s)
		}
	}
	return missing
}

// Output encodes env as a v1 envelope and, when clientSecret is set, adds a
// client_secret member. The result is one JSON object without rotated_at or seq.
func Output(env envelope.Envelope, clientSecret string) ([]byte, error) {
	env.RotatedAt, env.Seq = time.Time{}, 0
	b, err := envelope.Encode(env)
	if err != nil {
		return nil, fmt.Errorf("consent: building the envelope: %w", err)
	}
	if clientSecret == "" {
		return b, nil
	}
	// Encode always yields an object ending in '}', so the member is spliced
	// in before it; the envelope type has no client_secret field by design.
	s, err := json.Marshal(clientSecret)
	if err != nil {
		return nil, fmt.Errorf("consent: encoding client_secret: %w", err)
	}
	var out bytes.Buffer
	out.Write(b[:len(b)-1])
	out.WriteString(`,"client_secret":`)
	out.Write(s)
	out.WriteByte('}')
	return out.Bytes(), nil
}

// resourceMetadata fetches RFC 9728 metadata. A 404 is tolerated only when
// both --auth-url and credential.token_url are given; it then returns nil.
func (f *flow) resourceMetadata(ctx context.Context) (*ResourceMetadata, error) {
	u, err := WellKnownURL(f.o.Resource, ResourceMetadataSuffix)
	if err != nil {
		return nil, err
	}
	status, body, err := f.get(ctx, u)
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound && f.o.AuthURL != "" && f.o.TokenURL != "" {
		f.say("No protected-resource metadata at %s; using --auth-url and credential.token_url.", u)
		return nil, nil
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("%w: GET %s: HTTP %d", ErrDiscovery, u, status)
	}
	m, err := ParseResourceMetadata(body, f.o.Resource, f.d.AllowInsecureLoopback)
	if err != nil {
		return nil, err
	}
	return &m, nil
}

// authServer settles the endpoints: RFC 8414 discovery for the resource's
// first authorization server unless both --auth-url and credential.token_url
// are given, with each overriding its discovered endpoint.
func (f *flow) authServer(ctx context.Context, prm *ResourceMetadata) (endpoints, error) {
	var asID string
	if prm != nil && len(prm.AuthorizationServers) > 0 {
		asID = prm.AuthorizationServers[0]
		if len(prm.AuthorizationServers) > 1 {
			f.say("The resource lists %d authorization servers; using the first, %s.", len(prm.AuthorizationServers), Sanitize(asID))
		}
	}
	ep := endpoints{issuer: asID, authURL: f.o.AuthURL, tokenURL: f.o.TokenURL}
	if f.o.AuthURL != "" && f.o.TokenURL != "" {
		if f.o.Register {
			return endpoints{}, fmt.Errorf("%w: --register needs a registration_endpoint from discovery; drop --auth-url", ErrUsage)
		}
		return ep, nil
	}
	if asID == "" {
		return endpoints{}, fmt.Errorf("%w: the resource names no authorization server; pass --auth-url and set credential.token_url", ErrDiscovery)
	}
	u, err := WellKnownURL(asID, AuthServerMetadataSuffix)
	if err != nil {
		return endpoints{}, err
	}
	status, body, err := f.get(ctx, u)
	if err != nil {
		return endpoints{}, err
	}
	if status != http.StatusOK {
		return endpoints{}, fmt.Errorf("%w: GET %s: HTTP %d", ErrDiscovery, u, status)
	}
	m, err := ParseAuthServerMetadata(body, asID, f.o.Register, f.d.AllowInsecureLoopback)
	if err != nil {
		return endpoints{}, err
	}
	ep.issuer = m.Issuer // the metadata's spelling, which iss and the envelope use
	if ep.authURL == "" {
		ep.authURL = m.AuthorizationEndpoint
	}
	if ep.tokenURL == "" {
		ep.tokenURL = m.TokenEndpoint
	}
	ep.registrationURL = m.RegistrationEndpoint
	ep.tokenAuthMethods = m.TokenEndpointAuthMethodsSupported
	ep.issRequired = m.IssParameterSupported
	ep.resourceParam = m.ResourceParameterSupported
	return ep, nil
}

// get fetches a metadata document and returns its status and capped body.
func (f *flow) get(ctx context.Context, u string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: building request", ErrDiscovery)
	}
	req.Header.Set("Accept", "application/json")
	return f.do(req, ErrDiscovery)
}

// do sends req and returns the status and a body capped at maxBody. A 3xx
// is an error: no request consent makes may be redirected (S5).
func (f *flow) do(req *http.Request, class error) (int, []byte, error) {
	resp, err := f.client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %s %s: transport error", class, req.Method, req.URL.Redacted())
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return 0, nil, fmt.Errorf("%w: %s %s answered with a redirect (HTTP %d), which is not followed", class, req.Method, req.URL.Redacted(), resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %s %s: reading the response failed", class, req.Method, req.URL.Redacted())
	}
	if len(body) > maxBody {
		return 0, nil, fmt.Errorf("%w: %s %s: response larger than %d bytes", class, req.Method, req.URL.Redacted(), maxBody)
	}
	return resp.StatusCode, body, nil
}

// oauthError is the RFC 6749 / RFC 7591 error body.
type oauthError struct {
	Error       string `json:"error"`
	Description string `json:"error_description"`
}

// describe returns a sanitized "error: description" from body, or the status.
func describe(status int, body []byte) string {
	var e oauthError
	if json.Unmarshal(body, &e) == nil && e.Error != "" {
		return fmt.Sprintf("HTTP %d: %s: %s", status, Sanitize(e.Error), Sanitize(e.Description))
	}
	return fmt.Sprintf("HTTP %d", status)
}

// register performs RFC 7591 dynamic registration of a native public client
// for redirectURI and returns the client_id and any client_secret issued.
func (f *flow) register(ctx context.Context, endpoint, redirectURI string, scopes []string) (string, string, error) {
	reqBody := map[string]any{
		"client_name":                "mcp-auth-proxy " + f.o.Instance,
		"redirect_uris":              []string{redirectURI},
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
		"application_type":           "native",
	}
	if len(scopes) > 0 {
		reqBody["scope"] = strings.Join(scopes, " ")
	}
	b, err := json.Marshal(reqBody)
	if err != nil {
		return "", "", fmt.Errorf("%w: encoding the request", ErrRegistration)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(b))
	if err != nil {
		return "", "", fmt.Errorf("%w: building request", ErrRegistration)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	status, body, err := f.do(req, ErrRegistration)
	if err != nil {
		return "", "", err
	}
	if status != http.StatusCreated && status != http.StatusOK {
		return "", "", fmt.Errorf("%w: %s", ErrRegistration, describe(status, body))
	}
	var resp struct {
		ClientID     string   `json:"client_id"`
		ClientSecret string   `json:"client_secret"`
		RedirectURIs []string `json:"redirect_uris"`
	}
	if err := json.Unmarshal(body, &resp); err != nil || resp.ClientID == "" {
		return "", "", fmt.Errorf("%w: response has no client_id", ErrRegistration)
	}
	if len(resp.RedirectURIs) != 1 || resp.RedirectURIs[0] != redirectURI {
		return "", "", ErrRedirectURIs
	}
	return resp.ClientID, resp.ClientSecret, nil
}

// result is one callback's outcome.
type result struct {
	code string
	err  error
}

// awaitCallback serves /callback on the listener and returns the validated
// code of the first GET /callback carrying state, code or error (or the ctx
// error). That first authorization response settles the run, valid or not;
// later ones get 409. A request carrying none of the three (a stray local
// probe) gets 400 and is ignored, so it cannot abort the run.
func (f *flow) awaitCallback(ctx context.Context, cb Callback) (string, error) {
	results := make(chan result, 1)
	srv := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		Handler:           callbackHandler(cb, results),
	}
	go func() { _ = srv.Serve(f.d.Listener) }()
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx) // a fresh context: shutdown must outlive a cancelled ctx.
	}()
	select {
	case r := <-results:
		return r.code, r.err
	case <-ctx.Done():
		return "", fmt.Errorf("consent: waiting for the authorization callback: %w", ctx.Err())
	}
}

// callbackHandler serves GET /callback: the first request carrying state,
// code or error is checked against cb and its result sent on results (which
// must have room for one); later ones get 409, a request carrying none of the
// three gets 400 and is ignored, and any other path or method gets 404.
func callbackHandler(cb Callback, results chan<- result) http.Handler {
	var once sync.Once
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Path != "/callback" || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		if !q.Has("state") && !q.Has("code") && !q.Has("error") {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, "Not an authorization response; still waiting.\n")
			return
		}
		code, err := cb.Check(q)
		first := false
		once.Do(func() { results <- result{code, err}; first = true })
		switch {
		case !first:
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, "This authorization was already handled.\n")
		case err != nil:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, "Authorization failed. See the terminal for details.\n")
		default:
			_, _ = io.WriteString(w, "Authorization received. You can close this tab.\n")
		}
	})
}

// tokenRequest holds the authorization code grant values.
type tokenRequest struct {
	code, verifier, redirectURI, clientID, clientSecret, resource string
}

// exchange redeems the code at the token endpoint and returns the refresh
// token and the response's scope member ("" when absent: RFC 6749 section
// 5.1 omits it when the grant equals the request). A confidential client
// authenticates with HTTP Basic unless the server lists only
// client_secret_post.
func (f *flow) exchange(ctx context.Context, ep endpoints, t tokenRequest) (string, string, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {t.code},
		"redirect_uri":  {t.redirectURI},
		"code_verifier": {t.verifier},
	}
	if t.resource != "" {
		form.Set("resource", t.resource)
	}
	basic := t.clientSecret != "" && !postOnly(ep.tokenAuthMethods)
	if !basic {
		form.Set("client_id", t.clientID)
		if t.clientSecret != "" {
			form.Set("client_secret", t.clientSecret)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", "", fmt.Errorf("%w: building request", ErrTokenEndpoint)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if basic {
		// RFC 6749 section 2.3.1: both parts are form-urlencoded first.
		req.SetBasicAuth(url.QueryEscape(t.clientID), url.QueryEscape(t.clientSecret))
	}
	status, body, err := f.do(req, ErrTokenEndpoint)
	if err != nil {
		return "", "", err
	}
	if status != http.StatusOK {
		return "", "", fmt.Errorf("%w: %s", ErrTokenEndpoint, describe(status, body))
	}
	var resp struct {
		RefreshToken string `json:"refresh_token"`
		Scope        string `json:"scope"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", "", fmt.Errorf("%w: response is not a valid JSON object", ErrTokenEndpoint)
	}
	if resp.RefreshToken == "" {
		return "", "", fmt.Errorf("%w (Google needs --auth-param access_type=offline --auth-param prompt=consent)", ErrNoRefreshToken)
	}
	return resp.RefreshToken, resp.Scope, nil
}

// postOnly reports whether methods allow client_secret_post but not
// client_secret_basic.
func postOnly(methods []string) bool {
	hasBasic, hasPost := false, false
	for _, m := range methods {
		hasBasic = hasBasic || m == "client_secret_basic"
		hasPost = hasPost || m == "client_secret_post"
	}
	return hasPost && !hasBasic
}

// say writes one human-facing line to stderr.
func (f *flow) say(format string, args ...any) {
	_, _ = fmt.Fprintf(f.d.Stderr, format+"\n", args...)
}
