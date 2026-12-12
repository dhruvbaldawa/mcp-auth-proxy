// ABOUTME: Builds the proxy's http.Handler for N providers by composing small
// ABOUTME: middlewares, health endpoints and one reverse proxy per route.

// Package proxy is the inbound HTTP side of mcp-auth-proxy. New composes
// recover, request logging, a concurrency cap, bearer auth (which identifies
// the caller's provider), exact route matching, a provider check, an HTTP
// method gate, a header gate, a body cap and the JSON-RPC policy gate in
// front of one httputil.ReverseProxy per route. The reverse proxy builds the outbound
// request from an allowlist (S3), and its transport is wrapped by a decorator
// that injects the upstream credential only for the route's own origin (S5)
// and retries once after a forced refresh when the upstream answers 401. Its
// ModifyResponse relays only JSON or SSE, bounded in size and idle time,
// with tools/list results filtered and no echo of the credential (S4, S7, S11).
package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/credential"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/obs"
)

// Limits applied to every instance.
const (
	// MaxBody is the largest request body forwarded; a larger one gets 413.
	MaxBody = 1 << 20
	// DefaultMaxConcurrent caps in-flight proxied requests; more get 503.
	DefaultMaxConcurrent = 64
	// MaxLoggedName is the longest route, method or tool name logged (S12).
	MaxLoggedName = 128
)

// RotationState reports whether the refresh token was rotated and whether the
// latest rotated token was persisted, for /readyz.
type RotationState func() (rotated, persisted bool)

// Provider is one provider as the proxy serves it: its routes, the inbound
// token that authorizes them (and nothing else, S10), the credential injected
// upstream and its rotation state.
type Provider struct {
	Config config.Provider
	// InboundToken is the bearer callers present for this provider's routes.
	InboundToken string
	// Credential is applied to every upstream request of this provider. Required.
	Credential credential.Source
	// Rotation feeds /readyz; nil reports rotated=false, persisted=false.
	Rotation RotationState
	// Observer receives this provider's request and upstream events, so an
	// exporter can label them by provider; nil means Deps.Observer.
	Observer obs.Observer
}

// Deps are the proxy's I/O edges; zero values get defaults.
type Deps struct {
	// Transport sends upstream requests; nil means NewUpstreamTransport().
	Transport http.RoundTripper
	// Observer receives request and upstream events; nil means obs.Nop.
	Observer obs.Observer
	// Logger receives one line per request; nil discards.
	Logger *slog.Logger
	// Now is the latency clock; nil means time.Now.
	Now func() time.Time
	// MaxConcurrent caps in-flight proxied requests, and separately GET
	// streams; 0 means DefaultMaxConcurrent.
	MaxConcurrent int
	// UserAgent is sent upstream on every request; "" means DefaultUserAgent.
	UserAgent string
	// StreamIdle cuts an upstream response body that sends nothing for this
	// long; 0 means DefaultStreamIdle.
	StreamIdle time.Duration
}

// DefaultUserAgent is sent upstream when Deps.UserAgent is empty; cmd sends
// mcp-auth-proxy/<version>.
const DefaultUserAgent = "mcp-auth-proxy"

// New returns the handler serving providers. It fails when a provider lacks a
// credential or inbound token, when two providers share an inbound token, or
// when a static credential header is one the proxy forwards or controls,
// since injecting it would override caller or framing headers.
func New(providers []Provider, d Deps) (http.Handler, error) {
	if len(providers) == 0 {
		return nil, errors.New("proxy: no providers")
	}
	providers = slices.Clone(providers) // defaults below must not touch the caller's slice
	if d.Transport == nil {
		d.Transport = NewUpstreamTransport()
	}
	if d.Observer == nil {
		d.Observer = obs.Nop{}
	}
	if d.Logger == nil {
		d.Logger = slog.New(slog.DiscardHandler)
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.MaxConcurrent <= 0 {
		d.MaxConcurrent = DefaultMaxConcurrent
	}
	if d.UserAgent == "" {
		d.UserAgent = DefaultUserAgent
	}
	if d.StreamIdle <= 0 {
		d.StreamIdle = DefaultStreamIdle
	}

	tokens := make(map[[sha256.Size]byte]string, len(providers))
	routes := map[string]http.Handler{}
	for i, p := range providers {
		name := p.Config.Name
		switch {
		case p.Credential == nil:
			return nil, fmt.Errorf("proxy: provider %s: credential is required", name)
		case p.InboundToken == "":
			return nil, fmt.Errorf("proxy: provider %s: inbound token is empty", name)
		}
		digest := sha256.Sum256([]byte(p.InboundToken))
		if other, dup := tokens[digest]; dup {
			return nil, fmt.Errorf("proxy: providers %s and %s share an inbound token", other, name)
		}
		tokens[digest] = name
		if c := p.Config.Credential; c.Type == config.CredentialStatic {
			if h := http.CanonicalHeaderKey(c.Static.Header); reservedHeaders[h] {
				return nil, fmt.Errorf("proxy: provider %s: credential.header %q is a header the proxy forwards or controls", name, h)
			}
		}
		if p.Rotation == nil {
			providers[i].Rotation = func() (bool, bool) { return false, false }
		}
		pd := d
		if p.Observer != nil {
			pd.Observer = p.Observer
		}
		for _, rt := range p.Config.Routes {
			up, err := url.Parse(rt.Upstream)
			if err != nil {
				return nil, fmt.Errorf("proxy: route %s: upstream: %w", rt.Prefix, err)
			}
			h := chain(newReverseProxy(rt, up, p.Credential, pd),
				gateMethod(rt.AllowGetStream),
				gateHeaders,
				capBody,
				enforce(rt),
			)
			// routed runs first, so a cross-provider 401 is logged and
			// observed with the route it targeted.
			h = routed(rt.Prefix, pd.Observer, requireProvider(name, h))
			routes[rt.Prefix] = h
			routes[rt.Prefix+"/"] = h
		}
	}
	proxied := chain(dispatch(routes), authenticate(tokens), limit(d.MaxConcurrent))

	ready := readyz(providers)
	// An exact switch, not http.ServeMux: the mux would answer unclean paths
	// such as /mcp// with its own redirect.
	top := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			recordFrom(r.Context()).decision = decisionHealth
			healthz(w, r)
		case "/readyz":
			recordFrom(r.Context()).decision = decisionHealth
			ready.ServeHTTP(w, r)
		default:
			proxied.ServeHTTP(w, r)
		}
	})
	return chain(top, logRequests(d.Logger, d.Now), recoverPanics), nil
}

// chain wraps h in mws; the first middleware listed runs first.
func chain(h http.Handler, mws ...func(http.Handler) http.Handler) http.Handler {
	for i := len(mws) - 1; i >= 0; i-- {
		h = mws[i](h)
	}
	return h
}

// dispatch serves the route registered for the exact request path (prefix or
// prefix/) and 404s anything else.
func dispatch(routes map[string]http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h, ok := routes[r.URL.Path]
		if !ok {
			failNotFound.write(w, r)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// routed records the route on the request record and reports the request to
// the Observer; logRequests reports its end.
func routed(prefix string, o obs.Observer, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := recordFrom(r.Context())
		rec.route = prefix
		rec.obs = o
		rec.obsCtx = o.RequestStart(r.Context(), rec.request())
		next.ServeHTTP(w, r.WithContext(rec.obsCtx))
	})
}

// healthz is liveness: always 200.
func healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, "ok\n")
}

// providerHealth is one provider's entry in the /readyz body. Persisted is
// nil (omitted) until the provider has rotated: before that there is no
// rotated token whose persistence could be reported.
type providerHealth struct {
	Ready     bool  `json:"ready"`
	Rotated   bool  `json:"rotated"`
	Persisted *bool `json:"persisted,omitempty"`
}

// readyz is 200 only while every provider's credential is ready, else 503,
// with a JSON body {ready, providers: {name: {ready, rotated[, persisted]}}};
// persisted appears only once rotated is true.
func readyz(providers []Provider) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		all := true
		each := make(map[string]providerHealth, len(providers))
		for _, p := range providers {
			rotated, persisted := p.Rotation()
			ready := p.Credential.Ready()
			all = all && ready
			ph := providerHealth{Ready: ready, Rotated: rotated}
			if rotated {
				ph.Persisted = &persisted
			}
			each[p.Config.Name] = ph
		}
		body, _ := json.Marshal(struct {
			Ready     bool                      `json:"ready"`
			Providers map[string]providerHealth `json:"providers"`
		}{all, each})
		w.Header().Set("Content-Type", "application/json")
		if !all {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_, _ = w.Write(append(body, '\n'))
	})
}

// failure is a fixed local answer: an HTTP status, the decision logged for
// it, and a fixed JSON-RPC error message. Bodies never carry request data,
// upstream text or error details (S12).
type failure struct {
	status   int
	decision string
	message  string
}

// The proxy's local answers.
var (
	failUnauthorized = failure{http.StatusUnauthorized, "unauthorized", "unauthorized"}
	failNotFound     = failure{http.StatusNotFound, "not_found", "no such route"}
	failMethod       = failure{http.StatusMethodNotAllowed, "method_not_allowed", "HTTP method not allowed"}
	failHeader       = failure{http.StatusBadRequest, "bad_header", "a forwarded header appears more than once"}
	failContentType  = failure{http.StatusUnsupportedMediaType, "bad_content_type", "Content-Type must be application/json"}
	failReqEncoding  = failure{http.StatusUnsupportedMediaType, "bad_content_encoding", "request Content-Encoding is not supported"}
	failBody         = failure{http.StatusBadRequest, "bad_body", "the request body could not be read"}
	failTooLarge     = failure{http.StatusRequestEntityTooLarge, "too_large", "request body too large"}
	failOverloaded   = failure{http.StatusServiceUnavailable, "overloaded", "too many concurrent requests"}
	failPanic        = failure{http.StatusInternalServerError, "panic", "internal error"}

	failCredential     = failure{http.StatusBadGateway, "credential_error", "upstream credential unavailable"}
	failUpstream       = failure{http.StatusBadGateway, "upstream_error", "upstream request failed"}
	failUnauthorizedUp = failure{http.StatusBadGateway, "upstream_unauthorized", "upstream rejected the credential"}
	failRedirect       = failure{http.StatusBadGateway, "upstream_redirect", "upstream redirected"}
	failEncoding       = failure{http.StatusBadGateway, "upstream_encoding", "upstream response encoding not supported"}
	failRespHeader     = failure{http.StatusBadGateway, "upstream_header", "upstream response header repeated"}
	failWrongOrigin    = failure{http.StatusBadGateway, "wrong_origin", "upstream request refused"}
	failRespType       = failure{http.StatusBadGateway, "upstream_content_type", "upstream response type not supported"}
	failRespTooLarge   = failure{http.StatusBadGateway, "upstream_too_large", "upstream response too large"}
	failRespBad        = failure{http.StatusBadGateway, "upstream_bad_reply", "upstream reply could not be filtered"}
	failReflection     = failure{http.StatusBadGateway, "upstream_reflection", "upstream response refused"}
	failIdle           = failure{http.StatusBadGateway, "upstream_idle", "upstream response stalled"}
)

// decisionHealth is logged for /healthz and /readyz.
const decisionHealth = "health"

// jsonRPCErrorCode is the server-error code used in every local error body.
const jsonRPCErrorCode = -32000

// write records the decision and sends the fixed JSON-RPC error body.
func (f failure) write(w http.ResponseWriter, r *http.Request) {
	recordFrom(r.Context()).decision = f.decision
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(f.status)
	_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":null,"error":{"code":`+
		strconv.Itoa(jsonRPCErrorCode)+`,"message":"mcp-auth-proxy: `+f.message+`"}}`+"\n")
}

// record collects what the request log line and Observer report. Middlewares
// fill it through the request context; one request touches it from one
// goroutine at a time (the handler, then the transport it waits on).
type record struct {
	// provider is the provider whose inbound token the caller presented.
	provider string
	route    string
	// method and tool are the caller's names, logged truncated; the labels
	// are their bounded forms for the Observer (obs.MethodLabel, ToolLabel).
	method, methodLabel string
	tool, toolLabel     string
	decision            string
	status              int
	upstream            int

	obs    obs.Observer
	obsCtx context.Context
}

// request returns the Observer's bounded labels: the route is a configured
// prefix, method and tool are labels set by the policy gate (empty before it
// runs, so RequestStart never carries them).
func (r *record) request() obs.Request {
	return obs.Request{Route: r.route, Method: r.methodLabel, Tool: r.toolLabel}
}

type recordKey struct{}

// recordFrom returns the request's record, or a throwaway one outside logRequests.
func recordFrom(ctx context.Context) *record {
	if rec, ok := ctx.Value(recordKey{}).(*record); ok {
		return rec
	}
	return &record{}
}

// truncate cuts s to MaxLoggedName bytes.
func truncate(s string) string {
	if len(s) > MaxLoggedName {
		return s[:MaxLoggedName]
	}
	return s
}
