// ABOUTME: Builds the proxy's http.Handler from config by composing small
// ABOUTME: middlewares, health endpoints and one reverse proxy per route.

// Package proxy is the inbound HTTP side of mcp-auth-proxy. New composes
// recover, request logging, a concurrency cap, bearer auth, exact route
// matching, an HTTP method gate, a header gate and a body cap in front of one
// httputil.ReverseProxy per route. The reverse proxy builds the outbound
// request from an allowlist (S3), and its transport is wrapped by a decorator
// that injects the upstream credential only for the route's own origin (S5)
// and retries once after a forced refresh when the upstream answers 401.
//
// This is the skeleton: there is no JSON-RPC policy yet, so cmd refuses to
// serve it without --skeleton-no-policy.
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

// Deps are the proxy's I/O edges; zero values get defaults.
type Deps struct {
	// Credential is applied to every upstream request. Required.
	Credential credential.Source
	// Rotation feeds /readyz; nil reports rotated=false, persisted=false.
	Rotation RotationState
	// Transport sends upstream requests; nil means NewUpstreamTransport().
	Transport http.RoundTripper
	// Observer receives request and upstream events; nil means obs.Nop.
	Observer obs.Observer
	// Logger receives one line per request; nil discards.
	Logger *slog.Logger
	// Now is the latency clock; nil means time.Now.
	Now func() time.Time
	// MaxConcurrent caps in-flight proxied requests; 0 means DefaultMaxConcurrent.
	MaxConcurrent int
}

// New returns the handler for cfg. inboundToken is the bearer callers must
// present. It fails when a static credential header is one the proxy forwards
// or controls, since injecting it would override caller or framing headers.
func New(cfg config.Config, inboundToken string, d Deps) (http.Handler, error) {
	if d.Credential == nil {
		return nil, errors.New("proxy: Deps.Credential is required")
	}
	if inboundToken == "" {
		return nil, errors.New("proxy: inbound token is empty")
	}
	if cfg.Credential.Type == config.CredentialStatic {
		if h := http.CanonicalHeaderKey(cfg.Credential.Static.Header); reservedHeaders[h] {
			return nil, fmt.Errorf("proxy: credential.header %q is a header the proxy forwards or controls", h)
		}
	}
	if d.Rotation == nil {
		d.Rotation = func() (bool, bool) { return false, false }
	}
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

	routes := make(map[string]http.Handler, 2*len(cfg.Routes))
	for _, rt := range cfg.Routes {
		up, err := url.Parse(rt.Upstream)
		if err != nil {
			return nil, fmt.Errorf("proxy: route %s: upstream: %w", rt.Prefix, err)
		}
		h := chain(newReverseProxy(rt, up, d),
			gateMethod(rt.AllowGetStream),
			gateHeaders,
			capBody,
		)
		h = routed(rt.Prefix, d.Observer, h)
		routes[rt.Prefix] = h
		routes[rt.Prefix+"/"] = h
	}
	want := sha256.Sum256([]byte(inboundToken))
	proxied := chain(dispatch(routes), requireBearer(want), limit(d.MaxConcurrent))

	ready := readyz(d.Credential, d.Rotation)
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

// readyz is 200 only while the credential is ready, else 503, with a JSON
// body {ready, rotated, persisted}.
func readyz(cred credential.Source, rot RotationState) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		rotated, persisted := rot()
		ready := cred.Ready()
		body, _ := json.Marshal(struct {
			Ready     bool `json:"ready"`
			Rotated   bool `json:"rotated"`
			Persisted bool `json:"persisted"`
		}{ready, rotated, persisted})
		w.Header().Set("Content-Type", "application/json")
		if !ready {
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
	route    string
	decision string
	status   int
	upstream int

	obs    obs.Observer
	obsCtx context.Context
}

// request returns the Observer's bounded labels (the route is a configured
// prefix); method and tool stay empty until JSON-RPC parsing exists.
func (r *record) request() obs.Request {
	return obs.Request{Route: r.route}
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
