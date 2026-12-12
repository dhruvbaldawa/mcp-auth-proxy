// ABOUTME: The upstream side: per-route ReverseProxy with allowlisted request and
// ABOUTME: response headers, and the credential-injecting, 401-retrying transport.

package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/http/httputil"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/credential"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/obs"
)

// Upstream transport limits (S7).
const (
	dialTimeout           = 10 * time.Second
	tlsHandshakeTimeout   = 10 * time.Second
	responseHeaderTimeout = 2 * time.Minute
	maxResponseHeaderSize = 64 << 10
)

// decisionForwarded is logged when the upstream response was relayed.
const decisionForwarded = "forwarded"

// forwardedRequestHeaders are the only caller headers sent upstream (S3).
// Content-Type is rewritten to application/json and sent with POST only.
var forwardedRequestHeaders = []string{
	"Accept",
	"Content-Type",
	"Mcp-Session-Id",
	"Mcp-Protocol-Version",
	"Mcp-Method",
	"Mcp-Name",
	"Last-Event-Id",
}

// forwardedResponseHeaders are the only upstream headers sent back (S4).
var forwardedResponseHeaders = []string{"Content-Type", "Mcp-Session-Id", "Mcp-Protocol-Version"}

// reservedHeaders can't be a static credential's header: the proxy forwards
// them from the caller or controls them for framing and routing.
var reservedHeaders = func() map[string]bool {
	m := map[string]bool{}
	for _, h := range append(forwardedRequestHeaders,
		"User-Agent", "Host", "Content-Length", "Content-Encoding", "Transfer-Encoding", "Accept-Encoding",
		"Connection", "Keep-Alive", "Proxy-Connection", "Te", "Trailer", "Upgrade",
	) {
		m[http.CanonicalHeaderKey(h)] = true
	}
	return m
}()

// NewUpstreamTransport returns the base transport for upstream requests: proxy
// settings from the environment, normal TLS verification, bounded dial,
// handshake and response-header waits, and no transparent compression, so
// Accept-Encoding never goes upstream and SSE is never gzip-buffered.
func NewUpstreamTransport() *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyFromEnvironment
	tr.DialContext = (&net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}).DialContext
	tr.TLSHandshakeTimeout = tlsHandshakeTimeout
	tr.ResponseHeaderTimeout = responseHeaderTimeout
	tr.MaxResponseHeaderBytes = maxResponseHeaderSize
	tr.DisableCompression = true
	return tr
}

// upstreamError carries the fixed failure an upstream problem maps to.
type upstreamError struct{ f failure }

func (e *upstreamError) Error() string { return "proxy: " + e.f.decision }

// newReverseProxy returns the proxy for one route. Rewrite sends every request
// to exactly up (no path suffix, no query, Host = up's host) with only the
// allowlisted headers and the proxy's User-Agent; ModifyResponse
// (filterResponse) turns redirects and unsupported encodings or types into
// 502s, strips every response header outside the allowlist and filters and
// scans the body; ErrorHandler writes the fixed 502 body and logs a
// transport failure's class. Streams flush on every write. cred is the
// route's provider credential.
func newReverseProxy(rt config.Route, up *url.URL, cred credential.Source, d Deps) http.Handler {
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			u := *up
			pr.Out.URL = &u
			pr.Out.Host = ""
			pr.Out.Header = outboundHeaders(pr.Out.Header, pr.In.Method)
			pr.Out.Header.Set("User-Agent", d.UserAgent)
			pr.Out.TransferEncoding = nil
		},
		Transport: &credentialTransport{
			base:   d.Transport,
			cred:   cred,
			origin: origin(up),
			route:  rt.Prefix,
			obs:    d.Observer,
			now:    d.Now,
		},
		FlushInterval:  -1,
		ModifyResponse: filterResponse(rt, &reflectionGuard{cred: cred}, d.StreamIdle), //nolint:bodyclose // builds the ModifyResponse hook; ReverseProxy owns and closes res.Body.
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			f := failUpstream
			if ue, ok := errors.AsType[*upstreamError](err); ok {
				f = ue.f
			} else {
				// A custom ErrorHandler bypasses ErrorLog; the class carries no
				// request data. The request's context links an exported line to its trace.
				d.Logger.WarnContext(r.Context(), "upstream request failed", "route", truncate(rt.Prefix), "class", upstreamErrorClass(err))
			}
			f.write(w, r)
		},
		ErrorLog: slog.NewLogLogger(d.Logger.Handler(), slog.LevelError),
	}
}

// outboundHeaders keeps only the allowlisted headers from h, which
// ReverseProxy has already cleared of hop-by-hop headers and any header the
// caller named in Connection. Content-Type is normalised for POST and dropped
// otherwise; the bodiless GET and DELETE carry no content headers.
func outboundHeaders(h http.Header, method string) http.Header {
	out := http.Header{}
	for _, name := range forwardedRequestHeaders {
		if v := h.Get(name); v != "" && name != "Content-Type" {
			out.Set(name, v)
		}
	}
	if method == http.MethodPost {
		out.Set("Content-Type", "application/json")
	}
	return out
}

// upstreamErrorClass names the kind of transport failure err is, so an
// upstream outage can be told apart from callers hanging up.
func upstreamErrorClass(err error) string {
	var dnsErr *net.DNSError
	var certErr *tls.CertificateVerificationError
	var recErr tls.RecordHeaderError
	netErr, isNet := errors.AsType[net.Error](err)
	switch {
	case errors.Is(err, context.Canceled):
		return "client_canceled"
	case errors.Is(err, context.DeadlineExceeded), isNet && netErr.Timeout():
		return "timeout"
	case errors.As(err, &dnsErr):
		return "dns"
	case errors.As(err, &certErr), errors.As(err, &recErr):
		return "tls"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "conn_refused"
	default:
		return "other"
	}
}

// filterResponse returns route rt's ModifyResponse. It rejects redirects (S5)
// and any Content-Encoding other than identity or gzip (S4), keeps only the
// allowlisted response headers (each at most once, and none carrying the
// credential, S11), drops trailers, and hands the body to transformBody for
// the type, size, idle, tools/list and reflection rules.
func filterResponse(rt config.Route, guard *reflectionGuard, idle time.Duration) func(*http.Response) error {
	return func(res *http.Response) error {
		if res.StatusCode >= 300 && res.StatusCode < 400 {
			return &upstreamError{failRedirect}
		}
		gz, err := gzipped(res.Header.Values("Content-Encoding"))
		if err != nil {
			return err
		}
		h := http.Header{}
		for _, name := range forwardedResponseHeaders {
			switch v := res.Header.Values(name); len(v) {
			case 0:
			case 1:
				if guard.reflected([]byte(v[0])) {
					return &upstreamError{failReflection}
				}
				h.Set(name, v[0])
			default:
				return &upstreamError{failRespHeader}
			}
		}
		res.Header = h
		res.Trailer = nil
		res.Body = &trailerDropper{ReadCloser: res.Body, res: res}
		if err := transformBody(res, rt, guard, idle, gz); err != nil {
			return err
		}
		recordFrom(res.Request.Context()).decision = decisionForwarded
		return nil
	}
}

// trailerDropper clears res.Trailer once the body is drained: the transport
// fills it in at EOF, after ModifyResponse ran, and ReverseProxy would then
// relay those trailers to the caller.
type trailerDropper struct {
	io.ReadCloser
	res *http.Response
}

// Read reads the body and clears trailers at EOF.
func (t *trailerDropper) Read(p []byte) (int, error) {
	n, err := t.ReadCloser.Read(p)
	if err != nil {
		t.res.Trailer = nil
	}
	return n, err
}

// credentialTransport is the transport decorator that injects the upstream
// credential. It sends only to the route's own origin (scheme, host and port;
// S5), and on an upstream 401 it asks the credential for one gated forced
// refresh and retries once with the buffered body. A second 401, or a refused
// refresh, becomes an error, so the caller gets a 502 and never the upstream's
// challenge.
type credentialTransport struct {
	base   http.RoundTripper
	cred   credential.Source
	origin string
	route  string
	obs    obs.Observer
	now    func() time.Time
}

// RoundTrip sends req upstream with the credential applied; see credentialTransport.
func (t *credentialTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if origin(req.URL) != t.origin {
		return nil, &upstreamError{failWrongOrigin}
	}
	// ReverseProxy's client trace relays 1xx responses, and their headers
	// (Link in 103 Early Hints), straight to the caller; hide it.
	ctx := noTrace{req.Context()}
	res, gen, err := t.send(ctx, req)
	if err != nil || res.StatusCode != http.StatusUnauthorized {
		return res, err
	}
	discard(res)
	switch err := t.cred.ForceRefresh(ctx, gen); {
	case err == nil, errors.Is(err, credential.ErrStaleGeneration):
		// Refreshed now, or already replaced by a concurrent request: retry once.
	case errors.Is(err, credential.ErrNotRefreshable), errors.Is(err, credential.ErrForceRateLimited):
		return nil, &upstreamError{failUnauthorizedUp}
	default:
		return nil, &upstreamError{failCredential}
	}
	res, _, err = t.send(ctx, req)
	if err == nil && res.StatusCode == http.StatusUnauthorized {
		discard(res)
		return nil, &upstreamError{failUnauthorizedUp}
	}
	return res, err
}

// send clones req with a fresh copy of its body, applies the credential and
// sends it, reporting the attempt to the Observer and the request record.
func (t *credentialTransport) send(ctx context.Context, req *http.Request) (*http.Response, credential.Generation, error) {
	out := req.Clone(ctx)
	if req.GetBody != nil {
		body, err := req.GetBody()
		if err != nil {
			return nil, 0, err
		}
		out.Body = body
	}
	gen, err := t.cred.Apply(ctx, out)
	if err != nil {
		return nil, 0, &upstreamError{failCredential}
	}
	uctx := t.obs.UpstreamStart(ctx, t.route)
	start := t.now()
	res, err := t.base.RoundTrip(out.WithContext(uctx))
	status := 0
	if err == nil {
		status = res.StatusCode
	}
	t.obs.UpstreamEnd(uctx, t.route, status, t.now().Sub(start))
	recordFrom(ctx).upstream = status
	return res, gen, err
}

// discard drains a little of an unused response body and closes it.
func discard(res *http.Response) {
	_, _ = io.CopyN(io.Discard, res.Body, 4<<10)
	_ = res.Body.Close()
}

// origin returns u's scheme, lower-cased host and port (the scheme's default
// when absent), the unit credentials are bound to.
func origin(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	port := u.Port()
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return scheme + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// noTrace hides any httptrace.ClientTrace in the wrapped context from the
// transport while keeping its values, deadline and cancellation.
type noTrace struct{ context.Context }

// Value returns the wrapped context's value unless it is a ClientTrace.
func (c noTrace) Value(key any) any {
	v := c.Context.Value(key)
	if _, ok := v.(*httptrace.ClientTrace); ok {
		return nil
	}
	return v
}
