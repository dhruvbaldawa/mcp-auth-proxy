// ABOUTME: The proxy's small inbound middlewares: panic recovery, the request
// ABOUTME: log line, concurrency cap, bearer auth, provider check, method, header and body gates.

package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strings"
	"time"
)

// recoverPanics turns a handler panic into the fixed 500 body; the panic value
// and stack are never written or logged. http.ErrAbortHandler (ReverseProxy's
// way to abort a broken stream) is re-raised so the server drops the connection.
func recoverPanics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			v := recover()
			if v == nil {
				return
			}
			rec := recordFrom(r.Context())
			if v == http.ErrAbortHandler { //nolint:errorlint // ErrAbortHandler is a sentinel panic value, compared as net/http does.
				if rec.decision == "" || rec.decision == decisionForwarded {
					rec.decision = "aborted"
				}
				panic(v)
			}
			if rec.status != 0 {
				// Headers are out; all that's left is to drop the connection.
				rec.decision = failPanic.decision
				panic(http.ErrAbortHandler)
			}
			failPanic.write(w, r)
		}()
		next.ServeHTTP(w, r)
	})
}

// logRequests writes one JSON line per request (the provider whose inbound
// token was presented, route, method, tool, decision, status, upstream
// status, latency; never headers, bodies or credentials) and reports the end
// of routed requests to the Observer.
func logRequests(log *slog.Logger, now func() time.Time) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := now()
			rec := &record{}
			sw := &statusWriter{ResponseWriter: w, rec: rec}
			defer func() {
				latency := now().Sub(start)
				if rec.obsCtx != nil {
					rec.obs.RequestEnd(rec.obsCtx, rec.request(), rec.decision, rec.status, latency)
				}
				log.LogAttrs(r.Context(), slog.LevelInfo, "request",
					slog.String("provider", rec.provider),
					slog.String("route", truncate(rec.route)),
					slog.String("method", truncate(rec.method)),
					slog.String("tool", truncate(rec.tool)),
					slog.String("decision", rec.decision),
					slog.Int("status", rec.status),
					slog.Int("upstream_status", rec.upstream),
					slog.Int64("latency_ms", latency.Milliseconds()),
				)
			}()
			next.ServeHTTP(sw, r.WithContext(context.WithValue(r.Context(), recordKey{}, rec)))
		})
	}
}

// statusWriter records the status sent to the caller. Unwrap lets
// http.ResponseController (used by ReverseProxy to flush) reach the real writer.
type statusWriter struct {
	http.ResponseWriter
	rec *record
}

// WriteHeader records the first status and forwards it.
func (w *statusWriter) WriteHeader(code int) {
	if w.rec.status == 0 {
		w.rec.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

// Write records an implicit 200 and forwards the bytes.
func (w *statusWriter) Write(b []byte) (int, error) {
	if w.rec.status == 0 {
		w.rec.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// Unwrap returns the underlying writer.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// limit allows at most n requests through at once; the rest get 503 at once
// instead of queueing. GET requests (long-lived SSE streams) have a budget of
// n of their own, so open streams can never starve POSTs.
func limit(n int) func(http.Handler) http.Handler {
	calls, streams := make(chan struct{}, n), make(chan struct{}, n)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sem := calls
			if r.Method == http.MethodGet {
				sem = streams
			}
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
				next.ServeHTTP(w, r)
			default:
				failOverloaded.write(w, r)
			}
		})
	}
}

// authenticate admits a request carrying exactly one Authorization header
// whose Bearer token's SHA-256 digest equals one provider's, and records that
// provider for requireProvider. Every digest is compared in constant time,
// with no early exit (S12). Missing, malformed, unknown or repeated
// Authorization gets 401.
func authenticate(tokens map[[sha256.Size]byte]string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			vals := r.Header.Values("Authorization")
			if len(vals) != 1 {
				failUnauthorized.write(w, r)
				return
			}
			scheme, token, ok := strings.Cut(vals[0], " ")
			got := sha256.Sum256([]byte(token))
			provider := ""
			for want, name := range tokens {
				if subtle.ConstantTimeCompare(got[:], want[:]) == 1 {
					provider = name
				}
			}
			if !ok || !strings.EqualFold(scheme, "Bearer") || provider == "" {
				failUnauthorized.write(w, r)
				return
			}
			recordFrom(r.Context()).provider = provider
			next.ServeHTTP(w, r)
		})
	}
}

// requireProvider lets a request through only when the inbound token it
// presented belongs to provider name, the owner of the route (S10); another
// provider's token gets 401.
func requireProvider(name string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if recordFrom(r.Context()).provider != name {
			failUnauthorized.write(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// gateMethod forwards POST and DELETE, GET only when the route allows the
// stream, and answers every other HTTP method 405 with an Allow header.
func gateMethod(allowGet bool) func(http.Handler) http.Handler {
	allow := "POST, DELETE"
	if allowGet {
		allow = "GET, POST, DELETE"
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost, r.Method == http.MethodDelete,
				r.Method == http.MethodGet && allowGet:
				next.ServeHTTP(w, r)
			default:
				w.Header().Set("Allow", allow)
				failMethod.write(w, r)
			}
		})
	}
}

// gateHeaders rejects a request that repeats any header the proxy forwards
// (S3), and a POST whose Content-Type is not application/json (charset, if
// given, utf-8) or that has any Content-Encoding (S1): the policy gate must
// read the same bytes the upstream would decode.
func gateHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, name := range forwardedRequestHeaders {
			if len(r.Header.Values(name)) > 1 {
				failHeader.write(w, r)
				return
			}
		}
		if r.Method == http.MethodPost && !isJSON(r.Header.Get("Content-Type")) {
			failContentType.write(w, r)
			return
		}
		if r.Method == http.MethodPost && len(r.Header.Values("Content-Encoding")) > 0 {
			failReqEncoding.write(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// isJSON reports whether a Content-Type value is application/json with no
// parameter other than charset=utf-8.
func isJSON(v string) bool {
	mt, params, err := mime.ParseMediaType(v)
	if err != nil || mt != "application/json" {
		return false
	}
	for k, p := range params {
		if k != "charset" || !strings.EqualFold(p, "utf-8") {
			return false
		}
	}
	return true
}

// capBody buffers a POST body of at most MaxBody bytes so a 401 retry can
// resend it; a larger one gets 413 and nothing is forwarded. GET and DELETE
// are forwarded with an empty body whatever the caller sent.
func capBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.TransferEncoding = nil
		if r.Method != http.MethodPost {
			r.Body, r.ContentLength, r.GetBody = http.NoBody, 0, nil
			next.ServeHTTP(w, r)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBody))
		if err != nil {
			if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
				failTooLarge.write(w, r)
			} else {
				failBody.write(w, r)
			}
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
		next.ServeHTTP(w, r)
	})
}
