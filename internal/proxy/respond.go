// ABOUTME: Response transforms: S4 type and encoding rules, S7 size and idle caps,
// ABOUTME: tools/list filtering of JSON and SSE replies, and the S11 reflection guard.

package proxy

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/credential"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/policy"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/sse"
)

// Response limits (S7).
const (
	// MaxResponse caps a JSON response body (after gzip decoding) and one SSE
	// line and event; a larger one gets 502, or aborts a stream.
	MaxResponse = 4 << 20
	// DefaultStreamIdle is how long an upstream response body may send nothing
	// before the proxy cuts it.
	DefaultStreamIdle = 5 * time.Minute
)

// Media types relayed to the caller (S4).
const (
	mediaJSON = "application/json"
	mediaSSE  = "text/event-stream"
)

// transformBody replaces res.Body, whose headers filterResponse has already
// checked, with what the caller may see. Every JSON-RPC message, whatever
// method it answers and whether it came on a POST or a GET stream, goes
// through policy.FilterToolsList, so a tools/list result reaches the caller
// filtered however it is framed. Every byte relayed is scanned for the
// credential (S11).
//
// A gzip body is decoded first, so encoding can't hide a message from the
// filter. A JSON body is read whole (at most MaxResponse bytes), so any
// failure is a clean 502. An SSE body is transformed event by event in a
// goroutine and each event is relayed before the next is read; a failure after
// the headers went out aborts the stream. A 2xx body that is neither JSON nor
// SSE gets 502; any other status with such a body is relayed with no body, so
// protocol signals such as 404 (session expired) and 405 (no GET stream) keep
// working without relaying upstream-chosen content.
func transformBody(res *http.Response, rt config.Route, guard *reflectionGuard, idle time.Duration, gz bool) error {
	kind, ok := bodyKind(res)
	if !ok && res.StatusCode >= 200 && res.StatusCode < 300 {
		// A body of unknown length (chunked) may still be empty, as in a 202
		// to a notification; only one that has a byte is of the wrong type.
		if res.ContentLength > 0 {
			return &upstreamError{failRespType}
		}
		empty, err := emptyBody(res.Body, idle, gz)
		if err != nil {
			return err
		}
		if !empty {
			return &upstreamError{failRespType}
		}
	}
	if kind == "" {
		_ = res.Body.Close()
		res.Body, res.ContentLength = http.NoBody, 0
		res.Header.Del("Content-Type")
		return nil
	}
	res.Header.Set("Content-Type", kind)
	body := newIdleReader(res.Body, idle)
	var r io.Reader = body
	if gz {
		r = &lazyGzip{r: body}
	}
	if kind == mediaJSON {
		defer func() { _ = body.Close() }()
		b, err := filterJSON(r, rt, guard)
		if err != nil {
			return err
		}
		res.Body, res.ContentLength = io.NopCloser(bytes.NewReader(b)), int64(len(b))
		return nil
	}
	res.Body, res.ContentLength = stream(r, body, rt, guard, recordFrom(res.Request.Context())), -1
	return nil
}

// bodyKind returns the media type the caller will be sent for res's body: ""
// for no body, mediaJSON or mediaSSE. It reports false for a body of any
// other type.
func bodyKind(res *http.Response) (string, bool) {
	if res.ContentLength == 0 {
		return "", true
	}
	ct := res.Header.Get("Content-Type")
	for _, mt := range []string{mediaJSON, mediaSSE} {
		if isMediaType(ct, mt) {
			return mt, true
		}
	}
	return "", false
}

// emptyBody reports whether body, of unknown length, ends before its first
// byte once gzip-decoded when gz is set. It reads at most one decoded byte,
// under the idle clock; a gzip body with no bytes at all counts as empty, and
// any other read failure is returned as an upstreamError.
func emptyBody(body io.ReadCloser, idle time.Duration, gz bool) (bool, error) {
	ir := newIdleReader(body, idle)
	defer ir.timer.Stop()
	var r io.Reader = ir
	if gz {
		r = &lazyGzip{r: ir}
	}
	n, err := io.ReadFull(r, make([]byte, 1))
	switch {
	case n == 1:
		return false, nil
	case errors.Is(err, io.EOF):
		return true, nil
	}
	return false, asUpstreamError(err)
}

// isMediaType reports whether a Content-Type value is mt with no parameter
// other than charset=utf-8.
func isMediaType(v, mt string) bool {
	got, params, err := mime.ParseMediaType(v)
	if err != nil || got != mt {
		return false
	}
	for k, p := range params {
		if k != "charset" || !strings.EqualFold(p, "utf-8") {
			return false
		}
	}
	return true
}

// gzipped reports whether the Content-Encoding values say gzip (decoded by
// the proxy) rather than nothing or identity; any other encoding, or more
// than one, is an error (S4).
func gzipped(values []string) (bool, error) {
	switch {
	case len(values) == 0:
		return false, nil
	case len(values) > 1:
		return false, &upstreamError{failEncoding}
	}
	switch strings.ToLower(strings.TrimSpace(values[0])) {
	case "identity":
		return false, nil
	case "gzip", "x-gzip":
		return true, nil
	}
	return false, &upstreamError{failEncoding}
}

// filterJSON reads one JSON reply from r (at most MaxResponse bytes), filters
// it and checks it for the credential, returning the bytes to relay.
func filterJSON(r io.Reader, rt config.Route, guard *reflectionGuard) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxResponse+1))
	switch {
	case err != nil:
		return nil, asUpstreamError(err)
	case len(b) > MaxResponse:
		return nil, &upstreamError{failRespTooLarge}
	}
	if len(bytes.TrimSpace(b)) > 0 {
		if b, err = policy.FilterToolsList(rt, b); err != nil {
			return nil, &upstreamError{failRespBad}
		}
	}
	if guard.reflected(b) {
		return nil, &upstreamError{failReflection}
	}
	return b, nil
}

// stream starts the goroutine that transforms the SSE body read from r and
// returns the body ReverseProxy relays. Each event's data is filtered, each
// serialized event is checked for the credential, and an event is written to
// the pipe (and so flushed to the caller) before the next one is read.
// upstream is closed when the caller's body is.
func stream(r io.Reader, upstream io.Closer, rt config.Route, guard *reflectionGuard, rec *record) io.ReadCloser {
	pr, pw := io.Pipe()
	done := make(chan struct{})
	filter := func(ev sse.Event) (sse.Event, error) {
		if ev.Data == "" {
			return ev, nil
		}
		out, err := policy.FilterToolsList(rt, []byte(ev.Data))
		if err != nil {
			return ev, &upstreamError{failRespBad}
		}
		ev.Data = string(out)
		return ev, nil
	}
	emit := func(b []byte) error {
		if guard.reflected(b) {
			return &upstreamError{failReflection}
		}
		_, err := pw.Write(b)
		return err
	}
	run := func() {
		defer close(done)
		// recoverPanics can't see this goroutine: a panic here would kill the
		// process, so it becomes a cut stream logged as a panic instead.
		defer func() {
			if recover() != nil {
				_ = pw.CloseWithError(&upstreamError{failPanic})
			}
		}()
		err := sse.Transform(r, sse.Limits{MaxLine: MaxResponse, MaxEvent: MaxResponse}, filter, emit)
		if errors.Is(err, sse.ErrLineTooLong) || errors.Is(err, sse.ErrEventTooLarge) {
			err = &upstreamError{failRespTooLarge}
		} else if err != nil {
			err = asUpstreamError(err)
		}
		_ = pw.CloseWithError(err) // nil closes with io.EOF
	}
	return &streamBody{pr: pr, upstream: upstream, done: done, rec: rec, run: run}
}

// streamBody is the caller-facing side of a transformed SSE stream. Reads run
// on the handler goroutine, so it, not the transform goroutine, records why a
// stream was cut on the request record.
//
// The transform goroutine starts on the first Read, not in ModifyResponse:
// reading the upstream body to EOF updates res.Trailer, which ReverseProxy
// reads between ModifyResponse and its first Read.
type streamBody struct {
	pr       *io.PipeReader
	upstream io.Closer
	done     chan struct{}
	rec      *record
	run      func()
	start    sync.Once
}

// Read starts the transform if needed and relays transformed bytes,
// recording the decision of an upstreamError.
func (s *streamBody) Read(p []byte) (int, error) {
	s.start.Do(func() { go s.run() })
	n, err := s.pr.Read(p)
	if ue, ok := errors.AsType[*upstreamError](err); ok {
		s.rec.decision = ue.f.decision
	}
	return n, err
}

// Close stops the transform: closing the pipe fails its next write and
// closing the upstream body fails its pending read. It returns once the
// goroutine has exited, or at once if it never started.
func (s *streamBody) Close() error {
	s.start.Do(func() { close(s.done) })
	_ = s.pr.Close()
	err := s.upstream.Close()
	<-s.done
	return err
}

// asUpstreamError returns err's upstreamError, or the generic upstream failure.
func asUpstreamError(err error) error {
	if ue, ok := errors.AsType[*upstreamError](err); ok {
		return ue
	}
	return &upstreamError{failUpstream}
}

// idleReader closes the wrapped body when it delivers no bytes for idle (S7);
// the pending read then fails with the upstream_idle failure.
type idleReader struct {
	r     io.ReadCloser
	idle  time.Duration
	timer *time.Timer
	fired atomic.Bool
}

// newIdleReader starts the idle clock on r.
func newIdleReader(r io.ReadCloser, idle time.Duration) *idleReader {
	ir := &idleReader{r: r, idle: idle}
	ir.timer = time.AfterFunc(idle, func() {
		ir.fired.Store(true)
		_ = r.Close()
	})
	return ir
}

// Read reads from the body and restarts the idle clock on progress.
func (ir *idleReader) Read(p []byte) (int, error) {
	n, err := ir.r.Read(p)
	if n > 0 {
		ir.timer.Reset(ir.idle)
	}
	if err != nil && ir.fired.Load() {
		err = &upstreamError{failIdle}
	}
	return n, err
}

// Close stops the idle clock and closes the body.
func (ir *idleReader) Close() error {
	ir.timer.Stop()
	return ir.r.Close()
}

// lazyGzip decodes gzip from r, reading the gzip header on the first Read so
// that nothing blocks before the response headers are relayed.
type lazyGzip struct {
	r io.Reader
	z *gzip.Reader
}

// Read returns decoded bytes.
func (l *lazyGzip) Read(p []byte) (int, error) {
	if l.z == nil {
		z, err := gzip.NewReader(l.r)
		if err != nil {
			return 0, err
		}
		l.z = z
	}
	return l.z.Read(p)
}

// reflectionGuard checks relayed bytes for the route credential's current
// needles. It rebuilds its policy.Reflector only when the needle set changes
// (a rotation), so escaped forms are computed once per set, and a stream that
// outlives a rotation is scanned for the new token too.
type reflectionGuard struct {
	cred credential.Source
	cur  atomic.Pointer[policy.Reflector]
}

// reflected reports whether b contains one of the credential's needles.
func (g *reflectionGuard) reflected(b []byte) bool {
	needles := g.cred.Needles()
	r := g.cur.Load()
	if r == nil || !r.For(needles) {
		r = policy.NewReflector(needles)
		g.cur.Store(r)
	}
	return r.Reflected(b)
}
