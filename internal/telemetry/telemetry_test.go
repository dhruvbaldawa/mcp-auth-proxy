// ABOUTME: Tests for OTel export: span attributes and trace context, bounded labels,
// ABOUTME: refresh/rotation metrics, log trace ids, secret hygiene, collector failure isolation.

package telemetry

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/credential"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/testutil"
)

const (
	inboundTrace  = "4bf92f3577b34da6a3ce929d0e0e4736"
	inboundParent = "00f067aa0ba902b7"
)

// spanNamed returns the single span named name.
func spanNamed(t *testing.T, spans tracetest.SpanStubs, name string) tracetest.SpanStub {
	t.Helper()
	var found []tracetest.SpanStub
	for _, s := range spans {
		if s.Name == name {
			found = append(found, s)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d spans named %q, want 1", len(found), name)
	}
	return found[0]
}

func TestSpansCarryPlannedAttributesAndInboundParent(t *testing.T) {
	m := newMemTelemetry(t)
	up := newUpstream(t)
	h := serveProxy(t, m.Telemetry, slog.New(m.LogHandler()), up.srv.URL, []string{"search"})

	status := call(t, h, "/mcp", "tools/call", "search", func(r *http.Request) {
		r.Header.Set("Traceparent", "00-"+inboundTrace+"-"+inboundParent+"-01")
		r.Header.Set("Tracestate", "vendor=opaque")
	})
	if status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}
	spans := m.spans.GetSpans()
	req, ups := spanNamed(t, spans, "request"), spanNamed(t, spans, "upstream")

	if got := req.SpanContext.TraceID().String(); got != inboundTrace {
		t.Fatalf("request span trace id = %s, want the inbound %s", got, inboundTrace)
	}
	if got := req.Parent.SpanID().String(); got != inboundParent || !req.Parent.IsRemote() {
		t.Fatalf("request span parent = %s (remote %v), want the inbound %s", got, req.Parent.IsRemote(), inboundParent)
	}
	if req.SpanKind != trace.SpanKindServer || ups.SpanKind != trace.SpanKindClient {
		t.Fatalf("span kinds = %v, %v", req.SpanKind, ups.SpanKind)
	}
	wantReq := []attribute.KeyValue{
		attribute.String("provider", "alpha"), attribute.String("route", "/mcp"),
		attribute.String("method", "tools/call"), attribute.String("tool", "search"),
		attribute.String("decision", "forwarded"), attribute.Int("status", 200),
	}
	if got := attribute.NewSet(req.Attributes...); !got.Equals(ptr(attribute.NewSet(wantReq...))) || len(req.Attributes) != len(wantReq) {
		t.Fatalf("request span attributes = %v, want exactly %v", req.Attributes, wantReq)
	}
	if ups.Parent.SpanID() != req.SpanContext.SpanID() {
		t.Fatal("upstream span is not a child of the request span")
	}
	wantUp := []attribute.KeyValue{attribute.String("provider", "alpha"), attribute.String("route", "/mcp"), attribute.Int("upstream_status", 200)}
	if got := attribute.NewSet(ups.Attributes...); !got.Equals(ptr(attribute.NewSet(wantUp...))) || len(ups.Attributes) != len(wantUp) {
		t.Fatalf("upstream span attributes = %v, want exactly %v", ups.Attributes, wantUp)
	}

	// No trace context reaches the upstream.
	seen := up.seen()
	if len(seen) != 1 {
		t.Fatalf("upstream saw %d requests", len(seen))
	}
	for _, name := range []string{"Traceparent", "Tracestate", "Baggage"} {
		if v := seen[0].Values(name); len(v) != 0 {
			t.Fatalf("upstream received %s: %v", name, v)
		}
	}

	// The request log line carries the request span's ids.
	var line *sdklog.Record
	for _, r := range m.logs.snapshot() {
		if r.Body().AsString() == "request" {
			line = &r
		}
	}
	if line == nil {
		t.Fatal("no exported request log record")
	}
	if line.TraceID().String() != inboundTrace || line.SpanID() != req.SpanContext.SpanID() {
		t.Fatalf("log record trace/span = %s/%s, want %s/%s", line.TraceID(), line.SpanID(), inboundTrace, req.SpanContext.SpanID())
	}
	var logKeys []string
	line.WalkAttributes(func(kv attribute.KeyValue) bool { logKeys = append(logKeys, string(kv.Key)); return true })
	wantLog := []string{"provider", "route", "method", "tool", "decision", "status", "upstream_status", "latency_ms"}
	if !slices.Equal(logKeys, wantLog) {
		t.Fatalf("log record attributes = %v, want %v", logKeys, wantLog)
	}
}

func TestRequestWithoutTraceparentIsARoot(t *testing.T) {
	m := newMemTelemetry(t)
	up := newUpstream(t)
	h := serveProxy(t, m.Telemetry, slog.New(m.LogHandler()), up.srv.URL, nil)
	if status := call(t, h, "/mcp", "tools/list", "", nil); status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}
	req := spanNamed(t, m.spans.GetSpans(), "request")
	if req.Parent.IsValid() {
		t.Fatalf("request span has parent %s, want a root span", req.Parent.SpanID())
	}
	if len(up.seen()) != 1 || up.seen()[0].Get("Traceparent") != "" {
		t.Fatal("upstream received a traceparent")
	}
}

func TestLabelsStayBoundedUnderRandomNames(t *testing.T) {
	m := newMemTelemetry(t)
	up := newUpstream(t)
	h := serveProxy(t, m.Telemetry, slog.New(slog.DiscardHandler), up.srv.URL, []string{"search"})
	random := func() string {
		b := make([]byte, 8)
		_, _ = rand.Read(b)
		return hex.EncodeToString(b)
	}
	for range 1000 {
		call(t, h, "/mcp", "tools/call", "tool-"+random(), nil) // denied: not in allow_tools
		call(t, h, "/all", "tools/call", "tool-"+random(), nil) // allowed: every tool
		call(t, h, "/mcp", "method/"+random(), "", nil)         // denied method
	}
	call(t, h, "/mcp", "tools/call", "search", nil)

	allowedTool := map[string]bool{"": true, "search": true, "_other": true}
	allowedMethod := map[string]bool{"_denied": true}
	for _, mth := range config.DefaultAllowMethods {
		allowedMethod[mth] = true
	}
	series := map[string]bool{}
	for _, p := range m.collect(t, "mcp_auth_proxy.requests") {
		series[p.attrs] = true
		for _, kv := range strings.Split(p.attrs, ",") {
			k, v, _ := strings.Cut(kv, "=")
			if (k == "tool" && !allowedTool[v]) || (k == "method" && !allowedMethod[v]) {
				t.Fatalf("unbounded label %s=%q in series %s", k, v, p.attrs)
			}
		}
	}
	// /mcp denied tool, /all other tool, /mcp denied method, /mcp search.
	if len(series) != 4 {
		t.Fatalf("%d request series after 3001 requests, want 4: %v", len(series), series)
	}
	for _, s := range m.spans.GetSpans() {
		for _, kv := range s.Attributes {
			if (kv.Key == "tool" && !allowedTool[kv.Value.AsString()]) || (kv.Key == "method" && !allowedMethod[kv.Value.AsString()]) {
				t.Fatalf("unbounded span attribute %s=%q", kv.Key, kv.Value.AsString())
			}
		}
	}
}

func TestRefreshRotationAndReadinessMetrics(t *testing.T) {
	m := newMemTelemetry(t)
	tokenEndpoint := func(status int, body string) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	rotating := tokenEndpoint(http.StatusOK, `{"access_token":"`+fakeAccess+`","token_type":"Bearer","expires_in":3600,"refresh_token":"`+fakeRotated+`"}`)
	revoked := tokenEndpoint(http.StatusBadRequest, `{"error":"invalid_grant"}`)

	newSource := func(provider, tokenURL string) *credential.OAuth2 {
		return credential.NewOAuth2(config.OAuth2{TokenURL: tokenURL, ClientID: "cid", AuthStyle: config.AuthStyleParams}, "", fakeRefresh, credential.Deps{
			OnRotate: func(string) error { return nil },
			Observer: m.Observer(provider),
		})
	}
	todoist, readwise := newSource("todoist", rotating), newSource("readwise", revoked)
	keyed, keyless := credential.NewStatic(config.Static{Header: "X-Api-Key", Format: "{{value}}"}, fakeStatic), credential.NewStatic(config.Static{}, "")
	for name, src := range map[string]credential.Source{"todoist": todoist, "readwise": readwise, "keyed": keyed, "keyless": keyless} {
		m.ObserveReady(name, src.Ready)
	}
	// Before any mint, both oauth2 providers already have a series: 0.
	if got := m.collect(t, "mcp_auth_proxy.ready"); !slices.Contains(got, point{"provider=todoist", 0}) {
		t.Fatalf("ready before the first mint = %v, want todoist 0", got)
	}
	if err := todoist.Mint(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := readwise.Mint(context.Background()); !errors.Is(err, credential.ErrInvalidGrant) {
		t.Fatalf("Mint error = %v, want invalid_grant", err)
	}

	checks := []struct {
		metric string
		want   []point
	}{
		{"mcp_auth_proxy.token.refreshes", []point{
			{"class=invalid_grant,forced=false,provider=readwise", 1},
			{"class=ok,forced=false,provider=todoist", 1},
		}},
		{"mcp_auth_proxy.token.rotations", []point{{"persisted=true,provider=todoist", 1}}},
		// A startup failure and a static provider without a key report 0;
		// a static provider with a key reports 1 without ever changing.
		{"mcp_auth_proxy.ready", []point{
			{"provider=keyed", 1}, {"provider=keyless", 0}, {"provider=readwise", 0}, {"provider=todoist", 1},
		}},
	}
	for _, c := range checks {
		got := m.collect(t, c.metric)
		slices.SortFunc(got, func(a, b point) int { return strings.Compare(a.attrs, b.attrs) })
		if !slices.Equal(got, c.want) {
			t.Fatalf("%s = %v, want %v", c.metric, got, c.want)
		}
	}

}

// otlpTelemetry starts a real OTLP Telemetry against c with the fake auth header.
func otlpTelemetry(t *testing.T, c *collector) *Telemetry {
	t.Helper()
	tel, err := New(context.Background(), config.Telemetry{Endpoint: c.srv.URL}, map[string]string{"Authorization": "Bearer " + fakeOTLPAuth}, "test")
	if err != nil {
		t.Fatal(err)
	}
	return tel
}

func TestExportedDataHoldsNoSecrets(t *testing.T) {
	hy := testutil.NewHygiene(t)
	hy.Register(fakeInbound, fakeStatic, fakeOTLPAuth)
	c := newCollector(t, false)
	tel := otlpTelemetry(t, c)
	up := newUpstream(t)
	log := slog.New(slog.NewMultiHandler(hy.Handler(), tel.LogHandler()))
	h := serveProxy(t, tel, log, up.srv.URL, []string{"search"})

	call(t, h, "/mcp", "tools/call", "search", nil)
	call(t, h, "/mcp", "tools/call", "delete", nil)
	call(t, h, "/mcp", "tools/list", "", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+fakeStatic) })
	if err := tel.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	paths, headers, bodies := c.exports()
	for _, want := range []string{"/v1/traces", "/v1/metrics", "/v1/logs"} {
		if !slices.Contains(paths, want) {
			t.Fatalf("collector got %v, want an export to %s", paths, want)
		}
	}
	for i, hdr := range headers {
		if hdr.Get("Authorization") != "Bearer "+fakeOTLPAuth {
			t.Fatalf("export %d to %s lacks the headers_file Authorization header", i, paths[i])
		}
	}
	all := bytes.Join(bodies, []byte("\n"))
	// The scan is only meaningful if the payloads are what we think they are.
	for _, want := range []string{"mcp_auth_proxy.requests", "upstream", "forwarded", "unauthorized", "alpha"} {
		if !bytes.Contains(all, []byte(want)) {
			t.Fatalf("exported data lacks %q", want)
		}
	}
	_, _ = hy.Write(all)
}

func TestHangingCollectorDoesNotSlowRequests(t *testing.T) {
	c := newCollector(t, true)
	tel := otlpTelemetry(t, c)
	up := newUpstream(t)
	h := serveProxy(t, tel, slog.New(tel.LogHandler()), up.srv.URL, nil)
	ready := func() time.Duration {
		start := time.Now()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/readyz", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("/readyz = %d", rec.Code)
		}
		return time.Since(start)
	}

	// Fill a batch, then wait until an export is stuck in the collector.
	for range 600 {
		call(t, h, "/mcp", "tools/list", "", nil)
	}
	deadline := time.Now().Add(10 * time.Second)
	for paths, _, _ := c.exports(); len(paths) == 0; paths, _, _ = c.exports() {
		if time.Now().After(deadline) {
			t.Fatal("no export reached the collector")
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Enough requests to overflow the span and log queues while exports hang.
	var slowest time.Duration
	for range 3000 {
		start := time.Now()
		if status := call(t, h, "/mcp", "tools/list", "", nil); status != http.StatusOK {
			t.Fatalf("status = %d", status)
		}
		slowest = max(slowest, time.Since(start))
	}
	slowest = max(slowest, ready())
	if slowest > 500*time.Millisecond {
		t.Fatalf("slowest request took %v with a hanging collector", slowest)
	}

	// Shutdown gives up at its deadline instead of waiting for the collector.
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_ = tel.Shutdown(ctx)
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("Shutdown took %v past a 200ms deadline", took)
	}
}

func TestCheckEnv(t *testing.T) {
	const secret = "fake-env-otlp-header-secret-8899"
	refused := []string{
		"OTEL_EXPORTER_OTLP_HEADERS", "OTEL_EXPORTER_OTLP_TRACES_HEADERS",
		"OTEL_EXPORTER_OTLP_METRICS_HEADERS", "OTEL_EXPORTER_OTLP_LOGS_HEADERS",
	}
	for _, name := range refused {
		err := CheckEnv([]string{"PATH=/bin", name + "=Authorization=" + secret})
		if err == nil || !strings.Contains(err.Error(), name) || strings.Contains(err.Error(), secret) {
			t.Fatalf("CheckEnv(%s) = %v, want an error naming the variable but not its value", name, err)
		}
	}
	allowed := []string{"PATH=/bin", "OTEL_EXPORTER_OTLP_ENDPOINT=https://x", "OTEL_SERVICE_NAME=x", "MY_OTEL_EXPORTER_OTLP_HEADERS_NOTE=1", "OTEL_EXPORTER_OTLP_HEADERS_FILE=/x"}
	if err := CheckEnv(allowed); err != nil {
		t.Fatalf("CheckEnv(%v) = %v, want nil", allowed, err)
	}
}

func ptr[T any](v T) *T { return &v }

func TestUpstreamFailureLogCarriesTraceID(t *testing.T) {
	m := newMemTelemetry(t)
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close() // connections are refused
	h := serveProxy(t, m.Telemetry, slog.New(m.LogHandler()), dead.URL, nil)
	status := call(t, h, "/mcp", "tools/list", "", func(r *http.Request) {
		r.Header.Set("Traceparent", "00-"+inboundTrace+"-"+inboundParent+"-01")
	})
	if status != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", status)
	}
	var bodies []string
	for _, r := range m.logs.snapshot() {
		bodies = append(bodies, r.Body().AsString())
		if r.Body().AsString() == "upstream request failed" && r.TraceID().String() != inboundTrace {
			t.Fatalf("upstream failure log trace id = %q, want %s", r.TraceID(), inboundTrace)
		}
	}
	if !slices.Contains(bodies, "upstream request failed") {
		t.Fatalf("exported log records %v lack the upstream failure", bodies)
	}
}
