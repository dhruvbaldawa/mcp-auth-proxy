// ABOUTME: Test helpers: in-memory exporters, metric point extraction, a fake
// ABOUTME: upstream and OTLP collector, and a proxy wired to the Telemetry under test.

package telemetry

import (
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"go.opentelemetry.io/otel/attribute"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/credential"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/proxy"
)

// Fake secrets; long enough for the hygiene registry.
const (
	fakeInbound  = "fake-inbound-token-telemetry-1a2b"
	fakeStatic   = "fake-upstream-api-key-telemetry-3c4d"
	fakeOTLPAuth = "fake-collector-auth-telemetry-5e6f"
	fakeRefresh  = "fake-refresh-token-telemetry-7a8b"
	fakeRotated  = "fake-rotated-refresh-telemetry-9c0d"
	fakeAccess   = "fake-access-token-telemetry-1e2f"
)

// memLogs is a log exporter that keeps every exported record.
type memLogs struct {
	mu      sync.Mutex
	records []sdklog.Record
}

func (m *memLogs) Export(_ context.Context, rs []sdklog.Record) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range rs {
		m.records = append(m.records, r.Clone())
	}
	return nil
}

func (*memLogs) Shutdown(context.Context) error   { return nil }
func (*memLogs) ForceFlush(context.Context) error { return nil }

func (m *memLogs) snapshot() []sdklog.Record {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.records)
}

// memTelemetry is a Telemetry over synchronous in-memory exporters.
type memTelemetry struct {
	*Telemetry
	spans   *tracetest.InMemoryExporter
	metrics *sdkmetric.ManualReader
	logs    *memLogs
}

func newMemTelemetry(t *testing.T) *memTelemetry {
	t.Helper()
	m := &memTelemetry{spans: tracetest.NewInMemoryExporter(), metrics: sdkmetric.NewManualReader(), logs: &memLogs{}}
	tel, err := build("test", sdktrace.NewSimpleSpanProcessor(m.spans), m.metrics, sdklog.NewSimpleProcessor(m.logs))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tel.Shutdown(context.Background()) })
	m.Telemetry = tel
	return m
}

// point is one metric data point: its attributes as "k=v,..." and its value.
type point struct {
	attrs string
	value float64
}

// collect returns every data point of metric name.
func (m *memTelemetry) collect(t *testing.T, name string) []point {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := m.metrics.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	var pts []point
	for _, sm := range rm.ScopeMetrics {
		for _, md := range sm.Metrics {
			if md.Name != name {
				continue
			}
			switch d := md.Data.(type) {
			case metricdata.Sum[int64]:
				for _, p := range d.DataPoints {
					pts = append(pts, point{encode(p.Attributes), float64(p.Value)})
				}
			case metricdata.Gauge[int64]:
				for _, p := range d.DataPoints {
					pts = append(pts, point{encode(p.Attributes), float64(p.Value)})
				}
			case metricdata.Histogram[float64]:
				for _, p := range d.DataPoints {
					pts = append(pts, point{encode(p.Attributes), float64(p.Count)})
				}
			default:
				t.Fatalf("metric %s has unexpected type %T", name, md.Data)
			}
		}
	}
	return pts
}

// encode renders an attribute set as sorted "k=v" pairs.
func encode(s attribute.Set) string {
	kvs := s.ToSlice()
	out := make([]string, len(kvs))
	for i, kv := range kvs {
		out[i] = string(kv.Key) + "=" + kv.Value.String()
	}
	return strings.Join(out, ",")
}

// keys returns the sorted attribute keys of kvs.
func keys(kvs []attribute.KeyValue) []string {
	out := make([]string, len(kvs))
	for i, kv := range kvs {
		out[i] = string(kv.Key)
	}
	slices.Sort(out)
	return out
}

// upstream is a fake MCP server answering every POST with an empty JSON-RPC
// result, recording the request headers it saw.
type upstream struct {
	srv     *httptest.Server
	mu      sync.Mutex
	headers []http.Header
}

func newUpstream(t *testing.T) *upstream {
	t.Helper()
	u := &upstream{}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.headers = append(u.headers, r.Header.Clone())
		u.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *upstream) seen() []http.Header {
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.Clone(u.headers)
}

// serveProxy returns the proxy handler for one static provider "alpha" with
// routes /mcp (allowTools; nil allows every tool) and /all (every tool) to
// up, reporting to tel and logging to log, wrapped as serve wraps it.
func serveProxy(t *testing.T, tel *Telemetry, log *slog.Logger, up string, allowTools []string) http.Handler {
	t.Helper()
	st := config.Static{Header: "X-Api-Key", Format: config.ValuePlaceholder}
	route := func(prefix string, allow []string) config.Route {
		return config.Route{Prefix: prefix, Upstream: up, AllowMethods: slices.Clone(config.DefaultAllowMethods), AllowTools: allow}
	}
	p := proxy.Provider{
		Config: config.Provider{
			Name:       "alpha",
			Credential: config.Credential{Type: config.CredentialStatic, Static: &st},
			Routes:     []config.Route{route("/mcp", allowTools), route("/all", nil)},
		},
		InboundToken: fakeInbound,
		Credential:   credential.NewStatic(st, fakeStatic),
		Observer:     tel.Observer("alpha"),
	}
	h, err := proxy.New([]proxy.Provider{p}, proxy.Deps{Logger: log})
	if err != nil {
		t.Fatal(err)
	}
	return ExtractTraceContext(h)
}

// call sends a JSON-RPC message for method (and tool, for tools/call) to path
// through h with the inbound token, applying edit, and returns the status.
func call(t *testing.T, h http.Handler, path, method, tool string, edit func(*http.Request)) int {
	t.Helper()
	body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":%q}`, method)
	if tool != "" {
		body = fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":%q,"params":{"name":%q,"arguments":{}}}`, method, tool)
	}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+fakeInbound)
	req.Header.Set("Content-Type", "application/json")
	if edit != nil {
		edit(req)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

// collector is a fake OTLP/HTTP collector. It records each export's path,
// headers and (decompressed) body, and blocks every export while hang is set
// until release is closed or the request is abandoned.
type collector struct {
	srv     *httptest.Server
	hang    bool
	release chan struct{}

	mu      sync.Mutex
	paths   []string
	headers []http.Header
	bodies  [][]byte
}

func newCollector(t *testing.T, hang bool) *collector {
	t.Helper()
	c := &collector{hang: hang, release: make(chan struct{})}
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body io.Reader = r.Body
		if r.Header.Get("Content-Encoding") == "gzip" {
			zr, err := gzip.NewReader(r.Body)
			if err != nil {
				http.Error(w, "bad gzip", http.StatusBadRequest)
				return
			}
			body = zr
		}
		b, _ := io.ReadAll(body)
		c.mu.Lock()
		c.paths = append(c.paths, r.URL.Path)
		c.headers = append(c.headers, r.Header.Clone())
		c.bodies = append(c.bodies, b)
		c.mu.Unlock()
		if c.hang {
			select {
			case <-c.release:
			case <-r.Context().Done():
			}
		}
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(func() {
		c.unblock()
		c.srv.Close()
	})
	return c
}

// unblock releases hanging exports; safe to call more than once.
func (c *collector) unblock() {
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-c.release:
	default:
		close(c.release)
	}
}

func (c *collector) exports() (paths []string, headers []http.Header, bodies [][]byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.paths), slices.Clone(c.headers), slices.Clone(c.bodies)
}
