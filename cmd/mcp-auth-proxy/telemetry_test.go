// ABOUTME: Tests for serve's telemetry wiring: the OTLP header env refusal, export
// ABOUTME: of all three signals per provider, and no exporter goroutines when disabled.

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime/pprof"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// otelGoroutines returns how many goroutines have an OpenTelemetry frame.
func otelGoroutines(t *testing.T) int {
	t.Helper()
	var b bytes.Buffer
	if err := pprof.Lookup("goroutine").WriteTo(&b, 2); err != nil {
		t.Fatal(err)
	}
	n := 0
	for g := range strings.SplitSeq(b.String(), "\n\n") {
		if strings.Contains(g, "go.opentelemetry.io/") {
			n++
		}
	}
	return n
}

func TestServeRefusesOTLPHeaderEnv(t *testing.T) {
	h := newServeHygiene(t)
	const secret = "fake-env-otlp-auth-value-0042"
	h.Register(secret)
	d := defaultServeDeps()
	d.environ = func() []string {
		return []string{"HOME=/x", "OTEL_EXPORTER_OTLP_TRACES_HEADERS=Authorization=" + secret}
	}
	d.listen = func(context.Context, string) (net.Listener, error) { return nil, errors.New("unexpected listen") }
	cfg := staticServeConfig(t, "http://127.0.0.1:9/mcp")
	var stdout bytes.Buffer
	if got := runServe(context.Background(), []string{"--config", cfg}, &stdout, h, d); got != exitError {
		t.Fatalf("exit = %d, want %d", got, exitError)
	}
	if !strings.Contains(h.Output(), "OTEL_EXPORTER_OTLP_TRACES_HEADERS is set; put exporter headers in telemetry.headers_file") {
		t.Fatalf("stderr = %q, want the variable named", h.Output())
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want nothing", stdout.String())
	}
}

func TestServeWithoutTelemetryRunsNoExporters(t *testing.T) {
	h := newServeHygiene(t)
	up, _ := recordingUpstream(t)
	ctx, cancel := context.WithCancel(context.Background())
	code := startServe(ctx, staticServeConfig(t, up.URL+"/mcp"), h, h)
	addr := listenAddr(t, h)
	if status, body := call(t, http.MethodPost, "http://"+addr+"/mcp"); status != http.StatusOK {
		t.Fatalf("POST /mcp = %d %s", status, body)
	}
	if n := otelGoroutines(t); n != 0 {
		t.Fatalf("%d goroutines with OpenTelemetry frames while serving without telemetry, want 0", n)
	}
	stopServe(t, cancel, code)
}

// otlpCollector is a fake OTLP/HTTP collector recording each export's path,
// Authorization header and body.
type otlpCollector struct {
	srv    *httptest.Server
	mu     sync.Mutex
	paths  []string
	auths  []string
	bodies [][]byte
}

func newOTLPCollector(t *testing.T) *otlpCollector {
	t.Helper()
	c := &otlpCollector{}
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.paths, c.auths, c.bodies = append(c.paths, r.URL.Path), append(c.auths, r.Header.Get("Authorization")), append(c.bodies, b)
		c.mu.Unlock()
		w.Header().Set("Content-Type", "application/x-protobuf")
	}))
	t.Cleanup(c.srv.Close)
	return c
}

func (c *otlpCollector) snapshot() ([]string, []string, []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.paths), slices.Clone(c.auths), bytes.Join(c.bodies, []byte("\n"))
}

// TestServeExportsAllSignalsPerProvider runs serve with a telemetry block
// against a fake collector: traces, metrics and logs arrive with the
// headers_file header, labelled by both providers, including the oauth2
// provider's refresh and rotation, and no secret is in the exported data.
func TestServeExportsAllSignalsPerProvider(t *testing.T) {
	h := newServeHygiene(t)
	const otlpAuth = "fake-serve-otlp-auth-0099"
	h.Register(otlpAuth)
	col := newOTLPCollector(t)
	tokens, _ := rotatingTokenEndpoint(t)
	up, _ := recordingUpstream(t)
	o := newOAuthServe(t, tokens.URL, up.URL+"/mcp", serveRefresh)
	headers := writeFile(t, o.dir, "otlp-headers", "Authorization: Bearer "+otlpAuth+"\n")
	cfg, err := os.ReadFile(o.cfg)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, o.dir, "config.yaml", string(cfg)+fmt.Sprintf("telemetry:\n  endpoint: %s\n  headers_file: %s\n", col.srv.URL, headers))

	ctx, cancel := context.WithCancel(context.Background())
	code := startServe(ctx, o.cfg, h, h)
	addr := listenAddr(t, h)
	if status, body := call(t, http.MethodPost, "http://"+addr+"/mcp"); status != http.StatusOK {
		t.Fatalf("POST /mcp = %d %s", status, body)
	}
	if status, body := callWith(serveInbound2, http.MethodPost, "http://"+addr+"/static"); status != http.StatusOK {
		t.Fatalf("POST /static = %d %s", status, body)
	}
	if n := otelGoroutines(t); n == 0 {
		t.Fatal("no goroutines with OpenTelemetry frames while serving with telemetry")
	}
	stopServe(t, cancel, code) // flushes every signal

	paths, auths, all := col.snapshot()
	for _, want := range []string{"/v1/traces", "/v1/metrics", "/v1/logs"} {
		if !slices.Contains(paths, want) {
			t.Fatalf("collector got %v, want an export to %s", paths, want)
		}
	}
	for i, a := range auths {
		if a != "Bearer "+otlpAuth {
			t.Fatalf("export %d to %s lacks the headers_file Authorization header", i, paths[i])
		}
	}
	for _, want := range []string{"readwise", "static", "mcp_auth_proxy.requests", "mcp_auth_proxy.token.refreshes", "mcp_auth_proxy.token.rotations", "mcp_auth_proxy.ready", "token refreshed", "serving"} {
		if !bytes.Contains(all, []byte(want)) {
			t.Fatalf("exported data lacks %q", want)
		}
	}
	h.Capture(string(all))

	// Exporters stop with serve.
	deadline := time.Now().Add(5 * time.Second)
	for otelGoroutines(t) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d goroutines with OpenTelemetry frames after serve returned", otelGoroutines(t))
		}
		time.Sleep(20 * time.Millisecond)
	}
}
