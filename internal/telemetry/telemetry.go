// ABOUTME: OTLP/HTTP export of traces, metrics and logs: provider setup, the slog
// ABOUTME: bridge, inbound trace-context extraction and ordered shutdown.

// Package telemetry is the only package that imports OpenTelemetry. It turns
// obs.Observer events into spans and metrics, bridges slog records to OTel
// logs, and exports all three over OTLP/HTTP. Exporters run in the
// background behind batching processors that drop data when their queues
// are full, so a slow or absent collector never delays a request or /readyz.
//
// Every attribute is one of the request log line's fields, and every value
// comes from a bounded set: configured provider names and route prefixes,
// obs method and tool labels, fixed decisions, refresh classes and HTTP
// statuses.
package telemetry

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"

	"go.opentelemetry.io/contrib/bridges/otelslog"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
)

// scope names the tracer, meter and logger.
const scope = "github.com/dhruvbaldawa/mcp-auth-proxy"

// Telemetry owns the trace, metric and log providers. Observer,
// ObserveReady and LogHandler feed them; Shutdown flushes and stops them.
type Telemetry struct {
	tp   *sdktrace.TracerProvider
	mp   *sdkmetric.MeterProvider
	lp   *sdklog.LoggerProvider
	inst instruments

	mu        sync.Mutex
	readiness []readiness
}

// readiness is one provider's readiness check for the ready gauge.
type readiness struct {
	provider attribute.KeyValue
	ready    func() bool
}

// New starts OTLP/HTTP exporters for cfg's endpoint (signals at
// <endpoint>/v1/traces, /v1/metrics and /v1/logs), sending headers with
// every export. Nothing is sent until there is data; a collector that is
// down only produces export errors in the background.
func New(ctx context.Context, cfg config.Telemetry, headers map[string]string, version string) (*Telemetry, error) {
	spans, err := otlptracehttp.New(ctx,
		otlptracehttp.WithEndpointURL(cfg.Endpoint+"/v1/traces"), otlptracehttp.WithHeaders(headers))
	if err != nil {
		return nil, fmt.Errorf("telemetry: trace exporter: %w", err)
	}
	metrics, err := otlpmetrichttp.New(ctx,
		otlpmetrichttp.WithEndpointURL(cfg.Endpoint+"/v1/metrics"), otlpmetrichttp.WithHeaders(headers))
	if err != nil {
		return nil, fmt.Errorf("telemetry: metric exporter: %w", err)
	}
	logs, err := otlploghttp.New(ctx,
		otlploghttp.WithEndpointURL(cfg.Endpoint+"/v1/logs"), otlploghttp.WithHeaders(headers))
	if err != nil {
		return nil, fmt.Errorf("telemetry: log exporter: %w", err)
	}
	// The batch processors drop the oldest data when full instead of blocking.
	return build(version,
		sdktrace.NewBatchSpanProcessor(spans),
		sdkmetric.NewPeriodicReader(metrics),
		sdklog.NewBatchProcessor(logs))
}

// build wires the three providers to the given processors and reader (OTLP
// in New, in-memory in tests) and creates the metric instruments.
func build(version string, spans sdktrace.SpanProcessor, metrics sdkmetric.Reader, logs sdklog.Processor) (*Telemetry, error) {
	res := resource.NewSchemaless(
		attribute.String("service.name", "mcp-auth-proxy"),
		attribute.String("service.version", version),
	)
	t := &Telemetry{
		tp: sdktrace.NewTracerProvider(sdktrace.WithResource(res), sdktrace.WithSpanProcessor(spans)),
		mp: sdkmetric.NewMeterProvider(sdkmetric.WithResource(res), sdkmetric.WithReader(metrics)),
		lp: sdklog.NewLoggerProvider(sdklog.WithResource(res), sdklog.WithProcessor(logs)),
	}
	inst, err := newInstruments(t.mp.Meter(scope))
	if err != nil {
		return nil, errors.Join(err, t.Shutdown(context.Background()))
	}
	t.inst = inst
	if _, err := t.mp.Meter(scope).RegisterCallback(t.observeReady, inst.ready); err != nil {
		return nil, errors.Join(fmt.Errorf("telemetry: registering the ready gauge: %w", err), t.Shutdown(context.Background()))
	}
	return t, nil
}

// ObserveReady adds provider to the mcp_auth_proxy.ready gauge, which calls
// ready at every metric collection. provider must be a configured provider
// name, so the label stays bounded.
func (t *Telemetry) ObserveReady(provider string, ready func() bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.readiness = append(t.readiness, readiness{attribute.String(keyProvider, provider), ready})
}

// observeReady is the ready gauge's callback: 1 or 0 for every provider
// added by ObserveReady.
func (t *Telemetry) observeReady(_ context.Context, o metric.Observer) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, r := range t.readiness {
		v := int64(0)
		if r.ready() {
			v = 1
		}
		o.ObserveInt64(t.inst.ready, v, metric.WithAttributes(r.provider))
	}
	return nil
}

// LogHandler returns an slog handler that emits records as OTel logs,
// carrying the trace and span ids of the record's context.
func (t *Telemetry) LogHandler() slog.Handler {
	return otelslog.NewHandler(scope, otelslog.WithLoggerProvider(t.lp))
}

// ExtractTraceContext is a middleware that honours an inbound W3C
// traceparent (and tracestate): request spans become its children. Nothing
// is propagated upstream, because the proxy builds outbound headers from an
// allowlist and its transport injects no trace context.
func ExtractTraceContext(next http.Handler) http.Handler {
	prop := propagation.TraceContext{}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(prop.Extract(r.Context(), propagation.HeaderCarrier(r.Header))))
	})
}

// Shutdown flushes and stops traces, metrics and logs in turn; serve calls
// it after the server has drained and logged its last line. It returns when
// all are done or ctx ends, joining their errors.
func (t *Telemetry) Shutdown(ctx context.Context) error {
	return errors.Join(t.tp.Shutdown(ctx), t.mp.Shutdown(ctx), t.lp.Shutdown(ctx))
}

// CheckEnv refuses any OTEL_EXPORTER_OTLP*_HEADERS variable in environ
// (os.Environ form). The OTLP exporters would merge such headers into every
// export, and secrets belong in telemetry.headers_file, not the environment.
// The error names the variable, never its value.
func CheckEnv(environ []string) error {
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(name, "OTEL_EXPORTER_OTLP") && strings.HasSuffix(name, "_HEADERS") {
			return fmt.Errorf("environment variable %s is set; put exporter headers in telemetry.headers_file instead", name)
		}
	}
	return nil
}
