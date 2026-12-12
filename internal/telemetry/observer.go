// ABOUTME: The obs.Observer backed by OTel: request and upstream spans, request,
// ABOUTME: upstream, refresh, rotation and readiness metrics, labelled by provider.

package telemetry

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/obs"
)

// Attribute keys: the request log line's field names.
const (
	keyProvider       = "provider"
	keyRoute          = "route"
	keyMethod         = "method"
	keyTool           = "tool"
	keyDecision       = "decision"
	keyStatus         = "status"
	keyUpstreamStatus = "upstream_status"
	keyClass          = "class"
	keyForced         = "forced"
	keyPersisted      = "persisted"
)

// instruments are the metrics every provider's observer records to.
type instruments struct {
	requests        metric.Int64Counter
	requestDuration metric.Float64Histogram
	upstreamDur     metric.Float64Histogram
	refreshes       metric.Int64Counter
	rotations       metric.Int64Counter
	ready           metric.Int64ObservableGauge
}

// newInstruments creates the metrics on m.
func newInstruments(m metric.Meter) (instruments, error) {
	var i instruments
	var errs [6]error
	i.requests, errs[0] = m.Int64Counter("mcp_auth_proxy.requests",
		metric.WithDescription("Routed requests by provider, route, method, tool, decision and status."), metric.WithUnit("{request}"))
	i.requestDuration, errs[1] = m.Float64Histogram("mcp_auth_proxy.request.duration",
		metric.WithDescription("Routed request latency."), metric.WithUnit("s"))
	i.upstreamDur, errs[2] = m.Float64Histogram("mcp_auth_proxy.upstream.duration",
		metric.WithDescription("Upstream request latency by upstream status (0: transport failure)."), metric.WithUnit("s"))
	i.refreshes, errs[3] = m.Int64Counter("mcp_auth_proxy.token.refreshes",
		metric.WithDescription("Token-endpoint requests by result class."), metric.WithUnit("{refresh}"))
	i.rotations, errs[4] = m.Int64Counter("mcp_auth_proxy.token.rotations",
		metric.WithDescription("Rotated refresh tokens by whether they were persisted."), metric.WithUnit("{rotation}"))
	i.ready, errs[5] = m.Int64ObservableGauge("mcp_auth_proxy.ready",
		metric.WithDescription("1 while the provider's credential is ready, else 0; read at every collection."))
	for _, err := range errs {
		if err != nil {
			return instruments{}, fmt.Errorf("telemetry: creating instruments: %w", err)
		}
	}
	return i, nil
}

// Observer returns the obs.Observer for one provider; provider must be a
// configured provider name, so the label stays bounded.
func (t *Telemetry) Observer(provider string) obs.Observer {
	return &observer{
		tracer:   t.tp.Tracer(scope),
		inst:     t.inst,
		provider: attribute.String(keyProvider, provider),
	}
}

// observer reports one provider's events. It is safe for concurrent use:
// spans travel in contexts and the instruments are concurrency-safe.
type observer struct {
	tracer   trace.Tracer
	inst     instruments
	provider attribute.KeyValue
}

// RequestStart starts the request span, a child of any inbound trace context.
func (o *observer) RequestStart(ctx context.Context, r obs.Request) context.Context {
	ctx, _ = o.tracer.Start(ctx, "request", trace.WithSpanKind(trace.SpanKindServer),
		trace.WithAttributes(o.provider, attribute.String(keyRoute, r.Route)))
	return ctx
}

// RequestEnd completes the request span and records the request metrics.
func (o *observer) RequestEnd(ctx context.Context, r obs.Request, decision string, status int, latency time.Duration) {
	attrs := requestAttrs(o.provider, r, decision, status)
	span := trace.SpanFromContext(ctx)
	span.SetAttributes(attrs...)
	if status >= http.StatusInternalServerError {
		span.SetStatus(codes.Error, decision)
	}
	span.End()
	set := metric.WithAttributeSet(attribute.NewSet(attrs...))
	o.inst.requests.Add(ctx, 1, set)
	o.inst.requestDuration.Record(ctx, latency.Seconds(), set)
}

// UpstreamStart starts the upstream span under the request span.
func (o *observer) UpstreamStart(ctx context.Context, route string) context.Context {
	ctx, _ = o.tracer.Start(ctx, "upstream", trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(o.provider, attribute.String(keyRoute, route)))
	return ctx
}

// UpstreamEnd completes the upstream span and records its latency.
func (o *observer) UpstreamEnd(ctx context.Context, route string, status int, latency time.Duration) {
	attrs := []attribute.KeyValue{o.provider, attribute.String(keyRoute, route), attribute.Int(keyUpstreamStatus, status)}
	span := trace.SpanFromContext(ctx)
	span.SetAttributes(attrs[2])
	if status == 0 || status >= http.StatusInternalServerError {
		span.SetStatus(codes.Error, "upstream failed")
	}
	span.End()
	o.inst.upstreamDur.Record(ctx, latency.Seconds(), metric.WithAttributes(attrs...))
}

// TokenRefresh counts one token-endpoint request.
func (o *observer) TokenRefresh(class string, forced bool) {
	o.inst.refreshes.Add(context.Background(), 1,
		metric.WithAttributes(o.provider, attribute.String(keyClass, class), attribute.Bool(keyForced, forced)))
}

// Rotation counts one rotated refresh token.
func (o *observer) Rotation(persisted bool) {
	o.inst.rotations.Add(context.Background(), 1, metric.WithAttributes(o.provider, attribute.Bool(keyPersisted, persisted)))
}

// Ready does nothing. Readiness is read from each provider's source at
// collection time (Telemetry.ObserveReady); a change event alone would leave
// no series for a provider that is down from boot or never changes (static).
func (*observer) Ready(bool) {}

// requestAttrs returns a finished request's attributes: provider, route,
// method and tool labels, decision and status, always all six so every
// series has the same keys.
func requestAttrs(provider attribute.KeyValue, r obs.Request, decision string, status int) []attribute.KeyValue {
	return []attribute.KeyValue{
		provider,
		attribute.String(keyRoute, r.Route),
		attribute.String(keyMethod, r.Method),
		attribute.String(keyTool, r.Tool),
		attribute.String(keyDecision, decision),
		attribute.Int(keyStatus, status),
	}
}
