# Telemetry

mcp-auth-proxy can push traces, metrics and logs to an OpenTelemetry collector over OTLP/HTTP. Telemetry is off unless the config has a `telemetry:` block; with it off, no exporter is started.

## Config

```yaml
telemetry:
  endpoint: https://otel-collector.example.com:4318   # signals go to /v1/traces, /v1/metrics, /v1/logs
  headers_file: /run/secrets/otlp-headers             # optional
```

- `endpoint` must be https. Plain http is accepted only for a loopback host with `allow_insecure_loopback: true`, as for upstreams.
- `headers_file` holds the exporter's request headers, such as collector auth, as one `Name: value` per line. Blank lines are ignored, and a repeated name is refused. It is read once at startup, like every other secret file.
- serve refuses to start if any `OTEL_EXPORTER_OTLP*_HEADERS` variable is set. The OTLP exporters would add those headers to every export, and secrets belong in files.

## What is exported

Every span and metric attribute is a field of the request log line, and every value comes from a bounded set:

| Attribute | Values |
|---|---|
| `provider` | configured provider names |
| `route` | configured route prefixes |
| `method` | the allow-list entry that admitted the method (a `prefix/*` entry, not the method), or `_denied` |
| `tool` | a name listed in the route's `allow_tools`, `_other` for any other tool (including every tool on a route without `allow_tools`), or empty |
| `decision` | the proxy's fixed decisions (`forwarded`, `denied`, `unauthorized`, `upstream_error`, …) |
| `status`, `upstream_status` | HTTP status codes (`upstream_status` 0 means a transport failure) |
| `class`, `forced`, `persisted` | token refresh result class and flags |

**Traces.** Each routed request has a `request` span (server) with provider, route, method, tool, decision and status. Each upstream attempt has a child `upstream` span (client) with provider, route and upstream_status; a 401 retry shows as two. Spans with a 5xx status are marked as errors. An inbound W3C `traceparent` is honoured, so the request span joins the caller's trace. No trace context is sent upstream.

**Metrics.**

| Metric | Type | Attributes |
|---|---|---|
| `mcp_auth_proxy.requests` | counter | provider, route, method, tool, decision, status |
| `mcp_auth_proxy.request.duration` | histogram (s) | same as requests |
| `mcp_auth_proxy.upstream.duration` | histogram (s) | provider, route, upstream_status |
| `mcp_auth_proxy.token.refreshes` | counter | provider, class, forced |
| `mcp_auth_proxy.token.rotations` | counter | provider, persisted |
| `mcp_auth_proxy.ready` | gauge (1/0, read at every collection, for every provider) | provider |

**Logs.** Every JSON line serve writes to stdout is also exported as an OTel log record, with the same fields. That includes the request line's method and tool as the caller sent them (truncated to 128 bytes), not their bounded labels, so treat them as unindexed text in your log backend. Lines written during a request carry the trace and span ids of its request span.

The resource has `service.name=mcp-auth-proxy` and `service.version`. The SDK also merges `OTEL_RESOURCE_ATTRIBUTES` and `OTEL_SERVICE_NAME` from the environment.

## Failure isolation

Spans and logs go through batch processors that drop the oldest data when their queues are full, and metrics are exported every 60 s from a background reader. A slow, failing or absent collector therefore never delays a request or `/readyz`; it only costs data, and the SDK reports export errors on stderr. On SIGTERM, serve drains requests (up to 8 s) and then flushes traces, metrics and logs (up to 1.5 s), staying under Docker's 10 s stop grace.

## Example queries

These assume a Prometheus-compatible backend, which turns dots into underscores.

- Denied requests by route: `sum by (provider, route) (rate(mcp_auth_proxy_requests_total{decision="denied"}[5m]))`
- Upstream p95 latency: `histogram_quantile(0.95, sum by (le, provider) (rate(mcp_auth_proxy_upstream_duration_seconds_bucket[5m])))`
- Failed refreshes: `sum by (provider, class) (increase(mcp_auth_proxy_token_refreshes_total{class!="ok"}[1h]))`
- Rotations not persisted (alert on any): `increase(mcp_auth_proxy_token_rotations_total{persisted="false"}[1h]) > 0`
- Providers not ready: `mcp_auth_proxy_ready == 0`

## Local smoke test

Run a collector with the debug exporter, point a loopback config at it, and watch its output:

```sh
cat > otelcol.yaml <<'EOF'
receivers:
  otlp:
    protocols:
      http:
        endpoint: 0.0.0.0:4318
exporters:
  debug:
    verbosity: detailed
service:
  pipelines:
    traces:  {receivers: [otlp], exporters: [debug]}
    metrics: {receivers: [otlp], exporters: [debug]}
    logs:    {receivers: [otlp], exporters: [debug]}
EOF
docker run --rm -p 127.0.0.1:4318:4318 -v "$PWD/otelcol.yaml:/etc/otelcol/config.yaml:ro" \
  otel/opentelemetry-collector@sha256:5aa3a4501ec3748a48ec7bc1558ce8803d8250f3f859cd8fbc789f3f771dac83 \
  --config /etc/otelcol/config.yaml   # collector 0.167.0
```

Add `allow_insecure_loopback: true` and `telemetry: {endpoint: "http://127.0.0.1:4318"}` to the config, send a request through the proxy, then stop serve: the collector prints the spans, metrics and log records.
