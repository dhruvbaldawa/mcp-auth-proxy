// ABOUTME: The Observer interface core code reports to, a no-op implementation,
// ABOUTME: and helpers that keep method and tool labels bounded.

// Package obs defines how core code reports requests, upstream calls, token
// refreshes, rotations and readiness. It has no telemetry dependencies; an
// exporter-backed Observer lives elsewhere and Nop is the default.
//
// Every string passed to an Observer must come from a bounded set: route
// prefixes from config, labels from MethodLabel/ToolLabel, and the fixed
// refresh classes defined by the caller.
package obs

import (
	"context"
	"strings"
	"time"
)

// Labels used in place of values outside an allowlist.
const (
	DeniedLabel = "_denied"
	OtherLabel  = "_other"
)

// Request identifies one inbound request by bounded labels.
type Request struct {
	Route  string
	Method string
	Tool   string
}

// Observer receives events from the proxy core. Implementations must be safe
// for concurrent use and must never block or fail the caller.
type Observer interface {
	// RequestStart is called when an inbound request is routed; the returned
	// context is used for the rest of the request.
	RequestStart(ctx context.Context, r Request) context.Context
	// RequestEnd reports the decision, the status sent to the caller and the latency.
	RequestEnd(ctx context.Context, r Request, decision string, status int, latency time.Duration)
	// UpstreamStart is called before a request is sent upstream.
	UpstreamStart(ctx context.Context, route string) context.Context
	// UpstreamEnd reports the upstream status (0 on transport failure) and latency.
	UpstreamEnd(ctx context.Context, route string, status int, latency time.Duration)
	// TokenRefresh reports one token-endpoint request by result class.
	TokenRefresh(class string, forced bool)
	// Rotation reports a rotated refresh token and whether it was persisted.
	Rotation(persisted bool)
	// Ready reports a readiness change.
	Ready(ready bool)
}

// Nop is an Observer that does nothing.
type Nop struct{}

// RequestStart returns ctx unchanged.
func (Nop) RequestStart(ctx context.Context, _ Request) context.Context { return ctx }

// RequestEnd does nothing.
func (Nop) RequestEnd(context.Context, Request, string, int, time.Duration) {}

// UpstreamStart returns ctx unchanged.
func (Nop) UpstreamStart(ctx context.Context, _ string) context.Context { return ctx }

// UpstreamEnd does nothing.
func (Nop) UpstreamEnd(context.Context, string, int, time.Duration) {}

// TokenRefresh does nothing.
func (Nop) TokenRefresh(string, bool) {}

// Rotation does nothing.
func (Nop) Rotation(bool) {}

// Ready does nothing.
func (Nop) Ready(bool) {}

// MethodLabel returns method if allow lists it exactly, the matching
// "prefix/*" pattern if one covers it, and DeniedLabel otherwise. A wildcard
// match yields the pattern, not the method, so the label set stays the size
// of the allowlist.
func MethodLabel(method string, allow []string) string {
	for _, a := range allow {
		if a == method {
			return method
		}
	}
	for _, a := range allow {
		if prefix, ok := strings.CutSuffix(a, "*"); ok && strings.HasSuffix(prefix, "/") && strings.HasPrefix(method, prefix) {
			return a
		}
	}
	return DeniedLabel
}

// ToolLabel returns "" for no tool, tool if allow lists it exactly, and
// OtherLabel otherwise (including every tool under an allow-all "*").
func ToolLabel(tool string, allow []string) string {
	if tool == "" {
		return ""
	}
	for _, a := range allow {
		if a == tool && a != "*" {
			return tool
		}
	}
	return OtherLabel
}
