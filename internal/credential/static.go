// ABOUTME: The static credential source: a fixed header whose value is the
// ABOUTME: configured format with the secret substituted in; not ready without a key.

package credential

import (
	"context"
	"net/http"
	"strings"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
)

// Static injects Header: Format with {{value}} replaced by the secret. With
// an empty secret (no key set yet) it is not ready and injects nothing.
type Static struct {
	header string
	value  string
	secret string
}

// NewStatic returns a static source for c with the secret value; "" means
// the provider has no key yet.
func NewStatic(c config.Static, value string) *Static {
	return &Static{
		header: c.Header,
		value:  strings.ReplaceAll(c.Format, config.ValuePlaceholder, value),
		secret: value,
	}
}

// Mint does nothing: the credential is available from the start, or never
// (a key set later takes effect at the next start).
func (*Static) Mint(context.Context) error { return nil }

// Apply sets the configured header; the generation is always 1. Without a
// key it returns ErrNoKey and leaves req unchanged.
func (s *Static) Apply(_ context.Context, req *http.Request) (Generation, error) {
	if s.secret == "" {
		return 0, ErrNoKey
	}
	req.Header.Set(s.header, s.value)
	return 1, nil
}

// ForceRefresh always fails: a static credential can't be replaced.
func (*Static) ForceRefresh(context.Context, Generation) error { return ErrNotRefreshable }

// Ready reports whether a key is set.
func (s *Static) Ready() bool { return s.secret != "" }

// Needles returns the secret value, or nothing without a key (an empty
// needle would match every response).
func (s *Static) Needles() []string {
	if s.secret == "" {
		return nil
	}
	return []string{s.secret}
}
