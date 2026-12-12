// ABOUTME: The static credential source: a fixed header whose value is the
// ABOUTME: configured format with the secret substituted in.

package credential

import (
	"context"
	"net/http"
	"strings"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
)

// Static injects Header: Format with {{value}} replaced by the secret.
type Static struct {
	header string
	value  string
	secret string
}

// NewStatic returns a static source for c with the secret value.
func NewStatic(c config.Static, value string) *Static {
	return &Static{
		header: c.Header,
		value:  strings.ReplaceAll(c.Format, config.ValuePlaceholder, value),
		secret: value,
	}
}

// Mint does nothing: the credential is available from the start.
func (*Static) Mint(context.Context) error { return nil }

// Apply sets the configured header; the generation is always 1.
func (s *Static) Apply(_ context.Context, req *http.Request) (Generation, error) {
	req.Header.Set(s.header, s.value)
	return 1, nil
}

// ForceRefresh always fails: a static credential can't be replaced.
func (*Static) ForceRefresh(context.Context, Generation) error { return ErrNotRefreshable }

// Ready is always true.
func (*Static) Ready() bool { return true }

// Needles returns the secret value.
func (s *Static) Needles() []string { return []string{s.secret} }
