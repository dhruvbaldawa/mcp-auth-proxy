// ABOUTME: The credential Source abstraction, its error classes, the hardened
// ABOUTME: token HTTP client, and New, which builds a Source from config and secrets.

// Package credential obtains the upstream credential and applies it to
// outbound requests. A static source formats a fixed header; an oauth2
// source mints access tokens from a refresh token with single-flight,
// generation-gated refresh (S6) over a client that never follows redirects (S5).
package credential

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/envelope"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/obs"
)

// Generation identifies the access token a request was sent with. It grows by
// one on each successful refresh; 0 means no token, or one that is no longer current.
type Generation uint64

// Source applies the upstream credential to outbound requests.
type Source interface {
	// Mint obtains the first credential; the caller runs it at startup.
	Mint(ctx context.Context) error
	// Apply sets the credential header on req and returns its generation.
	Apply(ctx context.Context, req *http.Request) (Generation, error)
	// ForceRefresh replaces the credential after the upstream rejected the one
	// with generation gen. It returns an error without contacting the token
	// endpoint when gen is no longer current or a forced refresh ran in the
	// last ForceInterval.
	ForceRefresh(ctx context.Context, gen Generation) error
	// Ready reports whether the source holds a usable credential.
	Ready() bool
	// Needles returns the secret values currently in use, for leak scanning.
	Needles() []string
}

// Refresh result classes reported to the Observer and logs.
const (
	ClassOK           = "ok"
	ClassInvalidGrant = "invalid_grant"
	ClassOAuthError   = "oauth_error"
	ClassTransport    = "transport"
	ClassDecode       = "decode"
)

// Refresh errors carry only their class, never token-endpoint text, which can
// echo request values.
var (
	ErrInvalidGrant = errors.New("credential: token refresh failed: " + ClassInvalidGrant)
	ErrOAuthError   = errors.New("credential: token refresh failed: " + ClassOAuthError)
	ErrTransport    = errors.New("credential: token refresh failed: " + ClassTransport)
	ErrDecode       = errors.New("credential: token refresh failed: " + ClassDecode)

	ErrStaleGeneration  = errors.New("credential: forced refresh refused: credential already replaced")
	ErrForceRateLimited = errors.New("credential: forced refresh refused: rate limited")
	ErrNotRefreshable   = errors.New("credential: static credential cannot be refreshed")
)

// Token client, forced-refresh and failed-refresh limits.
const (
	DefaultTokenTimeout = 15 * time.Second
	ForceInterval       = 30 * time.Second
	// MinFailureBackoff is how long after a failed refresh Apply and Mint
	// return that failure's error instead of sending another token request.
	// Each further consecutive failure doubles the wait, up to
	// MaxFailureBackoff; a successful refresh resets it.
	MinFailureBackoff = 5 * time.Second
	MaxFailureBackoff = 5 * time.Minute
)

// failureBackoff returns how long to wait before resending the refresh token
// after the given number of consecutive failed refreshes (at least 1):
// MinFailureBackoff doubled per further failure, capped at MaxFailureBackoff.
func failureBackoff(failures int) time.Duration {
	d := MinFailureBackoff
	for i := 1; i < failures && d < MaxFailureBackoff; i++ {
		d *= 2
	}
	return min(d, MaxFailureBackoff)
}

// NewTokenClient returns the HTTP client used for the token endpoint: it never
// follows redirects (S5), gives up after timeout, and honours proxy settings
// from the environment.
func NewTokenClient(timeout time.Duration) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyFromEnvironment
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Deps are the I/O edges of an oauth2 source; zero values get defaults.
type Deps struct {
	// Client talks to the token endpoint; nil means NewTokenClient(DefaultTokenTimeout).
	Client *http.Client
	// Now is the clock for the forced-refresh rate limit and the failure
	// backoff; nil means time.Now.
	Now func() time.Time
	// OnRotate is called, under the refresh lock, with a newly issued refresh
	// token; a nil error means it was persisted. Nil keeps rotation in memory only.
	OnRotate func(refreshToken string) error
	// Observer receives refresh, rotation and readiness events; nil means obs.Nop.
	Observer obs.Observer
	// Logger receives class-only messages; nil discards them.
	Logger *slog.Logger
}

// New builds the Source cfg describes from the loaded secrets. For oauth2, the
// refresh_token_file content is parsed as a raw token or a v1 envelope, and an
// envelope must be bound to cfg (envelope.CheckBinding).
func New(cfg config.Config, sec config.Secrets, d Deps) (Source, error) {
	switch cfg.Credential.Type {
	case config.CredentialStatic:
		return NewStatic(*cfg.Credential.Static, sec.StaticValue), nil
	case config.CredentialOAuth2Refresh:
		rt, err := LoadRefreshToken(cfg, sec)
		if err != nil {
			return nil, err
		}
		return NewOAuth2(*cfg.Credential.OAuth2, sec.ClientSecret, rt.Token, d), nil
	default:
		return nil, fmt.Errorf("%w: unknown credential type", config.ErrInvalid)
	}
}

// LoadRefreshToken parses the refresh_token_file content as a raw token or a
// v1 envelope; an envelope must be bound to cfg (envelope.CheckBinding).
// Callers that need the envelope's seq (rotation) use it before NewOAuth2.
func LoadRefreshToken(cfg config.Config, sec config.Secrets) (envelope.RefreshToken, error) {
	rt, err := envelope.ParseRefreshTokenFile([]byte(sec.RefreshTokenFile))
	if err != nil {
		return envelope.RefreshToken{}, fmt.Errorf("credential.refresh_token_file: %w", err)
	}
	if rt.Envelope != nil {
		if err := envelope.CheckBinding(*rt.Envelope, cfg); err != nil {
			return envelope.RefreshToken{}, fmt.Errorf("credential.refresh_token_file: %w", err)
		}
	}
	return rt, nil
}
