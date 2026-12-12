// ABOUTME: Consent options and their pure validation: flag combinations,
// ABOUTME: --auth-param parsing and the reserved authorization parameters (S8).

// Package consent runs the OAuth bootstrap that yields a refresh token for
// one proxy instance: RFC 9728 and RFC 8414 discovery, optional RFC 7591
// registration, and the authorization code flow with PKCE S256, state and
// RFC 9207 issuer checks on a loopback redirect. The pure core (validation,
// PKCE, metadata checks, URL building) takes and returns values; Run holds
// the I/O, with the HTTP client, listener, randomness and stderr injected.
package consent

import (
	"errors"
	"fmt"
	"strings"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
)

// Named errors, matched with errors.Is.
var (
	ErrUsage            = errors.New("consent: invalid options")
	ErrReservedParam    = errors.New("consent: --auth-param cannot set a reserved parameter")
	ErrInsecureEndpoint = errors.New("consent: endpoint must use https")
	ErrDiscovery        = errors.New("consent: discovery failed")
	ErrResourceMismatch = errors.New("consent: resource metadata does not match --resource")
	ErrIssuerMismatch   = errors.New("consent: authorization server metadata issuer does not match")
	ErrRegistration     = errors.New("consent: client registration failed")
	ErrRedirectURIs     = errors.New("consent: registered redirect_uris differ from the requested ones")
	ErrStateMismatch    = errors.New("consent: callback state does not match")
	ErrIssMismatch      = errors.New("consent: callback iss does not match the issuer")
	ErrAuthorization    = errors.New("consent: authorization server returned an error")
	ErrTokenEndpoint    = errors.New("consent: token request failed")
	ErrNoRefreshToken   = errors.New("consent: token response has no refresh_token")
)

// reservedParams are set by the flow itself; --auth-param may not override them.
var reservedParams = []string{
	"state", "code_challenge", "code_challenge_method", "redirect_uri",
	"client_id", "response_type", "resource", "scope",
}

// Param is one extra authorization request parameter from --auth-param.
type Param struct{ Key, Value string }

// Options are the consent inputs, one field per CLI flag.
type Options struct {
	Instance     string
	Resource     string
	ClientID     string
	ClientSecret string // content of --client-secret-file, trimmed
	Scopes       []string
	AuthParams   []Param
	Register     bool
	AuthURL      string
	TokenURL     string
}

// ParseAuthParam splits a --auth-param value "k=v". The key must be
// non-empty; the value may be empty.
func ParseAuthParam(s string) (Param, error) {
	k, v, ok := strings.Cut(s, "=")
	if !ok || k == "" {
		return Param{}, fmt.Errorf("%w: --auth-param must be key=value", ErrUsage)
	}
	return Param{Key: k, Value: v}, nil
}

// ParseScopes splits a --scopes value on commas and whitespace, dropping
// empty entries.
func ParseScopes(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' })
}

// Validate checks flag combinations that need no I/O.
func (o Options) Validate() error {
	switch {
	case !config.ValidName(o.Instance):
		return fmt.Errorf("%w: --instance is required and must be a valid instance name (letters, digits, '.', '_', '-'; up to 64)", ErrUsage)
	case o.Resource == "":
		return fmt.Errorf("%w: --resource is required", ErrUsage)
	case o.Register && o.ClientID != "":
		return fmt.Errorf("%w: --register and --client-id are mutually exclusive", ErrUsage)
	case !o.Register && o.ClientID == "":
		return fmt.Errorf("%w: pass --client-id, or --register for dynamic client registration", ErrUsage)
	case o.ClientSecret != "" && o.Register:
		return fmt.Errorf("%w: --client-secret-file cannot be used with --register", ErrUsage)
	case o.ClientSecret != "" && o.TokenURL == "":
		// A client secret goes only to a token endpoint the operator named,
		// never to one taken from discovered metadata (S8).
		return fmt.Errorf("%w: --client-secret-file requires --token-url", ErrUsage)
	}
	seen := map[string]bool{}
	for _, p := range o.AuthParams {
		k := strings.ToLower(p.Key)
		for _, r := range reservedParams {
			if k == r {
				return fmt.Errorf("%w: %q", ErrReservedParam, r)
			}
		}
		if seen[k] {
			return fmt.Errorf("%w: --auth-param %q given twice", ErrUsage, Sanitize(p.Key))
		}
		seen[k] = true
	}
	return nil
}
