// ABOUTME: Validated configuration types, defaults and named error classes
// ABOUTME: for the proxy; Parse (parse.go) produces these from YAML.

// Package config parses and validates the proxy's YAML configuration.
//
// Parse is a pure function: it takes the file's bytes and returns a validated
// Config with defaults applied, or an error. It never reads secret files;
// LoadSecrets does that through an injected reader.
package config

import (
	"errors"

	"filippo.io/age"
)

// Defaults applied by Parse when the key is absent.
const (
	DefaultListen       = ":8080"
	DefaultStaticHeader = "Authorization"
	DefaultStaticFormat = "Bearer {{value}}"
	// ValuePlaceholder is replaced by the static credential value in Format.
	ValuePlaceholder = "{{value}}"
)

// DefaultAllowMethods is the per-route method allowlist used when a route
// omits allow_methods. A trailing "/*" matches any method under that prefix.
var DefaultAllowMethods = []string{
	"initialize",
	"ping",
	"notifications/*",
	"server/discover",
	"tools/list",
	"tools/call",
}

// ReservedPaths are served by the proxy itself and can't be shadowed by a route.
var ReservedPaths = []string{"/healthz", "/readyz"}

// Named errors. Parse wraps one of these (via %w) so callers and tests can
// match the failure class with errors.Is.
var (
	ErrInvalid         = errors.New("invalid config")
	ErrInlineSecret    = errors.New("inline secret in config")
	ErrUnknownKey      = errors.New("unknown config key")
	ErrWildcardTools   = errors.New(`allow_tools "*" requires allow_all_tools: true`)
	ErrInsecureURL     = errors.New("insecure URL")
	ErrRouteConflict   = errors.New("route conflict")
	ErrLegacyRecipient = errors.New("age recipient is not post-quantum")
)

// CredentialType selects how the upstream credential is obtained.
type CredentialType string

// Supported credential types.
const (
	CredentialOAuth2Refresh CredentialType = "oauth2_refresh" //nolint:gosec // G101: a type name, not a credential.
	CredentialStatic        CredentialType = "static"
)

// AuthStyle selects how an OAuth2 client authenticates to the token endpoint.
type AuthStyle string

// Supported auth styles; AuthStyleAuto is the default.
const (
	AuthStyleAuto   AuthStyle = "auto"
	AuthStyleHeader AuthStyle = "header"
	AuthStyleParams AuthStyle = "params"
)

// Config is a validated configuration with defaults applied.
type Config struct {
	// Name identifies this instance; refresh-token envelopes bind to it.
	Name             string
	Listen           string
	InboundTokenFile string
	// AllowInsecureLoopback permits http:// URLs whose host is 127.0.0.1,
	// localhost or [::1]. It exists for tests and never permits other hosts.
	AllowInsecureLoopback bool
	Credential            Credential
	Rotation              Rotation
	Routes                []Route
}

// Credential holds exactly one of OAuth2 or Static, matching Type.
type Credential struct {
	Type   CredentialType
	OAuth2 *OAuth2
	Static *Static
}

// OAuth2 configures an oauth2_refresh credential.
type OAuth2 struct {
	TokenURL string
	ClientID string
	// ClientSecretFile is empty for public clients.
	ClientSecretFile string
	RefreshTokenFile string
	Scopes           []string
	AuthStyle        AuthStyle
	// Issuer is optional; when set, an envelope's issuer must equal it.
	Issuer string
}

// Static configures a static credential injected as Header: Format.
type Static struct {
	Header    string
	ValueFile string
	Format    string
}

// Rotation configures encrypted persistence of rotated refresh tokens.
// It is disabled when Recipients is empty.
type Rotation struct {
	// AgeRecipients are the configured age1pq1 strings, in order.
	AgeRecipients []string
	// Recipients are the parsed post-quantum recipients, aligned with AgeRecipients.
	Recipients []age.Recipient
	StateFile  string
}

// Enabled reports whether rotated tokens are persisted.
func (r Rotation) Enabled() bool { return len(r.Recipients) > 0 }

// Route maps an exact path prefix to one upstream MCP endpoint and its policy.
type Route struct {
	Prefix   string
	Upstream string
	// AllowMethods is never nil after Parse; an explicit empty list denies all.
	AllowMethods []string
	// AllowTools holds exact tool names; empty denies every tool call.
	AllowTools []string
	// AllowAllTools is true only when allow_tools is ["*"] and the
	// allow_all_tools opt-in is set.
	AllowAllTools        bool
	AllowClientResponses bool
	AllowGetStream       bool
}
