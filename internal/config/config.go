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
	"path/filepath"
)

// Defaults applied by Parse when the key is absent.
const (
	DefaultListen       = ":8080"
	DefaultStateDir     = "/var/lib/mcp-auth-proxy"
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
	ErrInvalid        = errors.New("invalid config")
	ErrInlineSecret   = errors.New("inline secret in config")
	ErrUnknownKey     = errors.New("unknown config key")
	ErrInsecureURL    = errors.New("insecure URL")
	ErrRouteConflict  = errors.New("route conflict")
	ErrLegacyIdentity = errors.New("age identity is not post-quantum")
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
	Listen string
	// AgeIdentityFile holds the post-quantum age identity that decrypts and
	// (through its derived recipient) encrypts every provider's state file.
	// It is required when any provider uses oauth2_refresh, or is static
	// without a value_file seed.
	AgeIdentityFile string
	// StateDir holds one encrypted state file per provider (StatePath): the
	// refresh-token envelope, or the static key set-key wrote.
	StateDir string
	// AllowInsecureLoopback permits http:// URLs whose host is 127.0.0.1,
	// localhost or [::1]. It exists for tests and never permits other hosts.
	AllowInsecureLoopback bool
	Providers             []Provider
	// Telemetry is nil when the config has no telemetry block: nothing is
	// exported and no exporter runs.
	Telemetry *Telemetry
}

// Telemetry configures OTLP/HTTP export of traces, metrics and logs.
type Telemetry struct {
	// Endpoint is the collector's base URL (https, or loopback http with
	// allow_insecure_loopback); signals go to <Endpoint>/v1/{traces,metrics,logs}.
	Endpoint string
	// HeadersFile optionally holds the exporter's request headers (such as
	// collector auth), one "Name: value" per line; LoadSecrets reads it.
	HeadersFile string
}

// Provider is one upstream credential with its own inbound token and routes.
type Provider struct {
	// Name identifies the provider; refresh-token envelopes bind to it and its
	// state file is named after it.
	Name             string
	InboundTokenFile string
	Credential       Credential
	Routes           []Route
}

// StatePath returns the encrypted state file of the named provider.
func (c Config) StatePath(provider string) string {
	return filepath.Join(c.StateDir, provider+".age")
}

// Provider returns the provider with the given name.
func (c Config) Provider(name string) (Provider, bool) {
	for _, p := range c.Providers {
		if p.Name == name {
			return p, true
		}
	}
	return Provider{}, false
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
	// ClientID may be empty until consent --register has issued one; serve
	// refuses to start a provider without it.
	ClientID string
	// ClientSecretFile is empty for public clients.
	ClientSecretFile string
	// RefreshTokenFile is an optional seed (raw token or v1 envelope), read
	// only when the provider's state file does not exist.
	RefreshTokenFile string
	Scopes           []string
	AuthStyle        AuthStyle
	// Issuer is optional; when set, an envelope's issuer must equal it.
	Issuer string
	// CallbackPort is the loopback port the client's redirect URI was
	// registered with (0 when unset); consent reuses it.
	CallbackPort int
	// Resource is the RFC 8707 resource sent at consent and on every refresh.
	// Parse defaults it to the upstream all the provider's routes share.
	Resource string
}

// Static configures a static credential injected as Header: Format.
type Static struct {
	Header string
	// ValueFile is an optional seed, read only when the provider's state
	// file (written by set-key) does not exist.
	ValueFile string
	Format    string
}

// Route maps an exact path prefix to one upstream MCP endpoint and its policy.
type Route struct {
	Prefix   string
	Upstream string
	// AllowMethods is never nil after Parse; an explicit empty list denies all.
	AllowMethods []string
	// AllowTools is nil when every tool is allowed; otherwise it locks the
	// route to these exact names (empty denies every tool call).
	AllowTools []string
	// DenyTools blocks these exact names even when AllowTools allows them.
	DenyTools            []string
	AllowClientResponses bool
	AllowGetStream       bool
}
