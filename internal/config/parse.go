// ABOUTME: Strict YAML parsing and validation: inline-secret rejection at any
// ABOUTME: depth, unknown keys, defaults, per-provider credential and route checks.

package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// inlineSecretKeys maps a key that would hold a secret value to the hint
// shown in the error. Matching is case-insensitive and applies at any depth,
// so a secret pasted under an unexpected parent is still caught before the
// struct decode (whose errors could otherwise echo values).
var inlineSecretKeys = map[string]string{ //nolint:gosec // G101: key names and hints, not credentials.
	"client_secret": "client_secret_file",
	"refresh_token": "refresh_token_file",
	"value":         "value_file",
	"inbound_token": "inbound_token_file",
	"token":         "a *_file key (inbound_token_file, refresh_token_file or value_file)",
	"api_key":       "value_file (static credential)",
	"password":      "value_file (static credential)",
	"secret":        "a *_file key (client_secret_file or value_file)",
}

var (
	namePattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	prefixPattern = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+)+$`)
	// headerToken is the RFC 9110 token grammar for field names.
	headerToken = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
)

type rawConfig struct {
	Listen                string        `yaml:"listen"`
	AgeIdentityFile       string        `yaml:"age_identity_file"`
	StateDir              string        `yaml:"state_dir"`
	AllowInsecureLoopback bool          `yaml:"allow_insecure_loopback"`
	Providers             []rawProvider `yaml:"providers"`
	Telemetry             *rawTelemetry `yaml:"telemetry"`
}

type rawTelemetry struct {
	Endpoint    string `yaml:"endpoint"`
	HeadersFile string `yaml:"headers_file"`
}

type rawProvider struct {
	Name             string        `yaml:"name"`
	InboundTokenFile string        `yaml:"inbound_token_file"`
	Credential       rawCredential `yaml:"credential"`
	Routes           []rawRoute    `yaml:"routes"`
}

// rawCredential carries the keys of both credential types; validateCredential
// rejects keys that don't belong to the selected type.
type rawCredential struct {
	Type             string   `yaml:"type"`
	TokenURL         string   `yaml:"token_url"`
	ClientID         string   `yaml:"client_id"`
	ClientSecretFile string   `yaml:"client_secret_file"`
	RefreshTokenFile string   `yaml:"refresh_token_file"`
	Scopes           []string `yaml:"scopes"`
	AuthStyle        string   `yaml:"auth_style"`
	Issuer           string   `yaml:"issuer"`
	CallbackPort     int      `yaml:"callback_port"`
	Resource         string   `yaml:"resource"`
	Header           string   `yaml:"header"`
	ValueFile        string   `yaml:"value_file"`
	Format           string   `yaml:"format"`
}

type rawRoute struct {
	Prefix               string   `yaml:"prefix"`
	Upstream             string   `yaml:"upstream"`
	AllowMethods         []string `yaml:"allow_methods"`
	AllowTools           []string `yaml:"allow_tools"`
	DenyTools            []string `yaml:"deny_tools"`
	AllowClientResponses bool     `yaml:"allow_client_responses"`
	AllowGetStream       bool     `yaml:"allow_get_stream"`
}

// Parse decodes and validates a YAML config. It returns a Config with defaults
// applied, or an error wrapping one of the package's named errors. It does no
// I/O. Errors name keys and paths, never the values of secret-bearing keys.
func Parse(data []byte) (Config, error) {
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return Config{}, fmt.Errorf("%w: config is empty", ErrInvalid)
		}
		return Config{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return Config{}, fmt.Errorf("%w: config must be a single YAML document", ErrInvalid)
	}
	if err := findInlineSecret(&doc, ""); err != nil {
		return Config{}, err
	}

	var raw rawConfig
	strict := yaml.NewDecoder(bytes.NewReader(data))
	strict.KnownFields(true)
	if err := strict.Decode(&raw); err != nil {
		var te *yaml.TypeError
		if errors.As(err, &te) && slices.ContainsFunc(te.Errors, func(s string) bool {
			return strings.Contains(s, "not found in type")
		}) {
			return Config{}, fmt.Errorf("%w: %s", ErrUnknownKey, redactTypeError(te))
		}
		if te != nil {
			return Config{}, fmt.Errorf("%w: %s", ErrInvalid, redactTypeError(te))
		}
		return Config{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return validate(raw)
}

// redactTypeError renders a yaml.v3 decode error without the values it
// quotes. yaml.v3 writes "cannot unmarshal !!str `<value>` into <type>" with
// up to 10 bytes of the value, so a secret pasted under a structural key (for
// example credential: <token>) would reach stderr. Each such message keeps
// its line number, YAML tag and Go target type only; other messages (unknown
// or repeated keys) name keys, never values, and are kept.
func redactTypeError(te *yaml.TypeError) string {
	msgs := make([]string, len(te.Errors))
	for i, m := range te.Errors {
		head, rest, ok := strings.Cut(m, "cannot unmarshal ")
		into := strings.LastIndex(rest, " into ")
		if !ok || into < 0 {
			msgs[i] = m
			continue
		}
		tag, _, _ := strings.Cut(rest, " ")
		msgs[i] = head + "cannot unmarshal " + tag + " value into " + rest[into+len(" into "):]
	}
	return "yaml: unmarshal errors:\n  " + strings.Join(msgs, "\n  ")
}

// findInlineSecret walks the YAML tree and returns ErrInlineSecret for the
// first mapping key that would hold a secret value inline.
func findInlineSecret(n *yaml.Node, at string) error {
	switch n.Kind {
	case yaml.DocumentNode:
		for _, c := range n.Content {
			if err := findInlineSecret(c, at); err != nil {
				return err
			}
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			key := n.Content[i].Value
			p := key
			if at != "" {
				p = at + "." + key
			}
			if hint, ok := inlineSecretKeys[strings.ToLower(key)]; ok {
				return fmt.Errorf("%w: %q must not hold a secret value; put the secret in a file and reference it with %s",
					ErrInlineSecret, p, hint)
			}
			if err := findInlineSecret(n.Content[i+1], p); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for i, c := range n.Content {
			if err := findInlineSecret(c, fmt.Sprintf("%s[%d]", at, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

// ValidName reports whether name is a valid provider name, the name
// refresh-token envelopes bind to and the state file is named after.
func ValidName(name string) bool { return namePattern.MatchString(name) }

// validate checks the decoded config and applies defaults.
func validate(raw rawConfig) (Config, error) {
	cfg := Config{
		Listen:                raw.Listen,
		AgeIdentityFile:       raw.AgeIdentityFile,
		StateDir:              raw.StateDir,
		AllowInsecureLoopback: raw.AllowInsecureLoopback,
	}
	if cfg.Listen == "" {
		cfg.Listen = DefaultListen
	}
	// The parse error is not wrapped: it quotes the value.
	if _, _, err := net.SplitHostPort(cfg.Listen); err != nil {
		return Config{}, fmt.Errorf("%w: listen must be host:port, such as :8080", ErrInvalid)
	}
	if cfg.StateDir == "" {
		cfg.StateDir = DefaultStateDir
	}
	if !filepath.IsAbs(cfg.StateDir) || filepath.Clean(cfg.StateDir) != cfg.StateDir {
		return Config{}, fmt.Errorf("%w: state_dir must be an absolute, clean path", ErrInvalid)
	}
	if err := checkSecretPath("age_identity_file", cfg.AgeIdentityFile); err != nil {
		return Config{}, err
	}
	if len(raw.Providers) == 0 {
		return Config{}, fmt.Errorf("%w: at least one provider is required", ErrInvalid)
	}

	names := map[string]int{}
	tokenFiles := map[string]int{}
	needIdentity := false
	for i, rp := range raw.Providers {
		where := fmt.Sprintf("providers[%d]", i)
		if !ValidName(rp.Name) {
			return Config{}, fmt.Errorf("%w: %s.name is required and must match %s", ErrInvalid, where, namePattern)
		}
		// Folded, so two state files can't collide on a case-insensitive filesystem.
		if j, dup := names[strings.ToLower(rp.Name)]; dup {
			return Config{}, fmt.Errorf("%w: %s.name %s duplicates providers[%d].name", ErrInvalid, where, rp.Name, j)
		}
		names[strings.ToLower(rp.Name)] = i
		if rp.InboundTokenFile == "" {
			return Config{}, fmt.Errorf("%w: %s.inbound_token_file is required", ErrInvalid, where)
		}
		if err := checkSecretPath(where+".inbound_token_file", rp.InboundTokenFile); err != nil {
			return Config{}, err
		}
		// S10: one inbound token per provider. LoadSecrets also compares the values.
		if j, dup := tokenFiles[filepath.Clean(rp.InboundTokenFile)]; dup {
			return Config{}, fmt.Errorf("%w: %s.inbound_token_file is also providers[%d].inbound_token_file; each provider needs its own inbound token", ErrInvalid, where, j)
		}
		tokenFiles[filepath.Clean(rp.InboundTokenFile)] = i

		cred, err := validateCredential(where+".credential", rp.Credential, cfg.AllowInsecureLoopback)
		if err != nil {
			return Config{}, err
		}
		// A static provider without a value_file seed gets its key only from
		// its encrypted state file (set-key), so it needs the identity too.
		needIdentity = needIdentity || cred.Type == CredentialOAuth2Refresh || cred.Static.ValueFile == ""
		routes, err := validateRoutes(where, rp.Routes, cfg.Providers, cfg.AllowInsecureLoopback)
		if err != nil {
			return Config{}, err
		}
		if cred.Type == CredentialOAuth2Refresh && cred.OAuth2.Resource == "" {
			if cred.OAuth2.Resource, err = defaultResource(where, routes); err != nil {
				return Config{}, err
			}
		}
		cfg.Providers = append(cfg.Providers, Provider{
			Name:             rp.Name,
			InboundTokenFile: rp.InboundTokenFile,
			Credential:       cred,
			Routes:           routes,
		})
	}
	if needIdentity && cfg.AgeIdentityFile == "" {
		return Config{}, fmt.Errorf("%w: age_identity_file is required when a provider uses oauth2_refresh or a static provider has no value_file", ErrInvalid)
	}
	if raw.Telemetry != nil {
		t, err := validateTelemetry(*raw.Telemetry, cfg.AllowInsecureLoopback)
		if err != nil {
			return Config{}, err
		}
		cfg.Telemetry = &t
	}
	return cfg, nil
}

// validateTelemetry checks the telemetry block: the endpoint follows S9 and
// the headers file, if any, is an absolute path. A trailing slash on the
// endpoint is dropped so signal paths join cleanly.
func validateTelemetry(rt rawTelemetry, allowLoopback bool) (Telemetry, error) {
	if err := CheckURL("telemetry.endpoint", rt.Endpoint, allowLoopback); err != nil {
		return Telemetry{}, err
	}
	if err := checkSecretPath("telemetry.headers_file", rt.HeadersFile); err != nil {
		return Telemetry{}, err
	}
	return Telemetry{Endpoint: strings.TrimSuffix(rt.Endpoint, "/"), HeadersFile: rt.HeadersFile}, nil
}

// validateCredential checks one provider's credential block; where is its
// key path (providers[i].credential), used in errors.
func validateCredential(where string, rc rawCredential, allowLoopback bool) (Credential, error) {
	switch CredentialType(rc.Type) {
	case CredentialOAuth2Refresh:
		if err := rejectSet(where, "oauth2_refresh", map[string]bool{
			"header": rc.Header != "", "value_file": rc.ValueFile != "", "format": rc.Format != "",
		}); err != nil {
			return Credential{}, err
		}
		if err := CheckURL(where+".token_url", rc.TokenURL, allowLoopback); err != nil {
			return Credential{}, err
		}
		if rc.Resource != "" {
			if err := CheckURL(where+".resource", rc.Resource, allowLoopback); err != nil {
				return Credential{}, err
			}
		}
		if err := checkSecretPath(where+".client_secret_file", rc.ClientSecretFile); err != nil {
			return Credential{}, err
		}
		if err := checkSecretPath(where+".refresh_token_file", rc.RefreshTokenFile); err != nil {
			return Credential{}, err
		}
		if slices.Contains(rc.Scopes, "") {
			return Credential{}, fmt.Errorf("%w: %s.scopes must not contain empty entries", ErrInvalid, where)
		}
		if rc.CallbackPort < 0 || rc.CallbackPort > 65535 {
			return Credential{}, fmt.Errorf("%w: %s.callback_port must be between 1 and 65535", ErrInvalid, where)
		}
		style := AuthStyle(rc.AuthStyle)
		switch style {
		case "":
			style = AuthStyleAuto
		case AuthStyleAuto, AuthStyleHeader, AuthStyleParams:
		default:
			return Credential{}, fmt.Errorf("%w: %s.auth_style must be header, params or auto", ErrInvalid, where)
		}
		return Credential{Type: CredentialOAuth2Refresh, OAuth2: &OAuth2{
			TokenURL:         rc.TokenURL,
			ClientID:         rc.ClientID,
			ClientSecretFile: rc.ClientSecretFile,
			RefreshTokenFile: rc.RefreshTokenFile,
			Scopes:           rc.Scopes,
			AuthStyle:        style,
			Issuer:           rc.Issuer,
			CallbackPort:     rc.CallbackPort,
			Resource:         rc.Resource,
		}}, nil

	case CredentialStatic:
		if err := rejectSet(where, "static", map[string]bool{
			"token_url": rc.TokenURL != "", "client_id": rc.ClientID != "",
			"client_secret_file": rc.ClientSecretFile != "", "refresh_token_file": rc.RefreshTokenFile != "",
			"scopes": rc.Scopes != nil, "auth_style": rc.AuthStyle != "", "issuer": rc.Issuer != "",
			"callback_port": rc.CallbackPort != 0, "resource": rc.Resource != "",
		}); err != nil {
			return Credential{}, err
		}
		if err := checkSecretPath(where+".value_file", rc.ValueFile); err != nil {
			return Credential{}, err
		}
		s := Static{Header: rc.Header, ValueFile: rc.ValueFile, Format: rc.Format}
		if s.Header == "" {
			s.Header = DefaultStaticHeader
		}
		if !headerToken.MatchString(s.Header) {
			return Credential{}, fmt.Errorf("%w: %s.header is not a valid header name", ErrInvalid, where)
		}
		if s.Format == "" {
			s.Format = DefaultStaticFormat
		}
		if !strings.Contains(s.Format, ValuePlaceholder) {
			return Credential{}, fmt.Errorf("%w: %s.format must contain %s", ErrInvalid, where, ValuePlaceholder)
		}
		if strings.ContainsFunc(s.Format, isControl) {
			return Credential{}, fmt.Errorf("%w: %s.format must not contain control characters", ErrInvalid, where)
		}
		return Credential{Type: CredentialStatic, Static: &s}, nil

	case "":
		return Credential{}, fmt.Errorf("%w: %s.type is required", ErrInvalid, where)
	default:
		return Credential{}, fmt.Errorf("%w: %s.type must be oauth2_refresh or static", ErrInvalid, where)
	}
}

// checkSecretPath requires a secret file path (key names it) to be absolute.
// A secret pasted in place of its path then fails here, and the error never
// quotes it; a relative path would instead reach a "file not found" error
// that prints it.
func checkSecretPath(key, p string) error {
	if p != "" && !filepath.IsAbs(p) {
		return fmt.Errorf("%w: %s must be an absolute path", ErrInvalid, key)
	}
	return nil
}

// defaultResource returns the RFC 8707 resource of an oauth2 provider that
// sets no credential.resource: the upstream its routes share. Routes with
// different upstreams need an explicit resource, so the audience the token is
// requested for never depends on route order.
func defaultResource(where string, routes []Route) (string, error) {
	for _, r := range routes[1:] {
		if r.Upstream != routes[0].Upstream {
			return "", fmt.Errorf("%w: %s.credential.resource is required when the provider's routes have different upstreams", ErrInvalid, where)
		}
	}
	return routes[0].Upstream, nil
}

// rejectSet returns an error naming the first (sorted) key that is set but
// doesn't belong to credential type typ.
func rejectSet(where, typ string, set map[string]bool) error {
	var bad []string
	for k, v := range set {
		if v {
			bad = append(bad, k)
		}
	}
	if len(bad) == 0 {
		return nil
	}
	slices.Sort(bad)
	return fmt.Errorf("%w: %s.%s is not valid for type %s", ErrInvalid, where, bad[0], typ)
}

// validateRoutes checks one provider's routes; where is the provider's key
// path. Prefixes must not overlap each other, the reserved paths, or any
// route of the providers validated before (prev).
func validateRoutes(where string, rrs []rawRoute, prev []Provider, allowLoopback bool) ([]Route, error) {
	if len(rrs) == 0 {
		return nil, fmt.Errorf("%w: %s needs at least one route", ErrInvalid, where)
	}
	routes := make([]Route, 0, len(rrs))
	for i, rr := range rrs {
		at := fmt.Sprintf("%s.routes[%d]", where, i)
		if !prefixPattern.MatchString(rr.Prefix) || path.Clean(rr.Prefix) != rr.Prefix {
			return nil, fmt.Errorf("%w: %s.prefix must be an absolute, clean path like /gmail with no trailing slash", ErrInvalid, at)
		}
		for _, seg := range strings.Split(rr.Prefix[1:], "/") {
			if seg == "." || seg == ".." {
				return nil, fmt.Errorf("%w: %s.prefix must not contain dot segments", ErrInvalid, at)
			}
		}
		for _, reserved := range ReservedPaths {
			if overlaps(rr.Prefix, reserved) {
				return nil, fmt.Errorf("%w: %s.prefix %s shadows %s", ErrRouteConflict, at, rr.Prefix, reserved)
			}
		}
		for _, other := range prev {
			for _, r := range other.Routes {
				if overlaps(rr.Prefix, r.Prefix) {
					return nil, fmt.Errorf("%w: %s.prefix %s overlaps a route of provider %s (%s)", ErrRouteConflict, at, rr.Prefix, other.Name, r.Prefix)
				}
			}
		}
		for j, r := range routes {
			if overlaps(rr.Prefix, r.Prefix) {
				return nil, fmt.Errorf("%w: %s.prefix %s overlaps %s.routes[%d].prefix %s", ErrRouteConflict, at, rr.Prefix, where, j, r.Prefix)
			}
		}
		if err := CheckURL(at+".upstream", rr.Upstream, allowLoopback); err != nil {
			return nil, err
		}
		methods, err := validateMethods(at, rr.AllowMethods)
		if err != nil {
			return nil, err
		}
		allow, err := validateTools(at+".allow_tools", rr.AllowTools)
		if err != nil {
			return nil, err
		}
		deny, err := validateTools(at+".deny_tools", rr.DenyTools)
		if err != nil {
			return nil, err
		}
		routes = append(routes, Route{
			Prefix:               rr.Prefix,
			Upstream:             rr.Upstream,
			AllowMethods:         methods,
			AllowTools:           allow,
			DenyTools:            deny,
			AllowClientResponses: rr.AllowClientResponses,
			AllowGetStream:       rr.AllowGetStream,
		})
	}
	return routes, nil
}

// overlaps reports whether either prefix equals the other or is a
// path-segment ancestor of it ("/a" overlaps "/a/b" but not "/ab").
func overlaps(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

// validateMethods returns the route's method allowlist, defaulting when the
// key is absent. A "*" is only valid as a trailing "/*" segment.
func validateMethods(where string, ms []string) ([]string, error) {
	if ms == nil {
		return slices.Clone(DefaultAllowMethods), nil
	}
	for _, m := range ms {
		base := strings.TrimSuffix(m, "/*")
		if base == "" || strings.Contains(base, "*") {
			return nil, fmt.Errorf("%w: %s.allow_methods entry %q must be a method name or a prefix ending in /*", ErrInvalid, where, m)
		}
	}
	return ms, nil
}

// validateTools checks a list of exact tool names (allow_tools or
// deny_tools; key names it in errors): entries must be non-empty, unique and
// not "*". An absent list stays nil and an explicit empty one stays empty,
// because for allow_tools the two mean "every tool" and "no tool".
func validateTools(key string, ts []string) ([]string, error) {
	seen := make(map[string]bool, len(ts))
	for _, t := range ts {
		if t == "*" {
			return nil, fmt.Errorf("%w: %s lists exact tool names; omit allow_tools to allow every tool", ErrInvalid, key)
		}
		if t == "" || seen[t] {
			return nil, fmt.Errorf("%w: %s entries must be non-empty and unique", ErrInvalid, key)
		}
		seen[t] = true
	}
	return ts, nil
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f }
