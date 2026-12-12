// ABOUTME: Strict YAML parsing and validation: inline-secret rejection at any
// ABOUTME: depth, unknown keys, defaults, credential, rotation and route checks.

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

	"filippo.io/age"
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
	Name                  string        `yaml:"name"`
	Listen                string        `yaml:"listen"`
	InboundTokenFile      string        `yaml:"inbound_token_file"`
	AllowInsecureLoopback bool          `yaml:"allow_insecure_loopback"`
	Credential            rawCredential `yaml:"credential"`
	Rotation              rawRotation   `yaml:"rotation"`
	Routes                []rawRoute    `yaml:"routes"`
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
	Header           string   `yaml:"header"`
	ValueFile        string   `yaml:"value_file"`
	Format           string   `yaml:"format"`
}

type rawRotation struct {
	AgeRecipients []string `yaml:"age_recipients"`
	StateFile     string   `yaml:"state_file"`
}

type rawRoute struct {
	Prefix               string   `yaml:"prefix"`
	Upstream             string   `yaml:"upstream"`
	AllowMethods         []string `yaml:"allow_methods"`
	AllowTools           []string `yaml:"allow_tools"`
	AllowAllTools        bool     `yaml:"allow_all_tools"`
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
			return Config{}, fmt.Errorf("%w: %v", ErrUnknownKey, err)
		}
		return Config{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return validate(raw)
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

// ValidName reports whether name is a valid instance name, the config's
// top-level name that refresh-token envelopes bind to.
func ValidName(name string) bool { return namePattern.MatchString(name) }

// validate checks the decoded config and applies defaults.
func validate(raw rawConfig) (Config, error) {
	if !ValidName(raw.Name) {
		return Config{}, fmt.Errorf("%w: name is required and must match %s", ErrInvalid, namePattern)
	}
	cfg := Config{
		Name:                  raw.Name,
		Listen:                raw.Listen,
		InboundTokenFile:      raw.InboundTokenFile,
		AllowInsecureLoopback: raw.AllowInsecureLoopback,
	}
	if cfg.Listen == "" {
		cfg.Listen = DefaultListen
	}
	if _, _, err := net.SplitHostPort(cfg.Listen); err != nil {
		return Config{}, fmt.Errorf("%w: listen: %v", ErrInvalid, err)
	}
	if cfg.InboundTokenFile == "" {
		return Config{}, fmt.Errorf("%w: inbound_token_file is required", ErrInvalid)
	}

	cred, err := validateCredential(raw.Credential, cfg.AllowInsecureLoopback)
	if err != nil {
		return Config{}, err
	}
	cfg.Credential = cred

	rot, err := validateRotation(raw.Rotation)
	if err != nil {
		return Config{}, err
	}
	if rot.Enabled() && cred.Type != CredentialOAuth2Refresh {
		return Config{}, fmt.Errorf("%w: rotation applies only to oauth2_refresh credentials", ErrInvalid)
	}
	cfg.Rotation = rot

	routes, err := validateRoutes(raw.Routes, cfg.AllowInsecureLoopback)
	if err != nil {
		return Config{}, err
	}
	cfg.Routes = routes
	return cfg, nil
}

func validateCredential(rc rawCredential, allowLoopback bool) (Credential, error) {
	switch CredentialType(rc.Type) {
	case CredentialOAuth2Refresh:
		if err := rejectSet("oauth2_refresh", map[string]bool{
			"header": rc.Header != "", "value_file": rc.ValueFile != "", "format": rc.Format != "",
		}); err != nil {
			return Credential{}, err
		}
		if err := CheckURL("credential.token_url", rc.TokenURL, allowLoopback); err != nil {
			return Credential{}, err
		}
		if rc.ClientID == "" {
			return Credential{}, fmt.Errorf("%w: credential.client_id is required", ErrInvalid)
		}
		if rc.RefreshTokenFile == "" {
			return Credential{}, fmt.Errorf("%w: credential.refresh_token_file is required", ErrInvalid)
		}
		if slices.Contains(rc.Scopes, "") {
			return Credential{}, fmt.Errorf("%w: credential.scopes must not contain empty entries", ErrInvalid)
		}
		style := AuthStyle(rc.AuthStyle)
		switch style {
		case "":
			style = AuthStyleAuto
		case AuthStyleAuto, AuthStyleHeader, AuthStyleParams:
		default:
			return Credential{}, fmt.Errorf("%w: credential.auth_style must be header, params or auto", ErrInvalid)
		}
		return Credential{Type: CredentialOAuth2Refresh, OAuth2: &OAuth2{
			TokenURL:         rc.TokenURL,
			ClientID:         rc.ClientID,
			ClientSecretFile: rc.ClientSecretFile,
			RefreshTokenFile: rc.RefreshTokenFile,
			Scopes:           rc.Scopes,
			AuthStyle:        style,
			Issuer:           rc.Issuer,
		}}, nil

	case CredentialStatic:
		if err := rejectSet("static", map[string]bool{
			"token_url": rc.TokenURL != "", "client_id": rc.ClientID != "",
			"client_secret_file": rc.ClientSecretFile != "", "refresh_token_file": rc.RefreshTokenFile != "",
			"scopes": rc.Scopes != nil, "auth_style": rc.AuthStyle != "", "issuer": rc.Issuer != "",
		}); err != nil {
			return Credential{}, err
		}
		if rc.ValueFile == "" {
			return Credential{}, fmt.Errorf("%w: credential.value_file is required", ErrInvalid)
		}
		s := Static{Header: rc.Header, ValueFile: rc.ValueFile, Format: rc.Format}
		if s.Header == "" {
			s.Header = DefaultStaticHeader
		}
		if !headerToken.MatchString(s.Header) {
			return Credential{}, fmt.Errorf("%w: credential.header is not a valid header name", ErrInvalid)
		}
		if s.Format == "" {
			s.Format = DefaultStaticFormat
		}
		if !strings.Contains(s.Format, ValuePlaceholder) {
			return Credential{}, fmt.Errorf("%w: credential.format must contain %s", ErrInvalid, ValuePlaceholder)
		}
		if strings.ContainsFunc(s.Format, isControl) {
			return Credential{}, fmt.Errorf("%w: credential.format must not contain control characters", ErrInvalid)
		}
		return Credential{Type: CredentialStatic, Static: &s}, nil

	case "":
		return Credential{}, fmt.Errorf("%w: credential.type is required", ErrInvalid)
	default:
		return Credential{}, fmt.Errorf("%w: credential.type must be oauth2_refresh or static", ErrInvalid)
	}
}

// rejectSet returns an error naming the first (sorted) key that is set but
// doesn't belong to credential type typ.
func rejectSet(typ string, set map[string]bool) error {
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
	return fmt.Errorf("%w: credential.%s is not valid for type %s", ErrInvalid, bad[0], typ)
}

func validateRotation(rr rawRotation) (Rotation, error) {
	if len(rr.AgeRecipients) == 0 {
		if rr.StateFile != "" {
			return Rotation{}, fmt.Errorf("%w: rotation.state_file requires rotation.age_recipients", ErrInvalid)
		}
		return Rotation{}, nil
	}
	if rr.StateFile == "" {
		return Rotation{}, fmt.Errorf("%w: rotation.age_recipients requires rotation.state_file", ErrInvalid)
	}
	if !filepath.IsAbs(rr.StateFile) {
		return Rotation{}, fmt.Errorf("%w: rotation.state_file must be an absolute path", ErrInvalid)
	}
	rot := Rotation{StateFile: rr.StateFile}
	for i, s := range rr.AgeRecipients {
		// One recipient per entry: a newline would let one entry smuggle in
		// several lines (or a comment) to the line-oriented parser.
		if s == "" || strings.ContainsAny(s, "\r\n#") {
			return Rotation{}, fmt.Errorf("%w: rotation.age_recipients[%d] must be a single age1pq1 recipient", ErrInvalid, i)
		}
		recs, err := age.ParsePostQuantumRecipients(strings.NewReader(s))
		if err != nil {
			if strings.HasPrefix(s, "age1") && !strings.HasPrefix(s, "age1pq1") {
				return Rotation{}, fmt.Errorf("%w: rotation.age_recipients[%d] is a legacy X25519 key; generate a post-quantum key with age-keygen (v1.4+ defaults to -pq) and use its age1pq1 recipient",
					ErrLegacyRecipient, i)
			}
			return Rotation{}, fmt.Errorf("%w: rotation.age_recipients[%d]: %v", ErrInvalid, i, err)
		}
		rot.AgeRecipients = append(rot.AgeRecipients, s)
		rot.Recipients = append(rot.Recipients, recs...)
	}
	return rot, nil
}

func validateRoutes(rrs []rawRoute, allowLoopback bool) ([]Route, error) {
	if len(rrs) == 0 {
		return nil, fmt.Errorf("%w: at least one route is required", ErrInvalid)
	}
	routes := make([]Route, 0, len(rrs))
	for i, rr := range rrs {
		where := fmt.Sprintf("routes[%d]", i)
		if !prefixPattern.MatchString(rr.Prefix) || path.Clean(rr.Prefix) != rr.Prefix {
			return nil, fmt.Errorf("%w: %s.prefix must be an absolute, clean path like /gmail with no trailing slash", ErrInvalid, where)
		}
		for _, seg := range strings.Split(rr.Prefix[1:], "/") {
			if seg == "." || seg == ".." {
				return nil, fmt.Errorf("%w: %s.prefix must not contain dot segments", ErrInvalid, where)
			}
		}
		for _, reserved := range ReservedPaths {
			if overlaps(rr.Prefix, reserved) {
				return nil, fmt.Errorf("%w: %s.prefix %s shadows %s", ErrRouteConflict, where, rr.Prefix, reserved)
			}
		}
		for j, prev := range routes {
			if overlaps(rr.Prefix, prev.Prefix) {
				return nil, fmt.Errorf("%w: %s.prefix %s overlaps routes[%d].prefix %s", ErrRouteConflict, where, rr.Prefix, j, prev.Prefix)
			}
		}
		if err := CheckURL(where+".upstream", rr.Upstream, allowLoopback); err != nil {
			return nil, err
		}
		methods, err := validateMethods(where, rr.AllowMethods)
		if err != nil {
			return nil, err
		}
		tools, err := validateTools(where, rr.AllowTools, rr.AllowAllTools)
		if err != nil {
			return nil, err
		}
		routes = append(routes, Route{
			Prefix:               rr.Prefix,
			Upstream:             rr.Upstream,
			AllowMethods:         methods,
			AllowTools:           tools,
			AllowAllTools:        rr.AllowAllTools,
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

// validateTools enforces the "*" gate: "*" must be the only entry and
// requires allow_all_tools, and allow_all_tools requires exactly ["*"].
func validateTools(where string, ts []string, allowAll bool) ([]string, error) {
	hasStar := slices.Contains(ts, "*")
	switch {
	case hasStar && !allowAll:
		return nil, fmt.Errorf("%w (%s)", ErrWildcardTools, where)
	case allowAll && (len(ts) != 1 || !hasStar):
		return nil, fmt.Errorf(`%w: %s.allow_all_tools requires allow_tools: ["*"]`, ErrInvalid, where)
	case allowAll:
		return ts, nil
	}
	seen := make(map[string]bool, len(ts))
	for _, t := range ts {
		if t == "" || seen[t] {
			return nil, fmt.Errorf("%w: %s.allow_tools entries must be non-empty and unique", ErrInvalid, where)
		}
		seen[t] = true
	}
	if ts == nil {
		ts = []string{}
	}
	return ts, nil
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f }
