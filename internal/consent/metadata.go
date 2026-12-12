// ABOUTME: Pure validation of RFC 9728 resource metadata, RFC 8414 authorization
// ABOUTME: server metadata and the authorization callback (state, iss, error).

package consent

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
)

// ResourceMetadata is the subset of RFC 9728 protected-resource metadata
// consent uses.
type ResourceMetadata struct {
	Resource             string   `json:"resource"`
	AuthorizationServers []string `json:"authorization_servers"`
	ScopesSupported      []string `json:"scopes_supported"`
}

// AuthServerMetadata is the subset of RFC 8414 authorization server metadata
// consent uses. ResourceParameterSupported is a non-standard member some
// servers (Todoist) advertise for RFC 8707.
type AuthServerMetadata struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	RegistrationEndpoint              string   `json:"registration_endpoint"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
	IssParameterSupported             bool     `json:"authorization_response_iss_parameter_supported"`
	ResourceParameterSupported        bool     `json:"resource_parameter_supported"`
}

// CheckEndpoint applies the https-only rule (S8) to a URL named field. Plain
// http to a loopback host passes only with allowLoopback, which tests set.
func CheckEndpoint(field, raw string, allowLoopback bool) error {
	if err := config.CheckURL(field, raw, allowLoopback); err != nil {
		return fmt.Errorf("%w: %w", ErrInsecureEndpoint, err)
	}
	return nil
}

// SameIssuer reports whether an RFC 9728 authorization_servers entry and an
// RFC 8414 metadata issuer name the same server. It is used for that one
// comparison only: the callback iss must equal the metadata issuer exactly.
// The one tolerated difference is a lone trailing slash on an empty path:
// both spellings build the same well-known URL (RFC 8414 section 3.1), and
// Google lists https://accounts.google.com/ in its resource metadata while
// its authorization server metadata and iss say https://accounts.google.com.
// Any other path must match exactly (https://readwise.io/o/ is not .../o).
func SameIssuer(a, b string) bool {
	if a == b {
		return true
	}
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)
	if errA != nil || errB != nil {
		return false
	}
	root := func(u *url.URL) bool { return u.Path == "" || u.Path == "/" }
	return root(ua) && root(ub) && strings.TrimSuffix(a, "/") == strings.TrimSuffix(b, "/")
}

// ParseResourceMetadata decodes RFC 9728 metadata and checks that its
// resource equals resource exactly and that every authorization server is an
// https URL.
func ParseResourceMetadata(body []byte, resource string, allowLoopback bool) (ResourceMetadata, error) {
	var m ResourceMetadata
	if err := json.Unmarshal(body, &m); err != nil {
		return ResourceMetadata{}, fmt.Errorf("%w: resource metadata is not a valid JSON object", ErrDiscovery)
	}
	if m.Resource != resource {
		return ResourceMetadata{}, fmt.Errorf("%w: metadata names %q", ErrResourceMismatch, Sanitize(m.Resource))
	}
	for _, as := range m.AuthorizationServers {
		if err := CheckEndpoint("authorization_servers", as, allowLoopback); err != nil {
			return ResourceMetadata{}, err
		}
	}
	return m, nil
}

// ParseAuthServerMetadata decodes RFC 8414 metadata fetched for issuer and
// checks: issuer equals the identifier the well-known URL was built from;
// the endpoints are https; a registration endpoint exists when needed; and
// S256 is supported when the server lists its PKCE methods.
func ParseAuthServerMetadata(body []byte, issuer string, needRegistration, allowLoopback bool) (AuthServerMetadata, error) {
	var m AuthServerMetadata
	if err := json.Unmarshal(body, &m); err != nil {
		return AuthServerMetadata{}, fmt.Errorf("%w: authorization server metadata is not a valid JSON object", ErrDiscovery)
	}
	if !SameIssuer(m.Issuer, issuer) {
		return AuthServerMetadata{}, fmt.Errorf("%w: want %q, metadata says %q", ErrIssuerMismatch, Sanitize(issuer), Sanitize(m.Issuer))
	}
	endpoints := [][2]string{
		{"authorization_endpoint", m.AuthorizationEndpoint},
		{"token_endpoint", m.TokenEndpoint},
	}
	if needRegistration {
		if m.RegistrationEndpoint == "" {
			return AuthServerMetadata{}, fmt.Errorf("%w: --register given, but the authorization server has no registration_endpoint", ErrDiscovery)
		}
		endpoints = append(endpoints, [2]string{"registration_endpoint", m.RegistrationEndpoint})
	}
	for _, e := range endpoints {
		if err := CheckEndpoint(e[0], e[1], allowLoopback); err != nil {
			return AuthServerMetadata{}, err
		}
	}
	if len(m.CodeChallengeMethodsSupported) > 0 && !slices.Contains(m.CodeChallengeMethodsSupported, "S256") {
		return AuthServerMetadata{}, fmt.Errorf("%w: authorization server does not support PKCE S256", ErrDiscovery)
	}
	return m, nil
}

// Callback is what the flow expects of the authorization response.
type Callback struct {
	State       string
	Issuer      string // empty when unknown
	IssRequired bool   // authorization_response_iss_parameter_supported
}

// Check validates the redirect's query and returns the authorization code.
// Order: state first (an unsolicited redirect is rejected outright), then iss
// (RFC 9207, before anything else from the response is trusted; it must equal
// Issuer by simple string comparison), then an error response, then the code.
// AS-supplied text is sanitized.
func (c Callback) Check(q url.Values) (string, error) {
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(c.State)) != 1 {
		return "", ErrStateMismatch
	}
	iss, hasIss := q["iss"]
	switch {
	case hasIss && c.Issuer == "":
		return "", fmt.Errorf("%w: callback carries iss but the issuer is unknown (no authorization server metadata)", ErrIssMismatch)
	case hasIss && (len(iss) != 1 || iss[0] != c.Issuer):
		return "", ErrIssMismatch
	case !hasIss && c.IssRequired:
		return "", fmt.Errorf("%w: iss missing, but the server advertises authorization_response_iss_parameter_supported", ErrIssMismatch)
	}
	if e := q.Get("error"); e != "" {
		return "", fmt.Errorf("%w: %s: %s", ErrAuthorization, Sanitize(e), Sanitize(q.Get("error_description")))
	}
	code := q.Get("code")
	if code == "" {
		return "", fmt.Errorf("%w: callback has no code", ErrAuthorization)
	}
	return code, nil
}
