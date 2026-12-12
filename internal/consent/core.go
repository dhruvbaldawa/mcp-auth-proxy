// ABOUTME: Pure consent helpers: PKCE S256 pairs and state from an injected
// ABOUTME: reader, well-known URL path insertion, the auth URL, and text sanitizing.

package consent

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/url"
	"strings"
	"unicode"
)

// PKCE is an RFC 7636 verifier and its S256 challenge.
type PKCE struct {
	Verifier  string
	Challenge string
}

// NewPKCE draws 32 bytes from r and returns the base64url verifier (43
// characters) and its S256 challenge, base64url(sha256(verifier)).
func NewPKCE(r io.Reader) (PKCE, error) {
	v, err := randomString(r)
	if err != nil {
		return PKCE{}, err
	}
	sum := sha256.Sum256([]byte(v))
	return PKCE{Verifier: v, Challenge: base64.RawURLEncoding.EncodeToString(sum[:])}, nil
}

// NewState draws 32 bytes from r and returns them base64url-encoded.
func NewState(r io.Reader) (string, error) { return randomString(r) }

// randomString returns 32 bytes from r, base64url-encoded without padding.
func randomString(r io.Reader) (string, error) {
	b := make([]byte, 32)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", fmt.Errorf("consent: reading randomness: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Well-known suffixes for RFC 9728 and RFC 8414 metadata.
const (
	ResourceMetadataSuffix   = "oauth-protected-resource"
	AuthServerMetadataSuffix = "oauth-authorization-server"
)

// WellKnownURL inserts /.well-known/<suffix> between the host and the path of
// id, after dropping a terminating slash (RFC 8414 section 3.1, RFC 9728
// section 3.1). https://readwise.io/o/ becomes
// https://readwise.io/.well-known/oauth-authorization-server/o.
func WellKnownURL(id, suffix string) (string, error) {
	u, err := url.Parse(id)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("%w: %q is not an absolute URL", ErrDiscovery, Sanitize(id))
	}
	path := strings.TrimSuffix(u.EscapedPath(), "/")
	return u.Scheme + "://" + u.Host + "/.well-known/" + suffix + path, nil
}

// AuthRequest holds the values of an authorization request.
type AuthRequest struct {
	Endpoint    string
	ClientID    string
	RedirectURI string
	Scopes      []string
	State       string
	Challenge   string
	Resource    string // RFC 8707; empty means not sent
	Extra       []Param
}

// AuthURL builds the authorization request URL. Extra parameters are added
// first, so the flow's own values win even if validation were bypassed.
func AuthURL(r AuthRequest) (string, error) {
	u, err := url.Parse(r.Endpoint)
	if err != nil {
		return "", fmt.Errorf("%w: authorization endpoint is not a valid URL", ErrDiscovery)
	}
	q := url.Values{}
	for _, p := range r.Extra {
		q.Set(p.Key, p.Value)
	}
	q.Set("response_type", "code")
	q.Set("client_id", r.ClientID)
	q.Set("redirect_uri", r.RedirectURI)
	q.Set("state", r.State)
	q.Set("code_challenge", r.Challenge)
	q.Set("code_challenge_method", "S256")
	q.Del("scope")
	if len(r.Scopes) > 0 {
		q.Set("scope", strings.Join(r.Scopes, " "))
	}
	q.Del("resource")
	if r.Resource != "" {
		q.Set("resource", r.Resource)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// maxSanitized bounds authorization-server text echoed to the terminal.
const maxSanitized = 200

// Sanitize makes authorization-server or user text safe to print: control
// characters (C0, DEL, C1, and Unicode format characters such as bidi
// overrides) are dropped and the result is capped at 200 runes.
func Sanitize(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == unicode.ReplacementChar {
			continue
		}
		if n == maxSanitized {
			b.WriteString("…")
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}
