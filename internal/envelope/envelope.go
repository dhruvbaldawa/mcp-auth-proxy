// ABOUTME: The v1 refresh-token envelope: strict encode/decode, parsing of
// ABOUTME: refresh_token_file (raw token or envelope), and config binding checks.

// Package envelope implements the persisted refresh-token contract (v1):
//
//	{"v":1,"kind":"mcp-auth-proxy/refresh-token","instance":"…","issuer":"…",
//	 "token_url":"…","client_id":"…","scopes":["…"],"refresh_token":"…",
//	 "rotated_at":"…","seq":3}
//
// and the static-key envelope set-key writes (static.go). All functions are
// pure. Errors never contain the refresh token or the key.
package envelope

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
)

// Version and Kind identify a v1 refresh-token envelope.
const (
	Version = 1
	Kind    = "mcp-auth-proxy/refresh-token"
)

// Named errors, matched with errors.Is.
var (
	ErrMalformed          = errors.New("malformed envelope")
	ErrUnsupportedVersion = errors.New("unsupported envelope version")
	ErrUnknownKind        = errors.New("unknown envelope kind")
	ErrClientSecret       = errors.New("envelope must not contain client_secret")
	ErrBindingMismatch    = errors.New("envelope does not match config")
	ErrMalformedRawToken  = errors.New("malformed raw refresh token")
)

// members lists the envelope's JSON member names; any other member is rejected.
var members = []string{"v", "kind", "instance", "issuer", "token_url", "client_id", "scopes", "refresh_token", "rotated_at", "seq"}

// Envelope is a decoded v1 refresh-token envelope. String, GoString and
// LogValue omit RefreshToken.
type Envelope struct {
	V            int       `json:"v"`
	Kind         string    `json:"kind"`
	Instance     string    `json:"instance"`
	Issuer       string    `json:"issuer,omitempty"`
	TokenURL     string    `json:"token_url"`
	ClientID     string    `json:"client_id"`
	Scopes       []string  `json:"scopes"`
	RefreshToken string    `json:"refresh_token"`
	RotatedAt    time.Time `json:"rotated_at,omitzero"`
	// Seq is omitted when zero: consent's fresh envelope has no rotation yet,
	// and rotation always writes seq >= 1.
	Seq uint64 `json:"seq,omitempty"`
}

// String describes e without the refresh token.
func (e Envelope) String() string {
	return fmt.Sprintf("envelope{v:%d instance:%q token_url:%q client_id:%q seq:%d refresh_token:REDACTED}",
		e.V, e.Instance, e.TokenURL, e.ClientID, e.Seq)
}

// GoString is String, for %#v.
func (e Envelope) GoString() string { return e.String() }

// LogValue logs e's binding fields without the refresh token.
func (e Envelope) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("instance", e.Instance),
		slog.String("token_url", e.TokenURL),
		slog.String("client_id", e.ClientID),
		slog.Uint64("seq", e.Seq),
	)
}

// Encode validates e and returns its JSON encoding. V and Kind are set to the
// v1 values, so callers need not fill them.
func Encode(e Envelope) ([]byte, error) {
	e.V, e.Kind = Version, Kind
	if e.Scopes == nil {
		e.Scopes = []string{}
	}
	if err := validate(e); err != nil {
		return nil, err
	}
	// The envelope exists to carry the token; rotation and consent seal these
	// bytes with age before they touch disk; consent --force prints them.
	return json.Marshal(e) //nolint:gosec // G117: serializing the token is this function's purpose.
}

// Decode parses a v1 envelope strictly: one JSON object, exact member names,
// no duplicates (in any case), no unknown members, no trailing data.
func Decode(data []byte) (Envelope, error) {
	if err := checkMembers(data, members); err != nil {
		return Envelope{}, err
	}
	var e Envelope
	if err := json.Unmarshal(data, &e); err != nil {
		return Envelope{}, sanitize(err)
	}
	if err := validate(e); err != nil {
		return Envelope{}, err
	}
	return e, nil
}

// checkMembers scans the top-level object and rejects client_secret, member
// names not in allowed, duplicates, and anything after the object. encoding/json
// matches names case-insensitively and keeps the last duplicate, so this
// check runs before Unmarshal to make the decode exact.
func checkMembers(data []byte, allowed []string) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return fmt.Errorf("%w: not a JSON object", ErrMalformed)
	}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return sanitize(err)
		}
		name, _ := tok.(string)
		folded := strings.ToLower(name)
		switch {
		case folded == "client_secret":
			return ErrClientSecret
		case !slices.Contains(allowed, name):
			return fmt.Errorf("%w: unknown member %q", ErrMalformed, truncate(name))
		case seen[folded]:
			return fmt.Errorf("%w: duplicate member %q", ErrMalformed, name)
		}
		seen[folded] = true
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return sanitize(err)
		}
	}
	if _, err := dec.Token(); err != nil {
		return sanitize(err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: trailing data after the object", ErrMalformed)
	}
	return nil
}

// validate checks version, kind, required fields and the token_url scheme.
// Plain http is accepted only for loopback hosts here; CheckBinding then
// requires token_url to equal the config's, which needs the config's own
// allow_insecure_loopback opt-in for such a URL.
func validate(e Envelope) error {
	if e.V != Version {
		return fmt.Errorf("%w: %d", ErrUnsupportedVersion, e.V)
	}
	if e.Kind != Kind {
		return fmt.Errorf("%w: %q", ErrUnknownKind, truncate(e.Kind))
	}
	for name, v := range map[string]string{"instance": e.Instance, "client_id": e.ClientID} {
		if v == "" {
			return fmt.Errorf("%w: %s is required", ErrMalformed, name)
		}
	}
	if err := config.CheckURL("token_url", e.TokenURL, true); err != nil {
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if !validToken(e.RefreshToken) {
		return fmt.Errorf("%w: refresh_token must be non-empty printable ASCII without spaces", ErrMalformed)
	}
	return nil
}

// RefreshToken is the parsed content of refresh_token_file. Envelope is nil
// when the file held a raw token. String and LogValue redact Token.
type RefreshToken struct {
	Token    string
	Envelope *Envelope
}

// String redacts the token.
func (r RefreshToken) String() string { return "refresh-token{REDACTED}" }

// GoString redacts the token for %#v.
func (r RefreshToken) GoString() string { return r.String() }

// LogValue redacts the token for slog.
func (r RefreshToken) LogValue() slog.Value { return slog.StringValue("REDACTED") }

// ParseRefreshTokenFile accepts the content of refresh_token_file: a v1
// envelope or a raw token. Surrounding whitespace is ignored. Content that
// starts like JSON ({, [ or ") goes through the strict envelope decoder, so a
// JSON array or string is rejected instead of being taken as a raw token. A
// raw token must be printable ASCII without spaces.
func ParseRefreshTokenFile(data []byte) (RefreshToken, error) {
	data = bytes.TrimSpace(data)
	if len(data) > 0 && strings.ContainsRune(`{["`, rune(data[0])) {
		e, err := Decode(data)
		if err != nil {
			return RefreshToken{}, err
		}
		return RefreshToken{Token: e.RefreshToken, Envelope: &e}, nil
	}
	if !validToken(string(data)) {
		return RefreshToken{}, fmt.Errorf("%w: must be non-empty printable ASCII without spaces", ErrMalformedRawToken)
	}
	return RefreshToken{Token: string(data)}, nil
}

// CheckBinding reports whether e belongs to provider p: instance equals
// p.Name, and token_url, client_id, scopes (as sets) and, when configured,
// issuer equal the oauth2 credential's. Errors name the field, not the values.
func CheckBinding(e Envelope, p config.Provider) error {
	o := p.Credential.OAuth2
	if p.Credential.Type != config.CredentialOAuth2Refresh || o == nil {
		return fmt.Errorf("%w: credential type is not oauth2_refresh", ErrBindingMismatch)
	}
	switch {
	case e.Instance != p.Name:
		return fmt.Errorf("%w: instance", ErrBindingMismatch)
	case e.TokenURL != o.TokenURL:
		return fmt.Errorf("%w: token_url", ErrBindingMismatch)
	case e.ClientID != o.ClientID:
		return fmt.Errorf("%w: client_id", ErrBindingMismatch)
	case !sameSet(e.Scopes, o.Scopes):
		return fmt.Errorf("%w: scopes", ErrBindingMismatch)
	case o.Issuer != "" && e.Issuer != o.Issuer:
		return fmt.Errorf("%w: issuer", ErrBindingMismatch)
	}
	return nil
}

// sameSet reports whether a and b contain the same distinct strings.
func sameSet(a, b []string) bool {
	set := func(xs []string) []string {
		s := slices.Clone(xs)
		slices.Sort(s)
		return slices.Compact(s)
	}
	return slices.Equal(set(a), set(b))
}

// validToken reports whether s is non-empty printable ASCII without spaces,
// so it can be sent in a form body or header without escaping surprises.
func validToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// sanitize maps encoding/json errors to messages that can't echo input bytes:
// a SyntaxError's text quotes the offending character, which could be part
// of the token.
func sanitize(err error) error {
	var se *json.SyntaxError
	if errors.As(err, &se) {
		return fmt.Errorf("%w: invalid JSON at offset %d", ErrMalformed, se.Offset)
	}
	var te *json.UnmarshalTypeError
	if errors.As(err, &te) {
		return fmt.Errorf("%w: member %q has the wrong type", ErrMalformed, te.Field)
	}
	return fmt.Errorf("%w: invalid JSON", ErrMalformed)
}

// truncate bounds attacker-influenced names echoed in errors.
func truncate(s string) string {
	if len(s) > 64 {
		return s[:64] + "…"
	}
	return s
}
