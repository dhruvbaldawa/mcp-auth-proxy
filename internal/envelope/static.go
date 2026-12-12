// ABOUTME: The v1 static-key envelope that set-key writes: strict encode/decode,
// ABOUTME: key validation and the binding check against a static provider.

package envelope

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
)

// KindStaticKey identifies a v1 static-key envelope:
//
//	{"v":1,"kind":"mcp-auth-proxy/static-key","instance":"…","key":"…","set_at":"…"}
const KindStaticKey = "mcp-auth-proxy/static-key"

// staticMembers lists the static-key envelope's JSON member names.
var staticMembers = []string{"v", "kind", "instance", "key", "set_at"}

// StaticKey is a decoded v1 static-key envelope. String, GoString and
// LogValue omit Key.
type StaticKey struct {
	V        int       `json:"v"`
	Kind     string    `json:"kind"`
	Instance string    `json:"instance"`
	Key      string    `json:"key"`
	SetAt    time.Time `json:"set_at,omitzero"`
}

// String describes s without the key.
func (s StaticKey) String() string {
	return fmt.Sprintf("static-key{v:%d instance:%q key:REDACTED}", s.V, s.Instance)
}

// GoString is String, for %#v.
func (s StaticKey) GoString() string { return s.String() }

// LogValue logs s's instance without the key.
func (s StaticKey) LogValue() slog.Value {
	return slog.GroupValue(slog.String("instance", s.Instance))
}

// EncodeStaticKey validates s and returns its JSON encoding. V and Kind are
// set to the v1 values, so callers need not fill them.
func EncodeStaticKey(s StaticKey) ([]byte, error) {
	s.V, s.Kind = Version, KindStaticKey
	if err := validateStaticKey(s); err != nil {
		return nil, err
	}
	// set-key seals these bytes with age before they touch disk.
	return json.Marshal(s) //nolint:gosec // G117: serializing the key is this function's purpose.
}

// DecodeStaticKey parses a v1 static-key envelope as strictly as Decode does
// a refresh-token one. Errors never contain the key.
func DecodeStaticKey(data []byte) (StaticKey, error) {
	if err := checkMembers(data, staticMembers); err != nil {
		return StaticKey{}, err
	}
	var s StaticKey
	if err := json.Unmarshal(data, &s); err != nil {
		return StaticKey{}, sanitize(err)
	}
	if err := validateStaticKey(s); err != nil {
		return StaticKey{}, err
	}
	return s, nil
}

// validateStaticKey checks version, kind, instance and the key itself.
func validateStaticKey(s StaticKey) error {
	switch {
	case s.V != Version:
		return fmt.Errorf("%w: %d", ErrUnsupportedVersion, s.V)
	case s.Kind != KindStaticKey:
		return fmt.Errorf("%w: %q", ErrUnknownKind, truncate(s.Kind))
	case s.Instance == "":
		return fmt.Errorf("%w: instance is required", ErrMalformed)
	case !ValidStaticKey(s.Key):
		return fmt.Errorf("%w: key must be non-empty valid UTF-8 without control characters or surrounding whitespace", ErrMalformed)
	}
	return nil
}

// ValidStaticKey reports whether k can be injected into a header value
// unchanged: non-empty valid UTF-8, no control characters, and no leading or
// trailing whitespace (which HTTP would strip).
func ValidStaticKey(k string) bool {
	return k != "" && utf8.ValidString(k) &&
		!strings.ContainsFunc(k, func(r rune) bool { return r < 0x20 || r == 0x7f }) &&
		strings.TrimFunc(k, unicode.IsSpace) == k
}

// CheckStaticBinding reports whether s belongs to provider p: p uses a static
// credential and s's instance equals p.Name. Errors name the field, not values.
func CheckStaticBinding(s StaticKey, p config.Provider) error {
	switch {
	case p.Credential.Type != config.CredentialStatic:
		return fmt.Errorf("%w: credential type is not static", ErrBindingMismatch)
	case s.Instance != p.Name:
		return fmt.Errorf("%w: instance", ErrBindingMismatch)
	}
	return nil
}
