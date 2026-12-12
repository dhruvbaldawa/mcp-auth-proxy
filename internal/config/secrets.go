// ABOUTME: Loads the secret files a Config references through an injected
// ABOUTME: reader; values are trimmed, must be non-empty, and never appear in errors.

package config

import (
	"bytes"
	"fmt"
	"log/slog"
	"unicode/utf8"
)

const redacted = "REDACTED"

// Secrets holds the secret values loaded from the files a Config references.
// Fields for files the config doesn't reference are empty. String, GoString
// and LogValue redact everything, so accidental printing or logging is safe.
type Secrets struct {
	InboundToken string
	// ClientSecret is empty for public oauth2 clients.
	ClientSecret string
	// RefreshTokenFile is the trimmed content of refresh_token_file: a raw
	// token or a v1 envelope. Parse it with envelope.ParseRefreshTokenFile.
	RefreshTokenFile string
	// StaticValue is the static credential value substituted into Format.
	StaticValue string
}

// String redacts all values.
func (Secrets) String() string { return "config.Secrets{" + redacted + "}" }

// GoString redacts all values for %#v.
func (s Secrets) GoString() string { return s.String() }

// LogValue redacts all values for slog.
func (Secrets) LogValue() slog.Value { return slog.StringValue(redacted) }

// LoadSecrets reads every secret file cfg references using readFile (os.ReadFile
// in production). Each value is stripped of surrounding whitespace and must be
// non-empty. Single-line secrets (inbound token, client secret, static value)
// must also be valid UTF-8 with no control characters, because they end up in
// header values. Errors name the config key and path, never file contents.
func LoadSecrets(cfg Config, readFile func(string) ([]byte, error)) (Secrets, error) {
	var s Secrets
	var err error
	if s.InboundToken, err = loadSecret(readFile, "inbound_token_file", cfg.InboundTokenFile, true); err != nil {
		return Secrets{}, err
	}
	switch cfg.Credential.Type {
	case CredentialOAuth2Refresh:
		o := cfg.Credential.OAuth2
		if o.ClientSecretFile != "" {
			if s.ClientSecret, err = loadSecret(readFile, "credential.client_secret_file", o.ClientSecretFile, true); err != nil {
				return Secrets{}, err
			}
		}
		// Multi-line is allowed: the envelope is JSON and may be pretty-printed.
		if s.RefreshTokenFile, err = loadSecret(readFile, "credential.refresh_token_file", o.RefreshTokenFile, false); err != nil {
			return Secrets{}, err
		}
	case CredentialStatic:
		if s.StaticValue, err = loadSecret(readFile, "credential.value_file", cfg.Credential.Static.ValueFile, true); err != nil {
			return Secrets{}, err
		}
	default:
		return Secrets{}, fmt.Errorf("%w: unknown credential type", ErrInvalid)
	}
	return s, nil
}

// loadSecret reads and trims one secret file. The underlying read error is
// wrapped as-is: os.ReadFile errors carry the path, not the contents.
func loadSecret(readFile func(string) ([]byte, error), key, path string, singleLine bool) (string, error) {
	b, err := readFile(path)
	if err != nil {
		return "", fmt.Errorf("%s: %w", key, err)
	}
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return "", fmt.Errorf("%s %s: file is empty", key, path)
	}
	if singleLine && (!utf8.Valid(b) || bytes.ContainsFunc(b, isControl)) {
		return "", fmt.Errorf("%s %s: secret must be a single line of valid UTF-8 without control characters", key, path)
	}
	return string(b), nil
}
