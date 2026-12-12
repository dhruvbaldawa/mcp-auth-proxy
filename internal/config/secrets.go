// ABOUTME: Loads the secret files a Config references through an injected
// ABOUTME: reader: the PQ age identity and each provider's tokens; values never appear in errors.

package config

import (
	"bytes"
	"fmt"
	"log/slog"
	"unicode/utf8"

	"filippo.io/age"
)

const redacted = "REDACTED"

// Secrets holds the secret values loaded from the files a Config references.
// String, GoString and LogValue redact everything, so accidental printing or
// logging is safe.
type Secrets struct {
	// Identity decrypts provider state files, and its recipient encrypts
	// them. It is nil when the config has no age_identity_file.
	Identity *age.HybridIdentity
	// Providers maps each provider's name to its secrets.
	Providers map[string]ProviderSecrets
}

// String redacts all values.
func (Secrets) String() string { return "config.Secrets{" + redacted + "}" }

// GoString redacts all values for %#v.
func (s Secrets) GoString() string { return s.String() }

// LogValue redacts all values for slog.
func (Secrets) LogValue() slog.Value { return slog.StringValue(redacted) }

// ProviderSecrets holds one provider's secret values. Fields for files the
// provider doesn't reference are empty. The refresh_token_file seed is not
// here: it is read only when the provider's state file is absent.
type ProviderSecrets struct {
	InboundToken string
	// ClientSecret is empty for public oauth2 clients.
	ClientSecret string
	// StaticValue is the static credential value substituted into Format.
	StaticValue string
}

// String redacts all values.
func (ProviderSecrets) String() string { return "config.ProviderSecrets{" + redacted + "}" }

// GoString redacts all values for %#v.
func (s ProviderSecrets) GoString() string { return s.String() }

// LogValue redacts all values for slog.
func (ProviderSecrets) LogValue() slog.Value { return slog.StringValue(redacted) }

// LoadSecrets reads every secret file cfg references using readFile
// (os.ReadFile in production): the age identity, then each provider's
// secrets. Inbound tokens must differ between providers (S10). Errors name
// the config key and path, never file contents.
func LoadSecrets(cfg Config, readFile func(string) ([]byte, error)) (Secrets, error) {
	s := Secrets{Providers: make(map[string]ProviderSecrets, len(cfg.Providers))}
	if cfg.AgeIdentityFile != "" {
		id, err := LoadIdentity(cfg.AgeIdentityFile, readFile)
		if err != nil {
			return Secrets{}, err
		}
		s.Identity = id
	}
	owner := make(map[string]string, len(cfg.Providers))
	for _, p := range cfg.Providers {
		ps, err := LoadProviderSecrets(p, readFile)
		if err != nil {
			return Secrets{}, err
		}
		if other, dup := owner[ps.InboundToken]; dup {
			return Secrets{}, fmt.Errorf("%w: providers %s and %s have the same inbound token; each provider needs its own", ErrInvalid, other, p.Name)
		}
		owner[ps.InboundToken] = p.Name
		s.Providers[p.Name] = ps
	}
	return s, nil
}

// LoadIdentity reads an age identity file and returns its single identity,
// which must be post-quantum (age-keygen -pq, the default from age v1.4).
// Errors never include the file's content or age's parse error text.
func LoadIdentity(path string, readFile func(string) ([]byte, error)) (*age.HybridIdentity, error) {
	b, err := readFile(path)
	if err != nil {
		return nil, fmt.Errorf("age_identity_file: %w", err)
	}
	ids, err := age.ParseIdentities(bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("%w: age_identity_file %s is not a valid age identity file", ErrInvalid, path)
	}
	if len(ids) != 1 {
		return nil, fmt.Errorf("%w: age_identity_file %s must hold exactly one identity, found %d", ErrInvalid, path, len(ids))
	}
	id, ok := ids[0].(*age.HybridIdentity)
	if !ok {
		return nil, fmt.Errorf("%w: age_identity_file %s holds a legacy X25519 identity; generate a post-quantum one with age-keygen (v1.4+ defaults to -pq)", ErrLegacyIdentity, path)
	}
	return id, nil
}

// LoadProviderSecrets reads one provider's inbound token and credential
// secrets. Each value is stripped of surrounding whitespace and must be a
// non-empty single line of valid UTF-8 with no control characters, because
// they end up in header values or form fields.
func LoadProviderSecrets(p Provider, readFile func(string) ([]byte, error)) (ProviderSecrets, error) {
	var s ProviderSecrets
	var err error
	key := func(k string) string { return "providers." + p.Name + "." + k }
	if s.InboundToken, err = LoadSecretFile(readFile, key("inbound_token_file"), p.InboundTokenFile); err != nil {
		return ProviderSecrets{}, err
	}
	switch p.Credential.Type {
	case CredentialOAuth2Refresh:
		if f := p.Credential.OAuth2.ClientSecretFile; f != "" {
			if s.ClientSecret, err = LoadSecretFile(readFile, key("credential.client_secret_file"), f); err != nil {
				return ProviderSecrets{}, err
			}
		}
	case CredentialStatic:
		if s.StaticValue, err = LoadSecretFile(readFile, key("credential.value_file"), p.Credential.Static.ValueFile); err != nil {
			return ProviderSecrets{}, err
		}
	default:
		return ProviderSecrets{}, fmt.Errorf("%w: unknown credential type", ErrInvalid)
	}
	return s, nil
}

// LoadSecretFile reads, trims and checks one single-line secret file; key
// names it in errors. The underlying read error is wrapped as-is: os.ReadFile
// errors carry the path (absolute, see Parse), not the contents.
func LoadSecretFile(readFile func(string) ([]byte, error), key, path string) (string, error) {
	b, err := readFile(path)
	if err != nil {
		return "", fmt.Errorf("%s: %w", key, err)
	}
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return "", fmt.Errorf("%s %s: file is empty", key, path)
	}
	if !utf8.Valid(b) || bytes.ContainsFunc(b, isControl) {
		return "", fmt.Errorf("%s %s: secret must be a single line of valid UTF-8 without control characters", key, path)
	}
	return string(b), nil
}
