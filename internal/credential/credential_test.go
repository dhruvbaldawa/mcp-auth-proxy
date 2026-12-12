// ABOUTME: Tests for the static source and for New: config dispatch and
// ABOUTME: refresh-token parsing with envelope binding.

package credential

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/envelope"
)

const fakeStatic = "fake-static-api-key-0001"

func TestStatic(t *testing.T) {
	newHarness(t, fakeStatic)
	s := NewStatic(config.Static{Header: "X-Api-Key", Format: "Token {{value}}"}, fakeStatic)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://upstream.example/mcp", nil)
	gen, err := s.Apply(context.Background(), req)
	if err != nil || gen != 1 || req.Header.Get("X-Api-Key") != "Token "+fakeStatic {
		t.Fatalf("Apply: gen=%d err=%v header ok=%v", gen, err, req.Header.Get("X-Api-Key") == "Token "+fakeStatic)
	}
	if err := s.Mint(context.Background()); err != nil || !s.Ready() {
		t.Fatalf("Mint=%v Ready=%v", err, s.Ready())
	}
	if err := s.ForceRefresh(context.Background(), gen); !errors.Is(err, ErrNotRefreshable) {
		t.Fatalf("ForceRefresh = %v", err)
	}
	if !slices.Equal(s.Needles(), []string{fakeStatic}) {
		t.Fatal("Needles must return the static value")
	}
}

func baseConfig(tokenURL string) config.Config {
	o := oauthConfig(tokenURL, config.AuthStyleAuto)
	return config.Config{
		Name:       "gmail-read",
		Credential: config.Credential{Type: config.CredentialOAuth2Refresh, OAuth2: &o},
	}
}

func encodeEnvelope(t *testing.T, e envelope.Envelope) string {
	t.Helper()
	b, err := envelope.Encode(e)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestNew(t *testing.T) {
	const tokenURL = "https://oauth.example/token"
	bound := envelope.Envelope{Instance: "gmail-read", TokenURL: tokenURL, ClientID: fakeClientID, Scopes: []string{"read"}, RefreshToken: fakeRefresh}
	wrongInstance := bound
	wrongInstance.Instance = "todoist"

	t.Run("static", func(t *testing.T) {
		newHarness(t, fakeStatic)
		cfg := config.Config{Credential: config.Credential{Type: config.CredentialStatic,
			Static: &config.Static{Header: "Authorization", Format: config.DefaultStaticFormat}}}
		s, err := New(cfg, config.Secrets{StaticValue: fakeStatic}, Deps{})
		if err != nil {
			t.Fatal(err)
		}
		if hdr, _, _ := applyHeader(t, s); hdr != "Bearer "+fakeStatic {
			t.Fatal("static source from config injected the wrong header")
		}
	})

	for _, tc := range []struct {
		name    string
		content string
		want    error
	}{
		{"raw token", fakeRefresh, nil},
		{"bound envelope", encodeEnvelope(t, bound), nil},
		{"envelope for another instance", encodeEnvelope(t, wrongInstance), envelope.ErrBindingMismatch},
		{"malformed raw token", "has space " + fakeRefresh, envelope.ErrMalformedRawToken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hn := newHarness(t)
			s, err := New(baseConfig(tokenURL), config.Secrets{RefreshTokenFile: tc.content, ClientSecret: fakeClientSecret}, Deps{Logger: hn.h.Logger()})
			err = hn.capture(err)
			if !errors.Is(err, tc.want) {
				t.Fatalf("New error = %v, want %v", err, tc.want)
			}
			if tc.want != nil {
				return
			}
			if !slices.Contains(s.Needles(), fakeRefresh) || !slices.Contains(s.Needles(), fakeClientSecret) {
				t.Fatal("source does not hold the parsed refresh token and client secret")
			}
		})
	}

	t.Run("unknown type", func(t *testing.T) {
		if _, err := New(config.Config{}, config.Secrets{}, Deps{}); !errors.Is(err, config.ErrInvalid) {
			t.Fatalf("New error = %v", err)
		}
	})
}

func TestLoadRefreshTokenExposesEnvelope(t *testing.T) {
	const tokenURL = "https://oauth.example/token"
	hn := newHarness(t)
	e := envelope.Envelope{Instance: "gmail-read", TokenURL: tokenURL, ClientID: fakeClientID, Scopes: []string{"read"}, RefreshToken: fakeRefresh, Seq: 7}
	rt, err := LoadRefreshToken(baseConfig(tokenURL), config.Secrets{RefreshTokenFile: encodeEnvelope(t, e)})
	if err = hn.capture(err); err != nil {
		t.Fatal(err)
	}
	if rt.Token != fakeRefresh || rt.Envelope == nil || rt.Envelope.Seq != 7 {
		t.Fatal("LoadRefreshToken lost the token or the envelope's seq")
	}
	wrong := e
	wrong.Instance = "todoist"
	_, err = LoadRefreshToken(baseConfig(tokenURL), config.Secrets{RefreshTokenFile: encodeEnvelope(t, wrong)})
	if !errors.Is(hn.capture(err), envelope.ErrBindingMismatch) {
		t.Fatalf("unbound envelope error = %v", err)
	}
}
