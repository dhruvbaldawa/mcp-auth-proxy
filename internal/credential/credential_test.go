// ABOUTME: Tests for the static source and for New's dispatch on the
// ABOUTME: provider's credential type.

package credential

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
)

const fakeStatic = "fake-static-api-key-0001"

func TestStatic(t *testing.T) {
	hn := newHarness(t, fakeStatic)
	s := NewStatic(config.Static{Header: "X-Api-Key", Format: "Token {{value}}"}, fakeStatic)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://upstream.example/mcp", nil)
	if err != nil {
		t.Fatal(err)
	}
	gen, err := s.Apply(context.Background(), req)
	if hn.capture(err) != nil || gen != 1 || req.Header.Get("X-Api-Key") != "Token "+fakeStatic {
		t.Fatalf("Apply: gen=%d err=%v header ok=%v", gen, err, req.Header.Get("X-Api-Key") == "Token "+fakeStatic)
	}
	if err := hn.capture(s.Mint(context.Background())); err != nil || !s.Ready() {
		t.Fatalf("Mint=%v Ready=%v", err, s.Ready())
	}
	// The refusal is the only error text a static source produces; it must not carry the value.
	if err := hn.capture(s.ForceRefresh(context.Background(), gen)); !errors.Is(err, ErrNotRefreshable) {
		t.Fatalf("ForceRefresh = %v", err)
	}
	if !slices.Equal(s.Needles(), []string{fakeStatic}) {
		t.Fatal("Needles must return the static value")
	}
}

func TestNew(t *testing.T) {
	t.Run("static", func(t *testing.T) {
		newHarness(t, fakeStatic)
		c := config.Credential{Type: config.CredentialStatic,
			Static: &config.Static{Header: "Authorization", Format: config.DefaultStaticFormat}}
		s, err := New(c, config.ProviderSecrets{StaticValue: fakeStatic}, "", Deps{})
		if err != nil {
			t.Fatal(err)
		}
		if hdr, _, _ := applyHeader(s); hdr != "Bearer "+fakeStatic {
			t.Fatal("static source from config injected the wrong header")
		}
	})

	t.Run("oauth2", func(t *testing.T) {
		hn := newHarness(t)
		o := oauthConfig("https://oauth.example/token", config.AuthStyleAuto)
		c := config.Credential{Type: config.CredentialOAuth2Refresh, OAuth2: &o}
		s, err := New(c, config.ProviderSecrets{ClientSecret: fakeClientSecret}, fakeRefresh, Deps{Logger: hn.h.Logger()})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(s.Needles(), fakeRefresh) || !slices.Contains(s.Needles(), fakeClientSecret) {
			t.Fatal("source does not hold the refresh token and client secret")
		}
	})

	t.Run("unknown type", func(t *testing.T) {
		if _, err := New(config.Credential{}, config.ProviderSecrets{}, "", Deps{}); !errors.Is(err, config.ErrInvalid) {
			t.Fatalf("New error = %v", err)
		}
	})
}
