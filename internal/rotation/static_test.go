// ABOUTME: Tests for static-key state: SealStaticKey/OpenStaticKey, and LoadStatic's
// ABOUTME: precedence (state over value_file seed, none means not ready) and failures.

package rotation

import (
	"bytes"
	"errors"
	"io/fs"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/envelope"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/testutil"
)

const (
	fakeStateKey = "fake-static-state-key-71d0"
	fakeSeedKey  = "fake-static-seed-key-04be"
)

// staticProvider returns the static provider "context7", with value_file seed when given.
func staticProvider(seed string) config.Provider {
	return config.Provider{Name: "context7", Credential: config.Credential{
		Type:   config.CredentialStatic,
		Static: &config.Static{Header: "X-Api-Key", Format: "{{value}}", ValueFile: seed},
	}}
}

// sealedKey seals a static-key envelope for instance to id's recipient.
func sealedKey(t *testing.T, id *age.HybridIdentity, instance, key string) []byte {
	t.Helper()
	b, err := SealStaticKey([]age.Recipient{id.Recipient()}, envelope.StaticKey{Instance: instance, Key: key})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSealOpenStaticKey(t *testing.T) {
	hy := testutil.NewHygiene(t)
	hy.Register(fakeStateKey)
	id, other := newIdentity(t), newIdentity(t)
	data := sealedKey(t, id, "context7", fakeStateKey)
	if bytes.Contains(data, []byte(fakeStateKey)) || !bytes.HasPrefix(data, []byte("age-encryption.org/v1\n")) {
		t.Fatal("sealed state is not binary age ciphertext hiding the key")
	}
	s, err := OpenStaticKey(id, data)
	if err != nil || s.Key != fakeStateKey || s.Instance != "context7" {
		t.Fatalf("OpenStaticKey = %v, %v", s, err)
	}
	if _, err := OpenStaticKey(other, data); !errors.Is(err, ErrDecrypt) || !strings.Contains(err.Error(), "mcp-auth-proxy recipient") {
		t.Fatalf("wrong identity: %v, want ErrDecrypt pointing at the recipient command", err)
	}
	// A refresh-token state is not a static key.
	if _, err := OpenStaticKey(id, sealedState(t, id, boundEnvelope(fakeRotated1, 1))); !errors.Is(err, envelope.ErrMalformed) {
		t.Fatalf("refresh-token state opened as a static key: %v", err)
	}
	if _, err := SealStaticKey([]age.Recipient{id.Recipient()}, envelope.StaticKey{Instance: "context7"}); !errors.Is(err, envelope.ErrMalformed) {
		t.Fatalf("sealing an empty key = %v, want ErrMalformed", err)
	}
}

// TestLoadStatic covers static startup precedence: the state file wins over
// the value_file seed, a missing state falls back to the seed, neither means
// no key (not ready), and a broken state never falls back.
func TestLoadStatic(t *testing.T) {
	id, wrongID := newIdentity(t), newIdentity(t)
	const state = "/state/context7.age"
	files := func(stateData []byte, seed string, seedExists bool) func(string) ([]byte, error) {
		return func(p string) ([]byte, error) {
			switch {
			case p == state && stateData != nil:
				return stateData, nil
			case p == "/seed" && seedExists:
				return []byte(seed), nil
			}
			return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrNotExist}
		}
	}
	good := sealedKey(t, id, "context7", fakeStateKey)
	cases := []struct {
		name    string
		p       config.Provider
		id      *age.HybridIdentity
		read    func(string) ([]byte, error)
		want    error
		mention string
		key     string
	}{
		{"state preferred over seed", staticProvider("/seed"), id, files(good, fakeSeedKey, true), nil, "", fakeStateKey},
		{"state without seed", staticProvider(""), id, files(good, "", false), nil, "", fakeStateKey},
		{"missing state falls back to seed", staticProvider("/seed"), id, files(nil, "  "+fakeSeedKey+"\n", true), nil, "", fakeSeedKey},
		{"seed without identity", staticProvider("/seed"), nil, files(nil, fakeSeedKey, true), nil, "", fakeSeedKey},
		{"neither gives no key", staticProvider(""), id, files(nil, "", false), nil, "", ""},
		{"wrong identity fails", staticProvider("/seed"), wrongID, files(good, fakeSeedKey, true), ErrDecrypt, "", ""},
		{"wrong instance fails", staticProvider("/seed"), id, files(sealedKey(t, id, "parallel", fakeStateKey), fakeSeedKey, true), envelope.ErrBindingMismatch, "instance", ""},
		{"state with no identity fails", staticProvider("/seed"), nil, files(good, fakeSeedKey, true), nil, "no age_identity_file", ""},
		{"seed missing", staticProvider("/seed"), id, files(nil, "", false), fs.ErrNotExist, "providers.context7.credential.value_file", ""},
		{"seed empty", staticProvider("/seed"), id, files(nil, " \t\r\n", true), nil, "value_file /seed: file is empty", ""},
		// A newline or control character in the value would split the injected header.
		{"seed inner newline", staticProvider("/seed"), id, files(nil, fakeSeedKey+"\nX-Evil: 1", true), nil, "single line", ""},
		{"seed control char", staticProvider("/seed"), id, files(nil, fakeSeedKey+"\x1b", true), nil, "single line", ""},
		{"unreadable state does not fall back", staticProvider("/seed"), id, func(p string) ([]byte, error) {
			if p == "/seed" {
				return []byte(fakeSeedKey), nil
			}
			return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrPermission}
		}, fs.ErrPermission, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hy := testutil.NewHygiene(t)
			hy.Register(fakeStateKey, fakeSeedKey)
			key, err := LoadStatic(tc.p, tc.id, state, tc.read)
			failing := tc.want != nil || tc.mention != ""
			if !failing {
				if err != nil || key != tc.key {
					t.Fatalf("LoadStatic = (key ok %v), %v", key == tc.key, err)
				}
				return
			}
			if err == nil {
				t.Fatal("LoadStatic succeeded, want an error")
			}
			hy.Capture(err.Error())
			if (tc.want != nil && !errors.Is(err, tc.want)) || !strings.Contains(err.Error(), tc.mention) || !strings.Contains(err.Error(), "context7") {
				t.Fatalf("LoadStatic error = %v, want %v mentioning %q and the provider", err, tc.want, tc.mention)
			}
			if key != "" {
				t.Fatal("a failed load returned a key")
			}
		})
	}
}
