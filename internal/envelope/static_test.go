// ABOUTME: Tests for the v1 static-key envelope: round trip, strict decode rejections,
// ABOUTME: key validation, the instance binding, and that nothing prints the key.

package envelope

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/testutil"
)

const fakeStaticKey = "fake-static-api-key-env-3a9d"

const staticCfgYAML = `
age_identity_file: /run/secrets/age.key
providers:
  - name: context7
    inbound_token_file: /run/secrets/in
    credential: {type: static, header: X-Api-Key, format: "{{value}}"}
    routes: [{prefix: /c7, upstream: "https://mcp.context7.com/mcp"}]
`

func staticHygiene(t *testing.T) *testutil.Hygiene {
	h := testutil.NewHygiene(t)
	h.Register(fakeStaticKey, fakeToken)
	return h
}

func validStaticKey() StaticKey {
	return StaticKey{Instance: "context7", Key: fakeStaticKey, SetAt: time.Date(2026, 12, 12, 11, 0, 0, 0, time.UTC)}
}

func TestStaticKeyRoundTrip(t *testing.T) {
	h := staticHygiene(t)
	b, err := EncodeStaticKey(validStaticKey())
	if err != nil {
		t.Fatal(err)
	}
	want := `{"v":1,"kind":"mcp-auth-proxy/static-key","instance":"context7","key":"` + fakeStaticKey + `","set_at":"2026-12-12T11:00:00Z"}`
	if string(b) != want {
		t.Fatalf("encoded = %s", b)
	}
	got, err := DecodeStaticKey(b)
	if err != nil {
		t.Fatal(err)
	}
	if got != (StaticKey{V: 1, Kind: KindStaticKey, Instance: "context7", Key: fakeStaticKey, SetAt: validStaticKey().SetAt}) {
		t.Fatalf("decoded = %#v", got)
	}
	if err := CheckStaticBinding(got, parseCfg(t, staticCfgYAML)); err != nil {
		t.Fatalf("CheckStaticBinding = %v", err)
	}
	// Printing or logging the envelope never shows the key.
	h.Capture(fmt.Sprintf("%v %+v %#v %s", got, got, got, got))
	h.Logger().Info("decoded", "static", got)
}

func TestStaticKeyDecodeRejections(t *testing.T) {
	good := `"v":1,"kind":"mcp-auth-proxy/static-key","instance":"context7","key":"` + fakeStaticKey + `"`
	refresh, err := Encode(validEnvelope())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, data string
		want       error
	}{
		{"refresh-token envelope", string(refresh), ErrMalformed},
		{"wrong kind", strings.Replace("{"+good+"}", KindStaticKey, Kind, 1), ErrUnknownKind},
		{"wrong version", strings.Replace("{"+good+"}", `"v":1`, `"v":2`, 1), ErrUnsupportedVersion},
		{"unknown member", "{" + good + `,"note":"x"}`, ErrMalformed},
		{"duplicate key member", "{" + good + `,"Key":"` + fakeStaticKey + `"}`, ErrMalformed},
		{"client_secret", "{" + good + `,"client_secret":"x"}`, ErrClientSecret},
		{"trailing data", "{" + good + "} {}", ErrMalformed},
		{"missing instance", strings.Replace("{"+good+"}", `"instance":"context7",`, "", 1), ErrMalformed},
		{"empty key", strings.Replace("{"+good+"}", fakeStaticKey, "", 1), ErrMalformed},
		{"key with newline", strings.Replace("{"+good+"}", fakeStaticKey, fakeStaticKey+`\nX-Evil: 1`, 1), ErrMalformed},
		{"key with surrounding space", strings.Replace("{"+good+"}", fakeStaticKey, " "+fakeStaticKey, 1), ErrMalformed},
		{"key wrong type", strings.Replace("{"+good+"}", `"`+fakeStaticKey+`"`, "123", 1), ErrMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := staticHygiene(t)
			_, err := DecodeStaticKey([]byte(tc.data))
			if !errors.Is(err, tc.want) {
				t.Fatalf("DecodeStaticKey = %v, want %v", err, tc.want)
			}
			h.Capture(err.Error())
		})
	}
}

func TestEncodeStaticKeyRejectsBadKey(t *testing.T) {
	for _, k := range []string{"", "a\x00b", "a\rb", "tab\tkey", " lead", "trail ", "bad\xffutf8"} {
		h := staticHygiene(t)
		s := validStaticKey()
		s.Key = k
		_, err := EncodeStaticKey(s)
		if !errors.Is(err, ErrMalformed) {
			t.Fatalf("EncodeStaticKey(%q) = %v, want ErrMalformed", k, err)
		}
		h.Capture(err.Error())
	}
	if !ValidStaticKey("sk-live_ünïcode.key/with=chars") {
		t.Fatal("a printable single-line key must be valid")
	}
}

func TestCheckStaticBindingMismatch(t *testing.T) {
	for _, tc := range []struct {
		name  string
		s     StaticKey
		p     string
		field string
	}{
		{"instance", StaticKey{Instance: "parallel", Key: fakeStaticKey}, staticCfgYAML, "instance"},
		{"oauth2 provider", validStaticKey(), cfgYAML, "not static"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckStaticBinding(tc.s, parseCfg(t, tc.p))
			if !errors.Is(err, ErrBindingMismatch) || !strings.Contains(err.Error(), tc.field) {
				t.Fatalf("CheckStaticBinding = %v, want mismatch on %s", err, tc.field)
			}
		})
	}
}
