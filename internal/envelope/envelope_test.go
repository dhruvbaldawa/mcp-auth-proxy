// ABOUTME: Tests for the v1 envelope: round trip, raw tokens, strict decode
// ABOUTME: rejections, each binding mismatch, and that errors never leak the token.

package envelope

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/testutil"
)

const fakeToken = "1//fake-refresh-token-abc123"

// Secret-looking values embedded in rejection cases; every error is checked for them.
const (
	fakeMemberSecret = "x-secret-value-5e1f"
	fakeOtherToken   = "other-token-value-77c2"
)

const cfgYAML = `
age_identity_file: /run/secrets/age.key
providers:
  - name: gmail-read
    inbound_token_file: /run/secrets/in
    credential:
      type: oauth2_refresh
      token_url: https://oauth2.googleapis.com/token
      client_id: cid.apps.googleusercontent.com
      scopes: [https://www.googleapis.com/auth/gmail.readonly, https://www.googleapis.com/auth/calendar.events.readonly]
    routes:
      - prefix: /gmail
        upstream: https://gmailmcp.googleapis.com/mcp/v1
`

// parseCfg parses yml and returns its first provider.
func parseCfg(t *testing.T, yml string) config.Provider {
	t.Helper()
	cfg, err := config.Parse([]byte(yml))
	if err != nil {
		t.Fatalf("config.Parse: %v", err)
	}
	return cfg.Providers[0]
}

func validEnvelope() Envelope {
	return Envelope{
		Instance:     "gmail-read",
		Issuer:       "https://accounts.google.com",
		TokenURL:     "https://oauth2.googleapis.com/token",
		ClientID:     "cid.apps.googleusercontent.com",
		Scopes:       []string{"https://www.googleapis.com/auth/calendar.events.readonly", "https://www.googleapis.com/auth/gmail.readonly"},
		RefreshToken: fakeToken,
		RotatedAt:    time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC),
		Seq:          3,
	}
}

func hygiene(t *testing.T) *testutil.Hygiene {
	h := testutil.NewHygiene(t)
	h.Register(fakeToken, fakeMemberSecret, fakeOtherToken)
	return h
}

func TestEncodeDecodeRoundTrip(t *testing.T) {
	h := hygiene(t)
	b, err := Encode(validEnvelope())
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	for _, m := range []string{`"v":1`, `"kind":"mcp-auth-proxy/refresh-token"`, `"rotated_at":"2026-12-12T10:00:00Z"`, `"seq":3`} {
		if !strings.Contains(string(b), m) {
			t.Fatalf("encoding %s lacks %s", b, m)
		}
	}
	got, err := Decode(b)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	want := validEnvelope()
	want.V, want.Kind = Version, Kind
	if fmt.Sprint(got.Scopes) != fmt.Sprint(want.Scopes) || got.RefreshToken != want.RefreshToken ||
		!got.RotatedAt.Equal(want.RotatedAt) || got.Seq != want.Seq || got.Instance != want.Instance ||
		got.Issuer != want.Issuer || got.TokenURL != want.TokenURL || got.ClientID != want.ClientID || got.V != 1 || got.Kind != Kind {
		t.Fatal("round trip changed the envelope")
	}
	// Printing and logging an envelope redacts the token.
	h.Capture(fmt.Sprintf("%v %+v %#v %s", got, got, got, got))
	h.Logger().Info("envelope", "env", got)
}

func TestEncodeOmitsZeroRotatedAtAndRejectsInvalid(t *testing.T) {
	e := validEnvelope()
	e.RotatedAt = time.Time{}
	e.Issuer = ""
	b, err := Encode(e)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if strings.Contains(string(b), "rotated_at") || strings.Contains(string(b), "issuer") {
		t.Fatalf("zero rotated_at / empty issuer should be omitted: %s", b)
	}
	e.TokenURL = "http://oauth2.googleapis.com/token"
	if _, err := Encode(e); !errors.Is(err, config.ErrInsecureURL) {
		t.Fatalf("Encode http token_url = %v, want ErrInsecureURL", err)
	}
}

// consent writes a fresh envelope with no seq; rotation's first write is seq 1.
func TestZeroSeqOmittedAndMissingSeqAccepted(t *testing.T) {
	hygiene(t)
	e := validEnvelope()
	e.Seq = 0
	b, err := Encode(e)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if strings.Contains(string(b), `"seq"`) {
		t.Fatalf("zero seq should be omitted: %s", b)
	}
	got, err := Decode(b)
	if err != nil {
		t.Fatalf("Decode without seq: %v", err)
	}
	if got.Seq != 0 || got.RefreshToken != fakeToken {
		t.Fatalf("Decode without seq: seq=%d token ok=%v", got.Seq, got.RefreshToken == fakeToken)
	}
}

func TestParseRefreshTokenFile(t *testing.T) {
	hygiene(t)
	raw, err := ParseRefreshTokenFile([]byte("\n  " + fakeToken + "\n"))
	if err != nil {
		t.Fatalf("raw token: %v", err)
	}
	if raw.Token != fakeToken || raw.Envelope != nil {
		t.Fatal("raw token not parsed as raw")
	}

	b, err := Encode(validEnvelope())
	if err != nil {
		t.Fatal(err)
	}
	pretty := strings.ReplaceAll(string(b), ",", ",\n  ")
	env, err := ParseRefreshTokenFile([]byte("\n" + pretty + "\n"))
	if err != nil {
		t.Fatalf("envelope: %v", err)
	}
	if env.Token != fakeToken || env.Envelope == nil || env.Envelope.Seq != 3 {
		t.Fatal("envelope not parsed")
	}
}

func TestDecodeRejections(t *testing.T) {
	base := func() map[string]string {
		return map[string]string{
			"v": `1`, "kind": `"mcp-auth-proxy/refresh-token"`, "instance": `"gmail-read"`,
			"token_url": `"https://oauth2.googleapis.com/token"`, "client_id": `"cid"`,
			"scopes": `[]`, "refresh_token": `"` + fakeToken + `"`, "seq": `0`,
		}
	}
	build := func(m map[string]string, extra ...string) string {
		var parts []string
		for _, k := range []string{"v", "kind", "instance", "token_url", "client_id", "scopes", "refresh_token", "seq"} {
			if v, ok := m[k]; ok {
				parts = append(parts, `"`+k+`":`+v)
			}
		}
		return "{" + strings.Join(append(parts, extra...), ",") + "}"
	}
	set := func(k, v string) string { m := base(); m[k] = v; return build(m) }
	drop := func(k string) string { m := base(); delete(m, k); return build(m) }

	cases := []struct {
		name string
		in   string
		want error
	}{
		{"version 2", set("v", "2"), ErrUnsupportedVersion},
		{"version missing", drop("v"), ErrUnsupportedVersion},
		{"version string", set("v", `"1"`), ErrMalformed},
		{"unknown kind", set("kind", `"mcp-auth-proxy/access-token"`), ErrUnknownKind},
		{"client_secret member", build(base(), `"client_secret":"`+fakeMemberSecret+`"`), ErrClientSecret},
		{"client_secret other case", build(base(), `"Client_Secret":"`+fakeMemberSecret+`"`), ErrClientSecret},
		{"unknown member", build(base(), `"audience":"x"`), ErrMalformed},
		{"case-variant member", build(base(), `"Refresh_Token":"`+fakeOtherToken+`"`), ErrMalformed},
		{"duplicate member", build(base(), `"refresh_token":"`+fakeOtherToken+`"`), ErrMalformed},
		{"trailing data", build(base()) + " {}", ErrMalformed},
		{"array", "[" + build(base()) + "]", ErrMalformed},
		{"json string", `"` + fakeToken + `"`, ErrMalformed},
		{"http token_url", set("token_url", `"http://oauth2.googleapis.com/token"`), config.ErrInsecureURL},
		{"missing token_url", drop("token_url"), ErrMalformed},
		{"missing instance", drop("instance"), ErrMalformed},
		{"missing client_id", drop("client_id"), ErrMalformed},
		{"missing refresh_token", drop("refresh_token"), ErrMalformed},
		{"refresh_token with space", set("refresh_token", `"`+fakeToken+` x"`), ErrMalformed},
		{"refresh_token wrong type", set("refresh_token", `123`), ErrMalformed},
		{"negative seq", set("seq", `-1`), ErrMalformed},
		{"truncated", build(base())[:40], ErrMalformed},
		// The syntax error sits right after the token; json's own message
		// would quote the offending character.
		{"syntax error near token", strings.Replace(build(base()), fakeToken+`"`, fakeToken+`"x`, 1), ErrMalformed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := hygiene(t)
			_, err := ParseRefreshTokenFile([]byte(tc.in))
			if !errors.Is(err, tc.want) {
				t.Fatalf("ParseRefreshTokenFile error = %v, want %v", err, tc.want)
			}
			h.Capture(err.Error())
		})
	}
}

func TestDecodeAcceptsLoopbackHTTPTokenURL(t *testing.T) {
	e := validEnvelope()
	e.TokenURL = "http://127.0.0.1:9999/token"
	b, err := Encode(e)
	if err != nil {
		t.Fatalf("Encode loopback: %v", err)
	}
	got, err := Decode(b)
	if err != nil {
		t.Fatalf("Decode loopback: %v", err)
	}
	// Binding still fails against an https config: loopback http only works
	// when the config itself opts in.
	if err := CheckBinding(got, parseCfg(t, cfgYAML)); !errors.Is(err, ErrBindingMismatch) {
		t.Fatalf("CheckBinding = %v, want mismatch", err)
	}
	loop := strings.NewReplacer(
		"https://oauth2.googleapis.com/token", "http://127.0.0.1:9999/token",
		"https://gmailmcp.googleapis.com/mcp/v1", "http://127.0.0.1:9998/mcp",
	).Replace(cfgYAML) + "allow_insecure_loopback: true\n"
	if err := CheckBinding(got, parseCfg(t, loop)); err != nil {
		t.Fatalf("CheckBinding with loopback config = %v", err)
	}
}

func TestParseRawTokenRejections(t *testing.T) {
	for _, in := range []string{"", "   \n", "has space-in-token-value", "tab\tin-token-value", "non-ascii-é-token-value"} {
		t.Run(fmt.Sprintf("%q", in), func(t *testing.T) {
			h := testutil.NewHygiene(t)
			if len(in) >= testutil.MinSecretLen {
				h.Register(in)
			}
			_, err := ParseRefreshTokenFile([]byte(in))
			if !errors.Is(err, ErrMalformedRawToken) {
				t.Fatalf("ParseRefreshTokenFile = %v, want ErrMalformedRawToken", err)
			}
			h.Capture(err.Error())
		})
	}
}

// TestSeqZeroIsOmitted pins the omitempty seq: a fresh grant (seq 0) encodes
// without the member, and an envelope without it decodes as seq 0.
func TestSeqZeroIsOmitted(t *testing.T) {
	e := validEnvelope()
	e.Seq = 0
	b, err := Encode(e)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `"seq"`) {
		t.Fatalf("seq 0 encoded as a member: %s", strings.ReplaceAll(string(b), fakeToken, "<token>"))
	}
	got, err := Decode(b)
	if err != nil || got.Seq != 0 {
		t.Fatalf("Decode without seq = %d, %v", got.Seq, err)
	}
	e.Seq = 1
	if b, _ = Encode(e); !strings.Contains(string(b), `"seq":1`) {
		t.Fatal("seq 1 not encoded")
	}
}

func TestCheckBinding(t *testing.T) {
	cfg := parseCfg(t, cfgYAML)
	if err := CheckBinding(validEnvelope(), cfg); err != nil {
		t.Fatalf("matching envelope: %v", err)
	}

	// Scopes compare as sets: order and duplicates don't matter.
	e := validEnvelope()
	e.Scopes = append([]string{e.Scopes[1]}, e.Scopes...)
	if err := CheckBinding(e, cfg); err != nil {
		t.Fatalf("reordered/duplicated scopes: %v", err)
	}

	withIssuer := parseCfg(t, strings.Replace(cfgYAML, "      client_id:", "      issuer: https://accounts.google.com\n      client_id:", 1))
	if err := CheckBinding(validEnvelope(), withIssuer); err != nil {
		t.Fatalf("matching issuer: %v", err)
	}

	cases := []struct {
		name  string
		cfg   config.Provider
		mut   func(*Envelope)
		field string
	}{
		{"instance", cfg, func(e *Envelope) { e.Instance = "gmail-write" }, "instance"},
		{"token_url", cfg, func(e *Envelope) { e.TokenURL = "https://oauth2.googleapis.com/token2" }, "token_url"},
		{"client_id", cfg, func(e *Envelope) { e.ClientID = "other" }, "client_id"},
		{"missing scope", cfg, func(e *Envelope) { e.Scopes = e.Scopes[:1] }, "scopes"},
		{"extra scope", cfg, func(e *Envelope) { e.Scopes = append(e.Scopes, "https://mail.google.com/") }, "scopes"},
		{"issuer differs", withIssuer, func(e *Envelope) { e.Issuer = "https://evil.example.com" }, "issuer"},
		{"issuer missing", withIssuer, func(e *Envelope) { e.Issuer = "" }, "issuer"},
		{"static config", parseCfg(t, `
providers:
  - name: gmail-read
    inbound_token_file: /in
    credential: {type: static, value_file: /v}
    routes: [{prefix: /a, upstream: "https://a.example.com/mcp"}]
`), func(*Envelope) {}, "oauth2_refresh"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := hygiene(t)
			e := validEnvelope()
			tc.mut(&e)
			err := CheckBinding(e, tc.cfg)
			if !errors.Is(err, ErrBindingMismatch) || !strings.Contains(err.Error(), tc.field) {
				t.Fatalf("CheckBinding = %v, want mismatch on %s", err, tc.field)
			}
			h.Capture(err.Error())
		})
	}
}
