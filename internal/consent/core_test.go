// ABOUTME: Tests for consent's pure core: options validation, PKCE, well-known
// ABOUTME: URLs, the auth URL, metadata and callback checks, sanitizing and output.

package consent

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/envelope"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/testutil"
)

func validOptions() Options {
	return Options{Instance: "todoist", Resource: "https://ai.todoist.net/mcp", Register: true}
}

func TestValidate(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Options)
		want   error
		says   string
	}{
		{"ok register", func(*Options) {}, nil, ""},
		{"ok client id with secret and token url", func(o *Options) {
			o.Register, o.ClientID, o.ClientSecret, o.TokenURL = false, "cid", "fake-client-secret-1", "https://t/token"
		}, nil, ""},
		{"bad instance", func(o *Options) { o.Instance = "-bad" }, ErrUsage, "provider name"},
		{"no resource", func(o *Options) { o.Resource = "" }, ErrUsage, "credential.resource is required"},
		{"register and client id", func(o *Options) { o.ClientID = "cid" }, ErrUsage, "cannot also use credential.client_id"},
		{"neither register nor client id", func(o *Options) { o.Register = false }, ErrUsage, "set credential.client_id, or pass --register"},
		{"secret with register", func(o *Options) { o.ClientSecret, o.TokenURL = "fake-client-secret-1", "https://t" }, ErrUsage, "cannot be used with --register"},
		{"secret without token url", func(o *Options) { o.Register, o.ClientID, o.ClientSecret = false, "cid", "fake-client-secret-1" }, ErrUsage, "requires credential.token_url"},
		{"duplicate auth param", func(o *Options) { o.AuthParams = []Param{{"prompt", "a"}, {"Prompt", "b"}} }, ErrUsage, "given twice"},
		{"allowed auth param", func(o *Options) { o.AuthParams = []Param{{"access_type", "offline"}, {"prompt", "consent"}} }, nil, ""},
	}
	for _, r := range reservedParams {
		cases = append(cases, struct {
			name   string
			mutate func(*Options)
			want   error
			says   string
		}{"reserved " + r, func(o *Options) { o.AuthParams = []Param{{strings.ToUpper(r[:1]) + r[1:], "x"}} }, ErrReservedParam, r})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := testutil.NewHygiene(t)
			h.Register("fake-client-secret-1")
			o := validOptions()
			tc.mutate(&o)
			err := o.Validate()
			if !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
				t.Fatalf("Validate() = %v, want %v", err, tc.want)
			}
			if err != nil {
				h.Capture(err.Error())
				if !strings.Contains(err.Error(), tc.says) {
					t.Errorf("error %q does not mention %q", err, tc.says)
				}
			}
		})
	}
}

func TestParseAuthParamAndScopes(t *testing.T) {
	if p, err := ParseAuthParam("access_type=offline"); err != nil || p != (Param{"access_type", "offline"}) {
		t.Errorf("ParseAuthParam = %v, %v", p, err)
	}
	if p, err := ParseAuthParam("k=a=b"); err != nil || p.Value != "a=b" {
		t.Errorf("value with '=' = %v, %v", p, err)
	}
	for _, bad := range []string{"noequals", "=v"} {
		if _, err := ParseAuthParam(bad); !errors.Is(err, ErrUsage) {
			t.Errorf("ParseAuthParam(%q) err = %v, want ErrUsage", bad, err)
		}
	}
	got := ParseScopes(" a,b  c,,\td ")
	if strings.Join(got, "|") != "a|b|c|d" {
		t.Errorf("ParseScopes = %q", got)
	}
}

// RFC 7636 appendix B: these 32 octets give this verifier and challenge.
func TestPKCEAppendixB(t *testing.T) {
	octets := []byte{116, 24, 223, 180, 151, 153, 224, 37, 79, 250, 96, 125, 216, 173,
		187, 186, 22, 212, 37, 77, 105, 214, 191, 240, 91, 88, 5, 88, 83,
		132, 141, 121}
	p, err := NewPKCE(bytes.NewReader(octets))
	if err != nil {
		t.Fatal(err)
	}
	if p.Verifier != "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk" {
		t.Errorf("verifier = %q", p.Verifier)
	}
	if p.Challenge != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Errorf("challenge = %q", p.Challenge)
	}
	if _, err := NewPKCE(bytes.NewReader(octets[:5])); err == nil {
		t.Error("short reader: want error")
	}
	s1, _ := NewState(bytes.NewReader(bytes.Repeat([]byte{1}, 32)))
	s2, _ := NewState(bytes.NewReader(bytes.Repeat([]byte{2}, 32)))
	if len(s1) != 43 || s1 == s2 {
		t.Errorf("states %q %q", s1, s2)
	}
}

func TestWellKnownURL(t *testing.T) {
	cases := []struct{ id, suffix, want string }{
		{"https://readwise.io/o/", AuthServerMetadataSuffix, "https://readwise.io/.well-known/oauth-authorization-server/o"},
		{"https://todoist.com", AuthServerMetadataSuffix, "https://todoist.com/.well-known/oauth-authorization-server"},
		{"https://todoist.com/", AuthServerMetadataSuffix, "https://todoist.com/.well-known/oauth-authorization-server"},
		{"https://ai.todoist.net/mcp", ResourceMetadataSuffix, "https://ai.todoist.net/.well-known/oauth-protected-resource/mcp"},
		{"https://gmailmcp.googleapis.com/mcp/v1", ResourceMetadataSuffix, "https://gmailmcp.googleapis.com/.well-known/oauth-protected-resource/mcp/v1"},
		{"http://127.0.0.1:8080/a/b/", ResourceMetadataSuffix, "http://127.0.0.1:8080/.well-known/oauth-protected-resource/a/b"},
	}
	for _, tc := range cases {
		got, err := WellKnownURL(tc.id, tc.suffix)
		if err != nil || got != tc.want {
			t.Errorf("WellKnownURL(%q) = %q, %v; want %q", tc.id, got, err, tc.want)
		}
	}
	if _, err := WellKnownURL("not-a-url", ResourceMetadataSuffix); !errors.Is(err, ErrDiscovery) {
		t.Errorf("relative id err = %v", err)
	}
}

func TestAuthURLFlowValuesWin(t *testing.T) {
	raw, err := AuthURL(AuthRequest{
		Endpoint: "https://as.example/authorize", ClientID: "cid", RedirectURI: "http://127.0.0.1:1/callback",
		Scopes: []string{"a", "b"}, State: "st", Challenge: "ch", Resource: "https://rs.example/mcp",
		Extra: []Param{{"access_type", "offline"}, {"state", "evil"}, {"scope", "evil"}, {"resource", "evil"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(raw)
	q := u.Query()
	want := map[string]string{
		"response_type": "code", "client_id": "cid", "redirect_uri": "http://127.0.0.1:1/callback",
		"scope": "a b", "state": "st", "code_challenge": "ch", "code_challenge_method": "S256",
		"resource": "https://rs.example/mcp", "access_type": "offline",
	}
	for k, v := range want {
		if q[k] == nil || len(q[k]) != 1 || q[k][0] != v {
			t.Errorf("%s = %q, want %q", k, q[k], v)
		}
	}
	raw, _ = AuthURL(AuthRequest{Endpoint: "https://as.example/authorize", Extra: []Param{{"resource", "evil"}, {"scope", "evil"}}})
	u, _ = url.Parse(raw)
	if u.Query().Has("resource") || u.Query().Has("scope") {
		t.Errorf("empty resource/scope must not be sent: %s", u.RawQuery)
	}
}

func TestParseResourceMetadata(t *testing.T) {
	const res = "https://rs.example/mcp"
	if _, err := ParseResourceMetadata([]byte(`{"resource":"https://rs.example/mcp","authorization_servers":["https://as.example/o/"]}`), res, false); err != nil {
		t.Errorf("valid: %v", err)
	}
	cases := []struct {
		name, body string
		want       error
	}{
		{"resource mismatch", `{"resource":"https://rs.example/other"}`, ErrResourceMismatch},
		{"trailing slash differs", `{"resource":"https://rs.example/mcp/"}`, ErrResourceMismatch},
		{"http as", `{"resource":"https://rs.example/mcp","authorization_servers":["http://as.example"]}`, ErrInsecureEndpoint},
		{"not json", `<html>`, ErrDiscovery},
	}
	for _, tc := range cases {
		if _, err := ParseResourceMetadata([]byte(tc.body), res, true); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestParseAuthServerMetadata(t *testing.T) {
	const iss = "https://as.example/o/"
	base := map[string]any{
		"issuer": iss, "authorization_endpoint": "https://as.example/o/authorize/",
		"token_endpoint": "https://as.example/o/token/", "registration_endpoint": "https://as.example/o/register/",
		"code_challenge_methods_supported": []string{"S256"},
	}
	with := func(k string, v any) []byte {
		m := map[string]any{}
		for kk, vv := range base {
			m[kk] = vv
		}
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
		b, _ := json.Marshal(m)
		return b
	}
	if _, err := ParseAuthServerMetadata(with("x", "y"), iss, true, false); err != nil {
		t.Fatalf("valid: %v", err)
	}
	cases := []struct {
		name     string
		body     []byte
		register bool
		want     error
	}{
		{"issuer mismatch", with("issuer", "https://as.example/o"), false, ErrIssuerMismatch},
		{"issuer other host", with("issuer", "https://evil.example/o/"), false, ErrIssuerMismatch},
		{"http token endpoint", with("token_endpoint", "http://as.example/token"), false, ErrInsecureEndpoint},
		{"http auth endpoint", with("authorization_endpoint", "http://as.example/a"), false, ErrInsecureEndpoint},
		{"http registration", with("registration_endpoint", "http://as.example/r"), true, ErrInsecureEndpoint},
		{"no registration", with("registration_endpoint", nil), true, ErrDiscovery},
		{"no S256", with("code_challenge_methods_supported", []string{"plain"}), false, ErrDiscovery},
		{"missing token endpoint", with("token_endpoint", nil), false, ErrInsecureEndpoint},
	}
	for _, tc := range cases {
		if _, err := ParseAuthServerMetadata(tc.body, iss, tc.register, false); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}
	// An http registration endpoint is ignored when not registering.
	if _, err := ParseAuthServerMetadata(with("registration_endpoint", "http://as.example/r"), iss, false, false); err != nil {
		t.Errorf("unused registration endpoint: %v", err)
	}
}

func TestCallbackCheck(t *testing.T) {
	h := testutil.NewHygiene(t)
	const code = "fake-auth-code-0123456"
	h.Register(code)
	cb := Callback{State: "the-state", Issuer: "https://as.example/o/"}
	q := func(kv ...string) url.Values {
		v := url.Values{}
		for i := 0; i < len(kv); i += 2 {
			v.Add(kv[i], kv[i+1])
		}
		return v
	}
	if got, err := cb.Check(q("state", "the-state", "code", code, "iss", "https://as.example/o/")); err != nil || got != code {
		t.Errorf("valid = %q, %v", got, err)
	}
	if got, err := cb.Check(q("state", "the-state", "code", code)); err != nil || got != code {
		t.Errorf("iss absent, not required = %q, %v", got, err)
	}
	cases := []struct {
		name string
		cb   Callback
		q    url.Values
		want error
	}{
		{"state mismatch", cb, q("state", "other", "code", code), ErrStateMismatch},
		{"state missing", cb, q("code", code), ErrStateMismatch},
		{"iss mismatch", cb, q("state", "the-state", "code", code, "iss", "https://evil.example/"), ErrIssMismatch},
		{"iss differs only by trailing slash", cb, q("state", "the-state", "code", code, "iss", "https://as.example/o"), ErrIssMismatch},
		{"iss root slash variant", Callback{State: "the-state", Issuer: "https://as.example"}, q("state", "the-state", "code", code, "iss", "https://as.example/"), ErrIssMismatch},
		{"iss twice", cb, q("state", "the-state", "code", code, "iss", "https://as.example/o/", "iss", "https://as.example/o/"), ErrIssMismatch},
		{"iss required", Callback{State: "the-state", Issuer: cb.Issuer, IssRequired: true}, q("state", "the-state", "code", code), ErrIssMismatch},
		{"iss with unknown issuer", Callback{State: "the-state"}, q("state", "the-state", "code", code, "iss", "https://x/"), ErrIssMismatch},
		{"as error", cb, q("state", "the-state", "error", "access_denied\x1b[31m", "error_description", "no\r\nFAKE LOG LINE\u202e"), ErrAuthorization},
		{"no code", cb, q("state", "the-state"), ErrAuthorization},
	}
	for _, tc := range cases {
		got, err := tc.cb.Check(tc.q)
		if !errors.Is(err, tc.want) || got != "" {
			t.Errorf("%s: = %q, %v; want %v", tc.name, got, err, tc.want)
			continue
		}
		h.Capture(err.Error())
		if strings.ContainsAny(err.Error(), "\x1b\r\n\u202e") {
			t.Errorf("%s: error carries control characters: %q", tc.name, err)
		}
	}
}

func TestSameIssuer(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"https://accounts.google.com", "https://accounts.google.com/", true},
		{"https://accounts.google.com/", "https://accounts.google.com", true},
		{"https://todoist.com", "https://todoist.com", true},
		{"https://readwise.io/o/", "https://readwise.io/o/", true},
		{"https://readwise.io/o/", "https://readwise.io/o", false},
		{"https://readwise.io/o", "https://readwise.io/o/", false},
		{"https://accounts.google.com", "https://accounts.google.com.evil/", false},
		{"https://accounts.google.com", "http://accounts.google.com/", false},
		{"https://accounts.google.com", "https://accounts.google.com//", false},
		{"https://a.example", "", false},
	}
	for _, tc := range cases {
		if got := SameIssuer(tc.a, tc.b); got != tc.want {
			t.Errorf("SameIssuer(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
	// Google's shape: resource metadata lists the slash form; AS metadata and
	// iss use the bare host. The tolerance applies to the 9728-vs-8414 step
	// only; iss must equal the metadata's spelling exactly.
	body := []byte(`{"issuer":"https://accounts.google.com","authorization_endpoint":"https://accounts.google.com/o/oauth2/v2/auth","token_endpoint":"https://oauth2.googleapis.com/token"}`)
	m, err := ParseAuthServerMetadata(body, "https://accounts.google.com/", false, false)
	if err != nil || m.Issuer != "https://accounts.google.com" {
		t.Errorf("Google metadata = %q, %v", m.Issuer, err)
	}
	cb := Callback{State: "s", Issuer: m.Issuer}
	if _, err := cb.Check(url.Values{"state": {"s"}, "code": {"c"}, "iss": {"https://accounts.google.com"}}); err != nil {
		t.Errorf("Google iss: %v", err)
	}
	if _, err := cb.Check(url.Values{"state": {"s"}, "code": {"c"}, "iss": {"https://accounts.google.com/"}}); !errors.Is(err, ErrIssMismatch) {
		t.Errorf("iss with a trailing slash the metadata lacks = %v, want ErrIssMismatch", err)
	}
}

func TestSanitize(t *testing.T) {
	if got := Sanitize("a\x00b\x1b[2Jc\r\nd\x7fe\u0085f\u202eg\u200bh"); got != "ab[2Jcdefgh" {
		t.Errorf("Sanitize = %q", got)
	}
	long := strings.Repeat("é", 500)
	if got := Sanitize(long); len([]rune(got)) != maxSanitized+1 || !strings.HasSuffix(got, "…") {
		t.Errorf("long input: %d runes", len([]rune(got)))
	}
}

func TestOutput(t *testing.T) {
	h := testutil.NewHygiene(t)
	const rt, cs = "fake-refresh-token-777", "fake-client-secret-\"q\"<>"
	h.Register(rt)
	env := envelope.Envelope{Instance: "gmail-read", Issuer: "https://accounts.google.com", TokenURL: "https://oauth2.googleapis.com/token",
		ClientID: "cid", Scopes: []string{"s1"}, RefreshToken: rt, Seq: 9}

	for _, secret := range []string{"", cs} {
		out, err := Output(env, secret)
		if err != nil {
			t.Fatal(err)
		}
		dec := json.NewDecoder(bytes.NewReader(out))
		var m map[string]any
		if err := dec.Decode(&m); err != nil {
			t.Fatalf("output is not a JSON object: %v", err)
		}
		if dec.More() {
			t.Error("trailing data after the object")
		}
		for _, k := range []string{"seq", "rotated_at"} {
			if _, ok := m[k]; ok {
				t.Errorf("output has %q", k)
			}
		}
		if m["refresh_token"] != rt || m["v"] != float64(1) || m["kind"] != envelope.Kind || m["issuer"] != env.Issuer {
			t.Errorf("output members = %v", m)
		}
		got, has := m["client_secret"]
		if (secret != "") != has || (has && got != secret) {
			t.Errorf("client_secret = %v (present %v), want %q", got, has, secret)
		}
		if secret == "" {
			if _, err := envelope.Decode(out); err != nil {
				t.Errorf("public-client output is not a valid envelope: %v", err)
			}
		}
	}
}

func TestResultRedacts(t *testing.T) {
	h := testutil.NewHygiene(t)
	const rt, cs = "fake-refresh-token-888", "fake-client-secret-999"
	h.Register(rt, cs)
	r := Result{Envelope: envelope.Envelope{Instance: "todoist", TokenURL: "https://todoist.com/oauth/access_token",
		ClientID: "cid", RefreshToken: rt}, ClientSecret: cs}
	h.Capture(fmt.Sprintf("%v %+v %#v %s", r, r, r, r))
	h.Logger().Info("consent", "result", r)
	if !strings.Contains(h.Output(), "todoist") {
		t.Fatalf("redacted output lost the binding fields: %s", h.Output())
	}
}

// pkceChallenge recomputes the S256 challenge for a verifier.
func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
