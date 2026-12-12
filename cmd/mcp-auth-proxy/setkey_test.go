// ABOUTME: Tests for set-key and recipient: stdin and TTY input, refusals, the sealed
// ABOUTME: state file, off-host --recipient sealing, and serving the key end to end.

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/rotation"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/testutil"
)

// Obviously fake keys, registered with the hygiene harness.
const (
	fakeSetKey       = "fake-set-key-api-key-5c21"
	fakeSeedKey      = "fake-set-key-seed-key-9e07"
	fakeTodoistSeed  = "fake-set-key-todoist-seed-31"
	fakeTodoistInbnd = "fake-set-key-inbound-todoist-03"
)

var setKeyNow = time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

// keyFixture is a temp dir with an age identity, a state dir and a config of
// a static provider "context7" (no seed, route /c7), an oauth2 provider
// "todoist" (route /todoist, raw refresh-token seed) and a static provider
// "seeded" with a value_file seed (route /seeded), each with its own inbound
// token. Both static providers send their key as X-Api-Key.
type keyFixture struct {
	dir, cfgPath, stateDir string
	id                     *age.HybridIdentity
}

func newKeyFixture(t *testing.T, upstream string) keyFixture {
	t.Helper()
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := writeFile(t, dir, "config.yaml", fmt.Sprintf(`
listen: "127.0.0.1:0"
allow_insecure_loopback: true
age_identity_file: %s
state_dir: %s
providers:
  - name: context7
    inbound_token_file: %s
    credential: {type: static, header: X-Api-Key, format: "{{value}}"}
    routes: [{prefix: /c7, upstream: %q}]
  - name: todoist
    inbound_token_file: %s
    credential: {type: oauth2_refresh, token_url: "https://todoist.com/oauth/access_token", client_id: c, scopes: [data:read], refresh_token_file: %s}
    routes: [{prefix: /todoist, upstream: "https://ai.todoist.net/mcp"}]
  - name: seeded
    inbound_token_file: %s
    credential: {type: static, header: X-Api-Key, format: "{{value}}", value_file: %s}
    routes: [{prefix: /seeded, upstream: %q}]
`, writeFile(t, dir, "age.key", id.String()+"\n"), stateDir, writeFile(t, dir, "inbound", serveInbound), upstream,
		writeFile(t, dir, "inbound3", fakeTodoistInbnd), writeFile(t, dir, "todoist_seed", fakeTodoistSeed),
		writeFile(t, dir, "inbound2", serveInbound2), writeFile(t, dir, "seed", fakeSeedKey+"\n"), upstream))
	return keyFixture{dir: dir, cfgPath: cfg, stateDir: stateDir, id: id}
}

// keyHygiene registers the fake keys, inbound tokens and the identity.
func keyHygiene(t *testing.T, id *age.HybridIdentity) *testutil.Hygiene {
	t.Helper()
	h := testutil.NewHygiene(t)
	h.Register(fakeSetKey, fakeSeedKey, fakeTodoistSeed, fakeTodoistInbnd, serveInbound, serveInbound2, id.String())
	return h
}

// keyInput is what set-key reads: stdin, or (tty) a hidden terminal line;
// it records the reads and the state files written.
type keyInput struct {
	stdin    string
	tty      bool
	ttyLine  string
	ttyErr   error
	ttyReads int
	wrote    []string
}

// deps returns set-key deps reading from k, with the production writer
// (recorded) and a fixed clock.
func (k *keyInput) deps() setKeyDeps {
	d := defaultSetKeyDeps()
	d.stdin = strings.NewReader(k.stdin)
	d.isTerminal = func() bool { return k.tty }
	d.readPassword = func() ([]byte, error) {
		k.ttyReads++
		return []byte(k.ttyLine), k.ttyErr
	}
	write := d.writeState
	d.writeState = func(p string, b []byte) error {
		k.wrote = append(k.wrote, p)
		return write(p, b)
	}
	d.now = func() time.Time { return setKeyNow }
	return d
}

// readKeyState decrypts dir/<name>.age with id and returns its key and set_at.
func readKeyState(t *testing.T, stateDir, name string, id age.Identity) (string, time.Time) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(stateDir, name+".age")) //nolint:gosec // G304: the test's own temp file.
	if err != nil {
		t.Fatal(err)
	}
	s, err := rotation.OpenStaticKey(id, b)
	if err != nil {
		t.Fatal(err)
	}
	if s.Instance != name {
		t.Fatalf("state instance = %q, want %q", s.Instance, name)
	}
	return s.Key, s.SetAt
}

func TestSetKeyWritesSealedState(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   keyInput
	}{
		{"stdin with newline", keyInput{stdin: fakeSetKey + "\n"}},
		{"stdin without newline", keyInput{stdin: fakeSetKey}},
		{"stdin with CRLF", keyInput{stdin: fakeSetKey + "\r\n"}},
		{"terminal prompt", keyInput{tty: true, ttyLine: fakeSetKey, stdin: "ignored-when-a-tty"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newKeyFixture(t, "https://mcp.context7.com/mcp")
			h := keyHygiene(t, fx.id)
			in := tc.in
			code := runSetKey([]string{"--config", fx.cfgPath, "--provider", "context7"}, h, in.deps())
			if code != exitOK {
				t.Fatalf("exit = %d; stderr %s", code, h.Output())
			}
			key, setAt := readKeyState(t, fx.stateDir, "context7", fx.id)
			if key != fakeSetKey || !setAt.Equal(setKeyNow) {
				t.Fatalf("state holds the wrong key or set_at %v", setAt)
			}
			if in.tty != (in.ttyReads == 1) || (in.tty && !strings.Contains(h.Output(), "input hidden")) {
				t.Fatalf("tty reads = %d; stderr %q", in.ttyReads, h.Output())
			}
			info, err := os.Stat(filepath.Join(fx.stateDir, "context7.age"))
			if err != nil || info.Mode().Perm() != 0o600 {
				t.Fatalf("state file mode = %v, %v; want 0600", info.Mode().Perm(), err)
			}
			if entries, _ := os.ReadDir(fx.stateDir); len(entries) != 1 {
				t.Fatalf("state dir holds %d entries, want only the state file", len(entries))
			}
			if !strings.Contains(h.Output(), "Wrote the encrypted key for provider context7") {
				t.Fatalf("stderr = %q", h.Output())
			}
		})
	}
}

func TestSetKeyRefusals(t *testing.T) {
	fx := newKeyFixture(t, "https://mcp.context7.com/mcp")
	legacyRecipient := func() string {
		id, err := age.GenerateX25519Identity() //nolint:staticcheck // SA1019: a legacy recipient is needed to test its rejection.
		if err != nil {
			t.Fatal(err)
		}
		return id.Recipient().String()
	}()
	cfg := []string{"--config", fx.cfgPath}
	ctx7 := append(cfg[:2:2], "--provider", "context7")
	for _, tc := range []struct {
		name     string
		args     []string
		in       keyInput
		wantCode int
		says     string
	}{
		{"no config", []string{"--provider", "context7"}, keyInput{stdin: fakeSetKey}, exitUsage, "--config is required"},
		{"no provider", cfg, keyInput{stdin: fakeSetKey}, exitUsage, "--provider is required"},
		{"key on argv", append(ctx7, fakeSetKey), keyInput{stdin: fakeSetKey}, exitUsage, "never from the command line"},
		{"unknown provider", append(cfg[:2:2], "--provider", "nope"), keyInput{stdin: fakeSetKey}, exitUsage, `--provider "nope" is not in the config`},
		{"oauth2 provider", append(cfg[:2:2], "--provider", "todoist"), keyInput{stdin: fakeSetKey}, exitUsage, "applies only to static"},
		{"both recipient flags", append(ctx7, "--recipient", fx.id.Recipient().String(), "--recipient-file", "/x"), keyInput{stdin: fakeSetKey}, exitUsage, "mutually exclusive"},
		{"legacy recipient", append(ctx7, "--recipient", legacyRecipient), keyInput{stdin: fakeSetKey}, exitError, "not post-quantum"},
		{"identity pasted as recipient", append(ctx7, "--recipient", fx.id.String()), keyInput{stdin: fakeSetKey}, exitError, "unknown recipient type"},
		{"missing recipient file", append(ctx7, "--recipient-file", "/nonexistent"), keyInput{stdin: fakeSetKey}, exitError, "--recipient-file"},
		{"empty stdin", ctx7, keyInput{stdin: ""}, exitError, "no key given"},
		{"only a newline", ctx7, keyInput{stdin: "\n"}, exitError, "no key given"},
		{"two trailing newlines", ctx7, keyInput{stdin: fakeSetKey + "\n\n"}, exitError, "at most one trailing newline"},
		{"second line", ctx7, keyInput{stdin: fakeSetKey + "\nX-Evil: 1\n"}, exitError, "at most one trailing newline"},
		{"surrounding space", ctx7, keyInput{stdin: " " + fakeSetKey + "\n"}, exitError, "surrounding whitespace"},
		{"control char", ctx7, keyInput{stdin: fakeSetKey + "\x1b"}, exitError, "control characters"},
		{"oversize", ctx7, keyInput{stdin: strings.Repeat("k", maxKeyInput+1)}, exitError, "longer than"},
		{"empty tty line", ctx7, keyInput{tty: true}, exitError, "no key given"},
		{"tty read error", ctx7, keyInput{tty: true, ttyErr: errors.New("boom " + fakeSetKey)}, exitError, "reading the key from the terminal failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := keyHygiene(t, fx.id)
			in := tc.in
			if code := runSetKey(tc.args, h, in.deps()); code != tc.wantCode {
				t.Fatalf("exit = %d, want %d; stderr %s", code, tc.wantCode, h.Output())
			}
			if !strings.Contains(h.Output(), tc.says) {
				t.Fatalf("stderr %q does not contain %q", h.Output(), tc.says)
			}
			if len(in.wrote) != 0 {
				t.Fatalf("wrote %v; a refusal must write nothing", in.wrote)
			}
		})
	}
}

// TestSetKeyRecipientWithoutIdentity: with --recipient (or --recipient-file)
// set-key never reads the identity, so it runs where the identity is absent,
// and the proxy's identity decrypts the result.
func TestSetKeyRecipientWithoutIdentity(t *testing.T) {
	fx := newKeyFixture(t, "https://mcp.context7.com/mcp")
	noID := writeFile(t, fx.dir, "offhost.yaml", strings.Replace(mustRead(t, fx.cfgPath), filepath.Join(fx.dir, "age.key"), "/nonexistent/age.key", 1))
	recFile := writeFile(t, fx.dir, "recipients.txt", "# the proxy on pastel\n"+fx.id.Recipient().String()+"\n")
	for name, extra := range map[string][]string{
		"--recipient":      {"--recipient", fx.id.Recipient().String()},
		"--recipient-file": {"--recipient-file", recFile},
	} {
		t.Run(name, func(t *testing.T) {
			h := keyHygiene(t, fx.id)
			in := keyInput{stdin: fakeSetKey + "\n"}
			if code := runSetKey(append([]string{"--config", noID, "--provider", "context7"}, extra...), h, in.deps()); code != exitOK {
				t.Fatalf("exit = %d; stderr %s", code, h.Output())
			}
			if key, _ := readKeyState(t, fx.stateDir, "context7", fx.id); key != fakeSetKey {
				t.Fatal("the proxy's identity did not recover the key")
			}
		})
	}
	t.Run("without --recipient the identity is required", func(t *testing.T) {
		h := keyHygiene(t, fx.id)
		in := keyInput{stdin: fakeSetKey}
		if code := runSetKey([]string{"--config", noID, "--provider", "context7"}, h, in.deps()); code != exitError || !strings.Contains(h.Output(), "age_identity_file") {
			t.Fatalf("exit = %d; stderr %s", code, h.Output())
		}
	})
}

func TestRecipientPrintsIdentityRecipient(t *testing.T) {
	fx := newKeyFixture(t, "https://mcp.context7.com/mcp")
	h := keyHygiene(t, fx.id)
	var stdout bytes.Buffer
	if code := runRecipient([]string{"--config", fx.cfgPath}, &stdout, h, os.ReadFile); code != exitOK {
		t.Fatalf("exit = %d; stderr %s", code, h.Output())
	}
	if stdout.String() != fx.id.Recipient().String()+"\n" || !strings.HasPrefix(stdout.String(), "age1pq1") {
		t.Fatalf("stdout = %q, want the identity's recipient", stdout.String())
	}
	h.Capture(stdout.String())

	staticOnly := writeFile(t, fx.dir, "static.yaml", `
providers:
  - name: s
    inbound_token_file: /in
    credential: {type: static, value_file: /v}
    routes: [{prefix: /s, upstream: "https://s.example/mcp"}]
`)
	for _, tc := range []struct {
		name string
		args []string
		code int
		says string
	}{
		{"no config", nil, exitUsage, "--config is required"},
		{"stray argument", []string{"--config", fx.cfgPath, "x"}, exitUsage, "unexpected arguments"},
		{"missing config", []string{"--config", "/nonexistent.yaml"}, exitError, "reading config"},
		{"no identity configured", []string{"--config", staticOnly}, exitError, "no age_identity_file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := keyHygiene(t, fx.id)
			var stdout bytes.Buffer
			if code := runRecipient(tc.args, &stdout, h, os.ReadFile); code != tc.code || stdout.Len() != 0 || !strings.Contains(h.Output(), tc.says) {
				t.Fatalf("exit = %d stdout = %q stderr = %q; want %d and %q", code, stdout.String(), h.Output(), tc.code, tc.says)
			}
		})
	}
}

// TestSetKeyServedEndToEnd: a key written by set-key is decrypted by serve
// and injected upstream; the seeded provider uses its value_file until a
// state file exists, then the state wins; a static provider without any key
// is not ready and its requests get 502 without reaching the upstream.
func TestSetKeyServedEndToEnd(t *testing.T) {
	up, seen := recordingUpstreamHeader(t, "X-Api-Key")
	fx := newKeyFixture(t, up.URL+"/mcp")
	// Before set-key: context7 has no key, so it is not ready.
	t.Run("no key yet", func(t *testing.T) {
		h := keyHygiene(t, fx.id)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		code := startServeNoMint(ctx, fx.cfgPath, h)
		addr := listenAddr(t, h)
		status, body := call(t, http.MethodGet, "http://"+addr+"/readyz")
		if status != http.StatusServiceUnavailable || !strings.Contains(body, `"context7":{"ready":false,"rotated":false}`) || !strings.Contains(body, `"seeded":{"ready":true,"rotated":false}`) {
			t.Fatalf("/readyz = %d %s", status, body)
		}
		if status, _ := callWith(serveInbound, http.MethodPost, "http://"+addr+"/c7"); status != http.StatusBadGateway {
			t.Fatalf("request without a key = %d, want 502", status)
		}
		if status, _ := callWith(serveInbound2, http.MethodPost, "http://"+addr+"/seeded"); status != http.StatusOK {
			t.Fatalf("seeded request = %d", status)
		}
		if got := seen(); len(got) != 1 || got[0] != fakeSeedKey {
			t.Fatalf("upstream saw %d requests; want only the seeded one with the seed key", len(got))
		}
		if !strings.Contains(h.Output(), `"provider":"context7"`) || !strings.Contains(h.Output(), "has no key") {
			t.Fatalf("startup did not log which provider lacks a key:\n%s", h.Output())
		}
		stopServe(t, cancel, code)
	})

	// set-key for both static providers, then serve again.
	for _, name := range []string{"context7", "seeded"} {
		h := keyHygiene(t, fx.id)
		in := keyInput{stdin: fakeSetKey + "\n"}
		if code := runSetKey([]string{"--config", fx.cfgPath, "--provider", name}, h, in.deps()); code != exitOK {
			t.Fatalf("set-key %s: exit %d; %s", name, code, h.Output())
		}
	}
	t.Run("after set-key", func(t *testing.T) {
		h := keyHygiene(t, fx.id)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		code := startServeNoMint(ctx, fx.cfgPath, h)
		addr := listenAddr(t, h)
		status, body := call(t, http.MethodGet, "http://"+addr+"/readyz")
		if status != http.StatusServiceUnavailable || !strings.Contains(body, `"context7":{"ready":true,"rotated":false}`) {
			// todoist never minted (fake token URL), so overall readiness is 503.
			t.Fatalf("/readyz = %d %s", status, body)
		}
		for _, r := range []struct{ token, path string }{{serveInbound, "/c7"}, {serveInbound2, "/seeded"}} {
			if status, _ := callWith(r.token, http.MethodPost, "http://"+addr+r.path); status != http.StatusOK {
				t.Fatalf("%s = %d", r.path, status)
			}
		}
		got := seen()
		if len(got) != 3 || got[1] != fakeSetKey || got[2] != fakeSetKey {
			t.Fatalf("upstream saw %d requests; want the set-key key on both (state preferred over seed)", len(got))
		}
		stopServe(t, cancel, code)
	})
}

// TestServeRefusesKeySealedToOtherRecipient: a static state file sealed
// off-host to the wrong recipient fails startup, naming the provider and
// pointing at the recipient command.
func TestServeRefusesKeySealedToOtherRecipient(t *testing.T) {
	fx := newKeyFixture(t, "https://mcp.context7.com/mcp")
	other, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	h := keyHygiene(t, fx.id)
	in := keyInput{stdin: fakeSetKey}
	if code := runSetKey([]string{"--config", fx.cfgPath, "--provider", "context7", "--recipient", other.Recipient().String()}, h, in.deps()); code != exitOK {
		t.Fatalf("set-key: %d %s", code, h.Output())
	}
	d := noMintServeDeps()
	d.listen = func(context.Context, string) (net.Listener, error) { return nil, errors.New("unexpected listen") }
	if code := runServe(context.Background(), []string{"--config", fx.cfgPath}, h, h, d); code != exitError {
		t.Fatalf("exit = %d", code)
	}
	if out := h.Output(); !strings.Contains(out, "context7") || !strings.Contains(out, "cannot decrypt") || !strings.Contains(out, "mcp-auth-proxy recipient") {
		t.Fatalf("stderr = %q", out)
	}
}

// recordingUpstreamHeader answers every request with an empty result and
// records each request's header value.
func recordingUpstreamHeader(t *testing.T, header string) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Get(header))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}))
	t.Cleanup(up.Close)
	return up, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

// refuseTransport fails every request, so the fixture's oauth2 provider never
// reaches the network: its startup mint fails and it reports not ready.
type refuseTransport struct{}

func (refuseTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("token endpoint disabled in tests")
}

// noMintServeDeps are the production serve deps with a token client that
// never leaves the process.
func noMintServeDeps() serveDeps {
	d := defaultServeDeps()
	d.tokenClient = &http.Client{Transport: refuseTransport{}}
	return d
}

// startServeNoMint runs runServe with noMintServeDeps in the background,
// logging to h; the returned channel yields its exit code.
func startServeNoMint(ctx context.Context, cfgPath string, h *testutil.Hygiene) <-chan int {
	code := make(chan int, 1)
	go func() { code <- runServe(ctx, []string{"--config", cfgPath}, h, h, noMintServeDeps()) }()
	return code
}
