// ABOUTME: Tests for the serve subcommand through its real wiring: the policy refusal,
// ABOUTME: state precedence and seq continuity, per-provider tokens, drain, the binary.

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/envelope"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/rotation"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/testutil"
)

// Obviously fake secrets, registered with the hygiene harness.
const (
	serveInbound  = "fake-serve-inbound-token-01"
	serveInbound2 = "fake-serve-inbound-token-02"
	serveStatic   = "fake-serve-static-key-01"
	serveRefresh  = "fake-serve-refresh-token-07"
	serveRotated  = "fake-serve-rotated-token-08"
	serveAccess   = "fake-serve-access-token-01"
	serveClientID = "client-abc"
)

// newServeHygiene registers the fake secrets.
func newServeHygiene(t *testing.T) *testutil.Hygiene {
	t.Helper()
	h := testutil.NewHygiene(t)
	h.Register(serveInbound, serveInbound2, serveStatic, serveRefresh, serveRotated, serveAccess)
	return h
}

// writeFile writes content to dir/name with mode 0600 and returns the path.
func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// staticServeConfig writes a static-credential config routing /mcp to upstream.
func staticServeConfig(t *testing.T, upstream string) string {
	t.Helper()
	dir := t.TempDir()
	in := writeFile(t, dir, "inbound", serveInbound)
	val := writeFile(t, dir, "value", serveStatic)
	return writeFile(t, dir, "config.yaml", fmt.Sprintf(`
listen: "127.0.0.1:0"
allow_insecure_loopback: true
providers:
  - name: static-test
    inbound_token_file: %s
    credential:
      type: static
      value_file: %s
    routes:
      - prefix: /mcp
        upstream: %s
`, in, val, upstream))
}

// listenAddr waits for serve's startup line on the captured stdout and
// returns the address it listens on.
func listenAddr(t *testing.T, h *testutil.Hygiene) string {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for l := range strings.SplitSeq(h.Output(), "\n") {
			var line struct{ Msg, Listen string }
			if json.Unmarshal([]byte(l), &line) == nil && line.Listen != "" {
				return line.Listen
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("serve did not report its listen address; output:\n%s", h.Output())
	return ""
}

// startServe runs runServe with production deps in the background; the
// returned channel yields its exit code.
func startServe(ctx context.Context, cfgPath string, stdout io.Writer, stderr io.Writer) <-chan int {
	code := make(chan int, 1)
	go func() {
		code <- runServe(ctx, []string{"--config", cfgPath}, stdout, stderr, defaultServeDeps())
	}()
	return code
}

// call sends method to url with the first provider's inbound bearer.
func call(_ *testing.T, method, url string) (int, string) {
	return callWith(serveInbound, method, url)
}

// callWith sends method to url with bearer token and returns status and
// body; a transport failure gives status 0 and the error text. It never calls
// t.Fatal, so goroutines may use it.
func callWith(token, method, url string) (int, string) {
	req, _ := http.NewRequestWithContext(context.Background(), method, url, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func TestServeFlags(t *testing.T) {
	for _, tc := range []struct {
		name       string
		args       []string
		wantCode   int
		wantStderr string
	}{
		{"no flags", nil, exitUsage, "--config is required"},
		{"extra argument", []string{"--config", "x", "extra"}, exitUsage, `unexpected argument "extra"`},
		{"unknown flag", []string{"--nope"}, exitUsage, "flag provided but not defined"},
		// The policy is always enforced; the skeleton's opt-out is gone.
		{"removed skeleton flag", []string{"--config", "x", "--skeleton-no-policy"}, exitUsage, "flag provided but not defined: -skeleton-no-policy"},
		{"missing config file", []string{"--config", "/nonexistent.yaml"}, exitError, "reading config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var listened bool
			d := defaultServeDeps()
			d.listen = func(context.Context, string) (net.Listener, error) {
				listened = true
				return nil, errors.New("unexpected listen")
			}
			var stdout, stderr bytes.Buffer
			if got := runServe(context.Background(), tc.args, &stdout, &stderr, d); got != tc.wantCode {
				t.Fatalf("exit = %d, want %d; stderr %q", got, tc.wantCode, stderr.String())
			}
			if !strings.Contains(stderr.String(), tc.wantStderr) {
				t.Fatalf("stderr = %q, want %q", stderr.String(), tc.wantStderr)
			}
			if stdout.Len() != 0 || listened {
				t.Fatalf("stdout = %q, listened = %v; want nothing", stdout.String(), listened)
			}
		})
	}
}

// rotatingTokenEndpoint mints serveAccess and rotates to serveRotated when
// sent serveRefresh; any other refresh token is invalid_grant.
func rotatingTokenEndpoint(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var reqs atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		reqs.Add(1)
		if r.PostForm.Get("refresh_token") != serveRefresh {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":3600,"refresh_token":%q}`, serveAccess, serveRotated)
	}))
	t.Cleanup(srv.Close)
	return srv, &reqs
}

// oauthServe is a temp dir holding an age identity, a state dir and the
// config of one oauth2 provider "readwise" (route /mcp) plus one static
// provider "static" (route /static) with its own inbound token.
type oauthServe struct {
	dir, stateDir, cfg, tokenURL string
	id                           *age.HybridIdentity
}

func newOAuthServe(t *testing.T, tokenURL, upstream, seed string) oauthServe {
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
	seedLine := ""
	if seed != "" {
		seedLine = "      refresh_token_file: " + writeFile(t, dir, "seed", seed) + "\n"
	}
	cfg := writeFile(t, dir, "config.yaml", fmt.Sprintf(`
listen: "127.0.0.1:0"
allow_insecure_loopback: true
age_identity_file: %s
state_dir: %s
providers:
  - name: readwise
    inbound_token_file: %s
    credential:
      type: oauth2_refresh
      token_url: %s
      client_id: %s
%s      scopes: [read]
    routes:
      - prefix: /mcp
        upstream: %s
  - name: static
    inbound_token_file: %s
    credential:
      type: static
      value_file: %s
    routes:
      - prefix: /static
        upstream: %s
`, writeFile(t, dir, "age.key", id.String()), stateDir, writeFile(t, dir, "inbound", serveInbound), tokenURL, serveClientID,
		seedLine, upstream, writeFile(t, dir, "inbound2", serveInbound2), writeFile(t, dir, "value", serveStatic), upstream))
	return oauthServe{dir: dir, stateDir: stateDir, cfg: cfg, tokenURL: tokenURL, id: id}
}

// boundEnvelope is a readwise envelope for tokenURL carrying serveRefresh.
func boundEnvelope(tokenURL string, seq uint64) envelope.Envelope {
	return envelope.Envelope{Instance: "readwise", TokenURL: tokenURL, ClientID: serveClientID,
		Scopes: []string{"read"}, RefreshToken: serveRefresh, Seq: seq}
}

// writeSealedState seals e for id into the readwise state file.
func (o oauthServe) writeSealedState(t *testing.T, id *age.HybridIdentity, e envelope.Envelope) {
	t.Helper()
	b, err := rotation.Seal([]age.Recipient{id.Recipient()}, e)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, o.stateDir, "readwise.age", string(b))
}

// readState decrypts the readwise state file.
func (o oauthServe) readState(t *testing.T) envelope.Envelope {
	t.Helper()
	ct, err := os.ReadFile(filepath.Join(o.stateDir, "readwise.age")) //nolint:gosec // G304: the test's own temp file.
	if err != nil {
		t.Fatal(err)
	}
	e, err := rotation.Open(o.id, ct)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// recordingUpstream answers every request with an empty result and records
// each request's path and credential header.
func recordingUpstream(t *testing.T) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.Path+" "+r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}))
	t.Cleanup(up.Close)
	return up, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(seen)
	}
}

// stopServe cancels serve and waits for exit 0.
func stopServe(t *testing.T, cancel context.CancelFunc, code <-chan int) {
	t.Helper()
	cancel()
	select {
	case c := <-code:
		if c != exitOK {
			t.Fatalf("exit = %d", c)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop")
	}
}

// TestServeStartsFromStateFile: the state file wins over the seed, seq
// continues from it into the next rotation, and the rotated token is written
// back sealed to the identity's recipient.
func TestServeStartsFromStateFile(t *testing.T) {
	h := newServeHygiene(t)
	tokens, tokenReqs := rotatingTokenEndpoint(t)
	up, seen := recordingUpstream(t)
	// The seed holds a token the endpoint rejects: using it would fail the mint.
	o := newOAuthServe(t, tokens.URL+"/token", up.URL+"/mcp", "fake-stale-seed-token-0000")
	o.writeSealedState(t, o.id, boundEnvelope(o.tokenURL, 7))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	code := startServe(ctx, o.cfg, h, h)
	addr := listenAddr(t, h)

	status, body := call(t, http.MethodGet, "http://"+addr+"/readyz")
	want := `{"ready":true,"providers":{"readwise":{"ready":true,"rotated":true,"persisted":true},"static":{"ready":true,"rotated":false,"persisted":false}}}` + "\n"
	if status != http.StatusOK || body != want {
		t.Fatalf("/readyz = %d %q", status, body)
	}
	if status, _ := call(t, http.MethodPost, "http://"+addr+"/mcp"); status != http.StatusOK {
		t.Fatalf("proxied call = %d", status)
	}
	if got := seen(); len(got) != 1 || got[0] != "/mcp Bearer "+serveAccess {
		t.Fatal("upstream did not receive the minted access token")
	}
	if got := o.readState(t); got.Seq != 8 || got.RefreshToken != serveRotated || got.Instance != "readwise" {
		t.Fatalf("state file holds %v, want seq 8 with the rotated token", got)
	}
	if tokenReqs.Load() != 1 {
		t.Fatalf("token requests = %d, want 1 (the startup mint)", tokenReqs.Load())
	}
	stopServe(t, cancel, code)
}

// TestServeFallsBackToSeed: without a state file the seed is used, and the
// first rotation creates the state file.
func TestServeFallsBackToSeed(t *testing.T) {
	h := newServeHygiene(t)
	tokens, _ := rotatingTokenEndpoint(t)
	up, _ := recordingUpstream(t)
	o := newOAuthServe(t, tokens.URL+"/token", up.URL+"/mcp", serveRefresh)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	code := startServe(ctx, o.cfg, h, h)
	addr := listenAddr(t, h)
	if status, body := call(t, http.MethodGet, "http://"+addr+"/readyz"); status != http.StatusOK || !strings.Contains(body, `"readwise":{"ready":true,"rotated":true,"persisted":true}`) {
		t.Fatalf("/readyz = %d %q", status, body)
	}
	if got := o.readState(t); got.Seq != 1 || got.RefreshToken != serveRotated {
		t.Fatalf("state file holds %v, want seq 1 with the rotated token", got)
	}
	stopServe(t, cancel, code)
}

// TestServeProviderTokensAreSeparate: through the real wiring, each
// provider's inbound token reaches only its own routes, with its own credential.
func TestServeProviderTokensAreSeparate(t *testing.T) {
	h := newServeHygiene(t)
	tokens, _ := rotatingTokenEndpoint(t)
	up, seen := recordingUpstream(t)
	o := newOAuthServe(t, tokens.URL+"/token", up.URL+"/mcp", serveRefresh)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	code := startServe(ctx, o.cfg, h, h)
	addr := listenAddr(t, h)
	base := "http://" + addr
	for _, tc := range []struct {
		token, path string
		want        int
	}{
		{serveInbound2, "/mcp", http.StatusUnauthorized},
		{serveInbound, "/static", http.StatusUnauthorized},
		{serveInbound, "/mcp", http.StatusOK},
		{serveInbound2, "/static", http.StatusOK},
	} {
		if status, _ := callWith(tc.token, http.MethodPost, base+tc.path); status != tc.want {
			t.Errorf("%s with the other token = %d, want %d", tc.path, status, tc.want)
		}
	}
	if got := seen(); len(got) != 2 || got[0] != "/mcp Bearer "+serveAccess || got[1] != "/mcp Bearer "+serveStatic {
		t.Fatalf("upstream saw %d requests; want only the two authorized ones with their own credentials", len(got))
	}
	stopServe(t, cancel, code)
}

// TestServeRefusesBadState: an existing state file the identity can't open,
// or one bound to another provider, fails startup before listening.
func TestServeRefusesBadState(t *testing.T) {
	other, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, says string
		write      func(o oauthServe)
	}{
		{"wrong identity", "cannot decrypt", func(o oauthServe) { o.writeSealedState(t, other, boundEnvelope(o.tokenURL, 3)) }},
		{"binding mismatch", "does not match config: client_id", func(o oauthServe) {
			e := boundEnvelope(o.tokenURL, 3)
			e.ClientID = "another-client"
			o.writeSealedState(t, o.id, e)
		}},
		{"no state and no seed", "no state file and no refresh_token_file seed", func(oauthServe) {}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newServeHygiene(t)
			o := newOAuthServe(t, "https://auth.example/token", "https://mcp.example/mcp", "")
			tc.write(o)
			d := defaultServeDeps()
			listened := false
			d.listen = func(context.Context, string) (net.Listener, error) {
				listened = true
				return nil, errors.New("unexpected listen")
			}
			code := runServe(context.Background(), []string{"--config", o.cfg}, h, h, d)
			if code != exitError || listened {
				t.Fatalf("exit = %d listened = %v, want %d before listening", code, listened, exitError)
			}
			if !strings.Contains(h.Output(), tc.says) || !strings.Contains(h.Output(), "readwise") {
				t.Fatalf("stderr = %q, want %q naming the provider", h.Output(), tc.says)
			}
		})
	}
}

func TestServeDrainsInFlightRequestOnShutdown(t *testing.T) {
	h := newServeHygiene(t)
	entered, release := make(chan struct{}), make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}))
	t.Cleanup(up.Close)
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblock) // runs before up.Close, so a failed test can't hang there
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	code := startServe(ctx, staticServeConfig(t, up.URL+"/mcp"), h, h)
	addr := listenAddr(t, h)

	type result struct {
		status int
		body   string
	}
	inflight := make(chan result, 1)
	go func() {
		s, b := call(t, http.MethodPost, "http://"+addr+"/mcp")
		inflight <- result{s, b}
	}()
	<-entered
	cancel()
	// Wait until the listener is closed: shutdown has begun.
	for deadline := time.Now().Add(5 * time.Second); ; {
		var d net.Dialer
		c, err := d.DialContext(context.Background(), "tcp", addr)
		if err != nil {
			break
		}
		_ = c.Close()
		if time.Now().After(deadline) {
			t.Fatal("listener still open after cancellation")
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case <-code:
		t.Fatal("serve exited before the in-flight request finished")
	default:
	}
	unblock()
	if r := <-inflight; r.status != http.StatusOK || !strings.Contains(r.body, `"result"`) {
		t.Fatalf("in-flight request = %d %q", r.status, r.body)
	}
	select {
	case c := <-code:
		if c != exitOK {
			t.Fatalf("exit = %d", c)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop after draining")
	}
}

func TestServeBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	bin := filepath.Join(t.TempDir(), "mcp-auth-proxy")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	var userAgent atomic.Value
	var upstreamCalls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		userAgent.Store(r.UserAgent())
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}))
	t.Cleanup(up.Close)
	cfg := staticServeConfig(t, up.URL+"/mcp")
	h := newServeHygiene(t)

	t.Run("enforces the default method policy", func(t *testing.T) {
		b := startBinary(t, bin, cfg, h)
		defer func() {
			_ = b.cmd.Process.Signal(syscall.SIGTERM)
			_ = b.wait(t, 15*time.Second)
		}()
		before := upstreamCalls.Load()
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+b.addr+"/mcp",
			strings.NewReader(`{"jsonrpc":"2.0","id":9,"method":"resources/read","params":{"uri":"file:///etc/passwd"}}`))
		req.Header.Set("Authorization", "Bearer "+serveInbound)
		req.Header.Set("Content-Type", "application/json")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		want := `{"jsonrpc":"2.0","id":9,"error":{"code":-32601,"message":"method not allowed"}}` + "\n"
		if res.StatusCode != http.StatusOK || string(body) != want {
			t.Fatalf("denied method = %d %q, want 200 %q", res.StatusCode, body, want)
		}
		if n := upstreamCalls.Load() - before; n != 0 {
			t.Fatalf("upstream saw %d requests for a denied method", n)
		}
		b.waitFor(t, `"decision":"denied"`)
	})

	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
		t.Run("exits 0 on "+sig.String(), func(t *testing.T) {
			b := startBinary(t, bin, cfg, h)
			if status, _ := call(t, http.MethodPost, "http://"+b.addr+"/mcp"); status != http.StatusOK {
				t.Fatalf("proxied call = %d", status)
			}
			if ua := userAgent.Load(); ua != "mcp-auth-proxy/dev" {
				t.Errorf("upstream User-Agent = %v, want mcp-auth-proxy/dev", ua)
			}
			if err := b.cmd.Process.Signal(sig); err != nil {
				t.Fatal(err)
			}
			if err := b.wait(t, 15*time.Second); err != nil {
				t.Fatalf("exit after %v: %v", sig, err)
			}
		})
	}

	t.Run("a second signal kills a hung drain", func(t *testing.T) {
		arrived, release := make(chan struct{}), make(chan struct{})
		slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			close(arrived)
			<-release
		}))
		t.Cleanup(slow.Close)
		t.Cleanup(func() { close(release) })
		b := startBinary(t, bin, staticServeConfig(t, slow.URL+"/mcp"), h)
		go callWith(serveInbound, http.MethodPost, "http://"+b.addr+"/mcp")
		<-arrived
		if err := b.cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		b.waitFor(t, `"msg":"shutting down"`)
		// Default handling is restored asynchronously after the first signal,
		// so keep signalling, as an operator pressing Ctrl-C again would.
		stopSignals := make(chan struct{})
		defer close(stopSignals)
		go func() {
			tick := time.NewTicker(50 * time.Millisecond)
			defer tick.Stop()
			for {
				_ = b.cmd.Process.Signal(syscall.SIGTERM)
				select {
				case <-stopSignals:
					return
				case <-tick.C:
				}
			}
		}()
		// Well under shutdownTimeout: the drain is not waited out.
		err := b.wait(t, shutdownTimeout/2)
		ee, ok := errors.AsType[*exec.ExitError](err)
		if !ok {
			t.Fatalf("exit = %v, want death by signal", err)
		}
		if ws, ok := ee.Sys().(syscall.WaitStatus); !ok || !ws.Signaled() || ws.Signal() != syscall.SIGTERM {
			t.Fatalf("exit status = %v, want killed by SIGTERM", ee)
		}
	})
}

// runningBinary is a started serve process whose stdout lines are captured
// by the hygiene harness and forwarded on lines.
type runningBinary struct {
	cmd   *exec.Cmd
	addr  string
	lines chan string
}

// startBinary starts bin serve --config cfg and waits
// for its listen line.
func startBinary(t *testing.T, bin, cfg string, h *testutil.Hygiene) *runningBinary {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), bin, "serve", "--config", cfg) //nolint:gosec // G204: the test's own binary.
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = h
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	b := &runningBinary{cmd: cmd, lines: make(chan string, 100)}
	go func() {
		defer close(b.lines)
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			h.Capture(sc.Text())
			b.lines <- sc.Text()
		}
	}()
	for l := range b.lines {
		var line struct{ Listen string }
		if json.Unmarshal([]byte(l), &line) == nil && line.Listen != "" {
			b.addr = line.Listen
			break
		}
	}
	if b.addr == "" {
		t.Fatal("no listen line on stdout")
	}
	return b
}

// waitFor reads stdout lines until one contains want.
func (b *runningBinary) waitFor(t *testing.T, want string) {
	t.Helper()
	timeout := time.After(10 * time.Second)
	for {
		select {
		case l, ok := <-b.lines:
			if !ok {
				t.Fatalf("stdout closed before a line containing %s", want)
			}
			if strings.Contains(l, want) {
				return
			}
		case <-timeout:
			t.Fatalf("no line containing %s", want)
		}
	}
}

// wait drains stdout to EOF and returns the process's exit error, killing it
// and failing the test if it outlives timeout.
func (b *runningBinary) wait(t *testing.T, timeout time.Duration) error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		for range b.lines { // stdout reaches EOF when the process exits
		}
		done <- b.cmd.Wait()
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(timeout):
		_ = b.cmd.Process.Kill()
		t.Fatalf("serve did not exit within %v", timeout)
		return nil
	}
}
