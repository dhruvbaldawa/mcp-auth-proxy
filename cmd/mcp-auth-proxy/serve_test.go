// ABOUTME: Tests for the serve subcommand through its real wiring: the policy
// ABOUTME: refusal, seq continuity into rotation, graceful drain, and the built binary.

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
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/envelope"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/testutil"
)

// Obviously fake secrets, registered with the hygiene harness.
const (
	serveInbound  = "fake-serve-inbound-token-01"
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
	h.Register(serveInbound, serveStatic, serveRefresh, serveRotated, serveAccess)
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
name: static-test
listen: "127.0.0.1:0"
inbound_token_file: %s
allow_insecure_loopback: true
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
		code <- runServe(ctx, []string{"--config", cfgPath, "--skeleton-no-policy"}, stdout, stderr, defaultServeDeps())
	}()
	return code
}

// call sends method to url with the inbound bearer and returns status and
// body; a transport failure gives status 0 and the error text. It never calls
// t.Fatal, so goroutines may use it.
func call(_ *testing.T, method, url string) (int, string) {
	req, _ := http.NewRequestWithContext(context.Background(), method, url, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req.Header.Set("Authorization", "Bearer "+serveInbound)
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func TestServeFlagsAndPolicyRefusal(t *testing.T) {
	for _, tc := range []struct {
		name       string
		args       []string
		wantCode   int
		wantStderr string
	}{
		{"no flags", nil, exitUsage, "--config is required"},
		{"no policy flag", []string{"--config", "/nonexistent.yaml"}, exitUsage, "refusing to start: this build has no JSON-RPC method or tool policy"},
		{"extra argument", []string{"--config", "x", "--skeleton-no-policy", "extra"}, exitUsage, `unexpected argument "extra"`},
		{"unknown flag", []string{"--nope"}, exitUsage, "flag provided but not defined"},
		{"missing config file", []string{"--config", "/nonexistent.yaml", "--skeleton-no-policy"}, exitError, "reading config"},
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

func TestServeSeqContinuesFromStartupEnvelope(t *testing.T) {
	h := newServeHygiene(t)
	var tokenReqs atomic.Int32
	tokens := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		tokenReqs.Add(1)
		if r.PostForm.Get("refresh_token") != serveRefresh {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":3600,"refresh_token":%q}`, serveAccess, serveRotated)
	}))
	t.Cleanup(tokens.Close)
	var upstreamAuth atomic.Value
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamAuth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}))
	t.Cleanup(up.Close)

	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	tokenURL := tokens.URL + "/token"
	env, err := envelope.Encode(envelope.Envelope{
		Instance: "readwise", TokenURL: tokenURL, ClientID: serveClientID,
		Scopes: []string{"read"}, RefreshToken: serveRefresh, Seq: 7,
	})
	if err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "readwise.refresh.age")
	cfg := writeFile(t, dir, "config.yaml", fmt.Sprintf(`
name: readwise
listen: "127.0.0.1:0"
inbound_token_file: %s
allow_insecure_loopback: true
credential:
  type: oauth2_refresh
  token_url: %s
  client_id: %s
  refresh_token_file: %s
  scopes: [read]
rotation:
  age_recipients: [%q]
  state_file: %s
routes:
  - prefix: /mcp
    upstream: %s/mcp
`, writeFile(t, dir, "inbound", serveInbound), tokenURL, serveClientID,
		writeFile(t, dir, "refresh", string(env)), id.Recipient().String(), state, up.URL))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	code := startServe(ctx, cfg, h, h)
	addr := listenAddr(t, h)

	status, body := call(t, http.MethodGet, "http://"+addr+"/readyz")
	if status != http.StatusOK || body != `{"ready":true,"rotated":true,"persisted":true}`+"\n" {
		t.Fatalf("/readyz = %d %q", status, body)
	}
	if status, _ := call(t, http.MethodPost, "http://"+addr+"/mcp"); status != http.StatusOK {
		t.Fatalf("proxied call = %d", status)
	}
	if upstreamAuth.Load() != "Bearer "+serveAccess {
		t.Fatal("upstream did not receive the minted access token")
	}

	ct, err := os.ReadFile(state) //nolint:gosec // G304: the test's own temp file.
	if err != nil {
		t.Fatal(err)
	}
	r, err := age.Decrypt(bytes.NewReader(ct), id)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	got, err := envelope.Decode(plain)
	if err != nil {
		t.Fatal(err)
	}
	if got.Seq != 8 || got.RefreshToken != serveRotated || got.Instance != "readwise" {
		t.Fatalf("state file holds %v, want seq 8 with the rotated token", got)
	}
	if tokenReqs.Load() != 1 {
		t.Fatalf("token requests = %d, want 1 (the startup mint)", tokenReqs.Load())
	}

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
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}))
	t.Cleanup(up.Close)
	cfg := staticServeConfig(t, up.URL+"/mcp")
	h := newServeHygiene(t)

	t.Run("refuses without --skeleton-no-policy", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		// A binary that wrongly starts serving is killed instead of hanging the test.
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, "serve", "--config", cfg) //nolint:gosec // G204: the test's own binary.
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		h.Capture(stdout.String() + stderr.String())
		if ee, ok := errors.AsType[*exec.ExitError](err); !ok || ee.ExitCode() != exitUsage {
			t.Fatalf("exit = %v, want %d", err, exitUsage)
		}
		if !strings.Contains(stderr.String(), "--skeleton-no-policy") || stdout.Len() != 0 {
			t.Fatalf("stderr %q stdout %q", stderr.String(), stdout.String())
		}
	})

	t.Run("exits 0 on SIGTERM", func(t *testing.T) {
		cmd := exec.CommandContext(t.Context(), bin, "serve", "--config", cfg, "--skeleton-no-policy") //nolint:gosec // G204: the test's own binary.
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		cmd.Stderr = h
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		lines := bufio.NewScanner(stdout)
		var addr string
		for addr == "" && lines.Scan() {
			h.Capture(lines.Text())
			var line struct{ Listen string }
			if json.Unmarshal(lines.Bytes(), &line) == nil {
				addr = line.Listen
			}
		}
		if addr == "" {
			t.Fatal("no listen line on stdout")
		}
		drained := make(chan struct{})
		go func() {
			defer close(drained)
			for lines.Scan() {
				h.Capture(lines.Text())
			}
		}()
		if status, _ := call(t, http.MethodPost, "http://"+addr+"/mcp"); status != http.StatusOK {
			t.Fatalf("proxied call = %d", status)
		}
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			<-drained // stdout reaches EOF when the process exits
			done <- cmd.Wait()
		}()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("exit after SIGTERM: %v", err)
			}
		case <-time.After(15 * time.Second):
			_ = cmd.Process.Kill()
			t.Fatal("serve did not exit after SIGTERM")
		}
	})
}
