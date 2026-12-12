// ABOUTME: Tests for the rotation state writer: decryption with a hybrid test identity,
// ABOUTME: atomicity, file mode, symlink replacement, failure paths and secret hygiene.

package rotation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/credential"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/envelope"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/testutil"
)

// Obviously fake secrets, each registered with the hygiene harness.
const (
	fakeRotated1 = "fake-rotated-refresh-token-one"
	fakeRotated2 = "fake-rotated-refresh-token-two"
)

var fixedNow = time.Date(2026, 12, 12, 10, 30, 0, 0, time.UTC)

// testConfig returns an oauth2 config for instance "readwise" whose rotation
// writes to stateFile for recipients.
func testConfig(stateFile string, recipients ...age.Recipient) config.Config {
	return config.Config{
		Name: "readwise",
		Credential: config.Credential{
			Type: config.CredentialOAuth2Refresh,
			OAuth2: &config.OAuth2{
				TokenURL: "https://readwise.io/o/token/",
				ClientID: "client-abc",
				Scopes:   []string{"read", "write"},
				Issuer:   "https://readwise.io/o/",
			},
		},
		Rotation: config.Rotation{Recipients: recipients, StateFile: stateFile},
	}
}

// newIdentity generates a post-quantum hybrid test identity.
func newIdentity(t *testing.T) *age.HybridIdentity {
	t.Helper()
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// decryptEnvelope decrypts the state file with id and decodes the envelope.
func decryptEnvelope(t *testing.T, path string, id age.Identity) (envelope.Envelope, []byte) {
	t.Helper()
	raw, err := os.ReadFile(path) //nolint:gosec // G304: test-controlled path.
	if err != nil {
		t.Fatal(err)
	}
	r, err := age.Decrypt(bytes.NewReader(raw), id)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	plain, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	e, err := envelope.Decode(plain)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	return e, raw
}

// dirEntries returns the names in dir.
func dirEntries(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	return names
}

func TestOnRotateWritesSealedEnvelope(t *testing.T) {
	hy := testutil.NewHygiene(t)
	hy.Register(fakeRotated1, fakeRotated2)
	id := newIdentity(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "readwise.refresh.age")
	h := New(testConfig(path, id.Recipient()), Deps{Now: func() time.Time { return fixedNow }, Logger: hy.Logger()})

	for i, tok := range []string{fakeRotated1, fakeRotated2} {
		wantSeq := uint64(i + 1)
		if err := h.OnRotate(tok); err != nil {
			hy.Capture(err.Error())
			t.Fatalf("OnRotate #%d: %v", wantSeq, err)
		}
		e, raw := decryptEnvelope(t, path, id)
		if e.RefreshToken != tok {
			t.Errorf("seq %d: decrypted token mismatch", wantSeq)
		}
		if e.Seq != wantSeq {
			t.Errorf("seq = %d, want %d", e.Seq, wantSeq)
		}
		if e.V != envelope.Version || e.Kind != envelope.Kind || e.Instance != "readwise" ||
			e.TokenURL != "https://readwise.io/o/token/" || e.ClientID != "client-abc" ||
			e.Issuer != "https://readwise.io/o/" || strings.Join(e.Scopes, " ") != "read write" {
			t.Errorf("binding fields wrong: %v", e)
		}
		if !e.RotatedAt.Equal(fixedNow) {
			t.Errorf("rotated_at = %v, want %v", e.RotatedAt, fixedNow)
		}
		// The written envelope binds to the config it came from.
		if err := envelope.CheckBinding(e, testConfig(path)); err != nil {
			t.Errorf("CheckBinding: %v", err)
		}
		for _, secret := range []string{fakeRotated1, fakeRotated2} {
			if bytes.Contains(raw, []byte(secret)) {
				t.Errorf("seq %d: state file contains a plaintext token", wantSeq)
			}
		}
		if !bytes.HasPrefix(raw, []byte("age-encryption.org/v1\n")) {
			t.Errorf("state file is not binary age")
		}
		if got := dirEntries(t, dir); len(got) != 1 || got[0] != "readwise.refresh.age" {
			t.Errorf("dir entries = %q, want only the state file", got)
		}
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode() != 0o600 {
			t.Errorf("mode = %v, want -rw-------", fi.Mode())
		}
		if s := h.State(); s != (State{Rotated: true, Persisted: true, Seq: wantSeq}) {
			t.Errorf("State = %+v", s)
		}
	}
	if out := hy.Output(); strings.Count(out, `"level":"WARN"`) != 2 || strings.Contains(out, `"level":"ERROR"`) {
		t.Errorf("want two WARN lines and no ERROR, got:\n%s", out)
	}
}

func TestSeqContinuesFromStartupEnvelope(t *testing.T) {
	hy := testutil.NewHygiene(t)
	hy.Register(fakeRotated1)
	id := newIdentity(t)
	path := filepath.Join(t.TempDir(), "state.age")
	h := New(testConfig(path, id.Recipient()), Deps{Seq: 7, Logger: hy.Logger()})
	if err := h.OnRotate(fakeRotated1); err != nil {
		t.Fatal(err)
	}
	if e, _ := decryptEnvelope(t, path, id); e.Seq != 8 {
		t.Errorf("seq = %d, want 8", e.Seq)
	}
}

func TestSymlinkAtStateFileIsReplaced(t *testing.T) {
	hy := testutil.NewHygiene(t)
	hy.Register(fakeRotated1)
	id := newIdentity(t)
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "target")
	const targetContent = "do not touch"
	if err := os.WriteFile(target, []byte(targetContent), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "state.age")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}

	h := New(testConfig(path, id.Recipient()), Deps{Logger: hy.Logger()})
	if err := h.OnRotate(fakeRotated1); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !fi.Mode().IsRegular() {
		t.Errorf("state_file mode = %v, want a regular file", fi.Mode())
	}
	if got, _ := os.ReadFile(target); string(got) != targetContent { //nolint:gosec // G304: test path.
		t.Errorf("symlink target changed: %q", got)
	}
	if e, _ := decryptEnvelope(t, path, id); e.RefreshToken != fakeRotated1 {
		t.Errorf("decrypted token mismatch")
	}
}

func TestNoRecipientsWritesNothing(t *testing.T) {
	hy := testutil.NewHygiene(t)
	hy.Register(fakeRotated1)
	dir := t.TempDir()
	h := New(testConfig(filepath.Join(dir, "state.age")), Deps{Logger: hy.Logger()})
	err := h.OnRotate(fakeRotated1)
	hy.Capture(fmt.Sprint(err))
	if !errors.Is(err, ErrNotPersisted) {
		t.Errorf("err = %v, want ErrNotPersisted", err)
	}
	if got := dirEntries(t, dir); len(got) != 0 {
		t.Errorf("dir entries = %q, want none", got)
	}
	if s := h.State(); s != (State{Rotated: true, Persisted: false, Seq: 1}) {
		t.Errorf("State = %+v", s)
	}
	if out := hy.Output(); !strings.Contains(out, `"level":"WARN"`) || strings.Contains(out, `"level":"ERROR"`) {
		t.Errorf("want a WARN and no ERROR, got:\n%s", out)
	}
}

func TestReadOnlyDirectoryNotPersisted(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	hy := testutil.NewHygiene(t)
	hy.Register(fakeRotated1, fakeRotated2)
	id := newIdentity(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "state.age")
	h := New(testConfig(path, id.Recipient()), Deps{Logger: hy.Logger()})

	// A first successful write, then the directory turns read-only.
	if err := h.OnRotate(fakeRotated1); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // G302: deliberately read-only.
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // G302: restore for TempDir cleanup.

	err := h.OnRotate(fakeRotated2)
	hy.Capture(fmt.Sprint(err))
	if !errors.Is(err, ErrWrite) {
		t.Errorf("err = %v, want ErrWrite", err)
	}
	if s := h.State(); s != (State{Rotated: true, Persisted: false, Seq: 2}) {
		t.Errorf("State = %+v", s)
	}
	out := hy.Output()
	if !strings.Contains(out, `"level":"ERROR"`) || !strings.Contains(out, `"class":"write"`) {
		t.Errorf("want an ERROR log with class write, got:\n%s", out)
	}
	// The previous state file is intact and no temp file was left.
	if e, _ := decryptEnvelope(t, path, id); e.Seq != 1 || e.RefreshToken != fakeRotated1 {
		t.Errorf("previous state changed: seq %d", e.Seq)
	}
	if got := dirEntries(t, dir); len(got) != 1 {
		t.Errorf("dir entries = %q, want only the state file", got)
	}
}

func TestWriteAtomicRemovesTempOnRenameFailure(t *testing.T) {
	dir := t.TempDir()
	// A non-empty directory at path makes the rename fail after the temp file exists.
	path := filepath.Join(dir, "state.age")
	if err := os.MkdirAll(filepath.Join(path, "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomic(path, []byte("ciphertext")); err == nil {
		t.Fatal("WriteAtomic over a non-empty directory succeeded")
	}
	if got := dirEntries(t, dir); len(got) != 1 || got[0] != "state.age" {
		t.Errorf("dir entries = %q, want only the pre-existing directory", got)
	}
}

func TestSealWithoutRecipientsFails(t *testing.T) {
	hy := testutil.NewHygiene(t)
	hy.Register(fakeRotated1)
	e := envelope.Envelope{Instance: "x", TokenURL: "https://example.com/token", ClientID: "c", RefreshToken: fakeRotated1}
	_, err := Seal(nil, e)
	hy.Capture(fmt.Sprint(err))
	if err == nil {
		t.Fatal("Seal with no recipients succeeded")
	}
}

// TestCredentialRotationPersists wires Handler.OnRotate into a real oauth2
// source against a fake token endpoint that rotates the refresh token.
func TestCredentialRotationPersists(t *testing.T) {
	hy := testutil.NewHygiene(t)
	const seed, access = "fake-seed-refresh-token", "fake-access-token-value"
	hy.Register(seed, access, fakeRotated1)
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if err := r.ParseForm(); err != nil || r.PostForm.Get("refresh_token") != seed {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":3600,"refresh_token":%q}`, access, fakeRotated1)
	}))
	t.Cleanup(srv.Close)

	id := newIdentity(t)
	path := filepath.Join(t.TempDir(), "state.age")
	cfg := testConfig(path, id.Recipient())
	cfg.Credential.OAuth2.TokenURL = srv.URL + "/token"
	h := New(cfg, Deps{Logger: hy.Logger()})
	src := credential.NewOAuth2(*cfg.Credential.OAuth2, "", seed, credential.Deps{
		Client:   credential.NewTokenClient(5 * time.Second),
		OnRotate: h.OnRotate,
		Logger:   hy.Logger(),
	})
	if err := src.Mint(context.Background()); err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if n := requests.Load(); n != 1 {
		t.Errorf("token requests = %d, want 1", n)
	}
	e, _ := decryptEnvelope(t, path, id)
	if e.RefreshToken != fakeRotated1 || e.Seq != 1 {
		t.Errorf("persisted envelope wrong: %v", e)
	}
	if s := h.State(); !s.Rotated || !s.Persisted {
		t.Errorf("State = %+v", s)
	}
	if !strings.Contains(hy.Output(), `"persisted":true`) {
		t.Errorf("credential did not log persisted=true:\n%s", hy.Output())
	}
}
