// ABOUTME: Tests for the encrypted state: sealing and atomic writes, Open, the
// ABOUTME: startup precedence of Load, failure paths and secret hygiene.

package rotation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

// testProvider returns the oauth2 provider "readwise".
func testProvider() config.Provider {
	return config.Provider{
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
	// Each rotation is stamped with the clock at that moment.
	var ticks atomic.Int64
	now := func() time.Time { return fixedNow.Add(time.Duration(ticks.Load()) * time.Hour) }
	h := New(testProvider(), id.Recipient(), path, Deps{Now: now, Logger: hy.Logger()})

	for i, tok := range []string{fakeRotated1, fakeRotated2} {
		ticks.Store(int64(i))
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
		if want := fixedNow.Add(time.Duration(i) * time.Hour); !e.RotatedAt.Equal(want) {
			t.Errorf("rotated_at = %v, want %v", e.RotatedAt, want)
		}
		// The written envelope binds to the provider it came from.
		if err := envelope.CheckBinding(e, testProvider()); err != nil {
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
	h := New(testProvider(), id.Recipient(), path, Deps{Seq: 7, Logger: hy.Logger()})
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

	h := New(testProvider(), id.Recipient(), path, Deps{Logger: hy.Logger()})
	if err := h.OnRotate(fakeRotated1); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
		t.Errorf("state_file mode = %v, want a regular -rw------- file", fi.Mode())
	}
	if got, _ := os.ReadFile(target); string(got) != targetContent { //nolint:gosec // G304: test path.
		t.Errorf("symlink target changed: %q", got)
	}
	if e, _ := decryptEnvelope(t, path, id); e.RefreshToken != fakeRotated1 {
		t.Errorf("decrypted token mismatch")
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
	h := New(testProvider(), id.Recipient(), path, Deps{Logger: hy.Logger()})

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
	p := testProvider()
	p.Credential.OAuth2.TokenURL = srv.URL + "/token"
	h := New(p, id.Recipient(), path, Deps{Logger: hy.Logger()})
	src := credential.NewOAuth2(*p.Credential.OAuth2, "", seed, credential.Deps{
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
	// One log line per rotation, from the handler, with its seq.
	if out := hy.Output(); strings.Count(out, "rotated") != 1 || !strings.Contains(out, `"msg":"refresh token rotated","seq":1,"persisted":true`) {
		t.Errorf("want exactly one rotation line with seq 1 and persisted=true, got:\n%s", out)
	}
	// The next startup loads the rotated token from the state file.
	rt, err := Load(p, id, path, os.ReadFile)
	if err != nil {
		t.Fatalf("Load after rotation: %v", err)
	}
	if rt.Token != fakeRotated1 || rt.Envelope == nil || rt.Envelope.Seq != 1 {
		t.Error("Load did not return the rotated token and its seq")
	}
}

// sealedState seals e for id's recipient, as rotation and consent write it.
func sealedState(t *testing.T, id *age.HybridIdentity, e envelope.Envelope) []byte {
	t.Helper()
	b, err := Seal([]age.Recipient{id.Recipient()}, e)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// boundEnvelope returns an envelope bound to testProvider carrying token.
func boundEnvelope(token string, seq uint64) envelope.Envelope {
	e := binding(testProvider())
	e.RefreshToken, e.Seq = token, seq
	return e
}

func TestOpen(t *testing.T) {
	hy := testutil.NewHygiene(t)
	hy.Register(fakeRotated1)
	id, other := newIdentity(t), newIdentity(t)
	data := sealedState(t, id, boundEnvelope(fakeRotated1, 4))

	e, err := Open(id, data)
	if err != nil || e.RefreshToken != fakeRotated1 || e.Seq != 4 {
		t.Fatalf("Open = seq %d, err %v", e.Seq, err)
	}
	for name, tc := range map[string]struct {
		id   age.Identity
		data []byte
		want error
	}{
		"wrong identity": {other, data, ErrDecrypt},
		"plaintext":      {id, []byte(`{"v":1}`), ErrDecrypt},
		"truncated":      {id, data[:len(data)-8], ErrDecrypt},
		"not an envelope": {id, func() []byte {
			var buf bytes.Buffer
			w, _ := age.Encrypt(&buf, id.Recipient())
			_, _ = io.WriteString(w, "not json")
			_ = w.Close()
			return buf.Bytes()
		}(), envelope.ErrMalformed},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Open(tc.id, tc.data)
			hy.Capture(fmt.Sprint(err))
			if !errors.Is(err, tc.want) {
				t.Fatalf("Open error = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestLoadPrecedence covers startup precedence: the state file wins over the
// seed, a missing state file falls back to the seed, and anything wrong with
// an existing state file fails startup instead of falling back.
func TestLoadPrecedence(t *testing.T) {
	const fakeSeed = "fake-seed-refresh-token-0042"
	id, wrongID := newIdentity(t), newIdentity(t)
	withSeed := testProvider()
	withSeed.Credential.OAuth2.RefreshTokenFile = "/seed"
	otherProvider := boundEnvelope(fakeRotated1, 1)
	otherProvider.Instance = "todoist"

	files := func(state []byte, seed string) func(string) ([]byte, error) {
		return func(p string) ([]byte, error) {
			switch {
			case p == "/state/readwise.age" && state != nil:
				return state, nil
			case p == "/seed" && seed != "":
				return []byte(seed), nil
			}
			return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrNotExist}
		}
	}
	envJSON := func(e envelope.Envelope) string {
		b, err := envelope.Encode(e)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	cases := []struct {
		name     string
		p        config.Provider
		id       age.Identity
		read     func(string) ([]byte, error)
		want     error
		token    string
		seq      uint64
		envelope bool
	}{
		{"state preferred over seed", withSeed, id, files(sealedState(t, id, boundEnvelope(fakeRotated1, 5)), fakeSeed), nil, fakeRotated1, 5, true},
		{"state without a seed configured", testProvider(), id, files(sealedState(t, id, boundEnvelope(fakeRotated1, 0)), ""), nil, fakeRotated1, 0, true},
		{"missing state falls back to raw seed", withSeed, id, files(nil, fakeSeed+"\n"), nil, fakeSeed, 0, false},
		{"missing state falls back to envelope seed", withSeed, id, files(nil, envJSON(boundEnvelope(fakeSeed, 2))), nil, fakeSeed, 2, true},
		{"wrong identity fails", withSeed, wrongID, files(sealedState(t, id, boundEnvelope(fakeRotated1, 5)), fakeSeed), ErrDecrypt, "", 0, false},
		{"state binding mismatch fails", withSeed, id, files(sealedState(t, id, otherProvider), fakeSeed), envelope.ErrBindingMismatch, "", 0, false},
		{"seed binding mismatch fails", withSeed, id, files(nil, envJSON(otherProvider)), envelope.ErrBindingMismatch, "", 0, false},
		{"malformed seed fails", withSeed, id, files(nil, "has space "+fakeSeed), envelope.ErrMalformedRawToken, "", 0, false},
		{"no state and no seed", testProvider(), id, files(nil, ""), ErrNoState, "", 0, false},
		{"seed configured but missing", withSeed, id, files(nil, ""), fs.ErrNotExist, "", 0, false},
		{"unreadable state does not fall back", withSeed, id, func(p string) ([]byte, error) {
			if p == "/seed" {
				return []byte(fakeSeed), nil
			}
			return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrPermission}
		}, fs.ErrPermission, "", 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hy := testutil.NewHygiene(t)
			hy.Register(fakeSeed, fakeRotated1)
			rt, err := Load(tc.p, tc.id, "/state/readwise.age", tc.read)
			if err != nil {
				hy.Capture(err.Error())
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("Load error = %v, want %v", err, tc.want)
			}
			if tc.want != nil {
				if !strings.Contains(err.Error(), "readwise") {
					t.Errorf("error %q does not name the provider", err)
				}
				return
			}
			if rt.Token != tc.token || (rt.Envelope != nil) != tc.envelope || (rt.Envelope != nil && rt.Envelope.Seq != tc.seq) {
				t.Fatalf("Load returned the wrong token or envelope (has envelope %v)", rt.Envelope != nil)
			}
		})
	}
}

// failingRecipient makes age.Encrypt fail, so Seal fails inside OnRotate.
type failingRecipient struct{}

func (failingRecipient) Wrap([]byte) ([]*age.Stanza, error) {
	return nil, errors.New("recipient unavailable")
}

// TestSealFailureNotPersisted drives the seal branch through OnRotate: ErrSeal,
// persisted=false, nothing written, and one ERROR line with class seal.
func TestSealFailureNotPersisted(t *testing.T) {
	hy := testutil.NewHygiene(t)
	hy.Register(fakeRotated1)
	var writes atomic.Int32
	h := New(testProvider(), failingRecipient{}, "/state/readwise.age", Deps{
		Logger: hy.Logger(),
		Write:  func(string, []byte) error { writes.Add(1); return nil },
	})
	err := h.OnRotate(fakeRotated1)
	hy.Capture(fmt.Sprint(err))
	if !errors.Is(err, ErrSeal) || writes.Load() != 0 {
		t.Fatalf("OnRotate = %v with %d writes, want ErrSeal and none", err, writes.Load())
	}
	if s := h.State(); s != (State{Rotated: true, Persisted: false, Seq: 1}) {
		t.Errorf("State = %+v", s)
	}
	if out := hy.Output(); strings.Count(out, "\n") != 2 || !strings.Contains(out, `"level":"ERROR"`) || !strings.Contains(out, `"class":"seal"`) {
		t.Errorf("want one ERROR line with class seal (plus the captured error), got:\n%s", out)
	}
}

// TestPersistedRecoversAfterWriteFailure: a failed write reports
// persisted=false, and the next successful one flips it back with the next seq.
func TestPersistedRecoversAfterWriteFailure(t *testing.T) {
	hy := testutil.NewHygiene(t)
	hy.Register(fakeRotated1, fakeRotated2)
	id := newIdentity(t)
	path := filepath.Join(t.TempDir(), "state.age")
	var fail atomic.Bool
	h := New(testProvider(), id.Recipient(), path, Deps{Logger: hy.Logger(), Write: func(p string, b []byte) error {
		if fail.Load() {
			return errors.New("disk full")
		}
		return WriteAtomic(p, b)
	}})
	fail.Store(true)
	if err := h.OnRotate(fakeRotated1); !errors.Is(err, ErrWrite) {
		t.Fatalf("OnRotate = %v, want ErrWrite", err)
	}
	if s := h.State(); s != (State{Rotated: true, Persisted: false, Seq: 1}) {
		t.Fatalf("State after failure = %+v", s)
	}
	fail.Store(false)
	if err := h.OnRotate(fakeRotated2); err != nil {
		t.Fatalf("OnRotate after recovery: %v", err)
	}
	if s := h.State(); s != (State{Rotated: true, Persisted: true, Seq: 2}) {
		t.Fatalf("State after recovery = %+v", s)
	}
	if e, _ := decryptEnvelope(t, path, id); e.Seq != 2 || e.RefreshToken != fakeRotated2 {
		t.Errorf("recovered state: seq %d", e.Seq)
	}
}

// TestDirSyncFailureStillPersisted: when only the directory fsync fails the
// file is in place, so OnRotate succeeds, persisted stays true, and the one
// rotation line is a WARN with class dir_sync.
func TestDirSyncFailureStillPersisted(t *testing.T) {
	hy := testutil.NewHygiene(t)
	hy.Register(fakeRotated1)
	h := New(testProvider(), newIdentity(t).Recipient(), "/state/readwise.age", Deps{
		Logger: hy.Logger(),
		Write:  func(string, []byte) error { return errors.Join(ErrDirSync, errors.New("invalid argument")) },
	})
	if err := h.OnRotate(fakeRotated1); err != nil {
		t.Fatalf("OnRotate = %v, want nil", err)
	}
	if s := h.State(); !s.Persisted {
		t.Errorf("State = %+v, want persisted", s)
	}
	out := hy.Output()
	if strings.Count(out, "\n") != 1 || !strings.Contains(out, `"level":"WARN"`) || !strings.Contains(out, `"class":"dir_sync"`) {
		t.Errorf("want one WARN line with class dir_sync, got:\n%s", out)
	}
}

// TestOnRotateConcurrent pins "safe for concurrent use": every rotation gets
// a unique seq and the last State reports all of them.
func TestOnRotateConcurrent(t *testing.T) {
	const n = 20
	hy := testutil.NewHygiene(t)
	hy.Register(fakeRotated1)
	h := New(testProvider(), newIdentity(t).Recipient(), "/state/readwise.age", Deps{
		Logger: hy.Logger(),
		Write:  func(string, []byte) error { return nil },
	})
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			_ = h.OnRotate(fakeRotated1)
			_ = h.State()
		})
	}
	wg.Wait()
	if s := h.State(); s.Seq != n || !s.Persisted {
		t.Fatalf("State = %+v, want seq %d persisted", s, n)
	}
	seen := map[uint64]bool{}
	for _, line := range strings.Split(strings.TrimSpace(hy.Output()), "\n") {
		var rec struct{ Seq uint64 }
		if err := json.Unmarshal([]byte(line), &rec); err != nil || seen[rec.Seq] || rec.Seq < 1 || rec.Seq > n {
			t.Fatalf("bad or repeated seq in log line %q", line)
		}
		seen[rec.Seq] = true
	}
	if len(seen) != n {
		t.Fatalf("logged %d distinct seqs, want %d", len(seen), n)
	}
}
