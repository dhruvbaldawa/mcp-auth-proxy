// ABOUTME: Encrypted rotation state: seals the v1 envelope to age post-quantum
// ABOUTME: recipients, writes it atomically, and tracks rotated/persisted for /readyz.

// Package rotation persists rotated refresh tokens. Seal turns a v1 envelope
// into binary age ciphertext; WriteAtomic replaces the state file without ever
// leaving a partial file behind; Handler joins them as the credential's
// OnRotate hook and records the state /readyz reports.
package rotation

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"filippo.io/age"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/envelope"
)

// Failure classes logged and returned by Handler.OnRotate. They never carry
// the token or the ciphertext.
const (
	ClassSeal  = "seal"
	ClassWrite = "write"
)

// Handler errors, matched with errors.Is.
var (
	// ErrNotPersisted means rotation is in memory only (no recipients configured).
	ErrNotPersisted = errors.New("rotation: no age recipients configured, rotated token kept in memory only")
	ErrSeal         = errors.New("rotation: sealing the state failed")
	ErrWrite        = errors.New("rotation: writing the state file failed")
)

// Seal encodes e as a v1 envelope and encrypts it to recipients as binary age.
// It is pure apart from the randomness age draws from crypto/rand. Errors never
// contain the refresh token.
func Seal(recipients []age.Recipient, e envelope.Envelope) ([]byte, error) {
	plain, err := envelope.Encode(e)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, recipients...)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(plain); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// WriteAtomic replaces path with data. It writes a 0600 temp file in path's
// directory, fsyncs and closes it, renames it over path, then fsyncs the
// directory so the rename survives a crash. A symlink at path is replaced by
// the new file; its target is never opened. On failure the temp file is removed.
func WriteAtomic(path string, data []byte) (err error) {
	dir := filepath.Dir(path)
	// CreateTemp opens with O_EXCL and mode 0600.
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	return syncDir(dir)
}

// syncDir fsyncs a directory so a rename inside it is durable.
func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // G304: dir is the configured state_file's directory.
	if err != nil {
		return err
	}
	if err := d.Sync(); err != nil {
		_ = d.Close()
		return err
	}
	return d.Close()
}

// State is what /readyz reports about rotation.
type State struct {
	// Rotated is true once the token endpoint issued a new refresh token.
	Rotated bool
	// Persisted is true when the latest rotated token was written to state_file.
	Persisted bool
	// Seq is the seq of the latest rotation (0 before any).
	Seq uint64
}

// Deps are the Handler's I/O edges; zero values get defaults.
type Deps struct {
	// Now stamps rotated_at; nil means time.Now.
	Now func() time.Time
	// Logger receives class-only messages; nil discards them.
	Logger *slog.Logger
	// Seq is the seq of the envelope the proxy started from (0 for a raw
	// token); the first rotation writes Seq+1, so seq keeps increasing across
	// restarts that load the previous state file.
	Seq uint64
}

// Handler persists rotated refresh tokens for one instance. OnRotate is meant
// as credential.Deps.OnRotate. It is safe for concurrent use.
type Handler struct {
	base       envelope.Envelope // binding fields from config
	recipients []age.Recipient
	stateFile  string
	now        func() time.Time
	log        *slog.Logger

	mu    sync.Mutex
	state State
}

// New builds a Handler from cfg's instance name, oauth2 credential binding
// fields and rotation settings. cfg must be an oauth2_refresh config.
func New(cfg config.Config, d Deps) *Handler {
	o := cfg.Credential.OAuth2
	h := &Handler{
		base: envelope.Envelope{
			Instance: cfg.Name,
			Issuer:   o.Issuer,
			TokenURL: o.TokenURL,
			ClientID: o.ClientID,
			Scopes:   o.Scopes,
		},
		recipients: cfg.Rotation.Recipients,
		stateFile:  cfg.Rotation.StateFile,
		now:        d.Now,
		log:        d.Logger,
		state:      State{Seq: d.Seq},
	}
	if h.now == nil {
		h.now = time.Now
	}
	if h.log == nil {
		h.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return h
}

// OnRotate records a newly issued refresh token. With recipients configured it
// seals a v1 envelope (next seq, rotated_at from the clock) and writes it
// atomically to state_file. It returns nil only when the token was persisted;
// otherwise ErrNotPersisted, ErrSeal or ErrWrite, none of which carry values.
func (h *Handler) OnRotate(refreshToken string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.state.Rotated = true
	h.state.Persisted = false
	h.state.Seq++
	err := h.persist(refreshToken)
	h.state.Persisted = err == nil
	h.log.Warn("refresh token rotated", "seq", h.state.Seq, "persisted", h.state.Persisted)
	return err
}

// persist seals and writes the envelope for the current seq. The caller holds mu.
func (h *Handler) persist(refreshToken string) error {
	if len(h.recipients) == 0 {
		return ErrNotPersisted
	}
	e := h.base
	e.RefreshToken = refreshToken
	e.RotatedAt = h.now().UTC()
	e.Seq = h.state.Seq
	data, err := Seal(h.recipients, e)
	if err != nil {
		h.log.Error("rotation state not persisted", "class", ClassSeal)
		return ErrSeal
	}
	if err := WriteAtomic(h.stateFile, data); err != nil {
		h.log.Error("rotation state not persisted", "class", ClassWrite)
		return ErrWrite
	}
	return nil
}

// State returns the current rotation state.
func (h *Handler) State() State {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.state
}
