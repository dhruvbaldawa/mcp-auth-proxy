// ABOUTME: Proxy-owned encrypted credential state: seals v1 envelopes (refresh token or
// ABOUTME: static key) to age PQ recipients, writes atomically, loads at startup, tracks rotation.

// Package rotation owns each provider's encrypted credential state. Seal
// (SealStaticKey) turns a v1 envelope into binary age ciphertext and Open
// (OpenStaticKey) reverses it; WriteAtomic replaces the state file without
// ever leaving a partial file behind; Load picks the refresh token a provider
// starts from (state file, else the optional seed), and LoadStatic does the
// same for a static key; Handler joins Seal and WriteAtomic as the
// credential's OnRotate hook and records the state /readyz reports.
package rotation

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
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
	// ClassDirSync means the new state file is in place but the directory
	// fsync failed (some FUSE and network volumes reject it), so the rename
	// may not survive a crash. The token still counts as persisted.
	ClassDirSync = "dir_sync"
)

// Errors, matched with errors.Is. None carries a token or ciphertext.
var (
	ErrSeal  = errors.New("rotation: sealing the state failed")
	ErrWrite = errors.New("rotation: writing the state file failed")
	// ErrDecrypt means the state file is not age ciphertext the identity can open.
	// The usual cause is a file sealed off-host to another recipient.
	ErrDecrypt = errors.New("rotation: the age identity cannot decrypt the state file; if it was sealed with --recipient, check that it matches the output of mcp-auth-proxy recipient")
	// ErrNoState means a provider has neither a state file nor a seed.
	ErrNoState = errors.New("rotation: no state file and no refresh_token_file seed")
	// ErrDirSync is returned by WriteAtomic when the file was renamed into
	// place but the directory fsync failed.
	ErrDirSync = errors.New("rotation: the state file was replaced but its directory fsync failed")
)

// maxStateSize caps the decrypted state; a v1 envelope is far smaller.
const maxStateSize = 64 << 10

// Seal encodes e as a v1 envelope and encrypts it to recipients as binary age.
// It is pure apart from the randomness age draws from crypto/rand. Errors never
// contain the refresh token.
func Seal(recipients []age.Recipient, e envelope.Envelope) ([]byte, error) {
	plain, err := envelope.Encode(e)
	if err != nil {
		return nil, err
	}
	return seal(recipients, plain)
}

// SealStaticKey encodes s as a v1 static-key envelope and encrypts it to
// recipients as binary age, like Seal. Errors never contain the key.
func SealStaticKey(recipients []age.Recipient, s envelope.StaticKey) ([]byte, error) {
	plain, err := envelope.EncodeStaticKey(s)
	if err != nil {
		return nil, err
	}
	return seal(recipients, plain)
}

// seal encrypts plain to recipients as binary age.
func seal(recipients []age.Recipient, plain []byte) ([]byte, error) {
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

// Open decrypts a state file's bytes with id and strictly decodes the v1
// envelope inside. It is pure. Errors never contain the refresh token.
func Open(id age.Identity, data []byte) (envelope.Envelope, error) {
	plain, err := decrypt(id, data)
	if err != nil {
		return envelope.Envelope{}, err
	}
	return envelope.Decode(plain)
}

// OpenStaticKey decrypts a static provider's state file with id and strictly
// decodes the static-key envelope inside. It is pure. Errors never contain the key.
func OpenStaticKey(id age.Identity, data []byte) (envelope.StaticKey, error) {
	plain, err := decrypt(id, data)
	if err != nil {
		return envelope.StaticKey{}, err
	}
	return envelope.DecodeStaticKey(plain)
}

// decrypt opens age ciphertext with id, returning at most maxStateSize bytes.
func decrypt(id age.Identity, data []byte) ([]byte, error) {
	r, err := age.Decrypt(bytes.NewReader(data), id)
	if err != nil {
		return nil, ErrDecrypt
	}
	// age authenticates each chunk as it is read, so a read error is a
	// tampered or truncated file.
	plain, err := io.ReadAll(io.LimitReader(r, maxStateSize+1))
	if err != nil {
		return nil, ErrDecrypt
	}
	if len(plain) > maxStateSize {
		return nil, fmt.Errorf("%w: decrypted state larger than %d bytes", envelope.ErrMalformed, maxStateSize)
	}
	return plain, nil
}

// Load returns the refresh token oauth2 provider p starts from. The state
// file wins when it exists: id must decrypt it and the envelope must be bound
// to p. Only when it does not exist is the optional refresh_token_file seed
// read (a raw token, or an envelope that must be bound to p). Any other
// failure, including an unreadable state file, is an error, so a broken
// state never silently falls back to an older seed. readFile is os.ReadFile
// in production.
func Load(p config.Provider, id age.Identity, stateFile string, readFile func(string) ([]byte, error)) (envelope.RefreshToken, error) {
	data, err := readFile(stateFile)
	switch {
	case err == nil:
		e, err := Open(id, data)
		if err == nil {
			err = envelope.CheckBinding(e, p)
		}
		if err != nil {
			return envelope.RefreshToken{}, fmt.Errorf("provider %s: state file %s: %w", p.Name, stateFile, err)
		}
		return envelope.RefreshToken{Token: e.RefreshToken, Envelope: &e}, nil
	case !errors.Is(err, fs.ErrNotExist):
		return envelope.RefreshToken{}, fmt.Errorf("provider %s: reading the state file: %w", p.Name, err)
	}

	seed := p.Credential.OAuth2.RefreshTokenFile
	if seed == "" {
		return envelope.RefreshToken{}, fmt.Errorf("%w: provider %s has no %s; run consent --provider %s", ErrNoState, p.Name, stateFile, p.Name)
	}
	if data, err = readFile(seed); err != nil {
		return envelope.RefreshToken{}, fmt.Errorf("provider %s: credential.refresh_token_file: %w", p.Name, err)
	}
	rt, err := envelope.ParseRefreshTokenFile(data)
	if err == nil && rt.Envelope != nil {
		err = envelope.CheckBinding(*rt.Envelope, p)
	}
	if err != nil {
		return envelope.RefreshToken{}, fmt.Errorf("provider %s: credential.refresh_token_file: %w", p.Name, err)
	}
	return rt, nil
}

// LoadStatic returns the key static provider p starts from, or "" when it has
// none yet (the provider then reports not-ready until set-key writes one and
// the proxy restarts). The state file wins when it exists: id must decrypt it
// and the envelope must be bound to p. Only when it does not exist is the
// optional value_file seed read. An existing state file with no identity
// configured is an error, so a key written by set-key is never silently
// ignored. readFile is os.ReadFile in production.
func LoadStatic(p config.Provider, id *age.HybridIdentity, stateFile string, readFile func(string) ([]byte, error)) (string, error) {
	data, err := readFile(stateFile)
	switch {
	case err == nil && id == nil:
		return "", fmt.Errorf("provider %s: state file %s exists but no age_identity_file is configured to decrypt it", p.Name, stateFile)
	case err == nil:
		s, err := OpenStaticKey(id, data)
		if err == nil {
			err = envelope.CheckStaticBinding(s, p)
		}
		if err != nil {
			return "", fmt.Errorf("provider %s: state file %s: %w", p.Name, stateFile, err)
		}
		return s.Key, nil
	case !errors.Is(err, fs.ErrNotExist):
		return "", fmt.Errorf("provider %s: reading the state file: %w", p.Name, err)
	}
	seed := p.Credential.Static.ValueFile
	if seed == "" {
		return "", nil
	}
	return config.LoadSecretFile(readFile, "providers."+p.Name+".credential.value_file", seed)
}

// WriteAtomic replaces path with data. It writes a 0600 temp file in path's
// directory, fsyncs and closes it, renames it over path, then fsyncs the
// directory so the rename survives a crash. A symlink at path is replaced by
// the new file; its target is never opened. On failure the temp file is
// removed. A failed directory fsync, after the rename, wraps ErrDirSync.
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
	if serr := syncDir(dir); serr != nil {
		return errors.Join(ErrDirSync, serr)
	}
	return nil
}

// syncDir fsyncs a directory so a rename inside it is durable.
func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // G304: dir is the configured state_dir.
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
	// Persisted is true when the latest rotated token was written to the state file.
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
	// Write replaces the state file; nil means WriteAtomic.
	Write func(path string, data []byte) error
}

// Handler persists rotated refresh tokens for one provider. OnRotate is meant
// as credential.Deps.OnRotate. It is safe for concurrent use.
type Handler struct {
	base      envelope.Envelope // binding fields from config
	recipient age.Recipient
	stateFile string
	now       func() time.Time
	log       *slog.Logger
	write     func(string, []byte) error

	mu    sync.Mutex
	state State
}

// New builds a Handler that seals provider p's envelopes (p's name and oauth2
// binding fields) to recipient and writes them to stateFile. p must be an
// oauth2_refresh provider; recipient is the one derived from the age identity.
func New(p config.Provider, recipient age.Recipient, stateFile string, d Deps) *Handler {
	h := &Handler{
		base:      binding(p),
		recipient: recipient,
		stateFile: stateFile,
		now:       d.Now,
		log:       d.Logger,
		write:     d.Write,
		state:     State{Seq: d.Seq},
	}
	if h.now == nil {
		h.now = time.Now
	}
	if h.write == nil {
		h.write = WriteAtomic
	}
	if h.log == nil {
		h.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return h
}

// binding returns the envelope fields that bind a token to oauth2 provider p,
// without a refresh token.
func binding(p config.Provider) envelope.Envelope {
	o := p.Credential.OAuth2
	return envelope.Envelope{
		Instance: p.Name,
		Issuer:   o.Issuer,
		TokenURL: o.TokenURL,
		ClientID: o.ClientID,
		Scopes:   o.Scopes,
	}
}

// OnRotate records a newly issued refresh token: it seals a v1 envelope (next
// seq, rotated_at from the clock) and writes it atomically to the state file.
// It logs exactly one line per rotation: WARN when persisted (with class
// dir_sync if only the directory fsync failed), ERROR with the failure class
// otherwise. It returns nil only when the token was persisted; otherwise
// ErrSeal or ErrWrite, neither of which carries values.
func (h *Handler) OnRotate(refreshToken string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.state.Rotated = true
	h.state.Seq++
	class, err := h.persist(refreshToken)
	h.state.Persisted = err == nil
	attrs := []any{"seq", h.state.Seq, "persisted", h.state.Persisted}
	if class != "" {
		attrs = append(attrs, "class", class)
	}
	if err != nil {
		h.log.Error("refresh token rotated; state not persisted", attrs...)
	} else {
		h.log.Warn("refresh token rotated", attrs...)
	}
	return err
}

// persist seals and writes the envelope for the current seq, returning the
// failure class ("" for none) and ErrSeal or ErrWrite. A failed directory
// fsync leaves the new file in place, so it is reported as ClassDirSync with
// no error. The caller holds mu.
func (h *Handler) persist(refreshToken string) (string, error) {
	e := h.base
	e.RefreshToken = refreshToken
	e.RotatedAt = h.now().UTC()
	e.Seq = h.state.Seq
	data, err := Seal([]age.Recipient{h.recipient}, e)
	if err != nil {
		return ClassSeal, ErrSeal
	}
	switch err := h.write(h.stateFile, data); {
	case errors.Is(err, ErrDirSync):
		return ClassDirSync, nil
	case err != nil:
		return ClassWrite, ErrWrite
	}
	return "", nil
}

// State returns the current rotation state.
func (h *Handler) State() State {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.state
}
