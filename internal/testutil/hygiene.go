// ABOUTME: Secret-hygiene test harness: a registry of secret values plus
// ABOUTME: captured log/text output, asserting no secret (raw or JSON-escaped) leaks.

// Package testutil holds helpers shared by tests across packages.
package testutil

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
)

// MinSecretLen is the shortest secret Register accepts. Short fake secrets
// would match unrelated output and make the assertion flaky.
const MinSecretLen = 12

// Hygiene captures everything a test's code under test writes (slog records,
// raw writer output, error strings) and checks it against registered secrets.
// It is safe for concurrent use. NewHygiene asserts automatically at cleanup.
type Hygiene struct {
	tb      testing.TB
	mu      sync.Mutex
	secrets []string
	out     bytes.Buffer
}

// Leak describes one occurrence of a registered secret in captured output.
// It deliberately carries the secret's registry index, not the secret.
type Leak struct {
	SecretIndex int
	Variant     string // "raw" or "json-escaped"
	Offset      int
}

// NewHygiene returns a harness bound to tb and registers AssertClean as a
// cleanup, so every test that uses it is checked even without an explicit call.
func NewHygiene(tb testing.TB) *Hygiene {
	tb.Helper()
	h := &Hygiene{tb: tb}
	tb.Cleanup(h.AssertClean)
	return h
}

// Register adds secret values to watch for. It fails the test immediately for
// a value shorter than MinSecretLen.
func (h *Hygiene) Register(secrets ...string) {
	h.tb.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, s := range secrets {
		if len(s) < MinSecretLen {
			h.tb.Fatalf("testutil: registered secret #%d is shorter than %d bytes", len(h.secrets), MinSecretLen)
		}
		h.secrets = append(h.secrets, s)
	}
}

// Write appends p to the captured output; Hygiene is an io.Writer.
func (h *Hygiene) Write(p []byte) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.out.Write(p)
}

// Capture appends text (for example err.Error()) to the captured output.
func (h *Hygiene) Capture(text string) {
	_, _ = io.WriteString(h, text+"\n")
}

// Handler returns a JSON slog handler at debug level writing into the capture.
func (h *Hygiene) Handler() slog.Handler {
	return slog.NewJSONHandler(h, &slog.HandlerOptions{Level: slog.LevelDebug})
}

// Logger returns a logger over Handler.
func (h *Hygiene) Logger() *slog.Logger { return slog.New(h.Handler()) }

// Output returns a copy of everything captured so far.
func (h *Hygiene) Output() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.out.String()
}

// Leaks returns every registered secret found in the captured output, raw or
// in its JSON-escaped forms (with and without HTML escaping).
func (h *Hygiene) Leaks() []Leak {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := h.out.String()
	var leaks []Leak
	for i, s := range h.secrets {
		if off := strings.Index(out, s); off >= 0 {
			leaks = append(leaks, Leak{SecretIndex: i, Variant: "raw", Offset: off})
			continue
		}
		for _, esc := range jsonEscapes(s) {
			if esc == s {
				continue
			}
			if off := strings.Index(out, esc); off >= 0 {
				leaks = append(leaks, Leak{SecretIndex: i, Variant: "json-escaped", Offset: off})
				break
			}
		}
	}
	return leaks
}

// AssertClean fails the test for each leak. Messages name the secret's
// registry index and offset, never the secret itself.
func (h *Hygiene) AssertClean() {
	h.tb.Helper()
	for _, l := range h.Leaks() {
		h.tb.Errorf("testutil: registered secret #%d leaked (%s) at output offset %d", l.SecretIndex, l.Variant, l.Offset)
	}
}

// jsonEscapes returns s as encoding/json would write it inside a string,
// with and without HTML escaping, minus the surrounding quotes.
func jsonEscapes(s string) []string {
	var forms []string
	for _, html := range []bool{true, false} {
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(html)
		_ = enc.Encode(s) // encoding a string cannot fail
		quoted := strings.TrimSuffix(b.String(), "\n")
		forms = append(forms, quoted[1:len(quoted)-1])
	}
	return forms
}
