// ABOUTME: Tests for the secret-hygiene harness: it must detect raw and
// ABOUTME: JSON-escaped leaks and must not report clean output or print secrets.

package testutil

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestLeaksDetectsRawSecret(t *testing.T) {
	h := &Hygiene{tb: t}
	h.Register("fake-secret-RAW-0001", "fake-secret-OTHER-0002")
	h.Capture("prefix fake-secret-RAW-0001 suffix")
	leaks := h.Leaks()
	if len(leaks) != 1 || leaks[0].SecretIndex != 0 || leaks[0].Variant != "raw" || leaks[0].Offset != 7 {
		t.Fatalf("Leaks() = %+v, want one raw leak of secret #0 at offset 7", leaks)
	}
}

func TestLeaksDetectsJSONEscapedSecretViaSlog(t *testing.T) {
	// Quotes, backslash and <> change under JSON (and HTML) escaping, so a
	// raw substring search alone would miss this leak in slog's JSON output.
	secret := `fake"se\cret<&>-0003`
	h := &Hygiene{tb: t}
	h.Register(secret)
	h.Logger().Info("oops", "tok", secret)
	if strings.Contains(h.Output(), secret) {
		t.Fatal("precondition: JSON output should not contain the raw form")
	}
	leaks := h.Leaks()
	if len(leaks) != 1 || leaks[0].Variant != "json-escaped" {
		t.Fatalf("Leaks() = %+v, want one json-escaped leak", leaks)
	}
}

func TestLeaksCleanOutput(t *testing.T) {
	h := NewHygiene(t)
	h.Register("fake-secret-CLEAN-0004")
	h.Logger().Info("request", "route", "/gmail", "err", errors.New("token endpoint returned 400"))
	if leaks := h.Leaks(); len(leaks) != 0 {
		t.Fatalf("Leaks() = %+v, want none", leaks)
	}
}

// recordingTB captures Errorf/Fatalf calls so AssertClean's failure path can
// be observed without failing this test.
type recordingTB struct {
	testing.TB
	msgs     []string
	cleanups []func()
}

// Cleanup records f instead of handing it to the real test.
func (r *recordingTB) Cleanup(f func()) { r.cleanups = append(r.cleanups, f) }

func (r *recordingTB) Helper() {}
func (r *recordingTB) Errorf(format string, args ...any) {
	r.msgs = append(r.msgs, fmt.Sprintf(format, args...))
}

func TestAssertCleanFailsWithoutPrintingSecret(t *testing.T) {
	rec := &recordingTB{TB: t}
	h := &Hygiene{tb: rec}
	h.Register("fake-secret-LEAK-0005")
	h.Capture("leaked: fake-secret-LEAK-0005")
	h.AssertClean()
	if len(rec.msgs) != 1 {
		t.Fatalf("AssertClean reported %d failures, want 1", len(rec.msgs))
	}
	if strings.Contains(rec.msgs[0], "fake-secret-LEAK-0005") {
		t.Fatal("AssertClean's failure message contains the secret")
	}
}

func TestNewHygieneAssertsAtCleanup(t *testing.T) {
	rec := &recordingTB{TB: t}
	h := NewHygiene(rec)
	h.Register("fake-secret-CLEANUP-0006")
	h.Capture("leaked: fake-secret-CLEANUP-0006")
	if len(rec.cleanups) != 1 {
		t.Fatalf("NewHygiene registered %d cleanups, want 1", len(rec.cleanups))
	}
	rec.cleanups[0]()
	if len(rec.msgs) != 1 {
		t.Fatalf("cleanup reported %d failures, want 1", len(rec.msgs))
	}
}
