// ABOUTME: Tests for the oauth2_refresh source against a fake token endpoint:
// ABOUTME: minting, reuse, auth styles, error classes, rotation, single-flight and S5/S6 limits.

package credential

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
)

func accessToken(n int) string { return fmt.Sprintf("fake-access-token-%04d", n) }

func rotatedToken(n int) string { return fmt.Sprintf("fake-rotated-refresh-%04d", n) }

// registerTokens registers the access and rotated refresh tokens 1..n.
func (hn *harness) registerTokens(n int) {
	for i := 1; i <= n; i++ {
		hn.h.Register(accessToken(i), rotatedToken(i))
	}
}

func TestMintReuseAndRefreshAfterExpiry(t *testing.T) {
	hn := newHarness(t)
	hn.registerTokens(2)
	// expires_in 1 is inside oauth2's 10s early-expiry window, so the first
	// token counts as expired immediately; the second lasts an hour.
	ep := newEndpoint(t, func(n int, _ tokenRequest) (int, string) {
		return http.StatusOK, tokenJSON(accessToken(n), map[int]int{1: 1, 2: 3600}[n], "")
	})
	s := NewOAuth2(oauthConfig(ep.srv.URL, config.AuthStyleAuto), fakeClientSecret, fakeRefresh, hn.deps(nil))

	if s.Ready() {
		t.Fatal("ready before mint")
	}
	if err := hn.capture(s.Mint(context.Background())); err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if !s.Ready() || ep.count() != 1 {
		t.Fatalf("after mint: ready=%v requests=%d, want true 1", s.Ready(), ep.count())
	}
	r := ep.requests()[0]
	if r.form.Get("grant_type") != "refresh_token" || r.form.Get("refresh_token") != fakeRefresh {
		t.Fatalf("mint request form has grant_type=%q and the wrong refresh token", r.form.Get("grant_type"))
	}

	// The minted token is already expired: the next Apply refreshes once.
	hdr, gen, err := applyHeader(t, s)
	if err != nil || hdr != "Bearer "+accessToken(2) || gen != 2 {
		t.Fatalf("Apply after expiry: gen=%d err=%v header ok=%v", gen, hn.capture(err), hdr == "Bearer "+accessToken(2))
	}
	for range 5 {
		hdr, gen, err = applyHeader(t, s)
		if err != nil || hdr != "Bearer "+accessToken(2) || gen != 2 {
			t.Fatalf("reuse: gen=%d err=%v", gen, hn.capture(err))
		}
	}
	if ep.count() != 2 {
		t.Fatalf("token requests = %d, want 2 (mint + one refresh, then reuse)", ep.count())
	}
	refreshes, rotations, readies := hn.rec.snapshot()
	if !slices.Equal(refreshes, []string{ClassOK, ClassOK}) || len(rotations) != 0 || !slices.Equal(readies, []bool{true}) {
		t.Fatalf("observer: refreshes=%v rotations=%v readies=%v", refreshes, rotations, readies)
	}
	if !slices.Contains(s.Needles(), accessToken(2)) || !slices.Contains(s.Needles(), fakeRefresh) || !slices.Contains(s.Needles(), fakeClientSecret) {
		t.Fatal("Needles is missing the current access token, refresh token or client secret")
	}
	if !strings.Contains(hn.h.Output(), "token refreshed") {
		t.Fatal("expected a refresh log line")
	}
}

func TestAuthStyles(t *testing.T) {
	cases := []struct {
		name      string
		secret    string
		style     config.AuthStyle
		wantBasic bool
	}{
		{"header", fakeClientSecret, config.AuthStyleHeader, true},
		{"auto uses header", fakeClientSecret, config.AuthStyleAuto, true},
		{"params", fakeClientSecret, config.AuthStyleParams, false},
		{"public auto", "", config.AuthStyleAuto, false},
		{"public header", "", config.AuthStyleHeader, false},
		{"public params", "", config.AuthStyleParams, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hn := newHarness(t)
			hn.registerTokens(1)
			ep := newEndpoint(t, func(n int, _ tokenRequest) (int, string) {
				return http.StatusOK, tokenJSON(accessToken(n), 3600, "")
			})
			s := NewOAuth2(oauthConfig(ep.srv.URL, tc.style), tc.secret, fakeRefresh, hn.deps(nil))
			if err := hn.capture(s.Mint(context.Background())); err != nil {
				t.Fatalf("Mint: %v", err)
			}
			reqs := ep.requests()
			if len(reqs) != 1 {
				t.Fatalf("requests = %d, want 1", len(reqs))
			}
			r := reqs[0]
			if tc.wantBasic {
				if !r.hasBasic || r.basicUser != fakeClientID || r.basicPass != fakeClientSecret {
					t.Fatalf("want Basic client auth, got hasBasic=%v user=%q", r.hasBasic, r.basicUser)
				}
				if r.form.Has("client_secret") || r.form.Has("client_id") {
					t.Fatal("header style also sent client credentials in the form")
				}
				return
			}
			if r.authHeader != "" {
				t.Fatal("form style sent an Authorization header")
			}
			if r.form.Get("client_id") != fakeClientID {
				t.Fatalf("form client_id = %q", r.form.Get("client_id"))
			}
			if got := r.form.Get("client_secret"); (tc.secret == "") != (got == "") || got != tc.secret {
				t.Fatal("form client_secret does not match the configured secret (or its absence)")
			}
			if tc.secret == "" && r.form.Has("client_secret") {
				t.Fatal("public client sent a client_secret member")
			}
		})
	}
}

func TestRefreshErrorClasses(t *testing.T) {
	cases := []struct {
		name    string
		handler http.HandlerFunc
		class   string
		want    error
	}{
		{"invalid_client", jsonHandler(http.StatusUnauthorized, `{"error":"invalid_client","error_description":"bad `+fakeClientSecret+`"}`), ClassOAuthError, ErrOAuthError},
		{"500 without code", jsonHandler(http.StatusInternalServerError, `oops `+fakeRefresh), ClassOAuthError, ErrOAuthError},
		{"200 with error code", jsonHandler(http.StatusOK, `{"error":"server_error"}`), ClassOAuthError, ErrOAuthError},
		{"not json", jsonHandler(http.StatusOK, `not json `+fakeRefresh), ClassDecode, ErrDecode},
		{"missing access_token", jsonHandler(http.StatusOK, `{"token_type":"bearer"}`), ClassDecode, ErrDecode},
		{"truncated body", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "100")
			_, _ = io.WriteString(w, `{"access`)
		}, ClassTransport, ErrTransport},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hn := newHarness(t)
			srv := httptest.NewServer(tc.handler)
			t.Cleanup(srv.Close)
			s := NewOAuth2(oauthConfig(srv.URL, config.AuthStyleAuto), fakeClientSecret, fakeRefresh, hn.deps(nil))
			err := hn.capture(s.Mint(context.Background()))
			if !errors.Is(err, tc.want) {
				t.Fatalf("Mint error = %v, want %v", err, tc.want)
			}
			if s.Ready() {
				t.Fatal("ready after a failed mint")
			}
			refreshes, _, _ := hn.rec.snapshot()
			if !slices.Equal(refreshes, []string{tc.class}) {
				t.Fatalf("observer refreshes = %v, want [%s]", refreshes, tc.class)
			}
			if !strings.Contains(hn.h.Output(), `"class":"`+tc.class+`"`) {
				t.Fatalf("log line lacks class %s", tc.class)
			}
		})
	}

	t.Run("transport", func(t *testing.T) {
		hn := newHarness(t)
		srv := httptest.NewServer(http.NotFoundHandler())
		srv.Close() // connection refused
		s := NewOAuth2(oauthConfig(srv.URL, config.AuthStyleAuto), fakeClientSecret, fakeRefresh, hn.deps(nil))
		if err := hn.capture(s.Mint(context.Background())); !errors.Is(err, ErrTransport) {
			t.Fatalf("Mint error = %v, want %v", err, ErrTransport)
		}
	})
}

func jsonHandler(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

func TestInvalidGrantIsTerminal(t *testing.T) {
	hn := newHarness(t)
	// The description echoes the refresh token, as some servers do; it must
	// not reach errors or logs.
	ep := newEndpoint(t, func(int, tokenRequest) (int, string) {
		return http.StatusBadRequest, `{"error":"invalid_grant","error_description":"token ` + fakeRefresh + ` revoked"}`
	})
	s := NewOAuth2(oauthConfig(ep.srv.URL, config.AuthStyleAuto), fakeClientSecret, fakeRefresh, hn.deps(nil))

	if err := hn.capture(s.Mint(context.Background())); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("Mint error = %v, want ErrInvalidGrant", err)
	}
	if s.Ready() {
		t.Fatal("ready after invalid_grant")
	}
	if _, _, err := applyHeader(t, s); !errors.Is(hn.capture(err), ErrInvalidGrant) {
		t.Fatalf("Apply error = %v, want ErrInvalidGrant", err)
	}
	if err := hn.capture(s.ForceRefresh(context.Background(), 0)); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("ForceRefresh error = %v, want ErrInvalidGrant", err)
	}
	if ep.count() != 1 {
		t.Fatalf("token requests = %d, want 1: a revoked refresh token must not be resent", ep.count())
	}
	refreshes, _, _ := hn.rec.snapshot()
	if !slices.Equal(refreshes, []string{ClassInvalidGrant}) {
		t.Fatalf("observer refreshes = %v", refreshes)
	}
}

// invalid_grant on a forced refresh must stop Apply from reusing the
// unexpired access token the upstream just rejected.
func TestForcedInvalidGrantStopsApply(t *testing.T) {
	hn := newHarness(t)
	hn.registerTokens(1)
	ep := newEndpoint(t, func(n int, _ tokenRequest) (int, string) {
		if n == 1 {
			return http.StatusOK, tokenJSON(accessToken(1), 3600, "")
		}
		return http.StatusBadRequest, `{"error":"invalid_grant"}`
	})
	s := NewOAuth2(oauthConfig(ep.srv.URL, config.AuthStyleAuto), fakeClientSecret, fakeRefresh, hn.deps(nil))
	if err := hn.capture(s.Mint(context.Background())); err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if err := hn.capture(s.ForceRefresh(context.Background(), 1)); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("ForceRefresh = %v, want ErrInvalidGrant", err)
	}
	hdr, _, err := applyHeader(t, s)
	if !errors.Is(hn.capture(err), ErrInvalidGrant) || hdr != "" {
		t.Fatalf("Apply after forced invalid_grant: err=%v header set=%v", err, hdr != "")
	}
	if s.Ready() || ep.count() != 2 {
		t.Fatalf("ready=%v requests=%d, want false 2", s.Ready(), ep.count())
	}
	_, _, readies := hn.rec.snapshot()
	if !slices.Equal(readies, []bool{true, false}) {
		t.Fatalf("observer readies = %v", readies)
	}
}

func TestRotation(t *testing.T) {
	for _, persistErr := range []error{nil, errors.New("disk full")} {
		t.Run(fmt.Sprintf("persist error %v", persistErr), func(t *testing.T) {
			hn := newHarness(t)
			hn.registerTokens(2)
			ep := newEndpoint(t, func(n int, _ tokenRequest) (int, string) {
				if n == 1 { // rotate, and expire at once so the next Apply refreshes
					return http.StatusOK, tokenJSON(accessToken(1), 1, rotatedToken(1))
				}
				return http.StatusOK, tokenJSON(accessToken(n), 3600, "")
			})
			var mu sync.Mutex
			var rotated []string
			d := hn.deps(nil)
			d.OnRotate = func(tok string) error {
				mu.Lock()
				defer mu.Unlock()
				rotated = append(rotated, tok)
				return persistErr
			}
			s := NewOAuth2(oauthConfig(ep.srv.URL, config.AuthStyleAuto), fakeClientSecret, fakeRefresh, d)
			if err := hn.capture(s.Mint(context.Background())); err != nil {
				t.Fatalf("Mint: %v", err)
			}
			if _, _, err := applyHeader(t, s); err != nil {
				t.Fatalf("Apply: %v", hn.capture(err))
			}
			reqs := ep.requests()
			if len(reqs) != 2 {
				t.Fatalf("requests = %d, want 2", len(reqs))
			}
			if reqs[1].form.Get("refresh_token") != rotatedToken(1) {
				t.Fatal("the refresh after rotation did not send the new refresh token")
			}
			mu.Lock()
			defer mu.Unlock()
			if len(rotated) != 1 || rotated[0] != rotatedToken(1) {
				t.Fatalf("OnRotate calls = %d, want exactly 1 with the new token", len(rotated))
			}
			_, rotations, _ := hn.rec.snapshot()
			if !slices.Equal(rotations, []bool{persistErr == nil}) {
				t.Fatalf("observer rotations = %v", rotations)
			}
			n := s.Needles()
			if !slices.Contains(n, rotatedToken(1)) || slices.Contains(n, fakeRefresh) {
				t.Fatal("Needles must hold the rotated refresh token and not the retired one")
			}
			if !strings.Contains(hn.h.Output(), "refresh token rotated") {
				t.Fatal("expected a rotation warning")
			}
		})
	}
}

func TestConcurrentApplyCollapsesToOneRequest(t *testing.T) {
	hn := newHarness(t)
	hn.registerTokens(1)
	ep := newEndpoint(t, func(n int, _ tokenRequest) (int, string) {
		time.Sleep(50 * time.Millisecond) // keep the request in flight while others arrive
		return http.StatusOK, tokenJSON(accessToken(n), 3600, "")
	})
	s := NewOAuth2(oauthConfig(ep.srv.URL, config.AuthStyleAuto), fakeClientSecret, fakeRefresh, hn.deps(nil))

	var wg sync.WaitGroup
	var bad atomic.Int32
	start := make(chan struct{})
	for range 50 {
		wg.Go(func() {
			<-start
			hdr, gen, err := applyHeader(t, s)
			if err != nil || gen != 1 || hdr != "Bearer "+accessToken(1) {
				bad.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	if bad.Load() != 0 {
		t.Fatalf("%d Apply calls failed or got the wrong token", bad.Load())
	}
	if ep.count() != 1 {
		t.Fatalf("token requests = %d, want 1", ep.count())
	}
}

func TestForcedRefreshGatedByGenerationAndRate(t *testing.T) {
	hn := newHarness(t)
	hn.registerTokens(4)
	// Every response rotates, so each refresh must send a different token.
	ep := newEndpoint(t, func(n int, _ tokenRequest) (int, string) {
		time.Sleep(20 * time.Millisecond)
		return http.StatusOK, tokenJSON(accessToken(n), 3600, rotatedToken(n))
	})
	s := NewOAuth2(oauthConfig(ep.srv.URL, config.AuthStyleAuto), fakeClientSecret, fakeRefresh, hn.deps(nil))
	if err := hn.capture(s.Mint(context.Background())); err != nil {
		t.Fatalf("Mint: %v", err)
	}
	_, gen, err := applyHeader(t, s)
	if err != nil || gen != 1 {
		t.Fatalf("Apply: gen=%d err=%v", gen, hn.capture(err))
	}

	// 50 callers saw generation 1 rejected: one refresh, the rest are stale.
	var wg sync.WaitGroup
	var ok, stale, other atomic.Int32
	start := make(chan struct{})
	for range 50 {
		wg.Go(func() {
			<-start
			switch err := s.ForceRefresh(context.Background(), gen); {
			case err == nil:
				ok.Add(1)
			case errors.Is(err, ErrStaleGeneration):
				stale.Add(1)
			default:
				_ = hn.capture(err)
				other.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	if ok.Load() != 1 || stale.Load() != 49 || other.Load() != 0 {
		t.Fatalf("forced results ok=%d stale=%d other=%d, want 1 49 0", ok.Load(), stale.Load(), other.Load())
	}
	if ep.count() != 2 {
		t.Fatalf("token requests = %d, want 2 (mint + one forced)", ep.count())
	}

	// Apply now uses the forced token, even though the old one had not expired.
	hdr, gen, err := applyHeader(t, s)
	if err != nil || gen != 2 || hdr != "Bearer "+accessToken(2) {
		t.Fatalf("Apply after force: gen=%d err=%v", gen, hn.capture(err))
	}

	// A second force within 30s is refused without a request.
	hn.clock.Advance(ForceInterval - time.Second)
	if err := s.ForceRefresh(context.Background(), gen); !errors.Is(err, ErrForceRateLimited) {
		t.Fatalf("second force = %v, want ErrForceRateLimited", hn.capture(err))
	}
	if ep.count() != 2 {
		t.Fatalf("token requests = %d after a rate-limited force, want 2", ep.count())
	}

	// After the interval, a force for the current generation goes through.
	hn.clock.Advance(time.Second)
	if err := hn.capture(s.ForceRefresh(context.Background(), gen)); err != nil {
		t.Fatalf("force after interval: %v", err)
	}
	if ep.count() != 3 {
		t.Fatalf("token requests = %d, want 3", ep.count())
	}

	// Each refresh token was sent exactly once.
	var sent []string
	for _, r := range ep.requests() {
		sent = append(sent, r.form.Get("refresh_token"))
	}
	want := []string{fakeRefresh, rotatedToken(1), rotatedToken(2)}
	if !slices.Equal(sent, want) {
		t.Fatal("refresh tokens sent out of order or more than once")
	}
	refreshes, rotations, _ := hn.rec.snapshot()
	if !slices.Equal(refreshes, []string{ClassOK, ClassOK + "/forced", ClassOK + "/forced"}) || len(rotations) != 3 {
		t.Fatalf("observer: refreshes=%v rotations=%v", refreshes, rotations)
	}
}

// hangingAfterMint is a token endpoint whose first response mints an
// already-expired token and whose later requests hang until the client gives up.
func hangingAfterMint(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) == 1 {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, tokenJSON(accessToken(1), 1, ""))
			return
		}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(func() { close(release); srv.Close() })
	return srv, &n
}

// Callers queued behind a failed refresh share its error: the refresh token is
// sent once, and the last caller waits about one attempt, not one per caller.
func TestConcurrentApplyCollapsesFailedRefresh(t *testing.T) {
	const callers = 20
	const timeout = 100 * time.Millisecond
	cases := []struct {
		name string
		want error
		// source returns a source whose first request mints an expired token
		// and whose later requests fail, and a count of token requests.
		source func(t *testing.T, hn *harness) (*OAuth2, func() int)
	}{
		{"failing endpoint", ErrOAuthError, func(t *testing.T, hn *harness) (*OAuth2, func() int) {
			ep := newEndpoint(t, func(n int, _ tokenRequest) (int, string) {
				if n == 1 {
					return http.StatusOK, tokenJSON(accessToken(1), 1, "")
				}
				time.Sleep(50 * time.Millisecond) // keep the request in flight while others queue
				return http.StatusServiceUnavailable, `{"error":"temporarily_unavailable"}`
			})
			return NewOAuth2(oauthConfig(ep.srv.URL, config.AuthStyleAuto), fakeClientSecret, fakeRefresh,
				hn.deps(NewTokenClient(timeout))), ep.count
		}},
		{"hanging endpoint", ErrTransport, func(t *testing.T, hn *harness) (*OAuth2, func() int) {
			srv, n := hangingAfterMint(t)
			return NewOAuth2(oauthConfig(srv.URL, config.AuthStyleAuto), fakeClientSecret, fakeRefresh,
				hn.deps(NewTokenClient(timeout))), func() int { return int(n.Load()) }
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hn := newHarness(t)
			hn.registerTokens(1)
			s, count := tc.source(t, hn)
			if err := hn.capture(s.Mint(context.Background())); err != nil {
				t.Fatalf("Mint: %v", err)
			}

			var wg sync.WaitGroup
			var classErr, other atomic.Int32
			start := make(chan struct{})
			for range callers {
				wg.Go(func() {
					<-start
					switch hdr, _, err := applyHeader(t, s); {
					case errors.Is(hn.capture(err), tc.want) && hdr == "":
						classErr.Add(1)
					default:
						other.Add(1)
					}
				})
			}
			begin := time.Now()
			close(start)
			wg.Wait()
			elapsed := time.Since(begin)

			if got := count() - 1; got != 1 {
				t.Fatalf("token requests after mint = %d, want 1", got)
			}
			if classErr.Load() != callers || other.Load() != 0 {
				t.Fatalf("callers with the class error = %d, other = %d, want %d 0", classErr.Load(), other.Load(), callers)
			}
			// One attempt takes at most ~timeout; one per caller would take ~callers*timeout.
			if elapsed > 5*timeout {
				t.Fatalf("callers took %v, want about one attempt (%v)", elapsed, timeout)
			}
			refreshes, _, _ := hn.rec.snapshot()
			if len(refreshes) != 2 {
				t.Fatalf("observer refreshes = %v, want mint + one failure", refreshes)
			}
		})
	}
}

// Within FailureBackoff of a failed refresh, Apply returns the failure without
// a request; after it, the next Apply retries and recovers.
func TestFailedRefreshBackoff(t *testing.T) {
	hn := newHarness(t)
	hn.registerTokens(3)
	ep := newEndpoint(t, func(n int, _ tokenRequest) (int, string) {
		switch n {
		case 1:
			return http.StatusOK, tokenJSON(accessToken(1), 1, "")
		case 2:
			return http.StatusInternalServerError, `{"error":"server_error"}`
		default:
			return http.StatusOK, tokenJSON(accessToken(n), 3600, "")
		}
	})
	s := NewOAuth2(oauthConfig(ep.srv.URL, config.AuthStyleAuto), fakeClientSecret, fakeRefresh, hn.deps(nil))
	if err := hn.capture(s.Mint(context.Background())); err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if _, _, err := applyHeader(t, s); !errors.Is(hn.capture(err), ErrOAuthError) {
		t.Fatalf("Apply = %v, want ErrOAuthError", err)
	}

	hn.clock.Advance(FailureBackoff - time.Millisecond)
	if _, _, err := applyHeader(t, s); !errors.Is(hn.capture(err), ErrOAuthError) {
		t.Fatalf("Apply within backoff = %v, want ErrOAuthError", err)
	}
	if err := hn.capture(s.Mint(context.Background())); !errors.Is(err, ErrOAuthError) {
		t.Fatalf("Mint within backoff = %v, want ErrOAuthError", err)
	}
	if ep.count() != 2 || s.Ready() {
		t.Fatalf("within backoff: requests=%d ready=%v, want 2 false", ep.count(), s.Ready())
	}

	hn.clock.Advance(time.Millisecond)
	hdr, gen, err := applyHeader(t, s)
	if err != nil || hdr != "Bearer "+accessToken(3) || gen != 2 {
		t.Fatalf("Apply after backoff: gen=%d err=%v", gen, hn.capture(err))
	}
	if ep.count() != 3 || !s.Ready() {
		t.Fatalf("after backoff: requests=%d ready=%v, want 3 true", ep.count(), s.Ready())
	}
	_, _, readies := hn.rec.snapshot()
	if !slices.Equal(readies, []bool{true, false, true}) {
		t.Fatalf("observer readies = %v", readies)
	}
}

// A caller that waited on mu while an attempt failed returns that attempt's
// error even when the backoff has already run out: it must not resend the
// refresh token the failed attempt just sent.
func TestWaiterSharesFailureAfterBackoff(t *testing.T) {
	const callers = 10
	hn := newHarness(t)
	hn.registerTokens(1)
	ep := newEndpoint(t, func(n int, _ tokenRequest) (int, string) {
		if n == 1 {
			return http.StatusOK, tokenJSON(accessToken(1), 1, "")
		}
		return http.StatusServiceUnavailable, `{"error":"temporarily_unavailable"}`
	})
	s := NewOAuth2(oauthConfig(ep.srv.URL, config.AuthStyleAuto), fakeClientSecret, fakeRefresh, hn.deps(nil))
	if err := hn.capture(s.Mint(context.Background())); err != nil {
		t.Fatalf("Mint: %v", err)
	}

	// Hold the refresh lock so every caller queues on it, then fail one
	// attempt and let the backoff run out before releasing the lock.
	s.mu.Lock()
	var wg sync.WaitGroup
	var classErr atomic.Int32
	for range callers {
		wg.Go(func() {
			if _, _, err := applyHeader(t, s); errors.Is(hn.capture(err), ErrOAuthError) {
				classErr.Add(1)
			}
		})
	}
	time.Sleep(100 * time.Millisecond) // let every caller reach mu
	if err := hn.capture(s.refreshLocked(false)); !errors.Is(err, ErrOAuthError) {
		s.mu.Unlock()
		t.Fatalf("refreshLocked = %v, want ErrOAuthError", err)
	}
	hn.clock.Advance(FailureBackoff)
	s.mu.Unlock()
	wg.Wait()

	if ep.count() != 2 {
		t.Fatalf("token requests = %d, want 2 (mint + the failed attempt)", ep.count())
	}
	if classErr.Load() != callers {
		t.Fatalf("callers with the failed attempt's error = %d, want %d", classErr.Load(), callers)
	}
}

// A success clears the last failure: a caller that waited on mu while a
// refresh succeeded but returned an already-expired token refreshes again
// instead of returning the earlier failure.
func TestWaiterAfterSuccessIgnoresOldFailure(t *testing.T) {
	hn := newHarness(t)
	hn.registerTokens(4)
	ep := newEndpoint(t, func(n int, _ tokenRequest) (int, string) {
		switch n {
		case 2:
			return http.StatusServiceUnavailable, `{"error":"temporarily_unavailable"}`
		case 4:
			return http.StatusOK, tokenJSON(accessToken(n), 3600, "")
		default: // already expired
			return http.StatusOK, tokenJSON(accessToken(n), 1, "")
		}
	})
	s := NewOAuth2(oauthConfig(ep.srv.URL, config.AuthStyleAuto), fakeClientSecret, fakeRefresh, hn.deps(nil))
	if err := hn.capture(s.Mint(context.Background())); err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if _, _, err := applyHeader(t, s); !errors.Is(hn.capture(err), ErrOAuthError) {
		t.Fatalf("Apply = %v, want ErrOAuthError", err)
	}
	hn.clock.Advance(FailureBackoff)

	s.mu.Lock()
	errs := make(chan error, 1)
	go func() {
		_, _, err := applyHeader(t, s)
		errs <- err
	}()
	time.Sleep(100 * time.Millisecond) // let the caller reach mu
	if err := hn.capture(s.refreshLocked(false)); err != nil {
		s.mu.Unlock()
		t.Fatalf("refreshLocked: %v", err)
	}
	s.mu.Unlock()
	if err := <-errs; err != nil {
		t.Fatalf("Apply after a success = %v, want the next token", hn.capture(err))
	}
	if ep.count() != 4 {
		t.Fatalf("token requests = %d, want 4", ep.count())
	}
}

func TestTokenClientDoesNotFollowRedirects(t *testing.T) {
	hn := newHarness(t)
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		elsewhere.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(other.Close)
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/token", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirector.Close)

	s := NewOAuth2(oauthConfig(redirector.URL, config.AuthStyleHeader), fakeClientSecret, fakeRefresh,
		hn.deps(NewTokenClient(5*time.Second)))
	if err := hn.capture(s.Mint(context.Background())); !errors.Is(err, ErrOAuthError) {
		t.Fatalf("Mint error = %v, want ErrOAuthError", err)
	}
	if elsewhere.Load() != 0 {
		t.Fatalf("redirect target received %d requests, want 0", elsewhere.Load())
	}
}

func TestTokenClientTimeout(t *testing.T) {
	hn := newHarness(t)
	release := make(chan struct{})
	hang := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(func() { close(release); hang.Close() })

	s := NewOAuth2(oauthConfig(hang.URL, config.AuthStyleAuto), fakeClientSecret, fakeRefresh,
		hn.deps(NewTokenClient(100*time.Millisecond)))
	begin := time.Now()
	err := hn.capture(s.Mint(context.Background()))
	if !errors.Is(err, ErrTransport) {
		t.Fatalf("Mint error = %v, want ErrTransport", err)
	}
	if took := time.Since(begin); took > 2*time.Second {
		t.Fatalf("Mint took %v, want about 100ms", took)
	}
}

func TestNewTokenClientSettings(t *testing.T) {
	c := NewTokenClient(DefaultTokenTimeout)
	if c.Timeout != 15*time.Second {
		t.Fatalf("timeout = %v", c.Timeout)
	}
	if tr, ok := c.Transport.(*http.Transport); !ok || tr.Proxy == nil {
		t.Fatal("transport must honour proxy settings from the environment")
	}
	if c.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("CheckRedirect must stop at the first response")
	}
}
