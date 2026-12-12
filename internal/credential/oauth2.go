// ABOUTME: The oauth2_refresh source: mints access tokens from a refresh token
// ABOUTME: under one refresh lock, with gated forced refresh and rotation detection.

package credential

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/oauth2"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/obs"
)

// OAuth2 mints bearer tokens with the refresh_token grant.
//
// Design: every token request runs under mu, the single refresh lock (S6).
// Apply returns the current token while it is valid; otherwise it takes mu
// and first rechecks, so concurrent callers with an expired token collapse to
// one request. Failures collapse too: a caller that waited on mu while an
// attempt failed returns that attempt's error instead of sending the same
// refresh token again, and while backing off after a failure (failureBackoff:
// 5s doubling per consecutive failure to 5 min, reset by a success) Apply
// returns it without contacting the endpoint. oauth2.ReuseTokenSource is not
// used: its own mutex queues callers ahead of mu, where they cannot tell that
// an attempt failed while they waited. ForceRefresh takes mu too and refuses
// a stale generation, a refresh inside the failure backoff, or a second force
// within ForceInterval; a failed forced refresh drops the access token the
// upstream just rejected, so it is not sent again. A refresh token is retired
// as soon as the endpoint issues a different one, and after invalid_grant no
// further request is made, so the same refresh token is never resent after
// rotation or revocation.
type OAuth2 struct {
	conf         *oauth2.Config
	ctx          context.Context // carries the token client to the oauth2 package
	clientSecret string
	now          func() time.Time
	onRotate     func(string) error
	obs          obs.Observer
	log          *slog.Logger

	mu           sync.Mutex // the refresh lock; guards the fields below
	refreshToken string
	lastForced   time.Time
	forcedBefore bool
	lastErr      error     // the last attempt's class error; nil after a success
	lastFailAt   time.Time // when lastErr was recorded
	failures     int       // consecutive failed attempts; 0 after a success

	attempts atomic.Uint64 // completed token requests; written under mu
	// beforeLock, when set, runs in token after it reads attempts and before
	// it takes mu. It is a test seam for queueing callers deterministically.
	beforeLock func()
	dead       atomic.Bool // set by invalid_grant: the grant is gone; never cleared
	cur        atomic.Pointer[minted]
	ready      atomic.Bool
}

// minted is the current access token and its generation. tok is nil before
// the first successful refresh and after a failed forced refresh. retired
// holds the most recent superseded access and refresh tokens (at most
// maxRetired): they may still be valid upstream, so Needles keeps scanning
// for them.
type minted struct {
	tok          *oauth2.Token
	gen          Generation
	refreshToken string
	retired      []string
}

// maxRetired bounds how many superseded token values Needles keeps.
const maxRetired = 8

// NewOAuth2 returns an unminted source for c, authenticating with
// clientSecret (empty for a public client) and starting from refreshToken.
// Every refresh request carries c.Resource as the RFC 8707 resource, and a
// token client without a timeout gets DefaultTokenTimeout, so a hung token
// endpoint cannot hold the refresh lock forever.
//
// Auth style: a public client sends client_id in the form body. With a secret,
// "params" sends both in the form body and "header" or "auto" use HTTP Basic,
// which RFC 6749 §2.3.1 requires servers to support. The oauth2 package's
// auto-detection is never used: it retries a failed request in the other
// style, which would send the refresh token twice.
func NewOAuth2(c config.OAuth2, clientSecret, refreshToken string, d Deps) *OAuth2 {
	style := oauth2.AuthStyleInHeader
	if clientSecret == "" || c.AuthStyle == config.AuthStyleParams {
		style = oauth2.AuthStyleInParams
	}
	if d.Client == nil {
		d.Client = NewTokenClient(DefaultTokenTimeout)
	}
	client := *d.Client
	if client.Timeout <= 0 {
		client.Timeout = DefaultTokenTimeout
	}
	if c.Resource != "" {
		client.Transport = formParam{base: client.Transport, key: "resource", value: c.Resource}
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Observer == nil {
		d.Observer = obs.Nop{}
	}
	if d.Logger == nil {
		d.Logger = slog.New(slog.DiscardHandler)
	}
	s := &OAuth2{
		conf: &oauth2.Config{
			ClientID:     c.ClientID,
			ClientSecret: clientSecret,
			Endpoint:     oauth2.Endpoint{TokenURL: c.TokenURL, AuthStyle: style},
			Scopes:       c.Scopes,
		},
		ctx:          context.WithValue(context.Background(), oauth2.HTTPClient, &client),
		clientSecret: clientSecret,
		now:          d.Now,
		onRotate:     d.OnRotate,
		obs:          d.Observer,
		log:          d.Logger,
		refreshToken: refreshToken,
	}
	s.cur.Store(&minted{refreshToken: refreshToken})
	return s
}

// Mint obtains the first access token. Ready is false until it succeeds.
func (s *OAuth2) Mint(context.Context) error {
	_, err := s.token()
	return err
}

// Apply sets Authorization: Bearer on req, refreshing first if the token has
// expired, and returns the token's generation.
func (s *OAuth2) Apply(_ context.Context, req *http.Request) (Generation, error) {
	m, err := s.token()
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+m.tok.AccessToken)
	return m.gen, nil
}

// token returns the current token and its generation, refreshing under mu if
// it has expired. It returns the last attempt's error without a request when
// that attempt completed while this caller waited on mu, or failed less than
// failureBackoff(failures) ago. After invalid_grant it fails at once: the
// cached access token may be the one the upstream just rejected.
func (s *OAuth2) token() (minted, error) {
	if s.dead.Load() {
		return minted{}, ErrInvalidGrant
	}
	if m := s.cur.Load(); m.tok.Valid() {
		return *m, nil
	}
	seen := s.attempts.Load()
	if s.beforeLock != nil {
		s.beforeLock()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if m := s.cur.Load(); m.tok.Valid() {
		return *m, nil
	}
	if s.lastErr != nil && (s.attempts.Load() != seen || s.backingOff()) {
		return minted{}, s.lastErr
	}
	if err := s.refreshLocked(false); err != nil {
		return minted{}, err
	}
	return *s.cur.Load(), nil
}

// ForceRefresh refreshes now if gen is the current generation, the last
// refresh did not fail within its backoff, and no forced refresh ran in the
// last ForceInterval; otherwise it returns ErrStaleGeneration, the last
// failure's error or ErrForceRateLimited without contacting the endpoint.
func (s *OAuth2) ForceRefresh(_ context.Context, gen Generation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dead.Load() {
		return ErrInvalidGrant
	}
	if gen != s.cur.Load().gen {
		return ErrStaleGeneration
	}
	if s.lastErr != nil && s.backingOff() {
		return s.lastErr
	}
	now := s.now()
	if s.forcedBefore && now.Sub(s.lastForced) < ForceInterval {
		return ErrForceRateLimited
	}
	s.forcedBefore, s.lastForced = true, now
	return s.refreshLocked(true)
}

// backingOff reports whether the last failure is younger than its backoff.
// The caller holds mu.
func (s *OAuth2) backingOff() bool {
	return s.now().Sub(s.lastFailAt) < failureBackoff(s.failures)
}

// Ready reports whether the last refresh succeeded.
func (s *OAuth2) Ready() bool { return s.ready.Load() }

// Needles returns the current access token (once minted), refresh token,
// recently retired access and refresh tokens, and the client secret (if any).
func (s *OAuth2) Needles() []string {
	m := s.cur.Load()
	n := []string{m.refreshToken}
	if m.tok != nil {
		n = append(n, m.tok.AccessToken)
	}
	n = append(n, m.retired...)
	if s.clientSecret != "" {
		n = append(n, s.clientSecret)
	}
	return n
}

// refreshLocked sends the refresh token to the token endpoint once and
// records the result, including the error and its time for token's failure
// collapse and backoff. The caller holds mu.
func (s *OAuth2) refreshLocked(forced bool) error {
	if s.dead.Load() {
		return ErrInvalidGrant
	}
	sent := s.refreshToken
	tok, err := s.conf.TokenSource(s.ctx, &oauth2.Token{RefreshToken: sent}).Token()
	defer s.attempts.Add(1)
	prev := s.cur.Load()
	if err != nil {
		class, cerr := classify(err)
		if class == ClassInvalidGrant {
			s.dead.Store(true)
		}
		if forced && prev.tok != nil {
			// The upstream just rejected prev.tok: stop sending it. Apply now
			// fails until a refresh succeeds.
			s.cur.Store(&minted{gen: prev.gen, refreshToken: prev.refreshToken, retired: retire(prev.retired, prev.tok.AccessToken)})
		}
		s.lastErr, s.lastFailAt = cerr, s.now()
		s.failures++
		s.obs.TokenRefresh(class, forced)
		s.log.Warn("token refresh failed", "class", class, "forced", forced)
		s.setReady(false)
		return cerr
	}
	s.lastErr, s.failures = nil, 0
	// Inject as Bearer whatever token_type the server returned.
	tok.TokenType = "Bearer"
	retired := prev.retired
	if prev.tok != nil {
		retired = retire(retired, prev.tok.AccessToken)
	}
	if tok.RefreshToken != sent {
		s.refreshToken = tok.RefreshToken
		retired = retire(retired, sent)
		// OnRotate (rotation.Handler) logs the rotation with its seq.
		persisted := s.onRotate != nil && s.onRotate(tok.RefreshToken) == nil
		s.obs.Rotation(persisted)
	}
	s.cur.Store(&minted{tok: tok, gen: prev.gen + 1, refreshToken: s.refreshToken, retired: retired})
	s.obs.TokenRefresh(ClassOK, forced)
	s.log.Info("token refreshed", "forced", forced)
	s.setReady(true)
	return nil
}

// retire returns a new list of retired values ending in v, keeping at most
// maxRetired of the most recent. It never modifies list, which a published
// minted value may share.
func retire(list []string, v string) []string {
	out := append(append(make([]string, 0, len(list)+1), list...), v)
	return out[max(0, len(out)-maxRetired):]
}

// setReady records readiness and reports changes to the Observer.
func (s *OAuth2) setReady(ready bool) {
	if s.ready.Swap(ready) != ready {
		s.obs.Ready(ready)
	}
}

// classify maps an oauth2 error to a class and its sentinel. The oauth2
// package (v0.38.0) returns *RetrieveError for error responses, the client's
// *url.Error for transport failures, and an untyped "cannot fetch token"
// error when reading the body fails; anything else is a response it could
// not decode. The original error is dropped: RetrieveError's text includes
// the response body.
func classify(err error) (string, error) {
	var re *oauth2.RetrieveError
	var ue *url.Error
	switch {
	case errors.As(err, &re) && re.ErrorCode == "invalid_grant":
		return ClassInvalidGrant, ErrInvalidGrant
	case errors.As(err, &re):
		return ClassOAuthError, ErrOAuthError
	case errors.As(err, &ue), strings.HasPrefix(err.Error(), "oauth2: cannot fetch token:"):
		return ClassTransport, ErrTransport
	default:
		return ClassDecode, ErrDecode
	}
}
