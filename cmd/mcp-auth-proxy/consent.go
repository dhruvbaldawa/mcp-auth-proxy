// ABOUTME: Wiring for the consent subcommand: options from one provider's config,
// ABOUTME: the loopback listener, then the encrypted state file (or stdout with --force).

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/consent"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/envelope"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/rotation"
)

// consentTimeout bounds the whole consent run, including the browser step.
const consentTimeout = 10 * time.Minute

// portUnset is --port's default, so an explicit --port 0 (any free port) can
// be told apart from no flag.
const portUnset = -1

// consentDeps are the consent subcommand's I/O edges, swapped in tests.
type consentDeps struct {
	listen   func(ctx context.Context, port int) (net.Listener, error)
	readFile func(string) ([]byte, error)
	// writeState replaces a state file atomically; rotation.WriteAtomic in production.
	writeState func(path string, data []byte) error
	run        func(context.Context, consent.Options, consent.Deps) (consent.Result, error)
	// allowInsecureLoopback is never set from a flag; only tests set it.
	allowInsecureLoopback bool
}

// defaultConsentDeps returns the production edges.
func defaultConsentDeps() consentDeps {
	return consentDeps{
		listen: func(ctx context.Context, port int) (net.Listener, error) {
			var lc net.ListenConfig
			return lc.Listen(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		},
		readFile:   os.ReadFile,
		writeState: rotation.WriteAtomic,
		run:        consent.Run,
	}
}

// authParams collects repeated --auth-param k=v flags.
type authParams []consent.Param

// String renders the collected keys (flag.Value).
func (a *authParams) String() string {
	keys := make([]string, len(*a))
	for i, p := range *a {
		keys[i] = p.Key
	}
	return strings.Join(keys, ",")
}

// Set parses and appends one k=v (flag.Value).
func (a *authParams) Set(s string) error {
	p, err := consent.ParseAuthParam(s)
	if err != nil {
		return err
	}
	*a = append(*a, p)
	return nil
}

// consentFlags are the parsed command-line flags.
type consentFlags struct {
	cfgPath, provider, authURL string
	params                     authParams
	register, force            bool
	port                       int
	recipients                 recipientFlags
}

// runConsent runs the consent subcommand and returns the exit code. By
// default the refresh token goes only into the provider's encrypted state
// file, sealed to the config's identity or, with --recipient, to a recipient
// given on the command line (so consent can run where the identity is not,
// and the ciphertext is copied to the proxy's state_dir); with --force the envelope (plus any client_secret) is printed to
// stdout instead and no state is written. Human text goes to stderr.
func runConsent(args []string, stdout, stderr io.Writer, d consentDeps) int {
	fs := flag.NewFlagSet("consent", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var f consentFlags
	fs.StringVar(&f.cfgPath, "config", "", "path to the YAML `config` (required)")
	fs.StringVar(&f.provider, "provider", "", "`name` of the oauth2_refresh provider to authorize (required)")
	fs.Var(&f.params, "auth-param", "extra authorization request parameter `k=v` (repeatable)")
	fs.BoolVar(&f.register, "register", false, "register a new native public client (RFC 7591) instead of the configured client_id")
	fs.StringVar(&f.authURL, "auth-url", "", "authorization endpoint `URL` (overrides discovery)")
	fs.IntVar(&f.port, "port", portUnset, "loopback callback `port`; 0 picks a free one (default: credential.callback_port, or a free port with --register)")
	fs.BoolVar(&f.force, "force", false, "print the plaintext envelope to stdout instead of writing the encrypted state file")
	f.recipients.register(fs)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	fail := func(code int, err error) int {
		// Errors from package consent already start with "consent: ".
		msg := err.Error()
		if !strings.HasPrefix(msg, "consent: ") {
			msg = "consent: " + msg
		}
		_, _ = fmt.Fprintf(stderr, "mcp-auth-proxy %s\n", msg)
		return code
	}
	switch {
	case fs.NArg() > 0:
		return fail(exitUsage, fmt.Errorf("unexpected argument %q", consent.Sanitize(fs.Arg(0))))
	case f.cfgPath == "":
		return fail(exitUsage, errors.New("--config is required"))
	case f.provider == "":
		return fail(exitUsage, errors.New("--provider is required"))
	case f.port < portUnset || f.port > 65535:
		return fail(exitUsage, errors.New("--port must be between 0 and 65535"))
	case f.force && f.recipients.explicit():
		return fail(exitUsage, errors.New("--force prints plaintext and seals nothing, so it can't be combined with --recipient or --recipient-file"))
	}
	if err := f.recipients.validate(); err != nil {
		return fail(exitUsage, err)
	}

	data, err := d.readFile(f.cfgPath)
	if err != nil {
		return fail(exitError, fmt.Errorf("reading config: %w", err))
	}
	cfg, err := config.Parse(data)
	if err != nil {
		return fail(exitError, err)
	}
	p, ok := cfg.Provider(f.provider)
	if !ok {
		return fail(exitUsage, fmt.Errorf("--provider %q is not in the config", consent.Sanitize(f.provider)))
	}
	if p.Credential.Type != config.CredentialOAuth2Refresh {
		return fail(exitUsage, fmt.Errorf("provider %s uses a %s credential; consent applies only to oauth2_refresh", p.Name, p.Credential.Type))
	}
	o, err := providerOptions(p, f)
	if err != nil {
		return fail(exitUsage, err)
	}
	port, err := callbackPort(f.port, f.register, p.Credential.OAuth2.CallbackPort)
	if err != nil {
		return fail(exitUsage, err)
	}
	if !f.register && p.Credential.OAuth2.ClientSecretFile != "" {
		if o.ClientSecret, err = config.LoadSecretFile(d.readFile, "credential.client_secret_file", p.Credential.OAuth2.ClientSecretFile); err != nil {
			return fail(exitError, err)
		}
	}
	if err := o.Validate(); err != nil {
		return fail(exitUsage, err)
	}
	// Resolve the recipients (the identity's, or --recipient's) before the
	// browser step, so a bad one fails first.
	var recipients []age.Recipient
	if !f.force {
		if recipients, err = f.recipients.resolve(cfg, d.readFile); err != nil {
			return fail(exitError, err)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, consentTimeout)
	defer cancel()

	ln, err := d.listen(ctx, port)
	if err != nil {
		return fail(exitError, fmt.Errorf("opening the loopback callback listener: %w", err))
	}
	if addr, ok := ln.Addr().(*net.TCPAddr); ok {
		port = addr.Port
	}
	res, err := d.run(ctx, o, consent.Deps{Listener: ln, Stderr: stderr, AllowInsecureLoopback: d.allowInsecureLoopback})
	if err != nil {
		return fail(exitError, err)
	}
	if f.register {
		_, _ = fmt.Fprintf(stderr, "Registered client %s for callback port %d. Set credential.client_id: %q and credential.callback_port: %d for provider %s.\n",
			consent.Sanitize(res.Envelope.ClientID), port, consent.Sanitize(res.Envelope.ClientID), port, p.Name)
	}

	if f.force {
		out, err := consent.Output(res.Envelope, res.ClientSecret)
		if err != nil {
			return fail(exitError, err)
		}
		if _, err := stdout.Write(append(out, '\n')); err != nil {
			return fail(exitError, errors.New("writing to stdout failed"))
		}
		return exitOK
	}
	if f.register && res.ClientSecret != "" {
		// The state file holds no client secret, and printing it would defeat
		// the point of keeping secrets off stdout.
		return fail(exitError, errors.New("the authorization server issued a client secret, which the state file cannot hold; rerun with --force to print it, then store it in credential.client_secret_file"))
	}
	// Refuse before writing: an unbindable state would replace a working one
	// with a file serve rejects at its next start.
	if err := checkGrantBinding(res.Envelope, p, f.register); err != nil {
		return fail(exitError, fmt.Errorf("the grant does not match provider %s's config, so serve would refuse it; no state was written (%w)", p.Name, err))
	}
	path := cfg.StatePath(p.Name)
	if err := writeState(recipients, res.Envelope, path, d.writeState); err != nil {
		return fail(exitError, err)
	}
	_, _ = fmt.Fprintf(stderr, "Wrote the encrypted state for provider %s to %s.\n", p.Name, path)
	return exitOK
}

// checkGrantBinding reports whether e binds to provider p. With register,
// the newly issued client_id is expected to differ from the config (the
// operator records it afterwards), so only that field is exempt.
func checkGrantBinding(e envelope.Envelope, p config.Provider, register bool) error {
	if register && p.Credential.OAuth2 != nil {
		o2 := *p.Credential.OAuth2
		o2.ClientID = e.ClientID
		p.Credential.OAuth2 = &o2
	}
	return envelope.CheckBinding(e, p)
}

// providerOptions returns the consent options for provider p: the instance
// is the provider name, and the resource, scopes, token endpoint and (unless
// --register) client id come from its credential. The client secret is filled in by the caller.
func providerOptions(p config.Provider, f consentFlags) (consent.Options, error) {
	o2 := p.Credential.OAuth2
	o := consent.Options{
		Instance:   p.Name,
		Resource:   o2.Resource,
		Scopes:     o2.Scopes,
		AuthParams: f.params,
		Register:   f.register,
		AuthURL:    f.authURL,
		TokenURL:   o2.TokenURL,
	}
	if !f.register {
		if o2.ClientID == "" {
			return consent.Options{}, fmt.Errorf("provider %s has no credential.client_id; pass --register to register a client", p.Name)
		}
		o.ClientID = o2.ClientID
	}
	return o, nil
}

// callbackPort picks the loopback callback port. An explicit --port wins.
// A new registration otherwise takes any free port (it is recorded with the
// client). An existing client otherwise reuses its configured callback_port,
// because providers such as Readwise bind the client to the redirect URI it
// registered; without either, the caller must choose.
func callbackPort(flagPort int, register bool, configured int) (int, error) {
	switch {
	case flagPort != portUnset:
		return flagPort, nil
	case register:
		return 0, nil
	case configured != 0:
		return configured, nil
	}
	return 0, errors.New("--port is required: the client's redirect URI is bound to the port it was registered with; set credential.callback_port, or pass --port 0 for a client that accepts any loopback port (such as a Google desktop client)")
}

// writeState seals e (seq 0, no rotated_at: a fresh grant) to recipients
// and writes it to path with write (atomic in production).
func writeState(recipients []age.Recipient, e envelope.Envelope, path string, write func(string, []byte) error) error {
	e.Seq, e.RotatedAt = 0, time.Time{}
	data, err := rotation.Seal(recipients, e)
	if err != nil {
		return fmt.Errorf("sealing the state: %w", err)
	}
	if err := write(path, data); err != nil {
		return fmt.Errorf("writing the state file: %w", err)
	}
	return nil
}
