// ABOUTME: Wiring for the consent subcommand: flags, the stdout TTY refusal,
// ABOUTME: the loopback listener and secret file, then consent.Run's JSON to stdout.

package main

import (
	"bytes"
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

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/consent"
)

// consentTimeout bounds the whole consent run, including the browser step.
const consentTimeout = 10 * time.Minute

// consentDeps are the consent subcommand's I/O edges, swapped in tests.
type consentDeps struct {
	isTTY    func(io.Writer) bool
	listen   func(ctx context.Context, port int) (net.Listener, error)
	readFile func(string) ([]byte, error)
	run      func(context.Context, consent.Options, consent.Deps) ([]byte, error)
	// allowInsecureLoopback is never set from a flag; only tests set it.
	allowInsecureLoopback bool
}

// defaultConsentDeps returns the production edges.
func defaultConsentDeps() consentDeps {
	return consentDeps{
		isTTY: isTerminal,
		listen: func(ctx context.Context, port int) (net.Listener, error) {
			var lc net.ListenConfig
			return lc.Listen(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		},
		readFile: os.ReadFile,
		run:      consent.Run,
	}
}

// isTerminal reports whether w is a character device such as a terminal.
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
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

// runConsent runs the consent subcommand and returns the exit code. Only the
// final JSON object goes to stdout; everything else goes to stderr.
func runConsent(args []string, stdout, stderr io.Writer, d consentDeps) int {
	fs := flag.NewFlagSet("consent", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		o          consent.Options
		params     authParams
		scopes     string
		secretFile string
		port       int
		force      bool
	)
	fs.StringVar(&o.Instance, "instance", "", "instance `name` the envelope binds to (the config's name)")
	fs.StringVar(&o.Resource, "resource", "", "MCP server `URL` (the protected resource)")
	fs.StringVar(&o.ClientID, "client-id", "", "OAuth client `id` (omit with --register)")
	fs.StringVar(&secretFile, "client-secret-file", "", "`file` holding the client secret (requires --token-url)")
	fs.StringVar(&scopes, "scopes", "", "`scopes` to request, comma- or space-separated")
	fs.Var(&params, "auth-param", "extra authorization request parameter `k=v` (repeatable)")
	fs.BoolVar(&o.Register, "register", false, "register a native public client (RFC 7591)")
	fs.StringVar(&o.AuthURL, "auth-url", "", "authorization endpoint `URL` (overrides discovery)")
	fs.StringVar(&o.TokenURL, "token-url", "", "token endpoint `URL` (overrides discovery)")
	fs.IntVar(&port, "port", 0, "loopback callback `port` (0 picks a free one)")
	fs.BoolVar(&force, "force", false, "write the refresh token to stdout even when it is a terminal")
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
	if fs.NArg() > 0 {
		return fail(exitUsage, fmt.Errorf("unexpected argument %q", consent.Sanitize(fs.Arg(0))))
	}
	if port < 0 || port > 65535 {
		return fail(exitUsage, errors.New("--port must be between 0 and 65535"))
	}
	o.Scopes = consent.ParseScopes(scopes)
	o.AuthParams = params
	if secretFile != "" {
		b, err := d.readFile(secretFile)
		if err != nil {
			return fail(exitError, fmt.Errorf("--client-secret-file: %w", err))
		}
		o.ClientSecret = string(bytes.TrimSpace(b))
		if o.ClientSecret == "" {
			return fail(exitError, errors.New("--client-secret-file: file is empty"))
		}
	}
	if err := o.Validate(); err != nil {
		return fail(exitUsage, err)
	}
	if d.isTTY(stdout) && !force {
		return fail(exitUsage, errors.New("stdout is a terminal; pipe it (for example into sops) or pass --force"))
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, consentTimeout)
	defer cancel()

	ln, err := d.listen(ctx, port)
	if err != nil {
		return fail(exitError, fmt.Errorf("opening the loopback callback listener: %w", err))
	}
	out, err := d.run(ctx, o, consent.Deps{Listener: ln, Stderr: stderr, AllowInsecureLoopback: d.allowInsecureLoopback})
	if err != nil {
		return fail(exitError, err)
	}
	if _, err := stdout.Write(append(out, '\n')); err != nil {
		return fail(exitError, errors.New("writing to stdout failed"))
	}
	return exitOK
}
