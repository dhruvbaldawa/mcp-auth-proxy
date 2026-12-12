// ABOUTME: The set-key subcommand: reads a static provider's API key from stdin (or a
// ABOUTME: no-echo TTY prompt) and writes it sealed to the provider's encrypted state file.

package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/term"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/consent"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/envelope"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/rotation"
)

// maxKeyInput bounds what set-key reads from stdin; API keys are far smaller.
const maxKeyInput = 8 << 10

// setKeyDeps are the set-key subcommand's I/O edges, swapped in tests.
type setKeyDeps struct {
	stdin io.Reader
	// isTerminal reports whether stdin is a terminal; readPassword then reads
	// one line from it without echo.
	isTerminal   func() bool
	readPassword func() ([]byte, error)
	readFile     func(string) ([]byte, error)
	// writeState replaces a state file atomically; rotation.WriteAtomic in production.
	writeState func(path string, data []byte) error
	now        func() time.Time
}

// defaultSetKeyDeps returns the production edges.
func defaultSetKeyDeps() setKeyDeps {
	fd := int(os.Stdin.Fd()) //nolint:gosec // G115: a file descriptor fits in an int.
	return setKeyDeps{
		stdin:        os.Stdin,
		isTerminal:   func() bool { return term.IsTerminal(fd) },
		readPassword: func() ([]byte, error) { return term.ReadPassword(fd) },
		readFile:     os.ReadFile,
		writeState:   rotation.WriteAtomic,
		now:          time.Now,
	}
}

// runSetKey runs the set-key subcommand and returns the exit code. The key
// is read from stdin (a no-echo prompt on a terminal), never from argv or
// the environment, wrapped in a static-key envelope, sealed to the config's
// identity (or --recipient) and written atomically to the provider's state
// file. Nothing goes to stdout; messages go to stderr and never carry the key.
func runSetKey(args []string, stderr io.Writer, d setKeyDeps) int {
	fs := flag.NewFlagSet("set-key", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "path to the YAML `config` (required)")
	provider := fs.String("provider", "", "`name` of the static provider whose key to set (required)")
	var rf recipientFlags
	rf.register(fs)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	fail := func(code int, err error) int {
		_, _ = fmt.Fprintf(stderr, "mcp-auth-proxy set-key: %v\n", err)
		return code
	}
	switch {
	case fs.NArg() > 0:
		return fail(exitUsage, errors.New("unexpected arguments; the key is read from stdin, never from the command line"))
	case *cfgPath == "":
		return fail(exitUsage, errors.New("--config is required"))
	case *provider == "":
		return fail(exitUsage, errors.New("--provider is required"))
	}
	if err := rf.validate(); err != nil {
		return fail(exitUsage, err)
	}
	data, err := d.readFile(*cfgPath)
	if err != nil {
		return fail(exitError, fmt.Errorf("reading config: %w", err))
	}
	cfg, err := config.Parse(data)
	if err != nil {
		return fail(exitError, err)
	}
	p, ok := cfg.Provider(*provider)
	if !ok {
		return fail(exitUsage, fmt.Errorf("--provider %q is not in the config", consent.Sanitize(*provider)))
	}
	if p.Credential.Type != config.CredentialStatic {
		return fail(exitUsage, fmt.Errorf("provider %s uses a %s credential; set-key applies only to static", p.Name, p.Credential.Type))
	}
	// Resolve the recipients before reading the key, so a bad identity or
	// recipient fails before the operator types anything.
	recipients, err := rf.resolve(cfg, d.readFile)
	if err != nil {
		return fail(exitError, err)
	}

	key, err := readKey(d, stderr, p.Name)
	if err != nil {
		return fail(exitError, err)
	}
	sealed, err := rotation.SealStaticKey(recipients, envelope.StaticKey{Instance: p.Name, Key: key, SetAt: d.now().UTC()})
	if err != nil {
		return fail(exitError, fmt.Errorf("sealing the key: %w", err))
	}
	path := cfg.StatePath(p.Name)
	if err := d.writeState(path, sealed); err != nil {
		return fail(exitError, fmt.Errorf("writing the state file: %w", err))
	}
	_, _ = fmt.Fprintf(stderr, "Wrote the encrypted key for provider %s to %s. Restart the proxy to use it.\n", p.Name, path)
	return exitOK
}

// readKey reads the key: with a no-echo prompt on a terminal, otherwise all
// of stdin (bounded). Either way the input goes through parseKeyInput.
func readKey(d setKeyDeps, stderr io.Writer, provider string) (string, error) {
	var in []byte
	if d.isTerminal() {
		_, _ = fmt.Fprintf(stderr, "API key for provider %s (input hidden): ", provider)
		b, err := d.readPassword()
		_, _ = fmt.Fprintln(stderr)
		if err != nil {
			return "", errors.New("reading the key from the terminal failed")
		}
		in = b
	} else {
		b, err := io.ReadAll(io.LimitReader(d.stdin, maxKeyInput+1))
		if err != nil {
			return "", errors.New("reading the key from stdin failed")
		}
		if len(b) > maxKeyInput {
			return "", fmt.Errorf("the key on stdin is longer than %d bytes", maxKeyInput)
		}
		in = b
	}
	return parseKeyInput(in)
}

// parseKeyInput returns the key in input: at most one trailing newline (LF
// or CRLF) is removed, and what remains must be a valid static key
// (envelope.ValidStaticKey). Empty input, a second line, or surrounding
// whitespace is refused. Errors never quote the input.
func parseKeyInput(input []byte) (string, error) {
	if b, ok := bytes.CutSuffix(input, []byte("\n")); ok {
		input, _ = bytes.CutSuffix(b, []byte("\r"))
	}
	switch {
	case len(input) == 0:
		return "", errors.New("no key given: pipe it on stdin, or run set-key on a terminal to be prompted")
	case !envelope.ValidStaticKey(string(input)):
		return "", errors.New("the key must be one line of valid UTF-8 with no control characters, no surrounding whitespace, and at most one trailing newline")
	}
	return string(input), nil
}
