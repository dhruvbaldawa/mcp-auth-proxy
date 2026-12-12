// ABOUTME: The recipient subcommand (prints the proxy's age recipient) and the
// ABOUTME: --recipient/--recipient-file flags consent and set-key use to seal off-host.

package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"filippo.io/age"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
)

// recipientFlags selects whom state is sealed to: the recipient derived from
// the config's age identity by default, or explicit post-quantum recipients,
// which need no identity, so state can be sealed on a machine that lacks it.
type recipientFlags struct {
	recipient, recipientFile string
}

// register adds --recipient and --recipient-file to fs.
func (r *recipientFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&r.recipient, "recipient", "", "seal to this post-quantum age `recipient` (age1pq1…, from mcp-auth-proxy recipient) instead of the config's identity, which is then not read")
	fs.StringVar(&r.recipientFile, "recipient-file", "", "seal to the post-quantum age recipients in this `file` instead of the config's identity")
}

// explicit reports whether either flag is set.
func (r recipientFlags) explicit() bool { return r.recipient != "" || r.recipientFile != "" }

// validate rejects setting both flags.
func (r recipientFlags) validate() error {
	if r.recipient != "" && r.recipientFile != "" {
		return errors.New("--recipient and --recipient-file are mutually exclusive")
	}
	return nil
}

// resolve returns the recipients to seal to: the explicit ones when a flag is
// set, otherwise the one derived from cfg's age identity (read with readFile).
// Only post-quantum recipients are accepted. age's parse errors quote only
// public recipients, never an identity pasted by mistake.
func (r recipientFlags) resolve(cfg config.Config, readFile func(string) ([]byte, error)) ([]age.Recipient, error) {
	switch {
	case r.recipient != "":
		if strings.ContainsAny(r.recipient, "\r\n") {
			return nil, errors.New("--recipient must be a single recipient")
		}
		recs, err := age.ParsePostQuantumRecipients(strings.NewReader(r.recipient))
		if err != nil {
			return nil, fmt.Errorf("--recipient: %w", err)
		}
		return recs, nil
	case r.recipientFile != "":
		b, err := readFile(r.recipientFile)
		if err != nil {
			return nil, fmt.Errorf("--recipient-file: %w", err)
		}
		recs, err := age.ParsePostQuantumRecipients(bytes.NewReader(b))
		if err != nil {
			return nil, fmt.Errorf("--recipient-file %s: %w", r.recipientFile, err)
		}
		return recs, nil
	}
	id, err := config.LoadIdentity(cfg.AgeIdentityFile, readFile)
	if err != nil {
		return nil, err
	}
	return []age.Recipient{id.Recipient()}, nil
}

// runRecipient runs the recipient subcommand: it prints the public age
// recipient derived from the config's identity, one line on stdout, for
// sealing state off-host with --recipient. Errors go to stderr.
func runRecipient(args []string, stdout, stderr io.Writer, readFile func(string) ([]byte, error)) int {
	fs := flag.NewFlagSet("recipient", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "path to the YAML `config` (required)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	fail := func(code int, msg string) int {
		_, _ = fmt.Fprintf(stderr, "mcp-auth-proxy recipient: %s\n", msg)
		return code
	}
	switch {
	case fs.NArg() > 0:
		return fail(exitUsage, "unexpected arguments; usage: mcp-auth-proxy recipient --config <file>")
	case *cfgPath == "":
		return fail(exitUsage, "--config is required")
	}
	data, err := readFile(*cfgPath)
	if err != nil {
		return fail(exitError, "reading config: "+err.Error())
	}
	cfg, err := config.Parse(data)
	if err != nil {
		return fail(exitError, err.Error())
	}
	if cfg.AgeIdentityFile == "" {
		return fail(exitError, "the config has no age_identity_file")
	}
	id, err := config.LoadIdentity(cfg.AgeIdentityFile, readFile)
	if err != nil {
		return fail(exitError, err.Error())
	}
	if _, err := fmt.Fprintln(stdout, id.Recipient().String()); err != nil {
		return fail(exitError, "writing to stdout failed")
	}
	return exitOK
}
