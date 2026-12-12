// ABOUTME: CLI entry point for mcp-auth-proxy: subcommand dispatch and usage.
// ABOUTME: Each subcommand is wired in its own file (serve, consent, setkey, recipient).

// Command mcp-auth-proxy is a credential-injecting, allowlisting reverse proxy
// for remote MCP servers. main only wires; dispatch lives in run.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
)

// version is set at build time with -ldflags "-X main.version=<v>".
var version = "dev"

const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2
)

// main wires process args and streams into run and exits with its code.
func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run dispatches a subcommand and returns the process exit code.
// stdout is reserved for machine-readable output (consent's JSON, recipient's key);
// all human-facing text goes to stderr.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return exitUsage
	}
	switch args[0] {
	case "consent":
		return runConsent(args[1:], stdout, stderr, defaultConsentDeps())
	case "set-key":
		return runSetKey(args[1:], stderr, defaultSetKeyDeps())
	case "recipient":
		return runRecipient(args[1:], stdout, stderr, os.ReadFile)
	case "serve":
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
		defer stop()
		// Restore default signal handling once shutdown starts, so a second
		// signal kills a shutdown that hangs.
		context.AfterFunc(ctx, stop)
		return runServe(ctx, args[1:], stdout, stderr, defaultServeDeps())
	case "-h", "-help", "--help", "help":
		usage(stderr)
		return exitOK
	default:
		_, _ = fmt.Fprintf(stderr, "mcp-auth-proxy: unknown subcommand %q\n", args[0])
		usage(stderr)
		return exitUsage
	}
}

// usage writes the version banner and subcommand list to w.
func usage(w io.Writer) {
	_, _ = fmt.Fprintf(w, `mcp-auth-proxy %s

Usage:
  mcp-auth-proxy <subcommand> [flags]

Subcommands:
  serve      run the proxy
  consent    authorize an oauth2_refresh provider and write its encrypted state
  set-key    read a static provider's API key from stdin and write its encrypted state
  recipient  print the age recipient that consent and set-key --recipient seal to
`, version)
}
