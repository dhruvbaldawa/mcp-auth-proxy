// ABOUTME: Wiring for the serve subcommand: config, secrets, credential with
// ABOUTME: rotation, the proxy handler and server, and graceful shutdown.

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/config"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/credential"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/proxy"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/rotation"
)

// shutdownTimeout bounds the graceful drain after SIGTERM. It is under
// Docker's default 10s stop grace, so open streams are closed by us, not by SIGKILL.
const shutdownTimeout = 8 * time.Second

// noPolicyRefusal is printed when --skeleton-no-policy is missing.
const noPolicyRefusal = `mcp-auth-proxy serve: refusing to start: this build has no JSON-RPC method or tool policy yet.
Every method and tool would be forwarded. Pass --skeleton-no-policy to run it anyway (live checks only).
`

// serveDeps are the serve subcommand's I/O edges, swapped in tests.
type serveDeps struct {
	readFile func(string) ([]byte, error)
	listen   func(ctx context.Context, addr string) (net.Listener, error)
	// tokenClient and transport are nil in production (package defaults).
	tokenClient *http.Client
	transport   http.RoundTripper
}

// defaultServeDeps returns the production edges.
func defaultServeDeps() serveDeps {
	return serveDeps{
		readFile: os.ReadFile,
		listen: func(ctx context.Context, addr string) (net.Listener, error) {
			var lc net.ListenConfig
			return lc.Listen(ctx, "tcp", addr)
		},
	}
}

// runServe parses flags, builds the proxy from --config and serves until ctx
// is cancelled (SIGTERM or SIGINT), then drains gracefully and returns 0.
// Human-facing startup errors go to stderr; request logs are JSON on stdout.
func runServe(ctx context.Context, args []string, stdout, stderr io.Writer, d serveDeps) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "path to the YAML config (required)")
	noPolicy := fs.Bool("skeleton-no-policy", false, "run without JSON-RPC policy (live checks only)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	switch {
	case fs.NArg() > 0:
		return serveUsageError(stderr, fmt.Sprintf("unexpected argument %q", fs.Arg(0)))
	case *cfgPath == "":
		return serveUsageError(stderr, "--config is required")
	case !*noPolicy:
		_, _ = io.WriteString(stderr, noPolicyRefusal)
		return exitUsage
	}

	log := slog.New(slog.NewJSONHandler(stdout, nil))
	srv, ln, err := buildServer(ctx, *cfgPath, log, d)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "mcp-auth-proxy serve: %v\n", err)
		return exitError
	}
	log.Warn("serving without JSON-RPC policy (--skeleton-no-policy)", "listen", ln.Addr().String())
	return serveUntilDone(ctx, srv, ln, log)
}

// serveUsageError prints a usage error and returns exitUsage.
func serveUsageError(stderr io.Writer, msg string) int {
	_, _ = fmt.Fprintf(stderr, "mcp-auth-proxy serve: %s\nUsage: mcp-auth-proxy serve --config <file> --skeleton-no-policy\n", msg)
	return exitUsage
}

// buildServer loads config and secrets, builds the credential (attempting a
// startup mint, which may fail without stopping startup: /readyz reports it),
// the proxy handler and the server, and opens the listener.
func buildServer(ctx context.Context, cfgPath string, log *slog.Logger, d serveDeps) (*http.Server, net.Listener, error) {
	data, err := d.readFile(cfgPath)
	if err != nil {
		return nil, nil, fmt.Errorf("reading config: %w", err)
	}
	cfg, err := config.Parse(data)
	if err != nil {
		return nil, nil, err
	}
	sec, err := config.LoadSecrets(cfg, d.readFile)
	if err != nil {
		return nil, nil, err
	}
	cred, rot, err := buildCredential(cfg, sec, log, d.tokenClient)
	if err != nil {
		return nil, nil, err
	}
	if err := cred.Mint(ctx); err != nil {
		// Refresh errors carry only their class.
		log.Warn("startup mint failed; /readyz reports not ready", "error", err.Error())
	}
	h, err := proxy.New(cfg, sec.InboundToken, proxy.Deps{
		Credential: cred,
		Rotation:   rot,
		Transport:  d.transport,
		Logger:     log,
	})
	if err != nil {
		return nil, nil, err
	}
	ln, err := d.listen(ctx, cfg.Listen)
	if err != nil {
		return nil, nil, err
	}
	return proxy.NewServer(cfg.Listen, h, log), ln, nil
}

// buildCredential returns the credential source and its rotation state. For
// oauth2 the rotation handler starts from the startup envelope's seq, so seq
// keeps increasing across restarts that load the previous state file.
func buildCredential(cfg config.Config, sec config.Secrets, log *slog.Logger, client *http.Client) (credential.Source, proxy.RotationState, error) {
	if cfg.Credential.Type != config.CredentialOAuth2Refresh {
		src, err := credential.New(cfg, sec, credential.Deps{Logger: log})
		return src, nil, err
	}
	rt, err := credential.LoadRefreshToken(cfg, sec)
	if err != nil {
		return nil, nil, err
	}
	var seq uint64
	if rt.Envelope != nil {
		seq = rt.Envelope.Seq
	}
	rot := rotation.New(cfg, rotation.Deps{Logger: log, Seq: seq})
	src := credential.NewOAuth2(*cfg.Credential.OAuth2, sec.ClientSecret, rt.Token, credential.Deps{
		Client:   client,
		OnRotate: rot.OnRotate,
		Logger:   log,
	})
	state := func() (bool, bool) {
		s := rot.State()
		return s.Rotated, s.Persisted
	}
	return src, state, nil
}

// serveUntilDone serves on ln until ctx is cancelled or serving fails. On
// cancellation it stops accepting, waits up to shutdownTimeout for in-flight
// requests, then closes what is left, and returns exitOK.
func serveUntilDone(ctx context.Context, srv *http.Server, ln net.Listener, log *slog.Logger) int {
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		log.Error("server stopped", "error", err.Error())
		return exitError
	case <-ctx.Done():
	}
	log.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		log.Warn("drain timed out; closing open connections")
		_ = srv.Close()
	}
	if err := <-errc; !errors.Is(err, http.ErrServerClosed) {
		log.Error("server stopped", "error", err.Error())
	}
	log.Info("stopped")
	return exitOK
}
