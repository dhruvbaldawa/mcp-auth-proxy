// ABOUTME: Wiring for the serve subcommand: config, secrets, telemetry, one credential
// ABOUTME: with encrypted state per provider, the proxy handler and server, graceful shutdown.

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
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/obs"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/proxy"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/rotation"
	"github.com/dhruvbaldawa/mcp-auth-proxy/internal/telemetry"
)

// shutdownTimeout bounds the graceful drain after SIGTERM, and
// telemetryFlushTimeout the telemetry flush after it. Together they stay under
// Docker's default 10s stop grace, so open streams are closed by us, not by SIGKILL.
const (
	shutdownTimeout       = 8 * time.Second
	telemetryFlushTimeout = 1500 * time.Millisecond
)

// serveDeps are the serve subcommand's I/O edges, swapped in tests.
type serveDeps struct {
	readFile func(string) ([]byte, error)
	listen   func(ctx context.Context, addr string) (net.Listener, error)
	environ  func() []string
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
		environ: os.Environ,
	}
}

// server is what buildServer wires: the server and its listener, the logger
// (stdout JSON, fanned out to OTel logs when telemetry is on) and the
// telemetry flush (a no-op when telemetry is off).
type server struct {
	srv            *http.Server
	ln             net.Listener
	log            *slog.Logger
	flushTelemetry func(context.Context) error
}

// runServe parses flags, builds the proxy from --config and serves until ctx
// is cancelled (SIGTERM or SIGINT), then drains gracefully and returns 0.
// Human-facing startup errors go to stderr; request logs are JSON on stdout.
func runServe(ctx context.Context, args []string, stdout, stderr io.Writer, d serveDeps) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "path to the YAML config (required)")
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
	}

	stdoutLog := slog.NewJSONHandler(stdout, nil)
	s, err := buildServer(ctx, *cfgPath, stdoutLog, d)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "mcp-auth-proxy serve: %v\n", err)
		return exitError
	}
	s.log.Info("serving", "listen", s.ln.Addr().String())
	code := serveUntilDone(ctx, s.srv, s.ln, s.log)
	fctx, cancel := context.WithTimeout(context.Background(), telemetryFlushTimeout)
	defer cancel()
	if err := s.flushTelemetry(fctx); err != nil {
		// Only stdout: the OTel log exporter is what just failed.
		slog.New(stdoutLog).Warn("telemetry flush failed; some data was not exported", "error", err.Error())
	}
	return code
}

// serveUsageError prints a usage error and returns exitUsage.
func serveUsageError(stderr io.Writer, msg string) int {
	_, _ = fmt.Fprintf(stderr, "mcp-auth-proxy serve: %s\nUsage: mcp-auth-proxy serve --config <file>\n", msg)
	return exitUsage
}

// buildServer refuses OTLP header variables in the environment, loads config
// and secrets, starts telemetry when the config has a telemetry block, builds
// each provider's credential (attempting a startup mint, which may fail
// without stopping startup: /readyz reports it), the proxy handler and the
// server, and opens the listener. Logs go to stdoutLog, and also to OTel
// when telemetry is on.
func buildServer(ctx context.Context, cfgPath string, stdoutLog slog.Handler, d serveDeps) (s server, err error) {
	if d.environ != nil {
		if err := telemetry.CheckEnv(d.environ()); err != nil {
			return server{}, err
		}
	}
	data, err := d.readFile(cfgPath)
	if err != nil {
		return server{}, fmt.Errorf("reading config: %w", err)
	}
	cfg, err := config.Parse(data)
	if err != nil {
		return server{}, err
	}
	sec, err := config.LoadSecrets(cfg, d.readFile)
	if err != nil {
		return server{}, err
	}

	s = server{log: slog.New(stdoutLog), flushTelemetry: func(context.Context) error { return nil }}
	observer := func(string) obs.Observer { return obs.Nop{} }
	observeReady := func(string, func() bool) {}
	if cfg.Telemetry != nil {
		tel, terr := telemetry.New(ctx, *cfg.Telemetry, sec.TelemetryHeaders, version)
		if terr != nil {
			return server{}, terr
		}
		// A later startup failure stops the exporters it started.
		defer func() {
			if err != nil {
				_ = tel.Shutdown(context.Background())
			}
		}()
		s.log = slog.New(slog.NewMultiHandler(stdoutLog, tel.LogHandler()))
		s.flushTelemetry = tel.Shutdown
		observer = tel.Observer
		observeReady = tel.ObserveReady
	}

	providers := make([]proxy.Provider, 0, len(cfg.Providers))
	for _, p := range cfg.Providers {
		plog := s.log.With("provider", p.Name)
		pp, err := buildProvider(cfg, p, sec, plog, observer(p.Name), d)
		if err != nil {
			return server{}, err
		}
		if err := pp.Credential.Mint(ctx); err != nil {
			// Refresh errors carry only their class.
			plog.Warn("startup mint failed; /readyz reports not ready", "error", err.Error())
		}
		observeReady(p.Name, pp.Credential.Ready)
		providers = append(providers, pp)
	}
	h, err := proxy.New(providers, proxy.Deps{Transport: d.transport, Logger: s.log, UserAgent: "mcp-auth-proxy/" + version})
	if err != nil {
		return server{}, err
	}
	if cfg.Telemetry != nil {
		h = telemetry.ExtractTraceContext(h)
	}
	if s.ln, err = d.listen(ctx, cfg.Listen); err != nil {
		return server{}, err
	}
	s.srv = proxy.NewServer(cfg.Listen, h, s.log)
	return s, nil
}

// buildProvider returns provider p's credential source, inbound token,
// rotation state and observer (o, which also receives the credential's
// refresh, rotation and readiness events). A static provider starts from the
// key in its decrypted state file, else its optional value_file seed, else no
// key (not ready). An oauth2 provider starts from its decrypted state file,
// or the optional seed when there is none (rotation.Load), and its rotation
// handler seals to the identity's recipient starting from that envelope's
// seq, so seq keeps increasing across restarts.
func buildProvider(cfg config.Config, p config.Provider, sec config.Secrets, log *slog.Logger, o obs.Observer, d serveDeps) (proxy.Provider, error) {
	ps := sec.Providers[p.Name]
	pp := proxy.Provider{Config: p, InboundToken: ps.InboundToken, Observer: o}
	if p.Credential.Type != config.CredentialOAuth2Refresh {
		key, err := rotation.LoadStatic(p, sec.Identity, cfg.StatePath(p.Name), d.readFile)
		if err != nil {
			return proxy.Provider{}, err
		}
		if key == "" {
			log.Warn("static provider has no key; /readyz reports not ready until set-key writes one and the proxy restarts")
		}
		src, err := credential.New(p.Credential, ps, key, credential.Deps{Logger: log})
		pp.Credential = src
		return pp, err
	}
	switch {
	case p.Credential.OAuth2.ClientID == "":
		return proxy.Provider{}, fmt.Errorf("provider %s: credential.client_id is empty; run consent --register and set it", p.Name)
	case sec.Identity == nil:
		return proxy.Provider{}, fmt.Errorf("provider %s: no age identity loaded", p.Name)
	}
	stateFile := cfg.StatePath(p.Name)
	rt, err := rotation.Load(p, sec.Identity, stateFile, d.readFile)
	if err != nil {
		return proxy.Provider{}, err
	}
	var seq uint64
	if rt.Envelope != nil {
		seq = rt.Envelope.Seq
	}
	rot := rotation.New(p, sec.Identity.Recipient(), stateFile, rotation.Deps{Logger: log, Seq: seq})
	src, err := credential.New(p.Credential, ps, rt.Token, credential.Deps{
		Client:   d.tokenClient,
		OnRotate: rot.OnRotate,
		Observer: o,
		Logger:   log,
	})
	if err != nil {
		return proxy.Provider{}, err
	}
	pp.Credential = src
	pp.Rotation = func() (bool, bool) {
		s := rot.State()
		return s.Rotated, s.Persisted
	}
	return pp, nil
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
