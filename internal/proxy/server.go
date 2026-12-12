// ABOUTME: The inbound http.Server with the S7 limits: header read timeout,
// ABOUTME: idle timeout, 64 KiB header cap, and its error log routed to slog.

package proxy

import (
	"log/slog"
	"net/http"
	"time"
)

// Server limits (S7).
const (
	ReadHeaderTimeout = 10 * time.Second
	IdleTimeout       = 120 * time.Second
	MaxHeaderBytes    = 64 << 10
)

// NewServer returns the server for h on addr. There is no ReadTimeout or
// WriteTimeout: either would cut long-lived SSE streams; bodies are bounded by
// MaxBody and headers by ReadHeaderTimeout.
func NewServer(addr string, h http.Handler, log *slog.Logger) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: ReadHeaderTimeout,
		IdleTimeout:       IdleTimeout,
		MaxHeaderBytes:    MaxHeaderBytes,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelError),
	}
}
