package mw

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/oekit/logx"
)

// TimeoutConfig configures cooperative request timeout handling.
type TimeoutConfig struct {
	// Timeout is the per-request deadline budget.
	Timeout time.Duration
	// SkipPaths bypasses timeout handling (for SSE or long-lived streams).
	SkipPaths []string
	// TimeoutMessage is the message used for the 504 response.
	TimeoutMessage string
	// OnTimeout is called after a request exceeds its deadline.
	OnTimeout func(path string, duration time.Duration)
}

// DefaultTimeoutConfig returns generic defaults; callers may add SkipPaths.
func DefaultTimeoutConfig() TimeoutConfig {
	return TimeoutConfig{Timeout: 30 * time.Second, TimeoutMessage: "request timeout"}
}

// RequestTimeoutMiddleware enforces a cooperative deadline on the request
// context. It never abandons the Hertz handler chain in a goroutine: the
// RequestContext belongs to the server. If a handler ignores ctx and returns
// after the deadline, this layer rewrites an untouched 200 response to 504.
func RequestTimeoutMiddleware(cfg TimeoutConfig) app.HandlerFunc {
	if cfg.Timeout <= 0 {
		panic("middleware: RequestTimeoutMiddleware requires a positive Timeout")
	}
	if cfg.TimeoutMessage == "" {
		cfg.TimeoutMessage = "request timeout"
	}
	skipPaths := make(map[string]bool, len(cfg.SkipPaths))
	for _, p := range cfg.SkipPaths {
		skipPaths[p] = true
	}
	return func(ctx context.Context, c *app.RequestContext) {
		path := string(c.Path())
		if skipPaths[path] {
			c.Next(ctx)
			return
		}
		timeoutCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
		defer cancel()
		start := time.Now()
		c.Next(timeoutCtx)
		if errors.Is(timeoutCtx.Err(), context.DeadlineExceeded) {
			elapsed := time.Since(start)
			if cfg.OnTimeout != nil {
				cfg.OnTimeout(path, elapsed)
			}
			logx.Warnf("[timeout] request deadline exceeded: path=%s budget=%v elapsed=%v", path, cfg.Timeout, elapsed)
			writeTimeoutResponse(c, cfg.TimeoutMessage)
		}
	}
}

func writeTimeoutResponse(c *app.RequestContext, message string) {
	if c.IsAborted() || c.Response.StatusCode() != http.StatusOK {
		return
	}
	ErrorResp(c, http.StatusGatewayTimeout, message)
}

// EndpointTimeout applies a cooperative timeout to a single endpoint.
func EndpointTimeout(timeout time.Duration) app.HandlerFunc {
	if timeout <= 0 {
		panic("middleware: EndpointTimeout requires a positive timeout")
	}
	return func(ctx context.Context, c *app.RequestContext) {
		timeoutCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		c.Next(timeoutCtx)
		if errors.Is(timeoutCtx.Err(), context.DeadlineExceeded) {
			writeTimeoutResponse(c, "request timeout")
		}
	}
}
