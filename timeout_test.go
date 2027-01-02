package mw

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/app/server"
	"github.com/cloudwego/hertz/pkg/common/ut"
)

func TestRequestTimeoutMiddleware_CooperativeTimeoutWrites504(t *testing.T) {
	cfg := DefaultTimeoutConfig()
	cfg.Timeout = 30 * time.Millisecond
	var timedOut atomic.Bool
	cfg.OnTimeout = func(string, time.Duration) { timedOut.Store(true) }

	h := server.New(server.WithHostPorts("127.0.0.1:0"))
	h.Use(RequestTimeoutMiddleware(cfg))
	h.GET("/slow", func(ctx context.Context, c *app.RequestContext) { <-ctx.Done() })

	w := ut.PerformRequest(h.Engine, "GET", "/slow", nil)
	if w.Code != http.StatusGatewayTimeout {
		t.Fatalf("status = %d, want 504", w.Code)
	}
	if !timedOut.Load() {
		t.Error("OnTimeout must be called on deadline")
	}
}

func TestRequestTimeoutMiddleware_WaitsForHandler(t *testing.T) {
	cfg := DefaultTimeoutConfig()
	cfg.Timeout = 20 * time.Millisecond
	var finished atomic.Bool
	h := server.New(server.WithHostPorts("127.0.0.1:0"))
	h.Use(RequestTimeoutMiddleware(cfg))
	h.GET("/stubborn", func(ctx context.Context, c *app.RequestContext) {
		<-ctx.Done()
		c.String(http.StatusOK, "late")
		finished.Store(true)
	})

	w := ut.PerformRequest(h.Engine, "GET", "/stubborn", nil)
	if !finished.Load() {
		t.Fatal("middleware returned before handler finished")
	}
	if w.Code != http.StatusGatewayTimeout {
		t.Fatalf("status = %d, want 504", w.Code)
	}
}

func TestRequestTimeoutMiddleware_SkipPaths(t *testing.T) {
	cfg := DefaultTimeoutConfig()
	cfg.Timeout = 20 * time.Millisecond
	cfg.SkipPaths = []string{"/stream"}
	h := server.New(server.WithHostPorts("127.0.0.1:0"))
	h.Use(RequestTimeoutMiddleware(cfg))
	h.GET("/stream", func(ctx context.Context, c *app.RequestContext) { c.String(http.StatusOK, "ok") })

	w := ut.PerformRequest(h.Engine, "GET", "/stream", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
}
