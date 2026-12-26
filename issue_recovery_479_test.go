package mw

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/app/server"
	"github.com/cloudwego/hertz/pkg/common/ut"
)

type stackCaptureReporter struct {
	panicVal any
	stack    string
}

func (r *stackCaptureReporter) Report(_ context.Context, _ *app.RequestContext, panicVal any, stack string) {
	r.panicVal = panicVal
	r.stack = stack
}

// panicStackOriginHandler 是 panic 原发帧；测试断言 stack 含该函数名。
func panicStackOriginHandler(_ context.Context, _ *app.RequestContext) {
	panic("boom-stack-origin-sentinel")
}

// TestDefaultStackPanicStackKeepsHandlerFrame 回归 #479：默认栈顺序
// （Recovery 外层 → AccessLog 内层）下，AccessLog 恢复点记录后带栈重抛，
// Recovery 的日志/SentryReporter 收到的 stack 仍含 panic 原发 handler 帧，
// panicVal 仍是原始值。
func TestDefaultStackPanicStackKeepsHandlerFrame(t *testing.T) {
	rep := &stackCaptureReporter{}
	h := server.New(
		server.WithHostPorts("127.0.0.1:0"),
		server.WithDisablePrintRoute(true),
	)
	h.Use(RecoveryMiddleware(WithPanicReporter(rep)))
	h.Use(AccessLogMiddleware(WithAccessLogSilent(), WithAccessLogSkipAll()))
	h.GET("/boom", panicStackOriginHandler)

	w := ut.PerformRequest(h.Engine, http.MethodGet, "/boom", nil)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", w.Code)
	}
	if rep.panicVal != "boom-stack-origin-sentinel" {
		t.Fatalf("reported panicVal = %v, want original panic value", rep.panicVal)
	}
	if !strings.Contains(rep.stack, "panicStackOriginHandler") {
		t.Fatalf("reported stack lost panic origin handler frame (AccessLog re-panic reset it, #479):\n%s", rep.stack)
	}
}

// TestDefaultStackWithSheddingPanicStackKeepsHandlerFrame 回归 #479（Shedding
// 内层重抛）：Recovery → AccessLog → Shedding → handler 的默认栈下，panic 栈
// 仍含原发 handler 帧且 panicVal 为原始值（Shedding 的带栈重抛经 AccessLog
// 透传给 Recovery）。
func TestDefaultStackWithSheddingPanicStackKeepsHandlerFrame(t *testing.T) {
	rep := &stackCaptureReporter{}
	h := server.New(
		server.WithHostPorts("127.0.0.1:0"),
		server.WithDisablePrintRoute(true),
	)
	h.Use(RecoveryMiddleware(WithPanicReporter(rep)))
	h.Use(AccessLogMiddleware(WithAccessLogSilent(), WithAccessLogSkipAll()))
	h.Use(SheddingMiddleware(WithShedder(&fakeShedder{promise: &fakePromise{}})))
	h.GET("/boom", panicStackOriginHandler)

	if w := ut.PerformRequest(h.Engine, http.MethodGet, "/boom", nil); w.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", w.Code)
	}
	if rep.panicVal != "boom-stack-origin-sentinel" {
		t.Fatalf("reported panicVal = %v, want original panic value", rep.panicVal)
	}
	if !strings.Contains(rep.stack, "panicStackOriginHandler") {
		t.Fatalf("reported stack lost panic origin handler frame with Shedding inner (#479):\n%s", rep.stack)
	}
}
