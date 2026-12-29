package mw

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/app/server"
	"github.com/cloudwego/hertz/pkg/common/config"
	"github.com/cloudwego/hertz/pkg/common/ut"
	"github.com/cloudwego/hertz/pkg/route"
	"github.com/oekit/logx"
)

// hostLogger 是宿主按文档口径实现 logx.Logger 的指针接收者适配器形态
// （accessLogCapture 复用为适配器实现，字段读在 nil 接收者上会解引用）。
type hostLogger = accessLogCapture

// TestLoggerOptions_TypedNilIgnored 回归 middleware#510：WithAccessLogLogger /
// WithAuditLogLogger 的 nil 守卫必须覆盖 typed-nil——(*hostLogger)(nil) 装箱成
// logx.Logger 后接口恒 != nil，旧实现会把它安装为输出 logger。
func TestLoggerOptions_TypedNilIgnored(t *testing.T) {
	var typedNil *hostLogger

	if cfg := newAccessLogOptions(WithAccessLogLogger(typedNil)); cfg.Logger != nil {
		t.Errorf("access typed-nil logger 应被忽略（保持默认），got %v", cfg.Logger)
	}
	if cfg := newAccessLogOptions(WithAccessLogLogger(nil)); cfg.Logger != nil {
		t.Errorf("access untyped nil logger 应被忽略，got %v", cfg.Logger)
	}

	var auditTypedNil AuditLogOptions
	WithAuditLogLogger(typedNil)(&auditTypedNil)
	if auditTypedNil.Logger != nil {
		t.Errorf("audit typed-nil logger 应被忽略（保持默认），got %v", auditTypedNil.Logger)
	}
	var auditNil AuditLogOptions
	WithAuditLogLogger(nil)(&auditNil)
	if auditNil.Logger != nil {
		t.Errorf("audit untyped nil logger 应被忽略，got %v", auditNil.Logger)
	}

	real := &hostLogger{}
	if cfg := newAccessLogOptions(WithAccessLogLogger(real)); cfg.Logger != logx.Logger(real) {
		t.Errorf("access 真实实例应被装配，got %v", cfg.Logger)
	}
	var auditReal AuditLogOptions
	WithAuditLogLogger(real)(&auditReal)
	if auditReal.Logger != logx.Logger(real) {
		t.Errorf("audit 真实实例应被装配，got %v", auditReal.Logger)
	}
}

// TestAccessLogMiddleware_TypedNilLogger 端到端：带 Recovery 的推荐栈下，
// typed-nil logger 应被忽略并按默认 logger 正常产出访问日志，请求 200
// （旧实现每请求在写出点 nil 解引用 panic → Recovery 500）。真实实例对照
// 200 且适配器被调用。
func TestAccessLogMiddleware_TypedNilLogger(t *testing.T) {
	var typedNil *hostLogger
	h := route.NewEngine(config.NewOptions([]config.Option{}))
	h.Use(RecoveryMiddleware())
	h.Use(AccessLogMiddleware(WithAccessLogLogger(typedNil)))
	h.GET("/ok", func(ctx context.Context, c *app.RequestContext) { c.String(200, "ok") })

	if w := ut.PerformRequest(h, http.MethodGet, "/ok", nil); w.Code != 200 {
		t.Fatalf("typed-nil logger 应被忽略，请求 status=%d body=%s", w.Code, w.Body.String())
	}

	real := &hostLogger{}
	h2 := route.NewEngine(config.NewOptions([]config.Option{}))
	h2.Use(AccessLogMiddleware(WithAccessLogLogger(real)))
	h2.GET("/ok", func(ctx context.Context, c *app.RequestContext) { c.String(200, "ok") })
	if w := ut.PerformRequest(h2, http.MethodGet, "/ok", nil); w.Code != 200 {
		t.Fatalf("真实实例对照请求 status=%d", w.Code)
	}
	if !strings.Contains(real.text(), "INFO request") {
		t.Errorf("真实实例应被调用并写出访问日志，got:\n%s", real.text())
	}
}

// TestAuditLogMiddleware_TypedNilLogger 端到端：typed-nil logger 应被忽略并按
// 默认 logger 产出审计日志，请求 200（旧实现在 emit 写出点 nil 解引用 panic，
// 带 Recovery 时 500）。真实实例对照 200 且适配器被调用。
func TestAuditLogMiddleware_TypedNilLogger(t *testing.T) {
	var typedNil *hostLogger
	h := server.New(
		server.WithHostPorts("127.0.0.1:0"),
		server.WithDisablePrintRoute(true),
	)
	h.Use(RecoveryMiddleware())
	h.Use(AuditLogMiddleware(
		WithAuditLogPaths("/audit/**"),
		WithAuditLogLogger(typedNil),
	))
	h.GET("/audit/x", func(ctx context.Context, c *app.RequestContext) { c.String(200, "ok") })
	if w := ut.PerformRequest(h.Engine, http.MethodGet, "/audit/x", nil); w.Code != 200 {
		t.Fatalf("typed-nil logger 应被忽略，请求 status=%d body=%s", w.Code, w.Body.String())
	}

	real := &hostLogger{}
	h2 := server.New(
		server.WithHostPorts("127.0.0.1:0"),
		server.WithDisablePrintRoute(true),
	)
	h2.Use(AuditLogMiddleware(
		WithAuditLogPaths("/audit/**"),
		WithAuditLogLogger(real),
	))
	h2.GET("/audit/x", func(ctx context.Context, c *app.RequestContext) { c.String(200, "ok") })
	if w := ut.PerformRequest(h2.Engine, http.MethodGet, "/audit/x", nil); w.Code != 200 {
		t.Fatalf("真实实例对照请求 status=%d", w.Code)
	}
	if !strings.Contains(real.text(), "INFO audit") {
		t.Errorf("真实实例应被调用并写出审计日志，got:\n%s", real.text())
	}
}
