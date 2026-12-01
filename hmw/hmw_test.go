package hmw

import (
	"context"
	"strings"
	"testing"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/app/server"
	"github.com/cloudwego/hertz/pkg/common/ut"
	"github.com/oekit/tracing/traceid"
)

// TestValidTraceID 回归：客户端 X-Trace-Id 曾无校验原样进响应头 + 全量
// Ctx 日志（超长垃圾/任意字符 = 撞 ID 伪造关联 + 日志洪水）。
func TestValidTraceID(t *testing.T) {
	cases := []struct {
		id   string
		want bool
	}{
		{"abc123def456", true},                     // 本包白名单形态（字母数字连字符；生成格式=12 位纯 hex，traceid.NewID，#273）
		{"0123456789abcdef0123456789abcdef", true}, // W3C trace-id 32 位十六进制
		{"trace-abc-123", true},                    // 连字符白名单内
		{"", false},                                // 空
		{strings.Repeat("a", 65), false},           // 超长
		{"<script>alert(1)</script>", false},       // 任意字符
		{"has space", false},
		{"中文id", false},
	}
	for _, c := range cases {
		if got := validTraceID(c.id); got != c.want {
			t.Errorf("validTraceID(%q) = %v, want %v", c.id, got, c.want)
		}
	}
}

// TestMiddleware_InvalidClientTraceID_Regenerated 端到端回归：客户端传入非法
// X-Trace-Id 时，requestid 只对"缺失"头生成、非空垃圾值会原样写进响应头，
// bridge 曾直接放行——垃圾值残留响应头且该请求无 trace_id（链路断裂）。
// 钉住：非法入参必须替换为新生成的合法 ID，且响应头 / c.Set / ctx 三处一致。
func TestMiddleware_InvalidClientTraceID_Regenerated(t *testing.T) {
	h := server.New(
		server.WithHostPorts("127.0.0.1:0"),
		server.WithDisablePrintRoute(true),
	)
	h.Use(Middleware()...)
	var inCtx string
	h.GET("/t", func(ctx context.Context, c *app.RequestContext) {
		inCtx = FromRequestContext(c)
		c.String(200, "ok")
	})

	for _, bad := range []string{"<garbage>", strings.Repeat("x", 200), "has space"} {
		w := ut.PerformRequest(h.Engine, "GET", "/t", nil, ut.Header{Key: "X-Trace-Id", Value: bad})
		got := w.Header().Get("X-Trace-Id")
		if !validTraceID(got) {
			t.Errorf("inbound %q: response header %q should be a freshly generated valid ID", bad, got)
		}
		if inCtx != got {
			t.Errorf("inbound %q: ctx trace_id %q != response header %q", bad, inCtx, got)
		}
	}

	// 合法客户端 ID 原样透传
	w := ut.PerformRequest(h.Engine, "GET", "/t", nil, ut.Header{Key: "X-Trace-Id", Value: "trace-ok-123"})
	if got := w.Header().Get("X-Trace-Id"); got != "trace-ok-123" {
		t.Errorf("valid inbound should be preserved, got %q", got)
	}
}

// TestNewTraceID_Format 钉住本包生成的 trace_id 格式：12 位纯十六进制
// （traceid.NewID——#273 起 hmw 生成收敛单一真相源；历史实现是 UUID 前缀
// 截断的 8 hex + '-' + 3 hex，第 9 字符恒为 '-'，#189 勘误注释随旧实现
// 一并退场）。trace_id 是不透明标识符，但按旧格式写断言/正则的下游以本
// 测试为准。
func TestNewTraceID_Format(t *testing.T) {
	for i := 0; i < 100; i++ {
		id := traceid.NewID()
		if len(id) != 12 {
			t.Fatalf("trace_id 长度 = %d, want 12: %q", len(id), id)
		}
		for j := 0; j < 12; j++ {
			r := id[j]
			if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
				t.Fatalf("★ 非 hex 字符 %q at %d: %q", r, j, id)
			}
		}
	}
}

// TestMiddlewareWith_TraceSourcePriority 端到端回归（#366 span 优先桥）：
// traceSource ok=true 的 ID 覆盖客户端头与自生成，响应头 / c.Set / 标准
// ctx 三处一致；ok=false 回落历史链（客户端头 → 自生成）。
func TestMiddlewareWith_TraceSourcePriority(t *testing.T) {
	const apmTrace = "0102030405060708090a0b0c0d0e0f10"
	source := func(ctx context.Context) (string, bool) { return apmTrace, true }

	h := server.New(
		server.WithHostPorts("127.0.0.1:0"),
		server.WithDisablePrintRoute(true),
	)
	h.Use(MiddlewareWith(WithTraceIDSource(source))...)
	var inCtx string
	h.GET("/t", func(ctx context.Context, c *app.RequestContext) {
		inCtx = FromRequestContext(c)
		c.String(200, "ok")
	})

	// 客户端头（合法）也被 span 覆盖——APM 是链路权威
	w := ut.PerformRequest(h.Engine, "GET", "/t", nil, ut.Header{Key: "X-Trace-Id", Value: "client-id-123"})
	if got := w.Header().Get("X-Trace-Id"); got != apmTrace {
		t.Errorf("span 优先：响应头 = %q，want %q", got, apmTrace)
	}
	if inCtx != apmTrace {
		t.Errorf("span 优先：ctx trace_id = %q，want %q", inCtx, apmTrace)
	}
}

// TestMiddlewareWith_TraceSourceMiss_Fallback 提取器 miss（ok=false）回落
// 历史链：合法客户端头透传、非法/缺失自生成——缺省行为零破坏的反面验证。
func TestMiddlewareWith_TraceSourceMiss_Fallback(t *testing.T) {
	miss := func(ctx context.Context) (string, bool) { return "", false }

	h := server.New(
		server.WithHostPorts("127.0.0.1:0"),
		server.WithDisablePrintRoute(true),
	)
	h.Use(MiddlewareWith(WithTraceIDSource(miss))...)
	h.GET("/t", func(ctx context.Context, c *app.RequestContext) { c.String(200, "ok") })

	w := ut.PerformRequest(h.Engine, "GET", "/t", nil, ut.Header{Key: "X-Trace-Id", Value: "client-id-456"})
	if got := w.Header().Get("X-Trace-Id"); got != "client-id-456" {
		t.Errorf("miss 后合法客户端头应透传，got %q", got)
	}

	w = ut.PerformRequest(h.Engine, "GET", "/t", nil)
	if got := w.Header().Get("X-Trace-Id"); !validTraceID(got) {
		t.Errorf("miss 后应自生成合法 ID，got %q", got)
	}
}

// TestMiddlewareWith_IDLength 长度可配（#366）：WithIDLength(32) 下自生成
// ID 恒 32 位纯十六进制（W3C 平台口径）；缺省仍 12 位。
func TestMiddlewareWith_IDLength(t *testing.T) {
	h := server.New(
		server.WithHostPorts("127.0.0.1:0"),
		server.WithDisablePrintRoute(true),
	)
	h.Use(MiddlewareWith(WithIDLength(32))...)
	h.GET("/t", func(ctx context.Context, c *app.RequestContext) { c.String(200, "ok") })

	w := ut.PerformRequest(h.Engine, "GET", "/t", nil)
	got := w.Header().Get("X-Trace-Id")
	if len(got) != 32 {
		t.Fatalf("WithIDLength(32) 生成长度 = %d，want 32", len(got))
	}
	for _, r := range got {
		isHex := (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')
		if !isHex {
			t.Fatalf("生成 ID %q 含非十六进制字符", got)
		}
	}
}
