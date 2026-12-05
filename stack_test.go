package mw

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/common/config"
	"github.com/cloudwego/hertz/pkg/common/ut"
	"github.com/cloudwego/hertz/pkg/route"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/time/rate"
)

func TestDefaultMiddleware_EmptyConfig(t *testing.T) {
	stack := DefaultMiddleware(StackConfig{})
	if len(stack) == 0 {
		t.Fatal("expected non-empty middleware stack")
	}
	// Should contain TraceID(s) + Recovery + Response + AccessLog = 5
	// （v0.28.1 起 Recovery 纳入标准栈：引擎无默认 PanicHandler，无 Recovery
	// 的 handler panic 直接断连；v0.2.0 起 Prometheus 从默认栈拆出）
	if len(stack) != 5 {
		t.Errorf("expected 5 middlewares, got %d", len(stack))
	}
}

func TestDefaultMiddleware_FullConfig(t *testing.T) {
	stack := DefaultMiddleware(StackConfig{
		SkipPaths: []string{"/healthz"},
	})
	if len(stack) != 5 {
		t.Errorf("expected 5 middlewares, got %d", len(stack))
	}
}

// --- Sanity: RateLimitMiddleware with custom key func + TTL ---

// TestMinimalMiddleware 最小安全栈 = TraceID(2) + Recovery(1)，零指标零日志。
func TestMinimalMiddleware(t *testing.T) {
	stack := MinimalMiddleware()
	if len(stack) != 3 {
		t.Fatalf("expected 3 handlers (TraceID x2 + Recovery), got %d", len(stack))
	}
}

// TestMinimalMiddleware_RecoversPanic 最小栈必须能把 handler panic 收编为 500，
// 而不是放任进程/连接崩溃（引擎无默认 PanicHandler）。
func TestMinimalMiddleware_RecoversPanic(t *testing.T) {
	h := route.NewEngine(config.NewOptions([]config.Option{}))
	for _, m := range MinimalMiddleware() {
		h.Use(m)
	}
	h.GET("/boom", func(ctx context.Context, c *app.RequestContext) {
		panic("boom")
	})

	r := ut.PerformRequest(h, http.MethodGet, "/boom", nil).Result()
	if r.StatusCode() != 500 {
		t.Errorf("status = %d, want 500 (RecoveryMiddleware should catch panic)", r.StatusCode())
	}
	if !strings.Contains(string(r.Body()), `"code"`) {
		t.Errorf("recovery should write unified error body, got %s", r.Body())
	}
}

// TestDefaultMiddleware_SkipPathsReachResponse 钉住 #15：StackConfig.SkipPaths
// 必须贯通到 ResponseMiddleware——跳过路径（/metrics）的响应不做统一信封包装，
// 其余路径正常包壳。原实现 SkipPaths 只喂给 AccessLog，/metrics 被包成
// {"code":0,...} 导致 Prometheus 解析失败。
func TestDefaultMiddleware_SkipPathsReachResponse(t *testing.T) {
	h := route.NewEngine(config.NewOptions([]config.Option{}))
	for _, m := range DefaultMiddleware(StackConfig{SkipPaths: []string{"/metrics"}}) {
		h.Use(m)
	}
	h.GET("/metrics", func(ctx context.Context, c *app.RequestContext) {
		c.String(200, "prometheus_payload")
	})
	h.GET("/api", func(ctx context.Context, c *app.RequestContext) {
		c.JSON(200, map[string]any{"ok": true})
	})

	r1 := ut.PerformRequest(h, http.MethodGet, "/metrics", nil).Result()
	if bytes.Contains(r1.Body(), []byte(`"code"`)) {
		t.Fatalf("skip path should not be wrapped: %s", r1.Body())
	}
	if !bytes.Contains(r1.Body(), []byte("prometheus_payload")) {
		t.Fatalf("skip path payload lost: %s", r1.Body())
	}

	r2 := ut.PerformRequest(h, http.MethodGet, "/api", nil).Result()
	if !bytes.Contains(r2.Body(), []byte(`"code"`)) {
		t.Fatalf("non-skip path should be wrapped: %s", r2.Body())
	}
}

// TestDefaultMiddleware_DisableResponseWrap 钉住 #18「响应体自管」一键形态：
// 栈内不挂 ResponseMiddleware，裸 JSON 原样放行；Recovery 仍在（panic → 500）；
// AccessLogOptions 透传的 sink 照常拿到记录。
func TestDefaultMiddleware_DisableResponseWrap(t *testing.T) {
	var seen []AccessRecord
	stack := DefaultMiddleware(StackConfig{
		DisableResponseWrap: true,
		SkipPaths:           []string{"/metrics"},
		AccessLogOptions: []AccessLogOption{WithAccessLogSink(
			func(_ context.Context, _ *app.RequestContext, rec AccessRecord) error {
				seen = append(seen, rec)
				return nil
			})},
	})
	if len(stack) != 4 { // TraceID(2) + Recovery + AccessLog
		t.Fatalf("DisableResponseWrap 栈应为 4 个 handler，got %d", len(stack))
	}

	h := route.NewEngine(config.NewOptions([]config.Option{}))
	h.Use(stack...) // Use 接受变参，栈切片直接展开
	h.GET("/api", func(ctx context.Context, c *app.RequestContext) {
		c.JSON(200, map[string]any{"ok": true}) // 顶层无 code 的裸 JSON
	})
	h.GET("/metrics", func(ctx context.Context, c *app.RequestContext) { c.String(200, "m") })
	h.GET("/missing", func(ctx context.Context, c *app.RequestContext) {
		c.JSON(404, map[string]any{"code": 404, "msg": "not found"})
	})
	h.GET("/boom", func(ctx context.Context, c *app.RequestContext) { panic("boom") })

	r := ut.PerformRequest(h, http.MethodGet, "/api", nil).Result()
	if bytes.Contains(r.Body(), []byte(`"code"`)) || !bytes.Contains(r.Body(), []byte(`"ok":true`)) {
		t.Fatalf("响应自管：裸 JSON 不得被包装，got %s", r.Body())
	}
	if r2 := ut.PerformRequest(h, http.MethodGet, "/boom", nil).Result(); r2.StatusCode() != 500 {
		t.Fatalf("Recovery 必须仍在栈内，status = %d", r2.StatusCode())
	}
	ut.PerformRequest(h, http.MethodGet, "/metrics", nil)
	ut.PerformRequest(h, http.MethodGet, "/missing", nil)

	// /api + /boom + /missing；/metrics 命中 SkipPaths 不记。
	// v0.12.0 起 panic 请求同样产出记录（#20）：Status 按 Recovery 缺省 500、Panic 标记
	if len(seen) != 3 {
		t.Fatalf("sink 应收到 3 条记录（SkipPaths 贯通到 sink），got %d: %+v", len(seen), seen)
	}
	if seen[0].Path != "/api" || seen[0].Status != 200 {
		t.Fatalf("正常请求记录不匹配：%+v", seen[0])
	}
	if !seen[1].Panic || seen[1].Path != "/boom" || seen[1].Status != 500 {
		t.Fatalf("panic 请求应有记录（Status=500, Panic=true）：%+v", seen[1])
	}
	if seen[2].Path != "/missing" || seen[2].Status != 404 {
		t.Fatalf("sink 记录字段不匹配：%+v", seen[2])
	}
}

// TestDefaultMiddleware_PerGroup：中间件可按路由组装配——Group 接受变参，
// 栈切片直接展开；组外路由不受影响。
func TestDefaultMiddleware_PerGroup(t *testing.T) {
	h := route.NewEngine(config.NewOptions([]config.Option{}))
	api := h.Group("/api", DefaultMiddleware(StackConfig{})...)
	api.GET("/u", func(ctx context.Context, c *app.RequestContext) { c.JSON(200, map[string]any{"n": 1}) })
	h.GET("/raw", func(ctx context.Context, c *app.RequestContext) { c.JSON(200, map[string]any{"n": 1}) })

	if r := ut.PerformRequest(h, http.MethodGet, "/api/u", nil).Result(); !bytes.Contains(r.Body(), []byte(`"code"`)) {
		t.Fatalf("组内路由应被标准栈包装，got %s", r.Body())
	}
	if r := ut.PerformRequest(h, http.MethodGet, "/raw", nil).Result(); bytes.Contains(r.Body(), []byte(`"code"`)) {
		t.Fatalf("组外路由不应受影响，got %s", r.Body())
	}
}

// TestDefaultMiddleware_SkipPathsGlobReachResponse 回归 #299/#300：StackConfig.
// SkipPaths 的 glob 模式（"/internal/**"）必须同时贯通 Response 与 AccessLog
// ——Response 侧此前只做 map 精确查表，"/internal/**" 不命中，AccessLog 已
// 跳过的内部端点裸 JSON 仍被包成信封。同时钉住 pathx 的边界语义："/**"
// 不匹配裸父路径。
func TestDefaultMiddleware_SkipPathsGlobReachResponse(t *testing.T) {
	h := route.NewEngine(config.NewOptions([]config.Option{}))
	for _, m := range DefaultMiddleware(StackConfig{SkipPaths: []string{"/internal/**"}}) {
		h.Use(m)
	}
	h.GET("/internal/db/query", func(ctx context.Context, c *app.RequestContext) {
		c.JSON(200, map[string]any{"rows": []any{}})
	})
	h.GET("/internal", func(ctx context.Context, c *app.RequestContext) {
		c.JSON(200, map[string]any{"ready": true})
	})
	h.GET("/api/data", func(ctx context.Context, c *app.RequestContext) {
		c.JSON(200, map[string]any{"ok": true})
	})

	r := ut.PerformRequest(h, http.MethodGet, "/internal/db/query", nil).Result()
	if bytes.Contains(r.Body(), []byte(`"code"`)) {
		t.Fatalf("/internal/** should not be wrapped, got %s", r.Body())
	}
	if !bytes.Contains(r.Body(), []byte(`"rows"`)) {
		t.Fatalf("/internal/db/query payload lost: %s", r.Body())
	}

	// pathx 边界："/internal/**" 不匹配裸父（"/internal"），仍走统一包壳。
	r = ut.PerformRequest(h, http.MethodGet, "/internal", nil).Result()
	if !bytes.Contains(r.Body(), []byte(`"code"`)) {
		t.Fatalf("bare /internal is not matched by /internal/** (pathx boundary), got %s", r.Body())
	}

	r = ut.PerformRequest(h, http.MethodGet, "/api/data", nil).Result()
	if !bytes.Contains(r.Body(), []byte(`"code"`)) {
		t.Fatalf("non-skip path should be wrapped: %s", r.Body())
	}
}

// handlerFuncName 取中间件闭包的运行时符号名（白盒断言注册顺序用：栈内
// 全是匿名闭包，无法经相等比较识别，符号名是唯一稳定标识）。
func handlerFuncName(fn app.HandlerFunc) string {
	return runtime.FuncForPC(reflect.ValueOf(fn).Pointer()).Name()
}

// TestDefaultMiddleware_OrderContract F5（P1）：默认栈顺序契约——
// Recovery 在 AccessLog 之外（panic 记录依赖 AccessLog 恢复点产出
// Panic=true，随后按原值重抛给 Recovery），AccessLog 在 Response 与
// 所有业务/鉴权/限流/降载中间件之外（后注册的 h.Use 顺序即 inner 方向，
// 拒绝路径不调 c.Next 也必须有访问记录）。此前 AccessLog 挂在栈尾
// （Response 内侧），顺序契约无单源、换序即静默丢日志。
func TestDefaultMiddleware_OrderContract(t *testing.T) {
	stack := DefaultMiddleware(StackConfig{})
	names := make([]string, len(stack))
	for i, fn := range stack {
		names[i] = handlerFuncName(fn)
	}

	find := func(sub string) int {
		for i, n := range names {
			if strings.Contains(n, sub) {
				return i
			}
		}
		return -1
	}

	recovery := find("RecoveryMiddleware")
	accesslog := find("AccessLogMiddleware")
	response := find("ResponseMiddleware")
	for name, idx := range map[string]int{
		"RecoveryMiddleware":  recovery,
		"AccessLogMiddleware": accesslog,
		"ResponseMiddleware":  response,
	} {
		if idx < 0 {
			t.Fatalf("%s not found in default stack, names=%v", name, names)
		}
	}
	if !(recovery < accesslog) {
		t.Errorf("Recovery(index=%d) must be outside AccessLog(index=%d): panic 记录依赖 AccessLog 恢复点先产出再重抛, names=%v",
			recovery, accesslog, names)
	}
	if !(accesslog < response) {
		t.Errorf("AccessLog(index=%d) must be outside Response(index=%d): names=%v", accesslog, response, names)
	}
}

// TestDefaultMiddleware_AccessLogCoversRejections F5（P1）：按契约「默认栈
// 在前、业务/治理中间件追加在后」，限流 429、降载 503、认证 401 的拒绝
// 路径都不调 c.Next，AccessLog 仍必须产出访问记录（sink 收到状态码）。
func TestDefaultMiddleware_AccessLogCoversRejections(t *testing.T) {
	newEngine := func(recs *[]AccessRecord, extra ...app.HandlerFunc) *route.Engine {
		h := route.NewEngine(config.NewOptions([]config.Option{}))
		for _, m := range DefaultMiddleware(StackConfig{
			AccessLogOptions: []AccessLogOption{WithAccessLogSink(
				func(_ context.Context, _ *app.RequestContext, rec AccessRecord) error {
					*recs = append(*recs, rec)
					return nil
				})},
		}) {
			h.Use(m)
		}
		h.Use(extra...)
		h.GET("/api", func(ctx context.Context, c *app.RequestContext) {
			c.JSON(http.StatusOK, map[string]any{"ok": true})
		})
		return h
	}

	t.Run("rate limit 429", func(t *testing.T) {
		var recs []AccessRecord
		h := newEngine(&recs, RateLimitMiddleware(
			WithRateLimit(rate.Limit(1), 1),
			WithRateLimitKeyFunc(func(*app.RequestContext) string { return "k" }),
		))
		ut.PerformRequest(h, http.MethodGet, "/api", nil)
		r := ut.PerformRequest(h, http.MethodGet, "/api", nil).Result()
		if r.StatusCode() != http.StatusTooManyRequests {
			t.Fatalf("status = %d, want 429", r.StatusCode())
		}
		if len(recs) != 2 || recs[1].Status != http.StatusTooManyRequests {
			t.Fatalf("429 拒绝必须有访问记录（Status=429），got %+v", recs)
		}
	})

	t.Run("shedding 503", func(t *testing.T) {
		var recs []AccessRecord
		h := newEngine(&recs, SheddingMiddleware(WithShedder(&fakeShedder{allowErr: errors.New("overloaded")})))
		r := ut.PerformRequest(h, http.MethodGet, "/api", nil).Result()
		if r.StatusCode() != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", r.StatusCode())
		}
		if len(recs) != 1 || recs[0].Status != http.StatusServiceUnavailable {
			t.Fatalf("503 拒绝必须有访问记录（Status=503），got %+v", recs)
		}
	})

	t.Run("auth 401", func(t *testing.T) {
		var recs []AccessRecord
		h := newEngine(&recs, BearerTokenAuth(WithBearerToken("s3cret")))
		r := ut.PerformRequest(h, http.MethodGet, "/api", nil).Result()
		if r.StatusCode() != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", r.StatusCode())
		}
		if len(recs) != 1 || recs[0].Status != http.StatusUnauthorized {
			t.Fatalf("401 拒绝必须有访问记录（Status=401），got %+v", recs)
		}
	})
}

// TestDefaultMiddleware_DefaultSkipPathsNormalized F12（P2）：StackConfig{} 的
// 零值豁免面必须三处一致——nil SkipPaths 在 StackConfig 层统一归一为
// InfraPaths 后下发 AccessLog/Prometheus/Response。此前 Response 收到空清单
// （/healthz 被包成 {"code":0,...}，探针按裸文本解析失败），AccessLog 按
// 各自缺省兜底，三处口径靠各自实现巧合对齐。
func TestDefaultMiddleware_DefaultSkipPathsNormalized(t *testing.T) {
	reg := prometheus.NewRegistry()
	h := route.NewEngine(config.NewOptions([]config.Option{}))
	for _, m := range DefaultMiddleware(StackConfig{
		Prometheus: &PrometheusConfig{ServiceName: "svc", Registry: reg},
	}) {
		h.Use(m)
	}
	h.GET("/healthz", func(ctx context.Context, c *app.RequestContext) {
		c.JSON(http.StatusOK, map[string]any{"status": "ok"})
	})
	h.GET("/api", func(ctx context.Context, c *app.RequestContext) {
		c.JSON(http.StatusOK, map[string]any{"ok": true})
	})

	if r := ut.PerformRequest(h, http.MethodGet, "/healthz", nil).Result(); bytes.Contains(r.Body(), []byte(`"code"`)) {
		t.Fatalf("/healthz 命中 StackConfig 缺省豁免面，不得被 Response 包壳：%s", r.Body())
	}
	if r := ut.PerformRequest(h, http.MethodGet, "/api", nil).Result(); !bytes.Contains(r.Body(), []byte(`"code"`)) {
		t.Fatalf("业务路径仍应被统一包壳：%s", r.Body())
	}

	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	for _, mf := range mfs {
		if mf.GetName() != "http_requests_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			for _, lp := range m.GetLabel() {
				if lp.GetName() == "path" && lp.GetValue() == "/healthz" {
					t.Fatal("缺省豁免面必须贯通 Prometheus：/healthz 不得计数")
				}
			}
		}
	}
}
