package mw

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/common/test/assert"
	"github.com/cloudwego/hertz/pkg/protocol/consts"
	"github.com/oekit/concurrency/ratelimit"
	"golang.org/x/time/rate"
)

// 本文件覆盖 #396「按 key 动态配额」：动态配额路径（WithRateLimitRateFunc）
// 的改档语义、豁免路径、响应头、拒绝钩子、容量护栏（overCap）、非法参数
// fail-fast，以及导出的拒绝单点 RateLimitReject。
//
// 固定配额路径（RateFunc == nil）的既有覆盖见 ratelimit_test.go——本文件
// 不改动既有测试，两条路径的边界由「RateFunc 是否为 nil」隔开。

// rlQuotaStep 是动态配额测试的一步：本次请求解析出的配额与期望状态码。
type rlQuotaStep struct {
	perMin int
	burst  int
	want   int
}

// rlQuotaCase 是动态配额测试的一组连续步骤（同一 key、连续请求）。
type rlQuotaCase struct {
	name  string
	steps []rlQuotaStep
}

// rlQuotaRunner 驱动动态配额中间件：按 steps 逐步切换配额并记录响应。
type rlQuotaRunner struct {
	h       app.HandlerFunc
	perMin  int
	burst   int
	calls   int
	remains []string
}

// newRLQuotaRunner 构造动态配额中间件（固定 key，便于观察同一 key 的换桶语义）。
func newRLQuotaRunner(t *testing.T, opts ...RateLimitOption) *rlQuotaRunner {
	t.Helper()
	r := &rlQuotaRunner{perMin: 1, burst: 1}
	all := append([]RateLimitOption{
		WithRateLimitKeyFunc(func(*app.RequestContext) string { return "k" }),
		WithRateLimitHeaders(true),
		WithRateLimitRateFunc(func(*app.RequestContext) (int, int) {
			return r.perMin, r.burst
		}),
	}, opts...)
	r.h = RateLimitMiddleware(all...)
	return r
}

// do 发一次请求并记录响应（配额按 step 切换后再发）。
func (r *rlQuotaRunner) do(t *testing.T, step rlQuotaStep) *app.RequestContext {
	t.Helper()
	r.perMin, r.burst = step.perMin, step.burst
	r.calls++
	c := rlRequest(r.h, "/api")
	got := c.Response.StatusCode()
	if got != step.want {
		t.Errorf("step %d (perMin=%d burst=%d): status = %d, want %d",
			r.calls, step.perMin, step.burst, got, step.want)
	}
	r.remains = append(r.remains, string(c.Response.Header.Peek(headerRateLimitRemaining)))
	return c
}

// TestRateLimitMiddleware_RateFunc_QuotaChangeTakesEffect 钉住 #396 的换桶
// 语义：配额组合不变 ⇒ 复用旧桶、保留余量（余量随消费递减，不重置）；
// 配额组合变化 ⇒ 换桶、不保留旧桶余量（旧桶已耗尽时改档后立刻恢复放行，
// 且余量按**新**配额重算）。
//
// 配额取值 perMin=1 ⇒ 每秒速率 1/60（一个令牌 60 秒才回填一个），测试
// 窗口内桶不会自行回填 ⇒ 余量读数确定，无 sleep、无 flake。
func TestRateLimitMiddleware_RateFunc_QuotaChangeTakesEffect(t *testing.T) {
	cases := []rlQuotaCase{
		{
			name: "配额不变：复用旧桶，余量保留并随消费递减",
			steps: []rlQuotaStep{
				{perMin: 1, burst: 3, want: consts.StatusOK},              // 新桶满（3 令牌）
				{perMin: 1, burst: 3, want: consts.StatusOK},              // 复用同桶：余量 2
				{perMin: 1, burst: 3, want: consts.StatusOK},              // 复用同桶：余量 1
				{perMin: 1, burst: 3, want: consts.StatusTooManyRequests}, // 桶耗尽 ⇒ 429
			},
		},
		{
			name: "配额变化：换桶，不保留旧桶余量（改档后按新配额判定）",
			steps: []rlQuotaStep{
				{perMin: 1, burst: 3, want: consts.StatusOK},
				{perMin: 1, burst: 3, want: consts.StatusOK},
				{perMin: 1, burst: 3, want: consts.StatusOK},
				{perMin: 1, burst: 3, want: consts.StatusTooManyRequests}, // 桶耗尽 ⇒ 429
				{perMin: 1, burst: 5, want: consts.StatusOK},              // 改档 ⇒ 换新桶（5 令牌）⇒ 立刻放行
				{perMin: 1, burst: 5, want: consts.StatusOK},              // 新桶复用：余量 3
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRLQuotaRunner(t)
			for i, step := range tc.steps {
				r.do(t, step)
				_ = i
			}
		})
	}
}

// TestRateLimitMiddleware_RateFunc_QuotaChangeRemaining 钉住换桶语义在响应头
// 上的读数：余量反映**当前生效**的桶（配额不变 ⇒ 递减；改档 ⇒ 按新 burst
// 重算，不沿用旧桶余量）。
func TestRateLimitMiddleware_RateFunc_QuotaChangeRemaining(t *testing.T) {
	r := newRLQuotaRunner(t)

	r.do(t, rlQuotaStep{perMin: 1, burst: 3, want: consts.StatusOK})
	assert.DeepEqual(t, "2", r.remains[0]) // 3 令牌扣 1

	r.do(t, rlQuotaStep{perMin: 1, burst: 3, want: consts.StatusOK})
	assert.DeepEqual(t, "1", r.remains[1]) // 同桶续用：2 → 1

	r.do(t, rlQuotaStep{perMin: 1, burst: 5, want: consts.StatusOK})
	assert.DeepEqual(t, "4", r.remains[2]) // 改档 ⇒ 换桶：按新 burst 重算（5-1）

	r.do(t, rlQuotaStep{perMin: 1, burst: 5, want: consts.StatusOK})
	assert.DeepEqual(t, "3", r.remains[3]) // 新桶续用：4 → 3
}

// TestRateLimitMiddleware_RateFunc_BurstZeroMeansPerMin 钉住 burst == 0 的
// 归一口径：burst 取 perMin（允许一整分钟的配额一次性突发）。
func TestRateLimitMiddleware_RateFunc_BurstZeroMeansPerMin(t *testing.T) {
	r := newRLQuotaRunner(t)

	// burst=0 ⇒ 归一为 burst=perMin=2 ⇒ 桶容量 2
	r.do(t, rlQuotaStep{perMin: 2, burst: 0, want: consts.StatusOK})
	assert.DeepEqual(t, "1", r.remains[0])
	r.do(t, rlQuotaStep{perMin: 2, burst: 0, want: consts.StatusOK})
	assert.DeepEqual(t, "0", r.remains[1])
	r.do(t, rlQuotaStep{perMin: 2, burst: 0, want: consts.StatusTooManyRequests})
}

// TestRateLimitMiddleware_RateFunc_SkipPaths 钉住动态配额与豁免路径的
// 组合口径：命中的豁免路径整请求绕过限流——不占配额、不写限流响应头
// （Headers 打开时也不写 X-RateLimit-Remaining）。
func TestRateLimitMiddleware_RateFunc_SkipPaths(t *testing.T) {
	r := newRLQuotaRunner(t, WithRateLimitSkipPaths("/ping"))

	// 豁免路径：连续放行，且不写任何限流响应头
	for i := 0; i < 3; i++ {
		c := rlRequest(r.h, "/ping")
		assert.DeepEqual(t, consts.StatusOK, c.Response.StatusCode())
		if got := string(c.Response.Header.Peek(headerRateLimitRemaining)); got != "" {
			t.Fatalf("豁免路径不应写 %s（got %q）", headerRateLimitRemaining, got)
		}
	}

	// 豁免请求不占配额：业务路径首个请求仍放行（桶还是满的）
	c := rlRequest(r.h, "/api")
	assert.DeepEqual(t, consts.StatusOK, c.Response.StatusCode())
	assert.DeepEqual(t, "0", string(c.Response.Header.Peek(headerRateLimitRemaining)))

	// 配额确实被业务路径消耗 ⇒ 第二个业务请求 429
	assert.DeepEqual(t, consts.StatusTooManyRequests, rlRequest(r.h, "/api").Response.StatusCode())
}

// TestRateLimitMiddleware_RateFunc_Headers 钉住动态配额路径的响应头口径：
// 放行写 X-RateLimit-Remaining；拒绝写 Retry-After + X-RateLimit-Reset。
func TestRateLimitMiddleware_RateFunc_Headers(t *testing.T) {
	r := newRLQuotaRunner(t)

	ok := rlRequest(r.h, "/api")
	assert.DeepEqual(t, consts.StatusOK, ok.Response.StatusCode())
	if got := string(ok.Response.Header.Peek(headerRateLimitRemaining)); got == "" {
		t.Errorf("放行应写 %s", headerRateLimitRemaining)
	}
	if got := string(ok.Response.Header.Peek(headerRetryAfter)); got != "" {
		t.Errorf("放行不应写 %s（got %q）", headerRetryAfter, got)
	}

	rejected := rlRequest(r.h, "/api")
	assert.DeepEqual(t, consts.StatusTooManyRequests, rejected.Response.StatusCode())
	if got := string(rejected.Response.Header.Peek(headerRetryAfter)); got == "" {
		t.Errorf("拒绝应写 %s", headerRetryAfter)
	}
	reset, err := strconv.ParseInt(string(rejected.Response.Header.Peek(headerRateLimitReset)), 10, 64)
	if err != nil {
		t.Fatalf("%s 不是 unix 时间戳: %v", headerRateLimitReset, err)
	}
	if reset <= 0 {
		t.Errorf("%s = %d, want > 0", headerRateLimitReset, reset)
	}
}

// TestRateLimitMiddleware_RateFunc_OnReject 钉住动态配额路径的拒绝钩子：
// 钩子被调用、拿到非负 wait、写出的响应由钩子决定、链路被 Abort。
func TestRateLimitMiddleware_RateFunc_OnReject(t *testing.T) {
	var called int
	var got time.Duration
	r := newRLQuotaRunner(t, WithRateLimitOnReject(func(c *app.RequestContext, retryAfter time.Duration) {
		called++
		got = retryAfter
		c.Response.SetStatusCode(503)
		c.Response.SetBody([]byte("slow down"))
	}))

	assert.DeepEqual(t, consts.StatusOK, rlRequest(r.h, "/api").Response.StatusCode())

	c := rlRequest(r.h, "/api")
	assert.DeepEqual(t, 1, called)
	if got < 0 {
		t.Errorf("retryAfter = %v, want >= 0", got)
	}
	assert.DeepEqual(t, 503, c.Response.StatusCode())
	assert.DeepEqual(t, "slow down", string(c.Response.Body()))
	if !c.IsAborted() {
		t.Error("拒绝后链路应被 Abort")
	}
}

// TestRateLimitMiddleware_RateFunc_OverCap 钉住容量护栏（overCap）语义：
// 限流表满时新 key 被护栏拒绝——不 panic、按 429 拒绝（与「配额耗尽」同
// 一条对外响应路径），并计一次 OverCapHits。
func TestRateLimitMiddleware_RateFunc_OverCap(t *testing.T) {
	keyed := ratelimit.NewKeyedLimiterOf[string](
		func() ratelimit.Limiter { return ratelimit.NewTokenBucket(rate.Limit(1), 1) },
		ratelimit.WithIdleTTL[string](time.Minute),
		ratelimit.WithMaxEntries[string](1),
	)
	defer func() { _ = keyed.Close(context.Background()) }()

	key := "k"
	h := RateLimitMiddlewareWithLimiter(keyed,
		WithRateLimitKeyFunc(func(*app.RequestContext) string { return key }),
		WithRateLimitHeaders(true),
		WithRateLimitRateFunc(func(*app.RequestContext) (int, int) { return 1, 1 }),
	)

	// 第一个 key 占满表（容量 1）
	first := rlRequest(h, "/api")
	assert.DeepEqual(t, consts.StatusOK, first.Response.StatusCode())

	// 第二个 key ⇒ 容量护栏拒绝（表满）：不 panic，按 429 拒绝
	key = "k2"
	second := rlRequest(h, "/api")
	assert.DeepEqual(t, consts.StatusTooManyRequests, second.Response.StatusCode())
	if got := string(second.Response.Header.Peek(headerRetryAfter)); got == "" {
		t.Errorf("拒绝应写 %s", headerRetryAfter)
	}
	if keyed.OverCapHits() == 0 {
		t.Error("容量护栏拒绝应计一次 OverCapHits")
	}
}

// TestRateLimitMiddleware_RateFunc_InvalidQuotaPanics 钉住非法配额的
// fail-fast 口径：perMin <= 0、burst < 0 在**首次解析**时 panic（配置错误
// 当场暴露，不静默退化成「永久全拒」）；panic 文案带 mw.RateLimitMiddleware:
// 前缀。
func TestRateLimitMiddleware_RateFunc_InvalidQuotaPanics(t *testing.T) {
	cases := []struct {
		name   string
		perMin int
		burst  int
	}{
		{name: "perMin 为 0", perMin: 0, burst: 10},
		{name: "perMin 为负", perMin: -1, burst: 10},
		{name: "burst 为负", perMin: 60, burst: -1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := RateLimitMiddleware(
				WithRateLimitKeyFunc(func(*app.RequestContext) string { return "k" }),
				WithRateLimitRateFunc(func(*app.RequestContext) (int, int) {
					return tc.perMin, tc.burst
				}),
			)
			defer func() {
				r := recover()
				if r == nil {
					t.Fatal("★ 非法配额必须 panic(fail-fast)")
				}
				msg := fmt.Sprint(r)
				if !strings.Contains(msg, "mw.RateLimitMiddleware:") {
					t.Fatalf("panic 文案应带 mw.RateLimitMiddleware: 前缀: %v", r)
				}
			}()
			rlRequest(h, "/api")
		})
	}
}

// TestRateLimitMiddleware_RateFunc_NoWithRateLimitNeeded 钉住动态模式不要求
// WithRateLimit：动态配额下 Rate/Burst 可以是 0（配额由 RateFunc 决定）。
func TestRateLimitMiddleware_RateFunc_NoWithRateLimitNeeded(t *testing.T) {
	h := RateLimitMiddleware(
		WithRateLimitKeyFunc(func(*app.RequestContext) string { return "k" }),
		WithRateLimitRateFunc(func(*app.RequestContext) (int, int) { return 60, 60 }),
	)
	assert.DeepEqual(t, consts.StatusOK, rlRequest(h, "/api").Response.StatusCode())
}

// TestRateLimitMiddlewareWithLimiter_RateFunc_UsesCallerKeyed 钉住动态模式
// 下调用方自建 keyed 的口径：直接用调用方那个 keyed（不新建、不替换），
// 动态桶安装进同一个 keyed——证据是响应头读的是动态桶的余量（调用方工厂
// 返回的 plainLimiter 没有 Tokens() 出口，若装的是它则不写该头）。
func TestRateLimitMiddlewareWithLimiter_RateFunc_UsesCallerKeyed(t *testing.T) {
	keyed := ratelimit.NewKeyedLimiter(func() ratelimit.Limiter { return plainLimiter{} }, time.Minute)
	defer func() { _ = keyed.Close(context.Background()) }()

	h := RateLimitMiddlewareWithLimiter(keyed,
		WithRateLimitKeyFunc(func(*app.RequestContext) string { return "k" }),
		WithRateLimitHeaders(true),
		WithRateLimitRateFunc(func(*app.RequestContext) (int, int) { return 60, 5 }),
	)

	c := rlRequest(h, "/api")
	assert.DeepEqual(t, consts.StatusOK, c.Response.StatusCode())
	assert.DeepEqual(t, "4", string(c.Response.Header.Peek(headerRateLimitRemaining)))
	assert.DeepEqual(t, 1, keyed.Len()) // 动态桶装进了调用方的 keyed
}

// TestRateLimitReject 钉住导出的拒绝单点：写 429 + Retry-After +
// X-RateLimit-Reset，并 Abort 链路。
func TestRateLimitReject(t *testing.T) {
	c := app.NewContext(8)
	c.Request.SetRequestURI("/api")
	c.Request.Header.SetMethod("GET")

	RateLimitReject(c, 3*time.Second)

	assert.DeepEqual(t, consts.StatusTooManyRequests, c.Response.StatusCode())
	assert.DeepEqual(t, "3", string(c.Response.Header.Peek(headerRetryAfter)))
	reset, err := strconv.ParseInt(string(c.Response.Header.Peek(headerRateLimitReset)), 10, 64)
	if err != nil {
		t.Fatalf("%s 不是 unix 时间戳: %v", headerRateLimitReset, err)
	}
	if reset <= 0 {
		t.Errorf("%s = %d, want > 0", headerRateLimitReset, reset)
	}
	if !strings.Contains(string(c.Response.Body()), "too many requests") {
		t.Errorf("body = %q, want 默认 429 错误体", c.Response.Body())
	}
	if !c.IsAborted() {
		t.Error("拒绝后链路应被 Abort")
	}
}

// TestRateLimitReject_RetryAfterFloor 钉住 Retry-After 的下限口径：0 秒
// 会被客户端解读为「立即重试」，与被拒语义矛盾 ⇒ 归一为 1 秒。
func TestRateLimitReject_RetryAfterFloor(t *testing.T) {
	c := app.NewContext(8)
	RateLimitReject(c, 0)
	assert.DeepEqual(t, "1", string(c.Response.Header.Peek(headerRetryAfter)))
	assert.DeepEqual(t, consts.StatusTooManyRequests, c.Response.StatusCode())
}
