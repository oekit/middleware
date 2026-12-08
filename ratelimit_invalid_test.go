package mw

import (
	"fmt"
	"strings"
	"testing"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/common/test/assert"
)

// 本文件覆盖 #405「RateFunc 逐请求 panic 在无 Recovery 栈＝断连且零日志」：
// 缺省语义逐字不变（当场 panic），opt-in 的 reject 逃生口把坏值降级为拒绝。

// TestRateLimitMiddleware_RateFunc_InvalidQuotaAction 钉住 #405 的处置口径：
//   - 缺省（不配 WithRateLimitInvalidRateAction）⇒ 非法配额**仍当场 panic**
//     （文案带 mw.RateLimitMiddleware: 前缀，行为与 #405 引入前逐字一致）；
//   - opt-in RateLimitInvalidRateReject ⇒ 不 panic，返回 503 拒绝（链路 Abort）
//   - 一条作用域错误日志。
func TestRateLimitMiddleware_RateFunc_InvalidQuotaAction(t *testing.T) {
	cases := []struct {
		name       string
		action     RateLimitInvalidRateAction
		configure  bool
		perMin     int
		burst      int
		wantPanic  bool
		wantStatus int
	}{
		{name: "缺省 perMin=0 ⇒ panic", perMin: 0, burst: 10, wantPanic: true},
		{name: "缺省 burst=-1 ⇒ panic", perMin: 60, burst: -1, wantPanic: true},
		{
			name:       "opt-in reject perMin=0 ⇒ 503 拒绝",
			action:     RateLimitInvalidRateReject,
			configure:  true,
			perMin:     0,
			burst:      10,
			wantStatus: 503,
		},
		{
			name:       "opt-in reject burst=-1 ⇒ 503 拒绝",
			action:     RateLimitInvalidRateReject,
			configure:  true,
			perMin:     60,
			burst:      -1,
			wantStatus: 503,
		},
		{
			name:       "opt-in reject perMin=-5 ⇒ 503 拒绝",
			action:     RateLimitInvalidRateReject,
			configure:  true,
			perMin:     -5,
			burst:      0,
			wantStatus: 503,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec, restore := installRLCaptureLogger(t)
			defer restore()

			opts := []RateLimitOption{
				WithRateLimitKeyFunc(func(*app.RequestContext) string { return "k" }),
				WithRateLimitRateFunc(func(*app.RequestContext) (int, int) { return tc.perMin, tc.burst }),
			}
			if tc.configure {
				opts = append(opts, WithRateLimitInvalidRateAction(tc.action))
			}
			h := RateLimitMiddleware(opts...)

			if tc.wantPanic {
				defer func() {
					r := recover()
					if r == nil {
						t.Fatal("★ 缺省路径必须 panic(fail-fast)")
					}
					msg := fmt.Sprint(r)
					if !strings.Contains(msg, "mw.RateLimitMiddleware:") {
						t.Fatalf("panic 文案应带 mw.RateLimitMiddleware: 前缀: %v", r)
					}
				}()
				rlRequest(h, "/api")
				return
			}

			c := rlRequest(h, "/api")
			assert.DeepEqual(t, tc.wantStatus, c.Response.StatusCode())
			if !c.IsAborted() {
				t.Error("拒绝后链路应被 Abort")
			}
			out := rec.text()
			if !strings.Contains(out, "invalid quota rejected request") {
				t.Fatalf("应有非法配额错误日志: %s", out)
			}
			if !strings.Contains(out, "key=k") {
				t.Fatalf("错误日志应带作用域 key: %s", out)
			}
		})
	}
}

// TestRateLimitMiddleware_RateFunc_InvalidQuotaLogRateLimited 钉住 #405 的
// 「首次限频」：坏值持续出现时只记**一条**错误日志（不刷屏——观测面不该变成
// 故障放大器），但每个请求仍被拒绝（响应面 503）。
func TestRateLimitMiddleware_RateFunc_InvalidQuotaLogRateLimited(t *testing.T) {
	rec, restore := installRLCaptureLogger(t)
	defer restore()

	h := RateLimitMiddleware(
		WithRateLimitKeyFunc(func(*app.RequestContext) string { return "k" }),
		WithRateLimitRateFunc(func(*app.RequestContext) (int, int) { return 0, 0 }),
		WithRateLimitInvalidRateAction(RateLimitInvalidRateReject),
	)

	for i := 0; i < 3; i++ {
		c := rlRequest(h, "/api")
		assert.DeepEqual(t, 503, c.Response.StatusCode())
	}

	out := rec.text()
	if n := strings.Count(out, "invalid quota rejected request"); n != 1 {
		t.Fatalf("非法配额错误日志条数 = %d, want 1（首次限频）: %s", n, out)
	}
}

// TestRateLimitMiddleware_RateFunc_InvalidQuotaAction_NormalPathUnchanged
// 钉住 #405 的「正常路径零行为变化」：opt-in reject 后合法配额的请求照常放行
// （坏值处置不影响正常配额判定）。
func TestRateLimitMiddleware_RateFunc_InvalidQuotaAction_NormalPathUnchanged(t *testing.T) {
	h := RateLimitMiddleware(
		WithRateLimitKeyFunc(func(*app.RequestContext) string { return "k" }),
		WithRateLimitRateFunc(func(*app.RequestContext) (int, int) { return 60, 60 }),
		WithRateLimitInvalidRateAction(RateLimitInvalidRateReject),
	)
	assert.DeepEqual(t, 200, rlRequest(h, "/api").Response.StatusCode())
}

// TestRateLimitMiddleware_InvalidRateAction_UnknownPanics 钉住 #405 的构造期
// fail-fast：未知的处置动作值是误配，构造期直接 panic。
func TestRateLimitMiddleware_InvalidRateAction_UnknownPanics(t *testing.T) {
	defer func() {
		r := recover()
		if r == nil {
			t.Fatal("★ 未知动作值必须 panic(fail-fast)")
		}
		if !strings.Contains(fmt.Sprint(r), "mw.RateLimitMiddleware:") {
			t.Fatalf("panic 文案应带 mw.RateLimitMiddleware: 前缀: %v", r)
		}
	}()
	RateLimitMiddleware(
		WithRateLimit(100, 200),
		WithRateLimitInvalidRateAction(RateLimitInvalidRateAction(42)),
	)
}
