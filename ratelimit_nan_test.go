package mw

import (
	"context"
	"math"
	"testing"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/protocol/consts"
	"golang.org/x/time/rate"
)

// TestRateLimitMiddleware_NaNRatePanics 回归：WithRateLimit 传入 NaN 速率必须
// 在构造期 panic——此前 `cfg.Rate <= 0` 对 NaN 恒 false（漏过校验），NaN 又让
// 工厂兜底分支的 `cfg.Rate > 0` 恒 false，静默落成 NewTokenBucket(0, 1)
// （0 在 concurrency 语义里是「不限速」）——限流被无声降级为全放行。
// 与 concurrency#291「NaN rps 构造期 panic」的纪律对齐。
func TestRateLimitMiddleware_NaNRatePanics(t *testing.T) {
	var h app.HandlerFunc
	panicked := false
	var got any
	func() {
		defer func() {
			if r := recover(); r != nil {
				panicked = true
				got = r
			}
		}()
		h = RateLimitMiddleware(WithRateLimit(rate.Limit(math.NaN()), 1))
	}()
	if !panicked {
		// 旧行为：不 panic，且静默变成不限速（burst=1 下 10 个请求全部放行）。
		blocked := 0
		for i := 0; i < 10; i++ {
			c := app.NewContext(128)
			c.Request.SetRequestURI("/test")
			c.Request.Header.SetMethod("GET")
			h(context.Background(), c)
			if c.Response.StatusCode() == consts.StatusTooManyRequests {
				blocked++
			}
		}
		t.Fatalf("RateLimitMiddleware(WithRateLimit(NaN, 1)) 未 panic；实测 blocked=%d/10（burst=1 应拦 9 个）——NaN 速率被静默降级成不限速", blocked)
	}
	_ = got
}
