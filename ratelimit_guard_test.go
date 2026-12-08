package mw

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/common/test/assert"
	"github.com/cloudwego/hertz/pkg/protocol/consts"
	"github.com/oekit/concurrency/ratelimit"
	"golang.org/x/time/rate"
)

// 本文件覆盖 #404「主构造器无 maxEntries 入口」：容量护栏在主构造器下可达
// 且可观测（429 + over capacity 告警 + OverCapHits 计数）。

// TestRateLimitMiddleware_MaxEntries_OverCapGuard 钉住 #404 的主路径：
// WithRateLimitMaxEntries 透传给 keyed 的 WithMaxEntries ⇒ 表满后未登记的 key
// 被护栏拒绝（429，不是 panic、不是静默放行），并留下 over capacity 告警与
// OverCapHits 计数。
//
// 两条路径各验一遍：动态配额路径（overCap 由组合入口显式化）与固定配额路径
// （AllowWithRetryAfter 不区分「配额耗尽」与「表满拒绝」，由计数差值还原）。
func TestRateLimitMiddleware_MaxEntries_OverCapGuard(t *testing.T) {
	cases := []struct {
		name    string
		dynamic bool
	}{
		{name: "固定配额路径", dynamic: false},
		{name: "动态配额路径", dynamic: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec, restore := installRLCaptureLogger(t)
			defer restore()

			key := "k1"
			opts := []RateLimitOption{
				WithRateLimitMaxEntries(1),
				WithRateLimitKeyFunc(func(*app.RequestContext) string { return key }),
				WithRateLimitHeaders(true),
			}
			if tc.dynamic {
				opts = append(opts, WithRateLimitRateFunc(func(*app.RequestContext) (int, int) {
					return 60, 60
				}))
			} else {
				opts = append(opts, WithRateLimit(100, 200))
			}
			h := RateLimitMiddleware(opts...)

			// 第一个 key 占满表（容量 1）
			first := rlRequest(h, "/api")
			assert.DeepEqual(t, consts.StatusOK, first.Response.StatusCode())

			// 第二个 key ⇒ 容量护栏拒绝：429
			key = "k2"
			second := rlRequest(h, "/api")
			assert.DeepEqual(t, consts.StatusTooManyRequests, second.Response.StatusCode())
			if got := string(second.Response.Header.Peek(headerRetryAfter)); got == "" {
				t.Errorf("护栏拒绝应写 %s", headerRetryAfter)
			}

			out := rec.text()
			if !strings.Contains(out, "over capacity guard rejected new key") {
				t.Fatalf("护栏拒绝应有 over capacity 告警: %s", out)
			}
			if !strings.Contains(out, "over_cap_hits=1") {
				t.Fatalf("告警应带 OverCapHits 计数: %s", out)
			}
		})
	}
}

// TestRateLimitMiddlewareWithLimiter_MaxEntries_OverCapHits 钉住 #404 的
// 计数面：调用方自建 keyed 时 OverCapHits 由库侧直接可读——表满拒绝未登记 key
// 时计数 +1（主构造器下 limiter 内部自建，计数只能从告警日志里读，故上面
// 一例走日志面）。
func TestRateLimitMiddlewareWithLimiter_MaxEntries_OverCapHits(t *testing.T) {
	keyed := ratelimit.NewKeyedLimiterOf[string](
		func() ratelimit.Limiter { return ratelimit.NewTokenBucket(rate.Limit(100), 200) },
		ratelimit.WithIdleTTL[string](time.Minute),
		ratelimit.WithMaxEntries[string](1),
	)
	defer func() { _ = keyed.Close(context.Background()) }()

	key := "k1"
	h := RateLimitMiddlewareWithLimiter(keyed,
		WithRateLimitKeyFunc(func(*app.RequestContext) string { return key }),
		WithRateLimitRateFunc(func(*app.RequestContext) (int, int) { return 60, 60 }),
	)

	assert.DeepEqual(t, consts.StatusOK, rlRequest(h, "/api").Response.StatusCode())
	if hits := keyed.OverCapHits(); hits != 0 {
		t.Fatalf("首个 key 不应触发护栏, OverCapHits=%d", hits)
	}

	key = "k2"
	assert.DeepEqual(t, consts.StatusTooManyRequests, rlRequest(h, "/api").Response.StatusCode())
	if hits := keyed.OverCapHits(); hits != 1 {
		t.Fatalf("护栏拒绝应计一次 OverCapHits, got %d", hits)
	}
}

// TestRateLimitMiddleware_MaxEntries_NegativePanics 钉住 #404 的构造期
// fail-fast：负的容量上限是误配，构造期直接 panic（不静默回落成「不限」）。
func TestRateLimitMiddleware_MaxEntries_NegativePanics(t *testing.T) {
	defer func() {
		r := recover()
		if r == nil {
			t.Fatal("★ 负的 max entries 必须 panic(fail-fast)")
		}
		msg := fmt.Sprint(r)
		if !strings.Contains(msg, "mw.RateLimitMiddleware:") {
			t.Fatalf("panic 文案应带 mw.RateLimitMiddleware: 前缀: %v", r)
		}
	}()
	RateLimitMiddleware(WithRateLimit(100, 200), WithRateLimitMaxEntries(-1))
}
