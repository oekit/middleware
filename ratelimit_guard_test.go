package mw

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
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
			if strings.Contains(out, "max entries default guard triggered") {
				t.Fatal("显式配置的护栏不得触发缺省护栏首触告警（护栏是你自己配的）")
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

// —— #453 缺省回填与缺省护栏首触告警 ——

// TestRateLimitOptions_MaxEntriesDefaultBackfill 钉住 #453 的缺省回填：
// 未显式设置 ⇒ 构造期回填护栏缺省 100000；显式 0 = 不限（逃生口保留，不回填）；
// 显式 n 原样生效。显式负值的构造期 panic 由
// TestRateLimitMiddleware_MaxEntries_NegativePanics 单独钉住。
func TestRateLimitOptions_MaxEntriesDefaultBackfill(t *testing.T) {
	cfg := newRateLimitOptions(WithRateLimit(100, 200))
	if cfg.MaxEntries != defaultRateLimitMaxEntries {
		t.Fatalf("未显式设置应回填护栏缺省 %d, got %d", defaultRateLimitMaxEntries, cfg.MaxEntries)
	}
	if cfg.maxEntriesSet {
		t.Fatal("未显式设置时 maxEntriesSet 应为 false")
	}

	cfg = newRateLimitOptions(WithRateLimit(100, 200), WithRateLimitMaxEntries(0))
	if cfg.MaxEntries != 0 {
		t.Fatalf("显式 0 = 不限（逃生口），不得回填缺省, got %d", cfg.MaxEntries)
	}
	if !cfg.maxEntriesSet {
		t.Fatal("显式 0 时 maxEntriesSet 应为 true")
	}

	cfg = newRateLimitOptions(WithRateLimit(100, 200), WithRateLimitMaxEntries(10000))
	if cfg.MaxEntries != 10000 {
		t.Fatalf("显式 n 应原样生效, want 10000 got %d", cfg.MaxEntries)
	}
}

// TestRateLimitMiddleware_MaxEntries_ExplicitZeroUnlimited 钉住 #453 的逃生口
// 行为面：显式 WithRateLimitMaxEntries(0) = 不限——批量新 key 全部放行，
// 无任何护栏拒绝。
func TestRateLimitMiddleware_MaxEntries_ExplicitZeroUnlimited(t *testing.T) {
	rec, restore := installRLCaptureLogger(t)
	defer restore()

	var seq atomic.Int64
	h := RateLimitMiddleware(
		WithRateLimit(100000, 200000),
		WithRateLimitMaxEntries(0), // 显式 0 = 不限（逃生口）
		WithRateLimitKeyFunc(func(*app.RequestContext) string {
			return fmt.Sprintf("k%d", seq.Add(1)) // 每请求一个新 key
		}),
	)
	for i := 0; i < 50; i++ {
		if code := rlRequest(h, "/api").Response.StatusCode(); code != consts.StatusOK {
			t.Fatalf("显式 0 = 不限：第 %d 个新 key 应放行, got %d", i+1, code)
		}
	}
	if out := rec.text(); strings.Contains(out, "over capacity guard rejected new key") {
		t.Fatalf("显式 0 = 不限不得触发护栏拒绝: %s", out)
	}
}

// TestRateLimitMiddleware_MaxEntries_EvictionReopensTable 钉住 #453 验收项
// 「超限淘汰后新 key 可写」：容量 1 的表 k1 登记 → k2 被护栏拒绝 → k1 空闲
// 超过 LimiterTTL 被 sweep-on-pressure 回收 → k2 可写、k1 反被拒——护栏是
// 「挡新 key」的护栏，不是把表锁死的闸。
func TestRateLimitMiddleware_MaxEntries_EvictionReopensTable(t *testing.T) {
	rec, restore := installRLCaptureLogger(t)
	defer restore()

	key := "k1"
	h := RateLimitMiddleware(
		WithRateLimit(100, 200),
		WithRateLimitMaxEntries(1),
		WithLimiterTTL(20*time.Millisecond), // 短 TTL：回收走表满 sweep-on-pressure
		WithRateLimitKeyFunc(func(*app.RequestContext) string { return key }),
	)

	assert.DeepEqual(t, consts.StatusOK, rlRequest(h, "/api").Response.StatusCode())
	key = "k2"
	assert.DeepEqual(t, consts.StatusTooManyRequests, rlRequest(h, "/api").Response.StatusCode())

	// k1 空闲超 TTL（20ms）⇒ k2 的登记路径表满 sweep-on-pressure 先回收 k1。
	time.Sleep(60 * time.Millisecond)
	assert.DeepEqual(t, consts.StatusOK, rlRequest(h, "/api").Response.StatusCode())

	// 表又被 k2 占满：k1 此刻成了「未登记的新 key」⇒ 反被护栏拒绝——证明 k1
	// 确实被回收过（不是 key 复用蒙混过关）。
	key = "k1"
	assert.DeepEqual(t, consts.StatusTooManyRequests, rlRequest(h, "/api").Response.StatusCode())

	if out := rec.text(); strings.Contains(out, "max entries default guard triggered") {
		t.Fatal("显式配置的护栏不得触发缺省护栏首触告警")
	}
}

// TestRateLimitDefaultGuardNotice_OnceOnlyWhenDefaulted 钉住 #453 的缺省护栏
// 首触告警：只在激活位打开时打、同一实例只打一次；文案点名缺省上限与逃生口。
// 缺省护栏 100000 在用例时间窗内不可触达，故直接对 helper 单测（handler 内
// 的激活位接线由显式配置/WithLimiter 两个「不得打」的反向钉子合围）。
func TestRateLimitDefaultGuardNotice_OnceOnlyWhenDefaulted(t *testing.T) {
	rec, restore := installRLCaptureLogger(t)
	defer restore()

	keyed := ratelimit.NewKeyedLimiterOf[string](
		func() ratelimit.Limiter { return ratelimit.NewTokenBucket(rate.Limit(100), 200) },
		ratelimit.WithIdleTTL[string](time.Minute),
		ratelimit.WithMaxEntries[string](1),
	)
	defer func() { _ = keyed.Close(context.Background()) }()
	// 制造一次真实护栏触达（OverCapHits=1）：容量 1，第二个 key 被拒。
	_ = keyed.Allow("k1")
	_ = keyed.Allow("k2")
	if hits := keyed.OverCapHits(); hits != 1 {
		t.Fatalf("前置：应有一次护栏触达, OverCapHits=%d", hits)
	}

	var noticed atomic.Bool
	// 激活位关闭（显式配置 / WithLimiter 路径）：不得告警。
	noticeDefaultMaxEntriesOnce(context.Background(), false, &noticed, keyed)
	if strings.Contains(rec.text(), "max entries default guard triggered") {
		t.Fatal("激活位关闭不得打缺省护栏告警")
	}

	// 激活位打开（主构造器 + 未显式设置）：告警一次，文案点名缺省上限与逃生口。
	noticeDefaultMaxEntriesOnce(context.Background(), true, &noticed, keyed)
	out := rec.text()
	if !strings.Contains(out, "max entries default guard triggered") {
		t.Fatalf("缺省护栏首触应告警: %s", out)
	}
	if !strings.Contains(out, fmt.Sprintf("cap=%d", defaultRateLimitMaxEntries)) {
		t.Fatalf("告警应带缺省上限: %s", out)
	}
	if !strings.Contains(out, "WithRateLimitMaxEntries") {
		t.Fatalf("告警应点名逃生口（WithRateLimitMaxEntries）: %s", out)
	}

	// 第二次触达：同一实例只记一次（护栏逐请求拒绝，逐条告警会刷屏）。
	noticeDefaultMaxEntriesOnce(context.Background(), true, &noticed, keyed)
	if n := strings.Count(rec.text(), "max entries default guard triggered"); n != 1 {
		t.Fatalf("缺省护栏告警同一实例只记一次, got %d", n)
	}
}

// TestRateLimitMiddlewareWithLimiter_DefaultGuardNoticeNotWired 钉住 #453 的
// 边界：WithLimiter 路径的护栏属调用方自建的 keyed，缺省护栏首触告警恒不
// 激活——护栏触达只有逐请求的 over capacity 告警，没有「缺省护栏」告警
// （调用方自建时的上限是显式配置的，本仓无从判断缺省与否）。
func TestRateLimitMiddlewareWithLimiter_DefaultGuardNoticeNotWired(t *testing.T) {
	rec, restore := installRLCaptureLogger(t)
	defer restore()

	keyed := ratelimit.NewKeyedLimiterOf[string](
		func() ratelimit.Limiter { return ratelimit.NewTokenBucket(rate.Limit(100), 200) },
		ratelimit.WithIdleTTL[string](time.Minute),
		ratelimit.WithMaxEntries[string](1),
	)
	defer func() { _ = keyed.Close(context.Background()) }()

	key := "k1"
	h := RateLimitMiddlewareWithLimiter(keyed,
		WithRateLimitKeyFunc(func(*app.RequestContext) string { return key }),
	)
	assert.DeepEqual(t, consts.StatusOK, rlRequest(h, "/api").Response.StatusCode())
	key = "k2"
	assert.DeepEqual(t, consts.StatusTooManyRequests, rlRequest(h, "/api").Response.StatusCode())

	out := rec.text()
	if !strings.Contains(out, "over capacity guard rejected new key") {
		t.Fatalf("护栏拒绝应有逐请求 over capacity 告警: %s", out)
	}
	if strings.Contains(out, "max entries default guard triggered") {
		t.Fatal("WithLimiter 路径不得打缺省护栏首触告警（护栏属调用方自建 keyed）")
	}
}
