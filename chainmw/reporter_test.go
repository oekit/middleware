package chainmw

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oekit/core/chain"
)

// 本文件覆盖 #406「panic 上报钩子无时间上界」：慢 reporter 不得拖住请求路径，
// 超时有可见痕迹，快速 reporter 的行为逐字不变。

// TestRecoveryReporterBudget 钉住 #406 的预算语义：
//   - 快速上报 ⇒ 行为与引入预算前逐字一致（先上报、后打日志；无超时日志）；
//   - 挂起的上报 ⇒ 请求路径不被拖住（panic 仍以 *chain.PanicError 返回，500
//     照常写出）+ 留 reporter_timeout 痕迹。
func TestRecoveryReporterBudget(t *testing.T) {
	cases := []struct {
		name        string
		budget      time.Duration
		hang        bool
		wantTimeout bool
		wantBudget  string
	}{
		{
			name:        "快速上报（缺省预算）",
			budget:      0,
			hang:        false,
			wantTimeout: false,
		},
		{
			name:        "挂起的上报（自定义短预算）",
			budget:      50 * time.Millisecond,
			hang:        true,
			wantTimeout: true,
			wantBudget:  "50ms",
		},
		{
			name:        "挂起的上报（缺省预算 1s）",
			budget:      0,
			hang:        true,
			wantTimeout: true,
			wantBudget:  "1s",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := &captureLogger{}
			release := make(chan struct{})
			// 顺序记录并发安全：上报钩子现在跑在独立 goroutine 内（#406 的
			// 有界等待要求），与请求路径并发 ⇒ 记录器必须自带锁。
			var mu sync.Mutex
			var order []string
			record := func(s string) {
				mu.Lock()
				order = append(order, s)
				mu.Unlock()
			}
			opts := []RecoveryOption{
				WithRecoveryLogger(rec),
				WithRecoveryReporter(func(_ context.Context, _ any, _ *chain.PanicError) {
					record("report")
					if tc.hang {
						<-release // 模拟挂起的上报后端
					}
				}),
				WithRecoveryLogFields(func(_ context.Context, _ any, _ *chain.PanicError) []any {
					record("log")
					return nil
				}),
			}
			if tc.budget > 0 {
				opts = append(opts, WithRecoveryReporterBudget(tc.budget))
			}
			h := chain.Finalize(func(ctx context.Context, req any) (any, error) {
				panic("boom")
			}, Recovery(opts...))
			// 让挂起的后台上报 goroutine 退出（测试收尾，不泄漏 goroutine）。
			defer close(release)

			start := time.Now()
			_, err := h(context.Background(), "req")
			elapsed := time.Since(start)

			var pv *chain.PanicError
			if !errors.As(err, &pv) {
				t.Fatalf("err = %v, want *chain.PanicError", err)
			}
			// 请求路径不得被挂起的 reporter 拖住。
			if elapsed > 3*time.Second {
				t.Fatalf("请求被 reporter 拖住: elapsed=%v", elapsed)
			}

			out := rec.text()
			if tc.wantTimeout {
				if !strings.Contains(out, "reporter_timeout") {
					t.Fatalf("缺 reporter_timeout 痕迹: %s", out)
				}
				if tc.wantBudget != "" && !strings.Contains(out, "reporter_timeout="+tc.wantBudget) {
					t.Fatalf("reporter_timeout 未带预算 %s: %s", tc.wantBudget, out)
				}
				if !strings.Contains(out, "[panic] recovered") {
					t.Fatalf("超时后 panic 日志仍须写出: %s", out)
				}
				return
			}

			// 快速上报：顺序与输出逐字不变（#138 契约）。
			mu.Lock()
			got := append([]string(nil), order...)
			mu.Unlock()
			if len(got) != 2 || got[0] != "report" || got[1] != "log" {
				t.Fatalf("execution order = %v, want [report log]", got)
			}
			if strings.Contains(out, "reporter_timeout") {
				t.Fatalf("快速上报不应有 reporter_timeout: %s", out)
			}
		})
	}
}

// TestRecoveryReporterPanicStillIsolated 回归：引入时间预算后，钩子自身 panic
// 的隔离与 reporter_panic 日志口径不变（panic 不逃逸、不打挂进程、日志文案与
// 字段逐字一致）。
func TestRecoveryReporterPanicStillIsolated(t *testing.T) {
	rec := &captureLogger{}
	h := chain.Finalize(func(ctx context.Context, req any) (any, error) {
		panic("biz panic")
	}, Recovery(
		WithRecoveryLogger(rec),
		WithRecoveryReporter(func(_ context.Context, _ any, _ *chain.PanicError) {
			panic("sentry sdk exploded")
		}),
	))

	_, err := h(context.Background(), "req")
	var pv *chain.PanicError
	if !errors.As(err, &pv) || pv.Value != "biz panic" {
		t.Fatalf("err = %v, want *chain.PanicError(biz panic)", err)
	}

	out := rec.text()
	if !strings.Contains(out, "report dropped") || !strings.Contains(out, "reporter_panic") {
		t.Fatalf("缺 reporter 隔离日志: %s", out)
	}
	if strings.Contains(out, "reporter_timeout") {
		t.Fatalf("快速 panic 的上报不应记超时: %s", out)
	}
}
