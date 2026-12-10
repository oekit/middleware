package chainmw

// audit_p2_p3_reporter_test.go 是对抗审计 P2-1/P3-1/P3-2 的收口钉子：
//   - P2-1：预算必须对 reporter 的 ctx 可见（派生 deadline），ctx-aware 后端
//     在预算耗尽时被取消，不再出现「挂死 reporter ⇒ 每个 panic 泄漏 1 条
//     goroutine」的无界积累；
//   - P3-1：WithRecoveryReporterBudget(0) 的回落缺省在**构造期**兑现——
//     reporter_timeout 日志字段打印生效值 1s，而非原始配置值 0s；
//   - P3-2：预算耗尽放弃后钩子**才** panic 的载荷经 onDiscard 就地补记
//     reporter_panic——慢炸形态的信号不再静默丢失。

import (
	"context"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oekit/core/chain"
	"github.com/oekit/logx"
)

// TestAuditP2_BudgetCancelsReporterCtx 钉住两点：① reporter 收到的 ctx 带
// 预算 deadline；② ctx-aware（等 ctx.Done）的 reporter 在预算耗尽后退出，
// goroutine 计数回落基线（无 1:1 积累）。
func TestAuditP2_BudgetCancelsReporterCtx(t *testing.T) {
	rec := &captureLogger{}
	var gotDeadline time.Time
	var gotOK bool
	gate := make(chan struct{})
	report := func(ctx context.Context, _ any, _ error) {
		dl, ok := ctx.Deadline()
		gotDeadline, gotOK = dl, ok
		<-ctx.Done() // ctx-aware 后端：预算耗尽即退出
		close(gate)
	}
	h := chainFinalizeWithReporter(t, rec, report, 80*time.Millisecond)

	before := runtime.NumGoroutine()
	h(context.Background(), "req")
	if !gotOK {
		t.Fatal("reporter ctx 应带预算 deadline（P2-1），got ok=false")
	}
	if d := time.Until(gotDeadline); d > 80*time.Millisecond {
		t.Fatalf("reporter ctx deadline 距今 %v，应 ≤ 预算 80ms", d)
	}
	select {
	case <-gate:
	case <-time.After(2 * time.Second):
		t.Fatal("预算耗尽后 ctx-aware reporter 未被取消（P2-1 失守）")
	}
	// 放弃路径不积累 goroutine：等后台 reporter 退出后计数应回到基线附近。
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= before+1 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("reporter goroutine 未回落：before=%d after=%d（P2-1 积累面）", before, runtime.NumGoroutine())
}

// TestAuditP3_1_ZeroBudgetLogsEffectiveDefault 钉住构造期归一：显式传 0 时
// 行为回落 1s，reporter_timeout 字段必须打印生效值 1s 而非原始配置 0s。
func TestAuditP3_1_ZeroBudgetLogsEffectiveDefault(t *testing.T) {
	rec := &captureLogger{}
	report := func(ctx context.Context, _ any, _ error) {
		<-ctx.Done() // 挂到预算耗尽
	}
	h := chainFinalizeWithReporter(t, rec, report, 0)
	h(context.Background(), "req")
	out := rec.text()
	if !strings.Contains(out, "reporter_timeout") {
		t.Fatal("缺 reporter_timeout 痕迹")
	}
	if !strings.Contains(out, "reporter_timeout=1s") {
		t.Fatalf("reporter_timeout 应打印生效缺省 1s（构造期归一），got: %s", out)
	}
	if strings.Contains(out, "reporter_timeout=0s") {
		t.Fatalf("reporter_timeout 不应打印原始配置 0s: %s", out)
	}
}

// signalPanicLogger 包装 captureLogger：仅拦截 CtxError——reporter_panic
// 补记发生在 reporter goroutine（与测试读并发），补记写完内层后 close hit，
// 测试收到信号再读即与全部写入构成 happens-before（-race 干净）。其余方法
// 经嵌入的 logx.Logger 接口委托内层。
type signalPanicLogger struct {
	logx.Logger
	inner   *captureLogger
	writeMu sync.Mutex // 两条 CtxError 写入分属请求/reporter 两个 goroutine，写入间无天然边，用锁建立
	hit     chan struct{}
	once    sync.Once
}

func (s *signalPanicLogger) CtxError(ctx context.Context, msg string, kvs ...any) {
	s.writeMu.Lock()
	s.inner.CtxError(ctx, msg, kvs...)
	s.writeMu.Unlock()
	if msg == reporterPanicMessage {
		s.once.Do(func() { close(s.hit) })
	}
}

// TestAuditP3_2_LateReporterPanicStillLogged 钉住慢炸形态：预算 50ms 内
// reporter 未返回（已按超时放弃），150ms 后 reporter panic——reporter_panic
// 信号必须经 onDiscard 就地补记，不再静默丢进无人读的缓冲。
func TestAuditP3_2_LateReporterPanicStillLogged(t *testing.T) {
	rec := &captureLogger{}
	sl := &signalPanicLogger{Logger: rec, inner: rec, hit: make(chan struct{})}
	report := func(ctx context.Context, _ any, _ error) {
		time.Sleep(150 * time.Millisecond) // 超过 50ms 预算
		panic("late boom in slow reporter")
	}
	h := chainFinalizeWithReporter(t, sl, report, 50*time.Millisecond)
	h(context.Background(), "req")
	select {
	case <-sl.hit:
	case <-time.After(2 * time.Second):
		t.Fatalf("慢炸 reporter_panic 信号丢失（P3-2）：%s", rec.text())
	}
	out := rec.text()
	if !strings.Contains(out, "reporter_timeout") {
		t.Fatal("缺 reporter_timeout 痕迹（超时路径未走）")
	}
	if !strings.Contains(out, "reporter_panic") || !strings.Contains(out, "late boom") {
		t.Fatalf("补记缺 reporter_panic/载荷：%s", out)
	}
}

// --- 测试基建 ---

func chainFinalizeWithReporter(t *testing.T, rec logx.Logger, report func(context.Context, any, error), budget time.Duration) func(context.Context, any) (any, error) {
	t.Helper()
	return chain.Finalize(func(ctx context.Context, req any) (any, error) {
		panic("boom")
	}, Recovery(
		WithRecoveryLogger(rec),
		WithRecoveryReporter(func(ctx context.Context, _ any, pv *chain.PanicError) {
			report(ctx, nil, nil)
		}),
		WithRecoveryReporterBudget(budget),
	))
}
