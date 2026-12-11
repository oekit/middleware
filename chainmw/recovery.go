package chainmw

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"time"

	"github.com/oekit/concurrency/async"
	"github.com/oekit/core/chain"
	"github.com/oekit/logx"
	pkgerrors "github.com/oekit/pkg/errors"
)

var recoveryLog = logx.Delegating("chainmw-recovery")

// panic 日志文案。根包 mw 的 RecoveryMiddleware 薄壳经 WithRecoveryLogger/
// WithRecoveryLogFields 复用本内核时依赖这两个常量保持既有日志输出不变。
const (
	panicLogMessage      = "[panic] recovered"
	reporterPanicMessage = "[panic] panic reporter panicked; report dropped"
	// reporterTimeoutMessage 是上报超时丢弃的日志文案（#406）。
	reporterTimeoutMessage = "[panic] panic reporter timed out; report dropped"
)

// RecoveryOption 配置 Recovery 中间件。
type RecoveryOption func(*recoveryConfig)

type recoveryConfig struct {
	logger   logx.Logger
	fields   func(ctx context.Context, req any, pv *chain.PanicError) []any
	reporter func(ctx context.Context, req any, pv *chain.PanicError)
	// reporterBudget 是上报钩子的时间预算（#406，缺省 defaultReporterBudget）。
	reporterBudget time.Duration
}

// WithRecoveryReporterBudget 设置上报钩子的时间预算（#406）。
//
// 钩子在请求 goroutine 内执行时，挂起的上报后端会让每个 panic 请求都等它
// 返回才能写出 500 ⇒ 上报从观测面劣化成故障放大器。本选项给钩子一个时间
// 上界：超过预算即**放弃本次上报**（钩子可能仍在后台跑完，但不再被等待），
// 并记一条 reporter_timeout 日志（component=chainmw-recovery）。
//
// 缺省 1s（见 defaultReporterBudget）；d <= 0 回落缺省。
//
// ⚠️ 正常（快速）上报的行为**完全不变**：仍在请求 goroutine 内「先上报、
// 后打日志」完成，顺序、隔离与日志输出与本选项引入前逐字一致。
//
// 用法:
//
//	chainmw.Recovery(chainmw.WithRecoveryReporterBudget(2 * time.Second))
func WithRecoveryReporterBudget(d time.Duration) RecoveryOption {
	return func(c *recoveryConfig) { c.reporterBudget = d }
}

// WithRecoveryLogger 注入 logger（默认 logx.Delegating("chainmw-recovery")）。
// 日志经 Ctx* 方法输出，自动携带 trace_id。
func WithRecoveryLogger(l logx.Logger) RecoveryOption {
	return func(c *recoveryConfig) { c.logger = l }
}

// WithRecoveryReporter 注入监控上报钩子（sentry/datadog 等业务适配器）。
//
// 钩子在 panic 隔离下调用：钩子内部 panic 被捕获并记 Error 日志
// （reporter_panic/original_panic 字段）、本次上报被丢弃，不影响原始
// panic 的日志与错误返回——第三方监控 SDK 恰是最可能 panic 的代码
// （先例：根包 mw.RecoveryMiddleware 的 safeReport，2026-09-05 复审修复）。
//
// ⚠️ 钩子还受**时间预算**约束（#406，缺省 1s，见
// WithRecoveryReporterBudget）：钩子超过预算仍未返回 ⇒ 本次上报被放弃 + 记
// reporter_timeout 日志。慢上报后端不得拖住请求路径（每个 panic 请求都要等
// 它返回才能写出 500 ⇒ 上报从观测面劣化成故障放大器）。正常（快速）上报的
// 顺序、隔离与日志输出逐字不变。
//
// ⚠️ 为实现有界等待，钩子在**独立 goroutine** 内执行 ⇒ 钩子实现不要与
// 请求路径共享可变状态（并发写同一变量会被 -race 判红）。
//
// 与 core/chain.WithPanicReporter 的差异：本钩子带 logx 日志与 panic 隔离，
// 且参数为 *chain.PanicError（与 Recovery 的错误返回类型一致）。下游以
// *chain.PanicError 返回时收到的是**原指针**；以 async/pkg 收编载体返回时
// 收到的是适配副本（Value/Stack 保留，见 asPanicError）。
func WithRecoveryReporter(fn func(ctx context.Context, req any, pv *chain.PanicError)) RecoveryOption {
	return func(c *recoveryConfig) { c.reporter = fn }
}

// WithRecoveryLogFields 自定义 panic 日志字段构建器（返回键值对序列，顺序
// 即输出顺序；默认字段 panic/stack/kind/op）。框架桥接层用此注入框架特有
// 字段——如根包 mw 薄壳注入 method/path 保持既有日志格式。
func WithRecoveryLogFields(fn func(ctx context.Context, req any, pv *chain.PanicError) []any) RecoveryOption {
	return func(c *recoveryConfig) { c.fields = fn }
}

// Recovery 返回 panic 恢复中间件（transport 无关内核）。
//
// 行为：下游 panic 被捕获为 *chain.PanicError → 经 panic 隔离的监控钩子
// 上报 → 记 Error 日志 → 以错误返回（链不中断）。上报钩子带**时间预算**
// （#406，缺省 1s）：挂起的上报后端被放弃并记 reporter_timeout 日志，不得
// 拖住请求路径（500 写不出的那段时间）。上报先于日志（#138）：
// 日志路径自身出问题时上报钩子已经执行。下游**以 panic 收编载体形式返回**
// （例如链上内层的 core/chain.Timeout 已把 panic 收编成错误再上抛、业务
// handler 透传 async.RunSafe* 的收编结果）走同一上报+日志口径，与「直接
// panic」的路径一致：判定经 asPanicError（errors.As，%w 包装不丢，
// #331/core#194），覆盖 *chain.PanicError / *pkgerrors.PanicError /
// *async.PanicError 三个 org 载体——后两者适配成 *chain.PanicError 供钩子
// 消费，err 本体原样透传。响应转换由调用方的错误出口
// 负责（hertz/chainmw.Wrap 的 WithOnError/默认 mw.Fail、kitex 侧透传给
// kitex 错误处理）。
//
// 上报与日志两条路径均在 panic 隔离下执行（#138）：panic 值自身是 Error()
// 会炸的 error、字段构建器或 logger/上报钩子再 panic 时，recovery 自身绝
// 不能被打挂——否则上报静默丢失、错误返回丢失，panic 逃出 transport 层
// （hertz 无默认 PanicHandler ⇒ 连接冲垮）。
//
// 与 core/chain.Recovery 的关系：捕获/转换语义一致（含「以 *PanicError
// 返回」这条上报路径）；本实现叠加 logx 日志与上报/日志 panic 隔离，且
// 返回路径额外覆盖 async/pkg 两个收编载体（core/chain 维持 stdlib-only
// 依赖面只认自己的 *PanicError——给 core 拉进 pkg/concurrency 换跨载体
// 统一代价过大，收敛在本包这层），为
// 「一份逻辑两端跑」的内核（根包 mw 的 Hertz 栈与 kitex 经 ToKitex 桥接均
// 复用本实现）。注：内外两层都是本中间件嵌套时，*PanicError 返回路径会双记
// 日志/双上报——core/chain.Recovery 同样如此，保持与 core 语义一致优先。
//
// 用法：
//
//	h := chain.Finalize(terminal,
//	    chainmw.Recovery(chainmw.WithRecoveryReporter(reportPanic)),
//	    chainmw.AccessLog(),
//	)
//
// 无 transport 上下文时 kind/op 记 "-"。
func Recovery(opts ...RecoveryOption) chain.Middleware {
	// 上报钩子缺省时间预算（#406）：慢 reporter 不得拖住请求路径。
	cfg := &recoveryConfig{logger: recoveryLog, reporterBudget: defaultReporterBudget}
	for _, opt := range opts {
		opt(cfg)
	}
	// 预算构造期归一（审计 P3-1 收口）：WithRecoveryReporterBudget(d<=0)
	// 的「回落缺省」承诺此前只在 runReporterBounded 内兑现，生效值 1s 与
	// reporter_timeout 日志字段打印的原始配置值（如 0s）失真。归一后 cfg
	// 里的值恒为生效值，日志字段如实；runReporterBounded 内的兜底保留为
	// 双保险。
	if cfg.reporterBudget <= 0 {
		cfg.reporterBudget = defaultReporterBudget
	}
	return func(next chain.Handler) chain.Handler {
		return func(ctx context.Context, req any) (resp any, err error) {
			defer func() {
				if r := recover(); r != nil {
					pv := &chain.PanicError{Value: r, Stack: string(debug.Stack())}
					// 先上报、后打日志（#138）：日志路径出问题时上报钩子已执行。
					cfg.reportIsolated(ctx, req, pv)
					cfg.logPanic(ctx, req, pv, "")
					resp, err = nil, pv
				}
			}()
			resp, err = next(ctx, req)
			// 下游以 panic 收编载体 **形式返回**（例如下游中间的 Timeout 已把
			// panic 收编成错误再往上抛、业务 handler 透传 async.RunSafe* 的
			// 收编结果）⇒ 同样走日志与上报钩子，与「直接 panic」的路径口径
			// 一致（对齐 core/chain.Recovery 的第二条上报路径；否则这类
			// panic 不进 Sentry 等上报、连 [panic] recovered 日志都没有——
			// 带日志的实现反而在该路径零观测，#123）。#331：判定必须
			// errors.As（core#194 同病灶）且覆盖 org 三个收编载体，见
			// asPanicError。
			if pe, task := asPanicError(err); pe != nil {
				cfg.reportIsolated(ctx, req, pe)
				cfg.logPanic(ctx, req, pe, task)
			}
			return resp, err
		}
	}
}

// panicSafeText panic 安全地把任意值转成可打印文本：值自身的 Error()/格式化
// 再 panic（evil error 形态，#138）也不逃逸，降级为类型名描述。
func panicSafeText(v any) (s string) {
	defer func() {
		if recover() != nil {
			s = fmt.Sprintf("<unprintable %T>", v)
		}
	}()
	return fmt.Sprintf("%v", v)
}

// logIsolatedPanic 输出隔离路径的兜底日志（panicKey 区分 reporter_panic /
// logger_panic）。日志后端再 panic 时只能吞掉（已无处可记）——绝不让兜底
// 日志把 recovery 自身打穿（#138）。字段值一律经 panicSafeText：
// original_panic 可能是 Error() 会炸的 evil error，裸塞进 kv 会在日志后端
// 格式化时再次 panic。
func (c *recoveryConfig) logIsolatedPanic(ctx context.Context, msg, panicKey string, isolatedPanic any, pv *chain.PanicError) {
	func() {
		defer func() { _ = recover() }()
		c.logger.CtxError(ctx, msg,
			panicKey, panicSafeText(isolatedPanic),
			"original_panic", panicSafeText(pv.Value),
		)
	}()
}

// logPanic 输出 panic 日志（panic 隔离，#138）。字段顺序：自定义构建器优先；
// 默认 panic/stack/kind/op（无 transport 上下文时 kind/op 为 "-"）。
// task 非空（下游返回的是 async.Labeled 收编载体，经 asPanicError 适配）时
// 末尾追加 task 字段回显——async 的 Task 标签在适配成 *chain.PanicError 后
// 只剩这一处可观测面（#331）；自定义构建器看不到 Task，同样在此补挂。
func (c *recoveryConfig) logPanic(ctx context.Context, req any, pv *chain.PanicError, task string) {
	// 与 reportIsolated 同款隔离：panic 值是 Error() 会炸的 error 时，把
	// pv.Value 塞进 kv 交给日志后端（slog logValue 直接调 err.Error()）就会
	// 二次 panic；字段构建器、logger 后端同样可能炸。隔离保证日志路径永远
	// 不会把 recovery 自身打挂（上报与错误返回已在其之前完成，#138）。
	defer func() {
		if rp := recover(); rp != nil {
			c.logIsolatedPanic(ctx, panicLogMessage, "logger_panic", rp, pv)
		}
	}()
	var kvs []any
	if c.fields != nil {
		kvs = c.fields(ctx, req, pv)
	} else {
		kind, op := transportInfo(ctx)
		kvs = []any{"panic", pv.Value, "stack", pv.Stack, "kind", kind, "op", op}
	}
	if task != "" {
		kvs = append(kvs, "task", task)
	}
	c.logger.CtxError(ctx, panicLogMessage, kvs...)
}

// asPanicError 把下游以 error 形式返回的 panic 收编载体统一成
// *chain.PanicError（上报/日志钩子的固定参数形态），并回传任务标签
// （仅 async.Labeled 变体非空）。返回 (nil, "") 表示 err 不是 panic 错误，
// 普通业务错误不触发上报/日志。
//
// #331 / core#194：判定必须 errors.As 而非精确断言 err.(*chain.PanicError)
// ——被任何一层 %w 包装（中间件再包、Timeout 收编后再 wrap）精确断言就
// 静默失效，上报钩子与日志整条漏掉。org 内三个收编载体逐一匹配：
//
//   - *chain.PanicError：本链原生载体，**原指针透传**（identity 不变，
//     既有调用方/测试依赖同一指针）；
//   - *pkgerrors.PanicError：org panic 收编单源（#381，errors.Recovered 产出）；
//   - *async.PanicError：concurrency 统一载体（RunSafe*/FanIn/singleflight），
//     额外携带 Task 标签。
//
// ⚠️ **分支顺序有约束**：async 分支必须排在 pkg 分支之前——concurrency v0.46.0
// 起 *async.PanicError 可被 errors.As 判成 *pkgerrors.PanicError（跨载体单向
// 互认，concurrency#470），pkg 分支在前会把 async 载体抢先适配掉、丢掉 Task
// 标签（日志丢 task= 回显）。
//
// 后两者是**适配**（复制 Value/Stack 进 *chain.PanicError 供钩子消费，
// Stack []byte → string）：返回给调用方的 err 本体不改、错误链不动，
// 调用方 errors.As 照旧直达原载体。
//
// 不做 type alias 统一（Option C）：core/chain.PanicError 的 Stack 是
// string、Error() 文案也不同，改 alias 波及 core/middleware/hertz/kitex/
// concurrency 五仓与下游字符串断言——适配层把破坏面收敛在本包内。
// 新增收编载体类型时在此追加一个 errors.As 分支即可。
func asPanicError(err error) (pe *chain.PanicError, task string) {
	if err == nil {
		return nil, ""
	}
	var chainPE *chain.PanicError
	if errors.As(err, &chainPE) {
		return chainPE, ""
	}
	// ⚠️ **async 分支必须排在 pkg 分支之前**（concurrency v0.46.0 起）：
	// *async.PanicError 新增了 As 方法，能被 errors.As 判成 *pkgerrors.PanicError
	// （跨载体单向互认，concurrency#470）⇒ pkg 分支排在前面会把 async 载体
	// 抢先吃掉，走不到带 Task 标签的适配分支 ⇒ 日志丢 task= 回显
	// （回归见 TestRecoveryReportsAsyncPanicErrorReturnPath）。
	// 反向不成立：pkg 载体没有指向 async 的 As ⇒ 纯 pkg 错误不会误入本分支。
	var asyncPE *async.PanicError
	if errors.As(err, &asyncPE) {
		return &chain.PanicError{Value: asyncPE.Value, Stack: string(asyncPE.Stack)}, asyncPE.Task
	}
	var pkgPE *pkgerrors.PanicError
	if errors.As(err, &pkgPE) {
		return &chain.PanicError{Value: pkgPE.Value, Stack: string(pkgPE.Stack)}, ""
	}
	return nil, ""
}

// reportIsolated 在 panic 隔离 + 时间预算下调用上报钩子（见
// WithRecoveryReporter / WithRecoveryReporterBudget）。
//
// 两条路径的日志口径与顺序与本预算引入前**逐字一致**：
//   - 钩子正常返回 ⇒ 无额外日志，直接进入「后打日志」阶段；
//   - 钩子自身 panic ⇒ 隔离 + 记 reporter_panic 日志（本次上报丢弃），
//     日志在请求 goroutine 内写 ⇒ 「先上报、后打日志」的顺序不变；
//   - 钩子超预算 ⇒ 本次上报被放弃 + 记 reporter_timeout 日志（新增信号面）。
func (c *recoveryConfig) reportIsolated(ctx context.Context, req any, pv *chain.PanicError) {
	if c.reporter == nil {
		return
	}
	// 预算对 ctx-aware 后端可见（审计 P2-1 收口）：reporter 收到的 ctx 派生
	// 预算 deadline——预算耗尽时请求 goroutine 放弃等待，本 defer cancel 同点
	// 触发，尊重 ctx 的上报后端（如带 ctx 的 http 调用）随之退出，不再出现
	// 「ctx-blind 挂死 reporter ⇒ 每个 panic 泄漏 1 条 goroutine」的无界积累。
	// ctx-blind 后端语义不变：钩子可能仍在后台跑完，仅不被等待。
	reportCtx, cancelReporterCtx := context.WithTimeout(ctx, c.reporterBudget)
	defer cancelReporterCtx()
	completed, out := runReporterBounded(func() {
		c.reporter(reportCtx, req, pv)
	}, c.reporterBudget, func(late reporterOutcome) {
		// 超时放弃后才 panic 的上报后端（审计 P3-2 收口）：调用方已按
		// reporter_timeout 放弃返回，reporter_panic 信号经本回调就地补记，
		// 慢炸形态不再静默丢信号。日志自身可能炸 ⇒ 沿用隔离口径。
		if late.panicked {
			defer func() { _ = recover() }()
			c.logIsolatedPanic(ctx, reporterPanicMessage, "reporter_panic", late.value, pv)
		}
	})
	if out.panicked {
		// 钩子自身 panic 的既有口径：隔离（panic 已在上报 goroutine 内被
		// recover）+ 记 reporter_panic 日志、本次上报被丢弃，不影响原始
		// panic 的日志与错误返回。
		c.logIsolatedPanic(ctx, reporterPanicMessage, "reporter_panic", out.value, pv)
	}
	if !completed {
		c.logReporterTimeout(ctx, pv)
	}
}

// logReporterTimeout 记上报超时日志（#406）：钩子超过时间预算仍未返回 ⇒
// 本次上报被放弃（不阻塞 500 写出），留下可见痕迹——否则「上报后端挂起」
// 这一形态在服务端零信号（只有客户端看到延迟）。
//
// 日志路径自身可能炸（#138 口径）⇒ 隔离后只吞掉，绝不让兜底日志把
// recovery 自身打穿。
func (c *recoveryConfig) logReporterTimeout(ctx context.Context, pv *chain.PanicError) {
	func() {
		defer func() { _ = recover() }()
		c.logger.CtxError(ctx, reporterTimeoutMessage,
			"reporter_timeout", c.reporterBudget.String(),
			"original_panic", panicSafeText(pv.Value),
		)
	}()
}
