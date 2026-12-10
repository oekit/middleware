package chainmw

import (
	"sync"
	"time"

	"github.com/oekit/concurrency/async"
)

// defaultReporterBudget 是上报钩子的缺省时间预算（#406）。
//
// 取 1s 的理由：监控上报（Sentry/Datadog 导出器）的正常耗时在毫秒级，1s 已是
// 三个数量级的余量；再大只会让挂起的上报后端把请求路径拖得更久（每个 panic
// 请求都要等它返回才能写出 500）。可经 WithRecoveryReporterBudget 调整。
const defaultReporterBudget = time.Second

// reporterOutcome 是一次上报尝试的结果载荷。
type reporterOutcome struct {
	// panicked 表示上报钩子自身 panic（已被隔离，原始 panic 未逃逸）。
	panicked bool
	// value 是 panic 的原始值（panicked 为 true 时有效）。
	value any
}

// runReporterBounded 在 panic 隔离 + 时间预算下执行 report。
//
// 语义：
//   - report 在预算内返回 ⇒ completed=true；
//   - report 自身 panic ⇒ 被隔离（panic 不逃逸、不打挂进程），completed=true，
//     panic 载荷随 outcome 回传——由调用方按既有口径记 reporter_panic 日志；
//   - 预算耗尽 ⇒ completed=false，本次上报被**放弃**（钩子可能仍在后台跑完，
//     但不再被等待），调用方据此记 reporter_timeout 日志。
//
// 隔离与等待分离的原因：panic 发生在钩子所在的 goroutine 内，必须在那里
// recover 住（否则进程被打挂）；而「日志写在哪、何时写」必须回到请求 goroutine
// ⇒ panic 载荷经 channel 回传，请求 goroutine 收到后再写日志——保证「先上报、
// 后打日志」的顺序契约（#138）在两条路径上都逐字不变。
//
// ⚠️ **本地副本**：本函数是 core/chain.RunReporter 的本地副本——core/chain#311
// 的同波修复会导出共享原语
// chain.RunReporter(report func(), budget time.Duration) (completed bool)，
// 但 core 尚未发版 ⇒ 引用未发布的 core API 会编译失败。故本仓先自带一份（形状
// 与 core 版一致：同样的 report/budget 入参、同样的 completed 出口），core
// 发版后由编排方收敛两端（把本函数替换为 chain.RunReporter 调用即可）。
//
// 有意差异：core 版只回 completed（core 是零依赖契约包，没有日志面可记上报
// 失败）；本版额外回传 panic 载荷 + onDiscard 回调——本包要保留既有
// reporter_panic 日志输出（隔离 + 记日志 + 丢弃本次上报），且超时放弃路径下
// 钩子**之后**才 panic 的载荷经 onDiscard 就地补记（审计 P3-2：慢炸形态的
// reporter_panic 信号不静默丢失）。
func runReporterBounded(report func(), budget time.Duration, onDiscard func(reporterOutcome)) (completed bool, out reporterOutcome) {
	if budget <= 0 {
		budget = defaultReporterBudget
	}
	// 无缓冲 channel + abandoned 关闭信号（审计 P3-2 收口）：调用方超时
	// 放弃时 abandon() 关闭信号，钩子 goroutine 的回传 select 落到
	// abandoned 分支——「钩子在放弃**之后**才 panic」的载荷经 onDiscard
	// 就地补记，不再静默丢进无人读的缓冲（慢炸形态的 reporter_panic 信号
	// 零痕迹）。两通道同时就绪时取值随机，但任一路径均安全（completed=true
	// 带载荷，或超时 + onDiscard 补记）。
	ch := make(chan reporterOutcome)
	abandoned := make(chan struct{})
	var abandonOnce sync.Once
	abandon := func() { abandonOnce.Do(func() { close(abandoned) }) }
	// 不用裸 go func（本仓硬规则）：async.GoSafeLabeled 提供 panic 收编与任务标签。
	async.GoSafeLabeled("chainmw.recovery.reporter", func() {
		o := reporterOutcome{}
		defer func() {
			if rp := recover(); rp != nil {
				o.panicked = true
				o.value = rp
			}
			select {
			case ch <- o:
			case <-abandoned:
				if onDiscard != nil {
					onDiscard(o)
				}
			}
		}()
		report()
	})
	timer := time.NewTimer(budget)
	defer timer.Stop()
	select {
	case o := <-ch:
		return true, o
	case <-timer.C:
		abandon()
		return false, reporterOutcome{}
	}
}
