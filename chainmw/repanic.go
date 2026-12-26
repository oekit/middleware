package chainmw

import (
	"fmt"
	"runtime/debug"
)

// repanicCarrier 是「带栈重抛」的 panic 载体（#479）：恢复点（AccessLog /
// AuditLog / Shedding 等）在 recover() 之后不能裸 panic(r)——那会让 panic
// 在中间件包装帧上重新开始，原发 handler 帧已弹栈，外层 Recovery 采集到的
// stack 只剩库自身的管道帧（日志与 SentryReporter 上报的 stack 丢失崩溃点）。
//
// 载体携带原始 panic 值与恢复点采集的原始栈（debug.Stack() 在 recover 的
// defer 中执行时原发帧仍在栈上），由外层 chainmw.Recovery 还原后写日志/上报。
type repanicCarrier struct {
	value any
	stack []byte
}

// Error 让载体在 fmt.Errorf("panic: %v", r) 等日志格式化下与裸 panic 值同形
// （AccessLog 记录的 Err 摘要文案保持 "panic: <原值>"）。
func (c *repanicCarrier) Error() string {
	return fmt.Sprintf("%v", c.value)
}

// String 同 Error，保证 %s / %v 输出原值文本。
func (c *repanicCarrier) String() string {
	return c.Error()
}

// Unwrap 返回原值中的 error（原值是 error 时）：errors.Is/As 可穿透载体。
func (c *repanicCarrier) Unwrap() error {
	if err, ok := c.value.(error); ok {
		return err
	}
	return nil
}

// Repanic 在恢复点按原值重抛并保留 panic 发生时的原始堆栈（#479）。
//
// r 是当前 recover() 的返回值。恢复点应在完成记录/观测后调用本函数代替
// 裸 panic(r)：原始栈（含 panic 原发 handler 帧）随载体传递给外层
// chainmw.Recovery，由其写入日志与上报钩子（WithRecoveryReporter 的 stack
// 参数）。r 已是本载体（链上更内层恢复点已采集）时原样传递，保留最先、
// 最完整的原始栈。
//
// 外层非 chainmw.Recovery 的 recover 可用 UnwrapRepanic 取回原值与原始栈；
// 未识别的外层 recover 拿到的是实现 error/Stringer 的载体（文本与原值一致）。
func Repanic(r any) {
	RepanicWithStack(r, debug.Stack())
}

// RepanicWithStack 同 Repanic，但使用调用方在恢复点紧接 recover() 采集的
// 原始栈——栈采集必须紧跟 recover()（恢复点后续的日志/sink 等调用之后
// debug.Stack 可能已看不到 panic 原发帧）。
func RepanicWithStack(r any, stack []byte) {
	if c, ok := r.(*repanicCarrier); ok {
		panic(c)
	}
	panic(&repanicCarrier{value: r, stack: stack})
}

// UnwrapRepanic 从 Repanic 重抛的载体还原原始 panic 值与恢复点采集的原始栈。
// r 不是 Repanic 载体时返回 (r, nil, false)。
func UnwrapRepanic(r any) (value any, stack []byte, ok bool) {
	if c, ok := r.(*repanicCarrier); ok && c != nil {
		return c.value, c.stack, true
	}
	return r, nil, false
}
