// Package chainmw 提供 transport 感知的框架无关中间件（基于 core/chain）。
//
// 与根包 mw（Hertz app.HandlerFunc 栈）互补：本包中间件面向 core/chain
// 的 Handler 形态，经 core/transport 读写协议无关的传输信息（Kind/Operation/
// Header），可在 hertz、kitex、nns-endpoint 等形态间经桥接复用。根包 mw 的
// RecoveryMiddleware/AccessLogMiddleware 亦复用本包内核（#14，一份逻辑两端
// 跑）：Hertz 栈为薄壳，kitex 经 ToKitex 桥接同步获得同等能力。
//
// 用法：
//
//	h := chain.Finalize(terminal,
//	    chainmw.Recovery(chainmw.WithRecoveryReporter(reportPanic)),
//	    chainmw.AccessLog(),
//	    chainmw.MetadataPropagate("x-tenant-id"),
//	)
//
// 生命周期: Experimental
package chainmw

import (
	"context"
	"fmt"
	"runtime/debug"
	"strings"
	"time"

	"github.com/oekit/core/chain"
	"github.com/oekit/core/transport"
	"github.com/oekit/logx"
	"github.com/oekit/pkg/pathx"
)

var accessLog = logx.Delegating("chainmw-accesslog")

// transportInfo 从 transport 上下文读取 Kind/Operation（服务端优先，其次
// 客户端）；无上下文时返回 "-", "-"。
func transportInfo(ctx context.Context) (kind, op string) {
	kind, op = "-", "-"
	if tr, ok := transport.FromServerContext(ctx); ok {
		kind = string(tr.Kind())
		op = tr.Operation()
	} else if tr, ok := transport.FromClientContext(ctx); ok {
		kind = string(tr.Kind())
		op = tr.Operation()
	}
	return kind, op
}

// AccessRecord 是 AccessLog 单次请求的采集结果，供 WithLogFields 构建
// 自定义日志字段。Operation 已按脱敏前缀处理（SkipPaths 判定用原始值，
// 不受脱敏影响）。
type AccessRecord struct {
	// Kind 传输类型（http/grpc）；无 transport 上下文时 "-"。
	Kind string
	// Operation 操作标识（http 为请求 PATH），已脱敏。
	Operation string
	// Latency 下游处理耗时。
	Latency time.Duration
	// Err 下游返回的错误；Panic 为 true 时携带 panic 摘要（"panic: ..."）。
	Err error
	// Panic 为 true 表示本记录来自 panic 恢复点（#20）：中间件已记日志/喂 sink
	// 并向原 panic 重新抛出，交由外层 Recovery 处理。响应状态码在记录时点尚未
	// 写出——Hertz 薄壳按 Recovery 缺省 500 记（自定义 ErrorHandler 时以
	// Recovery 自身日志为准）。
	Panic bool
}

// AccessLogOption 配置 AccessLog 中间件。
type AccessLogOption func(*accessLogConfig)

// AccessSink 是访问记录的旁路消费者（落库 / 上报 / 统计），每条记录产出后
// 按注册顺序同步调用；SkipPaths 命中的请求不触发（跳过 = 不记录，日志与
// sink 口径一致）。返回 error 或 panic 都只记 Warn 日志、绝不影响主链路——
// 访问记录是旁路，落库失败不能把请求拖垮。
type AccessSink func(ctx context.Context, req any, rec AccessRecord) error

type accessLogConfig struct {
	logger  logx.Logger
	message string
	fields  func(ctx context.Context, req any, rec AccessRecord) []any
	skip    []string
	redact  []string
	sinks   []AccessSink
	silent  bool
}

// WithLogger 注入 logger（默认 logx.Delegating("chainmw-accesslog")）。
// 日志经 Ctx* 方法输出，自动携带 trace_id。nil（含 typed-nil）被忽略
// （保持默认 logger，middleware#510）。
func WithLogger(l logx.Logger) AccessLogOption {
	return func(c *accessLogConfig) {
		if !isNil(l) {
			c.logger = l
		}
	}
}

// WithLogMessage 自定义日志消息（默认 "access"）。
func WithLogMessage(msg string) AccessLogOption {
	return func(c *accessLogConfig) { c.message = msg }
}

// WithLogFields 自定义日志字段构建器（返回键值对序列，顺序即输出顺序；
// 默认字段 kind/op/cost）。框架桥接层用此注入框架特有字段——如根包 mw
// 薄壳注入 method/status/latency_ms/ip 保持既有日志格式。
func WithLogFields(fn func(ctx context.Context, req any, rec AccessRecord) []any) AccessLogOption {
	return func(c *accessLogConfig) { c.fields = fn }
}

// WithSkipPaths 设置跳过记录的 Operation 模式列表（支持 glob，按原始值
// 匹配、不受脱敏影响；http 侧即请求 PATH，如 "/metrics"、"/internal/**"）。
// 非法 pattern（filepath.ErrBadPattern）在 AccessLog 构造期 panic（fail-fast，
// #161）——匹配走的 pathx.MatchesPath 是宽松档，把 ErrBadPattern 吞成
// 「不匹配」：坏 glob 静默永不命中，「不落日志」的路径恢复落日志（含 token
// 段）且零信号。判据失效必须可区分，误配在启动期炸响而非运行期无声。
// 匹配走 pathx.MatchesPath（filepath.Match 语义 + "/**" 目录前缀分支）：
// `*` 是**单段**通配符，不跨 "/"——"/internal/*" 只命中一层直接子路径，
// 不命中 "/internal/db/query" 等嵌套路径；整棵子树用 "/internal/**"（#127，
// 漏跳静默无日志线索）。命中时下游照常执行、仅不记访问日志。
// 无 transport 上下文时不判定。
func WithSkipPaths(patterns ...string) AccessLogOption {
	return func(c *accessLogConfig) { c.skip = append(c.skip, patterns...) }
}

// WithRedactPathPrefixes 设置需要脱敏的 Operation 前缀列表。命中前缀的
// Operation 在日志中只保留前缀、其余替换为 "/***"（webhook/{token} 类
// 「URL 路径即凭证」路由的 token 不落日志，见根包 mw #12）。SkipPaths
// 判定不受脱敏影响。
func WithRedactPathPrefixes(prefixes ...string) AccessLogOption {
	return func(c *accessLogConfig) { c.redact = append(c.redact, prefixes...) }
}

// WithSink 追加访问记录旁路消费者（可多次调用，按注册顺序同步调用；
// 多个 sink 彼此隔离——前一个 panic 不影响后一个）。需要异步落库时在 sink
// 内自行入队：rec 是纯值可安全跨 goroutine 持有，req 则随框架生命周期
// （如 Hertz RequestContext 池化复用）不得逸出本次调用。
func WithSink(sink AccessSink) AccessLogOption {
	return func(c *accessLogConfig) {
		if sink != nil {
			c.sinks = append(c.sinks, sink)
		}
	}
}

// WithSilent 开启「只采不写」模式（#38）。
//
// 静默时本中间件不写任何日志：访问日志本身、以及 sink 失败/panic 的告警
// 日志都不写。采集行为完全不变——SkipPaths 判定、路径脱敏、耗时采集、
// sink 调用（时机与顺序不变）、panic 请求的记录产出与按原值重抛都照常。
//
// 适用于宿主自带 logger 输出同一份记录的场景：记录由 sink 或宿主自己的
// 采集逻辑产出，本中间件不再额外写一行，避免双写。与 WithLogger 注入的
// logger 叠加时静默优先（logger 仅用于 sink 告警，静默下也不写）。
func WithSilent() AccessLogOption {
	return func(c *accessLogConfig) { c.silent = true }
}

// runSink 隔离执行单个 sink：error 与 panic 都只记 Warn，不向调用方传播。
// 静默模式下不记 Warn（只采不写），但 panic 隔离与 error 吞掉照常——
// sink 的故障绝不能影响主链路。
func runSink(ctx context.Context, logger logx.Logger, sink AccessSink, req any, rec AccessRecord, silent bool) {
	defer func() {
		if r := recover(); r != nil {
			if !silent {
				logger.CtxWarn(ctx, "access sink panic", "op", rec.Operation, "panic", fmt.Sprint(r))
			}
		}
	}()
	if err := sink(ctx, req, rec); err != nil && !silent {
		logger.CtxWarn(ctx, "access sink failed", "op", rec.Operation, logx.ErrKey, err.Error())
	}
}

// AccessLog 返回访问日志中间件：从 transport 上下文读取 Kind/Operation，
// 记录耗时、错误与 panic。无 transport 上下文时相应字段记 "-"。日志写出后
// 依次调用 WithSink 注册的旁路消费者（隔离执行，不影响返回值）。
//
// # panic 请求同样产出记录（#20）
//
// 下游 panic 时本中间件在恢复点产出 AccessRecord{Panic: true, Err: panic 摘要}
// ——记日志、喂 sink——随后按原值重新抛出，交由外层 Recovery（或框架自身的
// recover 机制）处理。此前 panic 请求零访问记录，故障时段 access log 完全失明。
// 日志级别 Warn、字段经 WithLogFields 构建（Hertz 薄壳按 Recovery 缺省 500 记
// 状态码）。
//
// # 静默模式（#38）
//
// WithSilent 开启「只采不写」：不写任何日志（访问日志与 sink 告警都不写），
// 采集行为完全不变（SkipPaths / 脱敏 / sink / panic 记录与重抛照常）。
// 宿主自带 logger 输出同一份记录时用它避免双写。
func AccessLog(opts ...AccessLogOption) chain.Middleware {
	cfg := &accessLogConfig{logger: accessLog, message: "access"}
	for _, opt := range opts {
		opt(cfg)
	}
	// 构造期预检 SkipPaths glob 语法（#161，fail-fast，同 SheddingMiddleware
	// 阈值越界/RateLimit 缺配置 panic 的姿势）：pathx.MatchesPath 宽松档把
	// filepath.ErrBadPattern 吞成「不匹配」，一个坏 pattern 会让全部跳过判据
	// 静默失效——「不落日志」的路径恢复落日志（含原始 token 段）且零信号。
	// glob 预检收编 pathx.ValidateGlob 单源（#161 判据，四处手抄副本收敛）
	if err := pathx.ValidateGlob(cfg.skip...); err != nil {
		panic(fmt.Sprintf("chainmw.AccessLog: %v", err))
	}
	logger := cfg.logger
	return func(next chain.Handler) chain.Handler {
		return func(ctx context.Context, req any) (any, error) {
			kind, op := transportInfo(ctx)
			if len(cfg.skip) > 0 && op != "-" && pathx.MatchesPath(cfg.skip, op) {
				return next(ctx, req)
			}
			display := op
			if len(cfg.redact) > 0 {
				display = RedactPath(op, cfg.redact)
			}

			start := time.Now()
			var (
				resp       any
				err        error
				panicked   bool
				panicVal   any
				panicStack []byte
			)
			func() {
				defer func() {
					if r := recover(); r != nil {
						panicked, panicVal = true, r
						panicStack = debug.Stack() // 紧跟 recover 采集原始栈（#479）
						err = fmt.Errorf("panic: %v", r)
					}
				}()
				resp, err = next(ctx, req)
			}()
			rec := AccessRecord{Kind: kind, Operation: display, Latency: time.Since(start), Err: err, Panic: panicked}

			if !cfg.silent {
				var kvs []any
				if cfg.fields != nil {
					kvs = cfg.fields(ctx, req, rec)
				} else {
					kvs = []any{"kind", rec.Kind, "op", rec.Operation, "cost", rec.Latency.String()}
				}
				if rec.Err != nil {
					kvs = append(kvs, logx.ErrKey, rec.Err.Error())
					if rec.Panic {
						kvs = append(kvs, "panic", true)
					}
					logger.CtxWarn(ctx, cfg.message, kvs...)
				} else {
					logger.CtxInfo(ctx, cfg.message, kvs...)
				}
			}
			for _, sink := range cfg.sinks {
				runSink(ctx, logger, sink, req, rec, cfg.silent)
			}
			if panicked {
				RepanicWithStack(panicVal, panicStack) // 记录已产出，带原始栈按原值重抛交外层 Recovery（#479）
			}
			return resp, err
		}
	}
}

// RedactPath 命中任一前缀则保留前缀、其余替换为 "/***"；未命中原样返回。
// 前缀按字节匹配（"/alert" 也会命中 "/alert-x"，多脱敏无副作用）；前缀
// 恰好等于完整路径（len 相等）视为无敏感尾段，原样返回。
func RedactPath(path string, prefixes []string) string {
	for _, p := range prefixes {
		if p == "" || !strings.HasPrefix(path, p) || len(path) == len(p) {
			continue
		}
		return p + "/***"
	}
	return path
}
