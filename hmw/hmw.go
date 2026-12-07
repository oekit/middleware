// Package hmw 提供 trace_id 的 Hertz 中间件实现。
//
// 职责：
//   - 生成 trace_id 并注入 Hertz RequestContext 和标准 context.Context
//   - 提供从 RequestContext 提取 trace_id 的便捷函数
//
// 框架无关的核心定义（Key、HeaderKey、ContextWith）来自
// github.com/oekit/tracing/traceid，本包通过 import 复用。
//
// 生命周期: Stable
package hmw

import (
	"context"
	"fmt"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/hertz-contrib/requestid"
	"github.com/oekit/tracing/traceid"
)

// FromRequestContext 从 Hertz RequestContext 中提取 trace_id。
// trace_id 由 Middleware 注入到 RequestContext。
// 返回空字符串表示上下文中没有 trace_id（中间件未注册）。
func FromRequestContext(c *app.RequestContext) string {
	v, exists := c.Get(traceid.Key)
	if !exists {
		return ""
	}
	return fmt.Sprintf("%v", v)
}

// HMWOption 定制 hmw 中间件行为（函数选项，仓规 XxxOption 形态）。
type HMWOption func(*hmwOptions)

type hmwOptions struct {
	// idLength 是自生成 trace_id 的长度（缺省 traceid.IDLength=12；
	// W3C 平台口径可取 32）。
	idLength int
	// traceSource 非 nil 时为**链路权威来源**提取器（#366 span 优先桥）：
	// 返回 ok=true 的 ID 覆盖客户端头与自生成——典型注入
	// traceid.SpanTraceFromContext（OTel span 在场时 APM trace 优先），
	// 本包由此保持 otel-free（trace API 面归 traceid，R3 根依赖棘轮口径）。
	traceSource func(ctx context.Context) (string, bool)
}

func defaultHMWOptions() hmwOptions { return hmwOptions{idLength: traceid.IDLength} }

// WithIDLength 定制自生成 trace_id 的长度（#366）：缺省 12 位；≤0 取缺省；
// >traceid.MaxIDLength 由 traceid.NewIDWithLength 截到 64。
func WithIDLength(n int) HMWOption { return func(o *hmwOptions) { o.idLength = n } }

// WithTraceIDSource 注入链路权威 trace 提取器（#366 span 优先桥）：ok=true
// 时该 ID 覆盖客户端头与自生成，三处注入（响应头/RequestContext/标准
// context）一致落位。缺省 nil = 历史行为（客户端头 → 自生成），零破坏。
// OTel 场景注入 traceid.SpanTraceFromContext——「日志 trace_id 与 APM trace
// 对不上」的双轨断开就此闭合。
func WithTraceIDSource(fn func(ctx context.Context) (string, bool)) HMWOption {
	return func(o *hmwOptions) { o.traceSource = fn }
}

// Middleware 返回请求 ID 中间件链，负责 trace_id 的生成、透传与桥接。
//
// 采用社区标准实现 hertz-contrib/requestid 承载请求头透传流程，并附加一层
// 桥接，将生成的 ID 同步到 ekit 内部的两处存储，保证下游消费者零改动：
//   - Hertz RequestContext: c.Set(Key, ...)（供 FromRequestContext/health/version 读取）
//   - 标准 context.Context: traceid.ContextWith（供 logx.Ctx* / service 层 / NATS publisher 读取）
//
// 流程:
//  1. requestid.New — 读取请求头 traceid.HeaderKey，缺失则经 WithGenerator
//     调 traceid.NewID 生成 traceid.IDLength 位 ID，写入响应头
//  2. bridge — 读取 requestid 写入的 ID，同步注入 c.Set 与标准 context
//
// # 客户端 trace ID 白名单校验
//
// 客户端传入的 X-Trace-Id 经 validTraceID 白名单校验：非空、长度 ≤ 64、
// 字符集仅 [0-9a-zA-Z-]（本包生成 12 位纯十六进制——traceid.NewID 单一
// 真相源，#273 收敛；W3C trace-id 为 32 位十六进制，弹性接受字母数字
// 连字符格式；白名单防日志注入/ID 伪造关联）。
// 不在白名单的越界 ID（超长/任意字符/空）被静默丢弃并重新生成合法 ID，
// 三处注入（响应头 / RequestContext / 标准 context）保持一致，该请求 trace 链路不断。
//
// # 必须搭配 RecoveryMiddleware
//
// 本中间件只做 trace_id，不提供 panic 防护。Hertz 引擎级 recover 仅在
// PanicHandler 非 nil 时才挂 defer（hertz pkg/route/engine.go ServeHTTP：
// `if engine.PanicHandler != nil { defer engine.recv(ctx) }`，server.New
// 不设默认 PanicHandler），netpoll 的 onProcess/onRequest 亦无 recover
// （cloudwego/netpoll connection_onevent.go）——handler panic 会直接冲垮
// 连接甚至进程。自定义中间件栈必须包含 mw.RecoveryMiddleware（或
// mw.MinimalMiddleware / mw.DefaultMiddleware，均已内置）。
//
// 使用方式:
//
//	// 注册为最前置的中间件（在 ResponseMiddleware 之前）
//	h.Use(hmw.Middleware()...)
//	h.Use(mw.RecoveryMiddleware()) // 必须有：无 Recovery 的 panic = 断连/进程死
func Middleware() []app.HandlerFunc { return MiddlewareWith() }

// MiddlewareWith 按选项构造 trace_id 中间件链（#366）。零选项 = Middleware()
// 历史行为逐字不变；选项见 HMWOption。
func MiddlewareWith(opts ...HMWOption) []app.HandlerFunc {
	o := defaultHMWOptions()
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	gen := requestid.New(
		requestid.WithCustomHeaderStrKey(requestid.HeaderStrKey(traceid.HeaderKey)),
		requestid.WithGenerator(func(ctx context.Context, c *app.RequestContext) string {
			// ID 生成唯一入口：traceid.NewIDWithLength（trace_id 真相源，#273；
			// 长度可配 #366）。
			return traceid.NewIDWithLength(o.idLength)
		}),
	)

	bridge := func(ctx context.Context, c *app.RequestContext) {
		// 链路权威来源优先（#366 span 优先桥）：traceSource ok=true 时 span
		// trace 覆盖一切——APM 已给本请求定了 trace，客户端头/自生成都只能
		// 是它的影子。缺省 nil = 历史行为逐字保留。
		rid := ""
		if o.traceSource != nil {
			if id, ok := o.traceSource(ctx); ok {
				rid = id
			}
		}
		if rid == "" {
			// 直接从响应头读取 requestid 写入的 ID（避免依赖 requestid 包级全局变量）
			rid = c.Response.Header.Get(traceid.HeaderKey)
			if !validTraceID(rid) {
				// 客户端可控头：垃圾值（超长/任意字符）原样进响应头会撞 ID 伪造
				// 调用链关联、日志洪水。requestid 只在请求头"缺失"时生成，对
				// 非空垃圾值不兜底——这里直接替换为新生成的合法 ID 并补齐三处
				// 注入（c.Header 覆盖残留值），保证该请求 trace 链路不断。
				rid = traceid.NewIDWithLength(o.idLength)
			}
		}
		c.Header(traceid.HeaderKey, rid)
		c.Set(traceid.Key, rid)
		ctx = traceid.ContextWith(ctx, rid)
		c.Next(ctx)
	}

	return []app.HandlerFunc{gen, bridge}
}

// validTraceID 校验客户端提供的 trace ID：非空、长度上限 64，字符白名单
// [0-9a-zA-Z-]（本包生成 12 位纯十六进制——traceid.NewID 单一真相源，
// #273 收敛；W3C trace-id 为 32 位十六进制，弹性接受字母数字连字符格式；
// 白名单防日志注入/洪水）。
func validTraceID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, r := range id {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r == '-':
		default:
			return false
		}
	}
	return true
}
