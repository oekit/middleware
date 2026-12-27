package mw

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/oekit/concurrency/ratelimit"
	"github.com/oekit/logx"
	"github.com/oekit/pkg/convert"
	"github.com/oekit/pkg/pathx"
	"golang.org/x/time/rate"
)

// rateLimitLog 带 component 属性的 scoped logger（平台契约 §3）。
var rateLimitLog = logx.Delegating("middleware-ratelimit")

// defaultRateLimitMaxEntries 是 MaxEntries 未显式设置时构造期回填的护栏缺省
// （#453）：自定义 KeyFunc 被刷时限流表无上限增长直到 TTL 清扫——清扫持全表
// 独占写锁遍历，大表下周期性卡全部 key 的快路径，护栏缺省收紧后该事故面有了
// 缺省底线。10 万 key 远超按 IP 分桶的稳态规模，又足以覆盖大 key 面业务；
// 显式 0 = 不限的逃生口保留（事故面自担，见 RateLimitOptions.MaxEntries）。
const defaultRateLimitMaxEntries = 100000

// RateLimitOptions 是限流中间件的配置。
type RateLimitOptions struct {
	// Rate 每秒允许的请求数。必填。
	Rate rate.Limit

	// Burst 突发容量。必填。
	Burst int

	// KeyFunc 从请求中提取限流 key。
	// 默认按 client IP 限流。
	KeyFunc func(c *app.RequestContext) string

	// LimiterTTL limiter 空闲过期时间，默认 10 分钟。
	// 内部 KeyedLimiter 会以 TTL/2 为间隔自动清理过期 limiter。
	LimiterTTL time.Duration

	// MaxEntries 限流表容量护栏上限（#404）：未显式设置时构造期回填护栏缺省
	// 100000（defaultRateLimitMaxEntries，#453）；显式 0 = 不限（逃生口保留
	// ——表无上限增长与清扫全表写锁的事故面自担）；n > 0 时表满后**未登记的
	// key** 被护栏拒绝（429），已登记 key 不受影响（换桶热更不被卡）。
	//
	// 为什么需要：自定义 KeyFunc（如从 header 取 API key）被刷时，限流表无上限
	// 增长直到 TTL 清扫——清扫持全表独占写锁遍历，大表下周期性卡全部 key 的
	// 快路径；且护栏拒绝与「配额耗尽」对外都是 429，无任何区分信号。
	//
	// 护栏上限来自回填缺省（未显式设置）时，首次触达护栏会记一条**一次性**的
	// WARN（点名逃生口：显式设置 WithRateLimitMaxEntries 调参、或传 0 关护栏）；
	// 显式配置的护栏不打该条（逐请求的 over capacity 告警已覆盖）。
	//
	// ⚠️ 仅主构造器 RateLimitMiddleware 生效（本字段由该构造器透传给 keyed 的
	// WithMaxEntries）；RateLimitMiddlewareWithLimiter 用的是调用方自建的
	// keyed，容量护栏由调用方在自建时自行配置。
	MaxEntries int

	// maxEntriesSet 内部位：MaxEntries 是否被显式设置——区分「未设置」与
	// 「显式 0」，未设置才回填护栏缺省，显式 0（不限）原样保留（#453）。
	maxEntriesSet bool

	// InvalidRateAction 决定 RateFunc 返回非法配额时的处置动作（#405）。
	// 缺省 RateLimitInvalidRatePanic（当场 panic，fail-fast，行为与本选项
	// 引入前逐字一致）；opt-in RateLimitInvalidRateReject 改为拒绝该请求
	// （503）+ 一条限频的作用域错误日志，不 panic。
	InvalidRateAction RateLimitInvalidRateAction

	// SkipPaths 豁免限流的路径模式列表（支持 glob，与 WithAccessLogSkipPaths
	// 同口径）。命中的请求整请求绕过限流：不占配额、不写限流响应头。
	// 用于 /ping /healthz /ready /metrics 等探活/监控路径——没有豁免口时
	// 健康检查会被业务流量的 429 误伤。
	//
	// 缺省语义（#137）：未显式传时用 mw.InfraPaths() 兜底（标准探活/监控
	// 端点不占配额，探针风暴不进限流计数）；显式传则**完全覆盖**缺省——
	// 不在显式清单内的路径（含 InfraPaths 里的）照常限流，不是
	// 「InfraPaths + 显式清单」的并集。
	//
	// ⚠️ glob 语义是 filepath.Match（pathx.MatchesPath）：`*` 单段不跨
	// "/"——"/health*" 只命中 /healthz 等同段路径，不命中 /health/deep
	// 等嵌套探活路径；子树豁免用 "/health/**"（"/**" 目录前缀跨层）。
	// 漏跳静默无日志线索（#127）。
	SkipPaths []string

	// Headers 是否输出限流响应头（默认关闭，保持既有消费方响应不变）。
	// 放行：X-RateLimit-Remaining；拒绝：Retry-After 与 X-RateLimit-Reset。
	// 数字全部读自 TokenBucket 的剩余配额出口（Tokens()/RetryAfter()）。
	Headers bool

	// OnReject 拒绝时的自定义响应钩子（业务需要统一错误体时用）。
	// retryAfter 是出口探测到的建议等待时长；钩子只负责写响应
	// （状态码/响应体/头），返回后由中间件 Abort 终止链路。
	// 为 nil 时走默认 ErrorResp(c, 429, "too many requests")。
	OnReject func(c *app.RequestContext, retryAfter time.Duration)

	// RateFunc 按请求解析本次配额（#396）——按 key 动态配额的入口。
	//
	// nil（缺省）⇒ 配额固定：走 WithRateLimit 设置的 Rate/Burst（既有行为，
	// 零改动）。
	//
	// 非 nil ⇒ 每次请求按本函数解析出的 (perMin, burst) 判定：perMin 是
	// 「每分钟请求数」，burst 是突发容量（0 ⇒ 取 perMin，即允许一整分钟的
	// 配额一次性突发）。令牌桶的每秒速率按 perMin/60 折算（不按整数秒取整
	// ——取整会让低配额档位的实际速率明显偏高）。
	//
	// 配额随请求变化即时生效（换桶语义）：(perMin, burst) 变了即换桶、不
	// 保留旧桶余量；没变即复用旧桶、保留余量（与 concurrency 速率热更同款）。
	//
	// 动态配额走 concurrency KeyedLimiterOf 的组合入口
	// AllowWithRateWithRetryAfter（concurrency#443）：速率热更判定与容量护栏
	// 判定在同一次锁内完成，容量护栏拒绝显式化为 overCap——消费方不必再靠
	// CurrentRate 反解「同速率已登记 vs 表满拒绝」的二义。
	//
	// ⚠️ **稳定性不变量**（#403）：对同一个限流 key，本函数解析出的配额必须
	// 稳定——要么配额档位本身就是 key 的组成部分（key 随档位变化），要么一个
	// key 稳定映射到唯一档位。
	//
	// 违反该不变量的形态是**错误用法**：默认 KeyFunc 按 RemoteAddr 去端口分桶
	// （见 defaultIPKey），同一 NAT 出口 IP 下的不同套餐用户共用一个 key ⇒
	// 每个请求都重新装一只**满桶**（换桶不保留余量）⇒ 限流被静默缴械：既不
	// 429，也不触发 OverCapHits/Evictions 任何信号——失效方向是**放松**，比
	// 拒绝更难发现。正确形态见 WithRateLimitRateFunc 的示例。
	//
	// ⚠️ **坏值后果**（#405）：本函数逐请求调用，解析失败（配置行缺失、配置键
	// 瞬时被删）时若把非法值（perMin <= 0 / burst < 0）透传出来，中间件会在
	// **该请求内 panic**——未挂 Recovery 的栈里 panic 直接冲垮连接（客户端
	// connection reset，无 500、无服务端日志）；挂了 Recovery 则是对该用户的
	// 持续 500 风暴。**本函数必须自行兜底坏值**（回退到保守配额，或自行拒绝
	// 该请求），不要把非法值透传给中间件。需要「中间件代为拒绝」的可选处置见
	// WithRateLimitInvalidRateAction（opt-in，缺省保持既有 panic 语义）。
	RateFunc func(c *app.RequestContext) (perMin int, burst int)
}

// RateLimitOption 配置 RateLimitMiddleware。
type RateLimitOption func(*RateLimitOptions)

// WithRateLimit 设置每秒允许的请求数与突发容量。
func WithRateLimit(r rate.Limit, burst int) RateLimitOption {
	return func(o *RateLimitOptions) {
		o.Rate = r
		o.Burst = burst
	}
}

// WithRateLimitKeyFunc 设置限流 key 提取函数。
func WithRateLimitKeyFunc(fn func(c *app.RequestContext) string) RateLimitOption {
	return func(o *RateLimitOptions) {
		o.KeyFunc = fn
	}
}

// WithLimiterTTL 设置 limiter 空闲过期时间。
func WithLimiterTTL(ttl time.Duration) RateLimitOption {
	return func(o *RateLimitOptions) {
		o.LimiterTTL = ttl
	}
}

// WithRateLimitMaxEntries 设置限流表容量护栏上限（#404）。
//
// 未调用本选项 ⇒ 构造期回填护栏缺省 100000（#453）：自定义 KeyFunc（如从
// header 取 API key）被刷时，限流表不再无上限增长——表满后**未登记的 key**
// 被护栏拒绝（429），已登记 key 不受影响（换桶热更不被卡——护栏只挡新 key）。
// 护栏拒绝与「配额耗尽」对外都是 429，故中间件会额外记一条 Warn 日志
// （component=middleware-ratelimit，"ratelimit over capacity guard rejected
// new key"）并带上 OverCapHits 计数，让运维能区分「表满」与「配额打满」；
// 缺省护栏首次触达还会多记一条**一次性**的 WARN，点名逃生口（见下）。
//
// 显式传值：
//   - n > 0：护栏上限取 n；
//   - n = 0：不限（逃生口保留，#453）——表随 key 数无上限增长直到 LimiterTTL
//     清扫，清扫持全表独占写锁遍历、大表下周期性卡全部 key 的快路径，该事故
//     面自担；显式 0 不触发缺省护栏的首触 WARN（护栏是你自己关的）。
//   - n < 0：构造期 panic（fail-fast，与本仓构造期口径一致）。
//
// ⚠️ 仅主构造器 RateLimitMiddleware 生效（本选项的容量护栏由该构造器透传
// 给 keyed 的 WithMaxEntries）；RateLimitMiddlewareWithLimiter 用的是调用方
// 自建的 keyed，容量护栏请在自建时用 ratelimit.WithMaxEntries 配置。
//
// 用法:
//
//	mw.RateLimitMiddleware(
//	    mw.WithRateLimit(100, 200),
//	    mw.WithRateLimitMaxEntries(10000), // 防 key 刷表
//	)
func WithRateLimitMaxEntries(n int) RateLimitOption {
	return func(o *RateLimitOptions) {
		o.MaxEntries = n
		o.maxEntriesSet = true
	}
}

// RateLimitInvalidRateAction 决定 RateFunc 返回非法配额时的处置动作（#405）。
type RateLimitInvalidRateAction int

const (
	// RateLimitInvalidRatePanic 缺省动作：非法配额当场 panic（fail-fast）——
	// 配置错误当场暴露，不静默退化成「永久全拒」（那会让线上流量被无声拦死）。
	// ⚠️ 该动作对**逐请求坏数据**是最坏形态：RateFunc 逐请求调用，配置行
	// 缺失/瞬时被删会让每个请求都 panic——未挂 Recovery 的栈里 panic 直接冲垮
	// 连接（客户端 connection reset，无 500、无服务端日志）。
	RateLimitInvalidRatePanic RateLimitInvalidRateAction = iota

	// RateLimitInvalidRateReject opt-in 动作：非法配额不 panic，改为拒绝该
	// 请求（503）+ 一条**限频**的作用域错误日志（同一中间件实例只记首次，
	// 不刷屏）。适合「配置源偶发缺行」形态：坏数据降级为拒绝，而不是把
	// 每个请求都变成一次断连。
	RateLimitInvalidRateReject
)

// WithRateLimitInvalidRateAction 设置 RateFunc 返回非法配额时的处置动作
// （#405）。
//
// 缺省 RateLimitInvalidRatePanic：行为与本选项引入前**逐字一致**（当场
// panic，fail-fast）。opt-in RateLimitInvalidRateReject：改为拒绝该请求
// （503，写统一错误体并 Abort）+ 一条限频的作用域错误日志，不 panic。
//
// ⚠️ 选 reject 的前提：调用方仍应自行保证 RateFunc 对坏值有兜底——reject
// 只是把「逐请求断连」降级为「逐请求 503」，配置源持续坏值时流量照样被
// 拒。
//
// ⚠️ 构造期非法值（未知动作值）直接 panic（fail-fast，与本仓构造期口径
// 一致）。
//
// 用法:
//
//	mw.RateLimitMiddleware(
//	    mw.WithRateLimitRateFunc(loadQuota),
//	    mw.WithRateLimitInvalidRateAction(mw.RateLimitInvalidRateReject),
//	)
func WithRateLimitInvalidRateAction(action RateLimitInvalidRateAction) RateLimitOption {
	return func(o *RateLimitOptions) {
		o.InvalidRateAction = action
	}
}

// WithRateLimitSkipPaths 设置豁免限流的路径模式列表（支持 glob，与
// WithAccessLogSkipPaths 同口径，精确路径即字面匹配）。命中的请求整请求
// 绕过限流：不占配额、不写限流响应头，探活/监控路径不会被业务流量的
// 429 误伤。
//
// 命名双轨说明：本选项与 WithAccessLogSkipPaths 是同一豁免语义在两个中间件
// 上的各自命名（各持前缀、清单互不共享）——两处要各自配置，改一处不影响
// 另一处。
//
// ⚠️ 显式传即**完全覆盖** InfraPaths 缺省（#137）：不在显式清单内的路径
// 照常限流——需要额外豁免业务路径又想保留探活豁免时，把 mw.InfraPaths()
// 一并写进清单（`append(mw.InfraPaths(), "/api/**")`）。
//
// ⚠️ glob 语义是 filepath.Match（pathx.MatchesPath）：`*` 单段不跨 "/"，
// "/ready*" 只命中 /readyz 等同段路径，不命中 /ready/deep-check 等嵌套
// 探活路径；子树豁免用 "/ready/**"（"/**" 目录前缀跨层，#127——漏跳静默
// 无日志线索，探活路径会被 429 误伤）。语义钉子测试见
// TestRateLimitMiddleware_SkipPathsGlobSegmentSemantics。
//
// 用法:
//
//	mw.RateLimitMiddleware(
//	    mw.WithRateLimit(100, 200),
//	    mw.WithRateLimitSkipPaths("/ping", "/healthz", "/ready", "/metrics"),
//	)
func WithRateLimitSkipPaths(paths ...string) RateLimitOption {
	return func(o *RateLimitOptions) {
		o.SkipPaths = append(o.SkipPaths, paths...)
	}
}

// WithRateLimitHeaders 开关限流响应头（默认关闭——显式打开，避免破坏
// 现有消费方的响应面）。数字全部读自 TokenBucket 的剩余配额出口，
// 消费方无需自行换算：
//
//   - 放行：X-RateLimit-Remaining —— 当前桶内剩余令牌（向下取整，下限 0；
//     读自 concurrency TokenBucket.Tokens()，不消耗配额）
//   - 拒绝：Retry-After —— 下一个可用令牌的建议等待秒数（向上取整，下限 1；
//     读自 TokenBucket.RetryAfter() 不消耗令牌的探测）；X-RateLimit-Reset ——
//     配额恢复时刻（Unix 秒）
//
// 自定义 Limiter 未实现 Tokens() 出口时 X-RateLimit-Remaining 优雅降级不输出。
//
// 用法:
//
//	mw.RateLimitMiddleware(
//	    mw.WithRateLimit(100, 200),
//	    mw.WithRateLimitHeaders(true),
//	)
func WithRateLimitHeaders(enabled bool) RateLimitOption {
	return func(o *RateLimitOptions) {
		o.Headers = enabled
	}
}

// WithRateLimitOnReject 设置拒绝时的自定义响应钩子（业务需要统一错误体时）。
// retryAfter 是 TokenBucket 出口探测到的建议等待时长（无论 Headers 是否打开
// 都会传给钩子）；钩子只负责写响应（状态码/响应体/头），返回后由中间件
// Abort 终止链路。未设置时走默认 ErrorResp(c, 429, "too many requests")。
//
// 用法:
//
//	mw.WithRateLimitOnReject(func(c *app.RequestContext, retryAfter time.Duration) {
//	    mw.ErrorResp(c, 429, "rate limited, retry in "+retryAfter.String())
//	})
func WithRateLimitOnReject(fn func(c *app.RequestContext, retryAfter time.Duration)) RateLimitOption {
	return func(o *RateLimitOptions) {
		o.OnReject = fn
	}
}

// WithRateLimitRateFunc 设置按请求解析动态配额的函数（#396，按 key 动态配额）。
//
// fn 返回 (perMin, burst)：perMin 是「每分钟请求数」，burst 是突发容量
// （0 ⇒ 取 perMin，即允许一整分钟的配额一次性突发）。每次请求解析一次，
// 配额随请求变化即时生效（换桶语义：配额变了即换桶、不保留旧桶余量）。
//
// # 稳定性不变量（#403）——必读
//
// 对同一个限流 key，fn 解析出的配额必须**稳定**：要么**配额档位进 key**（key
// 随档位变化），要么**一个 key 稳定映射到唯一档位**。
//
// 违反该不变量的形态是**错误用法**（旧的 canonical 示例恰是该形态，已在此点名）：
// 只配 WithRateLimitRateFunc、不配 WithRateLimitKeyFunc ⇒ 沿用默认 IP 分桶
// （按 RemoteAddr 去端口）。同一 NAT 出口 IP 下的两个不同套餐用户会互相覆盖
// 配额档位 ⇒ 每个请求都重新装一只**满桶** ⇒ 限流被静默缴械：既不 429，也不
// 触发 OverCapHits/Evictions 任何信号（失效方向是放松，比拒绝更难发现）。
//
// ✅ 正确形态：key 里带上配额档位（plan id）+ 客户端身份——
//
//	mw.RateLimitMiddleware(
//	    mw.WithRateLimitKeyFunc(func(c *app.RequestContext) string {
//	        return planID(c) + "|" + clientID(c) // 档位进 key ⇒ 每档位各自成桶
//	    }),
//	    mw.WithRateLimitRateFunc(func(c *app.RequestContext) (int, int) {
//	        plan := loadPlan(c)
//	        return plan.QuotaPerMin, plan.Burst
//	    }),
//	)
//
// ❌ 错误形态（= 旧 canonical 示例，照抄即踩）：只配 RateFunc、沿用默认 IP
// 分桶——配额档位不在 key 里 ⇒ 同 key 的档位一变就换满桶——
//
//	mw.RateLimitMiddleware(
//	    mw.WithRateLimitRateFunc(func(c *app.RequestContext) (int, int) {
//	        plan := loadPlan(c) // 按用户套餐解析配额
//	        return plan.QuotaPerMin, plan.Burst
//	    }),
//	    // ⚠️ 缺 WithRateLimitKeyFunc ⇒ 同一 NAT 出口 IP 的不同套餐用户共用一个
//	    // key ⇒ 档位互相覆盖 ⇒ 限流静默失效（#403）。
//	)
//
// ⚠️ 动态模式下**不需要** WithRateLimit（配额由本函数逐请求决定）；两者同时
// 设置时以本函数为准。
//
// ⚠️ **坏值必须自行兜底**（#405）：fn 逐请求调用，解析失败时若透传非法值
// （perMin <= 0 / burst < 0），中间件会在该请求内 panic——未挂 Recovery 的栈
// 里 panic 直接冲垮连接（客户端 connection reset，无 500、无服务端日志），
// 挂了 Recovery 则是持续 500 风暴。fn 必须对坏值自行兜底（回退保守配额或
// 自行拒绝该请求）。需要「中间件代为拒绝」的可选处置见
// WithRateLimitInvalidRateAction（opt-in，缺省保持既有 panic 语义不变）。
func WithRateLimitRateFunc(fn func(c *app.RequestContext) (perMin int, burst int)) RateLimitOption {
	return func(o *RateLimitOptions) {
		o.RateFunc = fn
	}
}

func newRateLimitOptions(opts ...RateLimitOption) *RateLimitOptions {
	cfg := &RateLimitOptions{
		LimiterTTL: 10 * time.Minute,
	}
	for _, opt := range opts {
		opt(cfg)
	}
	cfg.SkipPaths = withInfraPathsDefault(cfg.SkipPaths) // #137 缺省兜底
	// 构造期预检 SkipPaths glob 语法（#201，fail-fast，与 chainmw.AccessLog #161
	// 同一份判据）：pathx.MatchesPath 宽松档把 filepath.ErrBadPattern 吞成
	// 「不匹配」，一个坏 pattern 会让全部豁免判据静默失效——该限流的路径
	// 429 误伤、该放行的探活路径占配额，且零信号。误配在启动期炸响。
	// glob 预检收编 pathx.ValidateGlob 单源（#201 判据，四处手抄收敛）
	if err := pathx.ValidateGlob(cfg.SkipPaths...); err != nil {
		panic(fmt.Sprintf("mw.RateLimitMiddleware: %v", err))
	}
	// 容量护栏缺省回填（#453）：未显式设置 ⇒ 回填护栏缺省（防自定义 KeyFunc
	// 被刷时限流表无上限增长 + 清扫全表写锁周期性卡快路径）；显式设置原样保留
	// ——含显式 0 = 不限的逃生口（maxEntriesSet 区分「未设置」与「显式 0」）。
	// 负值 panic 判定在回填之后，只作用于显式值（回填值恒为正常数）。
	if !cfg.maxEntriesSet {
		cfg.MaxEntries = defaultRateLimitMaxEntries
	}
	// 容量护栏上限的构造期 fail-fast（#404）：负值是误配，构造期炸响。
	if cfg.MaxEntries < 0 {
		panic(fmt.Sprintf("mw.RateLimitMiddleware: max entries must be >= 0, got %d", cfg.MaxEntries))
	}
	// 非法配额处置动作的构造期 fail-fast（#405）：未知动作值是误配。
	switch cfg.InvalidRateAction {
	case RateLimitInvalidRatePanic, RateLimitInvalidRateReject:
	default:
		panic(fmt.Sprintf("mw.RateLimitMiddleware: invalid rate action %d", cfg.InvalidRateAction))
	}
	if cfg.KeyFunc == nil {
		cfg.KeyFunc = defaultIPKey
	}
	return cfg
}

// RateLimitMiddleware 返回一个基于令牌桶的限流中间件。
//
// 每个 key 维护独立的 rate.Limiter，超限返回 429 Too Many Requests。
// 使用 golang.org/x/time/rate（Go 标准库扩展）。
// Rate/Burst 必须通过 WithRateLimit 设置（否则所有请求都会被 429），
// 未设置时在构造阶段直接 panic。
//
// 动态配额模式（#396）：设置 WithRateLimitRateFunc 后配额由该函数逐请求解析，
// 此时**不要求** WithRateLimit（固定配额的 Rate/Burst 仅作占位）；配额变更
// 即时生效（换桶语义）。见 WithRateLimitRateFunc。
//
// 生命周期说明：内部 KeyedLimiter 的过期清理 goroutine 随进程生命周期
// 存活 —— Hertz 中间件没有 Close 钩子，本函数无法自动停止它。每个中间件
// 实例只常驻一个清理 goroutine（每 LimiterTTL/2 tick 一次，空闲开销极小）；
// 需要显式生命周期控制（如优雅退出时统一 Close）的调用方，请使用
// RateLimitMiddlewareWithLimiter 自建并持有 KeyedLimiter。
//
// 可选能力（默认全关，保持既有消费方行为不变）：
//   - SkipPaths — 探活/监控路径豁免限流；缺省按 mw.InfraPaths() 兜底（#137，
//     标准探活/监控端点不占配额），显式传则完全覆盖缺省（不是追加）
//   - WithRateLimitHeaders — 限流响应头（X-RateLimit-Remaining / Retry-After /
//     X-RateLimit-Reset，数字读自 TokenBucket 的剩余配额出口）
//   - WithRateLimitOnReject — 拒绝时的自定义响应钩子（统一错误体）
//   - WithRateLimitMaxEntries — 限流表容量护栏（#404，防自定义 KeyFunc 被刷
//     导致表无限涨；表满 ⇒ 未登记 key 被拒（429）+ over capacity 告警）；
//     未显式设置时缺省回填 100000（#453），显式 0 = 不限（逃生口保留）
//
// 使用方式：
//
//	h.Use(mw.RateLimitMiddleware(
//	    mw.WithRateLimit(100, 200), // 每秒 100 个请求，突发允许 200
//	    mw.WithRateLimitSkipPaths("/ping", "/healthz", "/ready", "/metrics"),
//	    mw.WithRateLimitHeaders(true),
//	))
func RateLimitMiddleware(opts ...RateLimitOption) app.HandlerFunc {
	cfg := newRateLimitOptions(opts...)
	// 动态配额模式（#396）：配额由 WithRateLimitRateFunc 逐请求解析，不要求
	// WithRateLimit——固定配额的 Rate/Burst 在此模式下只是占位。
	if cfg.RateFunc == nil {
		// NaN 速率必须在构造期 panic：`cfg.Rate <= 0` 对 NaN 恒 false 会漏过
		// 下方校验，随后工厂兜底分支的 `cfg.Rate > 0` 对 NaN 同样恒 false ⇒
		// 静默落成 NewTokenBucket(0, 1)（0 在 concurrency 语义里是「不限速」）
		// ⇒ 限流被无声降级为全放行（fail-open）。与 concurrency#291「NaN rps
		// 构造期 panic」的纪律对齐。
		if math.IsNaN(float64(cfg.Rate)) {
			panic("mw.RateLimitMiddleware: rate must not be NaN, call WithRateLimit(rate, burst) with a finite rate")
		}
		if cfg.Rate <= 0 || cfg.Burst <= 0 {
			panic("mw.RateLimitMiddleware: rate/burst not configured, call WithRateLimit(rate, burst) first")
		}
	}

	// 容量护栏（#404/#453）：maxEntries 透传给 keyed 的 WithMaxEntries——未
	// 显式设置时已是构造期回填的护栏缺省 100000，显式 0 = 不限（逃生口保留）。
	// NewKeyedLimiterOf + WithIdleTTL 与旧的
	// NewKeyedLimiter(factory, ttl) 完全等价，只多挂一个护栏选项。
	keyed := ratelimit.NewKeyedLimiterOf[string](func() ratelimit.Limiter {
		// 动态模式下本工厂只作占位：真正生效的桶由
		// AllowWithRateWithRetryAfter 的 newBucket 按本次解析出的配额建。
		// 但占位工厂仍可能被库内路径调用（Get 遇未登记 key 会用 factory 建桶
		// 并登记），故必须**不 panic**：未配 Rate/Burst 时用不限速率的桶兜底
		// （rps=0 即不限速），配了则照配。
		if cfg.Rate > 0 && cfg.Burst > 0 {
			return ratelimit.NewTokenBucket(cfg.Rate, cfg.Burst)
		}
		return ratelimit.NewTokenBucket(0, 1)
	},
		ratelimit.WithIdleTTL[string](cfg.LimiterTTL),
		ratelimit.WithMaxEntries[string](cfg.MaxEntries),
	)

	// 缺省护栏首触告警只在主构造器且护栏来自回填缺省时激活（#453）：显式
	// 配置的护栏是调用方自己定的，逐请求 over capacity 告警已覆盖。
	return newRateLimitHandler(keyed, cfg, !cfg.maxEntriesSet)
}

// RateLimitMiddlewareWithLimiter 与 RateLimitMiddleware 相同，但接受调用方
// 自建的 KeyedLimiter：调用方持有其引用并负责在适当时机（如优雅退出）
// 调用 Close() 停止清理 goroutine，实现显式的生命周期管理。
//
// Rate/Burst 已内建于 keyed 的工厂函数，options 仅用于配置 KeyFunc、
// SkipPaths、响应头、拒绝钩子等请求侧行为（默认按 client IP 限流）。
// keyed 为 nil 时 panic。
//
// 动态配额模式（#396）：设置 WithRateLimitRateFunc 后直接用调用方那个 keyed
// （不新建、不替换），动态桶由组合入口安装进同一个 keyed——调用方仍持有唯一
// 引用，Close 语义不变。
//
// 使用方式：
//
//	keyed := ratelimit.NewKeyedLimiter(
//	    func() ratelimit.Limiter { return ratelimit.NewTokenBucket(100, 200) },
//	    10*time.Minute,
//	)
//	h.Use(mw.RateLimitMiddlewareWithLimiter(keyed))
//	// 优雅退出时：keyed.Close()
func RateLimitMiddlewareWithLimiter(keyed *ratelimit.KeyedLimiter, opts ...RateLimitOption) app.HandlerFunc {
	if keyed == nil {
		panic("mw.RateLimitMiddlewareWithLimiter: keyed limiter must not be nil")
	}
	cfg := newRateLimitOptions(opts...)
	// 缺省护栏首触告警恒不激活（#453）：护栏属调用方自建的 keyed，配置面在
	// 调用方（本仓无从判断其上限是缺省还是显式），告警只能由配置方自记。
	return newRateLimitHandler(keyed, cfg, false)
}

// 限流响应头（WithRateLimitHeaders 打开后输出；名称对齐业界惯例）。
const (
	headerRateLimitRemaining = "X-RateLimit-Remaining"
	headerRateLimitReset     = "X-RateLimit-Reset"
	headerRetryAfter         = "Retry-After"
)

// tokensPeeker 是 TokenBucket「剩余配额」读出口（concurrency Tokens()，
// concurrency#92）的最小面。自定义 Limiter 未实现时优雅降级：
// 不输出 X-RateLimit-Remaining。
type tokensPeeker interface {
	Tokens() float64
}

// newRateLimitHandler 构建限流处理函数（RateLimitMiddleware/WithLimiter 共用）。
//
// 两条路径互斥：RateFunc 为 nil ⇒ 固定配额（既有行为，逐字不变）；非 nil ⇒
// 动态配额（#396，按 key 动态配额）。
//
// defaultGuardActive 是「护栏上限来自回填缺省」的激活位（#453，仅主构造器
// 且未显式设置 MaxEntries 时为 true）：true 时首次触达护栏会记一条一次性的
// WARN（见 noticeDefaultMaxEntriesOnce）。
func newRateLimitHandler(keyed *ratelimit.KeyedLimiter, cfg *RateLimitOptions, defaultGuardActive bool) app.HandlerFunc {
	// defaultGuardNoticed 缺省护栏首触告警的一次性标志（#453，限频口径同
	// 动态路径的 invalidQuotaLogged）：护栏逐请求拒绝，逐条告警会把观测面
	// 本身变成故障放大器，同一实例只记首次。
	var defaultGuardNoticed atomic.Bool
	if cfg.RateFunc != nil {
		return newDynamicRateLimitHandler(keyed, cfg, defaultGuardActive, &defaultGuardNoticed)
	}
	return func(ctx context.Context, c *app.RequestContext) {
		// 白名单路径整请求绕过限流：不占配额、不写限流响应头。
		if len(cfg.SkipPaths) > 0 && pathx.MatchesPath(cfg.SkipPaths, string(c.Request.URI().Path())) {
			c.Next(ctx)
			return
		}

		key := cfg.KeyFunc(c)
		// 容量护栏观测（#404）：AllowWithRetryAfter 不区分「配额耗尽」与「表满
		// 拒绝未登记 key」——两者都回 (wait, false)。用库内 OverCapHits 计数在
		// 调用前后做差来还原护栏拒绝：护栏拒绝必然递增该计数 ⇒ 差值 > 0 即说明
		// 本次调用触发了护栏（此前该路径零信号，运维无法区分表满与配额打满）。
		//
		// ⚠️ 竞态说明：计数是全表共享的，并发下差值可能来自另一个 key 的护栏
		// 拒绝 ⇒ 日志里的 key 归因在并发场景下不精确（只作诊断线索，不作判据）。
		overCapBefore := keyed.OverCapHits()
		wait, ok := keyed.AllowWithRetryAfter(key)
		if !ok && keyed.OverCapHits() > overCapBefore {
			rateLimitLog.CtxWarn(ctx, "ratelimit over capacity guard rejected new key",
				"key", key,
				"over_cap_hits", keyed.OverCapHits(),
				"retry_after", wait.String())
			noticeDefaultMaxEntriesOnce(ctx, defaultGuardActive, &defaultGuardNoticed, keyed)
		}
		if ok {
			if cfg.Headers {
				if remaining, has := peekRemainingTokens(keyed, key); has {
					c.Response.Header.Set(headerRateLimitRemaining, strconv.Itoa(remaining))
				}
			}
			c.Next(ctx)
			return
		}

		if cfg.Headers {
			setRateLimitRejectHeaders(c, wait)
		}
		if cfg.OnReject != nil {
			cfg.OnReject(c, wait)
			c.Abort()
			return
		}
		ErrorResp(c, 429, "too many requests")
	}
}

// newDynamicRateLimitHandler 构建动态配额路径的处理函数（#396，按 key 动态配额）。
//
// 判定走 concurrency KeyedLimiterOf 的组合入口 AllowWithRateWithRetryAfter
// （concurrency#443）：「速率热更判定 + 容量护栏判定」收在同一次锁内，且
// overCap 被显式化——消费方不必再靠 CurrentRate 反解「同档位已登记 vs 表满
// 拒绝新 key」的二义（两次调用之间的窗口会被并发换速撕开 ⇒ 误判成表满拒绝
// ⇒ 回 60s 保守建议而不是真实 wait）。
//
// 换桶语义：速率元数据（token）不变 ⇒ 复用旧桶、保留余量；变了 ⇒ 换桶、
// 不保留旧桶余量——与 concurrency 速率热更同款。
func newDynamicRateLimitHandler(keyed *ratelimit.KeyedLimiter, cfg *RateLimitOptions, defaultGuardActive bool, defaultGuardNoticed *atomic.Bool) app.HandlerFunc {
	// tierTracker is the per-instance tier thrash observer.
	tierTracker := newRateTierTracker()
	// invalidQuotaLogged 是非法配额错误日志的限频标志（#405）：同一实例只记
	// 首次，避免坏值持续时刷屏。
	var invalidQuotaLogged atomic.Bool
	return func(ctx context.Context, c *app.RequestContext) {
		// 白名单路径整请求绕过限流：不占配额、不写限流响应头（同固定配额路径）。
		if len(cfg.SkipPaths) > 0 && pathx.MatchesPath(cfg.SkipPaths, string(c.Request.URI().Path())) {
			c.Next(ctx)
			return
		}

		key := cfg.KeyFunc(c)
		perMin, burst, reason := resolveRateQuota(cfg.RateFunc(c))
		if reason != "" {
			// 非法配额处置（#405）：缺省沿用 panic（fail-fast，配置错误当场暴露，
			// 行为与本选项引入前逐字一致）；opt-in 的 reject 动作改为拒绝该请求
			// + 一条限频的作用域错误日志，不 panic。
			if cfg.InvalidRateAction != RateLimitInvalidRateReject {
				panic("mw.RateLimitMiddleware: " + reason)
			}
			// 限频：同一中间件实例只记首次（不刷屏）——坏值可能持续出现，逐条
			// 记日志会把观测面本身变成故障放大器。后续坏值请求照样被拒绝
			// （响应面 503），可从访问日志/响应码观察。
			if invalidQuotaLogged.CompareAndSwap(false, true) {
				rateLimitLog.CtxError(ctx, "ratelimit invalid quota rejected request",
					"key", key,
					"reason", reason,
					"per_min", perMin,
					"burst", burst)
			}
			ErrorResp(c, 503, "rate limit quota unavailable")
			return
		}
		// token 是 (perMin, burst) 的组合指纹（不是真实速率，见 rateQuotaToken）。
		token := rateQuotaToken(perMin, burst)
		// 换桶抖动观测（#403）：同一 key 的配额档位反复变化 = 抖动 = 「key 与
		// 配额档位不对齐」这一配置错误的运行期唯一信号（既不 429，也不触发
		// OverCapHits/Evictions 任何计数——失效方向是放松，最难发现）。
		// 达到阈值时告警一次（不刷屏）：合法的一次档位热更（套餐升级）不会
		// 触发；同一 key 连续两次变化即呈现来回换桶形态。
		if changes, tracked := tierTracker.observe(key, token); tracked && changes == rateTierThrashThreshold {
			rateLimitLog.CtxWarn(ctx, "ratelimit quota tier changed repeatedly for the same key (bucket thrash)",
				"key", key,
				"changes", changes,
				"per_min", perMin,
				"burst", burst)
		}
		// 每秒速率 = perMin/60（不按整数秒取整——rate.Every(time.Minute/perMin)
		// 会把 perMin=7 折成 8 秒一档，实际速率偏高 7%）。
		rps := rate.Limit(float64(perMin) / 60.0)

		wait, ok, overCap := keyed.AllowWithRateWithRetryAfter(key, token, func() ratelimit.Limiter {
			return ratelimit.NewTokenBucket(rps, burst)
		})
		if ok {
			if cfg.Headers {
				// 动态路径下 keyed 里登记的桶就是本次动态建的 TokenBucket，
				// Tokens() 可读（peekRemainingTokens 走 keyed.Get 取同一只桶）。
				if remaining, has := peekRemainingTokens(keyed, key); has {
					c.Response.Header.Set(headerRateLimitRemaining, strconv.Itoa(remaining))
				}
			}
			c.Next(ctx)
			return
		}

		if overCap {
			// 容量护栏拒绝未登记 key（限流表满）——与「配额耗尽」是两种拒绝，
			// 但对外响应面一致（429）；日志留线索，否则运维只能从「429 突然
			// 暴涨且 key 全是生面孔」反推是表满而非配额打满。
			// 只记 key 与建议等待：不记 path（路径可能含 token，仓内另有脱敏
			// 约定，见 accesslog 的 RedactPath）。
			rateLimitLog.CtxWarn(ctx, "ratelimit over capacity guard rejected new key",
				"key", key,
				"over_cap_hits", keyed.OverCapHits(),
				"retry_after", wait.String())
			noticeDefaultMaxEntriesOnce(ctx, defaultGuardActive, defaultGuardNoticed, keyed)
		}
		if cfg.Headers {
			setRateLimitRejectHeaders(c, wait)
		}
		if cfg.OnReject != nil {
			cfg.OnReject(c, wait)
			c.Abort()
			return
		}
		ErrorResp(c, 429, "too many requests")
	}
}

// noticeDefaultMaxEntriesOnce 缺省护栏首触告警（#453，同一实例只记一次）：
// 护栏上限来自构造期回填缺省（defaultGuardActive，即调用方未显式设置
// MaxEntries）且本次请求触发了容量护栏时，记一条一次性的 WARN——点名这是
// 缺省护栏在生效、以及逃生口在哪（显式 WithRateLimitMaxEntries 调参、或传 0
// 关护栏）。缺省收紧（0=不限 → 100000）对存量消费方是静默的行为变化，护栏
// 真触达时必须有可归因的信号，否则「429 突然多了一批生面孔 key」无从反推是
// 缺省护栏而非配额打满。
//
// 限频口径对齐 #405 的 invalidQuotaLogged：护栏逐请求拒绝，逐条告警会把观测
// 面本身变成故障放大器，只记首次；后续触达仍有逐请求的 over capacity 告警
// 与 OverCapHits 计数可查。显式配置的护栏不打本条（护栏是调用方自己定的）。
func noticeDefaultMaxEntriesOnce(ctx context.Context, active bool, noticed *atomic.Bool, keyed *ratelimit.KeyedLimiter) {
	if !active || !noticed.CompareAndSwap(false, true) {
		return
	}
	rateLimitLog.CtxWarn(ctx, "ratelimit max entries default guard triggered (cap not explicitly configured)",
		"cap", defaultRateLimitMaxEntries,
		"over_cap_hits", keyed.OverCapHits(),
		"hint", "set WithRateLimitMaxEntries to tune the cap, or pass 0 to disable the guard (unlimited, self-owned)")
}

// resolveRateQuota 校验并归一动态配额解析结果（perMin 每分钟请求数、burst
// 突发容量），**不 panic**：非法值以 reason 文案返回（空串 = 合法）。
//
// 归一：burst == 0 ⇒ burst = perMin（允许一整分钟的配额一次性突发）。
//
// 非法值（perMin <= 0、burst < 0、超过 int32 位宽）返回 reason，由调用方按
// RateLimitOptions.InvalidRateAction 处置（#405）：缺省 panic（fail-fast，
// 行为与本选项引入前逐字一致），opt-in reject 改为拒绝该请求。reason 文案
// 沿用构造期 "mw.RateLimitMiddleware:" 前缀风格（由调用方拼接）。
//
// 非法路径返回**原始** perMin/burst（不返回归一值）：拒绝路径的错误日志要
// 记坏值本身（per_min=0 与 per_min=-1 是两种不同故障）。
func resolveRateQuota(perMin, burst int) (int, int, string) {
	if perMin <= 0 {
		return perMin, burst, fmt.Sprintf("rate func returned invalid perMin=%d (must be > 0) — 每分钟配额非正会静默退化成永久全拒", perMin)
	}
	if burst < 0 {
		return perMin, burst, fmt.Sprintf("rate func returned invalid burst=%d (must be >= 0)", burst)
	}
	if burst == 0 {
		burst = perMin
	}
	if perMin > math.MaxInt32 || burst > math.MaxInt32 {
		return perMin, burst, fmt.Sprintf("rate func returned quota out of range perMin=%d burst=%d (must be <= %d)", perMin, burst, math.MaxInt32)
	}
	return perMin, burst, ""
}

// rateQuotaToken 是 (perMin, burst) 组合的**指纹**，不是真实速率——它只喂给
// concurrency 的速率元数据位（AllowWithRateWithRetryAfter 的 rate 参数），
// 用于「同档位判定」：指纹相同 ⇒ 复用旧桶（保留余量），指纹不同 ⇒ 换桶
// （不保留旧桶余量）。
//
// 同组合恒等、不同组合必不等：perMin 与 burst 均已归一到 [1, MaxInt32]，
// 高 32 位放 perMin、低 32 位放 burst ⇒ 组合唯一编码，且位移不溢出 int64。
func rateQuotaToken(perMin, burst int) int64 {
	return int64(perMin)<<32 | int64(burst)
}

// peekRemainingTokens 读 key 对应桶的剩余令牌数（向下取整，下限 0——桶内有
// 预留未兑现时出口可为负，回响应头取 max(0, tokens)）。自定义 Limiter 未实现
// Tokens() 出口时返回 false，响应头优雅降级不输出。
func peekRemainingTokens(keyed *ratelimit.KeyedLimiter, key string) (int, bool) {
	l := keyed.Get(key)
	if l == nil {
		return 0, false
	}
	peeker, ok := l.(tokensPeeker)
	if !ok {
		return 0, false
	}
	n := int(peeker.Tokens())
	if n < 0 {
		n = 0
	}
	return n, true
}

// SetRateLimitRejectHeaders 写限流拒绝响应头。Retry-After 按 delay-seconds
// 口径向上取整、下限 1（0 会被客户端解读为「立即重试」，与被拒语义矛盾）；
// X-RateLimit-Reset 为配额恢复时刻（Unix 秒）。
//
// 导出面（middleware#347，2026-11-30 深挖审计收编）：此前 hertz/governance
// 因本函数未导出而同构本地化了一份逐字副本（sim 1.00 实锤，两套拒绝响应
// 头口径漂移温床）——hertz 已依赖本仓，导出后其副本退役。
func SetRateLimitRejectHeaders(c *app.RequestContext, retryAfter time.Duration) {
	setRateLimitRejectHeaders(c, retryAfter)
}

// setRateLimitRejectHeaders 写拒绝响应头（SetRateLimitRejectHeaders 的实现，
// 数字来自 TokenBucket 的 RetryAfter() 不消耗令牌探测出口）。
func setRateLimitRejectHeaders(c *app.RequestContext, retryAfter time.Duration) {
	seconds := int(math.Ceil(retryAfter.Seconds()))
	if seconds < 1 {
		seconds = 1
	}
	c.Response.Header.Set(headerRetryAfter, strconv.Itoa(seconds))
	c.Response.Header.Set(headerRateLimitReset, strconv.FormatInt(time.Now().Add(retryAfter).Unix(), 10))
}

// RateLimitReject 写限流拒绝响应（429 + Retry-After + X-RateLimit-Reset）并
// 终止链路——**绕过限流中间件**的消费方的兜底单点（#396）。
//
// 为什么需要它：绕开中间件自行限流的消费方（自建令牌桶、网关层限流、
// 业务内嵌限流）此前只能本地化一份 429 响应体——与中间件的响应体格式、
// Retry-After 口径各写一份，两套口径迟早漂移（#347 同款漂移已在
// SetRateLimitRejectHeaders 上演过一轮）。
//
// 与 SetRateLimitRejectHeaders（#347）的区别：后者**只写响应头**，不写响应体、
// 不 Abort（供「自己写响应体、只需补限流头」的场景）；本函数写完整拒绝响应
// （响应体 + 两个响应头 + Abort），是完整的拒绝出口。
//
// ⚠️ 不改变既有固定配额路径的响应面：中间件自身的拒绝响应仍受
// WithRateLimitHeaders 开关控制（既有路径的拒绝头在 Headers 关闭时不输出），
// 本函数是给外部消费方用的独立单点。
//
// 用法:
//
//	mw.RateLimitReject(c, 2*time.Second)
func RateLimitReject(c *app.RequestContext, retryAfter time.Duration) {
	// 先写头再写响应体：与中间件内部拒绝路径的顺序一致（头先落，响应体后写）。
	setRateLimitRejectHeaders(c, retryAfter)
	ErrorResp(c, 429, "too many requests")
}

// defaultIPKey 用直连地址（去端口）而非 ClientIP：hertz 默认信任任意网段的
// X-Forwarded-For，攻击者每请求换一个伪造 XFF 即可让 ClientIP key 生成
// 无限个新桶（限流形同虚设）。去端口则消除「客户端新建连接即新桶」的绕过
// 面——同一源地址的所有连接共享一个桶（[#13](https://github.com/oekit/middleware/issues/13)）。
// 代理拓扑（RemoteAddr=上游网关地址）下按真实客户端 IP 限流：先通过
// engine.SetClientIPFunc 配置可信网段，再注入自定义 KeyFunc。
func defaultIPKey(c *app.RequestContext) string {
	return hostOnly(c.RemoteAddr().String())
}

// hostOnly 从 "host:port" 拆出 host；无端口地址（unix socket/零值）原样返回。
// 单源委托 convert.HostOnly（middleware#347：本仓命名版 + auditlog 内联版 +
// pkg/convert 私有版三份同型归一）。
func hostOnly(addr string) string {
	return convert.HostOnly(addr)
}
