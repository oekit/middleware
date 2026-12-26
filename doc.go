// Package mw 提供 CloudWeGo Hertz 服务的自研标准中间件栈。
//
// 本包是模块 github.com/oekit/middleware 的根包，保持响应格式、错误处理、
// 可观测性的一致性。本包只含自研核心能力；hertz-contrib 社区库桥接
// （JWT/Sessions/Swagger/CSRF/pprof/Lark 等）见 contrib 子包。
//
// # 组件总览
//
//   - DefaultMiddleware  — 一键标准栈（Prometheus(可选) → TraceID → Recovery → AccessLog → Response，零指标强制；
//     StackConfig.DisableResponseWrap 响应自管形态、AccessLogOptions 透传落库 sink；
//     顺序契约见下方「中间件顺序契约」）
//   - MinimalMiddleware  — 最小安全栈（TraceID → Recovery；零指标/零日志，供自定义栈下限）
//   - chainmw 子包 — transport 感知的框架无关中间件内核（github.com/oekit/middleware/chainmw；
//     AccessLog/Recovery/MetadataPropagate——本包 Recovery/AccessLog 为其薄壳，kitex 桥接复用同一份实现）
//   - ResponseMiddleware — 统一 JSON 响应格式 {code, data, message, trace_id}
//     （支持 WithSkipPaths / WithSkipPrefixes 声明式跳过 + SkipResponseWrap handler 级逃生舱；
//     逃生舱仅置 RequestContext kv 标记，不落响应头）
//   - hmw.Middleware — trace_id 生成/透传（hmw 子包，路径 github.com/oekit/middleware/hmw）
//   - AccessLogMiddleware — 请求访问日志（method, path, status, latency, ip；
//     WithAccessLogSink 同一份记录旁路落库/上报，sink 故障隔离不影响主链路；
//     WithAccessLogSilent 只采不写 / WithAccessLogLogger 注入宿主 logger 避免双写）
//   - AuditLogMiddleware — 审计日志（who/what/when/outcome/trace_id 结构化
//     事件，#141；AuditedPaths 显式声明制——清单为空构造期 panic，漏记比
//     多记危险；WithAuditLogMethods 可选 method 维度过滤（与路径取交集，
//     "/**" + 写方法即全写操作审计，#267）；Sink 消费或缺省 logx 结构化
//     日志；NewBufferedAuditSink 缓冲攒批落库原语：chan 缓冲 + 后台 flush +
//     背压丢弃 + WithSinkFlushTimeout 有界交付（超时归因 sink_timeout）+
//     Close(ctx) 落盘）
//   - PrometheusMetrics  — Prometheus HTTP 指标采集（请求数 / 延迟 / 并发 / 体积；显式拼装）
//   - RecoveryMiddleware — panic recovery（可选 SentryReporter 监控钩子）
//   - RateLimitMiddleware — 令牌桶限流（默认按 RemoteAddr 分键）
//   - SheddingMiddleware — CPU 自适应降载（opt-in，不加入 DefaultMiddleware 栈；
//     Allow 拒绝 → 503/body code 50300，放行按响应状态码回填 Promise）
//   - BearerTokenAuth   — Bearer Token 认证（Authorizer 鉴权钩子；token 未配置
//     且未 WithAuthDisabled 时构造期 panic，fail-fast；可插拔 TokenVerifier +
//     authx/identity 协议中立身份契约接入壳——WithAuthxTokenVerifier/
//     WithAuthxAuthorizer 直接接 authx 实现，哨兵同值别名 401/403 分型零翻译，
//     #293/#342；#356 三面增强：哨兵 %w 包装的细节文本透传进响应体、
//     WithAuthTolerant 可选认证（有 Bearer 就验、失败按匿名放行）、
//     StatusCode() int 状态码面）
//   - 身份契约接入壳（authx.go，#342）— mw.Subject.Authx()/SubjectFromAuthx
//     双向投影 + NewAuthxAuthorizer/NewAuthxTokenVerifier（nil 构造期 panic）
//   - WithAuthxAuthorizer/WithAuthxTokenVerifier 糖：协议中立形状单点在
//     authx/identity（authx#269，2026-11-28 治理审计 §4.1），本包只保留
//     RequestContext 摘取壳——authx 生态实现（auth Flow 校验面、casbin 等）
//     免手搓桥接；ErrInvalidToken/ErrForbidden 为 identity 哨兵同值别名
//     （errors.Is 双向命中，401/403 分型零翻译）
//   - SmartAuth / SmartRBAC — 双模式认证/鉴权（#169）：网关信任头立证
//     （VerifyGatewayTrust——HMAC-SHA256 规范串 + 时间窗 + 剥头防伪造；回环
//     缺省不信任，需 TrustLoopback: true 显式开启豁免）vs 本地 JWT/RBAC 兜底
//     （JWTParseFunc 校验缝，与 kitx/jwt 同形），两模式可切换/组合；成功路径
//     Subject 注入 TrustedClaims（ClaimsFrom 同源读取）；SmartRBAC 只认
//     SmartAuth 写入 ctx 的立证标记（裸 X-Auth-Authorized 不再跳过本地 RBAC）
//   - TrustedHeadersIdentity — 信任网关已验签、解析注入身份头 → ctx claims
//     （zeus X-Auth-* 形态；handler 侧 ClaimsFrom 零样板读身份）
//   - I18n              — Accept-Language 国际化（LangFromCtx / Translate）
//   - Fail / ErrorResp / SuccessResp — handler 层统一错误处理与响应写入
//
// # 限流动态配额的稳定性不变量（#403）
//
// 动态配额（WithRateLimitRateFunc）逐请求解析配额，解析结果以 (perMin, burst)
// 指纹喂给 concurrency 的 keyed limiter：**指纹变了即换桶**（新桶是满桶、不
// 保留旧桶余量）。⇒ 对同一个限流 key，解析出的配额必须**稳定**：
//
//   - 要么配额档位本身是 key 的组成部分（key 随档位变化，如 "plan-id|client-id"）；
//   - 要么一个 key 稳定映射到唯一档位。
//
// 违反该不变量的形态是**错误用法**：只配 WithRateLimitRateFunc、沿用默认 IP
// 分桶（按 RemoteAddr 去端口）⇒ 同一 NAT 出口 IP 下的不同套餐用户共用一个
// key ⇒ 每个请求都重新装一只满桶 ⇒ 限流被静默缴械：既不 429，也不触发
// OverCapHits/Evictions 任何计数——失效方向是**放松**，比拒绝更难发现。
//
// ✅ 正确形态：用 WithRateLimitKeyFunc 把配额档位拼进 key；
// ❌ 错误形态：只配 WithRateLimitRateFunc（旧的 canonical 示例，已在 godoc 点名）。
//
// 运行期信号：同一 key 的配额档位连续两次变化即触发 bucket thrash 告警
// （component=middleware-ratelimit，字段 key/changes/per_min/burst）——抖动是
// 这类配置错误的唯一信号（无 429、无 OverCapHits/Evictions 变化）。
//
// # 非法配额的处置（#405）
//
// RateFunc 逐请求调用 ⇒ 配置源偶发坏值（行缺失、键瞬时被删）会在**该请求
// 内** panic：未挂 Recovery 的栈里 panic 直接冲垮连接（客户端 connection
// reset、无 500、无服务端日志），挂了 Recovery 则是持续 500 风暴。
// ⇒ RateFunc 必须自行兜底坏值，不要把非法值透传给中间件。
//
// opt-in 逃生口：WithRateLimitInvalidRateAction(mw.RateLimitInvalidRateReject)
// 把坏值降级为「拒绝该请求（503）+ 一条限频的作用域错误日志」；缺省仍是
// RateLimitInvalidRatePanic（当场 panic，fail-fast，行为逐字不变）。
//
// # 快速接入
//
// 在 main.go 中注册中间件（推荐用 DefaultMiddleware 一键注册，或手动按顺序）：
//
//	h := server.Default(...)
//	for _, m := range mw.DefaultMiddleware(mw.StackConfig{SkipPaths: []string{"/healthz"}}) {
//	    h.Use(m)
//	}
//	// 顺序: Prometheus(可选) → TraceID → Recovery → AccessLog → Response
//
// # 中间件顺序契约（唯一参考，F5）
//
// Hertz 的注册顺序即 outer→inner：外层先进入、后收到 c.Next 返回。正确的
// outer→inner 基序（业务/治理中间件一律追加在默认栈之后）：
//
//	Prometheus(可选) → TraceID → Recovery → AccessLog → Response
//	  → AuditLog → Auth(BearerTokenAuth/SmartAuth/TrustedHeadersIdentity)
//	  → RateLimit → Shedding → 业务 handler
//
// 每条约束与「换序丢什么」：
//
//   - Prometheus 最前：要精确记录含后续中间件耗时的端到端延迟；放在后面
//     只统计到内层耗时。
//   - TraceID 在 AccessLog 之前：访问日志的 trace_id 字段来自这里，换序
//     则 access log 的 trace_id 恒为空。
//   - Recovery 在 AccessLog 之外：AccessLog 在 panic 恢复点先产出
//     Panic=true 记录再按原值重抛给 Recovery（#20）；换序（AccessLog 在
//     Recovery 外）panic 先被 Recovery 吃掉，AccessLog 只看到普通 500 响应
//     （Panic 标记丢失）。panic 记录的状态码固定按 500：AccessLog 恢复点
//     时 Recovery 尚未写出响应——自定义 Recovery 的实际状态码以 Recovery
//     自身日志/响应为准。
//   - AccessLog 在 Response 与所有业务/鉴权/限流/降载中间件之外：拒绝路径
//     （RateLimit 429、Shedding 503、Auth 401/403）不调 c.Next，AccessLog
//     在其内层时零日志零 sink——故障期最需要访问记录的时刻恰好失明。
//     把治理中间件注册在默认栈**之前**（h.Use 顺序提前）即破坏本约束，
//     库无法补救其拒绝路径；此时需自行在拒绝分支记录。
//   - Response 在业务 handler 之外、AccessLog 之内：响应包壳需要包裹业务
//     输出；AccessLog 只看最终状态码，两者相对顺序不影响记录。
//   - AuditLog 在身份中间件之后（who 取值依赖 TrustedClaims）、在默认栈
//     之后：审计面显式声明制，拒绝路径不产生业务事件；AccessLog 负责
//     全量访问留痕。
//
// 自定义栈（手拼 MinimalMiddleware 或完全自建）必须保持同一基序；只要求
// 「访问日志覆盖拒绝请求」的最小安全组合是 DefaultMiddleware + 其后的
// 治理/鉴权中间件（如上）。
//
// # 适用边界：响应体自管的服务（#18）
//
// DefaultMiddleware 面向「响应契约统一、由中间件包装」的服务。如果你的响应体由
// 各 handler 自己构造（与既有 API 对齐、自定义字段名、null 字段整个不出现等），
// 不要让中间件接管响应——v0.34.1 起 ResponseMiddleware 不再嗅探顶层 "code"
// 字段：裸 JSON 即使顶层已含 "code" 也会被重新包壳（显式写出统一信封的
// SuccessResp/ErrorResp/Fail 除外）。需要原样输出时用两个显式逃生舱：
// SkipResponseWrap（handler 级单响应）或 WithSkipPaths/WithSkipPrefixes（路由级），
// 或直接关闭响应包装：
//
//	// 一键：TraceID → Recovery → AccessLog，响应构造权完全留在 handler
//	h.Use(mw.DefaultMiddleware(mw.StackConfig{DisableResponseWrap: true})...)
//
//	// 手拼：最小安全栈 + 按需挂访问日志
//	h.Use(mw.MinimalMiddleware()...)
//	h.Use(mw.AccessLogMiddleware())
//
// 访问日志要落到自家 access_log 表时用 WithAccessLogSink（同一份记录旁路交给
// DAO，c 可读鉴权中间件注入的 userId；sink 出错/panic 只记 Warn，不影响响应）：
//
//	h.Use(mw.DefaultMiddleware(mw.StackConfig{
//	    DisableResponseWrap: true,
//	    AccessLogOptions: []mw.AccessLogOption{mw.WithAccessLogSink(
//	        func(ctx context.Context, c *app.RequestContext, rec mw.AccessRecord) error {
//	            uid, _ := c.Get("userId")
//	            return accessLogDAO.Save(ctx, uid, rec)
//	        })},
//	})...)
//
// 宿主自带 logger 输出同一份记录时，用 WithAccessLogSilent 关闭内建日志
// （只采不写，采集行为不变）或用 WithAccessLogLogger 把日志改道到宿主 logger，
// 避免双写（#38）：
//
//	h.Use(mw.AccessLogMiddleware(
//	    mw.WithAccessLogSilent(),
//	    mw.WithAccessLogRedactPathPrefixes("/api/v2/webhook/alert"),
//	    mw.WithAccessLogSink(func(ctx context.Context, c *app.RequestContext, rec mw.AccessRecord) error {
//	        return accessLogDAO.Save(ctx, rec)
//	    }),
//	))
//
// 中间件可按路由组装配——Hertz 的 Use/Group 接受变参，栈切片直接展开，组内再叠
// 自家 JWT / ApiKey 鉴权：
//
//	api := h.Group("/api", mw.DefaultMiddleware(cfg)...)
//	user := api.Group("/user", auth.Required(svc))
//
// 任何形态 Recovery 都是硬性要求（Hertz 无默认 PanicHandler，缺失则 panic 直接断连）；
// RecoveryMiddleware(WithRecoveryErrorHandler(...)) 可换成自己的 500 响应体。
//
// 需要 HTTP 指标时显式拼在栈最前（v0.2.0 起 Prometheus 从默认栈拆出）：
//
//	metrics.Init("my-service")
//	pm := mw.NewPrometheusMetrics(mw.PrometheusConfig{
//	    Namespace: "myapp",
//	    SkipPaths: []string{"/metrics", "/ping"},
//	    Registry:  metrics.Registry,
//	})
//	h.Use(pm.Middleware())
//	r.GET("/metrics", hertz.MetricsHandler())  // 暴露 /metrics 端点
//
// # CORS 与安全响应头
//
// CORS 与安全响应头直接使用 hertz-contrib 社区实现（功能更完整、维护更活跃），
// ekit 不自研。推荐的严格 CSP 策略见 contrib.DefaultCSP()。
//
//	import (
//	    "github.com/hertz-contrib/cors"
//	    "github.com/hertz-contrib/secure"
//	    contrib "github.com/oekit/middleware/contrib"
//	)
//
//	// CORS（如需前端直连）
//	h.Use(cors.New(cors.Config{
//	    AllowOrigins: []string{"*"},
//	    AllowMethods: []string{"GET","POST","PUT","DELETE","OPTIONS","PATCH"},
//	    AllowHeaders: []string{"Origin","Content-Type","Authorization","X-Trace-Id","X-Request-Id"},
//	}))
//
//	// 安全响应头（CSP / 防点击劫持 / nosniff / HSTS）
//	h.Use(secure.New(
//	    secure.WithContentSecurityPolicy(contrib.DefaultCSP()),
//	    secure.WithFrameDeny(true),
//	    secure.WithContentTypeNosniff(true),
//	    secure.WithReferrerPolicy("no-referrer"),
//	))
//
// 如需请求体/响应体大小指标：
//
//	pm := mw.NewPrometheusMetrics(mw.PrometheusConfig{
//	    Namespace:         "myapp",
//	    Registry:          metrics.Registry,
//	    EnableSizeMetrics: true,  // 开启 request_size_bytes / response_size_bytes
//	})
//
// 如需在指标中添加 service 标签（多服务共享同一 Prometheus 时）：
//
//	pm := mw.NewPrometheusMetrics(mw.PrometheusConfig{
//	    Namespace:   "myapp",
//	    ServiceName: "wechat",  // 所有指标自动添加 service="wechat" 标签
//	    Registry:    metrics.Registry,
//	})
//
// # 提供的指标
//
//   - <namespace>_requests_total{method, path, status_code}     — 请求计数
//   - <namespace>_request_duration_seconds{method, path}        — 请求延迟（秒）
//   - <namespace>_requests_in_flight{method, path}              — 当前并发请求数
//   - <namespace>_request_size_bytes{method, path}              — 请求体大小（需 EnableSizeMetrics）
//   - <namespace>_response_size_bytes{method, path}             — 响应体大小（需 EnableSizeMetrics）
//
// 路径标签使用路由模板（如 /api/user/:id），未匹配路由使用 "unnamed"，避免高基数标签爆炸。
//
// 在 handler 中写入响应：
//
//	mw.SuccessResp(c, userData)
//	mw.ErrorResp(c, 400, "参数错误")
//	mw.SuccessRespMsg(c, nil, "创建成功")
//
// 在 service 层返回业务错误：
//
//	return nil, errors.NewNotFoundError("项目不存在")
//	return nil, errors.NewBizError(1001, "余额不足")
//
// # 响应格式约定
//
// 所有 API 返回统一的 JSON 结构：
//
//	{
//	  "code": 0,          // 0=成功, 非0=业务错误码（400/404/500 等）
//	  "data": ...,        // 业务数据，失败时为 null
//	  "message": "success",
//	  "trace_id": "a1b2c3d4e5f6"  // 链路追踪 ID，用于日志关联
//	}
//
// ResponseMiddleware 会自动拦截 handler 返回的裸 JSON 并包装成上述格式。
// 通过 SuccessResp/SuccessRespMsg/ErrorResp/Fail 写出的统一信封或调用
// SkipResponseWrap 标记的响应不再包装（显式标记；不再按 JSON 内容嗅探
// 顶层 "code" 字段——裸业务响应即使恰含 code 字段也照常包装）。
//
// 生命周期: Stable
package mw
