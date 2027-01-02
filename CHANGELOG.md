

## [v0.35.1] — 2027-01-02

- feat(timeout)：新增协作式请求超时中间件 RequestTimeoutMiddleware / EndpointTimeout / TimeoutConfig——deadline 经 ctx 传播而非中断 Hertz handler 链；handler 忽略 ctx 超时后返回时，未触碰的 200 响应经 ErrorResp 改写为 504（#535）

## [v0.35.0] — 2027-01-01

- BREAKING: 依赖与导入自 authx 迁到 kitx（oekit/authx 改名回 oekit/kitx）——go.mod require github.com/oekit/kitx v0.27.0，import authx/identity → kitx/identity；公开 API 名（Authx()/WithAuthxTokenVerifier/SubjectFromAuthx 等）保持不变。消费方需把 github.com/oekit/authx 换成 github.com/oekit/kitx（旧路径冻结 v0.26.4）

## [v0.34.8] — 2027-01-01

- 矩阵依赖地板对齐：authx v0.26.2 → v0.26.3、concurrency v0.55.7 → v0.55.8、core v0.25.5 → v0.25.6、core/transport/hertzbridge v0.1.2 → v0.1.3、logx v0.20.1 → v0.20.2、pkg v0.94.3 → v0.94.4、registry v0.12.3 → v0.12.4；上游 larksuite/oapi-sdk-go v3.14.0 → v3.15.0；无 API 变更

## [v0.34.7] — 2026-12-30

- accesslog ClientIP 注入缝改为合并多行 X-Forwarded-For 全链（#516）

关联问题单：middleware#516。

## [v0.34.6] — 2026-12-30

- logger 选项 nil 守卫补 typed-nil（access/audit/chainmw）（#510）

关联问题单：middleware#510。

## [v0.34.5] — 2026-12-28

- authx 门面 NewAuthxAuthorizer/NewAuthxTokenVerifier nil 守卫补 typed-nil（#502）；i18n 合并多条 Accept-Language 字段行（#503）

关联问题单：middleware#502、middleware#503。

## [v0.34.4] — 2026-12-28

- fix(ratelimit): 构造期拦截 NaN 速率，不再静默降级为不限速（#497）

关联问题单：middleware#497。

## [v0.34.3] — 2026-12-28

- docs(contrib): godoc 示例限定符由 mw. 改为 contrib.（#491）

关联问题单：middleware#491。

## [v0.34.2] — 2026-12-26

- 修复统一响应与认证边界缺陷：Fail 不再把 BizCode=0 渲染成成功信封，ResponseMiddleware 正确解析 Content-Type 媒体类型；AccessLog/AuditLog/Shedding 带原始栈重抛；JWT 拒绝负有效期与无 exp token；缓存层阻止匿名 Set-Cookie 会话回放并保留多值响应头（#476 #477 #478 #479 #480 #481 #482 #483 #484 #485 #486）

关联问题单：middleware#476、middleware#477、middleware#478、middleware#479、middleware#480、middleware#481、middleware#482、middleware#483、middleware#484、middleware#485、middleware#486。

## [v0.34.1] — 2026-12-23

- fix(auditlog): BufferedSink.Sink 释放读锁后再调用 drop/OnDrop，避免回调重入 Close/Sink 死锁

## [v0.34.0] — 2026-12-22

- BREAKING(response): ResponseMiddleware 删除顶层 "code" 字段 JSON 嗅探——改为显式已包装标记（SuccessResp/SuccessRespMsg/ErrorResp/Fail 自动置位；原样响应显式 SkipResponseWrap 或 WithSkipPaths/WithSkipPrefixes）；裸业务 JSON 即使顶层含 code 也统一包装

## [v0.33.0] — 2026-12-22

- BREAKING: SmartRBAC 删除裸 Authorized 头旧行为兼容档（TrustAuthorizedHeader/AuthorizedHeader 及选项）；GatewayTrust.TrustLoopback 由 *bool 改为 bool（零值 false，fail-closed，回环须显式 true）；SkipResponseWrap 删除 X-Oekit-No-Wrap 兼容响应头（仅 RequestContext kv）；删除 WithStaticToken/WithVerifier 命名别名；fail.go 删除死全局 notFoundChecker
refactor(chainmw): 适配 core v0.24.0 PanicError 单一载体 + 地板波

## [v0.32.0] — 2026-12-20

- fix(ratelimit): MaxEntries 缺省回填护栏 100000 + 缺省护栏首触一次告警（#453）；fix(response): 空前缀回历史语义「匹配一切」+ 构造期 WARN（#126）；fix(contrib): WithIgnoreQueryOrder 归一化改字节级双射，编码 value/path 不再塌缩缓存键（#125）；fix(pprof): WithDebugPrefix 推导 fgprof 兄弟前缀同步隐藏 + 新增 WithDebugFgprofPrefix（#124）；fix(chainmw): Recovery 补下游以 *PanicError 形式返回的日志与上报路径（#123）；fix(csrf): Secret 空串构造期 fail-fast（#122）；fix(contrib/jwt): 签发与验签同源，密钥轮换后自签 token 不再被自家 401；fix(ratelimit): plainLimiter 跟版 concurrency Reserve 双返回签名；chore(deps): 三方依赖全量升级

## [v0.31.0] — 2026-12-12

- feat(auth): BearerTokenAuth 补「验证后 ctx 改写」钩子——新增 WithAuthContextEnricher，Subject 注入后、c.Next 前改写 ctx（#424）

关联问题单：middleware#424。

## [v0.30.1] — 2026-12-10

- fix(chainmw): 上报预算 ctx 传播、构造期归一与慢炸 panic 信号保底（审计 P2-1/P3-1/P3-2 收口，#419）; feat(api-lifecycle): 接入清单与 --check-compat-doc + 口径书引用（#413/#414）; build(deps): x/crypto 0.60.0 收编（#417）

## [v0.30.0] — 2026-12-08

- feat(ratelimit): 补 RateFunc↔KeyFunc 稳定性不变量与换桶抖动观测（#403）、主构造器 maxEntries 容量护栏入口（#404）与坏值 opt-in 拒绝逃生口（#405）; fix(chainmw): panic 上报钩子加时间预算防止拖住请求路径（#406）; chore(api-lifecycle): 接入 4 包 API 生命周期清单（#401）

## [v0.29.0] — 2026-12-07

- feat(ratelimit): 按 key 动态配额入口 WithRateLimitRateFunc——每请求解析 (perMin, burst)，配额变更即时生效（换桶语义），走 concurrency AllowWithRateWithRetryAfter 组合入口（速率热更+容量护栏判定一次锁内完成，overCap 显式化）；导出 RateLimitReject 拒绝响应写回单点（429 + Retry-After + X-RateLimit-Reset）；并发地板 v0.44.0（middleware#396）

关联问题单：middleware#396。

## [v0.28.0] — 2026-12-05

- fix: R6 深度审计修复——F1 角色头同名多值 fail-closed（堵客户端注入 admin 提权，与 UID/Username 同口径）；F6 单值空角色头视同无角色；F4 verifier BizError(HTTPCode=0) 经 StatusMapper 推导（401 不再误判 500）；F5 默认栈顺序契约（AccessLog 覆盖尾随 429/503/401）+ doc outer→inner 表；F9 自定义 Recovery ErrorHandler panic 隔离；F10 SetStatusMapper(nil) fail-fast + 非法 HTTPCode 归一 500；F12 StackConfig 统一归一豁免面（/healthz 不再被包壳）；F15 新增 WithAuditLogRedactPathPrefixes 审计路径脱敏；F16 401 统一携带 WWW-Authenticate: Bearer。

## [v0.27.2] — 2026-12-04

- fix(auth): StatusCode 面 5xx 错误补 Error 日志 + SmartAuth 本地 JWT 失败路径复用渲染单点（#370，第七轮审计 Lane3 中#3+低#8；backendFault 判据补 status>=500、parse 失败走 renderVerifyError 三面继承）；随车 pkg 地板 v0.69.0（BizError.StatusCode 家族接线消费面）

关联问题单：middleware#370。

## [v0.27.1] — 2026-12-02

- feat(hmw): trace 贯穿选项面（middleware#366）——MiddlewareWith(opts ...HMWOption) 新入口（Middleware() 保留为零参委托，历史行为逐字不变）：WithTraceIDSource(fn) 注入链路权威 trace 提取器（ok=true 覆盖客户端头与自生成；OTel 场景注入 traceid.SpanTraceFromContext 即得 span 优先，双轨闭合；缺省 nil=零破坏）+ WithIDLength(n) 自生成 ID 长度可配（32 位 W3C 平台口径）。hmw 保持 otel-free（trace API 面归 tracing/traceid，R3 根依赖棘轮口径）。tracing 地板 v0.5.0 → v0.5.1（SpanTraceFromContext/NewIDWithLength 随发）。

关联问题单：middleware#366。

## [v0.27.0] — 2026-12-02

- feat(auth): BearerTokenAuth 三面增强（mw#365，oekit/middleware#356）：①verifier 细节透传——identity 契约的 %w 包装细节文本进入响应体（可自助修复的错误不再伪装成 401 墙），纯 sentinel 回退恒定文案向后兼容，非哨兵错误文本永不外泄；②WithAuthTolerant 可选认证——有 Bearer 就验、失败按匿名放行、成功照常注入身份，与 WithAuthDisabled（纯放行语义不变）/WithAuthSkipFunc 并列，构造期互斥校验；③状态码面——verifier 错误实现 StatusCode() int 窄接口时先于哨兵分型取状态码（errors.As 探面），未实现保持 401/403/500 历史行为。随车同地板 pkg v0.68.2

关联问题单：middleware#356。

## [v0.26.1] — 2026-12-01

- refactor: SkipPaths glob 构造期预检收编 pathx.ValidateGlob 单源（2026-12-01 服务族审计条目 5，middleware#357）——四处手抄「filepath.Match(p, "") + panic 判据」（chainmw/accesslog #161、prometheus #201、ratelimit、auditlog #201+#206）收敛为 pathx.ValidateGlob 一份；auditlog 空 pattern 拦截（#206）为独立语义判据保留原位；panic 文案改为内嵌单源错误（含模式与位置）。pkg 地板随迁 v0.67.0

## [v0.26.0] — 2026-11-30

- - feat: 导出 `SetRateLimitRejectHeaders`（middleware#347，2026-11-30 深挖审计主发现 sim 1.00）——hertz/governance 因本函数未导出而同构本地化的逐字副本退役，限流拒绝响应头口径归一；hostOnly 两处改 `convert.HostOnly` 委托（pkg#628 三份同型归一）。连带地板波：core v0.21.0（scalar-sink）/ pkg v0.65.0 / concurrency v0.42.0（Close(ctx) 契约，测试面三处随迁）/ logx v0.14.0 / registry v0.10.0。

## [v0.25.0] — 2026-11-30

- feat(authx): 新增 authx 中立身份契约适配层（#342，PR #343）——NewAuthxAuthorizer/NewAuthxTokenVerifier 适配壳（RequestContext 摘取 → authx/identity 契约，401/403/500 分型与 mw 同口径）+ WithAuthxAuthorizer/WithAuthxTokenVerifier BearerTokenOption 糖 + Subject.Authx()/SubjectFromAuthx 双向投影 + ErrInvalidToken/ErrForbidden 哨兵同值别名（errors.Is 零翻译）。存量 Subject/Authorizer/TokenVerifier 导出签名零变更（additive）；唯一可观测变化：两哨兵消息文本改由 identity 契约发出（mw: → identity: 前缀，errors.Is 判定与响应体不受影响）。authx 地板随迁 v0.16.0（identity 契约包）。

关联问题单：middleware#342。


## [v0.24.0] — 2026-11-29

- refactor(contrib)!: 删除死 API 面 GlobalCache 与 RegisterPprof（#329）——0 生产调用方；GlobalCache→Cache（每次调用独立实例，#300 形态）、RegisterPprof→RegisterDebug（公网部署口径）。另含 fix(chainmw): Recovery 返回错误路径改 errors.As 并覆盖 async/pkg 收编载体（#331）——%w 包装/多载体流经链时零上报的真缺陷修复（PR #332，回归测试修复前必红）。

关联问题单：middleware#329。

## [v0.23.1] — 2026-11-23

- build: 依赖地板对齐（矩阵地板波次）——新地板：github.com/oekit/pkg v0.60.0 。零行为变化；已发布产物的 go.mod 地板此前滞后于矩阵登记版本，本版把新地板焊进已发布产物。

## [v0.23.0] — 2026-11-21

- 第三轮设计/缺陷审计（2026-11-21）middleware 修复：

- fix: TrustedHeadersIdentity 对身份头多值（PeekAll>1）fail-closed 401，与 SmartAuth 共用 hasMultiValueHeader 原语——网关 append 注入下客户端自带头不再成为首值冒充（#299）
- fix: Response SkipPaths 补 pathx.MatchesPath glob，三中间件同 matcher（StackConfig.SkipPaths 文档化）——/internal/** 不再只对 AccessLog 生效（#299）
- feat: SmartAuth 立证成功写 attested 标记，SmartRBAC 默认只认标记（裸 X-Auth-Authorized 失效）；WithTrustAuthorizedHeader 显式兼容旧行为+构造告警（#300）
- fix: auditlog OnDrop/dropDetail 独立 recover——OnDrop panic 不再杀死后台 flush 循环（#300）
- feat: contrib.Cache 改每次调用独立实例（旧全局单例改名 GlobalCache 并 Deprecated，二次带 option panic）——多路由组 store/prefix/TTL 可隔离（#300）
- feat: BearerTokenAuth 可插拔 TokenVerifier（WithTokenVerifier/WithVerifier + TokenVerifierFunc）——动态凭证接入不再手搓；Subject 注入 ctx/RequestContext（SubjectFrom），ErrInvalidToken→401/ErrForbidden→403/其他→500；静态 token 行为保留（#293）

关联问题单：middleware#299、middleware#300、middleware#293。

## [v0.22.0] — 2026-11-20

- ⚠ 行为变更：Fail 的 ErrNoInstances tier（依赖无可用实例）body code 由 503 收敛为 BizError 50300（HTTP 仍 503、message "service unavailable" 不变）——与 kitex 桥 no-instance / shedding 过载同一码段，码段监控不再拆双 series（#291）
docs(shedding): 过时注释同步——收敛后 50300 与 Fail 不再区分「过载 vs 依赖不可用」，两轨同码段由 message 区分（#291）

关联问题单：middleware#291。

## [v0.21.0] — 2026-11-18

- 导出 GatewayTrustPresented——网关信任头呈现判定单源,thin wrapper 消费方不再复刻 #184 折叠条件;SmartAuth 内部同走导出版(#284)

关联问题单：middleware#284。

## [v0.20.1] — 2026-11-18

- hmw trace_id 生成收敛 traceid.NewID 单一真相源,生成格式由 8hex-3hex 变 12 位纯 hex(白名单兼容;按第 9 字符写断言的下游需跟进)(#273);prometheus registerReuse 删私有实现改调 metrics.RegisterReuse 单源(#274)

关联问题单：middleware#273、middleware#274。

## [v0.20.0] — 2026-11-16

- - auditlog 新增 method 维度过滤 `WithAuditLogMethods`：与 AuditedPaths 取交集（path 命中且 method 命中才产出事件），构造期 fail-loud 校验；缺省不过滤、现有行为零回归（#267）。
- auditlog 新增 `WithSinkFlushTimeout`：运行时与收尾 flush 的 inner sink 调用带 deadline，超时归因 `sink_timeout`（不再误记 buffer_full）；Close 在有界预算内返回并给出「已缓冲事件未确认落盘」终态（#267）。

关联问题单：middleware#267。

## [v0.19.4] — 2026-11-15

- feat: GatewayTrust 新增 TrustLoopback *bool——显式 false 关闭回环恒可信豁免（回环来源必须签名立证，防同机伪造漏写即放行），nil/true 保持既有语义、显式 TrustedSources 命中仍优先（#261）

关联问题单：middleware#261。

## [v0.19.3] — 2026-11-15

- SmartAuth AuthModeAuto nil parse 兜底（#250）：parse 为 nil 不再走空指针路径
- SkipPaths 单源两中间件同口径（#251）：同一份 StackConfig.SkipPaths 不再喂出两套语义
- AccessLog 用法示例与默认配置一致（#252）：示例宣称的默认行为与实现对齐
- ClientIPFunc 第三参不再恒传 nil（#253）：按签名约定传递真实参数
- Fail 三级判定顺序与文档编号对齐（#254）：NotFoundErrChecker 判定序按文档口径实现
- RegisterDebugGroup 文档指向修正（#255）：不存在的 README 锚点改指真实位置

关联问题单：middleware#250、middleware#251、middleware#252、middleware#253、middleware#254、middleware#255。

## [v0.19.2] — 2026-11-14

- refactor(lark): interface{} → any(1.18 别名),零行为差异

## [v0.19.1] — 2026-11-14

- refactor(i18n,response): sort.Slice/SortStable → slices.SortFunc/SortStableFunc（q 值稳定排序语义保持）+ JSON 深度扫描 for 计数 → range over int——行为等价现代化

## [v0.19.0] — 2026-11-13

- 关停/审计/I18n 批：legacy 路径删除（#179）、hertz header 单源 core/transport/hertzbridge（#180）、I18n 锁外发布+single-flight+退避（#182）、SmartAuth Auto 立证不降级（#184）、JWT runtime 毒化修复（#185）、WithJWTAlgorithm 文档修正与 errJWT 哨兵导出（#186）、SkipPaths 语义声明统一（#187）、InfraPaths 函数化（#188）、hmw trace_id 注释勘误（#189）、BufferedSink 泛型化（#192）、AuditEvent IP/UA/Extra 缝（#193）、logx.ErrKey 收口（#196）、hook panic 隔离（#207）、Close 超时回归钉（#208）、flush 失败计数（#209）、AuditLog 钩子 panic 隔离（#210）、I18n loader 预算（#211）

关联问题单：middleware#179、middleware#180、middleware#182、middleware#184、middleware#185、middleware#186、middleware#187、middleware#188、middleware#189、middleware#192、middleware#193、middleware#196、middleware#207、middleware#208、middleware#209、middleware#210、middleware#211。

## [v0.18.1] — 2026-11-13

- fix: 审计/i18n 面第六轮 sweep 五单——BufferedSink flush panic 就地收编+循环不死+丢弃留痕（#207）、flush 失败按事件数计入 Dropped/OnDrop 观测口（#208）、Close 超时错误透传语义与 Sink∥Close 并发 -race 回归钉（#209）、auditEventOf 六个 With*Func 提取钩子 panic 隔离（#210）、I18n loader 单次预算（缺省 3s 可配 WithI18nLoaderTimeout）+single-flight 等待位有界+失败退避阀对挂起态生效（#211）

关联问题单：middleware#207、middleware#208、middleware#209、middleware#210、middleware#211。

## [v0.18.0] — 2026-11-12

- refactor(transport): hertzTransporter 删除，统一消费 core/transport/hertzbridge 单源（#180，#177 治本）——ServerContext 适配不再自持双份实现，middleware 与 hertz 桥接单点维护；transporter Values 大小写口径缺陷（#183）随 hertzbridge 消费一并治本收敛。
- **BREAKING**（#179）：删 legacySkipResponseWrapHeader 废弃兼容路径——旧包装豁免响应头 X-Zeus-No-Wrap 的兼容读取按承诺到期移除，SkipResponseWrap 只写 RequestContext kv + X-Oekit-No-Wrap；消费方如仍依赖旧头需改用 X-Oekit-No-Wrap 口径。
- fix(i18n): I18n ensureCatalog 锁外发布 + single-flight 去重 + 失败退避（#182）——发布移出锁外消除竞态窗口，并发加载 single-flight 去重，失败指数退避。
- build: 依赖地板对齐——core v0.15.0（引入 transport/hertzbridge）、concurrency v0.34.1、logx v0.10.0、metrics v0.3.0、registry v0.5.15、tracing v0.4.2、pkg v0.46.0；清理 replace 本地调试残留。

关联问题单：middleware#177、middleware#179、middleware#180、middleware#182。

## [v0.17.0] — 2026-11-11

- feat(smartauth): SmartAuth 双模式认证中间件（#169）——网关信任头立证 vs 本地 JWT 兜底，两模式可切换（AuthModeGatewayOnly / AuthModeLocalOnly）可组合（AuthModeAuto：呈现网关立证验不过 401 不降级、未呈现落本地 JWT），下游 6 服务同款装配不再各自手搓信任模型。本地校验面 JWTParseFunc 与 kitx/jwt 的 Parse/ParseSymmetric/Manager.ParseTyped 同形收窄（token 进、Subject 出，业务 adapter 包一层即得）——依赖方向先查过 go.mod：middleware→kitx 并不存在，校验面经注入缝交付，两个模块都不新增依赖、不引反向依赖。
- feat(smartauth): 网关信任头立证原语 TrustHeaderNames / GatewayTrust / VerifyGatewayTrust / GatewaySign / GatewayCanonical（#169）——HMAC-SHA256 规范串 `method\nuri\nuid\nusername\nroleIDs\nauthorized\nmcp\ntimestamp` + 90s 时间窗防重放 + 内网来源/网关签名双立证（回环恒信，TrustedSources 网段可配），网关侧 GatewaySign 与服务侧校验同一实现（规范串单点，杜绝两侧漂移）。**头伪造防护面**单点收编：立证失败/免认证路径/本地模式一律剥掉全部信任头（剥头防伪造——含 X-Auth-Authorized，「链上加一行头跳过本地 RBAC」的伪造路径关死，全部身份头进签名规范串）、多值信任头（头注入）按伪造 fail-closed、缺 UID 不立证、签名绑定 uid/uri/时间戳（换用户/换端点重放均失配）。失败即未认证并剥头。
- feat(smartauth): SmartRBAC「网关已鉴权放行，否则本地 RBAC 兜底」（#169）——X-Auth-Authorized=1（GatewayAuthorizedValue，网关注入侧与判定侧同常量）跳过本地 RBAC，否则调本地 RBAC handler 兜底；部署前提（须防客户端伪造该头）写进契约：置于 SmartAuth 之后（立证失败已剥头）或网关保证剥同名头。认证成功 Subject 注入 TrustedClaims 双写出口（ClaimsFrom/ClaimsFromRequestContext 零样板，网关/本地两模式同一读取口），admin 判定与 TrustedHeadersIdentity 同源（resolveTrustedIdentityConfig 单一实现）。
- 现代语言特性：min/max 内建收编时间窗双向偏斜判定（`max(now.Sub(at), at.Sub(now))`）；errors.Join 聚合信任头名冲突（构造期 fail-fast 一次列全部冲突，不逐个挤牙膏）；for range int 收敛头名两两互异校验的计数循环；sync.OnceFunc 本版无贴合处（认证中间件无 once 收口需求，不硬凑）。

关联问题单：oekit/middleware#169。

## [v0.16.2] — 2026-11-11

- build: 依赖地板对齐——github.com/oekit/registry v0.5.14（发版 train 检查面 G 拦下旧地板后抬升）。

- fix(chainmw): AccessLog SkipPaths 构造期预检 glob 语法——坏 pattern 构造期 panic（fail-fast，同 SheddingMiddleware 姿势），不再被宽松 matcher 静默吞成「不匹配」让「不落日志」的路径恢复落日志（含 token 段）且零信号（#161）

关联问题单：oekit/middleware#161。

- docs(auth): BearerTokenOptions.SubjectExtractor 字段注释订正为「默认不读任何请求头（UserID 为空）」——与 v0.28.1 安全修复后的实现及同文件其余 3 处文档口径一致，不再推荐已移除的 X-User-Id 冒充形态（#164）

关联问题单：oekit/middleware#164。

- chore: #142（contrib/cache 默认 CacheKey 身份维度）核实已由 v0.16.0（0990384）修复、5 个回归测试全绿，本版无 #142 代码变更。

## [v0.16.1] — 2026-11-11

- - build: 依赖地板对齐（floor sync，无代码变更）

## [v0.16.0] — 2026-11-10

- - feat: AuditLog 审计日志一等中间件——who/what/when/outcome 结构化事件、AuditSink/BatchedSink 缓冲落库、显式声明制审计面（#141）
- - fix(contrib/cache): 缓存 key 补身份头维度——X-Auth-* 可信网关形态不再跨用户共享响应，WithCacheIdentityHeaders 可配（#142）

关联问题单：middleware#141、middleware#142。

## [v0.15.1] — 2026-11-10

- - build: 依赖地板对齐（floor sync，无代码变更）

## [v0.15.0] — 2026-11-10

- - feat(identity): OverrideTrustedClaims 可信覆写口——strip-then-inject 与全局解析共存，单向闸+Admin 重算+身份头剥离（#136）
- - feat: mw.InfraPaths 标准探活路径常量；accesslog/ratelimit 未显式传 SkipPaths 时兜底，显式传完全覆盖（#137）
- - fix(chainmw): Recovery 的 panic 日志路径隔离——二次 panic 不再击穿，先上报后打日志（#138）
- - fix(contrib): JWTAuth 验签密钥改实例私有，多实例不再共享最后注册密钥；**BREAKING**：验签热轮换改为构造新实例重注册（#139）

关联问题单：middleware#136、middleware#137、middleware#138、middleware#139。

## [v0.14.1] — 2026-11-09

- fix(contrib/cache): 归一化按原始编码字节级双射——编码字符不再塌缩（#125）
- fix(response): 空前缀恢复匹配一切语义 + 空串 WARN（#126）
- docs(accesslog/ratelimit): skip-path glob 单段不跨 / 的语义写明（#127）

关联问题单：middleware#125、middleware#126、middleware#127。

## [v0.14.0] — 2026-11-09

- fix(contrib): CSRF Secret 空串构造期 fail-fast（#122）
- fix(chainmw): Recovery 补 *PanicError 返回路径上报——与 core/chain 语义一致（#123）
- fix(contrib): WithDebugPrefix 作用于 fgprof + WithDebugFgprofPrefix 显式覆盖（#124）

关联问题单：middleware#122、middleware#123、middleware#124。

## [v0.13.15] — 2026-11-08

- build: 依赖地板对齐——本版把 oekit 依赖地板抬到各依赖当前最新已发布版本（matrix-tools/scripts/align_floors.py 维护轮）

## [v0.13.14] — 2026-11-08

- fix(contrib/cache): 默认 CacheKey 并入 Authorization 身份哈希——认证响应不再跨用户共享（#106）：此前默认 CacheKey=RequestURI 不含身份维度，A 认证后的响应（含 Set-Cookie）在 TTL 内可被任何请求同 URI 的 B 命中⇒会话泄露（越权/会话固定）
- build: 终局地板/版本行对齐（全矩阵收口，纯基线声明不发版）
- docs: 版本引用对齐最新 tag（refresh_versions）

关联问题单：middleware#106。

## [v0.13.13] — 2026-11-07

- fix(fail): Fail/FailWithData 改用 errors.AsBizError——typed-nil *BizError 在错误出口自身 panic 关闭（#95）
- fix(auth): cutBearerToken 切出后 TrimSpace——RFC 7235 多 SP 形态的合法 token 不再被拒（#96）
- fix(auth): 认证缺配置从静默放行改为构造期 panic + WithAuthDisabled 显式开关——与限流 fail-fast 哲学统一（BREAKING，依赖旧行为需显式关闭）（#97）
- feat(identity): TrustedHeadersIdentity trusted-gateway 身份中间件——「网关已验签、信任注入头」形态收编，解析容错三策略显式化（#98）
- fix(transport): hertzReplyHeader.Add 改真追加——同名多值响应头不再被覆盖（#99）
- fix(response): WithSkipPrefixes 段边界校验——"/mcp" 不再连带豁免 "/mcp-v2/..."（#100）

关联问题单：middleware#95、middleware#96、middleware#97、middleware#98、middleware#99、middleware#100。

## [v0.13.12] — 2026-11-06

- build: 矩阵依赖地板对齐（第二轮发版后置）

## [v0.13.11] — 2026-11-06

- build: 矩阵依赖地板对齐（维护轮 #233）

## [v0.13.10] — 2026-11-06

- build: 矩阵依赖地板对齐（维护轮 #233）

## [v0.13.9] — 2026-11-06

- **BREAKING** fix(accesslog): ClientIP 默认口径 fail-closed——不再采信任意来源的 X-Forwarded-For（[#83](https://github.com/oekit/middleware/issues/83)）——此前走 `c.ClientIP()`，hertz 默认信任任意网段的 XFF：直连方每请求换一个伪造 XFF 即可任意改写访问日志与 sink 记录里的来源 IP，落库消费方（审计/安全分析按 IP 归因）全被毒化；而同仓 ratelimit 的 `defaultIPKey` 早已为同款风险改用直连地址——同一仓库两个模块对同一问题口径相反，accesslog 是更该防的那面（IP 进审计链）却用更弱口径。修法与 ratelimit 口径合一：默认取**对端地址**（去端口，复用 ratelimit 的 hostOnly），可信网段为空；代理拓扑（RemoteAddr=上游网关）经新增 `WithAccessLogClientIP` 注入解析缝（签名对齐 `pkg/convert.ResolveClientIP`，推荐直接包一层；oekit/hertz clientip.GetClientIP 同源）。**升级可见（0.x minor 允许 breaking）**：直连部署行为不变（对端地址）；经不可信代理头的部署从「伪造值」变为「网关地址」——受影响方应注入可信网段而非回退旧行为

关联问题单：middleware#83。

## [v0.13.8] — 2026-11-03

- feat(ratelimit): SkipPaths 白名单 + 限流响应头 + TokenBucket 配额出口接线（#78）

关联问题单：middleware#78。

## [v0.13.7] — 2026-11-02

- build: 矩阵内依赖地板 `pkg` v0.31.0 → v0.31.1（维护轮全量对齐；本版不含 API 变更）

## [v0.13.6] — 2026-11-02

- fix(fail): WrapBizError 的 cause 落日志（壳文案排障盲区）

## [v0.13.5] — 2026-10-31

- fix(contrib/jwt): 签发与验签必须同源——密钥轮换后自签 token 曾被自家 401；cache 冻结后 opts 不再被改写

## [v0.13.4] — 2026-10-29

- build: 依赖地板对齐——concurrency 抬到 v0.23.2

## [v0.13.3] — 2026-10-28

- fix(prometheus): 同名 collector 必须**复用已注册的实例**——此前只吞掉 `AlreadyRegisteredError`，把新建的（未注册的）collector 留在字段里 ⇒ 同一 Registry + namespace 下构造第二个 `PrometheusMetrics` 时它的全部指标都不会出现在采集端，而构造函数却「成功」返回 ⇒ 故障完全静默。代码注释写着「复用已注册的 collector」，实现并没有复用

## [v0.13.2] — 2026-10-23

- docs: 补 v0.5.1 旁支版本事实声明——该版本不在主线版本线上（发布时刻晚于 v0.6.0），当前请用主线版本 v0.13.1+（#46）

## [v0.13.1] — 2026-10-22

- build(deps): larksuite/oapi-sdk-go/v3 v3.12.1 → v3.12.2（零代码改动）

## [v0.13.0] — 2026-10-22

### feat(accesslog)：内建日志可关闭/改道——只采不写或注入宿主 logger（[#38](https://github.com/oekit/middleware/issues/38)）
- `mw.AccessLogMiddleware` 此前**总是自己写一行日志**（`logx.Delegating("access")` 写死）（#38），
  宿主想用自己的 logger 输出同一份记录就会**双写**——想用库的
  `WithAccessLogRedactPathPrefixes`（防「URL 路径即凭证」路由把 token 写进日志）
  与 `WithAccessLogSkipPaths`，又不能接受库那行输出，只能整段手搓、库的 redaction
  能力用不上
- 新增两个入口（issue 给的两个方案都做了）：
  - `mw.WithAccessLogSilent() AccessLogOption`——**只采不写**：不写任何日志
    （访问日志本身与 sink 失败/panic 的告警日志都不写），**采集行为完全不变**：
    SkipPaths 判定、路径脱敏、sink 调用（时机与顺序不变）、panic 请求的记录
    产出（`AccessRecord.Panic=true`）与按原值重抛都照常——所以库的脱敏与跳过
    能力在静默下依然可用，宿主拿 sink 或自己的采集逻辑输出记录即可
  - `mw.WithAccessLogLogger(l logx.Logger) AccessLogOption`——把内建日志改道到
    宿主 logger（消息 `request` 与字段 method/path/status/latency_ms/ip 不变），
    宿主不必再写一份；`nil` 被忽略（保持默认 logger）。宿主用 zap 等非 logx
    后端时自行实现 `logx.Logger` 适配，或用 `logx.SetDefault` 整体换后端
- 内核 `chainmw` 新增同构的 `chainmw.WithSilent()`（kitex 经 `ToKitex` 桥接
  同步获得）；根包薄壳按 `Silent`/`Logger` 装配进内核选项
- 与 `WithAccessLogLogger` 叠加时静默优先：注入的 logger 只用于 sink 告警，
  静默下也不写
- 行为变更：无参调用与既有配置的输出**逐字不变**（默认仍用内建 Delegating
  logger、仍写日志）——新增能力均为 opt-in
- 测试：内核 2 例（静默不写日志 + sink/脱敏照常、skip 与 panic 记录照常）+
  根包 4 例（静默下采集不变、sink 故障静默且不影响响应、静默下 panic 记录
  Panic=true、注入 logger 只写一条且字段不变、选项装配）

## [v0.12.1] — 2026-10-19

- build: 矩阵内依赖地板对齐（align_floors 不动点）：concurrency v0.5.4 → v0.17.0、logx v0.6.0 → v0.7.0、core v0.7.0 → v0.9.2、pkg v0.11.0 → v0.15.1

## [v0.12.0] — 2026-10-18

### fix(accesslog)：panic 请求同样产出访问记录（[#20](https://github.com/oekit/middleware/issues/20)）
- 此前栈序 Recovery → AccessLog 下 handler panic 直接穿过 AccessLog 到达外层（#20）
  Recovery——**状态码、耗时、路径全部无记录**，最需要观测的请求反而零记录，
  故障时段 access log 完全失明
- `chainmw.AccessLog` 内核在 **panic 恢复点**产出
  `AccessRecord{Panic: true, Err: "panic: <摘要>"}`——记 Warn 日志（Hertz 薄壳
  status 按 Recovery 缺省 500，字段含 `panic=true`）、照常喂 `WithAccessLogSink`
  （落库场景 panic 请求同样留痕）——随后**按原值重新抛出**，外层 Recovery
  （或框架自身 recover）照常处理；kitex 经 ToKitex 桥接同步获得
- 根包 `mw.AccessRecord` 新增 `Panic bool` 字段；`SkipPaths` 命中的 panic 不记录
  （跳过 = 不记录口径不变）；v0.11.0 CHANGELOG 的「panic 零访问记录」行为澄清
  自本版起废止
- 测试：内核 1 例（恢复点记录 + 重抛 + skip 不触发）+ 端到端 2 例
  （DefaultMiddleware 下 panic 记录 Status=500/Panic=true 且响应仍为统一错误体）

## [v0.11.0] — 2026-10-18

### feat(accesslog)：落库 sink + 响应自管一键形态 + 适用边界文档（[#18](https://github.com/oekit/middleware/issues/18)）
- **`WithAccessLogSink(AccessSink)`**：访问记录旁路消费者（#18）——同一份记录
  `AccessRecord{Method, Path, Status, Latency, ClientIP, UserAgent, TraceID}`
  （与日志字段同源，Path 已脱敏）交给调用方自己的 access_log 表 / 审计上报；
  `c *app.RequestContext` 同传，可读鉴权中间件注入的 userId 等业务键（仅本次调用内
  有效，异步落库只持有 rec）。sink 返回 error 或 panic 都只记 Warn、**绝不影响主链路**；
  多个 sink 彼此隔离按序调用；`SkipPaths` 命中不触发（跳过 = 不记录，日志与落库口径一致）
- **`chainmw.WithSink`** 内核级同构能力（`AccessSink func(ctx, req any, rec AccessRecord) error`，
  `runSink` 隔离 error/panic）——根包 Hertz 薄壳逐 sink 注册进内核，kitex 经 ToKitex
  桥接同步获得（一份逻辑两端跑，#14 口径）
- **`StackConfig.DisableResponseWrap`**：栈内不挂 ResponseMiddleware，得到
  TraceID → Recovery → AccessLog——「响应体由各 handler 自己构造、与既有 API 契约对齐」
  的服务一键形态；**`StackConfig.AccessLogOptions`** 透传 sink/脱敏等额外选项
  （SkipPaths 仍单点传入）
- 文档（doc.go / README / DefaultMiddleware godoc）新增「适用边界」：本栈面向响应契约
  统一的服务；响应自管请用 DisableResponseWrap 或 MinimalMiddleware + AccessLog；
  ResponseMiddleware 只包顶层无 `code` 的裸 JSON、已含 `code` 原样放行；中间件可按
  路由组装配（Hertz `Use`/`Group` 接受变参，栈切片直接 `...` 展开，组内再叠自家 JWT/ApiKey）
- 既有行为澄清（测试钉住）：panic 请求在栈序 Recovery → AccessLog 下无访问记录
  （panic 穿过 AccessLog 直达外层 Recovery），与 sink 无关

## [v0.10.0] — 2026-10-18

### feat(stack)：指标一步形态 `StackConfig.Prometheus`（[#16](https://github.com/oekit/middleware/issues/16)）
- `DefaultMiddleware(StackConfig{Prometheus: &PrometheusConfig{...}})`——非 nil 时
  Prometheus 中间件**保证挂栈首**（先于 TraceID 精确记录耗时），SkipPaths 单点传入
  （未显式设置时同步全栈 SkipPaths，杜绝「两处传参不一致」「忘挂栈首」两类手抄漂移）
- nil = 维持零指标，行为与现状逐位一致；旧两步写法（NewPrometheusMetrics + 手动
  h.Use 在前）保留可用
- 10+ 服务各自手抄的两步装配（含已实际观察到的漂移）可收敛为一行

## [v0.9.0] — 2026-10-18

### Added（[#14](https://github.com/oekit/middleware/issues/14)：主栈复用 chain 内核，一份逻辑两端跑）

- **`chainmw.Recovery` 新中间件**（transport 无关内核）：panic 捕获为
  `*chain.PanicError` + Error 日志 + panic 隔离的监控上报钩子
  （`WithRecoveryReporter`；钩子内部 panic 被隔离记日志、上报丢弃，不影响
  原始 panic 语义）。kitex 经 `kitex/chainmw.ToKitex` 桥接即同步获得同等
  能力——此前链侧只有 core/chain.Recovery（无日志、reporter 无 panic 隔离，
  而第三方监控 SDK 恰是最可能 panic 的代码）；`WithRecoveryLogFields`/
  `WithRecoveryLogger` 支持框架桥接定制日志
- **`chainmw.AccessLog` 增强**：`WithSkipPaths`（glob，按原始 Operation 匹配、
  不受脱敏影响）、`WithRedactPathPrefixes`（webhook/{token} 类路径脱敏）、
  `WithLogMessage`/`WithLogFields`（自定义日志消息与字段构建器）；日志升级
  为 `Ctx*` 系（自动携带 trace_id）
- **`chainmw.RedactPath` 导出**：路径前缀脱敏原语（原根包私有实现上收，
  #12 语义不变）

### Changed（内部重构，对外行为零变化）

- 根包 `RecoveryMiddleware`/`AccessLogMiddleware` 改为 chainmw 内核薄壳：
  panic 捕获/日志/上报隔离、SkipPaths 匹配、脱敏、耗时采集收敛到 chainmw
  单点维护；SkipPaths、SentryReporter、响应格式、日志 logger/消息/字段与
  顺序、公开 API 签名全部不变（reporter 隔离日志文案与 v0.8.0 前一致）
- 根包内置 hertz→core/transport 服务端适配器（与 hertz/transportx 同构；
  不能 import hertz/transportx——hertz/chainmw 反向依赖本仓成环）；经
  AccessLogMiddleware 的下游 handler 现可经 `transport.FromServerContext`
  读协议无关传输信息（纯增益，ctx 新增一个键）

### Fixed

- docs: CHANGELOG v0.7.2/v0.8.0 版本头补齐（heredoc 事故残留的 `## [` 坏头
  与 `vv0.1.7` 笔误）

## [v0.8.0] — 2026-10-18

- fix(mw): `StackConfig.SkipPaths` 贯通 ResponseMiddleware（#15）——原实现只喂给 AccessLog，「一键标准栈」把 /metrics 包成 {"code":0,...} 信封导致 Prometheus 解析失败；SkipPaths 语义更新为「跳过标准栈处理的路径」（引擎级功能测试钉住）
- fix(deps): metrics v0.1.7、tracing v0.2.2 地板对齐（零代码改动）

## [v0.7.2] — 2026-10-17

- fix(deps): logx 地板 v0.5.0 → v0.6.0、registry 地板 v0.4.0 → v0.4.1（零代码改动）

## [v0.7.0] — 2026-10-17

### Added（go-kratos 对齐）
- `chainmw` 新子包：transport 感知的框架无关中间件（基于 core/chain + core/transport）——
  `AccessLog`（Kind/Operation/耗时/错误，经 transport 上下文）、`MetadataPropagate`（req→resp
  header 透传）。一份实现可经 hertz/kitex 桥接跨协议复用；与根包 mw（Hertz 栈）互补
### Changed
- 依赖升级：registry v0.4.0（SPI 包提升至模块根）、core v0.7.0

## [v0.6.2] — 2026-10-17

- pkg 地板 v0.11.0；concurrency 地板 v0.5.4

## [v0.6.1] — 2026-10-17

- fix(deps): pkg 地板 v0.9.3 → v0.10.0（拆分版，零代码改动）；concurrency 地板 v0.5.2 → v0.5.3

## [v0.6.0] — 2026-10-17

- **fix(ratelimit)**：默认 KeyFunc 去端口——`RemoteAddr().String()` 含端口，
  限流桶按 TCP 连接而非按客户端：直连场景客户端新建连接即新桶（绕过限流），
  代理场景全体折叠进网关连接（[#13](https://github.com/oekit/middleware/issues/13)）。
  保留直连地址语义（防伪造 XFF 造无限桶）不变；代理拓扑按真实客户端 IP
  限流仍走 `engine.SetClientIPFunc` + 自定义 `KeyFunc`（godoc 已写明）
- **feat(accesslog)**：新增 `WithAccessLogRedactPathPrefixes`——「URL 路径即
  凭证」的路由（webhook/{token} 类）命中前缀后日志只记前缀、其余替换为
  `/ ***`，token 不再落日志；SkipPaths 判定不受脱敏影响
  （[#12](https://github.com/oekit/middleware/issues/12)）
- docs(hmw)：README 明确 `MinimalMiddleware`（TraceID → Recovery）为最小
  安全栈——hertz 无默认 PanicHandler，只挂非 Recovery 栈的消费方 handler
  panic 即进程崩溃（[#10](https://github.com/oekit/middleware/issues/10)）

## [v0.5.1] — 2026-10-17

- fix(deps): 内部依赖地板全量对齐最新——concurrency v0.5.2、logx v0.5.0、metrics v0.1.6、registry v0.3.1、tracing v0.2.1、pkg v0.9.3；go 维持 1.26.0（tracing/OTel 生态传导）

> **⚠️ 本版本不在主线版本线上**（旁支版本，事实声明见 [oekit/middleware#46](https://github.com/oekit/middleware/issues/46)）
>
> - 本仓主线自 **v0.5.0**（「仓库重置后的首个版本（旧版本号 v0.1.0–v0.4.0 已清空重做）」）起算；**v0.5.1 不是该主线上的版本**。
> - 发布时刻 **2026-10-17 16:52:47 +0800**，**晚于**同线的 `v0.6.0`（16:08:29）——版本号在时间线上回退，系发布时的笔误。
> - 内容为一次依赖地板对齐（自带 `registry v0.3.1` 地板——该版本仍有 `registry/registry`），现路径 `github.com/oekit/middleware` 可安装可编译。
> - **当前请使用主线版本**（`v0.13.1+`）。
> - tag **保留不删**：已发布 tag 在 Go module proxy 上有缓存，删 tag / 重推 = 已缓存消费方集体中毒。
> - 跨仓门禁口径见 [oekit/matrix-tools#88](https://github.com/oekit/matrix-tools/issues/88)（发布序列倒挂检测）。

## [v0.5.0] — 2026-10-17

仓库结构重置后的首个版本（历史与旧版本号 v0.1.0–v0.4.0 已清空重做，从 v0.5.0 起算）。

### 目录结构

```
github.com/oekit/middleware              # package mw — 自研标准中间件栈（模块根）
├── contrib/                             # package contrib — hertz-contrib 桥接
└── hmw/                                 # package hmw — trace_id 注入
```

- **核心包 `mw` 提升到模块根**：import 从 `github.com/oekit/middleware/middleware`
  改为 `github.com/oekit/middleware`（包名仍为 `mw`）
- **删除重复层** `middleware/contrib/`（与根 `contrib/` 字节级重复的副本）
- **删除废弃转发层** `middleware/traceid/hmw/`（原 Deprecated 兼容层）（#11）

### 能力面（自 ekit 拆分保留）

- `DefaultMiddleware` — 一键标准栈：TraceID → Recovery → Response → AccessLog（零指标强制）
- `MinimalMiddleware` — 最小安全栈：TraceID → Recovery
- `ResponseMiddleware` — 统一 JSON 响应 `{code, data, message, trace_id}`（#9），
  支持 `WithSkipPaths` / `WithSkipPrefixes` 声明式跳过 + `SkipResponseWrap` 逃生舱
- `RecoveryMiddleware` — panic recovery（可选 SentryReporter 钩子）
- `AccessLogMiddleware` — 请求访问日志
- `PrometheusMetrics` — HTTP 指标（显式拼装，不在默认栈）
- `RateLimitMiddleware` / `RateLimitMiddlewareWithLimiter` — 令牌桶限流
- `SheddingMiddleware` — CPU 自适应降载（opt-in，不入默认栈）
- `BearerTokenAuth` — Bearer Token 认证（Authorizer 鉴权钩子）
- `I18n` — Accept-Language 国际化
- `Fail` / `FailWithData` / `ErrorResp` / `SuccessResp` — 统一错误出口与响应写入
- `hmw.Middleware` — trace_id 生成/透传/白名单校验
- `contrib` — JWT/Sessions/Swagger/CSRF/pprof/Gzip/ETag/BasicAuth/ReverseProxy/Sentinel/Lark 等桥接

### 迁移（从旧路径）

| 旧 | 新 |
|---|---|
| `github.com/oekit/middleware/middleware` | `github.com/oekit/middleware` |
| `github.com/oekit/middleware/middleware/contrib` | `github.com/oekit/middleware/contrib` |
| `github.com/oekit/middleware/middleware/traceid/hmw` | `github.com/oekit/middleware/hmw` |
