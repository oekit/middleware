package mw

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/oekit/authx/identity"
	"github.com/oekit/logx"
	ekiterrors "github.com/oekit/pkg/errors"
)

// authLog 是认证中间件的 scoped logger（平台契约 §3）。
var authLog = logx.Delegating("middleware-auth")

// ErrInvalidToken 表示凭证无效（401）。TokenVerifier 返回它（含经
// fmt.Errorf("...: %w", mw.ErrInvalidToken) 包装）时，BearerTokenAuth
// 按「静态 token 不匹配」同语义回 401。
//
// #342 起是 identity.ErrInvalidToken 的**同值别名**：authx 实现返回 identity
// 哨兵（authx/identity 契约见其包文档），mw 侧 errors.Is 直接命中——两条
// 身份栈的错误语义零翻译。唯一可观测变化是哨兵消息文本（原 "mw: invalid
// token"，现 "identity: invalid token"）：errors.Is 判定不受影响。
//
// #356 起渲染层兑现契约的细节承诺：identity/errors.go 鼓励 %w 包装携带细节
// （账户停用/凭据已轮换/须先改初始密码等可自助修复的错误），命中哨兵的错误
// 剥掉哨兵自身消息后透传细节文本进 401 响应体；纯 sentinel（无包装细节）
// 保持恒定文案 "unauthorized" 不变。
var ErrInvalidToken = identity.ErrInvalidToken

// ErrForbidden 表示凭证本身有效、但该主体无权使用它（403）。TokenVerifier
// 用它在认证阶段直接表达「已识别身份但拒绝接入」，与 Authorizer 的
// 403 语义一致。
//
// #342 起是 identity.ErrForbidden 的同值别名（同 ErrInvalidToken 的打通
// 逻辑；消息文本 "mw: forbidden" → "identity: forbidden"）。#356 起同
// ErrInvalidToken：%w 包装的细节文本透传进 403 响应体，纯 sentinel 保持
// 恒定文案 "forbidden" 不变。
var ErrForbidden = identity.ErrForbidden

// Subject 描述当前请求的认证主体,供 Authorizer 决策。
// 默认 UserID 为空(纯 BearerToken 模式不解析),业务可借 WithAuthSubjectExtractor
// 从 JWT claims 填充。
//
// 协议中立投影：Authx() 把本结构转成 authx/identity.Subject（#342，身份与
// 传输面在契约层分离——Method/Path 走 identity.RequestInfo 通道）；反向转换
// 用 SubjectFromAuthx。authx 生态实现经 NewAuthxAuthorizer / NewAuthxToken-
// Verifier 接入本包接口，不再手搬 Claims。
type Subject struct {
	// UserID 用户唯一标识(由 SubjectExtractor 填充;默认为空——X-User-Id
	// 是客户端完全可控的请求头,v0.28.1 起默认不再读取,需要时用
	// WithAuthSubjectExtractor 显式注入提取逻辑)。
	UserID string
	// Roles 角色列表(给 RBAC 用,casbin.Enforce(sub, obj, act) 第 1 参数)。
	Roles []string
	// Claims 透传上游认证结果(例如 JWT claims),业务 Authorizer 内部自取。
	Claims map[string]any
	// Method HTTP 方法,给 Authorizer 用于 path-pattern 路由。
	Method string
	// Path 请求路径,给 Authorizer 用于 path-pattern 路由。
	Path string
}

// Authorizer 是 BearerTokenAuth 的鉴权钩子接口,token 验证通过后调起。
// 返回 (false, nil) → 业务拒绝,中间件返 403。
// 返回 (false, err) → 鉴权后端故障,中间件返 500(避免掩盖业务真实错误)。
//
// 设计:ekit 自身不依赖 casbin/jwt 等大 SDK,业务写 adapter 实现接口;
// P4 模式(SentryReporter)同款。
//
// 业务使用(casbin adapter,伪代码):
//
//	type casbinAuth struct{ e *casbin.Enforcer }
//	func (c *casbinAuth) Authorize(ctx, _, sub) (bool, error) {
//	    return c.e.Enforce(sub.UserID, sub.Path, sub.Method)
//	}
//	h.Use(mw.BearerTokenAuth(
//	    mw.WithBearerToken(token),
//	    mw.WithAuthAuthorizer(&casbinAuth{e: enforcer}),
//	))
//
// 官方依据:https://www.cloudwego.io/zh/docs/hertz/tutorials/third-party/middleware/casbin/
//
// #342 起 authx 侧实现免手搓桥接：实现协议中立的 authx/identity.Authorizer
// 后经 NewAuthxAuthorizer（或 WithAuthxAuthorizer 糖）接入，本接口的 hertz
// 绑定签名保持不变（存量 casbin adapter 零迁移）。
type Authorizer interface {
	Authorize(ctx context.Context, c *app.RequestContext, sub Subject) (bool, error)
}

// SubjectExtractor 是从 RequestContext 提取 Subject 的钩子,
// 业务可从 JWT claims / session 等任意来源填充。
// 默认不读任何请求头(UserID 为空;X-User-Id 等客户端可控头不可作为
// 默认 subject 来源,v0.28.1 安全修复)。
type SubjectExtractor func(c *app.RequestContext) Subject

// TokenVerifier 是 BearerTokenAuth 的可插拔凭证校验接口（#293）：
// token 进、认证主体出。静态预共享 token（WithBearerToken）是其退化实现；
// 动态凭证（API key 查库比对 / JWT 验签 / 外部 IdP introspect）经本接口
// 接入，不再各自手搓 401/403/500 出口。
//
// 返回值与错误分类：
//   - (Subject, nil)：校验通过。Subject 即认证主体（UserID/Roles/Claims），
//     中间件回填 Method/Path 后注入 context（SubjectFrom /
//     SubjectFromRequestContext 双写出口），Authorizer（若配置）拿同一
//     Subject 决策。
//   - (_, ErrInvalidToken)：凭证无效 → 401（与静态 token 不匹配同语义）。
//     可用 fmt.Errorf("...: %w", mw.ErrInvalidToken) 携带细节且仍被识别；
//     #356 起细节文本透传进 401 响应体（剥哨兵自身消息，纯 sentinel 保持
//     恒定文案 "unauthorized"）。
//   - (_, ErrForbidden)：凭证有效但主体无权使用它 → 403（细节透传同上）。
//   - (_, 其他 error)：校验后端故障（DB/IdP 不可用等）→ 500 并打 Error
//     日志——不把基础设施故障伪装成 401 触发客户端无意义地重试/轮换凭据，
//     错误文本不进响应体（可能携带内部细节）。
//
// 状态码面（#356 缺口③）：错误链上实现 `StatusCode() int` 窄接口的错误
// （errors.As 探测，%w 包装链中同样可探）优先定 HTTP 状态码——凭据格式
// 非法类客户端错误（结构无效的 JWT/缺必需 claim）属请求问题，业务可表达
// 400 等，不必被 401/403 二分法吞掉语义；未实现保持上述哨兵分型不变。
// 文案面独立于状态码面：细节只经哨兵 %w 包装契约透传，实现 StatusCode()
// 但未包装哨兵的错误用状态码对应的标准文案（第三方库错误文本可能携带
// 内部细节，不进响应体）。
//
// 与静态模式互斥：WithBearerToken（非空）与 WithTokenVerifier 同时配置
// 时构造期 panic（凭证校验单源，避免「静态串过了、verifier 没跑」的
// 口径分叉）；两者都缺同样构造期 panic（#97 fail-fast 口径延续）。
//
// verifier 模式不调用 SubjectExtractor：主体唯一来源是 Verify 的返回值，
// 已校验身份不得被客户端可控请求头二次改写。需要结合请求上下文判定的
// verifier 可直接读 c（例如 mTLS 对端证书、转发头）。
//
// #342 起 authx 侧实现免手搓桥接：实现协议中立的 authx/identity.TokenVerifier
// 后经 NewAuthxTokenVerifier（或 WithAuthxTokenVerifier 糖）接入；identity
// 哨兵与 mw.ErrInvalidToken/mw.ErrForbidden 同值，401/403 分型零翻译。
type TokenVerifier interface {
	Verify(ctx context.Context, c *app.RequestContext, token string) (Subject, error)
}

// TokenVerifierFunc 把普通函数适配成 TokenVerifier（闭包注入形态）：
//
//	h.Use(mw.BearerTokenAuth(mw.WithTokenVerifier(mw.TokenVerifierFunc(
//	    func(ctx context.Context, c *app.RequestContext, token string) (mw.Subject, error) {
//	        return lookupAPIKey(ctx, token) // 业务：查库比对/验签
//	    },
//	))))
type TokenVerifierFunc func(ctx context.Context, c *app.RequestContext, token string) (Subject, error)

// Verify 实现 TokenVerifier。
func (f TokenVerifierFunc) Verify(ctx context.Context, c *app.RequestContext, token string) (Subject, error) {
	return f(ctx, c, token)
}

// verifiedSubjectCtxKey 是认证主体在标准 context.Context 中的键（非导出
// 结构体类型，杜绝键碰撞）。#293 起 BearerTokenAuth 在校验通过后写入。
type verifiedSubjectCtxKey struct{}

// verifiedSubjectRequestKey 是认证主体在 Hertz RequestContext kv 中的键。
const verifiedSubjectRequestKey = "oekit_verified_subject"

// SubjectFrom 从 handler 的 context.Context 提取 BearerTokenAuth 注入的
// 认证主体（#293）。ok=false 表示本请求未经过 BearerTokenAuth 认证
// （未注册/被 SkipPaths 或 SkipFunc 豁免/WithAuthDisabled）。
//
// 静态 token 模式下 Subject 来自 WithAuthSubjectExtractor（默认仅含
// Method/Path，UserID 为空——静态串只证明「持有共享密钥」，不解析用户）；
// verifier 模式下 Subject 即 Verify 的返回值，Method/Path 已按本次请求
// 回填。Claims 原样透传，供下游读 scope/tenant 等自定义字段。
func SubjectFrom(ctx context.Context) (Subject, bool) {
	sub, ok := ctx.Value(verifiedSubjectCtxKey{}).(Subject)
	return sub, ok
}

// SubjectFromRequestContext 从 Hertz RequestContext 提取认证主体（与
// SubjectFrom 同源——中间件双写两处）。只持有 *app.RequestContext 的
// 辅助函数用这个出口。
func SubjectFromRequestContext(c *app.RequestContext) (Subject, bool) {
	v, ok := c.Get(verifiedSubjectRequestKey)
	if !ok {
		return Subject{}, false
	}
	sub, ok := v.(Subject)
	return sub, ok
}

// BearerTokenOptions 是 Bearer Token 认证中间件的配置。
type BearerTokenOptions struct {
	// Token 预共享的静态 token。与 Verifier 二选一：未配置任一且未显式
	// WithAuthDisabled 时构造期 panic（与 RateLimitMiddleware 对 Rate/Burst
	// 的 fail-fast 同口径，#97）——此前「为空直接放行」是静默 fail-open，
	// 运维误删一行 WithBearerToken 或配置中心读到空串，整个认证层就无声
	// 消失。
	Token string

	// Verifier 动态凭证校验钩子（#293），与 Token 二选一（同时配置
	// 构造期 panic）。配置后 Authorization Bearer token 交 Verify 判定，
	// 静态 Token 不参与比较；验证结果（Subject）注入 context 供下游读取。
	Verifier TokenVerifier

	// Disabled 显式关闭认证（本地联调/明确不需要认证的服务用）。
	// 置位后中间件等价于直通，不再要求 Token。这是一个可 grep、可审计的
	// 显式开关——「没配 token」与「明确决定不要认证」必须可区分。
	// 需要「有 Bearer 就验、失败按匿名放行」的可选认证用 WithAuthTolerant
	// （#356），本开关保持纯放行语义（不解析凭证）。与 Tolerant 互斥。
	Disabled bool

	// Tolerant 可选认证（#356 缺口②）：有 Bearer 就验，失败按匿名放行
	// （不渲染错误、直接 c.Next），验成功身份照常注入（与缺省模式同一
	// Subject 注入面）。与 Disabled 互斥（同时配置构造期 panic——纯放行
	// 与可选认证是两个决策，混配必是误配）；不豁免凭证单源校验（仍须
	// 配置 Token 或 Verifier 之一）。
	Tolerant bool

	// SkipPaths 不需要认证的路径列表，如 ["/ping", "/healthz", "/metrics"]。
	// 匹配语义（#187）：**精确匹配**（与 c.Path() 原文 == 比较，非 glob，
	// `*` 与 `/**` 无特殊含义——写 "/api/**" 不会豁免 /api/ 下的任何路径）；
	// glob 语义在同包的观测/限流家族（WithAccessLogSkipPaths/
	// WithRateLimitSkipPaths 的 pathx.MatchesPath），认证家族豁免面按显式
	// 声明制收窄。
	SkipPaths []string

	// SkipFunc 自定义跳过逻辑。返回 true 表示该路径不需要认证。
	// 与 SkipPaths 可同时使用，任一命中即跳过。
	SkipFunc func(path string) bool

	// Authorizer token 验证通过后调起的鉴权钩子(可选)。
	// 不设置时,BearerToken 通过即放行(仅认证无鉴权)。
	Authorizer Authorizer

	// SubjectExtractor 从 RequestContext 提取 Subject 传给 Authorizer。
	// 默认不读任何请求头(UserID 为空),Method/Path 自动设置——X-User-Id 是
	// 客户端完全可控的请求头,默认读它等于把鉴权粒度交给攻击者(v0.28.1 安全
	// 修复已移除该默认);仅可在网关已剥离该头的内网场景经 WithAuthSubject-
	// Extractor 显式注入提取逻辑(口径同 Subject 类型注释)。
	SubjectExtractor SubjectExtractor

	// ContextEnricher 验证通过后、c.Next 前的 ctx 改写钩子(#424):
	// 宿主把「由已验证身份派生的作用域值」(租户隔离谓词、请求级配额主体、
	// 审计主体投影)挂进下游 ctx。缺省 nil = 不改写(热路径只多一次 nil 判定)。
	//
	// 仅在「校验通过、Subject 已注入」的路径被调用(见 WithAuthContextEnricher)。
	ContextEnricher func(ctx context.Context, subject Subject) context.Context
}

// BearerTokenOption 配置 BearerTokenAuth。
type BearerTokenOption func(*BearerTokenOptions)

// WithBearerToken 设置预共享的静态 token。
func WithBearerToken(token string) BearerTokenOption {
	return func(o *BearerTokenOptions) {
		o.Token = token
	}
}

// WithTokenVerifier 注入动态凭证校验（#293），替代静态 WithBearerToken。
// verifier 返回的 Subject 即认证主体，校验通过后注入 context，下游用
// SubjectFrom / SubjectFromRequestContext 读取。
//
// 与 WithBearerToken 互斥（同时配置构造期 panic）；都不配且未
// WithAuthDisabled 同样构造期 panic（#97）。
func WithTokenVerifier(v TokenVerifier) BearerTokenOption {
	return func(o *BearerTokenOptions) {
		o.Verifier = v
	}
}

// WithAuthDisabled 显式关闭认证：中间件直通，不再要求 Token。
//
// 与「忘配 Token」的区别是本开关可 grep、可审计——代码评审能一眼看到
// 「明确决定不要认证」的决策点。Token 未配置且未设置本开关时，
// BearerTokenAuth 在构造期 panic（fail-fast，与 RateLimitMiddleware 同口径）。
//
// 本开关是**纯放行**（不解析凭证）。需要「有 Bearer 就验、失败按匿名放行、
// 成功照常注入身份」的可选认证用 WithAuthTolerant（#356）；两者互斥
// （同时配置构造期 panic）。
func WithAuthDisabled() BearerTokenOption {
	return func(o *BearerTokenOptions) {
		o.Disabled = true
	}
}

// WithAuthTolerant 启用可选认证（#356 缺口②）：有 Bearer 就验，失败按
// 匿名放行（不渲染错误、直接 c.Next），验成功身份照常注入——与缺省模式
// 同一 Subject 注入面（SubjectFrom / SubjectFromRequestContext 双写出口），
// Authorizer（若配置）仅在认证成功路径调起。
//
// 与 WithAuthDisabled 的分工：Disabled 是纯放行（不解析凭证，「明确决定
// 不要认证」，语义不变）；Tolerant 是「认证可选」——本地联调/灰度期/
// 公开内容加可选个性化的服务用它拿「有身份就用、没身份不挡」：
//   - 无/坏 Bearer 头 → 匿名放行（缺省模式是 401）；匿名是这类服务的
//     常态，不算错误；
//   - 校验失败（哨兵/静态 token 不匹配/后端故障）→ 一律匿名放行 + Warn
//     留信号（宁降级不阻断，口径同 TrustedHeadersIdentity 的
//     BadRolesAnonymous）；
//   - 校验成功 → 与缺省模式完全一致：Subject 注入、Authorizer 决策
//     （拒绝照常 403——鉴权面不参与「可选」降级，降级只发生在认证面）。
//
// 匿名路径不注入 Subject：下游以 SubjectFrom 返回 ok=false 识别匿名请求
// （与「中间件未注册」同读数）。与 WithAuthDisabled 互斥（同时配置构造期
// panic）；不豁免凭证单源校验——Tolerant 仍须配置 Token 或 Verifier 之一
// （没有校验源的「可选认证」就是 Disabled，混装只会掩盖误配）。
func WithAuthTolerant() BearerTokenOption {
	return func(o *BearerTokenOptions) {
		o.Tolerant = true
	}
}

// WithAuthSkipPaths 设置不需要认证的路径列表。
//
// 匹配语义（#187）：**精确匹配**（c.Path() 原文 == 比较，非 glob，`*` 与
// "/**" 无特殊含义——写 "/api/**" 不会豁免 "/api/users"，需逐条列出
// "/api/users"、"/api/orders"；glob 语义在同包观测/限流家族
// WithAccessLogSkipPaths/WithRateLimitSkipPaths）。需要前缀豁免时用
// WithAuthSkipFunc(strings.HasPrefix) 自行表达。
func WithAuthSkipPaths(paths ...string) BearerTokenOption {
	return func(o *BearerTokenOptions) {
		o.SkipPaths = append(o.SkipPaths, paths...)
	}
}

// WithAuthSkipFunc 设置自定义跳过逻辑。
// 返回 true 表示该路径不需要认证。
func WithAuthSkipFunc(fn func(path string) bool) BearerTokenOption {
	return func(o *BearerTokenOptions) {
		o.SkipFunc = fn
	}
}

// WithAuthAuthorizer 设置 token 验证通过后的鉴权钩子(casbin 等)。
// 不设置时 BearerToken 通过即放行(无鉴权)。
func WithAuthAuthorizer(a Authorizer) BearerTokenOption {
	return func(o *BearerTokenOptions) {
		o.Authorizer = a
	}
}

// WithAuthSubjectExtractor 设置从 RequestContext 提取 Subject 的钩子。
// 默认不读任何请求头(UserID 为空),需要身份信息时必须显式注入。
func WithAuthSubjectExtractor(fn SubjectExtractor) BearerTokenOption {
	return func(o *BearerTokenOptions) {
		o.SubjectExtractor = fn
	}
}

// WithAuthContextEnricher 注册「验证后 ctx 改写」钩子(#424)。
//
// 插桩位置:Subject 注入 context 之后、c.Next(ctx) 之前——钩子拿到的 ctx 已含
// 刚注入的 Subject(可经 SubjectFrom 读回同一份),钩子返回的 ctx 即下游
// middleware/handler/ORM 回调看到的 ctx。
//
// 用途:把「由已验证身份派生的作用域值」挂进下游 ctx——租户隔离谓词、请求级
// 配额主体、审计主体投影这类值只有在验证通过之后才有意义,而本包的既有钩子
// 都改不了 ctx:TokenVerifier 只出 Subject、SubjectExtractor 只出 Subject、
// Authorizer 只做放行判定。宿主过去只有两条别扭的路:① 在 verifier 里双跑
// 身份解析(同一凭据每请求验两次,查库型 verifier 翻倍);② 不采用本中间件、
// 自持全量认证。本钩子把「校验」与「作用域派生」分成两段,各干一件事。
//
// 不传本选项时行为逐字节不变(ctx 不被改写,热路径只多一次 nil 判定)。
//
// 用法:
//
//	h.Use(mw.BearerTokenAuth(
//	    mw.WithTokenVerifier(v),
//	    mw.WithAuthContextEnricher(func(ctx context.Context, sub mw.Subject) context.Context {
//	        return context.WithValue(ctx, tenantKey{}, sub.Claims["tenant"])
//	    }),
//	))
//
// 边界:
//
//   - 仅在「校验通过、Subject 已注入」的路径调用。Disabled(纯放行)与 Tolerant
//     的匿名降级路径(无/坏凭据)不调用——那里没有 Subject 可派生;Tolerant
//     校验成功路径照常调用(与缺省模式同一注入面,鉴权面仍照常 403)。
//   - 钩子返回 nil ctx 视为契约破坏(Go 惯例 ctx 不可为 nil):不 panic(宿主
//     钩子不该让请求崩),回落改写前的 ctx 并记一条 Warn 留信号(不静默)。
func WithAuthContextEnricher(fn func(ctx context.Context, subject Subject) context.Context) BearerTokenOption {
	return func(o *BearerTokenOptions) {
		o.ContextEnricher = fn
	}
}

func newBearerTokenOptions(opts ...BearerTokenOption) *BearerTokenOptions {
	cfg := &BearerTokenOptions{}
	for _, opt := range opts {
		opt(cfg)
	}
	if cfg.SubjectExtractor == nil {
		// 默认 UserID 为空（Method/Path 自动设）：X-User-Id 是客户端完全
		// 可控的请求头，认证通过后拿它做 Authorize 的 subject 等于把鉴权
		// 粒度交给攻击者（低权 token + X-User-Id: admin 冒充管理员）。
		// 网关已过滤该头的内网场景可用 WithAuthSubjectExtractor 显式启用。
		cfg.SubjectExtractor = func(c *app.RequestContext) Subject {
			return Subject{
				Method: string(c.Method()),
				Path:   string(c.Path()),
			}
		}
	}
	return cfg
}

// cutBearerToken 从 Authorization 头切出 token（RFC 7235 scheme 大小写
// 不敏感：bearer/Bearer/BEARER 均接受）。
//
// RFC 7235 的 credentials 语法是 `auth-scheme [ 1*SP ( token68 / ... ) ]`，
// 1*SP = 一个或多个空格：scheme 与 token 间允许多个 SP，token68 本身不含
// 空白。因此切出后 TrimSpace——"Bearer   secret"（多 SP）与 "Bearer secret "
// （尾空白）都必须切出干净的 "secret"，否则 ConstantTimeCompare 不匹配、
// 合法 token 被拒 401（#96）。切出后为空（"Bearer   "）视为格式非法。
func cutBearerToken(header string) (string, bool) {
	i := strings.IndexByte(header, ' ')
	if i <= 0 || !strings.EqualFold(header[:i], "bearer") {
		return "", false
	}
	token := strings.TrimSpace(header[i+1:])
	if token == "" {
		return "", false
	}
	return token, true
}

// classifyVerifyError 分型 verifier 错误 → (HTTP 状态码, 是否校验后端故障)。
//
// 分型顺序（#480 修订）：
//  1. 哨兵优先于 BizError：错误链同时含哨兵（ErrInvalidToken/ErrForbidden）
//     与 *errors.BizError 时，认证语义的 401/403 不被业务码改写。pkg BizError
//     自身实现 StatusCode() int（HTTPCode 权威直传），若状态码面先探测会让
//     「BizError(HTTPCode=500) 包住 ErrInvalidToken」变成 500 后端故障——与本
//     函数承诺的哨兵优先矛盾；
//  2. 状态码面（#356 缺口③）：错误链（errors.As 探测，%w 包装链中同样可探）
//     上有实现 StatusCode() int 的非 BizError 自定义错误时直接取其状态码——
//     凭据格式非法类客户端错误（结构无效的 JWT/缺必需 claim）属请求问题，
//     业务可表达 400 等，不必被 401/403 二分法吞掉语义；非 BizError 的自定义
//     状态码错误仍优先于哨兵（#356 组合形态保持：状态码取面、文案取哨兵细节）：
//     - 状态码 >= 500 同属校验后端故障（中#3）：IdP 不可用形态的自定义错误
//     （如 503）此前一律 backendFault=false——响应体正确但零日志，
//     TokenVerifier「后端故障 5xx + Error 日志」契约对状态码面失守；
//     - 状态码 <= 0 = 错误未表达有效 HTTP 语义（pkg BizError HTTPCode=0 的
//     「未指定」契约：BizCode→HTTP 推导归 StatusMapper 这一运行时动态面，
//     错误自身不背）→ 哨兵优先分型；未命中哨兵但错误链上是
//     *errors.BizError 时，用 StatusMapper 从其 BizCode 推导（与
//     Fail/writeBizError 同一映射单源——同一 BizError 走 mw.Fail 是 401/403、
//     走 verifier 不得变 500 的契约分叉由此消除）；mapper 输出非法
//     （不在 100..599）按 500 校验后端故障兜底，0 永不直接当 HTTP 状态码写出。
//
// 未命中（或状态码面未表达有效值、且无 BizError）按哨兵分型：
// ErrInvalidToken → 401、ErrForbidden → 403、其他 → 500（校验后端故障），
// 历史行为不变。
func classifyVerifyError(err error) (status int, backendFault bool) {
	var bizErr *ekiterrors.BizError
	hasBizErr := errors.As(err, &bizErr) && bizErr != nil
	if hasBizErr {
		// 哨兵优先于 BizError：错误链两者皆有时 401/403 分型不被业务码改写（#480）。
		switch {
		case errors.Is(err, ErrInvalidToken):
			return 401, false
		case errors.Is(err, ErrForbidden):
			return 403, false
		}
	}
	var sc interface{ StatusCode() int }
	if errors.As(err, &sc) {
		// 状态码面对 BizError 载体跳过（已在上方按哨兵优先判定；无哨兵时
		// 落到下方 mapper 单源），只留给业务自定义错误（#356 缺口③）。
		if _, isBiz := sc.(*ekiterrors.BizError); !isBiz {
			if status := sc.StatusCode(); status > 0 {
				return status, status >= 500
			}
		}
	}
	// 哨兵优先：401/403 分型不被错误链上并存的业务码改写。
	switch {
	case errors.Is(err, ErrInvalidToken):
		return 401, false
	case errors.Is(err, ErrForbidden):
		return 403, false
	}
	// pkg BizError：HTTPCode>0 时 StatusCode() 权威直传；HTTPCode=0（未指定）
	// 时 BizCode→HTTP 归 StatusMapper（与 Fail/writeBizError 单源）。mapper
	// 输出非法按 500 后端故障。
	if hasBizErr {
		if status := bizErr.StatusCode(); status > 0 {
			return status, status >= 500
		}
		if status := getStatusMapper()(bizErr.BizCode); status >= 100 && status <= 599 {
			return status, status >= 500
		}
	}
	return 500, true
}

// verifyErrorDetail 提取哨兵包装错误携带的细节文本（#356 缺口①）。
// identity/errors.go 契约鼓励 fmt.Errorf("...: %w", 哨兵) 包装携带细节——
// 账户停用/凭据已轮换/须先改初始密码等可自助修复的错误，此前被恒定文案
// 掩盖成不可解释的 401 墙。剥掉哨兵自身消息（fmt.Errorf "%w 在尾部" 的
// 惯例形态，兼容头部形态），剩余文本即细节；纯 sentinel（无包装细节）返回
// 空串，调用方回退恒定文案（响应体契约向后兼容）。仅哨兵命中错误参与本面
// （renderVerifyError 侧把关）：基础设施/第三方库错误文本永不进响应体。
func verifyErrorDetail(err error) string {
	msg := err.Error()
	for _, sent := range []string{ErrInvalidToken.Error(), ErrForbidden.Error()} {
		switch {
		case msg == sent:
			return "" // 纯 sentinel，无包装细节
		case strings.HasSuffix(msg, ": "+sent):
			msg = strings.TrimSuffix(msg, ": "+sent)
		case strings.HasPrefix(msg, sent+": "):
			msg = strings.TrimPrefix(msg, sent+": ")
		}
	}
	return strings.TrimSpace(msg)
}

// verifyErrorFallbackText 是无细节文本时的恒定文案（向后兼容红线：401/403/
// 500 维持历史响应体 "unauthorized"/"forbidden"/"authentication error"）。
// StatusCode 面引入的新状态码用标准原因短语的小写形式（400 → "bad
// request"），StatusText 未收录的码回退 500 文案。
func verifyErrorFallbackText(status int) string {
	switch status {
	case 401:
		return "unauthorized"
	case 403:
		return "forbidden"
	case 500:
		return "authentication error"
	}
	if t := http.StatusText(status); t != "" {
		return strings.ToLower(t)
	}
	return "authentication error"
}

// writeUnauthorized 写 401 响应并携带 WWW-Authenticate: Bearer（F16）。
//
// RFC 9110 §11.6.1 要求 401 响应带 challenge；本包认证面只有 Bearer 一种
// scheme（静态 token / TokenVerifier / SmartAuth 本地 JWT / 网关立证），
// 故固定 "Bearer"、不引入 realm 选项——需要 realm 的部署在反向代理层补充
// （多 realm 是同一端点多认证域的形态，超出本包「单认证面」契约）。
// 客户端/SDK 靠该头识别 scheme 触发凭据刷新/重试；缺头时只能盲猜。
func writeUnauthorized(c *app.RequestContext) {
	c.Response.Header.Set("WWW-Authenticate", "Bearer")
	ErrorResp(c, 401, "unauthorized")
}

// renderVerifyError 渲染 TokenVerifier 的错误响应（#356）。
//
// 分型见 classifyVerifyError：哨兵优先于 BizError（#480）；非 BizError 的
// 自定义 StatusCode() 窄接口错误按状态码面渲染（缺口③），否则落哨兵分型，
// 未实现者保持 401/403/500 历史行为；>=500 的状态码同属校验后端故障
// （中#3——响应体正确之外必须保留 Error 日志），<=0 视为「未指定」落哨兵
// 分型。本单点同供 SmartAuth 本地 JWT parse 失败路径复用（低#8，与
// BearerTokenAuth 三面同口径）。
//
// 文案面（缺口①）：命中哨兵的错误透传 %w 包装的细节文本（剥哨兵自身消息，
// 纯 sentinel 回退恒定文案）；未命中哨兵的错误只用状态码对应的标准文案，
// Error() 文本不进响应体——校验后端故障（5xx）照旧打 Error 日志，第三方
// 库错误（如 IdP SDK 的响应体携带型错误）可能夹带内部细节，细节面的唯一
// 入口是哨兵 %w 包装契约。需要「状态码 + 细节」组合时，业务自定义错误同时
// 实现 StatusCode() 并经 %w 链挂哨兵即可（两正交面自动组合）。
func renderVerifyError(ctx context.Context, c *app.RequestContext, path string, err error) {
	status, backendFault := classifyVerifyError(err)
	if backendFault {
		// 校验后端故障：显式 5xx + Error 日志（中#3：状态码面 >=500 的自定义
		// 错误同路——历史行为只覆盖哨兵兜底 500），不把基础设施故障伪装成
		// 401 触发客户端无意义地重试/轮换凭据；错误文本不进响应体。文案走
		// 统一回退单点——500 维持历史 "authentication error"，其余 5xx 用
		// 标准原因短语（与状态码面的文案规则同源）。
		authLog.CtxError(ctx, "token verifier error", "path", path, logx.ErrKey, err)
		ErrorResp(c, status, verifyErrorFallbackText(status))
		return
	}
	msg := ""
	if errors.Is(err, ErrInvalidToken) || errors.Is(err, ErrForbidden) {
		// 文案面（缺口①）：仅哨兵契约错误透传 %w 包装细节。
		msg = verifyErrorDetail(err)
	}
	if msg == "" {
		msg = verifyErrorFallbackText(status)
	}
	if status == 401 {
		// 401 统一携带 WWW-Authenticate: Bearer（F16，RFC 9110 §11.6.1）。
		c.Response.Header.Set("WWW-Authenticate", "Bearer")
	}
	ErrorResp(c, status, msg)
}

// BearerTokenAuth 返回一个 Bearer Token 认证中间件,可选配鉴权钩子。
//
// 构造期校验（fail-fast，#97）:
//
//	静态 Token（WithBearerToken）与动态 verifier（WithTokenVerifier）
//	必须**恰好配置一个**：
//	  - 都缺 → panic（「未配置」与「明确不要认证」必须可区分）；
//	  - 都配 → panic（凭证校验单源，避免两套口径分叉）；
//	  - WithAuthDisabled 显式关闭优先，等价于不注册本中间件；
//	  - WithAuthDisabled 与 WithAuthTolerant 同时配置 → panic（#356：
//	    纯放行与可选认证是两个决策，混配必是误配）。
//	此前的「Token 为空 → 直接放行」是运行期静默 fail-open（无日志无告警），
//	与同包 RateLimitMiddleware 对未配置 Rate/Burst 的构造期 panic 是两套
//	安全哲学；本函数对齐后者：误配必须在启动期炸响，而不是让认证层无声消失。
//
// 校验流程:
//  1. WithAuthDisabled → 直接放行（显式关闭，等价于不注册本中间件）
//  2. 路径在 SkipPaths（精确匹配，#187，非 glob）或命中 SkipFunc → 放行
//  3. 从 Authorization: Bearer <token> 切出 token（RFC 7235，格式非法 → 401；
//     Tolerant 模式按匿名放行，#356）
//  4. 凭证校验（单源）:
//     - 静态模式：与配置 token 做常量时间比较，不匹配 → 401（Tolerant 模式
//     按匿名放行）；随后用 SubjectExtractor 提取 Subject（默认仅
//     Method/Path）。
//     - verifier 模式：TokenVerifier.Verify(ctx, c, token) 出 Subject；
//     错误渲染先探 StatusCode() int 状态码面（#356 缺口③；>=500 视为校验
//     后端故障打 Error 日志——中#3），再落哨兵分型：ErrInvalidToken → 401，
//     ErrForbidden → 403，其他 error → 500；哨兵 %w 包装的细节文本透传进
//     响应体（#356 缺口①）。Tolerant 模式验失败一律按匿名放行（#356 缺口②）。
//  5. Subject 回填本次请求的 Method/Path 后注入 context（ctx +
//     RequestContext 双写），下游经 SubjectFrom / SubjectFromRequestContext
//     读取 principal 与 Claims。
//  6. Authorizer 不为 nil → 用同一 Subject 调 Authorize
//     - 拒绝 → 403
//     - 错误 → 500
//  7. 全部通过 → c.Next(ctx)
//
// 使用方式:
//
//	// 纯 BearerToken(无鉴权)
//	h.Use(mw.BearerTokenAuth(mw.WithBearerToken(token)))
//
//	// 动态凭证（API key 查库 / JWT 验签 / 外部 IdP）
//	h.Use(mw.BearerTokenAuth(mw.WithTokenVerifier(mw.TokenVerifierFunc(
//	    func(ctx context.Context, c *app.RequestContext, token string) (mw.Subject, error) {
//	        // 业务校验：查库比对 / 验签；失败按 401/403 分类返回
//	        return lookupToken(ctx, token)
//	    },
//	))))
//	// handler 侧读认证主体（静态/动态同源出口）:
//	sub, ok := mw.SubjectFrom(ctx)
//
//	// BearerToken + casbin 鉴权
//	h.Use(mw.BearerTokenAuth(
//	    mw.WithBearerToken(token),
//	    mw.WithAuthAuthorizer(&casbinAuth{...}),
//	    mw.WithAuthSubjectExtractor(func(c) mw.Subject {
//	        return mw.Subject{UserID: jwtClaims["user_id"].(string), ...}
//	    }),
//	))
//
//	// 本地联调/明确不需要认证：显式关闭（可 grep、可审计）
//	h.Use(mw.BearerTokenAuth(mw.WithAuthDisabled()))
//
//	// 可选认证（#356）：有 Bearer 就验、失败按匿名放行（公开内容加可选
//	// 个性化/灰度期）；handler 侧以 SubjectFrom 的 ok 区分匿名与已认证
//	h.Use(mw.BearerTokenAuth(mw.WithTokenVerifier(v), mw.WithAuthTolerant()))
//
// 钩子 panic 前提（TokenVerifier / Authorizer / ContextEnricher 三钩子同
// 口径，#436 裁决=维持现状 + 单源披露）：三钩子的 panic **不在钩子内隔离**，
// 直接向上传播，由栈序 Recovery 兜底渲染 500 统一错误体。宿主必须遵守栈序
// 硬规则（README「Recovery 都是硬性要求」段）：Recovery 注册在本中间件之前；
// 裸引擎（Hertz 缺省 PanicHandler=nil）下钩子 panic 会直接冲垮连接。
func BearerTokenAuth(opts ...BearerTokenOption) app.HandlerFunc {
	cfg := newBearerTokenOptions(opts...)

	if cfg.Disabled && cfg.Tolerant {
		panic("mw.BearerTokenAuth: WithAuthDisabled and WithAuthTolerant are mutually exclusive, pure pass-through and optional auth are different decisions")
	}
	if cfg.Disabled {
		return func(ctx context.Context, c *app.RequestContext) { c.Next(ctx) }
	}
	if cfg.Token != "" && cfg.Verifier != nil {
		panic("mw.BearerTokenAuth: WithBearerToken and WithTokenVerifier are mutually exclusive, configure exactly one credential source")
	}
	if cfg.Token == "" && cfg.Verifier == nil {
		panic("mw.BearerTokenAuth: credential verifier not configured, call WithBearerToken(token) or WithTokenVerifier(v) first (or WithAuthDisabled() to explicitly disable auth)")
	}

	skip := make(map[string]bool, len(cfg.SkipPaths))
	for _, p := range cfg.SkipPaths {
		skip[p] = true
	}

	return func(ctx context.Context, c *app.RequestContext) {
		path := string(c.Path())
		if skip[path] || (cfg.SkipFunc != nil && cfg.SkipFunc(path)) {
			c.Next(ctx)
			return
		}

		// RFC 7235: scheme 大小写不敏感；格式非法统一 401（Tolerant 模式按
		// 匿名放行，#356），不进入校验后端。
		t, ok := cutBearerToken(string(c.GetHeader("Authorization")))
		if !ok {
			if cfg.Tolerant {
				// 可选认证（#356 缺口②）：无/坏 Bearer 头按匿名放行——公开
				// 内容加可选个性化形态下匿名是常态，不算错误，不渲染。
				c.Next(ctx)
				return
			}
			writeUnauthorized(c)
			return
		}

		var sub Subject
		if cfg.Verifier != nil {
			// 动态凭证：主体唯一来源是 Verify 的返回值（不调 SubjectExtractor，
			// 避免已校验身份被客户端可控请求头二次改写）。
			s, err := cfg.Verifier.Verify(ctx, c, t)
			if err != nil {
				if cfg.Tolerant {
					// 可选认证（#356 缺口②）：验失败按匿名放行，不渲染错误
					// （宁降级不阻断，口径同 TrustedHeadersIdentity 的
					// BadRolesAnonymous）；Warn 留信号，坏凭证与后端故障
					// 都可观测。
					authLog.CtxWarn(ctx, "token verify failed, degraded to anonymous",
						"path", path, logx.ErrKey, err)
					c.Next(ctx)
					return
				}
				// 渲染先探 StatusCode() 状态码面（#356 缺口③），再落哨兵
				// 分型；哨兵 %w 包装的细节文本透传（#356 缺口①）。
				renderVerifyError(ctx, c, path, err)
				return
			}
			sub = s
		} else {
			if subtle.ConstantTimeCompare([]byte(t), []byte(cfg.Token)) != 1 {
				if cfg.Tolerant {
					authLog.CtxWarn(ctx, "static token mismatch, degraded to anonymous", "path", path)
					c.Next(ctx)
					return
				}
				writeUnauthorized(c)
				return
			}
			sub = cfg.SubjectExtractor(c)
		}

		// 路由信息以本次请求为准：verifier/extractor 填的值可能过期或不可信。
		sub.Method = string(c.Method())
		sub.Path = path

		// token 验证通过,可选鉴权（与下游读到的 Subject 同一份）。
		if cfg.Authorizer != nil {
			allowed, err := cfg.Authorizer.Authorize(ctx, c, sub)
			if err != nil {
				// 鉴权后端故障（5xx）：观测口径对齐 SmartAuth 的 authorizer error
				// 与同文件 verifier 5xx——必须留 Error 日志，否则 500 计数上涨
				// 但服务端零痕迹无法归因（#485）。
				authLog.CtxError(ctx, "authorizer error", "path", path, logx.ErrKey, err)
				ErrorResp(c, 500, "authorization error")
				return
			}
			if !allowed {
				ErrorResp(c, 403, "forbidden")
				return
			}
		}

		// 认证结果注入 context：ctx 与 RequestContext kv 双写（与
		// TrustedHeadersIdentity/SmartAuth 的双写出口同构），供下游 handler 读。
		ctx = context.WithValue(ctx, verifiedSubjectCtxKey{}, sub)
		c.Set(verifiedSubjectRequestKey, sub)

		// 验证后 ctx 改写钩子（#424）：Subject 注入之后、c.Next 之前——
		// 宿主把「身份派生的作用域值」（租户/配额主体/审计投影）挂进下游 ctx。
		// 缺省 nil = 不改写（热路径只多一次 nil 判定，行为逐字节不变）。
		if cfg.ContextEnricher != nil {
			enriched := cfg.ContextEnricher(ctx, sub)
			if enriched == nil {
				// 宿主钩子返回 nil ctx = 契约破坏（Go 惯例 ctx 不可为 nil）：
				// 不 panic（宿主钩子不该让请求崩），回落改写前的 ctx 并记一条
				// Warn 留信号（不静默）。
				authLog.CtxWarn(ctx, "auth context enricher returned nil context, keeping original context",
					"path", path)
			} else {
				ctx = enriched
			}
		}

		c.Next(ctx)
	}
}
