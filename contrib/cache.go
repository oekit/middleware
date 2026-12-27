package contrib

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/hertz-contrib/cache"
	"github.com/hertz-contrib/cache/persist"
)

const (
	defaultCacheExpiration = time.Minute
	defaultCachePrefix     = "ekit"
)

// cacheOptions 是 Cache 的配置集合,通过函数选项累积。
type cacheOptions struct {
	expiration      time.Duration
	prefix          string
	store           persist.CacheStore
	strategy        cache.GetCacheStrategyByRequest
	onHit           cache.OnHitCacheCallback
	onMiss          cache.OnMissCacheCallback
	onShareSngl     cache.OnShareSingleFlightCallback
	beforeReply     cache.BeforeReplyWithCacheCallback
	ignoreOrder     bool // NewCacheByRequestURI vs NewCacheByRequestURIWithIgnoreQueryOrder
	identityHeaders []string
}

// CacheOption 是 Cache 的配置选项函数类型。
type CacheOption func(*cacheOptions)

// WithCacheExpiration 设置默认缓存过期时间,默认 1 分钟。
func WithCacheExpiration(d time.Duration) CacheOption {
	return func(o *cacheOptions) { o.expiration = d }
}

// WithCachePrefix 设置缓存 key 前缀(多服务共用 Redis 时防冲突),默认 "ekit"。
func WithCachePrefix(prefix string) CacheOption {
	return func(o *cacheOptions) { o.prefix = prefix }
}

// WithCacheStore 注入自定义 CacheStore(Redis 等)。
// 业务需先构造 persist.NewRedisStore(client) 再传入。
// 未设置时默认用 persist.NewMemoryStore。
func WithCacheStore(store persist.CacheStore) CacheOption {
	return func(o *cacheOptions) { o.store = store }
}

// WithCacheStrategyByRequest 自定义"是否缓存"判定。
// 返回 (cacheable, strategy) — cacheable=false 直接放行不缓存,
// strategy 用作 cache key + expire。
func WithCacheStrategyByRequest(fn cache.GetCacheStrategyByRequest) CacheOption {
	return func(o *cacheOptions) { o.strategy = fn }
}

// WithOnHitCache 缓存命中时回调(用于打点等)。
func WithOnHitCache(cb cache.OnHitCacheCallback) CacheOption {
	return func(o *cacheOptions) { o.onHit = cb }
}

// WithOnMissCache 缓存未命中时回调。
func WithOnMissCache(cb cache.OnMissCacheCallback) CacheOption {
	return func(o *cacheOptions) { o.onMiss = cb }
}

// WithOnShareSingleFlight 共享 single-flight 时的回调(防缓存击穿)。
func WithOnShareSingleFlight(cb cache.OnShareSingleFlightCallback) CacheOption {
	return func(o *cacheOptions) { o.onShareSngl = cb }
}

// WithBeforeReplyWithCache 写入响应前的回调(用于脱敏等)。
func WithBeforeReplyWithCache(cb cache.BeforeReplyWithCacheCallback) CacheOption {
	return func(o *cacheOptions) { o.beforeReply = cb }
}

// WithIgnoreQueryOrder 使用 NewCacheByRequestURIWithIgnoreQueryOrder
// (缓存 key 不计 query 顺序 — GET /a?x=1&y=2 与 /a?y=2&x=1 命中同一缓存)。
func WithIgnoreQueryOrder() CacheOption {
	return func(o *cacheOptions) { o.ignoreOrder = true }
}

// defaultCacheIdentityHeaders 是 trusted-gateway 身份形态的缺省头名清单
// (middleware#142)——与本仓 identity.go TrustedHeadersIdentity 的缺省头名
// (X-Auth-User-ID / X-Auth-Username / X-Auth-Role-IDs)对齐:矩阵内服务的
// 标准鉴权形态把用户身份放在这些头里,Authorization 头不存在。contrib 不
// 反向依赖根包,头名在此复刻;漂移由 TestCache_AuthIdentityHeadersScopeKey
// 等缓存身份语义测试钉住。
var defaultCacheIdentityHeaders = []string{
	"X-Auth-User-ID",
	"X-Auth-Username",
	"X-Auth-Role-IDs",
}

// WithCacheIdentityHeaders 自定义参与默认缓存 key 身份维度的请求头清单
// (middleware#142)。缺省为 defaultCacheIdentityHeaders(X-Auth-* 三头);
// 网关以非缺省头名注入身份(如 X-Tenant-ID)时用同名清单覆盖。
// 空参调用视作未设置(保持缺省)。
func WithCacheIdentityHeaders(names ...string) CacheOption {
	return func(o *cacheOptions) {
		if len(names) > 0 {
			o.identityHeaders = append([]string(nil), names...)
		}
	}
}

// Cache 返回 hertz HTTP 缓存中间件,默认按 RequestURI 作 key、60s 过期、
// 内存存储(进程级,重启失效)。Redis 等分布式场景用 WithCacheStore 注入。
//
// ⚠️ 默认只缓存 GET(2026-09-05 复审修复):上游 hertz-contrib/cache 的
// NewCacheByRequestURI strategy 恒返回 true 不分方法,全局挂载时 POST/
// PUT/DELETE 的 2xx 响应也会被缓存重放。ekit 包装层默认对非 GET 请求直接
// 放行不缓存,对齐本注释一贯宣称的"GET 缓存"语义;业务通过
// WithCacheStrategyByRequest 显式接管缓存判定时,方法过滤由业务负责。
//
// ⚠️ 身份维度与默认 key(middleware#106,middleware#142 扩展):默认
// CacheKey=RequestURI 不含身份维度——认证后的响应(含 Set-Cookie)若跨用户
// 共享即是会话泄露。默认行为是两道防线的组合:
//
//  1. 带 Authorization 头**或 trusted-gateway 身份头**的请求照常缓存,
//     但默认 key 并入对应身份的 SHA-256 前 16 hex:Authorization 请求得
//     `RequestURI|auth:<hash>`;身份头请求(X-Auth-User-ID / X-Auth-Username /
//     X-Auth-Role-IDs——与本仓 identity.go TrustedHeadersIdentity 的缺省
//     头名对齐,矩阵内服务的标准鉴权形态即网关注入 X-Auth-* 且无
//     Authorization 头)得 `RequestURI|id:<hash>`(全部非空头值规范拼接后
//     哈希)。两类后缀独立叠加:网关注入 X-Auth-* 而服务持单一共享
//     service token 的拓扑下,Authorization 哈希相同、身份头哈希不同
//     ⇒ 不同用户不同条目。无 Authorization 也无身份头的请求保持纯
//     RequestURI(匿名用法 key 与旧默认一致)。身份头清单可经
//     WithCacheIdentityHeaders 覆盖。
//  2. 无任何可哈希身份维度(无 Authorization 且无身份头)而仅带 Cookie 的
//     请求直接放行不缓存——cookie 会话没有稳定可哈希的身份头,缓存重放
//     Set-Cookie 的风险仍在。
//  3. 响应侧守卫（#483）：匿名请求（无可哈希身份维度）的响应含 Set-Cookie
//     时不写入缓存（首访种会话的 Set-Cookie 不会被缓存回放给后续匿名请求）；
//     任何响应的 Cache-Control 含 no-store/private 时同样不写缓存。已带稳定
//     身份的请求按身份哈希 key 隔离，原有缓存/重放语义不变。
//  4. 命中重放保真（#484）：缓存命中回放时多值响应头（多条 Set-Cookie /
//     X-Multi 等）经快照按 Add 逐值还原——上游 replyWithCache 逐值 Set 会让
//     同名多值只剩最后一个；命中与未命中响应保持等价。
//
// 认证接口仍**强烈建议**经 WithCacheStrategyByRequest 自定义含业务身份
// (用户 ID 等)的 CacheKey:对身份头做哈希只保证「不跨身份共享」,不保证
// 粒度最优——token 轮换、同用户多 token 都会拆成独立缓存条目。自定义
// strategy 时上述默认防线(方法守卫/身份放行)不再生效,由业务全权负责。
//
// 业务使用:
//
//	// 简单 GET 缓存 1 分钟
//	h.Use(contrib.Cache())
//
//	// 自定义 5 分钟 + key 前缀
//	h.Use(contrib.Cache(
//	    contrib.WithCacheExpiration(5*time.Minute),
//	    contrib.WithCachePrefix("my-svc"),
//	))
//
//	// Redis 分布式缓存
//	h.Use(contrib.Cache(
//	    contrib.WithCacheStore(persist.NewRedisStore(redisClient)),
//	    contrib.WithCacheExpiration(10*time.Minute),
//	))
//
// # 实例隔离（#300）
//
// 每次调用返回独立实例：store/prefix/expiration/strategy 全部收在本次调用
// 的闭包里，多个路由组可分别配 Redis/内存/不同 prefix/TTL，互不串扰。
//
// 官方依据:https://www.cloudwego.io/zh/docs/hertz/tutorials/third-party/middleware/cache/
// (上游 strategy 返回 false 时 c.Next(ctx) 直接放行 — 非 GET 走同一通道)
func Cache(opts ...CacheOption) app.HandlerFunc {
	o := resolveCacheOptions(opts)
	mw := buildCache(o)
	if o.strategy != nil {
		// 业务显式接管缓存判定：方法过滤/凭证守卫由业务负责；命中重放的
		// 多值响应头恢复（#484）仍由包装层兜住。
		return func(ctx context.Context, c *app.RequestContext) {
			mw(ctx, c)
			restoreCacheReplyHeaders(c)
		}
	}
	return func(ctx context.Context, c *app.RequestContext) {
		if string(c.Method()) != http.MethodGet {
			c.Next(ctx)
			return
		}
		// 会话泄露防护（middleware#106，middleware#142 扩展，防线组合）：
		// 1) 带 Authorization 头或身份头（X-Auth-*，trusted-gateway 形态）
		//    的请求照常缓存，但默认 key 已并入对应身份的 SHA-256 短哈希
		//    （defaultCacheStrategy）——同 URI 不同凭证/不同网关用户
		//    ⇒ 不同缓存条目，私有响应（含 Set-Cookie）不跨用户共享；
		// 2) 无任何可哈希身份维度（无 Authorization 且无身份头）而仅带
		//    Cookie 的请求直接放行不缓存——cookie 会话没有稳定可哈希的
		//    身份头，缓存重放 Set-Cookie 的风险仍在（认证接口建议自定义
		//    含身份的 CacheKey，见 Cache godoc 的身份维度说明）；
		// 3) 响应侧守卫（#483）：匿名请求首访若响应种 Set-Cookie（如会话
		//    引导端点），store 守卫拒绝写入——否则后续所有匿名请求会命中
		//    同一条目重放他人的会话 cookie。匿名标记经 context 传给 store。
		hasIdentity := hasStableCacheIdentity(c, o.identityHeaders)
		if !hasIdentity && len(c.Request.Header.Peek("Cookie")) > 0 {
			c.Next(ctx)
			return
		}
		if !hasIdentity {
			ctx = context.WithValue(ctx, cacheAnonymousKey{}, true)
		}
		mw(ctx, c)
		restoreCacheReplyHeaders(c)
	}
}

// resolveCacheOptions 应用 option 与缺省值，返回每次调用独立的配置副本。
func resolveCacheOptions(opts []CacheOption) cacheOptions {
	var o cacheOptions
	for _, opt := range opts {
		opt(&o)
	}
	if o.expiration == 0 {
		o.expiration = defaultCacheExpiration
	}
	if o.prefix == "" {
		o.prefix = defaultCachePrefix
	}
	if len(o.identityHeaders) == 0 {
		// 拷贝兜底:不与包级缺省清单共享底层数组(只读约定)。
		o.identityHeaders = append([]string(nil), defaultCacheIdentityHeaders...)
	}
	return o
}

// cacheAnonymousKey 是 context 键：标记当前请求无任何可哈希身份维度
// （#483 响应侧守卫）。匿名且响应含 Set-Cookie 时 store 守卫拒绝写入。
type cacheAnonymousKey struct{}

// cacheReplyHeadersKey 是 RequestContext kv 键：缓存命中回放前暂存完整响应
// 头快照（#484），回放后按 Add 逐值还原多值头。
const cacheReplyHeadersKey = "oekit_cache_reply_headers"

// cacheStoreGuard 包装底层 CacheStore，在 Set 边界落实响应侧缓存守卫（#483）：
//   - 匿名请求（context 带 cacheAnonymousKey）的响应含 Set-Cookie ⇒ 不写缓存
//     （首访种会话的 Set-Cookie 不得被后续匿名请求重放）；
//   - 任何响应的 Cache-Control 含 no-store / private ⇒ 不写缓存（尊重源站
//     缓存语义）。
//
// 已带稳定身份的请求（Authorization/X-Auth-*）按身份哈希 key 隔离，仍可
// 缓存并重放 Set-Cookie（既有语义保留）。
type cacheStoreGuard struct {
	inner persist.CacheStore
}

func (s *cacheStoreGuard) Get(ctx context.Context, key string, value any) error {
	return s.inner.Get(ctx, key, value)
}

func (s *cacheStoreGuard) Set(ctx context.Context, key string, value any, expiration time.Duration) error {
	if resp, ok := value.(*cache.ResponseCache); ok && resp != nil && skipCacheStore(ctx, resp) {
		return nil
	}
	return s.inner.Set(ctx, key, value, expiration)
}

func (s *cacheStoreGuard) Delete(ctx context.Context, key string) error {
	return s.inner.Delete(ctx, key)
}

// skipCacheStore 判定本次响应是否拒绝写入缓存（#483）。
func skipCacheStore(ctx context.Context, resp *cache.ResponseCache) bool {
	if anonymous, _ := ctx.Value(cacheAnonymousKey{}).(bool); anonymous &&
		len(resp.Header.Values("Set-Cookie")) > 0 {
		return true
	}
	for _, v := range resp.Header.Values("Cache-Control") {
		for _, directive := range strings.Split(v, ",") {
			token := strings.ToLower(strings.TrimSpace(directive))
			if i := strings.IndexByte(token, '='); i >= 0 {
				token = strings.TrimSpace(token[:i])
			}
			if token == "no-store" || token == "private" {
				return true
			}
		}
	}
	return false
}

// snapshotCacheReplyHeaders 在命中回放前深拷贝 respCache.Header 存入
// RequestContext（#484）：上游 replyWithCache 对每个值调用 Header.Set，
// 同名多值头（Set-Cookie/X-Multi 等）只剩最后一个。快照供回放后按 Add
// 逐值还原。
func snapshotCacheReplyHeaders(c *app.RequestContext, resp *cache.ResponseCache) {
	if c == nil || resp == nil || len(resp.Header) == 0 {
		return
	}
	snap := make(http.Header, len(resp.Header))
	for k, vals := range resp.Header {
		snap[k] = append([]string(nil), vals...)
	}
	c.Set(cacheReplyHeadersKey, snap)
}

// restoreCacheReplyHeaders 在缓存命中回放结束后按快照逐值还原响应头（#484）：
// Del 后对每个值 Add——多值响应头（多条 Set-Cookie / X-Multi）与未命中
// 响应等价。非命中路径无快照，no-op。
func restoreCacheReplyHeaders(c *app.RequestContext) {
	if c == nil {
		return
	}
	v, ok := c.Get(cacheReplyHeadersKey)
	if !ok {
		return
	}
	snap, ok := v.(http.Header)
	if !ok || snap == nil {
		return
	}
	hdr := &c.Response.Header
	for k, vals := range snap {
		hdr.Del(k)
		for _, val := range vals {
			hdr.Add(k, val)
		}
	}
}

// buildCache 按已解析配置构造上游 cache 中间件（无全局状态，#300）。
func buildCache(o cacheOptions) app.HandlerFunc {
	// 默认 store: memory（per-call，互不共享）
	store := o.store
	if store == nil {
		store = persist.NewMemoryStore(o.expiration)
	}
	// 响应侧缓存守卫（#483）：包在用户注入/默认 store 外层。
	store = &cacheStoreGuard{inner: store}
	// 构造 hertz-contrib/cache options
	cOpts := []cache.Option{
		cache.WithPrefixKey(o.prefix),
	}
	// strategy:业务自定义优先;缺省走本包默认(含 Authorization 与 X-Auth-*
	// 身份维度的 key 生成,middleware#106/#142)。不再直接用上游
	// NewCacheByRequestURI/...WithIgnoreQueryOrder——它们的 key 不含
	// 身份维度且归一化函数未导出,无法在 URI 基础上追加身份后缀。
	strategy := o.strategy
	if strategy == nil {
		strategy = defaultCacheStrategy(o.ignoreOrder, o.identityHeaders)
	}
	cOpts = append(cOpts, cache.WithCacheStrategyByRequest(strategy))
	if o.onHit != nil {
		cOpts = append(cOpts, cache.WithOnHitCache(o.onHit))
	}
	if o.onMiss != nil {
		cOpts = append(cOpts, cache.WithOnMissCache(o.onMiss))
	}
	if o.onShareSngl != nil {
		cOpts = append(cOpts, cache.WithOnShareSingleFlight(o.onShareSngl))
	}
	// 命中回放前：先跑用户回调（可改 respCache.Header），再深拷贝完整头快照
	// （#484），回放结束后由 restoreCacheReplyHeaders 按 Add 逐值还原。
	cOpts = append(cOpts, cache.WithBeforeReplyWithCache(func(c *app.RequestContext, resp *cache.ResponseCache) {
		if o.beforeReply != nil {
			o.beforeReply(c, resp)
		}
		snapshotCacheReplyHeaders(c, resp)
	}))
	return cache.NewCache(store, o.expiration, cOpts...)
}

// defaultCacheStrategy 默认缓存判定(middleware#106/#142):key 取 RequestURI
// (ignoreOrder 时先做 query 顺序归一化,口径等价上游
// NewCacheByRequestURIWithIgnoreQueryOrder);请求带 Authorization 头时把
// 该头的 SHA-256 前 16 hex 并入 key(RequestURI|auth:<hash>);请求带身份头
// (identityHeaders,缺省 X-Auth-*——trusted-gateway 形态)时把全部非空头值
// 的规范拼接 SHA-256 前 16 hex 并入 key(RequestURI|id:<hash>)。两类后缀
// 独立叠加:「网关注入 X-Auth-* 而服务持单一共享 service token」拓扑下,
// Authorization 哈希相同、身份头哈希不同 ⇒ 不同用户仍不同条目(middleware
// #142 复现形态 3)。同 URI 无任何身份维度的请求保持纯 RequestURI(匿名
// 用法 key 与旧默认一致)。
// 哈希而非原样拼接:凭证/身份不得明文进 key(Redis 等共享 store 的 key
// 空间可被运维侧观察)。Cookie 会话不在此处理——由外层守卫直接放行。
func defaultCacheStrategy(ignoreOrder bool, identityHeaders []string) cache.GetCacheStrategyByRequest {
	return func(_ context.Context, c *app.RequestContext) (bool, cache.Strategy) {
		key := string(c.Request.RequestURI())
		if ignoreOrder {
			if normalized, err := normalizeQueryOrder(key); err == nil {
				key = normalized
			}
		}
		if auth := c.Request.Header.Peek("Authorization"); len(auth) > 0 {
			sum := sha256.Sum256(auth)
			key += "|auth:" + hex.EncodeToString(sum[:8])
		}
		if idHash := cacheIdentityHash(identityHeaders, c); idHash != "" {
			key += "|id:" + idHash
		}
		return true, cache.Strategy{CacheKey: key}
	}
}

// cacheIdentityHash 计算身份头清单的规范哈希(middleware#142):按配置顺序取
// 每个头的全部非空值,以 "name=value\n" 规范拼接后做 SHA-256,返回前 8 字节
// 的 hex(16 字符)。无任何非空值时返回空串(请求不含身份维度,调用方不追加
// 后缀)。多值头(如重复注入的 X-Auth-Role-IDs)逐值进入拼接,顺序即请求内
// 出现顺序——同一用户的重复请求头序稳定(Hertz 按收包序),不同序至多少命中
// 一次(方向安全,不会错命中)。
func cacheIdentityHash(headers []string, c *app.RequestContext) string {
	var b strings.Builder
	for _, name := range headers {
		for _, v := range c.Request.Header.PeekAll(name) {
			if len(v) == 0 {
				continue // 空值头对身份零贡献(与 identity.go 的缺头口径一致)
			}
			b.WriteString(name)
			b.WriteByte('=')
			b.Write(v)
			b.WriteByte('\n')
		}
	}
	if b.Len() == 0 {
		return ""
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:8])
}

// hasStableCacheIdentity 判定请求是否携带可哈希的稳定身份维度
// (middleware#142):Authorization 头或任一身份头存在非空值即为 true。
// 外层守卫据此决定「仅带 Cookie 且无身份维度」的请求是否放行不缓存。
func hasStableCacheIdentity(c *app.RequestContext, identityHeaders []string) bool {
	if len(c.Request.Header.Peek("Authorization")) > 0 {
		return true
	}
	for _, name := range identityHeaders {
		for _, v := range c.Request.Header.PeekAll(name) {
			if len(v) > 0 {
				return true
			}
		}
	}
	return false
}

// normalizeQueryOrder query 顺序归一化:k2=v2&k1=v1 与 k1=v1&k2=v2 归一为
// 同一 key。解析失败由调用方回退原始 URI(与上游错误处理一致——上游失败
// 时也回退原 URI)。
//
// 归一化必须字节级双射(#125):url.ParseRequestURI().Query() 返回**已解码**
// 的值,解码后直接重拼(原实现)会让字面量含 "&"/"=" 的 value 与语义完全
// 不同的多 key 请求塌缩成同一缓存键——GET /r?filter=a%26sort=desc(filter
// 的值是 "a&sort=desc")与 /r?filter=a&sort=desc(两个独立 key)归一后同键,
// 后者命中前者的缓存响应,攻击者可用可控 query 构造与真实请求的键碰撞,
// 投毒/串取他人响应;Path 同理(%2F 与 "/" 塌缩,/files/a%2Fb 与 /files/a/b
// 同键)。故对 parsed.RawQuery 按 "&" 切出**原始编码**的 k/v 对、按字节
// 升序重排后原样重拼(无损),路径用 parsed.EscapedPath()(保留转义):
// 归一后同键 ⟺ 原始编码字节串的有序重排相同,不同语义请求绝不塌缩;
// 语义相同而书写不同的请求(如空段 "a=1&&b=2"、%2F 与 %2f)最多少命中一次
// (方向安全,不会错命中)。纯 ASCII 无特殊字符的 query 重排结果与上游
// 解码口径一致。
func normalizeQueryOrder(requestURI string) (string, error) {
	parsed, err := url.ParseRequestURI(requestURI)
	if err != nil {
		return "", err
	}
	if parsed.RawQuery == "" {
		return requestURI, nil
	}
	pairs := make([]string, 0, strings.Count(parsed.RawQuery, "&")+1)
	for _, pair := range strings.Split(parsed.RawQuery, "&") {
		if pair != "" { // 空段("a=1&&b=2")对解码语义零贡献,丢弃对齐上游口径
			pairs = append(pairs, pair)
		}
	}
	sort.Strings(pairs)
	return parsed.EscapedPath() + "?" + strings.Join(pairs, "&"), nil
}
