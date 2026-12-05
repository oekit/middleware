package mw

import (
	"context"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/common/config"
	"github.com/cloudwego/hertz/pkg/common/ut"
	"github.com/cloudwego/hertz/pkg/route"
)

// identityProbe 捕获 handler 内经 ClaimsFrom 读到的身份（ctx 侧出口）。
type identityProbe struct {
	mu     sync.Mutex
	claims TrustedClaims
	ok     bool
}

func (p *identityProbe) store(claims TrustedClaims, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.claims, p.ok = claims, ok
}

func (p *identityProbe) load() (TrustedClaims, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.claims, p.ok
}

// newIdentityEngine 构建挂了 TrustedHeadersIdentity 的引擎，/whoami 处
// 捕获 ctx 侧 claims 并回显 UserID。
func newIdentityEngine(t *testing.T, cfg TrustedIdentityConfig) (*route.Engine, *identityProbe) {
	t.Helper()
	probe := &identityProbe{}
	h := route.NewEngine(config.NewOptions([]config.Option{}))
	h.Use(TrustedHeadersIdentity(cfg))
	h.GET("/whoami", func(ctx context.Context, c *app.RequestContext) {
		claims, ok := ClaimsFrom(ctx)
		probe.store(claims, ok)
		c.JSON(http.StatusOK, map[string]any{"uid": claims.UserID})
	})
	return h, probe
}

// TestTrustedHeadersIdentity_InjectsClaims 全头形态：每请求一次解析注入
// ctx（标准 context 与 RequestContext 双写），handler 侧零样板读取。
func TestTrustedHeadersIdentity_InjectsClaims(t *testing.T) {
	h, probe := newIdentityEngine(t, TrustedIdentityConfig{
		AdminRoles: []string{"1"},
	})

	r := ut.PerformRequest(h, http.MethodGet, "/whoami", nil,
		ut.Header{Key: "X-Auth-User-ID", Value: "u-42"},
		ut.Header{Key: "X-Auth-Username", Value: "alice"},
		ut.Header{Key: "X-Auth-Role-IDs", Value: "1,2"},
	).Result()

	if r.StatusCode() != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", r.StatusCode(), r.Body())
	}
	claims, ok := probe.load()
	if !ok {
		t.Fatal("ClaimsFrom(ctx) should find claims injected by middleware")
	}
	if claims.UserID != "u-42" || claims.Username != "alice" {
		t.Errorf("claims = %+v, want UserID=u-42 Username=alice", claims)
	}
	if len(claims.Roles) != 2 || claims.Roles[0] != "1" || claims.Roles[1] != "2" {
		t.Errorf("Roles = %v, want [1 2]", claims.Roles)
	}
	if !claims.IsAdmin {
		t.Errorf("IsAdmin = false, want true (roles contain admin role \"1\")")
	}
	if claims.Anonymous {
		t.Errorf("Anonymous = true, want false")
	}
	if !strings.Contains(string(r.Body()), "u-42") {
		t.Errorf("body should echo uid u-42, got %s", r.Body())
	}
}

// TestTrustedHeadersIdentity_ZeroValueDefaults 零值配置可用：头名缺省对齐
// zeus 注入约定，Missing/BadRoles 缺省均为拒载。
func TestTrustedHeadersIdentity_ZeroValueDefaults(t *testing.T) {
	h, probe := newIdentityEngine(t, TrustedIdentityConfig{})

	// 缺省头名生效：带默认头的请求被正常解析
	ut.PerformRequest(h, http.MethodGet, "/whoami", nil,
		ut.Header{Key: "X-Auth-User-ID", Value: "u-1"})
	claims, ok := probe.load()
	if !ok || claims.UserID != "u-1" {
		t.Errorf("zero-value config should default headers to zeus names, claims=%+v ok=%v", claims, ok)
	}

	// Missing 缺省 = MissingReject：无头 → 401
	r := ut.PerformRequest(h, http.MethodGet, "/whoami", nil).Result()
	if r.StatusCode() != http.StatusUnauthorized {
		t.Errorf("zero-value Missing policy should reject with 401, got %d", r.StatusCode())
	}
}

// TestTrustedHeadersIdentity_MissingRejectDefault Missing 默认拒载：
// 受保护路径缺身份头 → 401，响应为统一错误封套（无头即链路配置有误，
// fail-closed）。
func TestTrustedHeadersIdentity_MissingRejectMissingPolicy(t *testing.T) {
	h, _ := newIdentityEngine(t, TrustedIdentityConfig{AdminRoles: []string{"1"}})

	r := ut.PerformRequest(h, http.MethodGet, "/whoami", nil).Result()
	if r.StatusCode() != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", r.StatusCode())
	}
	if !strings.Contains(string(r.Body()), `"code":401`) {
		t.Errorf("body should be unified error envelope, got %s", r.Body())
	}
}

// TestTrustedHeadersIdentity_MissingAnonymous Missing=AnonymousClaims：
// 免认证路径无头 → 显式匿名身份放行（Anonymous=true，UserID 空）。
func TestTrustedHeadersIdentity_MissingAnonymous(t *testing.T) {
	h, probe := newIdentityEngine(t, TrustedIdentityConfig{
		AdminRoles: []string{"1"},
		Missing:    AnonymousClaims,
	})

	r := ut.PerformRequest(h, http.MethodGet, "/whoami", nil).Result()
	if r.StatusCode() != http.StatusOK {
		t.Fatalf("status = %d, want 200 (anonymous pass)", r.StatusCode())
	}
	claims, ok := probe.load()
	if !ok {
		t.Fatal("anonymous claims should still be injected (explicit identity)")
	}
	if !claims.Anonymous || claims.UserID != "" || claims.IsAdmin {
		t.Errorf("claims = %+v, want explicit anonymous identity", claims)
	}
}

// TestTrustedHeadersIdentity_BadRolesRejectDefault BadRoles 缺省拒载：
// 角色头存在但含非法项（空值/"1,,2"）→ 401。脏角色头视为不可信信号，
// 不静默吞字符。
func TestTrustedHeadersIdentity_BadRolesRejectDefault(t *testing.T) {
	h, _ := newIdentityEngine(t, TrustedIdentityConfig{AdminRoles: []string{"1"}})

	r := ut.PerformRequest(h, http.MethodGet, "/whoami", nil,
		ut.Header{Key: "X-Auth-User-ID", Value: "u-42"},
		ut.Header{Key: "X-Auth-Role-IDs", Value: "1,,2"},
	).Result()
	if r.StatusCode() != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 (bad roles rejected by default)", r.StatusCode())
	}
}

// TestTrustedHeadersIdentity_BadRolesDrop BadRolesDrop：丢弃非法项、保留
// 合法角色继续（Warn 留信号，身份不畸变）。
func TestTrustedHeadersIdentity_BadRolesDrop(t *testing.T) {
	h, probe := newIdentityEngine(t, TrustedIdentityConfig{
		AdminRoles: []string{"1"},
		BadRoles:   BadRolesDrop,
	})

	r := ut.PerformRequest(h, http.MethodGet, "/whoami", nil,
		ut.Header{Key: "X-Auth-User-ID", Value: "u-42"},
		ut.Header{Key: "X-Auth-Role-IDs", Value: "1,,3"},
	).Result()
	if r.StatusCode() != http.StatusOK {
		t.Fatalf("status = %d, want 200 (drop policy continues)", r.StatusCode())
	}
	claims, _ := probe.load()
	if len(claims.Roles) != 2 || claims.Roles[0] != "1" || claims.Roles[1] != "3" {
		t.Errorf("Roles = %v, want [1 3] (empty item dropped)", claims.Roles)
	}
	if !claims.IsAdmin {
		t.Errorf("IsAdmin = false, want true (valid role \"1\" kept)")
	}
}

// TestTrustedHeadersIdentity_BadRolesAnonymous BadRolesAnonymous：角色头
// 脏 → 整体降级匿名继续（宁可降权不可错配）。
func TestTrustedHeadersIdentity_BadRolesAnonymous(t *testing.T) {
	h, probe := newIdentityEngine(t, TrustedIdentityConfig{
		AdminRoles: []string{"1"},
		BadRoles:   BadRolesAnonymous,
	})

	r := ut.PerformRequest(h, http.MethodGet, "/whoami", nil,
		ut.Header{Key: "X-Auth-User-ID", Value: "u-42"},
		ut.Header{Key: "X-Auth-Role-IDs", Value: "1,,2"},
	).Result()
	if r.StatusCode() != http.StatusOK {
		t.Fatalf("status = %d, want 200 (downgraded but allowed)", r.StatusCode())
	}
	claims, _ := probe.load()
	if !claims.Anonymous || claims.UserID != "" || claims.IsAdmin {
		t.Errorf("claims = %+v, want downgraded anonymous identity (no admin)", claims)
	}
}

// TestTrustedHeadersIdentity_NoRolesHeaderOK 角色头整体缺失是合法形态
// （无角色用户）：Roles 为 nil、正常放行、不触发 BadRoles。
func TestTrustedHeadersIdentity_NoRolesHeaderOK(t *testing.T) {
	h, probe := newIdentityEngine(t, TrustedIdentityConfig{AdminRoles: []string{"1"}})

	r := ut.PerformRequest(h, http.MethodGet, "/whoami", nil,
		ut.Header{Key: "X-Auth-User-ID", Value: "u-42"},
	).Result()
	if r.StatusCode() != http.StatusOK {
		t.Fatalf("status = %d, want 200 (absent roles header is valid)", r.StatusCode())
	}
	claims, _ := probe.load()
	if claims.Roles != nil || claims.IsAdmin {
		t.Errorf("claims = %+v, want nil Roles / IsAdmin=false", claims)
	}
	if claims.UserID != "u-42" {
		t.Errorf("UserID = %q, want u-42", claims.UserID)
	}
}

// TestTrustedHeadersIdentity_AdminNoNumericCoercion octopus GetRole 的畸变
// 方向钉死：角色按原样字符串精确匹配，"1a2" 永不命中 admin 角色 "1"
// （宽容数字解析会把 "1a2" 静默吞成 12）。
func TestTrustedHeadersIdentity_AdminNoNumericCoercion(t *testing.T) {
	h, probe := newIdentityEngine(t, TrustedIdentityConfig{
		AdminRoles: []string{"1", "12"},
	})

	r := ut.PerformRequest(h, http.MethodGet, "/whoami", nil,
		ut.Header{Key: "X-Auth-User-ID", Value: "u-42"},
		ut.Header{Key: "X-Auth-Role-IDs", Value: "1a2,99"},
	).Result()
	if r.StatusCode() != http.StatusOK {
		t.Fatalf("status = %d, want 200", r.StatusCode())
	}
	claims, _ := probe.load()
	if claims.IsAdmin {
		t.Errorf("IsAdmin = true, want false (\"1a2\" must not coerce into \"1\"/\"12\")")
	}
}

// TestTrustedHeadersIdentity_RoleMatcher RoleMatcher 函数形态（与 AdminRoles
// 任一命中即可），启动期固化口径。
func TestTrustedHeadersIdentity_RoleMatcher(t *testing.T) {
	h, probe := newIdentityEngine(t, TrustedIdentityConfig{
		RoleMatcher: func(role string) bool { return strings.HasPrefix(role, "admin-") },
	})

	ut.PerformRequest(h, http.MethodGet, "/whoami", nil,
		ut.Header{Key: "X-Auth-User-ID", Value: "u-42"},
		ut.Header{Key: "X-Auth-Role-IDs", Value: "admin-ops,dev"},
	)
	claims, _ := probe.load()
	if !claims.IsAdmin {
		t.Errorf("IsAdmin = false, want true (RoleMatcher hits admin-ops)")
	}
}

// TestTrustedHeadersIdentity_RolesSeparatorAndTrim 自定义分隔符 + 项级
// TrimSpace（"1, 2" 切出 ["1","2"]）。
func TestTrustedHeadersIdentity_RolesSeparatorAndTrim(t *testing.T) {
	h, probe := newIdentityEngine(t, TrustedIdentityConfig{RolesSeparator: ";"})

	ut.PerformRequest(h, http.MethodGet, "/whoami", nil,
		ut.Header{Key: "X-Auth-User-ID", Value: "u-42"},
		ut.Header{Key: "X-Auth-Role-IDs", Value: "1; 2 ;3"},
	)
	claims, _ := probe.load()
	if len(claims.Roles) != 3 || claims.Roles[0] != "1" || claims.Roles[1] != "2" || claims.Roles[2] != "3" {
		t.Errorf("Roles = %v, want [1 2 3] (custom separator + per-item trim)", claims.Roles)
	}
}

// TestClaimsFromRequestContext RequestContext 侧出口（与 ClaimsFrom 同源，
// 中间件双写两处）：只持有 c 的辅助函数可用。
func TestClaimsFromRequestContext(t *testing.T) {
	h := TrustedHeadersIdentity(TrustedIdentityConfig{AdminRoles: []string{"1"}})
	c := app.NewContext(128)
	c.Request.SetRequestURI("/whoami")
	c.Request.Header.Set("X-Auth-User-ID", "u-42")
	c.Request.Header.Set("X-Auth-Role-IDs", "1")
	h(context.Background(), c)

	claims, ok := ClaimsFromRequestContext(c)
	if !ok {
		t.Fatal("ClaimsFromRequestContext should find claims")
	}
	if claims.UserID != "u-42" || !claims.IsAdmin {
		t.Errorf("claims = %+v, want UserID=u-42 IsAdmin=true", claims)
	}

	// 未经中间件的 RequestContext → ok=false
	if _, ok := ClaimsFromRequestContext(app.NewContext(8)); ok {
		t.Error("ClaimsFromRequestContext on untouched context should return ok=false")
	}
}

// TestClaimsFrom_UnregisteredContext 未注册中间件的 ctx → ok=false，
// 区分「未注册」与「匿名身份」（后者 ok=true 且 Anonymous=true）。
func TestClaimsFrom_UnregisteredContext(t *testing.T) {
	if _, ok := ClaimsFrom(context.Background()); ok {
		t.Error("ClaimsFrom on plain context should return ok=false")
	}
}

// overrideAPIKeyAuth 模拟 octopus APIKeyAuth 的路由级 strip-then-inject：
// 校验 API key、把归属人身份经 OverrideTrustedClaims 可信覆写进 claims。
func overrideAPIKeyAuth(t *testing.T, okFunc func(ok bool)) app.HandlerFunc {
	t.Helper()
	return func(ctx context.Context, c *app.RequestContext) {
		ctx, ok := OverrideTrustedClaims(ctx, c, TrustedClaims{
			UserID:   "key-owner-1",
			Username: "api-key-client",
			Roles:    []string{"api-key"},
		})
		if okFunc != nil {
			okFunc(ok)
		}
		if !ok {
			ErrorResp(c, 401, "unauthorized")
			return
		}
		c.Next(ctx)
	}
}

// TestOverrideTrustedClaims_RouteLevelRewrite 钉住 #136 主场景（octopus
// APIKeyAuth 形态）：伪造头在入口已被解析进 claims，路由级中间件在身份链
// 之后可信覆写——下游 handler 读到的是覆写后身份，Rewritten 审计标记置位，
// 伪造身份头被剥离（清场）。
func TestOverrideTrustedClaims_RouteLevelRewrite(t *testing.T) {
	probe := &identityProbe{}
	h := route.NewEngine(config.NewOptions([]config.Option{}))
	h.Use(TrustedHeadersIdentity(TrustedIdentityConfig{
		AdminRoles: []string{"1"},
		Missing:    AnonymousClaims,
	}))
	h.GET("/api/v2/ext/data", overrideAPIKeyAuth(t, nil), func(ctx context.Context, c *app.RequestContext) {
		claims, ok := ClaimsFrom(ctx)
		probe.store(claims, ok)
		// 清场断言：伪造身份头对下游读头代码不可见
		if got := string(c.GetHeader("X-Auth-User-ID")); got != "" {
			t.Errorf("X-Auth-User-ID 应被覆写口剥离（清场），got %q", got)
		}
		c.JSON(http.StatusOK, map[string]any{"uid": claims.UserID})
	})

	// 客户端伪造 X-Auth-User-ID: attacker + admin 角色 —— 入口解析进 claims，
	// 路由级覆写后下游只见 key 归属人。
	r := ut.PerformRequest(h, http.MethodGet, "/api/v2/ext/data", nil,
		ut.Header{Key: "X-Auth-User-ID", Value: "attacker"},
		ut.Header{Key: "X-Auth-Role-IDs", Value: "1"},
	).Result()

	if r.StatusCode() != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", r.StatusCode(), r.Body())
	}
	claims, ok := probe.load()
	if !ok {
		t.Fatal("ClaimsFrom should find rewritten claims")
	}
	if claims.UserID != "key-owner-1" || claims.Username != "api-key-client" {
		t.Errorf("claims = %+v, want rewritten identity key-owner-1 (not forged attacker)", claims)
	}
	if !claims.Rewritten {
		t.Error("Rewritten should be true after trusted override (#136 audit marker)")
	}
	if claims.IsAdmin {
		t.Errorf(`IsAdmin = true, want false ("api-key" role must not match admin "1" after recompute)`)
	}
}

// TestOverrideTrustedClaims_ContextAndRequestContextAgree ctx 与 RequestContext
// 双写出口读到同一份覆写结果（同 key 写回契约）。
func TestOverrideTrustedClaims_ContextAndRequestContextAgree(t *testing.T) {
	h := route.NewEngine(config.NewOptions([]config.Option{}))
	h.Use(TrustedHeadersIdentity(TrustedIdentityConfig{Missing: AnonymousClaims}))
	h.GET("/ext", overrideAPIKeyAuth(t, nil), func(ctx context.Context, c *app.RequestContext) {
		fromCtx, okCtx := ClaimsFrom(ctx)
		fromRC, okRC := ClaimsFromRequestContext(c)
		if !okCtx || !okRC {
			t.Errorf("both exits should find claims: ctx ok=%v rc ok=%v", okCtx, okRC)
		}
		if !reflect.DeepEqual(fromCtx, fromRC) {
			t.Errorf("ctx claims %+v != RequestContext claims %+v", fromCtx, fromRC)
		}
		if !fromCtx.Rewritten || fromCtx.UserID != "key-owner-1" {
			t.Errorf("claims = %+v, want rewritten key-owner-1", fromCtx)
		}
		c.JSON(http.StatusOK, map[string]any{"ok": true})
	})

	r := ut.PerformRequest(h, http.MethodGet, "/ext", nil,
		ut.Header{Key: "X-Auth-User-ID", Value: "attacker"}).Result()
	if r.StatusCode() != http.StatusOK {
		t.Fatalf("status = %d, want 200", r.StatusCode())
	}
}

// TestOverrideTrustedClaims_SecondOverrideRejected 单向闸：仅允许覆写一次，
// 第二次覆写被拒绝（ok=false）且保留第一次覆写结果——防链内多方互相覆盖。
func TestOverrideTrustedClaims_SecondOverrideRejected(t *testing.T) {
	probe := &identityProbe{}
	secondOK := false
	h := route.NewEngine(config.NewOptions([]config.Option{}))
	h.Use(TrustedHeadersIdentity(TrustedIdentityConfig{Missing: AnonymousClaims}))
	h.GET("/ext",
		overrideAPIKeyAuth(t, nil),
		func(ctx context.Context, c *app.RequestContext) {
			var ok bool
			ctx, ok = OverrideTrustedClaims(ctx, c, TrustedClaims{UserID: "second-override"})
			secondOK = ok
			c.Next(ctx)
		},
		func(ctx context.Context, c *app.RequestContext) {
			claims, _ := ClaimsFrom(ctx)
			probe.store(claims, true)
			c.JSON(http.StatusOK, map[string]any{"ok": true})
		},
	)

	r := ut.PerformRequest(h, http.MethodGet, "/ext", nil).Result()
	if r.StatusCode() != http.StatusOK {
		t.Fatalf("status = %d, want 200", r.StatusCode())
	}
	if secondOK {
		t.Error("second override must be rejected (one-way gate, #136)")
	}
	claims, _ := probe.load()
	if claims.UserID != "key-owner-1" {
		t.Errorf("claims = %+v, want first override kept (key-owner-1)", claims)
	}
}

// TestOverrideTrustedClaims_NoIdentityMiddleware 未注册身份链时覆写被拒绝
// （覆写口不凭空造身份，fail-closed），下游 ClaimsFrom 仍 ok=false。
func TestOverrideTrustedClaims_NoIdentityMiddleware(t *testing.T) {
	probe := &identityProbe{}
	overrideOK := true
	h := route.NewEngine(config.NewOptions([]config.Option{}))
	h.GET("/ext", func(ctx context.Context, c *app.RequestContext) {
		var ok bool
		ctx, ok = OverrideTrustedClaims(ctx, c, TrustedClaims{UserID: "injected"})
		overrideOK = ok
		c.Next(ctx)
	}, func(ctx context.Context, c *app.RequestContext) {
		claims, ok := ClaimsFrom(ctx)
		probe.store(claims, ok)
		c.JSON(http.StatusOK, map[string]any{"ok": true})
	})

	r := ut.PerformRequest(h, http.MethodGet, "/ext", nil).Result()
	if r.StatusCode() != http.StatusOK {
		t.Fatalf("status = %d, want 200", r.StatusCode())
	}
	if overrideOK {
		t.Error("override without identity middleware must be rejected (fail-closed, #136)")
	}
	if _, ok := probe.load(); ok {
		t.Error("ClaimsFrom must stay ok=false when override was rejected")
	}
}

// TestOverrideTrustedClaims_AdminRecompute 覆写口的 IsAdmin 按启动期口径
// 重算：调用方传入的 IsAdmin 不被采信——覆写口不提供绕过 admin 口径的
// 通道（Roles 命中 admin 配置则重算为 true，反之不可凭 IsAdmin=true 提权）。
func TestOverrideTrustedClaims_AdminRecompute(t *testing.T) {
	probe := &identityProbe{}
	h := route.NewEngine(config.NewOptions([]config.Option{}))
	h.Use(TrustedHeadersIdentity(TrustedIdentityConfig{AdminRoles: []string{"1"}}))
	h.GET("/ext", func(ctx context.Context, c *app.RequestContext) {
		// 调用方声称 IsAdmin=true 但 Roles 不含 admin 角色 → 重算降权。
		ctx, _ = OverrideTrustedClaims(ctx, c, TrustedClaims{
			UserID:  "key-owner-1",
			Roles:   []string{"api-key"},
			IsAdmin: true, // 不被采信
		})
		claims, _ := ClaimsFrom(ctx)
		probe.store(claims, true)
		c.Next(ctx)
	}, func(ctx context.Context, c *app.RequestContext) {
		c.JSON(http.StatusOK, map[string]any{"ok": true})
	})

	r := ut.PerformRequest(h, http.MethodGet, "/ext", nil,
		ut.Header{Key: "X-Auth-User-ID", Value: "u-42"}).Result()
	if r.StatusCode() != http.StatusOK {
		t.Fatalf("status = %d, want 200", r.StatusCode())
	}
	claims, _ := probe.load()
	if claims.IsAdmin {
		t.Errorf("IsAdmin = true, want false (caller-set IsAdmin must be recomputed, #136)")
	}
	if claims.UserID != "key-owner-1" {
		t.Errorf("UserID = %q, want key-owner-1", claims.UserID)
	}
}

// --- #299：身份头多值检查（网关 append 注入冒充攻击面） ---

// TestTrustedHeadersIdentity_DuplicateUserIDRejected 回归 #299：网关用
// append 语义注入身份头时，客户端自带的 X-Auth-User-ID 成为首值——多值
// 身份头必须 fail-closed 401，不能按首值解析成 admin 冒充任意用户。
func TestTrustedHeadersIdentity_DuplicateUserIDRejected(t *testing.T) {
	h, probe := newIdentityEngine(t, TrustedIdentityConfig{AdminRoles: []string{"1"}})

	r := ut.PerformRequest(h, http.MethodGet, "/whoami", nil,
		ut.Header{Key: "X-Auth-User-ID", Value: "admin"}, // 客户端伪造（首值）
		ut.Header{Key: "X-Auth-User-ID", Value: "u-42"},  // 网关 append 的真实值
		ut.Header{Key: "X-Auth-Role-IDs", Value: "1"},
	).Result()

	if r.StatusCode() != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 (duplicate UserID header must be rejected), body=%s", r.StatusCode(), r.Body())
	}
	if !strings.Contains(string(r.Body()), `"code":401`) {
		t.Errorf("body should be unified error envelope, got %s", r.Body())
	}
	if _, ok := probe.load(); ok {
		t.Error("handler must not receive claims from duplicate identity headers")
	}
}

// TestTrustedHeadersIdentity_DuplicateUsernameRejected 回归 #299：Username
// 同名多值同样按伪造拒绝（两套身份中间件口径统一）。
func TestTrustedHeadersIdentity_DuplicateUsernameRejected(t *testing.T) {
	h, _ := newIdentityEngine(t, TrustedIdentityConfig{})

	r := ut.PerformRequest(h, http.MethodGet, "/whoami", nil,
		ut.Header{Key: "X-Auth-User-ID", Value: "u-42"},
		ut.Header{Key: "X-Auth-Username", Value: "admin"},
		ut.Header{Key: "X-Auth-Username", Value: "alice"},
	).Result()

	if r.StatusCode() != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 (duplicate Username header must be rejected), body=%s", r.StatusCode(), r.Body())
	}
}

// TestTrustedHeadersIdentity_DuplicateHeaderPolicyIndependent 多值身份头是
// 伪造信号，不随 BadRoles 的 Drop/Anonymous 策略降级（角色头治理口径不
// 适用于身份头：丢弃/降级都可能把客户端伪造值当真实身份）。
func TestTrustedHeadersIdentity_DuplicateHeaderPolicyIndependent(t *testing.T) {
	for _, policy := range []TrustedBadRolesPolicy{BadRolesDrop, BadRolesAnonymous} {
		h, probe := newIdentityEngine(t, TrustedIdentityConfig{BadRoles: policy})
		r := ut.PerformRequest(h, http.MethodGet, "/whoami", nil,
			ut.Header{Key: "X-Auth-User-ID", Value: "admin"},
			ut.Header{Key: "X-Auth-User-ID", Value: "u-42"},
		).Result()
		if r.StatusCode() != http.StatusUnauthorized {
			t.Errorf("BadRoles=%d: status = %d, want 401", policy, r.StatusCode())
		}
		if _, ok := probe.load(); ok {
			t.Errorf("BadRoles=%d: handler must not receive claims", policy)
		}
	}
}

// TestTrustedHeadersIdentity_DuplicateRolesRejected F1（P1 安全面）：角色头
// 同名多值（客户端自带 admin + 网关真实值）必须与 UID/Username 同口径
// fail-closed 拒载，不能合并参与 IsAdmin 判定。攻击面：网关用 append 语义
// 注入时客户端自带的 X-Auth-Role-IDs: admin 成为首值，合并解析即提权。
func TestTrustedHeadersIdentity_DuplicateRolesRejected(t *testing.T) {
	h, probe := newIdentityEngine(t, TrustedIdentityConfig{AdminRoles: []string{"admin"}})

	r := ut.PerformRequest(h, http.MethodGet, "/whoami", nil,
		ut.Header{Key: "X-Auth-User-ID", Value: "u-42"},
		ut.Header{Key: "X-Auth-Role-IDs", Value: "admin"}, // 客户端伪造
		ut.Header{Key: "X-Auth-Role-IDs", Value: "dev"},   // 网关真实值
	).Result()

	if r.StatusCode() != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 (duplicate roles header must be rejected), body=%s", r.StatusCode(), r.Body())
	}
	if claims, ok := probe.load(); ok {
		t.Errorf("handler must not receive forged claims: %+v", claims)
	}
}

// TestTrustedHeadersIdentity_DuplicateRolesPolicyIndependent 多值角色头与
// 身份头同口径：不随 BadRoles 的 Drop/Anonymous 策略降级（多值是伪造
// 信号，丢弃/降级仍可能把客户端伪造值当真实角色）。
func TestTrustedHeadersIdentity_DuplicateRolesPolicyIndependent(t *testing.T) {
	for _, policy := range []TrustedBadRolesPolicy{BadRolesReject, BadRolesDrop, BadRolesAnonymous} {
		h, probe := newIdentityEngine(t, TrustedIdentityConfig{
			AdminRoles: []string{"admin"},
			BadRoles:   policy,
		})
		r := ut.PerformRequest(h, http.MethodGet, "/whoami", nil,
			ut.Header{Key: "X-Auth-User-ID", Value: "u-42"},
			ut.Header{Key: "X-Auth-Role-IDs", Value: "admin"},
			ut.Header{Key: "X-Auth-Role-IDs", Value: "dev"},
		).Result()
		if r.StatusCode() != http.StatusUnauthorized {
			t.Errorf("BadRoles=%d: status = %d, want 401", policy, r.StatusCode())
		}
		if _, ok := probe.load(); ok {
			t.Errorf("BadRoles=%d: handler must not receive claims", policy)
		}
	}
}

// TestTrustedHeadersIdentity_EmptyRolesHeaderOK F6（P1）：网关对无角色用户
// 注入 `X-Auth-Role-IDs: ""`（单值空串/全空白）是合法形态——视同「无
// 角色」，不是脏数据，不得 401。此前空串单值走 BadRolesReject 判 401，
// 无角色用户被整层拦死。
func TestTrustedHeadersIdentity_EmptyRolesHeaderOK(t *testing.T) {
	for _, v := range []string{"", " ", "   ", "\t"} {
		t.Run("value="+v, func(t *testing.T) {
			h, probe := newIdentityEngine(t, TrustedIdentityConfig{AdminRoles: []string{"admin"}})
			r := ut.PerformRequest(h, http.MethodGet, "/whoami", nil,
				ut.Header{Key: "X-Auth-User-ID", Value: "u-42"},
				ut.Header{Key: "X-Auth-Role-IDs", Value: v},
			).Result()
			if r.StatusCode() != http.StatusOK {
				t.Fatalf("status = %d, want 200 (blank single-value roles header = no roles), body=%s", r.StatusCode(), r.Body())
			}
			claims, ok := probe.load()
			if !ok {
				t.Fatal("handler should receive claims")
			}
			if claims.Roles != nil || claims.IsAdmin {
				t.Errorf("claims = %+v, want nil Roles / IsAdmin=false", claims)
			}
		})
	}
}

// TestTrustedHeadersIdentity_BlankRolesDelimiterStillRejected F6 边界：
// 「全空白」只豁免纯空白/空串形态；分隔符形态（","）仍是非法非空值，
// BadRolesReject 照旧 401——否则「空项列表」与「无角色」的语义被混同。
func TestTrustedHeadersIdentity_BlankRolesDelimiterStillRejected(t *testing.T) {
	h, _ := newIdentityEngine(t, TrustedIdentityConfig{})
	r := ut.PerformRequest(h, http.MethodGet, "/whoami", nil,
		ut.Header{Key: "X-Auth-User-ID", Value: "u-42"},
		ut.Header{Key: "X-Auth-Role-IDs", Value: ","},
	).Result()
	if r.StatusCode() != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 (delimiter-only roles header is invalid, not blank), body=%s", r.StatusCode(), r.Body())
	}
}
