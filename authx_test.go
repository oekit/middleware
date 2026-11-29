package mw

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/common/config"
	"github.com/cloudwego/hertz/pkg/common/test/assert"
	"github.com/cloudwego/hertz/pkg/common/ut"
	"github.com/cloudwego/hertz/pkg/route"
	"github.com/oekit/authx/identity"
)

// 本文件是「authx 实现满足 middleware 适配器」的契约测试（#342，治理审计
// §4.1）：authx/identity 协议中立实现经 NewAuthxTokenVerifier /
// NewAuthxAuthorizer（及 WithAuthx* 糖）接进 BearerTokenAuth 的全路径回归——
// 200/401/403/500 四出口 + 哨兵同值别名 + Subject 双向投影 + 路由信息摘取。

// axFlowVerifier 是 authx 形态的 TokenVerifier 参考实现（模拟 authx/auth
// Flow.ParseAccess 的投影形态）：token=="good" 放出身份；"deny" 表达「已识别
// 但拒绝接入」（403 语义）；其余 401。RequestInfo 为空 = 适配器没填路由信息，
// 直接报错（适配契约：Method/Path 必须按请求摘取）。
type axFlowVerifier struct{}

func (axFlowVerifier) Verify(_ context.Context, req identity.RequestInfo, token string) (identity.Subject, error) {
	if req.Path == "" || req.Method == "" {
		return identity.Subject{}, errors.New("ax: request info not populated by adapter")
	}
	switch token {
	case "good":
		return identity.Subject{
			UserID: "u-9",
			Roles:  []string{"viewer"},
			Claims: map[string]any{"scope": "read"},
		}, nil
	case "deny":
		return identity.Subject{}, fmt.Errorf("tenant suspended: %w", identity.ErrForbidden)
	default:
		return identity.Subject{}, fmt.Errorf("apikey %q unknown: %w", token, identity.ErrInvalidToken)
	}
}

// axCasbinAuthorizer 是 authx 形态的 Authorizer 参考实现：仅放行
// u-9 对 GET /api/users，其余拒绝（记录入参供断言）。
type axCasbinAuthorizer struct {
	mu      sync.Mutex
	lastSub identity.Subject
	lastReq identity.RequestInfo
}

func (a *axCasbinAuthorizer) Authorize(_ context.Context, sub identity.Subject, req identity.RequestInfo) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lastSub = sub
	a.lastReq = req
	return sub.UserID == "u-9" && req.Method == "GET" && req.Path == "/api/users", nil
}

// 编译期断言：authx 实现经适配器满足 mw 接口（审计缺口「grep Authorizer
// authx = 空」的闭合面——authx 形状现在能以类型系统证明接得上 mw）。
var (
	_ TokenVerifier = NewAuthxTokenVerifier(axFlowVerifier{})
	_ Authorizer    = NewAuthxAuthorizer(&axCasbinAuthorizer{})
)

// newAuthxProbeEngine 装配 hertz engine：BearerTokenAuth(opts...) + paths 各
// 挂探针 handler（读 ctx/RequestContext 双出口的 Subject）。
func newAuthxProbeEngine(opts ...BearerTokenOption) (*route.Engine, map[string]*subjectProbe) {
	probes := map[string]*subjectProbe{}
	h := route.NewEngine(config.NewOptions([]config.Option{}))
	h.Use(BearerTokenAuth(opts...))
	for _, p := range []string{"/api/users", "/api/admin"} {
		probe := &subjectProbe{}
		probes[p] = probe
		h.GET(p, func(ctx context.Context, c *app.RequestContext) {
			sub, ok := SubjectFrom(ctx)
			subRC, okRC := SubjectFromRequestContext(c)
			probe.store(sub, ok, subRC, okRC)
			c.JSON(http.StatusOK, map[string]string{"uid": sub.UserID})
		})
	}
	return h, probes
}

// TestSentinelsAreIdentityAliases 验证 mw 哨兵与 identity 哨兵同值（同值
// 别名，非包装）：authx 实现返回 identity.ErrInvalidToken/ErrForbidden，
// mw 侧 errors.Is 直接命中（错误语义零翻译，#342 打通的判定面）。别名关系
// 用 == 断言（值同一性，比 errors.Is 更强也免 SA1032 误报）。
func TestSentinelsAreIdentityAliases(t *testing.T) {
	if ErrInvalidToken != identity.ErrInvalidToken {
		t.Error("ErrInvalidToken must alias identity.ErrInvalidToken (same error value)")
	}
	if ErrForbidden != identity.ErrForbidden {
		t.Error("ErrForbidden must alias identity.ErrForbidden (same error value)")
	}
	// errors.Is 判定面同样成立（别名即同值，链上包装不受影响）。
	if !errors.Is(fmt.Errorf("wrap: %w", identity.ErrInvalidToken), ErrInvalidToken) {
		t.Error("wrapped identity.ErrInvalidToken must match mw.ErrInvalidToken")
	}
}

// TestSubjectAuthxRoundTrip 验证 Subject 双向投影：UserID/Roles/Claims 保真，
// Method/Path 不进中立投影（身份与传输面分离，路由信息走 RequestInfo）。
func TestSubjectAuthxRoundTrip(t *testing.T) {
	src := Subject{
		UserID: "u-1",
		Roles:  []string{"ops"},
		Claims: map[string]any{"tenant": "t1"},
		Method: "GET",
		Path:   "/api/users",
	}
	ax := src.Authx()
	if ax.UserID != "u-1" || len(ax.Roles) != 1 || ax.Roles[0] != "ops" || ax.Claims["tenant"] != "t1" {
		t.Fatalf("Authx() = %+v, fields not preserved", ax)
	}
	back := SubjectFromAuthx(ax)
	if back.UserID != src.UserID || len(back.Roles) != 1 || back.Claims["tenant"] != src.Claims["tenant"] {
		t.Fatalf("SubjectFromAuthx = %+v, fields not preserved", back)
	}
	if back.Method != "" || back.Path != "" {
		t.Errorf("SubjectFromAuthx.Method/Path = %q/%q, want empty (routing info travels via identity.RequestInfo)", back.Method, back.Path)
	}
}

// TestNewAuthxNilPanics 构造期 fail-fast：nil 依赖直接 panic（#97 同哲学）。
func TestNewAuthxNilPanics(t *testing.T) {
	assert.Panic(t, func() { _ = NewAuthxAuthorizer(nil) })
	assert.Panic(t, func() { _ = NewAuthxTokenVerifier(nil) })
	assert.Panic(t, func() { _ = WithAuthxAuthorizer(nil) })
	assert.Panic(t, func() { _ = WithAuthxTokenVerifier(nil) })
}

// TestBearerTokenAuth_AuthxVerifier 端到端：authx 实现 + WithAuthxTokenVerifier
// 的 200/401/403 三出口，Subject 经 ctx/RequestContext 双出口可读且 Method/
// Path 按请求回填。
func TestBearerTokenAuth_AuthxVerifier(t *testing.T) {
	h, probes := newAuthxProbeEngine(WithAuthxTokenVerifier(axFlowVerifier{}))

	// 200：校验通过，Subject 注入 ctx（双写出口同源）。
	r := ut.PerformRequest(h, http.MethodGet, "/api/users", nil,
		ut.Header{Key: "Authorization", Value: "Bearer good"}).Result()
	if r.StatusCode() != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", r.StatusCode(), r.Body())
	}
	probe := probes["/api/users"]
	sub, ok := probe.sub, probe.ok
	assert.True(t, ok)
	assert.DeepEqual(t, "u-9", sub.UserID)
	assert.DeepEqual(t, []string{"viewer"}, sub.Roles)
	assert.DeepEqual(t, "GET", sub.Method)
	assert.DeepEqual(t, "/api/users", sub.Path)
	subRC, okRC := probe.subRC, probe.okRC
	assert.True(t, okRC)
	assert.DeepEqual(t, "u-9", subRC.UserID)

	// 401：identity.ErrInvalidToken 哨兵（%w 包装仍命中）。
	r = ut.PerformRequest(h, http.MethodGet, "/api/users", nil,
		ut.Header{Key: "Authorization", Value: "Bearer nope"}).Result()
	assert.DeepEqual(t, http.StatusUnauthorized, r.StatusCode())

	// 403：identity.ErrForbidden 哨兵——「已识别身份但拒绝接入」。
	r = ut.PerformRequest(h, http.MethodGet, "/api/users", nil,
		ut.Header{Key: "Authorization", Value: "Bearer deny"}).Result()
	assert.DeepEqual(t, http.StatusForbidden, r.StatusCode())
}

// TestBearerTokenAuth_AuthxAuthorizer 端到端：authx Authorizer 经
// WithAuthxAuthorizer 接入——允许放行、拒绝 403；identity.RequestInfo 收到
// 本次请求的路由信息（path-pattern 路由的数据面）。
func TestBearerTokenAuth_AuthxAuthorizer(t *testing.T) {
	ax := &axCasbinAuthorizer{}
	h, _ := newAuthxProbeEngine(
		WithBearerToken(testBearerToken),
		WithAuthSubjectExtractor(func(c *app.RequestContext) Subject {
			return Subject{UserID: "u-9"}
		}),
		WithAuthxAuthorizer(ax),
	)

	// 允许：/api/users GET。
	r := ut.PerformRequest(h, http.MethodGet, "/api/users", nil,
		ut.Header{Key: "Authorization", Value: "Bearer " + testBearerToken}).Result()
	if r.StatusCode() != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", r.StatusCode(), r.Body())
	}
	if ax.lastSub.UserID != "u-9" || ax.lastReq.Method != "GET" || ax.lastReq.Path != "/api/users" {
		t.Errorf("Authorizer saw sub=%+v req=%+v, want u-9 GET /api/users", ax.lastSub, ax.lastReq)
	}

	// 拒绝：/api/admin GET → 403。
	r = ut.PerformRequest(h, http.MethodGet, "/api/admin", nil,
		ut.Header{Key: "Authorization", Value: "Bearer " + testBearerToken}).Result()
	assert.DeepEqual(t, http.StatusForbidden, r.StatusCode())
}

// TestBearerTokenAuth_AuthxVerifierBackendError 校验后端故障（非哨兵 error）
// 归 500：不伪装成 401 的分型契约在 authx 接入形态下同样成立。
func TestBearerTokenAuth_AuthxVerifierBackendError(t *testing.T) {
	backendDown := errors.New("idp unreachable")
	h, _ := newAuthxProbeEngine(WithAuthxTokenVerifier(identity.TokenVerifierFunc(
		func(context.Context, identity.RequestInfo, string) (identity.Subject, error) {
			return identity.Subject{}, backendDown
		},
	)))
	r := ut.PerformRequest(h, http.MethodGet, "/api/users", nil,
		ut.Header{Key: "Authorization", Value: "Bearer good"}).Result()
	assert.DeepEqual(t, http.StatusInternalServerError, r.StatusCode())
}

// TestSmartAuth_AuthxSentinel SmartAuth 本地兜底缝与 identity 哨兵兼容：
// JWTParseFunc 返回 identity.ErrInvalidToken 包装错误同样落 401（同一身份
// 契约的两条接入缝行为一致）。
func TestSmartAuth_AuthxSentinel(t *testing.T) {
	parse := JWTParseFunc(func(_ context.Context, token string) (Subject, error) {
		// 业务通常在这里调 authx/jwt 校验面；这里用 identity 哨兵表达 401 语义。
		if token != "good" {
			return Subject{}, fmt.Errorf("bad token: %w", identity.ErrInvalidToken)
		}
		return Subject{UserID: "u-smart"}, nil
	})
	h := SmartAuth(parse, nil)

	for _, tc := range []struct {
		token string
		want  int
	}{{"good", http.StatusOK}, {"bad", http.StatusUnauthorized}} {
		c := app.NewContext(8)
		c.Request.SetMethod("GET")
		c.Request.URI().SetPath("/api/x")
		c.Request.Header.Set("Authorization", "Bearer "+tc.token)
		h(context.Background(), c)
		if c.Response.StatusCode() != tc.want {
			t.Errorf("token %q: status = %d, want %d", tc.token, c.Response.StatusCode(), tc.want)
		}
	}
}
