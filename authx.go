package mw

import (
	"context"
	"reflect"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/oekit/authx/identity"
)

// isNil 判定 v 是否为 nil（含 typed-nil）：接口恒等判定（v == nil）只挡无类型
// nil，挡不住装了 nil 指针的接口值（如 (*myAuthorizer)(nil)）——放行后会在
// 每请求的 Authorize/Verify/Log 调用上裸 nil-deref panic（middleware#502 / #510）。
// 包级单源：authx 构造器与 WithAccessLogLogger/WithAuditLogLogger 等选项守卫共用。
func isNil(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return rv.IsNil()
	}
	return false
}

// 本文件是 oekit/authx/identity 协议中立身份契约的接入壳（#342，2026-11-28
// 治理审计 §4.1）：审计判定 mw 的身份三件套签名绑定 hertz RequestContext，
// authx（身份提供方仓）无法实现它们，两条身份栈没有共享契约、业务被迫手搬
// Claims。契约形状单点已下沉 authx/identity（authx#269），本文件只保留
// RequestContext 摘取壳——authx 生态的实现经这里的薄适配接进
// BearerTokenAuth/SmartAuth，业务不再手写桥接。
//
// 分层方向：middleware → authx/identity 单向依赖（authx 不感知 middleware/
// hertz）；协议中立形状（Subject/RequestInfo/Authorizer/TokenVerifier）以
// authx/identity 为准，本包同名形状保持 hertz 绑定签名不变（存量消费方零迁移）。
// 401/403 语义哨兵的同值别名（ErrInvalidToken/ErrForbidden）收口在 auth.go
// 原定义处。

// Authx 把 mw.Subject 投影成协议中立 identity.Subject（#342）：UserID/Roles/
// Claims 三字段语义一致直移；Method/Path 不进投影——路由信息属传输面，走
// identity.RequestInfo 通道（Authorizer/TokenVerifier 的显式参数），身份结构
// 不携带路由数据。
//
// Roles/Claims 与源共享底层数据（零拷贝）：消费方只读，改写会串到源 Subject。
func (s Subject) Authx() identity.Subject {
	return identity.Subject{
		UserID: s.UserID,
		Roles:  s.Roles,
		Claims: s.Claims,
	}
}

// SubjectFromAuthx 把协议中立 identity.Subject 转回 mw.Subject（#342）：从
// authx 实现的返回值组装 mw 形态。Method/Path 留空——路由信息以本次请求为准，
// 由 BearerTokenAuth/SmartAuth 在校验后统一回填（适配器 NewAuthxTokenVerifier
// 已按请求回填；手工组装场景调用方自行补齐或交给中间件）。
func SubjectFromAuthx(sub identity.Subject) Subject {
	return Subject{
		UserID: sub.UserID,
		Roles:  sub.Roles,
		Claims: sub.Claims,
	}
}

// NewAuthxAuthorizer 把协议中立 identity.Authorizer 适配成 mw.Authorizer
// （#342）：Authorize 调起时把 mw.Subject 投影成 identity.Subject、Method/
// Path 取自 Subject 的回填值（BearerTokenAuth/SmartAuth 调 Authorize 前已按
// 本次请求回填，无需再读 RequestContext——摘取壳因此连 c 都不碰）。
//
// ax 为 nil（含 typed-nil）构造期 panic（fail-fast，#97 同哲学：nil 钩子会在请求期静默放行）。
//
// 用法：
//
//	h.Use(mw.BearerTokenAuth(
//	    mw.WithBearerToken(token),
//	    mw.WithAuthxAuthorizer(myCasbin), // 实现 identity.Authorizer
//	))
func NewAuthxAuthorizer(ax identity.Authorizer) Authorizer {
	if isNil(ax) {
		panic("mw.NewAuthxAuthorizer: nil identity.Authorizer (would silently skip authorization)")
	}
	return authxAuthorizer{ax: ax}
}

// authxAuthorizer 是 mw.Authorizer 的 identity.Authorizer 摘取壳（零可变状态，
// 并发安全随内嵌 ax 的实现承诺）。
type authxAuthorizer struct{ ax identity.Authorizer }

// Authorize 实现 mw.Authorizer（签名保持 hertz 绑定，存量装配面零迁移）。
func (a authxAuthorizer) Authorize(ctx context.Context, _ *app.RequestContext, sub Subject) (bool, error) {
	return a.ax.Authorize(ctx, sub.Authx(), identity.RequestInfo{
		Method: sub.Method,
		Path:   sub.Path,
	})
}

// NewAuthxTokenVerifier 把协议中立 identity.TokenVerifier 适配成 mw.TokenVerifier
// （#342）：Verify 调起时从 RequestContext 摘取 Method/Path 组装
// identity.RequestInfo，token 原样透传；返回的 identity.Subject 转回 mw.Subject
// 并按本次请求回填 Method/Path（与 BearerTokenAuth 的统一回填口径一致）。
//
// 错误原样透传：authx 实现返回 identity.ErrInvalidToken/ErrForbidden（或其
// %w 包装）即 mw.ErrInvalidToken/ErrForbidden（同值别名），BearerTokenAuth 的
// 401/403/500 分型零翻译生效。
//
// ax 为 nil（含 typed-nil）构造期 panic（fail-fast：nil verifier 在构造期被
// BearerTokenAuth 的「凭证校验单源」校验拦下前，先在这里炸出更近的因）。
//
// 用法：
//
//	h.Use(mw.BearerTokenAuth(
//	    mw.WithAuthxTokenVerifier(myFlowVerifier), // 实现 identity.TokenVerifier
//	))
func NewAuthxTokenVerifier(ax identity.TokenVerifier) TokenVerifier {
	if isNil(ax) {
		panic("mw.NewAuthxTokenVerifier: nil identity.TokenVerifier (would fail-open at request time)")
	}
	return authxTokenVerifier{ax: ax}
}

// authxTokenVerifier 是 mw.TokenVerifier 的 identity.TokenVerifier 摘取壳。
type authxTokenVerifier struct{ ax identity.TokenVerifier }

// Verify 实现 mw.TokenVerifier。
func (v authxTokenVerifier) Verify(ctx context.Context, c *app.RequestContext, token string) (Subject, error) {
	sub, err := v.ax.Verify(ctx, identity.RequestInfo{
		Method: string(c.Method()),
		Path:   string(c.Path()),
	}, token)
	if err != nil {
		return Subject{}, err
	}
	out := SubjectFromAuthx(sub)
	// 路由信息以本次请求为准（与 BearerTokenAuth 的统一回填同口径）。
	out.Method = string(c.Method())
	out.Path = string(c.Path())
	return out, nil
}

// WithAuthxAuthorizer 是 WithAuthAuthorizer 的 authx 侧糖：直接接协议中立
// identity.Authorizer（内部经 NewAuthxAuthorizer 适配，nil 构造期 panic）。
// 与 WithAuthAuthorizer 互不排斥但语义重复，同一装配只取其一。
func WithAuthxAuthorizer(ax identity.Authorizer) BearerTokenOption {
	a := NewAuthxAuthorizer(ax)
	return func(o *BearerTokenOptions) {
		o.Authorizer = a
	}
}

// WithAuthxTokenVerifier 是 WithTokenVerifier 的 authx 侧糖：直接接协议中立
// identity.TokenVerifier（内部经 NewAuthxTokenVerifier 适配，nil 构造期
// panic）。与 WithBearerToken/WithTokenVerifier 互斥的「凭证校验单源」口径
// 不变（同时配置构造期 panic）。
func WithAuthxTokenVerifier(ax identity.TokenVerifier) BearerTokenOption {
	v := NewAuthxTokenVerifier(ax)
	return func(o *BearerTokenOptions) {
		o.Verifier = v
	}
}
