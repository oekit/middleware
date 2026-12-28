package mw

import (
	"strings"
	"testing"
)

// mustPanicWith 断言 fn 以包含 want 子串的 panic 文案失败（受控 panic）。
func mustPanicWith(t *testing.T, want string, fn func()) {
	t.Helper()
	defer func() {
		r := recover()
		if r == nil {
			t.Errorf("期望 panic 含 %q，但未 panic", want)
			return
		}
		msg, ok := r.(string)
		if !ok || !strings.Contains(msg, want) {
			t.Errorf("panic = %v，期望含 %q", r, want)
		}
	}()
	fn()
}

// TestNewAuthxTypedNilPanics 回归 middleware#502：两个适配构造器的 nil 守卫
// 必须与 untyped nil 同判——typed-nil（装了 nil 指针的接口值）也应在构造期
// 受控 panic；此前只做接口恒等判定，typed-nil 构造成功、每请求在
// Authorize/Verify 上懒 panic（500）。
func TestNewAuthxTypedNilPanics(t *testing.T) {
	var az *axCasbinAuthorizer // typed-nil，方法集满足 identity.Authorizer
	mustPanicWith(t, "nil identity.Authorizer", func() { _ = NewAuthxAuthorizer(az) })
	mustPanicWith(t, "nil identity.Authorizer", func() { _ = WithAuthxAuthorizer(az) })

	var v *axFlowVerifier // typed-nil，方法集满足 identity.TokenVerifier
	mustPanicWith(t, "nil identity.TokenVerifier", func() { _ = NewAuthxTokenVerifier(v) })
	mustPanicWith(t, "nil identity.TokenVerifier", func() { _ = WithAuthxTokenVerifier(v) })
}
