package contrib

import (
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	jwthertz "github.com/hertz-contrib/jwt"
)

// TestWithJWTTimeout_NegativePanicsAtConstruction 回归 #481：负有效期构造期
// fail-fast（JWTAuth panic），不再签出 exp 已在过去的死 token。
func TestWithJWTTimeout_NegativePanicsAtConstruction(t *testing.T) {
	defer resetJWTState()
	resetJWTState()

	defer func() {
		if r := recover(); r == nil {
			t.Fatal("JWTAuth with negative WithJWTTimeout must panic at construction (#481)")
		}
	}()
	_ = JWTAuth(
		WithJWTSecret([]byte(testJWTSecret)),
		WithJWTTimeout(-time.Second),
	)
}

// TestBuildJWTRuntime_NegativeTimeoutReturnsSentinel 回归 #481 防御面：直接
// 构造路径也拒负有效期并返回 ErrJWTBadTimeout。
func TestBuildJWTRuntime_NegativeTimeoutReturnsSentinel(t *testing.T) {
	rt := buildJWTRuntime(&jwtOptions{
		secret:    []byte(testJWTSecret),
		algorithm: defaultJWTAlgorithm,
		timeout:   -time.Second,
	})
	if rt == nil || !errors.Is(rt.err, ErrJWTBadTimeout) {
		t.Fatalf("err = %v, want ErrJWTBadTimeout", rt)
	}
}

// TestJWTParse_RejectsTokenWithoutExp 回归 #482：JWTParse（手动预校验出口）
// 与 JWTAuth 中间件同口径——无 exp 的永不过期 token 必须被拒（ErrMissingExpField）。
func TestJWTParse_RejectsTokenWithoutExp(t *testing.T) {
	defer resetJWTState()
	resetJWTState()

	secret := []byte(testJWTSecret)
	_ = JWTAuth(WithJWTSecret(secret))

	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"user_id": "u1", "iat": 1})
	signed, err := tok.SignedString(secret)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	claims, err := JWTParse(signed)
	if err == nil {
		t.Fatalf("JWTParse accepted exp-less token (claims=%v); must reject like JWTAuth middleware (#482)", claims)
	}
	if !errors.Is(err, jwthertz.ErrMissingExpField) {
		t.Fatalf("err = %v, want ErrMissingExpField", err)
	}

	// 对照组：带未过期 exp 的手工 token 仍可解析。
	okTok := mustSignToken(t, testJWTSecret, "HS256", jwt.MapClaims{"user_id": "u1"})
	if _, err := JWTParse(okTok); err != nil {
		t.Fatalf("JWTParse rejected valid token with exp: %v", err)
	}
}
