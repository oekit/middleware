package mw

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	ekiterrors "github.com/oekit/pkg/errors"
)

// TestBearerTokenAuth_SentinelBeatsBizErrorWithHTTPCode 回归 #480：错误链同时
// 含哨兵与带 HTTPCode 的 BizError 时「哨兵优先于 BizError」承诺必须成立——
// BizError(HTTPCode=500) 包住 ErrInvalidToken 仍回 401，而不是被业务码改写为
// 500 后端故障。
func TestBearerTokenAuth_SentinelBeatsBizErrorWithHTTPCode(t *testing.T) {
	biz := &ekiterrors.BizError{
		BizCode:  10001,
		HTTPCode: 500,
		Message:  "auth backend unavailable",
		Cause:    ErrInvalidToken,
	}
	c := buildCtx("dynamic-token")
	runBearerAuth(t, c, WithTokenVerifier(&fakeTokenVerifier{err: biz}))
	if got := c.Response.StatusCode(); got != http.StatusUnauthorized {
		t.Fatalf("HTTP status = %d, want 401 (sentinel ErrInvalidToken must beat BizError HTTPCode, #480); body=%s", got, c.Response.Body())
	}

	forbidden := &ekiterrors.BizError{
		BizCode:  10002,
		HTTPCode: 500,
		Message:  "auth backend unavailable",
		Cause:    ErrForbidden,
	}
	c2 := buildCtx("dynamic-token")
	runBearerAuth(t, c2, WithTokenVerifier(&fakeTokenVerifier{err: forbidden}))
	if got := c2.Response.StatusCode(); got != http.StatusForbidden {
		t.Fatalf("HTTP status = %d, want 403 (sentinel ErrForbidden must beat BizError HTTPCode, #480)", got)
	}

	// 对照组：无哨兵的 BizError(HTTPCode=500) 仍按状态码面 500 后端故障。
	c3 := buildCtx("dynamic-token")
	runBearerAuth(t, c3, WithTokenVerifier(&fakeTokenVerifier{err: ekiterrors.NewBizErrorWithStatus(10001, 500, "idp down")}))
	if got := c3.Response.StatusCode(); got != http.StatusInternalServerError {
		t.Fatalf("control: BizError HTTPCode=500 without sentinel = %d, want 500", got)
	}

	// 对照组：自定义 StatusCode() 错误（非 BizError）仍按状态码面优先（#356）。
	c4 := buildCtx("dynamic-token")
	runBearerAuth(t, c4, WithTokenVerifier(&fakeTokenVerifier{err: &sentinelStatusErr{status: 400, msg: "missing claim: identity: invalid token"}}))
	if got := c4.Response.StatusCode(); got != http.StatusBadRequest {
		t.Fatalf("control: custom StatusCode error = %d, want 400 (#356 preserved)", got)
	}
}

// TestBearerTokenAuth_AuthorizerErrorLogged 回归 #485：Authorizer 返回错误
// 的 500 路径必须留 Error 日志（对齐 SmartAuth 与 verifier 5xx 观测口径）。
func TestBearerTokenAuth_AuthorizerErrorLogged(t *testing.T) {
	logCap := &verifyLogCapture{}
	restore := swapAuthLog(logCap)
	defer restore()

	auth := &fakeAuthorizer{err: errors.New("casbin backend down")}
	c := buildCtx(testBearerToken)
	runBearerAuth(t, c,
		WithBearerToken(testBearerToken),
		WithAuthAuthorizer(auth),
	)
	if got := c.Response.StatusCode(); got != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", got)
	}
	if !strings.Contains(logCap.text(), "ERROR authorizer error") {
		t.Fatalf("authorizer error 500 must emit Error log, got:\n%s", logCap.text())
	}
	if !strings.Contains(logCap.text(), "casbin backend down") {
		t.Fatalf("Error log should carry the authorizer error, got:\n%s", logCap.text())
	}
}
