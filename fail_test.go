package mw

import (
	"context"
	stderrors "errors"
	"fmt"
	"strings"
	"testing"

	"github.com/cloudwego/hertz/pkg/app"
	ekiterrors "github.com/oekit/pkg/errors"
	"github.com/oekit/registry"
)

// TestFail_BizError 验证 Fail 函数 3-tier 第 1 层: BizError 提取.
func TestFail_BizError(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		wantCode int
		wantMsg  string
	}{
		{"NotFound 404", ekiterrors.NewNotFoundError("project not found"), 404, "project not found"},
		{"BadRequest 400", ekiterrors.NewBadRequestError("invalid keyword"), 400, "invalid keyword"},
		{"Conflict 409", ekiterrors.NewConflictError("build is not cancellable"), 409, "build is not cancellable"},
		{"BizError 500", ekiterrors.NewBizError(500, "internal error"), 500, "internal error"},
		{"BizError 502", ekiterrors.NewBizError(502, "upstream failed"), 502, "upstream failed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &app.RequestContext{}
			Fail(context.Background(), c, tt.err)
			if c.Response.StatusCode() != tt.wantCode {
				t.Errorf("status: got %d, want %d", c.Response.StatusCode(), tt.wantCode)
			}
			body := string(c.Response.Body())
			if !strings.Contains(body, tt.wantMsg) {
				t.Errorf("body: got %q, want contains %q", body, tt.wantMsg)
			}
		})
	}
}

// TestFail_NotFoundChecker 验证 Fail 函数 3-tier 第 2 层: WithNotFoundChecker option.
func TestFail_NotFoundChecker(t *testing.T) {
	notFoundErr := stderrors.New("record not found")

	c := &app.RequestContext{}
	Fail(context.Background(), c, notFoundErr, WithNotFoundChecker(func(err error) bool {
		return stderrors.Is(err, notFoundErr)
	}))
	if c.Response.StatusCode() != 404 {
		t.Errorf("status: got %d, want 404", c.Response.StatusCode())
	}
	body := string(c.Response.Body())
	if !strings.Contains(body, "resource not found") {
		t.Errorf("body: got %q, want contains 'resource not found'", body)
	}
}

// TestFail_NilError 验证 Fail(c, nil) 安全返回不 panic.
func TestFail_NilError(t *testing.T) {
	c := &app.RequestContext{}
	Fail(context.Background(), c, nil)
	// nil error 应直接返回，不写任何响应
	if len(c.Response.Body()) != 0 {
		t.Errorf("nil error should produce empty response, got %q", string(c.Response.Body()))
	}
}

// TestFail_DefaultError 验证 Fail 函数 3-tier 第 3 层: 其他 err fallback 500.
// 返回通用消息，不泄露内部错误详情。
func TestFail_DefaultError(t *testing.T) {
	c := &app.RequestContext{}
	Fail(context.Background(), c, stderrors.New("plain error"))
	if c.Response.StatusCode() != 500 {
		t.Errorf("status: got %d, want 500", c.Response.StatusCode())
	}
	body := string(c.Response.Body())
	if !strings.Contains(body, "internal server error") {
		t.Errorf("body: got %q, want contains 'internal server error'", body)
	}
}

// TestFail_ChainUnwrap 验证 Fail 函数支持 errors.As 链式匹配
// (BizError.Cause 嵌套场景).
func TestFail_ChainUnwrap(t *testing.T) {
	inner := stderrors.New("inner error")
	wrapped := ekiterrors.WrapBizError(502, "upstream failed", inner)
	c := &app.RequestContext{}
	Fail(context.Background(), c, wrapped)
	if c.Response.StatusCode() != 502 {
		t.Errorf("status: got %d, want 502", c.Response.StatusCode())
	}
	body := string(c.Response.Body())
	if !strings.Contains(body, "upstream failed") {
		t.Errorf("body: got %q, want contains 'upstream failed'", body)
	}
}

// TestFail_WithNotFoundChecker 验证 Fail 的 WithNotFoundChecker option
// 按调用注入 not-found checker（无包级全局默认）。
func TestFail_WithNotFoundChecker(t *testing.T) {
	// 通过 WithNotFoundChecker 按调用注入自定义 checker
	customErr := stderrors.New("custom not found")
	c := &app.RequestContext{}
	Fail(context.Background(), c, customErr, WithNotFoundChecker(func(err error) bool {
		return stderrors.Is(err, customErr)
	}))
	if c.Response.StatusCode() != 404 {
		t.Errorf("status: got %d, want 404", c.Response.StatusCode())
	}
	body := string(c.Response.Body())
	if !strings.Contains(body, "resource not found") {
		t.Errorf("body: got %q, want contains 'resource not found'", body)
	}

	// 不传 option 时无 checker（不命中 not-found → 500）
	c2 := &app.RequestContext{}
	Fail(context.Background(), c2, customErr)
	if c2.Response.StatusCode() != 500 {
		t.Errorf("status without option: got %d, want 500", c2.Response.StatusCode())
	}
}

// TestFail_NilNotFoundChecker WithNotFoundChecker(nil) 视为未配置：
// 不命中 not-found，落 500 fallback（与不传 option 同口径）。
func TestFail_NilNotFoundChecker(t *testing.T) {
	c := &app.RequestContext{}
	Fail(context.Background(), c, stderrors.New("plain error"), WithNotFoundChecker(nil))
	if c.Response.StatusCode() != 500 {
		t.Errorf("status with nil checker: got %d, want 500", c.Response.StatusCode())
	}
}

// TestFail_BizError_CodeSplit 验证 v0.17.0 BizCode/HTTPCode 分离语义:
//   - NewBizErrorWithStatus(bizCode=1001, httpCode=402): body code=1001, HTTP=402
//   - NewBizError(bizCode=1001) (HTTPCode=0): body code=1001, HTTP 经 StatusMapper 回退为 400
func TestFail_BizError_CodeSplit(t *testing.T) {
	t.Run("explicit two-code split", func(t *testing.T) {
		c := &app.RequestContext{}
		Fail(context.Background(), c, ekiterrors.NewBizErrorWithStatus(1001, 402, "insufficient balance"))
		if got := c.Response.StatusCode(); got != 402 {
			t.Errorf("HTTP status: got %d, want 402", got)
		}
		body := string(c.Response.Body())
		// body 的 code 字段必须是业务码 1001，而非 HTTP 402
		if !strings.Contains(body, `"code":1001`) {
			t.Errorf("body should contain biz_code 1001, got %q", body)
		}
	})

	t.Run("HTTPCode=0 falls back to StatusMapper", func(t *testing.T) {
		c := &app.RequestContext{}
		// NewBizError 仅设 BizCode=1001, HTTPCode=0
		// defaultStatusMapper(1001) -> 400 (非 HTTP 对齐码归 400)
		Fail(context.Background(), c, ekiterrors.NewBizError(1001, "custom biz code"))
		if got := c.Response.StatusCode(); got != 400 {
			t.Errorf("HTTP status: got %d, want 400 (StatusMapper fallback)", got)
		}
		body := string(c.Response.Body())
		if !strings.Contains(body, `"code":1001`) {
			t.Errorf("body should contain biz_code 1001, got %q", body)
		}
	})
}

// TestFail_NoInstances_503 回归测试（W3-6.6；#291 收敛 body code）：依赖服务
// 无可用实例属于依赖不可用而非本服务 bug，Fail 必须映射为 HTTP 503 而不是 500。
// #291 行为变更：body code 由直出的 503 收敛为 BizCode 50300——与 kitex 桥
// no-instance / shedding 过载同一码段，码段监控不再拆成两个 series。
func TestFail_NoInstances_503(t *testing.T) {
	wrapped := fmt.Errorf("call dep-svc: %w", registry.ErrNoInstances)

	c := &app.RequestContext{}
	Fail(context.Background(), c, wrapped)
	if c.Response.StatusCode() != 503 {
		t.Errorf("status: got %d, want 503", c.Response.StatusCode())
	}
	body := string(c.Response.Body())
	if !strings.Contains(body, "service unavailable") {
		t.Errorf("body: got %q, want contains 'service unavailable'", body)
	}
	// #291：body code 必须是 BizCode 50300（原 ErrorResp 直出为 503）
	if !strings.Contains(body, `"code":50300`) {
		t.Errorf("body should contain biz_code 50300 (#291), got %q", body)
	}
}

// TestFail_CheckerBeforeNoInstances 钉住 #254：3-tier 判定顺序按 godoc
// 编号——tier 2 NotFoundErrChecker 先于 tier 3 ErrNoInstances。同一错误
// 同时命中 checker 与 ErrNoInstances 包装时 404 说了算（旧实现反序，
// 文档承诺的 404 被 503 顶掉）；未命中 checker 的 ErrNoInstances 照常
// HTTP 503 + body code 50300（#291 收敛）。
func TestFail_CheckerBeforeNoInstances(t *testing.T) {
	wrapped := fmt.Errorf("call dep-svc: %w", registry.ErrNoInstances)

	// 同时命中：checker（tier 2）优先 → 404
	c := &app.RequestContext{}
	Fail(context.Background(), c, wrapped, WithNotFoundChecker(func(error) bool {
		return true
	}))
	if c.Response.StatusCode() != 404 {
		t.Fatalf("★ checker 与 ErrNoInstances 同时命中应 404（godoc tier 2 先于 tier 3，#254）, got %d", c.Response.StatusCode())
	}
	if body := string(c.Response.Body()); !strings.Contains(body, "resource not found") {
		t.Fatalf("body: got %q, want contains 'resource not found'", body)
	}

	// 只命中 ErrNoInstances（未传 checker）→ HTTP 503 + body code 50300 不回归
	c2 := &app.RequestContext{}
	Fail(context.Background(), c2, wrapped)
	if c2.Response.StatusCode() != 503 {
		t.Fatalf("仅 ErrNoInstances 应 503, got %d", c2.Response.StatusCode())
	}
	if body := string(c2.Response.Body()); !strings.Contains(body, `"code":50300`) {
		t.Fatalf("body should contain biz_code 50300 (#291), got %q", body)
	}
}

// TestFailWithData_BizError 验证 FailWithData BizError 路径：响应体携带 data，
// HTTP 状态与封套字段（code/message/trace_id）语义与 Fail 完全一致。
func TestFailWithData_BizError(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		data     any
		wantHTTP int
		wantHas  []string
	}{
		{
			"202 业务态携带会话数据（HTTPCode 显式）",
			ekiterrors.NewBizErrorWithStatus(20201, 202, "已受理待复核"),
			map[string]string{"session_id": "s-1"},
			202,
			[]string{`"code":20201`, "session_id", "s-1", "已受理待复核"},
		},
		{
			"HTTPCode=0 经 StatusMapper 推导且携带 data",
			ekiterrors.NewBizError(40001, "invalid argument"),
			"snapshot",
			400,
			[]string{`"code":40001`, "snapshot", "invalid argument"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &app.RequestContext{}
			FailWithData(context.Background(), c, tt.err, tt.data)
			if c.Response.StatusCode() != tt.wantHTTP {
				t.Errorf("HTTP status: got %d, want %d", c.Response.StatusCode(), tt.wantHTTP)
			}
			body := string(c.Response.Body())
			for _, want := range tt.wantHas {
				if !strings.Contains(body, want) {
					t.Errorf("body: got %q, want contains %q", body, want)
				}
			}
		})
	}
}

// TestFailWithData_NilError 与 Fail 一致：nil err 不写任何响应。
func TestFailWithData_NilError(t *testing.T) {
	c := &app.RequestContext{}
	FailWithData(context.Background(), c, nil, map[string]string{"k": "v"})
	if len(c.Response.Body()) != 0 {
		t.Errorf("nil err 不应写响应，实际 body: %q", string(c.Response.Body()))
	}
}

// TestFailWithData_NonBizErrorDropsData 非 BizError 路径与 Fail 完全一致：
// 500 fallback 不透传 data（内部错误细节不对外暴露）。
func TestFailWithData_NonBizErrorDropsData(t *testing.T) {
	c := &app.RequestContext{}
	FailWithData(context.Background(), c, stderrors.New("boom"), map[string]string{"secret": "s-1"})
	if c.Response.StatusCode() != 500 {
		t.Errorf("HTTP status: got %d, want 500", c.Response.StatusCode())
	}
	body := string(c.Response.Body())
	if strings.Contains(body, "s-1") {
		t.Errorf("内部错误不得透传 data，实际 body: %q", body)
	}
	if !strings.Contains(body, "internal server error") {
		t.Errorf("body: got %q, want contains 'internal server error'", body)
	}
}

// TestFail_TypedNilBizError 回归测试（#95）：`func f() *errors.BizError { return nil }`
// 的返回值装进 error 接口时接口非 nil——裸 errors.As 匹配成功拿到 nil 指针，
// writeBizError 解引用 bizErr.HTTPCode 直接让错误出口自身 panic（被 Recovery
// 兜住后变 500/断连，原始错误信息全丢）。改用 AsBizError（带 nil 判定）后
// typed-nil 落 500 fallback，不 panic。
func TestFail_TypedNilBizError(t *testing.T) {
	var typedNil *ekiterrors.BizError
	var err error = typedNil // 接口非 nil，指向 nil 指针

	c := &app.RequestContext{}
	Fail(context.Background(), c, err)
	if c.Response.StatusCode() != 500 {
		t.Errorf("status: got %d, want 500 (typed-nil must fall through to 500, not panic)", c.Response.StatusCode())
	}
	if body := string(c.Response.Body()); !strings.Contains(body, "internal server error") {
		t.Errorf("body: got %q, want contains 'internal server error'", body)
	}
}

// TestFail_WrappedTypedNilBizError 包装链上的 typed-nil（fmt.Errorf %w）同样
// 不得命中 BizError 分支 panic。
func TestFail_WrappedTypedNilBizError(t *testing.T) {
	var typedNil *ekiterrors.BizError
	err := fmt.Errorf("load project: %w", typedNil)

	c := &app.RequestContext{}
	Fail(context.Background(), c, err)
	if c.Response.StatusCode() != 500 {
		t.Errorf("status: got %d, want 500", c.Response.StatusCode())
	}
	if body := string(c.Response.Body()); !strings.Contains(body, "internal server error") {
		t.Errorf("body: got %q, want contains 'internal server error'", body)
	}
}

// TestFailWithData_TypedNilBizError FailWithData 与 Fail 同修：typed-nil 不 panic，
// 非 BizError 路径不透传 data。
func TestFailWithData_TypedNilBizError(t *testing.T) {
	var typedNil *ekiterrors.BizError
	var err error = typedNil

	c := &app.RequestContext{}
	FailWithData(context.Background(), c, err, map[string]string{"secret": "s-1"})
	if c.Response.StatusCode() != 500 {
		t.Errorf("status: got %d, want 500", c.Response.StatusCode())
	}
	body := string(c.Response.Body())
	if strings.Contains(body, "s-1") {
		t.Errorf("typed-nil 不得透传 data，实际 body: %q", body)
	}
	if !strings.Contains(body, "internal server error") {
		t.Errorf("body: got %q, want contains 'internal server error'", body)
	}
}

// TestWriteBizError_NilGuard writeBizError 头部 nil 守卫单测：nil BizError
// 按 500 处理而非解引用 panic（防御深度——即便上游再有裸 As 混入）。
func TestWriteBizError_NilGuard(t *testing.T) {
	c := &app.RequestContext{}
	writeBizError(c, nil, nil)
	if c.Response.StatusCode() != 500 {
		t.Errorf("status: got %d, want 500", c.Response.StatusCode())
	}
	if body := string(c.Response.Body()); !strings.Contains(body, "internal server error") {
		t.Errorf("body: got %q, want contains 'internal server error'", body)
	}
}
