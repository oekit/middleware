package mw

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/common/config"
	"github.com/cloudwego/hertz/pkg/common/ut"
	"github.com/cloudwego/hertz/pkg/route"
	ekiterrors "github.com/oekit/pkg/errors"
)

// TestFail_BizErrorWithZeroBizCodeNormalizedTo500 回归 #476：BizError 的
// BizCode=0（与 Response.Code 的「成功」约定冲突）不得渲染成 HTTP 200 +
// code 0 的成功信封——错误出口归一为 500（HTTP 状态与 body code 同步）。
func TestFail_BizErrorWithZeroBizCodeNormalizedTo500(t *testing.T) {
	c := app.NewContext(0)
	Fail(context.Background(), c, ekiterrors.NewBizError(0, "boom"))

	if got := c.Response.StatusCode(); got != http.StatusInternalServerError {
		t.Fatalf("HTTP status = %d, want 500 (BizCode=0 must not render as HTTP 200 success envelope, #476)", got)
	}
	var got Response
	if err := json.Unmarshal(c.Response.Body(), &got); err != nil {
		t.Fatalf("body is not valid Response JSON: %v (%s)", err, c.Response.Body())
	}
	if got.Code != http.StatusInternalServerError {
		t.Fatalf("body code = %d, want 500 (code=0 means success; error path must not emit it, #476)", got.Code)
	}
	if got.Message != "boom" {
		t.Fatalf("body message = %q, want boom", got.Message)
	}
}

// TestResponseMiddleware_ContentTypeMediaTypeParsing 回归 #477：媒体类型按
// RFC 9110 大小写不敏感 + 精确匹配——Application/JSON 正常包壳；带参数仍
// 包壳；application/json-seq 与 application/json-patch+json 不属于本中间件
// 的单文档 application/json，不得被误包。
func TestResponseMiddleware_ContentTypeMediaTypeParsing(t *testing.T) {
	h := route.NewEngine(config.NewOptions([]config.Option{}))
	h.Use(ResponseMiddleware())
	setJSON := func(ct string, body string) app.HandlerFunc {
		return func(_ context.Context, c *app.RequestContext) {
			c.Response.Header.Set("Content-Type", ct)
			c.Response.SetStatusCode(http.StatusOK)
			c.Response.SetBody([]byte(body))
		}
	}
	h.GET("/upper", setJSON("Application/JSON", `{"name":"upper"}`))
	h.GET("/param", setJSON("application/json; charset=utf-8", `{"name":"param"}`))
	h.GET("/seq", setJSON("application/json-seq", `{"name":"seq"}`))
	h.GET("/patch", setJSON("application/json-patch+json", `{"name":"patch"}`))

	cases := []struct {
		path     string
		wantWrap bool
	}{
		{"/upper", true},
		{"/param", true},
		{"/seq", false},
		{"/patch", false},
	}
	for _, tc := range cases {
		w := ut.PerformRequest(h, http.MethodGet, tc.path, nil)
		body := w.Body.String()
		wrapped := strings.Contains(body, `"code":0`) && strings.Contains(body, `"data":`)
		if wrapped != tc.wantWrap {
			t.Errorf("%s: wrapped=%v, want %v; body=%s", tc.path, wrapped, tc.wantWrap, body)
		}
	}
}
