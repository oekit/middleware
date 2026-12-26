package contrib

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/app/server"
	"github.com/cloudwego/hertz/pkg/common/ut"
	"github.com/cloudwego/hertz/pkg/protocol"
)

func collectHeaderValues(h *protocol.ResponseHeader, name string) []string {
	var out []string
	h.VisitAll(func(k, v []byte) {
		if strings.EqualFold(string(k), name) {
			out = append(out, string(v))
		}
	})
	return out
}

// TestCache_AnonymousSetCookieResponseNotCached 回归 #483（P2）：匿名首访响应
// 种下的 Set-Cookie 不得被缓存回放给后续匿名请求（每个匿名请求都执行 handler
// 并拿到自己的 cookie）。
func TestCache_AnonymousSetCookieResponseNotCached(t *testing.T) {
	store := newRecordingStore(time.Minute)
	h := server.New(
		server.WithHostPorts("127.0.0.1:0"),
		server.WithDisablePrintRoute(true),
	)
	var count atomic.Int32
	h.GET("/session", Cache(WithCacheStore(store), WithCacheExpiration(time.Minute)),
		func(_ context.Context, c *app.RequestContext) {
			n := count.Add(1)
			c.Header("Set-Cookie", fmt.Sprintf("session=user-%d", n))
			c.JSON(http.StatusOK, map[string]int{"served": int(n)})
		})

	w1 := ut.PerformRequest(h.Engine, http.MethodGet, "/session", nil)
	w2 := ut.PerformRequest(h.Engine, http.MethodGet, "/session", nil)
	if got := count.Load(); got != 2 {
		t.Fatalf("handler ran %d times, want 2: anonymous Set-Cookie response must not be cached/replayed (#483)", got)
	}
	c1 := collectHeaderValues(&w1.Result().Header, "Set-Cookie")
	c2 := collectHeaderValues(&w2.Result().Header, "Set-Cookie")
	if len(c1) != 1 || len(c2) != 1 || c1[0] == c2[0] {
		t.Fatalf("each anonymous request must get its own session cookie, got %v then %v", c1, c2)
	}
	if !strings.Contains(w2.Body.String(), `"served":2`) {
		t.Fatalf("second anonymous response replayed first response body: %s", w2.Body.String())
	}
}

// TestCache_ResponseCacheControlNoStoreNotCached 回归 #483 附带守卫：响应
// Cache-Control: no-store 的响应不写缓存。
func TestCache_ResponseCacheControlNoStoreNotCached(t *testing.T) {
	h := server.New(
		server.WithHostPorts("127.0.0.1:0"),
		server.WithDisablePrintRoute(true),
	)
	var count atomic.Int32
	h.GET("/no-store", Cache(WithCacheExpiration(time.Minute)), func(_ context.Context, c *app.RequestContext) {
		n := count.Add(1)
		c.Header("Cache-Control", "no-store")
		c.JSON(http.StatusOK, map[string]int{"n": int(n)})
	})
	ut.PerformRequest(h.Engine, http.MethodGet, "/no-store", nil)
	ut.PerformRequest(h.Engine, http.MethodGet, "/no-store", nil)
	if got := count.Load(); got != 2 {
		t.Fatalf("handler ran %d times, want 2 (Cache-Control: no-store must not be cached)", got)
	}
}

// TestCache_HitReplaysMultiValueHeaders 回归 #484：缓存命中重放不得把同名
// 多值响应头（多条 Set-Cookie / X-Multi）塌缩成最后一个——命中与未命中响应
// 的头逐值等价。
func TestCache_HitReplaysMultiValueHeaders(t *testing.T) {
	h := server.New(
		server.WithHostPorts("127.0.0.1:0"),
		server.WithDisablePrintRoute(true),
	)
	var count atomic.Int32
	h.GET("/multi", Cache(WithCacheExpiration(time.Minute)), func(_ context.Context, c *app.RequestContext) {
		n := count.Add(1)
		c.Response.Header.Add("X-Multi", "v1")
		c.Response.Header.Add("X-Multi", "v2")
		c.Response.Header.Add("Set-Cookie", "a=1; Path=/")
		c.Response.Header.Add("Set-Cookie", "b=2; Path=/")
		c.JSON(http.StatusOK, map[string]int{"n": int(n)})
	})

	// 带 Authorization 的请求按身份哈希 key 隔离（#106/#142），Set-Cookie
	// 响应照常缓存——本测试专钉命中重放的多值头保真（#484）。
	auth := ut.Header{Key: "Authorization", Value: "Bearer token-a"}
	wMiss := ut.PerformRequest(h.Engine, http.MethodGet, "/multi", nil, auth)
	wHit := ut.PerformRequest(h.Engine, http.MethodGet, "/multi", nil, auth)
	if got := count.Load(); got != 1 {
		t.Fatalf("second request should hit cache; handler ran %d times, want 1", got)
	}

	missHdr, hitHdr := &wMiss.Result().Header, &wHit.Result().Header
	for _, name := range []string{"X-Multi", "Set-Cookie"} {
		missVals := collectHeaderValues(missHdr, name)
		hitVals := collectHeaderValues(hitHdr, name)
		if len(missVals) != 2 {
			t.Fatalf("origin response %s values = %v, want 2", name, missVals)
		}
		if strings.Join(hitVals, "|") != strings.Join(missVals, "|") {
			t.Fatalf("cache hit %s values = %v, want %v (multi-value headers collapsed, #484)", name, hitVals, missVals)
		}
	}
	if wHit.Body.String() != wMiss.Body.String() {
		t.Fatalf("cache hit body = %s, want %s", wHit.Body.String(), wMiss.Body.String())
	}
}
