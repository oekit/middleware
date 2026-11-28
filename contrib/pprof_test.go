package contrib

import (
	"strings"
	"testing"

	"github.com/cloudwego/hertz/pkg/app/server"
	"github.com/cloudwego/hertz/pkg/common/config"
)

// newTestHertz 构建一个不会真 listen 的 hertz 实例(用于查路由表)。
func newTestHertzForPprof() *server.Hertz {
	opts := []config.Option{
		server.WithHostPorts("127.0.0.1:0"),
		server.WithDisablePrintRoute(true),
	}
	return server.New(opts...)
}

// getRouteList 返回 hertz router 上注册的 path 列表(用于断言 pprof 端点)。
func getRouteList(h *server.Hertz) []string {
	routes := h.Routes()
	out := make([]string, 0, len(routes))
	for _, ri := range routes {
		out = append(out, ri.Method+" "+ri.Path)
	}
	return out
}

// TestRegisterDebug_DefaultPrefix 迁移自原 RegisterPprof 测试（该面已删除）：
// 缺省配置在 PprofDefaultPrefix 下注册 11 个 pprof 端点（无鉴权无 fgprof）。
func TestRegisterDebug_DefaultPrefix(t *testing.T) {
	h := newTestHertzForPprof()
	RegisterDebug(h)
	routes := getRouteList(h)
	want := []string{
		"GET /debug/pprof/",
		"GET /debug/pprof/cmdline",
		"GET /debug/pprof/profile",
		"POST /debug/pprof/symbol",
		"GET /debug/pprof/symbol",
		"GET /debug/pprof/trace",
		"GET /debug/pprof/allocs",
		"GET /debug/pprof/block",
		"GET /debug/pprof/goroutine",
		"GET /debug/pprof/heap",
		"GET /debug/pprof/mutex",
		"GET /debug/pprof/threadcreate",
	}
	for _, w := range want {
		if !hasRoute(routes, w) {
			t.Errorf("expected route %q in %v", w, routes)
		}
	}
}

// TestRegisterDebug_CustomPrefix 迁移自原 RegisterPprof 测试：自定义前缀
// 只在新前缀下注册，默认前缀路径不出现。
func TestRegisterDebug_CustomPrefix(t *testing.T) {
	h := newTestHertzForPprof()
	RegisterDebug(h, WithDebugPrefix("/internal/pprof"))
	routes := getRouteList(h)
	// 默认前缀下不应再注册
	for _, r := range routes {
		if strings.HasPrefix(r, "GET /debug/pprof") {
			t.Errorf("unexpected default route after custom prefix: %q", r)
		}
	}
	// 自定义前缀下应该注册索引路径
	if !hasRoute(routes, "GET /internal/pprof/") {
		t.Errorf("expected custom GET / route, got routes %v", routes)
	}
}

// TestRegisterDebug_EmptyPrefixFallsBackToDefault 迁移自原 RegisterPprof
// 测试：空字符串不应该把 prefix 清成空字符串，回退默认前缀。
func TestRegisterDebug_EmptyPrefixFallsBackToDefault(t *testing.T) {
	h := newTestHertzForPprof()
	RegisterDebug(h, WithDebugPrefix(""))
	routes := getRouteList(h)
	if !hasRoute(routes, "GET "+PprofDefaultPrefix+"/") {
		t.Fatalf("expected default prefix route on empty override, got routes %v", routes)
	}
}

// hasRoute 判断路由表里是否有指定 method+path。
func hasRoute(routes []string, want string) bool {
	for _, r := range routes {
		if r == want {
			return true
		}
	}
	return false
}

// TestFgprofPrefixFor 钉住兄弟目录推导规则:把 pprof 前缀末段替换成 fgprof。
// 缺省(/debug/pprof)推导值恰好等于上游 DefaultFgprofPrefix(/debug/fgprof),
// 既有部署零行为变化;自定义前缀按同构关系推导(/internal/pprof →
// /internal/fgprof)。
func TestFgprofPrefixFor(t *testing.T) {
	cases := []struct{ pprof, want string }{
		{"/debug/pprof", "/debug/fgprof"},
		{"/internal/pprof", "/internal/fgprof"},
		{"/a/b/pprof", "/a/b/fgprof"},
		{"/pprof", "/fgprof"},
	}
	for _, c := range cases {
		if got := fgprofPrefixFor(c.pprof); got != c.want {
			t.Errorf("fgprofPrefixFor(%q) = %q, want %q", c.pprof, got, c.want)
		}
	}
}

// TestRegisterDebug_FgprofFollowsPrefix 回归 #124:WithDebugPrefix 必须同时
// 作用于 fgprof(推导兄弟目录)。此前 cfg.Prefix 只喂 pprof,自定义前缀时
// fgprof 仍暴露在默认 /debug/fgprof——按文档隐藏 debug 面的部署藏了一半。
func TestRegisterDebug_FgprofFollowsPrefix(t *testing.T) {
	h := newTestHertzForPprof()
	RegisterDebug(h, WithDebugPrefix("/internal/pprof"), WithDebugFgprof())
	routes := getRouteList(h)
	if !hasRoute(routes, "GET /internal/fgprof/") {
		t.Errorf("expected fgprof at derived sibling path, got routes %v", routes)
	}
	for _, r := range routes {
		if strings.HasPrefix(r, "GET /debug/fgprof") {
			t.Errorf("legacy default fgprof path should be gone after custom prefix: %q", r)
		}
	}
}

// TestRegisterDebug_FgprofDefaultBackwardCompat 缺省配置下 fgprof 仍挂上游
// 默认 /debug/fgprof(推导值 == DefaultFgprofPrefix),修复不留迁移成本。
func TestRegisterDebug_FgprofDefaultBackwardCompat(t *testing.T) {
	h := newTestHertzForPprof()
	RegisterDebug(h, WithDebugFgprof())
	routes := getRouteList(h)
	if !hasRoute(routes, "GET /debug/fgprof/") {
		t.Errorf("expected fgprof at upstream default path with default prefix, got routes %v", routes)
	}
}

// TestRegisterDebug_FgprofPrefixExplicitOverride 显式 WithDebugFgprofPrefix
// 优先于兄弟目录推导值;空串沿用推导(与 WithDebugPrefix 空值语义一致)。
func TestRegisterDebug_FgprofPrefixExplicitOverride(t *testing.T) {
	h := newTestHertzForPprof()
	RegisterDebug(h,
		WithDebugPrefix("/internal/pprof"),
		WithDebugFgprofPrefix("/x/fg"),
		WithDebugFgprof(),
	)
	routes := getRouteList(h)
	if !hasRoute(routes, "GET /x/fg/") {
		t.Errorf("expected explicit fgprof prefix /x/fg, got routes %v", routes)
	}
	if hasRoute(routes, "GET /internal/fgprof/") {
		t.Errorf("derived sibling path should not be registered when explicit override set, got routes %v", routes)
	}
}
