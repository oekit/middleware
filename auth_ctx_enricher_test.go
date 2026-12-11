package mw

import (
	"context"
	"net/http"
	"sync"
	"testing"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/common/config"
	"github.com/cloudwego/hertz/pkg/common/ut"
	"github.com/cloudwego/hertz/pkg/route"
)

// enrichScopeKey 是测试用的 ctx 值键（宿主派生的作用域值载体，如租户）。
type enrichScopeKey struct{}

// enrichProbe 记录下游 handler 看到的 ctx 与作用域值。
type enrichProbe struct {
	mu       sync.Mutex
	ctx      context.Context
	scope    string
	hasScope bool
}

func (p *enrichProbe) store(ctx context.Context, scope string, hasScope bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ctx, p.scope, p.hasScope = ctx, scope, hasScope
}

func (p *enrichProbe) load() (context.Context, string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ctx, p.scope, p.hasScope
}

// newEnrichEngine 构建挂了 BearerTokenAuth 的引擎，/whoami 处捕获下游看到的
// ctx 与其中的作用域值（#424 钩子的验收面）。
func newEnrichEngine(t *testing.T, opts ...BearerTokenOption) (*route.Engine, *enrichProbe) {
	t.Helper()
	probe := &enrichProbe{}
	h := route.NewEngine(config.NewOptions([]config.Option{}))
	h.Use(BearerTokenAuth(opts...))
	h.GET("/whoami", func(ctx context.Context, c *app.RequestContext) {
		scope, ok := ctx.Value(enrichScopeKey{}).(string)
		probe.store(ctx, scope, ok)
		c.JSON(http.StatusOK, map[string]string{"ok": "1"})
	})
	return h, probe
}

// enrichRecorder 记录钩子调用次数与入参（Subject + 它拿到的 ctx）。
type enrichRecorder struct {
	mu    sync.Mutex
	calls int
	sub   Subject
	// subInCtxOK = 钩子内部能否用 SubjectFrom 读回刚注入的 Subject。
	subInCtxOK bool
}

func (r *enrichRecorder) record(ctx context.Context, sub Subject) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	r.sub = sub
	_, r.subInCtxOK = SubjectFrom(ctx)
}

func (r *enrichRecorder) load() (int, Subject, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls, r.sub, r.subInCtxOK
}

// TestBearerTokenAuth_ContextEnricher_NotConfigured 不传钩子 ⇒ ctx 不被改写：
// 下游读不到作用域值（行为与改前逐字一致），但 Subject 照常注入。
func TestBearerTokenAuth_ContextEnricher_NotConfigured(t *testing.T) {
	h, probe := newEnrichEngine(t, WithBearerToken(testBearerToken))
	r := ut.PerformRequest(h, http.MethodGet, "/whoami", nil,
		ut.Header{Key: "Authorization", Value: "Bearer " + testBearerToken},
	).Result()
	if r.StatusCode() != http.StatusOK {
		t.Fatalf("status = %d, want 200", r.StatusCode())
	}
	ctx, scope, hasScope := probe.load()
	if hasScope {
		t.Errorf("ctx must not be rewritten without the option, got scope=%q", scope)
	}
	if _, ok := SubjectFrom(ctx); !ok {
		t.Error("Subject should still be injected when the enricher is not configured")
	}
}

// TestBearerTokenAuth_ContextEnricher_RewritesDownstreamCtx 传钩子 ⇒ 钩子收到
// 正确的 Subject 与上游 ctx（已含刚注入的 Subject），返回的 ctx 被下游看见。
func TestBearerTokenAuth_ContextEnricher_RewritesDownstreamCtx(t *testing.T) {
	tests := []struct {
		name   string
		header string
		opts   []BearerTokenOption
	}{
		{
			name:   "static token",
			header: "Bearer " + testBearerToken,
			opts: []BearerTokenOption{
				WithBearerToken(testBearerToken),
				WithAuthSubjectExtractor(func(c *app.RequestContext) Subject {
					return Subject{UserID: "alice"}
				}),
			},
		},
		{
			name:   "verifier",
			header: "Bearer dynamic-token",
			opts: []BearerTokenOption{
				WithTokenVerifier(&fakeTokenVerifier{sub: Subject{
					UserID: "alice",
					Roles:  []string{"admin"},
					Claims: map[string]any{"tenant": "t-1"},
				}}),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := &enrichRecorder{}
			opts := append([]BearerTokenOption{}, tt.opts...)
			opts = append(opts, WithAuthContextEnricher(func(ctx context.Context, sub Subject) context.Context {
				rec.record(ctx, sub)
				return context.WithValue(ctx, enrichScopeKey{}, "tenant-"+sub.UserID)
			}))

			h, probe := newEnrichEngine(t, opts...)
			r := ut.PerformRequest(h, http.MethodGet, "/whoami", nil,
				ut.Header{Key: "Authorization", Value: tt.header},
			).Result()
			if r.StatusCode() != http.StatusOK {
				t.Fatalf("status = %d, want 200", r.StatusCode())
			}

			calls, sub, subInCtxOK := rec.load()
			if calls != 1 {
				t.Fatalf("enricher called = %d, want 1", calls)
			}
			if sub.UserID != "alice" {
				t.Errorf("enricher Subject.UserID = %q, want alice", sub.UserID)
			}
			if sub.Method != "GET" || sub.Path != "/whoami" {
				t.Errorf("enricher Subject method/path = %q/%q, want GET//whoami", sub.Method, sub.Path)
			}
			if !subInCtxOK {
				t.Error("enricher ctx should carry the just-injected Subject")
			}

			_, scope, hasScope := probe.load()
			if !hasScope {
				t.Fatal("downstream ctx should carry the value returned by the enricher")
			}
			if scope != "tenant-alice" {
				t.Errorf("downstream scope = %q, want tenant-alice", scope)
			}
		})
	}
}

// TestBearerTokenAuth_ContextEnricher_NotCalledWithoutSubject 没有 Subject 可
// 派生的路径（Disabled 纯放行、Tolerant 匿名降级、跳过路径）⇒ 钩子不被调用
// （计数器断言）。
func TestBearerTokenAuth_ContextEnricher_NotCalledWithoutSubject(t *testing.T) {
	tests := []struct {
		name   string
		header string
		opts   []BearerTokenOption
	}{
		{
			name: "disabled",
			opts: []BearerTokenOption{WithAuthDisabled()},
		},
		{
			name:   "tolerant missing header",
			header: "",
			opts:   []BearerTokenOption{WithBearerToken(testBearerToken), WithAuthTolerant()},
		},
		{
			name:   "tolerant static token mismatch",
			header: "Bearer wrong-token",
			opts:   []BearerTokenOption{WithBearerToken(testBearerToken), WithAuthTolerant()},
		},
		{
			name:   "tolerant verifier failure",
			header: "Bearer bad-token",
			opts: []BearerTokenOption{
				WithTokenVerifier(&fakeTokenVerifier{err: ErrInvalidToken}),
				WithAuthTolerant(),
			},
		},
		{
			name:   "skip path",
			header: "Bearer " + testBearerToken,
			opts:   []BearerTokenOption{WithBearerToken(testBearerToken), WithAuthSkipPaths("/whoami")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			opts := append([]BearerTokenOption{}, tt.opts...)
			opts = append(opts, WithAuthContextEnricher(func(ctx context.Context, sub Subject) context.Context {
				calls++
				return context.WithValue(ctx, enrichScopeKey{}, "should-not-happen")
			}))

			h, probe := newEnrichEngine(t, opts...)
			var headers []ut.Header
			if tt.header != "" {
				headers = append(headers, ut.Header{Key: "Authorization", Value: tt.header})
			}
			r := ut.PerformRequest(h, http.MethodGet, "/whoami", nil, headers...).Result()
			if r.StatusCode() != http.StatusOK {
				t.Fatalf("status = %d, want 200", r.StatusCode())
			}
			if calls != 0 {
				t.Errorf("enricher called = %d, want 0 (no Subject to derive from)", calls)
			}
			_, scope, hasScope := probe.load()
			if hasScope {
				t.Errorf("downstream scope = %q, want none", scope)
			}
		})
	}
}

// TestBearerTokenAuth_ContextEnricher_TolerantSuccessStillEnriches Tolerant
// 校验成功路径与缺省模式同一注入面：Subject 已注入 ⇒ 钩子照常调用（鉴权面
// 仍照常 403，见 Tolerant_AuthorizerStillEnforced）。
func TestBearerTokenAuth_ContextEnricher_TolerantSuccessStillEnriches(t *testing.T) {
	calls := 0
	h, probe := newEnrichEngine(t,
		WithTokenVerifier(&fakeTokenVerifier{sub: Subject{UserID: "alice"}}),
		WithAuthTolerant(),
		WithAuthContextEnricher(func(ctx context.Context, sub Subject) context.Context {
			calls++
			return context.WithValue(ctx, enrichScopeKey{}, "tenant-"+sub.UserID)
		}),
	)
	r := ut.PerformRequest(h, http.MethodGet, "/whoami", nil,
		ut.Header{Key: "Authorization", Value: "Bearer good-token"},
	).Result()
	if r.StatusCode() != http.StatusOK {
		t.Fatalf("status = %d, want 200", r.StatusCode())
	}
	if calls != 1 {
		t.Errorf("enricher called = %d, want 1", calls)
	}
	_, scope, hasScope := probe.load()
	if !hasScope || scope != "tenant-alice" {
		t.Errorf("downstream scope = %q (present=%v), want tenant-alice", scope, hasScope)
	}
}

// TestBearerTokenAuth_ContextEnricher_NilContextFallback 钩子返回 nil ctx
// （契约破坏）⇒ 不 panic：回落改写前的 ctx，Subject 仍可读，作用域值不写入。
func TestBearerTokenAuth_ContextEnricher_NilContextFallback(t *testing.T) {
	calls := 0
	h, probe := newEnrichEngine(t,
		WithBearerToken(testBearerToken),
		WithAuthContextEnricher(func(ctx context.Context, sub Subject) context.Context {
			calls++
			return nil
		}),
	)
	r := ut.PerformRequest(h, http.MethodGet, "/whoami", nil,
		ut.Header{Key: "Authorization", Value: "Bearer " + testBearerToken},
	).Result()
	if r.StatusCode() != http.StatusOK {
		t.Fatalf("status = %d, want 200", r.StatusCode())
	}
	if calls != 1 {
		t.Errorf("enricher called = %d, want 1", calls)
	}
	ctx, scope, hasScope := probe.load()
	if hasScope {
		t.Errorf("downstream scope = %q, want none (nil ctx must not be propagated)", scope)
	}
	if _, ok := SubjectFrom(ctx); !ok {
		t.Error("Subject should still be readable after a nil-ctx enricher")
	}
}
