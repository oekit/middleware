package chainmw

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/oekit/core/chain"
	"github.com/oekit/core/transport"
)

// TestAccessLogRepanicPreservesHandlerFrames 回归 #479（chainmw 内核）：Recovery
// 外层 → AccessLog 内层时，AccessLog 记录后带栈重抛，Recovery 上报/日志里的
// Stack 必须含 panic 原发 handler 的帧，Value 仍是原始 panic 值。
func TestAccessLogRepanicPreservesHandlerFrames(t *testing.T) {
	var got *chain.PanicError
	ctx := transport.NewServerContext(context.Background(), &stubTransporter{kind: transport.KindHTTP, op: "/boom"})
	h := chain.Finalize(func(context.Context, any) (any, error) {
		panic("boom-accesslog-stack")
	},
		Recovery(WithRecoveryReporter(func(_ context.Context, _ any, pv *chain.PanicError) {
			got = pv
		})),
		AccessLog(WithSilent()),
	)

	_, err := h(ctx, nil)
	var pv *chain.PanicError
	if !errors.As(err, &pv) {
		t.Fatalf("err = %v, want *chain.PanicError", err)
	}
	if pv.Value != "boom-accesslog-stack" {
		t.Fatalf("pv.Value = %v, want original panic value", pv.Value)
	}
	if got == nil {
		t.Fatal("reporter was not called")
	}
	if !strings.Contains(string(got.Stack), "TestAccessLogRepanicPreservesHandlerFrames.func1") {
		t.Fatalf("stack lost panic origin handler frames after AccessLog re-panic (#479):\n%s", got.Stack)
	}
}
