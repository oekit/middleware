package mw

import (
	"testing"

	"github.com/cloudwego/hertz/pkg/common/ut"
	"github.com/oekit/pkg/convert"
)

// TestAccessLog_ClientIP_MultiFieldLinesXFF 回归 middleware#516：X-Forwarded-For
// 是列表型字段（RFC 9110 §5.3），多条字段行（追加型代理 Add 形态）与单行
// 逗号合并语义等价。注入缝第三参必须是合并后的完整链——旧实现 Peek 只取
// 首行，伪造前段在 ResolveClientIP 的右向左可信扫描里胜出成为审计 ClientIP。
func TestAccessLog_ClientIP_MultiFieldLinesXFF(t *testing.T) {
	var gotXFF string
	inject := func(remote, xff string, trusted []string) string {
		gotXFF = xff
		return convert.ResolveClientIP(remote, xff, trusted)
	}
	// ut.PerformRequest 的对端地址是 0.0.0.0:0，把 0.0.0.0/8 列为可信代理，
	// 使 ResolveClientIP 走「从 XFF 右向左扫描」分支（探针同形态）。
	rec, do := sinkCapture(t,
		WithAccessLogClientIP(inject),
		WithAccessLogTrustedProxies("0.0.0.0/8"),
	)

	// 多条字段行：伪造值 9.9.9.9 在前，可信代理追加的真实客户端 6.6.6.6 在后。
	do(
		ut.Header{Key: "X-Forwarded-For", Value: "9.9.9.9"},
		ut.Header{Key: "X-Forwarded-For", Value: "6.6.6.6"},
	)
	if gotXFF != "9.9.9.9,6.6.6.6" {
		t.Errorf("多字段行注入缝 xff = %q, want %q（须合并全链，不能只取首行）", gotXFF, "9.9.9.9,6.6.6.6")
	}
	if rec.ClientIP != "6.6.6.6" {
		t.Errorf("多字段行 ClientIP = %q, want %q（伪造值不得胜出）", rec.ClientIP, "6.6.6.6")
	}

	// 对照：语义等价的单行逗号合并形态，答案必须一致。
	do(ut.Header{Key: "X-Forwarded-For", Value: "9.9.9.9, 6.6.6.6"})
	if rec.ClientIP != "6.6.6.6" {
		t.Errorf("单行对照 ClientIP = %q, want %q", rec.ClientIP, "6.6.6.6")
	}
}
