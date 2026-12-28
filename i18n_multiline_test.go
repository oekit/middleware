package mw

import (
	"context"
	"testing"

	"github.com/cloudwego/hertz/pkg/app"
)

// serveWithAcceptLines 同 serveWith，但用 Header.Add 造多条同名字段行
// （RFC 9110 §5.3 对列表型字段合法的 wire 形态）。
func serveWithAcceptLines(t *testing.T, mw app.HandlerFunc, acceptLines ...string) context.Context {
	t.Helper()
	var got context.Context
	c := app.NewContext(0)
	c.Request.SetMethod("GET")
	c.Request.URI().SetPath("/test")
	for _, al := range acceptLines {
		c.Request.Header.Add("Accept-Language", al)
	}
	c.SetHandlers(app.HandlersChain{func(ctx context.Context, c *app.RequestContext) {
		got = ctx
	}})
	mw(context.Background(), c)
	return got
}

// TestI18n_AcceptLanguageMultiFieldLines 回归 middleware#503：Accept-Language
// 是列表型字段（RFC 9110 §12.5.4 的 #(...) 语法），多条同名同字段行是合法
// wire 形态；按 RFC 9110 §5.3 合并单行（逗号拼接）与多条字段行必须同解。
// 此前只读首条字段行（c.GetHeader），第二行及之后的语言完全丢失。
func TestI18n_AcceptLanguageMultiFieldLines(t *testing.T) {
	cat := Catalog{
		"en": {"welcome": "Welcome"},
		"zh": {"welcome": "欢迎"},
	}
	mw := I18n(WithI18nCatalog(cat), WithI18nDefaultLang("en"))

	// 多条字段行：fr / zh —— fr 不命中后应在第二行选中 zh。
	multi := serveWithAcceptLines(t, mw, "fr", "zh")
	if got := LangFromCtx(multi); got != "zh" {
		t.Errorf("多字段行 Accept-Language: [fr zh] -> lang %q, want zh（第二行丢失）", got)
	}

	// 对照：合并单行 [fr, zh] 同一语义。
	single := serveWithAcceptLines(t, mw, "fr, zh")
	if got := LangFromCtx(single); got != "zh" {
		t.Fatalf("对照单行 [fr, zh] -> lang %q, want zh", got)
	}

	// 带 q-value 的多字段行同样按合并语义解析：第二行 q 更高者胜出。
	qmulti := serveWithAcceptLines(t, mw, "en;q=0.5", "zh;q=0.9")
	if got := LangFromCtx(qmulti); got != "zh" {
		t.Errorf("多字段行 q-value [en;q=0.5 zh;q=0.9] -> lang %q, want zh", got)
	}
}
