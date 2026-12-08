package mw

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/oekit/logx"
)

// rlCaptureLogger 捕获 logx 输出的最小 Logger 实现（与 chainmw 测试的
// captureLogger 同款；根包此前无捕获器——#403 起限流告警面需要断言）。
//
// 线程安全：捕获器可能被后台 goroutine（限流告警来自请求 goroutine，但
// 测试仍按并发安全实现，避免 -race 误报）。
type rlCaptureLogger struct {
	mu      sync.Mutex
	entries []string
}

// rec 记录一条日志（kv 以 key=value 逐项拼接）。
func (c *rlCaptureLogger) rec(level, msg string, kvs []any) {
	var sb strings.Builder
	sb.WriteString(level + " " + msg)
	for i := 0; i+1 < len(kvs); i += 2 {
		sb.WriteString(" " + fmt.Sprint(kvs[i]) + "=" + fmt.Sprint(kvs[i+1]))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = append(c.entries, sb.String())
}

// text 返回全部捕获日志（换行分隔）。
func (c *rlCaptureLogger) text() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return strings.Join(c.entries, "\n")
}

func (c *rlCaptureLogger) Debug(msg string, kvs ...any) { c.rec("DEBUG", msg, kvs) }
func (c *rlCaptureLogger) Info(msg string, kvs ...any)  { c.rec("INFO", msg, kvs) }
func (c *rlCaptureLogger) Warn(msg string, kvs ...any)  { c.rec("WARN", msg, kvs) }
func (c *rlCaptureLogger) Error(msg string, kvs ...any) { c.rec("ERROR", msg, kvs) }

func (c *rlCaptureLogger) Debugf(format string, args ...any) {
	c.rec("DEBUG", fmt.Sprintf(format, args...), nil)
}
func (c *rlCaptureLogger) Infof(format string, args ...any) {
	c.rec("INFO", fmt.Sprintf(format, args...), nil)
}
func (c *rlCaptureLogger) Warnf(format string, args ...any) {
	c.rec("WARN", fmt.Sprintf(format, args...), nil)
}
func (c *rlCaptureLogger) Errorf(format string, args ...any) {
	c.rec("ERROR", fmt.Sprintf(format, args...), nil)
}

func (c *rlCaptureLogger) CtxDebug(_ context.Context, msg string, kvs ...any) {
	c.rec("DEBUG", msg, kvs)
}
func (c *rlCaptureLogger) CtxInfo(_ context.Context, msg string, kvs ...any) {
	c.rec("INFO", msg, kvs)
}
func (c *rlCaptureLogger) CtxWarn(_ context.Context, msg string, kvs ...any) {
	c.rec("WARN", msg, kvs)
}
func (c *rlCaptureLogger) CtxError(_ context.Context, msg string, kvs ...any) {
	c.rec("ERROR", msg, kvs)
}

func (c *rlCaptureLogger) CtxDebugf(_ context.Context, format string, args ...any) {
	c.rec("DEBUG", fmt.Sprintf(format, args...), nil)
}
func (c *rlCaptureLogger) CtxInfof(_ context.Context, format string, args ...any) {
	c.rec("INFO", fmt.Sprintf(format, args...), nil)
}
func (c *rlCaptureLogger) CtxWarnf(_ context.Context, format string, args ...any) {
	c.rec("WARN", fmt.Sprintf(format, args...), nil)
}
func (c *rlCaptureLogger) CtxErrorf(_ context.Context, format string, args ...any) {
	c.rec("ERROR", fmt.Sprintf(format, args...), nil)
}

func (c *rlCaptureLogger) WithCtx(_ context.Context) logx.Logger { return c }
func (c *rlCaptureLogger) WithService(_ string) logx.Logger      { return c }
func (c *rlCaptureLogger) WithAttrs(_ ...logx.Attr) logx.Logger  { return c }
func (c *rlCaptureLogger) WithGroup(_ string) logx.Logger        { return c }
func (c *rlCaptureLogger) SetLevel(_ logx.Level)                 {}

// installRLCaptureLogger 装上捕获 logger，返回捕获器与恢复函数。
//
// 走 logx.SetDefault 而非注入选项：限流的组件 logger 是包级
// logx.Delegating（懒解析 Default()，换掉默认实现即可截获）。
func installRLCaptureLogger(t *testing.T) (*rlCaptureLogger, func()) {
	t.Helper()
	old := logx.Default()
	rec := &rlCaptureLogger{}
	logx.SetDefault(rec)
	return rec, func() { logx.SetDefault(old) }
}
