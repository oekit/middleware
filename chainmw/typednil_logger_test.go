package chainmw

import (
	"reflect"
	"testing"

	"github.com/oekit/logx"
)

// isTypedNilLogger 判定 l 是否为空接口或装了 nil 指针的接口值（typed-nil）。
func isTypedNilLogger(l logx.Logger) bool {
	if l == nil {
		return true
	}
	rv := reflect.ValueOf(l)
	return rv.Kind() == reflect.Pointer && rv.IsNil()
}

// TestLoggerOptions_TypedNilIgnored 回归 middleware#510 同族：chainmw 的
// logger 注入选项（WithLogger / WithRecoveryLogger）同样须把 typed-nil 视为
// nil——忽略并保持默认 logger，避免每请求在写出点 nil 解引用 panic。
func TestLoggerOptions_TypedNilIgnored(t *testing.T) {
	var typedNil *captureLogger

	cfg := &accessLogConfig{logger: accessLog, message: "access"}
	WithLogger(typedNil)(cfg)
	if isTypedNilLogger(cfg.logger) {
		t.Errorf("access typed-nil logger 应被忽略（保持默认），got %v", cfg.logger)
	}
	real := &captureLogger{}
	WithLogger(real)(cfg)
	if cfg.logger != logx.Logger(real) {
		t.Errorf("access 真实实例应被装配，got %v", cfg.logger)
	}

	rcfg := &recoveryConfig{logger: recoveryLog, reporterBudget: defaultReporterBudget}
	WithRecoveryLogger(typedNil)(rcfg)
	if isTypedNilLogger(rcfg.logger) {
		t.Errorf("recovery typed-nil logger 应被忽略（保持默认），got %v", rcfg.logger)
	}
	WithRecoveryLogger(real)(rcfg)
	if rcfg.logger != logx.Logger(real) {
		t.Errorf("recovery 真实实例应被装配，got %v", rcfg.logger)
	}
}
