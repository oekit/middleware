package chainmw

import "reflect"

// isNil 判定 v 是否为 nil（含 typed-nil）：接口恒等判定（v == nil）只挡无类型
// nil，挡不住装了 nil 指针的接口值（如 (*hostLogger)(nil)）——放行后会在
// 每请求的日志写出点裸 nil-deref panic（middleware#510）。可 nil 的底层种类按
// reflect.IsNil 同判，口径对齐根包 mw.isNil（middleware#502 / #510）。
func isNil(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return rv.IsNil()
	}
	return false
}
