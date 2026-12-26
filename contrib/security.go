package contrib

// DefaultCSP 返回 ekit 推荐的严格 Content-Security-Policy 策略。
//
// 安全响应头中间件已迁移到 hertz-contrib/secure，调用方按需启用：
//
//	import "github.com/hertz-contrib/secure"
//
//	h.Use(secure.New(
//	    secure.WithContentSecurityPolicy(contrib.DefaultCSP()),
//	    secure.WithFrameDeny(true),
//	    secure.WithContentTypeNosniff(true),
//	    secure.WithReferrerPolicy("no-referrer"),
//	    secure.WithSTSSeconds(31536000), // 可选 HSTS
//	))
//
// 策略说明（与返回值逐项一致，#486）:
//   - default-src/script-src: 仅限同源
//   - style-src: 同源 + 'unsafe-inline'（有意放宽：前端内联样式是常态；
//     'unsafe-inline' 允许全部内联样式（含 style= 属性注入面），并非「仅限
//     同源」——需要严格禁止内联样式时请自行构造更窄的 CSP 替换本函数）
//   - img-src: 同源 + data/blob（允许内联图片）
//   - connect-src: 同源 + ws:/wss:（scheme-source，允许连接任意主机的
//     ws/wss，不限同源；用于 WebSocket 调试与实时推送。只需同源连接时请
//     自行收窄为 'self' 或具体的 wss://host）
//   - font-src: 同源 + data:
//   - frame-ancestors: 禁止任何嵌入（防点击劫持）
func DefaultCSP() string {
	return "default-src 'self'; " +
		"script-src 'self'; " +
		"style-src 'self' 'unsafe-inline'; " +
		"img-src 'self' data: blob:; " +
		"connect-src 'self' ws: wss:; " +
		"font-src 'self' data:; " +
		"frame-ancestors 'none'"
}
