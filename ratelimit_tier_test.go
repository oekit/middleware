package mw

import (
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/common/test/assert"
	"github.com/cloudwego/hertz/pkg/protocol/consts"
)

// 本文件覆盖 #403「RateFunc↔KeyFunc 稳定性不变量缺失」：
//   - 换桶抖动（同一 key 的配额档位反复变化）的运行期告警面；
//   - 稳定性不变量的文案落地（godoc / doc.go / README 三处）。

// TestRateLimitMiddleware_RateFunc_TierThrash 钉住 #403 的观测层：同一 key
// 的配额档位反复变化（换桶抖动）时告警一次，且每次请求都重新拿到一只**满桶**
// ——即「限流被静默缴械」这一失效形态本身（失效方向是放松：既不 429，也无
// OverCapHits/Evictions 计数变化）。
//
// 对照组：
//   - 一次档位热更（合法配置变更）不告警；
//   - 档位进 key（canonical 正确形态）每 key 各一档、不告警。
func TestRateLimitMiddleware_RateFunc_TierThrash(t *testing.T) {
	cases := []struct {
		name       string
		tiers      []int
		keyPerTier bool
		wantThrash bool
		wantStatus []int
	}{
		{
			name:       "同一 key 档位来回变化 ⇒ 抖动告警，且每请求都放行（限流被缴械）",
			tiers:      []int{60, 1, 60},
			wantThrash: true,
			wantStatus: []int{consts.StatusOK, consts.StatusOK, consts.StatusOK},
		},
		{
			name:       "同一 key 一次档位热更 ⇒ 不告警",
			tiers:      []int{60, 1},
			wantThrash: false,
			wantStatus: []int{consts.StatusOK, consts.StatusOK},
		},
		{
			name:       "档位进 key（每 key 各自一档，canonical 形态）⇒ 不告警",
			tiers:      []int{60, 1},
			keyPerTier: true,
			wantThrash: false,
			wantStatus: []int{consts.StatusOK, consts.StatusOK},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec, restore := installRLCaptureLogger(t)
			defer restore()

			tier := 0
			h := RateLimitMiddleware(
				WithRateLimitKeyFunc(func(*app.RequestContext) string {
					if tc.keyPerTier {
						return "k|" + strconv.Itoa(tc.tiers[tier])
					}
					return "k"
				}),
				WithRateLimitRateFunc(func(*app.RequestContext) (int, int) {
					return tc.tiers[tier], 1
				}),
			)

			for i, want := range tc.wantStatus {
				tier = i
				c := rlRequest(h, "/api")
				assert.DeepEqual(t, want, c.Response.StatusCode())
			}

			out := rec.text()
			gotThrash := strings.Contains(out, "bucket thrash")
			if gotThrash != tc.wantThrash {
				t.Fatalf("bucket thrash 告警 = %v, want %v; logs: %s", gotThrash, tc.wantThrash, out)
			}
			if tc.wantThrash {
				// 告警必须带作用域（key + 档位），否则多 key 场景无法定位。
				for _, want := range []string{"key=k", "changes=2", "per_min=60", "burst=1"} {
					if !strings.Contains(out, want) {
						t.Errorf("抖动告警缺 %s: %s", want, out)
					}
				}
			}
		})
	}
}

// TestRateLimitDocs_StabilityInvariantLanded 钉住 #403 的文案落地：稳定性不变量
// 必须在本仓三处出现（WithRateLimitRateFunc godoc、doc.go、README），且旧的
// canonical 示例形态（只配 RateFunc、沿用默认 IP 分桶）必须被**点名**为错误
// 用法——照抄即踩的形态不能只靠读者自觉。
//
// 第四处在 concurrency 仓（AllowWithRateWithRetryAfter godoc），本仓不可读
// ⇒ 由编排方同波落地，不在本测试覆盖范围。
func TestRateLimitDocs_StabilityInvariantLanded(t *testing.T) {
	cases := []struct {
		file  string
		wants []string
	}{
		{
			file: "ratelimit.go",
			wants: []string{
				"稳定性不变量",
				"错误用法",
				"旧的 canonical 示例",
				"默认 IP 分桶",
			},
		},
		{
			file:  "doc.go",
			wants: []string{"稳定性不变量", "错误用法", "旧的 canonical 示例"},
		},
		{
			file:  "README.md",
			wants: []string{"稳定性不变量", "错误用法", "旧的 canonical 示例"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			b, err := os.ReadFile(tc.file)
			if err != nil {
				t.Fatalf("读 %s 失败: %v", tc.file, err)
			}
			s := string(b)
			for _, want := range tc.wants {
				if !strings.Contains(s, want) {
					t.Errorf("%s 缺文案 %q", tc.file, want)
				}
			}
		})
	}
}
