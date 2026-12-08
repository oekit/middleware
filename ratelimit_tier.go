package mw

import "sync"

// rateTierThrashThreshold 是「同一 key 的配额档位变更次数」达到该值即判定为
// 换桶抖动（thrash）的阈值（#403 观测层）。
//
// 取 2 的理由：档位变更一次可以是正常的配置热更（套餐升级、限流值调整），
// 不该告警；同一 key 连续第二次变更即呈现「A→B→A」式来回换桶——那不是配置
// 热更，是「key 与配额档位不对齐」的运行期形态（默认 IP 分桶 + 按套餐配额）。
const rateTierThrashThreshold = 2

// maxTrackedTierKeys 是档位观测表的条目上限（#403）。
//
// 观测面不得成为新的无界增长源（与 #404 的容量护栏同一考虑）：表满后不再
// 登记新 key，只累加 dropped 计数——观测缺失好过观测面本身拖垮内存。
const maxTrackedTierKeys = 1024

// rateTierEntry 是单个 key 的档位观测记录。
type rateTierEntry struct {
	// token 是最近一次解析出的 (perMin, burst) 指纹（见 rateQuotaToken）。
	token int64
	// changes 是该 key 的累计档位变更次数（指纹与上次不同即计一次）。
	changes int
}

// rateTierTracker 记录每个 key 的配额档位指纹与变更次数（#403 观测层）。
//
// 为什么需要它：动态配额路径每次请求都把本次解析出的 (perMin, burst) 指纹
// 交给 concurrency 的 AllowWithRateWithRetryAfter——指纹变了即**换桶**（新桶
// 是满桶、不保留旧桶余量）。当 key 与配额档位不对齐（默认 IP 分桶 + 按套餐
// 配额，见 WithRateLimitRateFunc 的稳定性不变量）时，两个档位的请求会互相
// 换桶 ⇒ 每个请求都拿到一只满桶 ⇒ 限流被静默缴械。
//
// 抖动是这类配置错误的**运行期唯一信号**：既没有 429，也不触发
// OverCapHits/Evictions 任何计数（失效方向是放松）。
//
// 并发安全：读写共用一把 RWMutex（观测表是中间件实例私有状态，不跨实例共享）。
type rateTierTracker struct {
	mu      sync.RWMutex
	entries map[string]rateTierEntry
	// dropped 是表满后未登记的 key 次数（观测缺口计数，不单独告警）。
	dropped int64
}

// newRateTierTracker 建一个空的档位观测表。
func newRateTierTracker() *rateTierTracker {
	return &rateTierTracker{entries: make(map[string]rateTierEntry)}
}

// observe 记录本次解析出的档位指纹，返回该 key 的累计变更次数与是否在观测
// 范围内（表满未登记 ⇒ tracked=false）。
//
// 首次见到该 key ⇒ changes=0；此后每次指纹变化 ⇒ changes+1。
func (t *rateTierTracker) observe(key string, token int64) (changes int, tracked bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.entries[key]
	if !ok {
		if len(t.entries) >= maxTrackedTierKeys {
			t.dropped++
			return 0, false
		}
		t.entries[key] = rateTierEntry{token: token}
		return 0, true
	}
	if e.token == token {
		return e.changes, true
	}
	e.token = token
	e.changes++
	t.entries[key] = e
	return e.changes, true
}
