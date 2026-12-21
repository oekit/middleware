# API 兼容策略与生命周期分级

> 口径单源见 oekit/matrix-tools/docs/api-lifecycle-guide.md
> （三档分级、breaking 定义、since 复算公式、嵌套模块边界与 symbols remove 纪律）；
> 本文件是其在本仓的实例化，字段语义以单源口径书为准。

> 写给两拨人：**消费方开发者**——升级 middleware 前想知道「哪个包敢随便升、哪个
> 要读 CHANGELOG」；**改本仓的 AI 代理与维护者**——改代码前先知道「这个级别允许
> 我改什么」。
>
> 本文件是 `api-lifecycle.yaml` 的**口径书**：分级的语义在这里定义，清单登记
> 事实，机器门禁保证两边不漂。

## 三档分级

| 级别 | 承诺什么 | 消费方该怎么用 |
|---|---|---|
| **Stable** | 同一 minor 线内只允许 additive（新增导出符号、新增方法且给零值默认实现、新增错误值）；跨 minor 需要破坏性变更时，先走降级流程（降为 Experimental + 公告）再改 | 可以直接升级；升 minor 时读 CHANGELOG 的 BREAKING 段 |
| **Experimental** | 可随时改、删、拆，不承诺任何兼容；升级风险自负 | 锁版本；用到就包一层自己的适配层 |
| **Deprecated** | 本身仍按 Stable 兼容，但必须给替代符号与迁移路径；删除只发生在 minor 版本边界，且 CHANGELOG 必须带 BREAKING 段 | 立刻迁到 replacement，别等删 |

**降级是承诺的兑现方式，不是违约**：一个 Stable 包要改坏行为时，正确做法是先
降为 Experimental 并在 CHANGELOG 公告，而不是直接改——直接改才是违约。

## 什么算 breaking

```
breaking = 改已有导出符号的签名 / 改可观测语义 / 改默认值 / 删导出符号
```

不算 breaking 的（additive 允许）：

- 新增导出符号、新增方法（且新方法给零值默认实现，零值调用方不受影响）；
- 新增错误值（调用方按 `errors.Is` 判定，未识别的错误值走默认分支）；
- 内部实现替换（等价、不改变可观测行为的重写）与性能优化。

算 breaking 的：

- 已有导出符号改签名（哪怕参数可选化）；
- 改可观测语义（错误分类、状态码、响应头、中间件顺序、trace_id 格式等）；
- 删导出符号；
- 改默认值（调用方不传就走的那个值——默认值是对外承诺的一部分）。

## 本仓承诺

本仓无嵌套模块（仅根 `go.mod`），生产包共 4 个，清单全覆盖：

| 包 | 级别 | since | 本仓承诺 |
|---|---|---|---|
| `.`（包名 `mw`） | Stable | v0.33.0 | Hertz 标准中间件栈根包：同一 minor 线内只 additive |
| `hmw` | Stable | v0.21.0 | trace_id Hertz 中间件：同一 minor 线内只 additive |
| `chainmw` | Experimental | v0.7.0 | 不承诺兼容，升级风险自负 |
| `contrib` | Experimental | v0.25.0 | hertz-contrib 桥接层，不承诺兼容 |

本波无 Deprecated 包，也无已标 `// Deprecated:` 的导出符号，`symbols` 段留空。
后续符号退役按四件套登记（`since` / `remove` / `reason` / `replacement`），
`remove` 到期未删即门禁红。

## 分级依据（2026-12-07 实测）

定级不靠拍脑袋，逐包核两把尺：**实测下游消费方** + **历史 breaking**。

消费方口径：`/Users/zhangyi/XiaomiMiMoProjects/oekit` 下除 `middleware` 自身
外的全部 git 仓，逐仓扫 HEAD 源码里 `github.com/oekit/middleware` 及其子包的
Go import（BOM 元数据字符串不算 import）；「仓数 + import 文件数」均写入
`api-lifecycle.yaml` 的 `reason`，测试文件单列。

- **根包 `.`**：1 个消费仓 / 6 个 import 文件（生产 4 + 测试 2，均 `oekit/hertz`）。
  v0.23.0–v0.27.2 全为修复或 additive；v0.28.0 的 R6 安全修复改了角色头多值
  fail-closed、默认栈顺序、401 语义等可观测语义（按本文件定义属 breaking 面），
  v0.29.0 仅新增 `WithRateLimitRateFunc` / `RateLimitReject`（additive）。
  v0.33.0 BREAKING 兼容清理：SmartRBAC 删除裸 `Authorized` 头兼容档
  （`WithTrustAuthorizedHeader`/`WithSmartRBACAuthorizedHeader` 及对应选项
  字段）、`GatewayTrust.TrustLoopback` 由 `*bool`（nil=可信）改 `bool`（零值
  fail-closed）、删除 `SkipResponseWrap` 次级响应头 `X-Oekit-No-Wrap` 兼容
  层（仅保留 RequestContext kv 标记）、删除 `WithStaticToken`/`WithVerifier`
  选项别名、删除 `fail.go` 包级 `notFoundChecker` 全局变量。⇒ 承诺自
  **v0.33.0** 起算。
- **hmw**：1 个消费仓 / 1 个 import 文件（生产 1 + 测试 0，`oekit/hertz/versionh`）。
  v0.20.1 改了 trace_id 生成格式（8hex-3hex → 12 位纯 hex，可观测语义变更）；
  此后无破坏，v0.27.1 仅新增 `MiddlewareWith` 选项面（additive）。⇒ 承诺自
  **v0.21.0** 起算。
- **chainmw**：oekit 工作区外部直接消费 0 仓 / 0 文件（仓内根包自用不计）。
  零外部直接消费面且接口面仍随宿主桥接演进 ⇒ **Experimental**；首次随 v0.7.0
  发布，`since` 记 v0.7.0。
- **contrib**：oekit 工作区直接消费 0 仓 / 0 文件（可选桥接层，根包不传递引入），
  且历史 breaking 明确（v0.15.0 JWTAuth 密钥实例私有化、v0.24.0 删除
  GlobalCache/RegisterPprof）⇒ **Experimental**；最后 breaking v0.24.0 的下一
  发布版为 v0.25.0，`since` 记 v0.25.0。

> 口径边界：本表只统计 oekit 工作区内可复算的 Go import。矩阵外的下游若出现，
> 应先把该仓纳入同一口径统计，再按「有真实下游 + 接口面定型」评估晋升，而不是
> 凭感知把 Experimental 提前写成 Stable。

## 门禁怎么跑

```bash
# 判据脚本住治理仓 matrix-tools；本仓 data/matrix_tools_ref 钉不可变 SHA
python3 <matrix-tools>/scripts/api_lifecycle_gate.py --repo .
```

本仓 CI 的 `api-lifecycle` job 按 `data/matrix_tools_ref` 声明的 40 位 commit SHA
取判据脚本（不按分支名取源），再跑门禁 + 门禁自测。判据覆盖三面：清单 ↔ 包注释
`// 生命周期: <级别>` 标记 ↔ 全部生产包目录，双向判差；新增包不登记、标记缺失/
重复/与清单不一致、since 形态非法、reason 为空都会判红。

## 新增/变更包的纪律

- 新增生产包 ⇒ 同步登记 `api-lifecycle.yaml` + 在 package doc 紧邻 `package`
  声明前的注释块加且仅加一行 `// 生命周期: <级别>`；
- 改 Stable 包的导出签名或可观测语义 ⇒ 先按降级流程处理（降 Experimental +
  CHANGELOG 公告），或把变更攒到下一个 minor 并在 CHANGELOG 写 BREAKING；
- 删包 ⇒ 同步删清单登记（门禁会报幽灵登记）。