# 绑定流量结构化差分（`diff_finding_traffic`）

> 研究背景见 `docs/research/2026-12-27.md`。

## 为什么做

- **sekin.in（2026-12 中旬）**：可接受的验证门槛 = 可复现触发 + 候选请求相对基线（去载荷/凭证）产生差异 + 影响绑定到报告位置；验证是最薄弱环节，agent 会把正常响应/通用错误页当作证据。
- **ARTEX Lite（arXiv:2612.23195）**：18/230 条被接受发现引文真实却不受证据支持，16/18 涉认证/授权，15/18 缺对照请求；严格差分规则能抓 16/18。
- **AIMultiple 24-LLM 基准（2026-12）**：94/108 条漏洞要求录制流量或日志确认结果。
- 现有 `get_finding_traffic` 只提供原始清单和正文分页，agent 需要把大段应答读入上下文后自行对比，成本高且容易把“同样的 200 页面”误当差分。本功能把 baseline 与 proof/verification 的响应压缩成确定性结构化差分，并默认脱敏敏感值。

## 做了什么

新增只读工具 `diff_finding_traffic`（`auto` / `reporter` / `worker` / `planner` / `mainagent` / `pentest`）：

- 输入：`finding_id`（必需，独立漏洞记录 ID）；可选 `baseline_binding_id`、`proof_binding_id` 指定比较哪两条绑定（默认取第一条 `baseline` 与第一条 `proof`，无 `proof` 时取第一条 `verification`）。
- 数据：`evidenceStore.list(finding)` 的绑定角色/元数据 + 仅对选中的 baseline 与 proof/verification 绑定读取请求/响应正文（每侧上限 32 KiB），不修改证据或状态。
- 纯函数：`pihost/src/domains/findings/traffic-diff.ts` → `buildTrafficDiffReport(input)`。
- 输出（JSON）：
  - `verdict`：`differential_observed` / `no_meaningful_difference` / `missing_baseline` / `missing_proof` / `no_bindings` / `inconclusive`
  - `baseline` / `proof`：`binding_id`、`role`、`method`、`path`（**去掉 host/query/fragment**）、`status`、`resp_len`、`content_type`
  - `comparison`：状态码/类别是否变化、响应/请求哈希是否相同、长度变化、content-type 变化、变化的请求/响应头**名称**、正文差分、`meaningful_status_difference`、`meaningful_content_difference`
  - `reasons`、`cautions`、`suggested_control`（缺 baseline 时给出方法/路径与最小对照改法，不含敏感值）
- 正文差分：
  - JSON（双侧可解析且未截断）：浅层递归（≤3 层）输出 `added_paths` / `removed_paths` / `changed[{path,before,after}]`（上限 20 条，`truncated_changes` 标记）；字符串值截断至 48 字符；`token/password/secret/cookie/authorization/session` 等敏感键输出 `<redacted 长度B #短哈希>`，既证明变化又不泄露原值。
  - 文本：按行多重集计算增删行（样本各 5 行、每行 140 字符）与 `differing_lines`。
  - 二进制：仅比较完整哈希与长度。
  - 任一侧正文超过读取上限：`body.partial=true`；若读取范围内无差异而完整哈希不同 → `inconclusive` 并提示分页确认。

## 判定规则

- **缺对**：无 baseline 且无 proof/verification → `no_bindings`（仅有 supporting 也算）；缺 baseline → `missing_baseline`（认证/授权类给出 ARTEX 警示 + `suggested_control`）；缺 proof → `missing_proof`。
- **状态差异**：状态类变化（如 403→200、200→500）或“4xx 拒绝 → 2xx 成功”视为有意义的差分。
- **内容差异**：响应哈希不同且 JSON/文本/二进制检测到具体差异视为有意义；同为 2xx 但内容不同会附加“确认差异属于权限边界而非正常波动”的警示；proof 为 5xx 会附加“错误页/异常不等于实际影响”的警示。
- **无差异**：响应哈希一致（同状态/同内容）→ `no_meaningful_difference`，提示不能证明漏洞；认证类额外提示检查身份/权限是否真正改变。
- **不确定**：截断范围内无差异、仅状态码变化但无内容变化等 → `inconclusive`。

## 接入点

- 模块：`pihost/src/domains/findings/traffic-diff.ts`
- 工具：`pihost/src/domains/findings/evidence-tools.ts`（`registerEvidenceTools`，与 `get_finding_traffic` 同权限 `access(id, ctx.taskId, false)`）
- 迁移：`pihost/migrations/0136_traffic_diff_tool.sql`（`tools` + `tool_defaults`）
- 单测：`pihost/tests/traffic-diff.test.ts`（12 例）

## 验证

```sh
cd pihost
node --import tsx --test tests/traffic-diff.test.ts   # 12/12 pass
npm run typecheck                                    # pass
```

覆盖：403→200 状态差分与请求头仅名称、响应一致判无差异、缺 baseline 的最小对照建议（query 不回显）、缺 proof、无绑定/仅 supporting、同为 200 的 JSON 字段差分与敏感值脱敏、200→500 警示、文本行差分、截断哈希不同判 `inconclusive`、二进制哈希差分、显式绑定选择与路径归一化、非法输入容错。

## 限制与后续

- 纯函数单测，未连接 Postgres/真实证据目录跑工具端到端；工具侧正文读取依赖 `EvidenceStore.body` 哈希校验，文件缺失/损坏会报错而非静默比较。
- JSON 差分只覆盖浅层（≤3 层）与最多 20 处，深层/大数组以摘要表示；文本按行多重集近似，非严格 LCS 对齐，移动大段文本可能被计为增删。
- 不判断差异是否“业务上构成漏洞”，只提供差分事实与风险警示；需要 Agent/人工/独立复核结合漏洞机理判定。
- 后续可与 `audit_finding_evidence` 联动：当 `evidence-audit` 的 `control_baseline` 检查失败时，直接提示调用 `diff_finding_traffic` 验证；或把差分摘要写入 `baseline/proof` 证据说明辅助复核。
