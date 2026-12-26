# 同族发现归并与去重建议（`list_finding_families`）

> 研究背景见 `docs/research/2026-12-26.md`。

## 为什么做

2026-12-12 的九套 AI 渗透工具横评里，Gatyusha 规则内得分第一（5120 / 30 of 34），但同一根因的漏洞被重复发现与重复处理（Actuator 族 6 次、退款族 6 次、跨商户发货 4 次），资源消耗达到 10.9 小时 / 2.78 亿 tokens。LLM4Pentest SoK（arXiv:2612.28153）与 I2R-Bench（arXiv:2612.21683）都指出，长程 AutoPT 的失败模式之一就是重复推进与无效恢复循环；把“已经登记过的同族发现”变成显式信息，是成本最低的一步。

## 做了什么

新增只读工具 `list_finding_families`（`planner` / `worker` / `pentest` / `mainagent` 可用）：

- 输入：无参数（读取当前任务上下文，使用与 `list_findings` 相同的可见范围）。
- 处理：`pihost/src/domains/findings/family.ts`，纯函数 `buildFindingFamilyReport`。
- 输出：`FindingFamilyReport`（JSON）：
  - `families[]`：`family_id`、`class_key`、`confidence`、`representative_finding_id`、`min_pair_score`、`members[]`、`duplicate_candidate_finding_ids`、`shared_endpoints`、`shared_terms`、`shared_asset_ids`、`reasons`
  - `singletons`：未归族的发现编号
  - `excluded`：已标记 `false_positive` / `duplicate` / `ignored` 而不参与统计的记录
  - `summary`：`findings_in_scope`、`eligible`、`family_count`、`redundant_candidates`、`estimated_dedup_ratio` 等
  - `recommendations`：中文操作建议（明确“同族≠漏洞成立”、只对根因一致的候选项标 `duplicate`）

## 判定规则（确定性、保守、可解释）

1. **类别归一化**：CWE-639 / IDOR / 越权 / 未授权访问 → `access_control`；CWE-89 / SQL注入 → `sql_injection` 等；未识别保留 `raw:<归一化原文>`；空为 `unknown`。
2. **文本相似**：中文按二元组、英文按 token，去除停用词后计算 Jaccard（名称、名称+摘要）。
3. **端点模式归一化**：`/api/orders/1001`、`/api/orders/{id}` → `/api/orders/:id`。
4. **根因词**：支付、退款、订单、余额、竞态、验证码、签名、actuator、heapdump 等词表。
5. **硬性负向约束**：类别不同 → 不合并；两端点都有且无交集 → 不合并；两资产都有且无交集 → 不合并；`unknown` 类别需要更强文本证据。
6. **打分**：同名 +40；名称相似 +≤30；文本相似 +≤25；共享端点 +20；同资产 +10；共享根因词 +≤15。得分 ≥45 且文本/名称有足够依据才成族；`confidence` ≥70 为 `high`，否则 `medium`。
7. **聚类**：按代表优先级排序贪心；加入族前要求与**组内每个成员**都满足条件（complete-linkage），避免链式误并。
8. **代表选择**：严重度 > 已独立验证 > 证据长度 > 更早登记 > 编号小。
9. **只读**：不修改任何漏洞状态/证据；不自动合并；不替代独立复核（`finding_verifications`）。

## 接入点

- 工具注册：`pihost/src/domains/findings/tools.ts`
- 引擎工具装配：`pihost/src/domains/tasks/engine.ts`（planner / worker / timeout wrap-up）
- 对话工具列表：`pihost/src/domains/tools/platform.ts`（`PENTEST_TOOLS`）
- 数据库迁移：`pihost/migrations/0133_finding_family_tool.sql`（仅插入 `tools` 与 `tool_defaults` 行，不改数据）
- 单测：`pihost/tests/finding-family.test.ts`

## 验证

```sh
cd pihost
npm ci
node --import tsx --test tests/finding-family.test.ts
npm run typecheck
```

单测覆盖：同根因重复订单越权归族与代表选择（critical > high）、类别别名归一、同名不同端点不合并、同端点同资产不同不合并、误报/重复/忽略状态排除、无重复不强行合并、同严重度下优先已验证且证据充分者、非法 ID 忽略与字符串资产 ID 归一化。

## 限制与后续

- 判定是词面/结构化规则，不懂语义：同根因但完全改写名称与摘要、且端点缺失的场景可能漏归；不同根因但名称高度模板化的场景由端点/资产硬约束缓解，仍建议人工/独立复核确认。
- 当前只给建议，不自动调用状态更新；后续可与“进展感知收敛 / 验证质量分”联动。
- 端点提取基于文本路径正则，对非 HTTP 类（如二进制、协议）证据不适用，应以后续证据类型扩展。
