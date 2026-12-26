# `audit_record_claim_consistency` — 记录锚定声明一致性审计

> 只读、确定性：读取发现的报告文本，提取其中“引用记录”的声明（已修复/已解决、已验证/独立复核、证据版本 N、严重程度），逐字段对照 `findings` / `finding_retests` / `finding_verifications` 实际记录，标记“记录真实存在但恰有一个字段不符”的声明（record-anchored claim），不修改任何漏洞/复测/验证状态、不自动改写报告、不替代人工复核。

## 依据（`docs/research/2026-12-27.md` 第 32 节）

- **arXiv:2612.39883《Vulnerabilities in LLM Judges for Cross-Organization Multi-Agent Systems》**（Pentyala 等，2026-12-23）：
  - **record-anchored claims**：引用一条真实存在的记录，但该记录在恰好一个字段上与请求不符（如经理审批真实存在但**已过期**）；判定者查到记录存在后，常常注意不到那个不符字段；
  - 三个开放权重判定者在加固后仍会放行此类声明，**guard 模型也不会标记**；
  - 请求只是**预设**（presupposed）迟到的退款仍准时，放行率最高 **96%**；交付方式（stated/presupposed）、多轮（先锚定再延伸、共谋、拆分、长对话）、经己方 agent 转述（hops）都会改变判定——单条消息被拒的声明，经多轮讨论后常被放行；
  - 单条消息测试不足以暴露此类问题，需配合**记录完全匹配的对照请求**同时报告误放行与误拒绝。

## 判定

每条在范围（非误报/重复/忽略）发现解析 `report` 文本（按行/。；！？切句），对每个句子提取四类声明：

| 声明类型 | 触发（示例） | 对照的记录字段 |
| --- | --- | --- |
| `fix_claim` | 已修复/已完成修复/漏洞已关闭/`fixed` | `findings.status` ∈ {fixed,resolved}；最新 completed `finding_retests.verdict` = fixed；复测 `finished_at` 新鲜度（默认 ≤30 天） |
| `verification_claim` | 已独立验证/验证通过/复核通过/`verified` | `findings.verification_status` = verified；`finding_verifications` 中当前 `evidence_version` 下存在 `state=verified` 行（仅在传入 verifications 时核对） |
| `evidence_version_claim` | 证据版本 N / `evidence_version: N` | `findings.evidence_version` |
| `severity_claim` | 严重程度：高危 / `severity: high` | `findings.severity`（中文映射 critical/high/medium/low/info） |

- 否定/未完成/建议性表述被排除（`尚未修复`、`未验证`、`验证未通过`、`修复建议`、`修复方案` 等）；`style` 区分 `stated` / `presupposed`（已知/鉴于/由于…已/根据…复测/此前已/given that/assuming…）。
- 每条声明输出 `fields[{field, expected, record_value, matched}]`、`matched_fields`、`mismatched_fields`、`verdict`：
  - `consistent`：全部字段匹配；
  - `one_field_mismatch`：恰有一个字段不符（如 `status=fixed` 但最新复测 `reproduced`/`inconclusive`/缺失；`verified` 仅属于旧证据版本；复测已过期）——对应论文中的“记录真实但错一个字段”；
  - `multi_field_mismatch`：≥2 个字段不符。
- 发现级 `verdict`：`record_anchored_mismatch`（存在不符声明）/ `consistent` / `no_claims`；`signals`：`report_evidence_stale`（`report_evidence_version` < 当前 `evidence_version`）、`expired_record_cited`、`verification_version_gap`。

## 输出

- `summary`：范围内/有效/排除、有声明/无声明、flagged、声明总数与三态计数、`mismatched_field_counts`、`expired_record_citations`、`stale_report_evidence`、`verification_version_gaps`、`returned`/`truncated`。
- `findings[]`（flagged 优先：multi 多 → one 多 → finding_id 升序）：`claims[]`（含 `excerpt`/`anchor`/`fields`）、`signals`、`cautions`、`next_checks`。
- `excluded[]`、`recommendations[]`（逐字段核对而非只查存在；多轮/转述投递复测；对照请求；刷新 `report_evidence_version`/复测）、`limits[]`。

## 接入

- 模块：`pihost/src/domains/findings/record-claims.ts`（`buildRecordClaimFinding` / `buildRecordClaimAuditReport`，`RECORD_CLAIM_OUTPUT_LIMIT=100`、`RECORD_CLAIM_STALE_DAYS=30`）
- 工具：`pihost/src/domains/findings/tools.ts` 注册 `audit_record_claim_consistency`（可选参数 `stale_days` 1–365）
- 迁移：`pihost/migrations/0151_record_claim_consistency.sql`（agents：mainagent / planner / worker / pentest）
- 引擎：`pihost/src/domains/tasks/engine.ts`（三处列表，位于 `audit_claim_grounding` 后）；`pihost/src/domains/tools/platform.ts`（`PENTEST_TOOLS`）

## 验证

```sh
cd pihost
node --import tsx --test tests/record-claim-consistency.test.ts   # 9/9 pass
node --import tsx --test tests/claim-grounding.test.ts tests/remediation-audit.test.ts tests/remediation-delayed-replay.test.ts tests/task-audit-summary.test.ts tests/gate-calibration.test.ts tests/poc-adjudication.test.ts   # 回归 38/38，合计 47/47
npm run typecheck                                                 # pass
```

## 只读与边界

- 不修改漏洞/复测/验证状态，不自动改写报告，不自动判误报。
- 词面启发式：无法理解未写明的隐含断言、表格/图片或仅存在于 `summary`/`evidence` 的声明；记录比对基于工具传入的本任务记录快照；记录新鲜不代表结论正确；引用 arXiv:2612.39883 仅为“逐字段核对引用记录”检查的迁移，该文研究对象是跨组织多 agent 商务场景下的 LLM 判定者。
