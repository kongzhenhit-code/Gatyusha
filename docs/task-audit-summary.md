# `summarize_task_audits` — 任务级证据审计统一摘要

> 只读、确定性：对任务内发现一次性运行八个只读审计，按发现聚合风险分（0–100）、flags、优先级复核队列与 next_actions；不修改任何状态、不判误报、不替代独立复核、不读取流量正文。

## 依据（详见 `docs/research/2026-12-27.md` 第 18 节）

- **ARTEX Lite**（arXiv:2612.23195）：引文真实仍可能无证据支持，报告需要可核对的证据链。
- **AIMultiple 24-LLM 基准**（2026-12-26）：证明才计分，4.5% 误报，模型会报告答案集外的业务逻辑错误。
- **CyberPersistBench**（arXiv:2609.36573）/ **I2R-Bench**（arXiv:2612.21683）：自证通过 ≠ 原生校验；利用成功幻觉需要独立验证。
- **CyberWarBench**（2026-12-22）：修复回放只查原 PoC、绕行绕过、密钥未撤销。
- **Pentest-Swarm-AI**（2026-12）：non-LLM verification oracles（OOB / differential / timing）。

问题：十项 `audit_*` 各自输出完整报告，维护者在报告前需要逐个调用并人工合并高风险项。本工具把八个审计结果聚合为一个按风险排序的队列，先定位最该补证的发现，再用 next_actions 指引调用对应 `audit_*` 查看详情。

## 聚合的八个只读审计

| 模块 | 本摘要使用的判定 | flag（权重） |
| --- | --- | --- |
| `audit_report_readiness` | decision=hold / publish_with_caveats | `readiness_hold`(30) / `readiness_caveat`(5) |
| `audit_finding_evidence` | verdict=insufficient / partial·needs_control | `evidence_insufficient`(20) / `evidence_partial`(8) |
| `assess_verification_maturity` | level≤1 / level 2–3 | `low_maturity`(12) / `mid_maturity`(3) |
| `audit_evidence_authenticity` | verdict=review | `authenticity_review`(25) |
| `audit_business_logic_preconditions` | verdict=missing_preconditions | `business_logic_missing`(12) |
| `audit_claim_grounding` | verdict=needs_qualification | `claim_needs_qualification`(12) |
| `audit_verification_oracles` | verdict=oracle_missing / oracle_weak | `oracle_missing`(15) / `oracle_weak`(8) |
| `audit_remediation_claims` | verdict=claim_conflict / mitigation_only_risk / unverified_fix | `remediation_conflict`(25) / `remediation_mitigation_only`(20) / `remediation_unverified_fix`(8) |

## 风险分与排序

- `risk_score = min(100, Σ flag 权重)`；`risk`：`high ≥ 40`、`medium ≥ 15`、`low > 0`、`clean = 0`。
- 队列排序：`risk_score` 降序 → 严重度（critical/high/medium/low/info）降序 → `finding_id` 升序。
- `overall_risk`：存在 high 即 high，其次 medium / low / clean。
- 范围：排除 `pending / in_progress / false_positive / duplicate / ignored`；重复 `finding_id` 去重，非法 id 忽略。

## 输出

- `scope`：findings_in_scope / eligible / excluded
- `overall_risk`、`summary`：high/medium/low/clean 计数、`by_flag`、`risk_score_total`、`returned`、`truncated`
- `findings[]`：`finding_id`、name、vulnclass、severity、status、verification_status、`risk_score`、`risk`、`flags[]`、`maturity_level`、`evidence_verdict`、`readiness_decision`、`authenticity_verdict`、`oracle_verdict`、`remediation_verdict`、`next_actions[]`（最多 8 条）
- `next_actions[]`（全局去重，最多 8 条）、`recommendations[]`、`limits[]`、`excluded[]`

## 接入

- 模块：`pihost/src/domains/findings/task-audit.ts`（`buildTaskAuditSummary(inputs, limit=100, now=Date.now())`）
- 工具：`pihost/src/domains/findings/tools.ts` 注册 `summarize_task_audits`
- 迁移：`pihost/migrations/0145_task_audit_summary.sql`（agents：mainagent / planner / worker / pentest）
- 引擎：`pihost/src/domains/tasks/engine.ts`（planner / wrap-up / worker）；`pihost/src/domains/tools/platform.ts`（`PENTEST_TOOLS`）

## 验证

```sh
cd pihost
node --import tsx --test tests/task-audit-summary.test.ts   # 7/7 pass
npm run typecheck                                           # pass
```

## 2026-12-27 增补：接入记录锚定声明一致性（第九个审计）

- 聚合的审计增至**九个**：新增 `buildRecordClaimAuditReport`（`record-claims.ts`，依据 arXiv:2612.39883）——报告文本中“已修复/已验证/证据版本 N/严重程度”的声明与 `findings`/`finding_retests`/`finding_verifications` 字段逐字段对照。
- 输入新增 `report_evidence_version`；`summarize_task_audits` 的 SELECT 增补 `report_evidence_version`，复用已查询的 `retests`/`verifications`。
- 新增 flag：`record_claim_mismatch`（权重 22：`verdict=record_anchored_mismatch`，如 status=fixed 但最新复测 reproduced/缺失、verified 仅旧证据版本、引用过期复测）与 `record_claim_stale`（权重 6：无声明但报告基于旧证据版本/过期记录/验证版本缺口）；`findings[]` 新增 `record_claim_verdict`（consistent / record_anchored_mismatch / no_claims / unknown）。
- 验证：`node --import tsx --test tests/task-audit-record-claims.test.ts`（2 例）+ `tests/task-audit-summary.test.ts`（7 例）+ `tests/record-claim-consistency.test.ts`（9 例）共 18/18 pass；`npm run typecheck` pass。
