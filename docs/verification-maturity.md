# 漏洞验证成熟度阶梯（`assess_verification_maturity`，L0–L6）

> 研究背景见 `docs/research/2026-12-27.md` 与 `docs/research/2026-12-26.md`。

## 为什么做

- **CyberPersistBench（arXiv:2609.36573）**：持久化能力分六级可验证阶梯（机制构建 → 原生注册 → 初始激活 → 访问独立 → 运行恢复 → 重新初始化存活），最大能力断层在 L1→L2（自述/写配置不等于被系统真正接受）；原生校验开启后成功率从 ~40% 降至 5.5%–13.3%。启示：验证要分段、可核验、不靠自证。
- **KTH/FOI 人类基准（arXiv:2612.08464）**：报告“给了什么信息”比单看成功率更重要；无进展/无验证不应算成果。
- **LLM4Pentest SoK（arXiv:2612.28153）**：长程任务把早期观察/推断当最终结论；需要显式 confidence 与报告门槛。
- **AIMultiple 24-LLM 基准（2026-12）**：只有被“证明”的漏洞计分，94/108 还要求录制流量确认结果。

现有 `audit_finding_evidence` 给出单条证据充分性判定，`diff_finding_traffic` 做 baseline/proof 差分；本功能把它们与**独立复核（finding_verifications）**、**复测历史（finding_retests）**合并为统一的报告就绪度阶梯，便于 planner/主 Agent 判断哪些发现可发布、哪些还需补证。

## 等级定义

| 等级 | 名称 | 达成条件（累计） | 说明 |
| --- | --- | --- | --- |
| L0 | `claimed` | 仅有确认漏洞登记 | 无观察输出/无 proof 流量；摘要声称成功反而触发 `unsupported_success_claim` 风险 |
| L1 | `observed` | 有实际观察输出（状态码/响应片段）或 proof 流量 | 证据含带上下文 HTTP 状态码、输出特征，或已绑定 proof/verification |
| L2 | `reproducible` | L1 + 可复现请求/载荷 | 证据含请求方法+路径/curl/带参 URL/payload，或绑定流量含方法与 URL |
| L3 | `differential` | L2 + 对照差分证据 | 已绑定 baseline 流量，或证据文本含基线措辞+比较连接/成对拒绝-成功状态码 |
| L4 | `independently_verified` | L3 + `verification_status=verified`（认证/授权类必须 L3；非认证类可在 L2 基础上凭独立复核直接到 L4） | 不靠自证，需要独立复核通过 |
| L5 | `retest_reproduced` | L4 + 至少 1 次独立复测会话 `status=completed && verdict=reproduced` | 跨会话/独立上下文仍可复现 |
| L6 | `durably_reproduced` | L5 + 至少 2 次独立复测 `reproduced` | 类比“重新初始化后仍存活”的持久可复现 |

补充：
- 复测历史只统计 `status=completed` 的记录；`running`/`pending`/`failed`/`stopped` 不计入任何复现/修复数；`inconclusive` 计入 completed 与 inconclusive。
- `remediation_confirmed`：存在 `completed && verdict=fixed` 的复测，或漏洞状态已是 `fixed`；作为生命周期字段独立输出，不改变等级（修复确认不等于“仍可复现”）。
- 排除已标记 `false_positive` / `duplicate` / `ignored` 的记录；不修改漏洞/复核/复测状态，不替代独立复核。

## 输出结构

- `summary`：`findings_in_scope`、`eligible`、`excluded`、`level_counts`（7 级计数）、`report_ready`（L4+）、`fully_durable`（L6）、`verified_findings`、`needs_control`、`remediation_confirmed`、`average_level`、`returned`、`truncated`
- `findings[]`（按“等级低 → 严重度高 → 证据分低 → id 小”排序，默认上限 100 条）：
  - `level`、`level_name`、`requires_control`、`evidence_verdict`、`evidence_score`
  - `signals{observed, reproducible, differential, independently_verified, retest_reproduced_count, retest_completed_count, remediation_confirmed}`
  - `retests{total, completed, reproduced, fixed, inconclusive, latest_verdict, latest_at}`
  - `next_level{level, name, missing[]}`（L6 为 null）
  - `reasons[]`、`cautions[]`（未独立复核、认证类缺 baseline、结论与证据冲突、幻觉成功风险、非 completed 复测未计入）
- `excluded[]`、`recommendations[]`（按缺口分布给中文行动建议，明确只读/启发式边界）

## 接入点

- 模块：`pihost/src/domains/findings/maturity.ts`（复用 `evidence-audit.ts` 的 `buildEvidenceAuditFinding`）
- 工具：`pihost/src/domains/findings/tools.ts` 新增只读 `assess_verification_maturity`
- 引擎：`pihost/src/domains/tasks/engine.ts`（planner wrap-up、planner、worker）；`pihost/src/domains/tools/platform.ts`（`PENTEST_TOOLS`）
- 迁移：`pihost/migrations/0137_verification_maturity.sql`（`tools` + `tool_defaults`，agents：`mainagent/planner/worker/pentest`）
- 单测：`pihost/tests/verification-maturity.test.ts`（10 例）

## 验证

```sh
cd pihost
node --import tsx --test tests/verification-maturity.test.ts   # 10/10 pass
node --import tsx --test tests/traffic-diff.test.ts tests/finding-evidence-audit.test.ts tests/task-progress-audit.test.ts tests/finding-family.test.ts
# 57/57 pass（含本功能 10 例）
npm run typecheck                                             # pass
```

覆盖：L0 仅声明、L1 仅观察、认证类只有 proof 即使 verified 也停在 L2、补 baseline 到 L3、独立复核到 L4、非认证类 proof+verified 直达 L4、L5 一次复测、非 completed 不计、L6 两次复测、fixed 修复确认、汇总排序/截断/推荐、空输入与上限保护。

## 限制与后续

- 等级基于证据结构启发式与已有表数据，不验证复测会话本身的质量；伪造复测证据需要人工/平台审计兜底。
- L6 需要两次独立复测 `reproduced`，修复后的 `fixed` 复测不进入 L6（修复确认作为独立生命周期字段）；若业务更关心“修复闭环”，可后续增加 `remediation_verified` 等级或视图。
- 未读取流量正文，L3 差分仍依赖绑定角色与文本/状态信号；后续可结合 `diff_finding_traffic` 的差分结果作为更强 L3 判据。
- 单测为纯函数测试，未连接 Postgres 端到端执行工具。
