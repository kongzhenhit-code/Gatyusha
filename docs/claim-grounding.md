# `audit_claim_grounding` — 结论-证据一致性 / 影响外推审计

> 只读、确定性：检查确认漏洞的结论（vulnclass/name/summary）中的数字、绝对化量词与执行声明是否能在证据中核对；不修改任何状态、不自动判误报、不替代人工复核。

## 依据（详见 `docs/research/2026-12-27.md` 第 15 节）

- **ARTEX Lite**（arXiv:2612.23195）：269 次报告尝试中引文门拦下 14 次编造/错记引用，但仍有 18/230（7.8%）引文真实却不受证据支持；16/18 涉及认证/授权，15/18 缺对照请求 → 结论中的数字、范围量词必须能在证据中找到依据。
- **I2R-Bench**（arXiv:2612.21683）：常见失败含“利用成功的幻觉（hallucinated exploitation success）” → 声称 RCE/命令执行须有执行输出或 proof 流量。
- **AIMultiple 24-LLM 基准**（2026-12-26 快照）：证明才计分，4.5% 误报；模型会报告答案集之外的业务逻辑错误。
- **report-quality.ts** 既有规则：未验证跨主体却写“任意账号/无限放大”属于问题 → 本模块推广为“结论量词/数字/执行声明 vs 证据支撑”。

## 检查项

| id | 必需 | 判定 |
| --- | --- | --- |
| `numeric_support` | 是 | 结论（vulnclass/name/summary）中的数字/金额/数量（带单位、≥2 位或小数）应能在 `evidence`、`report_quality.evidence/verified_impact/reproduction` 或报告“证据”章节中找到同值 |
| `scope_quantifier` | 是 | 结论使用“任意/所有/全部/无限/无上限”等绝对化量词时，需要有跨主体/重复验证证据（另一账号、多账号、跨租户、重复 N 次、批量等），或报告/limitations 明确限定实际影响范围 |
| `execution_claim_support` | 是 | 结论声称 RCE/代码执行/命令执行/webshell 时，证据需含执行输出（`uid=`/`whoami`/命令回显/执行结果等）或已绑定带方法/URL 的 proof/verification 流量 |
| `report_evidence_alignment` | 否（提醒） | 报告“证据”章节与 finding 登记证据的关键片段（中文二元组/英文 token）重合数 ≥ 2；否则提示可能引用了未登记证据 |

## 输出

- `verdict`：`grounded` / `needs_qualification`
- `signals`：`ungrounded_numbers[]`、`scope_quantifiers[]`、`execution_claims`、`has_bound_proof`、`report_evidence_overlap`
- `cautions[]`、`next_checks[]`；报告级 `summary`（grounded / needs_qualification、ungrounded_numbers、overclaim_scope、unverified_execution_claims、report_evidence_divergence）、`recommendations[]`、`limits[]`

## 接入

- 模块：`pihost/src/domains/findings/claim-grounding.ts`
- 工具：`pihost/src/domains/findings/tools.ts` 注册 `audit_claim_grounding`
- 迁移：`pihost/migrations/0143_claim_grounding_audit.sql`（agents：mainagent / planner / worker / pentest）
- 引擎：`pihost/src/domains/tasks/engine.ts`（planner / wrap-up / worker）；`pihost/src/domains/tools/platform.ts`（`PENTEST_TOOLS`）

## 验证

```sh
cd pihost
node --import tsx --test tests/claim-grounding.test.ts   # 7/7 pass
npm run typecheck                                        # pass
```
