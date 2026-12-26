# `audit_evidence_authenticity` — 证据链防伪造 / 时间线一致性审计

> 只读、确定性：只消费绑定快照元数据（哈希、时间、角色）、复核记录与复测记录；不读取流量正文、不修改任何记录、不自动判误报/作废证据。

## 依据（详见 `docs/research/2026-12-27.md` 第 13 节）

- **arXiv:2612.35982**（2026-12-21）：按具体利用证据清单过滤优于模型自报置信度 → 证据本身的真实性/来源完整性是清单可信的前提。
- **CyberWarBench**（2026-12-22）：修复回放只检查原 PoC、系统自证“已修复”不能当证据 → 复核/复测记录必须能追溯到独立会话与真实证据，而非复制粘贴的结论。
- **AIMultiple 24-LLM 基准**（2026-12-26 快照）：计分以证明为闸门，94/108 要求流量/日志确认。
- **ARTEX Lite**（arXiv:2612.23195）：引文真实却不受证据支持 → 对照/证明需要结构化摘要（哈希、时间、角色）才能识别“同一响应复用为多漏洞证明”“基线/证明无差异”。

## 异常项（anomalies）

| code | 严重度 | 触发 |
| --- | --- | --- |
| `future_timestamp` | high | 流量捕获时间 / 绑定创建时间 / 复测完成时间晚于当前时间（容差 5 分钟） |
| `binding_before_capture` | high | 绑定创建时间早于流量捕获时间（先绑定后取证） |
| `retest_time_reversed` | high | 复测完成时间早于开始/创建时间 |
| `baseline_proof_identical` | high | baseline 与 proof 的请求哈希和响应哈希完全相同（无差异或复制同一请求） |
| `baseline_proof_same_response` | medium | baseline 与 proof 响应哈希相同（请求不同但响应无差异） |
| `proof_evidence_reused` | medium | 同一 proof/verification 快照或响应哈希被绑定为多个不同漏洞的证明 |
| `retest_evidence_missing` | medium | completed 复测 verdict 为 reproduced/fixed，但 `evidence` 长度 < 40 或 `summary` 为空 |
| `retest_without_conversation` | medium | 决定性复测没有关联独立复测会话（`conversation_id` 为空） |
| `retest_duplicate_evidence` | medium | 同一漏洞多条复测证据文本归一化后完全相同（疑似复制粘贴） |
| `retest_agent_unexpected` | low | 复测 `agent_key` 非 `retester` |
| `stale_verification` | high/medium | `verification_status=verified` 但无 `state=verified` 复核记录（high），或已通过复核针对旧 `evidence_version`（high），或有已验证记录但状态未同步（medium） |

## 输出

- `summary`：范围内 / eligible / excluded、intact / review、`anomalies_total`、`anomalies_by_code`、`proofs_reused`、`stale_verifications`、`returned`、`truncated`。
- `findings[]`（review 优先 → 高严重度 → id）：`verdict`（intact/review）、`counts`、`anomalies[]`（code/severity/detail）。
- `excluded[]`（误报/重复/忽略）、`recommendations[]`、`limits[]`。

## 只读与边界

- 只检查元数据一致性，不能证明流量内容真实来自目标；无法识别“同一会话伪造多次独立复测”（仅检查会话非空与文本重复）。
- 时间比较允许 5 分钟偏差容差；时间戳缺失时跳过相应检查（不误报）；跨任务复用检测仅覆盖本次查询范围。
- 函数签名 `buildEvidenceAuthenticityReport(inputs, now = Date.now(), limit, toleranceMs)`，便于确定性测试注入时间。

## 接入

- 模块：`pihost/src/domains/findings/authenticity.ts`（`buildEvidenceAuthenticityReport` / `parseEventTime`）
- 工具：`pihost/src/domains/findings/tools.ts` 注册 `audit_evidence_authenticity`
- 迁移：`pihost/migrations/0141_evidence_authenticity_audit.sql`（agents：mainagent / planner / worker / pentest）
- 引擎：`pihost/src/domains/tasks/engine.ts`（planner / wrap-up / worker）；`pihost/src/domains/tools/platform.ts`（`PENTEST_TOOLS`）

## 验证

```sh
cd pihost
node --import tsx --test tests/evidence-authenticity.test.ts   # 10/10 pass
npm run typecheck                                              # pass
```

## 最小修复指引（next_checks / anomaly.fix）

- 每条异常 `AuthenticityAnomaly` 新增 `fix: string`（确定性最小修复步骤），每条发现新增 `next_checks: string[]`（按异常去重、最多 6 条）。
- `ANOMALY_FIXES` 覆盖全部 11 种异常码；`stale_verification` 三种子情形给出不同指引：
  - 无 state=verified 复核记录：对当前 evidence_version 发起并完成独立复核，或把 verification_status 改回与实际记录一致；
  - 复核针对旧证据版本：对当前 evidence_version 重新发起独立复核并读取最新证据，旧版本复核不能支撑当前报告；
  - 有已验证记录但状态未同步：确认版本一致后把 verification_status 更新为 verified。
- 只读建议：不自动修改 findings / finding_verifications / finding_retests；`summarize_task_audits` 的 `authenticity_review` next_actions 已改用 `fix` 文本。
- 单测：`pihost/tests/authenticity-fix-guidance.test.ts`（4 例）。
