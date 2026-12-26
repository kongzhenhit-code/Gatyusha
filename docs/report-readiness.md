# `audit_report_readiness` — 报告发布前证据门（只读提醒）

> 只读、确定性：对本任务及直接关联任务的确认漏洞（`confirmed` / `fixed` / `resolved`）逐条联动证据充分性、验证成熟度、修复声明审计与报告正文完整性，输出 `gate`（`clear` / `review_recommended` / `hold`）。**仅提醒**：不自动阻断发布、不修改报告或任何状态、不替代人工复核。

## 依据（详见 `docs/research/2026-12-27.md` 第 10、12 节）

- **arXiv:2612.35982**（2026-12-21）《Prompting Strategies and Confidence Filtering in Agentic LLM Vulnerability Detection》：11 个真实 Python 仓库 + VulnGym 对照显示，**按具体利用证据清单过滤报告显著优于按模型自报置信度过滤**（ROC-AUC 0.68–0.70 vs 0.47–0.54）；非中性提示只带来模型相关的 F1 小提升却增加成本。→ 这里的门只使用确定性证据清单，不读模型自报置信度。
- **AIMultiple 24-LLM 基准**（2026-12-26 快照）：只有被证明的漏洞计分，94/108 还要求流量/日志确认；70 次运行 1,928 条发现中 87 条（4.5%）误报。→ 证据/报告正文缺项直接阻断。
- **ARTEX Lite**（arXiv:2612.23195）：18/230 引文真实却不受支持，16/18 为认证/授权类，15/18 缺对照请求。→ 认证/授权类缺 baseline 直接阻断。
- **CyberWarBench**（2026-12-22）：修复回放只查原 PoC，93% 的“阻止攻击”依赖绕行。→ 修复声明只看到临时缓解直接阻断，`claim_conflict` 直接阻断，`unverified_fix` 仅提醒。

## 每条发现的检查清单

| checklist id | 必需 | 判定 |
| --- | --- | --- |
| `observation` | 是 | 有实际观察输出或 proof/verification 流量绑定 |
| `reproduction` | 是 | 有可复现请求方法/路径/载荷或带方法+URL 的绑定流量 |
| `control_baseline` | 认证/授权类必需 | 有 baseline 绑定或文本对照比较 |
| `independent_verified` | 是 | `verification_status=verified` |
| `report_written` | 是 | 报告正文非空、非模板占位、七个必需章节均有正文（复现条件/复现步骤/证据/影响边界/根因分析/修复建议/复测方法） |
| `remediation_clear` | 否（声称修复时计入 blocker） | 修复/结案声明为 `root_cause_verified` 且无冲突 |

## 阻断项（hold）

`evidence_insufficient`、`unsupported_success_claim`（声称成功但无观察输出）、`missing_control_baseline`、`low_maturity`（L0/L1）、`not_independently_verified`、`report_missing_or_placeholder`、`report_missing_sections`、`remediation_red_flag`（`claim_conflict` / `mitigation_only_risk`）。

## 只提醒不阻断（publish_with_caveats）

证据 `partial`、修复声明 `unverified_fix`、密钥类未见轮换、仅重放原 PoC 复测、修复声明同时含缓解措施、`report_status` 非 `completed`、认证类已补对照但尚无独立复测复现。

## 输出

- `gate`、`basis`（evidence_checklist_not_self_confidence）
- `summary`：范围内/可发布范围/排除数，hold / publish_with_caveats / publish 计数，`blockers_total`、`blockers_by_type`、`reminders_total`、`returned`、`truncated`
- `findings[]`（hold 优先 → 低成熟度 → 高严重度）：`level`、`evidence_verdict`、`report_missing_sections`、`remediation_verdict`、`decision`、`checklist`、`blockers`、`reminders`
- `excluded[]`（误报/重复/忽略/待处理/处理中不进入报告发布范围）、`blockers[]`、`reminders[]`（聚合）、`recommendations[]`、`limits[]`

## 接入

- 模块：`pihost/src/domains/findings/readiness.ts`
- 工具：`pihost/src/domains/findings/tools.ts` 注册 `audit_report_readiness`
- 迁移：`pihost/migrations/0140_report_readiness_gate.sql`（agents：mainagent / planner / worker / pentest）
- 引擎：`pihost/src/domains/tasks/engine.ts`（planner / wrap-up / worker）；`pihost/src/domains/tools/platform.ts`（`PENTEST_TOOLS`）

## 验证

```sh
cd pihost
node --import tsx --test tests/report-readiness.test.ts   # 11/11 pass
npm run typecheck                                         # pass
```

## 与验证预言机联动（oracle_confirmation）

- checklist 增补非必需项 `oracle_confirmation`：调用 `buildOracleFinding()`（`oracles.ts`），命中期望预言机时通过；仅一般性观察/弱预言机时给出提醒；没有任何预言机信号时作为 blocker `missing_oracle_confirmation`（仅提醒，不自动拦截发布）。
- 提醒文本：`预言机仅命中一般性观察/弱预言机（期望：…）：建议补充更强的独立确认（OOB/对照差分/执行输出）`；blocker 文本：`证据中没有任何非 LLM 验证预言机确认信号（期望：…）：按 audit_verification_oracles 的 next_oracle_tests 补 …`。
- 单测：`pihost/tests/readiness-oracle-link.test.ts`（4 例）。

## 与报告发布流程联动（evidence_gate 戳记）

`FindingReports.finish()` 在每条发现报告进入 `completed / needs_evidence / awaiting_verification / pending` 时调用 `buildEvidenceGateStamp()`（`readiness.ts`），把非阻断证据门戳记合并进 `findings.report_quality.evidence_gate`：

```json
{
  "gate": "clear | review_recommended | hold",
  "decision": "publish | publish_with_caveats | hold",
  "advisory": true,
  "blocking": false,
  "level": 3,
  "checklist_passed": 3,
  "checklist_total": 4,
  "blockers": ["..."],
  "reminders": ["..."],
  "note": "仅提醒证据门（audit_report_readiness），不阻断报告发布；gate=hold 表示建议人工复核后再对外交付。",
  "computed_at": "2026-12-27T00:00:00.000Z"
}
```

- 只增加提醒字段：不改变 `report_status`、不改写报告正文、不做阻断判断；内部异常吞掉（`evidenceGate=null`）不影响原发布流程。
- checklist_total 仅统计 required 检查项（observation / reproduction / control_baseline（认证类必需）/ independent_verified / report_written）。
- 单测：`pihost/tests/report-evidence-gate.test.ts`（5 例）。
