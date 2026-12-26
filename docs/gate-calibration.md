# 证据门校准自检（`audit_gate_calibration`）

**问题**：arXiv:2612.40769（2026-12-24 案例研究）审计了一条多步 LLM 报告流水线的门控日志：
自动门在 691 个**形式**故障上抓到 629 个，但在 2,862 个**语义**故障上只抓到 3 个；两份**通过了全部门**
的报告仍含 46 个真实错误（17 个足以改变读者决策）；更糟的是某个门把报告与“**包含报告自身**的白名单”
比对。作者给 agent 流水线的规则是：**为每个门命名它到底比较什么、用已知坏输入测试它、永不把“通过”
当作结论正确的证据**。

Gatyusha 已有多道确定性审计门（证据门、预言机、结论一致性、证据链真实性、PoC 回放判定、任务交接）。
`audit_gate_calibration` 为它们建立**内置的已知坏/已知好夹具校准清单**：坏样本必须被标出，好样本必须
不误报；同时输出每个门的“比较什么 / 输入来源 / 如何避免自指”登记表。

## 输出

```ts
{
  verdict: 'calibrated' | 'drift_detected',
  summary: {gates_total, fixtures_total, known_bad_total, known_bad_caught,
            known_good_total, known_good_clean, passed, failed, pass_rate},
  gates: [{gate, title, what_it_compares, input_sources[], self_referential_guard}],
  results: [{id, gate, role: 'known_bad'|'known_good', expectation, observed, passed}],
  failed_ids: string[],
  recommendations: string[],
  limitations: string[],
  note: string   // “通过清单≠结论正确”
}
```

## 门与夹具（6 门 × 12 夹具，固定时间基准 `2026-12-27T00:00:00Z`）

| 门 | 已知坏夹具（必须标出） | 已知好夹具（不得误报） |
| --- | --- | --- |
| `evidence_gate` | 未独立复核 + 报告占位 → `gate=hold`，blockers 含独立复核与报告缺章节 | 完整报告 + 独立复核 + baseline/proof + 错误签名 → `gate=clear`、无 blocker |
| `verification_oracles` | 只有自述“已确认存在注入” → `oracle_missing` | 500 + `SQL syntax error` → `oracle_confirmed` 命中 `error_signature` |
| `claim_grounding` | 结论含 5000 条/300 个租户但证据无依据 → `needs_qualification` + `ungrounded_numbers` | 数字可在证据核对 → `grounded` |
| `evidence_authenticity` | 绑定创建早于捕获 + 未来时间戳 → `review` + `binding_before_capture`(high) | 时间线/哈希/版本一致 → `intact`、无异常 |
| `poc_adjudication` | 根因占位 + 无 proof 绑定 → `needs_inputs` + `missing_root_cause`/`missing_proof_binding` | 完整根因 + baseline/proof → `ready_for_adjudication` 且 `judge_packet` 生成、排除 `poc_source` |
| `task_handoff` | 活跃意图无检查点 → `gaps_found|stalled` + high `intent_active_without_checkpoint` | 新鲜检查点（next_step + 有效证据）+ 有证据里程碑 → `ready_for_handoff` |

## 门登记表（防自指要点）

- `evidence_gate`：判据来自绑定快照/复核状态等应用记录，不采信报告自述或模型自评置信度；通过清单≠结论正确。
- `verification_oracles`：只认外部可观察信号；仅 LLM 自述或普通 200 不作确认，弱预言机单独提醒。
- `claim_grounding`：结论数字必须能在证据文本找到依据，不得用结论自身复述作为依据。
- `evidence_authenticity`：比较独立记录（捕获时间、应用创建时间、证据版本）之间的先后与哈希，不采信正文自述。
- `poc_adjudication`：判定者看不到 PoC 源码/原始载荷/模型自报置信度；无根因或缺证明流量即 `needs_inputs`。
- `task_handoff`：仅以应用记录判断检查点新旧/引用存在/里程碑证明边，不采信口头完成声明。

## 工具接入

- 纯函数：`pihost/src/domains/findings/gate-calibration.ts`（`buildGateCalibrationReport`、`CALIBRATION_NOW`、`CALIBRATION_INPUT_HASH='gate-calibration-v1'`）。
- 工具：`pihost/src/domains/findings/tools.ts` 注册 `audit_gate_calibration`（无参数、不读任务数据）。
- 迁移：`pihost/migrations/0149_gate_calibration.sql`（`tools` + `tool_defaults`，agents：mainagent / planner / worker / pentest）。
- 引擎：`engine.ts` 三处工具列表；`tools/platform.ts` 的 `PENTEST_TOOLS`。

## 边界与限制

- 纯函数、只读、确定性：不读任务/数据库记录，不执行请求或代码，不修改状态。
- 夹具为内置合成样本，只覆盖各门代表性问题，不代表真实任务分布；门规则调整后夹具预期需同步评审（过期时表现为好样本被误标 → `drift_detected`）。
- 校准通过只说明门在已知样本上行为符合预期，**不代表任何具体发现的结论正确**；不得用“门通过”替代独立复核。

## 验证

```sh
cd pihost
node --import tsx --test tests/gate-calibration.test.ts   # 3/3 pass
npm run typecheck                                         # pass
```
