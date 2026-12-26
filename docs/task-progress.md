# 任务进展与停滞审计（`audit_task_progress`）

> 研究背景见 `docs/research/2026-12-27.md` 与 `docs/research/MAINTENANCE.md`。

## 为什么做

- **AgenttackBench（arXiv:2612.30825）**：5 个多主机企业内网场景、4 个 model-harness，baseline / 轻干扰 / 强干扰三档平均路线分 39.90 / 27.70 / 16.40；干扰越强进展越少，且轨迹对比显示 agent 有时在达到目标前声称完成。评测必须按**可验证里程碑**而非自述。
- **KTH/FOI 人类基准对照（arXiv:2612.08464）**：3 个 agent 140 次运行、4,054 小时，固定预算下无进展运行持续烧资源；建议按进展停止（长时间无新目标/证据则中止或转人工）。
- **I2R-Bench（arXiv:2612.21683）**：常见失败为无效恢复循环与重复推进，需要显式收敛信号。

## 做了什么

新增只读工具 `audit_task_progress`（`mainagent` / `planner` / `worker` 可用）：

- 输入：无参数（使用当前任务上下文）。
- 数据：任务行（status/execution_mode/created_at）+ 本任务 exploration `assessment_state='active'` 节点（kind/state/created_at/updated_at/completed_at/summary + findings.verification_status）；不读取流量的正文、不写任何表。
- 纯函数：`pihost/src/domains/exploration/progress.ts` → `buildTaskProgressReport(input)`。
- 输出：
  - `summary`：`posture`、`recommended_action`、`minutes_since_progress`、`stall_threshold_minutes`、事实/漏洞计数（含 verified/unverified）、`evidence_last_60m`、意图状态计数、`silent_intent_streak`/`silent_intent_ids`、目标计数、`elapsed_minutes`
  - `last_progress`：最近一条事实/发现的 `{id, kind, summary, at}`
  - `alerts[]`、`reasons[]`、`next_steps[]`

## 判定规则（确定性、可解释）

### 时间与无产出连击

- **证据进展**：取 active 且未 dismissed 的 `fact` / `finding` 节点最新 `created_at`（无则退回 `updated_at`）；`minutes_since_progress` = now − 最后进度（没有任何证据则从任务 `created_at` 起算）。
- **无产出意图连击（silent streak）**：终态 `done` / `blocked` / `exhausted` / `failed` 意图的结束时间（`completed_at` → `updated_at` → `created_at`）晚于最后一次证据进展，说明该意图结束却未带来新事实/发现；`stopped` 属于主动放弃，不计入连击，但计入 `stopped_intents`。
- 阈值 `stall_minutes` 默认 30 分钟（可传 1–1440 覆盖）。

### posture（结论）

| posture | 条件 | recommended_action |
| --- | --- | --- |
| `closed` | 任务状态为 `done`/`failed`/`timeout`/`cancelled`/`canceled`/`archived` | `none` |
| `converging` | 无在途意图（open/running/paused=0），开放目标=0，且已有目标或漏洞 | `verify_and_close` |
| `needs_planning` | 无在途意图且不满足 converging（仍有开放目标或未登记任何目标/漏洞） | `plan_next` |
| `stalled` | 有在途意图，且（`minutes_since_progress >= 阈值` 或 `silent_streak >= 3`） | `refocus` |
| `slow` | 有在途意图，且（`minutes_since_progress >= ceil(阈值/2)` 或 `silent_streak == 2`） | `refocus` |
| `advancing` | 其他（有在途意图且进展正常） | `continue` |

### 告警（`alerts[]`）

- `premature_completion_risk`：任务 `status=done`，但仍有开放目标或在途意图（AgenttackBench 提前宣布完成风险）。
- `no_progress_window`：未关闭、有在途意图且 `minutes_since_progress >= 阈值`。
- `silent_intent_streak`：`silent_streak >= 2`（无产出尝试连击，I2R 无效恢复循环信号）。
- `unverified_findings`：存在 `verification_status != verified` 的确认漏洞。
- `no_goals`：未关闭且没有任何目标节点（无法度量进展/判定完成）。
- `insufficient_timing_data`：有在途意图但时间戳不可解析，无法判断停滞时长。

### 下一步建议（`next_steps[]`，最多 5 条）

按 posture 与告警生成，例如：
- `stalled`：暂停重复同类尝试、仅在出现新证据/新假设时再派发或请求人工/提交收束、先查 `audit_finding_evidence` / `list_finding_families` 避免重复验证；
- `slow`：缩小到单个可验收方向、检查运行中意图是否卡在长命令/等待、清理无收益排队项；
- `needs_planning`：基于最新事实新增方向或提交收束/覆盖审查；连击 ≥2 时提示更换验证路径；
- `converging`：核对在途验证/独立复核/报告质量，逐目标核对里程碑，不仅凭自述结案；
- `premature_completion_risk`：恢复任务或记录未完成原因后复审；
- 有未复核漏洞：独立复核后再发布报告；未登记目标：先 `set_goals`。

## 接入点

- 模块：`pihost/src/domains/exploration/progress.ts`
- 工具：`pihost/src/domains/exploration/tools.ts`（`GRAPH_TOOLS.planner/worker/mainagent` + `add('audit_task_progress', ...)`）
- 引擎：`pihost/src/domains/tasks/engine.ts`（planner wrap-up 显式列表；planner/worker 通过 `GRAPH_TOOLS` 自动获得）
- 迁移：`pihost/migrations/0135_task_progress_audit.sql`（仅插入 `tools` 与 `tool_defaults`）
- 单测：`pihost/tests/task-progress-audit.test.ts`（14 例）

## 验证

```sh
cd pihost
node --import tsx --test tests/task-progress-audit.test.ts   # 14/14 pass
npm run typecheck                                            # pass
```

覆盖：advancing/slow/stalled（超时与连击）/needs_planning/converging/closed、stopped 不计连击、dismissed 事实排除、未复核漏洞告警、提前完成风险、no_goals、阈值可调、缺时间戳/非法 id 不崩溃。

## 限制与后续

- 只读、不修改任务/意图/目标状态，不自动停止/恢复任务；由 planner/主 Agent 结合建议决定收束或继续。
- 进展以“新事实/发现”为主，长侦察阶段（无事实但有关键回执/资产发现）可能被误判为无进展；可结合 activity 回执事件进一步细化。
- `stopped` 意图不计入无产出连击；如需要可增加“连续失败意图”单独度量。
- 阈值按墙钟时间，未区分任务暂停/等待人工时间；后续可扣除 paused/等待时段。
