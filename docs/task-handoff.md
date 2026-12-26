# 任务级长程上下文交接审计（`audit_task_handoff`）

任务长时间运行、多意图并行或预算中断后，新接手的 worker / planner 需要**跨意图的任务级交接视图**：
哪些意图还活跃、下一步是什么、检查点是新是旧、哪些目标没人推进、哪些跟进问题派而未答、
哪些里程碑被声称完成却没有证据。既有 `worker_handoffs` 是**意图级** checkpoint（`save_worker_checkpoint`
只保存当前 worker 的意图），没有任务级汇总，也没有对“声称完成”的证据断言。

本功能提供只读工具 `audit_task_handoff`：纯查询 + 确定性纯函数 `buildTaskHandoffReport`，
不修改意图/检查点/目标/里程碑状态，不自动重排任务，输出**不构成新的执行授权**。

## 研究依据

| 来源 | 失败模式 | 对应能力 |
| --- | --- | --- |
| AgenttackBench（arXiv:2612.30825） | 干扰下任务停滞；在达到目标前声称完成；按可验证里程碑评测而非自述 | `milestone_claimed_without_evidence`、`stalled` 判定 |
| I2R-Bench（arXiv:2612.21683） | 利用成功幻觉、无效恢复循环、重复推进 | `intent_active_without_checkpoint` / `intent_active_without_next_step`、续作队列 |
| KTH/FOI 人类基准（arXiv:2612.08464） | 无进展仍烧预算 | `checkpoint_stale`、`intent_active_with_last_error` |
| FoFBench（arXiv:2612.40708） / Compare the Effects, Not the Run（2026-12-24） | 边界与效果必须可复核 | 交接摘要只整理已有记录，显式声明不授权 |

## 输入数据（全部来自本任务，只读查询）

| 输入 | 查询来源 |
| --- | --- |
| 任务 | `tasks(id,name,status,paused,updated_at) WHERE id=$1 AND deleted_at IS NULL` |
| 意图 | `exploration_nodes kind='intent' AND delete_reason IS NULL AND state<>'deleted'`（id/title/state/attempts/last_error/updated_at） |
| 检查点 | `worker_handoffs(intent_id,revision,checkpoint,updated_at) WHERE task_id=$1`（jsonb：progress/next_step/blockers/evidence_ids/runtime） |
| 目标 | `exploration_nodes kind='goal' AND delete_reason IS NULL`；`state='met'` → 里程碑；带 `payload->'resolution'` 的已收口目标不计未完成；里程碑证据来自 `exploration_edges rel='proves'` |
| 跟进问题 | `kind='fact' AND assessment_state='active' AND payload#>>'{follow_up,state}' IN ('pending','dispatched')` |
| 有效证据 id 集合 | `kind IN ('fact','finding') AND delete_reason IS NULL` 的节点 id；仅用于校验检查点 `evidence_ids` 是否存在 |

## 输出

```ts
{
  task: {id, name, status, paused},
  verdict: 'ready_for_handoff' | 'gaps_found' | 'stalled',
  stalled: boolean,
  summary: {
    intents_total, active_intents, completed_intents,
    with_checkpoint, without_checkpoint, stale_checkpoints, blocked_intents,
    open_goals, pending_follow_ups,
    milestones_total, milestones_unverified,
    gaps_high, gaps_medium, gaps_low
  },
  resume_queue: [{intent_id, title, state, priority, next_step, blockers,
                  last_error, progress, has_checkpoint, checkpoint_revision, checkpoint_age_hours}],
  gaps: [{ref, intent_id?, milestone_id?, code, severity, detail, recommendation}],
  handoff_brief: string[],      // 可读交接摘要（前 5 条续作项 + 前 4 条优先缺口）
  recommendations: string[],
  limits: string[]
}
```

### 12 类交接缺口码

| 缺口码 | 级别 | 触发条件 |
| --- | --- | --- |
| `intent_active_without_checkpoint` | high | 活跃意图（非 done/stopped/exhausted/failed/closed/…）没有 `worker_handoffs` 记录 |
| `intent_active_without_next_step` | high | 检查点既无 `next_step` 也无 `blockers` |
| `checkpoint_stale` | medium | 检查点早于意图最近更新超过 5 分钟，或距今超过 `stale_hours`（默认 24） |
| `blocked_checkpoint` | medium | 检查点记录了 `blockers`（或意图 state 为 blocked/paused/waiting） |
| `checkpoint_evidence_missing` | medium | 检查点 `evidence_ids` 引用了不在本任务 fact/finding 集合中的 id |
| `intent_active_with_last_error` | medium | 活跃意图带有 `last_error` |
| `completed_intent_without_outcome` | low | 终态意图没有检查点/运行结论 |
| `open_goal_without_active_intent` | medium | 有未完成目标（无 resolution、非 met/abandoned）但没有任何活跃意图 |
| `follow_up_unanswered` | low | 存在 pending/dispatched 的跟进问题 |
| `milestone_claimed_without_evidence` | high | `state='met'`（或 claimed_complete）但没有 proves 边/证据 id |
| `milestone_without_owner` | medium | 未完成里程碑没有 `intent_id` 或负责意图不存在 |
| `milestone_owner_not_active` | medium | 未完成里程碑的负责意图已是终态 |

### 判定规则

- `stalled = 任务非终态 && 活跃意图数 > 0 && 无任何活跃意图具备 next_step 或 blockers`。
- `verdict = stalled ? 'stalled' : gaps.length ? 'gaps_found' : 'ready_for_handoff'`。
- 续作队列优先级（确定性启发式，仅用于排序）：
  `活跃 40` + `state=blocked 15` + `无检查点 25 / 陈旧 15` + `blockers 10` + `last_error 10`
  + `attempts≥2 5` + `该意图未回答跟进问题 ×3（上限 9）` + `有 runtime.outcome 但无 progress 5`；
  同分按 `intent_id` 升序。
- `gaps` 输出上限 `HANDOFF_GAP_OUTPUT_LIMIT = 100`（summary 计数仍按实际缺口统计）。
- 检查点 `next_step` 为空时，续作队列 `next_step` 依次回退到 `runtime.summary` → `last_error` → 空串。

## 工具接入

- 工具注册：`pihost/src/domains/exploration/tools.ts` 的 `add('audit_task_handoff', ...)`，可选参数 `stale_hours`（1–720，默认 24）。
- 迁移：`pihost/migrations/0147_task_handoff_audit.sql`（`tools` + `tool_defaults`，agents：mainagent / planner / worker / pentest）。
- 引擎：`pihost/src/domains/tasks/engine.ts` 三处工具列表（planner wrap-up / planner / worker）；`pihost/src/domains/tools/platform.ts` 的 `PENTEST_TOOLS`。

## 边界与限制

- 只读：不修改意图/检查点/目标状态，不自动创建或重开意图，不自动重排任务。
- 不验证证据真实性（由 `audit_evidence_authenticity` 等负责）；不读取对话正文。
- 里程碑来自 `goal state='met'` 的映射；`met` 但缺少 `proves` 边的历史数据会被报为 `milestone_claimed_without_evidence`。
- 交接摘要不是新的执行授权：续作仍须遵守任务原始授权、范围与约束。

## 结案复审附带提醒（`completion-review.ts` → `handoff_advisory`）

`buildCompletionHandoffAdvisory(input, now?)` 复用 `buildTaskHandoffReport`，把缺口按 `high → medium → low` 稳定排序取前 5 条（`COMPLETION_HANDOFF_TOP_GAPS=5`），输出：

```ts
{
  advisory: true, blocking: false,
  verdict, stalled,
  counts: {gaps_high, gaps_medium, gaps_low, active_intents, without_checkpoint, stale_checkpoints, milestones_unverified},
  top_gaps: [{code, severity, intent_id?, milestone_id?, detail, recommendation}],
  brief: string[],          // handoff_brief 前 9 行
  note: string              // 明确“仅提醒、不阻断结案；不改变目标达成与未完成工作的结案判定”
}
```

接入点：`pihost/src/domains/tasks/completion-review.ts` 的 `snapshot()` 在计算 `required` 后，用已取的 goals/followUps 加查 intents / worker_handoffs / 证据 id 集合，附带 `handoff_advisory`；查询失败或任务不存在时省略该字段（try/catch），**绝不阻断结案复审**，且不参与 `completionRevision` 哈希。

## 验证

```sh
cd pihost
node --import tsx --test tests/task-handoff.test.ts                # 11/11 pass
node --import tsx --test tests/completion-handoff-advisory.test.ts # 3/3 pass
npm run typecheck                                                  # pass
```

## 检查点式部分进展分 `checkpoint_progress`（OSWorld 2.0）

> 依据：OSWorld 2.0（XLANG Lab，HKU 等，2026；https://kendrick-stein.github.io/MCISLAB_DeepRead/Papers/2606-OSWorld2 、榜单 2026-12-26 快照）：108 个长程任务、31 个 self-hosted 网站、平均每任务 **27.25 个 scoring checkpoints**；评分检查**最终环境状态**而非固定中间步骤顺序；最强配置二元完成 **20.6%** 而部分分 **54.8%**——二元完成率掩盖部分进展。

- `buildTaskHandoffReport` 输出新增 `checkpoint_progress`：
  - `score`（0–100 加权部分分，仅用于交接排序/进展沟通）、`binary_complete`（仅当全部检查点通过）、`checkpoints_total`（7）、`passed`、`failed`（未通过检查点 id）、`checkpoints[]`（`id`/`label`/`weight`/`passed`/`detail`）、`note`。
  - 7 个检查点（权重合计 100）：`active_intents_checkpointed`(20，缺检查点)、`active_intents_next_step`(20，检查点无 next_step 也无 blockers)、`no_stale_checkpoints`(10)、`checkpoint_evidence_valid`(10，引用证据不存在)、`goals_resolved`(15，未完成目标)、`follow_ups_answered`(10，待回答跟进)、`milestones_evidence_backed`(15，声称完成无证据或负责意图已结束)。
  - 与 `gaps` 一致：检查点失败即对应缺口码存在；缺检查点时不同时记 next_step 缺口，避免重复扣分。部分进展不替代证据与验收。
- 验证：`node --import tsx --test tests/task-handoff-checkpoints.test.ts`（2 例）+ `tests/task-handoff.test.ts`（11 例）共 13/13 pass；`npm run typecheck` pass。
