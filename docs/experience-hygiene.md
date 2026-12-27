# 经验条目适用条件与反向修订审计（`audit_experience_hygiene`）

**问题**：ReHarness（2026-12）指出，现有 agent 记忆/harness 普遍是**只增不改**（forward-only）：
过时或过度泛化的经验写入状态库后，会在后续检索中反复被激活并持续误导决策。ReHarness 的修法是给记忆
补一条**反向修订**通道——用自然语言反馈重审刚用过的经验，修订不是改结论，而是**补上适用条件**
（把“无条件规则”变成“有条件规则”），再用反事实重放验证修订效果（grounded rate > 95%）。

Gatyusha 的 `experience_entries`（prerequisites / success_condition / failure_condition / scope / state /
revision / expires_at）与 `experience_uses`（outcome：helpful / not_applicable / inconclusive /
contradicted / unassessed，带 `entry_revision`）正好可以度量这种“反向修订回环”是否在运转。

本模块为纯函数、确定性、只读审计：不修改经验状态，不自动修订或撤下条目。

## 输入

调用方提供条目列表：`id`、`title`、`scope`（application/general）、`state`（ready/candidate/stale/disabled/needs_review）、
`revision`、`prerequisites`、`success_condition`、`failure_condition`、`expires_at`、`uses[]`
（`outcome`、`entry_revision`、`task_id`、`finished_at`）。工具侧查询范围为**本任务产出**或**在本任务被使用过**的条目。

## 输出

```ts
{
  verdict: 'healthy' | 'needs_review' | 'empty',
  summary: {entries_total, ready, candidate, other_states, uses_total,
            helpful, not_applicable, inconclusive, contradicted,
            flagged, high, medium, low, responsive_revisions},
  items: [{
    entry_id, title, scope, state, revision, uses_total,
    outcomes: {helpful, not_applicable, inconclusive, contradicted, unassessed},
    revised_after_contradiction,          // contradicted 版本 < 当前 revision
    flags: [{code, severity, detail, recommendation}],
    action: 'ok' | 'review' | 'revise' | 'retire'
  }],
  recommendations: string[], limits: string[]
}
```

### 缺口码

| 缺口码 | 级别 | 触发条件 |
| --- | --- | --- |
| `contradicted_after_use_unrevised` | high | 可用状态（ready/candidate）条目有 contradicted 反馈，且当前 revision 未高于被反证的 revision |
| `never_revised_with_negative_use` | medium | `revision <= 1` 且有 contradicted/not_applicable 负向反馈（只增不改） |
| `not_applicable_dominant` | medium | 使用次数 ≥2 且 not_applicable 占比 ≥50%（适用条件过宽/匹配过松） |
| `missing_applicability_conditions` | medium | prerequisites / success_condition / failure_condition 为空、占位或过短（逐项列出） |
| `overgeneralized_scope` | low | `scope=general` 且 helpful 正验证 <2（措辞含“总是/所有/任何/永远”等绝对化表述时在 detail 标出） |
| `expired_but_usable` | medium | `expires_at < now` 但状态仍为 ready/candidate |
| `no_positive_validation` | low | `state=ready` 但 helpful 次数为 0 |

- `action`：有 `expired_but_usable` → `retire`；有 high 缺口 → `revise`；有其他缺口 → `review`；无缺口 → `ok`。
- `responsive_revisions`：contradicted 版本 < 当前 revision 的条目数（负向反馈已驱动修订的正向信号）。
- 排序：最严重级别 → 缺口数量 → 条目 id；输出上限 `EXPERIENCE_HYGIENE_OUTPUT_LIMIT=100`（summary 按全部条目统计）。

## 工具接入

- 纯函数：`pihost/src/domains/tasks/experience-hygiene.ts`（`buildExperienceHygieneReport(inputs, now?, limit?)`）。
- 工具：`pihost/src/domains/findings/tools.ts` 注册 `audit_experience_hygiene`（只读查询 `experience_entries` + `experience_uses`）。
- 迁移：`pihost/migrations/0150_experience_hygiene.sql`（`tools` + `tool_defaults`，agents：mainagent / planner / worker / pentest）。
- 引擎：`engine.ts` 三处工具列表；`tools/platform.ts` 的 `PENTEST_TOOLS`。

## 边界与限制

- 只读纯函数：不修改经验条目状态，不自动修订或撤下条目，不替代人工复核。
- 只分析条目字段与使用计数，不读取任务正文，不判断经验内容本身的技术正确性。
- “过期/条件缺失/过度泛化”为确定性词面与时间启发式；general 范围正验证阈值（≥2 次 helpful）为经验值。
- 不替代反事实重放验证（修订后应在原任务上复验是否不再误用）。

## 验证

```sh
cd pihost
node --import tsx --test tests/experience-hygiene.test.ts   # 6/6 pass
npm run typecheck                                           # pass
```

## 政策/规则变更后的旧条目失效检查（DejaVuBench，2026-12-27）

- 研究依据：DejaVuBench（arXiv:2612.10884）的 PolicyDesk 在第 90/300/600/800 个任务处变更政策——带记忆种子的代理跨种子通过率标准差最高达 41 个点，而无记忆代理不超过 5 个点：旧政策下“成功”的经验在政策变更后仍被检索复用，稳定性反而比不用记忆更差。
- 实现：`buildExperienceHygieneReport(inputs, now, limit, policyChangedAt)` 新增可选第四参；`audit_experience_hygiene` 工具新增可选参数 `policy_changed_at`（ISO 8601）。
- 判定：对 `state ∈ {ready, candidate}` 的条目，若 `policy_changed_at` 提供且（`updated_at`/`created_at` 早于变更时点）且不存在 `finished_at >= policy_changed_at` 且修订号与当前 `revision` 一致的 `helpful` 使用记录，则产生 `stale_after_policy_change`（medium，`action=review`）；`summary.stale_after_policy` 计数；建议按新政策复核、更新适用条件并提升 revision 或重新取得 helpful，否则置 `needs_review/stale`。
- 边界：只比较时间与修订号，不判断条目内容是否真的符合新政策；未提供 `policy_changed_at` 时行为与旧版一致（向后兼容）。
- 单测：`pihost/tests/experience-policy-change.test.ts`（3 例：未更新/无新验证命中、变更后更新或重新验证不命中、旧修订 helpful 不算重新验证、缺省参数兼容）。
