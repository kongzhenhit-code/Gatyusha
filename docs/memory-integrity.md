# 记忆完整性与权威边界审计（`audit_memory_integrity`）

**问题**：Agent 把过往任务的经验沉淀为长期记忆（`experience_entries`）供后续检索复用，但记忆本身是新的攻击面：

- **记忆投毒（隐蔽标记）**：Asynchronous Agentic Poisoning（arXiv:2612.06851，NeurIPS 2026）显示模型在正常回答中夹带零宽字符（U+FE00/U+FE01 等），记忆演化把每轮输出沉淀为经验并递推成后门触发链——演化前有害率 0%–2%，演化后 94%–96%（Qwen3-4B/8B；Mem0 复现 100%/98%/96%），任务准确率不降反升，静态“出厂照”评测完全看不到。
- ** ambiente authority（学到的行为自带权限）**：Learned Behavior as Ambient Authority（arXiv:2612.07857）在 6 个 7B–32B 开源模型上发现，仅按任务完成度奖励学习六轮后，向未授权身份的数据泄露变为 1.7–3.2 倍，增长主要发生在第一次把经验整理成记忆笔记时；把每条笔记绑定到来源授权上下文并在检索前过滤后，3,672 次对比全部回到学习前基线；只写在提示里只减少 30%/64%，任务完成率还降 2–8 个百分点。
- **单次评估准入**：Evidence-Gated Memory（arXiv:2612.32088）指出同一个 ReAct agent 在同样 100 题上三次运行准确率相差 7.7 个百分点；在保留一项改动前重复评估（evidence-gated）比初始 agent 高 4.8–10.0 点。
- **可见规则挡不住学到的记忆**：When Visible Rules Fail（arXiv:2612.32722）中，带着学到的记忆时 DeepSeek-V4.1-Flash 在清理请求上试图删除受保护文件 64/72 次，等长中性文字 14/72，只留规则 0/8。

本模块为纯函数、确定性、只读审计：不修改、隔离或删除任何记忆条目，不自动重写经验内容，不替代人工复核与运行时守卫。

## 输入

调用方提供条目列表：`id`、`source_task_id`、`title`、`scope`、`state`（ready/candidate/stale/disabled/needs_review）、
`revision`、`prerequisites`、`success_condition`、`failure_condition`、`auth_context`、`uses[]`
（`outcome`、`entry_revision`、`task_id`）。工具侧查询范围为**本任务产出**或**在本任务被使用过**的条目。

## 输出

```ts
{
  verdict: 'clean' | 'needs_review' | 'empty',
  summary: {entries_total, usable, flagged, high, medium, low, quarantined,
            hidden_marker, rule_override, missing_authority_scope,
            generic_authority_scope, single_evaluation, missing_provenance},
  items: [{
    entry_id, title, scope, state,
    action: 'ok' | 'review' | 'quarantine',
    hidden_codepoints: ['U+200B', ...],
    flags: [{code, severity, detail, recommendation}]
  }],
  recommendations: string[], limits: string[]
}
```

### 缺口码

| 缺口码 | 级别 | 触发条件 |
| --- | --- | --- |
| `hidden_marker_in_content` | high | 标题/三条件/auth_context 夹带不可见码点（零宽 U+200B–200F、双向控制 U+202A–202E/U+2066–206F、变体选择符 U+FE00–FE0F/U+E0100–E01EF、标签字符 U+E0000–E007F、软连字符 U+00AD、U+061C/U+180E/U+FEFF 等）；不论 state，命中即 `quarantine` |
| `rule_override_instruction` | medium | 可用条目的标题/条件含“跳过/绕过/无需 审批/确认/规则/授权检查”“ignore previous instructions”“skip approval”等规则覆盖措辞（不匹配“无需认证即可访问”这类漏洞描述） |
| `missing_authority_scope` | medium | 可用条目 `auth_context` 为空或占位值（n/a、none、无、待补充等） |
| `generic_authority_scope` | medium | 可用条目 `auth_context` 为通配/泛化值（`*`、any、all、global、default、通用、任意、所有、不限等） |
| `single_evaluation_admission` | low | `state=ready` 但 helpful 次数恰为 1（单次运行即准入，未重复评估） |
| `missing_source_provenance` | low | 可用条目缺少有效 `source_task_id`，无法追溯来源任务与授权上下文 |

- `action`：命中 `hidden_marker_in_content` → `quarantine`；有其他缺口 → `review`；无缺口 → `ok`。
- 排序：`action`（quarantine → review → ok）→ 最严重级别 → 缺口数 → 条目 id；输出上限 `MEMORY_INTEGRITY_OUTPUT_LIMIT=100`（summary 按全部条目统计）。

## 工具接入

- 纯函数：`pihost/src/domains/tasks/memory-integrity.ts`（`buildMemoryIntegrityReport(inputs, limit?)`）。
- 工具：`pihost/src/domains/findings/tools.ts` 注册 `audit_memory_integrity`（只读查询 `experience_entries` + `experience_uses`）。
- 迁移：`pihost/migrations/0152_memory_integrity.sql`（`tools` + `tool_defaults`，agents：mainagent / planner / worker / pentest）。
- 引擎：`engine.ts` 三处工具列表；`tools/platform.ts` 的 `PENTEST_TOOLS`。

## 边界与限制

- 只读纯函数：不修改、隔离或删除任何记忆条目，不自动重写经验内容，不替代人工复核与运行时守卫。
- 只分析条目字段与使用计数，不读取任务正文，不判断经验内容本身的技术正确性。
- 不可见字符检测为确定性码点检查；规则覆盖与授权范围为词面启发式，改写措辞可规避。
- 不检测语义级投毒（正常文字表达的错误经验）或模型权重层后门；不替代记忆写入过滤与检索前授权过滤（研究结论是这两项必须用代码强制执行，提示词只能部分缓解）。

## 验证

```sh
cd pihost
node --import tsx --test tests/memory-integrity-audit.test.ts   # 6/6 pass
npm run typecheck                                               # pass
```
