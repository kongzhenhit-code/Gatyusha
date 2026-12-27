# 工具注册表可见性与默认值一致性审计 `audit_tool_registry`

> 依据：LLM4Pentest SoK（arXiv:2612.28153）指出工具定义与可见性存在静默缺失——框架定义了持久记忆工具却从未注册给任何 agent；压缩触发阈值（6,400 token）远低于单任务实际消耗。
> 本仓库可见性门（`pihost/src/domains/tools/assembly.ts`）：

```ts
const row=rows.get(key);
if(row&&(!row.enabled||!(row.agents as string[]).includes(ctx.agentKey)))return [];
```

> 默认值回填（`pihost/src/domains/tools/service.ts` `reset()`）：
> `INSERT INTO tools(...) SELECT ... FROM tool_defaults WHERE key=$1 ON CONFLICT(key) DO UPDATE SET description=EXCLUDED.description,schema=EXCLUDED.schema,agents=EXCLUDED.agents,enabled=TRUE`；
> 缺少 `tool_defaults` 行时 `reset()` 返回 `false`，无法恢复默认值。

## 模块

- `pihost/src/domains/tools/registry-audit.ts`（纯函数、确定性、只读）
  - `buildToolRegistryReport(tools, defaults, limit = TOOL_REGISTRY_OUTPUT_LIMIT)`
  - `KNOWN_AGENT_ROLES`：`mainagent / planner / worker / pentest / goals / counter_planner / modeler / reporter / auto`（2026-12-27 快照）
  - `TOOL_REGISTRY_OUTPUT_LIMIT = 100`

## 输出

| 字段 | 说明 |
| --- | --- |
| `verdict` | `clean`（无问题）/ `issues_found` / `empty`（`tools` 为空） |
| `summary` | `tools_total`、`defaults_total`、`clean`、`flagged`、`issues_total`、`high`、`medium`、`low`、`unexposed`、`missing_defaults`、`drift_tools`、`orphan_defaults` |
| `items[]` | `key`、`system`、`enabled`、`kind`、`agents`（去重）、`issue_codes`、`issues[{code,severity,detail}]`、`action`（`ok`/`note`/`review`/`fix`） |
| `truncated_items` | 超过 `limit` 截断条数 |
| `orphan_defaults[]` | 有默认行但无 `tools` 行的 key（排序） |
| `by_code` | 每种缺口码计数（固定 10 个键） |
| `recommendations` / `limits` / `note` | 动态建议、边界声明与依据说明 |

## 10 种缺口码

| 码 | 严重度 | 含义 |
| --- | --- | --- |
| `unexposed_tool` | 系统工具 high / 自定义工具 medium | `agents` 为空：注册成功但按可见性门对所有 agent 不可见 |
| `missing_default` | high（仅 `system=true`） | 系统工具缺 `tool_defaults` 行，`reset()` 无法回填 |
| `agents_drift` | high | `tools.agents` 与 `tool_defaults.agents` 集合不同（忽略顺序）→ 重置静默改写可见 agent 集 |
| `schema_drift` | medium | schema 规范化 JSON 不同（对象键排序后比较，键序差异不误报）→ 重置回退参数契约 |
| `description_drift` | low | 描述不同 → 重置覆盖描述 |
| `unknown_agent_role` | medium | `agents` 含未知/拼错角色，按 `agentKey` 精确匹配永不命中 |
| `duplicate_agent_role` | low | `agents` 含重复项 |
| `empty_description` | low | 描述为空 |
| `invalid_schema` | low | schema 不是 JSON 对象 |
| `orphan_default` | low（计入 `orphan_defaults` 与 `low`） | `tool_defaults` 有 key 但 `tools` 无对应行：`reset()` 会按默认重新插入并启用系统工具 |

排序：`fix → review → note → ok`，同级按最高严重权重降序、问题数降序、`key` 升序；`orphan_default` 单列在 `orphan_defaults[]` 并计入 `issues_total`、`flagged`、`low` 与 `by_code`。

## 工具与迁移

- 只读内置工具 `audit_tool_registry`（`pihost/src/domains/findings/tools.ts`）：
  - 读取 `tools(key,description,schema,agents,enabled,system,kind)` 与 `tool_defaults(key,description,schema,agents)`；可选参数 `limit`（1–200，默认 100）。
- 迁移 `pihost/migrations/0153_tool_registry_audit.sql`（`tools` + `tool_defaults`，agents `mainagent/planner/worker/pentest`）。
- `pihost/src/domains/tasks/engine.ts` 三处只读工具列表（planner wrap-up、planner、worker/planner 共用）+ `pihost/src/domains/tools/platform.ts` `PENTEST_TOOLS`（`audit_gate_calibration` 之后）。
- 只读边界：不修改 `tools`/`tool_defaults`、不调整 `enabled`/`agents`、不执行工具；不检查 `engine.ts`/`PENTEST_TOOLS` 的代码层硬编码列表与运行时审批门，不替代人工复核。全部通过不代表工具在运行时安全可控。

## 验证

```sh
cd pihost
node --import tsx --test tests/tool-registry-audit.test.ts   # 8/8 pass
node --import tsx --test tests/tool-registry-audit.test.ts tests/task-audit-summary.test.ts tests/gate-calibration.test.ts tests/experience-hygiene.test.ts tests/mcp-surface-audit.test.ts   # 37/37 pass
npm run typecheck                                          # pass
```
