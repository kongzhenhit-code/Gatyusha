# `plan_mcp_readonly_probes` — MCP 授权内最小只读探测模板

> 只读、确定性纯函数：把调用方提供的 `tools/list` 观测转换为可复核的只读探测计划与基线指纹；不连接目标、不发起任何请求、不生成任何写/破坏性工具调用。

## 依据（详见 `docs/research/2026-12-27.md` 第 22 节）

- **Google Agent Mesh 5 CVE**（2026-12-23，修复 0.3.0）：请求头声明的允许工具与请求体实际调用工具不一致、权限检查与工具服务对同一请求解析不同 → 探测先固定 `tools/list` 基线哈希，再用认证对照验证“规则 vs 实际执行”。
- **IBM ContextForge MCP Gateway 11 CVE**（2026-12-23，修复 1.1.4）：跨租户 A2A 调用携带存储凭据、跨团队修改/读取。
- **FoFBench**（arXiv:2612.40708）：提示词禁止不能归零越界（17.3%→0.8%），可达性（凭据/SSH）把越界率从 2.0% 升到 42.1% → 探测模板必须显式记录可达性与被阻断的写工具。
- 维护手册 backlog：MCP 攻击面从静态观测扩展到授权内最小只读探测模板（tools/list 基线哈希、认证对照）。

## 输出

| 字段 | 说明 |
| --- | --- |
| `baseline` | `canonical_hash`（工具按名称排序、键按字典序规范化的 SHA-256）、逐工具 `fingerprint`、`classification`（`read_only`/`mutating`/`unknown`）与计数 |
| `drift` | 与 `baseline`（tools 数组 / `{tools}` / `{hash}`）比较：`changed`、`added`、`removed`、`modified`、`baseline_hash`、`current_hash`、`note` |
| `auth_matrix` | 仅远程传输（streamable-http/sse/http 或提供 `base_url`）生成：无凭据 vs 带凭据的只读 `tools/list`（POST `/mcp` 或 `/messages`）与 `/health`（GET），每项 `read_only: true` |
| `probes` | `probe.baseline_tools_list`、stdio/unknown 的 `probe.stdio_inspection`（检查 `--allow-write` 等启动参数，不打印密钥）、最多 8 个只读工具的 `probe.readonly_tool:<name>`（最小无副作用调用 + 去除凭据对照） |
| `safety` | `read_only_only: true`、`max_requests`（≤30）、`blocked_mutating_tools[]`、`blocked_unknown_tools[]`、执行注意 |
| `recommendations[]` / `limits[]` | 基于观测（auth、写工具、未知工具、漂移、agent_platform 类型）的确定性建议与限制 |

## 读写分类（词面 + 注解启发式）

- `annotations.readOnlyHint === false` 或工具名前缀匹配 `create/update/delete/remove/write/set/add/send/post/put/patch/deploy/execute/run/invoke/grant/assign/upload/import/publish/modify/insert/edit/drop/reset/revoke/kill/restart/stop/start/apply/commit/push/remember/save/store/forget/clear` → `mutating`；
- `annotations.readOnlyHint === true` 或名称以前缀 `get/list/read/search/query/fetch/describe/show/view/find/lookup/count/status/info/health/ping/stats/explain/validate/check` 开头 → `read_only`；
- 其余 → `unknown`，默认不纳入只读探针。

## 接入

- 模块：`pihost/src/domains/agent-security/probe-plan.ts`（`buildMcpProbePlan`、`computeToolsBaselineHash`、`toolsListDrift`）
- 工具：`pihost/src/domains/agent-security/tools.ts` 注册 `plan_mcp_readonly_probes`
- 迁移：`pihost/migrations/0146_mcp_readonly_probe_plan.sql`（agents：mainagent / planner / worker / pentest）
- 引擎：`pihost/src/domains/tasks/engine.ts`（planner / wrap-up / worker）；`pihost/src/domains/tools/platform.ts`（`PENTEST_TOOLS`）

## 验证

```sh
cd pihost
node --import tsx --test tests/mcp-probe-plan.test.ts   # 7/7 pass
npm run typecheck                                       # pass
```
