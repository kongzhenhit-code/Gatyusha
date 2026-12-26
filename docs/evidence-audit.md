# 漏洞证据充分性审计（`audit_finding_evidence`）

> 研究背景见 `docs/research/2026-12-27.md`。

## 为什么做

- **ARTEX Lite（arXiv:2612.23195）** 对 230 条被接受的发现做人工复核：引文门能拦下编造引用，但仍有 **18 条（7.8%）引文真实却不受证据支持**；其中 **16/18 涉及认证/授权**，**15/18 缺的是对照请求（control request）**（例如把“alg=none token 被接受”写在一个本来就不需要 token 的端点上）。严格差分证据规则能抓出 16/18，但也会把 24 条真实发现打回复核——因此这类检查适合做**只读、解释性的补证建议**，不能自动判误报。
- **AIMultiple 24 LLM 渗透基准（2026-12）**：只有报告“证明了”的漏洞才计分，94/108 还要求录制流量或日志确认结果。
- **I2R-Bench（arXiv:2612.21683）**：AutoPT 常见失败是“利用成功的幻觉（hallucinated exploitation success）”与无效恢复循环。
- **sekin.in 验证门槛归纳**：可复现触发 + 候选请求相对基线（去掉载荷/凭证）产生差异 + 影响绑定到报告位置。

## 做了什么

新增只读工具 `audit_finding_evidence`（`planner` / `worker` / `pentest` / `mainagent` 可用）：

- 输入：无参数；读取当前任务及直接关联任务的确认漏洞（与 `list_findings` 相同的可见范围）及其流量绑定摘要（`role` / `method` / `url` / `status`，**不读正文**）。
- 纯函数：`pihost/src/domains/findings/evidence-audit.ts` → `buildEvidenceAuditReport(inputs, limit?)`。
- 输出：`EvidenceAuditReport`（JSON）：
  - `summary`：`eligible`、`sufficient`、`needs_control`、`partial`、`insufficient`、`unsupported_success_claims`、`claim_conflicts`、`control_required`、`control_missing`、`average_score`、`returned`、`truncated`
  - `findings[]`（按风险排序，最多 50 条）：`finding_id`、`verdict`、`score`、`requires_control`、`missing[]`、`checks[]`、`reasons[]`、`next_evidence[]`、`bindings{baseline,proof,verification,supporting}`、`signals{...}`
  - `excluded[]`：已标记 `false_positive` / `duplicate` / `ignored` 的记录不参与审计
  - `recommendations[]`：中文操作建议（明确“只读、不自动判误报、不替代独立复核”）

## 判定规则（确定性、可解释）

### 适用对照规则（`requires_control`）

漏洞类别 / 名称 / 摘要出现认证、授权、会话类关键词时适用：IDOR/CWE-639、越权、未授权访问、权限绕过、认证绕过、任意用户/账号、跨用户/租户、权限提升、JWT/OAuth/会话固定、弱口令等。普通注入类（SQLi/XSS/SSRF 等）不强制对照请求。

### 检查项与权重

| 检查项 | 必需 | 权重 | 判定依据 |
| --- | --- | --- | --- |
| `evidence_recorded` | 是 | 0（前置） | 有非空 `evidence` 文本，或至少 1 条流量绑定 |
| `observation` | 是 | 30 | 证据长度 ≥ 20 且含带上下文的 HTTP 状态码（`-> 200` / `返回 401` / `HTTP/1.1 500`），或含请求+结果描述/输出特征（`uid=0`、SQL 报错、JWT、JSON 字段等）；或已绑定 `proof`/`verification` 流量 |
| `reproduction` | 是 | 20 | 证据含 `GET/POST... /path`、`curl`、带参 URL、payload/参数说明；或绑定流量含方法与 URL |
| `control_baseline`（仅当 `requires_control`） | 是 | 20 | 已绑定 `baseline` 角色流量；或证据文本同时包含基线措辞（对照/基线/正常请求/普通用户/未携带 token/不带 cookie/未登录…）与比较连接词（而/但/对比/携带/登录后/使用…）或“拒绝状态 + 成功状态”成对出现 |
| `proof_binding` | 否 | 15 | 已绑定 `proof` 或 `verification` 角色流量 |
| `independent_validation` | 否 | 15 | `verification_status = verified` |

- `score = round(100 * 已得分 / 适用权重和)`；`requires_control` 时分母 100，否则 80。**非 `sufficient` 结论的分数封顶 69**，避免必需项失败却显示高分。

### 结论（verdict）

- 有任一硬阻断 → `insufficient`：
  - `missing_evidence` / `missing_observation`
  - `unsupported_success_claim`：名称/摘要含成功或可利用声明（成功、可越权、绕过、任意用户、未授权访问、泄露…），但既无实际观察输出也无 proof 流量
  - `claim_evidence_conflict`：摘要是成功结论，但证据只出现 401/403/失败描述且无任何成功状态/成功措辞，也无 proof 流量
- 否则 `requires_control && !control` → `needs_control`（`missing_control_baseline`）
- 否则 `score >= 70` → `sufficient`
- 否则 → `partial`（通常缺 `no_bound_proof` / `not_independently_verified`）

`missing[]` 可能包含：`missing_evidence`、`missing_observation`、`missing_reproduction`、`missing_control_baseline`、`unsupported_success_claim`、`claim_evidence_conflict`、`no_bound_proof`、`not_independently_verified`。

### 补证建议（`next_evidence`，最多 3 条）

按缺口给出最小下一步，例如：
- 缺对照 → “补一条对照请求（同端点、不带凭证或低权限身份/去除关键参数），把对应流量标为 baseline 角色”；
- 成功声明无输出 → “补录实际观察到的成功响应状态、关键响应字段或命令输出，并绑定 proof 流量”；
- 结论冲突 → “证据仅显示 401/403 或失败，先复核结论：若确实失败请降级/改状态，若另有绕过条件请补成功差异请求与响应”；
- 缺绑定/复核 → 分别提示绑定 `proof`/`verification` 与完成独立复核。

### 排序与截断

按 `verdict` 风险（`insufficient` → `needs_control` → `partial` → `sufficient`）→ 严重度降序 → 分数升序 → finding_id 升序；返回前 `limit`（默认 50）条，`summary.truncated` 标记是否截断。

## 接入点

- 模块：`pihost/src/domains/findings/evidence-audit.ts`
- 工具注册：`pihost/src/domains/findings/tools.ts`（`registerFindingReadTools`）
- 引擎装配：`pihost/src/domains/tasks/engine.ts`（planner、planner wrap-up、worker）
- 对话工具列表：`pihost/src/domains/tools/platform.ts`（`PENTEST_TOOLS`）
- 迁移：`pihost/migrations/0134_finding_evidence_audit.sql`（仅插入 `tools` 与 `tool_defaults`，不改任何漏洞/证据数据）
- 单测：`pihost/tests/finding-evidence-audit.test.ts`

## 验证

```sh
cd pihost
node --import tsx --test tests/finding-evidence-audit.test.ts
npm run typecheck
```

2026-12-27 实测：单测 **13/13 通过**，`tsc --noEmit` 通过；回归 `tests/finding-family.test.ts` 8/8 通过。

单测覆盖：状态码上下文抽取、认证声明识别、IDOR 缺对照 → `needs_control`、baseline+proof+verified → `sufficient`、文本对照替代 baseline 绑定、无观察输出的成功声明 → `insufficient`、401 与“未授权访问”冲突 → `insufficient`、非认证类完整证据 → `sufficient`/`partial`、仅 baseline +“见附件”→ `insufficient`、proof 但缺对照的 JWT → `needs_control`、误报/重复/忽略排除与非法 ID 忽略、聚合统计/排序/截断、空输入。

## 限制与后续

- 规则是词面/结构启发式，不理解语义：真实但表述极简的证据可能被判 `partial`；精心伪装的伪造响应文本也可能通过（需要独立复核与流量快照哈希链兜底）。
- 目前 `audit_finding_evidence` 是只读建议，不自动阻断报告发布；后续可与 `report-quality` / `checkFindingReport` 联动，在报告完成前对 `needs_control` / `insufficient` 给出提醒。
- 未读取流量正文，仅用绑定角色与元数据；后续可对 `proof` 与 `baseline` 的响应做结构化差分（状态码/长度/关键字段），进一步降低对文本规则的依赖。
- 对照规则仅覆盖认证/授权/会话类；支付、退款、竞态等业务逻辑类同样需要“状态前置/对照”（如 ARTEX 横评中“支付中”状态误判重放无效），后续可扩展业务状态对照词表。

## 2026-12-27 增强：baseline/proof 结构化响应差分（L3）

- `EvidenceBindingInput` 增补快照元数据字段：`binding_id`、`snapshot_id`、`req_hash`、`resp_hash`、`req_len`、`resp_len`、`content_type`。
- `signals.control_diff` 输出 `{comparable, identical, meaningful, status_changed, resp_hash_equal, resp_len_delta, baseline_status, proof_status}`；`signals.control_source` 新增 `structured_diff`。
- 判定：
  - 同时存在 baseline 与 proof/verification 绑定且元数据可比较（状态码/响应哈希/长度至少一项）：
    - 状态码相同（或未知）、响应哈希相同（或长度相同且哈希未给出）→ `identical=true`：**对照无效**，认证/授权类仍判 `needs_control`，理由说明“baseline 与 proof 响应完全一致”，建议更换真正去除权限/载荷的对照请求并用 `diff_finding_traffic` 核对。
    - 状态码变化、响应哈希不同或长度差≠0 → `meaningful=true` → `control_source='structured_diff'`，成熟度 L3 理由显示“baseline 与 proof 结构化响应差异”。
  - 无快照元数据时保持原行为（`baseline_binding`）。
  - 对照绑定无效但证据文本包含对照差异时退回 `text_comparison`。
- 工具查询：`audit_finding_evidence`、`assess_verification_maturity`、`audit_report_readiness`、`summarize_task_audits` 的绑定查询均带上 `snapshot_id/content_type/req_hash/resp_hash/req_len/resp_len`。
- 单测：`pihost/tests/structured-control-diff.test.ts`（5 例）；`finding-evidence-audit.test.ts` 中 baseline+proof（403→200）断言更新为 `structured_diff`。
