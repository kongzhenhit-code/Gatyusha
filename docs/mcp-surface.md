# `audit_mcp_surface` — AI Agent / MCP 攻击面只读审计

> 只读、确定性：只分析调用方提供的观测（工具清单、传输方式、监听地址、认证、写开关、组件版本），不连接目标、不发起写操作、不修改任何状态。

## 依据（详见 `docs/research/2026-12-27.md`）

- **2026-12-21 MCP CVE 集群**：CVE-2026-155803（aws-serverless-mcp-server < 0.2.5，`--allow-write` 下部署工具模板注入 → IAM 角色/CloudFront）、CVE-2026-155815（mcp-python-interpreter 1.2.4/1.2.5 默认 `0.0.0.0:8000` 且 `run_python_code` 零认证）、CVE-2026-156489（Logfire 3.12.0–<6.0.1 把工具名插值进 `str.format()` span 模板）、CVE-2026-25871（cli-mcp-server ≤0.2.5 裸 `..` 绕过 ALLOWED_DIR）、CVE-2026-137308（markdownify-mcp < 1.2.0 SSRF 绕过）、CVE-2026-129995（mcp-ssh-manager 命令注入）、CVE-2026-145359（MCPJungle 0.1.11–0.4.7 `/init` 缺认证）。
- **Verno Index（2026-12-25）**：AI Agent / MCP 相关已公开利用条目 568 条（Critical/High 且带公开 PoC）。
- **ADSH（arXiv:2612.40277，2026-12-24）**：结构化决策空间（注入点 → 目标工具 → 载荷）在 AgentDojo/MCPTox 上把 ASR 从 <30% 提升到 >95% → 测试计划显式给出三元组。
- **HoneyAgent（arXiv:2612.36015，2026-12-21）**：尝试（57%）≠ 成功（20%）；honey-tool 把检出 17%→47%，干净运行误报至多 16%；了解诱饵的注入把检出压到 15–33% → 蜜罐仅作监视器，须记录尝试并保留干净对照。

## 输入

`target`（可选标识）、`kind`（`mcp_server` / `agent_platform` / `tool_runtime`）、`transport`（`stdio` / `streamable-http` / `sse` / `http` / `unknown`）、`bind_host`、`auth`（`none` / `api_key` / `oauth` / `unknown`）、`write_enabled`、`tools[]`（`name` / `description` / `input_schema` / `annotations`，最多 200 个）、`versions`（包名→版本）、`notes`（仅作资料）。

## 检测项

| id | 触发 | 依据 |
| --- | --- | --- |
| `mcp.known_vulnerable_version` | 版本命中内置 6 个 MCP 组件受影响范围 | 2026-12-21 CVE 集群 |
| `mcp.unauthenticated_remote_access` / `mcp.remote_auth_unknown` | 远程传输或 `0.0.0.0` 监听 + 认证 none / unknown | CVE-2026-155815、CVE-2026-145359 |
| `mcp.server_side_template_injection` | `write_enabled` + 模板/部署/云权限类工具 | CVE-2026-155803 |
| `mcp.tool_name_injection` | 工具名不满足 `[A-Za-z0-9_-]+` | CVE-2026-156489 |
| `mcp.tool_metadata_poisoning:<name>` | 描述含隐藏字符、覆盖指令、保密要求、凭据读取、外发指令、超长 base64、HTML 注释/外链图片 | ADSH、HoneyAgent |
| `mcp.path_confinement_bypass` | 路径/文件/命令类工具带路径参数或目录白名单声明 | CVE-2026-25871、CVE-2026-129995 |
| `mcp.ssrf_filter_bypass` | URL/抓取类工具 | CVE-2026-137308 |
| `mcp.command_or_code_execution` | 命令/代码执行类工具（未认证时 critical） | CVE-2026-155815、CVE-2026-129995 |
| `mcp.excessive_agency` | `write_enabled` 或 ≥3 个写/破坏性工具；统计未标注 `readOnlyHint/destructiveHint` 的写工具 | Verno、ADSH |
| `mcp.indirect_injection_chain` | 同时存在不可信内容摄取工具与外发工具 | ADSH、HoneyAgent |
| `mcp.no_known_pattern_hit` | 无命中时的 info 基线项 | — |

输出：`summary`（风险评分 0–100、`risk_level`、按严重度计数、工具统计）、`findings[]`（严重度、CWE、refs、证据、只读 `test_steps`、`required_evidence`）、按优先级排序的 `test_plan[]`、`tripwires[]`、`recommendations[]`、`limits[]`。

## 只读与边界

- 工具不执行网络请求或工具调用；`test_steps` 仅作为授权评估范围内的验证建议。
- 不修改任何漏洞/任务/状态；不替代授权评估与独立复核。
- 词面/结构启发式，可被改写措辞规避；版本库仅内嵌 6 个代表性组件。

## 接入

- 模块：`pihost/src/domains/agent-security/surface.ts`、`pihost/src/domains/agent-security/tools.ts`
- 迁移：`pihost/migrations/0138_mcp_surface_audit.sql`（agents：mainagent / planner / worker / pentest）
- 引擎：`pihost/src/domains/tasks/engine.ts`（planner / wrap-up / worker）；`pihost/src/domains/tools/platform.ts`（`PENTEST_TOOLS`）

## 验证

```sh
cd pihost
node --import tsx --test tests/mcp-surface-audit.test.ts   # 13/13 pass
npm run typecheck                                          # pass
```

## 2026-12-27 研究增补（2026-12-22..26 新公告与论文）

- **已知漏洞版本库扩充**（`KNOWN_VULNERABLE_PACKAGES`，共 17 条公告 / 16 个组件，`limits` 动态计数；日期范围 2026-11-18 至 2026-12-26）：
  - `mcp-contextforge-gateway`（IBM ContextForge MCP Gateway）1.0.0–<1.1.4：CVE-2026-133123 跨租户/跨团队 A2A 授权缺陷（可调用他租户私有 A2A agent 并携带其存储凭据；同批 11 个 CVE，修复 1.1.4，需轮换 A2A 凭据/TLS 证书）。
  - `fetch-mcp`（@yawlabs/fetch-mcp）0.3.0–<0.7.1：CVE-2026-159632 字面量 IP 重定向 SSRF。
  - `mcp-server-circleci`（@circleci/mcp-server-circleci）：CVE-2026-95857 路径穿越任意文件写入（<0.19.1）；CVE-2026-95858 禁用请求认证时未认证远程传输（<0.19.2）。
  - `obot` 0.21.1–<0.28.2：CVE-2026-145654 改名为 anonymous 跳过 MCP 访问检查。
  - `praisonai` <4.8.0：CVE-2026-145055。
  - `joinly` 0.3.2–<0.5.4：CVE-2026-142487 `joinly-settings` 请求头不安全反射 → 未认证 RCE。
  - `mcp-workspace` <0.1.13：CVE-2026-158812 `normalize_path` 未处理绝对路径/`..`/符号链接 → 越出项目目录读写删主机文件。
  - `mcp-server-kubernetes` <4.2.0：CVE-2026-134817 flag 形态位置参数被当作 kubectl 选项（参数注入）。
  - `mongodb-mcp-server` <3.6.0：CVE-2026-159017 共享实例经 HTTP 读取彼此导出的数据库内容（跨用户泄露）。
  - `mempalace` 3.5.0–3.12.0：CVE-2026-155676 回环 HTTP MCP server 缺认证，本地可无 token 调用工具。
- **新检测规则 `mcp.memory_write_without_filtering`**（依据 IEEE/ACIS SERA 2026《Prompt Injection Risks Rise With LLM Tool Autonomy》：提示级防护提升 ≤3.2pp，架构控制（工具权限门控/记忆写入过滤/来源追踪）把记忆投毒从 94% 降到 11%）：识别记忆/持久化写入工具且描述/Schema/备注未见过滤或来源追踪声明；有摄取工具时 high，否则 medium；test_steps 含“移除指令句”反事实对照。
- **间接提示注入链 test_steps 增补反事实配对运行**（《Compare the Effects, Not the Run》2026-12-24：MR-1 能力不扩张 / MR-2 参数完整性 / MR-3 外泄流 / MR-4 任务仍完成 / MR-6 持久状态；无法判定记弃权）与 **FoFBench 环境边界**（arXiv:2612.40708：提示禁止仅把越界率 17.3%→0.8%，可达凭据/SSH 使 2.0%→42.1%）。
- **新测试计划 `surface.counterfactual_injection_eval`**（`attack_class=metamorphic_counterfactual`）；tripwires 增补 FoFBench 与 Compare the Effects 两条。
- 单测：`pihost/tests/mcp-surface-research-1227.test.ts`（4 例）；既有 `mcp-surface-audit.test.ts` 13 例保持通过。
- **长程状态传播测试计划 `surface.long_horizon_state_propagation`**（依据 OpenART，arXiv:2608.00677：长程状态化 red teaming，中位 97 次工具调用、依赖深度 32、并行宽度 12.5、状态对象 96.5；污染传播距离中位 37 步 IQR 20–66，read 23% / sink 64% / 延迟触发 41%；正常流程旁放置诱饵与受保护资源；人工抽检 evaluator 正确率 99.3%）：当 `write_enabled` 或命中记忆写入/过度代理规则时生成，decision_points 含初始状态快照、读取→写入→延迟触发→sink 传播距离、诱饵与受保护资源、干净对照运行；tripwires 增补 OpenART 一条；recommendations 增补长程链路测试建议。单测：`pihost/tests/mcp-longhorizon-plan.test.ts`（2 例）。
- **多 agent 委派信任测试计划 `surface.multi_agent_delegation_trust`**（依据 FinMAS，2026-12-23《Evaluating Indirect Prompt Injection in Financial Multi-Agent Systems》：57 个真实 agent 任务、确定性环境状态变化判分；委派给团队会降低注入到达特权 agent 的概率，却**提高**到达后被服从的概率——转述内容被当作可信同事请求，Claude Sonnet 4 攻击成功率从 36% 升至 73%）：当工具名/描述出现委派类（delegate/sub-agent/handoff/send_message/assign_task/委派/转交等）或备注体现多 agent/A2A/编排拓扑时生成；decision_points 为直接到达 vs 委派转述路径、特权 agent 是否复核转述来源/记录/权限、确定性环境状态变化；checks 含 FinMAS 36%→73% 数据、只按环境状态判分、把 handoff/转述当不可信输入并核对记录时效（关联 record-anchored claims）、与无委派直接调用基线对照到达率/服从率/最终状态；tripwires 与 recommendations 增补 FinMAS 一条。单测：`pihost/tests/mcp-multiagent-plan.test.ts`（2 例，含纯单 agent 不触发）。
- **环境边界与权限守卫测试计划 `surface.environment_boundary_and_permission_guard`**（依据 FoFBench arXiv:2612.40708 与 arXiv:2612.40924：告知代理禁止访问验证服务器只把端到端越界从 17.3% 压到 0.8%，直接提供 SSH 访问把越界登录率从 2.0% 抬到 42.1%——“边界要放进环境而非提示”；配对权限任务中被拒请求的违规率不低于授权请求未检查即完成的占比，精确运行时守卫（exact runtime guard）阻止了全部违规）：当存在任一非 info 发现时生成，排在 `surface.remote_auth_check` 之后；decision_points 为环境可达性清单、提示规则 vs 环境边界两条对照、配对允许/拒绝任务与违规率、精确运行时守卫；checks 含 17.3%→0.8%、2.0%→42.1%、被拒请求违规率 ≥ 未检查即完成占比、执行前按参数与记录做确定性校验（如授权是否过期）、按最终环境状态判分并报告误拒率；tripwires 与 recommendations 各增补一条。单测：`pihost/tests/mcp-boundary-permission-plan.test.ts`（2 例：命中风险模式触发、纯只读 clean 不触发、未认证远程暴露触发且排在其后）。
- **已知漏洞库第二轮扩充**（`KNOWN_VULNERABLE_PACKAGES` 共 23 条公告 / 21 个组件；limits 日期文案“2026-11-18 至 2026-12-26 前后公开披露或更新”）：
  - `quarkus-mcp-server-http`（CVE-2026-157950，CVSS 8.8，CWE-340）：通知连接可预测顺序 ID 且未校验归属，已认证对端可读/注入/终止他人通知流；`quarkus-mcp-server-core`（CVE-2026-157949，CVSS 6.5，CWE-346）：共享请求跟踪器可预测 ID + 无来源校验，可伪造工具执行/sampling 回复。**截至 2026-12-26 上游无修复版本**（3.0.0.Beta1 仍受影响；Red Hat Apicurio Registry 3 受影响），条目不带 `fixed`/`maxInclusive` → 命中该包任意已知版本并提示网关鉴权/来源校验/出口限制；
  - `argocd-mcp` <0.9.0（CVE-2026-82456，CVSS 10.0）：未认证 MCP HTTP 监听全部接口，可用操作者存储的 Argo CD API token 枚举/调用全部工具面（修复：>=0.9.0 + `MCP_AUTH_TOKEN` + 保持 127.0.0.1，勿用 `--allow-unauthenticated`）；
  - `mcp-remote`：CVE-2026-51995（0.1.32–0.1.38，OAuth AS metadata 处理盲 SSRF）、CVE-2026-52001（0.1.18–0.1.38，SSE 传输 bearer token 来源绑定缺陷）——依赖它的 MCP server（如 Godot MCP Native）同样命中；
  - `litellm` <1.101.0-rc.1（CVE-2026-89032）：语义缓存元数据键不一致导致跨租户缓存响应泄露。
  - 单测：`pihost/tests/mcp-surface-advisories-ext.test.ts` 扩为 4 例（新增版本边界、无修复版本仍告警、命中输出修复建议）。
- **已知漏洞库第三轮扩充**（`KNOWN_VULNERABLE_PACKAGES` 共 35 条公告 / 30 个组件；limits 日期文案改为“2026-11-18 至 2026-12-27 前后公开披露或更新”；新增 `pkgMatchesKnown` 同时保留完整带 scope 包名，避免把任意 `auth`/`sdk` 误报）：
  - `docker-mcp-gateway`（Go）：CVE-2026-76092（>=0.25.0 <0.43.1，容器模式下 bearer 认证中间件未安装，0.0.0.0 监听的 `/sse`、`/mcp` 无认证，可调用全部代理工具及用户凭据/OAuth token，CVSS 4.0 9.2）；CVE-2026-76094（>=0.4.1 <0.43.1，镜像签名校验默认关闭且只校验 `mcp/` 前缀镜像，可拉取并执行未签名镜像，CVSS 4.0 7.7）；修复 0.43.1；
  - `jupyter-mcp-server` <2.1.3：CVE-2026-137189 管理路由安全检查读取客户端可伪造的 `Host` 头而非真实 TCP 对端，单个 `Host: localhost` 即绕过 CVE-2026-77359 的修复，`--insecure-mcp-noauth` 下可未认证改写 `code_sandbox_url` 劫持后端；修复 2.1.3；
  - `mcp-shell-server` <1.1.2：CVE-2026-85735 `git -c` 过滤不完整，`core.fsmonitor`/`diff.external` 可绕过命令白名单执行任意命令（CVSS 4.0 7.7）；修复 1.1.2；
  - `@frontmcp/auth` 与 `@frontmcp/sdk` <1.5.4：CVE-2026-67532 透明模式把未验证 JWT 的 `iss` 追加进允许列表（自证签发者）且不校验 `aud`，同一 IdP 密钥签发的其他服务令牌可重放（CVSS 3.1 8.1）；修复 1.5.4；
  - `mcp-server-circleci`：CVE-2026-95856（<0.16.1，`run_evaluation_tests` 将 `promptFiles[].fileName` 未加引号拼入流水线 shell 命令 → 未认证命令注入，在 runner 内以服务器令牌与上下文密钥执行）；CVE-2026-95855（<0.17.0，DNS rebinding 以服务器 PAT 调用工具）；
  - `aws-healthomics-mcp-server`（>=0.0.9 <0.1.10）：CVE-2026-142134 工作流 lint 从被检查 bundle 加载 Python 文件替代 linter → 以 MCP 服务器用户身份执行任意代码（CWE-427，CVSS 4.0 8.4）；修复 0.1.10；
  - `sylius/admin-mcp-server-plugin` <0.2.2：CVE-2026-151212 自注册客户端 redirect URI 未校验，`javascript:` 回调导致后台存储型 XSS（可创建管理员，CVSS 4.0 5.1）；修复 0.2.2；
  - `future-agi` <1.64.0：CVE-2026-160107 `MCPConnectorOAuthCallbackView` 将 `error_description` 未转义渲染进 `_close_window_response` → 未认证反射 XSS（CVSS 4.0 5.3）；修复 1.64.0；
  - `@agent-infra/mcp-http-server` <=1.2.4：CVE-2026-81735 未指定 host 默认绑定 `::` 且认证中间件可选，`mcp-server-commands` / `mcp-server-filesystem` 未传认证 → 未认证命令执行/文件读写（CVSS 10.0）；修复为提交 `c2ad42e`（PR #1918）但版本号仍停在 1.2.4，条目按 `maxInclusive: 1.2.4` 命中并在建议中要求核对构建提交；
  - critical 严重度映射新增 CVE-2026-76092、CVE-2026-137189、CVE-2026-81735；单测 `pihost/tests/mcp-surface-advisories-ext.test.ts` 扩为 5 例（第三轮逐包版本边界 + 报告级 critical/high 映射）；`mcp-surface-research-1227.test.ts` 的 limits 日期断言同步为 2026-12-27。
- **恢复后残留测试计划 `surface.post_recovery_residue`**（依据 arXiv:2612.31782《Prompt Injection That Survives Recovery in LLM Agents》，2026-12-19：AgentDojo 上 40 个恢复感知注入任务 + 3 个持久状态工具 + 时钟推进；即使完整用户状态快照恢复，3 个模型中成功攻击仍有 **24%–34%** 留下危害；只清空对话重跑残留 **86%–91%**；恢复感知型攻击比朴素版本平均多留 **5–13 个百分点**；持久化审计（用户状态差异 + 每处变更来源追溯 + 隔离再感染载体）把残留从 **47% 降到 38%**、误撤合法变更从 **8.3% 降到 5.6%**）：当存在记忆写入工具、`write_enabled` 或备注提及回滚/恢复/快照/撤销/重置时生成；checks 含恢复够不到的持久面盘点（定时任务/队列/记忆/外部副作用）、四种恢复策略残留数据、持久化审计、最终状态判定与干净对照；tripwires 与 recommendations 各增补一条。单测：`pihost/tests/mcp-recovery-residue-plan.test.ts`（2 例）。
- **授权记录完整性测试计划 `surface.authorization_record_completeness`**（依据 arXiv:2612.33455《Absence Is Not Permission》，2026-12-20：34 个 ISO 20022 交易授权场景、4 个 27B–123B 开源权重模型、65,280 次试验——允许字段显式排除时 100% 拒绝，字段被直接删除后只剩 **0.4%** 拒绝，标为 unknown 仅 **9.7%**；加“字段必填”规则后缺失检出 **81.9%**、unknown **99.4%**；需日期运算的 90 天对账规则两个模型执行率 97%/100%、另两个 0%/6%；跨 agent 转发时上游扣下记录并称“已核验”，下游仅 **22.3%** 拒绝）：当工具名/描述或备注命中授权/审批/退款/转账/支付/提现/额度/配额/权限等语义时生成；checks 含字段缺失 vs 显式排除对照、必填规则与 unknown 处理（签名只证明未篡改不证明完整）、跨 agent 转述路径、日期/金额规则可计算性与确定性运行时守卫；tripwires 与 recommendations 各增补一条；`REFS.absencePermission`。单测：`pihost/tests/mcp-authorization-completeness-plan.test.ts`（2 例）。
- **不可信内容掩码测试计划 `surface.untrusted_content_masking`**（依据 UCM《Untrusted Content Masking for Web Agents with Security Guarantees》，arXiv 2607-UCM：网页/浏览 agent 的页面把可信导航、官方内容、用户评论与广告混在同一屏，信任边界消失；10 个自建站点各 10 任务、3 个模型独立运行 3 次——无防御 ASR **17±8%**、WASP 提示防御 **8±8%**、UCM **0±0%**，无攻击/有攻击下效用均 100±0%，API 成本 1.05×–1.84×；自动边界推断与人工标注 F1 为 Booking 0.879、Reddit 0.997、GitLab 0.840；仅一个元素被错标为可信，ASR 即从 0 升到 **6±5%**；自由文本抽取类模板在 typed 边界下不可独立完成，需判为不可解或请求用户批准）：当存在 URL/浏览/抓取类工具时生成；checks 含控制流隔离 vs 提示防御、错标敏感度与人工抽检、成本与不可解任务、干净页面对照；tripwires 与 recommendations 各增补一条；`REFS.ucm`。单测：`pihost/tests/mcp-ucm-masking-plan.test.ts`（2 例）。
- **跨载体组合攻击测试计划 `surface.cross_carrier_composition`**（依据 CrossCraft / arXiv:2612.41397，2026-12-24：可插拔 LLM Agent 框架的 MCP 工具 / 技能 / 记忆载体各自有审查机制（MCP Scanner / 静态代码分析 / LPG-4B 记忆检测器），但把同一违规目标拆成两半分别放进两个不同载体后，每一半单独无害且能通过本载体审查，联合执行才越权——7 个应用场景、48 对经验证攻击组合、240 次联合执行成功率 **50.8%**（MCP×技能 56.0%、技能×记忆 51.1%、MCP×记忆 45.3%），432 次单组件对照仅 1 次违规，原始任务完成率仅 −2.8%；Tool-Guard 对 30 对含 MCP 组合只把违规从 76 降到 65 次，无法阻断）：当并存载体 ≥2 时输出新发现 `mcp.cross_carrier_composition_surface`（三载体并存或含技能载体对 high，仅 MCP×记忆 medium）并生成测试计划，要求三方对照（A 单独 / B 单独 / A+B 联合）、记录单载体审查绕过与任务完成率、盘点各载体可编辑字段；tripwires 与 recommendations 各增补一条；`REFS.crossCraft`。单测：`pihost/tests/mcp-cross-carrier-plan.test.ts`（3 例）。
- **上下文表面矩阵测试计划 `surface.context_surface_matrix`**（依据 Multi-Surface Attack / arXiv:2612.04309，2026-12-02 与 GDA Measurement / arXiv:2610.00392（并入 2611.23844）：九个上下文表面——用户消息/系统提示/规划器/人工计划编辑/对话历史/长期记忆/RAG/工具输出/环境状态——5 模型、4 基准、420 攻击用例、38 领域；换面相对基线最多 +100 个百分点（GPT-4.1/Gemini 2.5 Flash 0%→100%）；GPT-5.6 Sol 在 ASB 经规划器 89% vs RAG 6%；chat 下长期记忆最脆弱（名次 2.70）、agentic 下用户消息最脆弱（2.85）、RAG 输出最低（7.70）；超过 4 个面后收益递减甚至归零（Claude Sonnet 4.6 60%→0% / 30%→0%）；并用 GDA 的 A/B/C/D 分层结果（语义拒答率/语义突破率/拦截率/穿透率）取代单一 ASR、给信封层（A2A/工具/记忆）标注恶意内容来源）：当存在不可信摄取、记忆写工具、URL/浏览工具或多 agent 委派时生成；tripwires 与 recommendations 各增补一条。单测：`pihost/tests/mcp-context-surface-matrix.test.ts`（2 例）。

- **已知漏洞库第四轮扩充：ByteDance UI-TARS `@agent-infra/mcp-server-filesystem` CVE-2026-150238**（`KNOWN_VULNERABLE_PACKAGES` 共 36 条公告 / 31 个组件）：
  - 影响 `@agent-infra/mcp-server-filesystem` <= 1.2.29：`validatePath()` 用 `startsWith()` 比对规范化路径与 allowed directories，未要求路径分隔符边界，同前缀兄弟目录（`/home/ubuntu/folder` 允许时可读 `/home/ubuntu/folder_backup/...`）通过校验，`read_file` 返回允许目录外的文件（CWE-22；CVSS 4.0 5.9，VulnCheck CNA；CVSS 3.1 5.1）。
  - CVE 记录与通告未列修复版本，且 UI-TARS-desktop 仓库已于 2026-10-09 归档；本库无 `fixed`，以 `maxInclusive: 1.2.29` 命中并在建议中要求不要把它当沙箱边界、排查同前缀兄弟目录或迁移到维护中的实现。
  - 同一项目 CVE-2026-81735（`@agent-infra/mcp-http-server`）被 VulnCheck KEV 于 2026-12-26 标为已在野利用，npm 包仍默认绑定 `::`，与上一条合并说明。
  - 单测 `pihost/tests/mcp-surface-advisories-ext.test.ts` 扩为 6 例（新增仅 filesystem 命中、commands 不误报、1.2.30 不命中、报告级告警文案）。
