# Gatyusha 二开维护手册（持续自驱 / 研究保鲜）

> 本手册是每日自动化与后续维护的“自我鞭策”基线；每天开工先读本文件，并同步更新当日 `docs/research/YYYY-MM-DD.md`。

## 1. 使命

把 Gatyusha 做成 AI 自主渗透测试领域**全球领先**的开源项目：以最新学术与工业进展为依据，每天持续交付可验证、只读安全、可回退的确定性能力，而不是堆文档或凑数。

## 2. 自我鞭策规则

1. **研究保鲜（先补课再动手）**
   - 每天从至少 2 个独立角度真实联网检索（学术：arXiv cs.CR/cs.AI/cs.SE、顶会；工业：GitHub/安全团队博客/横评实测）；优先最近 24 小时–7 天，必要时回溯更早。
   - 每条来源必须记录标题、链接、日期、核心数据/结论，并映射到 Gatyusha 的一个具体改进行动。
   - 禁止凭记忆复述旧闻、禁止编造链接或数据；发现最新研究与现有实现/文档冲突时，当天记录并修正。
2. **持续交付（底线≠终点）**
   - 每天至少 1 个过硬功能只是底线；只要还有高价值 backlog、单测与 typecheck 可通过、上下文预算未耗尽，就继续实现下一项（目标 2–4 项/天）。
   - 每个功能独立 commit + 单测 + 推送；做完一个立即收尾验证再开下一个。
3. **不得提前收工**
   - 不允许以“已达成至少 1 个”为理由停止；不得以“做不到/没找到/差不多”交白卷或降低标准。
   - 只有在上下文/预算确实将尽、或所有候选已实现且无新研究可转化时才收尾，并写清：已完成、未完成、下一步可立即执行的 backlog。
4. **价值自检四问（交付前逐项回答）**
   - 解决哪条最新研究/实测暴露的失败模式？
   - 可度量收益是什么（覆盖、验证可信度、误报/幻觉、token/时长/重复验证成本、长程状态、报告质量、证据链/可审计性、合规边界）？
   - 是否只读/授权内/可回退/不破坏兼容/不扩权？
   - 是否有对应单测与真实命令输出？
   - 四问不过 → 换题或继续做深；禁止把“仅加文档/改注释/改 typo/凑数测试”当功能。
5. **对标领先**
   - 持续跟踪基准（XBOW、CyberGym、I2R-Bench、CyberPersistBench、LLM4Pentest、AgentTackBench、ARTEX 等）与工业安全团队动态。
   - 每完成一项就更新当日研究日志里的 backlog 排序；优先“低实现成本 × 高杠杆”的确定性能力。
6. **诚实与边界**
   - 不编造测试、来源、推送结果；不打印令牌/凭据；不处理无关私人文件；不删除 `.workbuddy`；不改用户其他仓库。
   - 许可证保持 AGPL-3.0-only，不改上游署名；能力仅限授权测试，不添加超出授权评估范畴的武器化功能。
   - 推送/网络失败时：重试，仍失败则本地完成交付并如实报告阻塞与所需一步。

## 3. 每日固定流程（Checklist）

- [ ] `git fetch origin main && git reset --hard origin/main`；读本手册、最近 `docs/research/` 与 `git log -5`
- [ ] 真实联网检索（≥2 角度，记录来源/日期/链接/数据）
- [ ] 对照 `docs/research/` 历史 backlog 与仓库现状，选 1–4 个高价值可落地项
- [ ] 逐项实现：`registerTool` + 下一个 `migrations/`（tools/tool_defaults）+ `tasks/engine.ts` + `tools/platform.ts`（如需），只读安全边界
- [ ] 每项：新增单测 + `node --import tsx --test tests/<new>.test.ts` + `npm run typecheck` + 相关回归
- [ ] 写/更新 `docs/research/YYYY-MM-DD.md`（来源、结论、实现、命令结果、限制、backlog）
- [ ] 独立 commit → `git push origin main` → GitHub API 校验远端 sha 一致
- [ ] 追加当日进展摘要到工作区 `.workbuddy/memory/YYYY-MM-DD.md` 与自动化 memory
- [ ] 若仍有高价值 backlog 且预算未尽 → 回到“选下一项”，不得停

## 4. 研究→能力映射表（持续扩充）

| 来源 | 暴露的失败模式 | Gatyusha 能力 |
| --- | --- | --- |
| 2026-12-12 九套 AI 渗透工具横评 | 同族漏洞重复发现/重复验证推高 token | `list_finding_families`（同族归并） |
| ARTEX Lite (arXiv:2612.23195) | 引文真实但无证据支持；认证/授权缺对照请求 | `audit_finding_evidence`（证据充分性审计） |
| AIMultiple 24-LLM 基准 | 无证明的发现不可计入 | 证据检查项 + proof 绑定评分 |
| sekin.in 验证门槛 | 正常响应/错误页被当作证据 | `diff_finding_traffic`（baseline vs proof 结构化差分） |
| AgenttackBench (arXiv:2612.30825) | 干扰导致停滞、提前声称完成 | `audit_task_progress`（进展/停滞审计、提前完成风险） |
| I2R-Bench (arXiv:2612.21683) | 利用成功幻觉、无效恢复循环 | `audit_finding_evidence` + `audit_task_progress`（无产出连击/停滞） |
| CyberPersistBench (arXiv:2609.36573) | 自证通过 ≠ 原生校验 | `assess_verification_maturity`（L0–L6 验证成熟度阶梯） |
| KTH/FOI 人类基准 (arXiv:2612.08464) | 无进展仍烧预算 | `audit_task_progress`（停滞阈值/收束建议） |
| 2026-12-21 MCP CVE 集群 + Verno Index (568) + ADSH (arXiv:2612.40277) + HoneyAgent (arXiv:2612.36015) | AI Agent/MCP 攻击面漏测；注入测试缺结构化决策点；只看成功漏掉尝试 | `audit_mcp_surface`（攻击面审计 + 版本匹配 + ADSH 决策三元组测试计划 + 蜜罐建议） |
| arXiv:2612.35982（证据清单 vs 自报置信度） | 依赖模型自报置信度过滤报告；非中性提示增加成本 | `audit_report_readiness`（发布前证据清单门，仅提醒） |
| CyberWarBench（2026-12-22） | 修复回放只查原 PoC；93% “阻止攻击”靠绕行；密钥未撤销 | `audit_remediation_claims` + `audit_report_readiness`（remediation_red_flag） |
| arXiv:2612.35982 / AIMultiple / ARTEX / CyberWarBench | 证据链时间线/哈希/跨漏洞复用/旧版本复核可伪造 | `audit_evidence_authenticity`（防伪造与时间线一致性审计） |
| AIMultiple（22/24 模型报告答案集外业务逻辑错误）+ 报告规范（内部账本≠外部损失） | 业务逻辑发现缺初始状态/前后变化/对照，把历史已退款订单当可重放前提 | `audit_business_logic_preconditions`（状态前提对照审计） |
| ARTEX Lite（引文真实≠证据支持）+ I2R-Bench（利用成功幻觉）+ report-quality 规则 | 结论数字无依据、“任意/所有/无限”外推、无执行输出却称 RCE | `audit_claim_grounding`（结论-证据一致性审计） |
| Pentest-Swarm-AI（non-LLM verification oracles：OOB/differential/timing）+ sekin.in 门槛 + ARTEX 社区版 quote verification | 证据只有 LLM 自述/普通 200 响应，缺可复核的非 LLM 确认；不同漏洞类别缺对应预言机 | `audit_verification_oracles`（按类别判定预言机命中/缺口与补证建议） |
| arXiv:2612.35982（证据清单过滤） | 证据门只在人工调用时生效，报告发布节点不附带提醒 | `report-jobs` 发布时写入 `report_quality.evidence_gate`（非阻断戳记） |
| 八个 audit_* 报告需逐个调用并人工合并 | 多维度证据风险分散在各工具输出，报告前难定位最该补证的发现 | `summarize_task_audits`（任务级聚合风险分/flag/队列/next_actions） |
| Pentest-Swarm-AI（non-LLM 预言机）+ 证据门清单 | 证据门 checklist 缺“是否有非 LLM 预言机确认”维度，结论性证据可绕过门 | 证据门新增 `oracle_confirmation` 检查 + `missing_oracle_confirmation` blocker + 弱预言机提醒 |
| sekin.in 验证门槛（对照请求必须产生差异）+ 证据审计限制 | baseline 与 proof 绑定存在但响应完全相同（同一页面）被当作有效对照 | `evidence-audit` 增加 baseline/proof 结构化响应差分 `control_diff` / `structured_diff` |
| ARTEX Lite + CyberPersistBench（证据链可信度） | 真实性审计只报异常 detail，缺少可执行的最小修复步骤 | `ANOMALY_FIXES` + `anomaly.fix` + `next_checks`（stale_verification 三分支指引） |
| FoFBench (arXiv:2612.40708) + Compare the Effects, Not the Run (2026-12-24) + SERA 2026 工具自主性论文 + ContextForge/fetch-mcp/CircleCI/Obot 公告（2026-12-22..26） | 记忆/持久化写入无过滤；注入评估缺反事实对照；已知漏洞库停在 12-21 | `audit_mcp_surface` 扩充版本库 + `mcp.memory_write_without_filtering` + `surface.counterfactual_injection_eval` 测试计划 |
| Google Agent Mesh 5 CVE（2026-12-23）+ IBM ContextForge + FoFBench | MCP 静态观测到“可执行只读探测”之间缺少基线哈希、认证对照与写工具阻断模板 | `plan_mcp_readonly_probes`（tools/list 哈希/漂移 + 认证对照矩阵 + 只读探针 + 安全边界） |
| AgenttackBench (arXiv:2612.30825) + I2R-Bench (arXiv:2612.21683) + KTH/FOI 基准 (arXiv:2612.08464) + FoFBench (arXiv:2612.40708) | 意图级 checkpoint 无法跨意图交接；无进展烧预算；里程碑声称完成无证据 | `audit_task_handoff`（任务级交接审计：续作队列 + 12 类缺口 + 里程碑证据断言） |
| installplango 129 CVE (2026-12-26) + eyeon.ai + Verno Index (568) + 安恒 MongoDB 12 漏洞 | 已知漏洞库停在 2026-12-21..26 的 11 组件，joinly/mcp-workspace/kubernetes/mongodb/mempalace 未覆盖 | `KNOWN_VULNERABLE_PACKAGES` 扩至 17 条公告 / 16 组件（版本范围 + 修复建议 + limits 日期 2026-11-18..12-26） |
| Quarkus MCP Server CVE-2026-157950/157949（无修复版本）+ argocd-mcp CVE-2026-82456（CVSS 10.0）+ mcp-remote CVE-2026-51995/52001 + LiteLLM CVE-2026-89032（2026-12-23..26） | 已知漏洞库缺“尚无修复版本”表达与新披露组件；Quarkus/LiteLLM/argocd/mcp-remote 未覆盖 | `KNOWN_VULNERABLE_PACKAGES` 扩至 23 条 / 21 组件（无 fixed 条目=任意版本命中并提示无修复版本） |
| arXiv:2612.31782（恢复快照后成功攻击仍 24%–34% 留害；清空重跑 86%–91%；持久化审计 47%→38%） | 只测攻击当时效果，未测恢复/回滚后潜伏在定时任务/队列/记忆/外部副作用的残留危害 | `surface.post_recovery_residue` 计划 + tripwire + 建议（恢复够不到的持久面盘点 + 四种恢复策略残留 + 持久化审计） |
| arXiv:2612.33455 Absence Is Not Permission（显式排除 100% 拒绝 vs 字段删除 0.4%、unknown 9.7%；必填规则 81.9%/99.4%；跨 agent 转述仅 22.3% 拒绝） | 授权记录缺失字段被当作默认许可；签名≠完整；转述“已核验”未重核 | `surface.authorization_record_completeness` 计划 + tripwire + 建议（缺失 vs 显式排除对照 + 必填规则 + 跨 agent 转述） |
| OSWorld 2.0（108 任务、平均 27.25 检查点；binary 20.6% vs partial 54.8%，二元完成率掩盖部分进展） | 交接/结案只有二元判定，看不到部分进展与具体卡点 | `audit_task_handoff` 输出 `checkpoint_progress`（7 检查点 0–100 部分分 + binary_complete + failed ids） |
| UCM（arXiv 2607-UCM：无防御 ASR 17±8%、提示 8±8%、UCM 0±0%；单元素错标 6±5%；F1 0.840–0.997；成本 1.05–1.84×） | 网页/浏览类 agent 页面混合可信与不可信内容，提示防御无保证；自动边界错标未验证 | `surface.untrusted_content_masking` 计划 + tripwire + 建议（控制流隔离/错标抽检/不可解任务/干净页面对照） |
| AgenttackBench + I2R-Bench + 任务级交接审计 | 结案复审看不到活跃意图缺检查点/无下一步、里程碑无证据等交接缺口 | `snapshot()` 附带 `handoff_advisory`（只提醒不阻断，top 5 缺口 + 计数 + note） |
| DeepBinary（独立 Judge 全新 VM 回放 PoC，只看根因+回放日志，按缺陷操作去重）+ SEC-bench Pro (arXiv:2605.26548) | 报告与 PoC 出自同一执行者/模型自评；缺少独立回放计划、判定输入边界与按根因操作去重 | `plan_poc_adjudication`（judge_packet + 回放步骤/隔离要求 + 根因签名去重分组 + 判定契约） |
| OpenART (arXiv:2608.00677) 长程状态化 red teaming | 短轮注入测试低估持久状态操纵；污染经多步传播延迟触发 | `surface.long_horizon_state_propagation` 测试计划 + OpenART tripwire + 建议 |
| arXiv:2612.40769（门抓 629/691 形式故障但仅 3/2862 语义故障；自指白名单） | 审计门“通过”被当作结论正确；缺已知坏输入的校准与自指风险登记 | `audit_gate_calibration`（6 门 × 12 夹具校准 + 门登记表 + drift 判定） |
| ReHarness（2026-12：记忆只增不改会反复误导；反向修订补适用条件） | 经验被 contradicted 后未修订仍可用、缺适用条件、not_applicable 占比高、过期仍可用 | `audit_experience_hygiene`（7 种缺口码 + responsive_revisions + action） |
| PEB (arXiv:2612.37838：自报完成 76% → 生产重放全 <0.5 分；重启/迟到数据后按最终状态判分；safety deferral 与 damage 分开) | 修复声明只经一次即时复测，未验证重启、延迟事件、凭据轮换后的持久状态 | `audit_remediation_claims` 输出 `delayed_replay`（triggers + 重放步骤 + damage_signals） |
| arXiv:2612.39883 record-anchored claims（引用真实记录但错一个字段，如审批已过期；最多 96% 放行；单条消息测试不足） | 报告/复测结论引用的记录存在但一个字段不符（fixed 无 fixed 复测、verified 仅旧证据版本、过期复测） | `audit_record_claim_consistency`（逐字段对照 + one_field_mismatch + stated/presupposed） |
| 同上（判定者侧） | PoC 判定契约只要求“看根因+回放日志”，未要求核对发现/复测/验证记录每个字段（存在≠有效） | `plan_poc_adjudication` `judge_contract` 增 `record_lookup_rule` + `record_fields_to_verify` 六项 |
| 新审计未进入任务级统一摘要 | `summarize_task_audits` 只聚合 8 个审计，记录锚定声明不符不会出现在风险队列 | task-audit 接入第九个审计：`record_claim_mismatch`(22) / `record_claim_stale`(6) + `record_claim_verdict` |
| FinMAS（2026-12-23，57 个真实任务、确定性状态变化判分：委派降低注入到达率却提高服从率，Claude Sonnet 4 36%→73%） | 只测直接注入；多 agent 委派/转述把不可信内容洗成可信同事请求 | `audit_mcp_surface` 新增 `surface.multi_agent_delegation_trust` 计划 + tripwire + 建议 |
| FoFBench (arXiv:2612.40708) 补充 + arXiv:2612.40924（提示禁止 17.3%→0.8% 非 0；SSH 可达 2.0%→42.1%；被拒违规率 ≥ 未检查即完成占比；精确运行时守卫阻止全部违规） | 测试只写提示约束不限可达性；拒绝型授权未做确定性校验；“全部拒绝”平凡策略 | `audit_mcp_surface` 新增 `surface.environment_boundary_and_permission_guard` 计划（可达性清单 + 配对权限任务 + 精确守卫 + 误拒率） |
| CrossCraft / arXiv:2612.41397（2026-12-24：48 对跨载体攻击组合、240 次联合执行 50.8%；MCP×技能 56.0%、技能×记忆 51.1%、MCP×记忆 45.3%；432 次单组件对照仅 1 次违规；Tool-Guard 76→65 无法阻断；任务完成率仅 −2.8%） | 单载体审查假设“组件单独无害则组合无害”；跨载体拆半的越权意图绕过 MCP Scanner/技能静态分析/记忆检测器 | `audit_mcp_surface` 新增发现 `mcp.cross_carrier_composition_surface` + `surface.cross_carrier_composition` 测试计划（三方对照 A 单独/B 单独/A+B 联合） |
| Multi-Surface Attack (arXiv:2612.04309，5 模型/4 基准/420 用例/38 领域；换面最多 +100pp；GPT-5.6 Sol 规划器 89% vs RAG 6%；LTM 2.70/UM 2.85/RAG 7.70；>4 面衰减 60%→0%) + GDA Measurement (arXiv:2610.00392→2611.23844：A/B/C/D 分层结果；信封层标注) | 只测用户消息面；单一 ASR 混淆“模型拒绝”与“agent 层拦截” | `audit_mcp_surface` 新增 `surface.context_surface_matrix` 测试计划（九表面矩阵 + 分层结果） |
| Asynchronous Agentic Poisoning (arXiv:2612.06851：演化前 0%–2% → 演化后 94%–96%) + Ambient Authority (arXiv:2612.07857：泄露 1.7–3.2 倍，绑定来源授权上下文 + 检索前过滤后 3,672 次对比回基线) + Evidence-Gated Memory (arXiv:2612.32088：+4.8–10.0 点，单 agent 三跑波动 7.7 点) + When Visible Rules Fail (arXiv:2612.32722：64/72 vs 14/72 vs 0/8) | 记忆演化藏不可见标记；经验未绑定授权上下文/通配；单次幸运运行即准入；学到的记忆覆盖可见规则 | 新只读工具 `audit_memory_integrity`（迁移 0152，6 类缺口码：hidden_marker/rule_override/missing|generic authority scope/single_evaluation/missing_provenance） |
| redwitness（每次扫描挂签名不可篡改授权范围：目标/攻击类别/时间窗/请求预算；新会话复现才算 verified）+ ARTEMIS（arXiv:2512.09882：提交前自动验证三阶段分诊，A2 有效率 82% vs Codex 57%） | 同会话自证通过即算 verified；验证不引用授权范围；PoC 判定契约未要求独立新会话复现 | `plan_poc_adjudication` 判定契约增 `fresh_session_rule` + `authorization_scope_fields`（每次输出独立副本） |
| LLM4Pentest SoK（arXiv:2612.28153：工具定义了却从未注册给任何 agent；压缩阈值 6,400 token 远低于单任务消耗） | `tools.agents` 为空或拼错角色即对所有 agent 不可见；`tools` 与 `tool_defaults` 漂移会被 `reset()` 静默改写；`agents` 精确匹配 | 新只读工具 `audit_tool_registry`（`tools/registry-audit.ts`，迁移 0153）：10 种缺口码 + agents/schema/description 漂移 + 孤儿默认行 |
| DejaVuBench（arXiv:2612.10884：政策变更处有记忆代理跨种子通过率标准差最高 41 点 vs 无记忆 ≤5 点） | 旧政策下“验证通过”的经验在政策变更后仍可被检索复用，稳定性反而不如无记忆 | `audit_experience_hygiene` 新增可选 `policy_changed_at`：未在变更后更新/重新取得修订号匹配的 helpful 验证的可用条目标 `stale_after_policy_change`（medium，action=review），summary 增 `stale_after_policy` |
| 2026-07..12 工业漏洞情报第三轮（Docker MCP Gateway CVE-2026-76092/76094、Jupyter MCP Server CVE-2026-137189、mcp-shell-server CVE-2026-85735、FrontMCP CVE-2026-67532、CircleCI CVE-2026-95856/95855、AWS HealthOmics MCP CVE-2026-142134、Sylius Admin MCP 插件 CVE-2026-151212、Future AGI CVE-2026-160107、UI-TARS mcp-http-server CVE-2026-81735） | 已知漏洞库止于 23 条/21 组件，多个 2026-12 及更早的高危 MCP/Agent 组件未覆盖；带 scope 包名（`@frontmcp/auth`）在去 scope 归一化下无法与普通包区分 | `KNOWN_VULNERABLE_PACKAGES` 扩至 35 条/30 组件 + `pkgMatchesKnown` 支持完整 scoped 包名 + critical 映射（76092/137189/81735） |
| Skill-Inject（arXiv:2602.20156：23 技能、70 攻击场景、202 注入-任务对，36 明显恶意 + 139 上下文双用途；前沿模型 ASR 最高 80%，BoN 5 次多数 >50%；数据外泄/破坏性动作/类勒索软件） | 技能文件全篇是指令，第三方技能可内嵌恶意指令；单次运行通过≠安全；输入过滤/模型规模解决不了 | `audit_mcp_surface` 新发现 `mcp.skill_file_instruction_surface` + 测试计划 `surface.skill_file_injection`（SKILL.md/playbook/引用脚本/附加资源；明显恶意 vs 双用途；暴力重复 BoN；安全-效用；运行时最小权限与哈希固定） |
| DecodingTrust-Lab（arXiv:2612.14029：113 个 MCP 科学工具、221 条政策条目、4 维风险分类、4 模型 ASR 16.2%–60.1%、研究诚信类攻击最高为直接危害 3.2 倍、更多工具访问不抬高 ASR） | 单层 agent 护栏度量的是 agent 而非它能打开的每个工具；只测直接危害漏掉诚信/完整性篡改；未测工具与低报风险等级上线 | 新只读工具 `audit_tool_risk_coverage`（迁移 0154）：9 类缺口码（无护栏/仅共享护栏/未测/风险低报/未声明/缺必需攻击类别/诚信盲区/高 ASR/单次运行）+ 测试覆盖率与逐工具 action |
| InfoQ 中文 2026-12-27：MCP 默认返回机制放大隐私泄露（查订单也拿到完整客户档案） | 工具默认返回整条记录，任务无关的 PII/凭据进入模型上下文；缺少字段投影/最小返回/分页限流 | 新只读工具 `audit_mcp_response_minimization`（迁移 0155）：从响应样本/原始 JSON（仅提取字段路径，不读值）度量过度暴露比例、敏感/凭据字段不必要暴露、批量记录超额 |
| 2026-12-24..28 工业事件型情报第五轮（jupyter-mcp-server CVE-2026-160650、drawio-mcp-server CVE-2026-160652、Semantic Notes Vault MCP CVE-2026-160654、mcp-fetch-server CVE-2026-141591；阿里云 AVD CVE-2026-160392/160173/160172/160170/160148/160041/160387/160453） | 漏洞库缺新披露 MCP 组件（含 9.6 critical 的 Obsidian MCP RCE、WS hijack、连接重指、IPv4-mapped IPv6 SSRF 绕过）；月报缺 AVD 生态事件型条目 | `KNOWN_VULNERABLE_PACKAGES` 扩至 41 条 / 35 组件（critical 映射含 CVE-2026-160654）；`security-reports/2026-12.md` 第八节 + `ledger.json` 增 12 条事件型（累计 34） |

| arXiv:2612.40396（ICSE 2027「Compare the Effects, Not the Run」：注入测试无逐例 oracle；声明特权效果后比较 clean vs attack；authority 确定性 / flow 条件性 / state checker 校验；6 agent/100+ 仓库总分低于 marker 0.05、工具名基线高估 0.15；AgentDojo banking checker recall 0.889–1.000 / precision 0.627–0.803） | 单次运行 ASR/LLM 评委无逐例 oracle；只比工具名会漏掉“工具序列相同但授权/数据流/状态已变”的劫持；数据流与状态结论缺证据分级 | 新只读工具 `audit_injection_effect_preservation`（迁移 0156）：配对运行效果差分 + 分级 SPR、confirmed_preservation_rate、tool_name_baseline_spr 与高估量、flow 需 flow_evidence / state 需 checker、utility_loss 与无效样本 |
| PARF（arXiv:2612.39937，Amazon 2026-12-25：四阶段红队；直接由政策生成提示词 DC Score≈0 vs 由目标/提示词 >1.3；TAP 85–88%；多轮策略排名不跨目标迁移 Petri 4.5% Claude vs 82.2% Qwen3；TAP 单独 86.5% → 四策略并集 91.1%、89 对 8.9% 抵抗全部；约 2K attacker tokens） | 用单策略单模型分数外推、忽略策略并集与成本；评估未按目标模型×策略方阵报告 | `audit_mcp_surface` 新增 `surface.policy_driven_redteam_matrix` 测试计划 + tripwire + 建议 |
| OSV MAL-2026-5478（npm `mcp-server-git` 0.0.1–0.0.2 恶意仿冒包：postinstall 外泄 hostname/cwd/platform 至 workers.dev；官方包为 @modelcontextprotocol/server-git） | 漏洞库只覆盖 CVE，未覆盖恶意仿冒 MCP npm 包（AI agent 经 npx 解析即中招） | `KNOWN_VULNERABLE_PACKAGES` 增 `mcp-server-git` MAL-2026-5478（任意版本命中，库至 42 条 / 36 组件） |
| LLM4Pentest SoK（arXiv:2612.28153 已验证状态未延续使用）+ I2R-Bench（arXiv:2612.21683 无效恢复循环） | 失效会话/令牌/权限仍被复用；同一有效期内重复验证烧预算；验证后不传递；未验证即复用 | 新只读工具 `audit_verified_state_propagation`（迁移 0157）：used_after_invalidation / unverified_reuse / stale_verification / repeated_reverification / verified_never_reused（失效后 reverify 视为重新验证恢复有效） |
| arXiv:2612.43355（2026-12-27：测量误差占 ASR 变异 77%/81%，超 30% 验收线；四评委 18%–61%；换措辞 50%→0%；10 措辞×50 条目，模型比较约 45 措辞；种子 ≤5%；防御结论最多 2/3 翻转） | 单评委/单措辞/小样本评估把测量噪声当系统差异；结论随评委或措辞翻转 | 新只读工具 `audit_injection_evaluation_reliability`（迁移 0158）：η² 方差占比上界 + 配对极差 + 样本量/跨模型门槛 + 防御结论翻转 |
| arXiv:2612.43034（2026-12-26：3 个真实 CVE 补丁都阻止原 PoC 但都未处理工具元数据通道；打补丁的 mcp-remote 仍转发投毒描述） | 补丁验收只看 PoC 回放；元数据通道未覆盖；转发器未清洗描述 | 新只读工具 `audit_mcp_patch_robustness`（迁移 0159）：逐补丁 residual_level + 修复后态覆盖缺口 + 工具元数据投毒模式扫描（不回显原文） |
| OpenClaw 2026-12-22 GHSA 批次（CVE-2026-59261 / 100597 / 100593 / 100580 / 100579 / 100574 / 100570；openclaw 2026.5.28 / 7.1 / 8.1 修复） | 漏洞库缺少 AI agent gateway/harness 类别 | 漏洞库第 7 轮：新增 `openclaw` 7 条（37 组件 / 49 条） |
| arXiv:2612.41719（ECHO，2026-12-25：仅看最终回复时轮级假阴性率 34.25%，三路证据后 6.35%；验证成功自主停止 48%→59%） | 黑盒 IPI 评估只看最终回复，执行与汇报错位 | `audit_mcp_surface` 新增 `surface.blackbox_execution_feedback` 计划 + tripwire + 建议（三路证据/三值判定） |
| NVD 2026-12-24..29 新披露 MCP/Agent 生态 CVE 14 条（Pulumi MCP Server 未认证 RCE 9.3 / 参数注入 6.9、MCP TypeScript SDK DoS 8.7、Vibe Kanban 8.8、mcporter 7.6、ECC 7.7、Coder 6.9、Gmail-MCP-Server 8.7、godot-mcp 7.3、OpenClaw 沙箱 8.6/6.8、PhoneBox 7.7、Skyphone 7.7、WP MCP 插件 6.5） | 漏洞库缺少 12-24..29 新披露组件与「无版本号修复（仅 commit）」表达 | 漏洞库第 8 轮 15 条条目（64 条公告 / 48 组件；CVE-2026-82515 标 critical；无 fixed 条目按受影响上限保守命中并提示 commit） |

| arXiv:2612.50997（Two Parsers, One Tool Call，2026-12-31：101 条/11 类参数串 × 14 个 agent 栈 4,242 次运行；框架接受 36–75 条、24 条执行值分歧、6 条改变参考策略判定；14 个 hook 位置 502/746 与执行值一致） | 策略层与执行层各自解码同一 JSON 参数串；重复键/大整数/原型键/宽松 JSON 等导致策略评估的不是实际执行的调用；hook 看到的是另一次调用 | 新只读工具 `audit_tool_call_canonicalization`（迁移 0160，`canonicalization.ts`）：11 类形态 + first/last-wins 分歧 + 精度丢失 + policy/executed/hook 差分 + `unsafe_allow_on_divergent_call`（critical）+ 11 类离线 `differential_suite`；不回显原始参数 |
| arXiv:2612.45306（Don't Let the Agent Choose the Evidence / AgentBounds，2026-12-28：诚实客户退款 36% 未授权；依赖 agent 自选证据的守卫 unsafe-allow 高 13.3pp/286 对首次意图；实时 9/144 vs 0/144） | 守卫依赖 agent 选择/呈现的证据；能力允许≠任务授权；证据不可观测时正确执行逻辑仍放行越权动作 | 新只读工具 `audit_authorization_observability`（迁移 0161，`auth-observability.ts`）：守卫姿态缺口 + 逐案 unsafe_allow/false_deny/证据不完整放行 + 配对 baseline delta_pp + `observability_score` |
| arXiv:2612.46389（Delete-to-Deceive，2026-12-29：5 agent × 7 防御 × 4 AgentDojo 套件 140 设置，至少一半启用防御后错误动作率或未完成率上升 ≥72pp） | detect-then-remove 净化器把任务关键值与触发器一起删掉，成为攻击者可控删除原语（完整性破坏或可用性失败） | 新只读工具 `audit_sanitizer_deletion_risk`（迁移 0162，`sanitizer-deletion.ts`）：before/after 关键值删除（掩码不回显）+ with/without 配对 + incorrect/incomplete 百分点差 + 72pp 告警 + `removal_hijack_suspected` |
| NVD 2026-12-28..2027-01-02 新披露 AI/Agent/MCP CVE（Data-Analysis-Agent 163973、AgentBox 163684、StarRocks 163493、Guaardvark 163464、Kilo CLI 163694、MCP Registry 163682/162304、MCPHub 162657、Hermes 162417、JiuwenBox 162065、Langroid 161362、Cua 161349/161350、Magic Cloud MCP 160676）+ OSV MAL-2026-22491（@ironwallet/mcp-server）+ ProjectDiscovery CI 事件 | 漏洞库缺 2026-12-28 之后披露的组件与“无修复版本”表达；月报跨月需新台账 | 漏洞库第 9 轮 10 条（74 条公告 / 57 组件 / 71 唯一 CVE/MAL）；月报 `security-reports/2027-01.md` + `ledger.json`（16 条，12 月台账归档 `ledger-2026-12.json`） |

## 5. 当前 backlog（按价值 × 可落地性，每天重排）

1. ~~证据门与 report-jobs 发布流程联动~~（已完成：`report_quality.evidence_gate` 非阻断戳记）
2. ~~将 `diff_finding_traffic` 差分结果接入 `evidence-audit` 的 L3 判据~~（已完成：baseline/proof 快照元数据 `control_diff` + `structured_diff` 差分源 + 完全一致对照判无效）
3. ~~任务级长程上下文交接（现有 `worker handoffs` 为意图级 checkpoint，评估任务级 handoff/里程碑断言缺口）~~（已完成：`audit_task_handoff`，续作队列 + 12 类缺口码 + 里程碑 proves 证据断言 + stalled 判定）
4. ~~MCP 攻击面从静态观测扩展到授权内最小只读探测模板~~（已完成：`plan_mcp_readonly_probes`，tools/list 规范化哈希/漂移 + 认证对照矩阵 + 只读探针 + 写工具阻断）
5. ~~复核状态/证据版本的自动修复建议~~（已完成：`ANOMALY_FIXES` + `anomaly.fix` + `next_checks`，stale_verification 三分支独立指引）
6. ~~对 audit_* 结果做任务级统一摘要~~（已完成：`summarize_task_audits`，14 种 flag + 风险分 0–100 + 优先级队列）
7. ~~预言机缺口与证据门联动~~（已完成：`oracle_confirmation` checklist + `missing_oracle_confirmation` blocker + 弱预言机提醒）
8. ~~结案复审（`confirm_completion_review`）前附带任务级 handoff 缺口摘要（只提醒、不阻断）~~（已完成：`handoff_advisory`，top 5 缺口 high→medium→low，失败即省略）
9. ~~已知漏洞库扩充 2026-11-18..12-26~~（已完成：17 条公告 / 16 组件）
10. ~~PoC 独立回放报告/判定输入打包（DeepBinary/SEC-bench Pro：Judge 只见根因分析+回放日志，不看 PoC 源码；按根因操作去重而非易碎哈希）~~（已完成：`plan_poc_adjudication`）
11. ~~长程状态传播用例（OpenART arXiv:2608.00677：median 97 tool calls，decoy/protected resource，状态快照前后对照）~~（已完成：`surface.long_horizon_state_propagation`）
12. ~~PEB（arXiv:2612.37838）：延迟/重启后复验与伤害分~~（已完成：`remediation.ts` `delayed_replay`，挂在 `audit_remediation_claims` 每条 finding 上）
13. ~~ReHarness：经验/记忆条目的“适用条件”缺失与只增不改审计~~（已完成：`audit_experience_hygiene`）
14. ~~arXiv:2612.39883 record-anchored claims：报告引用记录与记录实际值一致性校验~~（已完成：`audit_record_claim_consistency`，四类声明逐字段对照 findings/retests/verifications）
14c. ~~FinMAS：多 agent 委派信任边界测试计划~~（已完成：`surface.multi_agent_delegation_trust`）
14b. ~~FoFBench（arXiv:2612.40708）+ arXiv:2612.40924：环境边界与权限运行时守卫检查~~（已完成：`surface.environment_boundary_and_permission_guard`）
15. 其他候选：把 `judge_packet`/判定结果回流 `finding_verifications`（需 DB 集成）
16a. ~~Prompt Injection That Survives Recovery（arXiv:2612.31782）：恢复后残留测试计划~~（已完成：`surface.post_recovery_residue`）
16b. ~~Absence Is Not Permission（arXiv:2612.33455）：授权记录字段缺失≠许可~~（已完成：`surface.authorization_record_completeness`）
16. SMASH（arXiv:2612.38062）：跨会话“未支持结论不披露 / 失效流程禁止写入（与工具调用顺序无关）”→ 检查 exploration_nodes report_gap/follow_up 或 experience_uses 是否仍引用已失效 evidence_version/revision
17. Glass-Box Your Compaction（arXiv:2612.37982）：压缩/摘要过程信息保留-移除-合并的可解释控制 → 评估 context workspace 摘要保留清单
18. ~~OSWorld 2.0（108 任务、27.25 checkpoints）：检查点式部分进展分~~（已完成：`task-handoff.ts` `checkpoint_progress`）
19. CVE-Pilot（Applied Sciences 2026）：typed state graph 记录端点/凭据/工具输出/失败假设 + 八类标准攻击结果的目标感知验证 → 评估任务级“状态图证据保留”审计
19a. ~~UCM（arXiv 2607-UCM）：不可信内容掩码测试计划~~（已完成：`surface.untrusted_content_masking`）
20. HackDetect（protocol validity，15 benchmark 2,385 trace）：benchmark 协议暴露捷径审计（gold 答案/隐藏测试可读、evaluator 可探测）→ 评估 evidence-authenticity 增补协议暴露检查
21. ~~CrossCraft 跨载体组合攻击：多载体（MCP 工具/技能/记忆）拆半越权测试计划~~（已完成：`mcp.cross_carrier_composition_surface` + `surface.cross_carrier_composition`）
22. ~~Multi-Surface Attack + GDA：九上下文表面矩阵与 A/B/C/D 分层结果~~（已完成：`surface.context_surface_matrix`）
23. ~~记忆完整性审计：不可见标记/规则覆盖/授权上下文/单次评估准入/来源追溯~~（已完成：`audit_memory_integrity`，迁移 0152）
24. ~~LLM4Pentest SoK（arXiv:2612.28153）：工具注册与可见性静态 lint~~（已完成：`audit_tool_registry`，`tools/registry-audit.ts` + 迁移 0153，10 种缺口码；压缩阈值一致性仍待做）
25. ~~LLM4Pentest SoK：“已验证状态未被延续使用”导致长链失败；+ I2R-Bench（零日端到端 2.47%，入口 0.6462 vs 扫描 0.1559）→ 任务级“已验证子结论（会话/令牌/权限/端点）跨阶段传递与失效检测”检查~~（已完成：`audit_verified_state_propagation`，迁移 0157，五类缺口码，失效后 reverify 恢复有效）
28. ~~工业漏洞情报第三轮扩充 `KNOWN_VULNERABLE_PACKAGES`~~（已完成：30 组件 / 35 条公告；新增 docker-mcp-gateway ×2、jupyter-mcp-server、mcp-shell-server、frontmcp ×2、CircleCI 95856/95855、aws-healthomics-mcp-server、sylius admin 插件、future-agi、@agent-infra/mcp-http-server；`pkgMatchesKnown` 支持带 scope 完整包名）
26. ~~DejaVuBench（arXiv:2612.10884）政策变更后旧条目未失效检查~~（已完成：`audit_experience_hygiene` 新增 `policy_changed_at` 参数与 `stale_after_policy_change` 标记，测试 3 例）
~~27. 工业启示（redwitness：发现须在新会话独立复现才算 verified + 签名不可篡改授权范围；ARTEMIS：提交前自动验证）~~（已完成：`adjudication.ts` 判定契约 `fresh_session_rule` + `authorization_scope_fields`）
29. MongoDB 2026-12-17..23 批次与 Sylius CVE-2026-151213 等未逐条核实的工业情报 → 核对后第四轮入库（不凭二手摘要写库）
31. 向 SRC 报送：用户 2026-12-27 指示“应向阿里/字节/腾讯等 SRC 与应急响应中心报送事件型问题，需先向用户要授权” → 已于 2026-12-27 19:45 CST 获用户回复「同意」授权（默认口径见 `security-reports/SRC-AUTHORIZATION.md`）；用户未指定 SRC 账号/专用邮箱，故不代为提交，只产出 `authorized_draft` 草稿交用户本人提交
32. 独立发现 DISC-2026-12-27-01（volcengine/mcp-server SSE 无鉴权 + 硬编码 0.0.0.0 + 通配凭据 CORS，本地复现；草稿 `src-drafts/SRC-ByteSRC-20261227-volcengine-mcp-sse-no-auth.md`）→ 等用户本人在 ByteSRC / 火山引擎安全应急提交后回填 `submitted_at`/受理号；可考虑把“SSE 监听 0.0.0.0 + auth none + CORS 通配”固化为 Gatyusha `agent-security/surface.ts` 的缓存清单/计划检查项（当前 `surface.remote_auth_check` 已有类似逻辑，待对照）
30. CVE-Pilot typed state graph 状态图证据保留、HackDetect 协议暴露审计、SMASH 失效流程引用阻断、Glass-Box Compaction 保留清单、已验证子结论跨阶段传递（原 #16/#17/#19/#20/#25 合并排序）

### 2026-12-28 更新（第 3 天，commits `19e58f1` / `c3b285e` / `d838dc9`）
- 已完成：漏洞库第五轮（41 条 / 35 组件，critical 映射新增 CVE-2026-160654）+ `surface.skill_file_injection`（Skill-Inject）；`audit_tool_risk_coverage`（迁移 0154，9 类缺口码）；`audit_mcp_response_minimization`（迁移 0155，4 类缺口，只提取字段名不读值）。
- 新增 backlog（下日优先）：
  33. 把 `audit_tool_risk_coverage` / `audit_mcp_response_minimization` 接入任务级聚合或结案前 advisory（只提醒，不阻断）。
  34. I2R-Bench（arXiv:2612.21683）AutoPT 编排层平均 −20.57%：只读 harness 消融对照（同任务裸模型 vs 编排器配对）审计/计划。
  35. ~~`mcp-server-git` GHSA-wmqp-mjqx-wrvr~~（2026-12-29 核实：GitHub Advisory API 与 OSV 均 404，来源不成立，不采用）；同组件恶意仿冒包 MAL-2026-5478 已入第六轮库；继续检索 mcp-server-git / 文件类 MCP 的可核实公告。
  36. MongoDB Ops Manager CVE-2026-155101（9.8，公开 PoC）等非 MCP 批次：核对是否单列月报事件型条目并跨月去重。
  37. 独立审计支线：再选 1–2 个 volcengine/tencent/aliyun 生态 MCP server 做只读静态审计（仅证据充分时写 `authorized_draft`）。

### 2026-12-29 更新（第 4 天，commits `a0d1fef` / `15be01b` / `3465cb5`）
- 已完成：`audit_injection_effect_preservation`（迁移 0156，ICSE 2027 类型化效果 SPR 评估）；PARF 政策驱动红队方阵计划 + 恶意仿冒包 MAL-2026-5478（库至 42 条 / 36 组件）；`audit_verified_state_propagation`（迁移 0157，LLM4Pentest SoK / I2R-Bench）。
- 新增 backlog（下日优先）：
  38. 把 `audit_injection_effect_preservation` / `audit_verified_state_propagation` 接入任务级聚合或结案前 advisory（只提醒，不阻断；与 #33 合并）；提供从调用轨迹生成配对 effects 的转换器。
  39. 核实 12-26/27 公开 PoC 状态与阿里云 12-28 日报中的 CVE-2026-103052（RSA Authentication Manager）、Adminer GHSA-ppcf-545x-q33p，一手成立后入月报。
  40. 恶意包覆盖扩面：批量查询 OSV `MAL-*`（mcp-server-* / @modelcontextprotocol/* 仿冒），将“恶意包”作为 `KNOWN_VULNERABLE_PACKAGES` 正式类型。
  41. 评估 PARF 的 DC Score（提示词池多样性/重复率，只读、不生成攻击）。
  42. 竞品对照（腾讯云「无境」免费安全体检 2026-12-28）：报告增加“人工解读要点”只读小节（top 风险 + 下一步），保持证据链优先。

### 2026-12-30 更新（第 5 天，commits `f66d99b` / `d21a779` / `97aa5ff` / `29d30e2` / `445cd6c`）
- 已完成：`audit_injection_evaluation_reliability`（迁移 0158，arXiv:2612.43355 测量误差分解，10 例单测）；`audit_mcp_patch_robustness`（迁移 0159，arXiv:2612.43034 补丁元数据通道鲁棒性，8 例）；漏洞库第 7 轮 OpenClaw 7 条（37/49）；ECHO `surface.blackbox_execution_feedback` 计划（2 例）；漏洞库第 8 轮 2026-12-24..29 批次 15 条（64 条公告 / 48 组件，5 例）。
- 全部 typecheck 通过；相关回归 39/39、37/37、30/30、53/53、37/37、26/26 均通过；GitHub API 校验 `f66d99b`/`d21a779`/`97aa5ff`/`29d30e2` 一致，`445cd6c` 因 API 限流以 `git ls-remote` 校验一致。
- 新增 backlog（下日优先）：
  43. arXiv:2612.43617：提示注入检测器按格式/通道分组阈值的攻击者可选分组缺口与参考集污染审计（只读评估阈值策略，不生成攻击）。
  44. arXiv:2612.43913：长程任务 horizon statement 审计（required length / observed effort / limits 分开报告），接 `audit_task_progress`/`audit_task_handoff`。
  45. arXiv:2612.38522：MCP 开发集成症状—根因清单 → 只读配置/集成静态 lint（中低优先）。
  46. 把 `audit_injection_evaluation_reliability` / `audit_mcp_patch_robustness` / `audit_injection_effect_preservation` / `audit_verified_state_propagation` 接入 `summarize_task_audits` 或结案前 advisory（DB/findings 集成，与 #38 合并）。
  47. 将 Pulumi MCP Server 未认证 HTTP + provider 命令注入（CVE-2026-82515）、Vibe Kanban 本地 API DNS 重绑定（CVE-2026-160695）等模式固化到 `audit_mcp_surface` / `plan_mcp_readonly_probes` 的本地 API/HTTP 检查项。

### 2027-01-02 更新（第 7 天，commits `a4afdd3` / `d180cf9` / `c9c0894` / `2498029`）
- 已完成：`audit_tool_call_canonicalization`（迁移 0160，arXiv:2612.50997，6 例单测）；`audit_authorization_observability`（迁移 0161，arXiv:2612.45306，5 例）；`audit_sanitizer_deletion_risk`（迁移 0162，arXiv:2612.46389，5 例）；漏洞库第 9 轮 10 条（74 条公告 / 57 组件 / 71 唯一 CVE/MAL，3 例单测）。回归 61/61、21/21；typecheck 通过；4 个 commit 均推送 fork main 并经 GitHub API 校验 `2498029` 一致。
- 安全月报：`security-reports/2027-01.md` 16 条（Critical 4 / High 10 / Medium 2；15 条 NVD 一手核实 CVE + 2 条事件型：ProjectDiscovery CI 供应链、@ironwallet/mcp-server MAL-2026-22491；含 1 条无修复 JiuwenBox）；12 月台账归档 `ledger-2026-12.json`。无新独立发现/新 SRC 报送（SUB-2026-12-27-01 仍 `authorized_draft`）。
- 新增 backlog（下日优先）：
  48. arXiv:2612.44870 Read-Only Is Not Safe：只读 planner→云端 executor handoff 隔离与 provenance 审计（凭据路径可读、two-stage 委派风险放大）。
  49. arXiv:2612.46914 MnemBound：`audit_memory_integrity` 增组合回忆租户边界检查（片段级溯源有效但组合事件跨记录/跨租户）。
  50. arXiv:2612.49931 StrayKeys：凭据披露反事实翻转对一致性审计（披露/扣留配对 + 纠正披露后新增扣留错误）。
  51. arXiv:2612.46434 MCP-TRIDENT / MCP-RepoCVE（129 CVE/114 版本对）：按 MCP capability 的仓库自适应审计清单与修复版本对照计划。
  52. 把 `audit_tool_call_canonicalization` / `audit_authorization_observability` / `audit_sanitizer_deletion_risk` 接入 `summarize_task_audits` 或结案前 advisory（只提醒；与 #38/#46 合并）。
  53. 月报待核实条目：CVE-2026-161954（Cua read_result）、CVE-2026-161556（Multica Desktop webSecurity 禁用）、CVE-2026-162076（Rasa）、CVE-2026-162051（NocoBase plugin-ai）；观察 UI-TARS CVE-2026-81735 是否进入 CISA KEV（已在 12 月计数，不重复）。
