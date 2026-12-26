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
| AgenttackBench (arXiv:2612.30825) | 干扰导致停滞、提前声称完成 | 进展/停滞感知收敛（backlog） |
| I2R-Bench (arXiv:2612.21683) | 利用成功幻觉、无效恢复循环 | 幻觉成功检测 + 停滞退出（backlog） |
| CyberPersistBench (arXiv:2609.36573) | 自证通过 ≠ 原生校验 | 验证成熟度阶梯（backlog） |
| KTH/FOI 人类基准 (arXiv:2612.08464) | 无进展仍烧预算 | 进展感知收敛/停止条件（backlog） |

## 5. 当前 backlog（按价值 × 可落地性，每天重排）

1. 进展感知收敛/停滞退出（AgenttackBench + KTH 24h no-progress + I2R 无效循环）
2. 验证成熟度阶梯（CyberPersistBench L1–L6）
3. baseline/proof 绑定流量的结构化响应差分
4. 长程上下文交接（CHAP 式 handoff）
5. AI Agent / MCP 攻击面测试 Skill（GaleOps 12-26：MCP/Tool/Agent CVE 98 条）
6. 报告发布前证据门提醒（与 report-quality/checkFindingReport 联动）
7. 业务状态前提对照清单（支付/退款/竞态）
