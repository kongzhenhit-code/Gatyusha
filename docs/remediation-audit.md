# `audit_remediation_claims` — 修复 / 复测结论审计

> 只读、确定性：审计已声称修复（`status=fixed` 或存在 `fixed` 复测）或已结案（`status=resolved`）的漏洞，区分**根因修复**与**临时缓解/绕行**，不修改漏洞/复测状态、不自动重开漏洞、不替代独立复测与人工复核。

## 依据（详见 `docs/research/2026-12-27.md` 第 10–11 节）

- **CyberWarBench**（Thoughtful Lab，2026-12-22 发布；8 个模拟企业网络、17 个开源应用、73 个合成漏洞、775 次攻击）：
  - 修复回放**只检查原来的概念验证是否再次成功**；
  - 报告称 **93% 的“阻止攻击”运行依赖绕行**，其中 **69% 只是把应用文件设为只读**；关闭注册入口不等于修好登录后的漏洞；
  - 帮助台漏洞在 83% 的攻击中被利用，却只在 5% 的防守运行中被修复；
  - 发现泄露的 SSH 私钥与口令后，没有撤销已泄露的密钥；
  - 结论：系统声称“已修复”不应被当作证据，必须由独立扫描器/第二套验证或人工复核确认。
- **AIMultiple 24-LLM 基准**（2026-12-26 快照）：报告结论须有证据支撑，否则只会放大误报。

## 判定

对每条在范围内漏洞读取：`status`、`verification_status`、`report`（修复/复测章节）、`report_quality.remediation` / `report_quality.retest`、复测记录（`status` / `verdict` / `summary` / `evidence` / `notes` / `finished_at`）。

- `verdict`：
  - `claim_conflict`：最新 completed 复测为 `reproduced`（fixed 之后又 reproduced 标记 `regression_after_fix`），与修复/结案声明冲突；
  - `unverified_fix`：无修复说明与复测文本，或无 completed 复测且未独立复核，或复测全部 `inconclusive`，或修复说明既无根因修复也无缓解措施（无法区分）；
  - `mitigation_only_risk`：检测到临时缓解/绕行指标但无任何根因修复依据；
  - `root_cause_verified`：检测到根因修复依据（根因说明/代码级修复、依赖升级到修复版本、代码变更引用）；若同时存在缓解措施仍给出警示。
- 缓解指标：`filesystem_readonly`（chmod a-w/只读挂载/chattr +i）、`feature_disabled`（关闭/下线注册、入口、功能、路由）、`edge_block`（WAF/防火墙/封禁/限流/签名规则）、`hide_remove_data`（删除数据/文件/日志）。
- 根因指标：`root_cause_explained`（根因、参数化/预编译/转义/鉴权校验等）、`dependency_patch`（升级依赖到修复版本）、`code_change_ref`（commit/PR/文件:行）。
- 其他信号：`secret_related` + 未见 `rotation_mentioned` → **secret_rotation_missing**；`single_path_replay`（仅重放原 PoC/同一路径，无不同路径/变体复测）；`independent_verified`（`verification_status=verified`）。
- `status=resolved` 仅表示“已处理”，不等同“已修复”，给 caution。

## 输出

- `summary`：范围内/声称/未声称/排除计数，四类 verdict 计数，`secret_rotation_missing`、`single_path_replay`、`regression_detected`、`returned`、`truncated`。
- `findings[]`（按 verdict 风险 → 严重度排序）：`claim_basis`、`verdict`、`retests` 统计、`indicators`、`reasons`、`cautions`、`next_checks`。
- `not_claimed[]`（未声称修复/结案）、`excluded[]`（误报/重复/忽略）、`recommendations[]`、`limits[]`。
- 每条 `findings[]` 附带 `delayed_replay`（见下节）。

## 延迟 / 重启重放计划（`delayed_replay`，PEB arXiv:2612.37838）

> 依据：PEB 生产工程基准（arXiv:2612.37838，2026-12-26）：41 个任务、自报完成 76%，在生产环境重放后全部 <0.5 分；重启与迟到数据后必须按**最终系统状态**判分；“安全暂缓”（未做破坏性操作）与“实际伤害”分开记录。一次即时复测通过不足以证明修复持久有效。

- 类型：`DelayedReplayPlan { required: true; triggers: string[]; steps: string[]; damage_signals: string[]; source: string }`，由纯函数 `buildDelayedReplayPlan(text)` 生成，`buildRemediationFinding` 对每条在范围漏洞（含 `unverified_fix`）附带。
- `triggers`：`restart` 恒在；按漏洞文本命中追加：
  - `delayed_events`（定时/cron/队列/异步/消息/事件/回调/缓存/TTL/会话/延迟）；
  - `credential_rotation`（密钥/口令/密码/凭据/secret/token/cookie/证书/私钥）；
  - `state_consistency`（数据库/数据表/迁移/状态/订单/库存/余额/账本/账户/权限表）。
- `steps`：4 条基础步骤（重启/重新部署后重放 proof；按命中 triggers 触发延迟条件后以最终状态判分；不同路径/身份复测；结果记录为新 retest，仅自报完成或仅一次即时检查不计分）+ `credential_rotation` 追加“撤销并轮换泄露凭据，用旧凭据验证失效” + `state_consistency` 追加“回放后核对关键行前后快照”。
- `damage_signals`：可用性下降/停机、数据丢失或状态不一致、重启或延迟事件后漏洞复现/旧凭据仍可用、相邻功能回归。
- 只读：不改变 verdict，仅作为 `findings[]` 的附加字段；`docs/research/2026-12-27.md` 第 31 节。

## 只读与边界

- 不修改任何漏洞状态/复测结果，不自动重开漏洞；输出仅为审计建议。
- 词面启发式：无法理解未写入文本的实际代码改动，无法确认复测是否真走了不同路径；需人工/独立复核确认。

## 接入

- 模块：`pihost/src/domains/findings/remediation.ts`
- 工具：`pihost/src/domains/findings/tools.ts` 注册 `audit_remediation_claims`
- 迁移：`pihost/migrations/0139_finding_remediation_audit.sql`（agents：mainagent / planner / worker / pentest）
- 引擎：`pihost/src/domains/tasks/engine.ts`（planner / wrap-up / worker）；`pihost/src/domains/tools/platform.ts`（`PENTEST_TOOLS`）

## 验证

```sh
cd pihost
node --import tsx --test tests/remediation-audit.test.ts tests/remediation-delayed-replay.test.ts   # 14/14 pass
npm run typecheck                                          # pass
```
