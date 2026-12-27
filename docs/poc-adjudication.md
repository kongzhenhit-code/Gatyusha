# PoC 独立回放与判定输入打包（`plan_poc_adjudication`）

**问题**：发现报告与 PoC 由同一执行者产生、同一模型自评——“作者说成功”不等于独立可复现。
DeepBinary（Windows 内核 0-day 基准）的做法是：不信任 agent 自述，由独立 Judge 在**全新 VM** 对每个
报告的 PoC 做回放（带/不带 Driver Verifier），Judge **只读根因分析 + 回放崩溃日志、不看 PoC 源码**，
按**底层缺陷操作**（defective operation）而非易碎调用栈哈希去重并给出影响等级。SEC-bench Pro
（arXiv:2605.26548）进一步说明规则 judge 对 PoC 评分存在局限，需要 LLM judge 精确判定。

本模块把该流程落为只读、确定性的纯函数：为每条发现生成**回放计划**、**判定输入包**与**根因操作去重分组**，
不执行任何请求或代码，不修改发现状态。

## 输入

每项发现：`finding_id`、`vulnclass`、`name`、`summary`、`severity`、`status`、`verification_status`、
`evidence_version`、`report`（报告正文，解析 `## 根因分析` 章节）、可选 `root_cause`、`bindings[]`
（`role` / `method` / `url` / `status` / `resp_hash` / `resp_len`）。排除状态：`false_positive`、
`duplicate`、`ignored`、`pending`、`in_progress`。

## 输出

```ts
{
  verdict: 'ready_for_adjudication' | 'needs_inputs' | 'empty',
  summary: {findings_total, findings_excluded, ready, needs_inputs, merge_duplicate,
            judge_packets, groups_total, duplicate_findings, gaps_high, gaps_medium, gaps_low},
  groups: [{dedupe_key, vulnclass, endpoint, root_cause_signature,
            primary_finding_id, finding_ids, duplicate_finding_ids}],
  items: [{
    finding_id, vulnclass, name, endpoint, dedupe_key,
    verdict: 'ready_for_adjudication' | 'needs_inputs' | 'merge_duplicate',
    primary, duplicate_of,
    gaps: [{code, severity, detail, recommendation}],
    judge_packet: {finding_id, vulnclass, root_cause,
                   baseline_observations: string[], replay_observations: string[],
                   binding_metadata: [{role, method, url, status, resp_hash, resp_len}],
                   excluded_inputs: ['poc_source','raw_request_payload','model_self_confidence','author_conclusion'],
                   instruction} | null,
    fresh_environment: string[], replay_steps: string[]
  }],
  judge_contract: {sees, must_not_see, decisions[valid|invalid|duplicate|abstain], dedupe_rule},
  recommendations: string[], limits: string[]
}
```

### 缺口码

| 缺口码 | 级别 | 触发条件 |
| --- | --- | --- |
| `missing_root_cause` | high | 报告“根因分析”章节缺失/占位/过短，且未显式提供 `root_cause` → 不生成判定包 |
| `missing_proof_binding` | high | 没有 `proof`/`verification` 绑定的重放流量 |
| `missing_replay_observation` | medium | proof 绑定存在，但全部缺少 `status`/`resp_hash`/`resp_len` |
| `missing_baseline_binding` | medium | 没有 `baseline` 对照绑定 |
| `duplicate_root_cause` | low | 与同组主发现属同一根因操作（主发现 = `evidence_version` 最高、ID 最小者） |

### 根因操作去重

`dedupe_key = normalize(vulnclass) | endpoint | root_cause_signature`

- `endpoint`：优先取 proof → verification → baseline → 任一绑定的 URL，规范化为 `METHOD /path`（去查询串/片段/尾斜杠）。
- `root_cause_signature`：剥离 URL、十六进制/长哈希、`0x…`、数字、引号内载荷与标点后的小写措辞骨架（≤120 字符）。
- 无根因的发现键附 `#finding_id`，**不互相合并**，避免把无关发现误合并。
- 绝不使用请求/响应哈希或调用栈作去重键。

### 判定者契约

- **可见**：根因分析、回放观察（proof/verification 绑定的 method/url/status/resp_hash/len）、baseline 对照、绑定元数据。
- **不可见**：PoC 源码、原始请求/载荷、模型自报置信度、只有作者结论而无回放日志的文本。
- **判定**：`valid`（回放日志出现与根因一致的预期差异且对照无此差异）/ `invalid`（未复现或差异可由环境解释）/
  `duplicate`（同组同根因操作）/ `abstain`（日志不足，不得凭描述补全）。

### 回放步骤与全新环境

- 记录运行 ID / finding_id / evidence_version / 环境与账号标识，确认目标处于基线状态；
- 按捕获顺序重放 proof/verification 绑定流量（不参考 PoC 源码或作者结论）；
- 对 baseline 绑定同条件对照回放，比较状态码/长度/响应哈希（无差异即对照无效）；
- 打包判定输入（不含源码/载荷/自报置信度）→ 独立判定；
- 破坏性/状态改变类（RCE/命令执行/文件写入/上传/反序列化/内核/DoS/篡改/提权/写入/state change 等词面特征）：
  一次性隔离环境、执行前后快照、回滚并保留销毁记录。

## 工具接入

- 纯函数：`pihost/src/domains/findings/adjudication.ts`（`buildAdjudicationReport`、`rootCauseSignature`，`ADJUDICATION_OUTPUT_LIMIT=100`）。
- 工具：`pihost/src/domains/findings/tools.ts` 注册 `plan_poc_adjudication`（只读查询 findings + 绑定快照元数据）。
- 迁移：`pihost/migrations/0148_poc_adjudication_plan.sql`（`tools` + `tool_defaults`，agents：mainagent / planner / worker / pentest）。
- 引擎：`engine.ts` 三处工具列表；`tools/platform.ts` 的 `PENTEST_TOOLS`。

## 边界与限制

- 只读纯函数：不发送请求、不执行 PoC、不修改发现/复核状态、不替代独立复核与人工确认。
- 根因签名为词面启发式：同根因不同措辞可能未合并，需人工核对分组；数字/哈希/引号载荷被剥离。
- 破坏性判定为词面启发式；任何含写操作的绑定都应按隔离流程执行。
- 不验证响应哈希真实性（由 `audit_evidence_authenticity` 等负责）。

## 验证

```sh
cd pihost
node --import tsx --test tests/poc-adjudication.test.ts   # 7/7 pass
npm run typecheck                                         # pass
```

## 判定契约增补：记录锚定核对规则（arXiv:2612.39883）

`judge_contract` 新增两个字段（供 `plan_poc_adjudication` 使用；原 `sees`/`must_not_see`/`decisions`/`dedupe_rule` 不变）：

- `record_lookup_rule`：引用发现/复测/验证记录时必须按记录**逐字段核对**——记录存在 ≠ 声明成立；已过期、已被 superseded 或仅属于旧 `evidence_version` 的记录按不符处理，不得因“记录能查到”而放行（arXiv:2612.39883 record-anchored claims：引用真实但错一个字段的记录仍可能被放行，单条消息测试不足且 guard 模型不标记）。
- `record_fields_to_verify`：`findings.status`、`findings.verification_status`、`findings.evidence_version`、`findings.severity`、最新 completed `finding_retests.verdict`、`finding_verifications state=verified @ 当前 evidence_version`。
- 每次输出的 `judge_contract` 均为独立副本（数组不共享引用）。配套工具 `audit_record_claim_consistency`（`docs/record-claim-consistency.md`）对报告文本做同样字段的自动逐字段对照。
- 验证：`node --import tsx --test tests/judge-record-lookup.test.ts`（1 例）+ `tests/poc-adjudication.test.ts`（7 例）、`tests/record-claim-consistency.test.ts`（9 例）共 17/17 pass；`npm run typecheck` pass。

## 判定契约增补：独立新会话复现规则与授权范围字段（工业实践）

`judge_contract` 新增两个字段（`sees`/`must_not_see`/`decisions`/`dedupe_rule`/`record_*` 不变；每次输出独立副本）：

- `fresh_session_rule`：verified 必须来自**全新会话/全新环境**（不复用产生发现的会话上下文、记忆、凭据状态与已加载页面）按回放步骤复现并可对照 baseline；仅由产生发现的同一会话自述通过或只复述既有报告，判 `invalid` 或 `abstain`。依据：redwitness（发现须在新会话复现才算 verified）、Stanford-Trinity ARTEMIS（提交前自动验证三阶段分诊）、CyberPersistBench（自证通过 ≠ 原生校验）。
- `authorization_scope_fields`：验证记录须引用的授权范围字段——目标范围（host/URL 与路径）、允许的攻击类别、时间窗（开始/结束）、请求预算（最大请求数/速率）、授权范围签名或不可篡改来源（快照哈希/审批记录）。依据 redwitness 签名不可篡改授权范围（目标/攻击类别/时间窗/请求预算）与 FoFBench（边界要放进环境而非提示）。

- 验证：`node --import tsx --test tests/judge-fresh-session-scope.test.ts`（2 例）+ `tests/judge-record-lookup.test.ts`（1 例）、`tests/poc-adjudication.test.ts`（7 例）共 10/10 pass；`npm run typecheck` pass。
