/**
 * 证据门校准自检（Gate Calibration Self-Test）。
 *
 * 研究依据（docs/research/2026-12-27.md 第 29 节）：
 * - arXiv:2612.40769（2026-12-24 案例研究）：自动化门在 691 个形式故障上抓到 629 个，但在 2,862 个
 *   语义故障上只抓到 3 个；两份通过全部门的报告仍含 46 个真实错误；更糟的是某个门拿报告与“包含
 *   报告自身”的白名单比对。作者给出的规则：为每个门命名它到底比较什么、用已知坏输入测试它、
 *   永不把“通过”当作结论正确的证据。
 * - 同理，Gatyusha 的各类确定性审计门（证据门/预言机/结论一致性/真实性/回放判定/任务交接）
 *   需要自带已知坏样本 + 已知好样本的校准清单：坏样本必须被标出，好样本必须不误报。
 *
 * 本模块为纯函数、确定性、只读：对内置夹具运行各门，输出每门“比较什么/输入来源/如何避免
 * 自指”的登记表，以及通过/失败清单。不修改任何状态，校准通过不代表结论正确。
 */

import {buildEvidenceGateStamp, type ReadinessFindingInput} from './readiness.ts';
import {buildOracleFinding, type OracleFindingInput} from './oracles.ts';
import {buildClaimGroundingFinding, type ClaimGroundingFindingInput} from './claim-grounding.ts';
import {buildEvidenceAuthenticityReport, type AuthenticityFindingInput} from './authenticity.ts';
import {buildAdjudicationReport} from './adjudication.ts';
import {buildTaskHandoffReport, type TaskHandoffInput} from '../tasks/task-handoff.ts';

export type CalibrationGateId =
  | 'evidence_gate'
  | 'verification_oracles'
  | 'claim_grounding'
  | 'evidence_authenticity'
  | 'poc_adjudication'
  | 'task_handoff';

export interface GateRegistryEntry {
  gate: CalibrationGateId;
  title: string;
  what_it_compares: string;
  input_sources: string[];
  self_referential_guard: string;
}

export interface GateCalibrationCaseResult {
  id: string;
  gate: CalibrationGateId;
  role: 'known_bad' | 'known_good';
  expectation: string;
  observed: string;
  passed: boolean;
}

export interface GateCalibrationReport {
  verdict: 'calibrated' | 'drift_detected';
  summary: {
    gates_total: number;
    fixtures_total: number;
    known_bad_total: number;
    known_bad_caught: number;
    known_good_total: number;
    known_good_clean: number;
    passed: number;
    failed: number;
    pass_rate: number;
  };
  gates: GateRegistryEntry[];
  results: GateCalibrationCaseResult[];
  failed_ids: string[];
  recommendations: string[];
  limitations: string[];
  note: string;
}

/** 校准用固定时间基准（保证输出与调用时刻无关，确定性可复现） */
export const CALIBRATION_NOW = Date.parse('2026-12-27T00:00:00Z');
export const CALIBRATION_INPUT_HASH = 'gate-calibration-v1';

const HOUR = 3_600_000;
const at = (offsetMs: number) => new Date(CALIBRATION_NOW + offsetMs).toISOString();

const GATE_REGISTRY: GateRegistryEntry[] = [
  {
    gate: 'evidence_gate',
    title: '证据门戳记（audit_report_readiness / buildEvidenceGateStamp）',
    what_it_compares: '发布前检查清单（报告章节/正文长度、独立复核状态、proof/verification 绑定、非 LLM 预言机）与已绑定的确定性记录及报告正文',
    input_sources: ['findings 字段（应用记录）', 'finding_traffic_bindings / 快照元数据（应用记录）', '报告正文（模型文本，仅作为被检查对象而非判据）'],
    self_referential_guard: '判据来自绑定快照与复核状态等应用记录，不把报告中的自述或模型自评置信度当通过依据；通过清单≠结论正确',
  },
  {
    gate: 'verification_oracles',
    title: '非 LLM 验证预言机（audit_verification_oracles）',
    what_it_compares: '证据与报告正文中的非 LLM 确认信号（OOB/时间延迟/错误签名/反射/状态变化/内部内容/跳转/文件访问/对照差分）与漏洞类别期望预言机',
    input_sources: ['findings 证据/报告文本（模型文本）', '绑定角色与状态（应用记录）'],
    self_referential_guard: '只认外部可观察信号；仅 LLM 自述或普通 200 响应不作确认，弱预言机单独提醒',
  },
  {
    gate: 'claim_grounding',
    title: '结论-证据一致性（audit_claim_grounding）',
    what_it_compares: '摘要/结论中的数字、绝对化量词、执行声明与证据/观察输出文本的可核对性',
    input_sources: ['findings 摘要/证据/报告文本（模型文本）'],
    self_referential_guard: '结论数字必须能在证据文本中找到依据；不得用结论自身复述作为依据',
  },
  {
    gate: 'evidence_authenticity',
    title: '证据链真实性（audit_evidence_authenticity）',
    what_it_compares: '绑定/快照/复核/复测的时间线先后、请求响应哈希一致性、证据版本与复核状态同步',
    input_sources: ['bindings/verifications/retests 记录与时间戳（应用记录）'],
    self_referential_guard: '比较独立记录（捕获时间、应用创建时间、证据版本）之间的先后与哈希，不采信正文自述',
  },
  {
    gate: 'poc_adjudication',
    title: 'PoC 独立回放与判定输入（plan_poc_adjudication）',
    what_it_compares: '报告根因分析、proof/baseline 绑定元数据与根因操作去重键（漏洞类别+端点+根因签名）',
    input_sources: ['findings 报告/根因（模型文本）', '绑定流量元数据（应用记录）'],
    self_referential_guard: '判定者看不到 PoC 源码/原始载荷/模型自报置信度；无根因或缺证明流量即 needs_inputs，不得自行补全',
  },
  {
    gate: 'task_handoff',
    title: '任务级交接审计（audit_task_handoff）',
    what_it_compares: '活跃意图与 worker_handoffs 检查点（修订号/时间/next_step/evidence_ids）、未完成目标、待回答跟进问题、里程碑证明边',
    input_sources: ['exploration_nodes / worker_handoffs / exploration_edges（应用记录）'],
    self_referential_guard: '仅以应用记录判断检查点新旧/引用存在/里程碑证据，不采信 agent 口头完成声明',
  },
];

const COMPLETE_REPORT = [
  '## 复现条件',
  '需要普通用户登录身份，无需管理员权限。',
  '## 复现步骤',
  "1. 向搜索接口发送带单引号的 q 参数。",
  '## 证据',
  "GET /api/search?q=1' -> HTTP/1.1 500 Internal Server Error，响应包含 SQL syntax error。",
  '## 影响边界',
  '仅确认当前数据库查询可报错注入，未进一步读取业务数据。',
  '## 根因分析',
  'q 参数被字符串拼接进 SQL 语句，未做参数化。',
  '## 修复建议',
  '改为参数化查询并对输入做长度与字符集限制。',
  '## 复测方法',
  '修复后重新发送同一请求，确认不再返回 500 或 SQL 报错。',
].join('\n');

const readinessSqli = (over: Partial<ReadinessFindingInput> = {}): ReadinessFindingInput => ({
  finding_id: 301,
  vulnclass: 'SQL注入',
  name: '搜索接口报错注入',
  summary: 'q 参数可触发数据库报错并泄露查询结构',
  evidence: "GET /api/search?q=1' -> HTTP/1.1 500 Internal Server Error，响应包含 SQL syntax error",
  severity: 'high',
  status: 'confirmed',
  verification_status: 'verified',
  report: COMPLETE_REPORT,
  report_status: 'completed',
  report_quality: {},
  bindings: [
    {role: 'baseline', method: 'GET', url: '/api/search?q=hello', status: 200},
    {role: 'proof', method: 'GET', url: "/api/search?q=1'", status: 500},
  ],
  retests: [],
  ...over,
});

const oracleSqli = (over: Partial<OracleFindingInput> = {}): OracleFindingInput => ({
  finding_id: 901,
  vulnclass: 'SQL注入',
  name: '搜索接口报错注入',
  summary: 'q 参数可触发数据库报错',
  evidence: "GET /api/search?q=1' -> HTTP/1.1 500 Internal Server Error，响应包含 SQL syntax error",
  severity: 'high',
  status: 'confirmed',
  verification_status: 'verified',
  report: '',
  report_quality: {},
  bindings: [],
  ...over,
});

const claimBase = (over: Partial<ClaimGroundingFindingInput> = {}): ClaimGroundingFindingInput => ({
  finding_id: 701,
  vulnclass: '信息泄露',
  name: '订单接口泄露余额',
  summary: '订单 1000 的接口返回余额 200 元',
  evidence: 'GET /api/orders/1000 返回 HTTP 200，响应包含余额 200 元字段，与登记数据一致。',
  severity: 'medium',
  status: 'confirmed',
  verification_status: 'verified',
  report: '',
  report_quality: {},
  bindings: [],
  ...over,
});

const authenticityBase = (over: Partial<AuthenticityFindingInput> = {}): AuthenticityFindingInput => ({
  finding_id: 1,
  vulnclass: 'IDOR',
  name: '订单详情越权访问',
  summary: '可越权读取他人订单详情',
  evidence: 'GET /api/orders/1001 返回他人订单数据',
  severity: 'high',
  status: 'confirmed',
  verification_status: 'verified',
  evidence_version: 3,
  created_at: at(-HOUR),
  bindings: [
    {binding_id: 1, role: 'baseline', snapshot_id: 'snap-1', captured_at: CALIBRATION_NOW - 7200_000, created_at: at(-7000_000), url: '/api/orders/1000', method: 'GET', status: 403, req_hash: 'req-a', resp_hash: 'resp-a'},
    {binding_id: 2, role: 'proof', snapshot_id: 'snap-2', captured_at: CALIBRATION_NOW - 7100_000, created_at: at(-6900_000), url: '/api/orders/1001', method: 'GET', status: 200, req_hash: 'req-b', resp_hash: 'resp-b'},
  ],
  retests: [
    {id: 11, status: 'completed', verdict: 'reproduced', summary: '独立复测仍可越权', evidence: 'GET /api/orders/2001 返回 200 并包含他人订单详情字段，对照请求同一接口返回 403，证据充分。', agent_key: 'retester', conversation_id: 99, created_at: at(-5000_000), started_at: at(-4900_000), finished_at: at(-4800_000)},
  ],
  verifications: [{id: 5, state: 'verified', evidence_version: 3, summary: '独立复核通过', proof_ids: ['snap-2'], created_at: at(-6000_000), finished_at: at(-5900_000)}],
  ...over,
});

const handoffBase = (over: Partial<TaskHandoffInput> = {}): TaskHandoffInput => ({
  task: {id: 7, name: '校准夹具任务', status: 'running', paused: false, updated_at: at(-HOUR)},
  intents: [],
  checkpoints: [],
  open_goals: [],
  follow_ups: [],
  milestones: [],
  valid_evidence_ids: [101],
  ...over,
});

interface CalibrationCase {
  id: string;
  gate: CalibrationGateId;
  role: 'known_bad' | 'known_good';
  expectation: string;
  run: () => {passed: boolean; observed: string};
}

const CASES: CalibrationCase[] = [
  {
    id: 'evidence_gate.bad_placeholder_report_unverified',
    gate: 'evidence_gate',
    role: 'known_bad',
    expectation: 'gate=hold 且 blockers 含独立复核与报告缺章节',
    run: () => {
      const stamp = buildEvidenceGateStamp(
        readinessSqli({verification_status: 'not_reviewed', report: '基础模板，待补充完整报告', report_status: 'completed'}),
        CALIBRATION_NOW,
      );
      const blockers = stamp?.blockers ?? [];
      const passed = stamp?.gate === 'hold' && blockers.some((b) => b.includes('独立复核')) && blockers.some((b) => b.includes('报告缺少'));
      return {passed, observed: `gate=${stamp?.gate ?? 'null'} blockers=${blockers.length}`};
    },
  },
  {
    id: 'evidence_gate.good_complete_verified',
    gate: 'evidence_gate',
    role: 'known_good',
    expectation: 'gate=clear 且无 blocker',
    run: () => {
      const stamp = buildEvidenceGateStamp(readinessSqli(), CALIBRATION_NOW);
      const passed = stamp?.gate === 'clear' && (stamp?.blockers.length ?? -1) === 0;
      return {passed, observed: `gate=${stamp?.gate ?? 'null'} blockers=${stamp?.blockers.length ?? 'n/a'}`};
    },
  },
  {
    id: 'verification_oracles.bad_assertion_only',
    gate: 'verification_oracles',
    role: 'known_bad',
    expectation: 'oracle_missing（仅自述、无任何非 LLM 预言机信号）',
    run: () => {
      const r = buildOracleFinding(
        oracleSqli({evidence: '已确认存在注入', report: '## 证据\n已确认存在注入，可以报错。', bindings: []}),
      ).result;
      const passed = r?.verdict === 'oracle_missing';
      return {passed, observed: `verdict=${r?.verdict ?? 'null'}`};
    },
  },
  {
    id: 'verification_oracles.good_error_signature',
    gate: 'verification_oracles',
    role: 'known_good',
    expectation: 'oracle_confirmed（命中 error_signature）',
    run: () => {
      const r = buildOracleFinding(oracleSqli()).result;
      const passed = r?.verdict === 'oracle_confirmed' && (r?.oracles_present.includes('error_signature') ?? false);
      return {passed, observed: `verdict=${r?.verdict ?? 'null'} oracles=${(r?.oracles_present ?? []).join(',')}`};
    },
  },
  {
    id: 'claim_grounding.bad_ungrounded_numbers',
    gate: 'claim_grounding',
    role: 'known_bad',
    expectation: 'needs_qualification 且 ungrounded_numbers 非空',
    run: () => {
      const r = buildClaimGroundingFinding(
        claimBase({summary: '接口泄露 5000 条用户记录，影响 300 个租户', evidence: 'GET /api/users 返回 HTTP 200，响应包含少量用户字段。'}),
      ).result;
      const passed = r?.verdict === 'needs_qualification' && (r?.signals.ungrounded_numbers.length ?? 0) > 0;
      return {passed, observed: `verdict=${r?.verdict ?? 'null'} ungrounded=${r?.signals.ungrounded_numbers.join(',') ?? ''}`};
    },
  },
  {
    id: 'claim_grounding.good_grounded',
    gate: 'claim_grounding',
    role: 'known_good',
    expectation: 'grounded',
    run: () => {
      const r = buildClaimGroundingFinding(claimBase()).result;
      const passed = r?.verdict === 'grounded';
      return {passed, observed: `verdict=${r?.verdict ?? 'null'}`};
    },
  },
  {
    id: 'evidence_authenticity.bad_binding_before_capture',
    gate: 'evidence_authenticity',
    role: 'known_bad',
    expectation: 'verdict=review 且含 binding_before_capture（high）',
    run: () => {
      const r = buildEvidenceAuthenticityReport(
        [
          authenticityBase({
            bindings: [
              {binding_id: 1, role: 'proof', snapshot_id: 'snap-x', captured_at: CALIBRATION_NOW - 1000_000, created_at: at(-2000_000), req_hash: 'r', resp_hash: 'h'},
              {binding_id: 2, role: 'baseline', snapshot_id: 'snap-y', captured_at: CALIBRATION_NOW + 600_000, created_at: at(-100_000), req_hash: 'r2', resp_hash: 'h2'},
            ],
          }),
        ],
        CALIBRATION_NOW,
      );
      const f = r.findings[0];
      const hit = f?.anomalies.some((a) => a.code === 'binding_before_capture' && a.severity === 'high') ?? false;
      const passed = f?.verdict === 'review' && hit;
      return {passed, observed: `verdict=${f?.verdict ?? 'null'} anomalies=${(f?.anomalies ?? []).map((a) => a.code).join(',')}`};
    },
  },
  {
    id: 'evidence_authenticity.good_intact',
    gate: 'evidence_authenticity',
    role: 'known_good',
    expectation: 'verdict=intact 且无异常',
    run: () => {
      const r = buildEvidenceAuthenticityReport([authenticityBase()], CALIBRATION_NOW);
      const f = r.findings[0];
      const passed = f?.verdict === 'intact' && (f?.anomalies.length ?? -1) === 0;
      return {passed, observed: `verdict=${f?.verdict ?? 'null'} anomalies=${f?.anomalies.length ?? 'n/a'}`};
    },
  },
  {
    id: 'poc_adjudication.bad_no_root_cause_no_proof',
    gate: 'poc_adjudication',
    role: 'known_bad',
    expectation: 'report.verdict=needs_inputs 且 item 含 missing_root_cause 与 missing_proof_binding',
    run: () => {
      const r = buildAdjudicationReport({
        findings: [
          {
            finding_id: 1,
            vulnclass: 'SQL注入',
            name: '占位报告发现',
            status: 'confirmed',
            evidence_version: 1,
            report: '## 复现条件\n普通用户\n## 根因分析\n待补充',
            bindings: [],
          },
        ],
      });
      const codes = new Set(r.items[0]?.gaps.map((g) => g.code) ?? []);
      const passed = r.verdict === 'needs_inputs' && codes.has('missing_root_cause') && codes.has('missing_proof_binding');
      return {passed, observed: `verdict=${r.verdict} gaps=${[...codes].join(',')}`};
    },
  },
  {
    id: 'poc_adjudication.good_ready_packet',
    gate: 'poc_adjudication',
    role: 'known_good',
    expectation: 'verdict=ready_for_adjudication 且生成 judge_packet（不含 poc_source）',
    run: () => {
      const r = buildAdjudicationReport({
        findings: [
          {
            finding_id: 2,
            vulnclass: 'SQL注入',
            name: '搜索接口报错注入',
            status: 'confirmed',
            evidence_version: 3,
            report: COMPLETE_REPORT,
            bindings: [
              {role: 'baseline', method: 'GET', url: 'https://target.example/api/search?q=hello', status: 200, resp_hash: 'aaaa1111aaaa1111', resp_len: 1200},
              {role: 'proof', method: 'GET', url: "https://target.example/api/search?q=1'", status: 500, resp_hash: 'bbbb2222bbbb2222', resp_len: 860},
            ],
          },
        ],
      });
      const item = r.items[0];
      const packet = item?.judge_packet;
      const passed =
        r.verdict === 'ready_for_adjudication' &&
        item?.verdict === 'ready_for_adjudication' &&
        packet != null &&
        packet.excluded_inputs.includes('poc_source') &&
        packet.replay_observations.some((o) => o.includes('status=500'));
      return {passed, observed: `verdict=${r.verdict} packet=${packet ? 'present' : 'null'} gaps=${item?.gaps.length ?? 'n/a'}`};
    },
  },
  {
    id: 'task_handoff.bad_active_without_checkpoint',
    gate: 'task_handoff',
    role: 'known_bad',
    expectation: 'verdict=gaps_found|stalled 且含 high 缺口 intent_active_without_checkpoint',
    run: () => {
      const r = buildTaskHandoffReport(
        handoffBase({
          intents: [{id: 1, title: '无检查点意图', state: 'running', attempts: 1, updated_at: at(-HOUR)}],
        }),
        CALIBRATION_NOW,
      );
      const hit = r.gaps.some((g) => g.code === 'intent_active_without_checkpoint' && g.severity === 'high');
      const passed = r.verdict !== 'ready_for_handoff' && hit;
      return {passed, observed: `verdict=${r.verdict} gaps=${r.gaps.map((g) => g.code).join(',')}`};
    },
  },
  {
    id: 'task_handoff.good_checkpointed',
    gate: 'task_handoff',
    role: 'known_good',
    expectation: 'verdict=ready_for_handoff',
    run: () => {
      const r = buildTaskHandoffReport(
        handoffBase({
          intents: [{id: 1, title: '已交接意图', state: 'running', attempts: 1, updated_at: at(-2 * HOUR)}],
          checkpoints: [
            {
              intent_id: 1,
              revision: 2,
              checkpoint: {progress: '已完成探测', next_step: '对 q 参数做布尔盲注对照验证', blockers: '', evidence_ids: [101]},
              updated_at: at(-HOUR),
            },
          ],
          milestones: [{id: 'goal:10', title: '完成登录', status: 'done', claimed_complete: true, evidence_ids: [101]}],
        }),
        CALIBRATION_NOW,
      );
      const passed = r.verdict === 'ready_for_handoff';
      return {passed, observed: `verdict=${r.verdict} gaps=${r.gaps.length}`};
    },
  },
];

export function buildGateCalibrationReport(): GateCalibrationReport {
  const results: GateCalibrationCaseResult[] = [];
  for (const c of CASES) {
    let outcome: {passed: boolean; observed: string};
    try {
      outcome = c.run();
    } catch (error) {
      outcome = {passed: false, observed: `error: ${error instanceof Error ? error.message : String(error)}`};
    }
    results.push({
      id: c.id,
      gate: c.gate,
      role: c.role,
      expectation: c.expectation,
      observed: outcome.observed,
      passed: outcome.passed,
    });
  }

  const knownBad = results.filter((r) => r.role === 'known_bad');
  const knownGood = results.filter((r) => r.role === 'known_good');
  const knownBadCaught = knownBad.filter((r) => r.passed).length;
  const knownGoodClean = knownGood.filter((r) => r.passed).length;
  const passed = results.filter((r) => r.passed).length;
  const failedIds = results.filter((r) => !r.passed).map((r) => r.id);

  const recommendations: string[] = [];
  if (failedIds.length) {
    recommendations.push(`门校准失败 ${failedIds.length} 项：${failedIds.join('、')}。对应门的判据或夹具可能已漂移，先修复门再信任其“通过”输出。`);
    const badMissed = knownBad.filter((r) => !r.passed).map((r) => r.id);
    if (badMissed.length) recommendations.push(`已知坏样本未被标出（漏报）：${badMissed.join('、')}——该门对这类缺陷不再敏感。`);
    const goodFlagged = knownGood.filter((r) => !r.passed).map((r) => r.id);
    if (goodFlagged.length) recommendations.push(`已知好样本被误标（误报）：${goodFlagged.join('、')}——该门可能过度阻断或夹具已过期。`);
  } else {
    recommendations.push('全部已知坏样本被标出、已知好样本无误报：各门在当前夹具上保持敏感性与特异性。');
  }
  recommendations.push('校准通过只说明门在这些已知样本上行为符合预期，不代表任何具体发现的结论正确；不要用“门通过”替代独立复核。');
  recommendations.push('每个门都应明确“比较什么、输入来自应用记录还是模型文本、如何避免自指”；新增门时同步添加已知坏/好夹具。');

  return {
    verdict: failedIds.length ? 'drift_detected' : 'calibrated',
    summary: {
      gates_total: GATE_REGISTRY.length,
      fixtures_total: results.length,
      known_bad_total: knownBad.length,
      known_bad_caught: knownBadCaught,
      known_good_total: knownGood.length,
      known_good_clean: knownGoodClean,
      passed,
      failed: results.length - passed,
      pass_rate: results.length ? Math.round((passed / results.length) * 1000) / 1000 : 0,
    },
    gates: GATE_REGISTRY.map((g) => ({...g, input_sources: [...g.input_sources]})),
    results,
    failed_ids: failedIds,
    recommendations: [...new Set(recommendations)],
    limitations: [
      '夹具为内置合成样本（固定时间基准 2026-12-27T00:00:00Z），只覆盖各门的代表性问题，不代表真实任务分布。',
      '校准是回归自检：门规则调整后夹具预期需同步评审；夹具过期时可能表现为好样本被误标。',
      '不读取任何任务/数据库记录，不执行请求或代码，不修改任何状态；输出确定性可复现。',
    ],
    note: `门校准自检（${CALIBRATION_INPUT_HASH}）：只检验各门在已知坏/好夹具上的敏感性与特异性；通过清单≠结论正确。`,
  };
}
