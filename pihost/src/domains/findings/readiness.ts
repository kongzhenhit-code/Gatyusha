/**
 * 报告发布前证据门（Report Readiness Evidence Gate）。
 *
 * 研究依据（docs/research/2026-12-27.md 第 10 节）：
 * - arXiv:2612.35982（2026-12-21）《Prompting Strategies and Confidence Filtering in
 *   Agentic LLM Vulnerability Detection》：11 个真实 Python 仓库 + VulnGym 的对照研究显示，
 *   非中性提示（专家人格/假设注入/“唯一真洞”框定）只带来模型相关的 F1 小提升却增加成本；
 *   **按具体利用证据清单过滤报告显著优于按模型自报置信度过滤**
 *   （ROC-AUC 0.68–0.70 vs 0.47–0.54）。
 * - AIMultiple 24-LLM 基准（2026-12-26 快照）：只有被证明的漏洞计分；94/108 还要求流量/日志
 *   确认结果；70 次运行 1,928 条发现中 87 条（4.5%）误报。
 * - ARTEX Lite（arXiv:2612.23195）：18/230 引文真实却不受证据支持，16/18 为认证/授权类，
 *   15/18 缺对照请求。
 * - CyberWarBench（2026-12-22）：修复声明需区分根因修复与临时缓解（见 remediation.ts）。
 *
 * 本模块把 evidence-audit、成熟度阶梯、修复声明审计与报告正文检查汇总为发布前只读“门”，
 * 输出 clear / review_recommended / hold 与阻断项/提醒。不做任何状态修改、不自动阻断发布、
 * 不读取流量正文。
 */

import type {EvidenceBindingInput} from './evidence-audit.ts';
import {buildMaturityFinding, type MaturityFindingResult} from './maturity.ts';
import {buildRemediationFinding, type RemediationFindingResult, type RemediationRetestInput} from './remediation.ts';
import {buildOracleFinding, type OracleFindingResult} from './oracles.ts';

export interface ReadinessFindingInput {
  finding_id: number | string;
  vulnclass?: unknown;
  name?: unknown;
  summary?: unknown;
  evidence?: unknown;
  severity?: unknown;
  status?: unknown;
  verification_status?: unknown;
  report?: unknown;
  report_status?: unknown;
  report_quality?: unknown;
  bindings?: EvidenceBindingInput[];
  retests?: RemediationRetestInput[];
}

export type ReadinessGate = 'clear' | 'review_recommended' | 'hold';
export type ReadinessDecision = 'publish' | 'publish_with_caveats' | 'hold';

export interface ReadinessCheck {
  id: 'observation' | 'reproduction' | 'control_baseline' | 'independent_verified' | 'report_written' | 'remediation_clear' | 'oracle_confirmation';
  label: string;
  required: boolean;
  passed: boolean;
  detail: string;
}

export interface ReadinessFindingResult {
  finding_id: number;
  name: string;
  vulnclass: string;
  severity: string;
  status: string;
  verification_status: string;
  level: number;
  level_name: string;
  evidence_verdict: string;
  evidence_score: number;
  report_status: string;
  report_present: boolean;
  report_missing_sections: string[];
  remediation_verdict: string | null;
  decision: ReadinessDecision;
  checklist: ReadinessCheck[];
  blockers: string[];
  reminders: string[];
}

export interface ReportReadinessReport {
  gate: ReadinessGate;
  basis: string;
  summary: {
    findings_in_scope: number;
    reportable: number;
    excluded: number;
    hold: number;
    publish_with_caveats: number;
    publish: number;
    blockers_total: number;
    blockers_by_type: Record<string, number>;
    reminders_total: number;
    returned: number;
    truncated: boolean;
  };
  findings: ReadinessFindingResult[];
  excluded: Array<{finding_id: number; status: string; reason: string}>;
  blockers: Array<{finding_id: number; code: string; detail: string}>;
  reminders: string[];
  recommendations: string[];
  limits: string[];
}

export const READINESS_OUTPUT_LIMIT = 100;

const EXCLUDED_STATUSES: Readonly<Record<string, string>> = {
  false_positive: '已标记为误报，不进入报告发布范围',
  duplicate: '已标记为重复，不进入报告发布范围',
  ignored: '已标记为忽略，不进入报告发布范围',
  pending: '尚未确认为漏洞（status=pending），不进入报告发布范围',
  in_progress: '仍在处理中（status=in_progress），不进入报告发布范围',
};

const SEVERITY_RANK: Readonly<Record<string, number>> = {critical: 4, high: 3, medium: 2, low: 1, info: 0};
const DECISION_RANK: Readonly<Record<ReadinessDecision, number>> = {hold: 0, publish_with_caveats: 1, publish: 2};

const REQUIRED_REPORT_SECTIONS: Array<{name: string; re: RegExp}> = [
  {name: '复现条件', re: /身份|前置|条件|权限/},
  {name: '复现步骤', re: /复现|步骤/},
  {name: '证据', re: /证据|请求|响应|输出/},
  {name: '影响边界', re: /影响|危害/},
  {name: '根因分析', re: /根因|原因/},
  {name: '修复建议', re: /修复|整改/},
  {name: '复测方法', re: /复测|验收/},
];

const PLACEHOLDER_REPORT = /基于已登记证据整理。影响范围|待结合实际根因补充修复措施/;

function str(v: unknown): string {
  return typeof v === 'string' ? v.normalize('NFKC').trim() : '';
}

function toFindingId(v: unknown): number | null {
  const n = typeof v === 'number' ? v : Number(String(v ?? '').trim());
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

interface ReportCheck {
  present: boolean;
  placeholder: boolean;
  missingSections: string[];
}

/** 从报告 Markdown 抽取带正文的章节标题并检查覆盖度（与 report-quality.ts 同口径）。 */
export function checkReportCoverage(reportRaw: unknown): ReportCheck {
  const report = str(reportRaw);
  if (!report) return {present: false, placeholder: false, missingSections: REQUIRED_REPORT_SECTIONS.map((s) => s.name)};
  const placeholder = PLACEHOLDER_REPORT.test(report);
  const sections: Array<{title: string; body: string}> = [];
  let current: {title: string; body: string} | undefined;
  let inFence = false;
  for (const line of report.split('\n')) {
    const trimmed = line.trim();
    if (trimmed.startsWith('```') || trimmed.startsWith('~~~')) inFence = !inFence;
    const heading = !inFence ? /^#{1,4}\s+(.+)/.exec(line) : null;
    if (heading) {
      current = {title: heading[1]!, body: ''};
      sections.push(current);
    } else if (current) current.body += line + '\n';
  }
  const missingSections = REQUIRED_REPORT_SECTIONS.filter((s) => !sections.some((sec) => s.re.test(sec.title) && sec.body.trim())).map((s) => s.name);
  return {present: true, placeholder, missingSections};
}

export function evaluateFindingReadiness(input: ReadinessFindingInput): {
  result: ReadinessFindingResult | null;
  excluded?: {finding_id: number; status: string; reason: string};
  blockers?: Array<{finding_id: number; code: string; detail: string}>;
} {
  const id = toFindingId(input.finding_id);
  if (id == null) return {result: null};
  const status = str(input.status) || 'pending';
  if (EXCLUDED_STATUSES[status]) {
    return {result: null, excluded: {finding_id: id, status, reason: EXCLUDED_STATUSES[status]!}};
  }

  const maturity: MaturityFindingResult | null = buildMaturityFinding({
    finding_id: id,
    vulnclass: input.vulnclass,
    name: input.name,
    summary: input.summary,
    evidence: input.evidence,
    severity: input.severity,
    status: input.status,
    verification_status: input.verification_status,
    bindings: input.bindings,
    retests: input.retests,
  });
  if (!maturity) return {result: null};

  const remediationBuilt = buildRemediationFinding({
    finding_id: id,
    vulnclass: input.vulnclass,
    name: input.name,
    summary: input.summary,
    evidence: input.evidence,
    severity: input.severity,
    status: input.status,
    verification_status: input.verification_status,
    report: input.report,
    report_quality: input.report_quality,
    retests: input.retests,
  });
  const remediation: RemediationFindingResult | null = remediationBuilt.result;
  const oracle: OracleFindingResult | null = buildOracleFinding({
    finding_id: id,
    vulnclass: input.vulnclass,
    name: input.name,
    summary: input.summary,
    evidence: input.evidence,
    severity: input.severity,
    status: input.status,
    verification_status: input.verification_status,
    report: input.report,
    report_quality: input.report_quality,
    bindings: input.bindings,
  }).result;

  const reportText = str(input.report);
  const reportStatus = str(input.report_status) || 'basic';
  const reportCheck = checkReportCoverage(reportText);
  const reportWritten = reportCheck.present && !reportCheck.placeholder && reportCheck.missingSections.length === 0;

  const signals = maturity.signals;
  const requiresControl = maturity.requires_control;
  const controlPassed = requiresControl ? signals.differential : true;

  const checklist: ReadinessCheck[] = [
    {id: 'observation', label: '有实际观察输出或 proof 流量绑定', required: true, passed: signals.observed, detail: signals.observed ? '证据文本/绑定包含观察输出' : '缺少实际观察输出'},
    {id: 'reproduction', label: '可复现（请求方法/路径/载荷或带 URL 的绑定流量）', required: true, passed: signals.reproducible, detail: signals.reproducible ? '具备可复现请求或绑定流量' : '缺少可复现的请求/路径/载荷'},
    {
      id: 'control_baseline',
      label: requiresControl ? '认证/授权类必须提供 baseline 对照差分' : '可选：baseline 对照差分',
      required: requiresControl,
      passed: controlPassed,
      detail: controlPassed ? (signals.differential ? '已提供 baseline 对照或文本对照' : '非认证类不强制对照') : '认证/授权类缺少 baseline 对照请求',
    },
    {id: 'independent_verified', label: '已完成独立复核（verification_status=verified）', required: true, passed: signals.independently_verified, detail: signals.independently_verified ? '已独立复核通过' : '尚未独立复核'},
    {id: 'report_written', label: '报告正文完整且无占位文本', required: true, passed: reportWritten, detail: reportWritten ? '七个必需章节均有正文' : !reportCheck.present ? '报告正文为空' : reportCheck.placeholder ? '仍包含基础模板占位文本' : `缺少章节：${reportCheck.missingSections.join('、')}`},
    {
      id: 'remediation_clear',
      label: remediation ? '修复/结案声明为根因修复且无冲突' : '未声称修复（不适用）',
      required: false,
      passed: remediation ? remediation.verdict === 'root_cause_verified' : true,
      detail: remediation ? `${remediation.verdict}${remediation.indicators.workaround.length ? '（存在缓解/绕行指标）' : ''}` : '不适用',
    },
    {
      id: 'oracle_confirmation',
      label: '非 LLM 验证预言机确认（OOB/时间/错误签名/反射/状态变化/执行输出/对照差分等）',
      required: false,
      passed: oracle?.verdict === 'oracle_confirmed',
      detail: oracle
        ? oracle.verdict === 'oracle_confirmed'
          ? `已命中预言机：${oracle.oracles_present.join('、') || '（对照差分/绑定）'}`
          : oracle.verdict === 'oracle_weak'
            ? `仅有一般性观察/弱预言机（期望：${oracle.expected_oracles.slice(0, 3).join('/')}）`
            : `没有任何非 LLM 预言机确认信号（期望：${oracle.expected_oracles.slice(0, 3).join('/')}）`
        : '不适用',
    },
  ];

  const blockers: string[] = [];
  const blockerDetails: Array<{finding_id: number; code: string; detail: string}> = [];
  const pushBlocker = (code: string, detail: string) => {
    blockers.push(detail);
    blockerDetails.push({finding_id: id, code, detail});
  };

  if (maturity.evidence_verdict === 'insufficient') {
    pushBlocker('evidence_insufficient', '证据不充分（verdict=insufficient）：补齐观察输出与可复现请求后再发布');
  }
  if (maturity.cautions.some((c) => c.includes('声称成功但无观察输出'))) {
    pushBlocker('unsupported_success_claim', '摘要声称成功但无观察输出：存在利用成功幻觉风险');
  }
  if (maturity.evidence_verdict === 'needs_control' || (requiresControl && !controlPassed)) {
    pushBlocker('missing_control_baseline', '认证/授权类结论缺少 baseline 对照请求（ARTEX Lite：16/18 此类）');
  }
  if (maturity.level <= 1) {
    pushBlocker('low_maturity', `验证成熟度仅 L${maturity.level}（${maturity.level_name}）：至少达到 L2 可复现才应发布`);
  }
  if (!signals.independently_verified) {
    pushBlocker('not_independently_verified', '尚未完成独立复核（L4）：发布前完成 finding verification');
  }
  if (!reportCheck.present || reportCheck.placeholder) {
    pushBlocker('report_missing_or_placeholder', !reportCheck.present ? '报告正文为空' : '报告仍包含基础模板占位说明');
  } else if (reportCheck.missingSections.length > 0) {
    pushBlocker('report_missing_sections', `报告缺少有正文的必需章节：${reportCheck.missingSections.join('、')}`);
  }
  if (remediation && (remediation.verdict === 'claim_conflict' || remediation.verdict === 'mitigation_only_risk')) {
    pushBlocker('remediation_red_flag', `修复/结案声明存在风险（${remediation.verdict}）：${remediation.cautions[0] ?? '请核对根因修复证据'}`);
  }
  if (oracle && oracle.verdict === 'oracle_missing') {
    pushBlocker('missing_oracle_confirmation', `证据中没有任何非 LLM 验证预言机确认信号（期望：${oracle.expected_oracles.slice(0, 3).join('/')}）：按 audit_verification_oracles 的 next_oracle_tests 补 OOB/时间/错误签名/反射/状态变化/执行输出/对照差分之一`);
  }

  const reminders: string[] = [];
  if (maturity.evidence_verdict === 'partial') reminders.push('证据判定为 partial：补充缺失检查项可提升可信度');
  if (maturity.level < 4 && blockers.length === 0) reminders.push(`成熟度 L${maturity.level}，尚未达到 L4 独立复核等级`);
  if (requiresControl && signals.differential && maturity.signals.retest_reproduced_count === 0) reminders.push('认证/授权类已补基线对照，建议再用独立会话复测确认');
  if (remediation && remediation.verdict === 'unverified_fix') reminders.push('修复/结案声明判为 unverified_fix：补充根因修复说明与完成复测记录');
  if (remediation && remediation.indicators.secret_related && !remediation.indicators.rotation_mentioned) reminders.push('凭据/密钥类漏洞的修复说明未见轮换/撤销证据');
  if (remediation && remediation.indicators.single_path_replay) reminders.push('修复复测疑似仅重放原 PoC/同一路径：建议不同路径/变体复测');
  if (remediation && remediation.verdict === 'root_cause_verified' && remediation.indicators.workaround.length > 0) reminders.push('修复声明同时包含缓解措施：确认根因修复是主要生效机制');
  if (reportStatus !== 'completed' && reportCheck.present) reminders.push(`report_status=${reportStatus}（非 completed）：确认报告版本与当前证据版本一致`);
  if (oracle && oracle.verdict === 'oracle_weak') reminders.push(`预言机仅命中一般性观察/弱预言机（期望：${oracle.expected_oracles.slice(0, 3).join('/')}）：建议补充更强的独立确认（OOB/对照差分/执行输出）`);

  const decision: ReadinessDecision = blockers.length > 0 ? 'hold' : reminders.length > 0 ? 'publish_with_caveats' : 'publish';

  return {
    result: {
      finding_id: id,
      name: maturity.name,
      vulnclass: maturity.vulnclass,
      severity: maturity.severity,
      status: maturity.status,
      verification_status: maturity.verification_status,
      level: maturity.level,
      level_name: maturity.level_name,
      evidence_verdict: maturity.evidence_verdict,
      evidence_score: maturity.evidence_score,
      report_status: reportStatus,
      report_present: reportCheck.present,
      report_missing_sections: reportCheck.missingSections,
      remediation_verdict: remediation?.verdict ?? null,
      decision,
      checklist,
      blockers,
      reminders,
    },
    blockers: blockerDetails,
  };
}

export function buildReportReadinessReport(inputs: ReadinessFindingInput[], limit = READINESS_OUTPUT_LIMIT): ReportReadinessReport {
  const effectiveLimit = Number.isSafeInteger(limit) && limit > 0 ? limit : READINESS_OUTPUT_LIMIT;
  const excluded: ReportReadinessReport['excluded'] = [];
  const results: ReadinessFindingResult[] = [];
  const blockers: ReportReadinessReport['blockers'] = [];
  let inScope = 0;
  for (const raw of inputs) {
    const id = toFindingId(raw.finding_id);
    if (id == null) continue;
    inScope++;
    const evaluated = evaluateFindingReadiness(raw);
    if (evaluated.excluded) excluded.push(evaluated.excluded);
    else if (evaluated.result) results.push(evaluated.result);
    if (evaluated.blockers) blockers.push(...evaluated.blockers);
  }
  results.sort((a, b) =>
    DECISION_RANK[a.decision] - DECISION_RANK[b.decision] ||
    a.level - b.level ||
    (SEVERITY_RANK[b.severity] ?? -1) - (SEVERITY_RANK[a.severity] ?? -1) ||
    a.evidence_score - b.evidence_score ||
    a.finding_id - b.finding_id,
  );

  const hold = results.filter((r) => r.decision === 'hold').length;
  const caveats = results.filter((r) => r.decision === 'publish_with_caveats').length;
  const publish = results.filter((r) => r.decision === 'publish').length;
  const gate: ReadinessGate = hold > 0 ? 'hold' : caveats > 0 ? 'review_recommended' : 'clear';

  const blockersByType: Record<string, number> = {};
  for (const b of blockers) blockersByType[b.code] = (blockersByType[b.code] ?? 0) + 1;
  const reminderTotal = results.reduce((sum, r) => sum + r.reminders.length, 0);

  const allReminders: string[] = [];
  const counts: Record<string, number> = {};
  for (const r of results) for (const m of r.reminders) {
    // 将同类提醒聚合，避免重复刷屏
    const key = m.replace(/L\d+（[a-z_]+）/g, 'Lx').replace(/（L\d+）/g, '');
    counts[key] = (counts[key] ?? 0) + 1;
  }
  for (const [text, n] of Object.entries(counts)) allReminders.push(n > 1 ? `[${n} 条] ${text}` : text);

  const recommendations: string[] = [];
  if (hold > 0) recommendations.push(`证据门判定 hold：${hold} 条发现存在阻断项，建议先补齐再发布报告（阻断项共 ${blockers.length} 条）。`);
  if (blockersByType.missing_control_baseline) recommendations.push(`有 ${blockersByType.missing_control_baseline} 条认证/授权类发现缺少 baseline 对照：用 diff_finding_traffic 核对并绑定 baseline（ARTEX Lite：16/18 不受支持发现属此类）。`);
  if (blockersByType.unsupported_success_claim) recommendations.push(`有 ${blockersByType.unsupported_success_claim} 条发现声称成功但无观察输出：先补观察输出/ proof 流量再判断是否发布。`);
  if (blockersByType.not_independently_verified) recommendations.push(`有 ${blockersByType.not_independently_verified} 条发现尚未完成独立复核（L4）：完成 finding verification 并引用当前证据版本。`);
  if (blockersByType.report_missing_sections || blockersByType.report_missing_or_placeholder) recommendations.push(`有 ${(blockersByType.report_missing_sections ?? 0) + (blockersByType.report_missing_or_placeholder ?? 0)} 条发现报告正文缺失/占位/缺章节：补齐必需章节（复现条件、复现步骤、证据、影响边界、根因分析、修复建议、复测方法）。`);
  if (blockersByType.remediation_red_flag) recommendations.push(`有 ${blockersByType.remediation_red_flag} 条修复/结案声明存在临时缓解或冲突风险：先核对根因修复证据（见 audit_remediation_claims）。`);
  if (gate === 'clear' && results.length > 0) recommendations.push('证据门 clear：所有在范围内发现通过证据清单检查，可按现有边界发布（仍需人工确认影响表述）。');
  if (results.length === 0) recommendations.push('没有可进入报告发布范围的已验证发现（confirmed/fixed/resolved）：无需触达证据门。');
  recommendations.push('本门基于确定性证据清单（观察输出/可复现/对照差分/独立复核/报告正文/修复声明），不使用模型自报置信度（arXiv:2612.35982：证据清单过滤 ROC-AUC 0.68–0.70，优于自报置信度 0.47–0.54）；只读提醒，不自动阻断发布、不改状态。');

  const returned = results.slice(0, effectiveLimit);

  return {
    gate,
    basis: 'evidence_checklist_not_self_confidence: 观察输出 + 可复现 + 对照差分（认证类必需）+ 独立复核 + 报告正文完整性 + 修复声明审计（arXiv:2612.35982；ARTEX Lite arXiv:2612.23195；CyberWarBench 2026-12-22）',
    summary: {
      findings_in_scope: inScope,
      reportable: results.length,
      excluded: excluded.length,
      hold,
      publish_with_caveats: caveats,
      publish,
      blockers_total: blockers.length,
      blockers_by_type: blockersByType,
      reminders_total: reminderTotal,
      returned: returned.length,
      truncated: results.length > returned.length,
    },
    findings: returned,
    excluded,
    blockers,
    reminders: allReminders,
    recommendations,
    limits: [
      '只读门：不修改报告、report_status、漏洞/复核状态，不自动阻断发布；仅给出 hold/review_recommended/clear 建议。',
      '证据与报告检查为确定性结构启发式，不做语义理解；报告正文存在章节但内容空洞仍可能通过，需人工/独立复核兜底。',
      '不读取流量正文（仅用绑定摘要与文本信号），未对 baseline/proof 做结构化响应差分（请单独调用 diff_finding_traffic）。',
      '不判断业务影响表述是否过度外推，需遵守报告发布与影响边界规范。',
    ],
  };
}

export interface EvidenceGateStamp {
  gate: ReadinessGate;
  decision: ReadinessDecision;
  advisory: true;
  blocking: false;
  level: number;
  checklist_passed: number;
  checklist_total: number;
  blockers: string[];
  reminders: string[];
  note: string;
  computed_at: string;
}

/**
 * 发布流程（finding_report_jobs 完成/待补证状态）附带的证据门戳记。
 * 仅写入 report_quality.evidence_gate 作为提醒，不改变 report_status、不阻断发布。
 */
export function buildEvidenceGateStamp(input: ReadinessFindingInput, now = Date.now()): EvidenceGateStamp | null {
  const evaluated = evaluateFindingReadiness(input);
  const r = evaluated.result;
  if (!r) return null;
  const gate: ReadinessGate = r.decision === 'publish' ? 'clear' : r.decision === 'publish_with_caveats' ? 'review_recommended' : 'hold';
  const required = r.checklist.filter((c) => c.required);
  return {
    gate,
    decision: r.decision,
    advisory: true,
    blocking: false,
    level: r.level,
    checklist_passed: required.filter((c) => c.passed).length,
    checklist_total: required.length,
    blockers: r.blockers.slice(0, 8),
    reminders: r.reminders.slice(0, 8),
    note: '仅提醒证据门（audit_report_readiness），不阻断报告发布；gate=hold 表示建议人工复核后再对外交付。',
    computed_at: new Date(now).toISOString(),
  };
}
