/**
 * 任务级证据审计统一摘要（Task-level Evidence Audit Summary）。
 *
 * 研究依据（docs/research/2026-12-27.md 第 18 节）：
 * - ARTEX Lite（arXiv:2612.23195）：引文真实仍可能无证据支持；报告需要可核对的证据链。
 * - AIMultiple 24-LLM 基准（2026-12-26）：证明才计分，4.5% 误报，模型会报告答案集外的业务逻辑错误。
 * - CyberPersistBench（arXiv:2609.36573）/ I2R-Bench（arXiv:2612.21683）：自证通过不等于原生校验，
 *   利用成功幻觉需要独立验证。
 * - CyberWarBench（2026-12-22）：修复回放只查原 PoC、绕行绕过、密钥未撤销。
 * - Pentest-Swarm-AI（2026-12）：non-LLM verification oracles（OOB / differential / timing）。
 *
 * 背景问题：十项 audit_* 只读工具各自输出完整报告，任务收尾/报告前维护者需要逐个调用并人工合并。
 * 本模块把任务内所有发现一次性送入证据充分性、成熟度（L0–L6）、发布前证据门、真实性与时间线、
 * 业务逻辑前提、结论-证据一致性、验证预言机、修复声明八个确定性审计，按发现聚合为：
 * 风险分（0–100）、高风险标记 flags、优先级队列、逐条 next_actions 与整体建议。
 *
 * 纯函数、确定性、只读：不修改任何状态、不判误报、不替代独立复核；不读取流量正文。
 */

import {buildEvidenceAuditReport, type EvidenceBindingInput} from './evidence-audit.ts';
import {buildVerificationMaturityReport} from './maturity.ts';
import {buildReportReadinessReport} from './readiness.ts';
import {
  buildEvidenceAuthenticityReport,
  type AuthenticityBindingInput,
  type AuthenticityRetestInput,
  type AuthenticityVerificationInput,
} from './authenticity.ts';
import {buildBusinessLogicAuditReport} from './business-logic.ts';
import {buildClaimGroundingReport} from './claim-grounding.ts';
import {buildOracleAuditReport} from './oracles.ts';
import {buildRemediationAuditReport} from './remediation.ts';
import {buildRecordClaimAuditReport} from './record-claims.ts';

export interface TaskAuditBindingInput extends AuthenticityBindingInput {
  req_hash?: unknown;
  resp_hash?: unknown;
  req_len?: unknown;
  resp_len?: unknown;
}

export interface TaskAuditRetestInput extends AuthenticityRetestInput {
  evidence?: unknown;
  notes?: unknown;
}

export interface TaskAuditFindingInput {
  finding_id: number | string;
  vulnclass?: unknown;
  name?: unknown;
  summary?: unknown;
  evidence?: unknown;
  severity?: unknown;
  status?: unknown;
  verification_status?: unknown;
  evidence_version?: unknown;
  created_at?: unknown;
  report?: unknown;
  report_status?: unknown;
  report_evidence_version?: unknown;
  report_quality?: unknown;
  bindings?: TaskAuditBindingInput[];
  retests?: TaskAuditRetestInput[];
  verifications?: AuthenticityVerificationInput[];
}

export type TaskAuditFlag =
  | 'readiness_hold'
  | 'readiness_caveat'
  | 'evidence_insufficient'
  | 'evidence_partial'
  | 'low_maturity'
  | 'mid_maturity'
  | 'authenticity_review'
  | 'business_logic_missing'
  | 'claim_needs_qualification'
  | 'oracle_missing'
  | 'oracle_weak'
  | 'remediation_conflict'
  | 'remediation_mitigation_only'
  | 'remediation_unverified_fix'
  | 'record_claim_mismatch'
  | 'record_claim_stale';

export type TaskAuditRisk = 'high' | 'medium' | 'low' | 'clean';

export interface TaskAuditFindingSummary {
  finding_id: number;
  name: string;
  vulnclass: string;
  severity: string;
  status: string;
  verification_status: string;
  risk_score: number;
  risk: TaskAuditRisk;
  flags: TaskAuditFlag[];
  maturity_level: number;
  evidence_verdict: string;
  readiness_decision: string;
  authenticity_verdict: string;
  oracle_verdict: string;
  remediation_verdict: string | null;
  record_claim_verdict: string;
  next_actions: string[];
}

export interface TaskAuditSummary {
  scope: {findings_in_scope: number; eligible: number; excluded: number};
  overall_risk: TaskAuditRisk;
  summary: {
    findings: number;
    high: number;
    medium: number;
    low: number;
    clean: number;
    by_flag: Record<string, number>;
    risk_score_total: number;
    returned: number;
    truncated: boolean;
  };
  findings: TaskAuditFindingSummary[];
  excluded: Array<{finding_id: number; status: string; reason: string}>;
  next_actions: string[];
  recommendations: string[];
  limits: string[];
}

export const TASK_AUDIT_OUTPUT_LIMIT = 100;

const SEVERITY_RANK: Readonly<Record<string, number>> = {critical: 4, high: 3, medium: 2, low: 1, info: 0};

const FLAG_WEIGHT: Record<TaskAuditFlag, number> = {
  readiness_hold: 30,
  readiness_caveat: 5,
  evidence_insufficient: 20,
  evidence_partial: 8,
  low_maturity: 12,
  mid_maturity: 3,
  authenticity_review: 25,
  business_logic_missing: 12,
  claim_needs_qualification: 12,
  oracle_missing: 15,
  oracle_weak: 8,
  remediation_conflict: 25,
  remediation_mitigation_only: 20,
  remediation_unverified_fix: 8,
  record_claim_mismatch: 22,
  record_claim_stale: 6,
};

const FLAG_LABEL: Record<TaskAuditFlag, string> = {
  readiness_hold: '发布前证据门 hold',
  readiness_caveat: '发布前证据门提醒',
  evidence_insufficient: '证据不充分',
  evidence_partial: '证据部分缺失',
  low_maturity: '成熟度仅 L0–L1',
  mid_maturity: '成熟度 L2–L3（未独立复核/未复测）',
  authenticity_review: '证据链时间线/哈希异常',
  business_logic_missing: '业务逻辑状态前提缺失',
  claim_needs_qualification: '结论数字/范围/执行声明缺依据',
  oracle_missing: '无任何非 LLM 预言机确认',
  oracle_weak: '仅有一般性观察/弱预言机',
  remediation_conflict: '修复声明与复测冲突',
  remediation_mitigation_only: '仅临时缓解非根因修复',
  remediation_unverified_fix: '修复声明未经验证',
  record_claim_mismatch: '报告引用的记录声明与记录字段不符',
  record_claim_stale: '报告基于旧证据版本/过期记录',
};

function str(v: unknown): string {
  if (typeof v === 'string') return v.normalize('NFKC').trim();
  if (typeof v === 'number' && Number.isFinite(v)) return String(v);
  return '';
}

function toFindingId(v: unknown): number | null {
  const n = typeof v === 'number' ? v : Number(String(v ?? '').trim());
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

const EXCLUDED_STATUSES: Readonly<Record<string, string>> = {
  false_positive: '已标记为误报，不参与任务级证据审计摘要',
  duplicate: '已标记为重复，不参与任务级证据审计摘要',
  ignored: '已标记为忽略，不参与任务级证据审计摘要',
  pending: '尚未确认为漏洞（status=pending），不参与任务级证据审计摘要',
  in_progress: '仍在处理中（status=in_progress），不参与任务级证据审计摘要',
};

function riskOf(score: number): TaskAuditRisk {
  if (score >= 40) return 'high';
  if (score >= 15) return 'medium';
  if (score > 0) return 'low';
  return 'clean';
}

export function buildTaskAuditSummary(inputs: TaskAuditFindingInput[], limit = TASK_AUDIT_OUTPUT_LIMIT, now = Date.now()): TaskAuditSummary {
  const effectiveLimit = Number.isSafeInteger(limit) && limit > 0 ? limit : TASK_AUDIT_OUTPUT_LIMIT;
  const excluded: TaskAuditSummary['excluded'] = [];
  const eligible: Array<{id: number; input: TaskAuditFindingInput}> = [];
  const seen = new Set<number>();
  let inScope = 0;
  for (const raw of inputs) {
    const id = toFindingId(raw?.finding_id);
    if (id == null) continue;
    inScope++;
    if (seen.has(id)) continue;
    seen.add(id);
    const status = str(raw.status) || 'pending';
    if (EXCLUDED_STATUSES[status]) {
      excluded.push({finding_id: id, status, reason: EXCLUDED_STATUSES[status]!});
      continue;
    }
    eligible.push({id, input: raw});
  }
  const eligibleIds = eligible.map((e) => e.id);

  const emptySummary = (): TaskAuditSummary => ({
    scope: {findings_in_scope: inScope, eligible: 0, excluded: excluded.length},
    overall_risk: 'clean',
    summary: {findings: 0, high: 0, medium: 0, low: 0, clean: 0, by_flag: {}, risk_score_total: 0, returned: 0, truncated: false},
    findings: [],
    excluded,
    next_actions: [],
    recommendations: ['没有进入任务级证据审计摘要的确认漏洞。'],
    limits: [],
  });
  if (!eligible.length) {
    const empty = emptySummary();
    empty.limits = TASK_AUDIT_LIMITS;
    return empty;
  }

  const all = eligible.length;
  const readiness = buildReportReadinessReport(
    eligible.map((e) => ({...e.input, finding_id: e.id})),
    all,
  );
  const evidence = buildEvidenceAuditReport(
    eligible.map((e) => ({
      finding_id: e.id,
      vulnclass: e.input.vulnclass,
      name: e.input.name,
      summary: e.input.summary,
      evidence: e.input.evidence,
      severity: e.input.severity,
      status: e.input.status,
      verification_status: e.input.verification_status,
      bindings: e.input.bindings as EvidenceBindingInput[] | undefined,
    })),
    all,
  );
  const maturity = buildVerificationMaturityReport(
    eligible.map((e) => ({
      finding_id: e.id,
      vulnclass: e.input.vulnclass,
      name: e.input.name,
      summary: e.input.summary,
      evidence: e.input.evidence,
      severity: e.input.severity,
      status: e.input.status,
      verification_status: e.input.verification_status,
      bindings: e.input.bindings,
      retests: e.input.retests,
    })),
    all,
  );
  const authenticity = buildEvidenceAuthenticityReport(
    eligible.map((e) => ({
      finding_id: e.id,
      vulnclass: e.input.vulnclass,
      name: e.input.name,
      summary: e.input.summary,
      evidence: e.input.evidence,
      severity: e.input.severity,
      status: e.input.status,
      verification_status: e.input.verification_status,
      evidence_version: e.input.evidence_version,
      created_at: e.input.created_at,
      bindings: e.input.bindings,
      retests: e.input.retests,
      verifications: e.input.verifications,
    })),
    now,
    all,
  );
  const business = buildBusinessLogicAuditReport(
    eligible.map((e) => ({
      finding_id: e.id,
      vulnclass: e.input.vulnclass,
      name: e.input.name,
      summary: e.input.summary,
      evidence: e.input.evidence,
      severity: e.input.severity,
      status: e.input.status,
      verification_status: e.input.verification_status,
      report: e.input.report,
      report_quality: e.input.report_quality,
      bindings: e.input.bindings,
    })),
    all,
  );
  const claims = buildClaimGroundingReport(
    eligible.map((e) => ({
      finding_id: e.id,
      vulnclass: e.input.vulnclass,
      name: e.input.name,
      summary: e.input.summary,
      evidence: e.input.evidence,
      severity: e.input.severity,
      status: e.input.status,
      verification_status: e.input.verification_status,
      report: e.input.report,
      report_quality: e.input.report_quality,
      bindings: e.input.bindings,
    })),
    all,
  );
  const oracles = buildOracleAuditReport(
    eligible.map((e) => ({
      finding_id: e.id,
      vulnclass: e.input.vulnclass,
      name: e.input.name,
      summary: e.input.summary,
      evidence: e.input.evidence,
      severity: e.input.severity,
      status: e.input.status,
      verification_status: e.input.verification_status,
      report: e.input.report,
      report_quality: e.input.report_quality,
      bindings: e.input.bindings,
    })),
    all,
  );
  const remediation = buildRemediationAuditReport(
    eligible.map((e) => ({
      finding_id: e.id,
      vulnclass: e.input.vulnclass,
      name: e.input.name,
      summary: e.input.summary,
      evidence: e.input.evidence,
      severity: e.input.severity,
      status: e.input.status,
      verification_status: e.input.verification_status,
      report: e.input.report,
      report_quality: e.input.report_quality,
      retests: e.input.retests,
    })),
    all,
  );

  const recordClaims = buildRecordClaimAuditReport(
    eligible.map((e) => ({
      finding_id: e.id,
      vulnclass: e.input.vulnclass,
      name: e.input.name,
      summary: e.input.summary,
      severity: e.input.severity,
      status: e.input.status,
      verification_status: e.input.verification_status,
      evidence_version: e.input.evidence_version,
      report_evidence_version: e.input.report_evidence_version,
      report_status: e.input.report_status,
      report: e.input.report,
      report_quality: e.input.report_quality,
      retests: e.input.retests,
      verifications: e.input.verifications,
    })),
    now,
    all,
  );

  const byId = <T extends {finding_id: number}>(rows: T[]) => new Map(rows.map((r) => [Number(r.finding_id), r]));
  const readinessById = byId(readiness.findings);
  const evidenceById = byId(evidence.findings);
  const maturityById = byId(maturity.findings);
  const authenticityById = byId(authenticity.findings);
  const businessById = byId(business.findings);
  const claimsById = byId(claims.findings);
  const oraclesById = byId(oracles.findings);
  const remediationById = byId(remediation.findings);
  const recordClaimsById = byId(recordClaims.findings);

  const summaries: TaskAuditFindingSummary[] = [];
  for (const {id, input} of eligible) {
    const rd = readinessById.get(id);
    const ev = evidenceById.get(id);
    const mt = maturityById.get(id);
    const au = authenticityById.get(id);
    const bl = businessById.get(id);
    const cg = claimsById.get(id);
    const or = oraclesById.get(id);
    const rm = remediationById.get(id);
    const rc = recordClaimsById.get(id);

    const flags: TaskAuditFlag[] = [];
    const actions: string[] = [];
    const push = (flag: TaskAuditFlag, ...acts: string[]) => {
      flags.push(flag);
      for (const a of acts) if (a && !actions.includes(a)) actions.push(a);
    };

    if (rd?.decision === 'hold') push('readiness_hold', ...rd.blockers.slice(0, 2).map((b) => `证据门：${b}`));
    else if (rd?.decision === 'publish_with_caveats') push('readiness_caveat', ...rd.reminders.slice(0, 2).map((r) => `证据门提醒：${r}`));

    if (ev?.verdict === 'insufficient') push('evidence_insufficient', ...ev.next_evidence.slice(0, 2));
    else if (ev && ev.verdict !== 'sufficient') push('evidence_partial', ...ev.next_evidence.slice(0, 1));

    if (mt) {
      if (mt.level <= 1) push('low_maturity', ...mt.reasons.slice(0, 1));
      else if (mt.level < 4) push('mid_maturity', ...mt.cautions.slice(0, 1));
    }

    if (au?.verdict === 'review') {
      push('authenticity_review', ...au.anomalies.slice(0, 2).map((a) => `真实性异常（${a.code}）：${a.fix}`));
    }

    if (bl?.verdict === 'missing_preconditions') {
      push('business_logic_missing', ...bl.next_checks.slice(0, 2));
    }

    if (cg?.verdict === 'needs_qualification') {
      push('claim_needs_qualification', ...cg.next_checks.slice(0, 2));
    }

    if (or?.verdict === 'oracle_missing') push('oracle_missing', ...or.next_oracle_tests.slice(0, 1));
    else if (or?.verdict === 'oracle_weak') push('oracle_weak', ...or.next_oracle_tests.slice(0, 1));

    if (rm) {
      if (rm.verdict === 'claim_conflict') push('remediation_conflict', ...rm.next_checks.slice(0, 2));
      else if (rm.verdict === 'mitigation_only_risk') push('remediation_mitigation_only', ...rm.next_checks.slice(0, 2));
      else if (rm.verdict === 'unverified_fix') push('remediation_unverified_fix', ...rm.next_checks.slice(0, 1));
    }

    if (rc) {
      if (rc.verdict === 'record_anchored_mismatch') push('record_claim_mismatch', ...rc.next_checks.slice(0, 2));
      else if (rc.signals.report_evidence_stale || rc.signals.expired_record_cited || rc.signals.verification_version_gap) {
        push('record_claim_stale', ...rc.next_checks.slice(0, 1));
      }
    }

    const uniqueFlags = [...new Set(flags)];
    const riskScore = Math.min(100, uniqueFlags.reduce((sum, f) => sum + FLAG_WEIGHT[f], 0));
    summaries.push({
      finding_id: id,
      name: str(input.name) || str(input.vulnclass) || `finding #${id}`,
      vulnclass: str(input.vulnclass),
      severity: str(input.severity) || 'unknown',
      status: str(input.status) || 'pending',
      verification_status: str(input.verification_status) || 'not_reviewed',
      risk_score: riskScore,
      risk: riskOf(riskScore),
      flags: uniqueFlags,
      maturity_level: mt?.level ?? 0,
      evidence_verdict: ev?.verdict ?? 'unknown',
      readiness_decision: rd?.decision ?? 'unknown',
      authenticity_verdict: au?.verdict ?? 'unknown',
      oracle_verdict: or?.verdict ?? 'unknown',
      remediation_verdict: rm?.verdict ?? null,
      record_claim_verdict: rc?.verdict ?? 'unknown',
      next_actions: [...new Set(actions)].slice(0, 8),
    });
  }

  summaries.sort((a, b) =>
    b.risk_score - a.risk_score ||
    (SEVERITY_RANK[b.severity] ?? -1) - (SEVERITY_RANK[a.severity] ?? -1) ||
    a.finding_id - b.finding_id,
  );

  const countRisk = (r: TaskAuditRisk) => summaries.filter((s) => s.risk === r).length;
  const byFlag: Record<string, number> = {};
  for (const s of summaries) for (const f of s.flags) byFlag[f] = (byFlag[f] ?? 0) + 1;
  const high = countRisk('high');
  const medium = countRisk('medium');
  const low = countRisk('low');
  const clean = countRisk('clean');

  const topActions: string[] = [];
  for (const s of summaries) {
    for (const a of s.next_actions) {
      if (!topActions.includes(a)) topActions.push(a);
      if (topActions.length >= 8) break;
    }
    if (topActions.length >= 8) break;
  }

  const recommendations: string[] = [];
  if (high > 0) {
    const topFlags = [...new Set(summaries.filter((s) => s.risk === 'high').flatMap((s) => s.flags))].slice(0, 5).map((f) => FLAG_LABEL[f as TaskAuditFlag]);
    recommendations.push(`有 ${high} 条发现处于高证据风险（${topFlags.join('、')}）：建议先按 next_actions 补证或修正结论，再对外交付或标记完成。`);
  }
  if (byFlag.readiness_hold) recommendations.push(`${byFlag.readiness_hold} 条发现发布前证据门为 hold（audit_report_readiness）：完成检查项后再发布。`);
  if (byFlag.authenticity_review) recommendations.push(`${byFlag.authenticity_review} 条发现存在证据链时间线/哈希异常（audit_evidence_authenticity）：核对绑定时间、复核版本与 proof 复用。`);
  if (byFlag.oracle_missing) recommendations.push(`${byFlag.oracle_missing} 条发现没有任何非 LLM 预言机确认（audit_verification_oracles）：先补 OOB/时间/错误签名/对照差分/执行输出之一。`);
  if (byFlag.business_logic_missing) recommendations.push(`${byFlag.business_logic_missing} 条业务逻辑发现缺少状态前提（audit_business_logic_preconditions）：写明新的初始状态、前后变化与对照。`);
  if (byFlag.claim_needs_qualification) recommendations.push(`${byFlag.claim_needs_qualification} 条发现的数字/范围/执行声明缺证据支撑（audit_claim_grounding）：按证据收窄表述。`);
  if (byFlag.remediation_conflict || byFlag.remediation_mitigation_only) recommendations.push(`${(byFlag.remediation_conflict ?? 0) + (byFlag.remediation_mitigation_only ?? 0)} 条修复声明与复测冲突或仅为临时缓解（audit_remediation_claims）：区分根因修复与缓解措施。`);
  if (clean > 0) recommendations.push(`${clean} 条发现通过本摘要包含的全部只读审计（证据充分、成熟度≥L4、无真实性异常、预言机命中、结论有依据），仍需人工/独立复核兜底。`);
  recommendations.push('本摘要将八个只读审计确定性聚合为发现级风险队列；各项详情、证据与限制见对应 audit_* 工具输出，不修改任何状态、不替代独立复核。');

  const returned = summaries.slice(0, effectiveLimit);
  const overall: TaskAuditRisk = high > 0 ? 'high' : medium > 0 ? 'medium' : low > 0 ? 'low' : 'clean';
  return {
    scope: {findings_in_scope: inScope, eligible: summaries.length, excluded: excluded.length},
    overall_risk: overall,
    summary: {
      findings: summaries.length,
      high,
      medium,
      low,
      clean,
      by_flag: byFlag,
      risk_score_total: summaries.reduce((s, x) => s + x.risk_score, 0),
      returned: returned.length,
      truncated: summaries.length > returned.length,
    },
    findings: returned,
    excluded,
    next_actions: topActions,
    recommendations: [...new Set(recommendations)],
    limits: TASK_AUDIT_LIMITS,
  };
}

const TASK_AUDIT_LIMITS = [
  '聚合摘要：各项检查均为确定性词面/结构启发式，改写证据或日志格式可能漏检；不读取流量正文，不解析回调日志。',
  '风险分是确定性权重之和（上限 100），用于排序复核优先级，不代表漏洞严重程度或真实可利用性。',
  '各子审计按自身规则排除 pending/in_progress/false_positive/duplicate/ignored 等状态，详情与 excluded 列表见对应 audit_* 工具。',
  '不修改任何状态、不自动判误报、不自动阻断发布、不替代独立复核；仍需逐项查看对应审计的完整输出与限制。',
];
