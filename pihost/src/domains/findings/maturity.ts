/**
 * 漏洞验证成熟度阶梯（Verification Maturity Ladder，L0–L6）。
 *
 * 研究依据（docs/research/2026-12-27.md + docs/research/2026-12-26.md）：
 * - CyberPersistBench（arXiv:2609.36573）：持久化能力分为六级可验证阶梯（机制构建 →
 *   原生注册 → 初始激活 → 访问独立 → 运行恢复 → 重新初始化存活），最大断层在 L1→L2；
 *   启示：验证不能用“自证”代替原生校验，应分段、可核验、逐级提升。
 * - KTH/FOI 人类基准对照（arXiv:2612.08464）：报告“给了什么信息”比单看成功率更重要。
 * - LLM4Pentest SoK（arXiv:2612.28153）：长程任务常见失败是把推断/早期观察当最终结论；
 *   需要显式的 confidence 与报告门槛。
 * - AIMultiple 24-LLM 基准：只有被证明的漏洞计分；94/108 还要录制流量确认。
 *
 * 本模块复用 evidence-audit 的确定性信号，并结合独立复核（finding_verifications）与
 * 复测历史（finding_retests），给出每条确认漏洞的成熟度等级、下一级缺口与报告就绪度。
 * 纯函数、只读：不修改漏洞/复核/复测状态，不替代独立复核。
 */

import {buildEvidenceAuditFinding, type EvidenceBindingInput, type EvidenceVerdict} from './evidence-audit.ts';

export interface MaturityRetestInput {
  status?: unknown;
  verdict?: unknown;
  finished_at?: unknown;
}

export interface MaturityFindingInput {
  finding_id: number | string;
  vulnclass?: unknown;
  name?: unknown;
  summary?: unknown;
  evidence?: unknown;
  severity?: unknown;
  status?: unknown;
  verification_status?: unknown;
  bindings?: EvidenceBindingInput[];
  retests?: MaturityRetestInput[];
}

export const MATURITY_LEVELS = [
  'claimed',
  'observed',
  'reproducible',
  'differential',
  'independently_verified',
  'retest_reproduced',
  'durably_reproduced',
] as const;

export type MaturityLevelName = (typeof MATURITY_LEVELS)[number];

export interface MaturityFindingResult {
  finding_id: number;
  name: string;
  vulnclass: string;
  severity: string;
  status: string;
  verification_status: string;
  level: number;
  level_name: MaturityLevelName;
  requires_control: boolean;
  evidence_verdict: EvidenceVerdict;
  evidence_score: number;
  signals: {
    observed: boolean;
    reproducible: boolean;
    differential: boolean;
    independently_verified: boolean;
    retest_reproduced_count: number;
    retest_completed_count: number;
    remediation_confirmed: boolean;
  };
  retests: {total: number; completed: number; reproduced: number; fixed: number; inconclusive: number; latest_verdict: string; latest_at: string | null};
  next_level: {level: number; name: MaturityLevelName; missing: string[]} | null;
  reasons: string[];
  cautions: string[];
}

export interface VerificationMaturityReport {
  summary: {
    findings_in_scope: number;
    eligible: number;
    excluded: number;
    level_counts: Record<string, number>;
    report_ready: number;
    fully_durable: number;
    verified_findings: number;
    needs_control: number;
    remediation_confirmed: number;
    average_level: number;
    returned: number;
    truncated: boolean;
  };
  findings: MaturityFindingResult[];
  excluded: Array<{finding_id: number; status: string; reason: string}>;
  recommendations: string[];
}

export const MATURITY_OUTPUT_LIMIT = 100;

const EXCLUDED_STATUSES: Readonly<Record<string, string>> = {
  false_positive: '已标记为误报，不参与成熟度统计',
  duplicate: '已标记为重复，不参与成熟度统计',
  ignored: '已标记为忽略，不参与成熟度统计',
};

const SEVERITY_RANK: Readonly<Record<string, number>> = {critical: 4, high: 3, medium: 2, low: 1, info: 0};

function str(v: unknown): string {
  return typeof v === 'string' ? v.normalize('NFKC').trim() : '';
}

function toFindingId(v: unknown): number | null {
  const n = typeof v === 'number' ? v : Number(String(v ?? '').trim());
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

function isoTime(v: unknown): string | null {
  if (v instanceof Date) return Number.isFinite(v.getTime()) ? v.toISOString() : null;
  if (typeof v === 'string' && v.trim()) {
    const t = Date.parse(v);
    return Number.isFinite(t) ? new Date(t).toISOString() : null;
  }
  if (typeof v === 'number' && Number.isFinite(v)) return new Date(v).toISOString();
  return null;
}

/** 计算单条发现的验证成熟度与下一级缺口。 */
export function buildMaturityFinding(input: MaturityFindingInput): MaturityFindingResult | null {
  const id = toFindingId(input.finding_id);
  if (id == null) return null;
  const base = buildEvidenceAuditFinding({
    finding_id: id,
    vulnclass: input.vulnclass,
    name: input.name,
    summary: input.summary,
    evidence: input.evidence,
    severity: input.severity,
    status: input.status,
    verification_status: input.verification_status,
    bindings: input.bindings,
  });
  if (!base) return null;

  const rawRetests = Array.isArray(input.retests) ? input.retests : [];
  let completed = 0, reproduced = 0, fixed = 0, inconclusive = 0;
  const completedRows: Array<{verdict: string; at: number; atIso: string | null}> = [];
  for (const r of rawRetests) {
    const state = str(r.status).toLowerCase();
    const verdict = str(r.verdict).toLowerCase();
    if (state !== 'completed') continue;
    completed++;
    if (verdict === 'fixed') {
      fixed++;
      completedRows.push({verdict, at: Date.parse(isoTime(r.finished_at) ?? '') || 0, atIso: isoTime(r.finished_at)});
    } else if (verdict === 'reproduced') {
      reproduced++;
      completedRows.push({verdict, at: Date.parse(isoTime(r.finished_at) ?? '') || 0, atIso: isoTime(r.finished_at)});
    } else if (verdict === 'inconclusive') inconclusive++;
  }
  completedRows.sort((a, b) => b.at - a.at);
  const latest = completedRows[0];
  const remediationConfirmed = fixed > 0 || base.status === 'fixed';

  const observed = base.signals.observation;
  const reproducible = observed && base.signals.reproduction;
  const differential = base.signals.control;
  const independent = base.verification_status === 'verified';
  const requiresControl = base.requires_control;

  let level = 0;
  if (observed) level = 1;
  if (reproducible) level = 2;
  if (reproducible && differential) level = 3;
  // 认证/授权类必须经过 L3 差分对照才能进入独立复核等级；其他类别不强制 baseline。
  if (independent && reproducible && (!requiresControl || differential)) level = Math.max(level, 4);
  if (level >= 4 && reproduced >= 1) level = 5;
  if (level >= 5 && reproduced >= 2) level = 6;

  const missing: string[] = [];
  if (!observed) missing.push('补充实际观察输出或 proof 流量绑定');
  if (observed && !reproducible) missing.push('补充可复现的请求方法/路径/载荷或带 URL 的绑定流量');
  if (requiresControl && !differential) missing.push('认证/授权类结论必须补 baseline 对照请求（或文本对照比较），并用 diff_finding_traffic 核对差异');
  else if (!requiresControl && !differential && level >= 2 && level < 4) missing.push('可选：补 baseline 对照请求以提供更强差分证据（非认证类非强制）');
  if (!independent) missing.push('完成独立复核并通过（finding_verifications verified）');
  if (independent && requiresControl && !differential) missing.push('先补 baseline 对照请求，否则独立复核也无法把认证类结论提升到 L4');
  if (level >= 4 && reproduced < 1) missing.push('发起一次独立复测会话并记录 reproduced（跨会话/独立上下文仍可复现）');
  if (level >= 5 && reproduced < 2) missing.push('再做一次独立复测，确认跨会话/重新初始化后仍可复现（L6）');

  // 非认证类完成独立复核可越过 L3 直接到 L4；其余情况按相邻下一级提示。
  let target = level + 1;
  if (level === 2 && !requiresControl && !differential && !independent) target = 4;
  const nextLevel: MaturityFindingResult['next_level'] = level < 6
    ? {level: target, name: MATURITY_LEVELS[Math.min(6, target)]!, missing: missing.slice(0, 4)}
    : null;

  const reasons: string[] = [];
  reasons.push(`当前等级 L${level} ${MATURITY_LEVELS[level]}`);
  if (observed) reasons.push('L1 已观察：证据包含实际输出或 proof 流量');
  if (reproducible) reasons.push('L2 可复现：具备请求方法/路径/载荷或流量绑定');
  if (differential) reasons.push(`L3 差分：${base.signals.control_source === 'structured_diff' ? 'baseline 与 proof 结构化响应差异' : base.signals.control_source === 'baseline_binding' ? '已绑定 baseline 流量' : '文本对照比较'}`);
  if (independent) reasons.push('L4 独立复核：verification_status=verified');
  if (reproduced >= 1) reasons.push(`L5 跨会话复测复现 ${reproduced} 次`);
  if (reproduced >= 2) reasons.push('L6 持久复现：至少两次独立复测均 reproduced');
  if (remediationConfirmed) reasons.push(fixed > 0 ? `复测确认修复 ${fixed} 次` : '漏洞状态为 fixed');

  const cautions: string[] = [];
  if (!independent) cautions.push('尚未完成独立复核：不能仅凭原始报告提升为已验证结论');
  if (requiresControl && !differential) cautions.push('认证/授权类缺少 baseline 对照：独立复核前先补对照请求（ARTEX Lite：16/18 类缺陷）');
  if (base.signals.claim_conflict) cautions.push('摘要结论与证据冲突：先复核结论再谈成熟度');
  if (base.missing.includes('unsupported_success_claim')) cautions.push('摘要声称成功但无观察输出：存在利用成功幻觉风险');
  if (reproduced >= 1 && completed - reproduced - fixed - inconclusive > 0) cautions.push('复测历史中包含非 completed 记录，未计入复现证据');

  return {
    finding_id: id,
    name: base.name,
    vulnclass: base.vulnclass,
    severity: base.severity,
    status: base.status,
    verification_status: base.verification_status,
    level,
    level_name: MATURITY_LEVELS[level]!,
    requires_control: requiresControl,
    evidence_verdict: base.verdict,
    evidence_score: base.score,
    signals: {
      observed,
      reproducible,
      differential,
      independently_verified: independent,
      retest_reproduced_count: reproduced,
      retest_completed_count: completed,
      remediation_confirmed: remediationConfirmed,
    },
    retests: {
      total: rawRetests.length,
      completed,
      reproduced,
      fixed,
      inconclusive,
      latest_verdict: latest?.verdict ?? '',
      latest_at: latest?.atIso ?? null,
    },
    next_level: nextLevel,
    reasons,
    cautions: [...new Set(cautions)].slice(0, 5),
  };
}

export function buildVerificationMaturityReport(inputs: MaturityFindingInput[], limit = MATURITY_OUTPUT_LIMIT): VerificationMaturityReport {
  const effectiveLimit = Number.isSafeInteger(limit) && limit > 0 ? limit : MATURITY_OUTPUT_LIMIT;
  const excluded: VerificationMaturityReport['excluded'] = [];
  const results: MaturityFindingResult[] = [];
  let inScope = 0;
  for (const raw of inputs) {
    const id = toFindingId(raw.finding_id);
    if (id == null) continue;
    inScope++;
    const status = str(raw.status) || 'pending';
    if (EXCLUDED_STATUSES[status]) {
      excluded.push({finding_id: id, status, reason: EXCLUDED_STATUSES[status]!});
      continue;
    }
    const result = buildMaturityFinding(raw);
    if (result) results.push(result);
  }
  // 风险优先：成熟度低 → 严重度高 → 证据分低 → id 小（方便按序补证/复核）
  results.sort((a, b) =>
    a.level - b.level ||
    (SEVERITY_RANK[b.severity] ?? -1) - (SEVERITY_RANK[a.severity] ?? -1) ||
    a.evidence_score - b.evidence_score ||
    a.finding_id - b.finding_id,
  );

  const levelCounts: Record<string, number> = {};
  for (const name of MATURITY_LEVELS) levelCounts[name] = 0;
  for (const r of results) levelCounts[r.level_name] = (levelCounts[r.level_name] ?? 0) + 1;

  const verified = results.filter((r) => r.signals.independently_verified).length;
  const needsControl = results.filter((r) => r.requires_control && !r.signals.differential).length;
  const reportReady = results.filter((r) => r.level >= 4).length;
  const durable = results.filter((r) => r.level >= 6).length;
  const remediation = results.filter((r) => r.signals.remediation_confirmed).length;
  const average = results.length ? Math.round((results.reduce((s, r) => s + r.level, 0) / results.length) * 10) / 10 : 0;
  const returned = results.slice(0, effectiveLimit);

  const recommendations: string[] = [];
  const low = results.filter((r) => r.level <= 1).length;
  if (low > 0) recommendations.push(`有 ${low} 条确认漏洞仍停留在 L0/L1（仅声明/仅观察）：先补可复现请求与观察输出，否则不应进入报告或计入已验证成果。`);
  if (needsControl > 0) recommendations.push(`有 ${needsControl} 条认证/授权类发现缺少 baseline 对照：用 diff_finding_traffic 核对差异并绑定 baseline，再推进独立复核（ARTEX Lite：16/18 不受支持发现属此类）。`);
  const unverified = results.length - verified;
  if (unverified > 0) recommendations.push(`有 ${unverified} 条确认漏洞尚未完成独立复核（L4）：发布前完成 finding verification，并引用当前证据版本。`);
  const noRetest = results.filter((r) => r.level >= 4 && r.signals.retest_reproduced_count < 1).length;
  if (noRetest > 0) recommendations.push(`有 ${noRetest} 条已达 L4 但尚未跨会话复测复现（L5）：建议独立复测一次确认不是一次性/会话偶然。`);
  if (durable > 0) recommendations.push(`${durable} 条漏洞达到 L6（至少两次独立复测均复现）：可作为最高置信度证据引用，但仍需遵守影响边界表述。`);
  if (remediation > 0) recommendations.push(`有 ${remediation} 条漏洞已有修复确认（复测 fixed 或状态 fixed）：报告中区分“已验证漏洞”与“修复生命周期状态”。`);
  recommendations.push('成熟度是基于证据结构的确定性启发式分级，不修改漏洞/复核/复测状态；等级高不等于影响表述可以外推，仍需人工/独立复核确认。');

  return {
    summary: {
      findings_in_scope: inScope,
      eligible: results.length,
      excluded: excluded.length,
      level_counts: levelCounts,
      report_ready: reportReady,
      fully_durable: durable,
      verified_findings: verified,
      needs_control: needsControl,
      remediation_confirmed: remediation,
      average_level: average,
      returned: returned.length,
      truncated: results.length > returned.length,
    },
    findings: returned,
    excluded,
    recommendations,
  };
}
