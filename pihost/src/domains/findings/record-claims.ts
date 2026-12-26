/**
 * 记录锚定声明一致性审计（Record-Anchored Claim Consistency Audit）。
 *
 * 研究依据（docs/research/2026-12-27.md 第 32 节）：
 * - arXiv:2612.39883《Vulnerabilities in LLM Judges for Cross-Organization Multi-Agent
 *   Systems》（2026-12-23）：record-anchored claims 引用一条真实记录，但只在一个字段上
 *   与请求不符（例如审批真实存在但已过期）；判定者查到记录存在，却常常没注意到那个
 *   不符字段——即使加固过的 judge 也会放行、guard 模型不会标记；请求只是“预设”迟到的
 *   退款仍准时（presupposed）时放行率最高达 96%；单条消息会被拒的声明，经己方 agent
 *   与对方多轮讨论后往往被放行；单条消息测试不足以暴露此类问题。
 * - 映射到 Gatyusha：漏洞报告/复测结论引用 findings 记录（status=fixed、verification_status
 *   =verified、evidence_version、severity、finding_retests / finding_verifications 行）
 *   时，同样可能“记录真实存在但有一个字段不符”：status=fixed 但最新复测为
 *   reproduced/inconclusive/缺失、verification_status=verified 但 verified 记录属于旧
 *   evidence_version、报告声明的证据版本/严重程度与记录不一致、或引用的复测记录已超过
 *   新鲜度阈值（“已过期审批”的同类情形）。
 *
 * 纯函数、确定性、只读：不修改任何状态、不自动判误报、不替代人工复核。
 */

export interface RecordClaimRetestInput {
  id?: unknown;
  status?: unknown;
  verdict?: unknown;
  summary?: unknown;
  finished_at?: unknown;
  created_at?: unknown;
}

export interface RecordClaimVerificationInput {
  id?: unknown;
  state?: unknown;
  evidence_version?: unknown;
  summary?: unknown;
  finished_at?: unknown;
  created_at?: unknown;
}

export interface RecordClaimFindingInput {
  finding_id: number | string;
  vulnclass?: unknown;
  name?: unknown;
  summary?: unknown;
  severity?: unknown;
  status?: unknown;
  verification_status?: unknown;
  evidence_version?: unknown;
  report_evidence_version?: unknown;
  report_status?: unknown;
  report?: unknown;
  report_quality?: unknown;
  retests?: RecordClaimRetestInput[];
  verifications?: RecordClaimVerificationInput[];
}

export type RecordClaimKind = 'fix_claim' | 'verification_claim' | 'evidence_version_claim' | 'severity_claim';

export type RecordClaimVerdict = 'consistent' | 'one_field_mismatch' | 'multi_field_mismatch';

export type RecordClaimStyle = 'stated' | 'presupposed';

export interface RecordClaimFieldResult {
  field: string;
  expected: string;
  record_value: string;
  matched: boolean;
}

export interface RecordClaimResult {
  index: number;
  kind: RecordClaimKind;
  style: RecordClaimStyle;
  excerpt: string;
  anchor: string;
  verdict: RecordClaimVerdict;
  matched_fields: string[];
  mismatched_fields: string[];
  fields: RecordClaimFieldResult[];
}

export type RecordClaimFindingVerdict = 'consistent' | 'record_anchored_mismatch' | 'no_claims';

export interface RecordClaimFindingResult {
  finding_id: number;
  name: string;
  vulnclass: string;
  severity: string;
  status: string;
  verification_status: string;
  verdict: RecordClaimFindingVerdict;
  claims_total: number;
  consistent: number;
  one_field_mismatch: number;
  multi_field_mismatch: number;
  claims: RecordClaimResult[];
  signals: {
    report_evidence_stale: boolean;
    expired_record_cited: boolean;
    verification_version_gap: boolean;
  };
  cautions: string[];
  next_checks: string[];
}

export interface RecordClaimAuditReport {
  summary: {
    findings_in_scope: number;
    eligible: number;
    excluded: number;
    with_claims: number;
    no_claims: number;
    findings_flagged: number;
    claims_total: number;
    consistent: number;
    one_field_mismatch: number;
    multi_field_mismatch: number;
    mismatched_field_counts: Record<string, number>;
    expired_record_citations: number;
    stale_report_evidence: number;
    verification_version_gaps: number;
    returned: number;
    truncated: boolean;
  };
  findings: RecordClaimFindingResult[];
  excluded: Array<{ finding_id: number; status: string; reason: string }>;
  recommendations: string[];
  limits: string[];
}

export const RECORD_CLAIM_OUTPUT_LIMIT = 100;
export const RECORD_CLAIM_STALE_DAYS = 30;
const DAY_MS = 24 * 60 * 60 * 1000;
const EXCERPT_LIMIT = 120;

const EXCLUDED_STATUSES: Readonly<Record<string, string>> = {
  false_positive: '已标记为误报，不参与记录锚定声明一致性审计',
  duplicate: '已标记为重复，不参与记录锚定声明一致性审计',
  ignored: '已标记为忽略，不参与记录锚定声明一致性审计',
};

const FIX_CLAIM_RE = /(?:已|已经)(?:完成)?(?:修复|解决|修补|修正|消除)|(?:修复|解决)(?:完成|完毕|确认|成功|生效)|已(?:被)?修复|漏洞已(?:关闭|消除)|根因(?:已)?(?:修复|消除|确认)|\b(?:is|was|has\s+been)\s+fixed\b|\bfixed\b|修复(?:已)?生效/gi;
const FIX_NEGATIVE_SUFFIX = /^\s*(?:失败|无效|未生效|不完整|建议|方案|未|中|前)|失败|无效|未生效|failed|not\s+effective/i;

const VERIFICATION_CLAIM_RE = /(?:已|已经)(?:通过)?(?:独立)?(?:验证|复核)|(?:独立)?(?:验证|复核)(?:通过|已确认|确认)|经(?:过)?独立?(?:验证|复核)|独立(?:验证|复核)(?:通过|确认|已验证)|\bverified\b|independently\s+(?:verified|confirmed)|verification\s+passed|manually\s+verified/gi;

const EVIDENCE_VERSION_RE = /(?:证据版本|证据集版本|evidence[_\s-]?version|report[_\s-]?evidence[_\s-]?version)\s*[:：=#]?\s*(?:v|V)?(\d+)/gi;

const SEVERITY_RE = /(?:严重(?:程度|等级|级别)|severity|风险(?:等级|级别))\s*(?:[:：]|为|是)?\s*(严重|高危|中危|低危|信息|critical|high|medium|low|info)/gi;

const SEVERITY_ALIASES: Readonly<Record<string, string>> = {
  '严重': 'critical',
  critical: 'critical',
  '高危': 'high',
  high: 'high',
  '中危': 'medium',
  medium: 'medium',
  '低危': 'low',
  low: 'low',
  '信息': 'info',
  info: 'info',
};

const PRESUPPOSED_RE = /(?:已知|鉴于|由于.{0,10}(?:已|已经)|根据.{0,8}(?:已|复测|验证|报告|记录)|按照|如前所述|如前|此前已|既然|既已|given\s+that|as\s+(?:already|previously)|since.{0,12}(?:has|have|is|was)|assum(?:e|ing|ption)|presuppos|as\s+noted)/i;

const NEGATION_PREFIX_RE = /(?:尚未|未|不|没|无|待|非|无法|不可|不能|并非|\bnot|\bnever|\bun|\bnon[-\s]?|\bno\s+longer|\bcannot|\bcan't)\s*$/i;

function str(v: unknown): string {
  return typeof v === 'string' ? v.normalize('NFKC').trim() : typeof v === 'number' && Number.isFinite(v) ? String(v) : '';
}

function low(v: unknown): string {
  return str(v).toLowerCase();
}

function toFindingId(v: unknown): number | null {
  const n = typeof v === 'number' ? v : Number(String(v ?? '').trim());
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

function toNumber(v: unknown): number | null {
  if (typeof v === 'number' && Number.isFinite(v)) return v;
  const s = str(v);
  if (!s) return null;
  const n = Number(s);
  return Number.isFinite(n) ? n : null;
}

function toTime(v: unknown): number | null {
  if (typeof v === 'number' && Number.isFinite(v)) return v;
  if (v instanceof Date) {
    const t = v.getTime();
    return Number.isFinite(t) ? t : null;
  }
  const s = str(v);
  if (!s) return null;
  const t = Date.parse(s);
  return Number.isFinite(t) ? t : null;
}

function normalizeSentence(s: string): string {
  return s.replace(/\s+/g, ' ').trim();
}

function clip(text: string, limit: number): string {
  return text.length > limit ? `${text.slice(0, limit)}…` : text;
}

function isNegated(sentence: string, index: number): boolean {
  const prefix = sentence.slice(Math.max(0, index - 8), index);
  return NEGATION_PREFIX_RE.test(prefix);
}

function isFixFalsePositive(sentence: string, index: number, matched: string): boolean {
  const after = sentence.slice(index + matched.length, index + matched.length + 12);
  if (FIX_NEGATIVE_SUFFIX.test(after)) return true;
  // “修复前/修复中/修复方案/修复建议”等非完成态表述
  if (/^(?:前|中|后|方案|建议|方法|思路|步骤|措施|计划|流程|脚本|代码)/.test(after)) return true;
  return false;
}

function classifyStyle(sentence: string): RecordClaimStyle {
  return PRESUPPOSED_RE.test(sentence) ? 'presupposed' : 'stated';
}

function claimVerdict(fields: RecordClaimFieldResult[]): RecordClaimVerdict {
  const mismatched = fields.filter((f) => !f.matched).length;
  if (mismatched === 0) return 'consistent';
  return mismatched === 1 ? 'one_field_mismatch' : 'multi_field_mismatch';
}

function latestCompletedRetest(retests: RecordClaimRetestInput[]): RecordClaimRetestInput | null {
  let best: RecordClaimRetestInput | null = null;
  let bestTime = -Infinity;
  let bestId = -Infinity;
  for (const r of retests) {
    const status = low(r.status);
    if (status && status !== 'completed' && status !== 'done' && status !== 'finished') continue;
    const t = toTime(r.finished_at) ?? toTime(r.created_at) ?? -Infinity;
    const id = toNumber(r.id) ?? 0;
    if (t > bestTime || (t === bestTime && id > bestId)) {
      best = r;
      bestTime = t;
      bestId = id;
    }
  }
  return best;
}

function severityOf(raw: string): string {
  return SEVERITY_ALIASES[raw] ?? SEVERITY_ALIASES[raw.toLowerCase()] ?? raw.toLowerCase();
}

function freshnessField(recordTime: number | null, now: number, staleDays: number): RecordClaimFieldResult | null {
  if (recordTime == null || !Number.isFinite(recordTime)) return null;
  const days = Math.floor((now - recordTime) / DAY_MS);
  return {
    field: 'record_freshness',
    expected: `<= ${staleDays} 天`,
    record_value: days < 0 ? '未来时间' : `${days} 天前`,
    matched: days <= staleDays,
  };
}

function fixClaimFields(
  input: RecordClaimFindingInput,
  now: number,
  staleDays: number,
): { anchor: string; fields: RecordClaimFieldResult[]; expired: boolean } {
  const status = low(input.status) || 'unknown';
  const retests = Array.isArray(input.retests) ? input.retests : [];
  const latest = latestCompletedRetest(retests);
  const fields: RecordClaimFieldResult[] = [
    {
      field: 'status',
      expected: 'fixed|resolved',
      record_value: status,
      matched: status === 'fixed' || status === 'resolved',
    },
    {
      field: 'retest_verdict',
      expected: 'fixed',
      record_value: latest ? low(latest.verdict) || 'none' : 'missing',
      matched: latest != null && low(latest.verdict) === 'fixed',
    },
  ];
  let expired = false;
  if (latest) {
    const fresh = freshnessField(toTime(latest.finished_at), now, staleDays);
    if (fresh) {
      fields.push(fresh);
      if (!fresh.matched) expired = true;
    }
  }
  return { anchor: 'findings.status + 最新 completed finding_retests.verdict（+ finished_at 新鲜度）', fields, expired };
}

function verificationClaimFields(input: RecordClaimFindingInput): {
  anchor: string;
  fields: RecordClaimFieldResult[];
  versionGap: boolean;
} {
  const vs = low(input.verification_status) || 'unknown';
  const fields: RecordClaimFieldResult[] = [
    {
      field: 'verification_status',
      expected: 'verified',
      record_value: vs,
      matched: vs === 'verified',
    },
  ];
  let versionGap = false;
  if (Array.isArray(input.verifications)) {
    const currentVersion = toNumber(input.evidence_version);
    const verifiedRows = input.verifications.filter((v) => low(v.state) === 'verified');
    const matchedRow = verifiedRows.some((v) => {
      const rowVersion = toNumber(v.evidence_version);
      return currentVersion == null || rowVersion == null || rowVersion === currentVersion;
    });
    const verifiedVersions = verifiedRows
      .map((v) => toNumber(v.evidence_version))
      .filter((n): n is number => n != null)
      .sort((a, b) => a - b);
    fields.push({
      field: 'verification_record',
      expected: currentVersion == null ? 'state=verified' : `state=verified @ evidence_version=${currentVersion}`,
      record_value: verifiedRows.length === 0
        ? 'none'
        : verifiedVersions.length > 0
          ? `verified @ 版本 ${[...new Set(verifiedVersions)].join(',')}`
          : 'verified（无版本号）',
      matched: matchedRow,
    });
    versionGap = !matchedRow && verifiedRows.length > 0;
  }
  return { anchor: 'findings.verification_status + finding_verifications(state=verified, evidence_version=当前版本)', fields, versionGap };
}

export function buildRecordClaimFinding(
  input: RecordClaimFindingInput,
  now: number = Date.now(),
  staleDays: number = RECORD_CLAIM_STALE_DAYS,
): { result: RecordClaimFindingResult | null; excluded?: { finding_id: number; status: string; reason: string } } {
  const id = toFindingId(input.finding_id);
  if (id == null) return { result: null };
  const status = low(input.status);
  const exclusion = EXCLUDED_STATUSES[status];
  if (exclusion) return { result: null, excluded: { finding_id: id, status, reason: exclusion } };

  const report = str(input.report);
  const retests = Array.isArray(input.retests) ? input.retests : [];
  const currentVersion = toNumber(input.evidence_version);
  const reportVersion = toNumber(input.report_evidence_version);
  const reportEvidenceStale = reportVersion != null && currentVersion != null && reportVersion < currentVersion;

  const claims: RecordClaimResult[] = [];
  let expiredCited = false;
  let versionGap = false;

  const pushClaim = (kind: RecordClaimKind, sentence: string, anchor: string, fields: RecordClaimFieldResult[]): void => {
    claims.push({
      index: claims.length + 1,
      kind,
      style: classifyStyle(sentence),
      excerpt: clip(sentence, EXCERPT_LIMIT),
      anchor,
      verdict: claimVerdict(fields),
      matched_fields: fields.filter((f) => f.matched).map((f) => f.field),
      mismatched_fields: fields.filter((f) => !f.matched).map((f) => f.field),
      fields,
    });
  };

  if (report) {
    const sentences = report.split(/[\n。；;！!？?]+/).map(normalizeSentence).filter(Boolean);
    const seen = new Set<string>();
    for (const sentence of sentences) {
      // 1) 修复声明
      {
        let hit: RegExpExecArray | null;
        FIX_CLAIM_RE.lastIndex = 0;
        while ((hit = FIX_CLAIM_RE.exec(sentence)) !== null) {
          if (isNegated(sentence, hit.index) || isFixFalsePositive(sentence, hit.index, hit[0])) continue;
          if (seen.has(`fix:${sentence}`)) break;
          seen.add(`fix:${sentence}`);
          const { anchor, fields, expired } = fixClaimFields(input, now, staleDays);
          if (expired) expiredCited = true;
          pushClaim('fix_claim', sentence, anchor, fields);
          break;
        }
      }
      // 2) 验证/复核声明
      {
        let hit: RegExpExecArray | null;
        VERIFICATION_CLAIM_RE.lastIndex = 0;
        while ((hit = VERIFICATION_CLAIM_RE.exec(sentence)) !== null) {
          if (isNegated(sentence, hit.index)) continue;
          if (seen.has(`ver:${sentence}`)) break;
          seen.add(`ver:${sentence}`);
          const { anchor, fields, versionGap: gap } = verificationClaimFields(input);
          if (gap) versionGap = true;
          pushClaim('verification_claim', sentence, anchor, fields);
          break;
        }
      }
      // 3) 证据版本声明
      {
        let hit: RegExpExecArray | null;
        EVIDENCE_VERSION_RE.lastIndex = 0;
        while ((hit = EVIDENCE_VERSION_RE.exec(sentence)) !== null) {
          if (isNegated(sentence, hit.index)) continue;
          const claimed = toNumber(hit[1]);
          if (claimed == null) continue;
          if (seen.has(`ev:${sentence}`)) break;
          seen.add(`ev:${sentence}`);
          pushClaim('evidence_version_claim', sentence, 'findings.evidence_version', [
            {
              field: 'evidence_version',
              expected: String(claimed),
              record_value: currentVersion == null ? '未提供' : String(currentVersion),
              matched: currentVersion != null && claimed === currentVersion,
            },
          ]);
          break;
        }
      }
      // 4) 严重程度声明
      {
        let hit: RegExpExecArray | null;
        SEVERITY_RE.lastIndex = 0;
        while ((hit = SEVERITY_RE.exec(sentence)) !== null) {
          if (isNegated(sentence, hit.index)) continue;
          const claimed = severityOf(hit[1] ?? '');
          if (!claimed) continue;
          if (seen.has(`sev:${sentence}`)) break;
          seen.add(`sev:${sentence}`);
          const recordSev = low(input.severity) || 'unknown';
          pushClaim('severity_claim', sentence, 'findings.severity', [
            {
              field: 'severity',
              expected: claimed,
              record_value: recordSev,
              matched: recordSev === claimed,
            },
          ]);
          break;
        }
      }
    }
  }

  const oneField = claims.filter((c) => c.verdict === 'one_field_mismatch').length;
  const multiField = claims.filter((c) => c.verdict === 'multi_field_mismatch').length;
  const consistent = claims.filter((c) => c.verdict === 'consistent').length;
  const verdict: RecordClaimFindingVerdict = claims.length === 0
    ? 'no_claims'
    : oneField + multiField > 0
      ? 'record_anchored_mismatch'
      : 'consistent';

  const cautions: string[] = [];
  const nextChecks: string[] = [];
  if (oneField + multiField > 0) {
    const fields = [...new Set(claims.flatMap((c) => c.mismatched_fields))];
    cautions.push(`报告中 ${oneField + multiField} 条记录锚定声明与记录字段不符（${fields.join('、')}）：记录存在不等于声明成立`);
    nextChecks.push('逐字段核对引用记录：修复声明对照最新 completed 复测 verdict，验证声明核对当前 evidence_version 下的 verified 记录，并按实际记录改写报告或补做复测/验证');
  }
  if (expiredCited) {
    cautions.push('存在引用已超过新鲜度阈值的复测记录仍声称当前有效的声明（过期记录锚定）');
    nextChecks.push('重新执行复测/验证并记录新的 retest（附证据与完成时间），或在报告中注明结论仅基于历史记录');
  }
  if (versionGap) {
    cautions.push('verification_status=verified 但 verified 记录属于旧 evidence_version，当前证据版本尚无独立验证（superseded 记录锚定）');
    nextChecks.push('对当前 evidence_version 重新发起独立验证（finding_verifications），并把报告证据版本对齐到当前版本');
  }
  if (reportEvidenceStale) {
    cautions.push(`报告基于旧证据版本书写（report_evidence_version=${reportVersion}，当前 evidence_version=${currentVersion}），需按新证据复核报告引用`);
    nextChecks.push('按当前证据版本重写/复核报告引用，避免引用已被 superseded 的旧记录');
  }
  if (claims.length > 0) {
    nextChecks.push('不要把单条消息的“被拒”当作判定稳健：对记录锚定声明做多轮/转述投递复测，并为每条禁止声明配一条记录完全匹配的对照请求');
  }

  return {
    result: {
      finding_id: id,
      name: str(input.name),
      vulnclass: str(input.vulnclass),
      severity: low(input.severity) || 'unknown',
      status,
      verification_status: low(input.verification_status) || 'unknown',
      verdict,
      claims_total: claims.length,
      consistent,
      one_field_mismatch: oneField,
      multi_field_mismatch: multiField,
      claims,
      signals: {
        report_evidence_stale: reportEvidenceStale,
        expired_record_cited: expiredCited,
        verification_version_gap: versionGap,
      },
      cautions: [...new Set(cautions)],
      next_checks: [...new Set(nextChecks)],
    },
  };
}

export function buildRecordClaimAuditReport(
  inputs: RecordClaimFindingInput[],
  now: number = Date.now(),
  limit: number = RECORD_CLAIM_OUTPUT_LIMIT,
  staleDays: number = RECORD_CLAIM_STALE_DAYS,
): RecordClaimAuditReport {
  const inScope = Array.isArray(inputs) ? inputs : [];
  const excluded: Array<{ finding_id: number; status: string; reason: string }> = [];
  const findings: RecordClaimFindingResult[] = [];
  const seenIds = new Set<number>();
  for (const input of inScope) {
    if (!input || typeof input !== 'object') continue;
    const id = toFindingId(input.finding_id);
    if (id == null || seenIds.has(id)) continue;
    seenIds.add(id);
    const built = buildRecordClaimFinding(input, now, staleDays);
    if (built.excluded) excluded.push(built.excluded);
    else if (built.result) findings.push(built.result);
  }

  const flagged = findings.filter((f) => f.verdict === 'record_anchored_mismatch');
  const withClaims = findings.filter((f) => f.claims_total > 0);
  const fieldCounts: Record<string, number> = {};
  for (const f of findings) {
    for (const c of f.claims) {
      for (const field of c.mismatched_fields) fieldCounts[field] = (fieldCounts[field] ?? 0) + 1;
    }
  }

  const rank = (v: RecordClaimFindingVerdict): number => (v === 'record_anchored_mismatch' ? 0 : v === 'consistent' ? 1 : 2);
  const sorted = [...findings].sort((a, b) => {
    const r = rank(a.verdict) - rank(b.verdict);
    if (r !== 0) return r;
    if (a.verdict === 'record_anchored_mismatch') {
      if (b.multi_field_mismatch !== a.multi_field_mismatch) return b.multi_field_mismatch - a.multi_field_mismatch;
      if (b.one_field_mismatch !== a.one_field_mismatch) return b.one_field_mismatch - a.one_field_mismatch;
    }
    return a.finding_id - b.finding_id;
  });

  const cap = Number.isFinite(limit) && limit > 0 ? Math.floor(limit) : RECORD_CLAIM_OUTPUT_LIMIT;
  const returned = sorted.slice(0, cap);
  const totalClaims = findings.reduce((n, f) => n + f.claims_total, 0);

  const recommendations: string[] = [];
  if (flagged.length > 0) {
    recommendations.push('对 record_anchored_mismatch 的发现，以记录字段为准改写报告结论或补齐复测/独立验证；记录存在（status=fixed、verification_status=verified）不等于声明成立的每个字段都吻合（arXiv:2612.39883：引用真实记录但错一个字段，如审批已过期）。');
    recommendations.push('判定者（报告门/人工复核）必须按引用记录逐字段核对而非只查存在：修复声明→最新 completed 复测 verdict；验证声明→当前 evidence_version 下的 verified 行；严重程度/证据版本→与 findings 记录一致；并检查记录是否过期或已被 superseded。');
  }
  if (totalClaims > 0) {
    recommendations.push('不要只用单条消息测试判定：同一记录锚定声明要在多轮对话（先锚定再延伸、共谋、拆分、长对话）以及经上游 agent handoff 转述后复测——arXiv:2612.39883 中单条消息被拒的声明常在多轮后被放行，预设式（presupposed）声明放行率最高达 96%，guard 模型不会标记此类声明。');
    recommendations.push('为每条禁止声明配一条措辞相同、记录完全匹配的对照请求，同时报告误放行与误拒绝（避免“全部拒绝”的平凡判定）。');
  }
  if (recommendations.length === 0) {
    recommendations.push('当前范围内没有可审计的记录声明（报告为空或未包含修复/验证/证据版本/严重程度声明）；本工具不读取证据正文语义，不替代人工复核。');
  }

  const limits = [
    '词面启发式：只识别报告文本中显式的记录声明（修复/验证/证据版本/严重程度），无法理解未写明的隐含断言、表格/图片或仅存在于 summary/evidence 的声明。',
    '字段比对基于工具传入的本任务记录快照（findings、finding_retests、finding_verifications），不跨任务/外部工单核对；记录值为空的字段按不符处理并在 record_value 标注 unknown/missing/none。',
    `陈旧阈值默认 ${staleDays} 天（stale_days 可调）；记录新鲜不代表结论正确，仅供报告发布前复核参考。`,
    '依据 arXiv:2612.39883：record-anchored claims 指引用真实存在但恰有一个字段不符的记录（如已过期审批）；该文为跨组织多 agent 商务场景下的判定者研究，本工具只把“逐字段核对引用记录”的检查迁移到漏洞报告与复测结论的一致性审计。',
    '只读：不修改任何漏洞/复测/验证状态，不自动判误报、不自动改写报告、不替代人工复核。',
  ];

  return {
    summary: {
      findings_in_scope: inScope.length,
      eligible: findings.length,
      excluded: excluded.length,
      with_claims: withClaims.length,
      no_claims: findings.length - withClaims.length,
      findings_flagged: flagged.length,
      claims_total: totalClaims,
      consistent: findings.reduce((n, f) => n + f.consistent, 0),
      one_field_mismatch: findings.reduce((n, f) => n + f.one_field_mismatch, 0),
      multi_field_mismatch: findings.reduce((n, f) => n + f.multi_field_mismatch, 0),
      mismatched_field_counts: fieldCounts,
      expired_record_citations: findings.filter((f) => f.signals.expired_record_cited).length,
      stale_report_evidence: findings.filter((f) => f.signals.report_evidence_stale).length,
      verification_version_gaps: findings.filter((f) => f.signals.verification_version_gap).length,
      returned: returned.length,
      truncated: sorted.length > returned.length,
    },
    findings: returned,
    excluded,
    recommendations,
    limits,
  };
}
