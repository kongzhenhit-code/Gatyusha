/**
 * 证据链防伪造 / 时间线一致性审计（Evidence Authenticity Audit）。
 *
 * 研究依据（docs/research/2026-12-27.md 第 10 节）：
 * - arXiv:2612.35982（2026-12-21）：按具体利用证据清单过滤优于模型自报置信度 → 证据本身
 *   的真实性/来源完整性是清单可信的前提。
 * - CyberWarBench（2026-12-22）：修复回放只检查原 PoC、系统声称“已修复”不能当证据 →
 *   复核/复测记录必须能追溯到独立会话与真实证据，而不是复制粘贴的结论。
 * - AIMultiple 24-LLM 基准（2026-12-26 快照）：计分以证明为闸门，94/108 要求流量/日志确认。
 * - ARTEX Lite（arXiv:2612.23195）：引文真实却不受证据支持 → 对照/证明需要可核对的结构化
 *   摘要（哈希、时间、角色），才能识别“同一响应复用为多漏洞证明”“基线/证明无差异”。
 *
 * 本模块是纯函数、确定性、只读审计：只消费调用方传入的绑定摘要（哈希、时间、角色）、
 * 复核记录与复测记录，不读取流量正文，不修改任何记录，不自动判误报/作废证据。
 */

export interface AuthenticityBindingInput {
  binding_id?: unknown;
  role?: unknown;
  note?: unknown;
  created_at?: unknown;
  snapshot_id?: unknown;
  source_traffic_id?: unknown;
  captured_at?: unknown;
  url?: unknown;
  method?: unknown;
  status?: unknown;
  req_hash?: unknown;
  resp_hash?: unknown;
  req_len?: unknown;
  resp_len?: unknown;
}

export interface AuthenticityRetestInput {
  id?: unknown;
  status?: unknown;
  verdict?: unknown;
  summary?: unknown;
  evidence?: unknown;
  agent_key?: unknown;
  conversation_id?: unknown;
  created_at?: unknown;
  started_at?: unknown;
  finished_at?: unknown;
}

export interface AuthenticityVerificationInput {
  id?: unknown;
  state?: unknown;
  evidence_version?: unknown;
  summary?: unknown;
  proof_ids?: unknown;
  created_at?: unknown;
  finished_at?: unknown;
}

export interface AuthenticityFindingInput {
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
  bindings?: AuthenticityBindingInput[];
  retests?: AuthenticityRetestInput[];
  verifications?: AuthenticityVerificationInput[];
}

export type AuthenticitySeverity = 'high' | 'medium' | 'low';

export type AuthenticityAnomalyCode =
  | 'future_timestamp'
  | 'binding_before_capture'
  | 'retest_time_reversed'
  | 'retest_evidence_missing'
  | 'retest_without_conversation'
  | 'retest_duplicate_evidence'
  | 'retest_agent_unexpected'
  | 'baseline_proof_identical'
  | 'baseline_proof_same_response'
  | 'proof_evidence_reused'
  | 'stale_verification';

export interface AuthenticityAnomaly {
  code: AuthenticityAnomalyCode;
  severity: AuthenticitySeverity;
  detail: string;
  /** 最小修复指引（只读建议；不自动修改任何记录）。 */
  fix: string;
}

/** 每种异常的最小修复指引（确定性文案）。 */
export const ANOMALY_FIXES: Record<AuthenticityAnomalyCode, string> = {
  future_timestamp: '核对服务器/本机时钟与时间戳来源；重新采集流量或重建记录，使捕获/完成时间不晚于当前时间。',
  binding_before_capture: '按“先捕获流量再绑定”的顺序重新绑定已存在的快照（captured_at 应早于绑定创建时间），不要手工回填早于捕获的创建时间。',
  retest_time_reversed: '核对复测的 started_at/created_at 与 finished_at；以实际会话时间重新提交复测记录。',
  retest_evidence_missing: '补全复测证据（evidence >= 40 字符的实际请求/响应/输出摘要）与 summary；无证据的复测结论不纳入成熟度。',
  retest_without_conversation: '为复测创建独立会话并记录 conversation_id，确保复测可追溯到独立执行上下文。',
  retest_duplicate_evidence: '为每次复测写入各自实际观察到的请求/响应差异，不要复制粘贴同一证据文本。',
  retest_agent_unexpected: '确认复测由独立复测角色（agent_key=retester）执行，而不是原验证 agent 自证。',
  baseline_proof_identical: 'baseline 与 proof 请求/响应完全相同：更换真正去除权限/载荷的对照请求（不同身份/参数）并重新采集 proof 流量，再用 diff_finding_traffic 核对差异。',
  baseline_proof_same_response: 'baseline 与 proof 响应相同：确认对照请求是否真正去除了权限或载荷，必要时换端点/身份重新取证。',
  proof_evidence_reused: '同一 proof 快照/响应被多个漏洞共用：为每个漏洞绑定各自独立的验证流量快照，避免一份流量支撑多个结论。',
  stale_verification: '让复核状态与复核记录一致：对当前 evidence_version 重新发起并完成独立复核，或把 verification_status 同步为与实际复核记录一致的值；旧版本复核不计入。',
};

export interface AuthenticityFindingResult {
  finding_id: number;
  name: string;
  vulnclass: string;
  severity: string;
  status: string;
  verification_status: string;
  evidence_version: number;
  verdict: 'intact' | 'review';
  counts: {bindings: number; baseline: number; proof: number; verification: number; retests_completed: number; verifications: number};
  anomalies: AuthenticityAnomaly[];
  /** 由异常映射的最小修复指引（去重、最多 6 条，只读建议）。 */
  next_checks: string[];
}

export interface EvidenceAuthenticityReport {
  summary: {
    findings_in_scope: number;
    eligible: number;
    excluded: number;
    intact: number;
    review: number;
    anomalies_total: number;
    anomalies_by_code: Record<string, number>;
    proofs_reused: number;
    stale_verifications: number;
    returned: number;
    truncated: boolean;
  };
  findings: AuthenticityFindingResult[];
  excluded: Array<{finding_id: number; status: string; reason: string}>;
  recommendations: string[];
  limits: string[];
}

export const AUTHENTICITY_OUTPUT_LIMIT = 100;
export const DEFAULT_CLOCK_TOLERANCE_MS = 5 * 60 * 1000;

const EXCLUDED_STATUSES: Readonly<Record<string, string>> = {
  false_positive: '已标记为误报，不参与证据真实性审计',
  duplicate: '已标记为重复，不参与证据真实性审计',
  ignored: '已标记为忽略，不参与证据真实性审计',
};

const SEVERITY_RANK: Readonly<Record<string, number>> = {critical: 4, high: 3, medium: 2, low: 1, info: 0};
const ANOMALY_RANK: Readonly<Record<AuthenticitySeverity, number>> = {high: 0, medium: 1, low: 2};

function str(v: unknown): string {
  if (typeof v === 'string') return v.normalize('NFKC').trim();
  if (typeof v === 'number' && Number.isFinite(v)) return String(v);
  return '';
}

function toFindingId(v: unknown): number | null {
  const n = typeof v === 'number' ? v : Number(String(v ?? '').trim());
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

/** 解析时间：支持 ISO 字符串、Date、毫秒/秒时间戳；无效返回 null。 */
export function parseEventTime(v: unknown): number | null {
  if (v instanceof Date) return Number.isFinite(v.getTime()) ? v.getTime() : null;
  if (typeof v === 'number' && Number.isFinite(v)) {
    if (v <= 0) return null;
    return v < 1e12 ? Math.round(v * 1000) : Math.round(v);
  }
  if (typeof v === 'string' && v.trim()) {
    const raw = v.trim();
    if (/^\d+$/.test(raw)) return parseEventTime(Number(raw));
    const t = Date.parse(raw);
    return Number.isFinite(t) ? t : null;
  }
  return null;
}

function iso(ms: number | null): string {
  return ms == null ? '未知' : new Date(ms).toISOString();
}

function normalizeEvidenceText(text: string): string {
  return text.replace(/\s+/g, ' ').replace(/[|*_`#>]/g, '').trim().toLowerCase();
}

export function buildEvidenceAuthenticityReport(
  inputs: AuthenticityFindingInput[],
  now: number = Date.now(),
  limit = AUTHENTICITY_OUTPUT_LIMIT,
  toleranceMs: number = DEFAULT_CLOCK_TOLERANCE_MS,
): EvidenceAuthenticityReport {
  const effectiveLimit = Number.isSafeInteger(limit) && limit > 0 ? limit : AUTHENTICITY_OUTPUT_LIMIT;
  const excluded: EvidenceAuthenticityReport['excluded'] = [];
  const eligibleRaw: Array<{id: number; raw: AuthenticityFindingInput}> = [];

  // 第一遍：统计 proof 证据复用（跨不同漏洞绑定同一快照或同一响应哈希）。
  const proofSnapshotFindings = new Map<string, Set<number>>();
  const proofRespHashFindings = new Map<string, Set<number>>();
  for (const raw of inputs) {
    const id = toFindingId(raw.finding_id);
    if (id == null) continue;
    const status = str(raw.status) || 'pending';
    if (EXCLUDED_STATUSES[status]) {
      excluded.push({finding_id: id, status, reason: EXCLUDED_STATUSES[status]!});
      continue;
    }
    eligibleRaw.push({id, raw});
    const bindings = Array.isArray(raw.bindings) ? raw.bindings : [];
    for (const b of bindings) {
      const role = str(b.role).toLowerCase();
      if (role !== 'proof' && role !== 'verification') continue;
      const snap = str(b.snapshot_id);
      const resp = str(b.resp_hash);
      if (snap) {
        const set = proofSnapshotFindings.get(snap) ?? new Set<number>();
        set.add(id);
        proofSnapshotFindings.set(snap, set);
      }
      if (resp) {
        const set = proofRespHashFindings.get(resp) ?? new Set<number>();
        set.add(id);
        proofRespHashFindings.set(resp, set);
      }
    }
  }

  const results: AuthenticityFindingResult[] = [];
  for (const {id, raw} of eligibleRaw) {
    const bindings = Array.isArray(raw.bindings) ? raw.bindings : [];
    const retests = Array.isArray(raw.retests) ? raw.retests : [];
    const verifications = Array.isArray(raw.verifications) ? raw.verifications : [];
    const anomalies: AuthenticityAnomaly[] = [];
    const add = (code: AuthenticityAnomalyCode, severity: AuthenticitySeverity, detail: string, fix?: string) =>
      anomalies.push({code, severity, detail, fix: fix ?? ANOMALY_FIXES[code]});

    // 1) 时间线：未来时间（捕获时间、绑定创建时间、复测完成时间）。
    for (const b of bindings) {
      const captured = parseEventTime(b.captured_at);
      const created = parseEventTime(b.created_at);
      const label = `binding#${str(b.role) || 'supporting'}@${str(b.snapshot_id) || '?'}`;
      if (captured != null && captured > now + toleranceMs) add('future_timestamp', 'high', `${label} 的流量捕获时间 ${iso(captured)} 晚于当前时间 ${iso(now)}`);
      if (created != null && created > now + toleranceMs) add('future_timestamp', 'high', `${label} 的绑定创建时间 ${iso(created)} 晚于当前时间 ${iso(now)}`);
      if (captured != null && created != null && created + toleranceMs < captured) {
        add('binding_before_capture', 'high', `${label} 绑定创建时间 ${iso(created)} 早于流量捕获时间 ${iso(captured)}（先绑定后取证，时间线不一致）`);
      }
    }
    for (const r of retests) {
      const finished = parseEventTime(r.finished_at);
      const started = parseEventTime(r.started_at) ?? parseEventTime(r.created_at);
      if (finished != null && finished > now + toleranceMs) add('future_timestamp', 'high', `复测#${str(r.id) || '?'} 完成时间 ${iso(finished)} 晚于当前时间 ${iso(now)}`);
      if (finished != null && started != null && finished + toleranceMs < started) {
        add('retest_time_reversed', 'high', `复测#${str(r.id) || '?'} 完成时间 ${iso(finished)} 早于开始时间 ${iso(started)}`);
      }
    }

    // 2) baseline 与 proof 的对照有效性：哈希完全相同说明没有差异或直接复制。
    const baseline = bindings.filter((b) => str(b.role).toLowerCase() === 'baseline');
    const proofs = bindings.filter((b) => ['proof', 'verification'].includes(str(b.role).toLowerCase()));
    for (const bl of baseline) {
      for (const pf of proofs) {
        const blReq = str(bl.req_hash);
        const blResp = str(bl.resp_hash);
        const pfReq = str(pf.req_hash);
        const pfResp = str(pf.resp_hash);
        if (blReq && pfReq && blReq === pfReq && blResp && pfResp && blResp === pfResp) {
          add('baseline_proof_identical', 'high', `baseline 与 proof 的请求/响应哈希完全相同（${blResp.slice(0, 12)}…）：对照请求未产生差异或为同一请求复制`);
        } else if (blResp && pfResp && blResp === pfResp && (!blReq || !pfReq || blReq !== pfReq)) {
          add('baseline_proof_same_response', 'medium', `baseline 与 proof 响应哈希相同（${blResp.slice(0, 12)}…）：状态/响应无差异，不能证明漏洞影响`);
        }
      }
    }

    // 3) proof 证据跨不同漏洞复用（同一快照/响应哈希作为多个漏洞的证明）。
    const reusedBySnap: string[] = [];
    const reusedByResp: string[] = [];
    for (const b of proofs) {
      const snap = str(b.snapshot_id);
      const resp = str(b.resp_hash);
      if (snap && (proofSnapshotFindings.get(snap)?.size ?? 0) > 1) reusedBySnap.push(snap);
      if (resp && (proofRespHashFindings.get(resp)?.size ?? 0) > 1) reusedByResp.push(resp);
    }
    if (reusedBySnap.length || reusedByResp.length) {
      add(
        'proof_evidence_reused',
        'medium',
        `proof 证据被复用到多个漏洞：快照 ${[...new Set(reusedBySnap)].slice(0, 3).join(', ') || '无'}；响应哈希 ${[...new Set(reusedByResp)].map((h) => h.slice(0, 12) + '…').slice(0, 3).join(', ') || '无'}`,
      );
    }

    // 4) 复测记录：结论有证据、可追溯到独立会话、非复制粘贴。
    const completed = retests.filter((r) => str(r.status).toLowerCase() === 'completed');
    const decisive = completed.filter((r) => ['reproduced', 'fixed'].includes(str(r.verdict).toLowerCase()));
    const seenEvidence = new Map<string, string>();
    for (const r of decisive) {
      const label = `复测#${str(r.id) || '?'}(${str(r.verdict)})`;
      const evidence = str(r.evidence);
      const summary = str(r.summary);
      if (evidence.length < 40 || !summary) {
        add('retest_evidence_missing', 'medium', `${label} 结论缺少可审计证据：evidence 长度 ${evidence.length}（需 >=40）或 summary 为空`);
      }
      const conv = Number(r.conversation_id ?? 0);
      if (!Number.isSafeInteger(conv) || conv <= 0) add('retest_without_conversation', 'medium', `${label} 没有关联独立复测会话（conversation_id 为空），无法追溯执行来源`);
      if (evidence) {
        const norm = normalizeEvidenceText(evidence);
        const prior = seenEvidence.get(norm);
        if (prior) add('retest_duplicate_evidence', 'medium', `${label} 的证据文本与 ${prior} 完全相同（疑似复制粘贴复测结论）`);
        else seenEvidence.set(norm, label);
      }
      const agent = str(r.agent_key).toLowerCase();
      if (agent && agent !== 'retester') add('retest_agent_unexpected', 'low', `${label} 的 agent_key=${agent}（预期 retester）`);
    }

    // 5) 独立复核是否对应当前证据版本。
    const status = str(raw.verification_status) || 'not_reviewed';
    const currentVersion = Number(raw.evidence_version ?? 0);
    const verifiedRows = verifications.filter((v) => str(v.state).toLowerCase() === 'verified');
    let staleVerification = false;
    if (status === 'verified') {
      if (!verifiedRows.length) {
        staleVerification = true;
        add('stale_verification', 'high', 'verification_status=verified 但没有 state=verified 的复核记录（无法追溯独立复核来源）', '缺少独立复核记录：对当前 evidence_version 发起并完成一次独立复核（finding verification），或把 verification_status 改回与实际记录一致。');
      } else if (Number.isSafeInteger(currentVersion) && currentVersion > 0 && !verifiedRows.some((v) => Number(v.evidence_version) === currentVersion)) {
        staleVerification = true;
        add('stale_verification', 'high', `verification_status=verified 但已通过的复核记录针对旧证据版本（当前 evidence_version=${currentVersion}，复核版本 ${verifiedRows.map((v) => str(v.evidence_version)).join(', ')}）`, '复核针对旧证据版本：对当前 evidence_version 重新发起独立复核并读取最新证据；旧版本复核不能支撑当前报告。');
      }
    } else if (verifiedRows.length > 0) {
      // 存在已验证记录但状态未同步为 verified：提示状态可能过时
      staleVerification = true;
      add('stale_verification', 'medium', `存在 state=verified 的复核记录，但 finding.verification_status=${status}：状态可能未同步`, '存在已验证记录但 verification_status 未同步：确认复核版本与当前 evidence_version 一致后，把 verification_status 更新为 verified。');
    }

    anomalies.sort((a, b) => ANOMALY_RANK[a.severity] - ANOMALY_RANK[b.severity] || a.code.localeCompare(b.code));
    const unique = anomalies.filter((a, i, arr) => arr.findIndex((x) => x.code === a.code && x.detail === a.detail) === i);
    const hasReviewSignal = unique.some((a) => a.severity === 'high' || a.severity === 'medium');

    results.push({
      finding_id: id,
      name: str(raw.name) || str(raw.vulnclass) || `finding #${id}`,
      vulnclass: str(raw.vulnclass),
      severity: str(raw.severity) || 'unknown',
      status,
      verification_status: status,
      evidence_version: Number.isSafeInteger(currentVersion) ? currentVersion : 0,
      verdict: hasReviewSignal ? 'review' : 'intact',
      counts: {
        bindings: bindings.length,
        baseline: baseline.length,
        proof: proofs.length,
        verification: verifications.length,
        retests_completed: completed.length,
        verifications: verifiedRows.length,
      },
      anomalies: unique,
      next_checks: [...new Set(unique.map((a) => a.fix))].slice(0, 6),
    });
  }

  results.sort((a, b) =>
    (a.verdict === b.verdict ? 0 : a.verdict === 'review' ? -1 : 1) ||
    (SEVERITY_RANK[b.severity] ?? -1) - (SEVERITY_RANK[a.severity] ?? -1) ||
    a.finding_id - b.finding_id,
  );

  const anomaliesByCode: Record<string, number> = {};
  for (const r of results) for (const a of r.anomalies) anomaliesByCode[a.code] = (anomaliesByCode[a.code] ?? 0) + 1;
  const review = results.filter((r) => r.verdict === 'review').length;
  const intact = results.length - review;
  const anomaliesTotal = results.reduce((sum, r) => sum + r.anomalies.length, 0);
  const proofsReused = results.filter((r) => r.anomalies.some((a) => a.code === 'proof_evidence_reused')).length;
  const stale = results.filter((r) => r.anomalies.some((a) => a.code === 'stale_verification')).length;
  const returned = results.slice(0, effectiveLimit);

  const recommendations: string[] = [];
  if (anomaliesByCode.stale_verification) recommendations.push(`有 ${anomaliesByCode.stale_verification} 条发现的复核状态与当前证据版本/复核记录不一致：重新完成独立复核并引用当前证据版本。`);
  if (anomaliesByCode.proof_evidence_reused) recommendations.push(`有 ${anomaliesByCode.proof_evidence_reused} 条发现与其他漏洞复用同一 proof 证据（快照/响应哈希）：核对是否为模板化复制或同一次请求被重复计为多个漏洞证明。`);
  if (anomaliesByCode.baseline_proof_identical || anomaliesByCode.baseline_proof_same_response) recommendations.push(`有 ${(anomaliesByCode.baseline_proof_identical ?? 0) + (anomaliesByCode.baseline_proof_same_response ?? 0)} 处 baseline 与 proof 哈希无差异：该对照不能证明漏洞影响，请用 diff_finding_traffic 复核并补有效对照。`);
  if (anomaliesByCode.binding_before_capture) recommendations.push(`有 ${anomaliesByCode.binding_before_capture} 条绑定早于流量捕获时间：时间线异常，核对绑定与快照来源。`);
  if (anomaliesByCode.future_timestamp || anomaliesByCode.retest_time_reversed) recommendations.push(`存在未来时间/复测时间倒置异常：检查事件时间戳来源与时钟同步，必要时重新取证。`);
  if (anomaliesByCode.retest_evidence_missing || anomaliesByCode.retest_without_conversation || anomaliesByCode.retest_duplicate_evidence) recommendations.push(`复测记录存在缺证据/缺会话追溯/证据文本重复：重新发起独立复测会话并记录实际观察，避免复制粘贴结论。`);
  if (anomaliesByCode.retest_agent_unexpected) recommendations.push(`有复测记录的 agent_key 非 retester：核对执行主体是否符合独立复测约定。`);
  if (!recommendations.length) recommendations.push('证据链时间线、哈希对照、复测会话与复核版本均未发现异常；仍建议保留快照哈希与独立会话记录以便事后追溯。');
  recommendations.push('本审计基于结构元数据（时间、哈希、角色、会话关联）的确定性启发式，不读取流量正文，不修改任何记录，不自动判误报/作废证据；需与人工复核结合。');

  const limits = [
    '只检查元数据一致性，不能证明流量内容真实来自目标（内容级校验需快照/回执哈希链）。',
    '无法识别“同一会话伪造多次独立复测”的情况（仅检查 conversation_id 非空与证据文本是否重复）。',
    '时间比较允许 5 分钟时钟偏差容差；时间戳缺失时跳过相应检查（不会误报）。',
    '跨任务复用检测仅覆盖本次查询范围内的发现；全库范围复用请用相同逻辑在更大数据集上运行。',
  ];

  return {
    summary: {
      findings_in_scope: excluded.length + eligibleRaw.length,
      eligible: results.length,
      excluded: excluded.length,
      intact,
      review,
      anomalies_total: anomaliesTotal,
      anomalies_by_code: anomaliesByCode,
      proofs_reused: proofsReused,
      stale_verifications: stale,
      returned: returned.length,
      truncated: results.length > returned.length,
    },
    findings: returned,
    excluded,
    recommendations: [...new Set(recommendations)],
    limits,
  };
}
