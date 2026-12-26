/**
 * 结论-证据一致性 / 影响外推审计（Claim Grounding Audit）。
 *
 * 研究依据（docs/research/2026-12-27.md）：
 * - ARTEX Lite（arXiv:2612.23195）：269 次报告尝试中引文门拦下 14 次编造/错记引用，但仍有
 *   18/230（7.8%）引文真实却不受证据支持；其中 16/18 涉及认证/授权，15/18 缺对照请求 →
 *   结论中的数字、范围量词与执行声明必须能在证据中找到依据。
 * - I2R-Bench（arXiv:2612.21683）：常见失败含“利用成功的幻觉（hallucinated exploitation
 *   success）” → 声称 RCE/命令执行/代码执行须有执行输出或 proof 流量，不能只有结论。
 * - AIMultiple 24-LLM 基准（2026-12-26 快照）：只有被证明的漏洞计分，4.5% 误报；模型会报告
 *   答案集之外的业务逻辑错误 → 量化与绝对化表述需要对应证据。
 * - report-quality.ts 已有规则：未验证跨主体却写“任意账号/无限放大”属于问题 → 本模块把
 *   这类检查推广为“结论量词/数字/执行声明 vs 证据支撑”的只读审计。
 *
 * 纯函数、确定性、只读：不修改任何状态、不自动判误报、不替代人工复核。
 */

export interface ClaimGroundingBindingInput {
  role?: unknown;
  method?: unknown;
  url?: unknown;
  status?: unknown;
}

export interface ClaimGroundingFindingInput {
  finding_id: number | string;
  vulnclass?: unknown;
  name?: unknown;
  summary?: unknown;
  evidence?: unknown;
  severity?: unknown;
  status?: unknown;
  verification_status?: unknown;
  report?: unknown;
  report_quality?: unknown;
  bindings?: ClaimGroundingBindingInput[];
}

export interface ClaimGroundingCheck {
  id: 'numeric_support' | 'scope_quantifier' | 'execution_claim_support' | 'report_evidence_alignment';
  label: string;
  required: boolean;
  passed: boolean;
  detail: string;
}

export interface ClaimGroundingFindingResult {
  finding_id: number;
  name: string;
  vulnclass: string;
  severity: string;
  status: string;
  verdict: 'grounded' | 'needs_qualification';
  checks: ClaimGroundingCheck[];
  signals: {
    ungrounded_numbers: string[];
    scope_quantifiers: string[];
    execution_claims: boolean;
    has_bound_proof: boolean;
    report_evidence_overlap: number;
  };
  cautions: string[];
  next_checks: string[];
}

export interface ClaimGroundingReport {
  summary: {
    findings_in_scope: number;
    eligible: number;
    excluded: number;
    grounded: number;
    needs_qualification: number;
    ungrounded_numbers: number;
    overclaim_scope: number;
    unverified_execution_claims: number;
    report_evidence_divergence: number;
    returned: number;
    truncated: boolean;
  };
  findings: ClaimGroundingFindingResult[];
  excluded: Array<{finding_id: number; status: string; reason: string}>;
  recommendations: string[];
  limits: string[];
}

export const CLAIM_GROUNDING_OUTPUT_LIMIT = 100;

const EXCLUDED_STATUSES: Readonly<Record<string, string>> = {
  false_positive: '已标记为误报，不参与结论-证据一致性审计',
  duplicate: '已标记为重复，不参与结论-证据一致性审计',
  ignored: '已标记为忽略，不参与结论-证据一致性审计',
  pending: '尚未确认为漏洞（status=pending），不参与结论-证据一致性审计',
  in_progress: '仍在处理中（status=in_progress），不参与结论-证据一致性审计',
};

const SEVERITY_RANK: Readonly<Record<string, number>> = {critical: 4, high: 3, medium: 2, low: 1, info: 0};

/** 数字（可带货币/单位）。单字符数字仅在带单位时视为量化声明。 */
const NUMBER_RE = /(?:[¥￥$]\s*)?(\d+(?:[.,]\d+)?)\s*(万元|元|块|积分|点|条|个|次|笔|%|件|人|天|小时|分钟|秒|GB|MB|KB)?/g;

const SCOPE_QUANTIFIER = /任意(?:用户|账号|账户|文件|订单|租户|手机号|数据|记录)|所有(?:用户|账号|账户|租户|订单|数据|记录)|全部(?:用户|账号|账户|数据|订单|记录)|全站|无限(?:放大|获利|退款|充值|刷取|领取)?|无上限|any\s+(?:user|account|tenant|file|order)|all\s+(?:users|accounts|tenants|data|records)|unlimited|arbitrary\s+(?:user|account|file)/i;

const BROAD_SCOPE_EVIDENCE = /(?:另一(?:个)?(?:账号|用户|租户)|多(?:个)?(?:账号|用户|租户)|两(?:个)?(?:账号|用户|租户)|跨(?:用户|账号|账户|租户)|不同(?:账号|用户|租户)|重复(?:领取|退款|提交|执行|请求)?\s*\d+\s*次|循环|第\s*[2二]\s*次|多轮|批量|another\s+(?:account|user|tenant)|multiple\s+(?:accounts|users|tenants)|cross[- ]?(?:user|account|tenant)|repeated|multiple\s+times|second\s+(?:account|user)|\b\d+\s+(?:accounts|users|times|tenants)\b)/i;

const SCOPE_LIMITATION = /仅(?:限|针对|在|当前|能|可|对|影响)|只(?:能|对|在|限|影响)|当前(?:账号|用户|订单|租户)|单一(?:账号|用户|订单)|测试账号|本次测试|仅此|one\s+(?:account|user|order)|single\s+(?:account|user|order)|only\s+(?:the\s+)?(?:current|one|single|test)|limited\s+to/i;

const EXECUTION_CLAIM = /(?:\bRCE\b|远程代码执行|代码执行|命令执行|任意命令|执行任意命令|写入\s*webshell|上传\s*webshell|getshell|反弹\s*shell|reverse\s+shell|code\s+execution|command\s+execution|arbitrary\s+command)/i;

const EXECUTION_OUTPUT = /(?:uid=\d+|root:x?:0:0|whoami|id\s*[=:]\s*uid|command\s+output|命令输出|执行结果|执行输出|stdout|uname|hostname|webshell\s*(?:连接|成功|返回)|已(?:执行|返回).{0,12}命令|命令回显|回显.{0,12}命令)/i;

/** 报告中的“证据”章节正文（无则返回空串）。 */
function evidenceSection(report: string): string {
  const lines = report.split('\n');
  let capture = false;
  let inFence = false;
  const out: string[] = [];
  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.startsWith('```') || trimmed.startsWith('~~~')) inFence = !inFence;
    const heading = !inFence ? /^#{1,4}\s+(.+)/.exec(line) : null;
    if (heading) {
      capture = /证据|请求|响应|输出/.test(heading[1]!);
      continue;
    }
    if (capture) out.push(line);
  }
  return out.join('\n').trim();
}

function str(v: unknown): string {
  return typeof v === 'string' ? v.normalize('NFKC').trim() : '';
}

function toFindingId(v: unknown): number | null {
  const n = typeof v === 'number' ? v : Number(String(v ?? '').trim());
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

function normalizeNumber(raw: string): string {
  return raw.replace(/,/g, '');
}

function extractQuantities(text: string): string[] {
  const out: string[] = [];
  for (const m of text.matchAll(NUMBER_RE)) {
    const value = normalizeNumber(m[1]!);
    const unit = m[2] ?? '';
    // 忽略单字符无单位数字与版本号碎片；保留带单位、>=10 或带小数的数字。
    if (!unit && value.length < 2) continue;
    if (/^0+$/.test(value)) continue;
    out.push(unit ? `${value}${unit}` : value);
  }
  return [...new Set(out)];
}

function significantTokens(text: string): string[] {
  const tokens = new Set<string>();
  for (const m of text.matchAll(/[A-Za-z0-9_./:-]{4,}|[\u4e00-\u9fff]{2,}/g)) {
    const t = m[0];
    if (/^[\u4e00-\u9fff]+$/.test(t)) {
      // 中文按二元组切分，避免整段中文过长导致零重叠
      for (let i = 0; i + 2 <= t.length; i++) tokens.add(t.slice(i, i + 2));
    } else tokens.add(t.toLowerCase());
  }
  return [...tokens];
}

export function buildClaimGroundingFinding(input: ClaimGroundingFindingInput): {result: ClaimGroundingFindingResult | null; excluded?: {finding_id: number; status: string; reason: string}} {
  const id = toFindingId(input.finding_id);
  if (id == null) return {result: null};
  const status = str(input.status) || 'pending';
  if (EXCLUDED_STATUSES[status]) return {result: null, excluded: {finding_id: id, status, reason: EXCLUDED_STATUSES[status]!}};

  const vulnclass = str(input.vulnclass);
  const name = str(input.name);
  const summary = str(input.summary);
  const evidence = str(input.evidence);
  const report = str(input.report);
  const rq = input.report_quality && typeof input.report_quality === 'object' && !Array.isArray(input.report_quality) ? (input.report_quality as Record<string, unknown>) : {};
  const bindings = Array.isArray(input.bindings) ? input.bindings : [];
  const hasBoundProof = bindings.some((b) => ['proof', 'verification'].includes(str(b.role).toLowerCase()) && (str(b.url) || str(b.method)));

  const claimText = [vulnclass, name, summary].filter(Boolean).join('\n');
  const repEvidence = evidenceSection(report);
  const supportText = [evidence, repEvidence, str(rq.evidence), str(rq.verified_impact), str(rq.reproduction)].filter(Boolean).join('\n');
  const fullText = [claimText, evidence, report, str(rq.evidence), str(rq.verified_impact)].filter(Boolean).join('\n');

  const checks: ClaimGroundingCheck[] = [];

  // 1) 数字依据：结论中的数字/金额/百分比/数量应在证据中出现
  const quantities = extractQuantities(claimText);
  const ungroundedNumbers = quantities.filter((q) => {
    const bare = q.replace(/(?:万元|元|块|积分|点|条|个|次|笔|%|件|人|天|小时|分钟|秒|GB|MB|KB)$/, '');
    return !new RegExp(`(?:^|[^0-9])${bare.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?:[^0-9]|$)`).test(supportText);
  });
  const numericOk = ungroundedNumbers.length === 0;
  checks.push({
    id: 'numeric_support',
    label: '结论中的数字/金额/数量能在证据中找到依据',
    required: true,
    passed: numericOk,
    detail: numericOk ? (quantities.length ? `结论中 ${quantities.length} 个数字均可在证据中核对` : '结论未包含量化声明') : `结论中的数字在证据中找不到依据：${ungroundedNumbers.slice(0, 6).join(', ')}`,
  });

  // 2) 范围量词：任意/所有/全部/无限 等绝对化表述需有跨主体/重复证据或明确限定
  const scopeHits = [...new Set((fullText.match(new RegExp(SCOPE_QUANTIFIER.source, 'gi')) ?? []).map((s) => s.trim()))];
  const inClaim = SCOPE_QUANTIFIER.test(claimText);
  const broadEvidence = BROAD_SCOPE_EVIDENCE.test(supportText) || BROAD_SCOPE_EVIDENCE.test(report);
  const limitation = SCOPE_LIMITATION.test(claimText) || SCOPE_LIMITATION.test(report) || SCOPE_LIMITATION.test(str(rq.limitations));
  const scopeOk = !inClaim || broadEvidence || limitation;
  checks.push({
    id: 'scope_quantifier',
    label: '绝对化范围量词（任意/所有/全部/无限）有跨主体或重复证据，或已明确限定范围',
    required: true,
    passed: scopeOk,
    detail: !inClaim
      ? '结论未使用绝对化范围量词'
      : scopeOk
        ? broadEvidence ? '结论使用绝对化量词，且证据包含跨主体/重复验证依据' : '结论使用绝对化量词，但报告已明确限定实际影响范围'
        : `结论使用绝对化量词（${scopeHits.slice(0, 4).join('、') || '任意/所有/无限'}）但缺少跨主体/重复验证证据，也未限定范围`,
  });

  // 3) 执行声明：声称 RCE/命令执行/代码执行 需有执行输出或 proof 流量
  const executionClaim = EXECUTION_CLAIM.test(claimText) || EXECUTION_CLAIM.test(summary);
  const executionSupported = !executionClaim || EXECUTION_OUTPUT.test(supportText) || hasBoundProof;
  checks.push({
    id: 'execution_claim_support',
    label: 'RCE/命令执行/代码执行声明有执行输出或 proof 流量支撑',
    required: true,
    passed: executionSupported,
    detail: !executionClaim
      ? '结论未包含代码/命令执行声明'
      : executionSupported
        ? (EXECUTION_OUTPUT.test(supportText) ? '证据包含命令/代码执行的实际输出' : '已绑定 proof/verification 流量')
        : '结论声称代码/命令执行，但证据没有执行输出（如 uid/whoami/命令回显），也未绑定 proof 流量',
  });

  // 4) 报告证据章节与 finding evidence 的关键信息重合度（advisory）
  let reportOverlap = 0;
  if (report && repEvidence) {
    const claimTokens = new Set(significantTokens(evidence || summary || name));
    const repTokens = significantTokens(repEvidence);
    reportOverlap = repTokens.filter((t) => claimTokens.has(t)).length;
  }
  const alignmentOk = !report || !repEvidence || reportOverlap >= 2 || !evidence;
  checks.push({
    id: 'report_evidence_alignment',
    label: '报告“证据”章节与 finding 证据内容一致（提醒项）',
    required: false,
    passed: alignmentOk,
    detail: !report || !repEvidence ? '报告无独立证据章节，跳过比对' : alignmentOk ? `报告证据章节与 finding 证据共享 ${reportOverlap} 个关键片段` : `报告证据章节与 finding 证据几乎无重合（${reportOverlap} 个片段），可能报告写了另一组证据`,
  });

  const requiredFailed = checks.filter((c) => c.required && !c.passed);
  const cautions: string[] = [];
  if (!numericOk) cautions.push(`结论中的数字在证据中找不到依据：${ungroundedNumbers.slice(0, 6).join(', ')}；请把结论数字限定为实际观察到的值，或补充对应证据。`);
  if (!scopeOk) cautions.push('结论使用“任意/所有/全部/无限”等绝对化量词，但缺少跨主体/重复验证证据：容易把单账号一次成功外推为通用影响（ARTEX Lite：引文真实却不受证据支持；report-quality 同类规则）。');
  if (!executionSupported) cautions.push('结论声称代码/命令执行，但证据无执行输出（如 uid/whoami/命令回显）也未绑定 proof 流量：存在利用成功幻觉风险（I2R-Bench）。');
  if (!alignmentOk) cautions.push('报告“证据”章节与 finding 登记证据几乎无重合：可能报告引用了未登记或另一组证据，请核对。');

  const nextChecks: string[] = [];
  if (!numericOk) nextChecks.push('把结论中的金额/数量/百分比替换为证据中实际观察到的值，或在 evidence 中补充对应记录');
  if (!scopeOk) nextChecks.push('补充跨账号/多账号/重复多轮验证证据；若无法扩展，改写结论为“当前测试账号/订单”等限定表述');
  if (!executionSupported) nextChecks.push('补充命令/代码执行的实际输出片段（命令、回显、身份）或绑定 proof 流量，避免只写“可执行命令”');
  if (!alignmentOk) nextChecks.push('核对报告证据章节与 finding evidence 是否一致，删除未登记证据或补充登记');
  if (!nextChecks.length) nextChecks.push('结论与证据一致性检查通过：仍须确保影响边界表述不超出实际验证范围');

  const checkOrder: Record<ClaimGroundingCheck['id'], number> = {numeric_support: 0, scope_quantifier: 1, execution_claim_support: 2, report_evidence_alignment: 3};
  checks.sort((a, b) => checkOrder[a.id] - checkOrder[b.id]);

  return {
    result: {
      finding_id: id,
      name: name || vulnclass || `finding #${id}`,
      vulnclass,
      severity: str(input.severity) || 'unknown',
      status,
      verdict: requiredFailed.length ? 'needs_qualification' : 'grounded',
      checks,
      signals: {
        ungrounded_numbers: ungroundedNumbers,
        scope_quantifiers: scopeHits.slice(0, 8),
        execution_claims: executionClaim,
        has_bound_proof: hasBoundProof,
        report_evidence_overlap: reportOverlap,
      },
      cautions: [...new Set(cautions)].slice(0, 5),
      next_checks: [...new Set(nextChecks)].slice(0, 4),
    },
  };
}

export function buildClaimGroundingReport(inputs: ClaimGroundingFindingInput[], limit = CLAIM_GROUNDING_OUTPUT_LIMIT): ClaimGroundingReport {
  const effectiveLimit = Number.isSafeInteger(limit) && limit > 0 ? limit : CLAIM_GROUNDING_OUTPUT_LIMIT;
  const excluded: ClaimGroundingReport['excluded'] = [];
  const results: ClaimGroundingFindingResult[] = [];
  let inScope = 0;
  for (const raw of inputs) {
    const id = toFindingId(raw.finding_id);
    if (id == null) continue;
    inScope++;
    const built = buildClaimGroundingFinding(raw);
    if (built.excluded) excluded.push(built.excluded);
    else if (built.result) results.push(built.result);
  }
  results.sort((a, b) =>
    (a.verdict === b.verdict ? 0 : a.verdict === 'needs_qualification' ? -1 : 1) ||
    a.cautions.length - b.cautions.length ||
    (SEVERITY_RANK[b.severity] ?? -1) - (SEVERITY_RANK[a.severity] ?? -1) ||
    a.finding_id - b.finding_id,
  );

  const ungroundedNumbers = results.filter((r) => !r.checks.find((c) => c.id === 'numeric_support')!.passed).length;
  const overclaim = results.filter((r) => !r.checks.find((c) => c.id === 'scope_quantifier')!.passed).length;
  const unverifiedExec = results.filter((r) => !r.checks.find((c) => c.id === 'execution_claim_support')!.passed).length;
  const divergence = results.filter((r) => !r.checks.find((c) => c.id === 'report_evidence_alignment')!.passed).length;
  const qualified = results.filter((r) => r.verdict === 'needs_qualification').length;
  const grounded = results.length - qualified;
  const returned = results.slice(0, effectiveLimit);

  const recommendations: string[] = [];
  if (ungroundedNumbers > 0) recommendations.push(`有 ${ungroundedNumbers} 条发现的结论包含证据中找不到的数字/金额：把数字限定为实际观察值或补充证据（ARTEX Lite：引文真实仍可能不受证据支持）。`);
  if (overclaim > 0) recommendations.push(`有 ${overclaim} 条发现使用“任意/所有/无限”等绝对化量词但缺少跨主体/重复验证：补充多账号/多轮证据或改写为限定表述。`);
  if (unverifiedExec > 0) recommendations.push(`有 ${unverifiedExec} 条发现声称 RCE/代码/命令执行但无执行输出或 proof 流量：先补回显/proof 再确认结论，避免利用成功幻觉（I2R-Bench）。`);
  if (divergence > 0) recommendations.push(`有 ${divergence} 条发现的报告证据章节与登记证据几乎无重合：核对报告是否引用未登记证据。`);
  if (grounded > 0) recommendations.push(`${grounded} 条发现的结论与证据一致性检查通过：仍需人工确认影响边界表述并遵守报告规范。`);
  if (!results.length) recommendations.push('没有进入结论-证据一致性审计的确认发现。');
  recommendations.push('本审计基于结论/证据文本的数字、量词、执行声明与关键片段重合度的确定性启发式，只读、不修改任何状态、不自动判误报，不替代人工复核。');

  const limits = [
    '词面启发式：数字匹配按字面值比对，等价表述（如“一千元” vs “1000 元”、四舍五入）可能被判为无依据。',
    '范围量词与执行输出依赖固定词表，改写措辞（如“几乎所有用户”）可能漏检；报告证据章节重合度按二元组/英文 token 计算，较弱。',
    '不读取流量正文；proof 流量绑定存在即视为执行声明的支撑之一，具体内容请用 diff_finding_traffic / get_finding_traffic 核对。',
    '不修改漏洞/报告/复核状态，不替代人工影响边界评估与独立复核。',
  ];

  return {
    summary: {
      findings_in_scope: inScope,
      eligible: results.length,
      excluded: excluded.length,
      grounded,
      needs_qualification: qualified,
      ungrounded_numbers: ungroundedNumbers,
      overclaim_scope: overclaim,
      unverified_execution_claims: unverifiedExec,
      report_evidence_divergence: divergence,
      returned: returned.length,
      truncated: results.length > returned.length,
    },
    findings: returned,
    excluded,
    recommendations,
    limits,
  };
}
