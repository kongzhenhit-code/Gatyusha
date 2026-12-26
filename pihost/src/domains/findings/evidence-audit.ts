/**
 * 漏洞证据充分性审计（Evidence Sufficiency Audit）。
 *
 * 研究依据（详见 docs/research/2026-12-27.md）：
 * - ARTEX Lite《Evidence-Bound Is Not Evidence-Sufficient》(arXiv:2612.23195)：29 次运行、
 *   230 条被接受发现人工复核，18 条（7.8%）引文真实却不受证据支持，其中 16/18 涉及
 *   认证/授权，15/18 缺的是“对照请求（control request）”；严格差分证据规则能抓出 16/18，
 *   但也会把 24 条真实发现打回复核——所以只能做只读、解释性的审计建议，不能自动判误报。
 * - AIMultiple 24 LLM 渗透基准（2026-12）：每条漏洞只有在报告“证明了”它时才计分，
 *   94/108 还要求录制流量或日志确认结果。
 * - I2R-Bench（arXiv:2612.21683）：常见失败模式包含“利用成功的幻觉（hallucinated
 *   exploitation success）”与无效恢复循环，需要可靠的结果验证。
 * - sekin.in《How AI Pentesting Agents Prove a Bug Is Exploitable》：可用验证门槛 =
 *   可复现触发 + 候选请求相对基线（去掉载荷）产生差异 + 影响绑定到报告位置。
 *
 * 本模块是纯函数、确定性的只读审计：不修改漏洞状态、不自动判误报、不替代独立复核。
 */

export type EvidenceVerdict = "sufficient" | "needs_control" | "partial" | "insufficient";

export interface EvidenceBindingInput {
  role?: unknown;
  note?: unknown;
  method?: unknown;
  url?: unknown;
  status?: unknown;
  content_type?: unknown;
  binding_id?: unknown;
  snapshot_id?: unknown;
  req_hash?: unknown;
  resp_hash?: unknown;
  req_len?: unknown;
  resp_len?: unknown;
}

/** baseline 与 proof 绑定的结构化响应差分信号（替代仅看角色的文本启发式）。 */
export interface ControlDiffSignal {
  comparable: boolean;
  identical: boolean;
  meaningful: boolean;
  status_changed: boolean;
  resp_hash_equal: boolean | null;
  resp_len_delta: number | null;
  baseline_status: number | null;
  proof_status: number | null;
}

export interface EvidenceAuditInput {
  finding_id: number | string;
  vulnclass?: unknown;
  name?: unknown;
  summary?: unknown;
  evidence?: unknown;
  severity?: unknown;
  status?: unknown;
  verification_status?: unknown;
  asset_ids?: unknown;
  bindings?: EvidenceBindingInput[];
}

export interface EvidenceCheck {
  id: "evidence_recorded" | "observation" | "reproduction" | "control_baseline" | "proof_binding" | "independent_validation";
  label: string;
  required: boolean;
  passed: boolean;
  weight: number;
  detail: string;
}

export interface EvidenceAuditFinding {
  finding_id: number;
  name: string;
  vulnclass: string;
  severity: string;
  status: string;
  verification_status: string;
  verdict: EvidenceVerdict;
  score: number;
  requires_control: boolean;
  missing: string[];
  checks: EvidenceCheck[];
  reasons: string[];
  next_evidence: string[];
  bindings: { total: number; baseline: number; proof: number; verification: number; supporting: number };
  signals: {
    status_codes: number[];
    observation: boolean;
    reproduction: boolean;
    control: boolean;
    control_source: "none" | "baseline_binding" | "structured_diff" | "text_comparison";
    control_diff: ControlDiffSignal;
    proof_binding: boolean;
    success_claim: boolean;
    claim_conflict: boolean;
  };
}

export interface EvidenceAuditReport {
  summary: {
    findings_in_scope: number;
    eligible: number;
    excluded: number;
    sufficient: number;
    needs_control: number;
    partial: number;
    insufficient: number;
    unsupported_success_claims: number;
    claim_conflicts: number;
    control_required: number;
    control_missing: number;
    average_score: number;
    returned: number;
    truncated: boolean;
  };
  findings: EvidenceAuditFinding[];
  excluded: Array<{ finding_id: number; status: string; reason: string }>;
  recommendations: string[];
}

export const EVIDENCE_AUDIT_OUTPUT_LIMIT = 50;

const EXCLUDED_STATUSES: Readonly<Record<string, string>> = {
  false_positive: "已标记为误报，不参与证据审计",
  duplicate: "已标记为重复，不参与证据审计",
  ignored: "已标记为忽略，不参与证据审计",
};

const SEVERITY_RANK: Readonly<Record<string, number>> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

const VERDICT_RANK: Readonly<Record<EvidenceVerdict, number>> = { insufficient: 0, needs_control: 1, partial: 2, sufficient: 3 };

/** 认证/授权结论：这类结论是“相对基线才有意义”的，必须说明对照请求。 */
const AUTH_CLAIM = /(?:cwe[-_ ]?(?:639|287|862|269|306|798)\b|idor\b|insecure\s+direct\s+object|越权|水平权限|垂直权限|未授权访问|未授权读取|未授权操作|权限绕过|认证绕过|鉴权绕过|未鉴权|任意(?:用户|账号|账户)|跨(?:用户|账号|账户|租户)|平行权限|权限提升|特权提升|access[-\s]?control|authori[sz]ation|authentication\s+bypass|privilege\s+escalation|broken\s+access|弱口令|默认口令|暴力破解|\bjwt\b|\boauth\b|会话固定|session\s+fixation)/i;

/** 摘要中的成功/可利用声明：用于识别“无观察输出却声称成功”和“与失败证据冲突”。 */
const SUCCESS_CLAIM = /(?:成功|已(?:经)?(?:绕过|获取|登录|访问|读取|复现|利用|上传|执行|越权)|可(?:以)?(?:越权|绕过|访问|读取|获取|登录|执行|泄露|下载|上传)|绕过|越权|未授权访问|未授权读取|任意(?:用户|账号|账户|文件|密码|手机号)|泄露|窃取|接管|bypass(?:ed)?|exploited?|unauthori[sz]ed\s+access|accessible|leak(?:ed|s)?|takeover)/i;

const HTTP_ARTIFACT = /(?:\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\S+|\bcurl\s|https?:\/\/|HTTP\/\d)/i;
const OUTCOME_WORDING = /(?:返回|响应|回显|输出|显示|包含|页面|内容|状态|结果|response|body|output|returned|contains)/i;
const OUTPUT_SIGNATURE = /(?:uid=\d+|root:x?:0:0|"[\w-]+"\s*:\s*(?:"|\[|\{|\d|true|false)|\bselect\b[\s\S]{0,80}\bfrom\b|SQL syntax|stack\s*trace|Traceback|exception|eyJ[\w-]{10,}|success(?:ful)?\s*(?:login|access)|已登录|登录成功|支付成功|退款成功)/i;
const REPRO_TEXT = /(?:\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\/|\bcurl\s+(?:-X\s+\S+\s+)?['"]?https?:\/\/|https?:\/\/[^\s]+\?[^\s=]+=)/i;
const REPRO_PARAM = /(?:payload|参数|请求体|\bbody\s*[:=]|\bdata\s*[:=]|--data|\s-d\s)/i;
const BASELINE_WORD = /(?:基线|对照|控制组|(?:normal|baseline|control)\s+(?:request|user|account|access|group)?|正常(?:请求|用户|账号|访问|登录|业务)|合法(?:请求|用户)|普通用户|低权限|未携带|不带|未带|不携带|无\s*(?:token|cookie|凭证|凭据|authorization|鉴权)|未登录|未授权(?:请求|状态|情况下)?|移除\s*(?:token|cookie|请求头|参数|凭证)|删除\s*(?:token|cookie|参数|请求头)|修改前|原始请求|without\s+(?:token|cookie|auth)|empty\s+token)/i;
const COMPARE_CONNECTOR = /(?:对比|相比|而|但|却|变为|改成|换用|vs\.?|versus|whereas|but|however|instead|登录后|携带|加上|添加|补上|换成|使用(?:自己|他人|管理员|低权限)|之后)/i;
const EVIDENCE_SUCCESS = /(?:返回\s*2\d\d|成功|已(?:获取|绕过|登录|访问|读取)|可(?:访问|读取|越权)|泄露|登录成功|获取到)/i;
const EVIDENCE_FAILURE = /(?:未成功|未(?:能)?(?:绕过|获取|访问|复现|登录)|失败|拒绝访问|无法(?:访问|读取|绕过)|不成立|鉴权失败|权限不足|需要登录|请先登录)/i;

function str(v: unknown): string {
  return typeof v === "string" ? v.normalize("NFKC").trim() : "";
}

function toFindingId(v: unknown): number | null {
  const n = typeof v === "number" ? v : Number(String(v ?? "").trim());
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

/** 抽取证据文本里的 HTTP 状态码（仅接受带 HTTP/status/->/返回/响应 等上下文的 3 位码）。 */
export function extractStatusCodes(text: string): number[] {
  const out = new Set<number>();
  const contextual = /(?:HTTP\/[\d.]+\s+|(?:status(?:_?code)?|状态(?:码)?)\s*[:：=]?\s*|(?:->|→|=>)\s*|(?:返回|响应)\s*[:：]?\s*|(?:code|response)\s*[:：=]\s*)([1-5]\d{2})\b/gi;
  for (const m of text.matchAll(contextual)) out.add(Number(m[1]));
  const reason = /\b([1-5]\d{2})\s+(?:OK|Created|Accepted|No Content|Moved|Found|Bad Request|Unauthorized|Forbidden|Not Found|Internal Server Error)\b/gi;
  for (const m of text.matchAll(reason)) out.add(Number(m[1]));
  return [...out].sort((a, b) => a - b);
}

export function isAuthClaim(input: { vulnclass?: unknown; name?: unknown; summary?: unknown }): boolean {
  return AUTH_CLAIM.test(`${str(input.vulnclass)}\n${str(input.name)}\n${str(input.summary)}`);
}

export function buildEvidenceAuditFinding(raw: EvidenceAuditInput): EvidenceAuditFinding | null {
  const id = toFindingId(raw.finding_id);
  if (id == null) return null;
  const vulnclass = str(raw.vulnclass);
  const name = str(raw.name);
  const summary = str(raw.summary);
  const evidence = str(raw.evidence);
  const severity = str(raw.severity) || "unknown";
  const status = str(raw.status) || "pending";
  const verification = str(raw.verification_status) || "not_reviewed";
  const bindings = Array.isArray(raw.bindings) ? raw.bindings : [];

  const counts = { total: bindings.length, baseline: 0, proof: 0, verification: 0, supporting: 0 };
  let bindingArtifact = false;
  for (const b of bindings) {
    const role = str(b.role).toLowerCase();
    if (role === "baseline") counts.baseline++;
    else if (role === "proof") counts.proof++;
    else if (role === "verification") counts.verification++;
    else counts.supporting++;
    if (str(b.url) && str(b.method)) bindingArtifact = true;
  }
  const proofBinding = counts.proof + counts.verification > 0;
  const baselineBinding = counts.baseline > 0;
  const verified = verification === "verified";

  const codes = extractStatusCodes(evidence);
  const hasSuccessStatus = codes.some((c) => c >= 200 && c < 300);
  const hasDenialStatus = codes.some((c) => c >= 400 && c < 500);

  const hasEvidence = evidence.length > 0 || bindings.length > 0;
  const inlineObservation = evidence.length >= 20 && (
    codes.length > 0 ||
    (HTTP_ARTIFACT.test(evidence) && OUTCOME_WORDING.test(evidence)) ||
    OUTPUT_SIGNATURE.test(evidence)
  );
  const hasObservation = inlineObservation || proofBinding;
  const hasReproduction = REPRO_TEXT.test(evidence) || (REPRO_PARAM.test(evidence) && /[\w-]+=|[:{[]/.test(evidence)) || bindingArtifact;

  const requiresControl = isAuthClaim({ vulnclass, name, summary });
  const controlText = BASELINE_WORD.test(evidence) && (COMPARE_CONNECTOR.test(evidence) || (hasDenialStatus && hasSuccessStatus));

  // 结构化差分：对 baseline 与 proof/verification 绑定的快照元数据（状态码/响应哈希/长度）做确定性对比。
  const baselineBindings = bindings.filter((b) => str(b.role).toLowerCase() === "baseline");
  const proofBindings = bindings.filter((b) => ["proof", "verification"].includes(str(b.role).toLowerCase()));
  const numOf = (v: unknown): number | null => {
    const n = typeof v === "number" ? v : typeof v === "string" && v.trim() !== "" ? Number(v.trim()) : NaN;
    return Number.isFinite(n) ? n : null;
  };
  const controlDiff: ControlDiffSignal = {
    comparable: false,
    identical: false,
    meaningful: false,
    status_changed: false,
    resp_hash_equal: null,
    resp_len_delta: null,
    baseline_status: null,
    proof_status: null,
  };
  if (baselineBindings.length > 0 && proofBindings.length > 0) {
    let best: {comparable: boolean; bStatus: number | null; pStatus: number | null; hashEq: boolean | null; lenDelta: number | null} | null = null;
    for (const b of baselineBindings) {
      for (const p of proofBindings) {
        const bStatus = numOf(b.status), pStatus = numOf(p.status);
        const bHash = str(b.resp_hash), pHash = str(p.resp_hash);
        const bLen = numOf(b.resp_len), pLen = numOf(p.resp_len);
        const hashKnown = bHash.length > 0 && pHash.length > 0;
        const lenKnown = bLen != null && pLen != null;
        const statusKnown = bStatus != null && pStatus != null;
        const comparable = hashKnown || lenKnown || statusKnown;
        if (!comparable) continue;
        const cand: {comparable: boolean; bStatus: number | null; pStatus: number | null; hashEq: boolean | null; lenDelta: number | null} = {comparable, bStatus, pStatus, hashEq: hashKnown ? bHash === pHash : null, lenDelta: lenKnown ? pLen! - bLen! : null};
        // 优先采用信息量最大的配对（有哈希 > 有长度 > 仅状态码）
        const rank = (x: typeof cand) => (x.hashEq != null ? 3 : 0) + (x.lenDelta != null ? 2 : 0) + (x.bStatus != null && x.pStatus != null ? 1 : 0);
        if (!best || rank(cand) > rank(best)) best = cand;
      }
    }
    if (best) {
      const statusChanged = best.bStatus != null && best.pStatus != null && best.bStatus !== best.pStatus;
      const statusEqual = best.bStatus == null || best.pStatus == null || best.bStatus === best.pStatus;
      const lenEqual = best.lenDelta == null || best.lenDelta === 0;
      const identical = statusEqual && best.hashEq !== false && lenEqual && (best.hashEq === true || best.lenDelta != null);
      const meaningful = statusChanged || best.hashEq === false || (best.lenDelta != null && best.lenDelta !== 0);
      controlDiff.comparable = true;
      controlDiff.identical = identical;
      controlDiff.meaningful = meaningful && !identical;
      controlDiff.status_changed = statusChanged;
      controlDiff.resp_hash_equal = best.hashEq;
      controlDiff.resp_len_delta = best.lenDelta;
      controlDiff.baseline_status = best.bStatus;
      controlDiff.proof_status = best.pStatus;
    }
  }
  const controlInvalid = baselineBinding && proofBinding && controlDiff.comparable && controlDiff.identical;
  const structuredValid = baselineBinding && proofBinding && controlDiff.meaningful;
  const hasControl = (baselineBinding && !controlInvalid) || controlText;
  const controlSource: EvidenceAuditFinding["signals"]["control_source"] = structuredValid
    ? "structured_diff"
    : baselineBinding && !controlInvalid
      ? "baseline_binding"
      : controlText
        ? "text_comparison"
        : "none";

  const claimText = `${vulnclass}\n${name}\n${summary}`;
  const successClaim = SUCCESS_CLAIM.test(claimText);
  const evidenceSuccess = hasSuccessStatus || EVIDENCE_SUCCESS.test(evidence);
  const evidenceFailure = evidence.length > 0 && (hasDenialStatus || EVIDENCE_FAILURE.test(evidence));
  const claimConflict = successClaim && !proofBinding && evidence.length > 0 && !evidenceSuccess && evidenceFailure;
  const unsupportedSuccess = successClaim && !hasObservation && !proofBinding;

  const checks: EvidenceCheck[] = [
    {
      id: "evidence_recorded",
      label: "存在证据正文或绑定流量",
      required: true,
      passed: hasEvidence,
      weight: 0,
      detail: hasEvidence
        ? (evidence ? "已有证据正文" : "仅有绑定流量") + (bindings.length ? `（绑定 ${bindings.length} 条）` : "")
        : "没有证据正文，也未绑定任何流量",
    },
    {
      id: "observation",
      label: "包含实际观察输出",
      required: true,
      passed: hasObservation,
      weight: 30,
      detail: hasObservation
        ? (proofBinding ? "已绑定 proof/verification 流量" : codes.length ? `观察到 HTTP 状态 ${codes.join("/")}` : "证据含响应/输出片段")
        : "未包含可核对的状态码、响应片段，也未绑定 proof/verification 流量",
    },
    {
      id: "reproduction",
      label: "可复现的请求/载荷",
      required: true,
      passed: hasReproduction,
      weight: 20,
      detail: hasReproduction
        ? (bindingArtifact ? "绑定流量含方法/URL，或证据含请求方法/路径/载荷" : "证据含请求方法/路径或参数载荷")
        : "缺请求方法、路径、参数载荷，也没有带 URL 的绑定流量",
    },
  ];
  if (requiresControl) {
    checks.push({
      id: "control_baseline",
      label: "认证/授权结论有对照请求",
      required: true,
      passed: hasControl,
      weight: 20,
      detail: hasControl
        ? (structuredValid
            ? "baseline 与 proof 存在结构化响应差异（状态码/响应哈希/长度）"
            : baselineBinding
              ? "已绑定 baseline 角色流量（未提供可比较的快照元数据，未做结构化差分）"
              : "证据文本包含基线/对照请求及其与验证请求的差异")
        : controlInvalid
          ? "baseline 与 proof 响应完全一致（状态码/哈希/长度相同）：baseline 不能作为有效对照"
          : "只展示了成功请求，缺少基线/对照（如不带凭证、低权限身份或去除参数后的请求）",
    });
  }
  checks.push(
    {
      id: "proof_binding",
      label: "已绑定 proof/verification 流量",
      required: false,
      passed: proofBinding,
      weight: 15,
      detail: proofBinding ? `已绑定 ${counts.proof} 条 proof、${counts.verification} 条 verification 流量` : "未绑定 proof/verification 角色的流量（仅内联文本或仅有 baseline/supporting）",
    },
    {
      id: "independent_validation",
      label: "已完成独立复核",
      required: false,
      passed: verified,
      weight: 15,
      detail: verified ? "verification_status=verified" : `verification_status=${verification}`,
    },
  );

  const denominator = requiresControl ? 100 : 80;
  const earned = checks.reduce((sum, c) => sum + (c.passed ? c.weight : 0), 0);
  const rawScore = Math.max(0, Math.min(100, Math.round((earned * 100) / denominator)));

  const missing: string[] = [];
  if (!hasEvidence) missing.push("missing_evidence");
  if (!hasObservation) missing.push("missing_observation");
  if (!hasReproduction) missing.push("missing_reproduction");
  if (requiresControl && !hasControl) missing.push("missing_control_baseline");
  if (unsupportedSuccess) missing.push("unsupported_success_claim");
  if (claimConflict) missing.push("claim_evidence_conflict");
  if (!proofBinding) missing.push("no_bound_proof");
  if (!verified) missing.push("not_independently_verified");

  const hardBlocked = !hasEvidence || !hasObservation || unsupportedSuccess || claimConflict;
  const verdict: EvidenceVerdict = hardBlocked ? "insufficient" : requiresControl && !hasControl ? "needs_control" : rawScore >= 70 ? "sufficient" : "partial";
  // A required check failure or hard blocker must never present as a high score.
  const score = verdict === "sufficient" ? rawScore : Math.min(rawScore, 69);

  const reasons: string[] = [];
  if (requiresControl) reasons.push("结论属于认证/授权类，按对照差分规则审计");
  if (codes.length) reasons.push(`证据记录 HTTP 状态：${codes.join(", ")}`);
  if (!evidence && bindings.length) reasons.push("无内联证据正文，仅有流量绑定");
  if (structuredValid) reasons.push(`已绑定 baseline 与 proof 流量且存在结构化差异（${[
    controlDiff.status_changed ? `状态码 ${controlDiff.baseline_status}→${controlDiff.proof_status}` : "",
    controlDiff.resp_hash_equal === false ? "响应哈希不同" : "",
    controlDiff.resp_len_delta != null && controlDiff.resp_len_delta !== 0 ? `响应长度差 ${controlDiff.resp_len_delta}` : "",
  ].filter(Boolean).join("，")}）`);
  else if (controlInvalid) reasons.push("baseline 与 proof 响应结构化对比完全一致（状态码/响应哈希/长度相同）：baseline 不能作为有效对照（sekin.in：对照请求必须产生差异）");
  else if (baselineBinding) reasons.push("已绑定 baseline 对照流量");
  if (controlText && !baselineBinding) reasons.push("证据文本包含对照请求与差异描述");
  if (proofBinding) reasons.push("已绑定 proof/verification 流量");
  if (verified) reasons.push("已完成独立复核");
  if (unsupportedSuccess) reasons.push("摘要声称成功/可利用，但证据中没有实际观察输出或 proof 流量（利用成功幻觉风险）");
  if (claimConflict) reasons.push("摘要是成功结论，但证据只显示拒绝/失败，结论与证据冲突");
  if (requiresControl && !hasControl) reasons.push("认证/授权结论缺少对照请求（baseline）：无法区分“本来就不需要鉴权”与“真正绕过鉴权”");
  if (!hasReproduction && hasEvidence) reasons.push("证据未给出可复现的请求方法/路径/载荷");
  if (!proofBinding && hasEvidence) reasons.push("证据未以 proof/verification 角色绑定到已存流量");
  if (!verified) reasons.push("尚未完成独立复核");

  const next: string[] = [];
  if (requiresControl && !hasControl) next.push("补一条对照请求（同端点、不带凭证或低权限身份/去除关键参数），记录其状态码或响应，并把对应对照流量标为 baseline 角色");
  if (controlInvalid) next.push("baseline 与 proof 响应完全相同：更换真正去除权限/载荷的对照请求，或用 diff_finding_traffic 核对结构化差异后重新绑定");
  if (unsupportedSuccess || missing.includes("missing_observation") || missing.includes("missing_evidence")) next.push("补录实际观察到的成功响应状态、关键响应字段或命令输出，并绑定 proof 流量；不要只保留结论性描述");
  if (claimConflict) next.push("先复核结论：证据仅显示 401/403 或失败；若确实失败请降级/改状态，若另有绕过条件请补上成功的差异请求与响应");
  if (missing.includes("missing_reproduction")) next.push("补充可复现的请求方法、路径、参数/载荷（或绑定含方法与 URL 的流量）");
  if (missing.includes("no_bound_proof")) next.push("把核实过的验证请求/响应用 bind_finding_traffic 标为 proof 或 verification 角色");
  if (missing.includes("not_independently_verified")) next.push("在对外发布前完成独立复核（finding verification），不要仅凭原始报告确认结论");

  return {
    finding_id: id,
    name: name || vulnclass || `finding #${id}`,
    vulnclass,
    severity,
    status,
    verification_status: verification,
    verdict,
    score,
    requires_control: requiresControl,
    missing,
    checks,
    reasons,
    next_evidence: next.slice(0, 3),
    bindings: counts,
    signals: {
      status_codes: codes,
      observation: hasObservation,
      reproduction: hasReproduction,
      control: hasControl,
      control_source: controlSource,
      control_diff: controlDiff,
      proof_binding: proofBinding,
      success_claim: successClaim,
      claim_conflict: claimConflict,
    },
  };
}

export function buildEvidenceAuditReport(inputs: EvidenceAuditInput[], limit = EVIDENCE_AUDIT_OUTPUT_LIMIT): EvidenceAuditReport {
  const effectiveLimit = Number.isSafeInteger(limit) && limit > 0 ? limit : EVIDENCE_AUDIT_OUTPUT_LIMIT;
  const excluded: EvidenceAuditReport["excluded"] = [];
  const audited: EvidenceAuditFinding[] = [];
  let inScope = 0;
  for (const raw of inputs) {
    const id = toFindingId(raw.finding_id);
    if (id == null) continue;
    inScope++;
    const status = str(raw.status) || "pending";
    if (EXCLUDED_STATUSES[status]) {
      excluded.push({ finding_id: id, status, reason: EXCLUDED_STATUSES[status]! });
      continue;
    }
    const audit = buildEvidenceAuditFinding(raw);
    if (audit) audited.push(audit);
  }
  audited.sort((a, b) =>
    VERDICT_RANK[a.verdict] - VERDICT_RANK[b.verdict] ||
    (SEVERITY_RANK[b.severity] ?? -1) - (SEVERITY_RANK[a.severity] ?? -1) ||
    a.score - b.score ||
    a.finding_id - b.finding_id,
  );

  const count = (verdict: EvidenceVerdict) => audited.filter((f) => f.verdict === verdict).length;
  const sufficient = count("sufficient");
  const needsControl = count("needs_control");
  const partial = count("partial");
  const insufficient = count("insufficient");
  const unsupported = audited.filter((f) => f.missing.includes("unsupported_success_claim")).length;
  const conflicts = audited.filter((f) => f.missing.includes("claim_evidence_conflict")).length;
  const controlRequired = audited.filter((f) => f.requires_control).length;
  const controlMissing = audited.filter((f) => f.requires_control && !f.signals.control).length;
  const average = audited.length ? Math.round(audited.reduce((s, f) => s + f.score, 0) / audited.length) : 0;

  const returned = audited.slice(0, effectiveLimit);
  const recommendations: string[] = [];
  if (controlMissing > 0) recommendations.push(`有 ${controlMissing} 条认证/授权类发现缺少对照请求（baseline）；ARTEX Lite 人工复核显示这类是“引用真实但不支持结论”的高发区（16/18），建议逐条补对照请求并把对应流量标为 baseline。`);
  if (insufficient > 0) recommendations.push(`有 ${insufficient} 条证据不足或冲突（其中无观察输出却声称成功 ${unsupported} 条、结论与证据冲突 ${conflicts} 条）；先补实际观察输出或复核结论，不要把推测写入已验证影响。`);
  if (partial > 0) recommendations.push(`有 ${partial} 条证据基本成立但缺少 proof 流量绑定或独立复核，发布报告前优先补齐。`);
  if (sufficient > 0 && needsControl === 0 && insufficient === 0) recommendations.push("本轮发现的证据结构已覆盖主要检查项；继续保持绑定与独立复核记录。");
  recommendations.push("本审计是只读、确定性的启发式检查，不修改漏洞状态、不自动判误报；strict 规则也可能要求真实发现补证据（ARTEX Lite 中为 24/230），请结合人工/独立复核判断。");

  return {
    summary: {
      findings_in_scope: inScope,
      eligible: audited.length,
      excluded: excluded.length,
      sufficient,
      needs_control: needsControl,
      partial,
      insufficient,
      unsupported_success_claims: unsupported,
      claim_conflicts: conflicts,
      control_required: controlRequired,
      control_missing: controlMissing,
      average_score: average,
      returned: returned.length,
      truncated: audited.length > returned.length,
    },
    findings: returned,
    excluded,
    recommendations,
  };
}
